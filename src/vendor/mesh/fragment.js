/**
 * Packets and fragmentation (plan §3.3).
 *
 * A frame is 256..16384 bytes; a BLE link may carry 20. Each link send wraps
 * the frame in one packet when it fits, otherwise splits it into fragments:
 *
 *   off  size  field
 *   0    1     kind: 0x00 whole frame follows · 0x01 fragment · 0x02 keepalive
 *                (the kind byte only; link-local, never a frame)
 *   1    8     groupId  (fragments only; random per frame per link send)
 *   9    1     index    (fragments only)
 *   10   1     total    (fragments only, 1..255)
 *   11   …     chunk
 *
 * The receiving side keeps one `Reassembler` per link. It is deliberately
 * small and bounded (groups, bytes, age): fragments are unauthenticated, so a
 * reassembly buffer is the first thing a hostile neighbour would try to fill.
 */
import { bytesToHex, concatBytes } from "./bytes.js";
import { BUCKETS } from "./frame.js";
/** Packet kind byte: a whole frame follows. */
export const PACKET_WHOLE = 0x00;
/** Packet kind byte: a fragment header and chunk follow. */
export const PACKET_FRAGMENT = 0x01;
/**
 * Packet kind byte: a 1-byte link-local keepalive (§3.3). Not a frame: never
 * relayed, never counted by the ingress frame bucket; the router handles it
 * before reassembly, and any length other than 1 is a rejected packet.
 */
export const PACKET_KEEPALIVE = 0x02;
/** kind(1) + groupId(8) + index(1) + total(1). */
export const FRAGMENT_HEADER = 11;
/** Smallest MTU that can carry a fragment header plus one chunk byte. */
export const MIN_MTU = FRAGMENT_HEADER + 1;
/** `total` is one byte. A frame needing more fragments is refused on that link. */
export const MAX_FRAGMENTS = 255;
/** Bytes of a fragment group id. */
export const GROUP_ID_BYTES = 8;
/** The largest frame; a group that buffers more than this cannot be a valid frame. */
const MAX_FRAME_BYTES = BUCKETS[BUCKETS.length - 1];
/** Thrown by `packetize` and `Reassembler.push`. Callers branch on `code`. */
export class MeshFragmentError extends Error {
    code;
    constructor(code, detail) {
        super(`pillar-mesh fragment: ${code}: ${detail}`);
        this.name = "MeshFragmentError";
        this.code = code;
    }
}
/**
 * Split an encoded frame into packets for a link with the given MTU.
 *
 * One whole packet when `frameBytes.length <= mtu - 1`; otherwise fragments
 * of `mtu - 11` chunk bytes under a fresh random groupId. Throws
 * `mtu_too_small` for mtu < 12 and `too_many_fragments` when more than 255
 * fragments would be needed; the router counts that as the frame being
 * refused on that link.
 */
export function packetize(frameBytes, mtu, random) {
    if (!Number.isInteger(mtu) || mtu < MIN_MTU) {
        throw new MeshFragmentError("mtu_too_small", `mtu ${mtu} < ${MIN_MTU}`);
    }
    if (frameBytes.length <= mtu - 1) {
        return [concatBytes(Uint8Array.of(PACKET_WHOLE), frameBytes)];
    }
    const chunkSize = mtu - FRAGMENT_HEADER;
    const total = Math.ceil(frameBytes.length / chunkSize);
    if (total > MAX_FRAGMENTS) {
        throw new MeshFragmentError("too_many_fragments", `${frameBytes.length} bytes at mtu ${mtu} needs ${total} fragments > ${MAX_FRAGMENTS}`);
    }
    const groupId = random(GROUP_ID_BYTES);
    if (groupId.length !== GROUP_ID_BYTES)
        throw new RangeError("packetize: random() returned the wrong length");
    const out = [];
    for (let i = 0; i < total; i++) {
        const chunk = frameBytes.subarray(i * chunkSize, Math.min(frameBytes.length, (i + 1) * chunkSize));
        const p = new Uint8Array(FRAGMENT_HEADER + chunk.length);
        p[0] = PACKET_FRAGMENT;
        p.set(groupId, 1);
        p[9] = i;
        p[10] = total;
        p.set(chunk, FRAGMENT_HEADER);
        out.push(p);
    }
    return out;
}
/**
 * Largest frame `packetize` accepts for this MTU (0 when the MTU is unusable).
 * The router uses it to size INVENTORY/WANT so they are never refused on a
 * small-MTU link: a full 256-entry INVENTORY is a 4096-byte frame, which needs
 * 342 fragments at MTU 23 but only a 2048-byte frame fits in 255.
 */
export function maxFrameBytesForMtu(mtu) {
    if (!Number.isInteger(mtu) || mtu < MIN_MTU)
        return 0;
    return Math.max(mtu - 1, MAX_FRAGMENTS * (mtu - FRAGMENT_HEADER));
}
/**
 * Packets `packetize` produces for a frame of this length at this MTU (1 when
 * it fits whole), or 0 when the link cannot carry it at all (MTU too small or
 * more than 255 fragments). This is the frame's egress cost on that link.
 */
export function packetCount(frameLength, mtu) {
    if (!Number.isInteger(mtu) || mtu < MIN_MTU)
        return 0;
    if (frameLength <= mtu - 1)
        return 1;
    const n = Math.ceil(frameLength / (mtu - FRAGMENT_HEADER));
    return n > MAX_FRAGMENTS ? 0 : n;
}
export const DEFAULT_REASSEMBLER_LIMITS = Object.freeze({
    maxGroups: 32,
    timeoutMs: 30_000,
    maxBufferedBytes: 262_144,
});
/**
 * Reassembles fragments arriving on one link.
 *
 * Duplicate fragments are idempotent (first copy wins). A `total` that
 * disagrees with the group, or an `index >= total`, drops the whole group:
 * the sender is either broken or hostile, and neither is worth buffering for.
 */
export class Reassembler {
    limits;
    /** Monotonic counters, for tests and router stats. */
    counters = { completed: 0, evicted: 0, expired: 0, dropped: 0 };
    now;
    groups = new Map();
    /**
     * Recently completed group ids → completion time. A duplicate fragment that
     * arrives after its group completed is ignored rather than opening a stray
     * group that would squat a slot until timeout. Bounded like `groups`.
     */
    done = new Map();
    buffered = 0;
    constructor(opts) {
        this.now = opts.now;
        this.limits = Object.freeze({
            maxGroups: opts.maxGroups ?? DEFAULT_REASSEMBLER_LIMITS.maxGroups,
            timeoutMs: opts.timeoutMs ?? DEFAULT_REASSEMBLER_LIMITS.timeoutMs,
            maxBufferedBytes: opts.maxBufferedBytes ?? DEFAULT_REASSEMBLER_LIMITS.maxBufferedBytes,
        });
    }
    /** Incomplete groups currently held. */
    get groupCount() {
        return this.groups.size;
    }
    /** Chunk bytes currently buffered across all groups. */
    get bufferedBytes() {
        return this.buffered;
    }
    /**
     * Accept one packet. Returns the frame bytes when this packet completes a
     * frame (or is a whole-frame packet), otherwise null. Throws
     * `MeshFragmentError` for a malformed packet; any group it poisoned has
     * already been dropped when the error is thrown.
     */
    push(packet) {
        this.sweep();
        if (packet.length < 1)
            throw new MeshFragmentError("bad_packet", "empty packet");
        const kind = packet[0];
        if (kind === PACKET_WHOLE)
            return packet.slice(1);
        if (kind !== PACKET_FRAGMENT)
            throw new MeshFragmentError("bad_packet", `unknown kind 0x${kind.toString(16)}`);
        if (packet.length < FRAGMENT_HEADER + 1) {
            throw new MeshFragmentError("bad_packet", `fragment of ${packet.length} bytes has no chunk`);
        }
        const gid = bytesToHex(packet.subarray(1, 1 + GROUP_ID_BYTES));
        if (this.done.has(gid))
            return null;
        const index = packet[9];
        const total = packet[10];
        const existing = this.groups.get(gid);
        if (total === 0) {
            if (existing)
                this.dropGroup(gid);
            throw new MeshFragmentError("bad_total", "total 0");
        }
        if (index >= total) {
            if (existing)
                this.dropGroup(gid);
            throw new MeshFragmentError("bad_index", `index ${index} >= total ${total}`);
        }
        if (existing && existing.total !== total) {
            this.dropGroup(gid);
            throw new MeshFragmentError("total_mismatch", `total ${total} != group total ${existing.total}`);
        }
        let group = existing;
        if (!group) {
            while (this.groups.size >= this.limits.maxGroups)
                this.evictOldest(null);
            group = { total, chunks: new Array(total), received: 0, bytes: 0, createdAt: this.now() };
            this.groups.set(gid, group);
        }
        if (group.chunks[index])
            return null;
        const chunk = packet.slice(FRAGMENT_HEADER);
        if (group.bytes + chunk.length > MAX_FRAME_BYTES) {
            this.dropGroup(gid);
            throw new MeshFragmentError("group_too_large", `group exceeds ${MAX_FRAME_BYTES} bytes`);
        }
        while (this.buffered + chunk.length > this.limits.maxBufferedBytes) {
            if (!this.evictOldest(gid)) {
                this.dropGroup(gid);
                throw new MeshFragmentError("buffer_full", `chunk does not fit in ${this.limits.maxBufferedBytes} bytes`);
            }
        }
        group.chunks[index] = chunk;
        group.received++;
        group.bytes += chunk.length;
        this.buffered += chunk.length;
        if (group.received < group.total)
            return null;
        const frame = concatBytes(...group.chunks);
        this.removeGroup(gid);
        this.counters.completed++;
        this.done.set(gid, this.now());
        while (this.done.size > this.limits.maxGroups) {
            this.done.delete(this.done.keys().next().value);
        }
        return frame;
    }
    /** Evict groups whose first fragment is `timeoutMs` or more old. Returns how many. */
    sweep() {
        const now = this.now();
        let n = 0;
        for (const [gid, g] of this.groups) {
            if (now - g.createdAt >= this.limits.timeoutMs) {
                this.removeGroup(gid);
                this.counters.expired++;
                n++;
            }
        }
        for (const [gid, at] of this.done) {
            if (now - at < this.limits.timeoutMs)
                break;
            this.done.delete(gid);
        }
        return n;
    }
    /** Evict the oldest group other than `keep`. False when there is none. */
    evictOldest(keep) {
        for (const gid of this.groups.keys()) {
            if (gid === keep)
                continue;
            this.removeGroup(gid);
            this.counters.evicted++;
            return true;
        }
        return false;
    }
    dropGroup(gid) {
        this.removeGroup(gid);
        this.counters.dropped++;
    }
    removeGroup(gid) {
        const g = this.groups.get(gid);
        if (!g)
            return;
        this.buffered -= g.bytes;
        this.groups.delete(gid);
    }
}
