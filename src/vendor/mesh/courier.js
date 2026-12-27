/**
 * Courier — the bounded store-and-forward cache (plan §3.4.5).
 *
 * A node keeps frames it originated or relayed so that a peer who links up
 * later can pull them with INVENTORY/WANT: this is how a message crosses a
 * gap in the mesh on foot. Relays cannot tell who a sealed frame is for, so
 * there are no priority tiers; hard quotas (count, bytes, age) are the whole
 * policy.
 *
 * Fair-share admission (P1c C1, closes courier poisoning). Every entry
 * records its origin: OWN_ORIGIN for frames this node originated, else the
 * ingress link id the frame arrived on. Two pools share the totals:
 *   - own (default 128 frames / 512 KiB): relayed frames can never evict it,
 *     so a relay flood cannot push this node's own messages out;
 *   - relayed (384 frames / 1.5 MiB): no single ingress link may hold more
 *     than `maxShare` (default 50%) of it, and when it is full the oldest
 *     frame of the link that currently holds the most frames (bytes as the
 *     tiebreak) is evicted — so a flooding neighbour evicts its own frames
 *     long before an honest neighbour's.
 * INVENTORY offers own frames first, then relayed frames round-robin by
 * origin, so a courier full of one link's junk still offers everything else.
 *
 * Two invariants matter for safety:
 *   - The ttl stored is the ttl the frame is (or would be) forwarded with, and
 *     a re-`put` of a stored frame never refreshes it, so courier replay can
 *     never carry a frame further than its originator allowed.
 *   - Age is measured from the frame's own `issuedAt`, not from when this node
 *     stored it, so passing a frame hand to hand does not extend its life.
 */
import { bytesToHex } from "./bytes.js";
import { ISSUED_AT_MAX_AGE_SEC, dedupeKey, encodeFrame, isLinkLocal } from "./frame.js";
/** Bytes of dedupe-key prefix exchanged in INVENTORY and WANT. */
export const INVENTORY_PREFIX_BYTES = 8;
/** Most prefixes one INVENTORY or WANT carries. */
export const INVENTORY_MAX = 256;
/** Origin of frames this node originated. Any other origin is an ingress link id. */
export const OWN_ORIGIN = "own";
export const DEFAULT_COURIER_LIMITS = Object.freeze({
    ownFrames: 128,
    ownBytes: 512 * 1024,
    relayedFrames: 384,
    relayedBytes: 1.5 * 1024 * 1024,
    maxShare: 0.5,
    maxAgeSec: ISSUED_AT_MAX_AGE_SEC,
});
function cloneFrame(f) {
    return { ...f, frameId: f.frameId.slice(), body: f.body.slice() };
}
export class Courier {
    limits;
    /** Monotonic counters, for tests and router stats. */
    counters = { stored: 0, evicted: 0, expired: 0, refused: 0, upgraded: 0 };
    now;
    /** All entries; insertion order is arrival order. */
    entries = new Map();
    byPrefix = new Map();
    origins = new Map();
    relayedCount = 0;
    relayedBytes = 0;
    totalBytes = 0;
    constructor(opts) {
        const { now, ...rest } = opts;
        this.limits = Object.freeze({ ...DEFAULT_COURIER_LIMITS, ...rest });
        const l = this.limits;
        if (!(l.maxShare > 0 && l.maxShare <= 1))
            throw new RangeError("Courier: maxShare must be in (0, 1]");
        if (!(l.ownFrames >= 1 && l.relayedFrames >= 1 && Math.floor(l.maxShare * l.relayedFrames) >= 1)) {
            throw new RangeError("Courier: pools must hold at least one frame (and one per link share)");
        }
        this.now = now;
    }
    /** Total frame capacity (own + relayed). */
    get maxFrames() {
        return this.limits.ownFrames + this.limits.relayedFrames;
    }
    /** Total byte capacity (own + relayed). */
    get maxBytes() {
        return this.limits.ownBytes + this.limits.relayedBytes;
    }
    /** Frames currently held (after purging expired ones). */
    get size() {
        this.sweep();
        return this.entries.size;
    }
    /** Encoded bytes currently held (after purging expired ones). */
    get bytes() {
        this.sweep();
        return this.totalBytes;
    }
    /** Frames and bytes per pool and per origin. */
    occupancy() {
        this.sweep();
        const own = this.origins.get(OWN_ORIGIN);
        const byOrigin = {};
        for (const [o, b] of this.origins)
            if (b.entries.size > 0)
                byOrigin[o] = { frames: b.entries.size, bytes: b.bytes };
        return {
            own: { frames: own?.entries.size ?? 0, bytes: own?.bytes ?? 0 },
            relayed: { frames: this.relayedCount, bytes: this.relayedBytes },
            byOrigin,
        };
    }
    /**
     * Store a frame as given (its ttl included), attributed to `origin`
     * (OWN_ORIGIN, or the ingress link id). Returns false when it was not
     * stored: link-local type, already held (the stored ttl is kept, never
     * refreshed), already expired, or larger than its pool (or share) allows.
     * Then evicts as described in the module comment.
     */
    put(frame, origin = OWN_ORIGIN) {
        this.sweep();
        if (isLinkLocal(frame.type) || !this.isLive(frame.issuedAt)) {
            this.counters.refused++;
            return false;
        }
        const keyBytes = dedupeKey(frame);
        const key = bytesToHex(keyBytes);
        const prefix = key.slice(0, INVENTORY_PREFIX_BYTES * 2);
        if (this.entries.has(key) || this.byPrefix.has(prefix)) {
            this.counters.refused++;
            return false;
        }
        const size = encodeFrame(frame).length;
        const own = origin === OWN_ORIGIN;
        const l = this.limits;
        if (size > (own ? l.ownBytes : l.maxShare * l.relayedBytes)) {
            this.counters.refused++;
            return false;
        }
        const entry = { key, prefix, prefixBytes: keyBytes.slice(0, INVENTORY_PREFIX_BYTES), frame: cloneFrame(frame), size, origin };
        this.add(entry);
        this.counters.stored++;
        if (own) {
            const b = this.bucket(OWN_ORIGIN);
            while (b.entries.size > l.ownFrames || b.bytes > l.ownBytes)
                this.evictOldestOf(b);
        }
        else {
            const b = this.bucket(origin);
            const shareFrames = Math.floor(l.maxShare * l.relayedFrames);
            const shareBytes = l.maxShare * l.relayedBytes;
            while (b.entries.size > shareFrames || b.bytes > shareBytes)
                this.evictOldestOf(b);
            while (this.relayedCount > l.relayedFrames || this.relayedBytes > l.relayedBytes) {
                this.evictOldestOf(this.largestRelayed());
            }
        }
        return this.entries.has(key);
    }
    /**
     * A copy of a frame arrived by a shorter path (higher ttl) after an earlier,
     * lower-ttl copy was stored. Raise the stored ttl to `frame.ttl` when that is
     * higher, never lower it; store the frame (attributed to `origin`) if it is
     * not held yet. The router passes the ttl it forwards the better copy with
     * (received − 1), so the stored ttl never exceeds what a copy actually
     * carried and courier replay still cannot reach further than a live flood.
     */
    upgradeTtl(frame, origin = OWN_ORIGIN) {
        const e = this.entries.get(bytesToHex(dedupeKey(frame)));
        if (!e)
            return this.put(frame, origin);
        if (!this.checkLive(e) || frame.ttl <= e.frame.ttl)
            return false;
        e.frame.ttl = frame.ttl;
        this.counters.upgraded++;
        return true;
    }
    /** True when a live frame with this dedupe key (hex) is held. */
    has(keyHex) {
        const e = this.entries.get(keyHex);
        return e !== undefined && this.checkLive(e);
    }
    /** True when a live frame whose dedupe key starts with this 8-byte prefix (hex) is held. */
    hasPrefix(prefixHex) {
        const e = this.byPrefix.get(prefixHex);
        return e !== undefined && this.checkLive(e);
    }
    /**
     * 8-byte dedupe-key prefixes of live frames, at most `limit` (and never
     * more than one INVENTORY can carry), leaving out prefixes for which `skip`
     * returns true. Own frames first (newest first), then relayed frames
     * round-robin across origins, newest first within each.
     */
    inventory(limit = INVENTORY_MAX, skip) {
        this.sweep();
        const n = Math.max(0, Math.min(limit, INVENTORY_MAX));
        const out = [];
        const take = (e) => {
            if (out.length < n && !skip?.(e.prefix))
                out.push(e.prefixBytes.slice());
        };
        const newestFirst = (b) => (b ? Array.from(b.entries.values()).reverse() : []);
        for (const e of newestFirst(this.origins.get(OWN_ORIGIN)))
            take(e);
        const lanes = Array.from(this.origins.entries())
            .filter(([o]) => o !== OWN_ORIGIN)
            .map(([, b]) => newestFirst(b));
        for (let i = 0; out.length < n && lanes.some((lane) => i < lane.length); i++) {
            for (const lane of lanes)
                if (i < lane.length)
                    take(lane[i]);
        }
        return out;
    }
    /** The live frame whose dedupe key starts with `prefix8`, as stored (ttl included), or null. */
    getByPrefix(prefix8) {
        if (prefix8.length !== INVENTORY_PREFIX_BYTES)
            return null;
        const e = this.byPrefix.get(bytesToHex(prefix8));
        if (!e || !this.checkLive(e))
            return null;
        return cloneFrame(e.frame);
    }
    /** Drop frames older than `maxAgeSec`. Returns how many. */
    sweep() {
        let n = 0;
        for (const e of Array.from(this.entries.values())) {
            if (!this.isLive(e.frame.issuedAt)) {
                this.remove(e);
                this.counters.expired++;
                n++;
            }
        }
        return n;
    }
    bucket(origin) {
        let b = this.origins.get(origin);
        if (!b) {
            b = { entries: new Map(), bytes: 0 };
            this.origins.set(origin, b);
        }
        return b;
    }
    /**
     * The relayed origin holding the most frames (bytes as the tiebreak).
     *
     * Residual (Q9): fairness is keyed on per-connection link ids. A peer that
     * reconnects gets a fresh id, so its frames from earlier connections count
     * as other origins and dilute an honest link's share until they age out or
     * are evicted. Inherent without an authenticated peer identity on the link.
     */
    largestRelayed() {
        let best;
        for (const [o, b] of this.origins) {
            if (o === OWN_ORIGIN || b.entries.size === 0)
                continue;
            if (!best || b.entries.size > best.entries.size || (b.entries.size === best.entries.size && b.bytes > best.bytes))
                best = b;
        }
        return best;
    }
    evictOldestOf(b) {
        this.remove(b.entries.values().next().value);
        this.counters.evicted++;
    }
    isLive(issuedAt) {
        const nowSec = Math.floor(this.now() / 1000);
        return nowSec - issuedAt <= this.limits.maxAgeSec;
    }
    checkLive(e) {
        if (this.isLive(e.frame.issuedAt))
            return true;
        this.remove(e);
        this.counters.expired++;
        return false;
    }
    add(e) {
        this.entries.set(e.key, e);
        this.byPrefix.set(e.prefix, e);
        const b = this.bucket(e.origin);
        b.entries.set(e.key, e);
        b.bytes += e.size;
        this.totalBytes += e.size;
        if (e.origin !== OWN_ORIGIN) {
            this.relayedCount++;
            this.relayedBytes += e.size;
        }
    }
    remove(e) {
        if (this.entries.get(e.key) !== e)
            return;
        this.entries.delete(e.key);
        this.byPrefix.delete(e.prefix);
        const b = this.origins.get(e.origin);
        if (b) {
            b.entries.delete(e.key);
            b.bytes -= e.size;
            if (b.entries.size === 0)
                this.origins.delete(e.origin);
        }
        this.totalBytes -= e.size;
        if (e.origin !== OWN_ORIGIN) {
            this.relayedCount--;
            this.relayedBytes -= e.size;
        }
    }
}
