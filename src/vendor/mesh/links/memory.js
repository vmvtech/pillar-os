/**
 * In-memory link pair — the only link type in P1a.
 *
 * Behaves like a lossy, ordered radio hop: packets arrive after `latencyMs`
 * via the injected scheduler (FIFO for equal latency), each may be lost with
 * probability `lossRate` drawn from the injected RNG, and closing either end
 * closes both. Because time and chance both come from `env`, a simulated mesh
 * built from these links replays exactly from a seed.
 *
 * Packets that arrive before an end has any `onPacket` subscriber are queued
 * and flushed on the first subscription, the way a real socket buffers, so
 * the two routers of a pair can attach in either order.
 */
import { bytesToHex } from "../bytes.js";
class MemoryEnd {
    id;
    mtu;
    env;
    latencyMs;
    lossRate;
    shared;
    kind = "memory";
    peer;
    packetCbs = [];
    closeCbs = [];
    pending = [];
    constructor(id, mtu, env, latencyMs, lossRate, shared) {
        this.id = id;
        this.mtu = mtu;
        this.env = env;
        this.latencyMs = latencyMs;
        this.lossRate = lossRate;
        this.shared = shared;
    }
    send(packet) {
        if (packet.length > this.mtu) {
            throw new RangeError(`memory link ${this.id}: packet of ${packet.length} bytes exceeds mtu ${this.mtu}`);
        }
        if (this.shared.closed)
            return;
        if (this.lossRate > 0) {
            const r = this.env.random(4);
            const u = ((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0;
            if (u / 0x1_0000_0000 < this.lossRate)
                return;
        }
        const copy = packet.slice();
        const peer = this.peer;
        this.env.schedule(() => peer.deliver(copy), this.latencyMs);
    }
    onPacket(cb) {
        this.packetCbs.push(cb);
        if (this.packetCbs.length === 1 && this.pending.length > 0) {
            // Flush on the next tick, not re-entrantly inside the subscriber's own setup.
            this.env.schedule(() => {
                const queued = this.pending.splice(0);
                for (const p of queued)
                    this.deliver(p);
            }, 0);
        }
    }
    onClose(cb) {
        this.closeCbs.push(cb);
    }
    close(reason) {
        void reason; // accepted for the MeshLink contract; nothing to tell an in-memory peer
        if (this.shared.closed)
            return;
        this.shared.closed = true;
        this.fireClose();
        this.peer.fireClose();
    }
    deliver(p) {
        if (this.shared.closed)
            return;
        if (this.packetCbs.length === 0) {
            this.pending.push(p);
            return;
        }
        for (const cb of this.packetCbs.slice())
            cb(p);
    }
    fireClose() {
        this.pending.length = 0;
        for (const cb of this.closeCbs.slice())
            cb();
    }
}
/** Two connected in-memory links. What one end sends, the other receives. */
export function createMemoryLinkPair(opts) {
    const latencyMs = opts.latencyMs ?? 5;
    const lossRate = opts.lossRate ?? 0;
    if (!(lossRate >= 0 && lossRate < 1))
        throw new RangeError("createMemoryLinkPair: lossRate must be in [0, 1)");
    if (!(latencyMs >= 0))
        throw new RangeError("createMemoryLinkPair: latencyMs must be >= 0");
    let ids = opts.ids;
    if (!ids) {
        const tag = bytesToHex(opts.env.random(4));
        ids = [`mem-${tag}/a`, `mem-${tag}/b`];
    }
    const shared = { closed: false };
    const a = new MemoryEnd(ids[0], opts.mtu, opts.env, latencyMs, lossRate, shared);
    const b = new MemoryEnd(ids[1], opts.mtu, opts.env, latencyMs, lossRate, shared);
    a.peer = b;
    b.peer = a;
    return [a, b];
}
