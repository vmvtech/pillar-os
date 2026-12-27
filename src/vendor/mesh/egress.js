/**
 * EgressBudget — one router-wide transmit budget (RedTeam Q3 / R1).
 *
 * Per-link ingress buckets bound what each neighbour can make this node
 * accept, but not what it makes this node send: N links each at their
 * ingress limit would multiply into N × (N-1) relay transmissions. Every
 * outbound frame transmission therefore spends tokens from a single bucket.
 *
 * Packet-costed (P1c C5, closes V12): a frame costs as many tokens as the
 * packets it takes on that link (1 when it fits whole). The default budget
 * (50/s, burst 100) is in these units, so large-MTU links behave as before
 * while a 1024-byte frame on a BLE-sized MTU of 185 costs 6. A frame costing
 * more than the burst is not starved: it goes once the bucket is full and
 * leaves the bucket in debt, which later sends wait out.
 *
 * Priorities, highest first:
 *   control     HELLO and keepalives — queued, never dropped unless the
 *               backlog is full; without them links cannot form or stay up.
 *   originated  this node's own frames.
 *   sync        INVENTORY / WANT — queued below this node's own frames, so a
 *               neighbour that provokes WANTs cannot delay or crowd them out.
 *   best effort relays and courier replays — sent only when no queued work is
 *               waiting and `relayReserve` tokens would remain, so a relay
 *               storm can never starve the priorities above.
 */
import { TokenBucket } from "./ratelimit.js";
export const DEFAULT_EGRESS_LIMITS = Object.freeze({
    ratePerSec: 50,
    burst: 100,
    relayReserve: 10,
    maxBacklog: 256,
});
export class EgressBudget {
    limits;
    bucket;
    schedule;
    /** One FIFO per priority, highest first. */
    queues = { control: [], originated: [], sync: [] };
    armed = false;
    constructor(limits, now, schedule) {
        this.limits = Object.freeze({ ...DEFAULT_EGRESS_LIMITS, ...limits });
        const { burst, relayReserve, maxBacklog } = this.limits;
        if (!(relayReserve >= 0 && relayReserve < burst)) {
            throw new RangeError("EgressBudget: relayReserve must be in [0, burst)");
        }
        if (!(maxBacklog >= 1))
            throw new RangeError("EgressBudget: maxBacklog must be >= 1");
        this.bucket = new TokenBucket({ ratePerSec: this.limits.ratePerSec, burst, now });
        this.schedule = schedule;
    }
    /** Queued sends waiting for tokens. */
    get backlog() {
        return this.queues.control.length + this.queues.originated.length + this.queues.sync.length;
    }
    /**
     * Run `send` (costing `cost` packets) now if the tokens are there and
     * nothing of equal or higher priority is waiting; otherwise queue it (FIFO
     * within its priority). Returns false only when the backlog is full.
     */
    submit(priority, send, cost = 1) {
        const q = this.queues;
        const ahead = priority === "control"
            ? q.control.length
            : priority === "originated"
                ? q.control.length + q.originated.length
                : this.backlog;
        if (ahead === 0 && this.bucket.tryTake(this.need(cost), cost)) {
            send();
            return true;
        }
        if (this.backlog >= this.limits.maxBacklog)
            return false;
        q[priority].push({ send, cost });
        this.arm();
        return true;
    }
    /**
     * Spend `cost` tokens on a relay or replay. Refused while any queued send
     * waits (even if tokens have piled up because the drain timer ran late)
     * and when it would dip into the reserve.
     */
    tryBestEffort(cost = 1) {
        if (this.backlog > 0)
            return false;
        return this.bucket.tryTake(this.needBestEffort(cost), cost);
    }
    /** Milliseconds until a best-effort send of `cost` could go (0 if now). */
    msUntilBestEffort(cost = 1) {
        return this.bucket.msUntil(this.needBestEffort(cost));
    }
    /** Forget queued sends (router close). */
    clear() {
        this.queues.control.length = 0;
        this.queues.originated.length = 0;
        this.queues.sync.length = 0;
    }
    /** Tokens that must be available for a queued-priority send: the cost, capped at a full bucket. */
    need(cost) {
        return Math.min(cost, this.limits.burst);
    }
    /** Same, plus the reserve, capped so that a full bucket always suffices. */
    needBestEffort(cost) {
        const { burst, relayReserve } = this.limits;
        return Math.min(cost, burst - relayReserve) + relayReserve;
    }
    head() {
        const q = this.queues;
        return q.control[0] ?? q.originated[0] ?? q.sync[0];
    }
    arm() {
        if (this.armed)
            return;
        const head = this.head();
        if (!head)
            return;
        this.armed = true;
        this.schedule(() => this.drain(), Math.max(1, this.bucket.msUntil(this.need(head.cost))));
    }
    drain() {
        this.armed = false;
        const q = this.queues;
        for (let head = this.head(); head && this.bucket.tryTake(this.need(head.cost), head.cost); head = this.head()) {
            (q.control.shift() ?? q.originated.shift() ?? q.sync.shift())?.send();
        }
        if (this.backlog > 0)
            this.arm();
    }
}
