/**
 * SeenSet — bounded LRU of dedupe keys (plan §3.4.1).
 *
 * The flood relay's only memory of what it has already handled. It must be
 * bounded in both count and age: an unauthenticated neighbour can mint fresh
 * dedupe keys at will, so an unbounded set is a memory exhaustion bug, and a
 * set without expiry pins stale keys forever.
 *
 * Each key carries a numeric `mark`. The router stores the highest ttl it has
 * heard for the frame there, so a later copy that arrived by a shorter path
 * (higher ttl) can be recognised and re-relayed instead of being dropped as a
 * plain duplicate.
 *
 * Map insertion order is the recency order. `add`, a positive `has` and a
 * positive `mark` move the key to the newest end and renew its timestamp, so
 * the Map is also sorted by timestamp and expiry can stop at the first live
 * entry. Renewing on a hit means a frame that is still echoing around the
 * mesh stays suppressed until 15 minutes after the last echo.
 */
export const DEFAULT_SEEN_CAPACITY = 4096;
export const DEFAULT_SEEN_TTL_MS = 900_000;
export class SeenSet {
    capacity;
    ttlMs;
    now;
    entries = new Map();
    constructor(opts) {
        this.capacity = opts.capacity ?? DEFAULT_SEEN_CAPACITY;
        this.ttlMs = opts.ttlMs ?? DEFAULT_SEEN_TTL_MS;
        this.now = opts.now;
        if (!Number.isInteger(this.capacity) || this.capacity < 1)
            throw new RangeError("SeenSet: capacity must be >= 1");
        if (!(this.ttlMs > 0))
            throw new RangeError("SeenSet: ttlMs must be > 0");
    }
    /** Live entries (expired ones are purged first). */
    get size() {
        this.sweep();
        return this.entries.size;
    }
    /** True when `key` was seen within `ttlMs`. A hit renews the entry. */
    has(key) {
        return this.mark(key) !== undefined;
    }
    /** The mark stored with a live `key`, or undefined when it is not live. A hit renews the entry. */
    mark(key) {
        const e = this.entries.get(key);
        if (e === undefined)
            return undefined;
        const now = this.now();
        this.entries.delete(key);
        if (now - e.at >= this.ttlMs)
            return undefined;
        e.at = now;
        this.entries.set(key, e);
        return e.mark;
    }
    /** Record `key` as seen now (with `mark`, default 0), evicting the least recently used key if full. */
    add(key, mark = 0) {
        this.entries.delete(key);
        this.entries.set(key, { at: this.now(), mark });
        this.sweep();
        while (this.entries.size > this.capacity) {
            this.entries.delete(this.entries.keys().next().value);
        }
    }
    /** Live keys, oldest first. Does not renew anything. */
    *keys() {
        this.sweep();
        yield* Array.from(this.entries.keys());
    }
    /** Drop expired entries. Returns how many. */
    sweep() {
        const now = this.now();
        let n = 0;
        for (const [key, e] of this.entries) {
            if (now - e.at < this.ttlMs)
                break;
            this.entries.delete(key);
            n++;
        }
        return n;
    }
}
