export class TokenBucket {
    ratePerSec;
    burst;
    now;
    tokens;
    last;
    constructor(opts) {
        if (!(opts.ratePerSec > 0))
            throw new RangeError("TokenBucket: ratePerSec must be > 0");
        if (!(opts.burst >= 1))
            throw new RangeError("TokenBucket: burst must be >= 1");
        this.ratePerSec = opts.ratePerSec;
        this.burst = opts.burst;
        this.now = opts.now;
        this.tokens = opts.burst;
        this.last = opts.now();
    }
    /** Take one token if available. */
    take() {
        return this.tryTake(1);
    }
    /**
     * Take `cost` tokens, but only while at least `minTokens` are available. A
     * `minTokens` above the cost leaves a reserve for higher-priority callers;
     * one below it lets a send costing more than the burst go once the bucket
     * is full, leaving the bucket in debt that later sends must wait out (the
     * egress rule for large frames on small-MTU links).
     */
    tryTake(minTokens = 1, cost = 1) {
        this.refill();
        if (this.tokens < minTokens)
            return false;
        this.tokens -= cost;
        return true;
    }
    /** Milliseconds until `n` tokens are available (0 if they already are). */
    msUntil(n) {
        this.refill();
        if (this.tokens >= n)
            return 0;
        return Math.ceil(((n - this.tokens) * 1000) / this.ratePerSec);
    }
    refill() {
        const now = this.now();
        const elapsed = Math.max(0, now - this.last);
        this.last = now;
        this.tokens = Math.min(this.burst, this.tokens + (elapsed * this.ratePerSec) / 1000);
    }
}
