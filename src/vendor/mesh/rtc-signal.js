/**
 * `_rtc` signalling messages for a LAN data-channel link between a paired
 * persona and its delegate (plan §11; RedTeam §11.1, session 7a6410ea,
 * conditions 2, 3 (library side) and 4).
 *
 * The payload travels inside an ordinary, signed and encrypted Pillar
 * envelope between the paired counterparts. The envelope layer authenticates
 * the sender; this module decides whether a decrypted `_rtc` payload may be
 * acted on:
 *
 *   { _rtc: { v: 1, kind: "offer" | "answer" | "close",
 *             sid: <32 hex>,        link session id, random per handshake
 *             nonce: <32 hex>,      fresh per message
 *             inReplyTo?: <32 hex>, answer (required) and close (optional):
 *                                   the nonce they answer
 *             expiresAt: <uint unix seconds>,
 *             signal?: <string> } } encodeSignal(CompactSignal); required on
 *                                   offer and answer, absent on close
 *
 * Exact keys only. `RtcSignalGuard.accept` refuses, each with its own reason
 * and counter:
 *   - a sender that is not the authorized counterpart, evaluated on EVERY
 *     message so a revoked pairing stops working at once, even mid-handshake
 *     (condition 3; listeners of `onUnauthorized` hear about it);
 *   - a bad shape or an extra key; a version other than 1;
 *   - an expired message, or one that claims to live longer than `maxSkewSec`
 *     (condition 2);
 *   - a nonce already seen (kept until its own expiresAt; when 1024 unexpired
 *     nonces are held, new messages are refused rather than forgetting one);
 *   - an answer that does not match an outstanding offer this guard recorded
 *     (`noteSentOffer`): same sid, same counterpart, inReplyTo = the offer's
 *     nonce, the offer not past its own expiresAt, and each offer is answered
 *     at most once;
 *   - a signal that fails STRICT `decodeSignal` or whose role contradicts the
 *     kind (condition 4). There is no lenient mode here at all.
 */
import { bytesToHex } from "./bytes.js";
import { decodeSignal, encodeSignal } from "./signal.js";
export const RTC_SIGNAL_VERSION = 1;
/** Lifetime the builders give a message. */
export const RTC_SIGNAL_TTL_SEC = 60;
/** Default upper bound on `expiresAt - now` the guard accepts. */
export const RTC_SIGNAL_MAX_SKEW_SEC = 120;
/** Most unexpired nonces the guard remembers. */
export const RTC_NONCE_CAPACITY = 1024;
/** Most offers awaiting an answer; a new one beyond this forgets the oldest. */
export const RTC_OUTSTANDING_OFFERS = 64;
/** Bytes of a sid or nonce (32 lower-case hex characters). */
export const RTC_ID_BYTES = 16;
const ID_HEX = /^[0-9a-f]{32}$/;
const KEYS_OFFER = new Set(["v", "kind", "sid", "nonce", "expiresAt", "signal"]);
const KEYS_ANSWER = new Set(["v", "kind", "sid", "nonce", "inReplyTo", "expiresAt", "signal"]);
const KEYS_CLOSE = new Set(["v", "kind", "sid", "nonce", "inReplyTo", "expiresAt"]);
export const RTC_SIGNAL_REJECTIONS = Object.freeze([
    "unauthorized",
    "shape",
    "version",
    "expired",
    "expiry_too_far",
    "replay",
    "nonce_table_full",
    "no_offer",
    "wrong_counterpart",
    "reply_mismatch",
    "signal",
]);
/** A fresh sid or nonce: 16 random bytes as 32 lower-case hex characters. */
export function newRtcId(env) {
    return bytesToHex(env.random(RTC_ID_BYTES));
}
const nowSec = (env) => Math.floor(env.now() / 1000);
function assertId(name, v) {
    if (typeof v !== "string" || !ID_HEX.test(v))
        throw new RangeError(`_rtc: ${name} must be 32 lower-case hex characters`);
}
/** An offer carrying `signal` (role offer), valid for 60 s. */
export function buildRtcOffer(env, signal, sid = newRtcId(env)) {
    if (signal.role !== "offer")
        throw new RangeError("buildRtcOffer: the signal's role must be offer");
    assertId("sid", sid);
    return {
        _rtc: { v: RTC_SIGNAL_VERSION, kind: "offer", sid, nonce: newRtcId(env), expiresAt: nowSec(env) + RTC_SIGNAL_TTL_SEC, signal: encodeSignal(signal) },
    };
}
/** The answer to `offer` (its sid and nonce), carrying `signal` (role answer), valid for 60 s. */
export function buildRtcAnswer(env, signal, offer) {
    if (signal.role !== "answer")
        throw new RangeError("buildRtcAnswer: the signal's role must be answer");
    assertId("sid", offer.sid);
    assertId("inReplyTo", offer.nonce);
    return {
        _rtc: {
            v: RTC_SIGNAL_VERSION,
            kind: "answer",
            sid: offer.sid,
            nonce: newRtcId(env),
            inReplyTo: offer.nonce,
            expiresAt: nowSec(env) + RTC_SIGNAL_TTL_SEC,
            signal: encodeSignal(signal),
        },
    };
}
/** Close link session `sid`, optionally answering the nonce `inReplyTo`; valid for 60 s. */
export function buildRtcClose(env, sid, inReplyTo) {
    assertId("sid", sid);
    const fields = { v: RTC_SIGNAL_VERSION, kind: "close", sid, nonce: newRtcId(env), expiresAt: nowSec(env) + RTC_SIGNAL_TTL_SEC };
    if (inReplyTo !== undefined) {
        assertId("inReplyTo", inReplyTo);
        fields.inReplyTo = inReplyTo;
    }
    return { _rtc: fields };
}
function isPlainRecord(x) {
    return typeof x === "object" && x !== null && !Array.isArray(x);
}
/** Shape-checked fields, or null. `v` is checked by the caller first. */
function parseFields(r) {
    const kind = r.kind;
    const allowed = kind === "offer" ? KEYS_OFFER : kind === "answer" ? KEYS_ANSWER : kind === "close" ? KEYS_CLOSE : null;
    if (allowed === null)
        return null;
    for (const k of Object.keys(r))
        if (!allowed.has(k))
            return null;
    const { sid, nonce, inReplyTo, expiresAt, signal } = r;
    if (typeof sid !== "string" || !ID_HEX.test(sid))
        return null;
    if (typeof nonce !== "string" || !ID_HEX.test(nonce))
        return null;
    if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) || expiresAt < 0)
        return null;
    if (kind === "answer" && inReplyTo === undefined)
        return null;
    if (inReplyTo !== undefined && (typeof inReplyTo !== "string" || !ID_HEX.test(inReplyTo)))
        return null;
    if (kind === "close") {
        if (signal !== undefined)
            return null;
    }
    else if (typeof signal !== "string") {
        return null;
    }
    const out = { v: RTC_SIGNAL_VERSION, kind: kind, sid, nonce, expiresAt };
    if (inReplyTo !== undefined)
        out.inReplyTo = inReplyTo;
    if (signal !== undefined)
        out.signal = signal;
    return out;
}
export class RtcSignalGuard {
    env;
    authorize;
    maxSkewSec;
    /** nonce → its expiresAt (unix seconds). */
    nonces = new Map();
    /** sid → the offer we sent and are waiting on. */
    offers = new Map();
    unauthorizedCbs = new Set();
    s;
    constructor(opts) {
        if (typeof opts.isAuthorizedCounterpart !== "function")
            throw new TypeError("RtcSignalGuard: isAuthorizedCounterpart must be a function");
        const maxSkewSec = opts.maxSkewSec ?? RTC_SIGNAL_MAX_SKEW_SEC;
        if (!Number.isInteger(maxSkewSec) || maxSkewSec < 1)
            throw new RangeError("RtcSignalGuard: maxSkewSec must be a positive integer");
        this.env = opts.env;
        this.authorize = opts.isAuthorizedCounterpart;
        this.maxSkewSec = maxSkewSec;
        const rejected = {};
        for (const r of RTC_SIGNAL_REJECTIONS)
            rejected[r] = 0;
        this.s = { accepted: { offer: 0, answer: 0, close: 0 }, rejected, errors: { authorizer: 0, listener: 0 }, nonces: 0, outstandingOffers: 0 };
    }
    /** Ask the app whether `uuaid` is the paired counterpart now. Never throws; a throw is a no. */
    isAuthorized(uuaid) {
        if (typeof uuaid !== "string" || uuaid.length === 0)
            return false;
        try {
            return this.authorize(uuaid) === true;
        }
        catch {
            this.s.errors.authorizer++;
            return false;
        }
    }
    /** Called with the sender of every message refused as unauthorized (a revoked pairing). */
    onUnauthorized(cb) {
        this.unauthorizedCbs.add(cb);
        return () => {
            this.unauthorizedCbs.delete(cb);
        };
    }
    /**
     * Record an offer we are about to send, so exactly one matching answer from
     * `to` is accepted. It stays outstanding until the offer's own `expiresAt`
     * (default now + 60 s, what the builders set; never beyond now + maxSkewSec).
     */
    noteSentOffer(sid, nonce, to, expiresAt) {
        assertId("sid", sid);
        assertId("nonce", nonce);
        if (typeof to !== "string" || to.length === 0)
            throw new RangeError("noteSentOffer: counterpart required");
        const now = nowSec(this.env);
        const until = expiresAt ?? now + RTC_SIGNAL_TTL_SEC;
        if (!Number.isSafeInteger(until) || until < now)
            throw new RangeError("noteSentOffer: expiresAt must be unix seconds, not in the past");
        this.purgeOffers(now);
        this.offers.delete(sid);
        while (this.offers.size >= RTC_OUTSTANDING_OFFERS)
            this.offers.delete(this.offers.keys().next().value);
        this.offers.set(sid, { nonce, to, until: Math.min(until, now + this.maxSkewSec) });
    }
    accept(payload, ctx) {
        const from = ctx?.from;
        // Condition 3: asked on every message, before anything in it is looked at.
        if (!this.isAuthorized(from)) {
            for (const cb of Array.from(this.unauthorizedCbs)) {
                try {
                    cb(from);
                }
                catch {
                    this.s.errors.listener++;
                }
            }
            return this.reject("unauthorized");
        }
        if (!isPlainRecord(payload))
            return this.reject("shape");
        const top = Object.keys(payload);
        if (top.length !== 1 || top[0] !== "_rtc" || !isPlainRecord(payload._rtc))
            return this.reject("shape");
        const raw = payload._rtc;
        if (raw.v !== RTC_SIGNAL_VERSION)
            return this.reject(raw.v === undefined ? "shape" : "version");
        const f = parseFields(raw);
        if (f === null)
            return this.reject("shape");
        // Condition 2: fresh, and not claiming a longer life than the skew allows.
        const now = nowSec(this.env);
        if (f.expiresAt < now)
            return this.reject("expired");
        if (f.expiresAt > now + this.maxSkewSec)
            return this.reject("expiry_too_far");
        this.purgeNonces(now);
        if (this.nonces.has(f.nonce))
            return this.reject("replay");
        if (this.nonces.size >= RTC_NONCE_CAPACITY)
            return this.reject("nonce_table_full");
        if (f.kind === "answer") {
            this.purgeOffers(now);
            const offer = this.offers.get(f.sid);
            if (!offer)
                return this.reject("no_offer");
            if (offer.to !== from)
                return this.reject("wrong_counterpart");
            if (f.inReplyTo !== offer.nonce)
                return this.reject("reply_mismatch");
        }
        // Condition 4: strict decode only.
        let signal = null;
        if (f.kind !== "close") {
            try {
                signal = decodeSignal(f.signal);
            }
            catch {
                return this.reject("signal");
            }
            if (signal.role !== f.kind)
                return this.reject("signal");
        }
        this.nonces.set(f.nonce, f.expiresAt);
        if (f.kind === "answer")
            this.offers.delete(f.sid); // answered at most once
        this.s.accepted[f.kind]++;
        return {
            ok: true,
            msg: { kind: f.kind, sid: f.sid, nonce: f.nonce, inReplyTo: f.inReplyTo ?? null, expiresAt: f.expiresAt, from, signal },
        };
    }
    stats() {
        return {
            accepted: { ...this.s.accepted },
            rejected: { ...this.s.rejected },
            errors: { ...this.s.errors },
            nonces: this.nonces.size,
            outstandingOffers: this.offers.size,
        };
    }
    reject(reason) {
        this.s.rejected[reason]++;
        return { ok: false, reason };
    }
    purgeNonces(now) {
        for (const [n, exp] of this.nonces)
            if (exp < now)
                this.nonces.delete(n);
    }
    purgeOffers(now) {
        for (const [sid, o] of this.offers)
            if (o.until < now)
                this.offers.delete(sid);
    }
}
