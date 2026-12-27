/**
 * MeshTransport — the mesh as a Pillar delivery path (P1b).
 *
 * A class rather than a factory: it owns state (a MeshRouter, the emitted
 * envelope-id LRU, counters) and apps hold one per identity, like
 * CarrierClient. `deliver` / `subscribe` mirror the carrier client so an app
 * can fan an envelope out to carriers and mesh alike and dedupe inbound by
 * envelope id, whichever path it came by.
 *
 * Outbound: the envelope must authenticate (verify(), then the delegated
 * fallback, exactly as carrier.ts `_authenticateInbound`) and the recipient
 * key must derive `envelope.recipient`; it is then sealed (seal.ts) under
 * fresh frame params and originated as a DIRECT frame.
 *
 * Inbound: the router trial-opens every DIRECT frame with the injected
 * `openSealed` capability (openDirectWith returns only envelope-shaped
 * payloads). The transport never holds private key material (RedTeam P3
 * condition 5): the caller closes pillar-client's openPayload over its own
 * key inside its session, and the identity is exactly { uuaid, publicKeyHex }
 * (anything more is refused). An opener for the wrong key fails closed:
 * nothing opens, or what opens is not addressed to this uuaid. An opened
 * envelope is emitted only if it authenticates, is addressed to this
 * identity, and has not been emitted before (bounded LRU on envelope id).
 * Every rejection is counted.
 *
 * Relay-always is forced on: a recipient that stopped relaying its own
 * DIRECT frames would tell its neighbours it was the recipient.
 *
 * Subscribers must be idempotent: once every bound is exhausted (the
 * envelope-id LRU and the frame issuedAt window), a replayed envelope can be
 * emitted again; the mailbox dedupes on envelope.id, as for the carrier path.
 */
import { verifyDelegatedEnvelope } from "@uuaid/pillar-client/delegation";
import { verify } from "@uuaid/pillar-client/envelope";
import { verifyUuaidBinding } from "@uuaid/pillar-client/identity";
import { bytesToHex } from "./bytes.js";
import { FrameType, ISSUED_AT_MAX_AGE_SEC, ISSUED_AT_MAX_FUTURE_SEC, dedupeKey, newFrameParams } from "./frame.js";
import { MeshRouter } from "./router.js";
import { MeshTooLargeError, openDirectWith, sealDirect } from "./seal.js";
import { SeenSet } from "./seen.js";
/** Capacity of the emitted-envelope-id LRU. */
export const EMITTED_IDS_CAPACITY = 4096;
/**
 * Same rule as carrier.ts `_authenticateInbound`: plain verify() first; on an
 * attribution mismatch with a `delegation` field, the delegated-envelope
 * check; every other failure is a drop. `now` decides delegation validity;
 * the transport passes its injected clock.
 */
export function authenticateEnvelope(env, now = new Date()) {
    const v = verify(env);
    if (v.ok)
        return { ok: true };
    const attributionMismatch = v.reason === "keyId-sender-mismatch" || v.reason === "publicKey-sender-mismatch";
    if (attributionMismatch && env.delegation) {
        const dv = verifyDelegatedEnvelope(env, now);
        return dv.ok ? { ok: true } : { ok: false, error: `invalid delegated envelope: ${dv.reason}` };
    }
    return { ok: false, error: `invalid envelope: ${v.reason}` };
}
export class MeshTransport {
    router;
    env;
    identity;
    openSealed;
    subscribers = new Set();
    /** Envelope ids already emitted: the same envelope in two frames is emitted once. */
    emittedIds;
    inFlight = 0;
    s = {
        sent: 0,
        emitted: 0,
        trialOpens: 0,
        openFailures: 0,
        rejected: { unauthenticated: 0, wrong_recipient: 0, duplicate: 0 },
        errors: { subscriber: 0 },
    };
    constructor(opts) {
        const { env, identity, openSealed } = opts;
        const extra = Object.keys(identity).filter((k) => k !== "uuaid" && k !== "publicKeyHex");
        if (extra.length > 0) {
            throw new Error(`MeshTransport: identity must be exactly { uuaid, publicKeyHex } (got also ${extra.join(", ")}); private keys stay with the caller`);
        }
        if (!verifyUuaidBinding(identity.uuaid, identity.publicKeyHex)) {
            throw new Error("MeshTransport: identity.publicKeyHex does not derive identity.uuaid");
        }
        if (typeof openSealed !== "function")
            throw new TypeError("MeshTransport: openSealed must be a function");
        this.env = env;
        // A copy, never the caller's object: nothing added to it later can reach the mesh.
        this.identity = Object.freeze({ uuaid: identity.uuaid, publicKeyHex: identity.publicKeyHex });
        this.openSealed = openSealed;
        this.emittedIds = new SeenSet({
            capacity: EMITTED_IDS_CAPACITY,
            ttlMs: (ISSUED_AT_MAX_AGE_SEC + ISSUED_AT_MAX_FUTURE_SEC) * 1000,
            now: () => env.now(),
        });
        this.router = new MeshRouter({
            ...opts.router,
            env,
            opener: (frame) => this.trialOpen(frame),
            relayAlways: true, // wins over anything smuggled in via a cast
        });
        this.router.onDeliver((payload, frame) => this.onOpened(payload, frame));
    }
    /** Trial-opens still running (for tests and shutdown). */
    get pendingOpens() {
        return this.inFlight;
    }
    /**
     * Seal `envelope` to `recipientPublicKeyHex` and flood it as a DIRECT frame.
     * Throws when the key does not derive `envelope.recipient` (we never seal to
     * a key that is not the recipient's) or when the envelope does not
     * authenticate (the mesh must not flood what every receiver would drop).
     * A sealed envelope over MAX_BODY resolves ok:false "too-large" and nothing
     * is originated.
     */
    async deliver(envelope, recipientPublicKeyHex, opts = {}) {
        if (!verifyUuaidBinding(envelope.recipient, recipientPublicKeyHex)) {
            throw new Error("MeshTransport.deliver: recipientPublicKeyHex does not derive envelope.recipient");
        }
        const auth = authenticateEnvelope(envelope, new Date(this.env.now()));
        if (!auth.ok)
            throw new Error(`MeshTransport.deliver: refusing to flood an ${auth.error}`);
        const params = newFrameParams(this.env);
        let body;
        try {
            body = await sealDirect(envelope, recipientPublicKeyHex, params);
        }
        catch (e) {
            if (e instanceof MeshTooLargeError)
                return { carrier: "mesh", ok: false, error: "too-large" };
            throw e;
        }
        const key = this.router.originate(FrameType.Direct, body, { ...params, ttl: opts.ttl });
        this.s.sent++;
        const links = this.router.linkInfo().filter((l) => l.established).length;
        return { carrier: "mesh", ok: true, links, key };
    }
    /** Subscribe to authenticated envelopes addressed to this identity. Returns an unsubscribe function. */
    subscribe(onEnvelope) {
        this.subscribers.add(onEnvelope);
        return () => {
            this.subscribers.delete(onEnvelope);
        };
    }
    stats() {
        return { ...this.s, rejected: { ...this.s.rejected }, errors: { ...this.s.errors } };
    }
    /** Stop the router (cancels scheduled work, detaches links) and drop subscribers. */
    close() {
        this.router.close();
        this.subscribers.clear();
    }
    async trialOpen(frame) {
        if (frame.type !== FrameType.Direct)
            return null;
        this.inFlight++;
        this.s.trialOpens++;
        try {
            const payload = await openDirectWith(this.openSealed, frame.body, frame);
            if (payload === null)
                this.s.openFailures++;
            return payload;
        }
        finally {
            this.inFlight--;
        }
    }
    onOpened(opened, frame) {
        const payload = opened; // openDirectWith only returns envelope-shaped payloads
        if (!authenticateEnvelope(payload, new Date(this.env.now())).ok) {
            this.s.rejected.unauthenticated++;
            return;
        }
        if (payload.recipient !== this.identity.uuaid) {
            this.s.rejected.wrong_recipient++;
            return;
        }
        if (this.emittedIds.has(payload.id)) {
            this.s.rejected.duplicate++;
            return;
        }
        this.emittedIds.add(payload.id);
        this.s.emitted++;
        const ctx = { via: "mesh", key: bytesToHex(dedupeKey(frame)) };
        for (const cb of Array.from(this.subscribers)) {
            try {
                cb(payload, ctx);
            }
            catch {
                this.s.errors.subscriber++;
            }
        }
    }
}
