import { buildRtcAnswer, buildRtcClose, buildRtcOffer, newRtcId, } from "../rtc-signal.js";
import { sdpFromSignal, signalFromSdp } from "../signal.js";
import { createRtcLink, DEFAULT_RTC_MTU } from "./rtc.js";
export const RTC_CHANNEL_LABEL = "pillar-mesh/1";
/** ICE gathering must complete within this, or the handshake fails. */
export const RTC_GATHER_TIMEOUT_MS = 5_000;
/** A handshake whose channel is not open this long after it began is closed. */
export const RTC_CONNECT_TIMEOUT_MS = 15_000;
/** Handshakes still negotiating with one counterpart; a new one beyond this closes the oldest. */
export const RTC_PENDING_PER_COUNTERPART = 2;
export const RTC_CLOSE_REASONS = Object.freeze([
    "gather_timeout",
    "connect_timeout",
    "local_signal",
    "pc_error",
    "send_failed",
    "revoked",
    "closed_by_peer",
    "channel_closed",
    "replaced",
    "superseded",
    "outranked",
    "glare",
    "disconnected",
    "stopped",
]);
class SessionClosed extends Error {
    constructor() {
        super("rtc session closed");
        this.name = "SessionClosed";
    }
}
class StepFailure extends Error {
    reason;
    constructor(reason) {
        super(`rtc handshake failed: ${reason}`);
        this.name = "StepFailure";
        this.reason = reason;
    }
}
export class RtcConnector {
    env;
    router;
    guard;
    createPc;
    sendPayload;
    mtu;
    sessions = new Map();
    live = new Map();
    unsubscribeGuard;
    stopped = false;
    c = {
        offersSent: 0,
        answersSent: 0,
        linksOpened: 0,
        ignored: 0,
        closeErrors: 0,
        closed: Object.fromEntries(RTC_CLOSE_REASONS.map((r) => [r, 0])),
    };
    constructor(opts) {
        this.env = opts.env;
        this.router = opts.router;
        this.guard = opts.guard;
        this.createPc = opts.createPeerConnection;
        this.sendPayload = opts.send;
        this.mtu = opts.mtu ?? DEFAULT_RTC_MTU;
        // Condition 3: a message the guard refuses as unauthorized ends that counterpart's links.
        this.unsubscribeGuard = this.guard.onUnauthorized((uuaid) => this.closeCounterpart(uuaid, "revoked"));
    }
    /** Start a handshake as the offerer. Resolves once the offer is sent (or the attempt failed). */
    async connect(counterpart) {
        if (this.stopped)
            return { ok: false, reason: "stopped" };
        if (!this.guard.isAuthorized(counterpart))
            return { ok: false, reason: "unauthorized" };
        const s = this.begin(newRtcId(this.env), counterpart, "offerer");
        if (!s)
            return { ok: false, reason: "pc_error" };
        try {
            let channel;
            try {
                channel = s.pc.createDataChannel(RTC_CHANNEL_LABEL, { ordered: true });
            }
            catch {
                throw new StepFailure("pc_error");
            }
            this.watchChannel(s, channel);
            const offer = await this.pcStep(s, () => s.pc.createOffer());
            await this.pcStep(s, () => s.pc.setLocalDescription(offer));
            const signal = await this.gatherLocalSignal(s);
            this.ensureOpen(s); // N6: closed between gathering and here? then no offer is recorded or sent
            let payload;
            try {
                payload = buildRtcOffer(this.env, signal, s.sid);
            }
            catch {
                throw new StepFailure("local_signal");
            }
            this.guard.noteSentOffer(s.sid, payload._rtc.nonce, counterpart, payload._rtc.expiresAt);
            s.phase = "awaiting_answer";
            await this.sendStep(s, counterpart, payload);
            this.c.offersSent++;
            return { ok: true, sid: s.sid };
        }
        catch (e) {
            const reason = this.failSession(s, e);
            return { ok: false, reason };
        }
    }
    /** Act on an inbound `_rtc` payload from `from` (the envelope's authenticated sender). */
    async handle(payload, ctx) {
        if (this.stopped)
            return { ok: false, reason: "stopped" }; // N9: before the guard spends a nonce or an offer
        const r = this.guard.accept(payload, ctx);
        if (!r.ok)
            return { ok: false, reason: r.reason };
        const msg = r.msg;
        if (msg.kind === "offer")
            return this.onOffer(msg);
        if (msg.kind === "answer")
            return this.onAnswer(msg);
        return this.onClose(msg);
    }
    /** Close every link and handshake with `counterpart`, telling it so (best effort). */
    disconnect(counterpart) {
        for (const s of this.sessionsOf(counterpart)) {
            this.sendPayload(counterpart, buildRtcClose(this.env, s.sid)).catch(() => { });
            this.closeSession(s, "disconnected");
        }
    }
    /** Re-ask the guard about every counterpart and close the revoked ones (call after a roster change). */
    recheck() {
        for (const counterpart of new Set(Array.from(this.sessions.values(), (s) => s.counterpart))) {
            if (!this.guard.isAuthorized(counterpart))
                this.closeCounterpart(counterpart, "revoked");
        }
    }
    /** Close everything and stop accepting work. */
    stop() {
        if (this.stopped)
            return;
        this.stopped = true;
        this.unsubscribeGuard();
        for (const s of Array.from(this.sessions.values()))
            this.closeSession(s, "stopped");
    }
    /** Handshakes in progress (not yet open): counterpart, sid, role and phase. */
    handshakes() {
        return Array.from(this.sessions.values())
            .filter((s) => s.phase !== "open")
            .map((s) => ({ counterpart: s.counterpart, sid: s.sid, role: s.role, phase: s.phase }));
    }
    /** Open links: counterpart, sid and the router link id. */
    links() {
        return Array.from(this.live.values(), (s) => ({ counterpart: s.counterpart, sid: s.sid, linkId: s.link.id }));
    }
    stats() {
        return {
            sessions: this.sessions.size,
            links: this.live.size,
            offersSent: this.c.offersSent,
            answersSent: this.c.answersSent,
            linksOpened: this.c.linksOpened,
            closed: { ...this.c.closed },
            ignored: this.c.ignored,
            errors: { close: this.c.closeErrors },
        };
    }
    // ─── inbound ─────────────────────────────────────────────────────────────
    async onOffer(msg) {
        if (this.sessions.has(msg.sid)) {
            this.c.ignored++;
            return { ok: true, action: "ignored" };
        }
        // Glare (F1): only an offer of ours that was actually sent competes, and the larger sid wins on
        // both sides. Ours still negotiating yields: it is closed below and theirs is answered.
        // R2-2 (accepted): the paired counterpart can starve our connect() by sending offers faster
        // than ours gathers, so ours always yields. It could equally never answer us at all; either
        // way it gets nothing a paired counterpart does not already have, and its offers still pass
        // the guard (freshness, replay, authorization) and the per-counterpart pending cap.
        const mine = this.sessionsOf(msg.from).filter((o) => o.role === "offerer" && (o.phase === "negotiating" || o.phase === "awaiting_answer"));
        for (const own of mine) {
            if (own.phase !== "awaiting_answer")
                continue;
            if (own.sid > msg.sid)
                return { ok: false, reason: "glare" };
        }
        for (const own of mine)
            this.closeSession(own, "glare");
        const s = this.begin(msg.sid, msg.from, "answerer");
        if (!s)
            return { ok: false, reason: "pc_error" };
        try {
            const onChannel = (ev) => {
                const channel = typeof ev === "object" && ev !== null ? ev.channel : undefined;
                if (!isChannel(channel))
                    return;
                if (s.channel !== null || channel.label !== RTC_CHANNEL_LABEL) {
                    this.closeQuietly(() => channel.close()); // only one channel, and only ours
                    return;
                }
                this.watchChannel(s, channel);
            };
            s.pc.addEventListener("datachannel", onChannel);
            s.cleanups.push(() => s.pc.removeEventListener("datachannel", onChannel));
            const remote = sdpFromSignal(msg.signal);
            await this.pcStep(s, () => s.pc.setRemoteDescription({ type: "offer", sdp: remote }));
            const answer = await this.pcStep(s, () => s.pc.createAnswer());
            await this.pcStep(s, () => s.pc.setLocalDescription(answer));
            const signal = await this.gatherLocalSignal(s);
            this.ensureOpen(s); // N6: closed between gathering and here? then no answer is sent
            let payload;
            try {
                payload = buildRtcAnswer(this.env, signal, { sid: msg.sid, nonce: msg.nonce });
            }
            catch {
                throw new StepFailure("local_signal");
            }
            if (s.phase === "negotiating")
                s.phase = "connecting";
            await this.sendStep(s, msg.from, payload);
            this.c.answersSent++;
            return { ok: true, action: "answered" };
        }
        catch (e) {
            return { ok: false, reason: this.failSession(s, e) };
        }
    }
    async onAnswer(msg) {
        const s = this.sessions.get(msg.sid);
        if (!s || s.role !== "offerer" || s.counterpart !== msg.from || s.phase !== "awaiting_answer") {
            this.c.ignored++;
            return { ok: true, action: "ignored" };
        }
        s.phase = "connecting";
        try {
            const remote = sdpFromSignal(msg.signal);
            await this.pcStep(s, () => s.pc.setRemoteDescription({ type: "answer", sdp: remote }));
            return { ok: true, action: "connecting" };
        }
        catch (e) {
            return { ok: false, reason: this.failSession(s, e) };
        }
    }
    onClose(msg) {
        const s = this.sessions.get(msg.sid);
        if (!s || s.counterpart !== msg.from) {
            this.c.ignored++;
            return { ok: true, action: "ignored" };
        }
        this.closeSession(s, "closed_by_peer");
        return { ok: true, action: "closed" };
    }
    // ─── sessions ────────────────────────────────────────────────────────────
    begin(sid, counterpart, role) {
        let pc;
        try {
            pc = this.createPc();
        }
        catch {
            this.c.closed.pc_error++;
            return null;
        }
        const s = {
            sid,
            counterpart,
            role,
            pc,
            startedAt: this.env.now(),
            phase: "negotiating",
            closeReason: null,
            channel: null,
            link: null,
            cleanups: [],
            aborts: [],
        };
        this.sessions.set(sid, s);
        const pending = this.sessionsOf(counterpart).filter((x) => x.phase !== "open");
        for (let i = 0; pending.length - i > RTC_PENDING_PER_COUNTERPART; i++)
            this.closeSession(pending[i], "superseded");
        const cancel = this.env.schedule(() => this.closeSession(s, "connect_timeout"), RTC_CONNECT_TIMEOUT_MS);
        s.cleanups.push(cancel);
        const onState = () => {
            const st = s.pc.connectionState;
            if (st === "failed" || st === "closed")
                this.closeSession(s, "channel_closed");
        };
        pc.addEventListener("connectionstatechange", onState);
        s.cleanups.push(() => pc.removeEventListener("connectionstatechange", onState));
        return s;
    }
    watchChannel(s, channel) {
        s.channel = channel;
        const onOpen = () => this.channelOpened(s);
        const onGone = () => this.closeSession(s, "channel_closed");
        const unwatch = () => {
            channel.removeEventListener("open", onOpen);
            channel.removeEventListener("close", onGone);
            channel.removeEventListener("error", onGone);
        };
        channel.addEventListener("open", onOpen);
        channel.addEventListener("close", onGone);
        channel.addEventListener("error", onGone);
        s.cleanups.push(unwatch);
        if (channel.readyState === "open")
            this.channelOpened(s);
    }
    channelOpened(s) {
        if (s.phase === "closed" || s.link !== null || s.channel === null)
            return;
        // Condition 3: a pairing revoked during the handshake never gets a link.
        if (!this.guard.isAuthorized(s.counterpart)) {
            this.closeSession(s, "revoked");
            return;
        }
        // R2-1: one survivor per counterpart, chosen by sid (larger wins) so both ends agree whatever
        // order the channels opened in. Losing to an open larger-sid link: close quietly, send nothing.
        const older = this.live.get(s.counterpart);
        if (older && older !== s && older.sid > s.sid) {
            this.closeSession(s, "outranked");
            return;
        }
        // The pre-open watchers and the connect timeout are done; the link takes over the channel.
        const keep = s.cleanups;
        s.cleanups = [];
        for (const f of keep)
            this.closeQuietly(f);
        const onState = () => {
            const st = s.pc.connectionState;
            if (st === "failed" || st === "closed")
                this.closeSession(s, "channel_closed");
        };
        s.pc.addEventListener("connectionstatechange", onState);
        s.cleanups.push(() => s.pc.removeEventListener("connectionstatechange", onState));
        const link = createRtcLink(s.channel, { id: `rtc:${s.sid}`, mtu: this.mtu });
        s.link = link;
        s.phase = "open";
        link.onClose(() => this.closeSession(s, "channel_closed"));
        // This session outranks any open link: close the older one BEFORE attaching, so the router
        // never sees two links to one peer (its duplicate rule would keep the older).
        this.live.set(s.counterpart, s);
        if (older && older !== s)
            this.closeSession(older, "replaced");
        this.router.attach(link);
        this.c.linksOpened++;
    }
    closeCounterpart(counterpart, reason) {
        for (const s of this.sessionsOf(counterpart))
            this.closeSession(s, reason);
    }
    sessionsOf(counterpart) {
        return Array.from(this.sessions.values()).filter((s) => s.counterpart === counterpart);
    }
    /** Close a session: timers and listeners off, link detached and closed, peer connection closed. */
    closeSession(s, reason) {
        if (s.phase === "closed")
            return;
        s.phase = "closed";
        s.closeReason = reason;
        this.c.closed[reason]++;
        if (this.sessions.get(s.sid) === s)
            this.sessions.delete(s.sid);
        if (this.live.get(s.counterpart) === s)
            this.live.delete(s.counterpart);
        for (const f of s.cleanups.splice(0))
            this.closeQuietly(f);
        for (const f of s.aborts.splice(0))
            this.closeQuietly(f);
        if (s.link) {
            // N5: neither may stop the peer connection from being closed below.
            const link = s.link;
            this.closeQuietly(() => this.router.detach(link.id));
            this.closeQuietly(() => link.close(reason));
        }
        else if (s.channel) {
            const ch = s.channel;
            this.closeQuietly(() => ch.close());
        }
        this.closeQuietly(() => s.pc.close());
    }
    /** Close `s` for the failure `e` (unless it closed already) and return the reason. */
    failSession(s, e) {
        if (s.phase === "closed")
            return s.closeReason;
        const reason = e instanceof StepFailure ? e.reason : "pc_error";
        this.closeSession(s, reason);
        return reason;
    }
    closeQuietly(f) {
        try {
            f();
        }
        catch {
            this.c.closeErrors++;
        }
    }
    // ─── steps ───────────────────────────────────────────────────────────────
    /** Abort the handshake if its session closed while we were awaiting. */
    ensureOpen(s) {
        if (s.phase === "closed")
            throw new SessionClosed();
    }
    /** Await a peer-connection call; a throw is pc_error, and a session that closed meanwhile aborts. */
    async pcStep(s, call) {
        let out;
        try {
            out = await call();
        }
        catch {
            if (s.phase === "closed")
                throw new SessionClosed();
            throw new StepFailure("pc_error");
        }
        if (s.phase === "closed")
            throw new SessionClosed();
        return out;
    }
    async sendStep(s, to, payload) {
        try {
            await this.sendPayload(to, payload);
        }
        catch {
            if (s.phase === "closed")
                throw new SessionClosed();
            throw new StepFailure("send_failed");
        }
        if (s.phase === "closed")
            throw new SessionClosed();
    }
    /** Wait for ICE gathering to complete (5 s), then the STRICT signal of the local description. */
    gatherLocalSignal(s) {
        return new Promise((resolve, reject) => {
            let settled = false;
            const finish = (f) => {
                if (settled)
                    return;
                settled = true;
                cancel();
                s.pc.removeEventListener("icegatheringstatechange", onChange);
                f();
            };
            const complete = () => finish(() => {
                const sdp = s.pc.localDescription?.sdp;
                try {
                    // Condition 4: strict, never lenient. A refused candidate means no link.
                    resolve(signalFromSdp(typeof sdp === "string" ? sdp : ""));
                }
                catch {
                    reject(new StepFailure("local_signal"));
                }
            });
            const onChange = () => {
                if (s.pc.iceGatheringState === "complete")
                    complete();
            };
            const cancel = this.env.schedule(() => finish(() => reject(new StepFailure("gather_timeout"))), RTC_GATHER_TIMEOUT_MS);
            s.aborts.push(() => finish(() => reject(new SessionClosed())));
            s.pc.addEventListener("icegatheringstatechange", onChange);
            if (s.pc.iceGatheringState === "complete")
                complete();
        });
    }
}
function isChannel(x) {
    return (typeof x === "object" &&
        x !== null &&
        typeof x.send === "function" &&
        typeof x.close === "function" &&
        typeof x.addEventListener === "function");
}
