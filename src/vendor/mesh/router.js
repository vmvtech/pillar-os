/**
 * MeshRouter — TTL flood relay with dedupe, courier sync and link hygiene
 * (plan §3.4). One instance per node; it owns no transport, only the links
 * it is given.
 *
 * Inbound path for every packet:
 *
 *   packet → reassemble → decode/validate → ingress token bucket
 *     → HELLO:      self-loop / duplicate / link-cap checks, then "established";
 *                   a repeat on an established link is answered (rate-limited)
 *     → (not established yet: drop)
 *     → INVENTORY:  reply WANT for what we have neither seen nor stored
 *                   (one outstanding WANT and one processed INVENTORY per
 *                   link per interval)
 *     → WANT:       queue the offered frames for paced replay (each frame at
 *                   most twice per link)
 *     → otherwise:  ANNOUNCE ttl <= 3 → seen-set (a strictly higher ttl than
 *                   any earlier copy is re-relayed, never re-opened) → relay
 *                   (ttl-1, jitter, split horizon) and carry → opener →
 *                   deliver once
 *
 * Relay is decided before the opener runs (relay-always), so neither a slow
 * nor a hanging opener can delay or stop the flood, and relay timing does not
 * reveal whether a frame was addressed to this node.
 *
 * Outbound, every frame transmission spends a token from one router-wide
 * egress budget (HELLO > originated > INVENTORY/WANT > relay/replay), so the
 * sum of all ingress links cannot drive this node past its own transmit
 * budget, nor crowd out its own frames.
 *
 * The frame body is opaque here. Whether a frame is "for us" is decided by
 * the injected `opener` (P1b will plug the outer-seal open in).
 */
import { bytesToHex, compareBytes, concatBytes, equalBytes } from "./bytes.js";
import { Courier, INVENTORY_MAX, INVENTORY_PREFIX_BYTES } from "./courier.js";
import { EgressBudget } from "./egress.js";
import { maxFrameBytesForMtu, PACKET_KEEPALIVE, packetCount, packetize, Reassembler } from "./fragment.js";
import { BUCKETS, FRAME_ID_BYTES, FRAME_VERSION, FrameType, HEADER, ISSUED_AT_MAX_AGE_SEC, ISSUED_AT_MAX_FUTURE_SEC, MAX_BODY, MAX_TTL, decodeFrame, dedupeKey, encodeFrame, isFrameType, isLinkLocal, } from "./frame.js";
import { TokenBucket } from "./ratelimit.js";
import { SeenSet } from "./seen.js";
/** Bytes of a node tag and of a HELLO link nonce. */
export const NODE_TAG_BYTES = 16;
export const LINK_NONCE_BYTES = 16;
/** Plan §3.2: ANNOUNCE (presence) travels at most 3 hops. */
export const MAX_ANNOUNCE_TTL = 3;
/** Link supervision defaults (P1c C4): keepalive after 15 s of sending nothing, close after 45 s of hearing nothing. */
export const DEFAULT_KEEPALIVE_MS = 15_000;
export const DEFAULT_DEAD_MS = 45_000;
/**
 * Per-link PACKET bucket in front of reassembly (W5 P1). Fragments that are
 * accepted but never complete cost reassembly work without ever reaching the
 * frame bucket, and RTC links have no native packet cap. The rate scales with
 * the link MTU so an honest peer sending full-size frames at the frame
 * ingress rate is never throttled:
 *   packets/s = max(packetIngress.ratePerSec, ingress.ratePerSec × P(mtu))
 *   burst     = max(packetIngress.burst, ingress.burst × P(mtu))
 * where P(mtu) is the packet count of the largest frame the MTU can carry
 * (1 on large-MTU links, 171 at MTU 23, 95 at MTU 185; at most 255). Default
 * floor 200/s, burst 400, matching the native BLE cap.
 */
export const DEFAULT_PACKET_INGRESS = Object.freeze({ ratePerSec: 200, burst: 400 });
/** KEEPALIVE packets per second a link may send before the extra ones count as flooding (K3). */
const KEEPALIVES_FREE_PER_SEC = 2;
const KEEPALIVE_PACKET = Uint8Array.of(PACKET_KEEPALIVE);
/** Window of the per-link serve cap (P1c C3): MAX_SERVES_PER_LINK serves per frame per link per window. */
export const DEFAULT_SERVE_WINDOW_MS = 600_000;
/** Relay items one ingress link may have queued for egress (P1c C2); beyond it, relays are dropped. */
export const DEFAULT_RELAY_QUEUE_LIMIT = 64;
/**
 * Relay items queued across all links (Q1). Beyond it the oldest item of the
 * longest queue is evicted, so links that reconnect under fresh ids cannot
 * grow the relay backlog without bound.
 */
export const DEFAULT_RELAY_TOTAL_LIMIT = 256;
/** Deficit round robin credit per visit, in packets (Q2). */
const RELAY_QUANTUM = 1;
/**
 * Flood closing (RedTeam P2 condition 1): a link that, in each of this many
 * consecutive 1 s windows, had at least half of the frames it offered dropped
 * by its ingress bucket (and at least ratePerSec/2 drops) is closed. A
 * flooding link is live, so supervision alone would never close it.
 */
export const DEFAULT_FLOOD_WINDOWS = 5;
const FLOOD_WINDOW_MS = 1000;
/**
 * Node-wide trial-decrypt budget (RedTeam P2 condition 2): opener calls per
 * second across all links. Frames beyond it wait in per-ingress fair queues.
 */
export const DEFAULT_OPEN_BUDGET = Object.freeze({ ratePerSec: 25, burst: 50 });
/** Pending-open queue caps: per ingress link and in total. */
export const OPEN_QUEUE_PER_LINK = 128;
export const OPEN_QUEUE_TOTAL = 512;
/** Default cap on concurrently established links per node. */
export const DEFAULT_MAX_LINKS = 8;
/** Default interval of the repeated INVENTORY that re-offers frames lost during sync. */
export const DEFAULT_INVENTORY_INTERVAL_MS = 60_000;
/**
 * The repeated INVENTORY continues while the peer keeps answering with WANT,
 * and stops after this many rounds in a row draw none. This keeps it from
 * running forever on an idle link (and lets a simulation reach idle).
 */
export const INVENTORY_SILENT_ROUNDS = 2;
/**
 * Each courier frame is served to a given link at most this many times: once,
 * plus one retry for a copy the peer's ingress dropped. A peer that asks for
 * everything every round therefore cannot pull the whole courier forever.
 */
export const MAX_SERVES_PER_LINK = 2;
/**
 * A peer's INVENTORY is processed at most once per this fraction of the
 * inventory interval (so a hostile peer gets at most 2 per interval). A WANT
 * is only ever sent in answer to a processed INVENTORY, so this is also "at
 * most one WANT outstanding per link". The slack is wide on purpose: an
 * honest peer's first INVENTORY can sit behind a burst of its own frames for
 * seconds, and its next scheduled round must still be processed.
 */
const SYNC_SPACING = 0.5;
/**
 * A second link to a peer whose existing link we have not confirmed waits
 * this many HELLO retry periods for that link to confirm before falling back
 * to the nonce tie-break (W1).
 */
const DUPLICATE_DEFER_RETRIES = 4;
/**
 * Seen-set mark for frames this node originated: above any wire ttl, so no
 * echo, however high its ttl, ever counts as an upgrade that we re-relay.
 */
const ORIGIN_MARK = 0xff;
/** Bound on frames awaiting an async opener in relay-when-not-delivered mode. */
const MAX_PENDING_OPENS = 4096;
/** 9 HELLO attempts inside the 10 s timeout (0, 0.5, 1.1, 1.9, 2.9, 4.1, 5.6, 7.5, 9.5 s). */
export const DEFAULT_HELLO_TIMING = Object.freeze({
    retryMs: 500,
    backoff: 1.25,
    maxRetryMs: 2000,
    timeoutMs: 10_000,
});
const DROP_REASONS = [
    "reassembly",
    "decode",
    "rate_limited",
    "not_established",
    "bad_link_local",
    "sync_throttled",
    "announce_ttl",
    "duplicate",
    "refused_on_link",
    "send_failed",
    "egress_relay",
    "egress_backlog",
    "open_budget",
    "link_closed",
    "packet_rate",
];
function isPromiseLike(v) {
    return (v !== null &&
        (typeof v === "object" || typeof v === "function") &&
        typeof v.then === "function");
}
/** Identity of one connection as both ends see it: sort(ownNonce, peerNonce) concatenated. */
function connectionKey(a, b) {
    return compareBytes(a, b) <= 0 ? concatBytes(a, b) : concatBytes(b, a);
}
function encodePrefixList(prefixes) {
    const out = new Uint8Array(2 + prefixes.length * INVENTORY_PREFIX_BYTES);
    new DataView(out.buffer).setUint16(0, prefixes.length, false);
    prefixes.forEach((p, i) => out.set(p, 2 + i * INVENTORY_PREFIX_BYTES));
    return out;
}
/** `count u16 ‖ count × prefix(8)`, exact length, count <= 256; else null. */
function decodePrefixList(body) {
    if (body.length < 2)
        return null;
    const count = (body[0] << 8) | body[1];
    if (count > INVENTORY_MAX || body.length !== 2 + count * INVENTORY_PREFIX_BYTES)
        return null;
    const out = [];
    for (let i = 0; i < count; i++) {
        const off = 2 + i * INVENTORY_PREFIX_BYTES;
        out.push(body.slice(off, off + INVENTORY_PREFIX_BYTES));
    }
    return out;
}
/**
 * Most prefixes an INVENTORY/WANT may carry on a link of this MTU, so the
 * frame is never refused for needing more than 255 fragments.
 */
function prefixCapacity(mtu) {
    const maxFrame = maxFrameBytesForMtu(mtu);
    let bucket = 0;
    for (const b of BUCKETS)
        if (b <= maxFrame)
            bucket = b;
    if (bucket === 0)
        return 0;
    return Math.min(INVENTORY_MAX, Math.floor((bucket - HEADER - 2) / INVENTORY_PREFIX_BYTES));
}
function cloneFrame(f) {
    return { ...f, frameId: f.frameId.slice(), body: f.body.slice() };
}
/** Plan §3.4.5: the courier carries DIRECT and DROP frames. */
function isCarried(type) {
    return type === FrameType.Direct || type === FrameType.Drop;
}
export class MeshRouter {
    /** Random per router instance (per app session). Never derived from identity. */
    nodeTag;
    seen;
    courier;
    env;
    opener;
    relayAlways;
    jitter;
    ingress;
    egress;
    maxLinks;
    hello;
    inventoryIntervalMs;
    /** Minimum spacing between processed INVENTORYs from one peer (hence between WANTs to it). */
    syncSpacingMs;
    replayIntervalMs;
    /**
     * Dedupe keys already emitted to subscribers. Kept for the whole issuedAt
     * window (the seen-set forgets after 15 min) so "delivered once per dedupe
     * key" holds even when a courier replays a frame hours later.
     *
     * It is capped at 4096 keys (SeenSet default). Beyond that, a very old
     * delivery can be evicted and a late replay of it delivered again;
     * exactly-once at that point rests on the mailbox deduping on envelope.id
     * (P1b), which it already does for the carrier path.
     */
    delivered;
    links = new Map();
    subscribers = new Set();
    timers = new Set();
    bgTimers = new Set();
    keepaliveMs;
    deadMs;
    supervise;
    serveWindowMs;
    relayQueueLimit;
    floodWindows;
    packetIngress;
    /** Trial-decrypt budget and the frames waiting for it, per ingress link (served round-robin). */
    openBucket;
    openQueues = new Map();
    openQueued = 0;
    openTurn = 0;
    openPumpArmed = false;
    /** Relay items per ingress link id, served by deficit round robin in packet-cost units. */
    relayQueues = new Map();
    relayTurn = 0;
    /** The queue currently being visited (it got its quantum), or null. */
    relayVisiting = null;
    relayItemCount = 0;
    relayTotalLimit;
    relayByIngress = new Map();
    closeSubscribers = new Set();
    relayPumpArmed = false;
    pendingRelays = new Map();
    /** relayAlways=false only: frames whose async opener has not answered, with the best copy seen meanwhile. */
    pendingOpens = new Map();
    closed = false;
    /** Rotates the first link each relay tries, so a scarce egress budget is shared fairly. */
    relayCursor = 0;
    c = {
        packetsIn: 0,
        packetsOut: 0,
        framesIn: 0,
        framesOriginated: 0,
        framesRelayed: 0,
        framesReRelayed: 0,
        ttlUpgrades: 0,
        framesReplayed: 0,
        framesDelivered: 0,
        framesSent: 0,
        opener: 0,
        subscriber: 0,
        internal: 0,
        selfLoopsClosed: 0,
        duplicatesClosed: 0,
        overCapClosed: 0,
        establishTimeouts: 0,
        hellosAnswered: 0,
        keepalives: 0,
        supervisionClosed: 0,
        floodClosed: 0,
    };
    tx = {
        control: 0,
        originated: 0,
        sync: 0,
        relayed: 0,
        reRelayed: 0,
        replayed: 0,
    };
    dropped;
    constructor(opts) {
        this.env = opts.env;
        this.opener = opts.opener;
        this.relayAlways = opts.relayAlways ?? true;
        this.jitter = opts.jitterMs ?? [10, 200];
        this.ingress = opts.ingress ?? { ratePerSec: 20, burst: 40 };
        const [lo, hi] = this.jitter;
        if (!(lo >= 0 && hi >= lo))
            throw new RangeError("MeshRouter: jitterMs must be [min, max] with 0 <= min <= max");
        this.maxLinks = opts.maxLinks ?? DEFAULT_MAX_LINKS;
        if (!(Number.isInteger(this.maxLinks) && this.maxLinks >= 1))
            throw new RangeError("MeshRouter: maxLinks must be >= 1");
        this.hello = Object.freeze({ ...DEFAULT_HELLO_TIMING, ...opts.hello });
        if (!(this.hello.retryMs > 0 && this.hello.backoff >= 1 && this.hello.timeoutMs > 0)) {
            throw new RangeError("MeshRouter: hello timing must have retryMs > 0, backoff >= 1, timeoutMs > 0");
        }
        this.inventoryIntervalMs = opts.inventoryIntervalMs ?? DEFAULT_INVENTORY_INTERVAL_MS;
        this.syncSpacingMs =
            (this.inventoryIntervalMs > 0 ? this.inventoryIntervalMs : DEFAULT_INVENTORY_INTERVAL_MS) * SYNC_SPACING;
        const replayRate = opts.replayRatePerSec ?? this.ingress.ratePerSec / 2;
        if (!(replayRate > 0 && replayRate <= this.ingress.ratePerSec)) {
            throw new RangeError("MeshRouter: replayRatePerSec must be in (0, ingress.ratePerSec]");
        }
        this.replayIntervalMs = 1000 / replayRate;
        this.supervise = opts.supervision !== false;
        const sup = opts.supervision === false ? {} : (opts.supervision ?? {});
        this.keepaliveMs = sup.keepaliveMs ?? DEFAULT_KEEPALIVE_MS;
        this.deadMs = sup.deadMs ?? DEFAULT_DEAD_MS;
        if (!(this.keepaliveMs > 0 && this.deadMs > this.keepaliveMs)) {
            throw new RangeError("MeshRouter: supervision needs keepaliveMs > 0 and deadMs > keepaliveMs");
        }
        this.serveWindowMs = opts.serveWindowMs ?? DEFAULT_SERVE_WINDOW_MS;
        this.relayQueueLimit = opts.relayQueueLimit ?? DEFAULT_RELAY_QUEUE_LIMIT;
        this.relayTotalLimit = opts.relayTotalLimit ?? DEFAULT_RELAY_TOTAL_LIMIT;
        this.floodWindows = opts.floodWindows ?? DEFAULT_FLOOD_WINDOWS;
        this.packetIngress = { ...DEFAULT_PACKET_INGRESS, ...opts.packetIngress };
        this.openBucket = new TokenBucket({ ...DEFAULT_OPEN_BUDGET, ...opts.openBudget, now: () => this.env.now() });
        const now = () => this.env.now();
        this.egress = new EgressBudget(opts.egress ?? {}, now, (fn, ms) => this.later(fn, ms));
        this.seen = opts.seen ?? new SeenSet({ now });
        this.courier = opts.courier ?? new Courier({ now });
        this.delivered = new SeenSet({
            now,
            ttlMs: (ISSUED_AT_MAX_AGE_SEC + ISSUED_AT_MAX_FUTURE_SEC) * 1000,
        });
        this.nodeTag = this.env.random(NODE_TAG_BYTES);
        this.dropped = Object.fromEntries(DROP_REASONS.map((r) => [r, 0]));
    }
    /** Hex of `nodeTag`. */
    get nodeTagHex() {
        return bytesToHex(this.nodeTag);
    }
    /**
     * Start using a link: send HELLO (our node tag and a fresh nonce for this
     * link), listen, and keep retrying HELLO until the link is established and
     * confirmed or the establish timeout closes it.
     */
    attach(link) {
        if (this.closed)
            throw new Error("MeshRouter: closed");
        if (this.links.has(link.id))
            throw new Error(`MeshRouter: link ${link.id} already attached`);
        const now = () => this.env.now();
        const state = {
            link,
            nonce: this.env.random(LINK_NONCE_BYTES),
            reassembler: new Reassembler({ now }),
            bucket: new TokenBucket({ ...this.ingress, now }),
            packetBucket: new TokenBucket({ ...this.packetLimitsFor(link.mtu), now }),
            attachedAt: this.env.now(),
            established: false,
            confirmed: false,
            pending: null,
            peerTag: null,
            peerNonce: null,
            helloDelay: this.hello.retryMs,
            helloAnswers: 0,
            lastHelloAnswerAt: -Infinity,
            offered: new Set(),
            served: new Map(),
            lastHeardAt: this.env.now(),
            lastSentAt: this.env.now(),
            lastKeepaliveAt: -Infinity,
            floodWindowStart: -Infinity,
            floodOffered: 0,
            floodDropped: 0,
            floodStreak: 0,
            keepaliveWindowStart: -Infinity,
            keepaliveCount: 0,
            lastInventoryAt: -Infinity,
            replayQueue: [],
            replayQueued: new Set(),
            replayArmed: false,
            inventoryArmed: false,
            inventorySilentRounds: 0,
        };
        // Callbacks first, then insert: a transport that throws while we subscribe
        // leaves nothing half-attached. Both callbacks ignore a state that is not
        // (or no longer) the attached one.
        link.onPacket((p) => {
            // Nothing thrown by a hostile packet may escape into the transport's callback.
            try {
                this.onPacket(state, p);
            }
            catch {
                this.c.internal++;
            }
        });
        link.onClose(() => {
            if (this.links.get(link.id) === state)
                this.removeLink(link.id, "closed");
        });
        this.links.set(link.id, state);
        this.sendHello(state);
        this.later(() => this.helloTick(state), Math.min(this.hello.retryMs, this.hello.timeoutMs));
    }
    /**
     * Stop using a link (without closing it). Returns false if it was not
     * attached. (A second link waiting on this one takes over at its
     * resolution deadline, at most DUPLICATE_DEFER_RETRIES retry periods later.)
     */
    detach(linkId) {
        return this.removeLink(linkId, "detached");
    }
    /** Subscribe to links the router stops using, with the reason. Returns an unsubscribe function. */
    onLinkClosed(cb) {
        this.closeSubscribers.add(cb);
        return () => {
            this.closeSubscribers.delete(cb);
        };
    }
    /**
     * Forget a link: its relay items (queued from it, or to it) are dropped and
     * its pending opens settled as "not for us" (Q1), so a closed link neither
     * keeps a round-robin turn nor holds queue space. Emits onLinkClosed.
     */
    removeLink(linkId, reason) {
        const state = this.links.get(linkId);
        if (!state)
            return false;
        this.links.delete(linkId);
        this.relayByIngress.delete(linkId);
        const own = this.relayQueues.get(linkId);
        if (own) {
            this.dropped.link_closed += own.items.length;
            this.relayItemCount -= own.items.length;
            this.relayQueues.delete(linkId);
        }
        for (const [id, q] of Array.from(this.relayQueues)) {
            const kept = q.items.filter((it) => it.target !== state);
            this.dropped.link_closed += q.items.length - kept.length;
            this.relayItemCount -= q.items.length - kept.length;
            q.items = kept;
            if (kept.length === 0)
                this.relayQueues.delete(id);
        }
        if (this.relayVisiting !== null && !this.relayQueues.has(this.relayVisiting))
            this.relayVisiting = null;
        const opens = this.openQueues.get(linkId);
        if (opens) {
            this.openQueues.delete(linkId);
            this.openQueued -= opens.length;
            this.dropped.link_closed += opens.length;
            for (const o of opens)
                this.afterOpen(o.key, o.frame, o.ingress, null);
        }
        for (const cb of Array.from(this.closeSubscribers)) {
            try {
                cb(linkId, reason);
            }
            catch {
                this.c.subscriber++;
            }
        }
        return true;
    }
    /**
     * Originate a frame: fresh random frameId, issuedAt = now. It is marked
     * seen (so echoes are ignored), carried in the courier with its origin ttl,
     * and sent to every established link with originated priority on the
     * egress budget. ANNOUNCE defaults to, and may not exceed, ttl 3.
     * Returns the dedupe key (hex).
     */
    originate(type, body, opts = {}) {
        if (this.closed)
            throw new Error("MeshRouter: closed");
        if (!isFrameType(type) || isLinkLocal(type)) {
            throw new RangeError(`MeshRouter.originate: type ${type} is not a routable frame type`);
        }
        const maxTtl = type === FrameType.Announce ? MAX_ANNOUNCE_TTL : MAX_TTL;
        const ttl = opts.ttl ?? maxTtl;
        if (!Number.isInteger(ttl) || ttl < 1 || ttl > maxTtl) {
            throw new RangeError(`MeshRouter.originate: ttl must be 1..${maxTtl} for type ${type}`);
        }
        if (body.length > MAX_BODY)
            throw new RangeError(`MeshRouter.originate: body exceeds ${MAX_BODY} bytes`);
        // P1b binds frameId and issuedAt into the seal's AAD, so the sealer may fix them first (newFrameParams).
        if (opts.frameId !== undefined && !(opts.frameId instanceof Uint8Array && opts.frameId.length === FRAME_ID_BYTES)) {
            throw new RangeError(`MeshRouter.originate: frameId must be ${FRAME_ID_BYTES} bytes`);
        }
        const nowSec = this.nowSec();
        if (opts.issuedAt !== undefined &&
            !(Number.isInteger(opts.issuedAt) &&
                opts.issuedAt >= nowSec - ISSUED_AT_MAX_AGE_SEC &&
                opts.issuedAt <= nowSec + ISSUED_AT_MAX_FUTURE_SEC)) {
            throw new RangeError("MeshRouter.originate: issuedAt must be integer unix seconds inside the decode window");
        }
        const frame = this.buildFrame(type, body, ttl);
        if (opts.frameId)
            frame.frameId = opts.frameId.slice();
        if (opts.issuedAt !== undefined)
            frame.issuedAt = opts.issuedAt;
        const key = bytesToHex(dedupeKey(frame));
        this.seen.add(key, ORIGIN_MARK);
        this.courier.put(frame);
        this.c.framesOriginated++;
        const bytes = encodeFrame(frame);
        for (const s of Array.from(this.links.values())) {
            if (s.established)
                this.sendPriority(s, bytes, "originated");
        }
        return key;
    }
    /**
     * Subscribe to locally delivered frames. Returns an unsubscribe function.
     * The payloads are whatever the opener returned: opened, but NOT
     * authenticated. Transport consumers must use MeshTransport.subscribe,
     * which authenticates, checks the recipient and dedupes by envelope id.
     */
    onDeliver(cb) {
        this.subscribers.add(cb);
        return () => {
            this.subscribers.delete(cb);
        };
    }
    /** Snapshot of counters. */
    stats() {
        let established = 0;
        for (const s of this.links.values())
            if (s.established)
                established++;
        return {
            packetsIn: this.c.packetsIn,
            packetsOut: this.c.packetsOut,
            framesIn: this.c.framesIn,
            framesOriginated: this.c.framesOriginated,
            framesRelayed: this.c.framesRelayed,
            framesReRelayed: this.c.framesReRelayed,
            ttlUpgrades: this.c.ttlUpgrades,
            framesReplayed: this.c.framesReplayed,
            framesDelivered: this.c.framesDelivered,
            framesSent: this.c.framesSent,
            transmissions: { ...this.tx },
            dropped: { ...this.dropped },
            errors: { opener: this.c.opener, subscriber: this.c.subscriber, internal: this.c.internal },
            links: {
                attached: this.links.size,
                established,
                selfLoopsClosed: this.c.selfLoopsClosed,
                duplicatesClosed: this.c.duplicatesClosed,
                overCapClosed: this.c.overCapClosed,
                establishTimeouts: this.c.establishTimeouts,
                hellosAnswered: this.c.hellosAnswered,
                keepalives: this.c.keepalives,
                supervisionClosed: this.c.supervisionClosed,
                floodClosed: this.c.floodClosed,
            },
            pendingTimers: this.timers.size,
            backgroundTimers: this.bgTimers.size,
            relayQueued: this.relayItemCount,
            relayByIngress: Object.fromEntries(this.relayByIngress),
            openQueued: this.openQueued,
        };
    }
    /** Attached links, in attach order. */
    linkInfo() {
        return Array.from(this.links.values(), (s) => ({
            id: s.link.id,
            kind: s.link.kind,
            established: s.established,
            confirmed: s.confirmed,
            peerTag: s.peerTag,
        }));
    }
    /**
     * Stop: cancel all scheduled work (relays, retries, pacing), detach every
     * link (links are not closed; their owner decides), drop subscribers and
     * queued sends. Later packets are ignored.
     */
    close() {
        if (this.closed)
            return;
        this.closed = true;
        for (const cancel of this.timers)
            cancel();
        for (const cancel of this.bgTimers)
            cancel();
        this.timers.clear();
        this.bgTimers.clear();
        this.relayQueues.clear();
        this.relayItemCount = 0;
        this.openQueues.clear();
        this.closeSubscribers.clear();
        this.openQueued = 0;
        this.links.clear();
        this.subscribers.clear();
        this.pendingRelays.clear();
        this.pendingOpens.clear();
        this.egress.clear();
    }
    // ─── inbound ────────────────────────────────────────────────────────────
    onPacket(state, packet) {
        if (this.closed || this.links.get(state.link.id) !== state)
            return;
        this.c.packetsIn++;
        const now = this.env.now();
        // W5 P1: every packet (keepalives and fragments included) spends a packet token first;
        // over the limit it is dropped and counts as an offered-and-dropped frame.
        if (!state.packetBucket.take()) {
            this.dropped.packet_rate++;
            this.floodCheck(state, true);
            return;
        }
        // Liveness (K2): lastHeardAt is refreshed by a decoded frame, a valid KEEPALIVE, or a fragment
        // the reassembler ACCEPTS (new, or a duplicate of a valid group); never by a rejected packet.
        // A peer that sends well-formed fragments can hold a link that way, but so can any compliant
        // slow peer, so letting accepted fragments prove liveness adds no new power; garbage must not.
        if (packet.length > 0 && packet[0] === PACKET_KEEPALIVE) {
            if (packet.length !== 1) {
                this.dropped.reassembly++; // K1: a KEEPALIVE is exactly the kind byte
                this.floodCheck(state, true);
                return;
            }
            state.lastHeardAt = now; // K1: a valid KEEPALIVE proves liveness
            if (now - state.keepaliveWindowStart >= 1000) {
                state.keepaliveWindowStart = now;
                state.keepaliveCount = 0;
            }
            // K3: 2 per second are free; each one beyond that counts as an offered-and-dropped frame,
            // so a 1-byte ping flood is flood-closed like any other.
            if (++state.keepaliveCount > KEEPALIVES_FREE_PER_SEC)
                this.floodCheck(state, true);
            return;
        }
        let bytes;
        const evictedBefore = state.reassembler.counters.evicted + state.reassembler.counters.expired;
        try {
            bytes = state.reassembler.push(packet);
        }
        catch {
            // Q3: garbage counts toward the flood window as an offered-and-dropped frame, and never
            // refreshes lastHeardAt, so a garbage-only peer is flood-closed or supervision-closed.
            this.dropped.reassembly++;
            if (this.chargeEvictions(state, evictedBefore))
                return;
            this.floodCheck(state, true);
            return;
        }
        if (this.chargeEvictions(state, evictedBefore))
            return;
        if (!bytes) {
            state.lastHeardAt = now; // K2: an accepted fragment proves liveness
            return;
        }
        let frame;
        try {
            frame = decodeFrame(bytes, { nowSec: this.nowSec() });
        }
        catch {
            this.dropped.decode++;
            this.floodCheck(state, true);
            return;
        }
        this.c.framesIn++;
        state.lastHeardAt = now; // a decoded frame proves liveness (HELLO included)
        const admitted = state.bucket.take();
        if (this.floodCheck(state, !admitted))
            return;
        if (!admitted) {
            this.dropped.rate_limited++;
            return;
        }
        if (frame.type === FrameType.Hello) {
            this.onHello(state, frame);
            return;
        }
        if (!state.established) {
            this.dropped.not_established++;
            return;
        }
        // The peer only sends non-HELLO frames once it is established, i.e. once it has our HELLO.
        if (!state.confirmed) {
            state.confirmed = true;
            // A second link to this peer waiting on this one now loses (W1).
            for (const p of Array.from(this.links.values()))
                if (p.pending?.tag === state.peerTag)
                    this.resolveDuplicate(p);
        }
        if (frame.type === FrameType.Inventory) {
            this.onInventory(state, frame);
            return;
        }
        if (frame.type === FrameType.Want) {
            this.onWant(state, frame);
            return;
        }
        this.onFlood(state, frame);
    }
    /**
     * HELLO (plan §3.2, 0x06). Our own node tag means the link loops back to
     * us. A second link to a peer we already have an established link to is
     * resolved by `resolveDuplicate`:
     *   - the existing link is confirmed (the peer has talked to us over it):
     *     it always wins and the newcomer is closed, so a HELLO that spoofs a
     *     neighbour's tag with a tiny nonce cannot evict the real link;
     *   - otherwise we cannot know whether the PEER sees the existing link as
     *     confirmed (our INVENTORY to it may have been lost), so the newcomer
     *     waits: we nudge the existing link with a HELLO (a peer that has it
     *     confirmed answers with an empty WANT, which confirms it here too).
     *     If it confirms, it wins; if it closes, the newcomer takes over; if
     *     neither happens in time, both ends fall back to keeping the
     *     connection with the smallest sort(ownNonce, peerNonce), which they
     *     compute identically. That fallback is only reached when neither end
     *     can confirm the other's first link: each established a different one.
     * Beyond `maxLinks` established links, new ones are closed.
     */
    onHello(state, frame) {
        if (frame.body.length !== NODE_TAG_BYTES + LINK_NONCE_BYTES) {
            this.dropped.bad_link_local++;
            return;
        }
        const peerTagBytes = frame.body.subarray(0, NODE_TAG_BYTES);
        const peerNonce = frame.body.slice(NODE_TAG_BYTES);
        const peerTag = bytesToHex(peerTagBytes);
        if (state.established) {
            // The same HELLO again means the peer is still retrying: it lost ours.
            if (peerTag === state.peerTag && equalBytes(peerNonce, state.peerNonce)) {
                this.answerHello(state);
            }
            else {
                this.dropped.bad_link_local++;
            }
            return;
        }
        if (equalBytes(peerTagBytes, this.nodeTag)) {
            this.c.selfLoopsClosed++;
            this.dropLink(state, "self");
            return;
        }
        if (state.pending)
            return; // already waiting on duplicate resolution
        const other = this.establishedTo(peerTag, state);
        if (!other) {
            this.establish(state, peerTag, peerNonce);
            return;
        }
        state.pending = { tag: peerTag, nonce: peerNonce };
        if (other.confirmed) {
            this.resolveDuplicate(state);
            return;
        }
        const wait = this.hello.retryMs * DUPLICATE_DEFER_RETRIES;
        this.sendHello(other); // nudge
        this.later(() => {
            if (state.pending && !other.confirmed && this.links.get(other.link.id) === other)
                this.sendHello(other);
        }, wait / 2);
        this.later(() => this.resolveDuplicate(state), wait);
    }
    /** The established link to `peerTag` other than `except`, if any. */
    establishedTo(peerTag, except) {
        for (const s of this.links.values())
            if (s !== except && s.established && s.peerTag === peerTag)
                return s;
        return undefined;
    }
    /** Settle a waiting second link: see onHello. */
    resolveDuplicate(state) {
        if (this.links.get(state.link.id) !== state || state.established || !state.pending)
            return;
        const { tag, nonce } = state.pending;
        const other = this.establishedTo(tag, state);
        if (other) {
            const keepThis = !other.confirmed &&
                compareBytes(connectionKey(state.nonce, nonce), connectionKey(other.nonce, other.peerNonce)) < 0;
            this.c.duplicatesClosed++;
            if (!keepThis) {
                this.dropLink(state, "duplicate");
                return;
            }
            this.dropLink(other, "duplicate");
        }
        this.establish(state, tag, nonce);
    }
    /** Mark a link established (unless `maxLinks` are already) and offer our courier on it. */
    establish(state, peerTag, peerNonce) {
        state.pending = null;
        let established = 0;
        for (const s of this.links.values())
            if (s !== state && s.established)
                established++;
        if (established >= this.maxLinks) {
            this.c.overCapClosed++;
            this.dropLink(state, "overCap");
            return;
        }
        state.established = true;
        state.peerTag = peerTag;
        state.peerNonce = peerNonce;
        if (this.sendInventory(state, true) > 0)
            this.armInventory(state);
        if (this.supervise)
            this.later(() => this.superviseTick(state), this.keepaliveMs, true);
    }
    /**
     * W5 P1: every incomplete fragment group the reassembler evicted (timeout or
     * overflow) during this push counts as one offered-and-dropped frame, so a
     * stream of fresh groups that never complete is flood-closed. True if the
     * link was closed.
     */
    chargeEvictions(state, before) {
        const evicted = state.reassembler.counters.evicted + state.reassembler.counters.expired - before;
        for (let i = 0; i < evicted; i++)
            if (this.floodCheck(state, true))
                return true;
        return false;
    }
    /** The packet bucket for a link of this MTU (see DEFAULT_PACKET_INGRESS). */
    packetLimitsFor(mtu) {
        const floor = this.packetIngress;
        const maxFrame = maxFrameBytesForMtu(mtu);
        let bucket = 0;
        for (const b of BUCKETS)
            if (b <= maxFrame)
                bucket = b;
        const perFrame = bucket > 0 ? packetCount(bucket, mtu) : 1;
        const ratePerSec = Math.max(floor.ratePerSec, this.ingress.ratePerSec * perFrame);
        return { ratePerSec, burst: Math.max(floor.burst, this.ingress.burst * perFrame) };
    }
    /**
     * Flood closing (RedTeam P2 condition 1). Counts, per 1 s window, the
     * frames a link offered and how many its ingress bucket dropped; a window
     * is scored when the next frame arrives after it. A window with at least
     * half its frames dropped and at least ratePerSec/2 drops is a flooding
     * window; `floodWindows` of them in a row close the link (a quiet gap
     * resets the streak). Packets that fail reassembly or decode count as
     * offered-and-dropped frames (Q3). Returns true when the link was closed.
     *
     * Residual (Q9): a peer that floods for floodWindows-1 windows, goes quiet
     * for one, and repeats is never closed; it gets at most (floodWindows-1)/
     * floodWindows of the time at full ingress rate, which the bucket already
     * bounds. A decaying score would catch it; deferred.
     */
    floodCheck(state, droppedNow) {
        if (this.floodWindows <= 0)
            return false;
        const now = this.env.now();
        if (now - state.floodWindowStart >= FLOOD_WINDOW_MS) {
            const first = !Number.isFinite(state.floodWindowStart);
            const flooding = !first && state.floodDropped >= this.ingress.ratePerSec / 2 && state.floodDropped * 2 >= state.floodOffered;
            const elapsed = first ? 0 : Math.floor((now - state.floodWindowStart) / FLOOD_WINDOW_MS);
            // Only back-to-back flooding windows count: a quiet window in between resets the streak.
            state.floodStreak = flooding && elapsed === 1 ? state.floodStreak + 1 : 0;
            state.floodWindowStart = first ? now : state.floodWindowStart + elapsed * FLOOD_WINDOW_MS;
            state.floodOffered = 0;
            state.floodDropped = 0;
            if (state.floodStreak >= this.floodWindows) {
                this.c.floodClosed++;
                this.dropLink(state, "flood");
                return true;
            }
        }
        state.floodOffered++;
        if (droppedNow)
            state.floodDropped++;
        return false;
    }
    /**
     * Link supervision (C4): close a link heard from for nothing for `deadMs`
     * (closes V9: an established-but-unconfirmed end whose peer is gone), and
     * keep an idle one alive with at most one keepalive per `keepaliveMs`.
     * Runs on background timers, so it never keeps a simulation busy.
     */
    superviseTick(state) {
        if (this.links.get(state.link.id) !== state)
            return;
        const now = this.env.now();
        // Strictly MORE than deadMs: the peer's third keepalive of the window lands exactly at
        // lastHeardAt + deadMs and must still count (three chances, not two, on a lossy link).
        if (now - state.lastHeardAt > this.deadMs) {
            this.c.supervisionClosed++;
            this.dropLink(state, "dead");
            return;
        }
        const quietSince = Math.max(state.lastSentAt, state.lastKeepaliveAt);
        if (now - quietSince >= this.keepaliveMs) {
            state.lastKeepaliveAt = now;
            this.c.keepalives++;
            this.sendKeepalive(state);
        }
        const next = Math.min(Math.max(state.lastSentAt, state.lastKeepaliveAt) + this.keepaliveMs, state.lastHeardAt + this.deadMs + 1);
        this.later(() => this.superviseTick(state), Math.max(1, next - now), true);
    }
    /**
     * Retry HELLO until established and confirmed; at the timeout, close a link
     * that never established (an established but unconfirmed one is kept: the
     * peer has shown it exists, and its own timeout will close the link if it
     * never heard us).
     */
    helloTick(state) {
        if (this.links.get(state.link.id) !== state)
            return;
        if (state.established && state.confirmed)
            return;
        const now = this.env.now();
        const deadline = state.attachedAt + this.hello.timeoutMs;
        if (now >= deadline) {
            if (!state.established) {
                this.c.establishTimeouts++;
                this.dropLink(state, "timeout");
            }
            // V9 residual: an established-but-unconfirmed link relies on close propagation; link supervision comes in P2.
            return;
        }
        this.sendHello(state);
        state.helloDelay = Math.min(this.hello.maxRetryMs, state.helloDelay * this.hello.backoff);
        this.later(() => this.helloTick(state), Math.min(state.helloDelay, deadline - now));
    }
    /**
     * Answer a repeated HELLO. The peer is retrying because it lacks either our
     * HELLO or any other frame from us over this link (so it cannot confirm it).
     * If we have not heard anything but HELLO from it, it may lack our HELLO:
     * send ours. Either way send an empty WANT (count 0): the cheapest
     * non-HELLO frame, whose only effect at the receiver is to confirm the link
     * (W1: otherwise a lost INVENTORY leaves the two ends disagreeing about
     * which link is confirmed). A HELLO is never answered with a HELLO once
     * confirmed, so two nodes cannot ping-pong; rate-limited and capped per link.
     */
    answerHello(state) {
        const now = this.env.now();
        const maxAnswers = Math.ceil(this.hello.timeoutMs / this.hello.retryMs);
        if (state.helloAnswers >= maxAnswers || now - state.lastHelloAnswerAt < this.hello.retryMs / 2)
            return;
        state.helloAnswers++;
        state.lastHelloAnswerAt = now;
        this.c.hellosAnswered++;
        if (!state.confirmed)
            this.sendHello(state);
        this.sendPriority(state, encodeFrame(this.buildFrame(FrameType.Want, Uint8Array.of(0, 0), 1)), "sync");
    }
    sendHello(state) {
        const hello = this.buildFrame(FrameType.Hello, concatBytes(this.nodeTag, state.nonce), 1);
        this.sendPriority(state, encodeFrame(hello), "control");
    }
    /**
     * Offer what the courier carries, sized to fit this link, leaving out frames
     * already served to this link MAX_SERVES_PER_LINK times. `always` sends
     * even an empty offer (on establishment). Returns how many prefixes were offered.
     */
    sendInventory(state, always) {
        const now = this.env.now();
        const servedOut = (h) => {
            const e = state.served.get(h);
            return e !== undefined && e.count >= MAX_SERVES_PER_LINK && now - e.since < this.serveWindowMs;
        };
        const prefixes = this.courier.inventory(prefixCapacity(state.link.mtu), servedOut);
        if (prefixes.length === 0 && !always)
            return 0;
        state.offered = new Set(prefixes.map((p) => bytesToHex(p)));
        this.sendPriority(state, encodeFrame(this.buildFrame(FrameType.Inventory, encodePrefixList(prefixes), 1)), "sync");
        return prefixes.length;
    }
    /**
     * (Re)start the repeated INVENTORY on a link: after a non-empty offer, after
     * serving a WANT, or after the egress budget dropped a carried frame meant
     * for this link. Each call resets the silent-round count.
     */
    armInventory(state) {
        state.inventorySilentRounds = 0;
        if (state.inventoryArmed || this.inventoryIntervalMs <= 0)
            return;
        state.inventoryArmed = true;
        this.later(() => this.inventoryTick(state), this.inventoryIntervalMs);
    }
    inventoryTick(state) {
        state.inventoryArmed = false;
        if (this.links.get(state.link.id) !== state || !state.established)
            return;
        if (state.inventorySilentRounds >= INVENTORY_SILENT_ROUNDS)
            return;
        if (this.sendInventory(state, false) === 0) {
            // Nothing offerable now. Frames served out in this window become offerable again
            // when it ends (C3): come back then instead of giving up on them.
            const next = this.nextServeWindowEnd(state);
            if (next !== null) {
                state.inventoryArmed = true;
                this.later(() => this.inventoryTick(state), Math.max(1, next - this.env.now()));
            }
            return;
        }
        state.inventorySilentRounds++;
        state.inventoryArmed = true;
        this.later(() => this.inventoryTick(state), this.inventoryIntervalMs);
    }
    /** When the earliest served-out (still carried) frame on this link leaves its serve window, or null. */
    nextServeWindowEnd(state) {
        const now = this.env.now();
        let next = null;
        for (const [h, e] of state.served) {
            const end = e.since + this.serveWindowMs;
            if (e.count < MAX_SERVES_PER_LINK || end <= now || !this.courier.hasPrefix(h))
                continue;
            if (next === null || end < next)
                next = end;
        }
        return next;
    }
    /**
     * INVENTORY → WANT the prefixes this node has neither seen, delivered nor
     * stored. Throttled per link: within one sync spacing of the last processed
     * INVENTORY from this peer the offer is ignored, so at most one WANT per
     * interval goes to it. Without this, any neighbour could list random
     * prefixes at its full ingress rate and make us answer with WANTs.
     */
    onInventory(state, frame) {
        const now = this.env.now();
        if (now - state.lastInventoryAt < this.syncSpacingMs) {
            this.dropped.sync_throttled++;
            return;
        }
        const prefixes = decodePrefixList(frame.body);
        if (!prefixes) {
            this.dropped.bad_link_local++;
            return;
        }
        state.lastInventoryAt = now;
        const hexLen = INVENTORY_PREFIX_BYTES * 2;
        const known = new Set();
        for (const k of this.seen.keys())
            known.add(k.slice(0, hexLen));
        for (const k of this.delivered.keys())
            known.add(k.slice(0, hexLen));
        const want = [];
        const asked = new Set();
        const cap = prefixCapacity(state.link.mtu);
        for (const p of prefixes) {
            const h = bytesToHex(p);
            if (known.has(h) || asked.has(h) || this.courier.hasPrefix(h))
                continue;
            asked.add(h);
            want.push(p);
            if (want.length >= cap)
                break;
        }
        if (want.length === 0)
            return;
        this.sendPriority(state, encodeFrame(this.buildFrame(FrameType.Want, encodePrefixList(want), 1)), "sync");
    }
    /**
     * WANT → queue the requested frames for replay, as stored (ttl included,
     * never refreshed). Only prefixes offered in our latest INVENTORY on this
     * link are served, each once per offer, and each frame at most
     * MAX_SERVES_PER_LINK times per link (served-out frames are no longer
     * offered): otherwise a peer could pull the whole courier every round.
     * Replays are paced at `replayRatePerSec` and spend egress tokens.
     */
    onWant(state, frame) {
        const prefixes = decodePrefixList(frame.body);
        if (!prefixes) {
            this.dropped.bad_link_local++;
            return;
        }
        let queued = 0;
        const now = this.env.now();
        for (const p of prefixes) {
            const h = bytesToHex(p);
            if (!state.offered.delete(h) || state.replayQueued.has(h))
                continue;
            const e = state.served.get(h);
            if (!e || now - e.since >= this.serveWindowMs)
                state.served.set(h, { count: 1, since: now });
            else
                e.count++;
            state.replayQueue.push(p);
            state.replayQueued.add(h);
            queued++;
        }
        if (queued === 0)
            return;
        if (state.served.size > this.courier.maxFrames) {
            for (const [h, e] of Array.from(state.served)) {
                if (now - e.since >= this.serveWindowMs || !this.courier.hasPrefix(h))
                    state.served.delete(h);
            }
        }
        this.armInventory(state);
        if (!state.replayArmed) {
            state.replayArmed = true;
            this.replayTick(state);
        }
    }
    replayTick(state) {
        state.replayArmed = false;
        if (this.links.get(state.link.id) !== state)
            return;
        // Frames evicted or aged out since the WANT are skipped without spending a token.
        let stored = null;
        while (state.replayQueue.length > 0 && !(stored = this.courier.getByPrefix(state.replayQueue[0]))) {
            state.replayQueued.delete(bytesToHex(state.replayQueue.shift()));
        }
        if (!stored)
            return;
        const bytes = encodeFrame(stored);
        const cost = packetCount(bytes.length, state.link.mtu);
        if (cost === 0) {
            state.replayQueued.delete(bytesToHex(state.replayQueue.shift()));
            this.dropped.refused_on_link++;
        }
        else if (this.egress.tryBestEffort(cost)) {
            state.replayQueued.delete(bytesToHex(state.replayQueue.shift()));
            if (this.sendBytes(state, bytes, "replayed"))
                this.c.framesReplayed++;
        }
        if (state.replayQueue.length > 0) {
            state.replayArmed = true;
            this.later(() => this.replayTick(state), this.replayIntervalMs);
        }
    }
    /** Relayed types: ANNOUNCE ttl cap, dedupe / ttl upgrade, relay, carry, then open and deliver. */
    onFlood(state, frame) {
        if (frame.type === FrameType.Announce && frame.ttl > MAX_ANNOUNCE_TTL) {
            this.dropped.announce_ttl++;
            return;
        }
        const ingress = state.link.id;
        const key = bytesToHex(dedupeKey(frame));
        const best = this.seen.mark(key);
        if (best !== undefined) {
            if (frame.ttl > best)
                this.onUpgrade(key, frame, ingress);
            else
                this.dropped.duplicate++;
            return;
        }
        this.seen.add(key, frame.ttl);
        // Relay-always: decided and scheduled before the opener runs (and before
        // it waits for an open token), so neither can delay the flood.
        if (this.relayAlways || !this.opener)
            this.relay(key, frame, ingress, "relayed");
        if (!this.opener)
            return;
        if (!this.relayAlways) {
            if (this.pendingOpens.size >= MAX_PENDING_OPENS) {
                this.pendingOpens.delete(this.pendingOpens.keys().next().value);
            }
            this.pendingOpens.set(key, { best: frame, ingress });
        }
        if (this.openQueued === 0 && this.openBucket.take()) {
            this.runOpener(key, frame, ingress);
            return;
        }
        this.queueOpen(key, frame, ingress);
    }
    /**
     * Trial-decrypt budget (RedTeam P2 condition 2): a frame that found no open
     * token waits in its ingress link's queue. At most OPEN_QUEUE_PER_LINK per
     * link (overflow drops that link's OLDEST entry) and OPEN_QUEUE_TOTAL in
     * total (overflow drops the oldest entry of the longest queue, so a
     * flooding link cannot push out an honest one's). A dropped entry is
     * settled as "not for us" and counted `open_budget`.
     */
    queueOpen(key, frame, ingress) {
        let q = this.openQueues.get(ingress);
        if (!q) {
            q = [];
            this.openQueues.set(ingress, q);
        }
        if (q.length >= OPEN_QUEUE_PER_LINK)
            this.dropPendingOpen(q);
        else if (this.openQueued >= OPEN_QUEUE_TOTAL) {
            let longest = q;
            for (const other of this.openQueues.values())
                if (other.length > longest.length)
                    longest = other;
            this.dropPendingOpen(longest);
        }
        q.push({ key, frame, ingress });
        this.openQueued++;
        this.pumpOpens();
    }
    dropPendingOpen(q) {
        const old = q.shift();
        if (!old)
            return;
        this.openQueued--;
        this.dropped.open_budget++;
        this.afterOpen(old.key, old.frame, old.ingress, null);
    }
    /** Serve the pending opens round-robin by ingress link (deficit round robin, one open per turn). */
    pumpOpens() {
        if (this.openPumpArmed || this.closed)
            return;
        while (this.openQueued > 0) {
            for (const [id, q] of Array.from(this.openQueues))
                if (q.length === 0)
                    this.openQueues.delete(id);
            const ids = Array.from(this.openQueues.keys());
            if (!this.openBucket.take()) {
                this.openPumpArmed = true;
                this.later(() => {
                    this.openPumpArmed = false;
                    this.pumpOpens();
                }, Math.max(1, this.openBucket.msUntil(1)));
                return;
            }
            const q = this.openQueues.get(ids[this.openTurn++ % ids.length]);
            const next = q.shift();
            this.openQueued--;
            this.runOpener(next.key, next.frame, next.ingress);
        }
    }
    runOpener(key, frame, ingress) {
        let r;
        try {
            r = this.opener(cloneFrame(frame));
        }
        catch {
            this.c.opener++;
            r = null;
        }
        if (!isPromiseLike(r)) {
            this.afterOpen(key, frame, ingress, r);
            return;
        }
        Promise.resolve(r)
            .then((v) => this.afterOpen(key, frame, ingress, v), () => {
            this.c.opener++;
            this.afterOpen(key, frame, ingress, null);
        })
            .catch(() => {
            this.c.internal++;
        });
    }
    afterOpen(key, frame, ingress, payload) {
        if (this.closed)
            return;
        const deliveredHere = payload !== null && payload !== undefined;
        if (deliveredHere)
            this.deliver(key, payload, frame);
        if (this.relayAlways)
            return;
        const pending = this.pendingOpens.get(key);
        this.pendingOpens.delete(key);
        if (!deliveredHere)
            this.relay(key, pending?.best ?? frame, pending?.ingress ?? ingress, "relayed");
    }
    /**
     * A copy with a strictly higher ttl than any earlier one: it came by a
     * shorter path. Forward it again with that ttl-1 (no reopen, no
     * redelivery), so a node within T hops is never left unreached just
     * because a longer path won the race.
     */
    onUpgrade(key, frame, ingress) {
        // V8 residual: ttl is unauthenticated, so re-relay amplification is bounded by MAX_TTL (at most 6 per frame per node), not prevented.
        this.seen.add(key, frame.ttl);
        this.c.ttlUpgrades++;
        if (this.relayAlways) {
            this.relay(key, frame, ingress, "reRelayed");
            return;
        }
        const pending = this.pendingOpens.get(key);
        if (pending) {
            pending.best = frame;
            pending.ingress = ingress;
            return;
        }
        if (!this.delivered.has(key))
            this.relay(key, frame, ingress, "reRelayed");
    }
    /**
     * Carry (DIRECT/DROP) and schedule a relay with ttl-1 after jitter. If a
     * relay of the same frame is still waiting out its jitter, the better copy
     * replaces it in place instead of costing a second transmission.
     */
    relay(key, frame, ingress, kind) {
        if (frame.ttl <= 1)
            return;
        const fwd = { ...frame, ttl: frame.ttl - 1 };
        if (isCarried(fwd.type)) {
            if (kind === "relayed")
                this.courier.put(fwd, ingress);
            else
                this.courier.upgradeTtl(fwd, ingress);
        }
        const waiting = this.pendingRelays.get(key);
        if (waiting) {
            waiting.fwd = fwd;
            waiting.ingress = ingress;
            return;
        }
        this.pendingRelays.set(key, { fwd, ingress, kind });
        this.later(() => this.fireRelay(key), this.jitterDelay());
    }
    /**
     * Queue the frame for every established link except the ingress one (split
     * horizon), in the ingress link's fair queue. The starting target rotates
     * from relay to relay, so under a scarce budget no single outbound link
     * takes every token (its peer's ingress would then drop our own frames).
     * An ingress queue that is full drops the item (egress_relay).
     */
    fireRelay(key) {
        const p = this.pendingRelays.get(key);
        if (!p)
            return;
        this.pendingRelays.delete(key);
        if (!this.links.has(p.ingress)) {
            // Q1: the ingress link closed while this relay waited out its jitter; its pending
            // relays go with it (the frame is still carried in the courier if it is carriable).
            this.dropped.link_closed++;
            return;
        }
        const bytes = encodeFrame(p.fwd);
        const job = { kind: p.kind, sent: false };
        const all = Array.from(this.links.values());
        const start = all.length > 0 ? this.relayCursor++ % all.length : 0;
        let queue = this.relayQueues.get(p.ingress);
        if (!queue) {
            queue = { items: [], deficit: 0 };
            this.relayQueues.set(p.ingress, queue);
        }
        for (let i = 0; i < all.length; i++) {
            const s = all[(start + i) % all.length];
            if (!s.established || s.link.id === p.ingress)
                continue;
            const cost = packetCount(bytes.length, s.link.mtu);
            if (cost === 0) {
                this.dropped.refused_on_link++;
                continue;
            }
            if (queue.items.length >= this.relayQueueLimit) {
                this.dropped.egress_relay++;
                if (isCarried(p.fwd.type))
                    this.armInventory(s);
                continue;
            }
            if (this.relayItemCount >= this.relayTotalLimit)
                this.evictLongestRelay();
            queue.items.push({ target: s, bytes, cost, job });
            this.relayItemCount++;
        }
        if (queue.items.length === 0 && this.relayQueues.get(p.ingress) === queue)
            this.relayQueues.delete(p.ingress);
        this.pumpRelays();
    }
    /** Global relay cap (Q1): drop the oldest item of the longest queue. */
    evictLongestRelay() {
        let longestId = null;
        let longest = null;
        for (const [id, q] of this.relayQueues) {
            if (!longest || q.items.length > longest.items.length) {
                longest = q;
                longestId = id;
            }
        }
        if (!longest || longestId === null)
            return;
        const old = longest.items.shift();
        this.relayItemCount--;
        this.dropped.egress_relay++;
        if (isCarried(old.bytes[1]))
            this.armInventory(old.target); // byte 1 of an encoded frame is its type
        if (longest.items.length === 0) {
            this.relayQueues.delete(longestId);
            if (this.relayVisiting === longestId)
                this.relayVisiting = null;
        }
    }
    /**
     * Fair-queued relay egress (C2, Q2): deficit round robin over the
     * per-ingress queues in PACKET-COST units. Each visit credits a queue
     * RELAY_QUANTUM packets; it sends while its head costs no more than its
     * credit, then the turn moves on (unused credit carries over; an emptied
     * queue forfeits it). A link relaying 1024-byte frames (6 packets at MTU
     * 185) therefore gets the same packet airtime as one relaying small frames,
     * not 6×. Each send spends its packet cost from the egress budget.
     */
    pumpRelays() {
        if (this.relayPumpArmed || this.closed)
            return;
        for (;;) {
            const ids = Array.from(this.relayQueues.keys());
            if (ids.length === 0) {
                this.relayVisiting = null;
                return;
            }
            const id = ids[this.relayTurn % ids.length];
            const queue = this.relayQueues.get(id);
            if (this.relayVisiting !== id) {
                queue.deficit += RELAY_QUANTUM;
                this.relayVisiting = id;
            }
            const item = queue.items[0];
            if (!item) {
                this.relayQueues.delete(id);
                this.relayVisiting = null;
                continue;
            }
            if (this.links.get(item.target.link.id) !== item.target || !item.target.established) {
                queue.items.shift();
                this.relayItemCount--;
            }
            else if (item.cost > queue.deficit) {
                this.relayVisiting = null; // not enough credit on this visit: next queue
                this.relayTurn++;
                continue;
            }
            else if (this.egress.tryBestEffort(item.cost)) {
                queue.items.shift();
                this.relayItemCount--;
                queue.deficit -= item.cost;
                if (this.sendBytes(item.target, item.bytes, item.job.kind)) {
                    this.relayByIngress.set(id, (this.relayByIngress.get(id) ?? 0) + item.cost);
                    if (!item.job.sent) {
                        item.job.sent = true;
                        if (item.job.kind === "relayed")
                            this.c.framesRelayed++;
                        else
                            this.c.framesReRelayed++;
                    }
                }
            }
            else {
                this.relayPumpArmed = true;
                this.later(() => {
                    this.relayPumpArmed = false;
                    this.pumpRelays();
                }, Math.max(1, this.egress.msUntilBestEffort(item.cost)));
                return;
            }
            if (queue.items.length === 0) {
                this.relayQueues.delete(id);
                this.relayVisiting = null;
            }
        }
    }
    deliver(key, payload, frame) {
        if (this.delivered.has(key))
            return;
        this.delivered.add(key);
        this.c.framesDelivered++;
        for (const cb of Array.from(this.subscribers)) {
            try {
                cb(payload, cloneFrame(frame));
            }
            catch {
                this.c.subscriber++;
            }
        }
    }
    // ─── outbound ───────────────────────────────────────────────────────────
    buildFrame(type, body, ttl) {
        return {
            version: FRAME_VERSION,
            type,
            ttl,
            flags: 0,
            frameId: this.env.random(FRAME_ID_BYTES),
            issuedAt: this.nowSec(),
            body: body.slice(),
        };
    }
    /**
     * K1: the 1-byte KEEPALIVE packet, at control priority with cost 1. One
     * packet, so on a lossy small-MTU link it arrives (or not) as a unit instead
     * of needing all ~22 fragments of a 256-byte frame.
     */
    sendKeepalive(state) {
        const ok = this.egress.submit("control", () => {
            if (this.links.get(state.link.id) !== state)
                return;
            try {
                const r = state.link.send(KEEPALIVE_PACKET.slice());
                if (isPromiseLike(r)) {
                    r.then(undefined, () => {
                        this.dropped.send_failed++;
                    });
                }
            }
            catch {
                this.dropped.send_failed++;
                return;
            }
            this.c.packetsOut++;
            state.lastSentAt = this.env.now();
        }, 1);
        if (!ok)
            this.dropped.egress_backlog++;
    }
    /**
     * Control, originated and sync frames: sent now if the budget allows, else
     * queued by priority. Costs its packet count on this link (C5).
     */
    sendPriority(state, bytes, kind) {
        const cost = packetCount(bytes.length, state.link.mtu);
        if (cost === 0) {
            this.dropped.refused_on_link++;
            return;
        }
        const ok = this.egress.submit(kind, () => {
            if (this.links.get(state.link.id) === state)
                this.sendBytes(state, bytes, kind);
        }, cost);
        if (!ok)
            this.dropped.egress_backlog++;
    }
    /** Fragment to the link MTU and send. False when the link refused the frame. */
    sendBytes(state, frameBytes, kind) {
        let packets;
        try {
            packets = packetize(frameBytes, state.link.mtu, (n) => this.env.random(n));
        }
        catch {
            this.dropped.refused_on_link++;
            return false;
        }
        for (const p of packets) {
            try {
                const r = state.link.send(p);
                if (isPromiseLike(r)) {
                    r.then(undefined, () => {
                        this.dropped.send_failed++;
                    });
                }
            }
            catch {
                this.dropped.send_failed++;
                return false;
            }
            this.c.packetsOut++;
        }
        this.c.framesSent++;
        this.tx[kind]++;
        state.lastSentAt = this.env.now();
        return true;
    }
    // ─── env helpers ────────────────────────────────────────────────────────
    nowSec() {
        return Math.floor(this.env.now() / 1000);
    }
    jitterDelay() {
        const [lo, hi] = this.jitter;
        if (hi === lo)
            return lo;
        const r = this.env.random(4);
        const u = ((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0;
        return lo + Math.floor((u / 0x1_0000_0000) * (hi - lo + 1));
    }
    /**
     * Forget and close a link, telling onLinkClosed subscribers and the
     * transport (`close(reason)`) why. A throwing transport must not break the
     * caller (often a timer or link callback).
     */
    dropLink(state, reason) {
        this.removeLink(state.link.id, reason);
        try {
            state.link.close(reason);
        }
        catch {
            this.c.internal++;
        }
    }
    /**
     * Schedule via env, tracked so `close()` can cancel it. An env whose
     * schedule runs the callback synchronously must not leave a stale cancel
     * function behind, hence the `ran` flag.
     */
    later(fn, delayMs, background = false) {
        const set = background ? this.bgTimers : this.timers;
        let ran = false;
        let cancel;
        const run = () => {
            ran = true;
            if (cancel)
                set.delete(cancel);
            if (!this.closed)
                fn();
        };
        cancel = background ? this.env.schedule(run, delayMs, { background: true }) : this.env.schedule(run, delayMs);
        if (!ran)
            set.add(cancel);
    }
}
