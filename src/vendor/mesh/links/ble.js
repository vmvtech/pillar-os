/**
 * BLE links — the TS side of the phone radio transport (plan §10).
 *
 * The native plugin (`@uuaid/capacitor-pillar-ble`, contract §10.2) is a dumb
 * byte pipe: it advertises, scans, connects, negotiates an MTU and moves
 * base64 packets between random per-connection `linkId`s. `BleLinkManager`
 * turns its events into MeshLinks and attaches them to a MeshRouter. This
 * file never imports the plugin: the app injects any object satisfying
 * `BlePluginLike`, so the module stays browser-safe and testable against a
 * fake.
 *
 * Hostile-input rule: every plugin event is untrusted (a native bug, or a
 * GATT write flood relayed by native). Nothing an event carries may throw out
 * of a listener; malformed events and packets are dropped and counted.
 *
 * The base64 helpers (in ../bytes, re-exported from here) are plain RFC 4648
 * over Uint8Array (no Buffer, no btoa/atob Latin-1 string round trips) and
 * strict on decode.
 */
import { base64Decode, base64Encode } from "../bytes.js";
import { realEnv } from "../env.js";
/** §10.1: the link MTU is the negotiated write length, floored at 20. */
export const BLE_MIN_MTU = 20;
/**
 * Ceiling on the MTU a plugin may report: Android's `onMtuChanged − 3` after
 * requesting 517. A larger claim is a native bug; clamping keeps the router
 * from fragmenting to a size no GATT write can carry.
 */
export const BLE_MAX_MTU = 514;
export const DEFAULT_BLE_MAX_LINKS = 8;
/** Native link ids are random tokens; this only bounds what we keep in memory. */
const MAX_LINK_ID_LENGTH = 128;
const UUID_128 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
class BleLink {
    linkId;
    mtu;
    role;
    openedAt;
    owner;
    kind = "ble";
    id;
    closed = false;
    packetCbs = [];
    closeCbs = [];
    constructor(linkId, mtu, role, openedAt, owner) {
        this.linkId = linkId;
        this.mtu = mtu;
        this.role = role;
        this.openedAt = openedAt;
        this.owner = owner;
        this.id = `ble:${linkId}`;
    }
    /** Fire-and-forget: plugin rejections are counted by the manager, never surfaced. */
    send(packet) {
        if (packet.length > this.mtu) {
            throw new RangeError(`ble link ${this.id}: packet of ${packet.length} bytes exceeds mtu ${this.mtu}`);
        }
        this.owner.send(this, packet);
    }
    onPacket(cb) {
        this.packetCbs.push(cb);
    }
    onClose(cb) {
        this.closeCbs.push(cb);
    }
    close(reason) {
        void reason; // accepted for the MeshLink contract; plugin.close({ linkId }) carries no reason (§10.2)
        this.owner.close(this);
    }
    deliver(p) {
        for (const cb of this.packetCbs.slice()) {
            try {
                cb(p);
            }
            catch {
                this.owner.callbackError();
            }
        }
    }
    fireClose() {
        for (const cb of this.closeCbs.slice()) {
            try {
                cb();
            }
            catch {
                this.owner.callbackError();
            }
        }
    }
}
function isRecord(x) {
    return typeof x === "object" && x !== null;
}
function isBleState(x) {
    return x === "unsupported" || x === "unauthorized" || x === "poweredOff" || x === "poweredOn" || x === "resetting";
}
function validLinkId(x) {
    return typeof x === "string" && x.length > 0 && x.length <= MAX_LINK_ID_LENGTH;
}
function clampMtu(x) {
    if (typeof x !== "number" || !Number.isFinite(x))
        return BLE_MIN_MTU;
    return Math.min(BLE_MAX_MTU, Math.max(BLE_MIN_MTU, Math.floor(x)));
}
function isThenable(x) {
    return isRecord(x) && typeof x.then === "function";
}
/**
 * Owns the plugin session: listens to its events, keeps one MeshLink per
 * live `linkId`, attaches each to the router and detaches it on close.
 *
 * - `linkOpen` → a MeshLink `{ id: "ble:" + linkId, kind: "ble", mtu }`
 *   (mtu clamped to [20, 514]) attached to the router. A duplicate open for a
 *   live linkId is ignored; an open beyond `maxLinks` is closed via
 *   plugin.close. Both are counted.
 * - `packet` → strict base64 decode → the link's onPacket subscribers. Unknown
 *   linkId, oversize or malformed data is dropped and counted.
 * - `linkClosed` → the link's onClose subscribers, then router.detach.
 * - `state` → `onState` subscribers. Any state other than "poweredOn" means
 *   native holds no connections, so every live link is torn down (without
 *   plugin.close, which native would have nothing to act on).
 */
export class BleLinkManager {
    plugin;
    router;
    env;
    stopTimeoutMs;
    serviceUuid;
    characteristicUuid;
    maxLinks;
    live = new Map();
    stateCbs = new Set();
    owner;
    handles = [];
    running = false;
    /** Bumped by every start/stop; listeners from an older session ignore their events. */
    session = 0;
    starting = null;
    state = null;
    c = {
        opened: 0,
        closed: 0,
        packetsIn: 0,
        packetsOut: 0,
        bytesIn: 0,
        bytesOut: 0,
        duplicateOpen: 0,
        overCap: 0,
        badEvent: 0,
        unknownLink: 0,
        oversize: 0,
        badBase64: 0,
        sendFailed: 0,
        sendClosed: 0,
        notPoweredOn: 0,
        afterStop: 0,
        callback: 0,
        attach: 0,
        plugin: 0,
        stopTimeout: 0,
    };
    constructor(opts) {
        const maxLinks = opts.maxLinks ?? DEFAULT_BLE_MAX_LINKS;
        if (!Number.isInteger(maxLinks) || maxLinks < 1)
            throw new RangeError("BleLinkManager: maxLinks must be an integer >= 1");
        if (!UUID_128.test(opts.serviceUuid))
            throw new RangeError("BleLinkManager: serviceUuid must be a 128-bit UUID");
        if (!UUID_128.test(opts.characteristicUuid))
            throw new RangeError("BleLinkManager: characteristicUuid must be a 128-bit UUID");
        this.plugin = opts.plugin;
        this.router = opts.router;
        this.env = opts.env ?? realEnv();
        this.stopTimeoutMs = opts.stopTimeoutMs ?? 5_000;
        this.serviceUuid = opts.serviceUuid;
        this.characteristicUuid = opts.characteristicUuid;
        this.maxLinks = maxLinks;
        this.owner = {
            send: (link, packet) => this.sendPacket(link, packet),
            close: (link) => {
                if (link.closed)
                    return;
                this.teardown(link);
                this.pluginClose(link.linkId);
            },
            callbackError: () => {
                this.c.callback++;
            },
        };
    }
    /**
     * Register the four listeners (awaiting their handles), then start the
     * radio. Resolves with the radio state. Calling it again while running
     * returns the same promise. If the plugin refuses, listeners are removed and
     * the error propagates.
     */
    start() {
        if (this.starting)
            return this.starting;
        const session = ++this.session;
        this.running = true;
        const p = this.run(session);
        this.starting = p;
        return p;
    }
    /**
     * Close every link (plugin.close each, onClose fired, router detached),
     * stop the radio (plugin.stop) and only then remove the listeners: native
     * may still be delivering events while it winds down, and removing the
     * listeners first raced it (Q6). Events that arrive once stop has begun are
     * ignored and counted (`dropped.afterStop`). Plugin failures are counted,
     * not thrown, so teardown always completes. Idempotent.
     */
    async stop() {
        if (!this.running)
            return;
        this.running = false;
        this.session++;
        this.starting = null;
        for (const link of Array.from(this.live.values()))
            this.owner.close(link);
        // W5 P3: a native stop that never settles must not hang teardown (or the app's start/setMeshEnabled).
        const outcome = await this.settleWithin(() => this.plugin.stop(), this.stopTimeoutMs);
        if (outcome === "timeout")
            this.c.stopTimeout++;
        else if (outcome === "error")
            this.c.plugin++;
        await this.removeListeners();
    }
    /** Run `start` and wait at most `ms` (on the injected clock) for it to settle. */
    settleWithin(start, ms) {
        return new Promise((resolve) => {
            let done = false;
            const finish = (r) => {
                if (done)
                    return;
                done = true;
                cancel();
                resolve(r);
            };
            const cancel = this.env.schedule(() => finish("timeout"), ms);
            try {
                Promise.resolve(start()).then(() => finish("ok"), () => finish("error"));
            }
            catch {
                finish("error");
            }
        });
    }
    /** Subscribe to radio state reports. Returns an unsubscribe function. */
    onState(cb) {
        this.stateCbs.add(cb);
        return () => {
            this.stateCbs.delete(cb);
        };
    }
    stats() {
        const c = this.c;
        return {
            running: this.running,
            state: this.state,
            links: this.live.size,
            opened: c.opened,
            closed: c.closed,
            packetsIn: c.packetsIn,
            packetsOut: c.packetsOut,
            bytesIn: c.bytesIn,
            bytesOut: c.bytesOut,
            dropped: {
                duplicateOpen: c.duplicateOpen,
                overCap: c.overCap,
                badEvent: c.badEvent,
                unknownLink: c.unknownLink,
                oversize: c.oversize,
                badBase64: c.badBase64,
                sendFailed: c.sendFailed,
                sendClosed: c.sendClosed,
                notPoweredOn: c.notPoweredOn,
                afterStop: c.afterStop,
            },
            errors: { callback: c.callback, attach: c.attach, plugin: c.plugin, stopTimeout: c.stopTimeout },
        };
    }
    /** Live links, in open order. */
    links() {
        return Array.from(this.live.values(), (l) => ({
            id: l.id,
            linkId: l.linkId,
            mtu: l.mtu,
            role: l.role,
            openedAt: l.openedAt,
        }));
    }
    // ─── session ──────────────────────────────────────────────────────────
    async run(session) {
        const guard = (fn) => (e) => {
            if (session !== this.session) {
                this.c.afterStop++; // stop (or a restart) has begun: native events for the old session are ignored
                return;
            }
            try {
                fn(e);
            }
            catch {
                // Unreachable by design (every handler validates first); a listener must never throw into native.
                this.c.badEvent++;
            }
        };
        try {
            this.handles.push(this.plugin.addListener("linkOpen", guard((e) => this.handleOpen(e))));
            this.handles.push(this.plugin.addListener("packet", guard((e) => this.handlePacket(e))));
            this.handles.push(this.plugin.addListener("linkClosed", guard((e) => this.handleClosed(e))));
            this.handles.push(this.plugin.addListener("state", guard((e) => this.handleState(e))));
            await Promise.all(this.handles);
        }
        catch (err) {
            await this.abort(session);
            throw err;
        }
        if (session !== this.session)
            throw new Error("BleLinkManager: stopped before start completed");
        let result;
        try {
            result = await this.plugin.start({
                serviceUuid: this.serviceUuid,
                characteristicUuid: this.characteristicUuid,
                maxLinks: this.maxLinks,
            });
        }
        catch (err) {
            await this.abort(session);
            throw err;
        }
        if (session !== this.session)
            throw new Error("BleLinkManager: stopped before start completed");
        let state = "unsupported";
        if (isRecord(result) && isBleState(result.state))
            state = result.state;
        else
            this.c.badEvent++; // a malformed start result reads as "nothing works"
        this.setState(state);
        return state;
    }
    async abort(session) {
        if (session !== this.session)
            return;
        this.running = false;
        this.session++;
        this.starting = null;
        await this.removeListeners();
    }
    async removeListeners() {
        const handles = this.handles;
        this.handles = [];
        await Promise.all(handles.map(async (h) => {
            try {
                const handle = await h;
                await handle.remove();
            }
            catch {
                this.c.plugin++;
            }
        }));
    }
    // ─── plugin events ────────────────────────────────────────────────────
    handleOpen(e) {
        if (!isRecord(e) || !validLinkId(e.linkId)) {
            this.c.badEvent++;
            return;
        }
        const linkId = e.linkId;
        if (this.live.has(linkId)) {
            this.c.duplicateOpen++;
            return;
        }
        if (this.live.size >= this.maxLinks) {
            this.c.overCap++;
            this.pluginClose(linkId);
            return;
        }
        if (this.state !== "poweredOn") {
            // Q7: a link cannot be up while the radio is not; refuse it rather than attach a ghost.
            this.c.notPoweredOn++;
            this.pluginClose(linkId);
            return;
        }
        const role = e.role === "central" || e.role === "peripheral" ? e.role : null;
        const link = new BleLink(linkId, clampMtu(e.mtu), role, this.env.now(), this.owner);
        this.live.set(linkId, link);
        this.c.opened++;
        try {
            this.router.attach(link);
        }
        catch {
            this.c.attach++;
            link.closed = true;
            this.live.delete(linkId);
            this.pluginClose(linkId);
        }
    }
    handlePacket(e) {
        if (!isRecord(e) || typeof e.linkId !== "string") {
            this.c.badEvent++;
            return;
        }
        const link = this.live.get(e.linkId);
        if (!link) {
            this.c.unknownLink++;
            return;
        }
        const data = e.data;
        if (typeof data !== "string") {
            this.c.badBase64++;
            return;
        }
        // Bound the work before decoding: padded base64 of `mtu` bytes is 4·⌈mtu/3⌉ characters.
        if (data.length > 4 * Math.ceil(link.mtu / 3)) {
            this.c.oversize++;
            return;
        }
        let bytes;
        try {
            bytes = base64Decode(data);
        }
        catch {
            this.c.badBase64++;
            return;
        }
        if (bytes.length > link.mtu) {
            this.c.oversize++;
            return;
        }
        this.c.packetsIn++;
        this.c.bytesIn += bytes.length;
        link.deliver(bytes);
    }
    handleClosed(e) {
        if (!isRecord(e) || typeof e.linkId !== "string") {
            this.c.badEvent++;
            return;
        }
        const link = this.live.get(e.linkId);
        // Not live: we closed it ourselves first, or native never opened it. Either way, nothing to do.
        if (link)
            this.teardown(link);
    }
    handleState(e) {
        if (!isRecord(e) || !isBleState(e.state)) {
            this.c.badEvent++;
            return;
        }
        this.setState(e.state);
    }
    setState(state) {
        this.state = state;
        if (state !== "poweredOn") {
            for (const link of Array.from(this.live.values()))
                this.teardown(link);
        }
        for (const cb of Array.from(this.stateCbs)) {
            try {
                cb(state);
            }
            catch {
                this.c.callback++;
            }
        }
    }
    // ─── links ────────────────────────────────────────────────────────────
    /** Local teardown: forget the link, fire its onClose subscribers, detach it. No plugin call. */
    teardown(link) {
        if (link.closed)
            return;
        link.closed = true;
        if (this.live.get(link.linkId) === link)
            this.live.delete(link.linkId);
        this.c.closed++;
        link.fireClose();
        try {
            this.router.detach(link.id);
        }
        catch {
            this.c.callback++;
        }
    }
    sendPacket(link, packet) {
        if (link.closed || !this.running) {
            this.c.sendClosed++;
            return;
        }
        const data = base64Encode(packet);
        try {
            const r = this.plugin.send({ linkId: link.linkId, data });
            if (isThenable(r)) {
                r.then(undefined, () => {
                    this.c.sendFailed++;
                });
            }
        }
        catch {
            this.c.sendFailed++;
            return;
        }
        this.c.packetsOut++;
        this.c.bytesOut += packet.length;
    }
    pluginClose(linkId) {
        try {
            const r = this.plugin.close({ linkId });
            if (isThenable(r)) {
                r.then(undefined, () => {
                    this.c.plugin++;
                });
            }
        }
        catch {
            this.c.plugin++;
        }
    }
}
// The base64 helpers live in ../bytes (shared with signal.ts); re-exported here so the public API is unchanged.
export { Base64Error, base64Decode, base64Encode } from "../bytes.js";
