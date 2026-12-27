/**
 * Data-channel links — a MeshLink over a peer-to-peer data channel (plan §5).
 *
 * This file never creates a peer connection and never names the browser's
 * peer-connection or data-channel globals, not even in types or comments: the
 * AgentNet web-chat boundary gate bans them by name, and the web chat imports
 * this package. One separately reviewed web-chat file builds the connection
 * (host candidates only, no ICE servers) and hands its channel to
 * `createRtcLink`, which needs only the structural surface `DataChannelLike`.
 *
 * Behaviour:
 * - `binaryType` is set to "arraybuffer" on creation.
 * - Sends are dropped (and counted) unless `readyState` is "open", and when
 *   `bufferedAmount + packet` would pass `maxBufferedBytes` (backpressure: the
 *   router's egress budget and fair queues are the real limiters, so a slow
 *   channel sheds load instead of growing an unbounded browser buffer).
 * - Inbound ArrayBuffer / Uint8Array messages go to onPacket; strings, other
 *   types and messages over the MTU are dropped and counted.
 * - The channel's "close" or "error" event, or `close()`, fires onClose
 *   exactly once and removes every listener this link added.
 *
 * Attach the link to a router once it is open (`onOpen`): a router attached
 * earlier still works, but its first HELLOs are dropped until the retry after
 * the channel opens.
 */
import { MIN_MTU } from "../fragment.js";
export const DEFAULT_RTC_MTU = 16384;
/** Matches the `max-message-size` that `sdpFromSignal` advertises. */
export const MAX_RTC_MTU = 262144;
export const DEFAULT_RTC_MAX_BUFFERED_BYTES = 1024 * 1024;
function isRecord(x) {
    return typeof x === "object" && x !== null;
}
/** Wrap an open or opening data channel as a MeshLink of kind "rtc". */
export function createRtcLink(channel, opts) {
    const id = opts.id;
    const mtu = opts.mtu ?? DEFAULT_RTC_MTU;
    const maxBufferedBytes = opts.maxBufferedBytes ?? DEFAULT_RTC_MAX_BUFFERED_BYTES;
    if (typeof id !== "string" || id.length === 0)
        throw new RangeError("createRtcLink: id must be a non-empty string");
    if (!Number.isInteger(mtu) || mtu < MIN_MTU || mtu > MAX_RTC_MTU) {
        throw new RangeError(`createRtcLink: mtu must be an integer in [${MIN_MTU}, ${MAX_RTC_MTU}]`);
    }
    if (!Number.isInteger(maxBufferedBytes) || maxBufferedBytes < mtu) {
        throw new RangeError("createRtcLink: maxBufferedBytes must be an integer >= mtu");
    }
    const packetCbs = [];
    const closeCbs = [];
    let openCbs = [];
    let closed = false;
    const s = {
        packetsIn: 0,
        packetsOut: 0,
        bytesIn: 0,
        bytesOut: 0,
        notOpen: 0,
        backpressure: 0,
        closedDrops: 0,
        sendFailed: 0,
        string: 0,
        unsupported: 0,
        oversize: 0,
        callback: 0,
        close: 0,
    };
    const safe = (cb) => {
        try {
            cb();
        }
        catch {
            s.callback++;
        }
    };
    const isOpen = () => !closed && channel.readyState === "open";
    const onOpenEvent = () => {
        if (closed)
            return;
        const cbs = openCbs;
        openCbs = [];
        for (const cb of cbs)
            safe(cb);
    };
    const onMessageEvent = (ev) => {
        if (closed)
            return;
        const data = isRecord(ev) ? ev.data : undefined;
        let bytes;
        if (typeof data === "string") {
            s.string++;
            return;
        }
        else if (data instanceof ArrayBuffer) {
            bytes = new Uint8Array(data);
        }
        else if (data instanceof Uint8Array) {
            bytes = data.slice(); // the sender's buffer is not ours to keep
        }
        else {
            s.unsupported++;
            return;
        }
        if (bytes.length > mtu) {
            s.oversize++;
            return;
        }
        s.packetsIn++;
        s.bytesIn += bytes.length;
        for (const cb of packetCbs.slice())
            safe(() => cb(bytes));
    };
    const finish = () => {
        if (closed)
            return;
        closed = true;
        openCbs = [];
        channel.removeEventListener("open", onOpenEvent);
        channel.removeEventListener("message", onMessageEvent);
        channel.removeEventListener("close", onCloseEvent);
        channel.removeEventListener("error", onErrorEvent);
        for (const cb of closeCbs.slice())
            safe(cb);
    };
    const closeChannel = () => {
        try {
            channel.close();
        }
        catch {
            s.close++;
        }
    };
    function onCloseEvent() {
        finish();
    }
    function onErrorEvent() {
        if (closed)
            return;
        finish();
        closeChannel();
    }
    channel.binaryType = "arraybuffer";
    if (channel.readyState === "closing" || channel.readyState === "closed") {
        closed = true;
    }
    else {
        channel.addEventListener("open", onOpenEvent);
        channel.addEventListener("message", onMessageEvent);
        channel.addEventListener("close", onCloseEvent);
        channel.addEventListener("error", onErrorEvent);
    }
    const link = {
        id,
        mtu,
        kind: "rtc",
        get ready() {
            return isOpen();
        },
        send(packet) {
            if (packet.length > mtu) {
                throw new RangeError(`rtc link ${id}: packet of ${packet.length} bytes exceeds mtu ${mtu}`);
            }
            if (closed) {
                s.closedDrops++;
                return;
            }
            if (channel.readyState !== "open") {
                s.notOpen++;
                return;
            }
            if (channel.bufferedAmount + packet.length > maxBufferedBytes) {
                s.backpressure++;
                return;
            }
            try {
                // A copy on a plain ArrayBuffer: what the channel's send accepts, and immune to later mutation.
                channel.send(new Uint8Array(packet));
            }
            catch {
                s.sendFailed++;
                return;
            }
            s.packetsOut++;
            s.bytesOut += packet.length;
        },
        onPacket(cb) {
            packetCbs.push(cb);
        },
        onClose(cb) {
            if (closed) {
                // Closed before this subscriber arrived (e.g. created on a dead channel):
                // tell it on a microtask, after a router's attach has finished registering.
                Promise.resolve().then(() => safe(cb));
                return;
            }
            closeCbs.push(cb);
        },
        onOpen(cb) {
            if (closed)
                return;
            if (channel.readyState === "open")
                safe(cb);
            else
                openCbs.push(cb);
        },
        close(reason) {
            void reason; // accepted for the MeshLink contract; a data channel has no close reason field
            if (closed)
                return;
            finish();
            closeChannel();
        },
        stats() {
            return {
                packetsIn: s.packetsIn,
                packetsOut: s.packetsOut,
                bytesIn: s.bytesIn,
                bytesOut: s.bytesOut,
                dropped: {
                    notOpen: s.notOpen,
                    backpressure: s.backpressure,
                    closed: s.closedDrops,
                    sendFailed: s.sendFailed,
                    string: s.string,
                    unsupported: s.unsupported,
                    oversize: s.oversize,
                },
                errors: { callback: s.callback, close: s.close },
            };
        },
    };
    return link;
}
