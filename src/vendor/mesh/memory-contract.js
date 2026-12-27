/**
 * The memory-only contract (plan §11.1, RedTeam condition 6), as numbers.
 *
 * Every piece of mesh state is held in memory and is bounded: the values here
 * are read from the constants the code actually uses, and
 * test/p3a-memory.test.ts pins each of them literally, so changing any cap or
 * TTL fails a test and shows up as a review event. Nothing here is persisted.
 */
import { DEFAULT_COURIER_LIMITS } from "./courier.js";
import { DEFAULT_REASSEMBLER_LIMITS } from "./fragment.js";
import { RTC_NONCE_CAPACITY, RTC_OUTSTANDING_OFFERS } from "./rtc-signal.js";
import { DEFAULT_SEEN_CAPACITY, DEFAULT_SEEN_TTL_MS } from "./seen.js";
import { EMITTED_IDS_CAPACITY } from "./transport.js";
export const MESH_MEMORY_CONTRACT = Object.freeze({
    storage: "memory-only",
    courierMaxAgeSec: DEFAULT_COURIER_LIMITS.maxAgeSec,
    ownPool: Object.freeze({ frames: DEFAULT_COURIER_LIMITS.ownFrames, bytes: DEFAULT_COURIER_LIMITS.ownBytes }),
    relayedPool: Object.freeze({
        frames: DEFAULT_COURIER_LIMITS.relayedFrames,
        bytes: DEFAULT_COURIER_LIMITS.relayedBytes,
        maxShare: DEFAULT_COURIER_LIMITS.maxShare,
    }),
    reassembly: Object.freeze({
        maxGroups: DEFAULT_REASSEMBLER_LIMITS.maxGroups,
        timeoutMs: DEFAULT_REASSEMBLER_LIMITS.timeoutMs,
        maxBufferedBytes: DEFAULT_REASSEMBLER_LIMITS.maxBufferedBytes,
    }),
    seenSet: Object.freeze({ capacity: DEFAULT_SEEN_CAPACITY, ttlMs: DEFAULT_SEEN_TTL_MS }),
    emittedIds: EMITTED_IDS_CAPACITY,
    rtcNonces: RTC_NONCE_CAPACITY,
    rtcOutstandingOffers: RTC_OUTSTANDING_OFFERS,
});
