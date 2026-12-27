// @uuaid/pillar-mesh — public surface (P1a: transport-agnostic mesh core, no crypto).
// See docs/PILLAR-MESH-PLAN.md §3 (wire format, router) and §6.1 (acceptance).
//
// MEMORY-ONLY CONTRACT (plan §11.1, RedTeam condition 6). All mesh state lives
// in memory only: courier pools, reassembly buffers, seen sets, rate limiters,
// links, and the `_rtc` nonce and offer tables. Nothing is written to any
// browser or device storage, and nothing persists across a reload or an app
// restart. DIRECT bodies are sealed to their recipient (seal.ts), so what a
// node carries for others is ciphertext it cannot open. MESH_MEMORY_CONTRACT
// below pins the TTL and the byte and entry caps; test/p3a-memory.test.ts pins
// every value, so any change is a visible review event.
/** Protocol generation of `pillar-mesh/N`; equals the frame `version` byte. */
export const MESH_PROTOCOL_VERSION = 1;
export { realEnv } from "./env.js";
export { BUCKETS, DEDUPE_KEY_BYTES, FRAME_ID_BYTES, FRAME_VERSION, FrameType, HEADER, ISSUED_AT_MAX_AGE_SEC, ISSUED_AT_MAX_FUTURE_SEC, MAX_BODY, MAX_TTL, MeshDecodeError, bucketFor, decodeFrame, dedupeKey, encodeFrame, isFrameType, isLinkLocal, newFrameParams, } from "./frame.js";
export { DEFAULT_REASSEMBLER_LIMITS, FRAGMENT_HEADER, GROUP_ID_BYTES, MAX_FRAGMENTS, MIN_MTU, MeshFragmentError, PACKET_FRAGMENT, PACKET_WHOLE, Reassembler, maxFrameBytesForMtu, packetCount, packetize, } from "./fragment.js";
export { DEFAULT_SEEN_CAPACITY, DEFAULT_SEEN_TTL_MS, SeenSet } from "./seen.js";
export { MESH_MEMORY_CONTRACT } from "./memory-contract.js";
export { Courier, DEFAULT_COURIER_LIMITS, INVENTORY_MAX, INVENTORY_PREFIX_BYTES, OWN_ORIGIN, } from "./courier.js";
export { TokenBucket } from "./ratelimit.js";
export { DEFAULT_EGRESS_LIMITS, EgressBudget } from "./egress.js";
export { createMemoryLinkPair } from "./links/memory.js";
export { DEFAULT_DEAD_MS, DEFAULT_FLOOD_WINDOWS, DEFAULT_OPEN_BUDGET, OPEN_QUEUE_PER_LINK, OPEN_QUEUE_TOTAL, DEFAULT_HELLO_TIMING, DEFAULT_INVENTORY_INTERVAL_MS, DEFAULT_KEEPALIVE_MS, DEFAULT_MAX_LINKS, DEFAULT_RELAY_QUEUE_LIMIT, DEFAULT_SERVE_WINDOW_MS, INVENTORY_SILENT_ROUNDS, LINK_NONCE_BYTES, MAX_ANNOUNCE_TTL, MAX_SERVES_PER_LINK, MeshRouter, NODE_TAG_BYTES, } from "./router.js";
export { DIRECT_EPK_BYTES, DIRECT_IV_BYTES, DIRECT_TAG_BYTES, MESH_AAD_PREFIX, MIN_DIRECT_BODY, MeshTooLargeError, isEnvelopeShaped, directBodyToEnc, meshAad, openDirectWith, sealDirect, } from "./seal.js";
export { EMITTED_IDS_CAPACITY, MeshTransport, authenticateEnvelope, } from "./transport.js";
export { base64Decode, base64Encode, Base64Error, BLE_MAX_MTU, BLE_MIN_MTU, BleLinkManager, DEFAULT_BLE_MAX_LINKS, } from "./links/ble.js";
export { createRtcLink, DEFAULT_RTC_MAX_BUFFERED_BYTES, DEFAULT_RTC_MTU, MAX_RTC_MTU, } from "./links/rtc.js";
export { RTC_CHANNEL_LABEL, RTC_CLOSE_REASONS, RTC_CONNECT_TIMEOUT_MS, RTC_GATHER_TIMEOUT_MS, RTC_PENDING_PER_COUNTERPART, RtcConnector, } from "./links/rtc-connector.js";
export { buildRtcAnswer, buildRtcClose, buildRtcOffer, newRtcId, RTC_ID_BYTES, RTC_NONCE_CAPACITY, RTC_OUTSTANDING_OFFERS, RTC_SIGNAL_MAX_SKEW_SEC, RTC_SIGNAL_REJECTIONS, RTC_SIGNAL_TTL_SEC, RTC_SIGNAL_VERSION, RtcSignalGuard, } from "./rtc-signal.js";
export { decodeSignal, encodeSignal, MAX_SIGNAL_CANDIDATES, PWD_MAX, PWD_MIN, sdpFromSignal, SIGNAL_VERSION, SignalError, signalFromSdp, UFRAG_MAX, UFRAG_MIN, } from "./signal.js";
