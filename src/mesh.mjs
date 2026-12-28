/**
 * mesh.mjs — Universal Pillar Bluetooth LE & Wi-Fi / LAN Mesh Engine (`@uuaid/pillar-os/mesh`)
 *
 * Pure zero-`node:*` ESM: runs identically in mobile browsers (iOS Safari, Android Chrome),
 * Capacitor iOS/Android apps (`PillarBle`), desktop browsers, Workers, Linux VMs, Raspberry Pi /
 * ARM64 SBCs, macOS, Windows, and Linux Node 22+ hosts.
 *
 * Implements `docs/PILLAR-MESH-PLAN.md` (`pillar-mesh/1` Colonnade):
 * - Bluetooth LE: GATT service `46F5640B-CDF5-4916-81C3-FEDB4F38F014` & characteristic
 *   `51B9AC7A-B519-4652-B00F-8BE57526A1FC` via `BleLinkManager` (native Capacitor `PillarBle`,
 *   Web Bluetooth Central, or injected host `BlePluginLike`).
 * - Wi-Fi / LAN Mesh (3 out-of-the-box link modes, all sharing one `MeshRouter` + 24h Courier):
 *   1. `connectWifiHub(originOrWsUrl)`: HTTP binary packet relay (`/pillar-mesh/1`, CSP `'self'`
 *      compatible in 100% of browsers including iOS Safari!) or RFC 6455 binary WebSocket (`ws://`/`wss://`).
 *   2. `connectWifiRtcPeer(uuaid)` / `handleRtcSignal(from, payload)`: `RtcConnector` + `RtcSignalGuard`
 *      LAN-only WebRTC DataChannel (`iceServers: []`, survives internet unplugging).
 *   3. `createOfflineWifiOffer()` / `acceptOfflineWifiOffer(code)` / `completeOfflineWifiAnswer(sid, code)`:
 *      Zero-internet serverless Wi-Fi P2P handshake using compact QR/copy-paste signals (`encodeSignal`).
 * - Strict security invariants: OFF by default; RAM-only (`MESH_MEMORY_CONTRACT`); private seed never
 *   enters `MeshTransport`; outer `DIRECT` X25519+HKDF+AES-256-GCM seal hides social graph on air;
 *   inbound envelopes verified and marked `untrusted-external-data`.
 */
import { openPayload } from "@uuaid/pillar-client/e2e";
import { decryptDetailed, seal } from "@uuaid/pillar-client/envelope";
import { newAck, newMessage, newReply, newRequest } from "@uuaid/pillar-client/convention";
import {
  assertBrowserSafeOrigin,
  MAX_AGENTNET_RESPONSE_BYTES,
  readBoundedBytes,
  sanitizeInboundAgentMessage,
  verifyAgentNetTransportKey,
} from "./agentnet-browser.mjs";
import {
  createWebBluetoothBlePlugin,
  detectCapacitorPillarBle,
  isWebBluetoothSupported,
  MESH_CHARACTERISTIC_UUID,
  MESH_CHARACTERISTIC_UUID_LOWER,
  MESH_SERVICE_UUID,
  MESH_SERVICE_UUID_LOWER,
} from "./mesh-ble-web.mjs";
import { createLanPeerConnection, isWebRtcLanSupported } from "./mesh-rtc-lan.mjs";
import {
  authenticateEnvelope,
  base64Decode,
  base64Encode,
  BleLinkManager,
  createMemoryLinkPair,
  createRtcLink,
  decodeSignal,
  DEFAULT_BLE_MAX_LINKS,
  DEFAULT_RTC_MTU,
  encodeSignal,
  ISSUED_AT_MAX_AGE_SEC,
  ISSUED_AT_MAX_FUTURE_SEC,
  MESH_MEMORY_CONTRACT,
  MESH_PROTOCOL_VERSION,
  MeshRouter,
  MeshTransport,
  realEnv,
  RTC_CHANNEL_LABEL,
  RTC_GATHER_TIMEOUT_MS,
  RtcConnector,
  RtcSignalGuard,
  sdpFromSignal,
  SeenSet,
  signalFromSdp,
} from "./vendor/mesh/index.js";

export {
  authenticateEnvelope,
  base64Decode,
  base64Encode,
  BleLinkManager,
  createLanPeerConnection,
  createMemoryLinkPair,
  createRtcLink,
  createWebBluetoothBlePlugin,
  decodeSignal,
  DEFAULT_BLE_MAX_LINKS,
  DEFAULT_RTC_MTU,
  detectCapacitorPillarBle,
  encodeSignal,
  isWebBluetoothSupported,
  isWebRtcLanSupported,
  MESH_CHARACTERISTIC_UUID,
  MESH_CHARACTERISTIC_UUID_LOWER,
  MESH_MEMORY_CONTRACT,
  MESH_PROTOCOL_VERSION,
  MESH_SERVICE_UUID,
  MESH_SERVICE_UUID_LOWER,
  MeshRouter,
  MeshTransport,
  realEnv,
  RTC_CHANNEL_LABEL,
  RtcConnector,
  RtcSignalGuard,
  sdpFromSignal,
  signalFromSdp,
};

export const WIFI_MESH_MULTICAST_GROUP = "239.255.77.80";
export const WIFI_MESH_UDP_PORT = 47780;
export const WIFI_MESH_HTTP_PATH = "/pillar-mesh/1";

/** Inspect current device/runtime and report supported Pillar Bluetooth & Wi-Fi mesh transports. */
export function detectDeviceMeshCapabilities() {
  const hasWindow = typeof globalThis.window !== "undefined" && typeof globalThis.document !== "undefined";
  const hasNode = typeof globalThis.process === "object" && Boolean(globalThis.process?.versions?.node);
  const capBle = Boolean(detectCapacitorPillarBle());
  const ua = typeof globalThis.navigator?.userAgent === "string" ? globalThis.navigator.userAgent : "";
  const isMobileUa = /Android|iPhone|iPad|iPod|Mobile/i.test(ua);

  let deviceClass = "universal-esm";
  if (capBle) deviceClass = "mobile-capacitor";
  else if (hasWindow && isMobileUa) deviceClass = "mobile-browser";
  else if (hasWindow) deviceClass = "desktop-browser";
  else if (hasNode) deviceClass = "node-device";

  return {
    deviceClass,
    protocol: `pillar-mesh/${MESH_PROTOCOL_VERSION}`,
    gattServiceUuid: MESH_SERVICE_UUID,
    gattCharacteristicUuid: MESH_CHARACTERISTIC_UUID,
    platform: hasNode ? globalThis.process.platform : hasWindow ? "web" : "worker",
    arch: hasNode ? globalThis.process.arch : "universal",
    transports: {
      bluetoothCapacitorDualRole: capBle,
      bluetoothWebCentral: isWebBluetoothSupported(),
      wifiWebRtcLan: isWebRtcLanSupported(),
      wifiHttpRelay: typeof globalThis.fetch === "function",
      wifiWebSocket: typeof globalThis.WebSocket === "function",
      wifiUdpMulticast: hasNode,
      agentnetMiniBrowser: typeof globalThis.fetch === "function",
    },
  };
}

function isExactLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]" || hostname === "::1";
}

function assertPermittedMeshHubUrl(
  targetUrl,
  { permittedOrigins = null, allowLoopbackInTests = false } = {},
) {
  const parsed = new URL(String(targetUrl));
  if (parsed.username || parsed.password) {
    throw new Error("MESH_EGRESS_BLOCKED: Credentials in URL are forbidden");
  }
  const currentOrigin = typeof globalThis.location?.origin === "string" ? globalThis.location.origin : null;
  const normalizedHttpOrigin =
    parsed.protocol === "ws:"
      ? `http://${parsed.host}`
      : parsed.protocol === "wss:"
        ? `https://${parsed.host}`
        : parsed.origin;
  const isSameOrigin = Boolean(currentOrigin && normalizedHttpOrigin === currentOrigin);
  if (isSameOrigin) {
    return parsed;
  }
  const loopback = isExactLoopbackHost(parsed.hostname);
  if (parsed.protocol !== "https:" && parsed.protocol !== "wss:") {
    if (!(allowLoopbackInTests && (parsed.protocol === "http:" || parsed.protocol === "ws:") && loopback)) {
      throw new Error(`MESH_EGRESS_BLOCKED: Cross-origin Wi-Fi mesh hubs require HTTPS/WSS (got ${parsed.protocol}//${parsed.host})`);
    }
  }
  if (loopback && !allowLoopbackInTests) {
    throw new Error("MESH_EGRESS_BLOCKED: Loopback Wi-Fi mesh hubs are blocked outside same-origin or tests");
  }
  if (Array.isArray(permittedOrigins)) {
    const allowedSet = new Set(permittedOrigins.map((o) => new URL(o).origin));
    if (currentOrigin) allowedSet.add(currentOrigin);
    if (!allowedSet.has(normalizedHttpOrigin)) {
      throw new Error(`MESH_ORIGIN_NOT_PERMITTED: Origin ${normalizedHttpOrigin} is not in permittedOrigins`);
    }
  }
  return parsed;
}

/**
 * HTTP binary packet `MeshLink` (`/pillar-mesh/1/session`, `/tx`, `/rx`).
 * Works in 100% of mobile & desktop browsers (including iOS Safari!) under strict `CSP connect-src 'self'`.
 */
export async function createHttpRelayMeshLink({
  hubOrigin,
  pathPrefix = WIFI_MESH_HTTP_PATH,
  mtu = 16384,
  pollIntervalMs = 250,
  permittedOrigins = null,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== "function") throw new Error("MESH_HTTP_FETCH_UNAVAILABLE");
  const cleanOrigin = String(hubOrigin).replace(/\/+$/, "");
  const cleanPrefix = pathPrefix.startsWith("/") ? pathPrefix.replace(/\/+$/, "") : `/${pathPrefix}`;
  assertPermittedMeshHubUrl(`${cleanOrigin}${cleanPrefix}/session`, {
    permittedOrigins,
    allowLoopbackInTests,
  });

  const openRes = await fetchImpl(`${cleanOrigin}${cleanPrefix}/session`, {
    method: "POST",
    credentials: "omit",
    redirect: "error",
  });
  if (!openRes.ok) {
    throw new Error(`MESH_WIFI_HUB_UNAVAILABLE: HTTP ${openRes.status} at ${cleanOrigin}${cleanPrefix}/session`);
  }
  const openRaw = new TextDecoder("utf-8").decode(await readBoundedBytes(openRes, MAX_AGENTNET_RESPONSE_BYTES));
  const { sessionId, mtu: serverMtu } = JSON.parse(openRaw);
  if (typeof sessionId !== "string" || !/^[0-9a-f-]{16,64}$/i.test(sessionId)) {
    throw new Error("MESH_WIFI_HUB_BAD_SESSION");
  }
  const effectiveMtu = Math.min(mtu, Number.isInteger(serverMtu) && serverMtu >= 64 ? serverMtu : mtu);

  const packetCbs = [];
  const closeCbs = [];
  let closed = false;
  let timer = null;
  let polling = false;

  const fireClose = () => {
    if (closed) return;
    closed = true;
    if (timer) clearInterval(timer);
    timer = null;
    for (const cb of closeCbs.slice()) {
      try {
        cb();
      } catch {}
    }
  };

  const pollOnce = async () => {
    if (closed || polling) return;
    polling = true;
    try {
      const r = await fetchImpl(`${cleanOrigin}${cleanPrefix}/rx?sid=${encodeURIComponent(sessionId)}`, {
        method: "GET",
        credentials: "omit",
        redirect: "error",
      });
      if (r.status === 404 || r.status === 410) {
        fireClose();
        return;
      }
      if (!r.ok) return;
      const rxRaw = new TextDecoder("utf-8").decode(await readBoundedBytes(r, MAX_AGENTNET_RESPONSE_BYTES));
      const body = JSON.parse(rxRaw);
      for (const b64 of body.packets ?? []) {
        if (typeof b64 !== "string") continue;
        try {
          const pkt = base64Decode(b64);
          if (pkt.byteLength > 0 && pkt.byteLength <= effectiveMtu) {
            for (const cb of packetCbs.slice()) {
              try {
                cb(pkt);
              } catch {}
            }
          }
        } catch {}
      }
    } catch {
      // Transient Wi-Fi hiccup; router keepalive / dead-timer supervises liveness.
    } finally {
      polling = false;
    }
  };

  timer = setInterval(pollOnce, pollIntervalMs);
  timer.unref?.();
  void pollOnce();

  return {
    id: `wifi-http:${sessionId.slice(0, 16)}`,
    kind: "wifi-http",
    mtu: effectiveMtu,
    send(packet) {
      if (closed) return;
      if (packet.byteLength > effectiveMtu) {
        throw new RangeError(`wifi-http packet ${packet.byteLength} exceeds mtu ${effectiveMtu}`);
      }
      void fetchImpl(`${cleanOrigin}${cleanPrefix}/tx?sid=${encodeURIComponent(sessionId)}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ data: base64Encode(packet) }),
        credentials: "omit",
        redirect: "error",
      }).catch(() => {});
    },
    onPacket(cb) {
      packetCbs.push(cb);
    },
    onClose(cb) {
      closeCbs.push(cb);
    },
    close() {
      if (closed) return;
      void fetchImpl(`${cleanOrigin}${cleanPrefix}/session?sid=${encodeURIComponent(sessionId)}`, {
        method: "DELETE",
        credentials: "omit",
        redirect: "error",
      }).catch(() => {});
      fireClose();
    },
  };
}

/** RFC 6455 binary WebSocket `MeshLink` for Wi-Fi / LAN mesh peers. */
export async function createWebSocketMeshLink({
  wsUrl,
  mtu = 16384,
  connectTimeoutMs = 8_000,
  permittedOrigins = null,
  allowLoopbackInTests = false,
  WebSocketImpl = globalThis.WebSocket,
} = {}) {
  if (typeof WebSocketImpl !== "function") {
    throw new Error("MESH_WEBSOCKET_UNAVAILABLE: WebSocket global is not available");
  }
  const parsed = new URL(String(wsUrl));
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error(`MESH_WEBSOCKET_BAD_SCHEME: Expected ws: or wss: (got ${parsed.protocol})`);
  }
  assertPermittedMeshHubUrl(parsed.toString(), { permittedOrigins, allowLoopbackInTests });

  const ws = new WebSocketImpl(parsed.toString());
  ws.binaryType = "arraybuffer";

  await new Promise((resolveOpen, rejectOpen) => {
    const t = setTimeout(() => {
      try {
        ws.close();
      } catch {}
      rejectOpen(new Error("MESH_WEBSOCKET_TIMEOUT"));
    }, connectTimeoutMs);
    const onOpen = () => {
      clearTimeout(t);
      ws.removeEventListener?.("error", onErr);
      resolveOpen();
    };
    const onErr = () => {
      clearTimeout(t);
      ws.removeEventListener?.("open", onOpen);
      rejectOpen(new Error(`MESH_WEBSOCKET_CONNECT_FAILED: ${parsed.host}`));
    };
    if (typeof ws.addEventListener === "function") {
      ws.addEventListener("open", onOpen, { once: true });
      ws.addEventListener("error", onErr, { once: true });
    } else {
      ws.on("open", onOpen);
      ws.on("error", onErr);
    }
  });

  const packetCbs = [];
  const closeCbs = [];
  let closed = false;
  const rnd = new Uint8Array(8);
  globalThis.crypto.getRandomValues(rnd);
  let tag = "";
  for (const b of rnd) tag += b.toString(16).padStart(2, "0");

  const fireClose = () => {
    if (closed) return;
    closed = true;
    for (const cb of closeCbs.slice()) {
      try {
        cb();
      } catch {}
    }
  };

  const handleData = (raw) => {
    if (closed) return;
    let bytes = null;
    if (raw instanceof ArrayBuffer) bytes = new Uint8Array(raw);
    else if (ArrayBuffer.isView(raw)) bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    if (!bytes || bytes.byteLength === 0 || bytes.byteLength > mtu) return;
    for (const cb of packetCbs.slice()) {
      try {
        cb(bytes.slice());
      } catch {}
    }
  };

  if (typeof ws.addEventListener === "function") {
    ws.addEventListener("message", (ev) => handleData(ev.data));
    ws.addEventListener("close", fireClose);
    ws.addEventListener("error", fireClose);
  } else {
    ws.on("message", (data, isBinary) => {
      if (isBinary) handleData(data);
    });
    ws.on("close", fireClose);
    ws.on("error", fireClose);
  }

  return {
    id: `wifi-ws:${tag}`,
    kind: "wifi-ws",
    mtu,
    send(packet) {
      if (closed || ws.readyState !== 1) return;
      if (packet.byteLength > mtu) throw new RangeError(`wifi-ws packet ${packet.byteLength} exceeds mtu ${mtu}`);
      try {
        ws.send(packet);
      } catch {}
    },
    onPacket(cb) {
      packetCbs.push(cb);
    },
    onClose(cb) {
      closeCbs.push(cb);
    },
    close() {
      if (closed) return;
      try {
        ws.close();
      } catch {}
      fireClose();
    },
  };
}

async function waitForIceGathering(pc, timeoutMs = RTC_GATHER_TIMEOUT_MS) {
  if (pc.iceGatheringState === "complete") return;
  await new Promise((resolveGather, rejectGather) => {
    const t = setTimeout(() => {
      pc.removeEventListener("icegatheringstatechange", onState);
      rejectGather(new Error("MESH_WIFI_ICE_GATHER_TIMEOUT"));
    }, timeoutMs);
    function onState() {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(t);
        pc.removeEventListener("icegatheringstatechange", onState);
        resolveGather();
      }
    }
    pc.addEventListener("icegatheringstatechange", onState);
  });
}

/**
 * Create a unified Pillar Bluetooth LE + Wi-Fi / LAN Mesh node for an awakened citizen identity.
 * OFF by default until `await mesh.start(...)` is called.
 */
export function createPillarMeshNode({
  identity,
  blePlugin = null,
  maxBleLinks = DEFAULT_BLE_MAX_LINKS,
  authorizedRtcPeers = null,
  permittedOrigins = null,
  createPeerConnectionImpl = createLanPeerConnection,
  env = realEnv(),
  fetchImpl = null,
  WebSocketImpl = null,
  allowLoopbackInTests = false,
} = {}) {
  if (!identity?.uuaid || !identity?.publicKeyHex || !identity?.seedHex) {
    throw new Error("MESH_IDENTITY_REQUIRED: Pass a citizen identity to createPillarMeshNode");
  }

  // RedTeam P3 condition 5: MeshTransport receives ONLY { uuaid, publicKeyHex } — private seed stays sealed in closure!
  const publicIdentity = Object.freeze({
    uuaid: identity.uuaid,
    publicKeyHex: identity.publicKeyHex,
  });
  const privateRef = { uuaid: identity.uuaid, publicKeyHex: identity.publicKeyHex, seedHex: identity.seedHex };

  let transport = null;
  let bleManager = null;
  let activeBlePlugin = null;
  let rtcGuard = null;
  let rtcConnector = null;
  let running = false;
  let bleState = "off";

  const attachedWifiLinks = new Map();
  const pendingOfflineOffers = new Map();
  const openPcs = new Set();
  let airgapBleOnly = false;
  const OFFLINE_OFFER_TTL_MS = 5 * 60_000;
  const ENVELOPE_SEEN_TTL_MS = (ISSUED_AT_MAX_AGE_SEC + ISSUED_AT_MAX_FUTURE_SEC) * 1000;
  const newPeerConnection = () => {
    const pc = createPeerConnectionImpl();
    openPcs.add(pc);
    return pc;
  };
  const allowedRtcPeers = new Set(Array.isArray(authorizedRtcPeers) ? authorizedRtcPeers : []);
  const receivedMessages = [];
  const seenEnvelopeIds = new SeenSet({
    capacity: 4096,
    ttlMs: ENVELOPE_SEEN_TTL_MS,
    now: () => env.now(),
  });
  const inFlightEnvelopeIds = new Set();
  const messageListeners = new Set();
  const MAX_RECEIVED_BUFFER = 512;

  function pruneExpiredOfflineOffers() {
    const nowMs = env.now();
    for (const [sid, entry] of pendingOfflineOffers) {
      if (nowMs - entry.createdAt > OFFLINE_OFFER_TTL_MS) {
        pendingOfflineOffers.delete(sid);
        try {
          entry.pc.close();
        } catch {}
      }
    }
  }

  function ensureStarted() {
    if (!running || !transport) {
      throw new Error("MESH_NOT_RUNNING: Call await mesh.start() before using Bluetooth or Wi-Fi mesh links");
    }
  }

  function isEnvelopeCreatedAtFresh(createdAt) {
    if (createdAt === undefined || createdAt === null || createdAt === "") return true;
    const ts = typeof createdAt === "number" ? createdAt : Date.parse(String(createdAt));
    if (!Number.isFinite(ts)) return false;
    const nowMs = env.now();
    if (nowMs - ts > ISSUED_AT_MAX_AGE_SEC * 1000) return false;
    if (ts - nowMs > ISSUED_AT_MAX_FUTURE_SEC * 1000) return false;
    return true;
  }

  async function onInboundMeshEnvelope(envelope, ctx) {
    const envId = typeof envelope?.id === "string" ? envelope.id : "";
    if (!envId || seenEnvelopeIds.has(envId) || inFlightEnvelopeIds.has(envId)) return;
    if (!isEnvelopeCreatedAtFresh(envelope.createdAt)) return;
    inFlightEnvelopeIds.add(envId);
    try {
      const opened = await decryptDetailed(privateRef, envelope);
      seenEnvelopeIds.add(envId);
      // Automatically route `_rtc` LAN signaling envelopes if authorized!
      if (
        opened.payload &&
        typeof opened.payload === "object" &&
        "_rtc" in opened.payload &&
        rtcConnector
      ) {
        await rtcConnector.handle(opened.payload, { from: envelope.sender });
        return;
      }
      const sanitized = sanitizeInboundAgentMessage(envelope, opened.payload, {
        carrier: `mesh:${ctx.via}`,
        seq: null,
      });
      sanitized.meshFrameKey = ctx.key;
      receivedMessages.push(sanitized);
      if (receivedMessages.length > MAX_RECEIVED_BUFFER) {
        receivedMessages.shift();
      }
      for (const cb of Array.from(messageListeners)) {
        try {
          cb(sanitized);
        } catch {}
      }
    } catch {
      // Malformed inner ciphertext dropped cleanly; inFlightEnvelopeIds releases without poisoning seenEnvelopeIds.
    } finally {
      inFlightEnvelopeIds.delete(envId);
    }
  }

  async function start({
    bluetooth = true,
    rtcSignalingSend = null,
  } = {}) {
    if (running && transport) return status();

    transport = new MeshTransport({
      env,
      identity: publicIdentity,
      openSealed: (enc, opts) => openPayload(privateRef.seedHex, enc, opts),
    });
    transport.subscribe((envelope, ctx) => {
      void onInboundMeshEnvelope(envelope, ctx);
    });
    running = true;

    if (bluetooth) {
      activeBlePlugin = blePlugin ?? detectCapacitorPillarBle() ?? (isWebBluetoothSupported() ? createWebBluetoothBlePlugin() : null);
      if (activeBlePlugin) {
        bleManager = new BleLinkManager({
          plugin: activeBlePlugin,
          router: transport.router,
          env,
          serviceUuid: MESH_SERVICE_UUID,
          characteristicUuid: MESH_CHARACTERISTIC_UUID,
          maxLinks: maxBleLinks,
        });
        bleManager.onState((st) => {
          bleState = st;
        });
        const res = await bleManager.start();
        bleState = res.state;
      } else {
        bleState = "unsupported";
      }
    } else {
      bleState = "off";
    }

    if (typeof rtcSignalingSend === "function" && (isWebRtcLanSupported() || createPeerConnectionImpl !== createLanPeerConnection)) {
      rtcGuard = new RtcSignalGuard({
        env,
        isAuthorizedCounterpart: (uuaid) => allowedRtcPeers.has(uuaid),
      });
      rtcConnector = new RtcConnector({
        env,
        router: transport.router,
        guard: rtcGuard,
        createPeerConnection: createPeerConnectionImpl,
        send: rtcSignalingSend,
      });
    }

    return status();
  }

  async function stop() {
    running = false;
    bleState = "off";
    for (const [, entry] of pendingOfflineOffers) {
      try {
        (entry?.pc ?? entry).close();
      } catch {}
    }
    pendingOfflineOffers.clear();
    for (const pc of openPcs) {
      try {
        pc.close();
      } catch {}
    }
    openPcs.clear();

    for (const [, link] of attachedWifiLinks) {
      try {
        link.close();
      } catch {}
    }
    attachedWifiLinks.clear();

    if (rtcConnector) {
      try {
        rtcConnector.stop();
      } catch {}
      rtcConnector = null;
      rtcGuard = null;
    }
    if (bleManager) {
      try {
        await bleManager.stop();
      } catch {}
      bleManager = null;
    }
    activeBlePlugin = null;
    if (transport) {
      try {
        transport.close();
      } catch {}
      transport = null;
    }
    return status();
  }

  /** User-gesture Web Bluetooth pairing on Android Chrome / Desktop Chrome / Edge. */
  async function connectWebBluetoothPeer(opts = {}) {
    if (!running) await start({ bluetooth: true });
    if (!activeBlePlugin || typeof activeBlePlugin.connectPeer !== "function") {
      throw new Error(
        "WEB_BLUETOOTH_NOT_ACTIVE: Native Capacitor BLE scans automatically; Web Bluetooth manual pairing requires a Web Bluetooth browser",
      );
    }
    return activeBlePlugin.connectPeer(opts);
  }

  /** Attach any custom `MeshLink` (e.g., Node UDP Wi-Fi multicast link, memory simulation link, custom BLE bridge). */
  function attachCustomLink(link) {
    ensureStarted();
    if (airgapBleOnly && !String(link?.kind ?? "").startsWith("ble")) {
      throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Cannot attach non-Bluetooth link during BLE-only airgap drill");
    }
    transport.router.attach(link);
    attachedWifiLinks.set(link.id, link);
    link.onClose(() => {
      attachedWifiLinks.delete(link.id);
    });
    return { ok: true, linkId: link.id, kind: link.kind, mtu: link.mtu };
  }

  /** Connect to a local Wi-Fi Mesh Hub over HTTP (`/pillar-mesh/1`, CSP `'self'` safe) or WebSocket (`ws://`/`wss://`). */
  async function connectWifiHub(hubOriginOrWsUrl = null, opts = {}) {
    if (airgapBleOnly) {
      throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Cannot open Wi-Fi hub link during BLE-only airgap drill");
    }
    if (!running) await start({ bluetooth: false });
    const myTransport = transport;
    const effectiveFetch =
      fetchImpl ?? (typeof globalThis.fetch === "function" ? (...a) => globalThis.fetch(...a) : undefined);
    const effectiveWS = WebSocketImpl ?? globalThis.WebSocket;
    const target =
      hubOriginOrWsUrl ??
      (typeof globalThis.location?.origin === "string" ? globalThis.location.origin : "http://127.0.0.1:8788");
    const link =
      target.startsWith("ws://") || target.startsWith("wss://")
        ? await createWebSocketMeshLink({
            ...opts,
            wsUrl: target,
            WebSocketImpl: effectiveWS,
            permittedOrigins,
            allowLoopbackInTests,
          })
        : await createHttpRelayMeshLink({
            ...opts,
            hubOrigin: target,
            fetchImpl: effectiveFetch,
            permittedOrigins,
            allowLoopbackInTests,
          });
    if (!running || transport !== myTransport) {
      link.close();
      throw new Error("MESH_STOPPED: the mesh was stopped while the hub link was opening");
    }
    return attachCustomLink(link);
  }

  function authorizeRtcPeer(uuaid) {
    allowedRtcPeers.add(String(uuaid).trim().toLowerCase());
  }

  async function connectWifiRtcPeer(counterpartUuaid) {
    ensureStarted();
    if (!rtcConnector) {
      throw new Error("MESH_RTC_CONNECTOR_NOT_CONFIGURED: Pass rtcSignalingSend to mesh.start() or use createOfflineWifiOffer()");
    }
    authorizeRtcPeer(counterpartUuaid);
    return rtcConnector.connect(counterpartUuaid);
  }

  async function handleRtcSignal(fromUuaid, payload) {
    ensureStarted();
    if (!rtcConnector) return { ok: false, reason: "mesh_rtc_off" };
    return rtcConnector.handle(payload, { from: fromUuaid });
  }

  /**
   * Zero-Internet Serverless Wi-Fi P2P Step 1 (Offerer):
   * Generates a compact QR / copy-paste code over LAN-only WebRTC (`iceServers: []`).
   */
  async function createOfflineWifiOffer() {
    if (!running) await start({ bluetooth: false });
    const pc = newPeerConnection();
    try {
      const ch = pc.createDataChannel(RTC_CHANNEL_LABEL, { ordered: true });
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await waitForIceGathering(pc);
      const localSdp = pc.localDescription?.sdp ?? "";
      const compact = signalFromSdp(localSdp, "offer");
      const offerCode = encodeSignal(compact);

      const sidBytes = env.random(8);
      let sessionId = "";
      for (const b of sidBytes) sessionId += b.toString(16).padStart(2, "0");

      const rtcLink = createRtcLink(ch, { id: `wifi-rtc:${sessionId}`, mtu: DEFAULT_RTC_MTU });
      rtcLink.onOpen(() => {
        pendingOfflineOffers.delete(sessionId);
        if (running && transport) {
          attachCustomLink(rtcLink);
        } else {
          rtcLink.close();
          pc.close();
        }
      });
      rtcLink.onClose(() => {
        pendingOfflineOffers.delete(sessionId);
        try {
          pc.close();
        } catch {}
      });
      pruneExpiredOfflineOffers();
      pendingOfflineOffers.set(sessionId, { pc, createdAt: env.now() });
      return { ok: true, sessionId, offerCode };
    } catch (err) {
      try {
        pc.close();
      } catch {}
      throw err;
    }
  }

  /**
   * Zero-Internet Serverless Wi-Fi P2P Step 2 (Answerer):
   * Accepts the Offerer's compact code, attaches the data channel when it opens, and returns `answerCode`.
   */
  async function acceptOfflineWifiOffer(offerCode) {
    if (!running) await start({ bluetooth: false });
    const parsedOffer = decodeSignal(String(offerCode).trim());
    if (parsedOffer.role !== "offer") throw new Error("MESH_WIFI_OFFER_EXPECTED: Provided signal is not an offer");
    const pc = newPeerConnection();
    try {
      const sidBytes = env.random(8);
      let sessionId = "";
      for (const b of sidBytes) sessionId += b.toString(16).padStart(2, "0");

      pc.addEventListener("datachannel", (ev) => {
        const ch = ev?.channel;
        if (!ch) return;
        const rtcLink = createRtcLink(ch, { id: `wifi-rtc:${sessionId}`, mtu: DEFAULT_RTC_MTU });
        rtcLink.onOpen(() => {
          if (running && transport) attachCustomLink(rtcLink);
          else {
            rtcLink.close();
            pc.close();
          }
        });
        rtcLink.onClose(() => {
          try {
            pc.close();
          } catch {}
        });
      });

      await pc.setRemoteDescription({ type: "offer", sdp: sdpFromSignal(parsedOffer) });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitForIceGathering(pc);
      const compactAnswer = signalFromSdp(pc.localDescription?.sdp ?? "", "answer");
      return { ok: true, sessionId, answerCode: encodeSignal(compactAnswer) };
    } catch (err) {
      try {
        pc.close();
      } catch {}
      throw err;
    }
  }

  /**
   * Zero-Internet Serverless Wi-Fi P2P Step 3 (Offerer completes handshake with `answerCode`).
   */
  async function completeOfflineWifiAnswer(sessionId, answerCode) {
    ensureStarted();
    pruneExpiredOfflineOffers();
    const entry = pendingOfflineOffers.get(sessionId);
    const pc = entry?.pc ?? null;
    if (!pc) throw new Error(`MESH_WIFI_SESSION_NOT_FOUND: Unknown or expired offline Wi-Fi offer session '${sessionId}'`);
    const parsedAnswer = decodeSignal(String(answerCode).trim());
    if (parsedAnswer.role !== "answer") throw new Error("MESH_WIFI_ANSWER_EXPECTED: Provided signal is not an answer");
    await pc.setRemoteDescription({ type: "answer", sdp: sdpFromSignal(parsedAnswer) });
    return { ok: true, sessionId };
  }

  async function deliverEnvelope(envelope, recipientPublicKeyHex, { ttl } = {}) {
    ensureStarted();
    const bind = verifyAgentNetTransportKey(envelope.recipient, recipientPublicKeyHex);
    if (!bind.ok) {
      throw new Error(`MESH_RECIPIENT_KEY_MISMATCH: ${bind.reason}`);
    }
    return transport.deliver(envelope, bind.publicKeyHex, { ttl });
  }

  async function send({
    to,
    toPublicKey,
    kind = "message",
    body,
    threadId = null,
    inReplyTo = null,
    ttl,
  }) {
    ensureStarted();
    const bind = verifyAgentNetTransportKey(to, toPublicKey);
    if (!bind.ok) {
      throw new Error(`MESH_RECIPIENT_KEY_MISMATCH: Provide a verified recipient public key for offline mesh delivery (${bind.reason})`);
    }
    let payload;
    if (body && typeof body === "object" && !Array.isArray(body)) {
      payload = body;
    } else if (kind === "request") {
      payload = newRequest(String(body ?? ""), threadId ? { threadId } : {});
    } else if (kind === "reply" && inReplyTo) {
      payload = newReply(inReplyTo, String(body ?? ""), threadId ? { threadId } : {});
    } else if (kind === "ack" && inReplyTo) {
      payload = newAck(inReplyTo);
    } else {
      payload = newMessage(String(body ?? ""), threadId ? { threadId } : {});
    }
    const envelope = await seal({
      identity: privateRef,
      recipient: to,
      recipientPublicKey: bind.publicKeyHex,
      kind,
      payload,
    });
    const outcome = await transport.deliver(envelope, bind.publicKeyHex, { ttl });
    return {
      ok: outcome.ok,
      via: "mesh",
      envelopeId: envelope.id,
      recipient: to,
      establishedLinks: outcome.links ?? 0,
      frameDedupeKey: outcome.key ?? null,
      carriedInCourier: outcome.ok,
      error: outcome.error ?? null,
    };
  }

  function drainInbox({ clear = false } = {}) {
    const copy = receivedMessages.slice();
    if (clear) {
      receivedMessages.length = 0;
    }
    return { ok: true, via: "mesh", messages: copy };
  }

  function onMessage(cb) {
    messageListeners.add(cb);
    return () => messageListeners.delete(cb);
  }

  function status() {
    const links = transport ? transport.router.linkInfo() : [];
    const established = links.filter((l) => l.established);
    const routerStats = transport ? transport.router.stats() : null;
    const transportStats = transport ? transport.stats() : null;
    const bleStats = bleManager ? bleManager.stats() : null;
    return {
      running,
      protocol: `pillar-mesh/${MESH_PROTOCOL_VERSION}`,
      uuaid: publicIdentity.uuaid,
      bluetooth: {
        state: bleState,
        serviceUuid: MESH_SERVICE_UUID,
        characteristicUuid: MESH_CHARACTERISTIC_UUID,
        links: bleStats?.links ?? 0,
        stats: bleStats,
      },
      wifi: {
        attachedLinks: attachedWifiLinks.size,
        pendingOfflineOffers: pendingOfflineOffers.size,
        rtcStats: rtcConnector ? rtcConnector.stats() : null,
      },
      links: {
        total: links.length,
        established: established.length,
        details: links,
      },
      inboxBuffered: receivedMessages.length,
      transportStats,
      routerStats,
    };
  }

  function setAirgapBleOnly(enabled) {
    airgapBleOnly = Boolean(enabled);
  }

  return Object.freeze({
    get router() {
      return transport ? transport.router : null;
    },
    get transport() {
      return transport;
    },
    start,
    stop,
    status,
    setAirgapBleOnly,
    connectWebBluetoothPeer,
    connectWifiHub,
    connectWifiRtcPeer,
    handleRtcSignal,
    authorizeRtcPeer,
    createOfflineWifiOffer,
    acceptOfflineWifiOffer,
    completeOfflineWifiAnswer,
    attachCustomLink,
    deliverEnvelope,
    send,
    inbox: drainInbox,
    onMessage,
  });
}
