/**
 * mesh-node.mjs — Node 22+ Universal Device Wi-Fi / LAN UDP Multicast Mesh +
 * Browser HTTP/WebSocket Mesh Hub (works out-of-the-box on macOS, Linux arm64/x64,
 * Raspberry Pi / SBCs, Windows, Containers, and Slim Linux VM — zero C++ addons).
 */
import { randomBytes, randomUUID } from "node:crypto";
import { createSocket } from "node:dgram";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { WebSocketServer } from "ws";
import {
  base64Decode,
  base64Encode,
  WIFI_MESH_HTTP_PATH,
  WIFI_MESH_MULTICAST_GROUP,
  WIFI_MESH_UDP_PORT,
} from "./mesh.mjs";

const UDP_BEACON_MAGIC = Buffer.from("PMESH1", "ascii"); // 6B magic + 16B random session epId = 22B beacon (zero identity!)
const UDP_PKT_MAGIC = Buffer.from("PMPKT1", "ascii"); // 6B magic + 16B sender epId + binary pillar-mesh/1 packet

/** Request URL, or null when the request line is not a valid URL (`GET //`). */
function requestUrl(req) {
  try {
    return new URL(req.url ?? "/", "http://127.0.0.1");
  } catch {
    return null;
  }
}

/** DNS rebinding needs a DNS name in `Host`, so only IP literals, localhost and listed names are accepted. */
function isTrustedHost(req, allowedHosts) {
  try {
    const name = new URL(`http://${req.headers?.host}`).hostname.toLowerCase();
    return name === "localhost" || isIP(name.replace(/^\[|\]$/g, "")) !== 0 || allowedHosts.includes(name);
  } catch {
    return false;
  }
}

function listLanIpv4Interfaces() {
  const out = [];
  const ifs = networkInterfaces();
  for (const entries of Object.values(ifs)) {
    for (const info of entries ?? []) {
      if (info.family === "IPv4" && !info.internal) {
        out.push(info.address);
      }
    }
  }
  return out;
}

/**
 * Zero-config Wi-Fi / Ethernet UDP Multicast + Unicast `pillar-mesh/1` adapter for Node devices.
 * Discovers peers on the same Wi-Fi LAN (`239.255.77.80:47780` or custom port) without internet or DNS,
 * attaches each peer as a `MeshLink` (`mtu: 1200`) to `router`, and enforces 200 pkt/s flood caps.
 */
export async function startUdpWifiMeshAdapter({
  router,
  multicastGroup = WIFI_MESH_MULTICAST_GROUP,
  port = WIFI_MESH_UDP_PORT,
  bindHost = "0.0.0.0",
  mtu = 1200,
  beaconIntervalMs = 2_000,
  peerIdleMs = 30_000,
  maxPeers = 16,
  unicastPeers = [],
} = {}) {
  if (!router || typeof router.attach !== "function") {
    throw new Error("UDP_WIFI_MESH_ROUTER_REQUIRED");
  }
  const ownEpId = randomBytes(16);
  const ownEpHex = ownEpId.toString("hex");
  const sock = createSocket({ type: "udp4", reuseAddr: true });
  const peers = new Map();
  let closed = false;

  function ensurePeerLink(remoteEpHex, address, remotePort) {
    if (closed || !/^[0-9a-f]{32}$/.test(remoteEpHex) || remoteEpHex === ownEpHex) return null;
    const existing = peers.get(remoteEpHex);
    if (existing) {
      // The id is public (it is in every beacon), so another address must not take over this link.
      if (existing.address !== address || existing.port !== remotePort) return null;
      existing.lastSeen = Date.now();
      return existing;
    }
    if (peers.size >= maxPeers) {
      // R4-6: Evict an oldest unverified beacon-only slot if one exists; never evict peers that delivered mesh frames.
      let evictKey = null;
      let oldestSeen = Infinity;
      for (const [k, v] of peers.entries()) {
        if (v.framesDelivered === 0 && v.lastSeen < oldestSeen) {
          oldestSeen = v.lastSeen;
          evictKey = k;
        }
      }
      if (!evictKey) return null;
      peers.get(evictKey)?.link.close();
    }

    const packetCbs = [];
    const closeCbs = [];
    let linkClosed = false;
    const entry = {
      epHex: remoteEpHex,
      address,
      port: remotePort,
      lastSeen: Date.now(),
      sec: Math.floor(Date.now() / 1000),
      pktsInSec: 0,
      framesDelivered: 0,
      deliver(pkt) {
        const nowSec = Math.floor(Date.now() / 1000);
        if (nowSec !== entry.sec) {
          entry.sec = nowSec;
          entry.pktsInSec = 0;
        }
        entry.pktsInSec += 1;
        if (entry.pktsInSec > 200) return;
        entry.framesDelivered += 1;
        for (const cb of packetCbs.slice()) {
          try {
            cb(pkt);
          } catch {}
        }
      },
      link: {
        id: `wifi-udp:${remoteEpHex}`,
        kind: "wifi-udp",
        mtu,
        send(packet) {
          if (closed || linkClosed) return;
          if (packet.byteLength > mtu) throw new RangeError(`wifi-udp packet ${packet.byteLength} > mtu ${mtu}`);
          const frame = Buffer.concat([UDP_PKT_MAGIC, ownEpId, Buffer.from(packet)]);
          try {
            sock.send(frame, entry.port, entry.address);
          } catch {}
        },
        onPacket(cb) {
          packetCbs.push(cb);
        },
        onClose(cb) {
          closeCbs.push(cb);
        },
        close() {
          if (linkClosed) return;
          linkClosed = true;
          peers.delete(remoteEpHex);
          for (const cb of closeCbs.slice()) {
            try {
              cb();
            } catch {}
          }
        },
      },
    };
    peers.set(remoteEpHex, entry);
    router.attach(entry.link);
    return entry;
  }

  sock.on("message", (msg, rinfo) => {
    if (closed || msg.length < 22) return;
    const magic = msg.subarray(0, 6);
    const remoteEpHex = msg.subarray(6, 22).toString("hex");
    if (remoteEpHex === ownEpHex) return;

    if (magic.equals(UDP_BEACON_MAGIC) && msg.length === 22) {
      const isNew = !peers.has(remoteEpHex);
      const p = ensurePeerLink(remoteEpHex, rinfo.address, rinfo.port);
      if (p && isNew) {
        // Reply immediately with unicast beacon so both sides attach within <10ms!
        const reply = Buffer.concat([UDP_BEACON_MAGIC, ownEpId]);
        try {
          sock.send(reply, rinfo.port, rinfo.address);
        } catch {}
      }
      return;
    }

    if (magic.equals(UDP_PKT_MAGIC) && msg.length > 22) {
      const payloadLen = msg.length - 22;
      if (payloadLen > mtu) return;
      const p = ensurePeerLink(remoteEpHex, rinfo.address, rinfo.port);
      if (!p) return;
      p.deliver(new Uint8Array(msg.buffer, msg.byteOffset + 22, payloadLen).slice());
    }
  });

  sock.on("error", () => {});

  await new Promise((resolveBind, rejectBind) => {
    sock.once("error", rejectBind);
    sock.bind(port, bindHost, () => {
      sock.removeListener("error", rejectBind);
      resolveBind();
    });
  });

  const boundPort = sock.address().port;
  const joinedInterfaces = [];
  if (multicastGroup) {
    try {
      sock.setMulticastTTL(1); // Strictly local Wi-Fi / LAN subnet (never routed across routers!)
      sock.setMulticastLoopback(true);
    } catch {}
    const lanIps = listLanIpv4Interfaces();
    if (lanIps.length === 0) {
      try {
        sock.addMembership(multicastGroup, "127.0.0.1");
        joinedInterfaces.push("127.0.0.1");
      } catch {}
    } else {
      for (const ip of lanIps) {
        try {
          sock.addMembership(multicastGroup, ip);
          joinedInterfaces.push(ip);
        } catch {}
      }
    }
  }

  const sendBeacon = () => {
    if (closed) return;
    const beacon = Buffer.concat([UDP_BEACON_MAGIC, ownEpId]);
    if (multicastGroup && joinedInterfaces.length > 0) {
      try {
        sock.send(beacon, boundPort, multicastGroup);
      } catch {}
    }
    for (const target of unicastPeers) {
      const [h, pStr] = String(target).split(":");
      const tp = Number.parseInt(pStr, 10) || boundPort;
      if (h) {
        try {
          sock.send(beacon, tp, h);
        } catch {}
      }
    }
    const now = Date.now();
    for (const [, p] of Array.from(peers.entries())) {
      if (now - p.lastSeen > peerIdleMs) {
        p.link.close();
      }
    }
  };

  const timer = setInterval(sendBeacon, beaconIntervalMs);
  timer.unref?.();
  sendBeacon();

  return {
    port: boundPort,
    multicastGroup,
    joinedInterfaces,
    peerCount: () => peers.size,
    async close() {
      if (closed) return;
      closed = true;
      clearInterval(timer);
      for (const [, p] of Array.from(peers.entries())) {
        p.link.close();
      }
      await new Promise((r) => sock.close(() => r()));
    },
  };
}

/**
 * Attach `/pillar-mesh/1` HTTP binary packet relay + RFC 6455 binary WebSocket mesh bridge
 * onto a Node `http.Server` so mobile browsers (iOS Safari, Android Chrome) and desktop browsers
 * join the device's Wi-Fi + Bluetooth mesh out-of-the-box.
 */
export function attachMeshHubToHttpServer({
  server,
  router,
  pathPrefix = WIFI_MESH_HTTP_PATH,
  mtu = 16384,
  maxSessions = 32,
  maxQueuePerSession = 128,
  sessionIdleMs = 60_000,
  enableCors = false,
  allowedHosts = [],
} = {}) {
  const cleanPrefix = pathPrefix.startsWith("/") ? pathPrefix.replace(/\/+$/, "") : `/${pathPrefix}`;
  const httpSessions = new Map();

  const evictTimer = setInterval(() => {
    const now = Date.now();
    for (const [, s] of Array.from(httpSessions.entries())) {
      if (now - s.lastActive > sessionIdleMs) s.close();
    }
  }, 10_000);
  evictTimer.unref?.();

  function isSameHostOrigin(req) {
    if (enableCors) return true;
    const rawOrigin = req.headers?.origin;
    if (!rawOrigin) return true; // Non-browser Node CLI/peer clients omit Origin
    try {
      const parsedOrigin = new URL(String(rawOrigin));
      return Boolean(req.headers?.host && parsedOrigin.host === req.headers.host);
    } catch {
      return false;
    }
  }

  function handleHttpMeshRequest(req, res) {
    const u = requestUrl(req);
    if (!u || !u.pathname.startsWith(cleanPrefix)) return false;

    if (!isTrustedHost(req, allowedHosts) || !isSameHostOrigin(req)) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, reason: "cross-origin-mesh-blocked" }));
      return true;
    }

    if (enableCors) {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "content-type");
      if (req.method === "OPTIONS") {
        res.writeHead(204);
        res.end();
        return true;
      }
    }

    if (u.pathname === `${cleanPrefix}/session` && req.method === "POST") {
      if (httpSessions.size >= maxSessions) {
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, reason: "max-mesh-sessions" }));
        return true;
      }
      const sid = randomUUID();
      const packetCbs = [];
      const closeCbs = [];
      const outboundQueue = [];
      let closed = false;

      const session = {
        sid,
        lastActive: Date.now(),
        sec: Math.floor(Date.now() / 1000),
        pktsInSec: 0,
        outboundQueue,
        deliverFromClient(pkt) {
          session.lastActive = Date.now();
          const nowSec = Math.floor(Date.now() / 1000);
          if (nowSec !== session.sec) {
            session.sec = nowSec;
            session.pktsInSec = 0;
          }
          session.pktsInSec += 1;
          if (session.pktsInSec > 200) return;
          for (const cb of packetCbs.slice()) {
            try {
              cb(pkt);
            } catch {}
          }
        },
        close() {
          if (closed) return;
          closed = true;
          httpSessions.delete(sid);
          for (const cb of closeCbs.slice()) {
            try {
              cb();
            } catch {}
          }
        },
        link: {
          id: `wifi-hub-http:${sid.slice(0, 16)}`,
          kind: "wifi-hub-http",
          mtu,
          send(packet) {
            if (closed || outboundQueue.length >= maxQueuePerSession) return;
            outboundQueue.push(base64Encode(packet));
          },
          onPacket(cb) {
            packetCbs.push(cb);
          },
          onClose(cb) {
            closeCbs.push(cb);
          },
          close() {
            session.close();
          },
        },
      };
      httpSessions.set(sid, session);
      router.attach(session.link);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, sessionId: sid, mtu }));
      return true;
    }

    const sid = u.searchParams.get("sid") || "";
    const session = httpSessions.get(sid);

    if (u.pathname === `${cleanPrefix}/session` && req.method === "DELETE") {
      if (session) session.close();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return true;
    }

    if (!session) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, reason: "unknown-mesh-session" }));
      return true;
    }

    if (u.pathname === `${cleanPrefix}/rx` && req.method === "GET") {
      session.lastActive = Date.now();
      // Stay under the client's 256 KiB response limit; the rest goes with the next poll.
      const packets = [];
      let size = 0;
      while (session.outboundQueue.length && packets.length < 64 && size + session.outboundQueue[0].length < 240 * 1024) {
        size += session.outboundQueue[0].length + 3;
        packets.push(session.outboundQueue.shift());
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, packets }));
      return true;
    }

    if (u.pathname === `${cleanPrefix}/tx` && req.method === "POST") {
      const chunks = [];
      let total = 0;
      let aborted = false;
      req.on("data", (c) => {
        if (aborted) return;
        total += c.length;
        if (total > mtu * 2) {
          aborted = true;
          res.writeHead(413, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, reason: "oversize" }));
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => {
        if (aborted) return;
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          const pkt = base64Decode(String(parsed.data || ""));
          if (pkt.byteLength === 0 || pkt.byteLength > mtu) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: false, reason: "bad-packet-size" }));
            return;
          }
          session.deliverFromClient(pkt);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, reason: "bad-json-or-base64" }));
        }
      });
      return true;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: false, reason: "not-found" }));
    return true;
  }

  const wss = new WebSocketServer({ noServer: true, maxPayload: mtu });
  const wsLinks = new Set();

  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    const u = requestUrl(req);
    if (!u || u.pathname !== cleanPrefix || !isTrustedHost(req, allowedHosts) || !isSameHostOrigin(req)) {
      socket.destroy();
      return;
    }
    if (wsLinks.size + httpSessions.size >= maxSessions) {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      const idTag = randomBytes(8).toString("hex");
      const packetCbs = [];
      const closeCbs = [];
      let closed = false;
      let sec = Math.floor(Date.now() / 1000);
      let pktsInSec = 0;

      const link = {
        id: `wifi-hub-ws:${idTag}`,
        kind: "wifi-hub-ws",
        mtu,
        send(packet) {
          if (closed || ws.readyState !== 1) return;
          try {
            ws.send(packet, { binary: true });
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
          closed = true;
          wsLinks.delete(link);
          try {
            ws.close();
          } catch {}
          for (const cb of closeCbs.slice()) {
            try {
              cb();
            } catch {}
          }
        },
      };
      wsLinks.add(link);
      router.attach(link);

      ws.on("message", (data, isBinary) => {
        if (!isBinary || closed) return;
        const nowSec = Math.floor(Date.now() / 1000);
        if (nowSec !== sec) {
          sec = nowSec;
          pktsInSec = 0;
        }
        pktsInSec += 1;
        if (pktsInSec > 200) return;
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        if (buf.length === 0 || buf.length > mtu) return;
        const pkt = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).slice();
        for (const cb of packetCbs.slice()) {
          try {
            cb(pkt);
          } catch {}
        }
      });
      ws.on("close", () => link.close());
      ws.on("error", () => link.close());
    });
  });

  return {
    handleHttpMeshRequest,
    activeCount: () => httpSessions.size + wsLinks.size,
    close() {
      clearInterval(evictTimer);
      for (const [, s] of Array.from(httpSessions.entries())) s.close();
      for (const l of Array.from(wsLinks)) l.close();
      wss.close();
    },
  };
}
