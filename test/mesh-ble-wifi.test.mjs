import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { WebSocket } from "ws";
import {
  base64Decode,
  base64Encode,
  createBrowserConsentDoc,
  createPillarMeshNode,
  createWebBluetoothBlePlugin,
  MESH_CHARACTERISTIC_UUID_LOWER,
  MESH_SERVICE_UUID,
  MESH_SERVICE_UUID_LOWER,
  startUdpWifiMeshAdapter,
  verifyVendoredSoulIntegrity,
  wakeBrowserPillarOs,
} from "../src/index.mjs";
import { generateIdentity } from "@uuaid/pillar-client/identity";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(PKG_ROOT, "bin/pillar-os.mjs");

/** Build two cross-wired fake `BlePluginLike` radios simulating two phones in BLE range at `mtu`. */
function createFakeBleRadioPair({ mtu = 185 } = {}) {
  function makeSide() {
    const listeners = { linkOpen: new Set(), packet: new Set(), linkClosed: new Set(), state: new Set() };
    const side = {
      listeners,
      running: false,
      peer: null,
      linkId: null,
      emit(ev, payload) {
        for (const cb of Array.from(listeners[ev] ?? [])) cb(payload);
      },
      plugin: {
        async start(opts) {
          assert.equal(opts.serviceUuid, MESH_SERVICE_UUID);
          side.running = true;
          side.emit("state", { state: "poweredOn" });
          if (side.peer?.running && !side.linkId) {
            const lidA = `ble-a-${Math.random().toString(16).slice(2, 10)}`;
            const lidB = `ble-b-${Math.random().toString(16).slice(2, 10)}`;
            side.linkId = lidA;
            side.peer.linkId = lidB;
            queueMicrotask(() => {
              if (side.running && side.peer.running) {
                side.emit("linkOpen", { linkId: lidA, mtu, role: "central" });
                side.peer.emit("linkOpen", { linkId: lidB, mtu, role: "peripheral" });
              }
            });
          }
          return { state: "poweredOn" };
        },
        async stop() {
          const oldId = side.linkId;
          const peerOldId = side.peer?.linkId;
          side.running = false;
          side.linkId = null;
          if (oldId) side.emit("linkClosed", { linkId: oldId, reason: "stopped" });
          if (side.peer && peerOldId) {
            side.peer.linkId = null;
            side.peer.emit("linkClosed", { linkId: peerOldId, reason: "disconnected" });
          }
        },
        async send({ linkId, data }) {
          if (!side.running || linkId !== side.linkId || !side.peer?.running || !side.peer.linkId) {
            throw new Error("BLE link closed");
          }
          const targetId = side.peer.linkId;
          queueMicrotask(() => {
            if (side.peer?.running && side.peer.linkId === targetId) {
              side.peer.emit("packet", { linkId: targetId, data });
            }
          });
        },
        async close({ linkId }) {
          if (side.linkId === linkId) {
            side.linkId = null;
            side.emit("linkClosed", { linkId, reason: "closed" });
          }
        },
        addListener(ev, cb) {
          listeners[ev]?.add(cb);
          return Promise.resolve({ remove: () => listeners[ev]?.delete(cb) });
        },
      },
    };
    return side;
  }
  const sideA = makeSide();
  const sideB = makeSide();
  sideA.peer = sideB;
  sideB.peer = sideA;
  return [sideA.plugin, sideB.plugin];
}

/** Combine two `BlePluginLike` radios into one dual-link phone radio (for relay node B between A and C). */
function combineBlePlugins(p1, p2) {
  const listeners = { linkOpen: new Set(), packet: new Set(), linkClosed: new Set(), state: new Set() };
  const ownerOfLink = new Map();
  const forward = (p) => {
    p.addListener("linkOpen", (e) => {
      ownerOfLink.set(e.linkId, p);
      for (const cb of listeners.linkOpen) cb(e);
    });
    p.addListener("packet", (e) => {
      for (const cb of listeners.packet) cb(e);
    });
    p.addListener("linkClosed", (e) => {
      ownerOfLink.delete(e.linkId);
      for (const cb of listeners.linkClosed) cb(e);
    });
    p.addListener("state", (e) => {
      for (const cb of listeners.state) cb(e);
    });
  };
  forward(p1);
  forward(p2);
  return {
    async start(opts) {
      await p1.start(opts);
      return p2.start(opts);
    },
    async stop() {
      await p1.stop();
      await p2.stop();
    },
    async send({ linkId, data }) {
      const target = ownerOfLink.get(linkId);
      if (!target) throw new Error("unknown link");
      return target.send({ linkId, data });
    },
    async close({ linkId }) {
      const target = ownerOfLink.get(linkId);
      if (target) await target.close({ linkId });
    },
    addListener(ev, cb) {
      listeners[ev]?.add(cb);
      return Promise.resolve({ remove: () => listeners[ev]?.delete(cb) });
    },
  };
}

async function waitFor(predicate, timeoutMs = 4_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("waitFor timed out");
}

test("Vendored pillar-mesh/1 passes SHA-256 verification and delivers 3-phone multi-hop BLE messages + store-and-forward courier in airplane mode", async () => {
  const integrity = verifyVendoredSoulIntegrity();
  assert.equal(integrity.ok, true);
  assert.ok(integrity.fileCount >= 51);

  // Airplane mode: HTTPS carriers always fail (`fetchImpl` rejects), proving 100% offline BLE delivery!
  const offlineFetch = async () => {
    throw new Error("AIRPLANE_MODE_NO_INTERNET");
  };
  const consent = createBrowserConsentDoc({ confirmationText: "WAKE" });

  // Hop 1 uses tiny MTU 28 (forcing multi-fragment BLE packetization & reassembly!), Hop 2 uses MTU 185
  const [bleAB_A, bleAB_B] = createFakeBleRadioPair({ mtu: 28 });
  const [bleBC_B, bleBC_C] = createFakeBleRadioPair({ mtu: 185 });
  const bleBCombined = combineBlePlugins(bleAB_B, bleBC_B);

  const phoneA = await wakeBrowserPillarOs({ consent, blePlugin: bleAB_A, fetchImpl: offlineFetch });
  const phoneB = await wakeBrowserPillarOs({ consent, blePlugin: bleBCombined, fetchImpl: offlineFetch });
  const phoneC = await wakeBrowserPillarOs({ consent, blePlugin: bleBC_C, fetchImpl: offlineFetch });
  const phoneD = generateIdentity({ namespace: "foundation", objectType: "agent" });

  try {
    // Mesh is OFF by default before start()
    assert.equal(phoneA.mesh.status().running, false);

    await phoneA.mesh.start({ bluetooth: true });
    await phoneB.mesh.start({ bluetooth: true });
    await phoneC.mesh.start({ bluetooth: true });

    // Wait for HELLO liveness handshake across A <-> B and B <-> C
    await waitFor(() => phoneA.mesh.status().links.established === 1 && phoneB.mesh.status().links.established === 2 && phoneC.mesh.status().links.established === 1);

    // 1. Multi-hop A -> B -> C while completely offline (carriers down):
    const sentAC = await phoneA.agentnet.send({
      to: phoneC.uuaid,
      toPublicKey: phoneC.publicKeyHex,
      body: "hello-across-3-phones-ble-airplane-mode",
    });
    assert.equal(sentAC.ok, true);
    assert.equal(sentAC.carrier, "mesh");

    const receivedC = await waitFor(async () => {
      const box = await phoneC.agentnet.inbox();
      return box.messages.length === 1 ? box.messages[0] : null;
    });
    assert.equal(receivedC.sender, phoneA.uuaid);
    assert.equal(receivedC.data.payload.text, "hello-across-3-phones-ble-airplane-mode");
    assert.equal(receivedC.trustLevel, "untrusted-external-data");
    // Relay B could NOT open A->C's outer DIRECT seal!
    assert.equal(phoneB.mesh.inbox().messages.length, 0);

    // 2. Store-and-forward Courier: A sends to absent D while linked to B, A leaves, D joins B later and receives via INVENTORY/WANT!
    const framesBefore = phoneB.mesh.status().routerStats.framesIn;
    await phoneA.agentnet.send({
      to: phoneD.uuaid,
      toPublicKey: phoneD.publicKeyHex,
      body: "carried-by-neighbour-courier",
    });
    await waitFor(() => phoneB.mesh.status().routerStats.framesIn > framesBefore);
    await phoneA.mesh.stop();

    const [bleBD_B, bleBD_D] = createFakeBleRadioPair({ mtu: 185 });
    const nodeD = createPillarMeshNode({ identity: phoneD, blePlugin: bleBD_D });
    // Attach B's new link side via a temporary BleLinkManager on B's router
    const { BleLinkManager } = await import("../src/index.mjs");
    const extraMgrB = new BleLinkManager({
      plugin: bleBD_B,
      router: phoneB.mesh.router,
      serviceUuid: MESH_SERVICE_UUID,
      characteristicUuid: "51B9AC7A-B519-4652-B00F-8BE57526A1FC",
    });
    await extraMgrB.start();
    await nodeD.start({ bluetooth: true });

    const receivedD = await waitFor(() => (nodeD.inbox().messages.length === 1 ? nodeD.inbox().messages[0] : null));
    assert.equal(receivedD.sender, phoneA.uuaid);
    assert.equal(receivedD.data.payload.text, "carried-by-neighbour-courier");

    await nodeD.stop();
    await extraMgrB.stop();
  } finally {
    await phoneA.revoke();
    await phoneB.revoke();
    await phoneC.revoke();
  }
});

test("Web Bluetooth Central plugin filters strictly on Pillar GATT service UUID and stays idle until connectPeer()", async () => {
  const prevNav = globalThis.navigator;
  let requestCalls = 0;
  let writtenBytes = null;
  let notifyHandler = null;

  const mockNavigator = {
    bluetooth: {
      async requestDevice(opts) {
        requestCalls += 1;
        assert.deepEqual(opts, { filters: [{ services: [MESH_SERVICE_UUID_LOWER] }] });
        return {
          addEventListener() {},
          removeEventListener() {},
          gatt: {
            connected: true,
            disconnect() {},
            async connect() {
              return {
                async getPrimaryService(sUuid) {
                  assert.equal(sUuid, MESH_SERVICE_UUID_LOWER);
                  return {
                    async getCharacteristic(cUuid) {
                      assert.equal(cUuid, MESH_CHARACTERISTIC_UUID_LOWER);
                      return {
                        addEventListener(ev, cb) {
                          if (ev === "characteristicvaluechanged") notifyHandler = cb;
                        },
                        removeEventListener() {},
                        async startNotifications() {},
                        async writeValueWithoutResponse(bytes) {
                          writtenBytes = new Uint8Array(bytes);
                        },
                      };
                    },
                  };
                },
              };
            },
          },
        };
      },
    },
  };

  Object.defineProperty(globalThis, "navigator", { value: mockNavigator, configurable: true });
  try {
    const plugin = createWebBluetoothBlePlugin();
    const st = await plugin.start({ serviceUuid: MESH_SERVICE_UUID, characteristicUuid: MESH_CHARACTERISTIC_UUID_LOWER, maxLinks: 4 });
    assert.equal(st.state, "poweredOn");
    assert.equal(requestCalls, 0, "start() must never trigger navigator.bluetooth.requestDevice without user gesture");

    const inbound = [];
    await plugin.addListener("packet", (e) => inbound.push(e));
    const opened = await plugin.connectPeer({ mtu: 128 });
    assert.equal(requestCalls, 1);
    assert.equal(opened.ok, true);

    await plugin.send({ linkId: opened.linkId, data: base64Encode(new Uint8Array([0x02])) });
    assert.deepEqual([...writtenBytes], [0x02]);

    const dv = new DataView(new Uint8Array([0x02]).buffer);
    notifyHandler({ target: { value: dv } });
    assert.equal(inbound.length, 1);
    assert.deepEqual([...base64Decode(inbound[0].data)], [0x02]);
    await plugin.stop();
  } finally {
    Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
  }
});

test("Wi-Fi / LAN UDP device mesh AND pillar-os mesh up HTTP + WebSocket Hub bridge browsers and Node devices offline", async () => {
  // Part A: Two Node devices (e.g. laptop + Raspberry Pi) discover each other over real UDP sockets and exchange encrypted envelopes!
  const id1 = generateIdentity({ namespace: "foundation", objectType: "agent" });
  const id2 = generateIdentity({ namespace: "foundation", objectType: "agent" });
  const dev1 = createPillarMeshNode({ identity: id1 });
  const dev2 = createPillarMeshNode({ identity: id2 });
  await dev1.start({ bluetooth: false });
  await dev2.start({ bluetooth: false });

  const udp1 = await startUdpWifiMeshAdapter({ router: dev1.router, multicastGroup: null, port: 0, bindHost: "127.0.0.1" });
  const udp2 = await startUdpWifiMeshAdapter({
    router: dev2.router,
    multicastGroup: null,
    port: 0,
    bindHost: "127.0.0.1",
    unicastPeers: [`127.0.0.1:${udp1.port}`],
  });

  try {
    await waitFor(() => dev1.status().links.established === 1 && dev2.status().links.established === 1);
    await dev1.send({ to: id2.uuaid, toPublicKey: id2.publicKeyHex, body: "hello-over-wifi-udp-lan" });
    const msg = await waitFor(() => (dev2.inbox().messages.length === 1 ? dev2.inbox().messages[0] : null));
    assert.equal(msg.data.payload.text, "hello-over-wifi-udp-lan");
  } finally {
    await udp1.close();
    await udp2.close();
    await dev1.stop();
    await dev2.stop();
  }

  // Part B: CLI `pillar-os mesh up --relay-only` bridges an iOS-Safari-style HTTP Relay browser citizen and a WebSocket browser citizen!
  const hubChild = spawn(process.execPath, [CLI, "mesh", "up", "--relay-only", "--port", "0", "--no-udp"], {
    cwd: PKG_ROOT,
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    const hubInfo = await new Promise((res, rej) => {
      let buf = "";
      let errBuf = "";
      const timer = setTimeout(() => rej(new Error("Timed out waiting for mesh up stdout")), 10_000);
      timer.unref?.();
      hubChild.stderr.on("data", (d) => {
        errBuf += d.toString("utf8");
      });
      hubChild.stdout.on("data", (d) => {
        buf += d.toString("utf8");
        if (buf.includes("\n")) {
          clearTimeout(timer);
          res(JSON.parse(buf.trim().split("\n")[0]));
        }
      });
      hubChild.once("error", (err) => {
        clearTimeout(timer);
        rej(err);
      });
      hubChild.once("exit", (code, sig) => {
        clearTimeout(timer);
        if (!buf.includes("\n")) {
          rej(new Error(`mesh up exited prematurely (code=${code}, signal=${sig}): ${errBuf}`));
        }
      });
    });
    assert.equal(hubInfo.meshEnabled, true);

    // Cross-origin browser request with hostile Origin header must be blocked (403) while same-origin succeeds!
    const crossRes = await fetch(`${hubInfo.origin}/pillar-mesh/1/session`, {
      method: "POST",
      headers: { Origin: "https://evil.example" },
    });
    assert.equal(crossRes.status, 403);

    const consent = createBrowserConsentDoc({ confirmationText: "WAKE", permittedNetworkOrigins: [hubInfo.origin] });
    const offlineFetch = async (url, init) => {
      if (String(url).startsWith(hubInfo.origin)) return globalThis.fetch(url, init);
      throw new Error("NO_WAN_INTERNET");
    };
    const mobileSafariHome = await wakeBrowserPillarOs({
      consent,
      fetchImpl: offlineFetch,
      allowLoopbackInTests: true,
    });
    const desktopWsHome = await wakeBrowserPillarOs({
      consent,
      fetchImpl: offlineFetch,
      WebSocketImpl: WebSocket,
      allowLoopbackInTests: true,
    });

    try {
      await mobileSafariHome.mesh.connectWifiHub(hubInfo.origin, { pollIntervalMs: 40 }); // HTTP /pillar-mesh/1
      await desktopWsHome.mesh.connectWifiHub(hubInfo.meshWsUrl); // Binary WebSocket /pillar-mesh/1
      await waitFor(
        () => mobileSafariHome.mesh.status().links.established === 1 && desktopWsHome.mesh.status().links.established === 1,
      );

      const sent = await mobileSafariHome.agentnet.send({
        to: desktopWsHome.uuaid,
        toPublicKey: desktopWsHome.publicKeyHex,
        body: "safari-http-to-desktop-ws-over-local-wifi-hub",
      });
      assert.equal(sent.carrier, "mesh");

      const got = await waitFor(async () => {
        const box = await desktopWsHome.agentnet.inbox();
        return box.messages.length === 1 ? box.messages[0] : null;
      });
      assert.equal(got.sender, mobileSafariHome.uuaid);
      assert.equal(got.data.payload.text, "safari-http-to-desktop-ws-over-local-wifi-hub");
    } finally {
      await mobileSafariHome.revoke();
      await desktopWsHome.revoke();
    }
  } finally {
    if (hubChild.exitCode === null && hubChild.signalCode === null) {
      hubChild.kill("SIGTERM");
      await new Promise((r) => hubChild.once("close", r));
    }
  }
});
