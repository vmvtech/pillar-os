/**
 * mesh-ble-web.mjs — The ONE browser-safe Bluetooth LE adapter module for Pillar Mesh
 * (`docs/PILLAR-MESH-PLAN.md` §10.1–§10.2).
 *
 * Supports TWO out-of-the-box BLE paths through the exact `BlePluginLike` byte-pipe contract:
 * 1. Native Capacitor `@uuaid/capacitor-pillar-ble` (`PillarBle` on iOS 15+ and Android 12+):
 *    dual-role peripheral advertising + central scanning on GATT service
 *    `46F5640B-CDF5-4916-81C3-FEDB4F38F014` and characteristic `51B9AC7A-B519-4652-B00F-8BE57526A1FC`.
 * 2. Browser Web Bluetooth Central (`navigator.bluetooth` on Android Chrome, Desktop Chrome/Edge,
 *    and WebBLE browsers): user-gesture-gated `connectPeer()` strictly filtered to Pillar's
 *    single GATT service UUID (never `acceptAllDevices`), assigning random session `linkId`s so
 *    no hardware identifier or device name ever reaches the mesh router.
 */
import { base64Decode, base64Encode, BLE_MAX_MTU, BLE_MIN_MTU } from "./vendor/mesh/index.js";

export const MESH_SERVICE_UUID = "46F5640B-CDF5-4916-81C3-FEDB4F38F014";
export const MESH_SERVICE_UUID_LOWER = "46f5640b-cdf5-4916-81c3-fedb4f38f014";
export const MESH_CHARACTERISTIC_UUID = "51B9AC7A-B519-4652-B00F-8BE57526A1FC";
export const MESH_CHARACTERISTIC_UUID_LOWER = "51b9ac7a-b519-4652-b00f-8be57526a1fc";

function randomSessionLinkId() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** Detect Capacitor native `PillarBle` plugin (`@uuaid/capacitor-pillar-ble`) without importing `@capacitor/core`. */
export function detectCapacitorPillarBle() {
  const cap = globalThis.Capacitor;
  const plugin = cap && typeof cap === "object" && cap.Plugins ? cap.Plugins.PillarBle : null;
  if (
    plugin &&
    typeof plugin.start === "function" &&
    typeof plugin.stop === "function" &&
    typeof plugin.send === "function" &&
    typeof plugin.close === "function" &&
    typeof plugin.addListener === "function"
  ) {
    return plugin;
  }
  return null;
}

export function isWebBluetoothSupported() {
  return (
    typeof navigator !== "undefined" &&
    typeof navigator.bluetooth === "object" &&
    navigator.bluetooth !== null &&
    typeof navigator.bluetooth.requestDevice === "function"
  );
}

/**
 * Web Bluetooth `BlePluginLike` implementation + `.connectPeer({ mtu })` user-gesture dialer.
 * Never touches `navigator.bluetooth` until `.connectPeer()` is explicitly invoked by operator action.
 */
export function createWebBluetoothBlePlugin({ defaultMtu = 180, maxQueuePerLink = 64 } = {}) {
  const listeners = {
    linkOpen: new Set(),
    packet: new Set(),
    linkClosed: new Set(),
    state: new Set(),
  };
  const live = new Map();
  let running = false;
  let epoch = 0;
  let maxLinks = 8;
  let serviceUuid = MESH_SERVICE_UUID_LOWER;
  let characteristicUuid = MESH_CHARACTERISTIC_UUID_LOWER;

  function emit(event, payload) {
    for (const cb of Array.from(listeners[event] ?? [])) {
      try {
        cb(payload);
      } catch {}
    }
  }

  function dropLink(linkId, reason) {
    const entry = live.get(linkId);
    if (!entry) return;
    live.delete(linkId);
    try {
      entry.characteristic.removeEventListener("characteristicvaluechanged", entry.onNotify);
    } catch {}
    try {
      entry.device.removeEventListener("gattserverdisconnected", entry.onDisconnect);
    } catch {}
    try {
      if (entry.device.gatt?.connected) entry.device.gatt.disconnect();
    } catch {}
    emit("linkClosed", { linkId, reason });
  }

  return {
    kind: "web-bluetooth-central",
    async start(opts = {}) {
      if (!isWebBluetoothSupported()) {
        running = false;
        return { state: "unsupported" };
      }
      serviceUuid = String(opts.serviceUuid || MESH_SERVICE_UUID).toLowerCase();
      characteristicUuid = String(opts.characteristicUuid || MESH_CHARACTERISTIC_UUID).toLowerCase();
      maxLinks = Number.isInteger(opts.maxLinks) && opts.maxLinks > 0 ? opts.maxLinks : 8;
      running = true;
      emit("state", { state: "poweredOn" });
      return { state: "poweredOn" };
    },
    async stop() {
      running = false;
      epoch += 1;
      for (const linkId of Array.from(live.keys())) {
        dropLink(linkId, "stopped");
      }
    },
    async send({ linkId, data }) {
      const entry = live.get(linkId);
      if (!running || !entry) throw new Error("BLE_LINK_NOT_FOUND");
      if (entry.queueDepth >= maxQueuePerLink) throw new Error("BLE_QUEUE_FULL");
      const bytes = base64Decode(data);
      if (bytes.byteLength > entry.mtu) throw new Error("BLE_PACKET_OVERSIZE");
      entry.queueDepth += 1;
      entry.chain = entry.chain
        .then(async () => {
          if (!live.has(linkId)) return;
          if (typeof entry.characteristic.writeValueWithoutResponse === "function") {
            await entry.characteristic.writeValueWithoutResponse(bytes);
          } else {
            await entry.characteristic.writeValue(bytes);
          }
        })
        .finally(() => {
          entry.queueDepth = Math.max(0, entry.queueDepth - 1);
        });
      return entry.chain;
    },
    async close({ linkId }) {
      dropLink(linkId, "closed");
    },
    addListener(event, cb) {
      if (listeners[event]) listeners[event].add(cb);
      return Promise.resolve({
        remove() {
          listeners[event]?.delete(cb);
        },
      });
    },
    /** Must be called from a user gesture (click/tap) in Web Bluetooth browsers. */
    async connectPeer({ mtu = defaultMtu } = {}) {
      if (!isWebBluetoothSupported()) {
        throw new Error("WEB_BLUETOOTH_UNSUPPORTED: This browser does not support Web Bluetooth (use Android/Desktop Chrome, Capacitor iOS/Android app, or Wi-Fi Mesh)");
      }
      if (!running) {
        await this.start({ serviceUuid, characteristicUuid, maxLinks });
      }
      if (live.size >= maxLinks) {
        throw new Error(`BLE_MAX_LINKS_REACHED: Already connected to ${maxLinks} Bluetooth peers`);
      }
      const myEpoch = epoch;
      const device = await navigator.bluetooth.requestDevice({
        filters: [{ services: [serviceUuid] }],
      });
      const hangUp = () => {
        try {
          device.gatt.disconnect();
        } catch {}
      };
      // stop() or revoke() may come while the chooser or the connection is pending.
      const assertStillOn = () => {
        if (running && epoch === myEpoch) return;
        hangUp();
        throw new Error("BLE_STOPPED: Bluetooth mesh was stopped while pairing");
      };
      assertStillOn();
      let characteristic;
      try {
        const server = await device.gatt.connect();
        const service = await server.getPrimaryService(serviceUuid);
        characteristic = await service.getCharacteristic(characteristicUuid);
      } catch (err) {
        hangUp();
        throw err;
      }
      assertStillOn();
      const linkId = randomSessionLinkId();
      const clampedMtu = Math.min(BLE_MAX_MTU, Math.max(BLE_MIN_MTU, Math.floor(mtu)));

      let windowSec = Math.floor(Date.now() / 1000);
      let pktsInSec = 0;
      let floodSecs = 0;

      const onNotify = (ev) => {
        if (!live.has(linkId)) return;
        const nowSec = Math.floor(Date.now() / 1000);
        if (nowSec !== windowSec) {
          if (pktsInSec > 200) floodSecs += 1;
          else floodSecs = 0;
          windowSec = nowSec;
          pktsInSec = 0;
          if (floodSecs >= 3) {
            dropLink(linkId, "flood");
            return;
          }
        }
        pktsInSec += 1;
        if (pktsInSec > 200) return;

        const dv = ev?.target?.value ?? characteristic.value;
        if (!dv) return;
        const bytes = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
        if (bytes.byteLength === 0 || bytes.byteLength > clampedMtu) return;
        emit("packet", { linkId, data: base64Encode(bytes) });
      };

      const onDisconnect = () => dropLink(linkId, "disconnected");
      device.addEventListener("gattserverdisconnected", onDisconnect);
      characteristic.addEventListener("characteristicvaluechanged", onNotify);
      if (typeof characteristic.startNotifications === "function") {
        await characteristic.startNotifications();
      }
      assertStillOn();

      live.set(linkId, {
        device,
        characteristic,
        mtu: clampedMtu,
        onNotify,
        onDisconnect,
        queueDepth: 0,
        chain: Promise.resolve(),
      });
      emit("linkOpen", { linkId, mtu: clampedMtu, role: "central" });
      return { ok: true, linkId, mtu: clampedMtu, role: "central" };
    },
  };
}
