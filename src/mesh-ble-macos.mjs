/**
 * mesh-ble-macos.mjs — macOS CoreBluetooth GATT Peripheral (`CBPeripheralManager`)
 * `BlePluginLike` adapter for Pillar-OS 0.2.0 (`46F5640B-CDF5-4916-81C3-FEDB4F38F014`).
 *
 * Compiles `native/macos-ble-peripheral.swift` on demand using Apple's built-in `swiftc`
 * (zero npm C++ addons) with an embedded `__TEXT,__info_plist` section and speaks
 * newline-delimited JSON over stdio. Exposes only random per-session `linkId`s to
 * `BleLinkManager` — `CBCentral.identifier` never leaves the native helper process.
 */
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import {
  MESH_CHARACTERISTIC_UUID,
  MESH_CHARACTERISTIC_UUID_LOWER,
  MESH_SERVICE_UUID,
  MESH_SERVICE_UUID_LOWER,
} from "./mesh-ble-web.mjs";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SWIFT_SRC = join(PKG_ROOT, "native", "macos-ble-peripheral.swift");
const INFO_PLIST = join(PKG_ROOT, "native", "Info.plist");
const CACHE_DIR = join(PKG_ROOT, ".cache", "macos-ble");

/**
 * Unforgeable registry of authentic hardware `CBPeripheralManager` plugins created in this process
 * (never populated when `spawnHelper` is injected or on non-macOS platforms).
 */
const AUTHENTIC_MACOS_BLE_HARDWARE = new WeakMap();

export function inspectHardwareBlePlugin(plugin) {
  const rec = plugin && typeof plugin === "object" ? AUTHENTIC_MACOS_BLE_HARDWARE.get(plugin) : null;
  if (!rec) {
    return {
      isAuthenticHardwarePlugin: false,
      realBluetoothHardwareReady: false,
      realPeerConnected: false,
      hostOsFamily: process.platform === "darwin" ? "macos" : process.platform,
    };
  }
  return {
    isAuthenticHardwarePlugin: true,
    realBluetoothHardwareReady: Boolean(rec.advertisingConfirmed),
    realPeerConnected: rec.stats.linksOpened >= 1,
    binaryPath: rec.binaryPath,
    hostOsFamily: "macos",
  };
}

export function ensureMacosBleHelperBinary({ cacheDir = CACHE_DIR } = {}) {
  if (process.platform !== "darwin") {
    throw new Error("MACOS_COREBLUETOOTH_UNSUPPORTED_OS: CoreBluetooth GATT peripheral requires macOS (darwin)");
  }
  if (!existsSync(SWIFT_SRC) || !existsSync(INFO_PLIST)) {
    throw new Error(`MACOS_BLE_NATIVE_SOURCE_MISSING: Expected ${SWIFT_SRC} and ${INFO_PLIST}`);
  }
  const digest = createHash("sha256")
    .update(readFileSync(SWIFT_SRC))
    .update("\0")
    .update(readFileSync(INFO_PLIST))
    .digest("hex")
    .slice(0, 16);
  mkdirSync(cacheDir, { recursive: true });
  const binPath = join(cacheDir, `pillar-macos-ble-peripheral-${process.arch}-${digest}`);
  if (!existsSync(binPath)) {
    execFileSync(
      "swiftc",
      [
        "-O",
        SWIFT_SRC,
        "-framework",
        "CoreBluetooth",
        "-framework",
        "Foundation",
        "-Xlinker",
        "-sectcreate",
        "-Xlinker",
        "__TEXT",
        "-Xlinker",
        "__info_plist",
        "-Xlinker",
        INFO_PLIST,
        "-o",
        binPath,
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
  }
  return binPath;
}

export function probeMacosCoreBluetoothPeripheral({ cacheDir = CACHE_DIR, timeoutMs = 4_000 } = {}) {
  if (process.platform !== "darwin") {
    return { ok: false, state: "unsupported", authorization: "unsupported", platform: process.platform };
  }
  const binPath = ensureMacosBleHelperBinary({ cacheDir });
  const out = execFileSync(binPath, ["--probe"], {
    encoding: "utf8",
    timeout: timeoutMs,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const firstLine = out.trim().split("\n").find((l) => l.trim().startsWith("{"));
  if (!firstLine) {
    throw new Error("MACOS_BLE_PROBE_EMPTY_OUTPUT");
  }
  return { ...JSON.parse(firstLine), binaryPath: binPath };
}

/**
 * Node `BlePluginLike` implementation backed by macOS `CBPeripheralManager` (GATT Peripheral)
 * or an injectable `spawnHelper` process for deterministic stdio contract tests.
 */
export function createMacosCoreBluetoothPeripheralPlugin({
  mtu = 180,
  maxLinks = 8,
  cacheDir = CACHE_DIR,
  spawnHelper = null,
} = {}) {
  const listeners = {
    linkOpen: new Set(),
    packet: new Set(),
    linkClosed: new Set(),
    state: new Set(),
    advertising: new Set(),
  };
  const stats = {
    serviceUuid: MESH_SERVICE_UUID_LOWER,
    characteristicUuid: MESH_CHARACTERISTIC_UUID_LOWER,
    mtu,
    packetsOut: 0,
    packetsIn: 0,
    bytesOut: 0,
    bytesIn: 0,
    linksOpened: 0,
  };

  let child = null;
  let rl = null;
  let nextReqId = 1;
  let advertisingConfirmed = false;
  let resolvedBinPath = null;
  const pending = new Map();

  function emit(ev, payload) {
    for (const cb of Array.from(listeners[ev] ?? [])) {
      try {
        cb(payload);
      } catch {}
    }
  }

  function rejectAllPending(err) {
    for (const [, p] of pending) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    pending.clear();
  }

  function ensureChild() {
    if (child) return child;
    if (spawnHelper) {
      child = spawnHelper();
    } else {
      resolvedBinPath = ensureMacosBleHelperBinary({ cacheDir });
      child = spawn(resolvedBinPath, [], {
        stdio: ["pipe", "pipe", "pipe"],
      });
    }
    rl = createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith("{")) return;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (Object.prototype.hasOwnProperty.call(msg, "reply")) {
        const entry = pending.get(msg.reply);
        if (entry) {
          pending.delete(msg.reply);
          clearTimeout(entry.timer);
          if (msg.ok) entry.resolve(msg);
          else entry.reject(new Error(String(msg.error || "MACOS_BLE_CMD_FAILED")));
        }
        return;
      }
      if (msg.ev === "linkOpen") {
        stats.linksOpened += 1;
        if (typeof msg.mtu === "number" && Number.isFinite(msg.mtu)) {
          stats.mtu = msg.mtu;
        }
        emit("linkOpen", { linkId: msg.linkId, mtu: msg.mtu ?? mtu, role: "peripheral" });
      } else if (msg.ev === "packet") {
        const rawLen = Buffer.from(String(msg.data ?? ""), "base64").byteLength;
        stats.packetsIn += 1;
        stats.bytesIn += rawLen;
        emit("packet", { linkId: msg.linkId, data: msg.data });
      } else if (msg.ev === "linkClosed") {
        emit("linkClosed", { linkId: msg.linkId, reason: msg.reason ?? "closed" });
      } else if (msg.ev === "state") {
        emit("state", { state: msg.state, authorization: msg.authorization });
      } else if (msg.ev === "advertising") {
        if (msg.ok === true) advertisingConfirmed = true;
        emit("advertising", msg);
      }
    });
    child.once("exit", (code, signal) => {
      child = null;
      rl = null;
      rejectAllPending(new Error(`MACOS_BLE_HELPER_EXITED (code=${code ?? "null"} signal=${signal ?? "null"})`));
    });
    return child;
  }

  function callHelper(cmdObj, timeoutMs = 6_000) {
    const proc = ensureChild();
    const id = nextReqId++;
    return new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        rejectPromise(new Error(`MACOS_BLE_CMD_TIMEOUT:${cmdObj.cmd}`));
      }, timeoutMs);
      pending.set(id, { resolve: resolvePromise, reject: rejectPromise, timer });
      proc.stdin.write(`${JSON.stringify({ ...cmdObj, id })}\n`);
    });
  }

  const api = {
    kind: "macos-corebluetooth-peripheral",
    async start(opts = {}) {
      const svc = String(opts.serviceUuid || MESH_SERVICE_UUID);
      const ch = String(opts.characteristicUuid || MESH_CHARACTERISTIC_UUID);
      stats.serviceUuid = svc.toLowerCase();
      stats.characteristicUuid = ch.toLowerCase();
      const res = await callHelper({
        cmd: "start",
        serviceUuid: svc,
        characteristicUuid: ch,
        maxLinks: Number.isInteger(opts.maxLinks) && opts.maxLinks > 0 ? opts.maxLinks : maxLinks,
        mtu,
      });
      if (res.advertising) advertisingConfirmed = true;
      return { state: res.state ?? "poweredOn", advertising: Boolean(res.advertising) };
    },
    async stop() {
      advertisingConfirmed = false;
      if (!child) return;
      const proc = child;
      try {
        await callHelper({ cmd: "stop" }, 2_500);
      } catch {}
      child = null;
      if (rl) {
        rl.close();
        rl = null;
      }
      try {
        proc.stdin.end();
        proc.kill("SIGTERM");
      } catch {}
    },
    async send({ linkId, data }) {
      const rawLen = Buffer.from(String(data ?? ""), "base64").byteLength;
      await callHelper({ cmd: "send", linkId, data }, 4_000);
      stats.packetsOut += 1;
      stats.bytesOut += rawLen;
    },
    async close({ linkId }) {
      if (!child) return;
      await callHelper({ cmd: "close", linkId }, 2_500);
    },
    addListener(event, cb) {
      if (listeners[event]) listeners[event].add(cb);
      return Promise.resolve({
        remove() {
          listeners[event]?.delete(cb);
        },
      });
    },
    getStats() {
      return {
        ...stats,
        totalPackets: stats.packetsIn + stats.packetsOut,
        totalBytes: stats.bytesIn + stats.bytesOut,
      };
    },
  };

  if (!spawnHelper && process.platform === "darwin") {
    AUTHENTIC_MACOS_BLE_HARDWARE.set(api, {
      get advertisingConfirmed() {
        return advertisingConfirmed;
      },
      get binaryPath() {
        return resolvedBinPath;
      },
      stats,
    });
  }

  return api;
}
