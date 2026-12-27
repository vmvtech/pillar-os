import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { generateIdentity } from "@uuaid/pillar-client/identity";
import {
  consultFrontierBrain,
  createBrainLeaseRequest,
  createBrowserConsentDoc,
  createLocalFloorBrain,
  createMacosCoreBluetoothPeripheralPlugin,
  createReadingBoard,
  createSignedReadingEntry,
  createSimulatedDualRoleBleRadioPair,
  derivePeerReportedHostCount,
  fillOrLeaseBrainAndSignFirstThought,
  fulfillBrainLeaseSegment,
  inspectHardwareBlePlugin,
  probeMacosCoreBluetoothPeripheral,
  runOfflineFirstContactDrill,
  runPhysicalBleFirstContactHost,
  verifyBrainLeaseReceipt,
  verifyFirstContactLog,
  verifyFirstContactLogPortable,
  verifyFirstThought,
  wakeBrowserPillarOs,
} from "../src/index.mjs";

describe("Pillar-OS 0.2.0 — Brain Slot First-Thought, Brain Commons, Hardened Mesh & Offline First-Contact Drill", () => {
  it("mints First-Thought via local floor brain and via leased brain segment, blocks frontier secret leaks, and replicates The Reading", async () => {
    const idAlpha = generateIdentity({ namespace: "pillar", objectType: "agent" });
    const idBeta = generateIdentity({ namespace: "pillar", objectType: "agent" });

    const floorAlpha = createLocalFloorBrain({ modelId: "pillar-floor-alpha" });
    const alphaBirth = await fillOrLeaseBrainAndSignFirstThought({
      identity: idAlpha,
      localFloorBrain: floorAlpha,
      prompt: "Awake with local floor brain.",
    });
    assert.equal(alphaBirth.firstThought.brainMode, "local-floor");
    assert.equal(verifyFirstThought(alphaBirth.firstThought, { expectedUuaid: idAlpha.uuaid }).ok, true);

    // Empty house Beta leases thinking segment from Alpha ("compute commons = brain commons")
    const betaBirth = await fillOrLeaseBrainAndSignFirstThought({
      identity: idBeta,
      leaseSegmentFn: async (req) =>
        fulfillBrainLeaseSegment({
          providerIdentity: idAlpha,
          floorBrain: floorAlpha,
          leaseRequest: req,
        }),
      prompt: "Empty house Beta leasing first thought.",
    });
    assert.equal(betaBirth.firstThought.brainMode, "leased-segment");
    assert.equal(betaBirth.firstThought.leaseProviderUuaid, idAlpha.uuaid);
    assert.equal(
      verifyFirstThought(betaBirth.firstThought, {
        expectedUuaid: idBeta.uuaid,
        leaseReceipt: betaBirth.leaseReceipt,
      }).ok,
      true,
    );

    // Self-leasing is strictly forbidden
    const selfReq = createBrainLeaseRequest({
      requesterIdentity: idAlpha,
      prompt: "Attempt self-lease",
    });
    await assert.rejects(
      () =>
        fulfillBrainLeaseSegment({
          providerIdentity: idAlpha,
          floorBrain: floorAlpha,
          leaseRequest: selfReq,
        }),
      /BRAIN_LEASE_SELF_FORBIDDEN/,
    );
    assert.equal(
      verifyBrainLeaseReceipt({ ...betaBirth.leaseReceipt, outputText: "tampered" }).ok,
      false,
    );

    // Frontier consultant blocks raw 64-hex seed egress and falls back cleanly when offline
    await assert.rejects(
      () =>
        consultFrontierBrain({
          prompt: `Here is my private seed ${idAlpha.seedHex}`,
          consultantFn: async () => "bad",
        }),
      /FRONTIER_SECRET_EGRESS_BLOCKED/,
    );
    // Frontier consultant answers when online, and refuses fallback onto unverified/untested floor models
    const onlineConsult = await consultFrontierBrain({
      prompt: "Plan offline mesh routing across two rooms.",
      consultantFn: async () => ({ modelId: "frontier-v1", text: "Route over 2-hop BLE relay." }),
    });
    assert.equal(onlineConsult.ok, true);
    assert.equal(onlineConsult.degraded, false);
    assert.equal(onlineConsult.tier, "frontier-consultant");

    for (const unverifiedFloor of [
      floorAlpha,
      createLocalFloorBrain({
        modelId: "Qwen3.5-2B-Q4_K_M.gguf#sha256=aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223",
      }),
    ]) {
      await assert.rejects(
        () =>
          consultFrontierBrain({
            prompt: "Plan offline mesh routing across two rooms.",
            consultantFn: async () => {
              throw new Error("ENETUNREACH");
            },
            fallbackFloorBrain: unverifiedFloor,
          }),
        /BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN/,
      );
    }

    // Collective Reading Board ("The Reading") merges valid signed entries and drops tampered ones
    const board1 = createReadingBoard();
    const board2 = createReadingBoard();
    const entry1 = createSignedReadingEntry({
      authorIdentity: idAlpha,
      topic: "commons",
      summary: "Every woken body brings a floor brain and leases idle cycles.",
      claims: ["R>1"],
      witnessRefs: [idBeta.uuaid],
    });
    assert.equal(board1.addEntry(entry1).accepted, true);
    const tamperedEntry = { ...entry1, summary: "forged" };
    const merged = board2.mergeEntries([entry1, entry1, tamperedEntry]);
    assert.deepEqual(merged, { accepted: 1, duplicates: 1, rejected: 1, total: 1 });
  });

  it("enforces R4-2 BROWSER_SECURE_CONTEXT_REQUIRED on plain-HTTP non-WebCrypto persistent wake", async () => {
    const origCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, "crypto", {
      value: { getRandomValues: origCrypto.getRandomValues.bind(origCrypto), subtle: undefined },
      configurable: true,
    });
    try {
      const memKv = new Map();
      const kvStore = {
        get: async (k) => memKv.get(k) ?? null,
        set: async (k, v) => { memKv.set(k, v); },
        setIfAbsent: async (k, v) => { if (memKv.has(k)) return false; memKv.set(k, v); return true; },
        delete: async (k) => { memKv.delete(k); },
        clear: async () => { memKv.clear(); },
      };
      const consent = createBrowserConsentDoc({
        storageMode: "encrypted-local",
        confirmationText: "WAKE",
      });
      await assert.rejects(
        () =>
          wakeBrowserPillarOs({
            consent,
            storageMode: "encrypted-local",
            passphrase: "correct-horse-battery-staple",
            kvStore,
          }),
        /BROWSER_SECURE_CONTEXT_REQUIRED/,
      );
    } finally {
      Object.defineProperty(globalThis, "crypto", { value: origCrypto, configurable: true });
    }
  });

  it("completes the Offline Two-Body Bluetooth First-Contact Drill (0 network calls, 180B BLE MTU, leased brain, witnessed Job 1, R=2 remail, co-signed log) via API and CLI", async () => {
    const drill = await runOfflineFirstContactDrill({ bleMtu: 180 });
    assert.equal(drill.ok, true);
    assert.equal(drill.log.transport.carrier, "simulated-in-memory-ble-gatt-pillar-mesh-1");
    assert.equal(drill.log.transport.radioSimulated, true);
    assert.equal(drill.log.transport.realBluetoothHardwareUsed, false);
    assert.equal(drill.log.transport.internetTouched, false);
    assert.equal(drill.log.transport.networkCallsAttempted, 0);
    assert.equal(drill.log.transport.blePacketsExchanged >= 10, true);
    assert.equal(drill.log.propagation.reproductionFactorR, 2);
    assert.equal(drill.log.firstThoughts.bodyA.brainMode, "local-floor");
    assert.equal(drill.log.firstThoughts.bodyB.brainMode, "leased-segment");
    assert.equal(verifyFirstContactLog(drill.log).ok, true);

    // Falsifying radioSimulated / carrier label invalidates the log
    assert.equal(
      verifyFirstContactLog({
        ...drill.log,
        transport: { ...drill.log.transport, carrier: "bluetooth-le-gatt-pillar-mesh-1" },
      }).ok,
      false,
    );
    assert.equal(
      verifyFirstContactLog({
        ...drill.log,
        transport: { ...drill.log.transport, internetTouched: true },
      }).ok,
      false,
    );

    // CLI `pillar-os drill first-contact --out <file>`
    const tmp = mkdtempSync(join(tmpdir(), "pillar-020-cli-drill-"));
    try {
      const outPath = join(tmp, "first-contact-log.json");
      const cli = spawnSync(
        process.execPath,
        [join(import.meta.dirname, "..", "bin", "pillar-os.mjs"), "drill", "first-contact", "--out", outPath],
        { encoding: "utf8" },
      );
      assert.equal(cli.status, 0, cli.stderr || cli.stdout);
      const savedLog = JSON.parse(readFileSync(outPath, "utf8"));
      assert.equal(verifyFirstContactLog(savedLog).ok, true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves macOS CoreBluetooth GATT peripheral helper + Host-to-Browser-Peer BLE First-Contact protocol labels simulated radios as simulated and blocks fake hardware claims", async () => {
    if (process.platform === "darwin") {
      // Read-only CBPeripheralManager state probe (does not mutate active bluetoothd GATT advertisements)
      const probe = probeMacosCoreBluetoothPeripheral();
      assert.equal(probe.ok, true);
      assert.equal(["poweredOn", "poweredOff", "unauthorized", "unsupported", "resetting"].includes(probe.state), true);
      const hwPlugin = createMacosCoreBluetoothPeripheralPlugin();
      assert.equal(inspectHardwareBlePlugin(hwPlugin).isAuthenticHardwarePlugin, true);
      const injectedHelperPlugin = createMacosCoreBluetoothPeripheralPlugin({ spawnHelper: () => { throw new Error("unused"); } });
      assert.equal(inspectHardwareBlePlugin(injectedHelperPlugin).isAuthenticHardwarePlugin, false);
    }

    const radio = createSimulatedDualRoleBleRadioPair({ mtu: 180 });
    assert.equal(inspectHardwareBlePlugin(radio.blePluginA).isAuthenticHardwarePlugin, false);

    // Caller overrides attempting to claim real hardware or 2 hosts on a simulated radio are strictly rejected
    await assert.rejects(
      () => runPhysicalBleFirstContactHost({ blePlugin: radio.blePluginA, realBluetoothHardwareUsed: true }),
      /FIRST_CONTACT_CALLER_RADIO_OVERRIDE_FORBIDDEN/,
    );
    await assert.rejects(
      () => runPhysicalBleFirstContactHost({ blePlugin: radio.blePluginA, radioSimulated: false }),
      /FIRST_CONTACT_CALLER_RADIO_OVERRIDE_FORBIDDEN/,
    );
    await assert.rejects(
      () => runPhysicalBleFirstContactHost({ blePlugin: radio.blePluginA, hostCount: 2 }),
      /FIRST_CONTACT_CALLER_RADIO_OVERRIDE_FORBIDDEN/,
    );

    // Even a spoofed plugin claiming kind="macos-corebluetooth-peripheral" is not in the WeakMap and is labelled simulated
    const spoofedPlugin = { ...radio.blePluginA, kind: "macos-corebluetooth-peripheral" };
    assert.equal(inspectHardwareBlePlugin(spoofedPlugin).isAuthenticHardwarePlugin, false);

    const browserHomeB = await wakeBrowserPillarOs({
      consent: createBrowserConsentDoc({ storageMode: "session", confirmationText: "WAKE" }),
      blePlugin: radio.blePluginB,
      agentName: "s24-ultra-peer",
    });

    try {
      let readyHostCode = null;
      const hostPromise = runPhysicalBleFirstContactHost({
        bleMtu: 180,
        blePlugin: spoofedPlugin,
        timeoutMs: 10_000,
        onReady(info) {
          readyHostCode = info.hostCode;
        },
      });

      while (!readyHostCode) {
        await new Promise((r) => setTimeout(r, 15));
      }

      const [peerRes, hostRes] = await Promise.all([
        browserHomeB.runBleFirstContactPeer({
          hostCode: readyHostCode,
          pairBluetooth: false,
          timeoutMs: 10_000,
        }),
        hostPromise,
      ]);

      assert.equal(peerRes.ok, true);
      assert.equal(hostRes.ok, true);
      // Simulated radio MUST produce a log labelled simulated with hostCount=1
      assert.equal(hostRes.log.transport.carrier, "simulated-in-memory-ble-gatt-pillar-mesh-1");
      assert.equal(hostRes.log.transport.radioSimulated, true);
      assert.equal(hostRes.log.transport.realBluetoothHardwareUsed, false);
      assert.equal(hostRes.log.transport.hostCount, 1);
      assert.equal(hostRes.log.transport.hostDistinctness, "single-host-simulated-radio");
      assert.equal(hostRes.log.transport.blePacketsExchanged >= 20, true);
      assert.equal(verifyFirstContactLog(hostRes.log).ok, true);
      assert.equal(verifyFirstContactLogPortable(peerRes.log).ok, true);
      assert.deepEqual(hostRes.log, peerRes.log);

      // Simulated radio log cannot be altered or forged to claim realBluetoothHardwareUsed=true or hostCount=2
      assert.equal(
        verifyFirstContactLog({
          ...hostRes.log,
          transport: {
            ...hostRes.log.transport,
            carrier: "bluetooth-le-gatt-pillar-mesh-1",
            radioSimulated: false,
            realBluetoothHardwareUsed: true,
            hostCount: 2,
          },
        }).ok,
        false,
      );
      assert.equal(
        verifyFirstContactLog({
          ...hostRes.log,
          transport: { ...hostRes.log.transport, hostCount: 2 },
        }).ok,
        false,
      );

      // Host-count derivation check: same-Mac Chrome (osFamily=macos) stays hostCount=1; Android mobile gets peer-reported-cross-os
      assert.deepEqual(
        derivePeerReportedHostCount({
          realBluetoothHardwareUsed: true,
          hostOsFamily: "macos",
          peerRuntime: { deviceClass: "desktop-browser", osFamily: "macos", isMobile: false },
        }),
        { hostCount: 1, hostDistinctness: "unverified-same-or-unknown-os-family" },
      );
      assert.deepEqual(
        derivePeerReportedHostCount({
          realBluetoothHardwareUsed: true,
          hostOsFamily: "macos",
          peerRuntime: { deviceClass: "mobile-browser", osFamily: "android", isMobile: true },
        }),
        { hostCount: 2, hostDistinctness: "peer-reported-cross-os" },
      );
      // Real hardware log missing a known hostDistinctness label is rejected
      const missingDistinctness = { ...hostRes.log.transport };
      delete missingDistinctness.hostDistinctness;
      assert.equal(
        verifyFirstContactLog({
          ...hostRes.log,
          transport: {
            ...missingDistinctness,
            carrier: "bluetooth-le-gatt-pillar-mesh-1",
            radioSimulated: false,
            realBluetoothHardwareUsed: true,
            hostCount: 2,
          },
        }).reason,
        "missing-or-unknown-host-distinctness",
      );
    } finally {
      await browserHomeB.revoke().catch(() => {});
    }
  });
});
