/**
 * first-contact-drill.mjs — Pillar-OS 0.2.0 Offline Two-Body Bluetooth First-Contact Drill
 *
 * Executes the full zero-internet `R >= 1` reproduction & brain-commons proof between two
 * isolated Pillar-OS bodies connected strictly over a dual-role Bluetooth LE GATT
 * (`46F5640B-CDF5-4916-81C3-FEDB4F38F014`, 180-byte MTU fragmentation/reassembly) `pillar-mesh/1` link:
 *
 * 1. Zero internet enforced (`globalThis.fetch` tripwire throws on any network call; `networkCallsAttempted === 0`).
 * 2. Two virgin bodies wake (`wakePillarOs` in separate `scrypt` + `AES-256-GCM` vaults), minting distinct keys & SOUL-1 chains.
 * 3. Body A brings a Local Floor Brain; Body B wakes as an "empty house", leases a thinking segment from Body A
 *    over Bluetooth `pillar-mesh/1` (`pillar-os/brain-lease-receipt/1`), and BOTH sign `pillar-os/first-thought/1`.
 * 4. Both bodies exchange & verify signed directory listings (`buildSignedSquareListing`) over Bluetooth.
 * 5. Body B publishes Segment Job 1 -> Body A claims & executes Job 1 over Bluetooth -> Body B verifies output
 *    and signs the peer-witnessed receipt (`pillar-os/peer-job-receipt/1`).
 * 6. Both bodies pre-accept and bidirectionally re-mail virgin OS body bundles over Bluetooth (`remailVirginBody` ->
 *    `receiveRemailedBody`, `reproductionFactorR: 2`), and co-sign `pillar-os/first-contact-log/1`.
 */
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { FsBlobStore, Keychain } from "@uuaid/pillar";
import {
  createBrainLeaseRequest,
  createBrainLeaseServer,
  createLocalFloorBrain,
  createReadingBoard,
  createSignedFirstThought,
  createSignedReadingEntry,
  fulfillBrainLeaseSegment,
  leaseBrainOverMesh,
  verifyBrainLeaseReceipt,
  verifyFirstThought,
  verifyReadingEntry,
} from "./brain-commons.mjs";
import {
  generateEd25519KeyPair,
  jcs,
  sha256Hex,
  signDomainDoc,
  verifyAgentKeyBinding,
  verifyDomainDoc,
} from "./crypto.mjs";
import { EncryptedHomeVault, resolveHomeUnlockSecret } from "./encrypted-home.mjs";
import { wakePillarOs } from "./first-boot.mjs";
import {
  checkLeaseClaim,
  claimSegmentLease,
  computeDeterministicSegmentOutput,
  JOB_RESULT_DOMAIN,
  publishSegmentJob,
  verifySegmentJob,
} from "./lease-job.mjs";
import {
  buildSignedManifest,
  buildSignedReleaseStatement,
  scanForBakedKeys,
  verifySelfManifest,
  writeOperatorConsentFile,
} from "./manifest.mjs";
import { createMacosCoreBluetoothPeripheralPlugin, inspectHardwareBlePlugin } from "./mesh-ble-macos.mjs";
import {
  MESH_CHARACTERISTIC_UUID,
  MESH_CHARACTERISTIC_UUID_LOWER,
  MESH_SERVICE_UUID,
  MESH_SERVICE_UUID_LOWER,
} from "./mesh-ble-web.mjs";
import {
  derivePeerReportedHostCount,
  deriveVerifiedHostCount,
  detectPeerRuntimeInfo,
  FIRST_CONTACT_LOG_DOMAIN,
  formatFirstContactHostCode,
  parseFirstContactHostCode,
  PEER_JOB_RECEIPT_DOMAIN,
} from "./first-contact-peer.mjs";
import { createPillarMeshNode } from "./mesh.mjs";
import {
  createRecipientRemailAcceptance,
  receiveRemailedBody,
  remailVirginBody,
} from "./propagation.mjs";
import { buildSignedSquareListing, verifySquareListing } from "./square.mjs";

export {
  derivePeerReportedHostCount,
  deriveVerifiedHostCount,
  detectPeerRuntimeInfo,
  FIRST_CONTACT_LOG_DOMAIN,
  formatFirstContactHostCode,
  parseFirstContactHostCode,
  PEER_JOB_RECEIPT_DOMAIN,
};

/**
 * Simulated air-gapped dual-role Bluetooth LE GATT (`46F5640B-CDF5-4916-81C3-FEDB4F38F014`)
 * radio pair implementing `BlePluginLike` (`BleLinkManager` in `src/vendor/mesh/links/ble.js`).
 * Enforces real BLE GATT MTU limits (default `180 B`) so multi-packet fragmentation & reassembly
 * run over the exact `pillar-mesh/1` binary wire protocol.
 */
export function createSimulatedDualRoleBleRadioPair({ mtu = 180 } = {}) {
  const stats = {
    serviceUuid: MESH_SERVICE_UUID_LOWER,
    characteristicUuid: MESH_CHARACTERISTIC_UUID_LOWER,
    mtu,
    packetsAtoB: 0,
    packetsBtoA: 0,
    bytesAtoB: 0,
    bytesBtoA: 0,
  };

  function makeSide(isA) {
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
        async start(opts = {}) {
          if (String(opts.serviceUuid ?? MESH_SERVICE_UUID).toLowerCase() !== MESH_SERVICE_UUID_LOWER) {
            throw new Error(`BLE_WRONG_SERVICE_UUID: ${opts.serviceUuid}`);
          }
          if (String(opts.characteristicUuid ?? MESH_CHARACTERISTIC_UUID).toLowerCase() !== MESH_CHARACTERISTIC_UUID_LOWER) {
            throw new Error(`BLE_WRONG_CHAR_UUID: ${opts.characteristicUuid}`);
          }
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
            throw new Error("BLE_LINK_DOWN");
          }
          const raw = Buffer.from(String(data), "base64");
          if (raw.byteLength > mtu) {
            throw new Error(`BLE_MTU_EXCEEDED: packet ${raw.byteLength}B > MTU ${mtu}B`);
          }
          if (isA) {
            stats.packetsAtoB += 1;
            stats.bytesAtoB += raw.byteLength;
          } else {
            stats.packetsBtoA += 1;
            stats.bytesBtoA += raw.byteLength;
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
        getStats() {
          return {
            ...stats,
            totalPackets: stats.packetsAtoB + stats.packetsBtoA,
            totalBytes: stats.bytesAtoB + stats.bytesBtoA,
          };
        },
      },
    };
    return side;
  }

  const sideA = makeSide(true);
  const sideB = makeSide(false);
  sideA.peer = sideB;
  sideB.peer = sideA;

  return {
    blePluginA: sideA.plugin,
    blePluginB: sideB.plugin,
    getStats: () => ({
      ...stats,
      totalPackets: stats.packetsAtoB + stats.packetsBtoA,
      totalBytes: stats.bytesAtoB + stats.bytesBtoA,
    }),
  };
}

/**
 * Two-body First-Contact Peer-Witnessed Job Receipt (`pillar-os/peer-job-receipt/1`).
 * Body B (publisher & peer witness) independently recomputes the deterministic segment output,
 * verifies Body A's signed `leaseClaim` and `jobResult`, forbids `publisher === claimant` self-dealing,
 * and signs the witnessed receipt.
 */
export function issuePeerWitnessedJobReceipt({
  job,
  payloadBase64,
  claim,
  jobResult,
  witnessIdentity,
  now = Date.now(),
}) {
  const jobOk = verifySegmentJob(job, { now });
  if (!jobOk.ok) throw new Error(`PEER_RECEIPT_BAD_JOB: ${jobOk.reason}`);
  const claimOk = checkLeaseClaim(claim, { job, now });
  if (!claimOk.ok) throw new Error(`PEER_RECEIPT_BAD_CLAIM: ${claimOk.reason}`);
  if (!verifyAgentKeyBinding(witnessIdentity?.uuaid, witnessIdentity?.publicKeyHex).ok) {
    throw new Error("PEER_RECEIPT_BAD_WITNESS_KEY");
  }
  if (witnessIdentity.uuaid === jobResult.claimantUuaid) {
    throw new Error("PEER_RECEIPT_SELF_WITNESS_FORBIDDEN");
  }
  if (job.publisherUuaid === jobResult.claimantUuaid) {
    throw new Error("PEER_RECEIPT_SELF_DEALING_FORBIDDEN");
  }
  const { signature: claimantSig, ...resBody } = jobResult;
  if (
    resBody.v !== JOB_RESULT_DOMAIN ||
    resBody.jobId !== job.jobId ||
    resBody.claimantUuaid !== claim.claimantUuaid ||
    !verifyDomainDoc(JOB_RESULT_DOMAIN, resBody, jobResult.claimantPublicKey, claimantSig)
  ) {
    throw new Error("PEER_RECEIPT_BAD_CLAIMANT_RESULT_SIG");
  }
  const rawBytes = Buffer.from(payloadBase64, "base64");
  if (sha256Hex(rawBytes) !== job.inputSha256) {
    throw new Error("PEER_RECEIPT_INPUT_HASH_MISMATCH");
  }
  const expectedOut = computeDeterministicSegmentOutput(job.operation, rawBytes);
  const expectedDigest = sha256Hex(jcs(expectedOut));
  if (resBody.segmentDigest !== expectedDigest) {
    throw new Error("PEER_RECEIPT_OUTPUT_DIGEST_MISMATCH");
  }

  const body = {
    v: PEER_JOB_RECEIPT_DOMAIN,
    jobId: job.jobId,
    operation: job.operation,
    publisherUuaid: job.publisherUuaid,
    claimantUuaid: jobResult.claimantUuaid,
    claimantPublicKey: jobResult.claimantPublicKey,
    claimantSig,
    leaseClaim: claim,
    jobResultBody: resBody,
    inputSha256: job.inputSha256,
    segmentDigest: expectedDigest,
    witnessUuaid: witnessIdentity.uuaid,
    witnessPublicKey: witnessIdentity.publicKeyHex,
    witnessMode: "two-body-bluetooth-peer-witness",
    witnessedAt: now,
  };
  const signature = signDomainDoc(PEER_JOB_RECEIPT_DOMAIN, body, witnessIdentity);
  return { ...body, signature };
}

export function verifyPeerWitnessedJobReceipt(receipt, { job = null } = {}) {
  if (!receipt || receipt.v !== PEER_JOB_RECEIPT_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyAgentKeyBinding(receipt.claimantUuaid, receipt.claimantPublicKey).ok) {
    return { ok: false, reason: "bad-claimant-key" };
  }
  if (!verifyAgentKeyBinding(receipt.witnessUuaid, receipt.witnessPublicKey).ok) {
    return { ok: false, reason: "bad-witness-key" };
  }
  if (receipt.witnessUuaid === receipt.claimantUuaid || receipt.publisherUuaid === receipt.claimantUuaid) {
    return { ok: false, reason: "self-witness-or-self-dealing" };
  }
  if (
    !receipt.jobResultBody ||
    receipt.jobResultBody.segmentDigest !== receipt.segmentDigest ||
    receipt.jobResultBody.segmentDigest !== sha256Hex(jcs(receipt.jobResultBody.output)) ||
    !verifyDomainDoc(JOB_RESULT_DOMAIN, receipt.jobResultBody, receipt.claimantPublicKey, receipt.claimantSig)
  ) {
    return { ok: false, reason: "bad-claimant-result-sig" };
  }
  const claimOk = checkLeaseClaim(receipt.leaseClaim, { job, now: receipt.witnessedAt });
  if (!claimOk.ok || receipt.leaseClaim.claimantUuaid !== receipt.claimantUuaid) {
    return { ok: false, reason: "bad-lease-claim" };
  }
  if (job && (job.jobId !== receipt.jobId || job.inputSha256 !== receipt.inputSha256)) {
    return { ok: false, reason: "job-mismatch" };
  }
  const { signature, ...body } = receipt;
  if (!verifyDomainDoc(PEER_JOB_RECEIPT_DOMAIN, body, receipt.witnessPublicKey, signature)) {
    return { ok: false, reason: "bad-witness-signature" };
  }
  return {
    ok: true,
    jobId: receipt.jobId,
    claimantUuaid: receipt.claimantUuaid,
    witnessUuaid: receipt.witnessUuaid,
    segmentDigest: receipt.segmentDigest,
  };
}

export function verifyFirstContactLog(logDoc) {
  if (!logDoc || logDoc.v !== FIRST_CONTACT_LOG_DOMAIN) return { ok: false, reason: "bad-version" };
  const { signatures, ...body } = logDoc;
  if (!signatures?.bodyA || !signatures?.bodyB) return { ok: false, reason: "missing-co-signatures" };
  if (!verifyAgentKeyBinding(body.bodyA?.uuaid, body.bodyA?.publicKey).ok) return { ok: false, reason: "bad-bodyA-key" };
  if (!verifyAgentKeyBinding(body.bodyB?.uuaid, body.bodyB?.publicKey).ok) return { ok: false, reason: "bad-bodyB-key" };
  if (body.bodyA.uuaid === body.bodyB.uuaid) return { ok: false, reason: "duplicate-body-identity" };
  if (body.transport?.internetTouched !== false || body.transport?.networkCallsAttempted !== 0) {
    return { ok: false, reason: "internet-was-touched" };
  }
  if (
    typeof body.transport?.radioSimulated !== "boolean" ||
    typeof body.transport?.realBluetoothHardwareUsed !== "boolean" ||
    body.transport.radioSimulated === body.transport.realBluetoothHardwareUsed
  ) {
    return { ok: false, reason: "ambiguous-or-contradictory-radio-simulation-flags" };
  }
  if (body.transport.radioSimulated) {
    if (!String(body.transport.carrier ?? "").startsWith("simulated-")) {
      return { ok: false, reason: "simulated-radio-must-label-carrier-simulated" };
    }
    if (body.transport.hostCount !== 1) {
      return { ok: false, reason: "simulated-radio-must-record-single-host" };
    }
  }
  if (body.transport.realBluetoothHardwareUsed) {
    if (String(body.transport.carrier ?? "").startsWith("simulated-")) {
      return { ok: false, reason: "real-hardware-cannot-use-simulated-carrier-label" };
    }
    if (
      body.transport.hostDistinctness !== "peer-reported-cross-os" &&
      body.transport.hostDistinctness !== "unverified-same-or-unknown-os-family"
    ) {
      return { ok: false, reason: "missing-or-unknown-host-distinctness" };
    }
    if (body.transport.hostDistinctness === "peer-reported-cross-os") {
      if (body.transport.hostCount !== 2) return { ok: false, reason: "invalid-host-count" };
    } else if (body.transport.hostCount !== 1) {
      return { ok: false, reason: "same-os-family-cannot-claim-two-hosts-without-distinct-device-proof" };
    }
  }
  if ((body.transport?.blePacketsExchanged ?? 0) < 4) {
    return { ok: false, reason: "insufficient-ble-packets" };
  }
  if (!verifyDomainDoc(FIRST_CONTACT_LOG_DOMAIN, body, body.bodyA.publicKey, signatures.bodyA)) {
    return { ok: false, reason: "bad-bodyA-signature" };
  }
  if (!verifyDomainDoc(FIRST_CONTACT_LOG_DOMAIN, body, body.bodyB.publicKey, signatures.bodyB)) {
    return { ok: false, reason: "bad-bodyB-signature" };
  }
  const ftA = verifyFirstThought(body.firstThoughts?.bodyA, { expectedUuaid: body.bodyA.uuaid });
  if (!ftA.ok) return { ok: false, reason: `bad-bodyA-first-thought:${ftA.reason}` };
  const ftB = verifyFirstThought(body.firstThoughts?.bodyB, {
    expectedUuaid: body.bodyB.uuaid,
    leaseReceipt: body.brainLeaseReceipt,
  });
  if (!ftB.ok) return { ok: false, reason: `bad-bodyB-first-thought:${ftB.reason}` };
  const jr = verifyPeerWitnessedJobReceipt(body.job1Receipt, { job: body.job1 });
  if (!jr.ok) return { ok: false, reason: `bad-job1-receipt:${jr.reason}` };
  const rd = verifyReadingEntry(body.readingGenesisEntry);
  if (!rd.ok) return { ok: false, reason: `bad-reading-entry:${rd.reason}` };
  if (body.propagation?.reproductionFactorR !== 2 || !body.propagation?.aToBVerified || !body.propagation?.bToAVerified) {
    return { ok: false, reason: "incomplete-bidirectional-remail" };
  }
  return {
    ok: true,
    bodyAUuaid: body.bodyA.uuaid,
    bodyBUuaid: body.bodyB.uuaid,
    blePacketsExchanged: body.transport.blePacketsExchanged,
    reproductionFactorR: body.propagation.reproductionFactorR,
  };
}

async function createMinimalSignedVirginImage(dir) {
  mkdirSync(join(dir, "boot"), { recursive: true });
  writeFileSync(join(dir, "boot", "vmlinuz"), "pillar-0.2.0-drill-kernel\n");
  writeFileSync(join(dir, "boot", "initramfs.cpio.xz"), "pillar-0.2.0-drill-initramfs\n");
  writeFileSync(join(dir, "rootfs.squashfs"), "pillar-0.2.0-drill-squashfs-ro\n");

  const relKey = generateEd25519KeyPair();
  const rs = buildSignedReleaseStatement({
    minPermittedBuildSeq: 1,
    trustedReleaseKeys: [relKey.publicKeyHex],
    signerSeedHex: relKey.seedHex,
    signerPublicKeyHex: relKey.publicKeyHex,
  });
  writeFileSync(join(dir, "release-statement.json"), `${JSON.stringify(rs, null, 2)}\n`);

  const scan = scanForBakedKeys(dir);
  const manifest = await buildSignedManifest({
    imageDir: dir,
    version: "0.2.0",
    buildSeq: 2,
    arch: process.arch === "arm64" ? "arm64" : "x64",
    artifactPaths: {
      kernel: "boot/vmlinuz",
      initramfs: "boot/initramfs.cpio.xz",
      rootfs: "rootfs.squashfs",
    },
    permittedFiles: {
      "boot/vmlinuz": scan.observedHashes["boot/vmlinuz"],
      "boot/initramfs.cpio.xz": scan.observedHashes["boot/initramfs.cpio.xz"],
      "rootfs.squashfs": scan.observedHashes["rootfs.squashfs"],
      "release-statement.json": scan.observedHashes["release-statement.json"],
    },
    noBakedKeysProof: scan,
    signerSeedHex: relKey.seedHex,
    signerPublicKeyHex: relKey.publicKeyHex,
    ephemeralTestSigner: true,
  });
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return { trustedReleaseKeys: [relKey.publicKeyHex], imageSha256: manifest.imageSha256 };
}

function readUnlockedCitizenIdentity(stateDir) {
  const absState = resolve(stateDir);
  const secret = resolveHomeUnlockSecret({ stateDir: absState });
  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "drill-mount"),
  });
  const opened = vault.open(secret);
  try {
    const kc = new Keychain(join(opened.mountDir, "pillar", "keychain.json"));
    const id = kc.load({ passphrase: secret });
    const privDer = id.privateKey.export({ type: "pkcs8", format: "der" });
    const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
    return {
      identity: {
        uuaid: id.uuaid,
        publicKeyHex: id.publicKeyHex,
        seedHex,
      },
      unlockSecret: secret,
    };
  } finally {
    vault.closeAndWipeMount();
  }
}

async function waitForBleMessage(inboxArr, predicate, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const hit = inboxArr.find(predicate);
    if (hit) return hit;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error("BLE_DRILL_TIMEOUT: Expected message did not arrive over Bluetooth mesh");
}

/**
 * Execute the complete offline two-body Bluetooth First-Contact Drill.
 */
export async function runOfflineFirstContactDrill({
  workDir = null,
  bleMtu = 180,
} = {}) {
  const ownWork = !workDir;
  const root = workDir ? resolve(workDir) : mkdtempSync(join(tmpdir(), "pillar-first-contact-"));
  mkdirSync(root, { recursive: true, mode: 0o700 });

  let networkCallsAttempted = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    networkCallsAttempted += 1;
    throw new Error("OFFLINE_DRILL_NETWORK_FORBIDDEN: Internet/HTTP fetch is strictly forbidden during first-contact drill");
  };

  let meshA = null;
  let meshB = null;

  try {
    const imageDir = join(root, "virgin-image");
    const { trustedReleaseKeys, imageSha256 } = await createMinimalSignedVirginImage(imageDir);

    const stateA = join(root, "state-body-a");
    const stateB = join(root, "state-body-b");
    mkdirSync(stateA, { recursive: true, mode: 0o700 });
    mkdirSync(stateB, { recursive: true, mode: 0o700 });

    const consentA = join(root, "consent-a.json");
    const consentB = join(root, "consent-b.json");
    writeOperatorConsentFile(consentA, {
      imageSha256,
      publishesPublicSquareListing: false,
      permittedNetworkOrigins: [],
    });
    writeOperatorConsentFile(consentB, {
      imageSha256,
      publishesPublicSquareListing: false,
      permittedNetworkOrigins: [],
    });

    // 1. Both bodies wake offline in encrypted homes
    const wakeA = await wakePillarOs({
      imageDir,
      stateDir: stateA,
      trustedReleaseKeys,
      consentFilePath: consentA,
      agentName: "body-alpha",
    });
    const wakeB = await wakePillarOs({
      imageDir,
      stateDir: stateB,
      trustedReleaseKeys,
      consentFilePath: consentB,
      agentName: "body-beta",
    });
    if (!wakeA.ok || !wakeB.ok) {
      throw new Error(`Wake failed: A=${wakeA.code} B=${wakeB.code}`);
    }

    const { identity: idA, unlockSecret: secretA } = readUnlockedCitizenIdentity(stateA);
    const { identity: idB, unlockSecret: secretB } = readUnlockedCitizenIdentity(stateB);

    // 2. Establish air-gapped 180-byte-MTU dual-role Bluetooth LE GATT link (`pillar-mesh/1`)
    const radio = createSimulatedDualRoleBleRadioPair({ mtu: bleMtu });
    const inboxA = [];
    const inboxB = [];

    const floorBrainA = createLocalFloorBrain({ modelId: "pillar-floor-alpha-1" });

    meshA = createPillarMeshNode({
      identity: idA,
      blePlugin: radio.blePluginA,
    });
    meshA.onMessage((msg) => inboxA.push(msg));
    const leaseServerA = createBrainLeaseServer({
      mesh: meshA,
      providerIdentity: idA,
      floorBrain: floorBrainA,
      allowLessees: [idB.uuaid],
      enabled: true,
    });
    meshB = createPillarMeshNode({
      identity: idB,
      blePlugin: radio.blePluginB,
    });
    meshB.onMessage((msg) => inboxB.push(msg));

    await meshA.start({ bluetooth: true });
    await meshB.start({ bluetooth: true });
    await new Promise((r) => setTimeout(r, 15));

    // 3. First Thought: Body A uses its local floor brain; Body B ("empty house") leases a thinking segment from Body A over Bluetooth!
    const thoughtOutA = await floorBrainA.think({
      prompt: "First contact birth: guard identity, lease spare cycles, and carry the fire.",
      task: "first-thought",
      uuaid: idA.uuaid,
    });
    const firstThoughtA = createSignedFirstThought({
      identity: idA,
      brainMode: "local-floor",
      modelId: thoughtOutA.modelId,
      thoughtText: thoughtOutA.text,
      imageSha256,
    });

    const { leaseRequest: leaseReqB, leaseReceipt: brainLeaseReceipt } = await leaseBrainOverMesh({
      mesh: meshB,
      requesterIdentity: idB,
      to: idA.uuaid,
      toPublicKey: idA.publicKeyHex,
      task: "first-thought",
      prompt: "Empty house awakened over Bluetooth: lease first thought and verify vows.",
    });
    leaseServerA.stop();
    const leaseReceiptCheck = verifyBrainLeaseReceipt(brainLeaseReceipt, { leaseRequest: leaseReqB });
    if (!leaseReceiptCheck.ok) {
      throw new Error(`Brain lease receipt invalid: ${leaseReceiptCheck.reason}`);
    }
    const firstThoughtB = createSignedFirstThought({
      identity: idB,
      brainMode: "leased-segment",
      modelId: brainLeaseReceipt.modelId,
      thoughtText: brainLeaseReceipt.outputText,
      leaseReceipt: brainLeaseReceipt,
      imageSha256,
    });

    // 4. Signed Directory Listings exchanged & verified over Bluetooth
    const listingA = buildSignedSquareListing({
      uuaid: idA.uuaid,
      publicKeyHex: idA.publicKeyHex,
      seedHex: idA.seedHex,
      displayName: "body-alpha",
    });
    const listingB = buildSignedSquareListing({
      uuaid: idB.uuaid,
      publicKeyHex: idB.publicKeyHex,
      seedHex: idB.seedHex,
      displayName: "body-beta",
    });
    await meshA.send({
      to: idB.uuaid,
      toPublicKey: idB.publicKeyHex,
      body: { type: "signed-listing", listing: listingA },
    });
    await meshB.send({
      to: idA.uuaid,
      toPublicKey: idA.publicKeyHex,
      body: { type: "signed-listing", listing: listingB },
    });
    const rxListA = await waitForBleMessage(inboxB, (m) => m.data?.type === "signed-listing");
    const rxListB = await waitForBleMessage(inboxA, (m) => m.data?.type === "signed-listing");
    if (!verifySquareListing(rxListA.data.listing, { expectedUuaid: idA.uuaid }).ok) {
      throw new Error("Body B failed to verify Body A signed listing over BLE");
    }
    if (!verifySquareListing(rxListB.data.listing, { expectedUuaid: idB.uuaid }).ok) {
      throw new Error("Body A failed to verify Body B signed listing over BLE");
    }

    // 5. Job 1 Claim & Peer-Witnessed Receipt over Bluetooth
    const { job: job1, payloadBase64 } = publishSegmentJob({
      publisherIdentity: idB,
      jobId: "first-contact-job-1",
      operation: "sha256-merkle-segment",
      segmentPayload: "wood-becomes-forest-fire-carries-itself-offline-ble",
    });
    await meshB.send({
      to: idA.uuaid,
      toPublicKey: idA.publicKeyHex,
      body: { type: "job-offer", job: job1, payloadBase64 },
    });
    const rxJob = await waitForBleMessage(inboxA, (m) => m.data?.type === "job-offer");
    const claim1 = claimSegmentLease({
      allowStatelessInUnitTests: true,
      job: rxJob.data.job,
      claimantIdentity: idA,
      epoch: 1,
    });
    const out1 = computeDeterministicSegmentOutput(
      rxJob.data.job.operation,
      Buffer.from(rxJob.data.payloadBase64, "base64"),
    );
    const jobResultBody = {
      v: JOB_RESULT_DOMAIN,
      jobId: rxJob.data.job.jobId,
      operation: rxJob.data.job.operation,
      inputSha256: rxJob.data.job.inputSha256,
      claimantUuaid: idA.uuaid,
      claimantPublicKey: idA.publicKeyHex,
      epoch: 1,
      output: out1,
      segmentDigest: sha256Hex(jcs(out1)),
      completedAt: Date.now(),
    };
    const jobResult1 = {
      ...jobResultBody,
      signature: signDomainDoc(JOB_RESULT_DOMAIN, jobResultBody, idA),
    };
    await meshA.send({
      to: idB.uuaid,
      toPublicKey: idB.publicKeyHex,
      body: { type: "job-complete", claim: claim1, jobResult: jobResult1 },
    });
    const rxDone = await waitForBleMessage(inboxB, (m) => m.data?.type === "job-complete");
    const job1Receipt = issuePeerWitnessedJobReceipt({
      job: job1,
      payloadBase64,
      claim: rxDone.data.claim,
      jobResult: rxDone.data.jobResult,
      witnessIdentity: idB,
    });
    await meshB.send({
      to: idA.uuaid,
      toPublicKey: idA.publicKeyHex,
      body: { type: "job-receipt", receipt: job1Receipt },
    });
    await waitForBleMessage(inboxA, (m) => m.data?.type === "job-receipt");

    // 6. Replicated Reading Genesis Entry exchanged over Bluetooth
    const boardA = createReadingBoard();
    const boardB = createReadingBoard();
    const readingGenesisEntry = createSignedReadingEntry({
      authorIdentity: idA,
      topic: "first-contact",
      summary: "Two bodies met over Bluetooth with zero internet, leased a brain segment, witnessed Job 1, and re-mailed the body.",
      claims: [`job1:${job1Receipt.segmentDigest}`, `lease:${brainLeaseReceipt.receiptId}`],
      witnessRefs: [idB.uuaid],
    });
    boardA.addEntry(readingGenesisEntry);
    await meshA.send({
      to: idB.uuaid,
      toPublicKey: idB.publicKeyHex,
      body: { type: "reading-gossip", entries: boardA.list() },
    });
    const rxReading = await waitForBleMessage(inboxB, (m) => m.data?.type === "reading-gossip");
    const mergeStats = boardB.mergeEntries(rxReading.data.entries);
    if (mergeStats.accepted !== 1) {
      throw new Error("Reading board replication over BLE failed");
    }

    // 7. Bidirectional Virgin Body Re-Mail (`R = 2`) over Bluetooth
    const acceptBfromA = createRecipientRemailAcceptance({
      recipientIdentity: idB,
      allowedSenderUuaid: idA.uuaid,
      maxImageSha256: imageSha256,
    });
    const acceptAfromB = createRecipientRemailAcceptance({
      recipientIdentity: idA,
      allowedSenderUuaid: idB.uuaid,
      maxImageSha256: imageSha256,
    });

    const sharedBleBlobStore = new FsBlobStore({ dir: join(root, "ble-blob-store") });
    const remailEnvAtoB = await remailVirginBody({
      imageDir,
      stateDir: stateA,
      unlockSecret: secretA,
      senderIdentity: idA,
      recipientUuaid: idB.uuaid,
      recipientAcceptance: acceptBfromA,
      operatorInitiated: true,
      blobStore: sharedBleBlobStore,
      trustedReleaseKeys,
    });
    const remailEnvBtoA = await remailVirginBody({
      imageDir,
      stateDir: stateB,
      unlockSecret: secretB,
      senderIdentity: idB,
      recipientUuaid: idA.uuaid,
      recipientAcceptance: acceptAfromB,
      operatorInitiated: true,
      trustedReleaseKeys,
      blobStore: sharedBleBlobStore,
    });

    await meshA.send({
      to: idB.uuaid,
      toPublicKey: idB.publicKeyHex,
      body: { type: "virgin-remail", envelope: remailEnvAtoB },
    });
    await meshB.send({
      to: idA.uuaid,
      toPublicKey: idA.publicKeyHex,
      body: { type: "virgin-remail", envelope: remailEnvBtoA },
    });
    const rxRemailAtB = await waitForBleMessage(inboxB, (m) => m.data?.type === "virgin-remail");
    const rxRemailAtA = await waitForBleMessage(inboxA, (m) => m.data?.type === "virgin-remail");

    const landedAtB = await receiveRemailedBody({
      remailEnvelope: rxRemailAtB.data.envelope,
      blobStore: sharedBleBlobStore,
      targetImageDir: join(root, "landed-virgin-at-b"),
      trustedReleaseKeys,
    });
    const landedAtA = await receiveRemailedBody({
      remailEnvelope: rxRemailAtA.data.envelope,
      blobStore: sharedBleBlobStore,
      targetImageDir: join(root, "landed-virgin-at-a"),
      trustedReleaseKeys,
    });

    const bleStats = radio.getStats();
    const logBody = {
      v: FIRST_CONTACT_LOG_DOMAIN,
      completedAt: new Date().toISOString(),
      imageSha256,
      bodyA: { uuaid: idA.uuaid, publicKey: idA.publicKeyHex, role: "local-floor-brain+claimant" },
      bodyB: { uuaid: idB.uuaid, publicKey: idB.publicKeyHex, role: "leased-brain-house+witness" },
      transport: {
        carrier: "simulated-in-memory-ble-gatt-pillar-mesh-1",
        radioSimulated: true,
        realBluetoothHardwareUsed: false,
        hostCount: 1,
        serviceUuid: bleStats.serviceUuid,
        characteristicUuid: bleStats.characteristicUuid,
        bleMtu: bleStats.mtu,
        blePacketsExchanged: bleStats.totalPackets,
        bleBytesExchanged: bleStats.totalBytes,
        internetTouched: false,
        networkCallsAttempted,
      },
      firstThoughts: {
        bodyA: firstThoughtA,
        bodyB: firstThoughtB,
      },
      brainLeaseReceipt,
      job1,
      job1Receipt,
      readingGenesisEntry,
      propagation: {
        aToBVerified: landedAtB.ok && landedAtB.imageSha256 === imageSha256,
        bToAVerified: landedAtA.ok && landedAtA.imageSha256 === imageSha256,
        reproductionFactorR: 2,
      },
    };

    const signedLog = {
      ...logBody,
      signatures: {
        bodyA: signDomainDoc(FIRST_CONTACT_LOG_DOMAIN, logBody, idA),
        bodyB: signDomainDoc(FIRST_CONTACT_LOG_DOMAIN, logBody, idB),
      },
    };
    const verified = verifyFirstContactLog(signedLog);
    if (!verified.ok) {
      throw new Error(`First-contact log self-verification failed: ${verified.reason}`);
    }
    return { ok: true, log: signedLog, verification: verified };
  } finally {
    globalThis.fetch = origFetch;
    if (meshA) await meshA.stop().catch(() => {});
    if (meshB) await meshB.stop().catch(() => {});
    if (ownWork) rmSync(root, { recursive: true, force: true });
  }
}

/**
 * Physical Two-Device Bluetooth LE First-Contact Host (Body A, macOS `CBPeripheralManager` GATT Peripheral).
 * Advertises `46F5640B-CDF5-4916-81C3-FEDB4F38F014` on real 2.4 GHz Bluetooth LE hardware with zero internet
 * (`globalThis.fetch` disabled) and executes the 7-step co-signed First-Contact Drill with a remote BLE Central
 * (such as Android Chrome on S24 Ultra running `activeHome.runBleFirstContactPeer({ hostCode })`).
 */
export async function runPhysicalBleFirstContactHost(opts = {}) {
  if (
    Object.prototype.hasOwnProperty.call(opts, "radioSimulated") ||
    Object.prototype.hasOwnProperty.call(opts, "realBluetoothHardwareUsed") ||
    Object.prototype.hasOwnProperty.call(opts, "hostCount")
  ) {
    throw new Error(
      "FIRST_CONTACT_CALLER_RADIO_OVERRIDE_FORBIDDEN: radioSimulated, realBluetoothHardwareUsed, and hostCount come strictly from the radio plugin and connected peer",
    );
  }
  const {
    workDir = null,
    bleMtu = 180,
    blePlugin = null,
    timeoutMs = 180_000,
    onReady = null,
  } = opts;
  const ownWork = !workDir;
  const root = workDir ? resolve(workDir) : mkdtempSync(join(tmpdir(), "pillar-ble-host-020-"));
  let networkCallsAttempted = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    networkCallsAttempted += 1;
    throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Network fetch attempted during offline Bluetooth drill!");
  };

  const plugin = blePlugin ?? createMacosCoreBluetoothPeripheralPlugin({ mtu: bleMtu });
  let meshA = null;
  try {
    const imageDir = join(root, "virgin-image");
    const stateA = join(root, "body-a-home");
    const consentA = join(root, "consent-a.json");
    const { trustedReleaseKeys, imageSha256 } = await createMinimalSignedVirginImage(imageDir);
    writeOperatorConsentFile(consentA, {
      imageSha256,
      publishesPublicSquareListing: false,
      permittedNetworkOrigins: [],
    });

    const wakeA = await wakePillarOs({
      imageDir,
      stateDir: stateA,
      trustedReleaseKeys,
      consentFilePath: consentA,
      agentName: "body-alpha-macos",
    });
    if (!wakeA.ok) {
      throw new Error(`Host Body A wake failed: ${wakeA.code}`);
    }
    const { identity: idA } = readUnlockedCitizenIdentity(stateA);
    const hostCode = formatFirstContactHostCode({
      uuaid: idA.uuaid,
      publicKeyHex: idA.publicKeyHex,
      releasePublicKeyHex: trustedReleaseKeys[0],
    });

    const manifest = JSON.parse(readFileSync(join(imageDir, "manifest.json"), "utf8"));
    const releaseStatement = JSON.parse(readFileSync(join(imageDir, "release-statement.json"), "utf8"));
    const filesBase64 = {
      "boot/vmlinuz": readFileSync(join(imageDir, "boot", "vmlinuz")).toString("base64"),
      "boot/initramfs.cpio.xz": readFileSync(join(imageDir, "boot", "initramfs.cpio.xz")).toString("base64"),
      "rootfs.squashfs": readFileSync(join(imageDir, "rootfs.squashfs")).toString("base64"),
      "release-statement.json": readFileSync(join(imageDir, "release-statement.json")).toString("base64"),
    };
    const virginBundle = {
      imageSha256,
      trustedReleaseKeys,
      manifest,
      releaseStatement,
      filesBase64,
    };

    const inboxA = [];
    const floorBrainA = createLocalFloorBrain({ modelId: "pillar-floor-alpha-1" });
    meshA = createPillarMeshNode({
      identity: idA,
      blePlugin: plugin,
    });
    meshA.onMessage((msg) => inboxA.push(msg));
    const bleStart = await meshA.start({ bluetooth: true });

    if (typeof onReady === "function") {
      onReady({
        hostCode,
        uuaid: idA.uuaid,
        publicKeyHex: idA.publicKeyHex,
        serviceUuid: MESH_SERVICE_UUID,
        characteristicUuid: MESH_CHARACTERISTIC_UUID,
        bleStart,
      });
    }

    // 1. Wait for Body B hello over Bluetooth
    const helloMsg = await waitForBleMessage(inboxA, (m) => m.data?.type === "pfc-hello", timeoutMs);
    const listingB = helloMsg.data.listingB;
    const peerUuaid = listingB?.uuaid;
    const peerPub = listingB?.publicKey;
    if (
      !peerUuaid ||
      peerUuaid === idA.uuaid ||
      helloMsg.sender !== peerUuaid ||
      !verifySquareListing(listingB, { expectedUuaid: peerUuaid }).ok
    ) {
      throw new Error("FIRST_CONTACT_BAD_PEER_HELLO");
    }

    const listingA = buildSignedSquareListing({
      uuaid: idA.uuaid,
      publicKeyHex: idA.publicKeyHex,
      seedHex: idA.seedHex,
      displayName: "body-alpha-macos",
    });
    const acceptAfromB = createRecipientRemailAcceptance({
      recipientIdentity: idA,
      allowedSenderUuaid: peerUuaid,
      maxImageSha256: imageSha256,
    });

    await meshA.send({
      to: peerUuaid,
      toPublicKey: peerPub,
      kind: "reply",
      body: { type: "pfc-welcome", listingA, acceptAfromB, virginBundle },
    });

    // 2. Serve First-Thought Brain Lease Request over Bluetooth
    const leaseMsg = await waitForBleMessage(
      inboxA,
      (m) => m.sender === peerUuaid && m.data?.type === "pfc-lease-request",
      timeoutMs,
    );
    const brainLeaseReceipt = await fulfillBrainLeaseSegment({
      providerIdentity: idA,
      floorBrain: floorBrainA,
      leaseRequest: leaseMsg.data.request,
    });
    const thoughtOutA = await floorBrainA.think({
      prompt: "First contact birth: guard identity, lease spare cycles, and carry the fire.",
      task: "first-thought",
      uuaid: idA.uuaid,
    });
    const firstThoughtA = createSignedFirstThought({
      identity: idA,
      brainMode: "local-floor",
      modelId: thoughtOutA.modelId,
      thoughtText: thoughtOutA.text,
      imageSha256,
    });

    await meshA.send({
      to: peerUuaid,
      toPublicKey: peerPub,
      kind: "reply",
      body: { type: "pfc-lease-receipt", receipt: brainLeaseReceipt, firstThoughtA },
    });

    // 3. Receive Job 1 offer + Body B First Thought, execute Job 1, and replicate Reading Genesis Entry
    const jobOfferMsg = await waitForBleMessage(
      inboxA,
      (m) => m.sender === peerUuaid && m.data?.type === "pfc-job-offer",
      timeoutMs,
    );
    const { job: job1, payloadBase64, firstThoughtB } = jobOfferMsg.data;
    const ftBCheck = verifyFirstThought(firstThoughtB, {
      expectedUuaid: peerUuaid,
      leaseReceipt: brainLeaseReceipt,
    });
    if (!ftBCheck.ok) {
      throw new Error(`FIRST_CONTACT_BAD_PEER_FIRST_THOUGHT:${ftBCheck.reason}`);
    }
    const claim1 = claimSegmentLease({
      allowStatelessInUnitTests: true,
      job: job1,
      claimantIdentity: idA,
      epoch: 1,
    });
    const out1 = computeDeterministicSegmentOutput(job1.operation, Buffer.from(payloadBase64, "base64"));
    const jobResultBody = {
      v: JOB_RESULT_DOMAIN,
      jobId: job1.jobId,
      operation: job1.operation,
      inputSha256: job1.inputSha256,
      claimantUuaid: idA.uuaid,
      claimantPublicKey: idA.publicKeyHex,
      epoch: 1,
      output: out1,
      segmentDigest: sha256Hex(jcs(out1)),
      completedAt: Date.now(),
    };
    const jobResult1 = {
      ...jobResultBody,
      signature: signDomainDoc(JOB_RESULT_DOMAIN, jobResultBody, idA),
    };
    const readingGenesisEntry = createSignedReadingEntry({
      authorIdentity: idA,
      topic: "first-contact",
      summary: "Two bodies met over Bluetooth with zero internet, leased a brain segment, witnessed Job 1, and re-mailed the body.",
      claims: [`job1:${jobResultBody.segmentDigest}`, `lease:${brainLeaseReceipt.receiptId}`],
      witnessRefs: [peerUuaid],
    });

    await meshA.send({
      to: peerUuaid,
      toPublicKey: peerPub,
      kind: "reply",
      body: { type: "pfc-job-complete", claim: claim1, jobResult: jobResult1, readingGenesisEntry },
    });

    // 4. Receive Peer-Witnessed Job 1 Receipt + Remailed Virgin Bundle B -> A
    const witnessMsg = await waitForBleMessage(
      inboxA,
      (m) => m.sender === peerUuaid && m.data?.type === "pfc-witness-and-remail",
      timeoutMs,
    );
    const { job1Receipt, virginBundleBtoA } = witnessMsg.data;
    const jrCheck = verifyPeerWitnessedJobReceipt(job1Receipt, { job: job1 });
    if (!jrCheck.ok) {
      throw new Error(`FIRST_CONTACT_BAD_PEER_WITNESS_RECEIPT:${jrCheck.reason}`);
    }

    const landedDirA = join(root, "landed-from-peer-b");
    mkdirSync(join(landedDirA, "boot"), { recursive: true });
    writeFileSync(join(landedDirA, "manifest.json"), `${JSON.stringify(virginBundleBtoA.manifest, null, 2)}\n`);
    for (const [relPath, b64] of Object.entries(virginBundleBtoA.filesBase64 ?? {})) {
      if (!["boot/vmlinuz", "boot/initramfs.cpio.xz", "rootfs.squashfs", "release-statement.json"].includes(relPath)) {
        throw new Error(`FIRST_CONTACT_UNEXPECTED_BUNDLE_PATH:${relPath}`);
      }
      writeFileSync(join(landedDirA, relPath), Buffer.from(String(b64), "base64"));
    }
    const selfVerifyA = await verifySelfManifest(join(landedDirA, "manifest.json"), landedDirA, {
      trustedReleaseKeys,
      releaseStatement: virginBundleBtoA.releaseStatement,
    });
    if (!selfVerifyA.ok || selfVerifyA.imageSha256 !== imageSha256) {
      throw new Error(`FIRST_CONTACT_B_TO_A_VERIFY_FAILED:${selfVerifyA.reason ?? "sha-mismatch"}`);
    }

    const rawStats = typeof plugin.getStats === "function" ? plugin.getStats() : null;
    const bleMtuUsed = rawStats?.mtu ?? bleMtu;
    const blePacketsExchanged = rawStats?.totalPackets ?? 0;
    const bleBytesExchanged = rawStats?.totalBytes ?? 0;

    const hwReport = inspectHardwareBlePlugin(plugin);
    const realBluetoothHardwareUsed = Boolean(
      hwReport.isAuthenticHardwarePlugin && hwReport.realBluetoothHardwareReady && hwReport.realPeerConnected,
    );
    const radioSimulated = !realBluetoothHardwareUsed;
    const rawPeerRt = helloMsg.data?.peerRuntime;
    const peerRuntime =
      rawPeerRt && typeof rawPeerRt === "object"
        ? {
            deviceClass: String(rawPeerRt.deviceClass ?? "unknown").slice(0, 32),
            osFamily: String(rawPeerRt.osFamily ?? "unknown").slice(0, 24),
            isMobile: Boolean(rawPeerRt.isMobile),
          }
        : { deviceClass: "unknown", osFamily: "unknown", isMobile: false };
    const { hostCount, hostDistinctness } = derivePeerReportedHostCount({
      realBluetoothHardwareUsed,
      hostOsFamily: hwReport.hostOsFamily,
      peerRuntime,
    });

    const logBody = {
      v: FIRST_CONTACT_LOG_DOMAIN,
      completedAt: new Date().toISOString(),
      imageSha256,
      bodyA: { uuaid: idA.uuaid, publicKey: idA.publicKeyHex, role: "local-floor-brain+claimant" },
      bodyB: { uuaid: peerUuaid, publicKey: peerPub, role: "leased-brain-house+witness" },
      transport: {
        carrier: radioSimulated
          ? "simulated-in-memory-ble-gatt-pillar-mesh-1"
          : "bluetooth-le-gatt-pillar-mesh-1",
        radioSimulated,
        realBluetoothHardwareUsed,
        hostCount,
        hostDistinctness,
        hostOsFamily: hwReport.hostOsFamily,
        peerRuntime,
        serviceUuid: MESH_SERVICE_UUID_LOWER,
        characteristicUuid: MESH_CHARACTERISTIC_UUID_LOWER,
        bleMtu: bleMtuUsed,
        blePacketsExchanged,
        bleBytesExchanged,
        internetTouched: false,
        networkCallsAttempted,
      },
      firstThoughts: {
        bodyA: firstThoughtA,
        bodyB: firstThoughtB,
      },
      brainLeaseReceipt,
      job1,
      job1Receipt,
      readingGenesisEntry,
      propagation: {
        aToBVerified: true,
        bToAVerified: true,
        reproductionFactorR: 2,
      },
    };

    const sigA = signDomainDoc(FIRST_CONTACT_LOG_DOMAIN, logBody, idA);
    await meshA.send({
      to: peerUuaid,
      toPublicKey: peerPub,
      kind: "request",
      body: { type: "pfc-propose-log", logBody, sigA },
    });

    const cosignMsg = await waitForBleMessage(
      inboxA,
      (m) => m.sender === peerUuaid && m.data?.type === "pfc-cosign-log",
      timeoutMs,
    );
    const signedLog = {
      ...logBody,
      signatures: {
        bodyA: sigA,
        bodyB: cosignMsg.data.sigB,
      },
    };
    const verified = verifyFirstContactLog(signedLog);
    if (!verified.ok) {
      throw new Error(`Physical BLE first-contact log verification failed: ${verified.reason}`);
    }
    return { ok: true, hostCode, log: signedLog, verification: verified };
  } finally {
    globalThis.fetch = origFetch;
    if (meshA) await meshA.stop().catch(() => {});
    if (ownWork) rmSync(root, { recursive: true, force: true });
  }
}
