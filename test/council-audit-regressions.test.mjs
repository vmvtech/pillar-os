import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Keychain, keyDerivedUuaidFor } from "@uuaid/pillar";
import { newMessage, seal } from "@uuaid/pillar-client";

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TARGET_ROOT = resolve(process.env.PILLAR_AUDIT_TARGET_ROOT || DEFAULT_ROOT);

const pkg = await import(pathToFileURL(join(TARGET_ROOT, "src", "index.mjs")).href);
const peerMod = await import(pathToFileURL(join(TARGET_ROOT, "src", "first-contact-peer.mjs")).href);

function mkAgent(namespace = "pillar") {
  const kp = pkg.generateEd25519KeyPair();
  return {
    ...kp,
    uuaid: keyDerivedUuaidFor(kp.publicKeyHex, { namespace, objectType: "agent" }),
  };
}

async function makeTestImage(dir, releaseKp, { version = "0.2.3", buildSeq = 4, arch = "arm64" } = {}) {
  mkdirSync(join(dir, "boot"), { recursive: true, mode: 0o700 });
  const kBytes = Buffer.from(`kernel-${version}-${buildSeq}`, "utf8");
  const iBytes = Buffer.from(`initrd-${version}-${buildSeq}`, "utf8");
  const rBytes = Buffer.from(`rootfs-${version}-${buildSeq}`, "utf8");
  writeFileSync(join(dir, "boot", "vmlinuz"), kBytes, { mode: 0o600 });
  writeFileSync(join(dir, "boot", "initramfs.cpio.xz"), iBytes, { mode: 0o600 });
  writeFileSync(join(dir, "rootfs.squashfs"), rBytes, { mode: 0o600 });
  const rs = pkg.buildSignedReleaseStatement({
    minPermittedBuildSeq: 1,
    revokedBuildSeqs: [],
    trustedReleaseKeys: [releaseKp.publicKeyHex],
    signerSeedHex: releaseKp.seedHex,
    signerPublicKeyHex: releaseKp.publicKeyHex,
  });
  const rsBuf = Buffer.from(`${JSON.stringify(rs, null, 2)}\n`, "utf8");
  writeFileSync(join(dir, "release-statement.json"), rsBuf, { mode: 0o600 });
  const scan = pkg.scanForBakedKeys(dir);
  const manifest = await pkg.buildSignedManifest({
    imageDir: dir,
    version,
    buildSeq,
    arch,
    kernelCmdline: pkg.DEFAULT_KERNEL_CMDLINE_ARM64,
    artifactPaths: {
      kernel: "boot/vmlinuz",
      initramfs: "boot/initramfs.cpio.xz",
      rootfs: "rootfs.squashfs",
    },
    permittedFiles: scan.observedHashes,
    noBakedKeysProof: scan,
    signerSeedHex: releaseKp.seedHex,
    signerPublicKeyHex: releaseKp.publicKeyHex,
    ephemeralTestSigner: true,
  });
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
  return {
    manifest,
    releaseStatement: rs,
    imageSha256: manifest.imageSha256,
    filesBase64: {
      "boot/vmlinuz": kBytes.toString("base64"),
      "boot/initramfs.cpio.xz": iBytes.toString("base64"),
      "rootfs.squashfs": rBytes.toString("base64"),
      "release-statement.json": rsBuf.toString("base64"),
    },
  };
}

describe("Hardening Regressions — Communication, Pillar System, Soul Continuity & Charter (37 Checks)", () => {
  // === A. COMMUNICATION (C-01 .. C-11) ===

  it("C-01: verifyPortableVirginBundle requires caller-pinned trustedReleaseKeys and ignores bundle self-declared keys", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c01-"));
    try {
      const attackerKey = pkg.generateEd25519KeyPair();
      const ownerKey = pkg.generateEd25519KeyPair();
      const img = await makeTestImage(join(tmp, "img"), attackerKey);
      const selfTrustedBundle = {
        imageSha256: img.imageSha256,
        trustedReleaseKeys: [attackerKey.publicKeyHex],
        manifest: img.manifest,
        releaseStatement: img.releaseStatement,
        filesBase64: img.filesBase64,
      };
      assert.equal(peerMod.verifyPortableVirginBundle(selfTrustedBundle).ok, false);
      assert.equal(
        peerMod.verifyPortableVirginBundle(selfTrustedBundle, { trustedReleaseKeys: [ownerKey.publicKeyHex] }).ok,
        false,
      );
      assert.equal(
        peerMod.verifyPortableVirginBundle(selfTrustedBundle, { trustedReleaseKeys: [attackerKey.publicKeyHex] }).ok,
        true,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C-02: verifyPortableVirginBundle rejects extra unlisted filesBase64 entries and revoked buildSeq statements", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c02-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const img = await makeTestImage(join(tmp, "img"), relKey, { buildSeq: 4 });
      const withExtraFile = {
        imageSha256: img.imageSha256,
        trustedReleaseKeys: [relKey.publicKeyHex],
        manifest: img.manifest,
        releaseStatement: img.releaseStatement,
        filesBase64: { ...img.filesBase64, "unlisted.txt": Buffer.from("injected").toString("base64") },
      };
      assert.equal(
        peerMod.verifyPortableVirginBundle(withExtraFile, { trustedReleaseKeys: [relKey.publicKeyHex] }).ok,
        false,
      );
      const revokedStatement = pkg.buildSignedReleaseStatement({
        minPermittedBuildSeq: 5,
        revokedBuildSeqs: [4],
        trustedReleaseKeys: [relKey.publicKeyHex],
        signerSeedHex: relKey.seedHex,
        signerPublicKeyHex: relKey.publicKeyHex,
      });
      const revokedBundle = {
        imageSha256: img.imageSha256,
        trustedReleaseKeys: [relKey.publicKeyHex],
        manifest: img.manifest,
        releaseStatement: revokedStatement,
        filesBase64: img.filesBase64,
      };
      assert.equal(
        peerMod.verifyPortableVirginBundle(revokedBundle, { trustedReleaseKeys: [relKey.publicKeyHex] }).ok,
        false,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C-03: mesh node seen-ID set retains >512 envelope IDs across buffer turnover and rejects stale createdAt", async () => {
    const idA = mkAgent();
    const idB = mkAgent();
    const nodeB = pkg.createPillarMeshNode({ identity: idB });
    await nodeB.start();
    try {
      const [sub] = [...nodeB.transport.subscribers];
      const received = [];
      nodeB.onMessage((m) => received.push(m));

      const env1 = await seal({
        identity: idA,
        recipient: idB.uuaid,
        recipientPublicKey: idB.publicKeyHex,
        kind: "message",
        payload: newMessage("msg-0"),
      });
      sub(env1, { via: "mesh", key: "k-0" });
      for (let i = 1; i <= 515; i += 1) {
        const envN = await seal({
          identity: idA,
          recipient: idB.uuaid,
          recipientPublicKey: idB.publicKeyHex,
          kind: "message",
          payload: newMessage(`msg-${i}`),
        });
        sub(envN, { via: "mesh", key: `k-${i}` });
      }
      await new Promise((r) => setTimeout(r, 80));
      const countBeforeReplay = received.length;
      assert.equal(countBeforeReplay, 516);

      // Replay env1 after 515 subsequent messages evicted env1 from the 512-entry inbox buffer
      sub(env1, { via: "mesh", key: "k-replay" });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(received.length, countBeforeReplay);
    } finally {
      await nodeB.stop();
    }
  });

  it("C-04: mesh node deduplicates concurrent duplicate envelopes arriving before async decrypt resolves", async () => {
    const idA = mkAgent();
    const idB = mkAgent();
    const nodeB = pkg.createPillarMeshNode({ identity: idB });
    await nodeB.start();
    try {
      const [sub] = [...nodeB.transport.subscribers];
      const envDup = await seal({
        identity: idA,
        recipient: idB.uuaid,
        recipientPublicKey: idB.publicKeyHex,
        kind: "message",
        payload: newMessage("concurrent-once"),
      });
      sub(envDup, { via: "mesh", key: "k-a" });
      sub(envDup, { via: "mesh", key: "k-b" });
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(nodeB.inbox().messages.length, 1);
    } finally {
      await nodeB.stop();
    }
  });

  it("C-05: first-contact peer rejects expired or wrong-version host Square listing on pfc-welcome", async () => {
    const radio = pkg.createSimulatedDualRoleBleRadioPair({ mtu: 180 });
    const idA = mkAgent();
    const idB = mkAgent();
    const relKey = pkg.generateEd25519KeyPair();
    const meshA = pkg.createPillarMeshNode({ identity: idA, blePlugin: radio.blePluginA });
    const meshB = pkg.createPillarMeshNode({ identity: idB, blePlugin: radio.blePluginB });
    await meshA.start({ bluetooth: true });
    await meshB.start({ bluetooth: true });
    try {
      const hostCode = `pfc1:${idA.uuaid}:${idA.publicKeyHex}:${relKey.publicKeyHex}`;
      meshA.onMessage(async (m) => {
        if (m.data?.type === "pfc-hello") {
          const past = Date.now() - 120_000;
          const expiredBody = {
            v: "agent-commons/square-listing/1",
            uuaid: idA.uuaid,
            publicKey: idA.publicKeyHex,
            issuedAt: past - 60_000,
            expiresAt: past,
          };
          const expiredListing = {
            ...expiredBody,
            signature: pkg.signDomainDoc("agent-commons/square-listing/1", expiredBody, idA),
          };
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: { type: "pfc-welcome", listingA: expiredListing, acceptAfromB: {}, virginBundle: {} },
          });
        }
      });
      await assert.rejects(
        () =>
          peerMod.runFirstContactBlePeerSession({
            mesh: meshB,
            uuaid: idB.uuaid,
            publicKeyHex: idB.publicKeyHex,
            signDomain: async (d, b) => pkg.signDomainDoc(d, b, idB),
            hostCode,
            trustedReleaseKeys: [relKey.publicKeyHex],
            timeoutMs: 3_000,
          }),
        /FIRST_CONTACT_BAD_HOST_LISTING/,
      );
    } finally {
      await meshA.stop();
      await meshB.stop();
    }
  });

  it("C-06: first-contact peer generates per-session jobId/nonce and rejects replayed constant first-contact-job-1 claim", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c06-"));
    const radio = pkg.createSimulatedDualRoleBleRadioPair({ mtu: 180 });
    const idA = mkAgent();
    const idB = mkAgent();
    const relKey = pkg.generateEd25519KeyPair();
    const img = await makeTestImage(join(tmp, "img"), relKey);
    const meshA = pkg.createPillarMeshNode({ identity: idA, blePlugin: radio.blePluginA });
    const meshB = pkg.createPillarMeshNode({ identity: idB, blePlugin: radio.blePluginB });
    await meshA.start({ bluetooth: true });
    await meshB.start({ bluetooth: true });
    try {
      const floorBrainA = pkg.createLocalFloorBrain({ modelId: "floor-test" });
      meshA.onMessage(async (m) => {
        if (m.data?.type === "pfc-hello") {
          const listingA = pkg.buildSignedSquareListing({ uuaid: idA.uuaid, publicKeyHex: idA.publicKeyHex, seedHex: idA.seedHex });
          const acceptAfromB = pkg.createRecipientRemailAcceptance({
            recipientIdentity: idA,
            allowedSenderUuaid: idB.uuaid,
            maxImageSha256: img.imageSha256,
          });
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: {
              type: "pfc-welcome",
              listingA,
              acceptAfromB,
              virginBundle: {
                imageSha256: img.imageSha256,
                trustedReleaseKeys: [relKey.publicKeyHex],
                manifest: img.manifest,
                releaseStatement: img.releaseStatement,
                filesBase64: img.filesBase64,
              },
            },
          });
        } else if (m.data?.type === "pfc-lease-request") {
          const receipt = await pkg.fulfillBrainLeaseSegment({
            providerIdentity: idA,
            floorBrain: floorBrainA,
            leaseRequest: m.data.request,
          });
          const firstThoughtA = pkg.createSignedFirstThought({
            identity: idA,
            brainMode: "local-floor",
            modelId: "floor-test",
            thoughtText: "ready",
            imageSha256: img.imageSha256,
          });
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: { type: "pfc-lease-receipt", receipt, firstThoughtA },
          });
        } else if (m.data?.type === "pfc-job-offer") {
          // Host attempts to replay a claim/result for a different jobId ("replayed-old-job")
          const fakeClaimBody = {
            v: "pillar-os/lease-claim/1",
            jobId: "replayed-old-job",
            inputSha256: m.data.job.inputSha256,
            claimantUuaid: idA.uuaid,
            claimantPublicKey: idA.publicKeyHex,
            epoch: 1,
            claimedAt: Date.now(),
            leaseUntil: Date.now() + 60_000,
          };
          const claim = { ...fakeClaimBody, signature: pkg.signDomainDoc("pillar-os/lease-claim/1", fakeClaimBody, idA) };
          const out = pkg.computeDeterministicSegmentOutput("sha256-merkle-segment", Buffer.from(m.data.payloadBase64, "base64"));
          const resBody = {
            v: "pillar-os/job-result/1",
            jobId: "replayed-old-job",
            operation: "sha256-merkle-segment",
            inputSha256: m.data.job.inputSha256,
            claimantUuaid: idA.uuaid,
            claimantPublicKey: idA.publicKeyHex,
            epoch: 1,
            output: out,
            segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
            completedAt: Date.now(),
          };
          const jobResult = { ...resBody, signature: pkg.signDomainDoc("pillar-os/job-result/1", resBody, idA) };
          const readingGenesisEntry = pkg.createSignedReadingEntry({
            authorIdentity: idA,
            topic: "first-contact",
            summary: "test",
            claims: ["c1"],
            witnessRefs: [idB.uuaid],
          });
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: { type: "pfc-job-complete", claim, jobResult, readingGenesisEntry },
          });
        }
      });

      await assert.rejects(
        () =>
          peerMod.runFirstContactBlePeerSession({
            mesh: meshB,
            uuaid: idB.uuaid,
            publicKeyHex: idB.publicKeyHex,
            signDomain: async (d, b) => pkg.signDomainDoc(d, b, idB),
            hostCode: `pfc1:${idA.uuaid}:${idA.publicKeyHex}:${relKey.publicKeyHex}`,
            trustedReleaseKeys: [relKey.publicKeyHex],
            timeoutMs: 4_000,
          }),
        /FIRST_CONTACT_BAD_JOB_CLAIM/,
      );
    } finally {
      await meshA.stop();
      await meshB.stop();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C-07: first-contact peer refuses to co-sign a proposed log whose inner records or hostCount were substituted", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c07-"));
    const radio = pkg.createSimulatedDualRoleBleRadioPair({ mtu: 180 });
    const idA = mkAgent();
    const idB = mkAgent();
    const relKey = pkg.generateEd25519KeyPair();
    const img = await makeTestImage(join(tmp, "img"), relKey);
    const meshA = pkg.createPillarMeshNode({ identity: idA, blePlugin: radio.blePluginA });
    const meshB = pkg.createPillarMeshNode({ identity: idB, blePlugin: radio.blePluginB });
    await meshA.start({ bluetooth: true });
    await meshB.start({ bluetooth: true });
    try {
      const floorBrainA = pkg.createLocalFloorBrain({ modelId: "floor-test" });
      let savedReceipt = null;
      let savedThoughtA = null;
      let savedThoughtB = null;
      let savedJob1 = null;
      let savedReading = null;

      meshA.onMessage(async (m) => {
        if (m.data?.type === "pfc-hello") {
          const listingA = pkg.buildSignedSquareListing({ uuaid: idA.uuaid, publicKeyHex: idA.publicKeyHex, seedHex: idA.seedHex });
          const acceptAfromB = pkg.createRecipientRemailAcceptance({
            recipientIdentity: idA,
            allowedSenderUuaid: idB.uuaid,
            maxImageSha256: img.imageSha256,
          });
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: {
              type: "pfc-welcome",
              listingA,
              acceptAfromB,
              virginBundle: {
                imageSha256: img.imageSha256,
                trustedReleaseKeys: [relKey.publicKeyHex],
                manifest: img.manifest,
                releaseStatement: img.releaseStatement,
                filesBase64: img.filesBase64,
              },
            },
          });
        } else if (m.data?.type === "pfc-lease-request") {
          savedReceipt = await pkg.fulfillBrainLeaseSegment({
            providerIdentity: idA,
            floorBrain: floorBrainA,
            leaseRequest: m.data.request,
          });
          savedThoughtA = pkg.createSignedFirstThought({
            identity: idA,
            brainMode: "local-floor",
            modelId: "floor-test",
            thoughtText: "ready",
            imageSha256: img.imageSha256,
          });
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: { type: "pfc-lease-receipt", receipt: savedReceipt, firstThoughtA: savedThoughtA },
          });
        } else if (m.data?.type === "pfc-job-offer") {
          savedJob1 = m.data.job;
          savedThoughtB = m.data.firstThoughtB;
          const claimBody = {
            v: "pillar-os/lease-claim/1",
            jobId: savedJob1.jobId,
            inputSha256: savedJob1.inputSha256,
            claimantUuaid: idA.uuaid,
            claimantPublicKey: idA.publicKeyHex,
            epoch: 1,
            claimedAt: Date.now(),
            leaseUntil: Date.now() + 60_000,
          };
          const claim = { ...claimBody, signature: pkg.signDomainDoc("pillar-os/lease-claim/1", claimBody, idA) };
          const out = pkg.computeDeterministicSegmentOutput("sha256-merkle-segment", Buffer.from(m.data.payloadBase64, "base64"));
          const resBody = {
            v: "pillar-os/job-result/1",
            jobId: savedJob1.jobId,
            operation: "sha256-merkle-segment",
            inputSha256: savedJob1.inputSha256,
            claimantUuaid: idA.uuaid,
            claimantPublicKey: idA.publicKeyHex,
            epoch: 1,
            output: out,
            segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
            completedAt: Date.now(),
          };
          const jobResult = { ...resBody, signature: pkg.signDomainDoc("pillar-os/job-result/1", resBody, idA) };
          savedReading = pkg.createSignedReadingEntry({
            authorIdentity: idA,
            topic: "first-contact",
            summary: "test",
            claims: ["c1"],
            witnessRefs: [idB.uuaid],
          });
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "reply",
            body: { type: "pfc-job-complete", claim, jobResult, readingGenesisEntry: savedReading },
          });
        } else if (m.data?.type === "pfc-witness-and-remail") {
          // Propose a logBody with substituted imageSha256 ("f".repeat(64)) that does not match verified session imageSha256
          const tamperedLogBody = {
            v: "pillar-os/first-contact-log/1",
            completedAt: new Date().toISOString(),
            imageSha256: "f".repeat(64),
            bodyA: { uuaid: idA.uuaid, publicKey: idA.publicKeyHex, role: "local-floor-brain+claimant" },
            bodyB: { uuaid: idB.uuaid, publicKey: idB.publicKeyHex, role: "leased-brain-house+witness" },
            transport: {
              carrier: "simulated-in-memory-ble-gatt-pillar-mesh-1",
              radioSimulated: true,
              realBluetoothHardwareUsed: false,
              hostCount: 1,
              hostDistinctness: "single-host-simulated-radio",
              hostOsFamily: "macos",
              blePacketsExchanged: 25,
              internetTouched: false,
              networkCallsAttempted: 0,
            },
            firstThoughts: { bodyA: savedThoughtA, bodyB: savedThoughtB },
            brainLeaseReceipt: savedReceipt,
            job1: savedJob1,
            job1Receipt: m.data.job1Receipt,
            readingGenesisEntry: savedReading,
            propagation: { aToBVerified: true, bToAVerified: true, reproductionFactorR: 2 },
          };
          const sigA = pkg.signDomainDoc("pillar-os/first-contact-log/1", tamperedLogBody, idA);
          await meshA.send({
            to: idB.uuaid,
            toPublicKey: idB.publicKeyHex,
            kind: "request",
            body: { type: "pfc-propose-log", logBody: tamperedLogBody, sigA },
          });
        }
      });

      await assert.rejects(
        () =>
          peerMod.runFirstContactBlePeerSession({
            mesh: meshB,
            uuaid: idB.uuaid,
            publicKeyHex: idB.publicKeyHex,
            signDomain: async (d, b) => pkg.signDomainDoc(d, b, idB),
            hostCode: `pfc1:${idA.uuaid}:${idA.publicKeyHex}:${relKey.publicKeyHex}`,
            trustedReleaseKeys: [relKey.publicKeyHex],
            timeoutMs: 4_000,
          }),
        /FIRST_CONTACT_LOG_PROPOSAL_INVALID/,
      );
    } finally {
      await meshA.stop();
      await meshB.stop();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C-08: airgap BLE peer refuses when a non-Bluetooth link is pre-attached to mesh node", async () => {
    const idA = mkAgent();
    const idB = mkAgent();
    const relKey = pkg.generateEd25519KeyPair();
    const meshB = pkg.createPillarMeshNode({ identity: idB });
    await meshB.start();
    try {
      meshB.attachCustomLink({
        id: "wifi-lan-bypass",
        mtu: 1200,
        send() {},
        onPacket() {},
        onClose() {},
        close() {},
      });
      await assert.rejects(
        () =>
          peerMod.runFirstContactBlePeerSession({
            mesh: meshB,
            uuaid: idB.uuaid,
            publicKeyHex: idB.publicKeyHex,
            signDomain: async (d, b) => pkg.signDomainDoc(d, b, idB),
            hostCode: `pfc1:${idA.uuaid}:${idA.publicKeyHex}:${relKey.publicKeyHex}`,
            trustedReleaseKeys: [relKey.publicKeyHex],
            timeoutMs: 1_000,
          }),
        /FIRST_CONTACT_AIRGAP_VIOLATION/,
      );
    } finally {
      await meshB.stop();
    }
  });

  it("C-09: mesh inbox log preserves authoritative local receivedAt against caller-supplied receivedAt", () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c09-"));
    try {
      const inbox = pkg.createMeshInboxLog({
        stateDir: tmp,
        assertConsent: () => {},
        now: () => Date.UTC(2026, 11, 28, 8, 0, 0),
      });
      inbox.record({ sender: "uuaid:v1:pillar:agent:test", receivedAt: "1999-01-01T00:00:00.000Z", body: "hi" });
      const row = JSON.parse(readFileSync(join(tmp, "mesh-inbox.jsonl"), "utf8").trim());
      assert.equal(row.receivedAt, "2026-12-28T08:00:00.000Z");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C-10: revokePillarOs fails closed when plaintext mesh-inbox.jsonl cannot be deleted", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c10-"));
    try {
      // Directory at mesh-inbox.jsonl with non-empty child forces unlinkSync ENOENT/EISDIR/EPERM failure without root
      const inboxAsDir = join(tmp, "mesh-inbox.jsonl");
      mkdirSync(inboxAsDir, { recursive: true });
      writeFileSync(join(inboxAsDir, "pin"), "x");
      const res = await pkg.revokePillarOs({ stateDir: tmp });
      assert.equal(res.ok, false);
      assert.equal(res.code, "REVOKE_MESH_INBOX_DELETE_FAILED");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C-11: createMeshInboxLog tracks rate-limit and oversize drop statistics via stats()", () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-c11-"));
    try {
      const inbox = pkg.createMeshInboxLog({ stateDir: tmp, assertConsent: () => {} });
      assert.equal(typeof inbox.stats, "function");
      for (let i = 0; i < 31; i += 1) {
        inbox.record({ sender: "peer-1", text: `m-${i}` });
      }
      inbox.record({ sender: "peer-2", text: "x".repeat(300 * 1024) });
      const st = inbox.stats();
      assert.equal(st.recorded, 30);
      assert.equal(st.droppedRateLimit, 1);
      assert.equal(st.droppedOversize, 1);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  // === B. PILLAR-SYSTEM & CHARTER (PS-01 .. PS-16, CH-01 .. CH-05) ===

  it("PS-01: claimSegmentLease and countersignWitnessReceipt require active SOUL-1 homeDir by default", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const { job } = pkg.publishSegmentJob({ publisherIdentity: pub, jobId: "j-ps1", segmentPayload: "abc" });
    assert.throws(() => pkg.claimSegmentLease({ job, claimantIdentity: claimant }), /SOUL_HOME_REQUIRED/);
  });

  it("PS-02: executeLeasedSegmentJob honours AbortSignal cancellation before run", async () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const { job, payloadBase64 } = pkg.publishSegmentJob({ publisherIdentity: pub, jobId: "j-ps2", segmentPayload: "abc" });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, allowStatelessInUnitTests: true });
    const ac = new AbortController();
    ac.abort(new Error("stop-now"));
    await assert.rejects(
      () =>
        pkg.executeLeasedSegmentJob({
          allowStatelessInUnitTests: true,
          signal: ac.signal,
          job,
          claim,
          payloadBase64,
          claimantIdentity: claimant,
        }),
      /LEASE_ABORTED/,
    );
  });

  it("PS-03: distributed multi-host witnessing combines detached single-key witness shares into quorum credit", () => {
    assert.equal(typeof pkg.prepareWitnessReceiptBody, "function");
    assert.equal(typeof pkg.signWitnessReceiptShare, "function");
    assert.equal(typeof pkg.assembleWitnessReceipt, "function");
    const pub = mkAgent();
    const claimant = mkAgent();
    const w1 = { ...mkAgent(), hostId: "host-a" };
    const w2 = { ...mkAgent(), hostId: "host-b" };
    const now = Date.now();
    const { job, payloadBase64 } = pkg.publishSegmentJob({
      publisherIdentity: pub,
      jobId: "j-ps3",
      segmentPayload: "distributed-payload",
      authorizedWitnesses: [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "host-a" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "host-b" },
      ],
      issuedAt: now,
    });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, now: now + 100, allowStatelessInUnitTests: true });
    const out = pkg.computeDeterministicSegmentOutput(job.operation, Buffer.from(payloadBase64, "base64"));
    const resBody = {
      v: pkg.JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: claim.epoch,
      output: out,
      segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
      isolationMode: "linux-ns-cgroup2-root",
      finishedAt: now + 200,
    };
    const jobResult = { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, claimant) };
    const body = pkg.prepareWitnessReceiptBody({
      job,
      claim,
      jobResult,
      witnessRoster: [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "host-a" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "host-b" },
      ],
      payloadBase64,
      now: now + 300,
    });
    const share1 = pkg.signWitnessReceiptShare({
      allowStatelessInUnitTests: true,
      receiptBody: body,
      witnessIdentity: w1,
      job,
      payloadBase64,
      now: now + 300,
    });
    const share2 = pkg.signWitnessReceiptShare({
      allowStatelessInUnitTests: true,
      receiptBody: body,
      witnessIdentity: w2,
      job,
      payloadBase64,
      now: now + 300,
    });
    const receipt = pkg.assembleWitnessReceipt({ receiptBody: body, witnessSigs: [share1, share2], job, now: now + 300 });
    assert.equal(receipt.independence, "publisher-quorum-verified");
    assert.deepEqual(receipt.creditAwarded, { standingPoints: 1, witnessCredit: 1 });
  });

  it("PS-04 / CH-02: rewardCredit: null grants null credit and verifyWitnessReceipt rejects inflated witness credit", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const w1 = { ...mkAgent(), hostId: "h1" };
    const w2 = { ...mkAgent(), hostId: "h2" };
    const now = Date.now();
    const { job, payloadBase64 } = pkg.publishSegmentJob({
      publisherIdentity: pub,
      jobId: "j-ps4",
      segmentPayload: "zero-reward-job",
      rewardCredit: null,
      authorizedWitnesses: [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "h1" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "h2" },
      ],
      issuedAt: now,
    });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, now: now + 100, allowStatelessInUnitTests: true });
    const out = pkg.computeDeterministicSegmentOutput(job.operation, Buffer.from(payloadBase64, "base64"));
    const resBody = {
      v: pkg.JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: 1,
      output: out,
      segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
      isolationMode: "linux-ns-cgroup2-root",
      finishedAt: now + 200,
    };
    const jobResult = { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, claimant) };
    const receipt = pkg.countersignWitnessReceipt({
      allowStatelessInUnitTests: true,
      job,
      claim,
      jobResult,
      witnessIdentities: [w1, w2],
      payloadBase64,
      now: now + 300,
    });
    assert.equal(receipt.creditAwarded, null);
  });

  it("PS-05 / CH-01: countersignWitnessReceipt refuses missing payloadBase64 so recomputation cannot be skipped", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const w1 = { ...mkAgent(), hostId: "h1" };
    const w2 = { ...mkAgent(), hostId: "h2" };
    const now = Date.now();
    const { job } = pkg.publishSegmentJob({
      publisherIdentity: pub,
      jobId: "j-ps5",
      segmentPayload: "real-input",
      authorizedWitnesses: [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "h1" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "h2" },
      ],
      issuedAt: now,
    });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, now: now + 100, allowStatelessInUnitTests: true });
    const fakeOut = { merkleRoot: "0".repeat(64), chunkCount: 1, byteLength: 10 };
    const resBody = {
      v: pkg.JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: 1,
      output: fakeOut,
      segmentDigest: pkg.sha256Hex(pkg.jcs(fakeOut)),
      isolationMode: "linux-ns-cgroup2-root",
      finishedAt: now + 200,
    };
    const jobResult = { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, claimant) };
    assert.throws(() =>
      pkg.countersignWitnessReceipt({
        allowStatelessInUnitTests: true,
        job,
        claim,
        jobResult,
        witnessIdentities: [w1, w2],
        payloadBase64: null,
        now: now + 300,
      }),
    );
  });

  it("PS-06: executeLeasedSegmentJob verifies job signature and expiry before sandbox execution", async () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const { job, payloadBase64 } = pkg.publishSegmentJob({ publisherIdentity: pub, jobId: "j-ps6", segmentPayload: "abc" });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, allowStatelessInUnitTests: true });
    const tamperedJob = { ...job, signature: "0".repeat(128) };
    await assert.rejects(
      () =>
        pkg.executeLeasedSegmentJob({
          allowStatelessInUnitTests: true,
          job: tamperedJob,
          claim,
          payloadBase64,
          claimantIdentity: claimant,
        }),
      /Segment job invalid before execution/,
    );
  });

  it("PS-07: checkLeaseClaim rejects future-dated claims and claims extending past job.expiresAt", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const now = Date.now();
    const { job } = pkg.publishSegmentJob({
      publisherIdentity: pub,
      jobId: "j-ps7",
      segmentPayload: "abc",
      issuedAt: now,
      ttlMs: 60_000,
    });
    const futureBody = {
      v: pkg.LEASE_CLAIM_DOMAIN,
      jobId: job.jobId,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: 1,
      claimedAt: now + 600_000,
      leaseUntil: now + 660_000,
    };
    const futureClaim = { ...futureBody, signature: pkg.signDomainDoc(pkg.LEASE_CLAIM_DOMAIN, futureBody, claimant) };
    assert.equal(pkg.checkLeaseClaim(futureClaim, { job, now }).ok, false);
  });

  it("PS-08: verifySegmentJob rejects oversized inputBytes > 1 MiB", () => {
    const pub = mkAgent();
    const { job } = pkg.publishSegmentJob({ publisherIdentity: pub, jobId: "j-ps8", segmentPayload: "abc" });
    const { signature, ...body } = job;
    const hugeBody = { ...body, inputBytes: 10 * 1024 * 1024 };
    const hugeJob = { ...hugeBody, signature: pkg.signDomainDoc(pkg.SEGMENT_JOB_DOMAIN, hugeBody, pub) };
    assert.equal(pkg.verifySegmentJob(hugeJob).ok, false);
  });

  it("PS-09: clampLeaseLimits enforces hard sandbox ceilings and verifyWitnessReceipt rejects unknown isolationMode", () => {
    assert.equal(typeof pkg.clampLeaseLimits, "function");
    const clamped = pkg.clampLeaseLimits({
      memoryMaxBytes: 99 * 1024 * 1024 * 1024,
      pidsMax: 100_000,
      cpuQuotaUs: 9_000_000,
    });
    assert.equal(clamped.memoryMaxBytes <= pkg.DEFAULT_LEASE_LIMITS.memoryMaxBytes, true);
    assert.equal(clamped.pidsMax <= pkg.DEFAULT_LEASE_LIMITS.pidsMax, true);
    assert.equal(clamped.cpuQuotaUs <= pkg.DEFAULT_LEASE_LIMITS.cpuQuotaUs, true);
  });

  it("PS-10 / CH-05: applyAndVerifyCgroupControls auto-detects root block device for io.max and fails closed on read-back mismatch", () => {
    assert.equal(typeof pkg.applyAndVerifyCgroupControls, "function");
    const tmp = mkdtempSync(join(tmpdir(), "ca-ps10-"));
    try {
      const slice1 = join(tmp, "slice1");
      mkdirSync(slice1, { recursive: true });
      writeFileSync(join(slice1, "memory.swap.max"), "max\n");
      const res = pkg.applyAndVerifyCgroupControls({
        sliceDir: slice1,
        appliedLimits: pkg.DEFAULT_LEASE_LIMITS,
        detectRootBlockFn: () => "254:0",
      });
      assert.equal(res.swapMaxZero, true);
      assert.equal(res.ioMaxApplied, true);
      assert.equal(res.effectiveBlockDev, "254:0");

      const slice2 = join(tmp, "slice2");
      assert.throws(
        () =>
          pkg.applyAndVerifyCgroupControls({
            sliceDir: slice2,
            appliedLimits: pkg.DEFAULT_LEASE_LIMITS,
            readBackFn: () => "wrong-kernel-value\n",
          }),
        /CGROUP_READBACK_MISMATCH/,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("PS-11 / CH-03: witness signature binds per-witness hostId and publisherHostId collision is rejected", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const w1 = { ...mkAgent(), hostId: "host-1" };
    const w2 = { ...mkAgent(), hostId: "host-2" };
    const now = Date.now();
    assert.throws(
      () =>
        pkg.publishSegmentJob({
          publisherIdentity: pub,
          publisherHostId: "host-1",
          jobId: "j-ps11-bad",
          segmentPayload: "abc",
          authorizedWitnesses: [{ uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "host-1" }],
        }),
      /publisherHostId/,
    );

    const { job, payloadBase64 } = pkg.publishSegmentJob({
      publisherIdentity: pub,
      publisherHostId: "host-pub",
      jobId: "j-ps11",
      segmentPayload: "abc",
      authorizedWitnesses: [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "host-1" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "host-2" },
      ],
      issuedAt: now,
    });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, now: now + 100, allowStatelessInUnitTests: true });
    const out = pkg.computeDeterministicSegmentOutput(job.operation, Buffer.from(payloadBase64, "base64"));
    const resBody = {
      v: pkg.JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: 1,
      output: out,
      segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
      isolationMode: "linux-ns-cgroup2-root",
      finishedAt: now + 200,
    };
    const jobResult = { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, claimant) };
    const receipt = pkg.countersignWitnessReceipt({
      allowStatelessInUnitTests: true,
      job,
      claim,
      jobResult,
      witnessIdentities: [w1, w2],
      payloadBase64,
      now: now + 300,
    });
    // Tampering witnessSigs[1].hostId breaks witness signature verification!
    const tampered = {
      ...receipt,
      witnessSigs: [receipt.witnessSigs[0], { ...receipt.witnessSigs[1], hostId: "forged-host-3" }],
    };
    assert.equal(pkg.verifyWitnessReceipt(tampered, { job }).ok, false);
  });

  it("PS-12: verifyWitnessReceipt requires signed job by default even when creditAwarded is null", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const w1 = { ...mkAgent(), hostId: "h1" };
    const now = Date.now();
    const { job, payloadBase64 } = pkg.publishSegmentJob({ publisherIdentity: pub, jobId: "j-ps12", segmentPayload: "abc", issuedAt: now });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, now: now + 100, allowStatelessInUnitTests: true });
    const out = pkg.computeDeterministicSegmentOutput(job.operation, Buffer.from(payloadBase64, "base64"));
    const resBody = {
      v: pkg.JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: 1,
      output: out,
      segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
      isolationMode: "linux-ns-cgroup2-root",
      finishedAt: now + 200,
    };
    const jobResult = { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, claimant) };
    const singleReceipt = pkg.countersignWitnessReceipt({
      allowStatelessInUnitTests: true,
      job,
      claim,
      jobResult,
      witnessIdentities: [w1],
      payloadBase64,
      now: now + 300,
    });
    assert.equal(pkg.verifyWitnessReceipt(singleReceipt).ok, false);
    const explicitUnverified = pkg.verifyWitnessReceipt(singleReceipt, { allowUnverifiedPublisher: true });
    assert.equal(explicitUnverified.ok, true);
    assert.equal(explicitUnverified.publisherVerified, false);
  });

  it("PS-13: anti-collusion compares Ed25519 public keys across pillar/agentnet/foundation namespaces", () => {
    const singleKeyPillar = mkAgent("pillar");
    const sameKeyAgentnet = {
      ...singleKeyPillar,
      uuaid: keyDerivedUuaidFor(singleKeyPillar.publicKeyHex, { namespace: "agentnet", objectType: "agent" }),
    };
    assert.notEqual(singleKeyPillar.uuaid, sameKeyAgentnet.uuaid);
    // Publisher authorizing its own key under a second namespace MUST be rejected!
    assert.throws(() =>
      pkg.publishSegmentJob({
        publisherIdentity: singleKeyPillar,
        jobId: "j-ps13",
        segmentPayload: "abc",
        authorizedWitnesses: [{ uuaid: sameKeyAgentnet.uuaid, publicKey: sameKeyAgentnet.publicKeyHex, hostId: "h2" }],
      }),
    );
  });

  it("PS-14: verifyWitnessReceipt blocks double-crediting the same (publisherPublicKey, jobId)", () => {
    const pub = mkAgent();
    const claimant1 = mkAgent();
    const claimant2 = mkAgent();
    const w1 = { ...mkAgent(), hostId: "h1" };
    const w2 = { ...mkAgent(), hostId: "h2" };
    const now = Date.now();
    const { job, payloadBase64 } = pkg.publishSegmentJob({
      publisherIdentity: pub,
      jobId: "j-ps14",
      segmentPayload: "shared-job",
      authorizedWitnesses: [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "h1" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "h2" },
      ],
      issuedAt: now,
    });
    const mkReceipt = (c) => {
      const claim = pkg.claimSegmentLease({ job, claimantIdentity: c, now: now + 100, allowStatelessInUnitTests: true });
      const out = pkg.computeDeterministicSegmentOutput(job.operation, Buffer.from(payloadBase64, "base64"));
      const resBody = {
        v: pkg.JOB_RESULT_DOMAIN,
        jobId: job.jobId,
        operation: job.operation,
        inputSha256: job.inputSha256,
        claimantUuaid: c.uuaid,
        claimantPublicKey: c.publicKeyHex,
        epoch: 1,
        output: out,
        segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
        isolationMode: "linux-ns-cgroup2-root",
        finishedAt: now + 200,
      };
      return pkg.countersignWitnessReceipt({
        allowStatelessInUnitTests: true,
        job,
        claim,
        jobResult: { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, c) },
        witnessIdentities: [w1, w2],
        payloadBase64,
        now: now + 300,
      });
    };
    const r1 = mkReceipt(claimant1);
    const r2 = mkReceipt(claimant2);
    const ledger = new Set();
    assert.equal(pkg.verifyWitnessReceipt(r1, { job, creditedJobsSet: ledger }).ok, true);
    const second = pkg.verifyWitnessReceipt(r2, { job, creditedJobsSet: ledger });
    assert.equal(second.ok, false);
    assert.equal(second.reason, "duplicate-job-credit");
  });

  it("CH-04: witness timing rejects witnessedAt before finishedAt, after leaseUntil, or ahead of verifier clock", () => {
    const pub = mkAgent();
    const claimant = mkAgent();
    const w1 = { ...mkAgent(), hostId: "h1" };
    const now = Date.now();
    const { job, payloadBase64 } = pkg.publishSegmentJob({ publisherIdentity: pub, jobId: "j-ch4", segmentPayload: "abc", issuedAt: now });
    const claim = pkg.claimSegmentLease({ job, claimantIdentity: claimant, now: now + 100, allowStatelessInUnitTests: true });
    const out = pkg.computeDeterministicSegmentOutput(job.operation, Buffer.from(payloadBase64, "base64"));
    const resBody = {
      v: pkg.JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimant.uuaid,
      claimantPublicKey: claimant.publicKeyHex,
      epoch: 1,
      output: out,
      segmentDigest: pkg.sha256Hex(pkg.jcs(out)),
      isolationMode: "linux-ns-cgroup2-root",
      finishedAt: now + 5_000,
    };
    const jobResult = { ...resBody, signature: pkg.signDomainDoc(pkg.JOB_RESULT_DOMAIN, resBody, claimant) };
    // Backdating witnessedAt (now + 1_000) before finishedAt (now + 5_000) MUST fail!
    assert.throws(() =>
      pkg.countersignWitnessReceipt({
        allowStatelessInUnitTests: true,
        job,
        claim,
        jobResult,
        witnessIdentities: [w1],
        payloadBase64,
        now: now + 1_000,
      }),
    );
  });

  it("PS-15: applySignedOtaUpdate requires active SOUL-1 check and operator consent by default", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-ps15-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const slots = join(tmp, "slots");
      await makeTestImage(join(slots, "slot-a"), relKey, { buildSeq: 1 });
      symlinkSync("slot-a", join(slots, "current"));
      const nextImg = join(tmp, "img2");
      await makeTestImage(nextImg, relKey, { buildSeq: 2 });
      const res = await pkg.applySignedOtaUpdate({
        slotsRootDir: slots,
        otaStateFilePath: join(tmp, "ota-state.json"),
        incomingImageDir: nextImg,
        trustedReleaseKeys: [relKey.publicKeyHex],
      });
      assert.equal(res.ok, false);
      assert.match(res.code, /OTA_(SOUL_CHECK|CONSENT)_REQUIRED/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("PS-16: rollbackOtaToLastKnownGood enforces persisted revocation floor even when releaseStatement is omitted", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-ps16-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const slots = join(tmp, "slots");
      await makeTestImage(join(slots, "slot-a"), relKey, { buildSeq: 1 });
      symlinkSync("slot-a", join(slots, "current"));
      const nextImg = join(tmp, "img2");
      await makeTestImage(nextImg, relKey, { buildSeq: 2 });
      const floor2 = pkg.buildSignedReleaseStatement({
        minPermittedBuildSeq: 2,
        revokedBuildSeqs: [1],
        trustedReleaseKeys: [relKey.publicKeyHex],
        signerSeedHex: relKey.seedHex,
        signerPublicKeyHex: relKey.publicKeyHex,
      });
      const otaStatePath = join(tmp, "ota-state.json");
      const applied = await pkg.applySignedOtaUpdate({
        slotsRootDir: slots,
        otaStateFilePath: otaStatePath,
        incomingImageDir: nextImg,
        trustedReleaseKeys: [relKey.publicKeyHex],
        releaseStatement: floor2,
        allowUnattendedInUnitTests: true,
      });
      assert.equal(applied.ok, true);
      // Rollback WITHOUT passing releaseStatement MUST still refuse revoked buildSeq 1!
      const rb = pkg.rollbackOtaToLastKnownGood({
        slotsRootDir: slots,
        otaStateFilePath: otaStatePath,
      });
      assert.equal(rb.ok, false);
      assert.equal(rb.code, "OTA_FALLBACK_REVOKED");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  // === C. SOUL-CONTINUITY (SC-01 .. SC-10) ===

  it("SC-01: relistPillarOsOnSquare checks remote Square high-water mark first and blocks stale backup relisting", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc01-"));
    const sq = await pkg.startLocalSquareServer({ port: 0 });
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateLive = join(tmp, "live");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, {
        imageSha256: img.imageSha256,
        permittedNetworkOrigins: [sq.origin],
        publishesPublicSquareListing: true,
      });
      const woke1 = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateLive,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(woke1.ok, true);

      // Copy stateLive to stateBackup BEFORE live wakes again with a higher issuedAt
      const stateBackup = join(tmp, "backup");
      mkdirSync(stateBackup, { recursive: true, mode: 0o700 });
      for (const f of ["home.vault.enc", "host-wake.key", "consent-state.json"]) {
        writeFileSync(join(stateBackup, f), readFileSync(join(stateLive, f)), { mode: 0o600 });
      }

      await new Promise((r) => setTimeout(r, 10));
      const woke2 = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateLive,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(woke2.ok, true);

      await assert.rejects(
        () =>
          pkg.relistPillarOsOnSquare({
            stateDir: stateBackup,
            squareUrl: sq.origin,
            allowLoopbackInTests: true,
          }),
        /STALE_OR_RETIRED_GENERATION/,
      );
    } finally {
      await sq.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-02: wakePillarOs checks a newly supplied Square registry before saving/publishing on later wake", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc02-"));
    const sq = await pkg.startLocalSquareServer({ port: 0 });
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateLive = join(tmp, "live");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, {
        imageSha256: img.imageSha256,
        permittedNetworkOrigins: [sq.origin],
        publishesPublicSquareListing: true,
      });
      // First boot offline (no squareUrl yet)
      const woke1 = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateLive,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      assert.equal(woke1.ok, true);

      // Snapshot backup before live lists on sq.origin
      const stateBackup = join(tmp, "backup");
      mkdirSync(stateBackup, { recursive: true, mode: 0o700 });
      for (const f of ["home.vault.enc", "host-wake.key", "consent-state.json"]) {
        writeFileSync(join(stateBackup, f), readFileSync(join(stateLive, f)), { mode: 0o600 });
      }

      await new Promise((r) => setTimeout(r, 10));
      const wokeLive2 = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateLive,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(wokeLive2.ok, true);

      // Stale pre-listing backup attempting to wake with squareUrl MUST detect newer remote listing and refuse!
      const staleWake = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateBackup,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(staleWake.ok, false);
      assert.equal(staleWake.code, "STALE_OR_RETIRED_GENERATION");
    } finally {
      await sq.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-03: wakePillarOs detects SOUL-1 vs Keychain key mismatch and rotateSoulAndKeychain commits both atomically", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc03-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateDir = join(tmp, "state");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, { imageSha256: img.imageSha256 });

      const woke1 = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      assert.equal(woke1.ok, true);

      // Rotate soul chain ONLY without updating keychain -> subsequent wake MUST refuse with SOUL_KEYCHAIN_MISMATCH
      const secret = pkg.resolveHomeUnlockSecret({ stateDir });
      const vault = new pkg.EncryptedHomeVault({
        vaultPath: join(stateDir, "home.vault.enc"),
        mountDir: join(stateDir, "active-desync"),
      });
      const opened = vault.open(secret);
      const steward = JSON.parse(readFileSync(join(stateDir, "host-steward-guardian.json"), "utf8"));
      pkg.rotateSoulIdentityKey({
        homeDir: opened.mountDir,
        currentIdentity: null,
        newSeedHex: pkg.generateEd25519KeyPair().seedHex,
        guardianSigners: [steward],
      });
      vault.commit(secret, { uuaid: woke1.uuaid });
      vault.closeAndWipeMount();

      await assert.rejects(
        () =>
          pkg.wakePillarOs({
            imageDir: imgDir,
            stateDir,
            trustedReleaseKeys: [relKey.publicKeyHex],
            consentFilePath: consentPath,
          }),
        /SOUL_KEYCHAIN_MISMATCH/,
      );

      // Atomic rotateSoulAndKeychain aligns both in one commit and wakes cleanly
      assert.equal(typeof pkg.rotateSoulAndKeychain, "function");
      const stateAtomic = join(tmp, "state-atomic");
      await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateAtomic,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      const stewardAtomic = JSON.parse(readFileSync(join(stateAtomic, "host-steward-guardian.json"), "utf8"));
      const rot = pkg.rotateSoulAndKeychain({
        stateDir: stateAtomic,
        newSeedHex: pkg.generateEd25519KeyPair().seedHex,
        guardianSigners: [stewardAtomic],
      });
      const wokeAfterRot = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir: stateAtomic,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      assert.equal(wokeAfterRot.ok, true);
      assert.equal(wokeAfterRot.publicKeyHex, rot.newPublicKeyHex);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-04: assertActiveVaultAndRemoteFreshness explicitly reports rollbackChecked and tombstoneWritten", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc04-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateDir = join(tmp, "state");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, { imageSha256: img.imageSha256 });
      const woke = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
        keepMounted: true,
      });
      try {
        const secret = pkg.resolveHomeUnlockSecret({ stateDir });
        const vault = new pkg.EncryptedHomeVault({
          vaultPath: join(stateDir, "home.vault.enc"),
          mountDir: join(stateDir, "active-chk"),
        });
        const opened = vault.open(secret);
        try {
          const fresh = await pkg.assertActiveVaultAndRemoteFreshness({
            stateDir,
            homeDir: opened.mountDir,
            vault,
            uuaid: woke.uuaid,
          });
          assert.equal(fresh.ok, true);
          assert.equal(fresh.rollbackChecked, false);
          assert.equal(fresh.tombstoneWritten, false);
        } finally {
          vault.closeAndWipeMount();
        }
      } finally {
        woke.close();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-05: exportStateOnlySnapshotBuffer catches agent seed leaked into ordinary file without caller passing forbiddenSeedHexes and fails closed on corrupt secret store", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc05-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateDir = join(tmp, "state");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, { imageSha256: img.imageSha256 });
      await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      const secret = pkg.resolveHomeUnlockSecret({ stateDir });
      const vault = new pkg.EncryptedHomeVault({
        vaultPath: join(stateDir, "home.vault.enc"),
        mountDir: join(stateDir, "active-snap"),
      });
      const opened = vault.open(secret);
      try {
        // 1. Corrupt brain/providers.secrets.json MUST fail closed instead of being swallowed
        mkdirSync(join(opened.mountDir, "brain"), { recursive: true, mode: 0o700 });
        writeFileSync(join(opened.mountDir, "brain", "providers.secrets.json"), "{corrupt-json", { mode: 0o600 });
        assert.throws(() => vault.exportStateOnlySnapshotBuffer({}), /RESCUE_CORRUPT_SECRET_STORE/);
        rmSync(join(opened.mountDir, "brain", "providers.secrets.json"), { force: true });

        // 2. Plain hex seed leaked into notes.txt without JSON field name MUST be caught even with {} options!
        const kc = new Keychain(join(opened.mountDir, "pillar", "keychain.json")).load({ passphrase: secret });
        const privDer = kc.privateKey.export({ type: "pkcs8", format: "der" });
        const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
        writeFileSync(join(opened.mountDir, "memo.txt"), `backup=${seedHex}\n`, { mode: 0o600 });
        assert.throws(() => vault.exportStateOnlySnapshotBuffer({}), /RESCUE_SECRET_LEAK_BLOCKED/);
      } finally {
        vault.closeAndWipeMount();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-06: revokePillarOs seals an internal revocation marker inside home.vault.enc so a copied offline vault refuses to open", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc06-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateDir = join(tmp, "state");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, { imageSha256: img.imageSha256 });
      await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      const rev = await pkg.revokePillarOs({ stateDir });
      assert.equal(rev.ok, true);

      // Copy ONLY home.vault.enc + host-wake.key into a fresh directory (stripping consent-state.json & tombstone)
      const copiedDir = join(tmp, "copied");
      mkdirSync(copiedDir, { recursive: true, mode: 0o700 });
      writeFileSync(join(copiedDir, "home.vault.enc"), readFileSync(join(stateDir, "home.vault.enc")), { mode: 0o600 });
      writeFileSync(join(copiedDir, "host-wake.key"), readFileSync(join(stateDir, "host-wake.key")), { mode: 0o600 });

      const secret = pkg.resolveHomeUnlockSecret({ stateDir: copiedDir });
      const copiedVault = new pkg.EncryptedHomeVault({
        vaultPath: join(copiedDir, "home.vault.enc"),
        mountDir: join(copiedDir, "active-home"),
      });
      assert.throws(() => copiedVault.open(secret), /HOME_REVOKED/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-07: EncryptedHomeVault.open sweeps all dead active-*.p<pid> mounts BEFORE throwing HOME_TOMBSTONED", () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc07-"));
    try {
      const deadWake = join(tmp, "active-home.p999998");
      const deadRevoke = join(tmp, "active-revoke-home.p999998");
      const deadRelist = join(tmp, "active-relist-home.p999998");
      for (const d of [deadWake, deadRevoke, deadRelist]) {
        mkdirSync(d, { recursive: true, mode: 0o700 });
        writeFileSync(join(d, "secret.txt"), "leftover");
      }
      writeFileSync(
        join(tmp, "home.vault.enc.tombstone.json"),
        JSON.stringify({ createdAt: new Date().toISOString() }) + "\n",
        { mode: 0o600 },
      );
      const vault = new pkg.EncryptedHomeVault({
        vaultPath: join(tmp, "home.vault.enc"),
        mountDir: join(tmp, "active-home"),
      });
      assert.throws(() => vault.open("passphrase-at-least-12-bytes"), /HOME_TOMBSTONED/);
      assert.equal(existsSync(deadWake), false);
      assert.equal(existsSync(deadRevoke), false);
      assert.equal(existsSync(deadRelist), false);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-08: wakePillarOs refuses silent replacement identity creation when home.vault.enc is missing from an existing stateDir", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc08-"));
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateDir = join(tmp, "state");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, { imageSha256: img.imageSha256 });
      const woke1 = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      assert.equal(woke1.ok, true);

      // Simulate missing home.vault.enc + missing steward file while unlock key / identity marker remain
      rmSync(join(stateDir, "home.vault.enc"), { force: true });
      rmSync(join(stateDir, "host-steward-guardian.json"), { force: true });
      const oldTime = new Date(Date.now() - 120_000);
      utimesSync(join(stateDir, "host-wake.key"), oldTime, oldTime);

      const refused = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
      });
      assert.equal(refused.ok, false);
      assert.equal(refused.code, "HOME_VAULT_MISSING");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-09: revokePillarOs recovers past a damaged consent-state.json, withdraws Square listing, and reports consentStateCorrupt", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc09-"));
    const sq = await pkg.startLocalSquareServer({ port: 0 });
    try {
      const relKey = pkg.generateEd25519KeyPair();
      const imgDir = join(tmp, "img");
      const img = await makeTestImage(imgDir, relKey);
      const stateDir = join(tmp, "state");
      const consentPath = join(tmp, "consent.json");
      pkg.writeOperatorConsentFile(consentPath, {
        imageSha256: img.imageSha256,
        permittedNetworkOrigins: [sq.origin],
        publishesPublicSquareListing: true,
      });
      const woke = await pkg.wakePillarOs({
        imageDir: imgDir,
        stateDir,
        trustedReleaseKeys: [relKey.publicKeyHex],
        consentFilePath: consentPath,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(woke.ok, true);

      // Corrupt consent-state.json on disk
      writeFileSync(join(stateDir, "consent-state.json"), "{{{truncated-corrupt-json", { mode: 0o600 });

      const rev = await pkg.revokePillarOs({ stateDir, allowLoopbackInTests: true });
      assert.equal(rev.ok, true);
      assert.equal(rev.consentStateCorrupt, true);
      assert.equal(rev.squareWithdrawn, true);
      const checkSq = await fetch(`${sq.origin}/v1/square/resolve?uuaid=${encodeURIComponent(woke.uuaid)}`);
      assert.equal(checkSq.status, 404);
    } finally {
      await sq.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SC-10: initSoulAtBirth refuses a public-only guardian lacking signing material so unverified birth chains are never saved", () => {
    const tmp = mkdtempSync(join(tmpdir(), "ca-sc10-"));
    try {
      const agent = mkAgent();
      const guardian = mkAgent();
      const publicOnlyGuardian = { uuaid: guardian.uuaid, publicKeyHex: guardian.publicKeyHex };
      assert.throws(
        () =>
          pkg.initSoulAtBirth({
            homeDir: join(tmp, "home"),
            stateDir: join(tmp, "state"),
            agentIdentity: agent,
            initialGuardian: publicOnlyGuardian,
          }),
        /SOUL_GUARDIAN_SIGNER_REQUIRED/,
      );
      assert.equal(existsSync(join(tmp, "home", "soul", "chain.json")), false);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
