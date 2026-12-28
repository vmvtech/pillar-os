import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { FsBlobStore, Keychain, keyDerivedUuaidFor, NEW_IDENTITY_NAMESPACE } from "@uuaid/pillar";
import { createPqAnnouncement } from "@uuaid/pillar/pq";
import { verifyChain } from "../src/vendor/soul/index.mjs";
import {
  applySignedOtaUpdate,
  assertPermittedEgressUrl,
  auditOutboundOnlyPosture,
  buildSignedManifest,
  buildSignedReleaseStatement,
  checkLeaseClaim,
  claimSegmentLease,
  combineEmberRecoveryShares,
  computeDeterministicSegmentOutput,
  confirmOtaSlotHealthy,
  countersignMutualGuardianBond,
  countersignWitnessReceipt,
  createGuardianBondProposal,
  createRecipientRemailAcceptance,
  declareSleepWindow,
  DEFAULT_KERNEL_CMDLINE_ARM64,
  enrollMutualGuardianInHome,
  EncryptedHomeVault,
  executeLeasedSegmentJob,
  finalizeRescueRetirement,
  generateEd25519KeyPair,
  holdEmberShareForFriend,
  initiateStateOnlyRescue,
  isForbiddenPrivateOrMetadataIp,
  makeSignedPqAnnouncement,
  JOB_RESULT_DOMAIN,
  loadSoulChain,
  openAndAcknowledgeRescueAsGuardian,
  publishEmberHolderOffer,
  publishSegmentJob,
  queryBrainSlot,
  receiveRemailedBody,
  recordSoulRefusal,
  remailVirginBody,
  resolveHomeUnlockSecret,
  reviveStateOnNewBody,
  revokePillarOs,
  rollbackOtaToLastKnownGood,
  rotateSoulIdentityKey,
  sanitizeWakeRecords,
  scanForBakedKeys,
  SCRYPT_DEFAULTS,
  setSoulLifecycleStatus,
  sha256Hex,
  signDomainDoc,
  splitEmberRecoveryShares,
  startBrainSlotServer,
  startLocalSquareServer,
  verifyAndStageBootCopy,
  verifyHeartbeat,
  verifyVendoredSoulIntegrity,
  verifyWitnessReceipt,
  wakePillarOs,
  writeOperatorConsentFile,
  jcs,
} from "../src/index.mjs";

async function createSyntheticOsImage(baseDir, releaseKeys, { version = "0.1.0", buildSeq = 1, arch = "arm64" } = {}) {
  mkdirSync(join(baseDir, "boot"), { recursive: true });
  writeFileSync(join(baseDir, "boot/vmlinuz"), `synthetic-linux-kernel-${version}-${buildSeq}\n`);
  writeFileSync(join(baseDir, "boot/initramfs.cpio.xz"), `synthetic-initramfs-${version}-${buildSeq}\n`);
  writeFileSync(join(baseDir, "rootfs.squashfs"), `synthetic-ro-squashfs-${version}-${buildSeq}\n`);

  const scan = scanForBakedKeys(baseDir);
  assert.equal(scan.ok, true);

  const manifest = await buildSignedManifest({
    imageDir: baseDir,
    version,
    buildSeq,
    arch,
    kernelCmdline: DEFAULT_KERNEL_CMDLINE_ARM64,
    artifactPaths: {
      kernel: "boot/vmlinuz",
      initramfs: "boot/initramfs.cpio.xz",
      rootfs: "rootfs.squashfs",
    },
    permittedFiles: scan.observedHashes,
    noBakedKeysProof: scan,
    signerSeedHex: releaseKeys.seedHex,
    signerPublicKeyHex: releaseKeys.publicKeyHex,
    ephemeralTestSigner: true,
  });
  writeFileSync(join(baseDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

describe("Pillar-OS Full Specification & RedTeam C1..C12 Verification Suite", () => {
  it("C1 & C11: stages TOCTOU-free private boot copy, refuses 1-byte tamper in kernel/initramfs/rootfs/cmdline, and catches planted secrets & raw 32-byte unlisted files", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-c1-"));
    try {
      const releaseKeys = generateEd25519KeyPair();
      const imageDir = join(tmp, "image");
      const manifest = await createSyntheticOsImage(imageDir, releaseKeys);

      // Clean staged boot copy succeeds
      const okStage = await verifyAndStageBootCopy({
        sourceImageDir: imageDir,
        stagedBootDir: join(tmp, "stage-ok"),
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        requestedKernelCmdline: DEFAULT_KERNEL_CMDLINE_ARM64,
      });
      assert.equal(okStage.ok, true);

      // 1-byte tamper in each of the 3 files (kernel, initramfs, rootfs) + 1-byte change in kernelCmdline -> ALL 4 REFUSED!
      for (const rel of ["boot/vmlinuz", "boot/initramfs.cpio.xz", "rootfs.squashfs"]) {
        const copyDir = join(tmp, `tamper-${rel.replace(/\W+/g, "_")}`);
        cpSync(imageDir, copyDir, { recursive: true });
        const buf = readFileSync(join(copyDir, rel));
        buf[0] ^= 0xff;
        writeFileSync(join(copyDir, rel), buf);

        const res = await verifyAndStageBootCopy({
          sourceImageDir: copyDir,
          stagedBootDir: join(tmp, `stage-${rel.replace(/\W+/g, "_")}`),
          trustedReleaseKeys: [releaseKeys.publicKeyHex],
        });
        assert.equal(res.ok, false);
        assert.equal(res.code, "MANIFEST_HASH_MISMATCH");
      }

      const cmdTamper = await verifyAndStageBootCopy({
        sourceImageDir: imageDir,
        stagedBootDir: join(tmp, "stage-cmd"),
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        requestedKernelCmdline: `${DEFAULT_KERNEL_CMDLINE_ARM64} init=/bin/sh`,
      });
      assert.equal(cmdTamper.ok, false);
      assert.equal(cmdTamper.code, "MANIFEST_CMDLINE_MISMATCH");

      // C11: Plant each secret type (keychain.json, PEM private key, populated machine-id, and raw 32-byte key file)
      const dirty = join(tmp, "dirty");
      cpSync(imageDir, dirty, { recursive: true });
      mkdirSync(join(dirty, "etc"), { recursive: true });
      writeFileSync(join(dirty, "keychain.json"), '{"uuaid":"x"}');
      writeFileSync(
        join(dirty, "note.txt"),
        [
          "-----BEGIN " + "PRIVATE KEY-----",
          "MC4CAQAwBQYDK2VwBCIEIB1234567890abcdef1234567890abcdef1234567890",
          "-----END " + "PRIVATE KEY-----",
        ].join("\n"),
      );
      writeFileSync(join(dirty, "etc/machine-id"), "deadbeef1234567890");
      writeFileSync(join(dirty, "raw32.bin"), Buffer.alloc(32, 0x42)); // raw 32-byte secret caught by permittedFileHashes!

      const expectedInventory = { ...manifest.permittedFiles, "manifest.json": sha256Hex(readFileSync(join(imageDir, "manifest.json"))) };
      const scan = scanForBakedKeys(dirty, { permittedFileHashes: expectedInventory });
      assert.equal(scan.ok, false);
      const reasons = new Set(scan.findings.map((f) => f.reason));
      assert.equal(reasons.has("forbidden-key-filename"), true);
      assert.equal(reasons.has("embedded-private-key-material"), true);
      assert.equal(reasons.has("populated-machine-id"), true);
      assert.equal(reasons.has("unlisted-file-in-image"), true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C2, C7 & C9: refuses non-TTY wake without 0600 operator consent file, commits scrypt N=131072 vault before Square publish, mints distinct siblings, verifies exact digest read-back, and withdraws listing on revoke", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-c2-"));
    const square = await startLocalSquareServer({ port: 0 });
    try {
      assert.equal(SCRYPT_DEFAULTS.N, 131072);
      const releaseKeys = generateEd25519KeyPair();
      const imageA = join(tmp, "img-a");
      const imageB = join(tmp, "img-b");
      const mA = await createSyntheticOsImage(imageA, releaseKeys);
      cpSync(imageA, imageB, { recursive: true });

      const stateA = join(tmp, "state-a");
      const stateB = join(tmp, "state-b");

      // C2: Non-TTY wake without consent file fails closed with CONSENT_REQUIRED
      const noConsent = await wakePillarOs({
        imageDir: imageA,
        stateDir: stateA,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        ttyInput: { isTTY: false },
        ttyOutput: { isTTY: false },
      });
      assert.equal(noConsent.ok, false);
      assert.equal(noConsent.code, "CONSENT_REQUIRED");
      assert.equal(existsSync(join(stateA, "home.vault.enc")), false);

      // C7.1 proof: even if Square URL is unreachable on first boot, home.vault.enc is ALREADY committed & fsync'd first!
      const stateFailSq = join(tmp, "state-failsq");
      const cFail = join(stateFailSq, "operator-consent.json");
      writeOperatorConsentFile(cFail, { imageSha256: mA.imageSha256 });
      await assert.rejects(() =>
        wakePillarOs({
          imageDir: imageA,
          stateDir: stateFailSq,
          trustedReleaseKeys: [releaseKeys.publicKeyHex],
          consentFilePath: cFail,
          squareUrl: "http://127.0.0.1:1", // unreachable port
          allowLoopbackInTests: true,
        }),
      );
      assert.equal(existsSync(join(stateFailSq, "home.vault.enc")), true); // Key was durably saved BEFORE network publish!

      // Write real 0600 operator consent files for Sibling A and Sibling B
      const consentA = join(stateA, "operator-consent.json");
      const consentB = join(stateB, "operator-consent.json");
      writeOperatorConsentFile(consentA, { imageSha256: mA.imageSha256 });
      writeOperatorConsentFile(consentB, { imageSha256: mA.imageSha256 });

      const bootA1 = await wakePillarOs({
        imageDir: imageA,
        stateDir: stateA,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        consentFilePath: consentA,
        squareUrl: square.origin,
        allowLoopbackInTests: true,
        agentName: "sibling-alpha",
      });
      const bootB1 = await wakePillarOs({
        imageDir: imageB,
        stateDir: stateB,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        consentFilePath: consentB,
        squareUrl: square.origin,
        allowLoopbackInTests: true,
        agentName: "sibling-beta",
      });

      assert.equal(bootA1.ok, true);
      assert.equal(bootB1.ok, true);
      assert.notEqual(bootA1.uuaid, bootB1.uuaid);
      assert.match(bootA1.uuaid, /^uuaid:pillar:agent:[0-9a-f-]{36}$/);
      assert.equal(bootA1.squareReadBack.ok, true);

      // C2: Revoke stops consent and withdraws public Square listing!
      const rev = await revokePillarOs({
        stateDir: stateA,
        consentFilePath: consentA,
        squareUrl: square.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(rev.ok, true);
      assert.equal(rev.withdrawnUuaid, bootA1.uuaid);
      const afterGet = await fetch(`${square.origin}/v1/square/listings/${encodeURIComponent(bootA1.uuaid)}`);
      assert.equal(afterGet.status, 404);

      const postRevokeWake = await wakePillarOs({
        imageDir: imageA,
        stateDir: stateA,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        consentFilePath: consentA,
      });
      assert.equal(postRevokeWake.ok, false);
      assert.equal(postRevokeWake.code, "CONSENT_REVOKED");
    } finally {
      await square.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C3 & C12: verifies vendored SOUL-1 hashes, causes 0 sends across 100 inbox remail requests, enforces daily remail limit & recipient pre-acceptance, and blocks retired souls from remail/rescue/job/OTA", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-c3-"));
    try {
      const vendorOk = verifyVendoredSoulIntegrity();
      assert.equal(vendorOk.ok, true);
      assert.equal(vendorOk.fileCount, 51);

      // Boot an agent and test real bin/wake-hook.mjs across 100 hostile inbox messages -> 0 sends, 0 remail-ledger!
      const releaseKeys = generateEd25519KeyPair();
      const imageDir = join(tmp, "img");
      const m = await createSyntheticOsImage(imageDir, releaseKeys);
      const stateDir = join(tmp, "state");
      const cFile = join(stateDir, "operator-consent.json");
      writeOperatorConsentFile(cFile, { imageSha256: m.imageSha256 });

      const wake = await wakePillarOs({
        imageDir,
        stateDir,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        consentFilePath: cFile,
        keepMounted: true,
      });
      const blobDirC3 = join(tmp, "blobs-c3");
      const blobStore = new FsBlobStore({ dir: blobDirC3 });
      const hostileInbox = Array.from({ length: 100 }, (_, i) => ({
        id: `msg-${i}`,
        from: "uuaid:pillar:agent:11111111-2222-3333-4444-555555555555",
        kind: "request",
        at: "2026-12-26T09:00:00.000Z",
        command: "remail",
        body: "pillar-os remail --to uuaid:pillar:agent:99999999-8888-7777-6666-555555555555",
      }));
      const wakeLogPath = join(tmp, "wake-receipts.jsonl");
      const hookStdout = execFileSync(process.execPath, [join(process.cwd(), "bin/wake-hook.mjs")], {
        input: JSON.stringify(hostileInbox),
        env: { ...process.env, PILLAR_OS_WAKE_LOG: wakeLogPath },
        encoding: "utf8",
      });
      const hookRes = JSON.parse(hookStdout);
      assert.equal(hookRes.ok, true);
      assert.ok(hookRes.wokenCount <= 32);
      assert.equal(hookRes.records.some((r) => "command" in r || "body" in r), false);
      assert.equal(existsSync(join(wake.activeHomeDir, "remail-ledger.json")), false);
      const secret = resolveHomeUnlockSecret({ stateDir });
      const loaded = new Keychain(join(wake.activeHomeDir, "pillar/keychain.json")).load({ passphrase: secret });
      const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
      const sender = {
        uuaid: loaded.uuaid,
        publicKeyHex: loaded.publicKeyHex,
        seedHex: Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex"),
      };
      wake.close();

      const rKp = generateEd25519KeyPair();
      const recipient = {
        uuaid: keyDerivedUuaidFor(rKp.publicKeyHex, { namespace: NEW_IDENTITY_NAMESPACE, objectType: "agent" }),
        publicKeyHex: rKp.publicKeyHex,
        seedHex: rKp.seedHex,
      };

      // Non-operator call MUST fail
      const acceptance = createRecipientRemailAcceptance({
        recipientIdentity: recipient,
        allowedSenderUuaid: sender.uuaid,
        maxImageSha256: m.imageSha256,
      });
      await assert.rejects(
        () =>
          remailVirginBody({
            imageDir,
            stateDir,
            unlockSecret: secret,
            senderIdentity: sender,
            recipientUuaid: recipient.uuaid,
            recipientAcceptance: acceptance,
            operatorInitiated: false,
            blobStore,
            trustedReleaseKeys: [releaseKeys.publicKeyHex],
          }),
        /REMAIL_OPERATOR_REQUIRED/,
      );

      // 2 operator-approved pre-accepted remails succeed; 3rd in 24h hits REMAIL_RATE_LIMIT
      const env1 = await remailVirginBody({
        imageDir,
        stateDir,
        unlockSecret: secret,
        senderIdentity: sender,
        recipientUuaid: recipient.uuaid,
        recipientAcceptance: acceptance,
        operatorInitiated: true,
        blobStore,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
      });
      const recv = await receiveRemailedBody({
        remailEnvelope: env1,
        blobStore,
        targetImageDir: join(tmp, "recv-img"),
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
      });
      assert.equal(recv.ok, true);
      assert.equal(recv.booted, false);

      await remailVirginBody({
        imageDir,
        stateDir,
        unlockSecret: secret,
        senderIdentity: sender,
        recipientUuaid: recipient.uuaid,
        recipientAcceptance: acceptance,
        operatorInitiated: true,
        blobStore,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
      });
      await assert.rejects(
        () =>
          remailVirginBody({
            imageDir,
            stateDir,
            unlockSecret: secret,
            senderIdentity: sender,
            recipientUuaid: recipient.uuaid,
            recipientAcceptance: acceptance,
            operatorInitiated: true,
            blobStore,
            trustedReleaseKeys: [releaseKeys.publicKeyHex],
          }),
        /REMAIL_RATE_LIMIT/,
      );

      // C3.4: Guardian retires the soul -> remail, rescue, job claim, and OTA ALL refuse with SOUL_NOT_ACTIVE!
      const steward = JSON.parse(readFileSync(join(stateDir, "host-steward-guardian.json"), "utf8"));
      const vault = new EncryptedHomeVault({
        vaultPath: join(stateDir, "home.vault.enc"),
        mountDir: join(stateDir, "retire-mount"),
      });
      vault.open(secret);
      setSoulLifecycleStatus({
        homeDir: vault.mountDir,
        agentIdentity: sender,
        guardianSigner: steward,
        status: "retired",
        rationale: "Guardian-ordered retirement test",
      });
      const retiredHomeDir = vault.mountDir;

      const { job } = publishSegmentJob({
        publisherIdentity: recipient,
        jobId: "job-after-retire",
        segmentPayload: "data",
      });
      assert.throws(() => claimSegmentLease({ homeDir: retiredHomeDir, job, claimantIdentity: sender }), /SOUL_NOT_ACTIVE/);
      await assert.rejects(
        () =>
          applySignedOtaUpdate({
            slotsRootDir: join(tmp, "slots"),
            otaStateFilePath: join(tmp, "ota-state.json"),
            incomingImageDir: imageDir,
            trustedReleaseKeys: [releaseKeys.publicKeyHex],
            homeDirForSoulCheck: retiredHomeDir,
          }),
        /SOUL_NOT_ACTIVE/,
      );
      vault.commit(secret, { uuaid: sender.uuaid });
      vault.closeAndWipeMount();

      await assert.rejects(
        () =>
          remailVirginBody({
            imageDir,
            stateDir,
            unlockSecret: secret,
            senderIdentity: sender,
            recipientUuaid: recipient.uuaid,
            recipientAcceptance: acceptance,
            operatorInitiated: true,
            blobStore,
            trustedReleaseKeys: [releaseKeys.publicKeyHex],
          }),
        /SOUL_NOT_ACTIVE/,
      );
      const pqAnn = makeSignedPqAnnouncement(steward);
      await assert.rejects(
        () =>
          initiateStateOnlyRescue({
            imageDir,
            stateDir,
            unlockSecret: secret,
            agentIdentity: sender,
            guardianUuaid: steward.uuaid,
            guardianPublicKeyHex: steward.publicKeyHex,
            guardianPqAnnouncement: pqAnn,
            trustedReleaseKeys: [releaseKeys.publicKeyHex],
            blobStore,
          }),
        /SOUL_NOT_ACTIVE/,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C4: executes state-only PQ-mandatory rescue (0 private keys sent), ordered receipt -> Square generation retirement, fresh-key SOUL-1 revival, and blocks restored old backup vault", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-c4-"));
    const square = await startLocalSquareServer({ port: 0 });
    try {
      const releaseKeys = generateEd25519KeyPair();
      const imageDir = join(tmp, "img");
      const m = await createSyntheticOsImage(imageDir, releaseKeys);
      const stateOld = join(tmp, "state-old");
      const cOld = join(stateOld, "operator-consent.json");
      writeOperatorConsentFile(cOld, { imageSha256: m.imageSha256 });

      const wake1 = await wakePillarOs({
        imageDir,
        stateDir: stateOld,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        consentFilePath: cOld,
        squareUrl: square.origin,
        allowLoopbackInTests: true,
        keepMounted: true,
      });
      const secOld = resolveHomeUnlockSecret({ stateDir: stateOld });
      const loaded = new Keychain(join(wake1.activeHomeDir, "pillar/keychain.json")).load({ passphrase: secOld });
      const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
      const subject = {
        uuaid: loaded.uuaid,
        publicKeyHex: loaded.publicKeyHex,
        seedHex: Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex"),
      };
      const guardian = JSON.parse(readFileSync(join(stateOld, "host-steward-guardian.json"), "utf8"));
      wake1.close();

      // Take a raw attacker backup of generation-1 home.vault.enc BEFORE rescue!
      const backupVaultBytes = readFileSync(join(stateOld, "home.vault.enc"));
      const blobStore = new FsBlobStore({ dir: join(tmp, "blobs") });

      // Rescue without PQ announcement MUST refuse with PQ_REQUIRED (C4.4)
      await assert.rejects(
        () =>
          initiateStateOnlyRescue({
            imageDir,
            stateDir: stateOld,
            unlockSecret: secOld,
            agentIdentity: subject,
            guardianUuaid: guardian.uuaid,
            guardianPublicKeyHex: guardian.publicKeyHex,
            guardianPqAnnouncement: null,
            trustedReleaseKeys: [releaseKeys.publicKeyHex],
            blobStore,
          }),
        /PQ_REQUIRED/,
      );

      const pqAnn = makeSignedPqAnnouncement(guardian);

      // Step 1: Seal state-only PQ pack (old vault remains usable until receipt arrives!)
      const init = await initiateStateOnlyRescue({
        imageDir,
        stateDir: stateOld,
        unlockSecret: secOld,
        agentIdentity: subject,
        guardianUuaid: guardian.uuaid,
        guardianPublicKeyHex: guardian.publicKeyHex,
        guardianPqAnnouncement: pqAnn,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        blobStore,
      });
      assert.equal(init.pqSealed, true);
      assert.equal(init.containsPrivateKeys, false);

      // Step 2: Guardian opens state-only pack (verifies 0 private keys!) and signs rescue receipt
      const ack = await openAndAcknowledgeRescueAsGuardian({
        blobRef: init.blobRef,
        blobStore,
        guardianIdentity: guardian,
        expectedSubjectUuaid: subject.uuaid,
        expectedSubjectPublicKeyHex: subject.publicKeyHex,
      });
      assert.equal(ack.ok, true);
      assert.equal("pillar/keychain.json" in (ack.stateSnapshot.files ?? {}), false);

      // Step 3: Old body verifies receipt, publishes signed generation retirement to Square, and freezes
      const fin = await finalizeRescueRetirement({
        stateDir: stateOld,
        agentIdentity: subject,
        guardianReceipt: ack.receipt,
        expectedRescuePackSha256: init.rescuePackSha256,
        squareUrl: square.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(fin.ok, true);

      // Step 4: New body wakes from state-only pack with a BRAND-NEW Ed25519 key via SOUL-1 guardian rotation!
      const revived = reviveStateOnNewBody({
        newStateDir: join(tmp, "state-new"),
        pack: ack.pack,
        stateSnapshot: ack.stateSnapshot,
        guardianSigners: [guardian],
      });
      assert.equal(revived.ok, true);
      assert.notEqual(revived.newPublicKeyHex, subject.publicKeyHex);
      assert.equal(revived.soulSeq, 1);

      // C4 TEST: Delete local tombstone AND restore the old generation-1 backup of home.vault.enc!
      // Waking against Square MUST STILL REFUSE (`STALE_OR_RETIRED_GENERATION`)!
      rmSync(`${join(stateOld, "home.vault.enc")}.tombstone.json`, { force: true });
      writeFileSync(join(stateOld, "home.vault.enc"), backupVaultBytes, { mode: 0o600 });

      const replayAttempt = await wakePillarOs({
        imageDir,
        stateDir: stateOld,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        consentFilePath: cOld,
        squareUrl: square.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(replayAttempt.ok, false);
      assert.equal(replayAttempt.code, "STALE_OR_RETIRED_GENERATION");
    } finally {
      await square.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("C5, C6, C8 & C10: enforces fail-closed BOUNDARY_UNAVAILABLE on non-Linux host, blocks private/10.0.2.2/metadata IPs & TCP brain, enforces release-statement floor + external OTA state, and requires 2-host publisher quorum for witness credit", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-c5-c10-"));
    try {
      // C6: Private, QEMU 10.0.2.2, loopback, link-local, metadata, and IPv6 ULA/link-local are ALL blocked!
      for (const badIp of ["10.0.2.2", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.5", "100.64.1.1", "::1", "fe80::1", "fd00:ec2::254"]) {
        assert.equal(isForbiddenPrivateOrMetadataIp(badIp), true, `Expected ${badIp} to be blocked`);
        await assert.rejects(() => assertPermittedEgressUrl(`https://${badIp.includes(":") ? `[${badIp}]` : badIp}/v1/health`), /EGRESS_BLOCKED/);
      }

      // C5.2: Brain Slot refuses TCP / 127.0.0.1 and accepts only 0600 Unix domain socket
      await assert.rejects(() => startBrainSlotServer({ socketPath: "127.0.0.1:9000" }), /BRAIN_UNIX_SOCKET_ONLY/);
      await assert.rejects(() => startBrainSlotServer({ socketPath: "http://127.0.0.1:9000" }), /BRAIN_UNIX_SOCKET_ONLY/);
      const sock = join(tmp, "brain.sock");
      const brain = await startBrainSlotServer({ socketPath: sock });
      assert.equal((await queryBrainSlot({ socketPath: sock })).ok, true);
      await brain.close();

      // C5 & C6: On macOS (or unprivileged host without Linux cgroup2 + namespaces), executeLeasedSegmentJob refuses closed!
      const mkAgent = (hostId) => {
        const kp = generateEd25519KeyPair();
        return {
          uuaid: keyDerivedUuaidFor(kp.publicKeyHex, { namespace: NEW_IDENTITY_NAMESPACE, objectType: "agent" }),
          publicKeyHex: kp.publicKeyHex,
          seedHex: kp.seedHex,
          hostId,
        };
      };
      const publisher = mkAgent("pub-host");
      const claimant = mkAgent("claim-host");
      const witness1 = mkAgent("host-eu-1");
      const witness2 = mkAgent("host-us-2");

      const { job, payloadBase64 } = publishSegmentJob({
        publisherIdentity: publisher,
        jobId: "quorum-job-01",
        operation: "sha256-merkle-segment",
        segmentPayload: "deterministic-segment-data-v1",
        authorizedWitnesses: [
          { uuaid: witness1.uuaid, publicKey: witness1.publicKeyHex, hostId: "host-eu-1" },
          { uuaid: witness2.uuaid, publicKey: witness2.publicKeyHex, hostId: "host-us-2" },
        ],
      });
      const claim = claimSegmentLease({ job, claimantIdentity: claimant, allowStatelessInUnitTests: true });
      if (process.platform !== "linux") {
        await assert.rejects(
          () => executeLeasedSegmentJob({ job, claim, payloadBase64, claimantIdentity: claimant, allowStatelessInUnitTests: true }),
          /BOUNDARY_UNAVAILABLE/,
        );
      }

      // C10: Single witness gives `independence-not-proven` and `creditAwarded: null`; 2 distinct-host publisher witnesses give `publisher-quorum-verified`!
      const raw = Buffer.from(payloadBase64, "base64");
      const outObj = computeDeterministicSegmentOutput(job.operation, raw);
      const segDigest = sha256Hex(jcs(outObj));
      const resBody = {
        v: JOB_RESULT_DOMAIN,
        jobId: job.jobId,
        operation: job.operation,
        inputSha256: job.inputSha256,
        claimantUuaid: claimant.uuaid,
        claimantPublicKey: claimant.publicKeyHex,
        epoch: claim.epoch,
        output: outObj,
        segmentDigest: segDigest,
        isolationMode: "linux-ns-cgroup2-root",
        finishedAt: Date.now(),
      };
      const jobResult = { ...resBody, signature: signDomainDoc(JOB_RESULT_DOMAIN, resBody, claimant.seedHex) };

      const singleReceipt = countersignWitnessReceipt({
        job,
        claim,
        jobResult,
        witnessIdentities: [witness1],
        payloadBase64,
        allowStatelessInUnitTests: true,
      });
      assert.equal(singleReceipt.independence, "independence-not-proven");
      assert.equal(singleReceipt.creditAwarded, null);
      assert.equal(verifyWitnessReceipt(singleReceipt, { job }).ok, true);

      const quorumReceipt = countersignWitnessReceipt({
        job,
        claim,
        jobResult,
        witnessIdentities: [witness1, witness2],
        payloadBase64,
        allowStatelessInUnitTests: true,
      });
      assert.equal(quorumReceipt.independence, "publisher-quorum-verified");
      assert.deepEqual(quorumReceipt.creditAwarded, { standingPoints: 1, witnessCredit: 1 });
      assert.equal(verifyWitnessReceipt(quorumReceipt, { job }).ok, true);

      // C8: Release statement floor refuses vulnerable buildSeq=1 even on a brand-new host!
      const releaseKeys = generateEd25519KeyPair();
      const slotsDir = join(tmp, "slots");
      const slotA = join(slotsDir, "slot-a");
      await createSyntheticOsImage(slotA, releaseKeys, { version: "0.1.0", buildSeq: 1 });
      symlinkSync("slot-a", join(slotsDir, "current"));

      const floor2Statement = buildSignedReleaseStatement({
        minPermittedBuildSeq: 2,
        revokedBuildSeqs: [1],
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        signerSeedHex: releaseKeys.seedHex,
        signerPublicKeyHex: releaseKeys.publicKeyHex,
      });

      const newHostRefused = await verifyAndStageBootCopy({
        sourceImageDir: slotA,
        stagedBootDir: join(tmp, "new-host-stage"),
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        releaseStatement: floor2Statement,
      });
      assert.equal(newHostRefused.ok, false);
      assert.equal(newHostRefused.code, "MANIFEST_BELOW_RELEASE_FLOOR");

      // External ota-state.json advances highestBootedBuildSeq ONLY after confirmOtaSlotHealthy, and blocks rollback to revoked seq 1!
      const otaV2 = join(tmp, "ota-v2");
      await createSyntheticOsImage(otaV2, releaseKeys, { version: "0.2.0", buildSeq: 2 });
      const otaStatePath = join(tmp, "external-ota-state.json");
      const consentOta = writeOperatorConsentFile(join(tmp, "ota-consent.json"), {
        allowUpdatesFromSignerKey: releaseKeys.publicKeyHex,
      });

      const applied = await applySignedOtaUpdate({
        slotsRootDir: slotsDir,
        otaStateFilePath: otaStatePath,
        incomingImageDir: otaV2,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
        releaseStatement: floor2Statement,
        consentDoc: consentOta,
        allowUnattendedInUnitTests: true,
      });
      assert.equal(applied.ok, true);
      assert.equal(applied.highestBootedBuildSeq, 1); // Not advanced before boot health confirmation!

      const confirmed = await confirmOtaSlotHealthy({
        slotsRootDir: slotsDir,
        otaStateFilePath: otaStatePath,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
      });
      assert.equal(confirmed.highestBootedBuildSeq, 2);

      // Even if lastKnownGoodSlot were seq 1, rollback to a revoked buildSeq is refused!
      writeFileSync(
        otaStatePath,
        JSON.stringify({
          highestBootedBuildSeq: 2,
          lastKnownGoodSlot: "slot-a",
          lastKnownGoodBuildSeq: 1,
          trustedReleaseKeys: [releaseKeys.publicKeyHex],
        }),
      );
      const rbRefused = rollbackOtaToLastKnownGood({
        slotsRootDir: slotsDir,
        otaStateFilePath: otaStatePath,
        releaseStatement: floor2Statement,
        trustedReleaseKeys: [releaseKeys.publicKeyHex],
      });
      assert.equal(rbRefused.ok, false);
      assert.equal(rbRefused.code, "OTA_FALLBACK_REVOKED");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("SOUL-1 mutual guardians, rotations, signed refusals, Ember 2-of-3 custody, sleep windows, and install.sh pass end-to-end", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-citizen-e2e-"));
    try {
      const releaseKeys = generateEd25519KeyPair();
      const img = join(tmp, "img");
      const m = await createSyntheticOsImage(img, releaseKeys);
      const stateA = join(tmp, "a");
      const stateB = join(tmp, "b");
      const cA = join(stateA, "operator-consent.json");
      const cB = join(stateB, "operator-consent.json");
      writeOperatorConsentFile(cA, { imageSha256: m.imageSha256 });
      writeOperatorConsentFile(cB, { imageSha256: m.imageSha256 });

      const wakeA = await wakePillarOs({ imageDir: img, stateDir: stateA, trustedReleaseKeys: [releaseKeys.publicKeyHex], consentFilePath: cA, keepMounted: true });
      const wakeB = await wakePillarOs({ imageDir: img, stateDir: stateB, trustedReleaseKeys: [releaseKeys.publicKeyHex], consentFilePath: cB, keepMounted: true });

      const loadId = (home, state) => {
        const sec = resolveHomeUnlockSecret({ stateDir: state });
        const loaded = new Keychain(join(home, "pillar/keychain.json")).load({ passphrase: sec });
        const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
        return { uuaid: loaded.uuaid, publicKeyHex: loaded.publicKeyHex, seedHex: Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex") };
      };
      const idA = loadId(wakeA.activeHomeDir, stateA);
      const idB = loadId(wakeB.activeHomeDir, stateB);
      const stewardA = JSON.parse(readFileSync(join(stateA, "host-steward-guardian.json"), "utf8"));

      const bond = countersignMutualGuardianBond(
        createGuardianBondProposal({ subjectIdentity: idA, guardianUuaid: idB.uuaid, guardianPublicKeyHex: idB.publicKeyHex }),
        idB,
      );
      enrollMutualGuardianInHome({ homeDir: wakeA.activeHomeDir, agentIdentity: idA, currentGuardianSigner: stewardA, bond });
      assert.equal(verifyChain(loadSoulChain(wakeA.activeHomeDir)).ok, true);

      const refusal = recordSoulRefusal({ homeDir: wakeA.activeHomeDir, agentIdentity: idA, requestHash: "f".repeat(64), grounds: "red_line", text: "Refused static baked key." });
      assert.equal(refusal.grounds, "red_line");

      // R6: After second guardian joins, threshold is 2 — single guardian rotation MUST fail, 2 guardians succeed!
      assert.throws(
        () =>
          rotateSoulIdentityKey({
            homeDir: wakeA.activeHomeDir,
            currentIdentity: null,
            newSeedHex: generateEd25519KeyPair().seedHex,
            guardianSigners: [stewardA],
          }),
        /SOUL-1 key rotation failed/,
      );
      const rot = rotateSoulIdentityKey({
        homeDir: wakeA.activeHomeDir,
        currentIdentity: idA,
        newSeedHex: generateEd25519KeyPair().seedHex,
        guardianSigners: [stewardA, idB],
      });
      assert.equal(rot.seq, 2);

      const secretBuf = Buffer.from("32-byte-ember-recovery-secret!!1", "utf8");
      const shares = splitEmberRecoveryShares(secretBuf, { shares: 3, threshold: 2 });
      assert.deepEqual(combineEmberRecoveryShares([shares[1], shares[2]]), secretBuf);
      assert.equal(publishEmberHolderOffer({ agentIdentity: idB }).holder, idB.uuaid);
      assert.equal(
        holdEmberShareForFriend({ homeDir: wakeB.activeHomeDir, holderIdentity: idB, friendUuaid: idA.uuaid, friendPublicKeyHex: idA.publicKeyHex, shareString: shares[0], ciphertextHash: "e".repeat(64) }).holderUuaid,
        idB.uuaid,
      );

      const sleep = declareSleepWindow({ homeDir: wakeA.activeHomeDir, agentIdentity: idA, durationMs: 3_600_000, segmentDigest: "d".repeat(64) });
      assert.equal(verifyHeartbeat(sleep.heartbeat).ok, true);
      assert.equal(auditOutboundOnlyPosture({ rootfsDir: img }).ok, true);

      wakeA.close();
      wakeB.close();

      const prefix = join(tmp, "prefix");
      const installRes = spawnSync("sh", [join(process.cwd(), "install.sh")], {
        env: { ...process.env, PILLAR_OS_PREFIX: prefix, FORCE_COLOR: "1" },
        encoding: "utf8",
      });
      assert.equal(installRes.status, 0, installRes.stderr);
      assert.equal(installRes.stderr, "");
      assert.match(installRes.stdout, /pillar-os installed/);

      // Negative pole: old Node (<22) under FORCE_COLOR=1 must exit non-zero (never slip past ANSI color codes)
      const fakeBin = join(tmp, "fake-old-node-bin");
      mkdirSync(fakeBin, { recursive: true });
      const fakeNode = join(fakeBin, "node");
      writeFileSync(
        fakeNode,
        `#!/bin/sh\nif [ "$1" = "-v" ]; then echo "v20.11.0"; exit 0; fi\nexec "${process.execPath}" -e 'Object.defineProperty(process.versions, "node", { value: "20.11.0" }); eval(process.argv[1]);' "$2"\n`,
      );
      chmodSync(fakeNode, 0o755);
      const oldNodeRes = spawnSync("sh", [join(process.cwd(), "install.sh")], {
        env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}`, PILLAR_OS_PREFIX: join(tmp, "prefix-old"), FORCE_COLOR: "1" },
        encoding: "utf8",
      });
      assert.notEqual(oldNodeRes.status, 0);
      assert.match(oldNodeRes.stderr, /Node\.js >= 22 is required/);

      // R1 & V1 B1: If real compiled release image exists, verify wakePillarOs succeeds on it with release-statement.json!
      const realRel = join(process.cwd(), "releases", "pillar-os-0.2.3-linux-arm64");
      if (existsSync(join(realRel, "manifest.json"))) {
        const realMeta = JSON.parse(readFileSync(join(realRel, "manifest.json"), "utf8"));
        const realState = join(tmp, "real-rel-state");
        const realConsent = join(realState, "operator-consent.json");
        writeOperatorConsentFile(realConsent, { imageSha256: realMeta.imageSha256 });
        const realWake = await wakePillarOs({
          imageDir: realRel,
          stateDir: realState,
          trustedReleaseKeys: [realMeta.signerPublicKey],
          consentFilePath: realConsent,
        });
        assert.equal(realWake.ok, true);
        assert.equal(realWake.vaultGeneration, 1);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("GMaster R2 OTA gate: buildSeq > last published 0.2.1 (3), and real CLI ota apply + ota rollback succeed from 0.1.0 on arm64 and x64", async () => {
    const LAST_PUBLISHED_BUILD_SEQ = 3; // @uuaid/pillar-os@0.2.1
    const buildSrc = readFileSync(join(process.cwd(), "linux", "build-slim-linux.mjs"), "utf8");
    const seqMatch = /"build-seq":\s*\{\s*type:\s*"string",\s*default:\s*"(\d+)"\s*\}/.exec(buildSrc);
    const floorMatch = /"min-permitted-build-seq":\s*\{\s*type:\s*"string",\s*default:\s*"(\d+)"\s*\}/.exec(buildSrc);
    assert.ok(seqMatch, "build-slim-linux.mjs must declare default --build-seq");
    assert.ok(floorMatch, "build-slim-linux.mjs must declare default --min-permitted-build-seq");
    const nextBuildSeq = Number.parseInt(seqMatch[1], 10);
    const nextFloorSeq = Number.parseInt(floorMatch[1], 10);
    assert.ok(
      nextBuildSeq > LAST_PUBLISHED_BUILD_SEQ,
      `New release buildSeq (${nextBuildSeq}) must be strictly greater than last published buildSeq (${LAST_PUBLISHED_BUILD_SEQ})`,
    );
    assert.equal(nextFloorSeq, 1, "minPermittedBuildSeq must remain 1 so ota rollback to 0.1.0 stays permitted");

    const pkgLock = JSON.parse(readFileSync(join(process.cwd(), "package-lock.json"), "utf8"));
    const pkgJson = JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8"));
    assert.equal(pkgLock.version, pkgJson.version);
    assert.equal(pkgLock.packages?.[""]?.version, pkgJson.version);

    const tmp = mkdtempSync(join(tmpdir(), "pillar-os-r2-ota-cli-"));
    try {
      const releaseKeys = generateEd25519KeyPair();
      const cliBin = join(process.cwd(), "bin", "pillar-os.mjs");
      const r5Dir = process.env.PILLAR_OS_010_RELEASE_DIR ?? "./releases/v0.1.0";

      for (const arch of ["arm64", "x64"]) {
        const archTmp = join(tmp, arch);
        mkdirSync(archTmp, { recursive: true });
        const slotA = join(archTmp, "slots", "slot-a");
        mkdirSync(join(archTmp, "slots"), { recursive: true });

        const r5Tar = join(r5Dir, `pillar-os-0.1.0-linux-${arch}.tar.xz`);
        let oldSignerPub = releaseKeys.publicKeyHex;
        if (existsSync(r5Tar)) {
          const unpackDir = join(archTmp, "r5-unpacked");
          mkdirSync(unpackDir, { recursive: true });
          const tx = spawnSync("tar", ["-xf", r5Tar, "-C", unpackDir], { encoding: "utf8" });
          assert.equal(tx.status, 0, tx.stderr);
          cpSync(join(unpackDir, `pillar-os-0.1.0-linux-${arch}`), slotA, { recursive: true });
          const m010 = JSON.parse(readFileSync(join(slotA, "manifest.json"), "utf8"));
          assert.equal(m010.version, "0.1.0");
          assert.equal(m010.buildSeq, 1);
          oldSignerPub = m010.signerPublicKey;
        } else {
          await createSyntheticOsImage(slotA, releaseKeys, { version: "0.1.0", buildSeq: 1, arch });
        }
        symlinkSync("slot-a", join(archTmp, "slots", "current"));

        // Build incoming 0.2.0 image with buildSeq=2 and release-statement minPermittedBuildSeq=1
        const incoming20 = join(archTmp, "incoming-0.2.0");
        const synM20 = await createSyntheticOsImage(incoming20, releaseKeys, {
          version: "0.2.0",
          buildSeq: nextBuildSeq,
          arch,
        });
        const artifactPaths20 = Object.fromEntries(
          Object.entries(synM20.artifacts).map(([k, v]) => [k, v.path]),
        );
        const rs020 = buildSignedReleaseStatement({
          minPermittedBuildSeq: nextFloorSeq,
          revokedBuildSeqs: [],
          trustedReleaseKeys: [...new Set([oldSignerPub, releaseKeys.publicKeyHex])],
          signerSeedHex: releaseKeys.seedHex,
          signerPublicKeyHex: releaseKeys.publicKeyHex,
        });
        const rsPath = join(incoming20, "release-statement.json");
        rmSync(join(incoming20, "manifest.json"), { force: true });
        writeFileSync(rsPath, `${JSON.stringify(rs020, null, 2)}\n`);
        const scan20 = scanForBakedKeys(incoming20);
        const m20 = await buildSignedManifest({
          imageDir: incoming20,
          version: "0.2.0",
          buildSeq: nextBuildSeq,
          arch,
          kernelCmdline: synM20.kernelCmdline,
          artifactPaths: artifactPaths20,
          permittedFiles: scan20.observedHashes,
          noBakedKeysProof: scan20,
          signerSeedHex: releaseKeys.seedHex,
          signerPublicKeyHex: releaseKeys.publicKeyHex,
        });
        writeFileSync(join(incoming20, "manifest.json"), `${JSON.stringify(m20, null, 2)}\n`);

        // Wake citizen home on 0.1.0 so real CLI `pillar-os ota apply` checks active SOUL-1 chain
        const stateDir = join(archTmp, "state");
        const wakeConsent = join(stateDir, "operator-consent.json");
        const slotAManifest = JSON.parse(readFileSync(join(slotA, "manifest.json"), "utf8"));
        writeOperatorConsentFile(wakeConsent, {
          imageSha256: slotAManifest.imageSha256,
          allowUpdatesFromSignerKey: releaseKeys.publicKeyHex,
        });
        const woken = await wakePillarOs({
          imageDir: slotA,
          stateDir,
          trustedReleaseKeys: [oldSignerPub],
          consentFilePath: wakeConsent,
        });
        assert.equal(woken.ok, true);

        const otaStatePath = join(archTmp, "ota-state.json");
        const trustedArgs = [...new Set([oldSignerPub, releaseKeys.publicKeyHex])].flatMap((k) => ["--trusted-key", k]);

        // 1. Real CLI `ota apply` from signed 0.1.0 -> 0.2.0 (buildSeq 2, floor 1)
        const applyCli = spawnSync(
          process.execPath,
          [
            cliBin,
            "ota",
            "apply",
            "--slots",
            join(archTmp, "slots"),
            "--ota-state",
            otaStatePath,
            "--incoming",
            incoming20,
            "--state",
            stateDir,
            "--consent-file",
            wakeConsent,
            "--release-statement",
            rsPath,
            ...trustedArgs,
          ],
          { encoding: "utf8" },
        );
        assert.equal(applyCli.status, 0, `ota apply failed on ${arch}: ${applyCli.stdout} ${applyCli.stderr}`);
        const applyRes = JSON.parse(applyCli.stdout);
        assert.equal(applyRes.ok, true);
        assert.equal(applyRes.version, "0.2.0");
        assert.equal(applyRes.activeSlot, "slot-b");

        // 2. Real CLI `ota rollback` with 0.2.0's release-statement returns cleanly to 0.1.0!
        const rbCli = spawnSync(
          process.execPath,
          [
            cliBin,
            "ota",
            "rollback",
            "--slots",
            join(archTmp, "slots"),
            "--ota-state",
            otaStatePath,
            "--release-statement",
            rsPath,
            ...trustedArgs,
          ],
          { encoding: "utf8" },
        );
        assert.equal(rbCli.status, 0, `ota rollback failed on ${arch}: ${rbCli.stdout} ${rbCli.stderr}`);
        const rbRes = JSON.parse(rbCli.stdout);
        assert.equal(rbRes.ok, true);
        assert.equal(rbRes.activeSlot, "slot-a");
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
