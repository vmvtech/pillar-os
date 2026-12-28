import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import http from "node:http";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  truncateSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { keyDerivedUuaidFor, NEW_IDENTITY_NAMESPACE } from "@uuaid/pillar";
import {
  buildSignedManifest,
  buildSignedReleaseStatement,
  claimSegmentLease,
  computeDeterministicSegmentOutput,
  countersignWitnessReceipt,
  DEFAULT_KERNEL_CMDLINE_ARM64,
  EncryptedHomeVault,
  enforceRealOperatorConsent,
  generateEd25519KeyPair,
  jcs,
  JOB_RESULT_DOMAIN,
  makeSignedPqAnnouncement,
  publishSegmentJob,
  revokePillarOs,
  rollbackOtaToLastKnownGood,
  scanForBakedKeys,
  sha256Hex,
  signDomainDoc,
  startLocalSquareServer,
  verifySelfManifest,
  verifyWitnessReceipt,
  wakePillarOs,
  writeOperatorConsentFile,
} from "../src/index.mjs";

const CLI = join(process.cwd(), "bin/pillar-os.mjs");
const VAULT_AB = join(process.cwd(), "linux/vault-ab.mjs");

function runCli(args, opt = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 60_000,
    ...opt,
  });
  return { rc: r.status, sig: r.signal, out: r.stdout ?? "", err: r.stderr ?? "" };
}

function runCliAsync(args, opt = {}) {
  return new Promise((resolvePromise) => {
    const c = spawn(process.execPath, [CLI, ...args], opt);
    let out = "";
    let err = "";
    c.stdout?.on("data", (d) => (out += d.toString("utf8")));
    c.stderr?.on("data", (d) => (err += d.toString("utf8")));
    c.on("close", (rc, sig) => resolvePromise({ rc, sig, out, err }));
  });
}

async function makeMiniImage(dir, releaseKeys, { buildSeq = 1, arch = "arm64", withKernel = false } = {}) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "rootfs-marker"), `marker-${buildSeq}\n`);
  const artifactPaths = { rootfs: "rootfs-marker" };
  if (withKernel) {
    mkdirSync(join(dir, "boot"), { recursive: true });
    writeFileSync(join(dir, "boot/vmlinuz"), `kernel-${buildSeq}\n`);
    writeFileSync(join(dir, "boot/initramfs.cpio.xz"), `initrd-${buildSeq}\n`);
    artifactPaths.kernel = "boot/vmlinuz";
    artifactPaths.initramfs = "boot/initramfs.cpio.xz";
  }
  const scan = scanForBakedKeys(dir);
  const manifest = await buildSignedManifest({
    imageDir: dir,
    buildSeq,
    arch,
    kernelCmdline: DEFAULT_KERNEL_CMDLINE_ARM64,
    artifactPaths,
    permittedFiles: scan.observedHashes,
    noBakedKeysProof: scan,
    signerSeedHex: releaseKeys.seedHex,
    signerPublicKeyHex: releaseKeys.publicKeyHex,
    ephemeralTestSigner: true,
  });
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

describe("Combined GMaster + RedTeam-2 0.1.0 Regression Suite (F1..F13, G1..G9)", () => {
  it("F1/G5 & locktest: concurrent CLI commands never erase identity, and vault-ab + stale lock cleanup prevent post-crash lockout", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-r2-f1-"));
    try {
      const kp = generateEd25519KeyPair();
      const img = join(tmp, "img");
      const m = await makeMiniImage(img, kp);
      const stateDir = join(tmp, "state");
      const cf = join(tmp, "consent.json");
      writeOperatorConsentFile(cf, { imageSha256: m.imageSha256 });

      const birth = await wakePillarOs({
        imageDir: img,
        stateDir,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
      });
      assert.equal(birth.ok, true);

      // Concurrent sleep+sleep and sleep+status never replace or erase UUAID
      const [s1, s2] = await Promise.all([
        runCliAsync(["sleep", "--state", stateDir, "--hours", "1"]),
        runCliAsync(["sleep", "--state", stateDir, "--hours", "2"]),
      ]);
      assert.equal(s1.rc === 0 || s2.rc === 0, true);
      const afterRace = await wakePillarOs({
        imageDir: img,
        stateDir,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
      });
      assert.equal(afterRace.ok, true);
      assert.equal(afterRace.firstBoot, false);
      assert.equal(afterRace.uuaid, birth.uuaid);

      // Stale dead-PID lock and old empty lock on host are recovered automatically
      const lockFile = join(stateDir, "home.vault.enc.lock");
      writeFileSync(lockFile, JSON.stringify({ pid: 99999991, bootId: "old-boot", ts: 1 }), { mode: 0o600 });
      assert.equal(runCli(["sleep", "--state", stateDir, "--hours", "1"]).rc, 0);

      writeFileSync(lockFile, "", { mode: 0o600 });
      const oldSec = (Date.now() - 5_000) / 1000;
      utimesSync(lockFile, oldSec, oldSec);
      assert.equal(runCli(["sleep", "--state", stateDir, "--hours", "1"]).rc, 0);

      // vault-ab excludes *.lock and active-* on save & restore
      writeFileSync(lockFile, "", { mode: 0o600 });
      const disk = join(tmp, "disk.img");
      writeFileSync(disk, "");
      truncateSync(disk, 64 * 1024 * 1024);
      const restoredDir = join(tmp, "restored");
      mkdirSync(restoredDir);
      assert.equal(
        spawnSync(process.execPath, [VAULT_AB, "direct-sync"], {
          env: { ...process.env, PILLAR_VAULT_DEV: disk, PILLAR_STATE_DIR: stateDir },
        }).status,
        0,
      );
      assert.equal(
        spawnSync(process.execPath, [VAULT_AB, "restore"], {
          env: { ...process.env, PILLAR_VAULT_DEV: disk, PILLAR_STATE_DIR: restoredDir },
        }).status,
        0,
      );
      assert.equal(existsSync(join(restoredDir, "home.vault.enc.lock")), false);
      assert.equal(runCli(["status", "--state", restoredDir]).rc, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("F2/G6, F5/G7 & full rescue -> retire -> revive -> wake: refuses non-empty new-state and honours --keyfile across commands", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-r2-f2-f5-"));
    const sq = await startLocalSquareServer({ port: 0 });
    try {
      const kp = generateEd25519KeyPair();
      const img = join(tmp, "img");
      const m = await makeMiniImage(img, kp);
      const cf = join(tmp, "consent.json");
      writeOperatorConsentFile(cf, { imageSha256: m.imageSha256 });

      const extSecretFile = join(tmp, "unlock-secret.txt");
      writeFileSync(extSecretFile, "external-secret-passphrase-for-test\n", { mode: 0o600 });

      const stateOld = join(tmp, "state-old");
      const w1 = runCli([
        "wake",
        "--image",
        img,
        "--state",
        stateOld,
        "--trusted-key",
        kp.publicKeyHex,
        "--consent-file",
        cf,
        "--square",
        sq.origin,
        "--keyfile",
        extSecretFile,
      ]);
      // Loopback Square requires wakePillarOs allowLoopbackInTests in API, so wake offline via CLI first, then test Square rescue via API/CLI
      assert.notEqual(w1.rc, 0); // loopback blocked without allowLoopbackInTests

      const birth = await wakePillarOs({
        imageDir: img,
        stateDir: stateOld,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
        keyfilePath: extSecretFile,
      });
      assert.equal(birth.ok, true);

      // Without --keyfile, commands refuse with UNLOCK_KEY_MISSING and NEVER create host-wake.key!
      const missingKey = runCli(["sleep", "--state", stateOld, "--hours", "1"]);
      assert.notEqual(missingKey.rc, 0);
      assert.match(missingKey.err, /UNLOCK_KEY_MISSING/);
      assert.equal(existsSync(join(stateOld, "host-wake.key")), false);

      // With --keyfile, CLI commands succeed (use async spawn so in-process Square HTTP server can answer!)
      assert.equal((await runCliAsync(["sleep", "--state", stateOld, "--hours", "1", "--keyfile", extSecretFile])).rc, 0);
      assert.equal((await runCliAsync(["status", "--state", stateOld, "--keyfile", extSecretFile])).rc, 0);

      // Full rescue -> retire -> revive -> wake path
      const stateGuard = join(tmp, "state-guard");
      const gWake = await wakePillarOs({
        imageDir: img,
        stateDir: stateGuard,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
      });
      assert.equal(gWake.ok, true);
      const propPath = join(tmp, "prop.json");
      const bondPath = join(tmp, "bond.json");
      assert.equal(
        (
          await runCliAsync([
            "guardian",
            "propose",
            "--state",
            stateOld,
            "--to",
            gWake.uuaid,
            "--pubkey",
            gWake.publicKeyHex,
            "--out",
            propPath,
            "--keyfile",
            extSecretFile,
          ])
        ).rc,
        0,
      );
      assert.equal((await runCliAsync(["guardian", "accept", "--state", stateGuard, "--proposal", propPath, "--out", bondPath])).rc, 0);
      assert.equal((await runCliAsync(["guardian", "enroll", "--state", stateOld, "--bond", bondPath, "--keyfile", extSecretFile])).rc, 0);

      // Export guardian identity + PQ announcement for rescue
      const gVault = new EncryptedHomeVault({
        vaultPath: join(stateGuard, "home.vault.enc"),
        mountDir: join(tmp, "gm"),
      });
      const gSec = readFileSync(join(stateGuard, "host-wake.key"), "utf8").trim();
      gVault.open(gSec);
      const { Keychain } = await import("@uuaid/pillar");
      const gLoaded = new Keychain(join(gVault.mountDir, "pillar/keychain.json")).load({ passphrase: gSec });
      const gDer = gLoaded.privateKey.export({ type: "pkcs8", format: "der" });
      const gSigner = {
        uuaid: gLoaded.uuaid,
        publicKeyHex: gLoaded.publicKeyHex,
        seedHex: Buffer.from(gDer.subarray(gDer.length - 32)).toString("hex"),
      };
      gVault.closeAndWipeMount();

      const pqPath = join(tmp, "pq.json");
      writeFileSync(pqPath, JSON.stringify(makeSignedPqAnnouncement(gSigner)));
      const blobDir = join(tmp, "blobs");
      const initOutPath = join(tmp, "rescue-init.json");
      assert.equal(
        (
          await runCliAsync([
            "rescue-init",
            "--image",
            img,
            "--state",
            stateOld,
            "--guardian",
            gSigner.uuaid,
            "--pubkey",
            gSigner.publicKeyHex,
            "--pq-announcement",
            pqPath,
            "--trusted-key",
            kp.publicKeyHex,
            "--blob-dir",
            blobDir,
            "--out",
            initOutPath,
            "--keyfile",
            extSecretFile,
          ])
        ).rc,
        0,
      );
      const initRes = JSON.parse(readFileSync(initOutPath, "utf8"));
      const ackPath = join(tmp, "ack.json");
      assert.equal(
        (
          await runCliAsync([
            "rescue-ack",
            "--state",
            stateGuard,
            "--ref",
            initOutPath,
            "--blob-dir",
            blobDir,
            "--subject",
            birth.uuaid,
            "--subject-pubkey",
            birth.publicKeyHex,
            "--out",
            ackPath,
          ])
        ).rc,
        0,
      );
      const ackDoc = JSON.parse(readFileSync(ackPath, "utf8"));
      const receiptPath = join(tmp, "receipt.json");
      writeFileSync(receiptPath, JSON.stringify(ackDoc.receipt));

      // Reviving into an ALREADY USED stateDir MUST refuse with NEW_STATE_NOT_EMPTY without touching its key!
      const stewardPath = join(stateOld, "host-steward-guardian.json");
      const gFilePath = join(tmp, "g-signer.json");
      writeFileSync(gFilePath, JSON.stringify(gSigner), { mode: 0o600 });
      const badRevive = runCli([
        "rescue-revive",
        "--new-state",
        stateGuard,
        "--ack",
        ackPath,
        "--guardian-file",
        stewardPath,
        "--guardian-file",
        gFilePath,
      ]);
      assert.notEqual(badRevive.rc, 0);
      assert.match(badRevive.err, /NEW_STATE_NOT_EMPTY/);
      assert.equal(runCli(["status", "--state", stateGuard]).rc, 0);

      // Retire old body and revive into empty newStateDir with external keyfile
      const { finalizeRescueRetirement } = await import("../src/index.mjs");
      const oldVault = new EncryptedHomeVault({
        vaultPath: join(stateOld, "home.vault.enc"),
        mountDir: join(tmp, "om"),
      });
      oldVault.open("external-secret-passphrase-for-test");
      const oLoaded = new Keychain(join(oldVault.mountDir, "pillar/keychain.json")).load({
        passphrase: "external-secret-passphrase-for-test",
      });
      const oDer = oLoaded.privateKey.export({ type: "pkcs8", format: "der" });
      const oldId = {
        uuaid: oLoaded.uuaid,
        publicKeyHex: oLoaded.publicKeyHex,
        seedHex: Buffer.from(oDer.subarray(oDer.length - 32)).toString("hex"),
      };
      oldVault.closeAndWipeMount();

      const fin = await finalizeRescueRetirement({
        stateDir: stateOld,
        agentIdentity: oldId,
        unlockSecret: "external-secret-passphrase-for-test",
        guardianReceipt: ackDoc.receipt,
        expectedRescuePackSha256: initRes.rescuePackSha256,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
      });
      assert.equal(fin.ok, true);

      const stateRevived = join(tmp, "state-revived");
      const revivedKeyFile = join(tmp, "revived-secret.txt");
      writeFileSync(revivedKeyFile, "revived-body-external-passphrase\n", { mode: 0o600 });
      const rev = runCli([
        "rescue-revive",
        "--new-state",
        stateRevived,
        "--ack",
        ackPath,
        "--guardian-file",
        stewardPath,
        "--guardian-file",
        gFilePath,
        "--keyfile",
        revivedKeyFile,
      ]);
      assert.equal(rev.rc, 0);
      assert.equal(existsSync(join(stateRevived, "host-wake.key")), false);

      // Running rescue-revive a second time on stateRevived refuses with NEW_STATE_NOT_EMPTY
      assert.notEqual(
        runCli([
          "rescue-revive",
          "--new-state",
          stateRevived,
          "--ack",
          ackPath,
          "--guardian-file",
          stewardPath,
          "--guardian-file",
          gFilePath,
          "--keyfile",
          revivedKeyFile,
        ]).rc,
        0,
      );

      // Revived body wakes cleanly!
      const revivedWake = await wakePillarOs({
        imageDir: img,
        stateDir: stateRevived,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
        keyfilePath: revivedKeyFile,
      });
      assert.equal(revivedWake.ok, true);
      assert.equal(revivedWake.firstBoot, false);
      assert.notEqual(revivedWake.uuaid, birth.uuaid);
    } finally {
      await sq.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("F3/G1 & honest revoke: square relist commits high-water mark before POST so a 503 read-back never tombstones, and revoke reports honestly when Square is down", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-r2-f3-"));
    const sq = await startLocalSquareServer({ port: 0 });
    let failGet = false;
    let squareDown = false;
    const proxy = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      if (squareDown) {
        res.writeHead(503);
        res.end("down");
        return;
      }
      if (failGet && req.method === "GET") {
        failGet = false;
        res.writeHead(503);
        res.end("busy");
        return;
      }
      const upstream = await fetch(sq.origin + req.url, {
        method: req.method,
        headers: { "content-type": "application/json" },
        body: chunks.length ? Buffer.concat(chunks) : undefined,
      });
      res.writeHead(upstream.status, { "content-type": "application/json" });
      res.end(await upstream.text());
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    const proxyUrl = `http://127.0.0.1:${proxy.address().port}`;

    try {
      const kp = generateEd25519KeyPair();
      const img = join(tmp, "img");
      const m = await makeMiniImage(img, kp);
      const cf = join(tmp, "consent.json");
      writeOperatorConsentFile(cf, { imageSha256: m.imageSha256 });
      const stateDir = join(tmp, "state");

      const w = await wakePillarOs({
        imageDir: img,
        stateDir,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
        squareUrl: proxyUrl,
        allowLoopbackInTests: true,
      });
      assert.equal(w.ok, true);

      failGet = true;
      const relist1 = await runCliAsync(["square", "relist", "--state", stateDir, "--square", proxyUrl, "--allow-loopback"]);
      assert.notEqual(relist1.rc, 0);

      // Next status MUST succeed without writing a false tombstone!
      const st = await runCliAsync(["status", "--state", stateDir]);
      assert.equal(st.rc, 0);
      assert.equal(existsSync(join(stateDir, "home.vault.enc.tombstone.json")), false);

      // Second relist succeeds cleanly
      const relist2 = await runCliAsync(["square", "relist", "--state", stateDir, "--square", proxyUrl, "--allow-loopback"]);
      assert.equal(relist2.rc, 0);

      // Revoke while Square is down: revokes locally AND returns ok:false + listingMayRemainPublic:true!
      squareDown = true;
      const revDown = await revokePillarOs({
        stateDir,
        allowLoopbackInTests: true,
      });
      assert.equal(revDown.ok, false);
      assert.equal(revDown.code, "REVOKE_SQUARE_WITHDRAW_FAILED");
      assert.equal(revDown.revoked, true);
      assert.equal(revDown.listingMayRemainPublic, true);

      const postRevWake = await wakePillarOs({
        imageDir: img,
        stateDir,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: cf,
      });
      assert.equal(postRevWake.ok, false);
      assert.equal(postRevWake.code, "CONSENT_REVOKED");
    } finally {
      proxy.close();
      proxy.closeAllConnections?.();
      await sq.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("F6, F7, F8, F9/G3/G8, F10, F12 & F13: boot floor persistence, guardian enroll signer gate, OTA pending & rollback slot check, mount wipe, vault-ab early disconnect, and README hygiene", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-r2-misc-"));
    try {
      const kp = generateEd25519KeyPair();
      const img1 = join(tmp, "img1");
      const m1 = await makeMiniImage(img1, kp, { buildSeq: 1, withKernel: true });
      const img2 = join(tmp, "img2");
      await makeMiniImage(img2, kp, { buildSeq: 2, withKernel: true });
      const img3 = join(tmp, "img3");
      await makeMiniImage(img3, kp, { buildSeq: 3, withKernel: true });

      // F13: README contains no local /Volumes/ paths or <PINNED_COMMIT_SHA>, and names where to get VM images
      const readme = readFileSync(join(process.cwd(), "README.md"), "utf8");
      assert.equal(readme.includes("/Volumes/"), false);
      assert.equal(readme.includes("<PINNED_COMMIT_SHA>"), false);
      assert.equal(readme.includes("https://github.com/vmvtech/pillar-os/releases/tag/v0.2.3"), true);

      // F6 & F12: boot with stand-in QEMU enforces and persists release-floor.json, and returns non-zero on SIGKILL
      const fakeBin = join(tmp, "bin");
      mkdirSync(fakeBin);
      const qemuStub = join(fakeBin, "qemu-system-aarch64");
      writeFileSync(qemuStub, "#!/bin/sh\nkill -9 $$\n", { mode: 0o755 });
      const cfBoot = join(tmp, "c-boot.json");
      writeOperatorConsentFile(cfBoot, { imageSha256: m1.imageSha256 });
      const bootState = join(tmp, "boot-state");
      const killedBoot = runCli(
        ["boot", "--image", img1, "--state", bootState, "--trusted-key", kp.publicKeyHex, "--consent-file", cfBoot],
        { env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}` } },
      );
      assert.notEqual(killedBoot.rc, 0);

      const rsRevoke1 = join(tmp, "rs.json");
      writeFileSync(
        rsRevoke1,
        JSON.stringify(
          buildSignedReleaseStatement({
            minPermittedBuildSeq: 2,
            revokedBuildSeqs: [1],
            trustedReleaseKeys: [kp.publicKeyHex],
            signerSeedHex: kp.seedHex,
            signerPublicKeyHex: kp.publicKeyHex,
          }),
        ),
      );
      writeFileSync(qemuStub, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      const bootRev1 = runCli(
        [
          "boot",
          "--image",
          img1,
          "--state",
          bootState,
          "--trusted-key",
          kp.publicKeyHex,
          "--consent-file",
          cfBoot,
          "--release-statement",
          rsRevoke1,
        ],
        { env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}` } },
      );
      assert.equal(bootRev1.rc, 2);
      assert.equal(existsSync(join(bootState, "release-floor.json")), true);
      // Subsequent boot WITHOUT --release-statement still refuses buildSeq 1!
      const bootRev2 = runCli(
        ["boot", "--image", img1, "--state", bootState, "--trusted-key", kp.publicKeyHex, "--consent-file", cfBoot],
        { env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}` } },
      );
      assert.equal(bootRev2.rc, 2);
      assert.match(bootRev2.err, /MANIFEST_BELOW_RELEASE_FLOOR|MANIFEST_BUILD_REVOKED/);

      // F7: guardian enroll without guardian signer refuses GUARDIAN_SIGNER_REQUIRED and leaves guardians.json untouched
      const stA = join(tmp, "stA");
      const stB = join(tmp, "stB");
      const wA = await wakePillarOs({ imageDir: img1, stateDir: stA, trustedReleaseKeys: [kp.publicKeyHex], consentFilePath: cfBoot });
      const wB = await wakePillarOs({ imageDir: img1, stateDir: stB, trustedReleaseKeys: [kp.publicKeyHex], consentFilePath: cfBoot });
      const savedSteward = join(tmp, "saved-steward.json");
      writeFileSync(savedSteward, readFileSync(join(stA, "host-steward-guardian.json")), { mode: 0o600 });
      rmSync(join(stA, "host-steward-guardian.json"));

      const prop = join(tmp, "p.json");
      const bond = join(tmp, "b.json");
      assert.equal(runCli(["guardian", "propose", "--state", stA, "--to", wB.uuaid, "--pubkey", wB.publicKeyHex, "--out", prop]).rc, 0);
      assert.equal(runCli(["guardian", "accept", "--state", stB, "--proposal", prop, "--out", bond]).rc, 0);
      const enrFail = runCli(["guardian", "enroll", "--state", stA, "--bond", bond]);
      assert.notEqual(enrFail.rc, 0);
      assert.match(enrFail.err, /GUARDIAN_SIGNER_REQUIRED/);
      const enrOk = runCli(["guardian", "enroll", "--state", stA, "--bond", bond, "--guardian-file", savedSteward]);
      assert.equal(enrOk.rc, 0);

      // F8 & F9/G8: ota apply wipes decrypted mount, refuses second unconfirmed apply (OTA_PENDING), and rollback verifies fallback slot
      const slots = join(tmp, "slots");
      await makeMiniImage(join(slots, "slot-a"), kp, { buildSeq: 1, withKernel: true });
      symlinkSync("slot-a", join(slots, "current"));
      const otaState = join(tmp, "ota-state.json");
      const otaConsent = join(tmp, "ota-consent.json");
      writeOperatorConsentFile(otaConsent, { allowUpdatesFromSignerKey: kp.publicKeyHex });

      const ap2 = runCli([
        "ota",
        "apply",
        "--slots",
        slots,
        "--ota-state",
        otaState,
        "--incoming",
        img2,
        "--state",
        stA,
        "--consent-file",
        otaConsent,
        "--trusted-key",
        kp.publicKeyHex,
      ]);
      assert.equal(ap2.rc, 0);
      assert.equal(readdirSync(stA).filter((n) => n.startsWith("active-")).length, 0);

      const ap3 = runCli([
        "ota",
        "apply",
        "--slots",
        slots,
        "--ota-state",
        otaState,
        "--incoming",
        img3,
        "--state",
        stA,
        "--consent-file",
        otaConsent,
        "--trusted-key",
        kp.publicKeyHex,
      ]);
      assert.equal(ap3.rc, 1);
      assert.equal(JSON.parse(ap3.out).code, "OTA_PENDING");
      assert.equal(readdirSync(stA).filter((n) => n.startsWith("active-")).length, 0);

      // Corrupt slot-a and verify rollback refuses OTA_FALLBACK_CORRUPT; restore slot-a and rollback succeeds!
      const origMarker = readFileSync(join(slots, "slot-a", "rootfs-marker"));
      writeFileSync(join(slots, "slot-a", "rootfs-marker"), "corrupted\n");
      const rbCorrupt = rollbackOtaToLastKnownGood({ slotsRootDir: slots, otaStateFilePath: otaState });
      assert.equal(rbCorrupt.ok, false);
      assert.equal(rbCorrupt.code, "OTA_FALLBACK_CORRUPT");
      writeFileSync(join(slots, "slot-a", "rootfs-marker"), origMarker);
      const rbOk = rollbackOtaToLastKnownGood({ slotsRootDir: slots, otaStateFilePath: otaState });
      assert.equal(rbOk.ok, true);
      assert.equal(readlinkSync(join(slots, "current")), "slot-a");

      // F10: vault-ab daemon survives an early client disconnect
      const abState = join(tmp, "ab-state");
      mkdirSync(abState);
      writeFileSync(join(abState, "home.vault.enc"), Buffer.alloc(1024 * 1024, 7));
      const abDisk = join(tmp, "ab.img");
      writeFileSync(abDisk, "");
      truncateSync(abDisk, 64 * 1024 * 1024);
      const abSock = join(tmp, "ab.sock");
      const abEnv = { ...process.env, PILLAR_VAULT_DEV: abDisk, PILLAR_STATE_DIR: abState, PILLAR_VAULT_SOCK: abSock };
      const daemon = spawn(process.execPath, [VAULT_AB, "daemon"], { env: abEnv });
      try {
        while (!existsSync(abSock)) await new Promise((r) => setTimeout(r, 30));
        await new Promise((r) => {
          const conn = createConnection(abSock, () => {
            conn.write("SYNC\n");
            setTimeout(() => {
              conn.destroy();
              r();
            }, 2);
          });
        });
        await new Promise((r) => setTimeout(r, 300));
        const nextSync = spawnSync(process.execPath, [VAULT_AB, "client-sync"], { env: abEnv });
        assert.equal(nextSync.status, 0);
      } finally {
        daemon.kill();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("F4/G9, G2 & G4: TTY consent re-prompts on expired default consent preserving custom limits, witness receipts bind lease holder + job at witnessedAt, and worker JCS sorts integer-like keys per RFC 8785", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-r2-g2-g4-"));
    try {
      // F4/G9: Expired default operator-consent.json re-prompts when ttyInput/ttyOutput are TTYs and preserves custom limits
      const kp = generateEd25519KeyPair();
      const img = join(tmp, "img");
      const m = await makeMiniImage(img, kp);
      const verified = await verifySelfManifest(join(img, "manifest.json"), img, {
        trustedReleaseKeys: [kp.publicKeyHex],
      });
      const stConsent = join(tmp, "st-consent");
      mkdirSync(stConsent);
      writeOperatorConsentFile(join(stConsent, "operator-consent.json"), {
        imageSha256: m.imageSha256,
        limits: { cpuPercent: 25, memoryMb: 256, diskMb: 128 },
        publishesPublicSquareListing: false,
        expiresAt: "2020-01-01T00:00:00.000Z",
      });
      const { PassThrough } = await import("node:stream");
      const fakeIn = new PassThrough();
      fakeIn.isTTY = true;
      const fakeOut = new PassThrough();
      fakeOut.isTTY = true;
      fakeIn.end(`WAKE ${m.imageSha256.slice(0, 8)}\n`);
      const renewed = await enforceRealOperatorConsent({
        verifiedManifest: verified,
        stateDir: stConsent,
        ttyInput: fakeIn,
        ttyOutput: fakeOut,
      });
      assert.equal(renewed.ok, true);
      assert.equal(renewed.consent.publishesPublicSquareListing, false);
      assert.equal(renewed.consent.limits.cpuPercent, 25);

      // G2: Witness receipt rejects mismatched job result & non-lease-holder thief, and verifies historical receipt at witnessedAt
      const mkId = (hostId) => {
        const k = generateEd25519KeyPair();
        return {
          uuaid: keyDerivedUuaidFor(k.publicKeyHex, { namespace: NEW_IDENTITY_NAMESPACE, objectType: "agent" }),
          publicKeyHex: k.publicKeyHex,
          seedHex: k.seedHex,
          hostId,
        };
      };
      const pub = mkId("h0");
      const honest = mkId("hc");
      const thief = mkId("ht");
      const w1 = mkId("hw1");
      const w2 = mkId("hw2");
      const aw = [
        { uuaid: w1.uuaid, publicKey: w1.publicKeyHex, hostId: "hw1" },
        { uuaid: w2.uuaid, publicKey: w2.publicKeyHex, hostId: "hw2" },
      ];
      const t0 = 1_700_000_000_000;
      const A = publishSegmentJob({ publisherIdentity: pub, jobId: "job-A", segmentPayload: "aaa", authorizedWitnesses: aw, issuedAt: t0 });
      const B = publishSegmentJob({ publisherIdentity: pub, jobId: "job-B", segmentPayload: "bbb", authorizedWitnesses: aw, issuedAt: t0 });
      const claimB = claimSegmentLease({ job: B.job, claimantIdentity: honest, now: t0 + 1000, allowStatelessInUnitTests: true });

      const makeRes = (j, payloadB64, who) => {
        const out = computeDeterministicSegmentOutput(j.operation, Buffer.from(payloadB64, "base64"));
        const body = {
          v: JOB_RESULT_DOMAIN,
          jobId: j.jobId,
          operation: j.operation,
          inputSha256: j.inputSha256,
          claimantUuaid: who.uuaid,
          claimantPublicKey: who.publicKeyHex,
          epoch: 1,
          output: out,
          segmentDigest: sha256Hex(jcs(out)),
          isolationMode: "linux-ns-cgroup2-root",
          finishedAt: t0 + 2000,
        };
        return { ...body, signature: signDomainDoc(JOB_RESULT_DOMAIN, body, who) };
      };

      assert.throws(
        () =>
          countersignWitnessReceipt({
            job: B.job,
            claim: claimB,
            jobResult: makeRes(A.job, A.payloadBase64, honest),
            witnessIdentities: [w1, w2],
            payloadBase64: B.payloadBase64,
            now: t0 + 3000,
            allowStatelessInUnitTests: true,
          }),
        /JOB_RESULT_JOB_MISMATCH/,
      );
      assert.throws(
        () =>
          countersignWitnessReceipt({
            job: B.job,
            claim: claimB,
            jobResult: makeRes(B.job, B.payloadBase64, thief),
            witnessIdentities: [w1, w2],
            payloadBase64: B.payloadBase64,
            now: t0 + 3000,
            allowStatelessInUnitTests: true,
          }),
        /JOB_RESULT_CLAIM_MISMATCH/,
      );

      // Historical receipt issued at t0+3000 STILL verifies years later (checked at witnessedAt, not Date.now())!
      const goodReceipt = countersignWitnessReceipt({
        job: B.job,
        claim: claimB,
        jobResult: makeRes(B.job, B.payloadBase64, honest),
        witnessIdentities: [w1, w2],
        payloadBase64: B.payloadBase64,
        now: t0 + 3000,
        allowStatelessInUnitTests: true,
      });
      const verifiedHistorical = verifyWitnessReceipt(goodReceipt, { job: B.job });
      assert.equal(verifiedHistorical.ok, true);
      assert.equal(verifiedHistorical.claimantUuaid, honest.uuaid);

      // G4: Worker code JCS canonicalization matches witness JCS on integer-like keys ("10", "9")
      const leaseSrc = readFileSync(join(process.cwd(), "src/lease-job.mjs"), "utf8");
      const workerCode = leaseSrc.match(/const fixedWorkerCode = `([\s\S]*?)`;\n/)[1].replace(/\\\\n/g, "\\n");
      for (const sample of ['{"b":1,"a":2}', '{"10":1,"9":2,"0":true,"nested":{"2":"x","10":"y"}}']) {
        const wOut = JSON.parse(
          spawnSync(process.execPath, ["--input-type=module", "-e", workerCode, "jcs-canonical-digest"], {
            input: sample,
            encoding: "utf8",
          }).stdout,
        );
        const expected = computeDeterministicSegmentOutput("jcs-canonical-digest", Buffer.from(sample));
        assert.deepEqual(wOut, expected);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
