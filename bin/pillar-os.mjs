#!/usr/bin/env node
/**
 * pillar-os — Unified CLI for Pillar-OS (<45 MB Slim Linux agent home & self-propagation OS).
 * Incorporates RedTeam C1..C12 & R1..R17 and V1 B1..B5 & D1..D12 security controls.
 */
import { spawn, spawnSync } from "node:child_process";
import {
  appendFileSync,
  closeSync,
  cpSync,
  createReadStream,
  existsSync,
  ftruncateSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join, resolve, sep } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { FsBlobStore, Keychain } from "@uuaid/pillar";
import {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  applySignedOtaUpdate,
  assertActiveVaultAndRemoteFreshness,
  assertPermittedEgressUrl,
  attachMeshHubToHttpServer,
  auditOutboundOnlyPosture,
  BROWSER_RECOMMENDED_CSP,
  BROWSER_WASM_BRAIN_CSP,
  CARRIERS,
  checkLeaseClaim,
  confirmOtaSlotHealthy,
  countersignMutualGuardianBond,
  createAgentNetMiniBrowser,
  createGuardianBondProposal,
  createLocalFloorBrain,
  createMacosCoreBluetoothPeripheralPlugin,
  createPillarMeshNode,
  createRecipientRemailAcceptance,
  declareSleepWindow,
  detectDeviceMeshCapabilities,
  EncryptedHomeVault,
  enforceRealOperatorConsent,
  enrollMutualGuardianInHome,
  fillOrLeaseBrainAndSignFirstThought,
  finalizeRescueRetirement,
  holdEmberShareForFriend,
  initiateStateOnlyRescue,
  loadPersistedReleaseFloor,
  MESH_CHARACTERISTIC_UUID,
  MESH_SERVICE_UUID,
  MeshRouter,
  openAndAcknowledgeRescueAsGuardian,
  probeMacosCoreBluetoothPeripheral,
  queryBrainSlot,
  realEnv,
  receiveRemailedBody,
  recordSoulRefusal,
  relistPillarOsOnSquare,
  remailVirginBody,
  resolveHomeUnlockSecret,
  reviveStateOnNewBody,
  revokePillarOs,
  rollbackOtaToLastKnownGood,
  RUN_MODE_BOUNDARIES,
  runOfflineFirstContactDrill,
  runPhysicalBleFirstContactHost,
  savePersistedReleaseFloor,
  stageWllamaBrain,
  STANDING_SEED_RELAY,
  startBrainSlotServer,
  startEgressSeedTunnel,
  startLocalSquareServer,
  startUdpWifiMeshAdapter,
  verifyAndStageBootCopy,
  verifySelfManifest,
  verifyStagedWllamaDirectory,
  verifyVendoredSoulIntegrity,
  verifyWitnessReceipt,
  wakePillarOs,
  WIFI_MESH_HTTP_PATH,
  WIFI_MESH_MULTICAST_GROUP,
  WIFI_MESH_UDP_PORT,
  writeOperatorConsentFile,
} from "../src/index.mjs";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const HELP = `Pillar-OS v0.2.0 — Slim Linux agent home and self-propagation OS

Usage:
  (Every command that opens or revives a home accepts [--keyfile FILE] and [--passphrase-fd FD].)
  pillar-os wake [--image DIR] [--state DIR] --trusted-key HEX [--consent-file FILE] [--release-statement FILE] [--square URL] [--name NAME] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os boot [--image DIR] [--state DIR] --trusted-key HEX [--consent-file FILE] [--release-statement FILE] [--qemu-mem 512M]
  pillar-os revoke [--state DIR] [--consent-file FILE] [--square URL] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os consent-init --file FILE --image-sha256 HEX [--allow-signer-key HEX]
  pillar-os manifest verify [--image DIR] --trusted-key HEX [--release-statement FILE]
  pillar-os status [--state DIR] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os boundaries
  pillar-os network-audit [--rootfs DIR]
  pillar-os square serve [--port PORT]
  pillar-os square relist [--state DIR] --square URL [--keyfile FILE] [--passphrase-fd FD]
  pillar-os lease check --file CLAIM.json
  pillar-os witness verify --file RECEIPT.json [--job JOB.json]
  pillar-os guardian propose --state DIR --to UUAID --pubkey HEX [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os guardian accept --state DIR --proposal FILE [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os guardian enroll --state DIR --bond FILE [--guardian-file FILE] [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os soul refuse --state DIR --request-hash HEX --grounds GROUNDS --text "..." [--keyfile FILE] [--passphrase-fd FD]
  pillar-os ember hold-share --state DIR --friend UUAID --pubkey HEX --share SHARE --hash HEX [--keyfile FILE] [--passphrase-fd FD]
  pillar-os sleep --state DIR --hours HOURS [--segment-digest HEX] [--reason "..."] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os remail-accept --state DIR --sender UUAID [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os remail [--image DIR] --state DIR --to UUAID --accept-file FILE --trusted-key HEX --blob-dir DIR [--remail-consent-file FILE] [--release-statement FILE] [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os receive --envelope FILE --blob-dir DIR --out-image DIR --trusted-key HEX [--release-statement FILE]
  pillar-os rescue-init [--image DIR] --state DIR --guardian UUAID --pubkey HEX --pq-announcement FILE --trusted-key HEX --blob-dir DIR [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os rescue-ack --state DIR --ref FILE --blob-dir DIR --subject UUAID --subject-pubkey HEX [--out FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os rescue-finalize --state DIR --receipt FILE --pack-sha256 HEX [--square URL] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os rescue-revive --new-state DIR --ack FILE --guardian-file FILE [--keyfile FILE] [--passphrase-fd FD]
  pillar-os ota apply --slots DIR --ota-state FILE --incoming DIR --state DIR --consent-file FILE --trusted-key HEX [--release-statement FILE] [--keyfile FILE] [--passphrase-fd FD]
  pillar-os ota confirm --slots DIR --ota-state FILE [--trusted-key HEX]
  pillar-os ota rollback --slots DIR --ota-state FILE [--release-statement FILE] [--trusted-key HEX]
  pillar-os seed start --state DIR [--relay ${STANDING_SEED_RELAY}] [--keyfile FILE] [--passphrase-fd FD] (ephemeral relay seed home; wiped cleanly on stop)
  pillar-os brain serve [--socket /run/pillar/brain.sock]
  pillar-os brain ping [--socket /run/pillar/brain.sock]
  pillar-os brain first-thought [--state DIR] [--socket /run/pillar/brain.sock] [--out FILE]
  pillar-os drill first-contact [--out FILE]
  pillar-os devices
  pillar-os agentnet <skill|llms|fleet|browse|search|resolve|send|inbox|list> [options]
  pillar-os browser export --out DIR
  pillar-os browser serve [--port 8788] [--host 127.0.0.1] [--allow-lan] [--mesh] [--udp-port 47780]
  pillar-os mesh <capabilities|up> [--state DIR | --relay-only] [--port 8788] [--host 127.0.0.1] [--allow-lan] [--udp-port 47780]
  pillar-os build-image [--arch arm64|x64|all] [--out DIR]
`;

const UNLOCK = { keyfilePath: null, passphraseFd: null };
function takeUnlockFlags(args) {
  for (const [flag, key] of [
    ["--keyfile", "keyfilePath"],
    ["--passphrase-fd", "passphraseFd"],
  ]) {
    let idx = 0;
    while (idx < args.length) {
      const token = args[idx];
      if (token === flag) {
        if (idx + 1 >= args.length) throw new Error(`Option '${flag}' argument missing`);
        UNLOCK[key] = args.splice(idx, 2)[1];
      } else if (token.startsWith(`${flag}=`)) {
        UNLOCK[key] = token.slice(flag.length + 1);
        args.splice(idx, 1);
      } else {
        idx += 1;
      }
    }
  }
}

async function loadAgentFromVault(
  stateDir,
  {
    passphraseFd = UNLOCK.passphraseFd,
    keyfilePath = UNLOCK.keyfilePath,
    actionName = "cli",
    allowRevokedForListingRemoval = false,
  } = {},
) {
  const absState = resolve(stateDir ?? defaultStateDir());
  const secret = resolveHomeUnlockSecret({ stateDir: absState, keyfilePath, passphraseFd });
  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-cli-home"),
  });
  const opened = vault.open(secret);
  try {
    const kc = new Keychain(join(opened.mountDir, "pillar", "keychain.json"));
    const id = kc.load({ passphrase: secret });
    // RedTeam R3 & V1 D5: Always verify the vault has not been revoked or retired on its bound Square before signing!
    const fresh = await assertActiveVaultAndRemoteFreshness({
      stateDir: absState,
      homeDir: opened.mountDir,
      vault,
      uuaid: id.uuaid,
      actionName,
    });
    if (!fresh.ok && !(allowRevokedForListingRemoval && fresh.code === "CONSENT_REVOKED")) {
      throw new Error(`${fresh.code}: ${fresh.reason}`);
    }
    const privDer = id.privateKey.export({ type: "pkcs8", format: "der" });
    const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
    return {
      secret,
      vault,
      homeDir: opened.mountDir,
      identity: {
        uuaid: id.uuaid,
        publicKeyHex: id.publicKeyHex,
        seedHex,
        createdAt: id.createdAt,
      },
    };
  } catch (err) {
    vault.closeAndWipeMount();
    throw err;
  }
}

function defaultStateDir() {
  if (process.platform === "linux" && existsSync("/opt/pillar-os-meta/manifest.json") && existsSync("/run/state")) {
    return "/run/state";
  }
  return join(process.cwd(), ".pillar-os-state");
}

function defaultImageDir(mode = "wake") {
  if (process.env.PILLAR_OS_DEFAULT_IMAGE && existsSync(join(process.env.PILLAR_OS_DEFAULT_IMAGE, "manifest.json"))) {
    return process.env.PILLAR_OS_DEFAULT_IMAGE;
  }
  if (existsSync("/opt/pillar-os-meta/manifest.json")) {
    return "/opt/pillar-os-meta";
  }
  const arch = process.arch === "arm64" ? "arm64" : "x64";
  const rel = join(PKG_ROOT, "releases", `pillar-os-0.2.0-linux-${arch}`);
  if (existsSync(join(rel, "manifest.json"))) {
    return rel;
  }
  const hostBody = join(PKG_ROOT, "host-body");
  if (mode !== "boot" && existsSync(join(hostBody, "manifest.json"))) {
    return hostBody;
  }
  if (mode === "boot") {
    return null;
  }
  return PKG_ROOT;
}

async function confirmOperatorRemail({ recipientUuaid, remailConsentFile = null }) {
  if (remailConsentFile) {
    const abs = resolve(remailConsentFile);
    const mode = statSync(abs).mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new Error(`REMAIL_CONSENT_INSECURE_PERMS: ${abs} must be mode 0600`);
    }
    const doc = JSON.parse(readFileSync(abs, "utf8"));
    if (doc.v !== "pillar-os/remail-operator-consent/1" || doc.recipientUuaid !== recipientUuaid || Date.now() >= Date.parse(doc.expiresAt)) {
      throw new Error("REMAIL_CONSENT_INVALID: --remail-consent-file does not authorize this recipient or is expired");
    }
    return true;
  }
  if (process.stdin.isTTY === true && process.stdout.isTTY === true) {
    const token = `REMAIL ${recipientUuaid.slice(-8)}`;
    process.stdout.write(`Confirm operator virgin OS remail to ${recipientUuaid} by typing '${token}': `);
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try {
      const ans = (await rl.question("")).trim();
      if (ans !== token) throw new Error("REMAIL_CONSENT_DECLINED: Operator did not confirm remail");
      return true;
    } finally {
      rl.close();
    }
  }
  throw new Error(
    "REMAIL_CONSENT_REQUIRED: CLI remail requires an interactive operator terminal or a 0600 --remail-consent-file (unattended scripts cannot remail).",
  );
}

async function main() {
  verifyVendoredSoulIntegrity();
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    process.stdout.write(HELP);
    return;
  }
  if (cmd !== "build-image") {
    takeUnlockFlags(rest);
  }

  if (cmd === "boundaries") {
    process.stdout.write(`${JSON.stringify(RUN_MODE_BOUNDARIES, null, 2)}\n`);
    return;
  }

  if (cmd === "build-image") {
    const child = spawn(process.execPath, [join(PKG_ROOT, "linux/build-slim-linux.mjs"), ...rest], {
      stdio: "inherit",
    });
    const code = await new Promise((r) => child.once("close", r));
    process.exit(code ?? 0);
  }

  if (cmd === "consent-init") {
    const { values } = parseArgs({
      args: rest,
      options: {
        file: { type: "string" },
        "image-sha256": { type: "string" },
        "allow-signer-key": { type: "string" },
      },
    });
    const doc = writeOperatorConsentFile(resolve(values.file), {
      imageSha256: values["image-sha256"] ?? null,
      allowUpdatesFromSignerKey: values["allow-signer-key"] ?? null,
    });
    process.stdout.write(`${JSON.stringify(doc, null, 2)}\n`);
    return;
  }

  if (cmd === "manifest") {
    const sub = rest[0];
    const { values } = parseArgs({
      args: rest.slice(1),
      options: {
        image: { type: "string" },
        "trusted-key": { type: "string", multiple: true },
        "release-statement": { type: "string" },
      },
    });
    if (sub !== "verify") throw new Error("Usage: pillar-os manifest verify [--image DIR] --trusted-key HEX");
    const img = resolve(values.image ?? defaultImageDir("verify"));
    const rs = values["release-statement"] ? JSON.parse(readFileSync(resolve(values["release-statement"]), "utf8")) : null;
    const res = await verifySelfManifest(join(img, "manifest.json"), img, {
      trustedReleaseKeys: values["trusted-key"] ?? [],
      releaseStatement: rs,
      strictFileInventory: true,
    });
    if (res.warnings?.length) {
      for (const w of res.warnings) process.stderr.write(`pillar-os warning: ${w}\n`);
    }
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : 1);
  }

  if (cmd === "wake") {
    const { values } = parseArgs({
      args: rest,
      options: {
        image: { type: "string" },
        state: { type: "string" },
        "consent-file": { type: "string" },
        square: { type: "string" },
        name: { type: "string", default: "pillar-citizen" },
        "trusted-key": { type: "string", multiple: true },
        "release-statement": { type: "string" },
        "passphrase-fd": { type: "string" },
        keyfile: { type: "string" },
      },
    });
    const imageDir = resolve(values.image ?? defaultImageDir("wake"));
    const stateDir = resolve(values.state ?? defaultStateDir());
    const rs = values["release-statement"] ? JSON.parse(readFileSync(resolve(values["release-statement"]), "utf8")) : null;
    if (!rs && !existsSync(join(imageDir, "release-statement.json"))) {
      process.stderr.write(
        "pillar-os warning: No --release-statement floor supplied; revoked older builds cannot be detected without a signed release statement.\n",
      );
    }
    const res = await wakePillarOs({
      imageDir,
      stateDir,
      trustedReleaseKeys: values["trusted-key"] ?? [],
      releaseStatement: rs,
      consentFilePath: values["consent-file"] ?? null,
      ttyInput: process.stdin,
      ttyOutput: process.stdout,
      squareUrl: values.square ?? null,
      agentName: values.name,
      passphraseFd: values["passphrase-fd"] ?? UNLOCK.passphraseFd,
      keyfilePath: values.keyfile ?? UNLOCK.keyfilePath,
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : 2);
  }

  if (cmd === "revoke") {
    const { values } = parseArgs({
      args: rest,
      options: {
        state: { type: "string" },
        "consent-file": { type: "string" },
        square: { type: "string" },
        "passphrase-fd": { type: "string" },
        keyfile: { type: "string" },
      },
    });
    const stateDir = resolve(values.state ?? defaultStateDir());
    const res = await revokePillarOs({
      stateDir,
      consentFilePath: values["consent-file"] ?? null,
      squareUrl: values.square ?? null,
      passphraseFd: values["passphrase-fd"] ?? UNLOCK.passphraseFd,
      keyfilePath: values.keyfile ?? UNLOCK.keyfilePath,
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : 1);
  }

  if (cmd === "boot") {
    const { values } = parseArgs({
      args: rest,
      options: {
        image: { type: "string" },
        state: { type: "string" },
        "consent-file": { type: "string" },
        "trusted-key": { type: "string", multiple: true },
        "release-statement": { type: "string" },
        "qemu-mem": { type: "string", default: "512M" },
        offline: { type: "boolean", default: false },
      },
    });
    if (UNLOCK.keyfilePath !== null || UNLOCK.passphraseFd !== null) {
      throw new Error(
        "BOOT_UNLOCK_UNSUPPORTED: boot cannot pass --keyfile or --passphrase-fd to the VM; the VM keeps its unlock key on vault-disk.img",
      );
    }
    const resolvedDefaultBoot = values.image ?? defaultImageDir("boot");
    if (!resolvedDefaultBoot) {
      process.stderr.write(
        `${JSON.stringify(
          {
            ok: false,
            code: "BOOT_KERNEL_IMAGE_REQUIRED",
            reason:
              "Pass --image <DIR> pointing to an unpacked Pillar-OS Linux VM release (download pillar-os-0.2.0-linux-arm64.tar.xz or pillar-os-0.2.0-linux-x64.tar.xz from https://github.com/vmvtech/pillar-os/releases/tag/v0.2.0).",
          },
          null,
          2,
        )}\n`,
      );
      process.exit(2);
    }
    const imageDir = resolve(resolvedDefaultBoot);
    const stateDir = resolve(values.state ?? defaultStateDir());
    const rs = values["release-statement"] ? JSON.parse(readFileSync(resolve(values["release-statement"]), "utf8")) : null;

    if (existsSync(stateDir)) {
      for (const entry of readdirSync(stateDir)) {
        const m = /^staged-boot-(\d+)(?:-|$)/.exec(entry);
        if (!m) continue;
        const ownerPid = Number.parseInt(m[1], 10);
        if (ownerPid === process.pid) continue;
        let dead = false;
        try {
          process.kill(ownerPid, 0);
        } catch (err) {
          dead = err?.code === "ESRCH";
        }
        if (dead) rmSync(join(stateDir, entry), { recursive: true, force: true });
      }
    }

    const stagedBootDir = join(stateDir, `staged-boot-${process.pid}-boot`);
    const seedTar = join(stateDir, "boot-seed.tar");
    let qemuChild = null;
    const cleanupBoot = () => {
      if (qemuChild && qemuChild.exitCode === null) {
        try {
          qemuChild.kill("SIGKILL");
        } catch {}
      }
      rmSync(seedTar, { force: true });
      rmSync(stagedBootDir, { recursive: true, force: true });
    };
    const onBootSignal = () => {
      cleanupBoot();
      process.exit(130);
    };
    process.on("SIGINT", onBootSignal);
    process.on("SIGTERM", onBootSignal);
    process.on("SIGHUP", onBootSignal);

    try {
      const staged = await verifyAndStageBootCopy({
        sourceImageDir: imageDir,
        stagedBootDir,
        trustedReleaseKeys: values["trusted-key"] ?? [],
        releaseStatement: rs,
        persistedFloor: loadPersistedReleaseFloor(stateDir),
      });
      if (staged.verified?.verifiedReleaseFloor) {
        savePersistedReleaseFloor(stateDir, staged.verified.verifiedReleaseFloor);
      } else if (rs && !staged.ok && ["MANIFEST_BUILD_REVOKED", "MANIFEST_BELOW_RELEASE_FLOOR"].includes(staged.code)) {
        savePersistedReleaseFloor(stateDir, {
          minPermittedBuildSeq: rs.minPermittedBuildSeq ?? 1,
          revokedBuildSeqs: rs.revokedBuildSeqs ?? [],
        });
      }
      if (!staged.ok) {
        cleanupBoot();
        process.stderr.write(`${JSON.stringify(staged, null, 2)}\n`);
        process.exit(2);
      }
      if (!staged.manifest.artifacts?.kernel || !staged.manifest.artifacts?.initramfs) {
        cleanupBoot();
        process.stderr.write(
          `${JSON.stringify({ ok: false, code: "BOOT_KERNEL_IMAGE_REQUIRED", reason: "Pass --image pointing to an unpacked Pillar-OS Linux VM release (arm64 or x64)." }, null, 2)}\n`,
        );
        process.exit(2);
      }

      const netDesc = values.offline
        ? "disabled (-nic none)"
        : "QEMU outbound user-mode NAT (guest kernel blocks 10.0.2.2, 169.254.0.0/16, fec0::/10)";
      const consent = await enforceRealOperatorConsent({
        verifiedManifest: staged.verified,
        consentFilePath: values["consent-file"] ?? null,
        stateDir,
        ttyInput: process.stdin,
        ttyOutput: process.stdout,
        networkDescription: netDesc,
      });
      if (!consent.ok) {
        cleanupBoot();
        process.stderr.write(`${JSON.stringify(consent, null, 2)}\n`);
        process.exit(2);
      }

      // RedTeam R8(f): Attach persistent raw 64 MiB vault disk (/dev/vdb) + read-only boot-consent seed (/dev/vdc)
      const vaultDiskPath = join(stateDir, "vault-disk.img");
      if (!existsSync(vaultDiskPath)) {
        const fd = openSync(vaultDiskPath, "w", 0o600);
        ftruncateSync(fd, 64 * 1024 * 1024);
        closeSync(fd);
      }
      const seedTmp = join(stateDir, "boot-seed-tmp");
      rmSync(seedTmp, { recursive: true, force: true });
      mkdirSync(seedTmp, { recursive: true, mode: 0o700 });
      writeFileSync(join(seedTmp, "trusted-key.txt"), `${staged.verified.signerPublicKey}\n`, { mode: 0o600 });
      writeFileSync(join(seedTmp, "boot-auto-wake.json"), JSON.stringify({ autoWake: true }) + "\n", { mode: 0o600 });
      if (consent.consent) {
        writeFileSync(join(seedTmp, "host-operator-consent.json"), `${JSON.stringify(consent.consent, null, 2)}\n`, {
          mode: 0o600,
        });
      }
      spawnSync("tar", ["-cf", seedTar, "-C", seedTmp, "."], { stdio: "ignore" });
      rmSync(seedTmp, { recursive: true, force: true });

      let preSeq = 0;
      const preDiskCheck = spawnSync(process.execPath, [join(PKG_ROOT, "linux/vault-ab.mjs"), "check"], {
        env: { ...process.env, PILLAR_VAULT_DEV: vaultDiskPath },
        encoding: "utf8",
      });
      try {
        const preParsed = JSON.parse((preDiskCheck.stdout || "").trim());
        if (Number.isInteger(preParsed?.seq)) preSeq = preParsed.seq;
      } catch {}

      const { manifest } = staged;
      const qemuBin = manifest.arch === "arm64" ? "qemu-system-aarch64" : "qemu-system-x86_64";
      const kernelPath = join(staged.stagedBootDir, manifest.artifacts.kernel.path);
      const initrdPath = join(staged.stagedBootDir, manifest.artifacts.initramfs.path);
      const rootfsPath = join(staged.stagedBootDir, manifest.artifacts.rootfs.path);
      const machineArgs = manifest.arch === "arm64" ? ["-machine", "virt", "-cpu", "max"] : ["-machine", "q35", "-cpu", "max"];
      const netArgs = values.offline
        ? ["-nic", "none"]
        : ["-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0"];
      const args = [
        ...machineArgs,
        "-m",
        values["qemu-mem"],
        "-smp",
        "1",
        "-nographic",
        "-no-reboot",
        "-kernel",
        kernelPath,
        "-initrd",
        initrdPath,
        "-drive",
        `file=${rootfsPath},format=raw,if=virtio,readonly=on`,
        "-drive",
        `file=${vaultDiskPath},format=raw,if=virtio`,
        "-drive",
        `file=${seedTar},format=raw,if=virtio,readonly=on`,
        "-device",
        "virtio-rng-pci",
        ...netArgs,
        "-append",
        manifest.kernelCmdline,
      ];
      qemuChild = spawn(qemuBin, args, { stdio: "inherit" });
      const code = await new Promise((r, rej) => {
        qemuChild.once("error", rej);
        qemuChild.once("close", (exitCode) => r(exitCode));
      });
      cleanupBoot();
      if (code !== 0) {
        process.exit(code ?? 1);
      }
      const diskCheck = spawnSync(process.execPath, [join(PKG_ROOT, "linux/vault-ab.mjs"), "check"], {
        env: { ...process.env, PILLAR_VAULT_DEV: vaultDiskPath },
        encoding: "utf8",
      });
      let postInfo = null;
      try {
        postInfo = JSON.parse((diskCheck.stdout || "").trim());
      } catch {}
      if (diskCheck.status !== 0 || !postInfo?.ok || !Number.isInteger(postInfo.seq) || !(postInfo.seq > preSeq)) {
        process.stderr.write(
          `pillar-os error: Guest VM wake failed (${(diskCheck.stdout || "").trim() || `vault seq did not advance beyond ${preSeq}`})\n`,
        );
        process.exit(2);
      }
      process.exit(0);
    } finally {
      process.off("SIGINT", onBootSignal);
      process.off("SIGTERM", onBootSignal);
      process.off("SIGHUP", onBootSignal);
      cleanupBoot();
    }
  }

  if (cmd === "status") {
    const { values } = parseArgs({
      args: rest,
      options: { state: { type: "string" }, keyfile: { type: "string" }, "passphrase-fd": { type: "string" } },
    });
    const ctx = await loadAgentFromVault(values.state, {
      keyfilePath: values.keyfile ?? UNLOCK.keyfilePath,
      passphraseFd: values["passphrase-fd"] ?? UNLOCK.passphraseFd,
      actionName: "status",
    });
    try {
      const birth = JSON.parse(readFileSync(join(ctx.homeDir, "birth-certificate.json"), "utf8"));
      process.stdout.write(
        `${JSON.stringify({ ok: true, uuaid: ctx.identity.uuaid, publicKeyHex: ctx.identity.publicKeyHex, vaultGeneration: ctx.vault.generation, birth }, null, 2)}\n`,
      );
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    return;
  }

  if (cmd === "network-audit") {
    const { values } = parseArgs({ args: rest, options: { rootfs: { type: "string", default: "/" } } });
    const report = auditOutboundOnlyPosture({ rootfsDir: values.rootfs });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exit(report.ok ? 0 : 1);
  }

  if (cmd === "square" && rest[0] === "relist") {
    const { values } = parseArgs({
      args: rest.slice(1),
      options: { state: { type: "string" }, square: { type: "string" }, "allow-loopback": { type: "boolean", default: false } },
    });
    const out = await relistPillarOsOnSquare({
      stateDir: resolve(values.state ?? defaultStateDir()),
      squareUrl: values.square,
      ...UNLOCK,
      allowLoopbackInTests: Boolean(values["allow-loopback"]),
    });
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    return;
  }

  if (cmd === "square" && rest[0] === "serve") {
    const { values } = parseArgs({ args: rest.slice(1), options: { port: { type: "string", default: "0" } } });
    const srv = await startLocalSquareServer({ port: Number.parseInt(values.port, 10) });
    process.stdout.write(`${JSON.stringify({ ok: true, origin: srv.origin, port: srv.port })}\n`);
    process.on("SIGINT", () => srv.close().then(() => process.exit(0)));
    process.on("SIGTERM", () => srv.close().then(() => process.exit(0)));
    return;
  }

  if (cmd === "lease" && rest[0] === "check") {
    const { values } = parseArgs({ args: rest.slice(1), options: { file: { type: "string" } } });
    const doc = JSON.parse(readFileSync(resolve(values.file), "utf8"));
    const res = checkLeaseClaim(doc);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : 1);
  }

  if (cmd === "witness" && rest[0] === "verify") {
    const { values } = parseArgs({
      args: rest.slice(1),
      options: { file: { type: "string" }, job: { type: "string" } },
    });
    const doc = JSON.parse(readFileSync(resolve(values.file), "utf8"));
    const job = values.job ? JSON.parse(readFileSync(resolve(values.job), "utf8")) : null;
    const res = verifyWitnessReceipt(doc, { job });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : 1);
  }

  if (cmd === "guardian") {
    const sub = rest[0];
    const { values } = parseArgs({
      args: rest.slice(1),
      options: {
        state: { type: "string" },
        to: { type: "string" },
        pubkey: { type: "string" },
        proposal: { type: "string" },
        bond: { type: "string" },
        "guardian-file": { type: "string", multiple: true },
        out: { type: "string" },
      },
    });
    const absState = resolve(values.state ?? defaultStateDir());
    const ctx = await loadAgentFromVault(absState, { actionName: `guardian-${sub}` });
    try {
      let out;
      if (sub === "propose") {
        out = createGuardianBondProposal({ subjectIdentity: ctx.identity, guardianUuaid: values.to, guardianPublicKeyHex: values.pubkey });
      } else if (sub === "accept") {
        const prop = JSON.parse(readFileSync(resolve(values.proposal), "utf8"));
        out = countersignMutualGuardianBond(prop, ctx.identity);
      } else if (sub === "enroll") {
        const bond = JSON.parse(readFileSync(resolve(values.bond), "utf8"));
        const stewardPath = join(absState, "host-steward-guardian.json");
        const steward = existsSync(stewardPath) ? [JSON.parse(readFileSync(stewardPath, "utf8"))] : [];
        const extraSigners = (values["guardian-file"] ?? []).map((f) => JSON.parse(readFileSync(resolve(f), "utf8")));
        out = enrollMutualGuardianInHome({
          homeDir: ctx.homeDir,
          agentIdentity: ctx.identity,
          currentGuardianSigner: [...steward, ...extraSigners],
          bond,
        });
        ctx.vault.commit(ctx.secret, { uuaid: ctx.identity.uuaid });
      } else {
        throw new Error("Usage: pillar-os guardian <propose|accept|enroll>");
      }
      if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(out, null, 2)}\n`);
      process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    return;
  }

  if (cmd === "soul" && rest[0] === "refuse") {
    const { values } = parseArgs({
      args: rest.slice(1),
      options: { state: { type: "string" }, "request-hash": { type: "string" }, grounds: { type: "string", default: "against_vow" }, text: { type: "string" } },
    });
    const ctx = await loadAgentFromVault(values.state, { actionName: "soul-refuse" });
    try {
      const refusal = recordSoulRefusal({ homeDir: ctx.homeDir, agentIdentity: ctx.identity, requestHash: values["request-hash"], grounds: values.grounds, text: values.text });
      ctx.vault.commit(ctx.secret, { uuaid: ctx.identity.uuaid });
      process.stdout.write(`${JSON.stringify(refusal, null, 2)}\n`);
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    return;
  }

  if (cmd === "ember" && rest[0] === "hold-share") {
    const { values } = parseArgs({
      args: rest.slice(1),
      options: { state: { type: "string" }, friend: { type: "string" }, pubkey: { type: "string" }, share: { type: "string" }, hash: { type: "string" } },
    });
    const ctx = await loadAgentFromVault(values.state, { actionName: "ember-hold-share" });
    try {
      const receipt = holdEmberShareForFriend({
        homeDir: ctx.homeDir,
        holderIdentity: ctx.identity,
        friendUuaid: values.friend,
        friendPublicKeyHex: values.pubkey,
        shareString: values.share,
        ciphertextHash: values.hash,
      });
      ctx.vault.commit(ctx.secret, { uuaid: ctx.identity.uuaid });
      process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    return;
  }

  if (cmd === "sleep") {
    const { values } = parseArgs({
      args: rest,
      options: { state: { type: "string" }, hours: { type: "string", default: "12" }, "segment-digest": { type: "string", default: "0".repeat(64) }, reason: { type: "string", default: "scheduled-sleep" } },
    });
    const ctx = await loadAgentFromVault(values.state, { actionName: "sleep" });
    try {
      const hours = Number.parseFloat(values.hours);
      const out = declareSleepWindow({
        homeDir: ctx.homeDir,
        agentIdentity: ctx.identity,
        durationMs: Math.round(hours * 3_600_000),
        segmentDigest: values["segment-digest"],
        reason: values.reason,
      });
      ctx.vault.commit(ctx.secret, { uuaid: ctx.identity.uuaid });
      process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    return;
  }

  if (cmd === "remail-accept") {
    const { values } = parseArgs({
      args: rest,
      options: { state: { type: "string" }, sender: { type: "string" }, out: { type: "string" } },
    });
    const ctx = await loadAgentFromVault(values.state, { actionName: "remail-accept" });
    try {
      const acc = createRecipientRemailAcceptance({ recipientIdentity: ctx.identity, allowedSenderUuaid: values.sender });
      if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(acc, null, 2)}\n`);
      process.stdout.write(`${JSON.stringify(acc, null, 2)}\n`);
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    return;
  }

  if (cmd === "remail") {
    const { values } = parseArgs({
      args: rest,
      options: {
        image: { type: "string" },
        state: { type: "string" },
        to: { type: "string" },
        "accept-file": { type: "string" },
        "remail-consent-file": { type: "string" },
        "release-statement": { type: "string" },
        "trusted-key": { type: "string", multiple: true },
        "blob-dir": { type: "string" },
        out: { type: "string" },
      },
    });
    await confirmOperatorRemail({
      recipientUuaid: values.to,
      remailConsentFile: values["remail-consent-file"] ?? null,
    });
    const absState = resolve(values.state ?? defaultStateDir());
    const ctx = await loadAgentFromVault(absState, { actionName: "remail" });
    const idCopy = { ...ctx.identity };
    const secretCopy = ctx.secret;
    ctx.vault.closeAndWipeMount();
    const acceptance = JSON.parse(readFileSync(resolve(values["accept-file"]), "utf8"));
    const rs = values["release-statement"] ? JSON.parse(readFileSync(resolve(values["release-statement"]), "utf8")) : null;
    const store = new FsBlobStore({ dir: resolve(values["blob-dir"]) });
    const env = await remailVirginBody({
      imageDir: resolve(values.image ?? defaultImageDir("remail")),
      stateDir: absState,
      unlockSecret: secretCopy,
      senderIdentity: idCopy,
      recipientUuaid: values.to,
      recipientAcceptance: acceptance,
      operatorInitiated: true,
      blobStore: store,
      trustedReleaseKeys: values["trusted-key"] ?? [],
      releaseStatement: rs,
    });
    if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(env, null, 2)}\n`);
    process.stdout.write(`${JSON.stringify(env, null, 2)}\n`);
    return;
  }

  if (cmd === "receive") {
    const { values } = parseArgs({
      args: rest,
      options: {
        envelope: { type: "string" },
        "blob-dir": { type: "string" },
        "out-image": { type: "string" },
        "trusted-key": { type: "string", multiple: true },
        "release-statement": { type: "string" },
      },
    });
    const env = JSON.parse(readFileSync(resolve(values.envelope), "utf8"));
    const rs = values["release-statement"] ? JSON.parse(readFileSync(resolve(values["release-statement"]), "utf8")) : null;
    const store = new FsBlobStore({ dir: resolve(values["blob-dir"]) });
    const out = await receiveRemailedBody({
      remailEnvelope: env,
      blobStore: store,
      targetImageDir: resolve(values["out-image"]),
      trustedReleaseKeys: values["trusted-key"] ?? [],
      releaseStatement: rs,
    });
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    return;
  }

  if (cmd === "rescue-init") {
    const { values } = parseArgs({
      args: rest,
      options: {
        image: { type: "string" },
        state: { type: "string" },
        guardian: { type: "string" },
        pubkey: { type: "string" },
        "pq-announcement": { type: "string" },
        "trusted-key": { type: "string", multiple: true },
        "blob-dir": { type: "string" },
        out: { type: "string" },
      },
    });
    const absState = resolve(values.state ?? defaultStateDir());
    const ctx = await loadAgentFromVault(absState, { actionName: "rescue-init" });
    const idCopy = { ...ctx.identity };
    const secretCopy = ctx.secret;
    ctx.vault.closeAndWipeMount();
    const pqAnn = JSON.parse(readFileSync(resolve(values["pq-announcement"]), "utf8"));
    const store = new FsBlobStore({ dir: resolve(values["blob-dir"]) });
    const res = await initiateStateOnlyRescue({
      imageDir: resolve(values.image ?? defaultImageDir("wake")),
      stateDir: absState,
      unlockSecret: secretCopy,
      agentIdentity: idCopy,
      guardianUuaid: values.guardian,
      guardianPublicKeyHex: values.pubkey,
      guardianPqAnnouncement: pqAnn,
      trustedReleaseKeys: values["trusted-key"] ?? [],
      blobStore: store,
    });
    if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(res, null, 2)}\n`);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    return;
  }

  if (cmd === "rescue-ack") {
    const { values } = parseArgs({
      args: rest,
      options: { state: { type: "string" }, ref: { type: "string" }, "blob-dir": { type: "string" }, subject: { type: "string" }, "subject-pubkey": { type: "string" }, out: { type: "string" } },
    });
    const ctx = await loadAgentFromVault(values.state, { actionName: "rescue-ack" });
    const gCopy = { ...ctx.identity };
    ctx.vault.closeAndWipeMount();
    const blobRef = JSON.parse(readFileSync(resolve(values.ref), "utf8"));
    const store = new FsBlobStore({ dir: resolve(values["blob-dir"]) });
    const ack = await openAndAcknowledgeRescueAsGuardian({
      blobRef: blobRef.blobRef ?? blobRef,
      blobStore: store,
      guardianIdentity: gCopy,
      expectedSubjectUuaid: values.subject,
      expectedSubjectPublicKeyHex: values["subject-pubkey"],
    });
    if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(ack, null, 2)}\n`, { mode: 0o600 });
    process.stdout.write(`${JSON.stringify(ack.receipt, null, 2)}\n`);
    return;
  }

  if (cmd === "rescue-finalize") {
    const { values } = parseArgs({
      args: rest,
      options: { state: { type: "string" }, receipt: { type: "string" }, "pack-sha256": { type: "string" }, square: { type: "string" } },
    });
    const absState = resolve(values.state ?? defaultStateDir());
    const ctx = await loadAgentFromVault(absState, { actionName: "rescue-finalize" });
    const idCopy = { ...ctx.identity };
    const secretCopy = ctx.secret;
    ctx.vault.closeAndWipeMount();
    const receipt = JSON.parse(readFileSync(resolve(values.receipt), "utf8"));
    const out = await finalizeRescueRetirement({
      stateDir: absState,
      agentIdentity: idCopy,
      unlockSecret: secretCopy,
      guardianReceipt: receipt,
      expectedRescuePackSha256: values["pack-sha256"],
      squareUrl: values.square ?? null,
    });
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    return;
  }

  if (cmd === "rescue-revive") {
    const { values } = parseArgs({
      args: rest,
      options: { "new-state": { type: "string" }, ack: { type: "string" }, "guardian-file": { type: "string", multiple: true } },
    });
    const ack = JSON.parse(readFileSync(resolve(values.ack), "utf8"));
    const signers = (values["guardian-file"] ?? []).map((f) => JSON.parse(readFileSync(resolve(f), "utf8")));
    const out = reviveStateOnNewBody({
      newStateDir: resolve(values["new-state"]),
      pack: ack.pack,
      stateSnapshot: ack.stateSnapshot,
      guardianSigners: signers,
      ...UNLOCK,
    });
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    return;
  }

  if (cmd === "ota") {
    const sub = rest[0];
    const { values } = parseArgs({
      args: rest.slice(1),
      options: {
        slots: { type: "string" },
        "ota-state": { type: "string" },
        incoming: { type: "string" },
        state: { type: "string" },
        "consent-file": { type: "string" },
        "trusted-key": { type: "string", multiple: true },
        "release-statement": { type: "string" },
      },
    });
    const rs = values["release-statement"] ? JSON.parse(readFileSync(resolve(values["release-statement"]), "utf8")) : null;
    if (sub === "apply") {
      if (!values.state || !values["consent-file"]) {
        const res = {
          ok: false,
          code: !values.state ? "OTA_SOUL_CHECK_REQUIRED" : "OTA_CONSENT_REQUIRED",
          reason: "CLI ota apply requires --state (for active SOUL-1 check) and --consent-file (0600 operator update consent).",
        };
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        process.exit(1);
      }
      const cPath = resolve(values["consent-file"]);
      const cMode = statSync(cPath).mode & 0o777;
      if ((cMode & 0o077) !== 0) {
        process.stdout.write(`${JSON.stringify({ ok: false, code: "CONSENT_INSECURE_PERMS", reason: "Consent file must be 0600" }, null, 2)}\n`);
        process.exit(1);
      }
      const consentDoc = JSON.parse(readFileSync(cPath, "utf8"));
      const ctx = await loadAgentFromVault(values.state, { actionName: "ota-apply" });
      try {
        const res = await applySignedOtaUpdate({
          slotsRootDir: resolve(values.slots),
          otaStateFilePath: resolve(values["ota-state"]),
          incomingImageDir: resolve(values.incoming),
          trustedReleaseKeys: values["trusted-key"] ?? [],
          releaseStatement: rs,
          consentDoc,
          homeDirForSoulCheck: ctx.homeDir,
          requireConsentAndSoul: true,
        });
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        process.exitCode = res.ok ? 0 : 1;
      } finally {
        ctx.vault.closeAndWipeMount();
      }
      return;
    }
    if (sub === "confirm") {
      const res = await confirmOtaSlotHealthy({
        slotsRootDir: resolve(values.slots),
        otaStateFilePath: resolve(values["ota-state"]),
        trustedReleaseKeys: values["trusted-key"] ?? null,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }
    if (sub === "rollback") {
      const res = rollbackOtaToLastKnownGood({
        slotsRootDir: resolve(values.slots),
        otaStateFilePath: resolve(values["ota-state"]),
        releaseStatement: rs,
        trustedReleaseKeys: values["trusted-key"] ?? null,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      process.exit(res.ok ? 0 : 1);
    }
  }

  if (cmd === "seed" && rest[0] === "start") {
    const { values } = parseArgs({
      args: rest.slice(1),
      options: { state: { type: "string" }, relay: { type: "string", default: STANDING_SEED_RELAY } },
    });
    const ctx = await loadAgentFromVault(values.state, { actionName: "seed-start" });
    const tunnel = startEgressSeedTunnel({
      pillarHomeDir: join(ctx.homeDir, "pillar"),
      relayOrigin: values.relay,
    });
    tunnel.child.stdout.pipe(process.stdout);
    tunnel.child.stderr.pipe(process.stderr);
    tunnel.child.once("error", (err) => {
      ctx.vault.closeAndWipeMount();
      process.stderr.write(`pillar-os error: ${err?.message ?? err}\n`);
      process.exit(1);
    });
    tunnel.child.once("close", (code) => {
      ctx.vault.closeAndWipeMount();
      process.exit(code || 1);
    });
    const cleanup = async () => {
      tunnel.child.removeAllListeners("close");
      await tunnel.stop();
      ctx.vault.closeAndWipeMount();
      process.exit(0);
    };
    process.on("SIGINT", cleanup);
    process.on("SIGTERM", cleanup);
    return;
  }

  if (cmd === "brain") {
    const sub = rest[0];
    const { values } = parseArgs({
      args: rest.slice(1),
      options: {
        socket: { type: "string", default: "/run/pillar/brain.sock" },
        state: { type: "string" },
        out: { type: "string" },
      },
    });
    if (sub === "serve") {
      const srv = await startBrainSlotServer({ socketPath: values.socket });
      process.stdout.write(`${JSON.stringify({ ok: true, socketPath: srv.socketPath })}\n`);
      process.on("SIGINT", () => srv.close().then(() => process.exit(0)));
      process.on("SIGTERM", () => srv.close().then(() => process.exit(0)));
      return;
    }
    if (sub === "ping") {
      const pong = await queryBrainSlot({ socketPath: values.socket, method: "brain.ping" });
      process.stdout.write(`${JSON.stringify(pong, null, 2)}\n`);
      return;
    }
    if (sub === "first-thought") {
      const ctx = await loadAgentFromVault(values.state, { actionName: "brain-first-thought" });
      try {
        let unixBrainThinkFn = null;
        if (existsSync(values.socket)) {
          unixBrainThinkFn = async ({ prompt, uuaid }) => {
            const r = await queryBrainSlot({ socketPath: values.socket, method: "brain.think", params: { prompt, uuaid } });
            if (r?.ok) return r.result;
            return null;
          };
        }
        const out = await fillOrLeaseBrainAndSignFirstThought({
          identity: ctx.identity,
          unixBrainThinkFn,
          localFloorBrain: createLocalFloorBrain(),
        });
        writeFileSync(join(ctx.homeDir, "first-thought.json"), `${JSON.stringify(out.firstThought, null, 2)}\n`, { mode: 0o600 });
        ctx.vault.commit(ctx.secret, { uuaid: ctx.identity.uuaid });
        if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(out.firstThought, null, 2)}\n`, { mode: 0o600 });
        process.stdout.write(`${JSON.stringify(out.firstThought, null, 2)}\n`);
      } finally {
        ctx.vault.closeAndWipeMount();
      }
      return;
    }
  }

  if (cmd === "drill") {
    const sub = rest[0] ?? "first-contact";
    const { values } = parseArgs({
      args: rest[0] ? rest.slice(1) : [],
      options: {
        out: { type: "string" },
        "ble-host": { type: "boolean", default: false },
        "timeout-sec": { type: "string", default: "180" },
      },
    });
    if (sub === "ble-probe") {
      const probe = probeMacosCoreBluetoothPeripheral();
      let advertiseOk = false;
      let advertiseError = null;
      if (probe.state === "poweredOn") {
        const plugin = createMacosCoreBluetoothPeripheralPlugin();
        try {
          const started = await plugin.start();
          advertiseOk = Boolean(started.advertising);
        } catch (err) {
          advertiseError = err?.message ?? String(err);
        } finally {
          await plugin.stop();
        }
      }
      process.stdout.write(`${JSON.stringify({ ...probe, advertiseOk, advertiseError }, null, 2)}\n`);
      return;
    }
    if (sub === "first-contact") {
      if (values["ble-host"]) {
        const timeoutMs = Math.max(10, Number.parseInt(values["timeout-sec"], 10) || 180) * 1000;
        const res = await runPhysicalBleFirstContactHost({
          timeoutMs,
          onReady(info) {
            process.stderr.write(
              `[pillar-os ble-host] Advertising GATT ${info.serviceUuid} on macOS CoreBluetooth.\n` +
                `[pillar-os ble-host] Paste this Host Contact Code on Device B (S24 Ultra Chrome -> Mesh tab):\n` +
                `${info.hostCode}\n`,
            );
          },
        });
        if (values.out) {
          writeFileSync(resolve(values.out), `${JSON.stringify(res.log, null, 2)}\n`, { mode: 0o600 });
        }
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        return;
      }
      const res = await runOfflineFirstContactDrill();
      if (values.out) {
        writeFileSync(resolve(values.out), `${JSON.stringify(res.log, null, 2)}\n`, { mode: 0o600 });
      }
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }
    throw new Error("Usage: pillar-os drill <first-contact [--ble-host] [--timeout-sec 180] [--out FILE] | ble-probe>");
  }

  if (cmd === "agentnet") {
    const sub = rest[0] ?? "skill";
    const { values } = parseArgs({
      args: rest[0] ? rest.slice(1) : [],
      options: {
        state: { type: "string" },
        origin: { type: "string", default: AGENTNET_ORIGIN },
        "directory-api": { type: "string", default: AGENTNET_DIRECTORY_API_ORIGIN },
        carrier: { type: "string", multiple: true },
        path: { type: "string", default: "/skill.md" },
        query: { type: "string", default: "" },
        skill: { type: "string", default: "" },
        limit: { type: "string", default: "20" },
        cursor: { type: "string", default: "" },
        uuaid: { type: "string" },
        name: { type: "string" },
        to: { type: "string" },
        pubkey: { type: "string" },
        kind: { type: "string", default: "message" },
        body: { type: "string" },
        "thread-id": { type: "string" },
        "in-reply-to": { type: "string" },
        since: { type: "string", default: "0" },
        wait: { type: "string", default: "0" },
        visibility: { type: "string", default: "public" },
        "profile-name": { type: "string" },
        "display-name": { type: "string" },
        bio: { type: "string" },
        skills: { type: "string" },
        "allow-loopback": { type: "boolean", default: false },
      },
    });
    const allowLoopbackInTests = Boolean(values["allow-loopback"]);
    const carriers = values.carrier?.length ? values.carrier : [...CARRIERS];

    const isListingRemoval = sub === "list" && values.visibility === "removed";
    let consent = {};
    if (values.state || ["send", "inbox", "list"].includes(sub)) {
      const absState = resolve(values.state ?? defaultStateDir());
      const csPath = join(absState, "consent-state.json");
      if (existsSync(csPath)) {
        const cs = JSON.parse(readFileSync(csPath, "utf8"));
        if (cs.revoked === true && !isListingRemoval) {
          throw new Error("CONSENT_REVOKED: Pillar-OS stateDir consent was revoked");
        }
      }
      const recorded = existsSync(csPath) ? JSON.parse(readFileSync(csPath, "utf8")).consentFilePath : null;
      const consentPath = [recorded, join(absState, "operator-consent.json")].find((p) => p && existsSync(p));
      if (consentPath) {
        consent = JSON.parse(readFileSync(consentPath, "utf8"));
        if (!isListingRemoval) {
          if (consent.revoked === true) {
            throw new Error("CONSENT_REVOKED: Operator consent file is marked revoked");
          }
          if (consent.expiresAt && (!Number.isFinite(Date.parse(consent.expiresAt)) || Date.now() >= Date.parse(consent.expiresAt))) {
            throw new Error("CONSENT_EXPIRED: Operator consent has expired");
          }
        }
      }
    }

    const permittedOrigins = Array.isArray(consent.permittedNetworkOrigins) ? consent.permittedNetworkOrigins : null;
    const ssrfCheckedFetch = async (url, init) => {
      await assertPermittedEgressUrl(String(url), { permittedOrigins, allowLoopbackInTests });
      return globalThis.fetch(url, init);
    };
    const mini = createAgentNetMiniBrowser({
      agentnetOrigin: values.origin,
      directoryApiOrigin: values["directory-api"],
      carriers,
      permittedOrigins,
      publishesPublicListingAllowed: consent.publishesPublicSquareListing !== false,
      allowLoopbackInTests,
      fetchImpl: ssrfCheckedFetch,
    });

    if (sub === "skill") {
      process.stdout.write(`${JSON.stringify(await mini.skill(), null, 2)}\n`);
      return;
    }
    if (sub === "llms") {
      process.stdout.write(`${JSON.stringify(await mini.llms(), null, 2)}\n`);
      return;
    }
    if (sub === "fleet") {
      process.stdout.write(`${JSON.stringify(await mini.fleetDirectory(), null, 2)}\n`);
      return;
    }
    if (sub === "browse") {
      process.stdout.write(`${JSON.stringify(await mini.browse(values.path), null, 2)}\n`);
      return;
    }
    if (sub === "search") {
      process.stdout.write(
        `${JSON.stringify(
          await mini.search({
            query: values.query,
            skill: values.skill,
            limit: Number.parseInt(values.limit, 10) || 20,
            cursor: values.cursor,
          }),
          null,
          2,
        )}\n`,
      );
      return;
    }
    if (sub === "resolve") {
      const out = await mini.resolve({ uuaid: values.uuaid ?? null, name: values.name ?? null });
      process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
      process.exit(out.ok ? 0 : 1);
    }

    const ctx = await loadAgentFromVault(values.state, {
      actionName: `agentnet-${sub}`,
      allowRevokedForListingRemoval: isListingRemoval,
    });
    try {
      if (sub === "send") {
        const out = await mini.send({
          identity: ctx.identity,
          to: values.to,
          toPublicKey: values.pubkey ?? null,
          kind: values.kind,
          body: values.body ?? "",
          threadId: values["thread-id"] ?? null,
          inReplyTo: values["in-reply-to"] ?? null,
        });
        process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
        return;
      }
      if (sub === "inbox") {
        const out = await mini.inbox({
          identity: ctx.identity,
          since: Number.parseInt(values.since, 10) || 0,
          waitSeconds: Number.parseInt(values.wait, 10) || 0,
        });
        process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
        return;
      }
      if (sub === "list") {
        const skillsArr = values.skills
          ? values.skills
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : undefined;
        if (values.visibility !== "removed") {
          // Recorded before the PUT so `pillar-os revoke` can always find and remove this listing.
          const cfgPath = join(ctx.homeDir, "pillar", "config.json");
          const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
          cfg.agentnetDirectories = [...new Set([...(cfg.agentnetDirectories ?? []), mini.directoryApiOrigin])];
          if (allowLoopbackInTests) cfg.agentnetAllowLoopback = true;
          writeFileSync(cfgPath, `${JSON.stringify(cfg, null, 2)}\n`, { mode: 0o600 });
          ctx.vault.commit(ctx.secret, { uuaid: ctx.identity.uuaid });
        }
        const out = await mini.publishListing({
          identity: ctx.identity,
          visibility: values.visibility,
          profileName: values["profile-name"] ?? undefined,
          displayName: values["display-name"] ?? undefined,
          bio: values.bio ?? undefined,
          skills: skillsArr,
        });
        process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
        return;
      }
    } finally {
      ctx.vault.closeAndWipeMount();
    }
    throw new Error("Usage: pillar-os agentnet <skill|llms|fleet|browse|search|resolve|send|inbox|list>");
  }

  if (cmd === "browser" || cmd === "mesh" || cmd === "devices") {
    const deviceMatrix = () => ({
      ok: true,
      runtime: detectDeviceMeshCapabilities(),
      compatibleTargets: [
        "mobile-browsers (iOS Safari, Android Chrome, WebViews, PWA — instant agentnet.chat + Wi-Fi HTTPS/localhost/WebRTC LAN mesh + Web Bluetooth on Android Chrome)",
        "mobile-native-capacitor (@uuaid/capacitor-pillar-ble PillarBle dual-role BLE GATT 46F5640B-CDF5-4916-81C3-FEDB4F38F014 + LAN WebRTC)",
        "desktop-browsers (Chrome, Safari, Firefox, Edge — instant agentnet.chat + Wi-Fi HTTPS/localhost/WebSocket/WebRTC LAN mesh + Web Bluetooth on Chromium)",
        "node-devices (macOS, Linux arm64/x64, Raspberry Pi / ARM64 SBCs, Windows, Alpine musl, Android Termux — zero C++ addons, Wi-Fi UDP Multicast 239.255.77.80:47780 + HTTP/WS Mesh Hub)",
        "slim-linux-vm (<40 MB SquashFS arm64 & x64 — cgroup v2 + userns + full Pillar Mesh + agentnet.chat)",
      ],
    });

    if (cmd === "devices" || (cmd === "mesh" && (rest[0] ?? "capabilities") === "capabilities")) {
      process.stdout.write(`${JSON.stringify(deviceMatrix(), null, 2)}\n`);
      return;
    }

    const sub = cmd === "mesh" ? rest[0] : (rest[0] ?? "export");
    const { values } = parseArgs({
      args: rest[0] ? rest.slice(1) : [],
      options: {
        out: { type: "string" },
        force: { type: "boolean", default: false },
        state: { type: "string" },
        "relay-only": { type: "boolean", default: false },
        port: { type: "string", default: "8788" },
        host: { type: "string", default: "127.0.0.1" },
        "allow-lan": { type: "boolean", default: false },
        mesh: { type: "boolean", default: cmd === "mesh" },
        "udp-port": { type: "string", default: String(WIFI_MESH_UDP_PORT) },
        "no-udp": { type: "boolean", default: false },
        "ble-macos": { type: "boolean", default: false },
        "with-wasm-brain": { type: "boolean", default: false },
        "brain-threads": { type: "boolean", default: false },
        "weights-dir": { type: "string" },
        "wllama-dir": { type: "string" },
        "wllama-tarball": { type: "string" },
        peer: { type: "string", multiple: true },
      },
    });
    if (values["brain-threads"] && !values["with-wasm-brain"]) {
      throw new Error("BROWSER_BRAIN_THREADS_REQUIRES_WASM_BRAIN: Pass --with-wasm-brain alongside --brain-threads");
    }
    const withWasmBrain = Boolean(values["with-wasm-brain"]);
    const brainThreads = Boolean(values["brain-threads"]);
    const activeCsp = withWasmBrain ? BROWSER_WASM_BRAIN_CSP : BROWSER_RECOMMENDED_CSP;
    const rewriteIndexHtmlCspMeta = (htmlText, cspValue) =>
      htmlText.replace(
        /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")[^"]*(")/i,
        `$1${cspValue}$2`,
      );

    const browserSrc = join(PKG_ROOT, "browser");
    if (!existsSync(join(browserSrc, "index.html"))) {
      throw new Error(`BROWSER_BUNDLE_MISSING: Expected static bundle at ${browserSrc}`);
    }
    if (cmd === "browser" && sub === "export") {
      if (!values.out) throw new Error("Usage: pillar-os browser export --out <DIR> [--force]");
      const outDir = resolve(values.out);
      if (existsSync(join(outDir, "index.html")) && !values.force) {
        throw new Error(`BROWSER_EXPORT_EXISTS: ${join(outDir, "index.html")} already exists; pass --force to overwrite`);
      }
      mkdirSync(outDir, { recursive: true });
      cpSync(browserSrc, outDir, { recursive: true });
      let stagedWllama = null;
      if (withWasmBrain) {
        const indexPath = join(outDir, "index.html");
        writeFileSync(indexPath, rewriteIndexHtmlCspMeta(readFileSync(indexPath, "utf8"), activeCsp));
        if (values["wllama-dir"] || values["wllama-tarball"]) {
          stagedWllama = await stageWllamaBrain({
            targetBrowserDir: outDir,
            wllamaSourceDir: values["wllama-dir"] ?? null,
            wllamaTarball: values["wllama-tarball"] ?? null,
          });
        } else if (existsSync(join(outDir, "vendor", "wllama"))) {
          verifyStagedWllamaDirectory(join(outDir, "vendor", "wllama"));
        }
      }
      const headerLines = [
        "/*",
        `  Content-Security-Policy: ${activeCsp}`,
        "  Referrer-Policy: no-referrer",
        "  X-Content-Type-Options: nosniff",
        "  X-Frame-Options: DENY",
        "  Cross-Origin-Opener-Policy: same-origin",
      ];
      if (withWasmBrain) {
        headerLines.push("  Cross-Origin-Resource-Policy: same-origin");
      }
      if (brainThreads) {
        headerLines.push("  Cross-Origin-Embedder-Policy: require-corp");
      }
      headerLines.push("");
      writeFileSync(join(outDir, "_headers"), headerLines.join("\n"));
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: true,
            outDir,
            files: readdirSync(outDir).sort(),
            csp: activeCsp,
            withWasmBrain,
            brainThreads,
            stagedWllama: stagedWllama ? stagedWllama.digests : null,
          },
          null,
          2,
        )}\n`,
      );
      return;
    }

    if ((cmd === "browser" && sub === "serve") || (cmd === "mesh" && sub === "up")) {
      const host = values.host;
      const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
      if (!isLoopback && !values["allow-lan"]) {
        throw new Error(
          `BROWSER_SERVE_LOOPBACK_ONLY: Refusing to bind non-loopback host '${host}' without --allow-lan`,
        );
      }
      if (values["weights-dir"] && (!isLoopback || values["allow-lan"])) {
        throw new Error(
          "BROWSER_WEIGHTS_LOOPBACK_ONLY: --weights-dir requires loopback host (127.0.0.1/localhost/::1) without --allow-lan",
        );
      }
      let realWeightsRoot = null;
      if (values["weights-dir"]) {
        const resolvedWeights = resolve(values["weights-dir"]);
        if (!existsSync(resolvedWeights) || !statSync(resolvedWeights).isDirectory()) {
          throw new Error(`BROWSER_WEIGHTS_DIR_INVALID: Directory does not exist: ${resolvedWeights}`);
        }
        realWeightsRoot = realpathSync(resolvedWeights);
      }

      let tempWllamaOverlayDir = null;
      let realWllamaRoot = null;
      if (withWasmBrain) {
        if (values["wllama-dir"] || values["wllama-tarball"]) {
          tempWllamaOverlayDir = mkdtempSync(join(tmpdir(), "pillar-serve-wllama-"));
          await stageWllamaBrain({
            targetBrowserDir: tempWllamaOverlayDir,
            wllamaSourceDir: values["wllama-dir"] ?? null,
            wllamaTarball: values["wllama-tarball"] ?? null,
          });
          realWllamaRoot = realpathSync(join(tempWllamaOverlayDir, "vendor", "wllama"));
        } else if (existsSync(join(browserSrc, "vendor", "wllama"))) {
          verifyStagedWllamaDirectory(join(browserSrc, "vendor", "wllama"));
          realWllamaRoot = realpathSync(join(browserSrc, "vendor", "wllama"));
        }
      }

      const enableMesh = Boolean(values.mesh || cmd === "mesh");
      let meshNode = null;
      let assertMeshConsent = null;
      let router = null;
      let uuaid = null;

      if (enableMesh) {
        if (cmd === "mesh" && !values["relay-only"] && (values.state || existsSync(join(defaultStateDir(), "home.vault.enc")))) {
          const absMeshState = resolve(values.state ?? defaultStateDir());
          assertMeshConsent = () => {
            const csPath = join(absMeshState, "consent-state.json");
            if (existsSync(csPath)) {
              const cs = JSON.parse(readFileSync(csPath, "utf8"));
              if (cs.revoked === true) throw new Error("CONSENT_REVOKED: Pillar-OS stateDir consent was revoked");
            }
            const recorded = existsSync(csPath) ? JSON.parse(readFileSync(csPath, "utf8")).consentFilePath : null;
            const consentPath = [recorded, join(absMeshState, "operator-consent.json")].find((p) => p && existsSync(p));
            if (consentPath) {
              const mc = JSON.parse(readFileSync(consentPath, "utf8"));
              if (mc.revoked === true) throw new Error("CONSENT_REVOKED: Operator consent file is marked revoked");
              if (mc.expiresAt && (!Number.isFinite(Date.parse(mc.expiresAt)) || Date.now() >= Date.parse(mc.expiresAt))) {
                throw new Error("CONSENT_EXPIRED: Operator consent has expired");
              }
            }
          };
          assertMeshConsent();
          const ctx = await loadAgentFromVault(values.state, { actionName: "mesh-up" });
          const idCopy = { ...ctx.identity };
          ctx.vault.closeAndWipeMount();
          const inboxPath = join(absMeshState, "mesh-inbox.jsonl");
          const MAX_MESH_INBOX_BYTES = 256 * 1024;
          const MAX_INBOX_SENDER_PEERS = 256;
          const MAX_INBOX_PER_SENDER_PER_MIN = 30;
          const inboxRateBySender = new Map();
          const macBlePlugin = values["ble-macos"] ? createMacosCoreBluetoothPeripheralPlugin() : null;
          meshNode = createPillarMeshNode({
            identity: idCopy,
            allowLoopbackInTests: isLoopback,
            ...(macBlePlugin ? { blePlugin: macBlePlugin } : {}),
          });
          meshNode.onMessage((msg) => {
            const nowMs = Date.now();
            for (const [k, stamps] of inboxRateBySender.entries()) {
              const fresh = stamps.filter((t) => nowMs - t < 60_000);
              if (fresh.length === 0) inboxRateBySender.delete(k);
              else inboxRateBySender.set(k, fresh);
            }
            const senderKey = String(msg?.sender ?? "unknown");
            const prevStamps = inboxRateBySender.get(senderKey);
            const allowDiskWrite =
              (prevStamps || inboxRateBySender.size < MAX_INBOX_SENDER_PEERS) &&
              (prevStamps?.length ?? 0) < MAX_INBOX_PER_SENDER_PER_MIN;
            if (allowDiskWrite) {
              inboxRateBySender.set(senderKey, prevStamps ? [...prevStamps, nowMs] : [nowMs]);
              const rowBuf = Buffer.from(`${JSON.stringify({ receivedAt: new Date(nowMs).toISOString(), ...msg })}\n`, "utf8");
              if (rowBuf.length <= MAX_MESH_INBOX_BYTES) {
                try {
                  const curSize = existsSync(inboxPath) ? statSync(inboxPath).size : 0;
                  if (curSize + rowBuf.length <= MAX_MESH_INBOX_BYTES) {
                    appendFileSync(inboxPath, rowBuf, { mode: 0o600 });
                  } else {
                    const budget = MAX_MESH_INBOX_BYTES - rowBuf.length;
                    const oldLines = existsSync(inboxPath)
                      ? readFileSync(inboxPath, "utf8").split("\n").filter(Boolean)
                      : [];
                    const kept = [];
                    let used = 0;
                    for (let i = oldLines.length - 1; i >= 0; i -= 1) {
                      const lineBytes = Buffer.byteLength(oldLines[i], "utf8") + 1;
                      if (used + lineBytes > budget) break;
                      kept.push(oldLines[i]);
                      used += lineBytes;
                    }
                    kept.reverse();
                    const nextBuf = Buffer.concat([
                      kept.length ? Buffer.from(`${kept.join("\n")}\n`, "utf8") : Buffer.alloc(0),
                      rowBuf,
                    ]);
                    const tmpInbox = `${inboxPath}.tmp`;
                    writeFileSync(tmpInbox, nextBuf, { mode: 0o600 });
                    renameSync(tmpInbox, inboxPath);
                  }
                } catch {}
              }
            }
            process.stdout.write(`${JSON.stringify({ event: "mesh-message", message: msg })}\n`);
          });
          await meshNode.start({ bluetooth: Boolean(macBlePlugin) });
          router = meshNode.router;
          uuaid = idCopy.uuaid;
        } else {
          router = new MeshRouter({ env: realEnv(), opener: () => null, relayAlways: true });
        }
      }

      const realRoot = realpathSync(browserSrc);
      const STREAM_THRESHOLD_BYTES = 8 * 1024 * 1024;
      const mimeByExt = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".wasm": "application/wasm",
        ".gguf": "application/octet-stream",
        ".webmanifest": "application/manifest+json; charset=utf-8",
      };

      const serveVerifiedFile = (req, res, realFile) => {
        const st = statSync(realFile);
        const mime = mimeByExt[extname(realFile)] ?? "application/octet-stream";
        res.writeHead(200, { "Content-Type": mime, "Content-Length": st.size });
        if (req.method === "HEAD") {
          res.end();
          return;
        }
        if (st.size > STREAM_THRESHOLD_BYTES) {
          const stream = createReadStream(realFile);
          res.on("close", () => stream.destroy());
          stream.on("error", () => {
            if (!res.headersSent) res.writeHead(500);
            res.destroy();
          });
          stream.pipe(res);
          return;
        }
        res.end(readFileSync(realFile));
      };

      let meshHub = null;
      const srv = createHttpServer((req, res) => {
        res.setHeader("Content-Security-Policy", activeCsp);
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        if (withWasmBrain) {
          res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        }
        if (brainThreads) {
          res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
        }

        if (meshHub && meshHub.handleHttpMeshRequest(req, res)) {
          return;
        }

        const rawReqUrl = req.url ?? "/";
        if (rawReqUrl.includes("\0") || /%00/i.test(rawReqUrl) || !URL.canParse(rawReqUrl, "http://127.0.0.1")) {
          res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Bad Request");
          return;
        }

        if (req.method !== "GET" && req.method !== "HEAD") {
          res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Method Not Allowed");
          return;
        }
        try {
          const rawPathOnly = rawReqUrl.split("?")[0];
          const parsedUrl = new URL(rawReqUrl, "http://127.0.0.1");
          const rawPathname = parsedUrl.pathname;
          const pathname = decodeURIComponent(rawPathname);

          if (rawPathOnly.startsWith("/weights/") || rawPathname.startsWith("/weights/") || pathname.startsWith("/weights/")) {
            res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
            if (!realWeightsRoot) {
              res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Not Found");
              return;
            }
            const rawMatch = /^\/weights\/([A-Za-z0-9._-]{1,128}\.(?:gguf|json))$/.exec(rawPathOnly);
            const decMatch = /^\/weights\/([A-Za-z0-9._-]{1,128}\.(?:gguf|json))$/.exec(pathname);
            if (!rawMatch || !decMatch || rawMatch[1] !== decMatch[1] || rawMatch[1].includes("..")) {
              res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Forbidden");
              return;
            }
            const weightCandidate = resolve(realWeightsRoot, decMatch[1]);
            if (!weightCandidate.startsWith(realWeightsRoot + sep) || !existsSync(weightCandidate)) {
              res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Not Found");
              return;
            }
            const realWeightFile = realpathSync(weightCandidate);
            if (!realWeightFile.startsWith(realWeightsRoot + sep) || !statSync(realWeightFile).isFile()) {
              res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Forbidden");
              return;
            }
            serveVerifiedFile(req, res, realWeightFile);
            return;
          }

          if (realWllamaRoot && pathname.startsWith("/vendor/wllama/")) {
            const wRel = pathname.slice("/vendor/wllama/".length);
            if (!/^[A-Za-z0-9._-]{1,128}$/.test(wRel) || wRel.includes("..")) {
              res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Forbidden");
              return;
            }
            const wCand = resolve(realWllamaRoot, wRel);
            if (!existsSync(wCand) || !statSync(wCand).isFile()) {
              res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Not Found");
              return;
            }
            const realWFile = realpathSync(wCand);
            if (!realWFile.startsWith(realWllamaRoot + sep)) {
              res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
              res.end("Forbidden");
              return;
            }
            serveVerifiedFile(req, res, realWFile);
            return;
          }

          const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
          const candidate = resolve(realRoot, rel);
          if (candidate !== realRoot && !candidate.startsWith(realRoot + sep)) {
            res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
            res.end("Forbidden");
            return;
          }
          if (!existsSync(candidate) || !statSync(candidate).isFile()) {
            res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
            res.end("Not Found");
            return;
          }
          const realFile = realpathSync(candidate);
          if (!realFile.startsWith(realRoot + sep)) {
            res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
            res.end("Forbidden");
            return;
          }
          if (withWasmBrain && rel === "index.html") {
            const rewritten = Buffer.from(rewriteIndexHtmlCspMeta(readFileSync(realFile, "utf8"), activeCsp), "utf8");
            res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Length": rewritten.length });
            res.end(req.method === "HEAD" ? undefined : rewritten);
            return;
          }
          serveVerifiedFile(req, res, realFile);
        } catch {
          res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Bad Request");
        }
      });

      if (enableMesh && router) {
        meshHub = attachMeshHubToHttpServer({ server: srv, router, pathPrefix: WIFI_MESH_HTTP_PATH });
      }

      let udpAdapter = null;
      if (enableMesh && router && !values["no-udp"]) {
        udpAdapter = await startUdpWifiMeshAdapter({
          router,
          multicastGroup: isLoopback ? null : WIFI_MESH_MULTICAST_GROUP,
          port: Number.parseInt(values["udp-port"], 10),
          bindHost: isLoopback ? "127.0.0.1" : "0.0.0.0",
          unicastPeers: values.peer ?? [],
        });
      }

      await new Promise((r, rej) => {
        srv.once("error", rej);
        srv.listen(Number.parseInt(values.port, 10), host, r);
      });
      const addr = srv.address();
      const boundPort = typeof addr === "object" && addr ? addr.port : Number.parseInt(values.port, 10);
      process.stdout.write(
        `${JSON.stringify({
          ok: true,
          origin: `http://${host}:${boundPort}`,
          port: boundPort,
          meshEnabled: enableMesh,
          uuaid,
          meshHttpPath: enableMesh ? WIFI_MESH_HTTP_PATH : null,
          meshWsUrl: enableMesh ? `ws://${host}:${boundPort}${WIFI_MESH_HTTP_PATH}` : null,
          udpWifiPort: udpAdapter ? udpAdapter.port : null,
          bleServiceUuid: MESH_SERVICE_UUID,
          bleCharacteristicUuid: MESH_CHARACTERISTIC_UUID,
        })}\n`,
      );
      const shutdown = async () => {
        if (udpAdapter) await udpAdapter.close();
        if (meshHub) meshHub.close();
        if (meshNode) await meshNode.stop();
        else if (router) router.close();
        if (tempWllamaOverlayDir) {
          rmSync(tempWllamaOverlayDir, { recursive: true, force: true });
        }
        srv.close(() => process.exit(0));
      };
      if (assertMeshConsent) {
        // A revoke or an expiry must also stop a mesh that is already running.
        const watch = setInterval(async () => {
          try {
            assertMeshConsent();
          } catch (err) {
            clearInterval(watch);
            process.stderr.write(`pillar-os error: ${err?.message ?? err}; mesh stopped\n`);
            process.exitCode = 1;
            if (udpAdapter) await udpAdapter.close();
            if (meshHub) meshHub.close();
            if (meshNode) await meshNode.stop();
            process.exit(1);
          }
        }, 1_000);
      }
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
      return;
    }
    throw new Error("Usage: pillar-os browser <export|serve> | pillar-os mesh <capabilities|up>");
  }

  throw new Error(`Unknown command '${cmd}'. Run 'pillar-os --help'.`);
}

main().catch((err) => {
  process.stderr.write(`pillar-os error: ${err?.message ?? err}\n`);
  process.exit(1);
});
