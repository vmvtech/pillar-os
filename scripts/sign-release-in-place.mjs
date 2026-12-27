#!/usr/bin/env node
/**
 * sign-release-in-place.mjs — Offline in-place release signer for Pillar-OS 0.2.2.
 *
 * Re-signs ONLY `manifest.json` and `release-statement.json` inside the reviewed
 * `arm64`, `x64`, and `.tgz` (`host-body/`) bundles without running Docker or
 * touching `boot/vmlinuz`, `boot/initramfs.cpio.xz`, `rootfs.squashfs`, or any
 * package source file. Runs `matchSignedRelease` before writing outputs.
 *
 * Usage:
 *   node scripts/sign-release-in-place.mjs \
 *     --release-seed-file ~/.pillar-release-keys/pillar-os-release.seed \
 *     --reviewed-dir <dir-with-3-reviewed-files> \
 *     [--out-dir releases/signed] \
 *     [--apply-workspace]
 */
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { keyPairFromSeedHex, sha256File } from "../src/crypto.mjs";
import { buildSignedManifest, buildSignedReleaseStatement, scanForBakedKeys, verifySelfManifest } from "../src/manifest.mjs";
import { KNOWN_TEST_SIGNER_PUBKEYS, matchSignedRelease, PINNED_REVIEWED_ARCHIVES } from "./match-signed-release.mjs";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(PKG_ROOT, "..");

const { values } = parseArgs({
  options: {
    "release-seed-file": { type: "string" },
    "reviewed-dir": { type: "string" },
    "out-dir": { type: "string", default: join(PKG_ROOT, "releases", "signed") },
    "apply-workspace": { type: "boolean", default: false },
    "fast-xz": { type: "boolean", default: false },
    "allow-temp-seed-for-test": { type: "boolean", default: false },
  },
});

function runSh(script, ...positional) {
  const res = spawnSync("sh", ["-c", script, "sh", ...positional], { encoding: "utf8" });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`Command failed (${res.status}): ${res.stderr || res.stdout}`);
  }
  return res.stdout.trim();
}

function loadReleaseKeys(seedFileArg, { allowTempSeed = false } = {}) {
  if (!seedFileArg) {
    throw new Error("Missing required --release-seed-file <path>");
  }
  const abs = resolve(seedFileArg);
  if (!existsSync(abs)) {
    throw new Error(`Release seed file not found: ${abs}`);
  }
  const lst = lstatSync(abs);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`Release seed file must be a regular non-symlink file: ${abs}`);
  }
  const mode = lst.mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(`Release seed file ${abs} has insecure permissions 0${mode.toString(8)} (require 0600 or 0400)`);
  }
  const realSeed = realpathSync(abs);
  const realPkg = realpathSync(PKG_ROOT);
  const realRepo = existsSync(join(REPO_ROOT, ".git")) ? realpathSync(REPO_ROOT) : realPkg;
  if (realSeed === realPkg || realSeed.startsWith(`${realPkg}/`) || realSeed === realRepo || realSeed.startsWith(`${realRepo}/`)) {
    throw new Error(`Release seed file must reside outside the repository (${realRepo})`);
  }
  if (!allowTempSeed) {
    const sysTmp = realpathSync(tmpdir());
    if (realSeed.startsWith("/tmp/") || realSeed.startsWith("/private/tmp/") || realSeed.startsWith(`${sysTmp}/`)) {
      throw new Error("Refusing release seed stored in temporary directory; store it in a persistent 0700 path (e.g. ~/.pillar-release-keys/)");
    }
  }
  const rawBuf = readFileSync(realSeed);
  try {
    const seedHex = rawBuf.toString("utf8").trim();
    const kp = keyPairFromSeedHex(seedHex);
    if (KNOWN_TEST_SIGNER_PUBKEYS.includes(kp.publicKeyHex.toLowerCase())) {
      throw new Error("Refusing to sign release with a known ephemeral test key");
    }
    return kp;
  } finally {
    rawBuf.fill(0);
  }
}

async function signFolderInPlace(dir, releaseKeys) {
  const oldManifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  const oldStatementPath = join(dir, "release-statement.json");
  const oldStatement = existsSync(oldStatementPath) ? JSON.parse(readFileSync(oldStatementPath, "utf8")) : null;
  const floorSeq = Number.isInteger(oldStatement?.minPermittedBuildSeq)
    ? oldStatement.minPermittedBuildSeq
    : 1;
  rmSync(join(dir, "manifest.json"));

  const releaseStatement = buildSignedReleaseStatement({
    minPermittedBuildSeq: floorSeq,
    revokedBuildSeqs: [],
    trustedReleaseKeys: [releaseKeys.publicKeyHex],
    signerSeedHex: releaseKeys.seedHex,
    signerPublicKeyHex: releaseKeys.publicKeyHex,
  });
  writeFileSync(join(dir, "release-statement.json"), `${JSON.stringify(releaseStatement, null, 2)}\n`);

  const scan = scanForBakedKeys(dir);
  if (!scan.ok) {
    throw new Error(`Zero-baked-keys scan failed on ${dir}: ${JSON.stringify(scan.findings)}`);
  }

  const artifactPaths = Object.fromEntries(
    Object.entries(oldManifest.artifacts).map(([slot, meta]) => [slot, meta.path]),
  );

  const manifest = await buildSignedManifest({
    imageDir: dir,
    version: oldManifest.version,
    buildSeq: oldManifest.buildSeq,
    arch: oldManifest.arch,
    kernelCmdline: oldManifest.kernelCmdline,
    artifactPaths,
    rootfsContentsSha256: oldManifest.rootfsContentsSha256 ?? null,
    permittedFiles: scan.observedHashes,
    noBakedKeysProof: scan,
    signerSeedHex: releaseKeys.seedHex,
    signerPublicKeyHex: releaseKeys.publicKeyHex,
    ephemeralTestSigner: false,
  });
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);

  const verified = await verifySelfManifest(join(dir, "manifest.json"), dir, {
    trustedReleaseKeys: [releaseKeys.publicKeyHex],
    releaseStatement,
    expectedKernelCmdline: oldManifest.kernelCmdline,
    strictFileInventory: true,
  });
  if (!verified.ok) {
    throw new Error(`In-place manifest self-check failed (${verified.code}: ${verified.reason})`);
  }
  return manifest;
}

async function main() {
  if (!values["reviewed-dir"]) {
    throw new Error("Missing required --reviewed-dir <dir> holding the 3 SHA-256-pinned reviewed 0.2.2 archives");
  }
  const reviewedDir = resolve(values["reviewed-dir"]);
  const outDir = resolve(values["out-dir"]);
  if (reviewedDir === outDir) {
    throw new Error("--out-dir must be distinct from --reviewed-dir so reviewed archives stay untouched");
  }

  for (const [name, pin] of Object.entries(PINNED_REVIEWED_ARCHIVES)) {
    const p = join(reviewedDir, name);
    if (!existsSync(p)) throw new Error(`Missing reviewed archive: ${p}`);
    const actual = await sha256File(p);
    if (actual.sha256 !== pin.archiveSha256) {
      throw new Error(`Reviewed archive ${name} SHA-256 mismatch (${actual.sha256} !== ${pin.archiveSha256})`);
    }
  }

  const releaseKeys = loadReleaseKeys(values["release-seed-file"], {
    allowTempSeed: values["allow-temp-seed-for-test"],
  });

  const scratch = mkdtempSync(join(tmpdir(), "pillar-os-sign-"));
  chmodSync(scratch, 0o700);
  const stageExtract = join(scratch, "extract");
  const stageOut = join(scratch, "out");
  mkdirSync(stageExtract, { mode: 0o700 });
  mkdirSync(stageOut, { mode: 0o700 });

  try {
    const builds = [];
    for (const arch of ["arm64", "x64"]) {
      const folder = `pillar-os-0.2.2-linux-${arch}`;
      const archiveName = `${folder}.tar.xz`;
      runSh('tar -xf "$1" -C "$2"', join(reviewedDir, archiveName), stageExtract);
      const manifest = await signFolderInPlace(join(stageExtract, folder), releaseKeys);

      const xzCmd = values["fast-xz"]
        ? "xz -T2 --check=crc32 -0"
        : "xz -T2 --check=crc32 --lzma2=preset=6";
      const outArchive = join(stageOut, archiveName);
      runSh(
        `cd "$1" && tar -cf - "$2/manifest.json" "$2/release-statement.json" "$2/boot/initramfs.cpio.xz" "$2/boot/vmlinuz" "$2/rootfs.squashfs" | ${xzCmd} > "$3"`,
        stageExtract,
        folder,
        outArchive,
      );
      const { sha256, size } = await sha256File(outArchive);
      builds.push({
        arch,
        buildSeq: manifest.buildSeq,
        archiveName,
        sizeBytes: size,
        sizeMb: Number((size / 1e6).toFixed(2)),
        archiveSha256: sha256,
        imageSha256: manifest.imageSha256,
        rootfsContentsSha256: manifest.rootfsContentsSha256,
        kernelCmdline: manifest.kernelCmdline,
        signerPublicKey: manifest.signerPublicKey,
        signerKeyId: manifest.signerKeyId,
        ephemeralTestSigner: false,
        artifacts: manifest.artifacts,
      });
    }

    runSh('tar -xf "$1" -C "$2"', join(reviewedDir, "uuaid-pillar-os-0.2.2.tgz"), stageExtract);
    const hostBodyManifest = await signFolderInPlace(join(stageExtract, "package", "host-body"), releaseKeys);
    runSh('cd "$1/package" && npm pack --ignore-scripts --pack-destination "$2" >/dev/null 2>&1', stageExtract, stageOut);
    const tgzInfo = await sha256File(join(stageOut, "uuaid-pillar-os-0.2.2.tgz"));
    if (builds.some((b) => b.buildSeq !== hostBodyManifest.buildSeq)) {
      throw new Error("Signed bundles do not share one buildSeq");
    }

    const sumsLines = [
      ...builds.map((b) => `${b.archiveSha256}  ${b.archiveName}`),
      `${tgzInfo.sha256}  uuaid-pillar-os-0.2.2.tgz`,
    ];
    writeFileSync(join(stageOut, "SHA256SUMS"), `${sumsLines.join("\n")}\n`);
    writeFileSync(
      join(stageOut, "RELEASE-METADATA.json"),
      `${JSON.stringify(
        {
          version: "0.2.2",
          buildSeq: hostBodyManifest.buildSeq,
          signingMode: "in-place-no-rebuild",
          signerPublicKey: releaseKeys.publicKeyHex,
          signerKeyId: builds[0].signerKeyId,
          ephemeralTestSigner: false,
          npmTarball: {
            archiveName: "uuaid-pillar-os-0.2.2.tgz",
            sizeBytes: tgzInfo.size,
            archiveSha256: tgzInfo.sha256,
            hostBodyImageSha256: hostBodyManifest.imageSha256,
          },
          builds,
        },
        null,
        2,
      )}\n`,
    );

    const preMatch = await matchSignedRelease({
      reviewedDir,
      signedDir: stageOut,
      ownerPublicKeyHex: releaseKeys.publicKeyHex,
    });
    if (!preMatch.ok) {
      throw new Error(`Signed output failed match gate before write: ${preMatch.errors.join("; ")}`);
    }

    mkdirSync(outDir, { recursive: true });
    for (const f of [
      "pillar-os-0.2.2-linux-arm64.tar.xz",
      "pillar-os-0.2.2-linux-x64.tar.xz",
      "uuaid-pillar-os-0.2.2.tgz",
      "SHA256SUMS",
      "RELEASE-METADATA.json",
    ]) {
      cpSync(join(stageOut, f), join(outDir, f));
    }

    if (values["apply-workspace"]) {
      const releasesRoot = join(PKG_ROOT, "releases");
      mkdirSync(releasesRoot, { recursive: true });
      for (const arch of ["arm64", "x64"]) {
        const folder = `pillar-os-0.2.2-linux-${arch}`;
        cpSync(join(stageOut, `${folder}.tar.xz`), join(releasesRoot, `${folder}.tar.xz`));
        if (existsSync(join(releasesRoot, folder))) {
          cpSync(join(stageExtract, folder, "manifest.json"), join(releasesRoot, folder, "manifest.json"));
          cpSync(join(stageExtract, folder, "release-statement.json"), join(releasesRoot, folder, "release-statement.json"));
        }
      }
      cpSync(join(stageOut, "SHA256SUMS"), join(releasesRoot, "SHA256SUMS"));
      cpSync(join(stageOut, "RELEASE-METADATA.json"), join(releasesRoot, "RELEASE-METADATA.json"));
      cpSync(join(stageOut, "uuaid-pillar-os-0.2.2.tgz"), join(PKG_ROOT, "uuaid-pillar-os-0.2.2.tgz"));
      cpSync(join(stageExtract, "package", "host-body", "manifest.json"), join(PKG_ROOT, "host-body", "manifest.json"));
      cpSync(
        join(stageExtract, "package", "host-body", "release-statement.json"),
        join(PKG_ROOT, "host-body", "release-statement.json"),
      );

      const postMatch = await matchSignedRelease({
        reviewedDir,
        signedDir: outDir,
        ownerPublicKeyHex: releaseKeys.publicKeyHex,
        workspaceHostBodyDir: join(PKG_ROOT, "host-body"),
      });
      if (!postMatch.ok) {
        throw new Error(`Workspace post-apply match check failed: ${postMatch.errors.join("; ")}`);
      }
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          match: "MATCH",
          ephemeralTestSigner: false,
          signerKeyId: builds[0].signerKeyId,
          signerPublicKey: releaseKeys.publicKeyHex,
          outDir,
          workspaceApplied: values["apply-workspace"],
          sha256: {
            arm64: builds[0].archiveSha256,
            x64: builds[1].archiveSha256,
            tgz: tgzInfo.sha256,
          },
        },
        null,
        2,
      ),
    );
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`[pillar-os sign-in-place] FAILED: ${err?.message ?? err}`);
  process.exit(1);
});
