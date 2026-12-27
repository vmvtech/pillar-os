#!/usr/bin/env node
/**
 * match-signed-release.mjs — Verify that an in-place release-signed Pillar-OS 0.1.0
 * bundle matches the exact reviewed inner binaries and package tree, differing ONLY
 * in outer Ed25519 release signatures (`manifest.json` + `release-statement.json`).
 *
 * Usage:
 *   node scripts/match-signed-release.mjs --reviewed-dir <dir> --signed-dir <dir> --owner-pubkey <64-hex> [--check-workspace-host-body <dir>]
 *   node scripts/match-signed-release.mjs <reviewedDir> <signedDir> <ownerPublicKeyHex>
 */
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isStrictEd25519PublicKey, sha256Hex } from "../src/crypto.mjs";
import { verifySelfManifest } from "../src/manifest.mjs";

export const TEST_SIGNER_PUBKEY = "d24c3169754378e3f194f62705ccc309a219b3fc5c7fc22842e2d3e68b0ae45d";
export const KNOWN_TEST_SIGNER_PUBKEYS = Object.freeze([
  TEST_SIGNER_PUBKEY,
  "637e7bd05212db5222ec497d9f07619a5d3df1cf9078bf06c08a94a017b3773c",
  "d72b92eb13d376b4e81432e2fee8ce7d0b32ec9b863f9b3f65c5ca9386aa6c08",
  "bff13c673f2af44ee2d9f1c703619b62cf68f7f41fbd244d09a4403ba75fff46",
  "cc517bb933910796fe7c5f573bddb843a22068d040f882d1085d3b62b2d01f35",
  "fb705a796db5c5d905f7bcd8c429c788fb612b07773066504706175360a1e09e",
  "f0f44c90234c4c5d46a6c74248c753e1b4dbd24198c7a8673cd368cc24633b1d",
]);

export const PINNED_REVIEWED_ARCHIVES = {
  "pillar-os-0.1.0-linux-arm64.tar.xz": {
    archiveSha256: "c88db6a5f5562769c491ed967b7a60c461c1bed307bc0444a9ab81cc0edf3b0c",
    imageSha256: "ec85ef71e7d28f011c08eb1fab7c5cefce5e8bbd8a0fa5f2f9ef82e1efb75e67",
    rootfsContentsSha256: "e563186b62c260201000e3a1ad2c3a7f0b2db972473c79d457b0a57c74937f41",
    kernelCmdline: "console=ttyAMA0 rdinit=/init panic=-1 quiet",
    regularFileCount: 5,
    binaries: {
      "boot/vmlinuz": { sha256: "c0d444e8a34629a626a555760cc38d4917198cdb5b162c21c621e908f8c3c8cd", size: 11092480 },
      "boot/initramfs.cpio.xz": { sha256: "737f9cf6ff81b531292455e9f9f5d4e30d475e7d3388387aa598fd64029f0d09", size: 1138084 },
      "rootfs.squashfs": { sha256: "e07eff10d201968da93b94241221c8c5ed5b93c19ba08c2da2950fa57516c47f", size: 24096768 },
    },
  },
  "pillar-os-0.1.0-linux-x64.tar.xz": {
    archiveSha256: "ca9d7fdfc0ffb70b1a2d0eeb13c8d55efb920047c5d96f857390c17d6bc1962e",
    imageSha256: "0723406b1e435b58f13e66ffcda6cd7398ccd5e264090034e4cfa7a27cb404fa",
    rootfsContentsSha256: "09f81f3478bb97609def5b3d60b3cdbad5ccfae5c53932a7f86822c47d4d3fe4",
    kernelCmdline: "console=ttyS0 rdinit=/init panic=-1 quiet",
    regularFileCount: 5,
    binaries: {
      "boot/vmlinuz": { sha256: "d451c18382697c9c004c51b47f3123ad74c3c3cac9eb381768262f6e08bde413", size: 13533696 },
      "boot/initramfs.cpio.xz": { sha256: "a2841110653a1368adf7f28a89e9ccb43ccdc9d0b3bf5d36dff071bf9aa1b762", size: 1322264 },
      "rootfs.squashfs": { sha256: "13e15b6d7f41ad7bad7d79b1db83fc86d8d70c4f83d1a31c465b875ce303cba3", size: 25255936 },
    },
  },
  "uuaid-pillar-os-0.1.0.tgz": {
    archiveSha256: "0cec77dcbeadef18ac22ab9d63bb693d2cc995f92ea1a32a62c04490e9ca5d3a",
    imageSha256: "472aa64e9e6bec385e5a84dc7d4056933a34f56f58945f7787b6450176ebf576",
    regularFileCount: 62,
    nonSignatureTreeSha256: "30367ee0cf033f6feb9328421bac0b4d211b40539f392f59c430c918893730e4",
    binaries: {
      "rootfs-marker": { sha256: "8acb2d32c9c3044b1ca6c1b6eeb03b6ad6343179aab8372d6b8b77bcc2f1f68b", size: 32 },
    },
  },
};

const MANIFEST_MAY_CHANGE = [
  "createdAt",
  "expiresAt",
  "permittedFiles",
  "permittedFilesSha256",
  "ephemeralTestSigner",
  "signerPublicKey",
  "signerKeyId",
  "signature",
];

const STATEMENT_MAY_CHANGE = [
  "issuedAt",
  "expiresAt",
  "trustedReleaseKeys",
  "signerPublicKey",
  "signerKeyId",
  "signature",
];

function shaFileSync(p) {
  return sha256Hex(readFileSync(p));
}

function readJson(p) {
  return JSON.parse(readFileSync(p, "utf8"));
}

function runTar(...args) {
  const r = spawnSync("tar", args, { encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.status !== 0) {
    throw new Error(`tar ${args[0]} failed: ${r.stderr || r.error?.message || r.status}`);
  }
  return r.stdout;
}

function listArchiveEntries(archivePath, errors, label) {
  const lines = runTar("-tvf", archivePath).trim().split("\n").filter(Boolean);
  const parsed = [];
  for (const line of lines) {
    const cols = line.trim().split(/\s+/);
    const modeStr = cols[0] ?? "";
    const entryPath = cols.slice(8).join(" ").replace(/\/+$/, "");
    const typeChar = modeStr[0];
    if (!["-", "d"].includes(typeChar)) {
      errors.push(`${label}: forbidden tar entry type '${typeChar}' on '${entryPath}'`);
    }
    if (!entryPath || entryPath.startsWith("/") || entryPath.split("/").includes("..")) {
      errors.push(`${label}: unsafe tar entry path '${entryPath}'`);
    }
    parsed.push(`${modeStr} ${entryPath}`);
  }
  return parsed.sort();
}

function collectExtractedTree(rootDir, errors, label) {
  const absRoot = resolve(rootDir);
  const files = new Map();
  function walk(dir) {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const rel = relative(absRoot, full).replace(/\\/g, "/");
      const st = lstatSync(full);
      if (st.isSymbolicLink()) {
        errors.push(`${label}: symbolic link forbidden in extracted tree (${rel})`);
        continue;
      }
      if (st.isDirectory()) {
        walk(full);
        continue;
      }
      if (!st.isFile()) {
        errors.push(`${label}: non-regular file forbidden in extracted tree (${rel})`);
        continue;
      }
      const buf = readFileSync(full);
      files.set(rel, {
        sha256: sha256Hex(buf),
        size: buf.length,
        mode: st.mode & 0o777,
      });
    }
  }
  walk(absRoot);
  return files;
}

function withoutKeys(obj, excludedKeys) {
  return JSON.stringify(
    Object.entries(obj)
      .filter(([k]) => !excludedKeys.includes(k))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );
}

function computePackageNonSigTreeSha256(pkgDir) {
  const absPkg = resolve(pkgDir);
  const relPaths = [];
  function walk(dir) {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const st = lstatSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        const rel = `./${relative(absPkg, full).replace(/\\/g, "/")}`;
        if (rel !== "./host-body/manifest.json" && rel !== "./host-body/release-statement.json") {
          relPaths.push({ rel, full });
        }
      }
    }
  }
  walk(absPkg);
  relPaths.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  const shasumLines = relPaths.map(({ rel, full }) => `${shaFileSync(full)}  ${rel}\n`).join("");
  return sha256Hex(Buffer.from(shasumLines, "utf8"));
}

async function checkSignedBundleDir(label, reviewedSubDir, signedSubDir, ownerKey, pin, errors) {
  const rm = readJson(join(reviewedSubDir, "manifest.json"));
  const sm = readJson(join(signedSubDir, "manifest.json"));
  const rs = readJson(join(reviewedSubDir, "release-statement.json"));
  const ss = readJson(join(signedSubDir, "release-statement.json"));

  if (withoutKeys(rm, MANIFEST_MAY_CHANGE) !== withoutKeys(sm, MANIFEST_MAY_CHANGE)) {
    errors.push(`${label}: manifest differs outside signing fields`);
  }
  if (withoutKeys(rs, STATEMENT_MAY_CHANGE) !== withoutKeys(ss, STATEMENT_MAY_CHANGE)) {
    errors.push(`${label}: release-statement differs outside signing fields`);
  }
  const expectedPermitted = {
    ...rm.permittedFiles,
    "release-statement.json": shaFileSync(join(signedSubDir, "release-statement.json")),
  };
  if (withoutKeys(expectedPermitted, []) !== withoutKeys(sm.permittedFiles ?? {}, [])) {
    errors.push(`${label}: permittedFiles differs in more than release-statement.json`);
  }
  if (sm.ephemeralTestSigner !== false) {
    errors.push(`${label}: still marked ephemeralTestSigner`);
  }
  if (sm.buildSeq !== 1 || ss.minPermittedBuildSeq !== 1 || JSON.stringify(ss.revokedBuildSeqs) !== "[]") {
    errors.push(`${label}: unexpected buildSeq or release floor fields`);
  }
  if (sm.imageSha256 !== pin.imageSha256) {
    errors.push(`${label}: imageSha256 mismatch (${sm.imageSha256} !== ${pin.imageSha256})`);
  }
  if (pin.rootfsContentsSha256 && sm.rootfsContentsSha256 !== pin.rootfsContentsSha256) {
    errors.push(`${label}: rootfsContentsSha256 mismatch`);
  }
  if (pin.kernelCmdline && sm.kernelCmdline !== pin.kernelCmdline) {
    errors.push(`${label}: kernelCmdline mismatch`);
  }
  if (sm.signerPublicKey !== ownerKey || ss.signerPublicKey !== ownerKey) {
    errors.push(`${label}: signerPublicKey is not the owner key`);
  }
  if (JSON.stringify(ss.trustedReleaseKeys) !== JSON.stringify([ownerKey])) {
    errors.push(`${label}: trustedReleaseKeys is not [ownerKey]`);
  }
  for (const [relBin, expected] of Object.entries(pin.binaries)) {
    const target = join(signedSubDir, relBin);
    if (!existsSync(target)) {
      errors.push(`${label}: missing pinned binary ${relBin}`);
      continue;
    }
    const buf = readFileSync(target);
    if (sha256Hex(buf) !== expected.sha256 || buf.length !== expected.size) {
      errors.push(`${label}: pinned binary hash/size mismatch on ${relBin}`);
    }
  }
  const verified = await verifySelfManifest(join(signedSubDir, "manifest.json"), signedSubDir, {
    trustedReleaseKeys: [ownerKey],
    strictFileInventory: true,
  });
  if (!verified.ok) {
    errors.push(`${label}: verifySelfManifest failed (${verified.code}: ${verified.reason})`);
  }
}

export async function matchSignedRelease({
  reviewedDir,
  signedDir,
  ownerPublicKeyHex,
  workspaceHostBodyDir = null,
}) {
  const errors = [];
  const summary = [];
  const ownerKey = String(ownerPublicKeyHex ?? "").trim().toLowerCase();

  if (!isStrictEd25519PublicKey(ownerKey)) {
    errors.push("ownerPublicKeyHex is missing or not a strict prime-order Ed25519 public key");
    return { ok: false, errors, summary };
  }
  if (KNOWN_TEST_SIGNER_PUBKEYS.includes(ownerKey)) {
    errors.push("ownerPublicKeyHex matches an ephemeral test key; use a dedicated production release key");
    return { ok: false, errors, summary };
  }

  const tmp = mkdtempSync(join(tmpdir(), "pillar-os-match-"));
  try {
    let signedTgzHostBodyDir = null;
    for (const [name, pin] of Object.entries(PINNED_REVIEWED_ARCHIVES)) {
      const rf = join(resolve(reviewedDir), name);
      const sf = join(resolve(signedDir), name);
      if (!existsSync(rf)) {
        errors.push(`${name}: reviewed archive missing at ${rf}`);
        continue;
      }
      if (!existsSync(sf)) {
        errors.push(`${name}: signed archive missing at ${sf}`);
        continue;
      }
      if (shaFileSync(rf) !== pin.archiveSha256) {
        errors.push(`${name}: reviewed file SHA-256 does not match the V1/RedTeam reviewed digest`);
        continue;
      }

      const re = listArchiveEntries(rf, errors, `${name} (reviewed)`);
      const se = listArchiveEntries(sf, errors, `${name} (signed)`);
      if (JSON.stringify(re) !== JSON.stringify(se)) {
        errors.push(`${name}: archive file list, entry type, or mode differs`);
        continue;
      }

      const rd = mkdtempSync(join(tmp, "r-"));
      const sd = mkdtempSync(join(tmp, "s-"));
      runTar("-xf", rf, "-C", rd);
      runTar("-xf", sf, "-C", sd);

      const rFiles = collectExtractedTree(rd, errors, `${name} (reviewed)`);
      const sFiles = collectExtractedTree(sd, errors, `${name} (signed)`);
      if (sFiles.size !== pin.regularFileCount) {
        errors.push(`${name}: expected ${pin.regularFileCount} regular files, got ${sFiles.size}`);
      }

      const isTgz = name.endsWith(".tgz");
      const subRoot = isTgz ? "package/host-body" : name.replace(/\.tar\.xz$/, "");
      const signedDocs = new Set([`${subRoot}/manifest.json`, `${subRoot}/release-statement.json`]);

      let identicalCount = 0;
      for (const [rel, rMeta] of rFiles.entries()) {
        const sMeta = sFiles.get(rel);
        if (!sMeta) {
          errors.push(`${name}: missing file in signed archive (${rel})`);
          continue;
        }
        if (rMeta.mode !== sMeta.mode) {
          errors.push(`${name}: file mode differs on ${rel}`);
        }
        if (signedDocs.has(rel)) continue;
        if (rMeta.sha256 === sMeta.sha256 && rMeta.size === sMeta.size) {
          identicalCount += 1;
        } else {
          errors.push(`${name}: content differs on ${rel}`);
        }
      }

      if (isTgz) {
        const treeSha = computePackageNonSigTreeSha256(join(sd, "package"));
        if (treeSha !== pin.nonSignatureTreeSha256) {
          errors.push(`${name}: ${pin.regularFileCount - 2}-file non-signature tree digest mismatch (${treeSha} !== ${pin.nonSignatureTreeSha256})`);
        }
        signedTgzHostBodyDir = join(sd, subRoot);
      }

      await checkSignedBundleDir(name, join(rd, subRoot), join(sd, subRoot), ownerKey, pin, errors);
      summary.push({
        name,
        identicalFiles: identicalCount,
        signedDocsChecked: 2,
        signedArchiveSha256: shaFileSync(sf),
      });
    }

    if (workspaceHostBodyDir && signedTgzHostBodyDir) {
      const wsFiles = collectExtractedTree(workspaceHostBodyDir, errors, "workspace host-body");
      const expectedHostFiles = ["manifest.json", "release-statement.json", "rootfs-marker"];
      if (wsFiles.size !== expectedHostFiles.length) {
        errors.push(`workspace host-body: expected ${expectedHostFiles.length} files, found ${wsFiles.size}`);
      }
      for (const f of expectedHostFiles) {
        const wsMeta = wsFiles.get(f);
        const tgzSha = shaFileSync(join(signedTgzHostBodyDir, f));
        if (!wsMeta || wsMeta.sha256 !== tgzSha) {
          errors.push(`workspace host-body/${f} differs from signed .tgz host-body/${f}`);
        }
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  return { ok: errors.length === 0, errors, summary };
}

function parseCliArgs(argv) {
  let reviewedDir = null;
  let signedDir = null;
  let ownerPublicKeyHex = null;
  let workspaceHostBodyDir = null;
  const pos = [];

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--reviewed-dir") reviewedDir = argv[++i];
    else if (a === "--signed-dir") signedDir = argv[++i];
    else if (a === "--owner-pubkey") ownerPublicKeyHex = argv[++i];
    else if (a === "--check-workspace-host-body") workspaceHostBodyDir = argv[++i];
    else if (!a.startsWith("-")) pos.push(a);
    else throw new Error(`Unknown flag: ${a}`);
  }

  return {
    reviewedDir: reviewedDir ?? pos[0],
    signedDir: signedDir ?? pos[1],
    ownerPublicKeyHex: ownerPublicKeyHex ?? pos[2],
    workspaceHostBodyDir,
  };
}

if (resolve(process.argv[1] ?? "") === resolve(fileURLToPath(import.meta.url))) {
  const args = parseCliArgs(process.argv.slice(2));
  if (!args.reviewedDir || !args.signedDir || !args.ownerPublicKeyHex) {
    console.error(
      "Usage: node scripts/match-signed-release.mjs --reviewed-dir <dir> --signed-dir <dir> --owner-pubkey <64-hex> [--check-workspace-host-body <dir>]",
    );
    process.exit(1);
  }
  const res = await matchSignedRelease(args);
  for (const item of res.summary) {
    console.log(
      `${item.name}: ${item.identicalFiles} files identical, ${item.signedDocsChecked} signing files checked, signed sha256=${item.signedArchiveSha256}`,
    );
  }
  for (const err of res.errors) {
    console.log(`  - ${err}`);
  }
  console.log(res.ok ? "MATCH" : "NO MATCH");
  process.exit(res.ok ? 0 : 1);
}
