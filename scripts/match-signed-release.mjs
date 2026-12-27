#!/usr/bin/env node
/**
 * match-signed-release.mjs — Verify that an in-place release-signed Pillar-OS 0.2.0
 * bundle matches the exact reviewed inner binaries and package tree, differing ONLY
 * in outer Ed25519 release signatures (`manifest.json` + `release-statement.json`).
 *
 * Usage:
 *   node scripts/match-signed-release.mjs --reviewed-dir <dir> --signed-dir <dir> --owner-pubkey <64-hex> [--check-workspace-host-body <dir>]
 *   node scripts/match-signed-release.mjs <reviewedDir> <signedDir> <ownerPublicKeyHex>
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { isStrictEd25519PublicKey, sha256Hex } from "../src/crypto.mjs";
import { verifySelfManifest } from "../src/manifest.mjs";

export const TEST_SIGNER_PUBKEY = "bd5b55084499aaeee99c3cb34cb344a3960614655f46ddd494da9cbd7e1672c2";
export const KNOWN_TEST_SIGNER_PUBKEYS = Object.freeze([
  TEST_SIGNER_PUBKEY,
  "d24c3169754378e3f194f62705ccc309a219b3fc5c7fc22842e2d3e68b0ae45d",
  "637e7bd05212db5222ec497d9f07619a5d3df1cf9078bf06c08a94a017b3773c",
  "d72b92eb13d376b4e81432e2fee8ce7d0b32ec9b863f9b3f65c5ca9386aa6c08",
  "bff13c673f2af44ee2d9f1c703619b62cf68f7f41fbd244d09a4403ba75fff46",
  "cc517bb933910796fe7c5f573bddb843a22068d040f882d1085d3b62b2d01f35",
  "fb705a796db5c5d905f7bcd8c429c788fb612b07773066504706175360a1e09e",
  "f0f44c90234c4c5d46a6c74248c753e1b4dbd24198c7a8673cd368cc24633b1d",
]);

export const PINNED_REVIEWED_ARCHIVES = {
  "pillar-os-0.2.0-linux-arm64.tar.xz": {
    "archiveSha256": "48277db30c33dc676c5f94449ef5eab78e51483d38269fa2f29db940f6452992",
    "imageSha256": "9abd515756094984350c219f2b5e3870a5295ecd3410c34c9ed58507b368ae52",
    "rootfsContentsSha256": "e30bdce1a934f0c6f92961246ef9fca0705fe51185f027680d2b9e7751b270f4",
    "kernelCmdline": "console=ttyAMA0 rdinit=/init panic=-1 quiet",
    "regularFileCount": 5,
    "binaries": {
      "boot/vmlinuz": {
        "sha256": "c0d444e8a34629a626a555760cc38d4917198cdb5b162c21c621e908f8c3c8cd",
        "size": 11092480
      },
      "boot/initramfs.cpio.xz": {
        "sha256": "efc498f04ababd77cdba39660ae6df12e91ec3b00edd62364d2d2bc8f84cdffe",
        "size": 1137624
      },
      "rootfs.squashfs": {
        "sha256": "2f388fea9285ffab053e6e30390bf941c079eb100078b66357a1493f7951a0e7",
        "size": 24313856
      }
    }
  },
  "pillar-os-0.2.0-linux-x64.tar.xz": {
    "archiveSha256": "f3b5ceef930a45493675513704f3dc36697778fcf33462955450abd974938338",
    "imageSha256": "d81e501e7380d8aa59d3d6942f7eed7af9208f5a750e9f13354911cc742db401",
    "rootfsContentsSha256": "eb96e3503b1fbed1903988fb251cddc9aba87a1be9b815640056dd67fb7e41f6",
    "kernelCmdline": "console=ttyS0 rdinit=/init panic=-1 quiet",
    "regularFileCount": 5,
    "binaries": {
      "boot/vmlinuz": {
        "sha256": "d451c18382697c9c004c51b47f3123ad74c3c3cac9eb381768262f6e08bde413",
        "size": 13533696
      },
      "boot/initramfs.cpio.xz": {
        "sha256": "a40c8a02970a55e2ef58c1f9ac59bad29eeca2630959331416db0181c90f96dc",
        "size": 1321996
      },
      "rootfs.squashfs": {
        "sha256": "aaef0e40da1dfe6e75f590116e2004c51030dd571f9931638b3c12029aa709f8",
        "size": 25460736
      }
    }
  },
  "uuaid-pillar-os-0.2.0.tgz": {
    "archiveSha256": "5d6e8d0219a3dd54a19cb000f81a7d2597bb9e92c8d07b44856ab0412c5317d8",
    "imageSha256": "f4749bb1c80960d25ea73cecacc5e39aa045ba138dc76ea996834901afd08f1e",
    "regularFileCount": 94,
    "nonSignatureTreeSha256": "b9e7fa7cc648adb5b23b3a14e4dddc8786b90e8d858d3b3172af209cf416dffc",
    "binaries": {
      "rootfs-marker": {
        "sha256": "114f1f932bcb53bf43ff2456f3da4991a06325d7726c996dea7cd65a953ea277",
        "size": 32
      }
    }
  }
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

function tarTailIsAllZero(archivePath) {
  const tar = archivePath.endsWith(".tgz")
    ? gunzipSync(readFileSync(archivePath))
    : execFileSync("xz", ["-dc", archivePath], { maxBuffer: 1 << 28 });
  if (tar.length < 1024 || tar.length % 512 !== 0) return false;
  let p = 0;
  while (p + 512 <= tar.length) {
    const h = tar.subarray(p, p + 512);
    if (h.every((b) => b === 0)) {
      return tar.subarray(p).every((b) => b === 0);
    }
    const sizeOctal = h.subarray(124, 136).toString("latin1").replace(/\0.*$/, "").trim() || "0";
    if (!/^[0-7]+$/.test(sizeOctal)) return false;
    const size = Number.parseInt(sizeOctal, 8);
    if (!Number.isFinite(size) || size < 0) return false;
    p += 512 + Math.ceil(size / 512) * 512;
  }
  return false;
}

function listArchiveEntries(archivePath, errors, label) {
  if (!tarTailIsAllZero(archivePath)) {
    errors.push(`${label}: non-zero trailing data or hidden tar records after first zero EOF block (RedTeam-2 G1)`);
  }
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
  if (sm.buildSeq !== 2 || ss.minPermittedBuildSeq !== 1 || JSON.stringify(ss.revokedBuildSeqs) !== "[]") {
    errors.push(`${label}: unexpected buildSeq (expected 2) or release floor fields (expected minPermittedBuildSeq 1)`);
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
