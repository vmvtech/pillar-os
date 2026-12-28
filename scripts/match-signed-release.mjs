#!/usr/bin/env node
/**
 * match-signed-release.mjs — Verify that an in-place release-signed Pillar-OS 0.2.3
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

export const TEST_SIGNER_PUBKEY = "e1f6fdf7ee32a1b359ed659ae966da7fa08ba27e0ab0945697c270f356250736";
export const KNOWN_TEST_SIGNER_PUBKEYS = Object.freeze([
  "d88834f1f86cd6905fd462117d92c32e3961b99f004387efd6bcf604dcf380d3",
  "0a5bad91498bd4569b9665c003f745e73c6737238d8f267ec1e8674225e16286",
  "eb725e9b75e16ba021a6517028f31cfb47222fda8707f5e81f91ee56d658fa25",
  "84696c29d347882510472d5d1857f77bf5ce603143a134fb5ae8d71f7196170e",
  "a8cb51bd3d3d95e7f64ac6aaa87a98e72fcc726594c6b726be3d9b9696c50da9",
  "bd5b55084499aaeee99c3cb34cb344a3960614655f46ddd494da9cbd7e1672c2",
  "d381e207d95e94176bb059fe621aa6c8d24440e885eefcd723a70fa77bbb48f6",
  "8f6718efa338a7a7afc55050a917a58afbfb4af2662c33e963e604373ca7a696",
  TEST_SIGNER_PUBKEY,
  "d24c3169754378e3f194f62705ccc309a219b3fc5c7fc22842e2d3e68b0ae45d",
  "637e7bd05212db5222ec497d9f07619a5d3df1cf9078bf06c08a94a017b3773c",
  "d72b92eb13d376b4e81432e2fee8ce7d0b32ec9b863f9b3f65c5ca9386aa6c08",
  "bff13c673f2af44ee2d9f1c703619b62cf68f7f41fbd244d09a4403ba75fff46",
  "cc517bb933910796fe7c5f573bddb843a22068d040f882d1085d3b62b2d01f35",
  "fb705a796db5c5d905f7bcd8c429c788fb612b07773066504706175360a1e09e",
  "f0f44c90234c4c5d46a6c74248c753e1b4dbd24198c7a8673cd368cc24633b1d",
  "c59ff3f1ab6cf7c7132905c452a4f5f6505463bb5bca9902c4c5a6a56e468306",
  "7c726a33bdb724737cceaff5d028b10a194690aea2bf3436dbbf9d6c841a880d",
]);

export const PINNED_REVIEWED_ARCHIVES = {
  "pillar-os-0.2.3-linux-arm64.tar.xz": {
    "archiveSha256": "0916f0c59ed9d498297c9e4267ff46eb23352a8a110c0601fbf9c7c5d128c728",
    "imageSha256": "a1212b7fafebdebc9f2339c5d75a9e4c4f66dc2a3f32ef63c09d260a6cda4c2a",
    "rootfsContentsSha256": "5f222718f9bfc171da6ec22e8dcf71c316c2115e91024829951379001432183b",
    "kernelCmdline": "console=ttyAMA0 rdinit=/init panic=-1 quiet",
    "regularFileCount": 5,
    "binaries": {
      "boot/vmlinuz": {
        "sha256": "c0d444e8a34629a626a555760cc38d4917198cdb5b162c21c621e908f8c3c8cd",
        "size": 11092480
      },
      "boot/initramfs.cpio.xz": {
        "sha256": "6dd17221fc89a26afa488e809d07b54a4127773b296203da2cda386830eb1a7c",
        "size": 1934100
      },
      "rootfs.squashfs": {
        "sha256": "9e54adf3c30244f1e4d247c379908940a9641431b4906a72816cba64774aa93b",
        "size": 25010176
      }
    }
  },
  "pillar-os-0.2.3-linux-x64.tar.xz": {
    "archiveSha256": "3ee5ccc575300ce3463cd80854f40cb58c0885410544e76026b7b9a7e2c9e01b",
    "imageSha256": "d25115f04f7aa031c122377a787de6c807e8c61981a2995b7b0d85839380af35",
    "rootfsContentsSha256": "9cb03373501b26cd0e6fe8a3c7b9f9c0fc058f62ac0e895df09fdcfc446aacc5",
    "kernelCmdline": "console=ttyS0 rdinit=/init panic=-1 quiet",
    "regularFileCount": 5,
    "binaries": {
      "boot/vmlinuz": {
        "sha256": "d451c18382697c9c004c51b47f3123ad74c3c3cac9eb381768262f6e08bde413",
        "size": 13533696
      },
      "boot/initramfs.cpio.xz": {
        "sha256": "d5d24b4667a75bc813d1aeec8d566e33cab5ed597a4914effd4b49223c89322c",
        "size": 2157164
      },
      "rootfs.squashfs": {
        "sha256": "62841fc66f9616df24ef8cbde5ec1dfd642e878616d2271ff064cbf57f17e41c",
        "size": 26218496
      }
    }
  },
  "uuaid-pillar-os-0.2.3.tgz": {
    "archiveSha256": "5d73b3c8abfb6eb39351e8001824a06810a15fa889e9eca9f63e92436d63fa0b",
    "imageSha256": "f3793918cf17914125de026444ab9342e7521157a583a103f4709967e26bee05",
    "regularFileCount": 101,
    "nonSignatureTreeSha256": "227ec2637ca4c57806b0ec6d9f5cbf3b7cfb06afeb5ef7ae633740e94d32555f",
    "binaries": {
      "rootfs-marker": {
        "sha256": "32e57731fb6b9350a297da6732166d66c6f96f8f6795768d0de7de53bab2530f",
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

/**
 * Reads the raw ustar headers without `tar`. macOS `tar` and the npm unpacker disagree on hidden
 * records, long-name and PAX headers, and `._` (AppleDouble) names, so the gate accepts only what
 * both read in the same way: plain files and empty directories, each name once, then zeros to the end.
 */
export function readStrictTarEntries(tar) {
  const bad = (reason) => ({ ok: false, reason, entries: [] });
  if (tar.length < 1024 || tar.length % 512 !== 0) return bad("size is not a whole number of tar blocks");
  const field = (h, from, to) => h.subarray(from, to).toString("latin1").replace(/\0[\s\S]*$/, "");
  const octal = (h, from, to) => {
    const t = field(h, from, to).trim();
    return /^[0-7]+$/.test(t) ? Number.parseInt(t, 8) : null;
  };
  const entries = [];
  const seen = new Set();
  let p = 0;
  while (p + 512 <= tar.length) {
    const h = tar.subarray(p, p + 512);
    if (h.every((b) => b === 0)) {
      if (!tar.subarray(p).every((b) => b === 0)) {
        return bad("non-zero trailing data or hidden tar records after first zero EOF block (RedTeam-2 G1)");
      }
      return { ok: true, reason: null, entries };
    }
    const type = String.fromCharCode(h[156]);
    const prefix = field(h, 345, 500);
    const name = `${prefix ? `${prefix}/` : ""}${field(h, 0, 100)}`;
    const mode = octal(h, 100, 108);
    const size = octal(h, 124, 136);
    if (h.subarray(257, 263).toString("latin1") !== "ustar\0") return bad(`not a ustar header at '${name}'`);
    if (type !== "0" && type !== "5") return bad(`forbidden raw tar entry type '${type}' at '${name}'`);
    if (mode === null || size === null || p + 512 + size > tar.length) return bad(`bad mode or size at '${name}'`);
    let sum = 8 * 32;
    for (let i = 0; i < 512; i += 1) if (i < 148 || i >= 156) sum += h[i];
    if (octal(h, 148, 156) !== sum) return bad(`bad header checksum at '${name}'`);
    if (type === "5" && size !== 0) return bad(`directory with a body at '${name}'`);
    if (type === "0" && name.endsWith("/")) return bad(`file name ends with '/' at '${name}'`);
    const clean = name.replace(/\/$/, "");
    if (!clean || clean.split("/").some((s) => s === "" || s === "." || s === ".." || s.startsWith("._"))) {
      return bad(`unsafe tar entry name '${name}'`);
    }
    const key = clean.toLowerCase();
    if (seen.has(key)) return bad(`name used twice: '${name}'`);
    seen.add(key);
    entries.push(`${type} ${(mode & 0o7777).toString(8)} ${clean}`);
    p += 512 + Math.ceil(size / 512) * 512;
  }
  return bad("no zero EOF block");
}

function readRawTar(archivePath) {
  return archivePath.endsWith(".tgz")
    ? gunzipSync(readFileSync(archivePath))
    : execFileSync("xz", ["-dc", archivePath], { maxBuffer: 1 << 28 });
}

function listArchiveEntries(archivePath, errors, label) {
  const raw = readStrictTarEntries(readRawTar(archivePath));
  if (!raw.ok) {
    // Never hand an archive with a refused raw structure to `tar`.
    errors.push(`${label}: ${raw.reason}`);
    return null;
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
  return { listed: parsed.sort(), raw: raw.entries.sort() };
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
  if (sm.buildSeq !== 5 || ss.minPermittedBuildSeq !== 1 || JSON.stringify(ss.revokedBuildSeqs) !== "[]") {
    errors.push(`${label}: unexpected buildSeq (expected 5) or release floor fields (expected minPermittedBuildSeq 1)`);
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
      if (!re || !se) continue;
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
