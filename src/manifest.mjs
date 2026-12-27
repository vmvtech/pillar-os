/**
 * manifest.mjs — Pillar-OS Signed Self-Manifest (`pillar-os/manifest/1`),
 * Signed Release Statement (`pillar-os/release-statement/1`), Zero-Baked-Keys +
 * Exact Permitted-File Inventory Gate, Symlink-Safe Private TOCTOU-Free Boot Staging,
 * Persistent Release-Floor Ledger, and Real Operator Consent Gate + Revocation
 * (RedTeam C1, C2, C8, C11, R1, R9, R10, R17).
 */
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { isStrictEd25519PublicKey, jcs, sha256File, sha256Hex, signDomainDoc, verifyDomainDoc } from "./crypto.mjs";

export const MANIFEST_DOMAIN = "pillar-os/manifest/1";
export const RELEASE_STATEMENT_DOMAIN = "pillar-os/release-statement/1";
export const OPERATOR_CONSENT_DOMAIN = "pillar-os/operator-consent/1";

export const DEFAULT_KERNEL_CMDLINE_ARM64 = "console=ttyAMA0 rdinit=/init panic=-1 quiet";
export const DEFAULT_KERNEL_CMDLINE_X64 = "console=ttyS0 rdinit=/init panic=-1 quiet";

const FORBIDDEN_FILENAME_PATTERNS = [
  /^keychain\.json$/i,
  /^identity\.json$/i,
  /^id_(?:rsa|ed25519|ecdsa)(?:\.pub)?$/i,
  /^ssh_host_.*_key$/i,
  /\.pem$/i,
  /^home\.vault\.enc$/i,
  /^seed\.hex$/i,
  /^host-wake\.key$/i,
];

const FORBIDDEN_CONTENT_PATTERNS = [
  /-----BEGIN (?:PRIVATE|OPENSSH PRIVATE|RSA PRIVATE|EC PRIVATE) KEY-----[\r\n]+[A-Za-z0-9+/=\r\n]{16,}-----END (?:PRIVATE|OPENSSH PRIVATE|RSA PRIVATE|EC PRIVATE) KEY-----/,
  /"uuaid"\s*:\s*"uuaid:[^"]+"[\s\S]{0,500}"ciphertext"\s*:\s*"[A-Za-z0-9+/=]{16,}"/,
];

export function computeSignerKeyId(signerPublicKeyHex) {
  return sha256Hex(String(signerPublicKeyHex).toLowerCase()).slice(0, 16);
}

function findSymlinkInTree(rootDir) {
  const abs = resolve(rootDir);
  if (!existsSync(abs)) return null;
  if (lstatSync(abs).isSymbolicLink()) return ".";
  let found = null;
  function walk(dir) {
    if (found) return;
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) {
        found = relative(abs, full);
        return;
      }
      if (st.isDirectory()) {
        walk(full);
      }
    }
  }
  walk(abs);
  return found;
}

/**
 * Scan a staged rootfs or OS image directory for baked keys, populated machine-id,
 * AND optionally enforce an exact allowlist of permitted file paths + SHA-256 hashes (C11).
 */
export function scanForBakedKeys(rootDir, { permittedFileHashes = null } = {}) {
  const absRoot = resolve(rootDir);
  const findings = [];
  const observedHashes = {};
  let scannedFiles = 0;

  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const rel = relative(absRoot, full).replace(/\\/g, "/");
      const isCaCert =
        rel.startsWith("etc/ssl/") ||
        rel.startsWith("usr/share/ca-certificates/") ||
        rel.endsWith("ca-certificates.crt");

      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      scannedFiles += 1;

      const buf = readFileSync(full);
      observedHashes[rel] = sha256Hex(buf);

      if (rel === "etc/machine-id") {
        const content = buf.toString("utf8").trim();
        if (content.length > 0 && content !== "uninitialized") {
          findings.push({ path: rel, reason: "populated-machine-id" });
        }
      }

      if (!isCaCert && FORBIDDEN_FILENAME_PATTERNS.some((re) => re.test(basename(entry.name)))) {
        findings.push({ path: rel, reason: "forbidden-key-filename" });
        continue;
      }

      if (
        !isCaCert &&
        buf.length > 0 &&
        buf.length <= 512 * 1024 &&
        !/\.(?:so|wasm|squashfs|erofs|cpio|xz|gz|node)$/i.test(entry.name) &&
        !buf.includes(0)
      ) {
        const txt = buf.toString("utf8");
        for (const pat of FORBIDDEN_CONTENT_PATTERNS) {
          if (pat.test(txt)) {
            findings.push({ path: rel, reason: "embedded-private-key-material" });
            break;
          }
        }
      }
    }
  }

  if (existsSync(absRoot)) walk(absRoot);

  if (permittedFileHashes && typeof permittedFileHashes === "object") {
    for (const [rel, hash] of Object.entries(observedHashes)) {
      if (!(rel in permittedFileHashes)) {
        findings.push({ path: rel, reason: "unlisted-file-in-image" });
      } else if (permittedFileHashes[rel] !== hash) {
        findings.push({ path: rel, reason: "permitted-file-hash-mismatch" });
      }
    }
    for (const rel of Object.keys(permittedFileHashes)) {
      if (!(rel in observedHashes)) {
        findings.push({ path: rel, reason: "missing-permitted-file" });
      }
    }
  }

  return {
    ok: findings.length === 0,
    scannedFiles,
    forbiddenPatternsMatched: findings.length,
    findings,
    observedHashes,
  };
}

export function computeImageSha256(artifacts, kernelCmdline) {
  return sha256Hex(jcs({ artifacts, kernelCmdline }));
}

export function buildSignedReleaseStatement({
  minPermittedBuildSeq = 1,
  revokedBuildSeqs = [],
  trustedReleaseKeys,
  signerSeedHex,
  signerPublicKeyHex,
  issuedAt = new Date().toISOString(),
  expiresAt = new Date(Date.now() + 90 * 86_400_000).toISOString(),
}) {
  if (!Number.isInteger(minPermittedBuildSeq) || minPermittedBuildSeq < 1) {
    throw new Error("minPermittedBuildSeq must be >= 1");
  }
  if (!Array.isArray(trustedReleaseKeys) || !trustedReleaseKeys.length || !trustedReleaseKeys.every(isStrictEd25519PublicKey)) {
    throw new Error("trustedReleaseKeys must contain valid strict Ed25519 public keys");
  }
  if (!isStrictEd25519PublicKey(signerPublicKeyHex)) {
    throw new Error("Invalid signerPublicKeyHex");
  }
  const body = {
    v: RELEASE_STATEMENT_DOMAIN,
    minPermittedBuildSeq,
    revokedBuildSeqs: [...new Set(revokedBuildSeqs)].sort((a, b) => a - b),
    trustedReleaseKeys: trustedReleaseKeys.map((k) => k.toLowerCase()),
    issuedAt,
    expiresAt,
    signerPublicKey: signerPublicKeyHex.toLowerCase(),
    signerKeyId: computeSignerKeyId(signerPublicKeyHex),
  };
  const signature = signDomainDoc(RELEASE_STATEMENT_DOMAIN, body, signerSeedHex);
  return { ...body, signature };
}

export function verifyReleaseStatement(statement, { pinnedTrustedReleaseKeys, now = Date.now() } = {}) {
  if (!statement || typeof statement !== "object" || statement.v !== RELEASE_STATEMENT_DOMAIN) {
    return { ok: false, code: "RELEASE_STATEMENT_BAD_VERSION", reason: "Invalid or unsigned release statement" };
  }
  const { signature, ...body } = statement;
  if (!isStrictEd25519PublicKey(body.signerPublicKey)) {
    return { ok: false, code: "RELEASE_STATEMENT_BAD_KEY", reason: "Non-strict signerPublicKey" };
  }
  if (!Array.isArray(pinnedTrustedReleaseKeys) || !pinnedTrustedReleaseKeys.length) {
    return { ok: false, code: "RELEASE_STATEMENT_NO_PINNED_KEYS", reason: "pinnedTrustedReleaseKeys required" };
  }
  const pinned = pinnedTrustedReleaseKeys.map((k) => k.toLowerCase());
  if (!pinned.includes(body.signerPublicKey.toLowerCase())) {
    return { ok: false, code: "RELEASE_STATEMENT_UNTRUSTED_SIGNER", reason: "Statement signer not in pinned keys" };
  }
  const expMs = Date.parse(body.expiresAt);
  if (!Number.isFinite(expMs) || now >= expMs) {
    return { ok: false, code: "RELEASE_STATEMENT_EXPIRED", reason: "Release statement has expired" };
  }
  if (!verifyDomainDoc(RELEASE_STATEMENT_DOMAIN, body, body.signerPublicKey, signature)) {
    return { ok: false, code: "RELEASE_STATEMENT_BAD_SIGNATURE", reason: "Invalid signature on release statement" };
  }
  return {
    ok: true,
    minPermittedBuildSeq: body.minPermittedBuildSeq,
    revokedBuildSeqs: body.revokedBuildSeqs ?? [],
    trustedReleaseKeys: body.trustedReleaseKeys,
    expiresAt: body.expiresAt,
  };
}

export async function buildSignedManifest({
  imageDir,
  version = "0.2.0",
  buildSeq = 1,
  arch,
  kernelCmdline = null,
  artifactPaths,
  noBakedKeysProof,
  permittedFiles = null,
  rootfsContentsSha256 = null,
  signerSeedHex,
  signerPublicKeyHex,
  ephemeralTestSigner = false,
  createdAt = new Date().toISOString(),
  expiresAt = new Date(Date.now() + 180 * 86_400_000).toISOString(),
}) {
  if (!["arm64", "x64"].includes(arch)) {
    throw new Error(`Unsupported Pillar-OS architecture: ${arch}`);
  }
  if (!Number.isInteger(buildSeq) || buildSeq < 1) {
    throw new Error("buildSeq must be a positive integer");
  }
  if (!noBakedKeysProof || !noBakedKeysProof.ok || noBakedKeysProof.forbiddenPatternsMatched !== 0) {
    throw new Error("Refusing to sign Pillar-OS manifest: zero-baked-keys proof failed");
  }
  if (!isStrictEd25519PublicKey(signerPublicKeyHex)) {
    throw new Error("Invalid signerPublicKeyHex");
  }
  const cmdline =
    kernelCmdline ?? (arch === "arm64" ? DEFAULT_KERNEL_CMDLINE_ARM64 : DEFAULT_KERNEL_CMDLINE_X64);

  const artifacts = {};
  for (const [slot, relPath] of Object.entries(artifactPaths)) {
    if (!relPath) continue;
    const cleanRel = relPath.replace(/^\/+/, "");
    if (cleanRel.includes("..")) throw new Error(`Invalid artifact relative path: ${relPath}`);
    const full = join(resolve(imageDir), cleanRel);
    if (!existsSync(full)) throw new Error(`Missing OS artifact for manifest slot '${slot}': ${full}`);
    const { sha256, size } = await sha256File(full);
    artifacts[slot] = { path: cleanRel, sha256, size };
  }
  if (!artifacts.rootfs) {
    throw new Error("Pillar-OS manifest requires a read-only 'rootfs' artifact");
  }

  const exactPermittedFiles =
    permittedFiles ??
    Object.fromEntries(Object.values(artifacts).map((a) => [a.path, a.sha256]));

  const imageSha256 = computeImageSha256(artifacts, cmdline);
  const body = {
    v: MANIFEST_DOMAIN,
    name: "pillar-os",
    version,
    buildSeq,
    arch,
    kernelCmdline: cmdline,
    createdAt,
    expiresAt,
    artifacts,
    ...(rootfsContentsSha256 ? { rootfsContentsSha256 } : {}),
    permittedFilesSha256: sha256Hex(jcs(exactPermittedFiles)),
    permittedFiles: exactPermittedFiles,
    imageSha256,
    policy: {
      bakedKeys: "forbidden",
      rootfsMode: "read-only",
      homeMode: "encrypted-vault",
      networkMode: "outbound-allowlist-only",
      inboundPorts: 0,
      sshDefault: "absent",
      consentRequiredToWake: true,
    },
    noBakedKeysProof: {
      scannedFiles: noBakedKeysProof.scannedFiles,
      forbiddenPatternsMatched: 0,
    },
    ephemeralTestSigner: Boolean(ephemeralTestSigner),
    signerPublicKey: signerPublicKeyHex.toLowerCase(),
    signerKeyId: computeSignerKeyId(signerPublicKeyHex),
  };

  const signature = signDomainDoc(MANIFEST_DOMAIN, body, signerSeedHex);
  return { ...body, signature };
}

export function verifySelfManifestSync(
  manifestOrPath,
  imageDir,
  {
    trustedReleaseKeys,
    releaseStatement = null,
    persistedFloor = null,
    expectedKernelCmdline = null,
    strictFileInventory = true,
    now = Date.now(),
  } = {},
) {
  if (!Array.isArray(trustedReleaseKeys) || trustedReleaseKeys.length === 0) {
    return { ok: false, code: "MANIFEST_NO_TRUSTED_KEYS", reason: "trustedReleaseKeys must be explicitly provided" };
  }
  const root = resolve(imageDir);
  if (!existsSync(root)) {
    return { ok: false, code: "MANIFEST_IMAGE_MISSING", reason: `Image directory not found: ${root}` };
  }
  const sym = findSymlinkInTree(root);
  if (sym) {
    return { ok: false, code: "MANIFEST_SYMLINK_FORBIDDEN", reason: `Symbolic link forbidden inside OS image (${sym})` };
  }
  const manifest =
    typeof manifestOrPath === "string"
      ? JSON.parse(readFileSync(manifestOrPath, "utf8"))
      : manifestOrPath;
  if (!manifest || typeof manifest !== "object" || manifest.v !== MANIFEST_DOMAIN) {
    return { ok: false, code: "MANIFEST_BAD_VERSION", reason: "Expected pillar-os/manifest/1" };
  }
  const { signature, ...body } = manifest;
  if (!isStrictEd25519PublicKey(body.signerPublicKey)) {
    return { ok: false, code: "MANIFEST_BAD_KEY", reason: "Non-strict signerPublicKey" };
  }
  if (computeSignerKeyId(body.signerPublicKey) !== body.signerKeyId) {
    return { ok: false, code: "MANIFEST_KEY_ID_MISMATCH", reason: "signerKeyId does not match signerPublicKey" };
  }
  let effectiveTrusted = trustedReleaseKeys.map((k) => String(k).toLowerCase());
  const autoRsPath = join(root, "release-statement.json");
  const effectiveStatement =
    releaseStatement ?? (existsSync(autoRsPath) ? JSON.parse(readFileSync(autoRsPath, "utf8")) : null);
  if (effectiveStatement) {
    const rsCheck = verifyReleaseStatement(effectiveStatement, {
      pinnedTrustedReleaseKeys: effectiveTrusted,
      now,
    });
    if (!rsCheck.ok) return rsCheck;
    effectiveTrusted = rsCheck.trustedReleaseKeys;
    if (body.buildSeq < rsCheck.minPermittedBuildSeq) {
      return {
        ok: false,
        code: "MANIFEST_BELOW_RELEASE_FLOOR",
        reason: `Image buildSeq ${body.buildSeq} is below release floor ${rsCheck.minPermittedBuildSeq}`,
      };
    }
    if (rsCheck.revokedBuildSeqs.includes(body.buildSeq)) {
      return {
        ok: false,
        code: "MANIFEST_BUILD_REVOKED",
        reason: `Image buildSeq ${body.buildSeq} is revoked by release statement`,
      };
    }
  }
  if (persistedFloor) {
    if (body.buildSeq < (persistedFloor.minPermittedBuildSeq ?? 1)) {
      return {
        ok: false,
        code: "MANIFEST_BELOW_RELEASE_FLOOR",
        reason: `Image buildSeq ${body.buildSeq} is below persisted state floor ${persistedFloor.minPermittedBuildSeq}`,
      };
    }
    if ((persistedFloor.revokedBuildSeqs ?? []).includes(body.buildSeq)) {
      return {
        ok: false,
        code: "MANIFEST_BUILD_REVOKED",
        reason: `Image buildSeq ${body.buildSeq} was previously marked revoked in state release floor`,
      };
    }
  }
  if (!effectiveTrusted.includes(body.signerPublicKey.toLowerCase())) {
    return { ok: false, code: "MANIFEST_UNTRUSTED_SIGNER", reason: "signerPublicKey is not in trustedReleaseKeys" };
  }
  if (!verifyDomainDoc(MANIFEST_DOMAIN, body, body.signerPublicKey, signature)) {
    return { ok: false, code: "MANIFEST_BAD_SIGNATURE", reason: "Ed25519 manifest signature invalid" };
  }
  if (body.permittedFiles && sha256Hex(jcs(body.permittedFiles)) !== body.permittedFilesSha256) {
    return { ok: false, code: "MANIFEST_PERMITTED_HASH_MISMATCH", reason: "permittedFilesSha256 mismatch" };
  }
  const expMs = Date.parse(body.expiresAt);
  if (!Number.isFinite(expMs) || now >= expMs) {
    return { ok: false, code: "MANIFEST_EXPIRED", reason: `Manifest expired at ${body.expiresAt}` };
  }
  if (typeof body.kernelCmdline !== "string" || !body.kernelCmdline.includes("rdinit=/init")) {
    return { ok: false, code: "MANIFEST_BAD_CMDLINE", reason: "Manifest lacks signed kernelCmdline" };
  }
  if (expectedKernelCmdline !== null && expectedKernelCmdline !== body.kernelCmdline) {
    return {
      ok: false,
      code: "MANIFEST_CMDLINE_MISMATCH",
      reason: "Requested kernel command line differs from signed manifest kernelCmdline",
    };
  }
  if (body.noBakedKeysProof?.forbiddenPatternsMatched !== 0 || body.policy?.bakedKeys !== "forbidden") {
    return { ok: false, code: "MANIFEST_POLICY_VIOLATION", reason: "Zero-baked-keys policy missing" };
  }
  if (!body.artifacts || typeof body.artifacts !== "object" || !body.artifacts.rootfs) {
    return { ok: false, code: "MANIFEST_MISSING_ROOTFS", reason: "Manifest lacks rootfs artifact" };
  }
  if (computeImageSha256(body.artifacts, body.kernelCmdline) !== body.imageSha256) {
    return { ok: false, code: "MANIFEST_COMPOSITE_MISMATCH", reason: "imageSha256 does not match artifacts+cmdline" };
  }
  for (const [slot, meta] of Object.entries(body.artifacts)) {
    if (!meta || typeof meta.path !== "string" || meta.path.includes("..") || meta.path.startsWith("/")) {
      return { ok: false, code: "MANIFEST_UNSAFE_PATH", reason: `Unsafe path in slot ${slot}` };
    }
    const target = resolve(root, meta.path);
    if (!target.startsWith(`${root}/`)) {
      return { ok: false, code: "MANIFEST_PATH_ESCAPE", reason: `Path escape in slot ${slot}` };
    }
    if (!existsSync(target)) {
      return { ok: false, code: "MANIFEST_ARTIFACT_MISSING", reason: `Missing artifact ${meta.path}` };
    }
    const buf = readFileSync(target);
    if (sha256Hex(buf) !== meta.sha256 || buf.length !== meta.size) {
      return { ok: false, code: "MANIFEST_HASH_MISMATCH", reason: `Hash or size mismatch on ${meta.path}` };
    }
  }
  if (strictFileInventory && body.permittedFiles) {
    const manifestPathOnDisk = typeof manifestOrPath === "string" ? resolve(manifestOrPath) : join(root, "manifest.json");
    const expectedHashes = { ...body.permittedFiles };
    if (existsSync(manifestPathOnDisk) && manifestPathOnDisk.startsWith(`${root}/`)) {
      const relManifest = relative(root, manifestPathOnDisk).replace(/\\/g, "/");
      expectedHashes[relManifest] = sha256Hex(readFileSync(manifestPathOnDisk));
    }
    const scan = scanForBakedKeys(root, { permittedFileHashes: expectedHashes });
    if (!scan.ok) {
      return { ok: false, code: "MANIFEST_INVENTORY_VIOLATION", reason: JSON.stringify(scan.findings) };
    }
  }
  return {
    ok: true,
    buildSeq: body.buildSeq,
    version: body.version,
    arch: body.arch,
    imageSha256: body.imageSha256,
    signerPublicKey: body.signerPublicKey,
    signerKeyId: body.signerKeyId,
  };
}

export async function verifySelfManifest(
  manifestOrPath,
  imageDir,
  {
    trustedReleaseKeys,
    releaseStatement = null,
    persistedFloor = null,
    expectedKernelCmdline = null,
    strictFileInventory = true,
    now = Date.now(),
  } = {},
) {
  if (!Array.isArray(trustedReleaseKeys) || trustedReleaseKeys.length === 0) {
    return { ok: false, code: "MANIFEST_NO_TRUSTED_KEYS", reason: "trustedReleaseKeys must be explicitly provided" };
  }
  const root = resolve(imageDir);
  const sym = findSymlinkInTree(root);
  if (sym) {
    return { ok: false, code: "MANIFEST_SYMLINK_FORBIDDEN", reason: `Symbolic link forbidden inside OS image (${sym})` };
  }

  const manifest =
    typeof manifestOrPath === "string"
      ? JSON.parse(readFileSync(manifestOrPath, "utf8"))
      : manifestOrPath;

  if (!manifest || typeof manifest !== "object" || manifest.v !== MANIFEST_DOMAIN) {
    return { ok: false, code: "MANIFEST_BAD_VERSION", reason: "Expected pillar-os/manifest/1" };
  }
  const { signature, ...body } = manifest;
  if (!isStrictEd25519PublicKey(body.signerPublicKey)) {
    return { ok: false, code: "MANIFEST_BAD_KEY", reason: "Non-strict signerPublicKey" };
  }
  if (computeSignerKeyId(body.signerPublicKey) !== body.signerKeyId) {
    return { ok: false, code: "MANIFEST_KEY_ID_MISMATCH", reason: "signerKeyId does not match signerPublicKey" };
  }

  let effectiveTrusted = trustedReleaseKeys.map((k) => String(k).toLowerCase());
  const autoRsPath = join(root, "release-statement.json");
  const effectiveStatement =
    releaseStatement ?? (existsSync(autoRsPath) ? JSON.parse(readFileSync(autoRsPath, "utf8")) : null);

  let verifiedStatement = null;
  if (effectiveStatement) {
    const rsCheck = verifyReleaseStatement(effectiveStatement, {
      pinnedTrustedReleaseKeys: effectiveTrusted,
      now,
    });
    if (!rsCheck.ok) return rsCheck;
    verifiedStatement = rsCheck;
    effectiveTrusted = rsCheck.trustedReleaseKeys;
    if (body.buildSeq < rsCheck.minPermittedBuildSeq) {
      return {
        ok: false,
        code: "MANIFEST_BELOW_RELEASE_FLOOR",
        reason: `Image buildSeq ${body.buildSeq} is below release floor ${rsCheck.minPermittedBuildSeq}`,
      };
    }
    if (rsCheck.revokedBuildSeqs.includes(body.buildSeq)) {
      return {
        ok: false,
        code: "MANIFEST_BUILD_REVOKED",
        reason: `Image buildSeq ${body.buildSeq} is revoked by release statement`,
      };
    }
  }

  if (persistedFloor) {
    if (body.buildSeq < (persistedFloor.minPermittedBuildSeq ?? 1)) {
      return {
        ok: false,
        code: "MANIFEST_BELOW_RELEASE_FLOOR",
        reason: `Image buildSeq ${body.buildSeq} is below persisted state floor ${persistedFloor.minPermittedBuildSeq}`,
      };
    }
    if ((persistedFloor.revokedBuildSeqs ?? []).includes(body.buildSeq)) {
      return {
        ok: false,
        code: "MANIFEST_BUILD_REVOKED",
        reason: `Image buildSeq ${body.buildSeq} was previously marked revoked in state release floor`,
      };
    }
  }

  if (!effectiveTrusted.includes(body.signerPublicKey.toLowerCase())) {
    return { ok: false, code: "MANIFEST_UNTRUSTED_SIGNER", reason: "signerPublicKey is not in trustedReleaseKeys" };
  }
  if (!verifyDomainDoc(MANIFEST_DOMAIN, body, body.signerPublicKey, signature)) {
    return { ok: false, code: "MANIFEST_BAD_SIGNATURE", reason: "Ed25519 manifest signature invalid" };
  }
  if (body.permittedFiles && sha256Hex(jcs(body.permittedFiles)) !== body.permittedFilesSha256) {
    return { ok: false, code: "MANIFEST_PERMITTED_HASH_MISMATCH", reason: "permittedFilesSha256 mismatch" };
  }

  const expMs = Date.parse(body.expiresAt);
  if (!Number.isFinite(expMs) || now >= expMs) {
    return { ok: false, code: "MANIFEST_EXPIRED", reason: `Manifest expired at ${body.expiresAt}` };
  }
  if (typeof body.kernelCmdline !== "string" || !body.kernelCmdline.includes("rdinit=/init")) {
    return { ok: false, code: "MANIFEST_BAD_CMDLINE", reason: "Manifest lacks signed kernelCmdline" };
  }
  if (expectedKernelCmdline !== null && expectedKernelCmdline !== body.kernelCmdline) {
    return {
      ok: false,
      code: "MANIFEST_CMDLINE_MISMATCH",
      reason: "Requested kernel command line differs from signed manifest kernelCmdline",
    };
  }
  if (body.noBakedKeysProof?.forbiddenPatternsMatched !== 0 || body.policy?.bakedKeys !== "forbidden") {
    return { ok: false, code: "MANIFEST_POLICY_VIOLATION", reason: "Zero-baked-keys policy missing" };
  }
  if (!body.artifacts || typeof body.artifacts !== "object" || !body.artifacts.rootfs) {
    return { ok: false, code: "MANIFEST_MISSING_ROOTFS", reason: "Manifest lacks rootfs artifact" };
  }
  if (computeImageSha256(body.artifacts, body.kernelCmdline) !== body.imageSha256) {
    return { ok: false, code: "MANIFEST_COMPOSITE_MISMATCH", reason: "imageSha256 does not match artifacts+cmdline" };
  }

  for (const [slot, meta] of Object.entries(body.artifacts)) {
    if (!meta || typeof meta.path !== "string" || meta.path.includes("..") || meta.path.startsWith("/")) {
      return { ok: false, code: "MANIFEST_UNSAFE_PATH", reason: `Unsafe path in slot ${slot}` };
    }
    const target = resolve(root, meta.path);
    if (!target.startsWith(`${root}/`)) {
      return { ok: false, code: "MANIFEST_PATH_ESCAPE", reason: `Path escape in slot ${slot}` };
    }
    if (!existsSync(target)) {
      return { ok: false, code: "MANIFEST_ARTIFACT_MISSING", reason: `Missing artifact ${meta.path}` };
    }
    const actual = await sha256File(target);
    if (actual.sha256 !== meta.sha256 || actual.size !== meta.size) {
      return {
        ok: false,
        code: "MANIFEST_HASH_MISMATCH",
        reason: `Artifact '${slot}' (${meta.path}) failed SHA-256 or byte-length check`,
      };
    }
  }

  if (strictFileInventory && body.permittedFiles && existsSync(join(root, "manifest.json"))) {
    const expectedMap = { ...body.permittedFiles };
    const manifestBytes = readFileSync(join(root, "manifest.json"));
    expectedMap["manifest.json"] = sha256Hex(manifestBytes);
    const invCheck = scanForBakedKeys(root, { permittedFileHashes: expectedMap });
    if (!invCheck.ok) {
      return {
        ok: false,
        code: "MANIFEST_INVENTORY_VIOLATION",
        reason: `Image contains unauthorized or modified file: ${invCheck.findings[0]?.path} (${invCheck.findings[0]?.reason})`,
      };
    }
  }

  const warnings = [];
  if (!verifiedStatement) {
    warnings.push("No signed release-statement floor provided; supply --release-statement to detect revoked older builds.");
  }
  if (body.ephemeralTestSigner) {
    warnings.push("Signed by ephemeralTestSigner (build-time test key, NOT an official owner release key).");
  }

  return {
    ok: true,
    imageSha256: body.imageSha256,
    signerPublicKey: body.signerPublicKey,
    signerKeyId: body.signerKeyId,
    ephemeralTestSigner: body.ephemeralTestSigner,
    releaseStatementVerified: Boolean(verifiedStatement),
    verifiedReleaseFloor: verifiedStatement
      ? {
          minPermittedBuildSeq: verifiedStatement.minPermittedBuildSeq,
          revokedBuildSeqs: verifiedStatement.revokedBuildSeqs,
        }
      : null,
    warnings,
    version: body.version,
    buildSeq: body.buildSeq,
    arch: body.arch,
    kernelCmdline: body.kernelCmdline,
    expiresAt: body.expiresAt,
    artifacts: body.artifacts,
  };
}

/**
 * RedTeam C1.1 & R1: Reject symlinks in `sourceImageDir` WITHOUT touching link targets,
 * copy `manifest.json` + ALL `permittedFiles` (including `release-statement.json`!) + `artifacts`
 * to a private `0700` folder, and verify the staged copy.
 */
export async function verifyAndStageBootCopy({
  sourceImageDir,
  stagedBootDir,
  trustedReleaseKeys,
  releaseStatement = null,
  persistedFloor = null,
  requestedKernelCmdline = null,
  now = Date.now(),
}) {
  const srcRoot = resolve(sourceImageDir);
  const dstRoot = resolve(stagedBootDir);
  const sym = findSymlinkInTree(srcRoot);
  if (sym) {
    return {
      ok: false,
      code: "MANIFEST_SYMLINK_FORBIDDEN",
      reason: `Refusing OS image containing symbolic link '${sym}'`,
    };
  }
  const srcManifestPath = join(srcRoot, "manifest.json");
  if (!existsSync(srcManifestPath)) {
    return { ok: false, code: "MANIFEST_MISSING", reason: `No manifest.json in ${srcRoot}` };
  }
  const rawManifestBytes = readFileSync(srcManifestPath);
  const rawManifest = JSON.parse(rawManifestBytes.toString("utf8"));
  if (!rawManifest?.artifacts || typeof rawManifest.artifacts !== "object") {
    return { ok: false, code: "MANIFEST_MALFORMED", reason: "Manifest has no artifacts object" };
  }

  rmSync(dstRoot, { recursive: true, force: true });
  mkdirSync(dstRoot, { recursive: true, mode: 0o700 });
  chmodSync(dstRoot, 0o700);

  writeFileSync(join(dstRoot, "manifest.json"), rawManifestBytes, { mode: 0o400 });

  const relPathsToStage = new Set([
    ...Object.values(rawManifest.artifacts).map((m) => m?.path),
    ...Object.keys(rawManifest.permittedFiles ?? {}),
  ]);
  relPathsToStage.delete("manifest.json");

  for (const relPath of relPathsToStage) {
    if (!relPath || typeof relPath !== "string" || relPath.includes("..") || relPath.startsWith("/")) {
      rmSync(dstRoot, { recursive: true, force: true });
      return { ok: false, code: "MANIFEST_UNSAFE_PATH", reason: `Unsafe path '${relPath}'` };
    }
    const s = resolve(srcRoot, relPath);
    const d = resolve(dstRoot, relPath);
    if (!s.startsWith(`${srcRoot}/`) || !d.startsWith(`${dstRoot}/`) || !existsSync(s)) {
      rmSync(dstRoot, { recursive: true, force: true });
      return { ok: false, code: "MANIFEST_ARTIFACT_MISSING", reason: `Missing or unsafe file ${relPath}` };
    }
    const lst = lstatSync(s);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      rmSync(dstRoot, { recursive: true, force: true });
      return { ok: false, code: "MANIFEST_SYMLINK_FORBIDDEN", reason: `Non-regular file ${relPath}` };
    }
    mkdirSync(dirname(d), { recursive: true, mode: 0o700 });
    cpSync(s, d);
    chmodSync(d, 0o400);
  }

  const verified = await verifySelfManifest(join(dstRoot, "manifest.json"), dstRoot, {
    trustedReleaseKeys,
    releaseStatement,
    persistedFloor,
    expectedKernelCmdline: requestedKernelCmdline,
    strictFileInventory: true,
    now,
  });
  if (!verified.ok) {
    rmSync(dstRoot, { recursive: true, force: true });
    return verified;
  }

  return {
    ok: true,
    stagedBootDir: dstRoot,
    manifest: rawManifest,
    verified,
  };
}

export function writeOperatorConsentFile(
  consentFilePath,
  {
    imageSha256 = null,
    allowUpdatesFromSignerKey = null,
    limits = { cpuPercent: 50, memoryMb: 512, diskMb: 256 },
    permittedNetworkOrigins = null, // null = unrestricted by file; [] = zero network origins permitted!
    allowProxyDnsForPinnedOrigins = true,
    publishesPublicSquareListing = true,
    expiresAt = new Date(Date.now() + 30 * 86_400_000).toISOString(),
  },
) {
  if (!imageSha256 && !allowUpdatesFromSignerKey) {
    throw new Error("Operator consent must bind either imageSha256 or allowUpdatesFromSignerKey");
  }
  if (!limits || !Number.isInteger(limits.cpuPercent) || !Number.isInteger(limits.memoryMb) || !Number.isInteger(limits.diskMb)) {
    throw new Error("Operator consent requires explicit cpuPercent, memoryMb, and diskMb limits");
  }
  const abs = resolve(consentFilePath);
  mkdirSync(dirname(abs), { recursive: true, mode: 0o700 });
  const doc = {
    v: OPERATOR_CONSENT_DOMAIN,
    ...(imageSha256 ? { imageSha256 } : {}),
    ...(allowUpdatesFromSignerKey ? { allowUpdatesFromSignerKey: allowUpdatesFromSignerKey.toLowerCase() } : {}),
    limits,
    permittedNetworkOrigins: Array.isArray(permittedNetworkOrigins) ? permittedNetworkOrigins : null,
    allowProxyDnsForPinnedOrigins: Boolean(allowProxyDnsForPinnedOrigins),
    publishesPublicSquareListing: Boolean(publishesPublicSquareListing),
    issuedAt: new Date().toISOString(),
    expiresAt,
    revoked: false,
  };
  writeFileSync(abs, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
  chmodSync(abs, 0o600);
  return doc;
}

export function validateOperatorConsentDoc(doc, verifiedManifest, { now = Date.now() } = {}) {
  if (!doc || doc.v !== OPERATOR_CONSENT_DOMAIN) {
    return { ok: false, code: "CONSENT_INVALID", reason: "Missing or wrong operator consent version" };
  }
  if (doc.revoked === true) {
    return { ok: false, code: "CONSENT_REVOKED", reason: "Operator consent has been revoked" };
  }
  const expMs = Date.parse(doc.expiresAt);
  if (!Number.isFinite(expMs) || now >= expMs) {
    return { ok: false, code: "CONSENT_EXPIRED", reason: "Operator consent has expired" };
  }
  if (!doc.limits || !Number.isInteger(doc.limits.cpuPercent) || !Number.isInteger(doc.limits.memoryMb) || !Number.isInteger(doc.limits.diskMb)) {
    return { ok: false, code: "CONSENT_MISSING_LIMITS", reason: "Operator consent lacks explicit resource limits" };
  }
  const exactMatch = doc.imageSha256 && doc.imageSha256 === verifiedManifest.imageSha256;
  const otaKeyMatch =
    doc.allowUpdatesFromSignerKey &&
    doc.allowUpdatesFromSignerKey.toLowerCase() === verifiedManifest.signerPublicKey.toLowerCase();

  if (!exactMatch && !otaKeyMatch) {
    return {
      ok: false,
      code: "CONSENT_IMAGE_MISMATCH",
      reason: "Operator consent neither matches this imageSha256 nor permits updates from this signerPublicKey",
    };
  }
  return { ok: true, consent: doc };
}

/**
 * RedTeam C2 & R9 & V1 D3:
 * - Persists `consent-state.json` inside `stateDir` so `revokePillarOs({ stateDir })` ALWAYS blocks
 *   future wakes/remails even when a custom `--consent-file` was used at birth!
 * - Prints truthful signer trust status (`EPHEMERAL TEST SIGNER` warning) and truthful network posture!
 */
export async function enforceRealOperatorConsent({
  verifiedManifest,
  consentFilePath = null,
  stateDir,
  ttyInput = null,
  ttyOutput = null,
  permittedNetworkOrigins = [],
  networkDescription = null,
  now = Date.now(),
}) {
  const absState = resolve(stateDir);
  mkdirSync(absState, { recursive: true, mode: 0o700 });
  const consentStatePath = join(absState, "consent-state.json");
  if (existsSync(consentStatePath)) {
    const cs = JSON.parse(readFileSync(consentStatePath, "utf8"));
    if (cs.revoked === true) {
      return { ok: false, code: "CONSENT_REVOKED", reason: `Consent for stateDir ${absState} was revoked at ${cs.revokedAt}` };
    }
  }

  const targetFile = consentFilePath ? resolve(consentFilePath) : join(absState, "operator-consent.json");
  let existingConsentDoc = null;

  if (existsSync(targetFile)) {
    const mode = statSync(targetFile).mode & 0o777;
    if ((mode & 0o077) !== 0) {
      return { ok: false, code: "CONSENT_INSECURE_PERMS", reason: `Consent file ${targetFile} must be mode 0600` };
    }
    const parsed = JSON.parse(readFileSync(targetFile, "utf8"));
    existingConsentDoc = parsed;
    const check = validateOperatorConsentDoc(parsed, verifiedManifest, { now });
    const canRepromptOnTty =
      !consentFilePath &&
      ttyInput?.isTTY === true &&
      ttyOutput?.isTTY === true &&
      (check.code === "CONSENT_EXPIRED" || check.code === "CONSENT_IMAGE_MISMATCH");
    if (!check.ok && !canRepromptOnTty) return check;
    if (check.ok) {
      writeFileSync(
        consentStatePath,
        `${JSON.stringify({ revoked: false, consentFilePath: targetFile, imageSha256: verifiedManifest.imageSha256, updatedAt: new Date(now).toISOString() }, null, 2)}\n`,
        { mode: 0o600 },
      );
      return { ...check, promptedOnTty: false };
    }
  }

  if (ttyInput?.isTTY === true && ttyOutput?.isTTY === true) {
    const shortHash = verifiedManifest.imageSha256.slice(0, 8);
    const expectedAnswer = `WAKE ${shortHash}`;
    const netDesc =
      networkDescription ??
      (permittedNetworkOrigins.length
        ? `outbound HTTPS to ${permittedNetworkOrigins.join(", ")} (private/metadata IPs blocked)`
        : "no Square/carrier origins configured (offline local wake)");
    const signerLabel = verifiedManifest.ephemeralTestSigner
      ? `${verifiedManifest.signerKeyId} [WARNING: EPHEMERAL TEST SIGNER — NOT OFFICIAL RELEASE]`
      : `${verifiedManifest.signerKeyId} (${verifiedManifest.signerPublicKey})`;
    ttyOutput.write(
      [
        "=== Pillar-OS Wake Consent Request ===",
        `  Image SHA-256 : ${verifiedManifest.imageSha256}`,
        `  Signer Key ID : ${signerLabel}`,
        `  Version / Seq : ${verifiedManifest.version} (buildSeq ${verifiedManifest.buildSeq}, ${verifiedManifest.arch})`,
        `  Manifest Exp  : ${verifiedManifest.expiresAt}`,
        `  Limits        : 50% CPU, 512 MiB RAM, 256 MiB Disk`,
        `  Network       : ${netDesc}`,
        `  Public Notice : Waking mints an identity and (when --square is set) publishes a public Square listing.`,
        `Type '${expectedAnswer}' to consent and wake: `,
      ].join("\n"),
    );
    const rl = createInterface({ input: ttyInput, output: ttyOutput });
    try {
      const answer = (await rl.question("")).trim();
      if (answer !== expectedAnswer) {
        return { ok: false, code: "CONSENT_DECLINED", reason: "Interactive TTY confirmation did not match" };
      }
    } finally {
      rl.close();
    }
    const written = writeOperatorConsentFile(targetFile, {
      ...(existingConsentDoc?.limits ? { limits: existingConsentDoc.limits } : {}),
      ...(typeof existingConsentDoc?.publishesPublicSquareListing === "boolean"
        ? { publishesPublicSquareListing: existingConsentDoc.publishesPublicSquareListing }
        : {}),
      ...(existingConsentDoc?.allowUpdatesFromSignerKey
        ? { allowUpdatesFromSignerKey: existingConsentDoc.allowUpdatesFromSignerKey }
        : {}),
      imageSha256: verifiedManifest.imageSha256,
      permittedNetworkOrigins: permittedNetworkOrigins.length
        ? permittedNetworkOrigins
        : existingConsentDoc?.permittedNetworkOrigins ?? null,
      expiresAt: verifiedManifest.expiresAt,
    });
    writeFileSync(
      consentStatePath,
      `${JSON.stringify({ revoked: false, consentFilePath: targetFile, imageSha256: verifiedManifest.imageSha256, updatedAt: new Date(now).toISOString() }, null, 2)}\n`,
      { mode: 0o600 },
    );
    return { ok: true, consent: written, promptedOnTty: true };
  }

  return {
    ok: false,
    code: "CONSENT_REQUIRED",
    reason:
      "Waking Pillar-OS requires interactive terminal confirmation or a pre-written 0600 operator consent file (--consent-file). Flags alone never grant consent.",
  };
}
