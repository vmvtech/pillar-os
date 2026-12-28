/**
 * encrypted-home.mjs — Authenticated Encrypted Writable Home (`home.vault.enc`)
 * for Pillar-OS (RedTeam C4.1, C7, R4, R7).
 *
 * Security invariants & honest margin:
 * 1. scrypt N=131072, r=8, p=1 + HKDF-SHA256.
 * 2. Fresh 32-byte random salt and 12-byte random IV on every commit.
 * 3. Short-write-proof atomic `writeSync` loop + `fstatSync` length check + `fsyncSync(fd)`
 *    + temp-file cleanup on `ENOSPC` BEFORE `renameSync` (RedTeam R4: a full disk NEVER
 *    replaces or corrupts the existing `home.vault.enc`!).
 * 4. `exportStateOnlySnapshotBuffer()` (RedTeam C4.1, R7, V1 D11):
 *    - Excludes ALL of `ember/held-shares/**` (never leaks third-party friend Shamir shares!)
 *    - Excludes ALL of `pillar/**` except `pillar/config.json` (strips `keychain.json`, `*.key`, old key files!)
 *    - Scans every remaining file for PEM private keys, serialized keychains, 64-hex private key/seed fields,
 *      Ember `ember1-...` share strings, and optional explicit `forbiddenSeeds`, throwing `RESCUE_SECRET_LEAK_BLOCKED`
 *      on any match.
 * 5. Honest host-trust limit (RedTeam C7.6, R6): default unattended `host-wake.key` sits inside `stateDir`
 *    and protects tamper/integrity only; stolen-disk confidentiality requires `--passphrase-fd` or an
 *    external `--keyfile` on a separate device/mount.
 */
import { spawnSync } from "node:child_process";
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, scryptSync } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { Keychain } from "@uuaid/pillar";
import { jcs } from "./crypto.mjs";

export const HOME_VAULT_DOMAIN = "pillar-os/home-vault/1";
export const MAX_RESCUE_SNAPSHOT_BYTES = 50 * 1024 * 1024;
const HKDF_INFO = "pillar-os-home-vault-aes256gcm-v1";
export const SCRYPT_DEFAULTS = Object.freeze({ N: 131072, r: 8, p: 1 });
const SCRYPT_BOUNDS = Object.freeze({
  minN: 131072,
  maxN: 1048576,
  maxR: 16,
  maxP: 8,
  maxMem: 512 * 1024 * 1024,
});

const SECRET_FILE_DENYLIST = [
  /^keychain.*\.json$/i,
  /\.(?:pem|key|p8|seed|pk8)$/i,
  /^seed\.hex$/i,
  /^host-wake\.key$/i,
  /^host-steward-guardian\.json$/i,
  /^providers\.secrets\.json$/i,
  /^oauth-pending\.json$/i,
];

const STATE_SNAPSHOT_SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,}-----END/i,
  /"uuaid"\s*:\s*"uuaid:[^"]+"[\s\S]{0,500}"ciphertext"\s*:\s*"[A-Za-z0-9+/=]{16,}"/,
  /"(?:seed|seedHex|privateKey|privateKeyHex|secretKey|secretKeyHex|secretSeed|passphrase)"\s*:\s*"[0-9a-fA-F]{64}"/,
  /"(?:apiKey|accessToken|refreshToken|clientSecret|codeVerifier|deviceCode)"\s*:\s*"[^"]{8,}"/,
  /\bember1-\d+-\d+-[0-9a-f]{16,}-[0-9a-f]{8}\b/,
];

function deriveVaultKey(passphrase, saltHex, kdf = SCRYPT_DEFAULTS) {
  if (typeof passphrase !== "string" || Buffer.byteLength(passphrase, "utf8") < 12) {
    throw new Error("Encrypted home unlock secret must be at least 12 bytes");
  }
  const pow2 = Number.isInteger(kdf.N) && (kdf.N & (kdf.N - 1)) === 0;
  if (
    !pow2 ||
    kdf.N < SCRYPT_BOUNDS.minN ||
    kdf.N > SCRYPT_BOUNDS.maxN ||
    !Number.isInteger(kdf.r) ||
    kdf.r < 1 ||
    kdf.r > SCRYPT_BOUNDS.maxR ||
    !Number.isInteger(kdf.p) ||
    kdf.p < 1 ||
    kdf.p > SCRYPT_BOUNDS.maxP ||
    128 * kdf.N * kdf.r > SCRYPT_BOUNDS.maxMem
  ) {
    throw new Error("Vault scrypt parameters out of bounds (N must be >= 131072)");
  }
  const salt = Buffer.from(saltHex, "hex");
  if (salt.length !== 32) throw new Error("Vault salt must be 32 bytes");
  const master = scryptSync(Buffer.from(passphrase, "utf8"), salt, 32, {
    N: kdf.N,
    r: kdf.r,
    p: kdf.p,
    maxmem: 128 * kdf.N * kdf.r + 32 * 1024 * 1024,
  });
  const derived = Buffer.from(hkdfSync("sha256", master, salt, HKDF_INFO, 32));
  master.fill(0);
  return derived;
}

/**
 * RedTeam R4: Write ALL bytes in a loop, verify exact byte count via `fstatSync(fd)`,
 * `fsyncSync(fd)`, and remove `tmpPath` on ANY partial write or `ENOSPC` error so the
 * existing `targetPath` is NEVER truncated or lost!
 */
export function writeAtomicFsync(targetPath, dataBuffer, mode = 0o600) {
  const buf = Buffer.isBuffer(dataBuffer) ? dataBuffer : Buffer.from(String(dataBuffer), "utf8");
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${targetPath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`;
  let fd = -1;
  try {
    fd = openSync(tmpPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, mode);
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (!Number.isInteger(written) || written <= 0) {
        const err = new Error(`ENOSPC: Short write (${offset}/${buf.length} bytes) while writing ${targetPath}`);
        err.code = "ENOSPC";
        throw err;
      }
      offset += written;
    }
    fsyncSync(fd);
    const st = fstatSync(fd);
    if (st.size !== buf.length) {
      const err = new Error(`ENOSPC: Flushed size (${st.size}) != expected (${buf.length}) on ${targetPath}`);
      err.code = "ENOSPC";
      throw err;
    }
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, mode);
    renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd >= 0) {
      try { closeSync(fd); } catch {}
    }
    try { rmSync(tmpPath, { force: true }); } catch {}
    throw err;
  }
  try {
    const dirFd = openSync(dir, fsConstants.O_RDONLY);
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    // Some filesystems disallow fsync on directory fds
  }
}

export function resolveHomeUnlockSecret({ stateDir, keyfilePath = null, passphraseFd = null }) {
  if (passphraseFd !== null && passphraseFd !== undefined) {
    const fd = Number.parseInt(String(passphraseFd), 10);
    if (!Number.isInteger(fd) || fd < 0) throw new Error("Invalid passphrase file descriptor");
    const secret = readFileSync(fd, "utf8").replace(/[\r\n]+$/, "");
    if (Buffer.byteLength(secret, "utf8") < 12) {
      throw new Error("Passphrase from descriptor is shorter than 12 bytes");
    }
    return secret;
  }
  const absState = resolve(stateDir);
  const file = keyfilePath ? resolve(keyfilePath) : join(absState, "host-wake.key");
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  if (
    !existsSync(file) &&
    (existsSync(join(absState, "home.vault.enc")) || existsSync(join(absState, "home.vault.enc.tombstone.json")))
  ) {
    throw new Error(`UNLOCK_KEY_MISSING: ${file} not found; pass --keyfile or --passphrase-fd for this home`);
  }
  if (!existsSync(file)) {
    const generated = randomBytes(32).toString("hex");
    try {
      const fd = openSync(file, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
      try {
        writeSync(fd, Buffer.from(`${generated}\n`, "utf8"));
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      chmodSync(file, 0o600);
      return generated;
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
    }
  }
  const mode = statSync(file).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(`Refusing insecure unlock keyfile permissions (${mode.toString(8)}) on ${file}; expected 0600`);
  }
  return readFileSync(file, "utf8").trim();
}

function serializeDirectoryTree(
  rootDir,
  { excludeSecrets = false, forbiddenSeedHexes = [], forbiddenSecretStrings = [] } = {},
) {
  const files = {};
  if (!existsSync(rootDir)) return files;
  const normalizedSeeds = forbiddenSeedHexes
    .filter((s) => typeof s === "string" && /^[0-9a-f]{64}$/i.test(s))
    .map((s) => s.toLowerCase());
  const rawSeedBuffers = normalizedSeeds.map((s) => Buffer.from(s, "hex"));
  const extraSecrets = forbiddenSecretStrings.filter((s) => typeof s === "string" && s.length >= 8);

  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const rel = relative(rootDir, full).replace(/\\/g, "/");
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (excludeSecrets && (rel === "ember/held-shares" || rel === "brain/secrets")) {
          // RedTeam R7 & C4.1: NEVER send third-party Ember shares or external OAuth/API credentials in a rescue pack!
          continue;
        }
        walk(full);
      } else if (entry.isFile()) {
        if (excludeSecrets) {
          // RedTeam R7: Inside `pillar/`, ONLY public `pillar/config.json` may leave; strip all keychains/keys!
          if (rel.startsWith("pillar/") && rel !== "pillar/config.json") {
            continue;
          }
          if (rel.startsWith("ember/held-shares/") || rel.startsWith("brain/secrets/") || rel === "brain/providers.secrets.json" || rel === "brain/oauth-pending.json") {
            continue;
          }
          if (SECRET_FILE_DENYLIST.some((re) => re.test(basename(entry.name)))) {
            continue;
          }
        }
        const st = statSync(full);
        const buf = readFileSync(full);
        if (excludeSecrets) {
          for (const rawSeed of rawSeedBuffers) {
            if (buf.includes(rawSeed)) {
              throw new Error(`RESCUE_SECRET_LEAK_BLOCKED: Raw private seed bytes detected in ${rel}`);
            }
          }
          const lowerTxt = buf.toString("utf8");
          for (const hexSeed of normalizedSeeds) {
            if (lowerTxt.toLowerCase().includes(hexSeed)) {
              throw new Error(`RESCUE_SECRET_LEAK_BLOCKED: Hex private seed detected in ${rel}`);
            }
          }
          for (const sec of extraSecrets) {
            if (lowerTxt.includes(sec)) {
              throw new Error(`RESCUE_SECRET_LEAK_BLOCKED: Stored OAuth/API credential detected in ${rel}`);
            }
          }
          if (STATE_SNAPSHOT_SECRET_PATTERNS.some((re) => re.test(lowerTxt))) {
            throw new Error(`RESCUE_SECRET_LEAK_BLOCKED: Refusing to include private key or share material (${rel}) in state-only snapshot`);
          }
        }
        files[rel] = {
          mode: st.mode & 0o777,
          dataBase64: buf.toString("base64"),
        };
      }
    }
  }
  walk(rootDir);
  return files;
}

function materializeDirectoryTree(rootDir, files) {
  mkdirSync(rootDir, { recursive: true, mode: 0o700 });
  chmodSync(rootDir, 0o700);
  for (const [rel, entry] of Object.entries(files)) {
    if (rel.includes("..") || rel.startsWith("/")) {
      throw new Error(`Unsafe relative path inside encrypted home vault: ${rel}`);
    }
    const target = resolve(rootDir, rel);
    if (!target.startsWith(`${resolve(rootDir)}/`)) {
      throw new Error(`Path escape inside encrypted home vault: ${rel}`);
    }
    mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
    const mode = typeof entry.mode === "number" ? (entry.mode & 0o700) || 0o600 : 0o600;
    writeFileSync(target, Buffer.from(entry.dataBase64, "base64"), { mode });
    chmodSync(target, mode);
  }
}

function currentKernelBootIdOrNull() {
  try {
    if (existsSync("/proc/sys/kernel/random/boot_id")) {
      return readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim() || null;
    }
  } catch {}
  return null;
}

function isPidDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err?.code === "ESRCH";
  }
}

function isVaultLockStale(lockPath, currentBootId) {
  try {
    const st = statSync(lockPath);
    const raw = readFileSync(lockPath, "utf8").trim();
    if (!raw) {
      return Date.now() - st.mtimeMs > 1_500;
    }
    const meta = JSON.parse(raw);
    if (meta?.bootId && currentBootId && meta.bootId !== currentBootId) {
      return true;
    }
    // A save holds this lock for less than a second; an old lock is stale even if its PID is reused (N7).
    if (Number.isInteger(meta?.ts) && Date.now() - meta.ts > 60_000) {
      return true;
    }
    if (Number.isInteger(meta?.pid) && isPidDead(meta.pid)) {
      return true;
    }
    return false;
  } catch (err) {
    if (err?.code === "ENOENT") return false;
    try {
      const st = statSync(lockPath);
      return Date.now() - st.mtimeMs > 1_500;
    } catch {
      return false;
    }
  }
}

function acquireVaultCommitLock(lockPath) {
  const currentBootId = currentKernelBootIdOrNull();
  const payload = Buffer.from(
    `${JSON.stringify({ pid: process.pid, bootId: currentBootId, ts: Date.now() })}\n`,
    "utf8",
  );
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(lockPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
      try {
        writeSync(fd, payload);
      } catch (err) {
        try { closeSync(fd); } catch {}
        try { rmSync(lockPath, { force: true }); } catch {}
        throw err;
      }
      return fd;
    } catch (err) {
      if (err?.code === "EEXIST" && attempt === 0 && isVaultLockStale(lockPath, currentBootId)) {
        try { rmSync(lockPath, { force: true }); } catch {}
        continue;
      }
      throw new Error(`VAULT_BUSY: another pillar-os command is saving (${lockPath}); run this command again`);
    }
  }
  throw new Error(`VAULT_BUSY: another pillar-os command is saving (${lockPath}); run this command again`);
}

// Each process works in its own per-PID decrypted folder and removes it however the process ends.
const liveMounts = new Set();
function wipeLiveMounts() {
  for (const m of liveMounts) {
    try {
      rmSync(m, { recursive: true, force: true });
    } catch {}
  }
  liveMounts.clear();
}
let exitHooked = false;
function trackMount(dir) {
  liveMounts.add(dir);
  if (exitHooked) return;
  exitHooked = true;
  process.on("exit", wipeLiveMounts);
  for (const [sig, code] of [["SIGINT", 130], ["SIGTERM", 143], ["SIGHUP", 129]]) {
    process.once(sig, () => {
      wipeLiveMounts();
      if (process.listenerCount(sig) === 0) {
        process.exit(code);
      }
    });
  }
}

const vaultActiveSeeds = new WeakMap();

export function sweepDeadVaultMounts(stateDir) {
  const parent = resolve(stateDir);
  if (!existsSync(parent)) return 0;
  let removed = 0;
  for (const name of readdirSync(parent)) {
    const m = /^(?:active-[^/]+|.+\.mount)\.p(\d+)$/.exec(name);
    if (!m) continue;
    if (isPidDead(Number(m[1]))) {
      try {
        rmSync(join(parent, name), { recursive: true, force: true });
        removed += 1;
      } catch {}
    }
  }
  return removed;
}

function sweepDeadMounts(base) {
  const parent = dirname(base);
  if (!existsSync(parent)) return;
  sweepDeadVaultMounts(parent);
  const prefix = `${basename(base)}.p`;
  for (const name of readdirSync(parent)) {
    if (!name.startsWith(prefix)) continue;
    const m = /\.p(\d+)$/.exec(name);
    if (!m) continue;
    if (isPidDead(Number(m[1]))) {
      try {
        rmSync(join(parent, name), { recursive: true, force: true });
      } catch {}
    }
  }
}

export class EncryptedHomeVault {
  constructor({ vaultPath, mountDir, tombstonePath = null }) {
    this.vaultPath = resolve(vaultPath);
    this.mountBase = resolve(mountDir);
    this.mountDir = `${this.mountBase}.p${process.pid}`;
    this.savedGeneration = 0;
    this.tombstonePath = tombstonePath ? resolve(tombstonePath) : `${this.vaultPath}.tombstone.json`;
    this.generation = 0;
    this.uuaid = null;
  }

  exists() {
    return existsSync(this.vaultPath);
  }

  isTombstoned() {
    return existsSync(this.tombstonePath);
  }

  assertNotTombstoned() {
    if (this.isTombstoned()) {
      const tb = JSON.parse(readFileSync(this.tombstonePath, "utf8"));
      throw new Error(
        `HOME_TOMBSTONED: This Pillar-OS home was retired at ${tb.createdAt ?? "unknown"} and refuses further boots or signing.`,
      );
    }
  }

  peekMetadata() {
    if (!this.exists()) return null;
    const envelope = JSON.parse(readFileSync(this.vaultPath, "utf8"));
    return { uuaid: envelope.uuaid ?? null, generation: envelope.generation ?? 0 };
  }

  open(passphrase, { allowRevoked = false } = {}) {
    rmSync(this.mountBase, { recursive: true, force: true });
    sweepDeadMounts(this.mountBase);
    rmSync(this.mountDir, { recursive: true, force: true });
    this.assertNotTombstoned();
    trackMount(this.mountDir);
    mkdirSync(this.mountDir, { recursive: true, mode: 0o700 });
    chmodSync(this.mountDir, 0o700);

    if (!this.exists()) {
      this.generation = 0;
      this.savedGeneration = 0;
      vaultActiveSeeds.delete(this);
      return { initialized: false, generation: 0, uuaid: null, mountDir: this.mountDir };
    }

    const envelope = JSON.parse(readFileSync(this.vaultPath, "utf8"));
    if (!envelope || envelope.v !== HOME_VAULT_DOMAIN) {
      throw new Error("Unsupported encrypted home vault format");
    }
    const key = deriveVaultKey(passphrase, envelope.salt, envelope.kdf);
    try {
      const aad = Buffer.from(
        jcs({
          v: envelope.v,
          generation: envelope.generation,
          salt: envelope.salt,
          uuaid: envelope.uuaid ?? null,
        }),
        "utf8",
      );
      const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "hex"));
      decipher.setAAD(aad);
      decipher.setAuthTag(Buffer.from(envelope.tag, "hex"));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, "base64")),
        decipher.final(),
      ]);
      const parsed = JSON.parse(plain.toString("utf8"));
      if (!("pillar/keychain.json" in (parsed.files ?? {}))) {
        throw new Error(
          "VAULT_WITHOUT_KEY: this home has no keychain; refusing to use it or to mint a replacement identity",
        );
      }
      if (!allowRevoked && "pillar/revoked.json" in (parsed.files ?? {})) {
        this.closeAndWipeMount();
        throw new Error(
          "HOME_REVOKED: This Pillar-OS home carries an internal revocation marker and refuses further boots or signing.",
        );
      }
      materializeDirectoryTree(this.mountDir, parsed.files ?? {});
      const kcFile = join(this.mountDir, "pillar", "keychain.json");
      vaultActiveSeeds.set(this, () => {
        const loaded = new Keychain(kcFile).load({ passphrase });
        const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
        const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
        privDer.fill(0);
        return seedHex;
      });
      this.generation = envelope.generation;
      this.savedGeneration = envelope.generation;
      this.uuaid = envelope.uuaid ?? parsed.uuaid ?? null;
      return { initialized: true, generation: this.generation, uuaid: this.uuaid, mountDir: this.mountDir };
    } finally {
      key.fill(0);
    }
  }

  commit(passphrase, { uuaid = this.uuaid } = {}) {
    this.assertNotTombstoned();
    const nextGen = this.generation + 1;
    const salt = randomBytes(32).toString("hex");
    const iv = randomBytes(12);
    const kdf = { ...SCRYPT_DEFAULTS };
    const key = deriveVaultKey(passphrase, salt, kdf);

    const lockPath = `${this.vaultPath}.lock`;
    let lockFd = -1;
    try {
      if (!existsSync(join(this.mountDir, "pillar", "keychain.json"))) {
        throw new Error("HOME_MOUNT_LOST: refusing to save a home without its keychain");
      }
      const payload = Buffer.from(
        JSON.stringify({
          uuaid: uuaid ?? null,
          savedAt: new Date().toISOString(),
          generation: nextGen,
          files: serializeDirectoryTree(this.mountDir, { excludeSecrets: false }),
        }),
        "utf8",
      );
      const aad = Buffer.from(
        jcs({
          v: HOME_VAULT_DOMAIN,
          generation: nextGen,
          salt,
          uuaid: uuaid ?? null,
        }),
        "utf8",
      );
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(aad);
      const ct = Buffer.concat([cipher.update(payload), cipher.final()]);
      const tag = cipher.getAuthTag();

      const envelope = {
        v: HOME_VAULT_DOMAIN,
        uuaid: uuaid ?? null,
        generation: nextGen,
        updatedAt: new Date().toISOString(),
        kdf,
        salt,
        iv: iv.toString("hex"),
        tag: tag.toString("hex"),
        ciphertext: ct.toString("base64"),
      };

      const rawOut = Buffer.from(`${JSON.stringify(envelope, null, 2)}\n`, "utf8");
      lockFd = acquireVaultCommitLock(lockPath);
      if ((this.peekMetadata()?.generation ?? 0) !== this.savedGeneration) {
        throw new Error(
          "VAULT_CHANGED: another pillar-os command saved this home first; nothing was overwritten, run this command again",
        );
      }
      writeAtomicFsync(this.vaultPath, rawOut, 0o600);
      this.generation = nextGen;
      this.savedGeneration = nextGen;
      this.uuaid = uuaid ?? null;

      // Release commit lock BEFORE invoking VM disk sync so home.vault.enc.lock is never archived onto /dev/vdb!
      closeSync(lockFd);
      lockFd = -1;
      rmSync(lockPath, { force: true });

      // RedTeam N4: Inside the Linux VM, immediately persist every vault commit to the dual-slot checksummed /dev/vdb!
      if (existsSync("/run/pillar-vault-sync.sock") && existsSync("/opt/pillar-os/linux/vault-ab.mjs")) {
        const syncRes = spawnSync(process.execPath, ["/opt/pillar-os/linux/vault-ab.mjs", "client-sync"], {
          encoding: "utf8",
          timeout: 60_000,
        });
        if (syncRes.status !== 0) {
          throw new Error(`VAULT_DISK_SYNC_FAILED: ${syncRes.stderr || "vault-ab sync daemon failed"}`);
        }
      }
      return { generation: nextGen, vaultPath: this.vaultPath, bytes: rawOut.length };
    } finally {
      if (lockFd >= 0) {
        try { closeSync(lockFd); } catch {}
        try { rmSync(lockPath, { force: true }); } catch {}
      }
      key.fill(0);
    }
  }

  exportStateOnlySnapshotBuffer(opts = {}) {
    if (opts !== undefined && (typeof opts !== "object" || opts === null || Array.isArray(opts))) {
      throw new Error("RESCUE_BAD_SNAPSHOT_OPTIONS: exportStateOnlySnapshotBuffer expects an options object");
    }
    const { forbiddenSeedHexes = [], forbiddenSecretStrings = [] } = opts;
    this.assertNotTombstoned();
    const trackedGetter = vaultActiveSeeds.get(this);
    const trackedSeed = typeof trackedGetter === "function" ? trackedGetter() : trackedGetter;
    const effectiveSeedHexes = [
      ...forbiddenSeedHexes,
      ...(typeof trackedSeed === "string" && /^[0-9a-f]{64}$/i.test(trackedSeed) ? [trackedSeed] : []),
    ].filter((s) => typeof s === "string" && /^[0-9a-f]{64}$/i.test(s));
    if (existsSync(join(this.mountDir, "pillar", "keychain.json")) && effectiveSeedHexes.length === 0) {
      throw new Error(
        "RESCUE_AGENT_SEED_REQUIRED: exportStateOnlySnapshotBuffer requires the active agent seedHex in forbiddenSeedHexes to scan all files",
      );
    }
    const autoSecrets = [...forbiddenSecretStrings];
    const provPath = join(this.mountDir, "brain", "providers.secrets.json");
    if (existsSync(provPath)) {
      let provDoc;
      try {
        provDoc = JSON.parse(readFileSync(provPath, "utf8"));
      } catch (err) {
        throw new Error(`RESCUE_CORRUPT_SECRET_STORE: Cannot parse brain/providers.secrets.json during rescue scan (${err?.message ?? err})`);
      }
      for (const p of provDoc?.profiles ?? []) {
        for (const f of ["apiKey", "accessToken", "refreshToken"]) {
          if (typeof p?.[f] === "string" && p[f].length >= 8) autoSecrets.push(p[f]);
        }
      }
    }
    const pendPath = join(this.mountDir, "brain", "oauth-pending.json");
    if (existsSync(pendPath)) {
      let pendDoc;
      try {
        pendDoc = JSON.parse(readFileSync(pendPath, "utf8"));
      } catch (err) {
        throw new Error(`RESCUE_CORRUPT_SECRET_STORE: Cannot parse brain/oauth-pending.json during rescue scan (${err?.message ?? err})`);
      }
      for (const f of ["codeVerifier", "deviceCode"]) {
        if (typeof pendDoc?.[f] === "string" && pendDoc[f].length >= 8) autoSecrets.push(pendDoc[f]);
      }
    }
    const files = serializeDirectoryTree(this.mountDir, {
      excludeSecrets: true,
      forbiddenSeedHexes: effectiveSeedHexes,
      forbiddenSecretStrings: autoSecrets,
    });
    if ("pillar/keychain.json" in files) {
      throw new Error("CRITICAL: keychain.json must never appear in state-only snapshot");
    }
    const buf = Buffer.from(
      JSON.stringify({
        v: "pillar-os/home-state-only/1",
        uuaid: this.uuaid,
        generation: this.generation,
        exportedAt: new Date().toISOString(),
        containsPrivateKeys: false,
        files,
      }),
      "utf8",
    );
    if (buf.length > MAX_RESCUE_SNAPSHOT_BYTES) {
      throw new Error(`RESCUE_HOME_TOO_LARGE: State snapshot (${buf.length} B) exceeds 50 MiB limit`);
    }
    return buf;
  }

  importStateOnlyFiles(files) {
    if ("pillar/keychain.json" in (files ?? {})) {
      throw new Error("Refusing to import private keychain from rescue state snapshot");
    }
    materializeDirectoryTree(this.mountDir, files ?? {});
  }

  closeAndWipeMount() {
    vaultActiveSeeds.delete(this);
    liveMounts.delete(this.mountDir);
    if (existsSync(this.mountDir)) {
      rmSync(this.mountDir, { recursive: true, force: true });
    }
  }
}

const HARDLINK_UNSUPPORTED_CODES = new Set([
  "ENOTSUP",
  "EOPNOTSUPP",
  "ENOSYS",
  "EXDEV",
  "EPERM",
  "EACCES",
]);

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

export function isOAuthLockStale(lockPath, staleMs, emptyStaleMs = 500) {
  let lst;
  try {
    lst = lstatSync(lockPath);
  } catch (err) {
    if (err?.code === "ENOENT") return false;
    return true;
  }
  if (lst.isSymbolicLink() || !lst.isFile()) return true;
  const now = Date.now();
  const fileAgeMs = now - Number(lst.mtimeMs ?? 0);
  try {
    const raw = readFileSync(lockPath, "utf8");
    if (!raw.trim()) {
      return fileAgeMs > Math.min(staleMs, emptyStaleMs);
    }
    const meta = JSON.parse(raw);
    const acquiredAt = Number(meta?.acquiredAt);
    const ageMs = Number.isFinite(acquiredAt) && acquiredAt > 0 ? now - acquiredAt : fileAgeMs;
    return ageMs > staleMs || !isProcessAlive(Number(meta?.pid));
  } catch {
    return lst.size === 0 ? fileAgeMs > Math.min(staleMs, emptyStaleMs) : fileAgeMs > staleMs;
  }
}

export async function withStateOAuthFileLock(
  absState,
  fn,
  {
    timeoutMs = Number(process.env.PILLAR_OAUTH_LOCK_WAIT_MS) > 0
      ? Number(process.env.PILLAR_OAUTH_LOCK_WAIT_MS)
      : 6_000,
    staleMs = 30_000,
    emptyStaleMs = 500,
    linkFn = linkSync,
  } = {},
) {
  const lockPath = join(absState, ".oauth-refresh.lock");
  const reclaimDir = join(absState, ".oauth-refresh.reclaim");
  const nonce = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const tmpPath = join(absState, `.oauth-refresh.tmp.${nonce}`);
  const deadline = Date.now() + timeoutMs;
  let acquired = false;
  let useWxFallback = false;

  const writeLockRecord = (fdToWrite) => {
    writeFileSync(fdToWrite, `${JSON.stringify({ pid: process.pid, nonce, acquiredAt: Date.now() })}\n`);
    fsyncSync(fdToWrite);
  };

  const fd = openSync(tmpPath, "wx", 0o600);
  try {
    writeLockRecord(fd);
  } finally {
    closeSync(fd);
  }

  const tryAcquireOnce = () => {
    if (!useWxFallback) {
      try {
        linkFn(tmpPath, lockPath);
        return true;
      } catch (err) {
        if (err?.code === "EEXIST") return false;
        if (HARDLINK_UNSUPPORTED_CODES.has(err?.code)) {
          useWxFallback = true;
          try {
            unlinkSync(tmpPath);
          } catch {}
        } else {
          throw err;
        }
      }
    }
    try {
      const lfd = openSync(lockPath, "wx", 0o600);
      try {
        writeLockRecord(lfd);
      } catch (writeErr) {
        try {
          closeSync(lfd);
        } catch {}
        try {
          unlinkSync(lockPath);
        } catch {}
        throw writeErr;
      }
      closeSync(lfd);
      return true;
    } catch (wxErr) {
      if (wxErr?.code === "EEXIST") return false;
      throw wxErr;
    }
  };

  try {
    while (Date.now() < deadline) {
      if (tryAcquireOnce()) {
        acquired = true;
        break;
      }
      if (isOAuthLockStale(lockPath, staleMs, emptyStaleMs)) {
        let haveReclaim = false;
        try {
          mkdirSync(reclaimDir, { mode: 0o700 });
          haveReclaim = true;
        } catch (reclaimErr) {
          if (reclaimErr?.code === "EEXIST") {
            try {
              const rst = lstatSync(reclaimDir);
              if (Date.now() - Number(rst.mtimeMs ?? 0) > 5_000) {
                rmdirSync(reclaimDir);
              }
            } catch {}
          }
        }
        if (haveReclaim) {
          try {
            if (isOAuthLockStale(lockPath, staleMs, emptyStaleMs)) {
              rmSync(lockPath, { force: true });
              if (tryAcquireOnce()) {
                acquired = true;
                break;
              }
            }
          } finally {
            try {
              rmdirSync(reclaimDir);
            } catch {}
          }
        }
      }
      await new Promise((r) => setTimeout(r, 25));
    }
  } finally {
    try {
      unlinkSync(tmpPath);
    } catch {}
  }

  if (!acquired) {
    throw new Error("BRAIN_OAUTH_LOCK_TIMEOUT: Timed out waiting for cross-process OAuth refresh lock");
  }

  try {
    return await fn();
  } finally {
    try {
      const cur = JSON.parse(readFileSync(lockPath, "utf8"));
      if (cur?.nonce === nonce) {
        unlinkSync(lockPath);
      }
    } catch {
      // Lock already cleaned up.
    }
  }
}
