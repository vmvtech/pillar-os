#!/usr/bin/env node
/**
 * vault-ab.mjs — Dual-Slot Checksummed Persistent Vault Disk (`/dev/vdb`) Manager
 * and Root Sync Daemon (`/run/pillar-vault-sync.sock`) for Pillar-OS Linux VM
 * (RedTeam N4, N5 & V1 N1).
 *
 * Layout of 64 MiB `/dev/vdb` (`root:root 0600` — inaccessible to uid 1000 and jobs):
 * - Slot 0: offset 0 .. 33,554,431 (32 MiB)
 * - Slot 1: offset 33,554,432 .. 67,108,863 (32 MiB)
 * Each slot begins with a 512-byte header:
 *   `PILLAR_VAULT_V2:{"seq":<int>,"bytes":<int>,"sha256":"<64-hex>"}\n` (zero-padded to 512 B)
 * followed immediately by `<bytes>` of tar archive of `/run/state`.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  chownSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { createConnection, createServer } from "node:net";
import { join } from "node:path";

const SLOT_SIZE = 32 * 1024 * 1024;
const HEADER_BYTES = 512;
const MAGIC = "PILLAR_VAULT_V2:";
const DEV_PATH = process.env.PILLAR_VAULT_DEV || "/dev/vdb";
const STATE_DIR = process.env.PILLAR_STATE_DIR || "/run/state";
const SOCK_PATH = process.env.PILLAR_VAULT_SOCK || "/run/pillar-vault-sync.sock";

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function readSlot(fd, slotIndex) {
  const base = slotIndex * SLOT_SIZE;
  const hdrBuf = Buffer.alloc(HEADER_BYTES);
  const n = readSync(fd, hdrBuf, 0, HEADER_BYTES, base);
  if (n < HEADER_BYTES) return { empty: true, valid: false };
  const allZero = hdrBuf.every((b) => b === 0);
  if (allZero) return { empty: true, valid: false };

  const text = hdrBuf.toString("utf8");
  if (!text.startsWith(MAGIC)) {
    return { empty: false, valid: false, reason: "unknown-header-magic" };
  }
  const nl = text.indexOf("\n");
  if (nl < 0) return { empty: false, valid: false, reason: "unterminated-header" };
  let meta;
  try {
    meta = JSON.parse(text.slice(MAGIC.length, nl));
  } catch {
    return { empty: false, valid: false, reason: "malformed-header-json" };
  }
  if (
    !Number.isInteger(meta.seq) ||
    meta.seq < 1 ||
    !Number.isInteger(meta.bytes) ||
    meta.bytes <= 0 ||
    meta.bytes > SLOT_SIZE - HEADER_BYTES ||
    typeof meta.sha256 !== "string"
  ) {
    return { empty: false, valid: false, reason: "header-bounds" };
  }
  const data = Buffer.alloc(meta.bytes);
  const rn = readSync(fd, data, 0, meta.bytes, base + HEADER_BYTES);
  if (rn !== meta.bytes || sha256Hex(data) !== meta.sha256) {
    return { empty: false, valid: false, reason: "payload-sha256-mismatch", seq: meta.seq };
  }
  return { empty: false, valid: true, seq: meta.seq, bytes: meta.bytes, sha256: meta.sha256, data };
}

function restoreFromDisk() {
  if (!existsSync(DEV_PATH)) return { ok: true, status: "no-disk" };
  const st = statSync(DEV_PATH);
  if (!st.isBlockDevice() && !st.isFile()) return { ok: true, status: "not-block-or-file" };

  const fd = openSync(DEV_PATH, "r");
  try {
    const s0 = readSlot(fd, 0);
    const s1 = readSlot(fd, 1);
    if (s0.empty && s1.empty) {
      return { ok: true, status: "blank-disk" };
    }
    const candidates = [s0, s1].filter((s) => s.valid).sort((a, b) => b.seq - a.seq);
    if (candidates.length === 0) {
      mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
      writeFileSync(`${STATE_DIR}/.VAULT_DISK_CORRUPT`, "corrupt-ab-slots\n", { mode: 0o600 });
      return { ok: false, status: "corrupt-disk" };
    }
    const winner = candidates[0];
    mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    // Stream directly over stdin — never stage the agent's home in /tmp (V1 R2-1 / RedTeam-2 N6).
    const untar = spawnSync("tar", ["--no-same-owner", "--no-same-permissions", "-xf", "-", "-C", STATE_DIR], {
      input: winner.data,
      encoding: "utf8",
    });
    if (untar.status !== 0) {
      writeFileSync(`${STATE_DIR}/.VAULT_DISK_CORRUPT`, `untar-failed:${untar.stderr}\n`, { mode: 0o600 });
      return { ok: false, status: "untar-failed" };
    }
    for (const name of readdirSync(STATE_DIR)) {
      if (name.endsWith(".lock") || name.includes(".tmp.") || name.startsWith("active-")) {
        rmSync(join(STATE_DIR, name), { recursive: true, force: true });
      }
    }
    return { ok: true, status: "restored", seq: winner.seq, bytes: winner.bytes };
  } finally {
    closeSync(fd);
  }
}

function syncToDisk() {
  if (!existsSync(DEV_PATH) || !existsSync(STATE_DIR)) return { ok: true, status: "skipped" };
  // Stream directly to memory buffer — never stage the agent's home in /tmp (V1 R2-1 / RedTeam-2 N6).
  const tarRes = spawnSync(
    "tar",
    [
      "-cf",
      "-",
      "-C",
      STATE_DIR,
      "--exclude=./staged-boot*",
      "--exclude=./active-*",
      "--exclude=./*.lock",
      "--exclude=./*.tmp.*",
      ".",
    ],
    { maxBuffer: SLOT_SIZE },
  );
  if (tarRes.status !== 0) {
    const errText = Buffer.isBuffer(tarRes.stderr) ? tarRes.stderr.toString("utf8") : String(tarRes.stderr ?? "");
    throw new Error(`tar failed: ${errText}`);
  }
  const payload = tarRes.stdout;
  if (!payload || payload.length === 0 || payload.length > SLOT_SIZE - HEADER_BYTES) {
    throw new Error(`Vault archive size (${payload?.length ?? 0}) out of bounds`);
  }

  const fd = openSync(DEV_PATH, "r+");
  try {
    const s0 = readSlot(fd, 0);
    const s1 = readSlot(fd, 1);
    const maxSeq = Math.max(s0.valid ? s0.seq : 0, s1.valid ? s1.seq : 0);
    let targetSlot = 0;
    if (s0.valid && !s1.valid) targetSlot = 1;
    else if (!s0.valid && s1.valid) targetSlot = 0;
    else if (s0.valid && s1.valid) targetSlot = s0.seq <= s1.seq ? 0 : 1;

    const nextSeq = maxSeq + 1;
    const base = targetSlot * SLOT_SIZE;

    // 1. Write full tar payload FIRST and fsync before updating slot header!
    let off = 0;
    while (off < payload.length) {
      const w = writeSync(fd, payload, off, payload.length - off, base + HEADER_BYTES + off);
      if (w <= 0) throw new Error("Short write to vault disk payload");
      off += w;
    }
    fsyncSync(fd);

    // 2. Write 512-byte checksummed header and fsync
    const hdrText = `${MAGIC}${JSON.stringify({ seq: nextSeq, bytes: payload.length, sha256: sha256Hex(payload) })}\n`;
    const hdrBuf = Buffer.alloc(HEADER_BYTES, 0);
    hdrBuf.write(hdrText, 0, "utf8");
    writeSync(fd, hdrBuf, 0, HEADER_BYTES, base);
    fsyncSync(fd);
    return { ok: true, slot: targetSlot, seq: nextSeq, bytes: payload.length };
  } finally {
    closeSync(fd);
  }
}

function checkDiskHealth() {
  if (!existsSync(DEV_PATH)) return { ok: true, status: "no-disk", seq: 0, hasWakeFailure: false };
  const st = statSync(DEV_PATH);
  if (!st.isBlockDevice() && !st.isFile()) return { ok: true, status: "not-block-or-file", seq: 0, hasWakeFailure: false };
  const fd = openSync(DEV_PATH, "r");
  try {
    const s0 = readSlot(fd, 0);
    const s1 = readSlot(fd, 1);
    if (s0.empty && s1.empty) {
      return { ok: true, status: "blank-disk", seq: 0, hasWakeFailure: false };
    }
    const candidates = [s0, s1].filter((s) => s.valid).sort((a, b) => b.seq - a.seq);
    if (candidates.length === 0) {
      return { ok: false, status: "corrupt-disk", seq: 0, hasWakeFailure: true };
    }
    const winner = candidates[0];
    // Runs on host & guest: never put the agent's home in /tmp (V1 R2-1 / RedTeam-2 N6).
    const listRes = spawnSync("tar", ["-tf", "-"], { input: winner.data, encoding: "utf8" });
    const entries = (listRes.stdout ?? "").split("\n").map((l) => l.trim().replace(/^\.\//, ""));
    const hasWakeFailure = entries.includes(".LAST_WAKE_FAILED") || entries.includes(".VAULT_DISK_CORRUPT");
    return {
      ok: !hasWakeFailure,
      status: hasWakeFailure ? "guest-wake-failed" : "valid",
      seq: winner.seq,
      hasWakeFailure,
    };
  } finally {
    closeSync(fd);
  }
}

const mode = process.argv[2] || "client-sync";

if (mode === "restore") {
  const r = restoreFromDisk();
  if (!r.ok) {
    process.stderr.write(`PILLAR_OS_VAULT_RESTORE_ERROR ${JSON.stringify(r)}\n`);
    process.exit(1);
  }
  process.exit(0);
} else if (mode === "check") {
  const r = checkDiskHealth();
  process.stdout.write(`${JSON.stringify(r)}\n`);
  process.exit(r.ok ? 0 : 2);
} else if (mode === "direct-sync") {
  syncToDisk();
  process.exit(0);
} else if (mode === "daemon") {
  rmSync(SOCK_PATH, { force: true });
  let syncing = Promise.resolve();
  const srv = createServer((conn) => {
    conn.on("error", () => {});
    conn.on("data", () => {
      syncing = syncing
        .then(() => {
          const res = syncToDisk();
          if (!conn.destroyed) conn.end(`OK ${JSON.stringify(res)}\n`);
        })
        .catch((err) => {
          if (!conn.destroyed) conn.end(`ERR ${err?.message ?? err}\n`);
        });
    });
  });
  srv.listen(SOCK_PATH, () => {
    try {
      chownSync(SOCK_PATH, 0, 1000);
      chmodSync(SOCK_PATH, 0o660);
    } catch {}
  });
} else if (mode === "client-sync") {
  if (!existsSync(SOCK_PATH)) process.exit(0);
  const c = createConnection(SOCK_PATH, () => c.write("SYNC\n"));
  let out = "";
  c.on("data", (d) => (out += d.toString("utf8")));
  c.on("error", () => process.exit(1));
  c.on("end", () => {
    if (out.startsWith("ERR ")) {
      process.stderr.write(out);
      process.exit(1);
    }
    process.exit(0);
  });
}
