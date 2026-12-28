/**
 * mesh-inbox.mjs — Plaintext `<state>/mesh-inbox.jsonl` log for `pillar-os mesh up --state`.
 *
 * One module owns every write and every delete of the log, so `revoke` and a running mesh
 * (two processes) follow the same rule: after a revoke, no plaintext message stays on disk.
 * Closes RedTeam-2 H1 and V1 R2-2 (trusted friends cannot be starved by 256 Sybil stranger IDs,
 * and stranger entries use bounded LRU eviction + aggregate per-minute cap).
 */
import { appendFileSync, existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

export const MESH_INBOX_FILE = "mesh-inbox.jsonl";
export const MAX_MESH_INBOX_BYTES = 256 * 1024;
export const MAX_TRUSTED_INBOX_RESERVE_BYTES = 128 * 1024;
export const MAX_STRANGER_INBOX_BYTES = MAX_MESH_INBOX_BYTES - MAX_TRUSTED_INBOX_RESERVE_BYTES;
export const MAX_INBOX_SENDER_PEERS = 256;
export const MAX_INBOX_PER_SENDER_PER_MIN = 30;
export const MAX_STRANGER_WRITES_PER_MIN = 120;
/** First buildSeq whose `revoke` deletes the log. 0.1.0 (buildSeq 1) does not know the file. */
export const MESH_INBOX_AWARE_BUILD_SEQ = 2;

/** Deletes the log and its temp file. Returns true when neither is left. */
export function deleteMeshInbox(stateDir) {
  const root = resolve(stateDir);
  let gone = true;
  for (const name of [MESH_INBOX_FILE, `${MESH_INBOX_FILE}.tmp`]) {
    const p = join(root, name);
    try {
      rmSync(p, { force: true });
    } catch {}
    if (existsSync(p)) gone = false;
  }
  return gone;
}

/**
 * `assertConsent` must throw when consent is revoked, expired or unreadable.
 * It runs before AND after each write. `revoke` marks the consent first and deletes second, so:
 *   - revoke before the first check: nothing is written;
 *   - revoke between the two checks: the second check sees it and deletes the row again;
 *   - revoke after the second check: the delete in `revoke` comes later and removes the row.
 */
export function createMeshInboxLog({ stateDir, assertConsent, trustedSenders = [], now = Date.now, onError = null }) {
  if (typeof assertConsent !== "function") throw new Error("MESH_INBOX_CONSENT_REQUIRED: assertConsent is required");
  const inboxPath = join(resolve(stateDir), MESH_INBOX_FILE);
  const trustedSet = new Set(Array.isArray(trustedSenders) ? trustedSenders.filter((s) => typeof s === "string" && s) : []);
  const trustedRateBySender = new Map();
  const strangerRateBySender = new Map();
  let strangerWindowStamps = [];
  let closed = false;
  let pendingRevokeDelete = false;
  const counters = {
    recorded: 0,
    droppedRateLimit: 0,
    droppedOversize: 0,
    evictedForSpace: 0,
    writeErrors: 0,
    deleteErrors: 0,
  };

  function reportError(err) {
    if (typeof onError === "function") {
      try {
        onError(err);
      } catch {}
    } else if (typeof process?.emitWarning === "function") {
      process.emitWarning(err.message, { code: err.code ?? "MESH_INBOX_ERROR" });
    }
  }

  function tryRevokeDelete() {
    const gone = deleteMeshInbox(stateDir);
    if (gone) {
      pendingRevokeDelete = false;
      return true;
    }
    pendingRevokeDelete = true;
    counters.deleteErrors += 1;
    const err = new Error(`MESH_INBOX_DELETE_FAILED: could not remove ${inboxPath} after consent revocation`);
    err.code = "MESH_INBOX_DELETE_FAILED";
    reportError(err);
    return false;
  }

  function consentHolds() {
    if (closed) {
      if (pendingRevokeDelete) tryRevokeDelete();
      return false;
    }
    try {
      assertConsent();
      return true;
    } catch (err) {
      closed = true;
      // An expired or unreadable consent stops the log but keeps the owner's file. Only a revoke deletes it.
      if (/^CONSENT_REVOKED\b/.test(String(err?.message ?? ""))) {
        tryRevokeDelete();
      }
      return false;
    }
  }

  function pruneMap(map, nowMs) {
    for (const [k, stamps] of map) {
      const fresh = stamps.filter((t) => nowMs - t < 60_000);
      if (fresh.length === 0) map.delete(k);
      else map.set(k, fresh);
    }
  }

  function allowSender(sender, nowMs) {
    if (trustedSet.has(sender)) {
      pruneMap(trustedRateBySender, nowMs);
      const prev = trustedRateBySender.get(sender);
      if ((prev?.length ?? 0) >= MAX_INBOX_PER_SENDER_PER_MIN) return false;
      trustedRateBySender.set(sender, prev ? [...prev, nowMs] : [nowMs]);
      return true;
    }

    pruneMap(strangerRateBySender, nowMs);
    strangerWindowStamps = strangerWindowStamps.filter((t) => nowMs - t < 60_000);
    if (strangerWindowStamps.length >= MAX_STRANGER_WRITES_PER_MIN) return false;

    const prev = strangerRateBySender.get(sender);
    if ((prev?.length ?? 0) >= MAX_INBOX_PER_SENDER_PER_MIN) return false;
    if (!prev && strangerRateBySender.size >= MAX_INBOX_SENDER_PEERS) {
      // V1 R2-2: Evict oldest LRU stranger bucket rather than starving all new contacts for 60s.
      const oldestKey = strangerRateBySender.keys().next().value;
      if (oldestKey !== undefined) strangerRateBySender.delete(oldestKey);
    }
    if (prev) strangerRateBySender.delete(sender);
    strangerRateBySender.set(sender, prev ? [...prev, nowMs] : [nowMs]);
    strangerWindowStamps.push(nowMs);
    return true;
  }

  function isTrustedLine(lineStr) {
    if (trustedSet.size === 0) return false;
    try {
      const parsed = JSON.parse(lineStr);
      return typeof parsed?.sender === "string" && trustedSet.has(parsed.sender);
    } catch {
      return false;
    }
  }

  function writeRow(rowBuf, isTrustedRow) {
    const curSize = existsSync(inboxPath) ? statSync(inboxPath).size : 0;
    // Fast append only when trusted, or when no trusted senders exist and file fits under MAX_MESH_INBOX_BYTES,
    // or when total file size + stranger row is under MAX_STRANGER_INBOX_BYTES (so stranger bytes cannot exceed their quota).
    const fastAppendSafe = isTrustedRow
      ? curSize + rowBuf.length <= MAX_MESH_INBOX_BYTES
      : trustedSet.size === 0
        ? curSize + rowBuf.length <= MAX_MESH_INBOX_BYTES
        : curSize + rowBuf.length <= MAX_STRANGER_INBOX_BYTES;
    if (fastAppendSafe) {
      appendFileSync(inboxPath, rowBuf, { mode: 0o600 });
      counters.recorded += 1;
      return;
    }
    const strangerCap = trustedSet.size > 0 ? MAX_STRANGER_INBOX_BYTES : MAX_MESH_INBOX_BYTES;
    if (!isTrustedRow && rowBuf.length > strangerCap) {
      counters.droppedOversize += 1;
      return;
    }

    const oldLines = existsSync(inboxPath) ? readFileSync(inboxPath, "utf8").split("\n").filter(Boolean) : [];
    // RedTeam-2 J11: Reserve at least MAX_TRUSTED_INBOX_RESERVE_BYTES for trusted senders so stranger traffic never evicts trusted rows!
    const totalBudget = MAX_MESH_INBOX_BYTES - rowBuf.length;
    let strangerBudget = isTrustedRow ? strangerCap : strangerCap - rowBuf.length;
    if (strangerBudget < 0) strangerBudget = 0;

    const parsedOld = oldLines.map((line) => ({
      line,
      bytes: Buffer.byteLength(line, "utf8") + 1,
      trusted: isTrustedLine(line),
    }));

    // First pass (newest to oldest): mark surviving trusted rows up to totalBudget so trusted rows never lose their share to strangers.
    const keepFlags = new Array(parsedOld.length).fill(false);
    let trustedUsed = 0;
    for (let i = parsedOld.length - 1; i >= 0; i -= 1) {
      if (!parsedOld[i].trusted) continue;
      if (trustedUsed + parsedOld[i].bytes > totalBudget) break;
      keepFlags[i] = true;
      trustedUsed += parsedOld[i].bytes;
    }

    // Second pass (newest to oldest): fill remaining space with stranger rows up to BOTH strangerBudget and remaining totalBudget.
    let strangerUsed = 0;
    const remainingTotalForStrangers = Math.min(strangerBudget, totalBudget - trustedUsed);
    for (let i = parsedOld.length - 1; i >= 0; i -= 1) {
      if (parsedOld[i].trusted) continue;
      if (strangerUsed + parsedOld[i].bytes > remainingTotalForStrangers) break;
      keepFlags[i] = true;
      strangerUsed += parsedOld[i].bytes;
    }

    const kept = [];
    for (let i = 0; i < parsedOld.length; i += 1) {
      if (keepFlags[i]) kept.push(parsedOld[i].line);
    }
    counters.evictedForSpace += parsedOld.length - kept.length;
    const tmpInbox = `${inboxPath}.tmp`;
    writeFileSync(
      tmpInbox,
      Buffer.concat([kept.length ? Buffer.from(`${kept.join("\n")}\n`, "utf8") : Buffer.alloc(0), rowBuf]),
      { mode: 0o600 },
    );
    renameSync(tmpInbox, inboxPath);
    counters.recorded += 1;
  }

  /** Returns false when consent is gone: the caller must then drop the message completely. */
  function record(msg) {
    if (!consentHolds()) return false;
    const nowMs = now();
    const sender = String(msg?.sender ?? "unknown");
    if (!allowSender(sender, nowMs)) {
      counters.droppedRateLimit += 1;
      return consentHolds();
    }
    const row = Buffer.from(`${JSON.stringify({ ...msg, receivedAt: new Date(nowMs).toISOString() })}\n`, "utf8");
    if (row.length > MAX_MESH_INBOX_BYTES) {
      counters.droppedOversize += 1;
      return consentHolds();
    }
    try {
      writeRow(row, trustedSet.has(sender));
    } catch (err) {
      counters.writeErrors += 1;
      reportError(err instanceof Error ? err : new Error(String(err)));
    }
    return consentHolds();
  }

  function stats() {
    return {
      ...counters,
      closed,
      pendingRevokeDelete,
    };
  }

  return Object.freeze({ record, settle: consentHolds, stats });
}
