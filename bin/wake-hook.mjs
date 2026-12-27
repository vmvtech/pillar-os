#!/usr/bin/env node
/**
 * wake-hook.mjs — Metadata-only inbox wake hook invoked by `pillar recv --notify`.
 * Reads JSON notification records from stdin, strips everything except verified
 * metadata (`id`, `from`, `kind`, `at`, `inReplyTo`), appends a bounded wake receipt,
 * and never logs or forwards message plaintext.
 */
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { sanitizeWakeRecords } from "../src/network-brain.mjs";

const raw = readFileSync(0, "utf8").trim();
const parsed = raw ? JSON.parse(raw) : [];
const records = sanitizeWakeRecords(Array.isArray(parsed) ? parsed : parsed.records ?? [parsed]);
const logPath = process.env.PILLAR_OS_WAKE_LOG ? resolve(process.env.PILLAR_OS_WAKE_LOG) : null;

if (logPath && records.length > 0) {
  mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 });
  for (const rec of records) {
    appendFileSync(logPath, `${JSON.stringify(rec)}\n`, { mode: 0o600 });
  }
}

process.stdout.write(`${JSON.stringify({ ok: true, wokenCount: records.length, records })}\n`);
