#!/usr/bin/env node
// Compare clean builds from an installed and a linked dependency tree, including every comment.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "pillar-rebuild-"));
const expected = readFileSync(join(root, "browser/pillar-browser-runtime.mjs"));
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const path = [
  join(root, "node_modules/.bin"),
  join(root, "../node_modules/.pnpm/esbuild@0.27.7/node_modules/esbuild/bin"),
  process.env.PATH,
].join(delimiter);
try {
  const hashes = {};
  for (const form of ["installed", "linked"]) {
    const dir = join(work, form);
    mkdirSync(join(dir, "browser"), { recursive: true });
    for (const rel of ["src", "scripts/build-browser.mjs", "package.json", "browser/app.mjs", "browser/index.html", "browser/styles.css"])
      cpSync(join(root, rel), join(dir, rel), { recursive: true });
    if (form === "installed") {
      cpSync(join(root, "node_modules"), join(dir, "node_modules"), { recursive: true });
    } else {
      symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "dir");
    }
    execFileSync(process.execPath, ["scripts/build-browser.mjs"], {
      cwd: dir, env: { ...process.env, PATH: path }, timeout: 90000, stdio: ["ignore", "pipe", "inherit"],
    });
    const actual = readFileSync(join(dir, "browser/pillar-browser-runtime.mjs"));
    hashes[form] = sha(actual);
    assert.ok(actual.equals(expected), form + " rebuild " + hashes[form] + " differs from " + sha(expected));
  }
  console.log(JSON.stringify({ ok: true, bytes: expected.length, candidate: sha(expected), ...hashes }));
} finally {
  rmSync(work, { recursive: true, force: true });
}
