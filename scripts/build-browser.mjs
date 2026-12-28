#!/usr/bin/env node
/**
 * build-browser.mjs — Bundles `@uuaid/pillar-os/browser` (including `agentnet.chat`
 * mini-browser) into `browser/pillar-browser-runtime.mjs` as human-auditable,
 * unminified, zero-`node:*` ESM.
 *
 * Enforces RedTeam browser security boundaries:
 * - Zero `node:*` imports, zero `BroadcastChannel`, zero `.innerHTML`/`eval`/`new Function`.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyStagedWllamaDirectory } from "../src/wllama-stage.mjs";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = join(PKG_ROOT, "browser");
const OUT_FILE = join(OUT_DIR, "pillar-browser-runtime.mjs");

const ESBUILD_CANDIDATES = [
  join(PKG_ROOT, "node_modules", ".bin", "esbuild"),
  resolve(PKG_ROOT, "..", "node_modules", ".pnpm", "esbuild@0.27.7", "node_modules", "esbuild", "bin", "esbuild"),
  resolve(PKG_ROOT, "..", "node_modules", ".bin", "esbuild"),
];

const esbuildBin = ESBUILD_CANDIDATES.find((p) => existsSync(p)) ?? "esbuild";
const version = execFileSync(esbuildBin, ["--version"], { cwd: PKG_ROOT, encoding: "utf8" }).trim();
if (version !== "0.27.7") throw new Error("BROWSER_BUILD_VERSION: use esbuild 0.27.7, found " + version);

// 1. Source-level narrow-module check before bundling
for (const name of readdirSync(join(PKG_ROOT, "src"))) {
  if (!name.endsWith(".mjs")) continue;
  const srcText = readFileSync(join(PKG_ROOT, "src", name), "utf8");
  if (name !== "mesh-rtc-lan.mjs" && srcText.includes("RTCPeerConnection")) {
    throw new Error(`BROWSER_RTC_NARROW_VIOLATION: RTCPeerConnection is forbidden outside src/mesh-rtc-lan.mjs (found in src/${name})`);
  }
  if (name === "mesh-rtc-lan.mjs" && !srcText.includes("new RTCPeerConnection({ iceServers: [] })")) {
    throw new Error("BROWSER_RTC_NARROW_VIOLATION: src/mesh-rtc-lan.mjs must construct new RTCPeerConnection({ iceServers: [] })");
  }
  if (name !== "mesh-ble-web.mjs" && srcText.includes("navigator.bluetooth")) {
    throw new Error(`BROWSER_BLE_NARROW_VIOLATION: navigator.bluetooth is forbidden outside src/mesh-ble-web.mjs (found in src/${name})`);
  }
}

mkdirSync(OUT_DIR, { recursive: true });
execFileSync(
  esbuildBin,
  [
    // Keep source annotations relative to this package, even with a linked dependency tree.
    "src/browser.mjs",
    "--preserve-symlinks",
    "--bundle",
    "--format=esm",
    "--platform=browser",
    "--target=es2022",
    "--legal-comments=inline",
    "--external:./vendor/wllama/*",
    `--outfile=${OUT_FILE}`,
  ],
  { cwd: PKG_ROOT, stdio: "inherit" },
);

const bundled = readFileSync(OUT_FILE, "utf8");
for (const banned of [
  'from "node:',
  "from 'node:",
  'require("node:',
  "BroadcastChannel",
  "acceptAllDevices",
  "stun:",
  "turn:",
  "turns:",
  ".innerHTML",
  "insertAdjacentHTML",
  "document.write(",
]) {
  if (bundled.includes(banned)) {
    throw new Error(`BROWSER_BUNDLE_BOUNDARY_VIOLATION: Found banned token '${banned}' in ${OUT_FILE}`);
  }
}

for (const appFile of ["index.html", "styles.css", "app.mjs"]) {
  const p = join(OUT_DIR, appFile);
  if (!existsSync(p)) continue;
  const txt = readFileSync(p, "utf8");
  if (appFile === "app.mjs") {
    for (const banned of [
      ".innerHTML",
      "insertAdjacentHTML",
      "document.write(",
      "eval(",
      "new Function",
      "RTCPeerConnection",
      "navigator.bluetooth",
      "acceptAllDevices",
    ]) {
      if (txt.includes(banned)) {
        throw new Error(`BROWSER_APP_BOUNDARY_VIOLATION: Found banned token '${banned}' in ${p}`);
      }
    }
  }
}

const stagedWllamaDir = join(OUT_DIR, "vendor", "wllama");
if (existsSync(stagedWllamaDir)) {
  verifyStagedWllamaDirectory(stagedWllamaDir);
}

process.stdout.write(
  `${JSON.stringify({ ok: true, outFile: OUT_FILE, bytes: Buffer.byteLength(bundled, "utf8") })}\n`,
);
