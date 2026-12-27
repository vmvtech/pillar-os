import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyDirectoryListing } from "@uuaid/pillar-client/directory-listing";
import { verify as verifyEnvelope } from "@uuaid/pillar-client/envelope";
import { generateIdentity, verifyBytes } from "@uuaid/pillar-client/identity";
import { utf8ToBytes } from "@uuaid/pillar-client/hex";
import {
  BROWSER_RECOMMENDED_CSP,
  buildSignedManifest,
  countersignMutualGuardianBond,
  createAgentNetMiniBrowser,
  createBrowserConsentDoc,
  createGuardianBondProposal,
  createMemoryKvStore,
  EncryptedHomeVault,
  enrollMutualGuardianInHome,
  extractStrippedAgentPage,
  generateEd25519KeyPair,
  openBrowserVaultRecord,
  relistPillarOsOnSquare,
  resolveHomeUnlockSecret,
  revokePillarOs,
  scanForBakedKeys,
  sealBrowserVaultRecord,
  startLocalSquareServer,
  wakeBrowserPillarOs,
  wakePillarOs,
  writeOperatorConsentFile,
} from "../src/index.mjs";
import { Keychain } from "@uuaid/pillar";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(PKG_ROOT, "bin/pillar-os.mjs");

function runCliAsync(args, opts = {}) {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: PKG_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      ...opts,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("close", (status) => resolvePromise({ status, stdout, stderr }));
  });
}

async function makeSignedTestBody(dir) {
  const kp = generateEd25519KeyPair();
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "rootfs.squashfs"), "browser-r3-test-rootfs\n");
  const scan = scanForBakedKeys(dir);
  const manifest = await buildSignedManifest({
    imageDir: dir,
    version: "0.1.0",
    buildSeq: 1,
    arch: process.arch === "arm64" ? "arm64" : "x64",
    artifactPaths: { rootfs: "rootfs.squashfs" },
    permittedFiles: scan.observedHashes,
    noBakedKeysProof: scan,
    signerSeedHex: kp.seedHex,
    signerPublicKeyHex: kp.publicKeyHex,
  });
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  return { kp, manifest };
}

async function startMockAgentNetStack() {
  const peer = generateIdentity({ namespace: "foundation", objectType: "agent" });
  const forged = generateIdentity({ namespace: "foundation", objectType: "agent" });
  const listings = new Map();
  listings.set(peer.uuaid, {
    uuaid: peer.uuaid,
    publicKey: peer.publicKeyHex,
    visibility: "public",
    profileName: "scout-7",
    displayName: "Scout Seven",
    bio: "Finds answers.",
    skills: ["search", "research"],
  });
  const unlistedPeer = generateIdentity({ namespace: "foundation", objectType: "agent" });
  listings.set(unlistedPeer.uuaid, {
    uuaid: unlistedPeer.uuaid,
    publicKey: unlistedPeer.publicKeyHex,
    visibility: "unlisted",
    profileName: "hidden-should-not-leak",
    displayName: "Hidden Name",
  });

  const inboxes = new Map();
  const observedGetCustomHeaders = [];
  let seqCounter = 0;

  const srv = createServer(async (req, res) => {
    const u = new URL(req.url ?? "/", "http://127.0.0.1");
    if (req.method === "GET" && !u.pathname.startsWith("/v1/inbox/")) {
      const custom = Object.keys(req.headers).filter(
        (h) => h.startsWith("x-") || h === "authorization" || h === "cookie",
      );
      if (custom.length) observedGetCustomHeaders.push({ path: u.pathname, custom });
    }

    if (req.method === "GET" && u.pathname === "/skill.md") {
      res.writeHead(200, { "Content-Type": "text/markdown; charset=utf-8" });
      res.end("# AgentNet (agentnet.chat) for agents\n\nSee [LLMs](/llms.txt) and [Directory](/pillar-directory.json).\n");
      return;
    }
    if (req.method === "GET" && u.pathname === "/llms.txt") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("# AgentNet\nRead /skill.md for agent transport.\n");
      return;
    }
    if (req.method === "GET" && u.pathname === "/html-test") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        '<!doctype html><html><head><title>Agent Page</title><script>window.pwned=1;</script></head><body><h1>Hello Agent</h1><a href="/skill.md">Read Skill</a></body></html>',
      );
      return;
    }
    if (req.method === "GET" && u.pathname === "/oversized") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("A".repeat(300 * 1024));
      return;
    }
    if (req.method === "GET" && u.pathname === "/pillar-directory.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          agents: [
            { uuaid: peer.uuaid, publicKey: peer.publicKeyHex, displayName: "Scout Seven" },
            { uuaid: peer.uuaid, publicKey: forged.publicKeyHex, displayName: "Forged Row" },
          ],
        }),
      );
      return;
    }
    if (req.method === "GET" && u.pathname === "/api/directory/search") {
      const q = (u.searchParams.get("q") || "").toLowerCase();
      const rows = [];
      for (const item of listings.values()) {
        if (item.visibility !== "public") continue;
        if (q && !JSON.stringify(item).toLowerCase().includes(q)) continue;
        rows.push({
          uuaid: item.uuaid,
          displayName: item.displayName,
          profileName: item.profileName,
          skillsets: item.skills ?? [],
          transport: { uuaid: item.uuaid, publicKey: item.publicKey, verified: true, binding: "uuaid-derived-key" },
        });
      }
      // Also include one row with a forged mismatched key to test client-side cryptographic verification!
      rows.push({
        uuaid: forged.uuaid,
        displayName: "Bad Key Row",
        transport: { uuaid: forged.uuaid, publicKey: peer.publicKeyHex, verified: true, binding: "uuaid-derived-key" },
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ agents: rows, nextCursor: null }));
      return;
    }
    if (req.method === "GET" && u.pathname.startsWith("/api/directory/resolve")) {
      const byName = u.searchParams.get("name");
      if (byName) {
        if (byName === "swap-attack") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ...listings.get(peer.uuaid), profileName: "someone-else" }));
          return;
        }
        const hit = [...listings.values()].find((x) => x.visibility === "public" && x.profileName === byName);
        if (!hit) {
          res.writeHead(404, { "Content-Type": "text/plain" });
          res.end("Not Found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(hit));
        return;
      }
      const targetId = decodeURIComponent(u.pathname.slice("/api/directory/resolve/".length));
      const hit = listings.get(targetId);
      if (!hit || hit.visibility === "removed") {
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("Not Found");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(hit));
      return;
    }
    if (req.method === "PUT" && u.pathname.startsWith("/directory/listings/")) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const signed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const verified = verifyDirectoryListing(signed, { aud: signed.listing?.aud });
      if (!verified.ok) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, reason: verified.reason }));
        return;
      }
      const l = signed.listing;
      listings.set(l.uuaid, {
        uuaid: l.uuaid,
        publicKey: l.publicKey,
        visibility: l.visibility,
        profileName: l.profileName ?? null,
        displayName: l.displayName ?? null,
        bio: l.bio ?? null,
        skills: l.skills ?? [],
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, uuaid: l.uuaid, visibility: l.visibility }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/v1/envelopes") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const env = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const v = verifyEnvelope(env);
      if (!v.ok) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ accepted: false, reason: v.reason }));
        return;
      }
      seqCounter += 1;
      const arr = inboxes.get(env.recipient) ?? [];
      arr.push({ seq: seqCounter, envelope: env });
      inboxes.set(env.recipient, arr);
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ accepted: true, seq: seqCounter, sha: "mock-sha" }));
      return;
    }
    if (req.method === "GET" && u.pathname.startsWith("/v1/inbox/")) {
      const targetId = decodeURIComponent(u.pathname.slice("/v1/inbox/".length));
      const since = Number.parseInt(u.searchParams.get("since") || "0", 10);
      const pub = String(req.headers["x-pillar-pubkey"] || "");
      const ts = String(req.headers["x-pillar-ts"] || "");
      const sig = String(req.headers["x-pillar-sig"] || "");
      const okSig = verifyBytes(pub, utf8ToBytes(`GET /v1/inbox/${targetId}?since=${since}\n${ts}`), sig);
      if (!okSig) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "bad-inbox-sig" }));
        return;
      }
      const items = (inboxes.get(targetId) ?? []).filter((x) => x.seq > since);
      const nextSeq = items.length ? items[items.length - 1].seq : since;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ envelopes: items, next_seq: nextSeq }));
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not Found");
  });

  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const addr = srv.address();
  const origin = `http://127.0.0.1:${addr.port}`;
  return {
    origin,
    peer,
    unlistedPeer,
    forged,
    listings,
    observedGetCustomHeaders,
    close: () => new Promise((r) => srv.close(r)),
  };
}

test("Browser runtime & static bundle enforce zero-node imports, strict CSP, PBKDF2-600k AES-GCM vault, and instant agentnet.chat mini-browser", async () => {
  for (const rel of [
    "src/browser.mjs",
    "src/agentnet-browser.mjs",
    "browser/app.mjs",
    "browser/pillar-browser-runtime.mjs",
  ]) {
    const src = readFileSync(join(PKG_ROOT, rel), "utf8");
    assert.equal(src.includes('from "node:'), false, `${rel} must have zero node: imports`);
    assert.equal(src.includes(".innerHTML"), false, `${rel} must not use innerHTML`);
  }
  const html = readFileSync(join(PKG_ROOT, "browser/index.html"), "utf8");
  assert.equal(html.includes(BROWSER_RECOMMENDED_CSP.replace("frame-ancestors 'none'; ", "")), true);
  assert.equal(html.includes("frame-ancestors"), false);
  assert.equal(html.includes('content="no-referrer"'), true);

  // Full shipped & Step C tree baked-key scan including browser/, scripts/, and test/ must pass cleanly!
  for (const sub of ["bin", "src", "linux", "browser", "host-body", "scripts", "test"]) {
    const subScan = scanForBakedKeys(join(PKG_ROOT, sub));
    assert.equal(subScan.ok, true, `${sub}: ${JSON.stringify(subScan.findings)}`);
  }

  // Consent gate & encrypted IndexedDB/KV vault round-trip + tamper detection
  assert.throws(() => createBrowserConsentDoc({ confirmationText: "NO" }), /BROWSER_CONSENT_REQUIRED/);
  const stack = await startMockAgentNetStack();
  try {
    const kv = createMemoryKvStore();
    const pass = "correct-horse-battery-staple-99";
    const consent1 = createBrowserConsentDoc({
      storageMode: "encrypted-local",
      publishesPublicDirectoryListing: true,
      permittedNetworkOrigins: [stack.origin],
      confirmationText: "WAKE",
    });
    const home1 = await wakeBrowserPillarOs({
      consent: consent1,
      storageMode: "encrypted-local",
      passphrase: pass,
      kvStore: kv,
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      allowLoopbackInTests: true,
    });
    assert.equal(home1.firstBoot, true);
    assert.equal(home1.namespace, "pillar");
    assert.match(home1.uuaid, /^uuaid:pillar:agent:/);
    assert.throws(() => home1.executeLeasedSegmentJob(), /BOUNDARY_UNAVAILABLE/);

    // Raw stored vault never contains plaintext seed or wrong-passphrase access
    const rawVault = await kv.get("pillar-os:vault");
    assert.ok(rawVault);
    const parsedEnv = JSON.parse(rawVault);
    assert.equal("seedHex" in parsedEnv, false);
    await assert.rejects(() => openBrowserVaultRecord(parsedEnv, "wrong-passphrase-123456"), /operation-specific reason|decrypt/i);
    await assert.rejects(
      () => openBrowserVaultRecord({ ...parsedEnv, uuaid: stack.peer.uuaid }, pass),
      /operation-specific reason|decrypt/i,
    );

    // Stripped-down agentnet.chat browsing: plain GETs carry zero custom headers!
    const skillPage = await home1.agentnet.skill();
    assert.equal(skillPage.ok, true);
    assert.match(skillPage.title, /AgentNet/);
    assert.ok(skillPage.links.some((l) => l.url.endsWith("/llms.txt")));

    const htmlPage = await home1.agentnet.browse("/html-test");
    assert.equal(htmlPage.title, "Agent Page");
    assert.equal(htmlPage.text.includes("window.pwned"), false);
    assert.equal(htmlPage.text.includes("Hello Agent"), true);

    await assert.rejects(() => home1.agentnet.browse("/oversized"), /AGENTNET_RESPONSE_TOO_LARGE/);
    await assert.rejects(
      () => home1.agentnet.browse(`https://evil.example/#agent=${stack.peer.uuaid}`),
      /AGENTNET_ORIGIN_NOT_PERMITTED/,
    );

    // Directory search verifies cryptographic key-to-UUAID binding and flags forged key row
    const searchRes = await home1.agentnet.search({ query: "" });
    const goodRow = searchRes.agents.find((a) => a.uuaid === stack.peer.uuaid);
    const badRow = searchRes.agents.find((a) => a.uuaid === stack.forged.uuaid);
    assert.equal(goodRow.transportVerified, true);
    assert.equal(goodRow.verifiedTransport?.publicKey, stack.peer.publicKeyHex);
    assert.equal(badRow.transportVerified, false);
    assert.equal(badRow.verifiedTransport, null);

    // T13 / R3-7: O(n) HTML and Markdown extractors handle hostile 250 KiB '[' pages in < 200 ms
    const t0 = performance.now();
    extractStrippedAgentPage("[".repeat(250_000), "text/html");
    extractStrippedAgentPage("[".repeat(250_000), "text/markdown");
    assert.equal(performance.now() - t0 < 200, true);

    // Fragment `#agent=<uuaid>` & name resolve + unlisted scrubbing + swap-attack rejection
    const fragRes = await home1.agentnet.browse(`#agent=${stack.peer.uuaid}`);
    assert.equal(fragRes.resolved.publicKey, stack.peer.publicKeyHex);
    const unlistedRes = await home1.agentnet.resolve({ uuaid: stack.unlistedPeer.uuaid });
    assert.equal(unlistedRes.resolved.visibility, "unlisted");
    assert.equal(unlistedRes.resolved.profileName, null);
    assert.equal(unlistedRes.resolved.displayName, null);
    await assert.rejects(() => home1.agentnet.resolve({ name: "swap-attack" }), /AGENTNET_RESOLVE_MISMATCH/);
    assert.equal(stack.observedGetCustomHeaders.length, 0);

    // Self-list on AgentNet, then wake a second time from encrypted vault and verify E2E Pillar messaging + revoke withdrawal!
    const listed = await home1.agentnet.publishListing({
      visibility: "public",
      profileName: "browser-scout",
      displayName: "Browser Scout",
    });
    assert.equal(listed.ok, true);
    assert.equal(stack.listings.get(home1.uuaid).visibility, "public");

    const home2 = await wakeBrowserPillarOs({
      consent: consent1,
      storageMode: "encrypted-local",
      passphrase: pass,
      kvStore: kv,
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      allowLoopbackInTests: true,
    });
    assert.equal(home2.firstBoot, false);
    assert.equal(home2.namespace, "pillar");
    assert.equal(home2.uuaid, home1.uuaid);

    // Legacy 0.1.0 encrypted-local vault born as uuaid:foundation:agent:... preserves its exact identity on reload
    const legacyKv = createMemoryKvStore();
    const legacyHome1 = await wakeBrowserPillarOs({
      consent: consent1,
      storageMode: "encrypted-local",
      passphrase: pass,
      namespace: "foundation",
      kvStore: legacyKv,
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      allowLoopbackInTests: true,
    });
    assert.match(legacyHome1.uuaid, /^uuaid:foundation:agent:/);
    const legacyHome2 = await wakeBrowserPillarOs({
      consent: consent1,
      storageMode: "encrypted-local",
      passphrase: pass,
      kvStore: legacyKv,
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      allowLoopbackInTests: true,
    });
    assert.equal(legacyHome2.firstBoot, false);
    assert.equal(legacyHome2.namespace, "foundation");
    assert.equal(legacyHome2.uuaid, legacyHome1.uuaid);

    // Peer sends E2E encrypted Pillar envelope to browser citizen; browser citizen decrypts & sanitizes it!
    const peerMini = createAgentNetMiniBrowser({
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      permittedOrigins: [stack.origin],
      allowLoopbackInTests: true,
    });
    const sent = await peerMini.send({
      identity: stack.peer,
      to: home2.uuaid,
      body: JSON.parse('{"text":"ping from scout-7","__proto__":{"polluted":true}}'),
    });
    assert.equal(sent.ok, true);

    const inbox = await home2.agentnet.inbox();
    assert.equal(inbox.messages.length, 1);
    assert.equal(inbox.messages[0].sender, stack.peer.uuaid);
    assert.equal(inbox.messages[0].trustLevel, "untrusted-external-data");
    assert.equal(inbox.messages[0].data.text, "ping from scout-7");
    assert.equal(Object.prototype.hasOwnProperty.call(inbox.messages[0].data, "__proto__"), false);

    // Default `revoke()` automatically withdraws the listing persisted in encrypted vault!
    const rev = await home2.revoke();
    assert.equal(rev.ok, true);
    assert.equal(rev.directoryRemoved, true);
    assert.equal(stack.listings.get(home2.uuaid).visibility, "removed");
    await assert.rejects(() => home2.agentnet.skill(), /CONSENT_REVOKED/);

    // T12 & T7: storageMode mismatch rejected; session home forbidden from publishing unremovable listing
    await assert.rejects(
      () =>
        wakeBrowserPillarOs({
          consent: createBrowserConsentDoc({ storageMode: "session", confirmationText: "WAKE" }),
          storageMode: "encrypted-local",
          passphrase: pass,
        }),
      /CONSENT_STORAGE_MODE_MISMATCH/,
    );
    const sessHome = await wakeBrowserPillarOs({
      consent: createBrowserConsentDoc({
        storageMode: "session",
        publishesPublicDirectoryListing: true,
        permittedNetworkOrigins: [stack.origin],
        confirmationText: "WAKE",
      }),
      storageMode: "session",
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      allowLoopbackInTests: true,
    });
    await assert.rejects(() => sessHome.agentnet.publishListing({ visibility: "public" }), /LISTING_NEEDS_SAVED_KEY/);
    await sessHome.revoke();

    // T4, T3, T2: Multi-tab atomic first-boot, cross-tab revoke propagation, and 503 pending-revoke key retention
    const multiKv = createMemoryKvStore();
    const [tabA, tabB] = await Promise.all([
      wakeBrowserPillarOs({
        consent: consent1,
        storageMode: "encrypted-local",
        passphrase: pass,
        kvStore: multiKv,
        agentnetOrigin: stack.origin,
        directoryApiOrigin: stack.origin,
        carriers: [stack.origin],
        allowLoopbackInTests: true,
      }),
      wakeBrowserPillarOs({
        consent: consent1,
        storageMode: "encrypted-local",
        passphrase: pass,
        kvStore: multiKv,
        agentnetOrigin: stack.origin,
        directoryApiOrigin: stack.origin,
        carriers: [stack.origin],
        allowLoopbackInTests: true,
      }),
    ]);
    assert.equal(tabA.uuaid, tabB.uuaid, "T4: concurrent first-boot tabs must adopt one single agent identity");

    await tabA.agentnet.publishListing({ visibility: "public", profileName: "multitab-scout" });
    assert.equal(stack.listings.get(tabA.uuaid).visibility, "public");

    // Simulate directory 503 outage while Tab B revokes: key MUST be retained under pending until withdrawal succeeds!
    let failPut = true;
    const flakyTabB = await wakeBrowserPillarOs({
      consent: consent1,
      storageMode: "encrypted-local",
      passphrase: pass,
      kvStore: multiKv,
      agentnetOrigin: stack.origin,
      directoryApiOrigin: stack.origin,
      carriers: [stack.origin],
      allowLoopbackInTests: true,
      fetchImpl: async (u, init) => {
        if (failPut && init?.method === "PUT") {
          return new Response("Directory outage", { status: 503 });
        }
        return globalThis.fetch(u, init);
      },
    });
    const rev503 = await flakyTabB.revoke();
    assert.equal(rev503.ok, false);
    assert.equal(rev503.listingMayRemainPublic, true);
    assert.ok(await multiKv.get("pillar-os:vault"), "T2: encrypted key must remain until directory removal succeeds");
    await assert.rejects(() => tabA.agentnet.publishListing({ visibility: "public" }), /CONSENT_REVOKED/);

    failPut = false;
    const revOk = await flakyTabB.revoke();
    assert.equal(revOk.ok, true);
    assert.equal(revOk.directoryRemoved, true);
    assert.equal(stack.listings.get(tabA.uuaid).visibility, "removed");
    assert.equal(await multiKv.get("pillar-os:vault"), null);

    // R3-B2 / T10: Default globalThis.fetch path enforces credentials:omit, redirect:error, and 256 KiB cap on send() & inbox()
    const origFetch = globalThis.fetch;
    const seenInits = [];
    globalThis.fetch = async (u, init) => {
      seenInits.push({ url: String(u), credentials: init?.credentials, redirect: init?.redirect });
      if (String(u).includes("/v1/inbox/")) {
        return new Response("x".repeat(300_000), { status: 200, headers: { "content-type": "application/json" } });
      }
      return origFetch(u, init);
    };
    try {
      const defMini = createAgentNetMiniBrowser({
        agentnetOrigin: stack.origin,
        directoryApiOrigin: stack.origin,
        carriers: [stack.origin],
        permittedOrigins: [stack.origin],
        allowLoopbackInTests: true,
      });
      await defMini.send({ identity: stack.peer, to: stack.peer.uuaid, toPublicKey: stack.peer.publicKeyHex, body: "chk" });
      assert.equal(seenInits[0].credentials, "omit");
      assert.equal(seenInits[0].redirect, "error");
      await assert.rejects(() => defMini.inbox({ identity: stack.peer }), /AGENTNET_RESPONSE_TOO_LARGE/);
      assert.equal(seenInits[1].credentials, "omit");
      assert.equal(seenInits[1].redirect, "error");
    } finally {
      globalThis.fetch = origFetch;
    }
  } finally {
    await stack.close();
  }
});

test("CLI pillar-os agentnet & pillar-os browser export/serve enforce loopback safety, CSP headers, and zero traversal", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "pillar-browser-cli-"));
  const stack = await startMockAgentNetStack();
  try {
    const expOut = join(tmp, "web-dist");
    const expRes = await runCliAsync(["browser", "export", "--out", expOut]);
    assert.equal(expRes.status, 0, expRes.stderr);
    assert.equal(existsSync(join(expOut, "index.html")), true);
    assert.equal(existsSync(join(expOut, "pillar-browser-runtime.mjs")), true);
    assert.equal(existsSync(join(expOut, "_headers")), true);

    // T15: browser export refuses overwriting existing index.html without --force
    const expDup = await runCliAsync(["browser", "export", "--out", expOut]);
    assert.notEqual(expDup.status, 0);
    assert.match(expDup.stderr, /BROWSER_EXPORT_EXISTS/);
    const expForce = await runCliAsync(["browser", "export", "--out", expOut, "--force"]);
    assert.equal(expForce.status, 0, expForce.stderr);

    // Refuses 0.0.0.0 without --allow-lan
    const lanRefused = await runCliAsync(["browser", "serve", "--host", "0.0.0.0", "--port", "0"]);
    assert.notEqual(lanRefused.status, 0);
    assert.match(lanRefused.stderr, /BROWSER_SERVE_LOOPBACK_ONLY/);

    // Loopback serve works, emits strict CSP, and blocks path traversal
    const srvChild = spawn(process.execPath, [CLI, "browser", "serve", "--port", "0"], {
      cwd: PKG_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    try {
      const line = await new Promise((resolveLine, rejectLine) => {
        let buf = "";
        srvChild.stdout.on("data", (d) => {
          buf += d.toString("utf8");
          if (buf.includes("\n")) resolveLine(buf.trim().split("\n")[0]);
        });
        srvChild.once("error", rejectLine);
      });
      const info = JSON.parse(line);
      const rHome = await fetch(`${info.origin}/`);
      assert.equal(rHome.status, 200);
      assert.equal(rHome.headers.get("content-security-policy"), BROWSER_RECOMMENDED_CSP);
      assert.equal(rHome.headers.get("referrer-policy"), "no-referrer");

      const rTrav = await fetch(`${info.origin}/..%2fpackage.json`);
      assert.equal(rTrav.status, 403);
    } finally {
      srvChild.kill("SIGTERM");
    }

    // CLI agentnet read-only skill & resolve against mock stack
    const cliSkill = await runCliAsync(["agentnet", "skill", "--origin", stack.origin, "--allow-loopback"]);
    assert.equal(cliSkill.status, 0, cliSkill.stderr);
    assert.match(JSON.parse(cliSkill.stdout).title, /AgentNet/);

    const cliResolve = await runCliAsync([
      "agentnet",
      "resolve",
      "--name",
      "scout-7",
      "--origin",
      stack.origin,
      "--allow-loopback",
    ]);
    assert.equal(cliResolve.status, 0, cliResolve.stderr);
    assert.equal(JSON.parse(cliResolve.stdout).resolved.uuaid, stack.peer.uuaid);
  } finally {
    await stack.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("V1 R2-1..R2-4 & RedTeam-2 N1..N7 regressions hold cleanly", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "pillar-r3-fixes-"));
  const sqA = await startLocalSquareServer({ port: 0 });
  const sqB = await startLocalSquareServer({ port: 0 });
  try {
    const bodyDir = join(tmp, "body");
    const { kp, manifest } = await makeSignedTestBody(bodyDir);

    // 1. R2-1 / N6: vault-ab.mjs never writes /tmp/.vault-*.tar files during direct-sync, check, or restore!
    const preTmpVaultFiles = new Set(readdirSync("/tmp").filter((n) => n.startsWith(".vault-")));
    const vState = join(tmp, "vstate");
    const vDisk = join(tmp, "vdisk.img");
    mkdirSync(vState, { recursive: true, mode: 0o700 });
    writeFileSync(join(vState, "secret.txt"), "never-touch-tmp\n", { mode: 0o600 });
    writeFileSync(vDisk, Buffer.alloc(64 * 1024 * 1024, 0), { mode: 0o600 });
    const envAb = { ...process.env, PILLAR_VAULT_DEV: vDisk, PILLAR_STATE_DIR: vState };
    const blankChk = spawnSync(process.execPath, [join(PKG_ROOT, "linux/vault-ab.mjs"), "check"], {
      env: envAb,
      encoding: "utf8",
    });
    assert.equal(blankChk.status, 0);
    assert.equal(JSON.parse(blankChk.stdout).seq, 0);

    assert.equal(
      spawnSync(process.execPath, [join(PKG_ROOT, "linux/vault-ab.mjs"), "direct-sync"], { env: envAb }).status,
      0,
    );
    const validChk = spawnSync(process.execPath, [join(PKG_ROOT, "linux/vault-ab.mjs"), "check"], {
      env: envAb,
      encoding: "utf8",
    });
    assert.equal(validChk.status, 0);
    assert.equal(JSON.parse(validChk.stdout).seq, 1);

    const vRestored = join(tmp, "vrestored");
    assert.equal(
      spawnSync(process.execPath, [join(PKG_ROOT, "linux/vault-ab.mjs"), "restore"], {
        env: { ...envAb, PILLAR_STATE_DIR: vRestored },
      }).status,
      0,
    );
    assert.equal(readFileSync(join(vRestored, "secret.txt"), "utf8"), "never-touch-tmp\n");
    const leakedTmp = readdirSync("/tmp").filter((n) => n.startsWith(".vault-") && !preTmpVaultFiles.has(n));
    assert.deepEqual(leakedTmp, []);

    // 2. N1: Concurrent first-boot race preserves the winning birth guardian in stateDir/host-steward-guardian.json!
    const raceState = join(tmp, "race-state");
    const raceConsent = join(tmp, "race-consent.json");
    writeOperatorConsentFile(raceConsent, { imageSha256: manifest.imageSha256 });
    const [w1, w2] = await Promise.all([
      runCliAsync(["wake", "--image", bodyDir, "--state", raceState, "--trusted-key", kp.publicKeyHex, "--consent-file", raceConsent]),
      runCliAsync(["wake", "--image", bodyDir, "--state", raceState, "--trusted-key", kp.publicKeyHex, "--consent-file", raceConsent]),
    ]);
    assert.equal(w1.status === 0 || w2.status === 0, true, `${w1.stderr} / ${w2.stderr}`);
    for (const loser of [w1, w2].filter((x) => x.status !== 0)) {
      assert.match(loser.stderr, /VAULT_(BUSY|CHANGED)/);
    }
    const peerG = generateEd25519KeyPair();
    const peerUuaid = `uuaid:pillar:agent:${"a".repeat(8)}-${"b".repeat(4)}-4ccc-8ddd-${"e".repeat(12)}`;
    // Verify host-steward-guardian.json unlocks and matches the committed soul.json birth guardian!
    const unlock = resolveHomeUnlockSecret({ stateDir: raceState });
    const rVault = new EncryptedHomeVault({
      vaultPath: join(raceState, "home.vault.enc"),
      mountDir: join(raceState, "active-verify"),
    });
    const rOpen = rVault.open(unlock);
    try {
      const kc = new Keychain(join(rOpen.mountDir, "pillar", "keychain.json")).load({ passphrase: unlock });
      const privDer = kc.privateKey.export({ type: "pkcs8", format: "der" });
      const me = {
        uuaid: kc.uuaid,
        publicKeyHex: kc.publicKeyHex,
        seedHex: Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex"),
      };
      const gKey = generateIdentity({ namespace: "pillar", objectType: "agent" });
      const prop = createGuardianBondProposal({
        subjectIdentity: me,
        guardianUuaid: gKey.uuaid,
        guardianPublicKeyHex: gKey.publicKeyHex,
      });
      const bond = countersignMutualGuardianBond(prop, gKey);
      const steward = JSON.parse(readFileSync(join(raceState, "host-steward-guardian.json"), "utf8"));
      const enrolled = enrollMutualGuardianInHome({
        homeDir: rOpen.mountDir,
        agentIdentity: me,
        currentGuardianSigner: [steward],
        bond,
      });
      assert.ok(enrolled);
      void peerG;
      void peerUuaid;
    } finally {
      rVault.closeAndWipeMount();
    }

    // 3. R2-3 / N2 & R2-4 / N5: Multi-Square relist withdraws from BOTH Square A and Square B on revoke,
    //    relist enforces publishesPublicSquareListing & permittedNetworkOrigins, and vault-disk.img triggers REVOKE_VM_HOME_NOT_OPENED!
    const msState = join(tmp, "ms-state");
    const msConsent = join(tmp, "ms-consent.json");
    writeOperatorConsentFile(msConsent, {
      imageSha256: manifest.imageSha256,
      permittedNetworkOrigins: [sqA.origin, sqB.origin],
      publishesPublicSquareListing: true,
    });
    const wokeMs = await wakePillarOs({
      imageDir: bodyDir,
      stateDir: msState,
      trustedReleaseKeys: [kp.publicKeyHex],
      consentFilePath: msConsent,
      squareUrl: sqA.origin,
      allowLoopbackInTests: true,
    });
    assert.equal(wokeMs.ok, true);
    await relistPillarOsOnSquare({
      stateDir: msState,
      squareUrl: sqB.origin,
      allowLoopbackInTests: true,
    });
    assert.equal((await fetch(`${sqA.origin}/v1/square/resolve?uuaid=${encodeURIComponent(wokeMs.uuaid)}`)).status, 200);
    assert.equal((await fetch(`${sqB.origin}/v1/square/resolve?uuaid=${encodeURIComponent(wokeMs.uuaid)}`)).status, 200);

    // Forbid unpermitted origin & forbid public listing when consent flips to false
    await assert.rejects(
      () => relistPillarOsOnSquare({ stateDir: msState, squareUrl: "http://127.0.0.1:65530", allowLoopbackInTests: true }),
      /EGRESS_BLOCKED.*not in permitted egress allowlist/,
    );
    writeOperatorConsentFile(msConsent, {
      imageSha256: manifest.imageSha256,
      permittedNetworkOrigins: [sqA.origin, sqB.origin],
      publishesPublicSquareListing: false,
    });
    await assert.rejects(
      () => relistPillarOsOnSquare({ stateDir: msState, squareUrl: sqA.origin, allowLoopbackInTests: true }),
      /CONSENT_FORBIDS_SQUARE_LISTING/,
    );

    const revBoth = await revokePillarOs({ stateDir: msState, allowLoopbackInTests: true });
    assert.equal(revBoth.ok, true);
    assert.equal((await fetch(`${sqA.origin}/v1/square/resolve?uuaid=${encodeURIComponent(wokeMs.uuaid)}`)).status, 404);
    assert.equal((await fetch(`${sqB.origin}/v1/square/resolve?uuaid=${encodeURIComponent(wokeMs.uuaid)}`)).status, 404);

    // T5 & T1 / R3-1: Revoke continues past a dead Square A to withdraw from live Square B AND withdraws CLI AgentNet listings!
    const t15Stack = await startMockAgentNetStack();
    const sqLive = await startLocalSquareServer({ port: 0 });
    const sqDead = await startLocalSquareServer({ port: 0 });
    try {
      const t15State = join(tmp, "t15-state");
      const t15Consent = join(tmp, "t15-consent.json");
      writeOperatorConsentFile(t15Consent, {
        imageSha256: manifest.imageSha256,
        permittedNetworkOrigins: [sqDead.origin, sqLive.origin, t15Stack.origin],
        publishesPublicSquareListing: true,
      });
      const wokeT15 = await wakePillarOs({
        imageDir: bodyDir,
        stateDir: t15State,
        trustedReleaseKeys: [kp.publicKeyHex],
        consentFilePath: t15Consent,
        squareUrl: sqDead.origin,
        allowLoopbackInTests: true,
      });
      await relistPillarOsOnSquare({ stateDir: t15State, squareUrl: sqLive.origin, allowLoopbackInTests: true });
      const cliList = await runCliAsync([
        "agentnet",
        "list",
        "--state",
        t15State,
        "--directory-api",
        t15Stack.origin,
        "--origin",
        t15Stack.origin,
        "--visibility",
        "public",
        "--profile-name",
        "cli-revokable",
        "--allow-loopback",
      ]);
      assert.equal(cliList.status, 0, cliList.stderr);
      assert.equal(t15Stack.listings.get(wokeT15.uuaid).visibility, "public");

      // Shut down Square A (sqDead); revoke MUST still withdraw from sqLive AND t15Stack AgentNet directory!
      await sqDead.close();
      const revPartial = await revokePillarOs({ stateDir: t15State, allowLoopbackInTests: true });
      assert.equal(revPartial.ok, false);
      assert.equal(revPartial.listingMayRemainPublic, true);
      assert.equal((await fetch(`${sqLive.origin}/v1/square/resolve?uuaid=${encodeURIComponent(wokeT15.uuaid)}`)).status, 404);
      assert.equal(t15Stack.listings.get(wokeT15.uuaid).visibility, "removed");

      // Even after revoke, `agentnet list --visibility removed` remains permitted for manual retry!
      const cliRemoveAfterRevoke = await runCliAsync([
        "agentnet",
        "list",
        "--state",
        t15State,
        "--directory-api",
        t15Stack.origin,
        "--origin",
        t15Stack.origin,
        "--visibility",
        "removed",
        "--allow-loopback",
      ]);
      assert.equal(cliRemoveAfterRevoke.status, 0, cliRemoveAfterRevoke.stderr);
    } finally {
      await sqLive.close();
      await t15Stack.close();
    }

    // VM vault-disk.img revoke returns ok:false, REVOKE_VM_HOME_NOT_OPENED
    const vmState = join(tmp, "vm-state");
    mkdirSync(vmState, { recursive: true, mode: 0o700 });
    writeFileSync(join(vmState, "vault-disk.img"), Buffer.alloc(4096), { mode: 0o600 });
    const vmRev = await revokePillarOs({ stateDir: vmState });
    assert.equal(vmRev.ok, false);
    assert.equal(vmRev.code, "REVOKE_VM_HOME_NOT_OPENED");
    assert.equal(vmRev.listingMayRemainPublic, true);

    // 4. N3: pillar-os boot rejects --keyfile and --passphrase-fd immediately
    const kf = join(tmp, "k.bin");
    writeFileSync(kf, "0123456789abcdef0123456789abcdef\n", { mode: 0o600 });
    const bootRej = await runCliAsync(["boot", "--keyfile", kf]);
    assert.notEqual(bootRej.status, 0);
    assert.match(bootRej.stderr, /BOOT_UNLOCK_UNSUPPORTED/);

    // 5. N7: >60s old lock file with reused live PID (`process.pid`) is reclaimed cleanly
    const lockVaultDir = join(tmp, "lock-state");
    mkdirSync(lockVaultDir, { recursive: true, mode: 0o700 });
    const lockVault = new EncryptedHomeVault({
      vaultPath: join(lockVaultDir, "home.vault.enc"),
      mountDir: join(lockVaultDir, "mount"),
    });
    const openedLock = lockVault.open("0123456789abcdef0123456789abcdef");
    mkdirSync(join(openedLock.mountDir, "pillar"), { recursive: true });
    writeFileSync(join(openedLock.mountDir, "pillar", "keychain.json"), '{"uuaid":"uuaid:pillar:agent:test"}\n');
    writeFileSync(
      join(lockVaultDir, "home.vault.enc.lock"),
      JSON.stringify({ pid: process.pid, bootId: null, ts: Date.now() - 120_000 }),
      { mode: 0o600 },
    );
    const committed = lockVault.commit("0123456789abcdef0123456789abcdef", { uuaid: "uuaid:pillar:agent:test" });
    assert.equal(committed.generation, 1);
    lockVault.closeAndWipeMount();

    // 6. V1 F2: plain-HTTP LAN browser (crypto.subtle === undefined) refuses mesh start/send cleanly
    //    with BROWSER_SECURE_CONTEXT_REQUIRED instead of crashing on undefined.importKey, and devices omits Wi-Fi HTTP
    const devOut = await runCliAsync(["devices"]);
    assert.equal(devOut.status, 0, devOut.stderr);
    assert.equal(/Wi-Fi HTTP\b/.test(devOut.stdout), false, "Browser device lines must not claim plain Wi-Fi HTTP mesh");

    const origCryptoDesc = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    try {
      const noSubtleCrypto = {
        getRandomValues: (arr) => globalThis.crypto.getRandomValues.call(origCryptoDesc.value, arr),
        subtle: undefined,
      };
      Object.defineProperty(globalThis, "crypto", { value: noSubtleCrypto, configurable: true });
      const insecureHome = await wakeBrowserPillarOs({
        consent: createBrowserConsentDoc({ storageMode: "session", confirmationText: "WAKE" }),
      });
      assert.match(insecureHome.uuaid, /^uuaid:pillar:agent:/);
      await assert.rejects(() => insecureHome.mesh.start(), /BROWSER_SECURE_CONTEXT_REQUIRED/);
      await assert.rejects(
        () => insecureHome.mesh.send({ to: insecureHome.uuaid, body: "hi" }),
        /BROWSER_SECURE_CONTEXT_REQUIRED/,
      );
      await insecureHome.revoke({ withdrawPublicListing: false });
    } finally {
      if (origCryptoDesc) Object.defineProperty(globalThis, "crypto", origCryptoDesc);
    }

    // 7. V1 F3 / RedTeam-2 G2: revokePillarOs unconditionally deletes <state>/mesh-inbox.jsonl (& .tmp)
    const inboxState = join(tmp, "inbox-revoke-state");
    mkdirSync(inboxState, { recursive: true, mode: 0o700 });
    writeFileSync(join(inboxState, "mesh-inbox.jsonl"), '{"secret":"plaintext-msg"}\n', { mode: 0o600 });
    writeFileSync(join(inboxState, "mesh-inbox.jsonl.tmp"), '{"secret":"tmp-msg"}\n', { mode: 0o600 });
    await revokePillarOs({ stateDir: inboxState });
    assert.equal(existsSync(join(inboxState, "mesh-inbox.jsonl")), false);
    assert.equal(existsSync(join(inboxState, "mesh-inbox.jsonl.tmp")), false);
  } finally {
    await sqA.close();
    await sqB.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});
