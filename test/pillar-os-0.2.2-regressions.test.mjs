import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import {
  AGENTCOMMONS_SQUARE_ORIGIN,
  assertPermittedEgressUrl,
  BROWSER_RECOMMENDED_CSP,
  buildSignedManifest,
  buildSignedReleaseStatement,
  CANONICAL_PINNED_HTTPS_ORIGINS,
  consultProviderLadder,
  createBrowserConsentDoc,
  createEmptyBrainProvidersStore,
  createLocalFloorBrain,
  createMemoryKvStore,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  enforceRealOperatorConsent,
  generateEd25519KeyPair,
  scanForBakedKeys,
  shouldWarnLinuxNsSharedNetwork,
  upsertProviderProfile,
  verifySelfManifest,
  wakeBrowserPillarOs,
  writeOperatorConsentFile,
} from "../src/index.mjs";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLI_BIN = join(PKG_ROOT, "bin", "pillar-os.mjs");

function runCli(args, { env = process.env, input = undefined } = {}) {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], {
      cwd: PKG_ROOT,
      env,
      stdio: [input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    if (input !== undefined) child.stdin.end(input);
    child.once("close", (status) => resolvePromise({ status: status ?? 1, stdout, stderr }));
  });
}

describe("Pillar-OS 0.2.2 — Caged-VM HTTPS_PROXY Metadata SSRF Fix (B0), Canonical Square Origin (B1), & RedTeam-2 F1..F4 / N1..N3", () => {
  it("1. B0 & B1: pillar-os self-test passes 10/10 WITH HTTPS_PROXY set, metadata/RFC1918 fail closed under HTTPS_PROXY, and agentcommons.agentnet.one is canonical", async () => {
    assert.equal(AGENTCOMMONS_SQUARE_ORIGIN, "https://agentcommons.agentnet.one");
    assert.equal(CANONICAL_PINNED_HTTPS_ORIGINS.has("https://agentcommons.agentnet.one"), true);
    assert.equal(DEFAULT_AGENTNET_PERMITTED_ORIGINS.includes("https://agentcommons.agentnet.one"), true);
    assert.equal(BROWSER_RECOMMENDED_CSP.includes("https://agentcommons.agentnet.one"), true);

    // Offline consent (permittedOrigins: []) MUST still block agentcommons.agentnet.one until operator consents
    const fakeIpLookup = async () => [{ address: "198.18.0.42", family: 4 }];
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://agentcommons.agentnet.one/v1/square/listings", {
          permittedOrigins: [],
          lookupFn: fakeIpLookup,
        }),
      /EGRESS_BLOCKED/,
    );

    // Metadata, QEMU gateway, loopback, and RFC1918 MUST fail closed EVEN when HTTPS_PROXY is active on a pinned origin!
    for (const forbiddenIp of ["169.254.169.254", "10.0.2.2", "127.0.0.1", "192.168.1.25", "172.16.0.4", "fd00:ec2::254"]) {
      const badLookup = async () => [{ address: forbiddenIp, family: forbiddenIp.includes(":") ? 6 : 4 }];
      await assert.rejects(
        () =>
          assertPermittedEgressUrl("https://agentcommons.agentnet.one/v1/square/listings", {
            permittedOrigins: ["https://agentcommons.agentnet.one"],
            httpsProxyUrl: "http://127.0.0.1:3128",
            lookupFn: badLookup,
          }),
        /EGRESS_BLOCKED/,
      );
    }

    // Split-DNS ENOTFOUND on an arbitrary custom --allow-origin MUST also fail closed under HTTPS_PROXY
    const nxdomainLookup = async () => {
      const e = new Error("getaddrinfo ENOTFOUND custom.evil.example");
      e.code = "ENOTFOUND";
      throw e;
    };
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://custom.evil.example/v1/chat/completions", {
          permittedOrigins: ["https://custom.evil.example"],
          httpsProxyUrl: "http://127.0.0.1:3128",
          lookupFn: nxdomainLookup,
        }),
      /EGRESS_BLOCKED/,
    );

    // Real CLI `pillar-os self-test --json` MUST pass 10/10 when HTTPS_PROXY & https_proxy are set in process.env!
    const proxiedSelfTest = await runCli(["self-test", "--json"], {
      env: {
        ...process.env,
        HTTPS_PROXY: "http://127.0.0.1:3128",
        https_proxy: "http://127.0.0.1:3128",
      },
    });
    assert.equal(proxiedSelfTest.status, 0, proxiedSelfTest.stderr || proxiedSelfTest.stdout);
    const report = JSON.parse(proxiedSelfTest.stdout);
    assert.equal(report.ok, true, JSON.stringify(report.checks.filter((c) => !c.ok)));
    assert.equal(report.passed, 10);
    assert.equal(report.total, 10);
  });

  it("2. F1 & N3: 4 concurrent requests share one failing OAuth refresh batch (~1 window, 1 POST) and CONSENT_EXPIRED aborts immediately", async () => {
    let store = createEmptyBrainProvidersStore();
    store = upsertProviderProfile(store, {
      profileId: "slow-oauth",
      provider: "custom-openai",
      authType: "oauth",
      accessToken: "expired_access_token_f1_0001",
      refreshToken: "refresh_token_f1_0001",
      expiresAt: Date.now() - 10_000,
      tokenUrl: "https://oauth.example.test/token",
      baseUrl: "https://llm1.example.test/v1",
      model: "m1",
      priority: 1,
    }).store;
    store = upsertProviderProfile(store, {
      profileId: "fast-backup",
      provider: "xai",
      authType: "api-key",
      apiKey: "sk-xai-healthy-backup-key-0002",
      priority: 5,
    }).store;

    let refreshAttempts = 0;
    const t0 = Date.now();
    const results = await Promise.all(
      [1, 2, 3, 4].map((i) =>
        consultProviderLadder({
          storeRaw: store,
          prompt: `Question ${i}`,
          reloadStore: async () => store,
          fetchForProfile: async (prof, url) => {
            if (String(url).includes("/token")) {
              refreshAttempts += 1;
              await new Promise((r) => setTimeout(r, 350));
              return new Response("upstream_error", { status: 500 });
            }
            return new Response(
              JSON.stringify({ model: "grok-4.7", choices: [{ message: { content: `backup-ok-${prof.profileId}` } }] }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          },
        }),
      ),
    );
    const elapsedMs = Date.now() - t0;
    assert.equal(refreshAttempts, 1, "F1: all 4 concurrent waiters must share 1 failed refresh attempt instead of 4 serial retries");
    assert.ok(elapsedMs < 1100, `F1: expected ~350ms single batch window, got ${elapsedMs}ms`);
    for (const r of results) {
      assert.equal(r.ok, true);
      assert.equal(r.profileId, "fast-backup");
    }

    // Subsequent request arriving AFTER the failed batch settles still tries a fresh refresh cleanly
    const afterOutage = await consultProviderLadder({
      storeRaw: store,
      prompt: "After recovery",
      reloadStore: async () => store,
      fetchForProfile: async (_prof, url) => {
        if (String(url).includes("/token")) {
          refreshAttempts += 1;
          return new Response(
            JSON.stringify({ access_token: "recovered_access_token_9999", refresh_token: "recovered_rt_9999", expires_in: 3600 }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({ model: "m1", choices: [{ message: { content: "primary-recovered" } }] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    assert.equal(refreshAttempts, 2);
    assert.equal(afterOutage.ok, true);
    assert.equal(afterOutage.text, "primary-recovered");

    // N3: CONSENT_EXPIRED mid-request MUST rethrow instead of returning a degraded local-floor answer!
    let checks = 0;
    await assert.rejects(
      () =>
        consultProviderLadder({
          storeRaw: store,
          prompt: "Check N3 expiry",
          reloadStore: async () => store,
          fallbackFloorBrain: createLocalFloorBrain({ modelId: "should-not-run" }),
          assertActive: async () => {
            checks += 1;
            if (checks >= 2) {
              throw new Error("CONSENT_EXPIRED: Operator consent expired during request");
            }
          },
          fetchForProfile: async () => new Response("{}", { status: 200 }),
        }),
      /CONSENT_EXPIRED/,
    );
  });

  it("3. F2: 4 separate OS `pillar-os brain consult` CLI processes share `.oauth-refresh.lock` and send exactly 1 rotating refresh POST", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-022-f2-procs-"));
    let oidcSrv = null;
    const sockets = new Set();
    try {
      let currentValidRt = "rt_proc_gen_0_single_use_secret";
      let refreshPostCount = 0;
      let familyRevoked = false;

      oidcSrv = createHttpServer((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c.toString("utf8")));
        req.on("end", () => {
          if (req.url === "/oauth/token") {
            refreshPostCount += 1;
            const params = new URLSearchParams(body);
            const sentRt = params.get("refresh_token");
            setTimeout(() => {
              if (familyRevoked || sentRt !== currentValidRt) {
                familyRevoked = true;
                res.writeHead(400, { "content-type": "application/json" });
                res.end(JSON.stringify({ error: "invalid_grant", error_description: "refresh_token reused" }));
                return;
              }
              currentValidRt = `rt_proc_gen_${refreshPostCount}_single_use_secret`;
              res.writeHead(200, { "content-type": "application/json" });
              res.end(
                JSON.stringify({
                  access_token: `at_proc_gen_${refreshPostCount}_valid_token`,
                  refresh_token: currentValidRt,
                  expires_in: 3600,
                }),
              );
            }, 120);
            return;
          }
          if (req.url === "/v1/chat/completions") {
            const auth = req.headers.authorization || "";
            if (!auth.startsWith("Bearer at_proc_gen_")) {
              res.writeHead(401);
              res.end("unauthorized");
              return;
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ model: "custom-m", choices: [{ message: { content: "Multi-process OK" } }] }));
            return;
          }
          res.writeHead(404);
          res.end();
        });
      });
      oidcSrv.on("connection", (s) => {
        sockets.add(s);
        s.once("close", () => sockets.delete(s));
      });
      await new Promise((r) => oidcSrv.listen(0, "127.0.0.1", r));
      const port = oidcSrv.address().port;

      const stateDir = join(tmp, "state");
      const consentFile = join(tmp, "consent.json");
      const keyFile = join(tmp, "unlock.key");
      writeFileSync(keyFile, "f2-multiprocess-passphrase-2026!\n", { mode: 0o600 });
      const hostImageDir = join(PKG_ROOT, "host-body");
      const hostManifest = JSON.parse(readFileSync(join(hostImageDir, "manifest.json"), "utf8"));

      const cInit = await runCli([
        "consent-init",
        "--file",
        consentFile,
        "--image",
        hostImageDir,
        "--trusted-key",
        hostManifest.signerPublicKey,
        "--no-square",
      ]);
      assert.equal(cInit.status, 0, cInit.stderr);

      const wake = await runCli([
        "wake",
        "--state",
        stateDir,
        "--image",
        hostImageDir,
        "--trusted-key",
        hostManifest.signerPublicKey,
        "--consent-file",
        consentFile,
        "--keyfile",
        keyFile,
      ]);
      assert.equal(wake.status, 0, wake.stderr);

      const oauthJson = JSON.stringify({
        access_token: "at_expired_initial_token_0000",
        refresh_token: currentValidRt,
        expires_at: Date.now() - 30_000,
      });
      const addRes = await runCli(
        [
          "brain",
          "provider",
          "add",
          "--state",
          stateDir,
          "--keyfile",
          keyFile,
          "--provider",
          "custom-openai",
          "--auth",
          "oauth",
          "--id",
          "proc-oauth",
          "--base-url",
          `http://127.0.0.1:${port}/v1`,
          "--token-url",
          `http://127.0.0.1:${port}/oauth/token`,
          "--model",
          "custom-m",
          "--allow-loopback",
          "--oauth-json-stdin",
        ],
        { input: oauthJson },
      );
      assert.equal(addRes.status, 0, addRes.stderr);

      // Spawn 4 separate OS processes running `brain consult` simultaneously!
      const procResults = await Promise.all(
        [1, 2, 3, 4].map((n) =>
          runCli([
            "brain",
            "consult",
            "--state",
            stateDir,
            "--keyfile",
            keyFile,
            "--prompt",
            `Concurrent process ${n}`,
            "--allow-loopback",
            "--no-floor-fallback",
          ]),
        ),
      );

      for (const pr of procResults) {
        assert.equal(pr.status, 0, `Process failed: ${pr.stderr} ${pr.stdout}`);
        const ans = JSON.parse(pr.stdout);
        assert.equal(ans.ok, true);
        assert.equal(ans.text, "Multi-process OK");
      }
      assert.equal(familyRevoked, false, "F2: rotating refresh_token must never be replayed across CLI processes");
      assert.equal(refreshPostCount, 1, "F2: 4 concurrent CLI processes must send exactly 1 refresh POST");
    } finally {
      for (const s of sockets) s.destroy();
      if (oidcSrv) await new Promise((r) => oidcSrv.close(r));
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("4. F3 & F4: Browser `publishListing` serializes with OAuth token refresh (12/12 timings keep tokens) and mid-refresh re-login is never overwritten", async () => {
    // F3: 12 interleaved timings of publishListing + consult OAuth refresh on encrypted-local WebCrypto vault
    for (let t = 0; t < 12; t += 1) {
      const kv = createMemoryKvStore();
      const consent = createBrowserConsentDoc({
        confirmationText: "WAKE",
        storageMode: "encrypted-local",
        publishesPublicDirectoryListing: true,
        permittedNetworkOrigins: [
          "https://agentnet.chat",
          "https://api.uuaid.org",
          "https://pillar.uuaid.org",
          "https://oauth.f3.example",
          "https://llm.f3.example",
        ],
      });
      let validRt = `rt_f3_init_${t}_secret`;
      let rotatedRt = `rt_f3_rot_${t}_secret`;
      let refreshCalls = 0;

      const fetchImpl = async (url) => {
        const u = String(url);
        if (u === "https://oauth.f3.example/token") {
          refreshCalls += 1;
          await new Promise((r) => setTimeout(r, (t % 4) * 8 + 5));
          return new Response(
            JSON.stringify({
              access_token: `at_f3_fresh_${t}_secret`,
              refresh_token: rotatedRt,
              expires_in: 3600,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (u.startsWith("https://llm.f3.example/")) {
          return new Response(
            JSON.stringify({ model: "m", choices: [{ message: { content: "f3-ok" } }] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        // Directory publishListing endpoint
        await new Promise((r) => setTimeout(r, ((11 - t) % 4) * 6 + 2));
        return new Response(JSON.stringify({ ok: true, listed: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };

      const home = await wakeBrowserPillarOs({
        consent,
        storageMode: "encrypted-local",
        kvStore: kv,
        passphrase: "browser-f3-strong-passphrase!",
        fetchImpl,
      });
      try {
        await home.brain.providers.add({
          profileId: "f3-oauth",
          provider: "custom-openai",
          authType: "oauth",
          accessToken: "at_f3_expired_0000",
          refreshToken: validRt,
          expiresAt: Date.now() - 5_000,
          tokenUrl: "https://oauth.f3.example/token",
          baseUrl: "https://llm.f3.example/v1",
          model: "m",
        });

        const [consultAns] = await Promise.all([
          home.brain.providers.consult({ prompt: `Race ${t}` }),
          (async () => {
            await new Promise((r) => setTimeout(r, t * 2));
            await home.agentnet.publishListing({
              visibility: "public",
              profileName: `citizenf3${t}`,
              displayName: `Citizen F3 ${t}`,
            });
          })(),
        ]);
        assert.equal(consultAns.ok, true);
        assert.equal(refreshCalls, 1);

        // Next consult MUST NOT re-refresh with the old validRt (proving rotatedRt + fresh accessToken survived noteListing!)
        const secondAns = await home.brain.providers.consult({ prompt: `Verify saved ${t}` });
        assert.equal(secondAns.ok, true);
        assert.equal(refreshCalls, 1, `F3: timing ${t} lost refreshed OAuth token during publishListing`);
      } finally {
        await home.brain.close();
      }
    }

    // F4: Mid-refresh re-login (`providers.add` with a brand-new account token) MUST NOT be overwritten by the old refresh!
    const kvF4 = createMemoryKvStore();
    const consentF4 = createBrowserConsentDoc({
      confirmationText: "WAKE",
      storageMode: "encrypted-local",
      publishesPublicDirectoryListing: false,
      permittedNetworkOrigins: ["https://oauth.f4.example", "https://llm.f4.example"],
    });
    let seenBearer = null;
    let releaseOldRefresh;
    const oldRefreshGate = new Promise((r) => {
      releaseOldRefresh = r;
    });
    let oldRefreshStartedResolve;
    const oldRefreshStarted = new Promise((r) => {
      oldRefreshStartedResolve = r;
    });

    const homeF4 = await wakeBrowserPillarOs({
      consent: consentF4,
      storageMode: "encrypted-local",
      kvStore: kvF4,
      passphrase: "browser-f4-strong-passphrase!",
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u === "https://oauth.f4.example/token") {
          oldRefreshStartedResolve();
          await oldRefreshGate;
          return new Response(
            JSON.stringify({
              access_token: "at_OLD_ACCOUNT_SHOULD_NOT_WIN",
              refresh_token: "rt_OLD_ACCOUNT_ROTATED",
              expires_in: 3600,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        seenBearer = init?.headers?.authorization ?? init?.headers?.Authorization ?? null;
        return new Response(
          JSON.stringify({ model: "m", choices: [{ message: { content: "f4-ok" } }] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    try {
      await homeF4.brain.providers.add({
        profileId: "f4-oauth",
        provider: "custom-openai",
        authType: "oauth",
        accessToken: "at_old_expired_token",
        refreshToken: "rt_old_account_initial",
        expiresAt: Date.now() - 10_000,
        tokenUrl: "https://oauth.f4.example/token",
        baseUrl: "https://llm.f4.example/v1",
        model: "m",
      });

      const inFlightConsult = homeF4.brain.providers.consult({ prompt: "Check F4" });
      await oldRefreshStarted;

      // While old account's refresh is in flight, operator signs into a new account on the same profileId!
      await homeF4.brain.providers.add({
        profileId: "f4-oauth",
        provider: "custom-openai",
        authType: "oauth",
        accessToken: "at_NEW_ACCOUNT_MUST_WIN_9999",
        refreshToken: "rt_NEW_ACCOUNT_TOKEN_9999",
        expiresAt: Date.now() + 3_600_000,
        tokenUrl: "https://oauth.f4.example/token",
        baseUrl: "https://llm.f4.example/v1",
        model: "m",
      });

      releaseOldRefresh();
      const outF4 = await inFlightConsult;
      assert.equal(outF4.ok, true);
      assert.equal(seenBearer, "Bearer at_NEW_ACCOUNT_MUST_WIN_9999", "F4: new sign-in token must win over stale in-flight refresh");

      // Re- verify stored vault still holds the new account token on subsequent consult
      seenBearer = null;
      await homeF4.brain.providers.consult({ prompt: "Second F4 check" });
      assert.equal(seenBearer, "Bearer at_NEW_ACCOUNT_MUST_WIN_9999");
    } finally {
      await homeF4.brain.close();
    }
  });

  it("5. N1 & N2: `ota rollback` to < v0.2.1 warns about rescue-init provider keys, and online `linux-ns` `--consent-file` emits SHARED HOST NETWORK stderr warning", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-022-n1-n2-"));
    try {
      const kp = generateEd25519KeyPair();
      const slotsDir = join(tmp, "slots");
      const slotA = join(slotsDir, "slot-a");
      const slotB = join(slotsDir, "slot-b");
      mkdirSync(join(slotA, "boot"), { recursive: true });
      mkdirSync(join(slotB, "boot"), { recursive: true });

      for (const [dir, ver, seq] of [
        [slotA, "0.2.0", 2],
        [slotB, "0.2.2", 4],
      ]) {
        writeFileSync(join(dir, "boot", "vmlinuz"), `k-${seq}\n`);
        writeFileSync(join(dir, "boot", "initramfs.cpio.xz"), `i-${seq}\n`);
        writeFileSync(join(dir, "rootfs.squashfs"), `r-${seq}\n`);
        const rs = buildSignedReleaseStatement({
          minPermittedBuildSeq: 1,
          revokedBuildSeqs: [],
          trustedReleaseKeys: [kp.publicKeyHex],
          signerSeedHex: kp.seedHex,
          signerPublicKeyHex: kp.publicKeyHex,
        });
        writeFileSync(join(dir, "release-statement.json"), `${JSON.stringify(rs, null, 2)}\n`);
        const sc = scanForBakedKeys(dir);
        const mf = await buildSignedManifest({
          imageDir: dir,
          version: ver,
          buildSeq: seq,
          arch: "arm64",
          artifactPaths: {
            kernel: "boot/vmlinuz",
            initramfs: "boot/initramfs.cpio.xz",
            rootfs: "rootfs.squashfs",
          },
          permittedFiles: sc.observedHashes,
          noBakedKeysProof: sc,
          signerSeedHex: kp.seedHex,
          signerPublicKeyHex: kp.publicKeyHex,
        });
        writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(mf, null, 2)}\n`);
      }

      const otaStateFile = join(tmp, "ota-state.json");
      writeFileSync(
        otaStateFile,
        `${JSON.stringify(
          {
            activeSlot: "slot-b",
            lastKnownGoodSlot: "slot-a",
            pendingTrialSlot: "slot-b",
            highestBootedBuildSeq: 4,
            lastKnownGoodBuildSeq: 2,
          },
          null,
          2,
        )}\n`,
      );

      const rb = await runCli([
        "ota",
        "rollback",
        "--slots",
        slotsDir,
        "--ota-state",
        otaStateFile,
        "--trusted-key",
        kp.publicKeyHex,
      ]);
      assert.equal(rb.status, 0, rb.stderr);
      const rbJson = JSON.parse(rb.stdout);
      assert.equal(rbJson.ok, true);
      assert.equal(rbJson.buildSeq, 2);
      assert.equal(rbJson.providersRescueWarning, true);
      assert.match(rb.stderr, /brain\/providers\.secrets\.json/);
      assert.match(rb.stderr, /rescue-init/);

      // N2 & K5: Behavioral verification across all 4 consent/boot paths (explicit --consent-file, saved stateDir consent without --consent-file, interactive TTY prompt, and --offline)
      const verifiedSlotB = await verifySelfManifest(join(slotB, "manifest.json"), slotB, {
        trustedReleaseKeys: [kp.publicKeyHex],
      });
      assert.equal(verifiedSlotB.ok, true);

      // Case A: interactive first-time TTY prompt asks the question directly -> promptedOnTty === true -> no duplicate stderr warning
      const stateK5 = join(tmp, "state-k5");
      const ttyIn = new PassThrough();
      const ttyOut = new PassThrough();
      ttyIn.isTTY = true;
      ttyOut.isTTY = true;
      setImmediate(() => {
        ttyIn.end(`WAKE ${verifiedSlotB.imageSha256.slice(0, 8)}\n`);
      });
      const ttyConsent = await enforceRealOperatorConsent({
        verifiedManifest: verifiedSlotB,
        consentFilePath: null,
        stateDir: stateK5,
        ttyInput: ttyIn,
        ttyOutput: ttyOut,
        networkDescription: "SHARED HOST NETWORK",
      });
      assert.equal(ttyConsent.ok, true);
      assert.equal(ttyConsent.promptedOnTty, true);
      assert.equal(
        shouldWarnLinuxNsSharedNetwork({ selectedBackend: "linux-ns", offline: false, consent: ttyConsent }),
        false,
        "Interactive TTY prompt already displays SHARED HOST NETWORK",
      );

      // Case B (K5): second boot on the same stateDir with saved operator-consent.json and NO --consent-file MUST emit warning!
      const savedStateConsent = await enforceRealOperatorConsent({
        verifiedManifest: verifiedSlotB,
        consentFilePath: null,
        stateDir: stateK5,
        networkDescription: "SHARED HOST NETWORK",
      });
      assert.equal(savedStateConsent.ok, true);
      assert.equal(savedStateConsent.promptedOnTty, false);
      assert.equal(
        shouldWarnLinuxNsSharedNetwork({ selectedBackend: "linux-ns", offline: false, consent: savedStateConsent }),
        true,
        "K5: online linux-ns with saved stateDir consent and no --consent-file must emit SHARED HOST NETWORK warning",
      );

      // Case C (N2): explicit --consent-file online linux-ns MUST emit warning, while --offline does NOT
      const explicitConsentPath = join(tmp, "explicit-consent.json");
      writeOperatorConsentFile(explicitConsentPath, {
        imageSha256: verifiedSlotB.imageSha256,
        expiresAt: verifiedSlotB.expiresAt,
      });
      const explicitConsent = await enforceRealOperatorConsent({
        verifiedManifest: verifiedSlotB,
        consentFilePath: explicitConsentPath,
        stateDir: join(tmp, "state-explicit"),
        networkDescription: "SHARED HOST NETWORK",
      });
      assert.equal(explicitConsent.ok, true);
      assert.equal(explicitConsent.promptedOnTty, false);
      assert.equal(
        shouldWarnLinuxNsSharedNetwork({ selectedBackend: "linux-ns", offline: false, consent: explicitConsent }),
        true,
      );
      assert.equal(
        shouldWarnLinuxNsSharedNetwork({ selectedBackend: "linux-ns", offline: true, consent: explicitConsent }),
        false,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("6. K1: zero-DNS HTTPS_PROXY caps DNS wait at proxyDnsTimeoutMs, caches failure for subsequent built-in calls, and guides custom origins to 198.18.0.0/15 /etc/hosts", async () => {
    const dnsCache = new Map();
    let lookupCalls = 0;
    const hungLookup = () => {
      lookupCalls += 1;
      return new Promise(() => {});
    };

    const t0 = Date.now();
    const u1 = await assertPermittedEgressUrl("https://api.openai.com/v1/chat/completions", {
      permittedOrigins: ["https://api.openai.com"],
      httpsProxyUrl: "http://127.0.0.1:3128",
      lookupFn: hungLookup,
      proxyDnsTimeoutMs: 120,
      proxyDnsCacheTtlMs: 60_000,
      proxyDnsCache: dnsCache,
    });
    const firstMs = Date.now() - t0;
    assert.equal(u1.__viaHttpsProxy, "http://127.0.0.1:3128/");
    assert.equal(lookupCalls, 1);
    assert.ok(firstMs < 1_000, `Expected ~120ms bounded DNS timeout, took ${firstMs}ms`);

    // Second request uses negative cache: 0 extra DNS lookups and < 30ms latency!
    const t1 = Date.now();
    const u2 = await assertPermittedEgressUrl("https://api.openai.com/v1/chat/completions", {
      permittedOrigins: ["https://api.openai.com"],
      httpsProxyUrl: "http://127.0.0.1:3128",
      lookupFn: hungLookup,
      proxyDnsTimeoutMs: 120,
      proxyDnsCacheTtlMs: 60_000,
      proxyDnsCache: dnsCache,
    });
    const secondMs = Date.now() - t1;
    assert.equal(u2.__viaHttpsProxy, "http://127.0.0.1:3128/");
    assert.equal(lookupCalls, 1, "K1: cached DNS failure must skip repeating hung lookup");
    assert.ok(secondMs < 50, `Expected instant cached fallback, took ${secondMs}ms`);

    // Custom origin without DNS fails fast with actionable 198.18.0.0/15 /etc/hosts guidance, and succeeds when mapped to 198.18.0.10
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://my-gateway.example/v1/chat/completions", {
          permittedOrigins: ["https://my-gateway.example"],
          httpsProxyUrl: "http://127.0.0.1:3128",
          lookupFn: hungLookup,
          proxyDnsTimeoutMs: 80,
          proxyDnsCache: dnsCache,
        }),
      /EGRESS_BLOCKED:.*198\.18\.0\.0\/15/,
    );

    const uCustomMapped = await assertPermittedEgressUrl("https://my-gateway.example/v1/chat/completions", {
      permittedOrigins: ["https://my-gateway.example"],
      httpsProxyUrl: "http://127.0.0.1:3128",
      lookupFn: async () => [{ address: "198.18.0.10", family: 4 }],
    });
    assert.equal(uCustomMapped.__viaHttpsProxy, "http://127.0.0.1:3128/");
  });

  it("7. K2, K3, K4 & K7: dead-PID lock resists 5-process reclaim race, 0-byte lock self-heals, hung token server fails over quickly, and CLI surfaces real provider errors", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-022-k2347-"));
    let srv = null;
    const sockets = new Set();
    try {
      let currentValidRt = "rt_k2_gen_0_secret";
      let refreshPostCount = 0;
      let familyRevoked = false;
      let hangOAuthToken = false;
      let failApi503 = false;

      srv = createHttpServer((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c.toString("utf8")));
        req.on("end", () => {
          if (req.url === "/oauth/token") {
            if (hangOAuthToken) {
              // Never responds (simulates K4 hung token endpoint)
              return;
            }
            refreshPostCount += 1;
            const params = new URLSearchParams(body);
            const sentRt = params.get("refresh_token");
            setTimeout(() => {
              if (familyRevoked || sentRt !== currentValidRt) {
                familyRevoked = true;
                res.writeHead(400, { "content-type": "application/json" });
                res.end(JSON.stringify({ error: "invalid_grant" }));
                return;
              }
              currentValidRt = `rt_k2_gen_${refreshPostCount}_secret`;
              res.writeHead(200, { "content-type": "application/json" });
              res.end(
                JSON.stringify({
                  access_token: `at_k2_gen_${refreshPostCount}_valid`,
                  refresh_token: currentValidRt,
                  expires_in: 3600,
                }),
              );
            }, 60);
            return;
          }
          if (req.url === "/v1/chat/completions") {
            const auth = req.headers.authorization || "";
            if (auth === "Bearer sk-backup-api-key-9999") {
              if (failApi503) {
                res.writeHead(503, { "content-type": "application/json" });
                res.end(JSON.stringify({ error: { message: "upstream_overloaded_503" } }));
                return;
              }
              res.writeHead(200, { "content-type": "application/json" });
              res.end(JSON.stringify({ model: "backup-m", choices: [{ message: { content: "Backup failover OK" } }] }));
              return;
            }
            if (!auth.startsWith("Bearer at_k2_gen_")) {
              res.writeHead(401);
              res.end("unauthorized");
              return;
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ model: "k2-m", choices: [{ message: { content: "K2 OK" } }] }));
            return;
          }
          res.writeHead(404);
          res.end();
        });
      });
      srv.on("connection", (s) => {
        sockets.add(s);
        s.once("close", () => sockets.delete(s));
      });
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      const port = srv.address().port;

      const stateDir = join(tmp, "state");
      const consentFile = join(tmp, "consent.json");
      const keyFile = join(tmp, "unlock.key");
      writeFileSync(keyFile, "k2347-multiprocess-passphrase!\n", { mode: 0o600 });
      const hostImageDir = join(PKG_ROOT, "host-body");
      const hostManifest = JSON.parse(readFileSync(join(hostImageDir, "manifest.json"), "utf8"));

      assert.equal(
        (await runCli(["consent-init", "--file", consentFile, "--image", hostImageDir, "--trusted-key", hostManifest.signerPublicKey, "--no-square"])).status,
        0,
      );
      assert.equal(
        (
          await runCli([
            "wake",
            "--state",
            stateDir,
            "--image",
            hostImageDir,
            "--trusted-key",
            hostManifest.signerPublicKey,
            "--consent-file",
            consentFile,
            "--keyfile",
            keyFile,
          ])
        ).status,
        0,
      );

      assert.equal(
        (
          await runCli(
            [
              "brain",
              "provider",
              "add",
              "--state",
              stateDir,
              "--keyfile",
              keyFile,
              "--provider",
              "custom-openai",
              "--auth",
              "oauth",
              "--id",
              "k2-oauth",
              "--base-url",
              `http://127.0.0.1:${port}/v1`,
              "--token-url",
              `http://127.0.0.1:${port}/oauth/token`,
              "--model",
              "k2-m",
              "--priority",
              "1",
              "--allow-loopback",
              "--oauth-json-stdin",
            ],
            {
              input: JSON.stringify({
                access_token: "at_k2_expired_initial",
                refresh_token: currentValidRt,
                expires_at: Date.now() - 30_000,
              }),
            },
          )
        ).status,
        0,
      );

      // K2: Plant a dead-PID lockfile and launch 5 simultaneous CLI processes -> 0 token replays!
      writeFileSync(
        join(stateDir, ".oauth-refresh.lock"),
        `${JSON.stringify({ pid: 999999, nonce: "dead-proc-lock", acquiredAt: Date.now() })}\n`,
        { mode: 0o600 },
      );
      const k2Results = await Promise.all(
        [1, 2, 3, 4, 5].map((n) =>
          runCli(["brain", "consult", "--state", stateDir, "--keyfile", keyFile, "--prompt", `K2-${n}`, "--allow-loopback"]),
        ),
      );
      for (const r of k2Results) {
        assert.equal(r.status, 0, `K2 process failed: ${r.stderr} ${r.stdout}`);
        assert.equal(JSON.parse(r.stdout).text, "K2 OK");
      }
      assert.equal(familyRevoked, false, "K2: dead-PID lock reclaim must never let two processes double-refresh");
      assert.equal(refreshPostCount, 1, "K2: 5 concurrent processes after dead-PID lock must send 1 refresh POST");

      // K3: Plant a 0-byte empty `.oauth-refresh.lock` -> self-heals automatically without manual deletion!
      writeFileSync(join(stateDir, ".oauth-refresh.lock"), "", { mode: 0o600 });
      const k3Res = await runCli([
        "brain",
        "consult",
        "--state",
        stateDir,
        "--keyfile",
        keyFile,
        "--prompt",
        "K3 empty lock",
        "--allow-loopback",
      ]);
      assert.equal(k3Res.status, 0, `K3 failed: ${k3Res.stderr} ${k3Res.stdout}`);
      assert.equal(JSON.parse(k3Res.stdout).text, "K2 OK");

      // Force OAuth token expired again + add API-key backup provider for K4 & K7
      assert.equal(
        (
          await runCli(
            [
              "brain",
              "provider",
              "add",
              "--state",
              stateDir,
              "--keyfile",
              keyFile,
              "--provider",
              "custom-openai",
              "--auth",
              "oauth",
              "--id",
              "k2-oauth",
              "--base-url",
              `http://127.0.0.1:${port}/v1`,
              "--token-url",
              `http://127.0.0.1:${port}/oauth/token`,
              "--model",
              "k2-m",
              "--priority",
              "1",
              "--allow-loopback",
              "--oauth-json-stdin",
            ],
            {
              input: JSON.stringify({
                access_token: "at_k4_expired",
                refresh_token: currentValidRt,
                expires_at: Date.now() - 30_000,
              }),
            },
          )
        ).status,
        0,
      );
      assert.equal(
        (
          await runCli(
            [
              "brain",
              "provider",
              "add",
              "--state",
              stateDir,
              "--keyfile",
              keyFile,
              "--provider",
              "custom-openai",
              "--auth",
              "api-key",
              "--id",
              "k4-backup",
              "--base-url",
              `http://127.0.0.1:${port}/v1`,
              "--model",
              "backup-m",
              "--priority",
              "2",
              "--allow-loopback",
              "--secret-stdin",
            ],
            { input: "sk-backup-api-key-9999\n" },
          )
        ).status,
        0,
      );

      // K4: Hold lock as a live process while OAuth server hangs; second CLI process waits only PILLAR_OAUTH_LOCK_WAIT_MS (800ms) and fails over to k4-backup!
      hangOAuthToken = true;
      writeFileSync(
        join(stateDir, ".oauth-refresh.lock"),
        `${JSON.stringify({ pid: process.pid, nonce: "live-hung-holder", acquiredAt: Date.now() })}\n`,
        { mode: 0o600 },
      );
      const tK4 = Date.now();
      const k4Res = await runCli(
        ["brain", "consult", "--state", stateDir, "--keyfile", keyFile, "--prompt", "K4 failover", "--allow-loopback"],
        { env: { ...process.env, PILLAR_OAUTH_LOCK_WAIT_MS: "800" } },
      );
      const k4Elapsed = Date.now() - tK4;
      assert.equal(k4Res.status, 0, `K4 failed: ${k4Res.stderr} ${k4Res.stdout}`);
      const k4Json = JSON.parse(k4Res.stdout);
      assert.equal(k4Json.profileId, "k4-backup");
      assert.equal(k4Json.text, "Backup failover OK");
      assert.ok(k4Elapsed < 10_000, `K4 process should fail over rapidly (<10s even under heavy CPU load), took ${k4Elapsed}ms`);

      // K7: When all providers fail (and --no-floor-fallback is NOT passed), CLI exits 1 with real provider error instead of BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN!
      failApi503 = true;
      const k7Res = await runCli(
        ["brain", "consult", "--state", stateDir, "--keyfile", keyFile, "--prompt", "K7 error surface", "--allow-loopback"],
        { env: { ...process.env, PILLAR_OAUTH_LOCK_WAIT_MS: "500" } },
      );
      assert.equal(k7Res.status, 1);
      assert.equal(k7Res.stderr.includes("BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN"), false, "K7: must not mask error with voice-only floor exception");
      const k7Json = JSON.parse(k7Res.stdout);
      assert.equal(k7Json.ok, false);
      assert.equal(k7Json.errorCode, "ALL_PROVIDERS_UNAVAILABLE");
      assert.match(k7Json.error, /ALL_PROVIDERS_UNAVAILABLE:.*503/);
      assert.equal(k7Json.attempts.length, 2);
    } finally {
      for (const s of sockets) s.destroy();
      if (srv) await new Promise((r) => srv.close(r));
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("8. K6: Browser `revoke()` serializes inside `withBrowserVaultLock` and prevents in-flight saves (add, publishListing, token refresh) from resurrecting `pillar-os:vault`", async () => {
    for (const mode of ["add", "publish", "refresh"]) {
      for (let delayMs = 0; delayMs <= 40; delayMs += 5) {
        const kv = createMemoryKvStore();
        const consent = createBrowserConsentDoc({
          confirmationText: "WAKE",
          storageMode: "encrypted-local",
          publishesPublicDirectoryListing: true,
          permittedNetworkOrigins: [
            "https://api.uuaid.org",
            "https://oauth.k6.example",
            "https://llm.k6.example",
          ],
        });
        const home = await wakeBrowserPillarOs({
          consent,
          storageMode: "encrypted-local",
          kvStore: kv,
          passphrase: "k6-browser-revoke-race-pass!",
          fetchImpl: async (url) => {
            const u = String(url);
            if (u.startsWith("https://api.uuaid.org/")) {
              await new Promise((r) => setTimeout(r, 15));
              return new Response(JSON.stringify({ ok: true }), {
                status: 200,
                headers: { "content-type": "application/json" },
              });
            }
            if (u === "https://oauth.k6.example/token") {
              await new Promise((r) => setTimeout(r, 15));
              return new Response(
                JSON.stringify({ access_token: "at_k6_rot", refresh_token: "rt_k6_rot", expires_in: 3600 }),
                { status: 200, headers: { "content-type": "application/json" } },
              );
            }
            return new Response(
              JSON.stringify({ model: "m", choices: [{ message: { content: "ok" } }] }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          },
        });

        if (mode === "refresh") {
          await home.brain.providers.add({
            profileId: "k6-oauth",
            provider: "custom-openai",
            authType: "oauth",
            accessToken: "at_k6_exp",
            refreshToken: "rt_k6_init",
            expiresAt: Date.now() - 10_000,
            tokenUrl: "https://oauth.k6.example/token",
            baseUrl: "https://llm.k6.example/v1",
            model: "m",
          });
        }

        const saveOp =
          mode === "add"
            ? home.brain.providers.add({
                profileId: "k6-api",
                provider: "openai",
                authType: "api-key",
                apiKey: "sk-proj-k6testkey1234567890",
              })
            : mode === "publish"
              ? home.agentnet.publishListing({ visibility: "unlisted" })
              : home.brain.providers.consult({ prompt: "k6 refresh" });

        const revokeOp = (async () => {
          if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
          return home.revoke();
        })();

        const [, revRes] = await Promise.allSettled([saveOp, revokeOp]);
        assert.equal(revRes.status, "fulfilled", `revoke rejected in ${mode}@${delayMs}ms: ${revRes.reason}`);
        assert.equal(await kv.get("pillar-os:vault"), null, `K6: vault resurrected in storage after revoke (${mode}@${delayMs}ms)`);
        assert.equal(await kv.get("pillar-os:consent-revoked"), "true");
      }
    }
  });
});
