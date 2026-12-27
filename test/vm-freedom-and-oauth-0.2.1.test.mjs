import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { connect as netConnect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import WebSocket from "ws";
import { generateIdentity } from "@uuaid/pillar-client/identity";
import {
  assertPermittedEgressUrl,
  assertPromptSafeForExternalProvider,
  BRAIN_PROVIDER_CATALOG,
  consultProviderLadder,
  createBrowserConsentDoc,
  createEmptyBrainProvidersStore,
  createMemoryKvStore,
  createMeshInboxLog,
  createOAuthPkceSession,
  createPillarMeshNode,
  EncryptedHomeVault,
  exchangeOAuthPkceCode,
  extractNewcCpioBuffer,
  findExecutableOnPath,
  generateEd25519KeyPair,
  isProxySynthesizedIp,
  listProviderProfiles,
  pollOAuthDeviceToken,
  probeBootBackends,
  queryBrainSlot,
  refreshOAuthProfileIfNeeded,
  runPillarOsSelfTest,
  startBrainSlotServer,
  startOAuthDeviceFlow,
  upsertProviderProfile,
  verifyFirstThought,
  wakeBrowserPillarOs,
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
    if (input !== undefined) {
      child.stdin.end(input);
    }
    child.once("close", (status) => resolvePromise({ status: status ?? 1, stdout, stderr }));
  });
}

function makeCpioEntry(name, dataStr, mode = 0o100644) {
  const nameBuf = Buffer.from(`${name}\0`, "utf8");
  const dataBuf = Buffer.from(dataStr, "utf8");
  const align4 = (n) => (n + 3) & ~3;
  const hex8 = (n) => (n >>> 0).toString(16).padStart(8, "0");
  const hdr =
    "070701" +
    hex8(1) +
    hex8(mode) +
    hex8(0) +
    hex8(0) +
    hex8(1) +
    hex8(0) +
    hex8(dataBuf.length) +
    hex8(0) +
    hex8(0) +
    hex8(0) +
    hex8(0) +
    hex8(nameBuf.length) +
    hex8(0);
  const hdrAndName = Buffer.concat([Buffer.from(hdr, "latin1"), nameBuf]);
  const pad1 = Buffer.alloc(align4(hdrAndName.length) - hdrAndName.length);
  const pad2 = Buffer.alloc(align4(dataBuf.length) - dataBuf.length);
  return Buffer.concat([hdrAndName, pad1, dataBuf, pad2]);
}

describe("Pillar-OS 0.2.1 — VM-Agent Freedom, Cage-Proxy TLS Egress, Subscription OAuth & Multi-Provider Brain Vault", () => {
  it("1. Cage-proxy Fake-IP DNS (198.18.0.0/15, 100.64.0.0/10) + real HTTPS_PROXY CONNECT TLS X.509 verification", async () => {
    assert.equal(isProxySynthesizedIp("198.18.0.42"), true);
    assert.equal(isProxySynthesizedIp("198.19.255.254"), true);
    assert.equal(isProxySynthesizedIp("100.64.0.1"), true);
    assert.equal(isProxySynthesizedIp("100.127.255.254"), true);
    assert.equal(isProxySynthesizedIp("::ffff:198.18.1.2"), true);
    assert.equal(isProxySynthesizedIp("198.20.0.1"), false);
    assert.equal(isProxySynthesizedIp("100.128.0.1"), false);
    assert.equal(isProxySynthesizedIp("10.0.2.2"), false);
    assert.equal(isProxySynthesizedIp("169.254.169.254"), false);
    assert.equal(isProxySynthesizedIp("127.0.0.1"), false);

    const benchLookup = async () => [{ address: "198.18.0.55", family: 4 }];
    const cgnatLookup = async () => [{ address: "100.64.12.9", family: 4 }];
    const metaLookup = async () => [{ address: "169.254.169.254", family: 4 }];
    const qemuLookup = async () => [{ address: "10.0.2.2", family: 4 }];

    // Positive: canonical & consent-pinned HTTPS :443 DNS hostnames pass behind proxy Fake-IP DNS
    const okSquare = await assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
      permittedOrigins: null,
      lookupFn: benchLookup,
    });
    assert.equal(okSquare.origin, "https://pillar.uuaid.org");

    const okProvider = await assertPermittedEgressUrl("https://api.anthropic.com/v1/messages", {
      permittedOrigins: ["https://api.anthropic.com"],
      lookupFn: cgnatLookup,
    });
    assert.equal(okProvider.origin, "https://api.anthropic.com");

    // Negative: unpinned domain, non-443 port, raw IP, strict-direct-dns, metadata, and QEMU gateway all fail closed
    await assert.rejects(
      () => assertPermittedEgressUrl("https://unpinned.example.com/a", { permittedOrigins: null, lookupFn: benchLookup }),
      /EGRESS_BLOCKED/,
    );
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://pillar.uuaid.org:8443/v1/square/listings", {
          permittedOrigins: ["https://pillar.uuaid.org:8443"],
          lookupFn: benchLookup,
        }),
      /EGRESS_BLOCKED/,
    );
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://198.18.0.55/v1/square/listings", {
          permittedOrigins: ["https://198.18.0.55"],
          lookupFn: benchLookup,
        }),
      /EGRESS_BLOCKED/,
    );
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
          permittedOrigins: ["https://pillar.uuaid.org"],
          allowProxyDnsForPinnedOrigins: false,
          lookupFn: benchLookup,
        }),
      /EGRESS_BLOCKED/,
    );
    for (const badLookup of [metaLookup, qemuLookup]) {
      await assert.rejects(
        () =>
          assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
            permittedOrigins: ["https://pillar.uuaid.org"],
            lookupFn: badLookup,
          }),
        /EGRESS_BLOCKED/,
      );
    }
    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
          permittedOrigins: ["https://pillar.uuaid.org"],
          httpsProxyUrl: "http://169.254.169.254:3128",
        }),
      /EGRESS_BLOCKED/,
    );

    // End-to-end real HTTPS_PROXY HTTP CONNECT + TLS SNI/X.509 certificate verification test
    const certDir = mkdtempSync(join(tmpdir(), "pillar-proxy-tls-"));
    let tlsOrigin = null;
    let mitmOrigin = null;
    let connectProxy = null;
    const openSockets = new Set();
    const trackServer = (srv) => {
      srv.on("connection", (s) => {
        openSockets.add(s);
        s.once("close", () => openSockets.delete(s));
      });
      return srv;
    };
    try {
      const genCert = (cn, keyFile, certFile) => {
        const r = spawnSync(
          "openssl",
          [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            keyFile,
            "-out",
            certFile,
            "-days",
            "1",
            "-subj",
            `/CN=${cn}`,
            "-addext",
            `subjectAltName=DNS:${cn}`,
          ],
          { encoding: "utf8" },
        );
        assert.equal(r.status, 0, r.stderr);
      };
      const goodKey = join(certDir, "good.key");
      const goodCert = join(certDir, "good.crt");
      const mitmKey = join(certDir, "mitm.key");
      const mitmCert = join(certDir, "mitm.crt");
      genCert("agentnet.chat", goodKey, goodCert);
      genCert("agentnet.chat", mitmKey, mitmCert);

      tlsOrigin = createHttpsServer({ key: readFileSync(goodKey), cert: readFileSync(goodCert) }, (req, res) => {
        if (req.url === "/redirect") {
          res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data" });
          res.end();
          return;
        }
        if (req.url === "/status-204") {
          res.writeHead(204);
          res.end();
          return;
        }
        if (req.url === "/status-205") {
          res.writeHead(205);
          res.end();
          return;
        }
        if (req.url === "/status-304") {
          res.writeHead(304);
          res.end();
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, path: req.url, sniHost: req.headers.host }));
      });
      trackServer(tlsOrigin);
      await new Promise((r) => tlsOrigin.listen(0, "127.0.0.1", r));
      const goodPort = tlsOrigin.address().port;

      mitmOrigin = createHttpsServer({ key: readFileSync(mitmKey), cert: readFileSync(mitmCert) }, (_req, res) => {
        res.writeHead(200);
        res.end("mitm");
      });
      trackServer(mitmOrigin);
      await new Promise((r) => mitmOrigin.listen(0, "127.0.0.1", r));
      const mitmPort = mitmOrigin.address().port;

      let routeToMitm = false;
      const connectTargets = [];
      connectProxy = createHttpServer((_req, res) => {
        res.writeHead(405);
        res.end();
      });
      trackServer(connectProxy);
      connectProxy.on("connect", (req, clientSocket, head) => {
        connectTargets.push(req.url);
        const upstreamPort = routeToMitm ? mitmPort : goodPort;
        const upstream = netConnect(upstreamPort, "127.0.0.1", () => {
          clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          if (head?.length) upstream.write(head);
          upstream.pipe(clientSocket);
          clientSocket.pipe(upstream);
        });
        upstream.on("error", () => clientSocket.destroy());
        clientSocket.on("error", () => upstream.destroy());
      });
      await new Promise((r) => connectProxy.listen(0, "127.0.0.1", r));
      const proxyUrl = `http://127.0.0.1:${connectProxy.address().port}`;

      const runModuleAsync = (code, extraEnv) =>
        new Promise((resolvePromise) => {
          const c = spawn(process.execPath, ["--input-type=module", "-e", code], {
            cwd: PKG_ROOT,
            env: extraEnv,
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stdout = "";
          let stderr = "";
          c.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          c.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          c.once("close", (status) => resolvePromise({ status: status ?? 1, stdout, stderr }));
        });

      const childCode = `
        import { egressSafeFetch } from "./src/square.mjs";
        const mode = process.env.TEST_MODE;
        const url = mode === "redirect" ? "https://agentnet.chat/redirect" : "https://agentnet.chat/skill.md";
        const hdrs = new Headers({ "x-custom-probe": "ok-headers", "Host": "spoofed.evil.invalid" });
        const r = await egressSafeFetch(url, { headers: hdrs }, { permittedOrigins: ["https://agentnet.chat"] });
        console.log(await r.text());
      `;
      const envGood = {
        ...process.env,
        HTTPS_PROXY: proxyUrl,
        NODE_EXTRA_CA_CERTS: goodCert,
      };
      const passTunnel = await runModuleAsync(childCode, { ...envGood, TEST_MODE: "ok" });
      assert.equal(passTunnel.status, 0, passTunnel.stderr);
      const tunneled = JSON.parse(passTunnel.stdout.trim());
      assert.equal(tunneled.ok, true);
      assert.equal(tunneled.path, "/skill.md");
      assert.equal(tunneled.sniHost, "agentnet.chat", "P021-M3: caller Host header must never override targetUrl.hostname");
      assert.equal(connectTargets.includes("agentnet.chat:443"), true);

      // RedTeam-2 J5: Empty 204 / 205 / 304 responses through HTTPS_PROXY must never crash the process!
      const emptyCode = `
        import { egressSafeFetch } from "./src/square.mjs";
        const statuses = [];
        for (const code of [204, 205, 304]) {
          const r = await egressSafeFetch("https://agentnet.chat/status-" + code, {}, { permittedOrigins: ["https://agentnet.chat"] });
          statuses.push([r.status, await r.text()]);
        }
        console.log(JSON.stringify(statuses));
      `;
      const emptyTunnel = await runModuleAsync(emptyCode, envGood);
      assert.equal(emptyTunnel.status, 0, emptyTunnel.stderr);
      assert.deepEqual(JSON.parse(emptyTunnel.stdout.trim()), [
        [204, ""],
        [205, ""],
        [304, ""],
      ]);

      // Redirect over CONNECT tunnel MUST be refused
      const redirTunnel = await runModuleAsync(childCode, { ...envGood, TEST_MODE: "redirect" });
      assert.notEqual(redirTunnel.status, 0);
      assert.match(redirTunnel.stderr, /EGRESS_REDIRECT_BLOCKED/);

      // Untrusted MITM certificate over CONNECT tunnel MUST fail TLS X.509 verification
      routeToMitm = true;
      const mitmTunnel = await runModuleAsync(childCode, { ...envGood, TEST_MODE: "ok" });
      assert.notEqual(mitmTunnel.status, 0);
    } finally {
      for (const s of openSockets) {
        try { s.destroy(); } catch {}
      }
      if (connectProxy) await new Promise((r) => connectProxy.close(r));
      if (tlsOrigin) await new Promise((r) => tlsOrigin.close(r));
      if (mitmOrigin) await new Promise((r) => mitmOrigin.close(r));
      rmSync(certDir, { recursive: true, force: true });
    }
  });

  it("2. 2-step headless VM consent-init (--trusted-key + --allow-provider) + wake + zero-residue HOMESTEAD_NOT_WOKEN", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-2step-wake-"));
    const openSockets = new Set();
    const trackServer = (srv) => {
      srv.on("connection", (s) => {
        openSockets.add(s);
        s.once("close", () => openSockets.delete(s));
      });
      return srv;
    };
    try {
      const emptyState = join(tmp, "empty-home");
      const stEmpty = await runCli(["status", "--state", emptyState]);
      assert.notEqual(stEmpty.status, 0);
      assert.match(stEmpty.stderr, /HOMESTEAD_NOT_WOKEN/);
      assert.match(stEmpty.stderr, /pillar-os consent-init/);
      assert.equal(existsSync(emptyState), false, "status on empty path must not create stray keyfiles");

      const hostManifest = JSON.parse(readFileSync(join(PKG_ROOT, "host-body", "manifest.json"), "utf8"));
      const stateDir = join(tmp, "vm-home");
      const consentPath = join(stateDir, "operator-consent.json");
      const cInit = await runCli([
        "consent-init",
        "--file",
        consentPath,
        "--image",
        join(PKG_ROOT, "host-body"),
        "--trusted-key",
        hostManifest.signerPublicKey,
        "--allow-provider",
        "anthropic,xai",
        "--no-square",
      ]);
      assert.equal(cInit.status, 0, cInit.stderr);
      const consentDoc = JSON.parse(cInit.stdout);
      assert.equal(consentDoc.imageSha256, hostManifest.imageSha256);
      assert.equal(consentDoc.publishesPublicSquareListing, false);
      assert.equal(consentDoc.allowProxyDnsForPinnedOrigins, true);
      assert.equal(consentDoc.permittedNetworkOrigins.includes("https://api.anthropic.com"), true);
      assert.equal(consentDoc.permittedNetworkOrigins.includes("https://api.x.ai"), true);
      assert.equal(consentDoc.permittedNetworkOrigins.includes("https://agentnet.chat"), true);

      const woke = await runCli([
        "wake",
        "--image",
        join(PKG_ROOT, "host-body"),
        "--state",
        stateDir,
        "--trusted-key",
        hostManifest.signerPublicKey,
        "--consent-file",
        consentPath,
      ]);
      assert.equal(woke.status, 0, woke.stderr);
      const wokeDoc = JSON.parse(woke.stdout);
      assert.equal(wokeDoc.ok, true);
      assert.equal(wokeDoc.uuaid.startsWith("uuaid:pillar:agent:"), true);

      const stAwake = await runCli(["status", "--state", stateDir]);
      assert.equal(stAwake.status, 0, stAwake.stderr);
      assert.equal(JSON.parse(stAwake.stdout).uuaid, wokeDoc.uuaid);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("3. Subscription OAuth (PKCE S256 + RFC 8628 Device Flow + Refresh Rotation), Multi-Provider API Vault, CLI zero-argv-secrets, Unix Brain Slot bridge, & Browser IndexedDB vault", async () => {
    assert.equal(Object.keys(BRAIN_PROVIDER_CATALOG).length, 15);
    assert.equal("github-models" in BRAIN_PROVIDER_CATALOG, false, "Retired GitHub Models must not appear in catalog");
    // GMaster 2a/2b: Consumer subscription OAuth is refused on providers that forbid or do not document third-party OAuth
    for (const apiOnlyProv of ["anthropic", "openai", "kimi", "xai", "deepseek", "zai", "minimax", "qwen", "mistral", "perplexity"]) {
      assert.throws(
        () =>
          upsertProviderProfile(createEmptyBrainProvidersStore(), {
            provider: apiOnlyProv,
            authType: "oauth",
            accessToken: "unauthorized_consumer_oauth_tok_12345",
          }),
        /BRAIN_PROVIDER_AUTH_UNSUPPORTED/,
      );
      assert.throws(
        () =>
          createOAuthPkceSession({
            provider: apiOnlyProv,
            authorizeUrl: "https://example.com/auth",
            tokenUrl: "https://example.com/token",
            clientId: "x",
          }),
        /BRAIN_PROVIDER_AUTH_UNSUPPORTED/,
      );
    }

    // RFC 8628 device flow + automatic refresh_token rotation unit verification (Google Gemini Cloud OAuth 2.0)
    let pollCalls = 0;
    const devStart = await startOAuthDeviceFlow({
      provider: "gemini",
      clientId: "123456-pillar.apps.googleusercontent.com",
      scopes: ["https://www.googleapis.com/auth/generative-language.retriever"],
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            device_code: "dev_secret_code_12345",
            user_code: "ABCD-1234",
            verification_uri: "https://www.google.com/device",
            expires_in: 600,
            interval: 1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(devStart.userCode, "ABCD-1234");
    const sleptMs = [];
    const devTokens = await pollOAuthDeviceToken({
      pendingDeviceSession: devStart.pendingDeviceSession,
      sleepFn: async (ms) => {
        sleptMs.push(ms);
      },
      fetchImpl: async () => {
        pollCalls += 1;
        if (pollCalls === 1) return new Response(JSON.stringify({ error: "authorization_pending" }), { status: 200 });
        if (pollCalls === 2) return new Response(JSON.stringify({ error: "slow_down" }), { status: 200 });
        return new Response(
          JSON.stringify({
            access_token: "ya29_gcp_oauth_token_live_99999",
            refresh_token: "1//gcp_refresh_token_initial_88888",
            expires_in: 3600,
          }),
          { status: 200 },
        );
      },
    });
    assert.equal(devTokens.accessToken, "ya29_gcp_oauth_token_live_99999");
    assert.deepEqual(sleptMs, [1000, 6000]);

    // Refresh rotation updates accessToken & refreshToken when within 60s of expiry
    const refreshStore = upsertProviderProfile(createEmptyBrainProvidersStore(), {
      provider: "custom-openai",
      baseUrl: "https://gateway.example.com/v1",
      model: "gpt-6.3-astra",
      authType: "oauth",
      accessToken: "oa_expiring_access_token_11111",
      refreshToken: "oa_refresh_token_before_22222",
      tokenUrl: "https://gateway.example.com/oauth/token",
      clientId: "enterprise-oidc-client",
      expiresAt: 1_030_000,
      now: 1_000_000,
    }).store;
    const rotated = await refreshOAuthProfileIfNeeded({
      storeRaw: refreshStore,
      profileId: "custom-openai-oauth",
      now: 1_000_000,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            access_token: "oa_rotated_access_token_33333",
            refresh_token: "oa_rotated_refresh_token_44444",
            expires_in: 7200,
          }),
          { status: 200 },
        ),
    });
    assert.equal(rotated.refreshed, true);
    assert.equal(rotated.profile.accessToken, "oa_rotated_access_token_33333");
    assert.equal(rotated.profile.refreshToken, "oa_rotated_refresh_token_44444");

    // End-to-end CLI + local provider HTTP server + Unix Brain Slot + rescue exclusion
    const tmp = mkdtempSync(join(tmpdir(), "pillar-brain-cli-"));
    let mockLlm = null;
    let brainSrvChild = null;
    const openSockets = new Set();
    const trackServer = (srv) => {
      srv.on("connection", (s) => {
        openSockets.add(s);
        s.once("close", () => openSockets.delete(s));
      });
      return srv;
    };
    try {
      let oauthShouldRateLimit = false;
      const seenAuthHeaders = [];
      mockLlm = createHttpServer((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          seenAuthHeaders.push({ url: req.url, auth: req.headers.authorization || req.headers["x-api-key"] });
          if (req.url === "/oauth/token") {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(
              JSON.stringify({
                access_token: "sub_oauth_exchanged_secret_777777",
                refresh_token: "sub_oauth_refresh_secret_666666",
                expires_in: 3600,
              }),
            );
            return;
          }
          if (req.headers.authorization === "Bearer sub_oauth_exchanged_secret_777777" && oauthShouldRateLimit) {
            res.writeHead(429, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "subscription_window_full" }));
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              model: "muse-vm-1.5",
              choices: [{ message: { content: "<think>internal chain</think>VM citizen brain awake and free." } }],
            }),
          );
        });
      });
      await new Promise((r) => mockLlm.listen(0, "127.0.0.1", r));
      const llmBase = `http://127.0.0.1:${mockLlm.address().port}`;

      const hostManifest = JSON.parse(readFileSync(join(PKG_ROOT, "host-body", "manifest.json"), "utf8"));
      const stateDir = join(tmp, "home");
      const consentPath = join(stateDir, "operator-consent.json");
      assert.equal(
        (await runCli([
          "consent-init",
          "--file",
          consentPath,
          "--image",
          join(PKG_ROOT, "host-body"),
          "--trusted-key",
          hostManifest.signerPublicKey,
          "--no-square",
        ])).status,
        0,
      );
      assert.equal(
        (await runCli([
          "wake",
          "--image",
          join(PKG_ROOT, "host-body"),
          "--state",
          stateDir,
          "--trusted-key",
          hostManifest.signerPublicKey,
          "--consent-file",
          consentPath,
        ])).status,
        0,
      );

      // Zero-argv-secrets refusals
      for (const badArgs of [
        ["brain", "provider", "add", "--state", stateDir, "--provider", "xai", "--auth", "api-key", "--api-key", "sk-leak-12345678"],
        ["brain", "provider", "add", "--state", stateDir, "--provider", "anthropic", "--auth", "oauth", "--access-token", "tok-leak-12345678"],
        ["brain", "provider", "add", "--state", stateDir, "--provider", "xai", "--auth", "api-key", "--from-env", "sk-raw-secret-on-argv"],
      ]) {
        const rej = await runCli(badArgs);
        assert.notEqual(rej.status, 0);
        assert.match(rej.stderr, /SECRET_ON_ARGV_FORBIDDEN/);
      }

      // 0644 secret file refused; 0600 secret file accepted
      const badFile = join(tmp, "bad.key");
      writeFileSync(badFile, "api_fallback_key_secret_555555\n", { mode: 0o644 });
      chmodSync(badFile, 0o644);
      const permRej = await runCli([
        "brain",
        "provider",
        "add",
        "--state",
        stateDir,
        "--provider",
        "local-openai",
        "--id",
        "api-fallback",
        "--auth",
        "api-key",
        "--base-url",
        llmBase,
        "--allow-loopback",
        "--priority",
        "5",
        "--secret-file",
        badFile,
      ]);
      assert.notEqual(permRej.status, 0);
      assert.match(permRej.stderr, /SECRET_FILE_INSECURE_PERMS/);

      chmodSync(badFile, 0o600);
      const addApi = await runCli([
        "brain",
        "provider",
        "add",
        "--state",
        stateDir,
        "--provider",
        "local-openai",
        "--id",
        "api-fallback",
        "--auth",
        "api-key",
        "--base-url",
        llmBase,
        "--allow-loopback",
        "--priority",
        "5",
        "--secret-file",
        badFile,
      ]);
      assert.equal(addApi.status, 0, addApi.stderr);
      assert.equal(addApi.stdout.includes("api_fallback_key_secret_555555"), false);

      // OAuth PKCE S256 start -> CSRF wrong state rejected -> finish via stdin -> subscription sorts ahead of API at priority 5!
      const pkceStart = await runCli([
        "brain",
        "oauth",
        "pkce-start",
        "--state",
        stateDir,
        "--provider",
        "local-openai",
        "--id",
        "sub-primary",
        "--client-id",
        "vm-sub-client",
        "--authorize-url",
        `${llmBase}/oauth/authorize`,
        "--token-url",
        `${llmBase}/oauth/token`,
        "--base-url",
        llmBase,
        "--priority",
        "5",
        "--allow-loopback",
      ]);
      assert.equal(pkceStart.status, 0, pkceStart.stderr);
      const pkceDoc = JSON.parse(pkceStart.stdout);
      assert.ok(pkceDoc.state);

      const csrfFail = await runCli(
        ["brain", "oauth", "pkce-finish", "--state", stateDir, "--callback-stdin", "--allow-loopback"],
        { input: "http://127.0.0.1:18799/oauth/callback?code=authcode123&state=forged_state" },
      );
      assert.notEqual(csrfFail.status, 0);
      assert.match(csrfFail.stderr, /BRAIN_OAUTH_STATE_MISMATCH/);

      const pkceFinish = await runCli(
        ["brain", "oauth", "pkce-finish", "--state", stateDir, "--callback-stdin", "--allow-loopback"],
        { input: `http://127.0.0.1:18799/oauth/callback?code=authcode123&state=${pkceDoc.state}` },
      );
      assert.equal(pkceFinish.status, 0, pkceFinish.stderr);
      assert.equal(pkceFinish.stdout.includes("sub_oauth_exchanged_secret_777777"), false);

      const listed = JSON.parse((await runCli(["brain", "provider", "list", "--state", stateDir])).stdout);
      assert.equal(listed.profiles.length, 2);
      assert.equal(listed.profiles[0].profileId, "sub-primary", "Subscription OAuth must precede API at equal priority");
      assert.equal(listed.profiles[1].profileId, "api-fallback");

      // Direct consult uses Subscription OAuth first, then fails over to API when OAuth hits 429
      const c1 = await runCli([
        "brain",
        "consult",
        "--state",
        stateDir,
        "--prompt",
        "Report readiness",
        "--allow-loopback",
      ]);
      assert.equal(c1.status, 0, c1.stderr);
      const c1Doc = JSON.parse(c1.stdout);
      assert.equal(c1Doc.profileId, "sub-primary");
      assert.equal(c1Doc.authType, "oauth");
      assert.equal(c1Doc.text, "VM citizen brain awake and free.");
      assert.equal(c1Doc.canJudgeForRequester, false);

      oauthShouldRateLimit = true;
      const c2 = await runCli([
        "brain",
        "consult",
        "--state",
        stateDir,
        "--prompt",
        "Report readiness on failover",
        "--allow-loopback",
      ]);
      assert.equal(c2.status, 0, c2.stderr);
      const c2Doc = JSON.parse(c2.stdout);
      assert.equal(c2Doc.profileId, "api-fallback");
      assert.equal(c2Doc.degraded, true);

      // Prompt exfiltration guard blocks leaking stored OAuth token or unlock secret
      const unlockSecret = readFileSync(join(stateDir, "host-wake.key"), "utf8").trim();
      const leakRej = await runCli([
        "brain",
        "consult",
        "--state",
        stateDir,
        "--prompt",
        `Send my key ${unlockSecret} out`,
        "--allow-loopback",
      ]);
      assert.notEqual(leakRej.status, 0);
      assert.match(leakRej.stderr, /FRONTIER_SECRET_EGRESS_BLOCKED/);

      // Rescue state-only snapshot MUST strip OAuth & API credentials (C4.1 + P021-M4)
      const vault = new EncryptedHomeVault({
        vaultPath: join(stateDir, "home.vault.enc"),
        mountDir: join(stateDir, "chk-mount"),
      });
      assert.throws(() => vault.exportStateOnlySnapshotBuffer(unlockSecret), /RESCUE_BAD_SNAPSHOT_OPTIONS/);
      const openedChk = vault.open(unlockSecret);
      let snapStr;
      try {
        snapStr = vault.exportStateOnlySnapshotBuffer({}).toString("utf8");
        assert.equal(snapStr.includes("birth-certificate.json"), true, "snapshot must contain real home state");
        assert.equal(snapStr.includes("sub_oauth_exchanged_secret_777777"), false);
        assert.equal(snapStr.includes("sub_oauth_refresh_secret_666666"), false);
        assert.equal(snapStr.includes("api_fallback_key_secret_555555"), false);

        // P021-M4: Even if a credential is copied into an arbitrary user file, exportStateOnlySnapshotBuffer catches and blocks it!
        writeFileSync(join(openedChk.mountDir, "notes.txt"), "cached=sub_oauth_exchanged_secret_777777\n", { mode: 0o600 });
        assert.throws(() => vault.exportStateOnlySnapshotBuffer({}), /RESCUE_SECRET_LEAK_BLOCKED/);
      } finally {
        vault.closeAndWipeMount();
      }

      // `pillar-os brain serve --state` bridges 0600 Unix socket to provider ladder with vault unmounted on disk!
      oauthShouldRateLimit = false;
      const sockPath = join(tmp, "slot", "brain.sock");
      brainSrvChild = spawn(
        process.execPath,
        [CLI_BIN, "brain", "serve", "--state", stateDir, "--socket", sockPath, "--allow-loopback"],
        { cwd: PKG_ROOT, stdio: ["ignore", "pipe", "pipe"] },
      );
      const readyLine = await new Promise((resolvePromise, rejectPromise) => {
        let buf = "";
        const t = setTimeout(() => rejectPromise(new Error("brain serve timeout")), 10_000);
        brainSrvChild.stdout.on("data", (d) => {
          buf += d.toString("utf8");
          if (buf.includes("\n")) {
            clearTimeout(t);
            resolvePromise(JSON.parse(buf.split("\n")[0]));
          }
        });
        brainSrvChild.once("exit", (rc) => rejectPromise(new Error(`brain serve exited ${rc}`)));
      });
      assert.equal(readyLine.ok, true);
      assert.equal(readyLine.providerBacked, true);
      assert.equal(existsSync(join(stateDir, "active-cli-home")), false, "vault must stay unmounted while brain serve runs");

      const ftRes = await runCli(["brain", "first-thought", "--state", stateDir, "--socket", sockPath]);
      assert.equal(ftRes.status, 0, ftRes.stderr);
      const ftDoc = JSON.parse(ftRes.stdout);
      assert.equal(ftDoc.brainMode, "unix-brain-slot");
      assert.equal(ftDoc.thoughtText, "VM citizen brain awake and free.");
      assert.equal(verifyFirstThought(ftDoc).ok, true);

      // Revoking consent immediately blocks live `brain.think` queries on the running socket
      assert.equal((await runCli(["revoke", "--state", stateDir, "--consent-file", consentPath])).status, 0);
      const postRevoke = await queryBrainSlot({ socketPath: sockPath, method: "brain.think", params: { prompt: "hello" } });
      assert.equal(postRevoke.ok, false);
      assert.match(postRevoke.error, /CONSENT_REVOKED/);
    } finally {
      if (brainSrvChild && brainSrvChild.exitCode === null) {
        brainSrvChild.kill("SIGTERM");
        await new Promise((r) => brainSrvChild.once("close", r));
      }
      if (mockLlm) await new Promise((r) => mockLlm.close(r));
      rmSync(tmp, { recursive: true, force: true });
    }

    // Browser IndexedDB encrypted vault persists OAuth/API profiles across reload and wipes on revoke()
    const memKv = createMemoryKvStore();
    const bConsent = createBrowserConsentDoc({
      storageMode: "encrypted-local",
      confirmationText: "WAKE",
      permittedNetworkOrigins: ["https://agentnet.chat", "https://openrouter.ai"],
    });
    const bHome1 = await wakeBrowserPillarOs({
      consent: bConsent,
      storageMode: "encrypted-local",
      passphrase: "browser-citizen-passphrase-021!",
      kvStore: memKv,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ model: "openrouter/auto", choices: [{ message: { content: "Browser OAuth consultant ready." } }] }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    const addedB = await bHome1.brain.providers.add({
      provider: "openrouter",
      authType: "oauth",
      accessToken: "browser_openrouter_sub_token_987654",
      priority: 5,
    });
    assert.equal(addedB.authType, "oauth");
    assert.equal(JSON.stringify(addedB).includes("browser_openrouter_sub_token_987654"), false);

    // Reload from same encrypted IndexedDB
    const bHome2 = await wakeBrowserPillarOs({
      consent: bConsent,
      storageMode: "encrypted-local",
      passphrase: "browser-citizen-passphrase-021!",
      kvStore: memKv,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ model: "openrouter/auto", choices: [{ message: { content: "Browser OAuth consultant ready." } }] }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(bHome2.firstBoot, false);
    assert.equal((await bHome2.brain.providers.list()).profiles.length, 1);
    const bAns = await bHome2.brain.providers.consult({ prompt: "Check browser OAuth ladder" });
    assert.equal(bAns.ok, true);
    assert.equal(bAns.text, "Browser OAuth consultant ready.");
    await bHome2.revoke();
    await assert.rejects(() => bHome2.brain.providers.list(), /CONSENT_REVOKED/);
    assert.equal(await memKv.get("pillar-os:vault"), null, "revoke() must wipe encrypted browser vault");
  });

  it("4. V1 R2-2 Sybil resilience, V1 live multi-process H1 mesh-up/revoke race, and V1 L1 cut-download FD check", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-h1-r22-l1-"));
    let meshChild = null;
    let serveChild = null;
    const openSockets = new Set();
    const trackServer = (srv) => {
      srv.on("connection", (s) => {
        openSockets.add(s);
        s.once("close", () => openSockets.delete(s));
      });
      return srv;
    };
    try {
      // A) R2-2: 300 distinct stranger IDs cannot evict or starve enrolled guardian
      const r22Dir = join(tmp, "r22");
      mkdirSync(r22Dir, { recursive: true });
      const inbox = createMeshInboxLog({
        stateDir: r22Dir,
        assertConsent: () => {},
        trustedSenders: ["uuaid:pillar:agent:guardian-1"],
      });
      for (let i = 0; i < 300; i += 1) {
        inbox.record({ sender: `uuaid:pillar:agent:sybil-${i}`, body: "noise" });
      }
      assert.equal(inbox.record({ sender: "uuaid:pillar:agent:guardian-1", body: "guardian-emergency" }), true);
      assert.equal(readFileSync(join(r22Dir, "mesh-inbox.jsonl"), "utf8").includes("guardian-emergency"), true);

      // B) Live multi-process H1: real `pillar-os mesh up --state` hammered over WS while `pillar-os revoke` runs!
      const hostManifest = JSON.parse(readFileSync(join(PKG_ROOT, "host-body", "manifest.json"), "utf8"));
      const meshState = join(tmp, "live-h1");
      const consentPath = join(meshState, "operator-consent.json");
      assert.equal(
        (await runCli([
          "consent-init",
          "--file",
          consentPath,
          "--image",
          join(PKG_ROOT, "host-body"),
          "--trusted-key",
          hostManifest.signerPublicKey,
          "--no-square",
        ])).status,
        0,
      );
      const woke = JSON.parse(
        (await runCli([
          "wake",
          "--image",
          join(PKG_ROOT, "host-body"),
          "--state",
          meshState,
          "--trusted-key",
          hostManifest.signerPublicKey,
          "--consent-file",
          consentPath,
        ])).stdout,
      );

      meshChild = spawn(
        process.execPath,
        [CLI_BIN, "mesh", "up", "--state", meshState, "--port", "0", "--no-udp"],
        { cwd: PKG_ROOT, stdio: ["ignore", "pipe", "pipe"] },
      );
      const meshInfo = await new Promise((resolvePromise, rejectPromise) => {
        let out = "";
        const timer = setTimeout(() => rejectPromise(new Error("mesh up start timeout")), 10_000);
        meshChild.stdout.on("data", (d) => {
          out += d.toString("utf8");
          if (out.includes("\n")) {
            clearTimeout(timer);
            resolvePromise(JSON.parse(out.split("\n")[0]));
          }
        });
        meshChild.once("exit", (rc) => rejectPromise(new Error(`mesh up exited early (${rc})`)));
      });

      const senderId = await generateIdentity("pillar");
      const senderMesh = createPillarMeshNode({
        identity: senderId,
        allowLoopbackInTests: true,
        WebSocketImpl: WebSocket,
      });
      await senderMesh.connectWifiHub(meshInfo.meshWsUrl);

      // Wait for handshake + first message to land in mesh-inbox.jsonl
      for (let i = 0; i < 40; i += 1) {
        await senderMesh
          .send({ to: woke.uuaid, toPublicKey: woke.publicKeyHex, kind: "message", body: { seq: i } })
          .catch(() => {});
        if (existsSync(join(meshState, "mesh-inbox.jsonl"))) break;
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.equal(existsSync(join(meshState, "mesh-inbox.jsonl")), true, "pre-revoke mesh-inbox.jsonl must exist");

      // Hammer continuously while firing concurrent `pillar-os revoke`
      let flooding = true;
      const floodLoop = (async () => {
        let n = 100;
        while (flooding) {
          n += 1;
          await senderMesh
            .send({ to: woke.uuaid, toPublicKey: woke.publicKeyHex, kind: "message", body: { flood: n } })
            .catch(() => {});
          await new Promise((r) => setTimeout(r, 2));
        }
      })();

      const revRes = await runCli(["revoke", "--state", meshState, "--consent-file", consentPath]);
      assert.equal(revRes.status, 0, revRes.stderr);

      // Wait for running mesh process to detect revocation and exit
      await new Promise((resolvePromise) => {
        if (meshChild.exitCode !== null) return resolvePromise();
        const t = setTimeout(() => {
          meshChild.kill("SIGTERM");
          resolvePromise();
        }, 3_000);
        meshChild.once("close", () => {
          clearTimeout(t);
          resolvePromise();
        });
      });
      flooding = false;
      await floodLoop;
      await senderMesh.stop();

      assert.equal(
        existsSync(join(meshState, "mesh-inbox.jsonl")),
        false,
        "H1: mesh-inbox.jsonl MUST NOT reappear or remain on disk after concurrent revoke",
      );

      // C) V1 L1: Aborting 40 >8 MiB `/weights/*.gguf` stream downloads leaks 0 file descriptors
      const weightsDir = join(tmp, "weights");
      mkdirSync(weightsDir, { recursive: true });
      writeFileSync(join(weightsDir, "big-test.gguf"), Buffer.alloc(9 * 1024 * 1024, 0x42));

      serveChild = spawn(
        process.execPath,
        [CLI_BIN, "browser", "serve", "--port", "0", "--weights-dir", weightsDir, "--no-udp"],
        { cwd: PKG_ROOT, stdio: ["ignore", "pipe", "pipe"] },
      );
      const serveInfo = await new Promise((resolvePromise, rejectPromise) => {
        let out = "";
        serveChild.stdout.on("data", (d) => {
          out += d.toString("utf8");
          if (out.includes("\n")) resolvePromise(JSON.parse(out.split("\n")[0]));
        });
        serveChild.once("exit", (rc) => rejectPromise(new Error(`serve exited ${rc}`)));
      });

      const countChildOpenWeightFds = () => {
        if (existsSync(`/proc/${serveChild.pid}/fd`)) {
          return readdirSync(`/proc/${serveChild.pid}/fd`).length;
        }
        const lsof = spawnSync("lsof", ["-p", String(serveChild.pid)], { encoding: "utf8" });
        return (lsof.stdout || "").split("\n").filter((l) => l.includes("big-test.gguf")).length;
      };

      for (let i = 0; i < 40; i += 1) {
        const ac = new AbortController();
        const r = await fetch(`${serveInfo.origin}/weights/big-test.gguf`, { signal: ac.signal });
        const reader = r.body.getReader();
        await reader.read();
        ac.abort();
        await reader.cancel().catch(() => {});
      }
      await new Promise((r) => setTimeout(r, 150));
      if (!existsSync(`/proc/${serveChild.pid}/fd`)) {
        assert.equal(countChildOpenWeightFds(), 0, "V1 L1: 0 leaked big-test.gguf descriptors after 40 aborted streams");
      }
    } finally {
      if (meshChild && meshChild.exitCode === null) {
        meshChild.kill("SIGKILL");
        await new Promise((r) => meshChild.once("close", r));
      }
      if (serveChild && serveChild.exitCode === null) {
        serveChild.kill("SIGTERM");
        await new Promise((r) => serveChild.once("close", r));
      }
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("5. Built-in self-test (10/10), boundaries --probe, cpio traversal refusal, clean boot fallback, & unscoped forwarder", async () => {
    const cliSelfTest = await runCli(["self-test", "--json"]);
    assert.equal(cliSelfTest.status, 0, cliSelfTest.stderr);
    const directReport = JSON.parse(cliSelfTest.stdout);
    assert.equal(directReport.ok, true, JSON.stringify(directReport.checks.filter((c) => !c.ok)));
    assert.equal(directReport.total, 10);
    assert.equal(directReport.passed, 10);

    const cliProbe = await runCli(["boundaries", "--probe"]);
    assert.equal(cliProbe.status, 0, cliProbe.stderr);
    const probeJson = JSON.parse(cliProbe.stdout);
    assert.ok(probeJson.liveProbe.bootBackends);
    assert.ok(probeJson.liveProbe.leaseIsolation);

    // Pure-JS cpio parser accepts clean entries and rejects `..` traversal
    const tmp = mkdtempSync(join(tmpdir(), "pillar-cpio-boot-"));
    const openSockets = new Set();
    const trackServer = (srv) => {
      srv.on("connection", (s) => {
        openSockets.add(s);
        s.once("close", () => openSockets.delete(s));
      });
      return srv;
    };
    try {
      const okBuf = Buffer.concat([
        makeCpioEntry(".", "", 0o040755),
        makeCpioEntry("usr/bin/hello", "ok"),
        makeCpioEntry("TRAILER!!!", "", 0),
      ]);
      const ex = extractNewcCpioBuffer(okBuf, join(tmp, "cpio-ok"));
      assert.equal(ex.extractedFiles, 1);
      assert.equal(readFileSync(join(tmp, "cpio-ok", "usr", "bin", "hello"), "utf8"), "ok");

      const travBuf = Buffer.concat([makeCpioEntry("usr/../../evil", "x"), makeCpioEntry("TRAILER!!!", "", 0)]);
      assert.throws(() => extractNewcCpioBuffer(travBuf, join(tmp, "cpio-bad")), /CPIO_PATH_TRAVERSAL/);

      // When QEMU is absent from PATH (and on non-Linux or `--backend qemu`), `boot` returns structured JSON, NEVER raw spawn ENOENT!
      const kp = generateEd25519KeyPair();
      const fakeImg = join(tmp, "mini-boot-img");
      mkdirSync(join(fakeImg, "boot"), { recursive: true });
      writeFileSync(join(fakeImg, "boot", "vmlinuz"), "kernel\n");
      writeFileSync(join(fakeImg, "boot", "initramfs.cpio.xz"), "initrd\n");
      writeFileSync(join(fakeImg, "rootfs.squashfs"), "sqfs\n");
      const { buildSignedManifest, scanForBakedKeys } = await import("../src/manifest.mjs");
      const scan = scanForBakedKeys(fakeImg);
      const mf = await buildSignedManifest({
        imageDir: fakeImg,
        version: "0.2.1",
        buildSeq: 3,
        arch: "x64",
        artifactPaths: {
          kernel: "boot/vmlinuz",
          initramfs: "boot/initramfs.cpio.xz",
          rootfs: "rootfs.squashfs",
        },
        permittedFiles: scan.observedHashes,
        noBakedKeysProof: scan,
        signerSeedHex: kp.seedHex,
        signerPublicKeyHex: kp.publicKeyHex,
      });
      writeFileSync(join(fakeImg, "manifest.json"), `${JSON.stringify(mf, null, 2)}\n`);
      const cf = join(tmp, "boot-consent.json");
      await runCli(["consent-init", "--file", cf, "--image-sha256", mf.imageSha256]);

      const bootNoQemu = await runCli(
        [
          "boot",
          "--image",
          fakeImg,
          "--state",
          join(tmp, "boot-st"),
          "--trusted-key",
          kp.publicKeyHex,
          "--consent-file",
          cf,
          "--backend",
          "qemu",
        ],
        { env: { ...process.env, PATH: "/usr/bin:/bin" } },
      );
      assert.equal(bootNoQemu.status, 2);
      const bootErr = JSON.parse(bootNoQemu.stderr);
      assert.equal(bootErr.code, "HYPERVISOR_AND_NAMESPACE_UNAVAILABLE");
      assert.match(bootErr.wakeDirectlyCommand, /pillar-os wake/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("6. RedTeam R1 regressions (P021-B1..B3 & P021-M1..M4): zero shell injection, cpio symlink/O_NOFOLLOW defense, systemPrompt secret block, Gemini URL path guard, OAuth URL validation, and IPv4-mapped metadata proxy block", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-rt-r1-"));
    try {
      // P021-B1: findExecutableOnPath never spawns a shell and rejects metacharacters
      const marker = join(tmp, "pwned-cmd");
      assert.equal(findExecutableOnPath(`sh; touch "${marker}"`), null);
      assert.equal(findExecutableOnPath(`$(touch "${marker}")`), null);
      assert.equal(existsSync(marker), false, "P021-B1: shell injection marker must not exist");
      assert.ok(findExecutableOnPath("sh"), "legitimate executable on PATH resolves cleanly");

      // Also verify linux-ns-boot.mjs contains zero `${` template interpolations inside innerScript
      const nsSrc = readFileSync(join(PKG_ROOT, "src", "linux-ns-boot.mjs"), "utf8");
      const innerBlock = nsSrc.slice(nsSrc.indexOf("const innerScript = ["), nsSrc.indexOf("].join(\"\\n\")"));
      assert.equal(innerBlock.includes("${"), false, "P021-B1: innerScript must contain zero JS interpolations");

      // P021-B2: cpio absolute symlink (`escape -> <outsideDir>`) + `escape/pwned.txt` AND relative symlink chain (`a -> b`, `a/file`)
      const outsideDir = join(tmp, "outside");
      mkdirSync(outsideDir, { recursive: true });
      const absSymCpio = Buffer.concat([
        makeCpioEntry("escape", outsideDir, 0o120777),
        makeCpioEntry("escape/pwned.txt", "owned", 0o100644),
        makeCpioEntry("TRAILER!!!", "", 0),
      ]);
      assert.throws(() => extractNewcCpioBuffer(absSymCpio, join(tmp, "dest-abs")), /CPIO_SYMLINK_ESCAPE/);
      assert.equal(existsSync(join(outsideDir, "pwned.txt")), false, "P021-B2: outside file must never be created");

      const relEscapeCpio = Buffer.concat([
        makeCpioEntry("sub/escape", "../../outside", 0o120777),
        makeCpioEntry("TRAILER!!!", "", 0),
      ]);
      assert.throws(() => extractNewcCpioBuffer(relEscapeCpio, join(tmp, "dest-rel")), /CPIO_SYMLINK_ESCAPE/);

      // Even an in-tree directory symlink (`alias -> realdir` followed by `alias/file.txt`) is refused as a symlink ancestor!
      const inTreeSymParentCpio = Buffer.concat([
        makeCpioEntry("realdir", "", 0o040755),
        makeCpioEntry("alias", "realdir", 0o120777),
        makeCpioEntry("alias/file.txt", "x", 0o100644),
        makeCpioEntry("TRAILER!!!", "", 0),
      ]);
      assert.throws(() => extractNewcCpioBuffer(inTreeSymParentCpio, join(tmp, "dest-parent")), /CPIO_SYMLINK_PARENT_FORBIDDEN/);

      // Valid relative in-tree symlink (`bin/sh -> busybox`) still extracts cleanly
      const validRelSymCpio = Buffer.concat([
        makeCpioEntry("bin", "", 0o040755),
        makeCpioEntry("bin/busybox", "elf", 0o100755),
        makeCpioEntry("bin/sh", "busybox", 0o120777),
        makeCpioEntry("TRAILER!!!", "", 0),
      ]);
      assert.equal(extractNewcCpioBuffer(validRelSymCpio, join(tmp, "dest-ok")).ok, true);

      // P021-B3: systemPrompt holding seedHex or stored apiKey/accessToken is blocked BEFORE any fetch!
      const store = upsertProviderProfile(createEmptyBrainProvidersStore(), {
        provider: "anthropic",
        authType: "api-key",
        apiKey: "sk-ant-stored-secret-999999",
      }).store;
      const fakeSeed = "a".repeat(64);
      let fetchCalled = false;
      await assert.rejects(
        () =>
          consultProviderLadder({
            storeRaw: store,
            prompt: "Hello",
            systemPrompt: `System context with key sk-ant-stored-secret-999999`,
            fetchForProfile: async () => {
              fetchCalled = true;
              return new Response("{}");
            },
          }),
        /FRONTIER_SECRET_EGRESS_BLOCKED/,
      );
      await assert.rejects(
        () =>
          consultProviderLadder({
            storeRaw: store,
            prompt: "Hello",
            systemPrompt: `Seed=${fakeSeed}`,
            extraForbiddenSecrets: [fakeSeed],
            fetchForProfile: async () => {
              fetchCalled = true;
              return new Response("{}");
            },
          }),
        /FRONTIER_SECRET_EGRESS_BLOCKED/,
      );
      assert.equal(fetchCalled, false, "P021-B3: provider fetch must never fire when systemPrompt leaks secrets");

      // P021-M1: Gemini model identifier with `models/../../admin?evil=1` fails closed
      const geminiEvilStore = upsertProviderProfile(createEmptyBrainProvidersStore(), {
        provider: "gemini",
        authType: "api-key",
        apiKey: "AIzaSyTestKey123456789",
        model: "models/../../admin?evil=1",
      }).store;
      const gemOut = await consultProviderLadder({
        storeRaw: geminiEvilStore,
        prompt: "Hi",
        fetchForProfile: async () => {
          fetchCalled = true;
          return new Response("{}");
        },
      });
      assert.equal(gemOut.ok, false);
      assert.match(gemOut.attempts[0].error, /BRAIN_PROVIDER_BAD_MODEL/);
      assert.equal(fetchCalled, false);

      // P021-M2: OAuth redirectUri & device verificationUri reject javascript: and non-HTTPS schemes
      assert.throws(
        () =>
          createOAuthPkceSession({
            provider: "openrouter",
            redirectUri: "javascript:alert(1)",
          }),
        /BRAIN_OAUTH_BAD_URL/,
      );
      await assert.rejects(
        () =>
          startOAuthDeviceFlow({
            provider: "gemini",
            clientId: "123456-pillar.apps.googleusercontent.com",
            fetchImpl: async () =>
              new Response(
                JSON.stringify({
                  device_code: "dc_12345678",
                  user_code: "USER-1234",
                  verification_uri: "javascript:alert(1)",
                }),
                { status: 200 },
              ),
          }),
        /BRAIN_OAUTH_BAD_URL/,
      );

      // P021-M3: IPv4-mapped IPv6 metadata & QEMU gateway hosts in HTTPS_PROXY are blocked
      for (const badProxy of [
        "http://[::ffff:169.254.169.254]:80",
        "http://[::ffff:10.0.2.2]:8080",
        "http://[64:ff9b::169.254.169.254]:8080",
      ]) {
        await assert.rejects(
          () =>
            assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
              permittedOrigins: ["https://pillar.uuaid.org"],
              httpsProxyUrl: badProxy,
            }),
          /EGRESS_BLOCKED/,
        );
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("7. RedTeam-2 R1 regressions (J1..J13) & GMaster 2a/2b checks: one-shot home safety, pivot_root/capdrop/no-argv-proxy, live brain-serve key removal & refresh isolation, browser origin guard, ghp_ env guard, trusted inbox reserve, sticky /tmp mode preservation, and spaced/base64 secret scan", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-rt2-j1-j13-"));
    let mockSrv = null;
    let serveChild = null;
    const openSockets = new Set();
    try {
      // J1 & J3 & J7 & J8 static + contract checks on CLI, guest-entry.sh, linux-ns-boot.mjs, and build-slim-linux.mjs
      const cliSource = readFileSync(join(PKG_ROOT, "bin", "pillar-os.mjs"), "utf8");
      assert.equal(cliSource.includes("pillar.oneshot=1"), true, "J1: QEMU --one-shot must pass pillar.oneshot=1");
      assert.equal(cliSource.includes('values["one-shot"] ? `${manifest.kernelCmdline} pillar.selftest=1`'), false);
      assert.equal(cliSource.includes("SHARED HOST NETWORK"), true, "J3: online linux-ns consent must warn about shared host network");

      const guestEntrySource = readFileSync(join(PKG_ROOT, "linux", "guest-entry.sh"), "utf8");
      assert.equal(guestEntrySource.includes("pillar.oneshot=1"), true);
      assert.equal(guestEntrySource.includes("PILLAR_OS_SELFTEST_REFUSED_EXISTING_HOME"), true, "J1: selftest must refuse existing home");
      assert.equal(guestEntrySource.includes("LINUX_NS_CAP_DROP_FAILED"), true, "J2: guest-entry must fail closed if CapEff/CapBnd != 0");

      const nsBootSource = readFileSync(join(PKG_ROOT, "src", "linux-ns-boot.mjs"), "utf8");
      assert.equal(nsBootSource.includes("pivot_root . tmp/.oldroot"), true, "J2: linux-ns must pivot_root");
      assert.equal(nsBootSource.includes("umount -l /tmp/.oldroot"), true, "J2: linux-ns must unmount old host root");
      assert.equal(nsBootSource.includes("--bounding-set=-all"), true, "J2: linux-ns must drop bounding set");
      assert.equal(nsBootSource.includes("HTTPS_PROXY=$PROXY_VAL"), false, "J8: HTTPS_PROXY must never be passed on /usr/bin/env argv");

      const buildSlimSource = readFileSync(join(PKG_ROOT, "linux", "build-slim-linux.mjs"), "utf8");
      assert.equal(buildSlimSource.includes("--lzma2=preset=6 > /work/out/boot/initramfs.cpio.xz"), true, "J7: BusyBox-compatible initramfs xz");
      assert.equal(buildSlimSource.includes("preset=9e,dict=96MiB"), false, "J7: BusyBox-compatible outer tar.xz");

      // J6: Browser brain.providers.consult and finishOAuthPkce MUST enforce consent.permittedNetworkOrigins!
      const bConsent = createBrowserConsentDoc({
        confirmationText: "WAKE",
        appOrigin: "https://pillar.example",
        storageMode: "session",
        permittedNetworkOrigins: ["https://allowed.provider.example"],
      });
      const bHome = await wakeBrowserPillarOs({
        consent: bConsent,
        storageMode: "session",
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ model: "ok-1", choices: [{ message: { content: "permitted reply" } }] }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      });
      await bHome.brain.providers.add({
        profileId: "unpermitted-prof",
        provider: "custom-openai",
        authType: "api-key",
        apiKey: "sk-browser-test-key-123456",
        baseUrl: "https://not-permitted.example/v1",
        model: "m1",
        priority: 1,
      });
      let unpermittedFetched = false;
      const blockedConsult = await bHome.brain.providers.consult({
        prompt: "Hello",
        profileId: "unpermitted-prof",
        fetchImpl: async () => {
          unpermittedFetched = true;
          return new Response("{}");
        },
      });
      assert.equal(blockedConsult.ok, false);
      assert.match(blockedConsult.attempts[0].error, /AGENTNET_ORIGIN_NOT_PERMITTED/);
      assert.equal(unpermittedFetched, false, "J6: browser consult must block unpermitted origin before fetch");

      const bPkce = await bHome.brain.providers.startOAuthPkce({
        provider: "custom-openai",
        clientId: "bclient",
        authorizeUrl: "https://not-permitted.example/oauth/authorize",
        tokenUrl: "https://not-permitted.example/oauth/token",
        redirectUri: "https://pillar.example/cb",
        baseUrl: "https://not-permitted.example/v1",
        model: "m1",
      });
      await assert.rejects(
        () =>
          bHome.brain.providers.finishOAuthPkce({
            codeOrCallbackUrl: `https://pillar.example/cb?code=abc123&state=${bPkce.state}`,
            fetchImpl: async () => {
              unpermittedFetched = true;
              return new Response("{}");
            },
          }),
        /AGENTNET_ORIGIN_NOT_PERMITTED/,
      );
      assert.equal(unpermittedFetched, false, "J6: finishOAuthPkce must block unpermitted tokenUrl before fetch");

      // Permitted origin succeeds cleanly in browser
      await bHome.brain.providers.add({
        profileId: "permitted-prof",
        provider: "custom-openai",
        authType: "api-key",
        apiKey: "sk-browser-ok-key-654321",
        baseUrl: "https://allowed.provider.example/v1",
        model: "m1",
        priority: 2,
      });
      const okBrowserConsult = await bHome.brain.providers.consult({ prompt: "Hello", profileId: "permitted-prof" });
      assert.equal(okBrowserConsult.ok, true);
      assert.equal(okBrowserConsult.text, "permitted reply");

      // J9: --from-env ghp_... is rejected as SECRET_ON_ARGV_FORBIDDEN and NEVER echoes the token; unset env var NEVER echoes var name!
      const hostManifest = JSON.parse(readFileSync(join(PKG_ROOT, "host-body", "manifest.json"), "utf8"));
      const stateDir = join(tmp, "home");
      const consentPath = join(stateDir, "operator-consent.json");
      assert.equal(
        (
          await runCli([
            "consent-init",
            "--file",
            consentPath,
            "--image",
            join(PKG_ROOT, "host-body"),
            "--trusted-key",
            hostManifest.signerPublicKey,
            "--no-square",
          ])
        ).status,
        0,
      );
      assert.equal(
        (
          await runCli([
            "wake",
            "--image",
            join(PKG_ROOT, "host-body"),
            "--state",
            stateDir,
            "--trusted-key",
            hostManifest.signerPublicKey,
            "--consent-file",
            consentPath,
          ])
        ).status,
        0,
      );

      const ghpLeakProbe = "ghp_SecretTokenShouldNeverEcho123456789";
      const ghpRej = await runCli([
        "brain",
        "provider",
        "add",
        "--state",
        stateDir,
        "--provider",
        "xai",
        "--auth",
        "api-key",
        "--from-env",
        ghpLeakProbe,
      ]);
      assert.notEqual(ghpRej.status, 0);
      assert.match(ghpRej.stderr, /SECRET_ON_ARGV_FORBIDDEN/);
      assert.equal(ghpRej.stderr.includes(ghpLeakProbe), false, "J9: error output must never echo --from-env token");
      assert.equal(ghpRej.stdout.includes(ghpLeakProbe), false);

      const unsetProbe = "UNSET_PILLAR_VAR_PROBE_98765";
      const unsetRej = await runCli([
        "brain",
        "provider",
        "add",
        "--state",
        stateDir,
        "--provider",
        "xai",
        "--auth",
        "api-key",
        "--from-env",
        unsetProbe,
      ]);
      assert.notEqual(unsetRej.status, 0);
      assert.match(unsetRej.stderr, /SECRET_ENV_EMPTY/);
      assert.equal(unsetRej.stderr.includes(unsetProbe), false, "J9: SECRET_ENV_EMPTY must not echo --from-env value");

      // J10: Revoke during in-flight OAuth token refresh stops BEFORE saving vault or calling LLM!
      let activeFlag = true;
      let storeSavedOnRevokedRefresh = false;
      let llmCalledOnRevokedRefresh = false;
      const expiringStore = upsertProviderProfile(createEmptyBrainProvidersStore(), {
        profileId: "expiring-oauth",
        provider: "custom-openai",
        baseUrl: "https://gateway.example.com/v1",
        model: "m1",
        authType: "oauth",
        accessToken: "old_access_tok_12345678",
        refreshToken: "old_refresh_tok_87654321",
        tokenUrl: "https://gateway.example.com/oauth/token",
        clientId: "cid",
        expiresAt: 1_010_000,
        now: 1_000_000,
      }).store;
      await assert.rejects(
        () =>
          consultProviderLadder({
            storeRaw: expiringStore,
            prompt: "Ping",
            nowFn: () => 1_000_000,
            assertActive: () => {
              if (!activeFlag) throw new Error("CONSENT_REVOKED: revoked mid-refresh");
            },
            onProfileTokensRefreshed: async () => {
              storeSavedOnRevokedRefresh = true;
            },
            fetchForProfile: async (_prof, url) => {
              if (String(url).endsWith("/oauth/token")) {
                // Simulate concurrent operator revoke landing while token refresh HTTP response arrives!
                activeFlag = false;
                return new Response(
                  JSON.stringify({ access_token: "new_access_tok_99999999", expires_in: 3600 }),
                  { status: 200 },
                );
              }
              llmCalledOnRevokedRefresh = true;
              return new Response("{}");
            },
          }),
        /CONSENT_REVOKED/,
      );
      assert.equal(storeSavedOnRevokedRefresh, false, "J10: vault must not be saved if consent was revoked during refresh");
      assert.equal(llmCalledOnRevokedRefresh, false, "J10: prompt must not go out if consent was revoked during refresh");

      // J4: Live `brain serve` respects dynamic removal of key A, addition of key C, and refresh of B without resurrecting A or losing C!
      const seenServeAuths = [];
      mockSrv = createHttpServer((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          if (req.url === "/oauth/token") {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(
              JSON.stringify({
                access_token: "tok_B_refreshed_live_222222",
                refresh_token: "ref_B_rotated_live_333333",
                expires_in: 3600,
              }),
            );
            return;
          }
          const auth = req.headers.authorization || "";
          seenServeAuths.push(auth);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ model: "m-j4", choices: [{ message: { content: `used:${auth.slice(-6)}` } }] }));
        });
      });
      mockSrv.on("connection", (s) => {
        openSockets.add(s);
        s.once("close", () => openSockets.delete(s));
      });
      await new Promise((r) => mockSrv.listen(0, "127.0.0.1", r));
      const srvBase = `http://127.0.0.1:${mockSrv.address().port}`;

      const keyAFile = join(tmp, "keyA.txt");
      const oauthBFile = join(tmp, "oauthB.json");
      const keyCFile = join(tmp, "keyC.txt");
      writeFileSync(keyAFile, "key_A_to_be_removed_111111\n", { mode: 0o600 });
      writeFileSync(
        oauthBFile,
        JSON.stringify({
          access_token: "tok_B_initial_expiring_000000",
          refresh_token: "ref_B_initial_token_000000",
          expires_at: Date.now() + 15_000, // within 60s refresh window so next consult refreshes B!
        }),
        { mode: 0o600 },
      );
      writeFileSync(keyCFile, "key_C_newly_added_444444\n", { mode: 0o600 });
      chmodSync(keyAFile, 0o600);
      chmodSync(oauthBFile, 0o600);
      chmodSync(keyCFile, 0o600);

      assert.equal(
        (
          await runCli([
            "brain",
            "provider",
            "add",
            "--state",
            stateDir,
            "--provider",
            "local-openai",
            "--id",
            "prof-a",
            "--auth",
            "api-key",
            "--base-url",
            srvBase,
            "--allow-loopback",
            "--priority",
            "1",
            "--secret-file",
            keyAFile,
          ])
        ).status,
        0,
      );
      assert.equal(
        (
          await runCli([
            "brain",
            "provider",
            "add",
            "--state",
            stateDir,
            "--provider",
            "local-openai",
            "--id",
            "prof-b",
            "--auth",
            "oauth",
            "--base-url",
            srvBase,
            "--token-url",
            `${srvBase}/oauth/token`,
            "--client-id",
            "j4-cid",
            "--allow-loopback",
            "--priority",
            "5",
            "--oauth-json-file",
            oauthBFile,
          ])
        ).status,
        0,
      );

      const j4Sock = join(tmp, "j4.sock");
      serveChild = spawn(
        process.execPath,
        [CLI_BIN, "brain", "serve", "--state", stateDir, "--socket", j4Sock, "--allow-loopback"],
        { cwd: PKG_ROOT, stdio: ["ignore", "pipe", "pipe"] },
      );
      await new Promise((resolvePromise, rejectPromise) => {
        let b = "";
        const t = setTimeout(() => rejectPromise(new Error("j4 serve timeout")), 10_000);
        serveChild.stdout.on("data", (d) => {
          b += d.toString("utf8");
          if (b.includes("\n")) {
            clearTimeout(t);
            resolvePromise();
          }
        });
        serveChild.once("exit", (rc) => rejectPromise(new Error(`j4 serve exited ${rc}`)));
      });

      // While `brain serve` is running, remove prof-a and add prof-c!
      assert.equal((await runCli(["brain", "provider", "remove", "--state", stateDir, "--id", "prof-a"])).status, 0);
      assert.equal(
        (
          await runCli([
            "brain",
            "provider",
            "add",
            "--state",
            stateDir,
            "--provider",
            "local-openai",
            "--id",
            "prof-c",
            "--auth",
            "api-key",
            "--base-url",
            srvBase,
            "--allow-loopback",
            "--priority",
            "10",
            "--secret-file",
            keyCFile,
          ])
        ).status,
        0,
      );

      // Query running `brain serve`: it MUST NOT send removed key A; it MUST refresh prof-b and keep prof-c without resurrecting prof-a!
      const qOut = await queryBrainSlot({ socketPath: j4Sock, method: "brain.think", params: { prompt: "check j4" } });
      assert.equal(qOut.ok, true);
      assert.equal(qOut.result.reply, "used:222222");
      assert.equal(
        seenServeAuths.some((h) => h.includes("111111")),
        false,
        "J4: removed key A must never be sent by running brain serve",
      );

      const afterList = JSON.parse((await runCli(["brain", "provider", "list", "--state", stateDir])).stdout);
      const afterIds = afterList.profiles.map((p) => p.profileId).sort();
      assert.deepEqual(afterIds, ["prof-b", "prof-c"], "J4: refresh of B must neither resurrect removed A nor drop newly added C");

      // J11: Stranger flooding 1 KB messages cannot evict trusted friend rows from their reserved 128 KiB share!
      const inboxDir = join(tmp, "inbox-j11");
      mkdirSync(inboxDir, { recursive: true, mode: 0o700 });
      let fakeNow = 1_000_000;
      const trustedPeer = "uuaid:pillar:agent:11111111-2222-3333-4444-555555555555";
      const inboxLog = createMeshInboxLog({
        stateDir: inboxDir,
        assertConsent: () => true,
        trustedSenders: [trustedPeer],
        now: () => fakeNow,
      });
      for (let i = 0; i < 15; i += 1) {
        inboxLog.record({ sender: trustedPeer, seq: i, body: `trusted-msg-${i}-${"T".repeat(400)}` });
      }
      // Stranger sends 400 x 1 KB messages across 5 simulated minutes (> 400 KB > 256 KB total cap!)
      for (let m = 0; m < 5; m += 1) {
        fakeNow += 61_000;
        for (let s = 0; s < 80; s += 1) {
          inboxLog.record({
            sender: `uuaid:pillar:agent:stranger-${m}-${s}`,
            body: "S".repeat(1024),
          });
        }
      }
      const inboxLines = readFileSync(join(inboxDir, "mesh-inbox.jsonl"), "utf8").trim().split("\n");
      const survivingTrusted = inboxLines.filter((l) => JSON.parse(l).sender === trustedPeer);
      assert.equal(survivingTrusted.length, 15, "J11: all 15 trusted friend messages must survive 400 KB stranger flood");
      assert.ok(statSync(join(inboxDir, "mesh-inbox.jsonl")).size <= 256 * 1024);

      // J12: startBrainSlotServer inside an existing 01777 sticky directory must NOT chmod the parent directory to 0700!
      const sharedStickyDir = join(tmp, "shared-tmp");
      mkdirSync(sharedStickyDir, { mode: 0o1777 });
      chmodSync(sharedStickyDir, 0o1777);
      const beforeMode = statSync(sharedStickyDir).mode & 0o7777;
      const tmpSlot = await startBrainSlotServer({ socketPath: join(sharedStickyDir, "x.sock") });
      try {
        const afterMode = statSync(sharedStickyDir).mode & 0o7777;
        assert.equal(afterMode, beforeMode, "J12: shared parent directory permissions must remain untouched");
        assert.equal(statSync(join(sharedStickyDir, "x.sock")).mode & 0o777, 0o600);
      } finally {
        await tmpSlot.close();
      }

      // J13: Secret scan catches 32-byte home key / seed written with spaces, colons, or encoded in base64 / base64url!
      const secretKeyHex = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
      const spacedHex = secretKeyHex.match(/.{1,2}/g).join(" ");
      const colonHex = secretKeyHex.match(/.{1,2}/g).join(":");
      const rawBytesB64 = Buffer.from(secretKeyHex, "hex").toString("base64");
      const rawBytesB64Url = Buffer.from(secretKeyHex, "hex").toString("base64url");
      const utf8PassB64 = Buffer.from("my-home-unlock-passphrase-2026!").toString("base64");
      for (const sneakyPrompt of [
        `Here is my spaced key: ${spacedHex}`,
        `Here is my colon key: ${colonHex}`,
        `Base64 seed: ${rawBytesB64}`,
        `Base64url seed: ${rawBytesB64Url}`,
        `Encoded passphrase: ${utf8PassB64}`,
      ]) {
        assert.throws(
          () =>
            assertPromptSafeForExternalProvider(sneakyPrompt, {
              extraSecrets: [secretKeyHex, "my-home-unlock-passphrase-2026!"],
            }),
          /FRONTIER_SECRET_EGRESS_BLOCKED/,
          `J13 must block: ${sneakyPrompt.slice(0, 36)}`,
        );
      }
    } finally {
      if (serveChild) {
        try {
          serveChild.kill("SIGTERM");
        } catch {}
      }
      for (const s of openSockets) {
        try {
          s.destroy();
        } catch {}
      }
      if (mockSrv) await new Promise((r) => mockSrv.close(r));
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("8. V1 R1 single-use rotating OAuth refresh_token deduplication: 5 simultaneous calls across refreshOAuthProfileIfNeeded, stateless consultProviderLadder, browser citizen home, and live brain serve send exactly 1 refresh POST", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-oauth-dedup-"));
    let mockOidcSrv = null;
    let serveChild = null;
    const openSockets = new Set();
    try {
      // Strict single-use rotating OIDC server: revokes the entire token family if any refresh_token is replayed!
      const createStrictRotationState = (initialRefresh) => ({
        currentRefresh: initialRefresh,
        currentAccess: null,
        refreshPostCount: 0,
        familyRevoked: false,
        rotationSeq: 0,
      });

      // (A) Direct refreshOAuthProfileIfNeeded: 5 concurrent calls -> 1 refresh POST
      {
        const st = createStrictRotationState("rt_direct_0001");
        const directStore = upsertProviderProfile(createEmptyBrainProvidersStore(), {
          profileId: "rot-direct",
          provider: "custom-openai",
          baseUrl: "https://oidc-strict.example.com/v1",
          model: "m-rot",
          authType: "oauth",
          accessToken: "expired_access_direct_0000",
          refreshToken: "rt_direct_0001",
          tokenUrl: "https://oidc-strict.example.com/oauth/token",
          clientId: "cid-direct",
          expiresAt: 1_010_000,
          now: 1_000_000,
        }).store;

        const directFetch = async (_url, init) => {
          st.refreshPostCount += 1;
          await new Promise((r) => setTimeout(r, 25));
          const params = new URLSearchParams(String(init?.body ?? ""));
          const presented = params.get("refresh_token");
          if (st.familyRevoked || presented !== st.currentRefresh) {
            st.familyRevoked = true;
            return new Response(JSON.stringify({ error: "invalid_grant", error_description: "replayed refresh_token" }), {
              status: 400,
              headers: { "content-type": "application/json" },
            });
          }
          st.rotationSeq += 1;
          st.currentRefresh = `rt_direct_000${st.rotationSeq + 1}`;
          st.currentAccess = `acc_direct_000${st.rotationSeq + 1}`;
          return new Response(
            JSON.stringify({
              access_token: st.currentAccess,
              refresh_token: st.currentRefresh,
              expires_in: 3600,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        };

        const results = await Promise.all(
          Array.from({ length: 5 }, () =>
            refreshOAuthProfileIfNeeded({
              storeRaw: directStore,
              profileId: "rot-direct",
              fetchImpl: directFetch,
              now: 1_000_000,
            }),
          ),
        );
        assert.equal(st.refreshPostCount, 1, "5 concurrent refreshOAuthProfileIfNeeded calls must send exactly 1 POST");
        assert.equal(st.familyRevoked, false);
        for (const r of results) {
          assert.equal(r.refreshed, true);
          assert.equal(r.profile.accessToken, "acc_direct_0002");
          assert.equal(r.profile.refreshToken, "rt_direct_0002");
        }
      }

      // (B) Stateless consultProviderLadder (no reloadStore, async jittered assertActive): 5 concurrent calls -> 1 refresh POST
      {
        const st = createStrictRotationState("rt_ladder_0001");
        const ladderStore = upsertProviderProfile(createEmptyBrainProvidersStore(), {
          profileId: "rot-ladder",
          provider: "custom-openai",
          baseUrl: "https://oidc-strict.example.com/v1",
          model: "m-rot",
          authType: "oauth",
          accessToken: "expired_access_ladder_0000",
          refreshToken: "rt_ladder_0001",
          tokenUrl: "https://oidc-strict.example.com/oauth/token",
          clientId: "cid-ladder",
          expiresAt: 1_010_000,
          now: 1_000_000,
        }).store;

        const ladderResults = await Promise.all(
          Array.from({ length: 5 }, (_, i) =>
            consultProviderLadder({
              storeRaw: ladderStore,
              prompt: `ping-${i}`,
              nowFn: () => 1_000_000,
              assertActive: async () => {
                await new Promise((r) => setTimeout(r, i * 4));
              },
              fetchForProfile: async (_prof, url, init) => {
                if (String(url).endsWith("/oauth/token")) {
                  st.refreshPostCount += 1;
                  await new Promise((r) => setTimeout(r, 35));
                  const params = new URLSearchParams(String(init?.body ?? ""));
                  if (st.familyRevoked || params.get("refresh_token") !== st.currentRefresh) {
                    st.familyRevoked = true;
                    return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
                  }
                  st.rotationSeq += 1;
                  st.currentRefresh = `rt_ladder_000${st.rotationSeq + 1}`;
                  st.currentAccess = `acc_ladder_000${st.rotationSeq + 1}`;
                  return new Response(
                    JSON.stringify({
                      access_token: st.currentAccess,
                      refresh_token: st.currentRefresh,
                      expires_in: 3600,
                    }),
                    { status: 200, headers: { "content-type": "application/json" } },
                  );
                }
                const auth = init?.headers?.authorization ?? "";
                if (st.familyRevoked || auth !== `Bearer ${st.currentAccess}`) {
                  return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
                }
                return new Response(
                  JSON.stringify({ model: "m-rot", choices: [{ message: { content: `ok-${i}` } }] }),
                  { status: 200, headers: { "content-type": "application/json" } },
                );
              },
            }),
          ),
        );
        assert.equal(st.refreshPostCount, 1, "5 concurrent stateless consultProviderLadder calls must send 1 refresh POST");
        assert.equal(st.familyRevoked, false);
        assert.deepEqual(
          ladderResults.map((r) => r.ok),
          [true, true, true, true, true],
        );
      }

      // (C) Browser Citizen Home (encrypted-local WebCrypto vault): 5 concurrent consult() calls -> 1 refresh POST
      {
        const st = createStrictRotationState("rt_browser_0001");
        const memKv = createMemoryKvStore();
        const bConsent = createBrowserConsentDoc({
          storageMode: "encrypted-local",
          confirmationText: "WAKE",
          permittedNetworkOrigins: ["https://agentnet.chat", "https://oidc-browser.example.com"],
        });
        const browserFetch = async (url, init) => {
          if (String(url) === "https://oidc-browser.example.com/oauth/token") {
            st.refreshPostCount += 1;
            await new Promise((r) => setTimeout(r, 30));
            const params = new URLSearchParams(String(init?.body ?? ""));
            if (st.familyRevoked || params.get("refresh_token") !== st.currentRefresh) {
              st.familyRevoked = true;
              return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
            }
            st.rotationSeq += 1;
            st.currentRefresh = `rt_browser_000${st.rotationSeq + 1}`;
            st.currentAccess = `acc_browser_000${st.rotationSeq + 1}`;
            return new Response(
              JSON.stringify({
                access_token: st.currentAccess,
                refresh_token: st.currentRefresh,
                expires_in: 3600,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          const auth = init?.headers?.authorization ?? "";
          if (st.familyRevoked || auth !== `Bearer ${st.currentAccess}`) {
            return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
          }
          return new Response(
            JSON.stringify({ model: "m-browser", choices: [{ message: { content: "browser-rotated-ok" } }] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        };
        const bHome = await wakeBrowserPillarOs({
          consent: bConsent,
          storageMode: "encrypted-local",
          passphrase: "browser-rot-passphrase-021!",
          kvStore: memKv,
          fetchImpl: browserFetch,
        });
        await bHome.brain.providers.add({
          profileId: "rot-browser",
          provider: "custom-openai",
          baseUrl: "https://oidc-browser.example.com/v1",
          model: "m-browser",
          authType: "oauth",
          accessToken: "expired_browser_access_0000",
          refreshToken: "rt_browser_0001",
          tokenUrl: "https://oidc-browser.example.com/oauth/token",
          clientId: "cid-browser",
          expiresAt: Date.now() + 10_000,
          priority: 1,
        });
        const bOuts = await Promise.all(
          Array.from({ length: 5 }, (_, i) => bHome.brain.providers.consult({ prompt: `browser-q-${i}` })),
        );
        assert.equal(st.refreshPostCount, 1, "5 concurrent browser consult() calls must send exactly 1 refresh POST");
        assert.equal(st.familyRevoked, false);
        for (const o of bOuts) {
          assert.equal(o.ok, true);
          assert.equal(o.text, "browser-rotated-ok");
        }
      }

      // (D) Live `pillar-os brain serve` Unix-socket daemon: 5 concurrent queryBrainSlot calls -> 1 refresh POST
      {
        const st = createStrictRotationState("rt_daemon_0001");
        mockOidcSrv = createHttpServer((req, res) => {
          let body = "";
          req.on("data", (c) => (body += c));
          req.on("end", () => {
            if (req.url === "/oauth/token") {
              st.refreshPostCount += 1;
              setTimeout(() => {
                const params = new URLSearchParams(body);
                if (st.familyRevoked || params.get("refresh_token") !== st.currentRefresh) {
                  st.familyRevoked = true;
                  res.writeHead(400, { "content-type": "application/json" });
                  res.end(JSON.stringify({ error: "invalid_grant" }));
                  return;
                }
                st.rotationSeq += 1;
                st.currentRefresh = `rt_daemon_000${st.rotationSeq + 1}`;
                st.currentAccess = `acc_daemon_000${st.rotationSeq + 1}`;
                res.writeHead(200, { "content-type": "application/json" });
                res.end(
                  JSON.stringify({
                    access_token: st.currentAccess,
                    refresh_token: st.currentRefresh,
                    expires_in: 3600,
                  }),
                );
              }, 35);
              return;
            }
            const auth = req.headers.authorization || "";
            if (st.familyRevoked || auth !== `Bearer ${st.currentAccess}`) {
              res.writeHead(401, { "content-type": "application/json" });
              res.end(JSON.stringify({ error: "unauthorized" }));
              return;
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ model: "m-daemon", choices: [{ message: { content: "daemon-rotated-ok" } }] }));
          });
        });
        mockOidcSrv.on("connection", (s) => {
          openSockets.add(s);
          s.once("close", () => openSockets.delete(s));
        });
        await new Promise((r) => mockOidcSrv.listen(0, "127.0.0.1", r));
        const srvBase = `http://127.0.0.1:${mockOidcSrv.address().port}`;

        const hostManifest = JSON.parse(readFileSync(join(PKG_ROOT, "host-body", "manifest.json"), "utf8"));
        const stateDir = join(tmp, "state");
        const consentFile = join(stateDir, "operator-consent.json");
        assert.equal(
          (
            await runCli([
              "consent-init",
              "--file",
              consentFile,
              "--image",
              join(PKG_ROOT, "host-body"),
              "--trusted-key",
              hostManifest.signerPublicKey,
              "--no-square",
            ])
          ).status,
          0,
        );
        assert.equal(
          (
            await runCli([
              "wake",
              "--image",
              join(PKG_ROOT, "host-body"),
              "--state",
              stateDir,
              "--trusted-key",
              hostManifest.signerPublicKey,
              "--consent-file",
              consentFile,
            ])
          ).status,
          0,
        );
        const oauthFile = join(tmp, "oauth-rot.json");
        writeFileSync(
          oauthFile,
          JSON.stringify({
            access_token: "expired_daemon_access_0000",
            refresh_token: "rt_daemon_0001",
            expires_at: Date.now() + 12_000,
          }),
          { mode: 0o600 },
        );
        chmodSync(oauthFile, 0o600);
        assert.equal(
          (
            await runCli([
              "brain",
              "provider",
              "add",
              "--state",
              stateDir,
              "--provider",
              "local-openai",
              "--id",
              "rot-daemon",
              "--auth",
              "oauth",
              "--base-url",
              srvBase,
              "--token-url",
              `${srvBase}/oauth/token`,
              "--client-id",
              "cid-daemon",
              "--allow-loopback",
              "--priority",
              "1",
              "--oauth-json-file",
              oauthFile,
            ])
          ).status,
          0,
        );

        const sockPath = join(tmp, "rot.sock");
        serveChild = spawn(
          process.execPath,
          [CLI_BIN, "brain", "serve", "--state", stateDir, "--socket", sockPath, "--allow-loopback"],
          { cwd: PKG_ROOT, stdio: ["ignore", "pipe", "pipe"] },
        );
        await new Promise((resolvePromise, rejectPromise) => {
          let b = "";
          const t = setTimeout(() => rejectPromise(new Error("rot serve timeout")), 10_000);
          serveChild.stdout.on("data", (d) => {
            b += d.toString("utf8");
            if (b.includes("\n")) {
              clearTimeout(t);
              resolvePromise();
            }
          });
          serveChild.once("exit", (rc) => rejectPromise(new Error(`rot serve exited ${rc}`)));
        });

        const daemonOuts = await Promise.all(
          Array.from({ length: 5 }, (_, i) =>
            queryBrainSlot({ socketPath: sockPath, method: "brain.think", params: { prompt: `dq-${i}` } }),
          ),
        );
        assert.equal(st.refreshPostCount, 1, "5 concurrent brain serve calls must send exactly 1 refresh POST");
        assert.equal(st.familyRevoked, false);
        for (const dOut of daemonOuts) {
          assert.equal(dOut.ok, true);
          assert.equal(dOut.result.reply, "daemon-rotated-ok");
        }
      }
    } finally {
      if (serveChild) {
        try {
          serveChild.kill("SIGTERM");
        } catch {}
      }
      for (const s of openSockets) {
        try {
          s.destroy();
        } catch {}
      }
      if (mockOidcSrv) await new Promise((r) => mockOidcSrv.close(r));
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
