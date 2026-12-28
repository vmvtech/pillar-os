import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Keychain, keyDerivedUuaidFor } from "@uuaid/pillar";
import { generateIdentity } from "@uuaid/pillar-client/identity";
import {
  assertPermittedEgressUrl,
  createIndexedDbKvStore,
  createLocalFloorBrain,
  EncryptedHomeVault,
  fillOrLeaseBrainAndSignFirstThought,
  generateEd25519KeyPair,
  initSoulAtBirth,
  keyPairFromSeedHex,
  loadSoulChain,
  resolveHomeUnlockSecret,
  rotateSoulIdentityKey,
  verifyFirstThought,
  withStateOAuthFileLock,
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

describe("Pillar-OS 0.2.3 — CLI --version/-v, RedTeam-2 L1..L3, RedTeam Newborn P3-1/P3-2, & ./newborn exports", () => {
  it("1. CLI --version, -v, version, and --version --json print 0.2.3 and exit 0; unknown flag fails closed", async () => {
    for (const flag of ["--version", "-v", "version"]) {
      const res = await runCli([flag]);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stdout, "0.2.3\n");
      assert.equal(res.stderr, "");
    }
    const jsonRes = await runCli(["--version", "--json"]);
    assert.equal(jsonRes.status, 0, jsonRes.stderr);
    assert.deepEqual(JSON.parse(jsonRes.stdout), {
      name: "@uuaid/pillar-os",
      version: "0.2.3",
    });

    const badRes = await runCli(["--version", "--bogus-flag"]);
    assert.notEqual(badRes.status, 0);
  });

  it("2. L1 & L2: Node 22+ uncancelled DNS timeout, zero negative-cache self-DoS on custom origins, 5s custom DNS window, and late metadata DNS poisoning block", async () => {
    const sharedCache = new Map();
    let customLookupAttempt = 0;

    // (a) L2: Custom origin behind HTTPS_PROXY suffers a transient EAI_AGAIN on attempt 1,
    // then resolves to 198.18.0.55 on attempt 2 using the SAME proxyDnsCache -> MUST succeed immediately!
    const flakyCustomLookup = async () => {
      customLookupAttempt += 1;
      if (customLookupAttempt === 1) {
        const err = new Error("getaddrinfo EAI_AGAIN custom-llm.example");
        err.code = "EAI_AGAIN";
        throw err;
      }
      return [{ address: "198.18.0.55", family: 4 }];
    };

    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://custom-llm.example/v1/chat/completions", {
          permittedOrigins: ["https://custom-llm.example"],
          httpsProxyUrl: "http://127.0.0.1:3128",
          lookupFn: flakyCustomLookup,
          proxyDnsCache: sharedCache,
        }),
      /EGRESS_BLOCKED/,
    );
    assert.equal(sharedCache.size, 0, "L2: custom origins must NEVER write to the 60s negative DNS cache");

    const recoveredCustom = await assertPermittedEgressUrl("https://custom-llm.example/v1/chat/completions", {
      permittedOrigins: ["https://custom-llm.example"],
      httpsProxyUrl: "http://127.0.0.1:3128",
      lookupFn: flakyCustomLookup,
      proxyDnsCache: sharedCache,
    });
    assert.equal(recoveredCustom.__viaHttpsProxy, "http://127.0.0.1:3128/");
    assert.equal(customLookupAttempt, 2);

    // (b) L2: Custom origin behind HTTPS_PROXY uses the 5,000ms default DNS window (so a 2,350ms DNS answer succeeds without ETIMEOUT!)
    const slowValidCustom = await assertPermittedEgressUrl("https://slow-custom.example/v1/chat/completions", {
      permittedOrigins: ["https://slow-custom.example"],
      httpsProxyUrl: "http://127.0.0.1:3128",
      lookupFn: () =>
        new Promise((r) => {
          setTimeout(() => r([{ address: "198.18.0.77", family: 4 }]), 2_350);
        }),
    });
    assert.equal(slowValidCustom.__viaHttpsProxy, "http://127.0.0.1:3128/");

    // (c) L2: Built-in public-CA origin whose DNS times out at 80ms and then late-resolves to 169.254.169.254 at 130ms
    // MUST poison the cache with a blocked verdict so subsequent requests fail closed with EGRESS_BLOCKED!
    const latePoisonCache = new Map();
    const pendingLateResolvers = [];
    const lateMetadataLookup = () =>
      new Promise((r) => {
        pendingLateResolvers.push(r);
      });
    // N2: Launch two overlapping slow lookups: lookup #1 times out at 60ms and late-resolves to 169.254.169.254 at 95ms,
    // BEFORE lookup #2 finishes timing out at 140ms. Lookup #2's ETIMEOUT MUST NOT overwrite the blockedIp poison entry!
    const [firstBuiltIn, secondConcurrent] = await Promise.all([
      assertPermittedEgressUrl("https://api.openai.com/v1/chat/completions", {
        permittedOrigins: ["https://api.openai.com"],
        httpsProxyUrl: "http://127.0.0.1:3128",
        lookupFn: lateMetadataLookup,
        proxyDnsTimeoutMs: 60,
        proxyDnsCache: latePoisonCache,
      }),
      (async () => {
        const p2 = assertPermittedEgressUrl("https://api.openai.com/v1/chat/completions", {
          permittedOrigins: ["https://api.openai.com"],
          httpsProxyUrl: "http://127.0.0.1:3128",
          lookupFn: lateMetadataLookup,
          proxyDnsTimeoutMs: 140,
          proxyDnsCache: latePoisonCache,
        });
        await new Promise((r) => setTimeout(r, 95));
        pendingLateResolvers[0]?.([{ address: "169.254.169.254", family: 4 }]);
        return p2;
      })(),
    ]);
    assert.equal(firstBuiltIn.__viaHttpsProxy, "http://127.0.0.1:3128/");
    assert.equal(secondConcurrent.__viaHttpsProxy, "http://127.0.0.1:3128/");

    await assert.rejects(
      () =>
        assertPermittedEgressUrl("https://api.openai.com/v1/chat/completions", {
          permittedOrigins: ["https://api.openai.com"],
          httpsProxyUrl: "http://127.0.0.1:3128",
          lookupFn: lateMetadataLookup,
          proxyDnsTimeoutMs: 80,
          proxyDnsCache: latePoisonCache,
        }),
      /EGRESS_BLOCKED:.*169\.254\.169\.254/,
    );
  });

  it("3. L3: withStateOAuthFileLock falls back from ENOTSUP/EPERM hardlinks to O_EXCL wx across 4 concurrent OS processes (1 refresh POST)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "pillar-023-l3-wx-"));
    let srv = null;
    const sockets = new Set();
    try {
      // Verify all 6 non-hardlink error codes fall back cleanly in-process
      for (const code of ["ENOTSUP", "EOPNOTSUPP", "ENOSYS", "EXDEV", "EPERM", "EACCES"]) {
        const subDir = join(tmp, `code-${code}`);
        mkdirSync(subDir, { mode: 0o700 });
        const val = await withStateOAuthFileLock(
          subDir,
          async () => {
            assert.equal(existsSync(join(subDir, ".oauth-refresh.lock")), true);
            return `ok-${code}`;
          },
          {
            linkFn: () => {
              throw Object.assign(new Error(`hardlink forbidden (${code})`), { code });
            },
          },
        );
        assert.equal(val, `ok-${code}`);
        assert.deepEqual(readdirSync(subDir), []);
      }

      // Now test 4 real OS subprocesses racing on a shared state dir when linkFn always throws ENOTSUP!
      const sharedState = join(tmp, "shared-fuse-mount");
      mkdirSync(sharedState, { mode: 0o700 });
      const tokenStateFile = join(sharedState, "token.json");
      writeFileSync(tokenStateFile, JSON.stringify({ generation: 0, accessToken: "expired", expiresAt: 0 }), {
        mode: 0o600,
      });

      let refreshCalls = 0;
      srv = createHttpServer((req, res) => {
        if (req.url === "/oauth/token" && req.method === "POST") {
          refreshCalls += 1;
          const n = refreshCalls;
          setTimeout(() => {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ access_token: `fresh_wx_token_${n}`, generation: n }));
          }, 90);
          return;
        }
        res.writeHead(404);
        res.end();
      });
      srv.on("connection", (s) => {
        sockets.add(s);
        s.on("close", () => sockets.delete(s));
      });
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      const { port } = srv.address();

      const indexUrl = pathToFileURL(join(PKG_ROOT, "src", "index.mjs")).href;
      const workerScript = `
        import { readFileSync, writeFileSync } from "node:fs";
        import { join } from "node:path";
        import { withStateOAuthFileLock } from ${JSON.stringify(indexUrl)};
        const stateDir = process.argv[1];
        const port = process.argv[2];
        const tokenFile = join(stateDir, "token.json");
        const out = await withStateOAuthFileLock(
          stateDir,
          async () => {
            const cur = JSON.parse(readFileSync(tokenFile, "utf8"));
            if (cur.expiresAt > Date.now()) return cur;
            const r = await fetch(\`http://127.0.0.1:\${port}/oauth/token\`, { method: "POST" });
            const j = await r.json();
            const next = { generation: j.generation, accessToken: j.access_token, expiresAt: Date.now() + 60000 };
            writeFileSync(tokenFile, JSON.stringify(next), { mode: 0o600 });
            return next;
          },
          {
            linkFn: () => {
              throw Object.assign(new Error("Operation not supported"), { code: "ENOTSUP" });
            },
          },
        );
        process.stdout.write(JSON.stringify(out));
      `;

      const procs = await Promise.all(
        [1, 2, 3, 4].map(
          () =>
            new Promise((resolveProc) => {
              const child = spawn(process.execPath, ["--input-type=module", "-e", workerScript, sharedState, String(port)], {
                cwd: PKG_ROOT,
                stdio: ["ignore", "pipe", "pipe"],
              });
              let out = "";
              let err = "";
              child.stdout.on("data", (d) => (out += d.toString("utf8")));
              child.stderr.on("data", (d) => (err += d.toString("utf8")));
              child.once("close", (status) => resolveProc({ status, out, err }));
            }),
        ),
      );
      for (const p of procs) {
        assert.equal(p.status, 0, p.err);
        assert.equal(JSON.parse(p.out).accessToken, "fresh_wx_token_1");
      }
      assert.equal(refreshCalls, 1, "L3: 4 concurrent wx-fallback processes must issue exactly 1 token refresh");
      assert.deepEqual(readdirSync(sharedState), ["token.json"], "L3: no leftover .oauth-refresh.* lock or tmp files");
    } finally {
      for (const s of sockets) s.destroy();
      if (srv) await new Promise((r) => srv.close(r));
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("4. P3-1 & P3-2: pre-rotated 0.2.2 home upgrade preserves first-thought.json untouched, and IndexedDB tx.onabort with null tx.error rejects with Error", async () => {
    // P3-2: Simulated IndexedDB where tx.onabort fires with tx.error === null
    let closedCount = 0;
    const fakeIndexedDb = {
      open() {
        const req = {};
        queueMicrotask(() => {
          req.result = {
            objectStoreNames: { contains: () => true },
            transaction() {
              const tx = {
                error: null,
                objectStore() {
                  return {
                    get() {
                      const r = { result: null };
                      queueMicrotask(() => r.onsuccess?.());
                      return r;
                    },
                    put() {
                      queueMicrotask(() => tx.onabort?.());
                    },
                  };
                },
              };
              return tx;
            },
            close() {
              closedCount += 1;
            },
          };
          req.onsuccess?.();
        });
        return req;
      },
    };
    const prevIdb = globalThis.indexedDB;
    globalThis.indexedDB = fakeIndexedDb;
    try {
      const store = createIndexedDbKvStore({ dbName: "test-p3-2-abort" });
      await assert.rejects(
        () => store.putReading("k", null, "v"),
        (err) => err instanceof Error && /IndexedDB Reading write aborted/.test(err.message),
      );
      assert.equal(closedCount, 1);
    } finally {
      globalThis.indexedDB = prevIdb;
    }

    // P3-1: Legacy 0.2.2 home whose SOUL-1 key rotated AFTER first-thought.json was written (no soul/newborn-reading.json yet)
    const tmp = mkdtempSync(join(tmpdir(), "pillar-023-p3-1-"));
    const state = join(tmp, "state");
    mkdirSync(state, { mode: 0o700 });
    const vault = new EncryptedHomeVault({ vaultPath: join(state, "home.vault.enc"), mountDir: join(state, "mnt") });
    try {
      const secret = resolveHomeUnlockSecret({ stateDir: state });
      const { mountDir } = vault.open(secret);
      mkdirSync(join(mountDir, "pillar"), { recursive: true, mode: 0o700 });
      const kcPath = join(mountDir, "pillar", "keychain.json");
      const genId = Keychain.generate({ uuaidNamespace: "pillar", objectType: "agent" });
      new Keychain(kcPath).save(genId, { passphrase: secret });
      const loadedGen = new Keychain(kcPath).load({ passphrase: secret });
      const genDer = loadedGen.privateKey.export({ type: "pkcs8", format: "der" });
      const genesisAgent = {
        uuaid: loadedGen.uuaid,
        publicKeyHex: loadedGen.publicKeyHex,
        seedHex: genDer.subarray(-32).toString("hex"),
      };
      genDer.fill(0);

      const guardian = generateIdentity({ namespace: "pillar", objectType: "agent" });
      initSoulAtBirth({
        homeDir: mountDir,
        stateDir: state,
        agentIdentity: genesisAgent,
        initialGuardian: guardian,
      });

      // Write pre-rotation first-thought.json (signed by genesisAgent.publicKeyHex) with NO newborn-reading.json
      const { firstThought: preRotThought } = await fillOrLeaseBrainAndSignFirstThought({
        identity: genesisAgent,
        imageSha256: "a".repeat(64),
        localFloorBrain: createLocalFloorBrain({ modelId: "legacy-022", inferFn: () => "Pre-rotation genesis orientation." }),
        prompt: "Legacy wake",
      });
      assert.equal(verifyFirstThought(preRotThought, { expectedUuaid: genesisAgent.uuaid }).ok, true);
      const preRotBytes = `${JSON.stringify(preRotThought, null, 2)}\n`;
      writeFileSync(join(mountDir, "first-thought.json"), preRotBytes, { mode: 0o600 });

      // Guardian revival / rotation on 0.2.2: new transport keychain + lineageSubjectUuaid in pillar/config.json,
      // while state-only rescue snapshot preserved pre-rotation first-thought.json from genesisAgent!
      const nextSeed = generateEd25519KeyPair().seedHex;
      const nextKp = keyPairFromSeedHex(nextSeed);
      const newBodyUuaid = keyDerivedUuaidFor(nextKp.publicKeyHex, { namespace: "pillar", objectType: "agent" });
      const rot = rotateSoulIdentityKey({
        homeDir: mountDir,
        currentIdentity: genesisAgent,
        newSeedHex: nextSeed,
        guardianSigners: [guardian],
      });
      new Keychain(kcPath).save(
        {
          uuaid: newBodyUuaid,
          publicKey: nextKp.publicKey,
          privateKey: nextKp.privateKey,
          publicKeyHex: nextKp.publicKeyHex,
          createdAt: new Date().toISOString(),
        },
        { passphrase: secret },
      );
      writeFileSync(
        join(mountDir, "pillar", "config.json"),
        `${JSON.stringify(
          {
            uuaid: newBodyUuaid,
            lineageSubjectUuaid: genesisAgent.uuaid,
            publicKeyHex: nextKp.publicKeyHex,
            squareBinding: null,
          },
          null,
          2,
        )}\n`,
        { mode: 0o600 },
      );
      assert.equal(loadSoulChain(mountDir).length, 2);
      assert.equal(existsSync(join(mountDir, "soul", "newborn-reading.json")), false);
      vault.commit(secret, { uuaid: newBodyUuaid });

      // Now run `pillar-os brain think` on the upgraded 0.2.3 CLI!
      const thinkRes = await runCli(["brain", "think", "--state", state, "--prompt", "Status after rotation upgrade?"]);
      assert.equal(thinkRes.status, 0, thinkRes.stderr);
      const thinkOut = JSON.parse(thinkRes.stdout);
      assert.equal(typeof thinkOut.answer, "string");

      // Re-open vault and verify pre-rotation first-thought.json was preserved BYTE-FOR-BYTE and newborn-reading.json exists!
      const reopened = vault.open(secret);
      try {
        assert.equal(readFileSync(join(reopened.mountDir, "first-thought.json"), "utf8"), preRotBytes);
        const journal = JSON.parse(readFileSync(join(reopened.mountDir, "soul", "newborn-reading.json"), "utf8"));
        assert.equal(journal[0].kind, "birth");
        assert.equal(journal[0].entry.authorPublicKey, rot.newIdentity.publicKeyHex);
      } finally {
        vault.closeAndWipeMount();
      }
    } finally {
      vault.closeAndWipeMount();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("5. Exported subpaths ./newborn and ./newborn-home resolve cleanly", async () => {
    const newbornMod = await import("@uuaid/pillar-os/newborn");
    const newbornHomeMod = await import("@uuaid/pillar-os/newborn-home");
    assert.equal(typeof newbornMod.createNewbornBrain, "function");
    assert.equal(typeof newbornMod.verifyNewbornJournal, "function");
    assert.equal(typeof newbornHomeMod.openNewbornHome, "function");
  });
});
