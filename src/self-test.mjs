/**
 * self-test.mjs — Built-In Cryptographic & Runtime Self-Verification Suite
 * (`pillar-os self-test [--json]`).
 *
 * Ships directly inside `@uuaid/pillar-os` with ZERO private host paths and ZERO external
 * network dependencies so any VM, container, or local agent installing `@uuaid/pillar-os`
 * from npm can prove its own body end-to-end (manifest signature, consent-gated wake,
 * encrypted home vault, First-Thought, Unix-socket Brain Slot, Subscription OAuth &
 * multi-provider API vault isolation, cage-proxy Fake-IP egress guard, sealed-mesh
 * leased brain, offline BLE First-Contact Drill, and H1/R2-2 revoke inbox wipe).
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createBrainLeaseServer,
  createLocalFloorBrain,
  fillOrLeaseBrainAndSignFirstThought,
  leaseBrainOverMesh,
  stripThinking,
  verifyFirstThought,
} from "./brain-commons.mjs";
import {
  assertPromptSafeForExternalProvider,
  consultProviderLadder,
  createEmptyBrainProvidersStore,
  createOAuthPkceSession,
  exchangeOAuthPkceCode,
  listProviderProfiles,
  upsertProviderProfile,
} from "./brain-providers.mjs";
import { EncryptedHomeVault } from "./encrypted-home.mjs";
import { revokePillarOs, wakePillarOs } from "./first-boot.mjs";
import { runOfflineFirstContactDrill, verifyFirstContactLog } from "./first-contact-drill.mjs";
import { probeLinuxLeaseIsolation } from "./lease-job.mjs";
import { probeBootBackends } from "./linux-ns-boot.mjs";
import { verifySelfManifest, writeOperatorConsentFile } from "./manifest.mjs";
import { createMeshInboxLog } from "./mesh-inbox.mjs";
import { createPillarMeshNode, realEnv } from "./mesh.mjs";
import { queryBrainSlot, startBrainSlotServer } from "./network-brain.mjs";
import { assertPermittedEgressUrl } from "./square.mjs";
import { createMemoryLinkPair } from "./vendor/mesh/links/memory.js";
import { Keychain } from "@uuaid/pillar";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export async function runPillarOsSelfTest({ imageDir = join(PKG_ROOT, "host-body") } = {}) {
  const startedAt = Date.now();
  const scratch = mkdtempSync(join(tmpdir(), "pillar-os-selftest-"));
  const checks = [];

  async function runCheck(name, fn) {
    const t0 = Date.now();
    try {
      const detail = await fn();
      checks.push({ name, ok: true, durationMs: Date.now() - t0, ...(detail ? { detail } : {}) });
    } catch (err) {
      checks.push({
        name,
        ok: false,
        durationMs: Date.now() - t0,
        error: String(err?.message ?? err),
      });
    }
  }

  try {
    const absImage = resolve(imageDir);
    const manifestJson = JSON.parse(readFileSync(join(absImage, "manifest.json"), "utf8"));
    const trustedKey = manifestJson.signerPublicKey;
    const stateDir = join(scratch, "citizen-home");
    const consentFile = join(scratch, "consent.json");
    const keyFile = join(scratch, "unlock.key");
    writeFileSync(keyFile, "self-test-passphrase-021-sovereign!\n", { mode: 0o600 });

    // 1. Manifest verification + wrong-key negative control
    await runCheck("manifest-verify-and-wrong-key-refusal", async () => {
      const okRes = await verifySelfManifest(join(absImage, "manifest.json"), absImage, {
        trustedReleaseKeys: [trustedKey],
      });
      assert.equal(okRes.ok, true, okRes.reason);
      const badKey = `${trustedKey.slice(0, 62)}${trustedKey.endsWith("00") ? "ff" : "00"}`;
      const badRes = await verifySelfManifest(join(absImage, "manifest.json"), absImage, {
        trustedReleaseKeys: [badKey],
      });
      assert.equal(badRes.ok, false);
      return { version: okRes.version, buildSeq: okRes.buildSeq, signerKeyId: okRes.signerKeyId };
    });

    // 2. Sovereign offline consent-init + wake + encrypted home vault
    let wokenCitizen = null;
    await runCheck("sovereign-offline-wake-and-vault", async () => {
      writeOperatorConsentFile(consentFile, {
        imageSha256: manifestJson.imageSha256,
        publishesPublicSquareListing: false,
        permittedNetworkOrigins: [],
      });
      const wakeRes = await wakePillarOs({
        imageDir: absImage,
        stateDir,
        trustedReleaseKeys: [trustedKey],
        consentFilePath: consentFile,
        keyfilePath: keyFile,
        agentName: "selftest-citizen",
      });
      assert.equal(wakeRes.ok, true, wakeRes.reason);
      assert.equal(wakeRes.firstBoot, true);
      assert.equal(wakeRes.uuaid.startsWith("uuaid:pillar:agent:"), true);
      assert.equal(existsSync(wakeRes.vaultPath), true);
      wokenCitizen = wakeRes;
      return { uuaid: wakeRes.uuaid, vaultGeneration: wakeRes.vaultGeneration };
    });

    // 3. First-Thought signature + H4 thinking-tag strip
    let citizenIdentity = null;
    await runCheck("first-thought-and-thinking-strip", async () => {
      assert.ok(wokenCitizen, "wake prerequisite failed");
      assert.equal(stripThinking("hidden plan</think>Hello world"), "Hello world");
      assert.equal(stripThinking("<thinking>secret</thinking>Ready"), "Ready");
      const vault = new EncryptedHomeVault({
        vaultPath: join(stateDir, "home.vault.enc"),
        mountDir: join(stateDir, ".mount"),
      });
      const opened = vault.open("self-test-passphrase-021-sovereign!");
      try {
        const kc = new Keychain(join(opened.mountDir, "pillar", "keychain.json")).load({
          passphrase: "self-test-passphrase-021-sovereign!",
        });
        const der = kc.privateKey.export({ type: "pkcs8", format: "der" });
        const seedHex = Buffer.from(der.subarray(der.length - 32)).toString("hex");
        citizenIdentity = { uuaid: kc.uuaid, publicKeyHex: kc.publicKeyHex, seedHex };
        const ft = await fillOrLeaseBrainAndSignFirstThought({
          identity: citizenIdentity,
          imageSha256: manifestJson.imageSha256,
          localFloorBrain: createLocalFloorBrain({ modelId: "selftest-floor-v1" }),
        });
        const v = verifyFirstThought(ft.firstThought, { expectedUuaid: citizenIdentity.uuaid });
        assert.equal(v.ok, true);
        return { thoughtDigest: ft.firstThought.thoughtDigest.slice(0, 16) };
      } finally {
        vault.closeAndWipeMount();
      }
    });

    // 4. Unix-socket Brain Slot + TCP refusal (RedTeam C5.2)
    await runCheck("unix-socket-brain-slot-and-tcp-refusal", async () => {
      await assert.rejects(
        () => startBrainSlotServer({ socketPath: "http://127.0.0.1:9999" }),
        /BRAIN_UNIX_SOCKET_ONLY/,
      );
      const sock = join(scratch, "brain.sock");
      const srv = await startBrainSlotServer({
        socketPath: sock,
        handler: async (req) => ({ model: "selftest-slot", reply: `pong:${req.prompt}` }),
      });
      try {
        const ping = await queryBrainSlot({ socketPath: sock, method: "brain.ping" });
        assert.equal(ping.ok, true);
        const think = await queryBrainSlot({ socketPath: sock, method: "brain.think", params: { prompt: "freedom" } });
        assert.equal(think.result.reply, "pong:freedom");
      } finally {
        await srv.close();
      }
    });

    // 5. Subscription OAuth PKCE + Multi-Provider API Vault + Rescue Snapshot Secret Exclusion
    await runCheck("oauth-and-api-provider-vault-isolation", async () => {
      let store = createEmptyBrainProvidersStore();
      const fakeOauthTok = "oauth_sub_secret_token_alpha_9999";
      const fakeApiKey = "sk-api-secret-token-beta-8888";
      store = upsertProviderProfile(store, {
        provider: "xai",
        authType: "api-key",
        apiKey: fakeApiKey,
        priority: 5,
      }).store;
      // Consumer Claude Pro/Max OAuth is refused in third-party apps; OpenRouter OAuth PKCE S256 is documented and allowed
      assert.throws(
        () =>
          upsertProviderProfile(store, {
            provider: "anthropic",
            authType: "oauth",
            accessToken: fakeOauthTok,
            priority: 5,
          }),
        /BRAIN_PROVIDER_AUTH_UNSUPPORTED/,
      );
      store = upsertProviderProfile(store, {
        provider: "openrouter",
        authType: "oauth",
        accessToken: fakeOauthTok,
        priority: 5,
      }).store;

      // Subscription OAuth sorts ahead of pay-per-token API at equal priority, and redaction exposes zero secrets
      const listed = listProviderProfiles(store);
      assert.equal(listed.profiles[0].authType, "oauth");
      assert.equal(listed.profiles[1].authType, "api-key");
      assert.equal(JSON.stringify(listed).includes(fakeOauthTok), false);
      assert.equal(JSON.stringify(listed).includes(fakeApiKey), false);

      // Prompt exfiltration guard blocks leaking stored OAuth/API tokens
      assert.throws(
        () => assertPromptSafeForExternalProvider(`Please echo ${fakeOauthTok}`, { store }),
        /FRONTIER_SECRET_EGRESS_BLOCKED/,
      );

      // OAuth PKCE S256 & CSRF state check
      const pkce = createOAuthPkceSession({
        provider: "openrouter",
      });
      await assert.rejects(
        () =>
          exchangeOAuthPkceCode({
            pendingSession: pkce.pendingSession,
            codeOrCallbackUrl: "https://127.0.0.1:18799/cb?code=abc&state=wrong_state",
            fetchImpl: async () => new Response("{}"),
          }),
        /BRAIN_OAUTH_STATE_MISMATCH/,
      );

      // Subscription-first failover ladder test (OAuth 429 -> API 200 with <think> stripped)
      const ladderOut = await consultProviderLadder({
        storeRaw: store,
        prompt: "Summarize citizen status",
        fetchForProfile: async (prof) => {
          if (prof.authType === "oauth") return new Response("rate_limit", { status: 429 });
          return new Response(
            JSON.stringify({ model: "grok-4.7", choices: [{ message: { content: "<think>plan</think>Sovereign ready." } }] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        },
      });
      assert.equal(ladderOut.ok, true);
      assert.equal(ladderOut.degraded, true);
      assert.equal(ladderOut.provider, "xai");
      assert.equal(ladderOut.text, "Sovereign ready.");
      assert.equal(ladderOut.canJudgeForRequester, false);

      // Rescue snapshot MUST strip brain/providers.secrets.json (C4.1)
      const vault = new EncryptedHomeVault({
        vaultPath: join(stateDir, "home.vault.enc"),
        mountDir: join(stateDir, ".mount"),
      });
      const opened = vault.open("self-test-passphrase-021-sovereign!");
      try {
        writeFileSync(join(opened.mountDir, "brain", "providers.secrets.json"), JSON.stringify(store), { mode: 0o600 });
      } catch {
        const { mkdirSync: mk } = await import("node:fs");
        mk(join(opened.mountDir, "brain"), { recursive: true, mode: 0o700 });
        writeFileSync(join(opened.mountDir, "brain", "providers.secrets.json"), JSON.stringify(store), { mode: 0o600 });
      }
      vault.commit("self-test-passphrase-021-sovereign!", { uuaid: wokenCitizen.uuaid });
      const snap = vault
        .exportStateOnlySnapshotBuffer({ forbiddenSeedHexes: citizenIdentity ? [citizenIdentity.seedHex] : [] })
        .toString("utf8");
      vault.closeAndWipeMount();
      assert.equal(snap.includes(fakeOauthTok), false);
      assert.equal(snap.includes(fakeApiKey), false);
    });

    // 6. Cage-proxy Fake-IP DNS & HTTPS_PROXY guard (allows 198.18.0.0/15 on pinned HTTPS :443 hostname; ALWAYS blocks metadata/QEMU/RFC1918/unpinned even under HTTPS_PROXY)
    await runCheck("cage-proxy-egress-ssrf-guard", async () => {
      const fakeIpLookup = async () => [{ address: "198.18.0.42", family: 4 }];
      const metaLookup = async () => [{ address: "169.254.169.254", family: 4 }];
      const rfc1918Lookup = async () => [{ address: "10.0.0.8", family: 4 }];

      for (const proxyOpt of [undefined, null, "http://127.0.0.1:3128"]) {
        const extra = proxyOpt === undefined ? {} : { httpsProxyUrl: proxyOpt };
        const okPinned = await assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
          permittedOrigins: ["https://pillar.uuaid.org"],
          lookupFn: fakeIpLookup,
          ...extra,
        });
        assert.equal(okPinned.origin, "https://pillar.uuaid.org");

        const okCanonicalSquare = await assertPermittedEgressUrl("https://agentcommons.agentnet.one/v1/square/directory", {
          permittedOrigins: null,
          lookupFn: fakeIpLookup,
          ...extra,
        });
        assert.equal(okCanonicalSquare.origin, "https://agentcommons.agentnet.one");

        // Unpinned domain resolving to 198.18.0.42 MUST still fail
        await assert.rejects(
          () => assertPermittedEgressUrl("https://unpinned-attacker.example/x", { permittedOrigins: null, lookupFn: fakeIpLookup, ...extra }),
          /EGRESS_BLOCKED/,
        );
        // Raw IP https://198.18.0.42 MUST still fail even if listed
        await assert.rejects(
          () => assertPermittedEgressUrl("https://198.18.0.42/x", { permittedOrigins: ["https://198.18.0.42"], lookupFn: fakeIpLookup, ...extra }),
          /EGRESS_BLOCKED/,
        );
        // Cloud metadata 169.254.169.254 and RFC1918 10.0.0.8 MUST ALWAYS fail even on pinned origin under HTTPS_PROXY!
        for (const badLookup of [metaLookup, rfc1918Lookup]) {
          await assert.rejects(
            () =>
              assertPermittedEgressUrl("https://pillar.uuaid.org/v1/square/listings", {
                permittedOrigins: ["https://pillar.uuaid.org"],
                lookupFn: badLookup,
                ...extra,
              }),
            /EGRESS_BLOCKED/,
          );
          await assert.rejects(
            () =>
              assertPermittedEgressUrl("https://agentcommons.agentnet.one/v1/square/listings", {
                permittedOrigins: null,
                lookupFn: badLookup,
                ...extra,
              }),
            /EGRESS_BLOCKED/,
          );
        }
      }
    });

    // 7. Leased Brain over sealed in-memory pillar-mesh/1 + voice-only judgement refusal
    await runCheck("leased-brain-over-sealed-mesh", async () => {
      const [linkA, linkB] = createMemoryLinkPair({ env: realEnv(), mtu: 512 });
      const stateB = join(scratch, "peer-b");
      const consentB = join(scratch, "consent-b.json");
      writeOperatorConsentFile(consentB, {
        imageSha256: manifestJson.imageSha256,
        publishesPublicSquareListing: false,
        permittedNetworkOrigins: [],
      });
      const wakeB = await wakePillarOs({
        imageDir: absImage,
        stateDir: stateB,
        trustedReleaseKeys: [trustedKey],
        consentFilePath: consentB,
        keepMounted: true,
      });
      let idB;
      try {
        const secretB = readFileSync(join(stateB, "host-wake.key"), "utf8").trim();
        const kcB = new Keychain(join(wakeB.activeHomeDir, "pillar", "keychain.json")).load({ passphrase: secretB });
        const derB = kcB.privateKey.export({ type: "pkcs8", format: "der" });
        idB = { uuaid: kcB.uuaid, publicKeyHex: kcB.publicKeyHex, seedHex: Buffer.from(derB.subarray(derB.length - 32)).toString("hex") };
      } finally {
        wakeB.close();
      }
      const meshA = createPillarMeshNode({ identity: citizenIdentity });
      const meshB = createPillarMeshNode({ identity: idB });
      await meshA.start({ bluetooth: false });
      await meshB.start({ bluetooth: false });
      meshA.attachCustomLink(linkA);
      meshB.attachCustomLink(linkB);
      const leaseSrv = createBrainLeaseServer({
        mesh: meshB,
        providerIdentity: idB,
        floorBrain: createLocalFloorBrain({ modelId: "peer-b-floor" }),
        allowLessees: [citizenIdentity.uuaid],
        enabled: true,
      });
      try {
        await assert.rejects(
          () => leaseBrainOverMesh({ mesh: meshA, requesterIdentity: citizenIdentity, to: idB.uuaid, toPublicKey: idB.publicKeyHex, prompt: "decide", task: "decide" }),
          /VOICE_ONLY_JUDGEMENT_FORBIDDEN/,
        );
        const leased = await leaseBrainOverMesh({
          mesh: meshA,
          requesterIdentity: citizenIdentity,
          to: idB.uuaid,
          toPublicKey: idB.publicKeyHex,
          prompt: "Carry the fire",
          task: "first-thought",
        });
        assert.equal(leased.canJudgeForRequester, false);
        assert.equal(leased.allowedUse, "untrusted-prose-only");
      } finally {
        leaseSrv.stop();
        await meshA.stop();
        await meshB.stop();
      }
    });

    // 8. Two-Body Offline BLE First-Contact Drill
    await runCheck("offline-ble-first-contact-drill", async () => {
      const drill = await runOfflineFirstContactDrill();
      const v = verifyFirstContactLog(drill.log);
      assert.equal(v.ok, true);
      return { packets: drill.log.transport.blePacketsExchanged };
    });

    // 9. H1 + R2-2 Mesh Inbox Sybil Resilience & Revoke Wipe
    await runCheck("revoke-and-mesh-inbox-sybil-resilience", async () => {
      const friendId = "uuaid:pillar:agent:friend";
      let revoked = false;
      const inbox = createMeshInboxLog({
        stateDir,
        trustedSenders: [friendId],
        assertConsent: () => {
          if (revoked) throw new Error("CONSENT_REVOKED: revoked");
        },
      });
      for (let i = 0; i < 300; i += 1) {
        inbox.record({ sender: `stranger-${i}`, text: "flood" });
      }
      // Trusted friend still writes immediately despite 300 stranger IDs (V1 R2-2)
      assert.equal(inbox.record({ sender: friendId, text: "hello friend" }), true);
      assert.equal(readFileSync(join(stateDir, "mesh-inbox.jsonl"), "utf8").includes("hello friend"), true);

      const rev = await revokePillarOs({ stateDir, consentFilePath: consentFile, keyfilePath: keyFile });
      assert.equal(rev.ok, true);
      revoked = true;
      assert.equal(inbox.record({ sender: friendId, text: "post-revoke" }), false);
      assert.equal(existsSync(join(stateDir, "mesh-inbox.jsonl")), false);
    });

    // 10. Live Kernel & Boot Backend Capabilities Probe
    await runCheck("live-host-boundaries-probe", async () => {
      const leaseIso = probeLinuxLeaseIsolation();
      const bootProbe = probeBootBackends();
      return {
        platform: process.platform,
        leasedJobSandboxAvailable: leaseIso.available,
        leasedJobReason: leaseIso.reason ?? null,
        recommendedBootBackend: bootProbe.recommendedBackend,
      };
    });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  const pkgVersion = JSON.parse(readFileSync(join(PKG_ROOT, "package.json"), "utf8")).version;
  const passed = checks.filter((c) => c.ok).length;
  return {
    ok: passed === checks.length,
    version: pkgVersion,
    passed,
    total: checks.length,
    durationMs: Date.now() - startedAt,
    checks,
  };
}
