/**
 * first-boot.mjs — Pillar-OS Symlink-Safe TOCTOU-Free Staged Boot, Real Operator
 * Consent Scope Enforcement (`publishesPublicSquareListing` & `permittedNetworkOrigins`),
 * Persistent Release-Floor & Revocation State, Vault-Committed Square Binding for
 * Offline Backup Retirement Detection, and Canonical `@uuaid/agent-commons` 1.2.0
 * Square Publish + Read-Back + Withdrawal (RedTeam C1..C9, R1, R3, R5, R9).
 */
import { createAgentNetMiniBrowser } from "./agentnet-browser.mjs";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { Keychain, NEW_IDENTITY_NAMESPACE } from "@uuaid/pillar";
import { mintNamespace } from "./crypto.mjs";
import { deleteMeshInbox } from "./mesh-inbox.mjs";
import { EncryptedHomeVault, resolveHomeUnlockSecret, writeAtomicFsync } from "./encrypted-home.mjs";
import { enforceRealOperatorConsent, verifyAndStageBootCopy } from "./manifest.mjs";
import {
  assertPermittedEgressUrl,
  buildSignedSquareListing,
  buildSignedSquareWithdrawal,
  checkRemoteGeneration,
  egressSafeFetch,
  publishAndVerifySquareListing,
  withdrawSquareListing,
} from "./square.mjs";
import { assertSoulActive, initSoulAtBirth } from "./citizen.mjs";

function readKernelBootId() {
  try {
    if (existsSync("/proc/sys/kernel/random/boot_id")) {
      return readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    }
  } catch {
    // non-Linux host fallback
  }
  return `host-boot-${randomUUID()}`;
}

// The saved home decides which birth guardian is real, so a command that lost the race cannot replace the file (N1).
function placeStewardFile(absState, homeDir) {
  const kept = join(homeDir, "soul", "host-steward-guardian.json");
  if (!existsSync(kept)) return;
  const bytes = readFileSync(kept);
  const out = join(absState, "host-steward-guardian.json");
  if (!existsSync(out) || !readFileSync(out).equals(bytes)) writeAtomicFsync(out, bytes, 0o600);
}

// Every Square that may hold a public listing of this agent (R2-3 / N2).
function squaresSeen(cfg, ...more) {
  return [...new Set([...(cfg.squaresSeen ?? []), cfg.squareBinding?.squareUrl, ...more].filter(Boolean).map((u) => u.replace(/\/+$/, "")))];
}

export function loadPersistedReleaseFloor(stateDir) {
  const p = join(resolve(stateDir), "release-floor.json");
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : null;
}

export function savePersistedReleaseFloor(stateDir, verifiedFloor) {
  if (!verifiedFloor) return;
  const p = join(resolve(stateDir), "release-floor.json");
  const prev = existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : { minPermittedBuildSeq: 1, revokedBuildSeqs: [] };
  const merged = {
    minPermittedBuildSeq: Math.max(prev.minPermittedBuildSeq ?? 1, verifiedFloor.minPermittedBuildSeq ?? 1),
    revokedBuildSeqs: [...new Set([...(prev.revokedBuildSeqs ?? []), ...(verifiedFloor.revokedBuildSeqs ?? [])])].sort(
      (a, b) => a - b,
    ),
    updatedAt: new Date().toISOString(),
  };
  writeAtomicFsync(p, Buffer.from(`${JSON.stringify(merged, null, 2)}\n`, "utf8"), 0o600);
}

/**
 * RedTeam R3 & V1 D5: Verify an opened vault has not been revoked or retired on its bound Square,
 * even when `--square` is omitted on a subsequent CLI/API call (e.g. a restored pre-rescue backup!).
 */
export async function assertActiveVaultAndRemoteFreshness({
  stateDir,
  homeDir,
  vault,
  uuaid,
  explicitSquareUrl = null,
  requireGenerationSource = false,
  allowLoopbackInTests = false,
  actionName = "action",
}) {
  const absState = resolve(stateDir);
  const csPath = join(absState, "consent-state.json");
  let recordedConsentPath = null;
  if (existsSync(csPath)) {
    const cs = JSON.parse(readFileSync(csPath, "utf8"));
    if (cs.revoked === true) {
      return { ok: false, code: "CONSENT_REVOKED", reason: `Consent for ${absState} was revoked` };
    }
    recordedConsentPath = cs.consentFilePath ?? null;
  }
  const activeConsentPath = [recordedConsentPath, join(absState, "operator-consent.json")].find((p) => p && existsSync(p));
  const activeConsent = activeConsentPath ? JSON.parse(readFileSync(activeConsentPath, "utf8")) : {};
  const effectivePermittedOrigins = Array.isArray(activeConsent.permittedNetworkOrigins)
    ? activeConsent.permittedNetworkOrigins
    : null;
  const allowProxyDns = activeConsent.allowProxyDnsForPinnedOrigins !== false;

  assertSoulActive(homeDir, actionName);

  const cfgPath = join(homeDir, "pillar", "config.json");
  const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
  const binding = cfg.squareBinding ?? null;
  const effectiveSquareUrl = explicitSquareUrl ?? binding?.squareUrl ?? null;
  const effectiveAllowLoopback = allowLoopbackInTests || Boolean(binding?.allowLoopbackInTests);
  const expectListed = Boolean(binding?.expectListed);

  if (effectiveSquareUrl || requireGenerationSource || expectListed) {
    const genCheck = await checkRemoteGeneration({
      squareUrl: effectiveSquareUrl,
      uuaid,
      localGeneration: vault.generation,
      localLastIssuedAt: binding?.lastIssuedAt ?? null,
      expectListed,
      requireSource: requireGenerationSource || expectListed,
      permittedOrigins: effectivePermittedOrigins,
      allowProxyDnsForPinnedOrigins: allowProxyDns,
      allowLoopbackInTests: effectiveAllowLoopback,
    });
    if (!genCheck.ok) {
      // RedTeam N2: Write a permanent tombstone ONLY when Square returns a provably higher remote generation!
      // A 404 (expired 7-day listing or empty Square DB) must refuse WITHOUT writing a tombstone so the owner can run `pillar-os square relist`.
      if (genCheck.code === "STALE_OR_RETIRED_GENERATION" && genCheck.higherRemoteGeneration === true) {
        try {
          writeAtomicFsync(
            vault.tombstonePath,
            Buffer.from(
              `${JSON.stringify({ v: "pillar-os/remote-retirement-tombstone/1", uuaid, reason: genCheck.reason, createdAt: new Date().toISOString() }, null, 2)}\n`,
              "utf8",
            ),
            0o600,
          );
        } catch {}
      }
      return genCheck;
    }
  }

  return { ok: true, config: cfg };
}

export async function wakePillarOs({
  imageDir,
  stateDir,
  trustedReleaseKeys,
  releaseStatement = null,
  requestedKernelCmdline = null,
  consentFilePath = null,
  ttyInput = null,
  ttyOutput = null,
  passphraseFd = null,
  keyfilePath = null,
  namespace = NEW_IDENTITY_NAMESPACE,
  agentName = "pillar-citizen",
  squareUrl = null,
  carriers = [],
  initialGuardian = null,
  requireGenerationSource = false,
  allowLoopbackInTests = false,
  keepMounted = false,
}) {
  const absImage = resolve(imageDir);
  const absState = resolve(stateDir);
  mkdirSync(absState, { recursive: true, mode: 0o700 });
  if (existsSync(join(absState, ".VAULT_DISK_CORRUPT"))) {
    return {
      ok: false,
      code: "VAULT_DISK_CORRUPT",
      reason: "Persistent vault disk (/dev/vdb) failed A/B checksum recovery; refusing to mint a replacement identity.",
    };
  }

  const persistedFloor = loadPersistedReleaseFloor(absState);

  // 1. RedTeam C1.1 & R1: Stage private `0700` boot copy per-process (rejecting symlinks & staging all permittedFiles)
  for (const entry of existsSync(absState) ? readdirSync(absState) : []) {
    const m = /^staged-boot-(\d+)(?:-|$)/.exec(entry);
    if (!m) continue;
    const ownerPid = Number.parseInt(m[1], 10);
    if (ownerPid === process.pid) continue;
    let dead = false;
    try {
      process.kill(ownerPid, 0);
    } catch (err) {
      dead = err?.code === "ESRCH";
    }
    if (dead) {
      rmSync(join(absState, entry), { recursive: true, force: true });
    }
  }
  const stagedBootDir = join(absState, `staged-boot-${process.pid}-${randomUUID().slice(0, 8)}`);
  const staged = await verifyAndStageBootCopy({
    sourceImageDir: absImage,
    stagedBootDir,
    trustedReleaseKeys,
    releaseStatement,
    persistedFloor,
    requestedKernelCmdline,
  });
  if (staged.verified?.verifiedReleaseFloor) {
    savePersistedReleaseFloor(absState, staged.verified.verifiedReleaseFloor);
  } else if (releaseStatement && !staged.ok && (staged.code === "MANIFEST_BUILD_REVOKED" || staged.code === "MANIFEST_BELOW_RELEASE_FLOOR")) {
    // Persist the verified revocation/floor in stateDir even when the current image was refused (V1 D4)!
    savePersistedReleaseFloor(absState, {
      minPermittedBuildSeq: releaseStatement.minPermittedBuildSeq ?? 1,
      revokedBuildSeqs: releaseStatement.revokedBuildSeqs ?? [],
    });
  }
  if (!staged.ok) {
    return staged;
  }

  // 2. RedTeam C2 & R9 & V1 D2/D3: Real Operator Consent Gate + Scope Enforcement
  const requestedOrigins = [...(squareUrl ? [squareUrl] : []), ...carriers];
  const consentGate = await enforceRealOperatorConsent({
    verifiedManifest: staged.verified,
    consentFilePath,
    stateDir: absState,
    ttyInput,
    ttyOutput,
    permittedNetworkOrigins: requestedOrigins,
  });
  if (!consentGate.ok) {
    return consentGate;
  }
  const consentDoc = consentGate.consent;
  const effectivePermittedOrigins = Array.isArray(consentDoc.permittedNetworkOrigins)
    ? consentDoc.permittedNetworkOrigins
    : null;
  const allowProxyDns = consentDoc.allowProxyDnsForPinnedOrigins !== false;

  if (squareUrl) {
    if (consentDoc.publishesPublicSquareListing === false) {
      return {
        ok: false,
        code: "CONSENT_FORBIDS_SQUARE_LISTING",
        reason: "Operator consent explicitly forbids publishing a public Square listing",
      };
    }
    try {
      await assertPermittedEgressUrl(squareUrl, {
        permittedOrigins: effectivePermittedOrigins,
        allowProxyDnsForPinnedOrigins: allowProxyDns,
        allowLoopbackInTests,
      });
    } catch (err) {
      return {
        ok: false,
        code: "CONSENT_FORBIDS_NETWORK_ORIGIN",
        reason: String(err?.message ?? err),
      };
    }
  }
  for (const cUrl of carriers) {
    try {
      await assertPermittedEgressUrl(cUrl, {
        permittedOrigins: effectivePermittedOrigins,
        allowProxyDnsForPinnedOrigins: allowProxyDns,
        allowLoopbackInTests,
      });
    } catch (err) {
      return {
        ok: false,
        code: "CONSENT_FORBIDS_NETWORK_ORIGIN",
        reason: String(err?.message ?? err),
      };
    }
  }

  // 3. Unlock Encrypted Writable Home (`home.vault.enc`, scrypt N=131072 + AES-256-GCM)
  const unlockSecret = resolveHomeUnlockSecret({
    stateDir: absState,
    keyfilePath,
    passphraseFd,
  });
  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-home"),
  });

  const opened = vault.open(unlockSecret);
  const homeDir = opened.mountDir;
  const keychainPath = join(homeDir, "pillar", "keychain.json");
  const birthPath = join(homeDir, "birth-certificate.json");
  const cfgPath = join(homeDir, "pillar", "config.json");

  let firstBoot = false;
  let agentIdentity = null;
  let birthCertificate = null;
  let soulSummary = null;
  let committed = null;

  try {
    if (!existsSync(keychainPath)) {
      // 4A. FIRST-BOOT KEY BIRTH — sibling, never twin
      firstBoot = true;
      const ns = mintNamespace(namespace);
      const kc = new Keychain(keychainPath);
      const generated = Keychain.generate({ uuaidNamespace: ns, objectType: "agent" });
      kc.save(generated, { passphrase: unlockSecret });

      const privDer = generated.privateKey.export({ type: "pkcs8", format: "der" });
      const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");

      agentIdentity = {
        uuaid: generated.uuaid,
        publicKeyHex: generated.publicKeyHex,
        seedHex,
        createdAt: generated.createdAt,
      };

      const soulInit = initSoulAtBirth({
        homeDir,
        stateDir: absState,
        agentIdentity,
        agentName,
        initialGuardian,
      });
      soulSummary = { headHash: soulInit.headHash, birthGuardian: soulInit.birthGuardian };

      birthCertificate = {
        v: "pillar-os/birth/1",
        uuaid: agentIdentity.uuaid,
        publicKey: agentIdentity.publicKeyHex,
        birthday: generated.createdAt,
        bootId: readKernelBootId(),
        imageSha256: staged.verified.imageSha256,
        osVersion: staged.verified.version,
        buildSeq: staged.verified.buildSeq,
        arch: staged.verified.arch,
        soulGenesisHash: soulInit.headHash,
        birthGuardian: soulInit.birthGuardian.uuaid,
      };
      writeFileSync(birthPath, `${JSON.stringify(birthCertificate, null, 2)}\n`, { mode: 0o600 });

      const listing = buildSignedSquareListing({
        uuaid: agentIdentity.uuaid,
        publicKeyHex: agentIdentity.publicKeyHex,
        seedHex: agentIdentity.seedHex,
        displayName: agentName,
        about: `Pillar-OS ${staged.verified.version} (${staged.verified.arch}) citizen`,
        carriers,
      });
      writeFileSync(join(homeDir, "square-listing.json"), `${JSON.stringify(listing, null, 2)}\n`, { mode: 0o600 });

      const pillarConfig = {
        uuaid: agentIdentity.uuaid,
        publicKeyHex: agentIdentity.publicKeyHex,
        carriers,
        squareBinding: squareUrl
          ? {
              squareUrl: squareUrl.replace(/\/+$/, ""),
              allowLoopbackInTests: Boolean(allowLoopbackInTests),
              expectListed: true,
              lastIssuedAt: listing.issuedAt,
              lastExpiresAt: listing.expiresAt,
            }
          : null,
        notify: {
          enabled: true,
          kinds: ["message", "reply", "request"],
          watchedUuaids: [],
          priority: [],
        },
      };
      writeFileSync(cfgPath, `${JSON.stringify(pillarConfig, null, 2)}\n`, { mode: 0o600 });

      // RedTeam C7.1 CRITICAL: Seal and fsync `home.vault.enc` to disk COMPLETE BEFORE publishing any public listing!
      committed = vault.commit(unlockSecret, { uuaid: agentIdentity.uuaid });
    } else {
      // 4B. Subsequent boot (or first wake of a revived body): reload identity & enforce remote retirement check
      const kc = new Keychain(keychainPath);
      const loaded = kc.load({ passphrase: unlockSecret });
      const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
      const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
      agentIdentity = {
        uuaid: loaded.uuaid,
        publicKeyHex: loaded.publicKeyHex,
        seedHex,
        createdAt: loaded.createdAt,
      };

      const freshCheck = await assertActiveVaultAndRemoteFreshness({
        stateDir: absState,
        homeDir,
        vault,
        uuaid: agentIdentity.uuaid,
        explicitSquareUrl: null, // check bound squareUrl if already listed; new squareUrl checked below if expectListed
        requireGenerationSource,
        allowLoopbackInTests,
        actionName: "wake",
      });
      if (!freshCheck.ok) {
        return freshCheck;
      }

      const prevCfg = freshCheck.config ?? {};
      const prevListingPath = join(homeDir, "square-listing.json");
      const prevListing = existsSync(prevListingPath) ? JSON.parse(readFileSync(prevListingPath, "utf8")) : null;
      const monotonicIssuedAt = Math.max(
        Date.now(),
        (prevListing?.issuedAt ?? 0) + 1,
        (prevCfg.squareBinding?.lastIssuedAt ?? 0) + 1,
      );

      birthCertificate = existsSync(birthPath) ? JSON.parse(readFileSync(birthPath, "utf8")) : null;
      const listing = buildSignedSquareListing({
        uuaid: agentIdentity.uuaid,
        publicKeyHex: agentIdentity.publicKeyHex,
        seedHex: agentIdentity.seedHex,
        displayName: agentName,
        about: `Pillar-OS ${staged.verified.version} (${staged.verified.arch}) citizen`,
        carriers,
        issuedAt: monotonicIssuedAt,
      });
      writeFileSync(prevListingPath, `${JSON.stringify(listing, null, 2)}\n`, { mode: 0o600 });

      const updatedCfg = {
        ...prevCfg,
        squaresSeen: squaresSeen(prevCfg, squareUrl),
        uuaid: agentIdentity.uuaid,
        publicKeyHex: agentIdentity.publicKeyHex,
        carriers,
        squareBinding: squareUrl
          ? {
              squareUrl: squareUrl.replace(/\/+$/, ""),
              allowLoopbackInTests: Boolean(allowLoopbackInTests),
              expectListed: true,
              lastIssuedAt: listing.issuedAt,
              lastExpiresAt: listing.expiresAt,
            }
          : prevCfg.squareBinding ?? null,
      };
      writeFileSync(cfgPath, `${JSON.stringify(updatedCfg, null, 2)}\n`, { mode: 0o600 });
      committed = vault.commit(unlockSecret, { uuaid: agentIdentity.uuaid });
    }

    placeStewardFile(absState, homeDir);
    const listing = JSON.parse(readFileSync(join(homeDir, "square-listing.json"), "utf8"));

    // 5. Now that key is durably fsync'd on disk, publish Square listing + verify exact digest read-back (C9, R5)
    let squareReadBack = null;
    if (squareUrl) {
      squareReadBack = await publishAndVerifySquareListing({
        squareUrl,
        listing,
        permittedOrigins: effectivePermittedOrigins,
        allowProxyDnsForPinnedOrigins: allowProxyDns,
        allowLoopbackInTests,
      });
    }

    return {
      ok: true,
      firstBoot,
      uuaid: agentIdentity.uuaid,
      publicKeyHex: agentIdentity.publicKeyHex,
      birthday: birthCertificate?.birthday ?? agentIdentity.createdAt,
      imageSha256: staged.verified.imageSha256,
      stagedBootDir: staged.stagedBootDir,
      kernelCmdline: staged.verified.kernelCmdline,
      warnings: staged.verified.warnings ?? [],
      birthCertificate,
      soul: soulSummary,
      listing: squareUrl || consentDoc.publishesPublicSquareListing !== false ? listing : null,
      squareReadBack,
      vaultGeneration: committed.generation,
      vaultPath: committed.vaultPath,
      activeHomeDir: keepMounted ? homeDir : null,
      close: () => vault.closeAndWipeMount(),
    };
  } finally {
    if (!keepMounted) {
      vault.closeAndWipeMount();
    }
  }
}

/**
 * RedTeam C2, R5, R9 & V1 D3:
 * - Persists `consent-state.json` (`revoked: true`) AND marks the recorded custom `consentFilePath`
 *   as `revoked: true` even when `--consent-file` is omitted on `revoke`!
 * - Automatically withdraws from the bound `squareBinding.squareUrl` when `--square` is omitted,
 *   and sets `withdrawnUuaid` ONLY when a Square withdrawal actually succeeded!
 */
export async function revokePillarOs({
  stateDir,
  consentFilePath = null,
  squareUrl = null,
  passphraseFd = null,
  keyfilePath = null,
  allowLoopbackInTests = false,
}) {
  const absState = resolve(stateDir);
  mkdirSync(absState, { recursive: true, mode: 0o700 });
  const csPath = join(absState, "consent-state.json");
  const prevCs = existsSync(csPath) ? JSON.parse(readFileSync(csPath, "utf8")) : null;
  const candidateFiles = new Set(
    [
      consentFilePath ? resolve(consentFilePath) : null,
      prevCs?.consentFilePath ? resolve(prevCs.consentFilePath) : null,
      join(absState, "operator-consent.json"),
    ].filter(Boolean),
  );

  const revokedAt = new Date().toISOString();
  for (const cFile of candidateFiles) {
    if (existsSync(cFile)) {
      try {
        const doc = JSON.parse(readFileSync(cFile, "utf8"));
        doc.revoked = true;
        doc.revokedAt = revokedAt;
        writeAtomicFsync(cFile, Buffer.from(`${JSON.stringify(doc, null, 2)}\n`, "utf8"), 0o600);
      } catch {}
    }
  }
  writeAtomicFsync(
    csPath,
    Buffer.from(`${JSON.stringify({ ...(prevCs ?? {}), revoked: true, revokedAt }, null, 2)}\n`, "utf8"),
    0o600,
  );
  // V1 F3 / RedTeam-2 G2 + H1: delete the plaintext log AFTER the consent is marked revoked (see mesh-inbox.mjs).
  deleteMeshInbox(absState);

  let withdrawnUuaid = null;
  let squareWithdrawn = false;
  const vaultPath = join(absState, "home.vault.enc");
  if (existsSync(vaultPath)) {
    const vault = new EncryptedHomeVault({
      vaultPath,
      mountDir: join(absState, "active-revoke-home"),
    });
    if (vault.isTombstoned()) {
      let tb = null;
      try {
        tb = JSON.parse(readFileSync(vault.tombstonePath, "utf8"));
      } catch {}
      const alreadyWithdrawn = Boolean(tb?.withdrawal);
      if (squareUrl || !alreadyWithdrawn) {
        return {
          ok: false,
          code: "REVOKE_SQUARE_WITHDRAW_FAILED",
          revoked: true,
          squareWithdrawn: false,
          listingMayRemainPublic: true,
          withdrawnUuaid: null,
          consentStatePath: csPath,
          reason: "Local consent was revoked, but this home is tombstoned and could not sign a new Square withdrawal.",
        };
      }
    } else {
      let secret;
      let opened;
      try {
        secret = resolveHomeUnlockSecret({ stateDir: absState, keyfilePath, passphraseFd });
        opened = vault.open(secret);
      } catch (err) {
        vault.closeAndWipeMount();
        return {
          ok: false,
          code: "REVOKE_UNLOCK_REQUIRED_FOR_WITHDRAW",
          revoked: true,
          squareWithdrawn: false,
          listingMayRemainPublic: true,
          withdrawnUuaid: null,
          consentStatePath: csPath,
          reason: `Local consent was revoked, but the home could not be unlocked to withdraw any public Square listing: ${err?.message ?? err}`,
        };
      }
      try {
        const kcPath = join(opened.mountDir, "pillar", "keychain.json");
        const cfgPath = join(opened.mountDir, "pillar", "config.json");
        const listingPath = join(opened.mountDir, "square-listing.json");
        const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
        const prevListing = existsSync(listingPath) ? JSON.parse(readFileSync(listingPath, "utf8")) : null;
        const targets = squaresSeen(cfg, squareUrl);
        const effectiveLoopback = allowLoopbackInTests || Boolean(cfg.squareBinding?.allowLoopbackInTests);

        if (existsSync(kcPath) && (targets.length || cfg.agentnetDirectories?.length)) {
          const loaded = new Keychain(kcPath).load({ passphrase: secret });
          const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
          const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
          const issuedAt = Math.max(
            Date.now(),
            (prevListing?.issuedAt ?? 0) + 1,
            (cfg.squareBinding?.lastIssuedAt ?? 0) + 1,
          );
          const withdrawal = buildSignedSquareWithdrawal({
            uuaid: loaded.uuaid,
            publicKeyHex: loaded.publicKeyHex,
            seedHex,
            issuedAt,
          });
          const failed = [];
          for (const targetSquare of targets) {
            try {
              await withdrawSquareListing({
                squareUrl: targetSquare,
                withdrawal,
                permittedOrigins: [new URL(targetSquare).origin],
                allowLoopbackInTests: effectiveLoopback,
              });
              withdrawnUuaid = loaded.uuaid;
              squareWithdrawn = true;
            } catch (err) {
              failed.push({
                url: targetSquare,
                reason: `public Square listing at ${targetSquare} could not be withdrawn: ${err?.message ?? err}`,
              });
            }
          }
          for (const directoryApi of cfg.agentnetDirectories ?? []) {
            try {
              const dirLoopback = effectiveLoopback || Boolean(cfg.agentnetAllowLoopback);
              const dirOrigin = new URL(directoryApi).origin;
              const mini = createAgentNetMiniBrowser({
                directoryApiOrigin: directoryApi,
                permittedOrigins: [dirOrigin],
                allowLoopbackInTests: dirLoopback,
                fetchImpl: async (url, init) =>
                  egressSafeFetch(String(url), init, {
                    permittedOrigins: [dirOrigin],
                    allowLoopbackInTests: dirLoopback,
                  }),
              });
              await mini.publishListing({
                identity: { uuaid: loaded.uuaid, publicKeyHex: loaded.publicKeyHex, seedHex },
                visibility: "removed",
              });
              withdrawnUuaid = loaded.uuaid;
            } catch (err) {
              failed.push({
                url: directoryApi,
                reason: `AgentNet listing at ${directoryApi} could not be removed: ${err?.message ?? err}`,
              });
            }
          }
          if (failed.length) {
            return {
              ok: false,
              code: failed.some((x) => targets.includes(x.url))
                ? "REVOKE_SQUARE_WITHDRAW_FAILED"
                : "REVOKE_AGENTNET_WITHDRAW_FAILED",
              revoked: true,
              squareWithdrawn: false,
              listingMayRemainPublic: true,
              uuaid: loaded.uuaid,
              squareUrl: failed[0].url,
              failedUrls: failed.map((x) => x.url),
              withdrawnUuaid: null,
              consentStatePath: csPath,
              reason: `Local consent was revoked, but ${failed.map((x) => x.reason).join("; ")}`,
            };
          }
        }
      } finally {
        vault.closeAndWipeMount();
      }
    }
  }

  if (existsSync(join(absState, "vault-disk.img"))) {
    return {
      ok: false,
      code: "REVOKE_VM_HOME_NOT_OPENED",
      revoked: true,
      squareWithdrawn,
      listingMayRemainPublic: true,
      withdrawnUuaid,
      consentStatePath: csPath,
      reason: "Local consent was revoked. The VM agent's home is inside vault-disk.img, so a listing that it published was not withdrawn.",
    };
  }

  return {
    ok: true,
    revoked: true,
    squareWithdrawn,
    listingMayRemainPublic: false,
    withdrawnUuaid,
    consentStatePath: csPath,
  };
}

/**
 * RedTeam N2: Explicit owner command to re-list an active non-retired agent after its 7-day
 * Square listing expired naturally or after a Square restarted with an empty database.
 */
export async function relistPillarOsOnSquare({
  stateDir,
  squareUrl,
  agentName = "pillar-citizen",
  carriers = [],
  passphraseFd = null,
  keyfilePath = null,
  allowLoopbackInTests = false,
}) {
  if (!squareUrl) throw new Error("squareUrl is required to relist on Square");
  const absState = resolve(stateDir);
  const csPath = join(absState, "consent-state.json");
  if (existsSync(csPath)) {
    const cs = JSON.parse(readFileSync(csPath, "utf8"));
    if (cs.revoked === true) {
      throw new Error("CONSENT_REVOKED: Cannot relist a revoked Pillar-OS stateDir");
    }
  }
  const recorded = existsSync(csPath) ? JSON.parse(readFileSync(csPath, "utf8")).consentFilePath : null;
  const consentPath = [recorded, join(absState, "operator-consent.json")].find((p) => p && existsSync(p));
  const consent = consentPath ? JSON.parse(readFileSync(consentPath, "utf8")) : {};
  if (consent.publishesPublicSquareListing === false) {
    throw new Error("CONSENT_FORBIDS_SQUARE_LISTING: Operator consent explicitly forbids publishing a public Square listing");
  }
  const permittedOrigins = Array.isArray(consent.permittedNetworkOrigins) ? consent.permittedNetworkOrigins : null;
  const secret = resolveHomeUnlockSecret({ stateDir: absState, keyfilePath, passphraseFd });
  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-relist-home"),
  });
  const opened = vault.open(secret);
  try {
    assertSoulActive(opened.mountDir, "square-relist");
    const loaded = new Keychain(join(opened.mountDir, "pillar", "keychain.json")).load({ passphrase: secret });
    const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
    const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
    const cfgPath = join(opened.mountDir, "pillar", "config.json");
    const prevCfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
    const lPath = join(opened.mountDir, "square-listing.json");
    const prevListing = existsSync(lPath) ? JSON.parse(readFileSync(lPath, "utf8")) : null;
    const effectiveAllowLoopback = allowLoopbackInTests || Boolean(prevCfg.squareBinding?.allowLoopbackInTests);
    await assertPermittedEgressUrl(squareUrl, {
      permittedOrigins,
      allowLoopbackInTests: effectiveAllowLoopback,
    });
    const issuedAt = Math.max(
      Date.now(),
      (prevListing?.issuedAt ?? 0) + 1,
      (prevCfg.squareBinding?.lastIssuedAt ?? 0) + 1,
    );
    const listing = buildSignedSquareListing({
      uuaid: loaded.uuaid,
      publicKeyHex: loaded.publicKeyHex,
      seedHex,
      displayName: prevListing?.displayName ?? agentName,
      about: prevListing?.about ?? "Pillar-OS citizen",
      carriers: carriers.length ? carriers : prevCfg.carriers ?? [],
      issuedAt,
    });
    // F3 / G1: Persist the new listing & lastIssuedAt high-water mark to home.vault.enc BEFORE network POST
    // so a transient read-back failure never causes checkRemoteGeneration() to see a "newer" remote body and tombstone the agent!
    writeFileSync(lPath, `${JSON.stringify(listing, null, 2)}\n`, { mode: 0o600 });
    const cleanSquareUrl = squareUrl.replace(/\/+$/, "");
    const alreadyBoundSameSquare =
      prevCfg.squareBinding &&
      prevCfg.squareBinding.squareUrl === cleanSquareUrl &&
      prevCfg.squareBinding.expectListed === true;
    const seen = squaresSeen(prevCfg, cleanSquareUrl);
    const markedCfg = {
      ...prevCfg,
      squaresSeen: seen,
      uuaid: loaded.uuaid,
      publicKeyHex: loaded.publicKeyHex,
      squareBinding: prevCfg.squareBinding
        ? { ...prevCfg.squareBinding, lastIssuedAt: listing.issuedAt, lastExpiresAt: listing.expiresAt }
        : prevCfg.squareBinding ?? null,
    };
    writeFileSync(cfgPath, `${JSON.stringify(markedCfg, null, 2)}\n`, { mode: 0o600 });
    let committed = vault.commit(secret, { uuaid: loaded.uuaid });

    const readBack = await publishAndVerifySquareListing({
      squareUrl,
      listing,
      permittedOrigins,
      allowLoopbackInTests: effectiveAllowLoopback,
    });

    if (!alreadyBoundSameSquare) {
      writeFileSync(
        cfgPath,
        `${JSON.stringify(
          {
            ...prevCfg,
            squaresSeen: seen,
            uuaid: loaded.uuaid,
            publicKeyHex: loaded.publicKeyHex,
            squareBinding: {
              squareUrl: cleanSquareUrl,
              allowLoopbackInTests: effectiveAllowLoopback,
              expectListed: true,
              lastIssuedAt: listing.issuedAt,
              lastExpiresAt: listing.expiresAt,
            },
          },
          null,
          2,
        )}\n`,
        { mode: 0o600 },
      );
      committed = vault.commit(secret, { uuaid: loaded.uuaid });
    }
    return { ok: true, uuaid: loaded.uuaid, listing, squareReadBack: readBack, vaultGeneration: committed.generation };
  } finally {
    vault.closeAndWipeMount();
  }
}
