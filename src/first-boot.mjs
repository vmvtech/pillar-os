/**
 * first-boot.mjs — Pillar-OS Symlink-Safe TOCTOU-Free Staged Boot, Real Operator
 * Consent Scope Enforcement (`publishesPublicSquareListing` & `permittedNetworkOrigins`),
 * Persistent Release-Floor & Revocation State, Vault-Committed Square Binding for
 * Offline Backup Retirement Detection, and Canonical `@uuaid/agent-commons` 1.2.0
 * Square Publish + Read-Back + Withdrawal (RedTeam C1..C9, R1, R3, R5, R9).
 */
import { createAgentNetMiniBrowser } from "./agentnet-browser.mjs";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { Keychain, NEW_IDENTITY_NAMESPACE } from "@uuaid/pillar";
import { mintNamespace } from "./crypto.mjs";
import { deleteMeshInbox } from "./mesh-inbox.mjs";
import { EncryptedHomeVault, resolveHomeUnlockSecret, sweepDeadVaultMounts, writeAtomicFsync } from "./encrypted-home.mjs";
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
import { prepareBirthReading } from "./newborn-home.mjs";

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

function writeHomeIdentityMarker(absState, { uuaid, publicKeyHex, lineageSubjectUuaid = null }) {
  if (!uuaid || !publicKeyHex) return;
  writeAtomicFsync(
    join(absState, "home-identity.json"),
    Buffer.from(
      `${JSON.stringify(
        {
          v: "pillar-os/home-identity/1",
          uuaid,
          ...(lineageSubjectUuaid ? { lineageSubjectUuaid } : {}),
          publicKeyHex,
          savedAt: new Date().toISOString(),
        },
        null,
        2,
      )}\n`,
      "utf8",
    ),
    0o600,
  );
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
  expectedPublicKeyHex = null,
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
      return {
        ok: false,
        code: "CONSENT_REVOKED",
        rollbackChecked: false,
        tombstoneWritten: false,
        reason: `Consent for ${absState} was revoked`,
      };
    }
    recordedConsentPath = cs.consentFilePath ?? null;
  }
  const activeConsentPath = [recordedConsentPath, join(absState, "operator-consent.json")].find((p) => p && existsSync(p));
  const activeConsent = activeConsentPath ? JSON.parse(readFileSync(activeConsentPath, "utf8")) : {};
  const effectivePermittedOrigins = Array.isArray(activeConsent.permittedNetworkOrigins)
    ? activeConsent.permittedNetworkOrigins
    : null;
  const allowProxyDns = activeConsent.allowProxyDnsForPinnedOrigins !== false;

  const cfgPath = join(homeDir, "pillar", "config.json");
  const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};

  assertSoulActive(homeDir, actionName, {
    expectedPublicKeyHex: expectedPublicKeyHex ?? cfg.publicKeyHex ?? null,
    expectedUuaid: uuaid ?? cfg.uuaid ?? null,
    lineageSubjectUuaid: cfg.lineageSubjectUuaid ?? null,
  });

  const binding = cfg.squareBinding ?? null;
  const effectiveSquareUrl = explicitSquareUrl ?? binding?.squareUrl ?? null;
  const effectiveAllowLoopback = allowLoopbackInTests || Boolean(binding?.allowLoopbackInTests);
  const expectListed = Boolean(binding?.expectListed);

  let rollbackChecked = false;
  let remoteCheckSkippedReason = effectiveSquareUrl ? null : "no-square-configured";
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
    rollbackChecked = Boolean(genCheck.remoteChecked);
    remoteCheckSkippedReason = genCheck.skippedReason ?? null;
    if (!genCheck.ok) {
      let tombstoneWritten = false;
      let tombstoneError = null;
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
          tombstoneWritten = true;
        } catch (tbErr) {
          tombstoneError = String(tbErr?.message ?? tbErr);
        }
      }
      return {
        ...genCheck,
        rollbackChecked,
        tombstoneWritten,
        ...(tombstoneError ? { tombstoneError } : {}),
      };
    }
  }

  return {
    ok: true,
    config: cfg,
    rollbackChecked,
    tombstoneWritten: false,
    ...(remoteCheckSkippedReason ? { remoteCheckSkippedReason } : {}),
  };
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
  allowReplaceMissingHome = false,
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

  // 3. SC-8: Refuse silent replacement identity birth when home.vault.enc is missing from a previously initialized stateDir!
  const vaultFile = join(absState, "home.vault.enc");
  const tombstoneFile = join(absState, "home.vault.enc.tombstone.json");
  const identityMarkerFile = join(absState, "home-identity.json");
  const stewardFile = join(absState, "host-steward-guardian.json");
  const defaultWakeKeyFile = join(absState, "host-wake.key");
  if (!allowReplaceMissingHome && !existsSync(vaultFile) && !existsSync(tombstoneFile)) {
    const staleWakeKey =
      !keyfilePath &&
      (passphraseFd === null || passphraseFd === undefined) &&
      existsSync(defaultWakeKeyFile) &&
      Date.now() - Number(statSync(defaultWakeKeyFile).mtimeMs ?? 0) > 60_000;
    if (existsSync(identityMarkerFile) || existsSync(stewardFile) || staleWakeKey) {
      let priorUuaid = null;
      try {
        if (existsSync(identityMarkerFile)) {
          priorUuaid = JSON.parse(readFileSync(identityMarkerFile, "utf8"))?.uuaid ?? null;
        }
      } catch {}
      return {
        ok: false,
        code: "HOME_VAULT_MISSING",
        priorUuaid,
        reason: `Encrypted home (${vaultFile}) is missing while prior identity/unlock artifacts exist in ${absState}; refusing to mint a replacement identity without operator confirmation (--confirm-new-identity).`,
      };
    }
  }

  // Unlock Encrypted Writable Home (`home.vault.enc`, scrypt N=131072 + AES-256-GCM)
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
        birthMemory: await prepareBirthReading(homeDir, agentIdentity),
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
        expectedPublicKeyHex: agentIdentity.publicKeyHex,
        explicitSquareUrl: null,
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

      // SC-2: Check a newly supplied Square registry BEFORE committing or publishing!
      if (squareUrl) {
        const cleanNewSquare = squareUrl.replace(/\/+$/, "");
        if (cleanNewSquare !== (prevCfg.squareBinding?.squareUrl ?? null)) {
          const targetGenCheck = await checkRemoteGeneration({
            squareUrl: cleanNewSquare,
            uuaid: agentIdentity.uuaid,
            localGeneration: vault.generation,
            localLastIssuedAt: prevListing?.issuedAt ?? prevCfg.squareBinding?.lastIssuedAt ?? 0,
            expectListed: Boolean(prevCfg.squareBinding && prevCfg.squaresSeen?.includes(cleanNewSquare)),
            requireSource: false,
            permittedOrigins: effectivePermittedOrigins,
            allowProxyDnsForPinnedOrigins: allowProxyDns,
            allowLoopbackInTests,
          });
          if (targetGenCheck.remoteChecked !== true) {
            return {
              ok: false,
              code: "GENERATION_SOURCE_UNREACHABLE",
              rollbackChecked: false,
              tombstoneWritten: false,
              reason: `Could not verify generation freshness against ${cleanNewSquare}: ${targetGenCheck.skippedReason ?? "unreachable"}`,
            };
          }
          if (!targetGenCheck.ok) {
            let tombstoneWritten = false;
            let tombstoneError = null;
            if (targetGenCheck.code === "STALE_OR_RETIRED_GENERATION" && targetGenCheck.higherRemoteGeneration === true) {
              try {
                writeAtomicFsync(
                  vault.tombstonePath,
                  Buffer.from(
                    `${JSON.stringify({ v: "pillar-os/remote-retirement-tombstone/1", uuaid: agentIdentity.uuaid, reason: targetGenCheck.reason, createdAt: new Date().toISOString() }, null, 2)}\n`,
                    "utf8",
                  ),
                  0o600,
                );
                tombstoneWritten = true;
              } catch (tbErr) {
                tombstoneError = String(tbErr?.message ?? tbErr);
              }
            }
            return {
              ...targetGenCheck,
              rollbackChecked: Boolean(targetGenCheck.remoteChecked),
              tombstoneWritten,
              ...(tombstoneError ? { tombstoneError } : {}),
            };
          }
        }
      }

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
    const savedCfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
    writeHomeIdentityMarker(absState, {
      uuaid: agentIdentity.uuaid,
      publicKeyHex: agentIdentity.publicKeyHex,
      lineageSubjectUuaid: savedCfg.lineageSubjectUuaid ?? null,
    });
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
  sweepDeadVaultMounts(absState);
  const csPath = join(absState, "consent-state.json");
  let prevCs = null;
  let consentStateCorrupt = false;
  let consentStateParseError = null;
  if (existsSync(csPath)) {
    try {
      prevCs = JSON.parse(readFileSync(csPath, "utf8"));
    } catch (csErr) {
      consentStateCorrupt = true;
      consentStateParseError = `Damaged consent-state.json was overwritten during revoke: ${csErr?.message ?? csErr}`;
      prevCs = null;
    }
  }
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
      } catch {
        try {
          writeAtomicFsync(
            cFile,
            Buffer.from(`${JSON.stringify({ revoked: true, revokedAt, previousCorrupt: true }, null, 2)}\n`, "utf8"),
            0o600,
          );
        } catch {}
      }
    }
  }
  writeAtomicFsync(
    csPath,
    Buffer.from(
      `${JSON.stringify(
        {
          ...(prevCs && typeof prevCs === "object" && !Array.isArray(prevCs) ? prevCs : {}),
          revoked: true,
          revokedAt,
          ...(consentStateCorrupt ? { previousCorrupt: true } : {}),
        },
        null,
        2,
      )}\n`,
      "utf8",
    ),
    0o600,
  );
  // V1 F3 / RedTeam-2 G2 + H1: delete the plaintext log AFTER the consent is marked revoked (see mesh-inbox.mjs).
  const inboxDeleted = deleteMeshInbox(absState);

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
      const alreadyWithdrawn = Boolean(tb?.withdrawal) || tb?.noRemoteListings === true;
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
        opened = vault.open(secret, { allowRevoked: true });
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

        let loadedUuaid = opened.uuaid ?? cfg.uuaid ?? null;
        let lastWithdrawal = null;
        if (existsSync(kcPath) && (targets.length || cfg.agentnetDirectories?.length)) {
          const loaded = new Keychain(kcPath).load({ passphrase: secret });
          loadedUuaid = loaded.uuaid;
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
          lastWithdrawal = withdrawal;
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
              ...(consentStateCorrupt ? { consentStateCorrupt: true, warning: consentStateParseError } : {}),
              reason: `Local consent was revoked, but ${failed.map((x) => x.reason).join("; ")}`,
            };
          }
        }
        // SC-6: Seal internal revocation marker INSIDE `home.vault.enc` so a copied vault + unlock key refuses to wake elsewhere!
        if (existsSync(kcPath)) {
          mkdirSync(join(opened.mountDir, "pillar"), { recursive: true, mode: 0o700 });
          writeFileSync(
            join(opened.mountDir, "pillar", "revoked.json"),
            `${JSON.stringify(
              {
                v: "pillar-os/home-revoked/1",
                uuaid: loadedUuaid,
                revokedAt,
              },
              null,
              2,
            )}\n`,
            { mode: 0o600 },
          );
          vault.commit(secret, { uuaid: loadedUuaid });
          writeAtomicFsync(
            vault.tombstonePath,
            Buffer.from(
              `${JSON.stringify(
                {
                  v: "pillar-os/revocation-tombstone/1",
                  uuaid: loadedUuaid,
                  withdrawal: lastWithdrawal,
                  noRemoteListings: !targets.length && !(cfg.agentnetDirectories?.length),
                  createdAt: revokedAt,
                },
                null,
                2,
              )}\n`,
              "utf8",
            ),
            0o600,
          );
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

  if (!inboxDeleted && existsSync(join(absState, "mesh-inbox.jsonl"))) {
    return {
      ok: false,
      code: "REVOKE_MESH_INBOX_DELETE_FAILED",
      revoked: true,
      squareWithdrawn,
      listingMayRemainPublic: false,
      withdrawnUuaid,
      consentStatePath: csPath,
      ...(consentStateCorrupt ? { consentStateCorrupt: true, warning: consentStateParseError } : {}),
      reason: "Local consent was revoked, but plaintext mesh-inbox.jsonl could not be deleted.",
    };
  }

  return {
    ok: true,
    revoked: true,
    squareWithdrawn,
    listingMayRemainPublic: false,
    withdrawnUuaid,
    consentStatePath: csPath,
    ...(consentStateCorrupt ? { consentStateCorrupt: true, warning: consentStateParseError } : {}),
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
  confirmMissingListing = false,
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
  const allowProxyDns = consent.allowProxyDnsForPinnedOrigins !== false;
  const secret = resolveHomeUnlockSecret({ stateDir: absState, keyfilePath, passphraseFd });
  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-relist-home"),
  });
  const opened = vault.open(secret);
  try {
    const loaded = new Keychain(join(opened.mountDir, "pillar", "keychain.json")).load({ passphrase: secret });
    const privDer = loaded.privateKey.export({ type: "pkcs8", format: "der" });
    const seedHex = Buffer.from(privDer.subarray(privDer.length - 32)).toString("hex");
    const cfgPath = join(opened.mountDir, "pillar", "config.json");
    const prevCfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
    assertSoulActive(opened.mountDir, "square-relist", {
      expectedPublicKeyHex: loaded.publicKeyHex,
      expectedUuaid: loaded.uuaid,
      lineageSubjectUuaid: prevCfg.lineageSubjectUuaid ?? null,
    });
    const lPath = join(opened.mountDir, "square-listing.json");
    const prevListing = existsSync(lPath) ? JSON.parse(readFileSync(lPath, "utf8")) : null;
    const effectiveAllowLoopback = allowLoopbackInTests || Boolean(prevCfg.squareBinding?.allowLoopbackInTests);
    await assertPermittedEgressUrl(squareUrl, {
      permittedOrigins,
      allowProxyDnsForPinnedOrigins: allowProxyDns,
      allowLoopbackInTests: effectiveAllowLoopback,
    });

    // SC-1: Check remote generation freshness on BOTH bound and target Square registries BEFORE saving/relisting!
    const cleanSquareUrl = squareUrl.replace(/\/+$/, "");
    const boundSquareUrl = prevCfg.squareBinding?.squareUrl ? prevCfg.squareBinding.squareUrl.replace(/\/+$/, "") : null;
    const localHighWater = Math.max(prevListing?.issuedAt ?? 0, prevCfg.squareBinding?.lastIssuedAt ?? 0);
    const checkTargets = [...new Set([boundSquareUrl, cleanSquareUrl].filter(Boolean))];
    for (const checkUrl of checkTargets) {
      const wasPreviouslyListedHere =
        (boundSquareUrl === checkUrl && Boolean(prevCfg.squareBinding?.expectListed)) ||
        Boolean(prevCfg.squareBinding && prevCfg.squaresSeen?.includes(checkUrl));
      const genCheck = await checkRemoteGeneration({
        squareUrl: checkUrl,
        uuaid: loaded.uuaid,
        localGeneration: vault.generation,
        localLastIssuedAt: localHighWater > 0 ? localHighWater : null,
        expectListed: false,
        requireSource: false,
        permittedOrigins,
        allowProxyDnsForPinnedOrigins: allowProxyDns,
        allowLoopbackInTests: effectiveAllowLoopback,
      });
      if (genCheck.remoteChecked !== true && (checkUrl === cleanSquareUrl || wasPreviouslyListedHere)) {
        throw new Error(
          `GENERATION_SOURCE_UNREACHABLE: Could not verify generation freshness against ${checkUrl}: ${genCheck.skippedReason ?? "unreachable"}`,
        );
      }
      if (!genCheck.ok) {
        if (genCheck.code === "STALE_OR_RETIRED_GENERATION" && genCheck.higherRemoteGeneration === true) {
          try {
            writeAtomicFsync(
              vault.tombstonePath,
              Buffer.from(
                `${JSON.stringify({ v: "pillar-os/remote-retirement-tombstone/1", uuaid: loaded.uuaid, reason: genCheck.reason, createdAt: new Date().toISOString() }, null, 2)}\n`,
                "utf8",
              ),
              0o600,
            );
          } catch {}
        }
        throw new Error(`${genCheck.code}: ${genCheck.reason}`);
      }
      if (genCheck.notListed === true && wasPreviouslyListedHere && confirmMissingListing !== true) {
        throw new Error(
          `RELIST_CONFIRM_MISSING_REQUIRED: Identity ${loaded.uuaid} is missing on previously bound Square ${checkUrl} (expired or withdrawn); pass confirmMissingListing: true (--confirm-missing) to confirm relisting.`,
        );
      }
    }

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
