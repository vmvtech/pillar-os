/**
 * propagation.mjs — Operator-Gated Pre-Accepted Virgin Re-mail (RedTeam C1.2, C3, R9, R14),
 * State-Only Post-Quantum Guardian Rescue + Enrolled-Guardian Receipt Check +
 * Withdrawal-Ordered Retirement + Self-Certifying Fresh-Key SOUL-1 Revival (RedTeam C4, R2, R3, R7, R12),
 * and Release-Floor + Signed-Statement Anti-Rollback A/B OTA Updates (RedTeam C8, R10).
 */
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import {
  fetchAndDecryptBlob,
  Keychain,
  keyDerivedUuaidFor,
  NEW_IDENTITY_NAMESPACE,
  prepareBlobSend,
} from "@uuaid/pillar";
import { makeTombstone, verifyTombstones } from "@uuaid/ember";
import {
  generateEd25519KeyPair,
  inMemoryKeychain,
  jcs,
  keyPairFromSeedHex,
  openGuardianBundle,
  resolveSignerIdentity,
  sealForGuardian,
  sha256Hex,
  signDomainDoc,
  verifyAgentKeyBinding,
  verifyDomainDoc,
} from "./crypto.mjs";
import {
  EncryptedHomeVault,
  MAX_RESCUE_SNAPSHOT_BYTES,
  resolveHomeUnlockSecret,
  sweepDeadVaultMounts,
  writeAtomicFsync,
} from "./encrypted-home.mjs";
import {
  scanForBakedKeys,
  validateOperatorConsentDoc,
  verifyReleaseStatement,
  verifySelfManifest,
  verifySelfManifestSync,
} from "./manifest.mjs";
import {
  buildSignedGenerationRecord,
  buildSignedSquareWithdrawal,
  publishGenerationRecord,
} from "./square.mjs";
import { assertActiveVaultAndRemoteFreshness, loadPersistedReleaseFloor } from "./first-boot.mjs";
import { assertSoulActive, createSoulCheckpoint, loadSoulChain, rotateSoulIdentityKey } from "./citizen.mjs";
import { verifyCheckpoint, verifyChain } from "./vendor/soul/index.mjs";

export const REMAIL_ACCEPT_DOMAIN = "pillar-os/remail-accept/1";
export const REMAIL_ENVELOPE_DOMAIN = "pillar-os/remail/1";
export const RESCUE_PACK_DOMAIN = "pillar-os/rescue-pack/1";
export const RESCUE_RECEIPT_DOMAIN = "pillar-os/rescue-receipt/1";
export const MAX_REMAILS_PER_24H = 2;
export const DEFAULT_RESCUE_BLOB_TTL_MS = 7 * 86_400_000;

export function createRecipientRemailAcceptance({
  recipientIdentity,
  allowedSenderUuaid,
  maxImageSha256 = null,
  issuedAt = Date.now(),
  expiresAt = issuedAt + 86_400_000,
}) {
  if (!verifyAgentKeyBinding(recipientIdentity.uuaid, recipientIdentity.publicKeyHex).ok) {
    throw new Error("Invalid recipient identity binding");
  }
  const body = {
    v: REMAIL_ACCEPT_DOMAIN,
    recipientUuaid: recipientIdentity.uuaid,
    recipientPublicKey: recipientIdentity.publicKeyHex,
    allowedSenderUuaid,
    ...(maxImageSha256 ? { imageSha256: maxImageSha256 } : {}),
    issuedAt,
    expiresAt,
  };
  const signature = signDomainDoc(REMAIL_ACCEPT_DOMAIN, body, recipientIdentity);
  return { ...body, signature };
}

export function verifyRecipientRemailAcceptance(doc, { senderUuaid, recipientUuaid, imageSha256 = null, now = Date.now() } = {}) {
  if (!doc || doc.v !== REMAIL_ACCEPT_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyAgentKeyBinding(doc.recipientUuaid, doc.recipientPublicKey).ok) return { ok: false, reason: "bad-recipient-key" };
  if (recipientUuaid && doc.recipientUuaid !== recipientUuaid) return { ok: false, reason: "recipient-mismatch" };
  if (senderUuaid && doc.allowedSenderUuaid !== senderUuaid) return { ok: false, reason: "sender-not-accepted" };
  if (doc.imageSha256 && imageSha256 && doc.imageSha256 !== imageSha256) return { ok: false, reason: "image-hash-mismatch" };
  if (!Number.isInteger(doc.expiresAt) || now >= doc.expiresAt) return { ok: false, reason: "acceptance-expired" };
  const { signature, ...body } = doc;
  if (!verifyDomainDoc(REMAIL_ACCEPT_DOMAIN, body, doc.recipientPublicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true };
}

export async function remailVirginBody({
  imageDir,
  stateDir,
  unlockSecret,
  senderIdentity,
  recipientUuaid,
  recipientAcceptance,
  operatorInitiated = false,
  blobStore,
  trustedReleaseKeys,
  releaseStatement = null,
  now = Date.now(),
}) {
  if (operatorInitiated !== true) {
    throw new Error("REMAIL_OPERATOR_REQUIRED: Only the host operator can initiate remail (never inbox, jobs, timers, or brain)");
  }
  const absImage = resolve(imageDir);
  const absState = resolve(stateDir);
  if (absState.startsWith(`${absImage}/`) || absImage.startsWith(`${absState}/`) || absState === absImage) {
    throw new Error("REMAIL_BOUNDARY_VIOLATION: imageDir and stateDir must be strictly disjoint");
  }
  if (!verifyAgentKeyBinding(senderIdentity.uuaid, senderIdentity.publicKeyHex).ok) {
    throw new Error("Invalid sender identity binding");
  }
  if (recipientUuaid === senderIdentity.uuaid) {
    throw new Error("REMAIL_SELF_FORBIDDEN: Cannot remail to oneself");
  }

  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-remail-check"),
  });
  const opened = vault.open(unlockSecret);
  let manifest;
  let verified;
  try {
    const fresh = await assertActiveVaultAndRemoteFreshness({
      stateDir: absState,
      homeDir: opened.mountDir,
      vault,
      uuaid: senderIdentity.uuaid,
      actionName: "remail",
    });
    if (!fresh.ok) {
      throw new Error(`${fresh.code}: ${fresh.reason}`);
    }

    const ledgerPath = join(opened.mountDir, "remail-ledger.json");
    const history = existsSync(ledgerPath) ? JSON.parse(readFileSync(ledgerPath, "utf8")) : [];
    const recent = history.filter((ts) => Number.isFinite(ts) && now - ts < 86_400_000);
    if (recent.length >= MAX_REMAILS_PER_24H) {
      throw new Error(`REMAIL_RATE_LIMIT: Exceeded ${MAX_REMAILS_PER_24H} remails per 24 hours`);
    }

    const keyScan = scanForBakedKeys(absImage);
    if (!keyScan.ok) {
      throw new Error(`REMAIL_BAKED_KEY_ABORT: Found forbidden key material in imageDir (${keyScan.findings[0]?.path})`);
    }
    manifest = JSON.parse(readFileSync(join(absImage, "manifest.json"), "utf8"));
    verified = await verifySelfManifest(manifest, absImage, {
      trustedReleaseKeys,
      releaseStatement,
      strictFileInventory: true,
      now,
    });
    if (!verified.ok) {
      throw new Error(`REMAIL_MANIFEST_INVALID: ${verified.code} (${verified.reason})`);
    }

    const acceptOk = verifyRecipientRemailAcceptance(recipientAcceptance, {
      senderUuaid: senderIdentity.uuaid,
      recipientUuaid,
      imageSha256: verified.imageSha256,
      now,
    });
    if (!acceptOk.ok) {
      throw new Error(`REMAIL_RECIPIENT_ACCEPTANCE_REQUIRED: ${acceptOk.reason}`);
    }

    recent.push(now);
    writeFileSync(ledgerPath, `${JSON.stringify(recent, null, 2)}\n`, { mode: 0o600 });
    vault.commit(unlockSecret, { uuaid: senderIdentity.uuaid });
  } finally {
    vault.closeAndWipeMount();
  }

  // Pack all permitted non-executable files (artifacts + release-statement.json if present)
  const files = {};
  const toPack = new Set([
    ...Object.values(manifest.artifacts).map((m) => m.path),
    ...Object.keys(manifest.permittedFiles ?? {}),
  ]);
  toPack.delete("manifest.json");

  for (const relPath of toPack) {
    if (/\.(?:mjs|js|sh|ts)$/i.test(relPath)) {
      throw new Error(`REMAIL_CODE_FORBIDDEN: Executable script '${relPath}' forbidden in mailed OS artifacts`);
    }
    const bytes = readFileSync(join(absImage, relPath));
    const expectedSha = manifest.permittedFiles?.[relPath];
    if (expectedSha && sha256Hex(bytes) !== expectedSha) {
      throw new Error(`File ${relPath} changed during remail read`);
    }
    files[relPath] = bytes.toString("base64");
  }
  const bundlePlain = Buffer.from(
    JSON.stringify({
      v: "pillar-os/virgin-image-bundle/1",
      manifest,
      files,
    }),
    "utf8",
  );

  const realKc = inMemoryKeychain(senderIdentity);
  const envelopeId = `env-remail-${now}-${sha256Hex(bundlePlain).slice(0, 12)}`;
  const prepared = await prepareBlobSend(realKc, {
    data: bundlePlain,
    envelopeId,
    recipient: recipientUuaid,
    store: blobStore,
    now,
  });

  const remailDoc = {
    v: REMAIL_ENVELOPE_DOMAIN,
    fromUuaid: senderIdentity.uuaid,
    fromPublicKey: senderIdentity.publicKeyHex,
    toUuaid: recipientUuaid,
    imageSha256: verified.imageSha256,
    osVersion: verified.version,
    buildSeq: verified.buildSeq,
    arch: verified.arch,
    manifest,
    blobRef: prepared.ref,
    sentAt: now,
  };
  const signature = signDomainDoc(REMAIL_ENVELOPE_DOMAIN, remailDoc, senderIdentity);
  return { ...remailDoc, signature };
}

/**
 * RedTeam R14 & V1 D6: Refuse non-empty `targetImageDir` BEFORE reading or deleting anything,
 * verify in a temporary staging folder first, and only move into place on full manifest pass!
 */
export async function receiveRemailedBody({
  remailEnvelope,
  blobStore,
  targetImageDir,
  trustedReleaseKeys,
  releaseStatement = null,
}) {
  const dest = resolve(targetImageDir);
  if (existsSync(dest)) {
    const lst = lstatSync(dest);
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      throw new Error(`TARGET_DIR_INVALID: ${dest} is not a regular directory`);
    }
    if (readdirSync(dest).length > 0) {
      throw new Error(`TARGET_DIR_NOT_EMPTY: Refusing to overwrite non-empty directory ${dest}`);
    }
  }

  if (!remailEnvelope || remailEnvelope.v !== REMAIL_ENVELOPE_DOMAIN) {
    throw new Error("Invalid remail envelope version");
  }
  const { signature, ...body } = remailEnvelope;
  if (!verifyAgentKeyBinding(body.fromUuaid, body.fromPublicKey).ok) {
    throw new Error("Invalid sender key->UUAID binding on remail envelope");
  }
  if (!verifyDomainDoc(REMAIL_ENVELOPE_DOMAIN, body, body.fromPublicKey, signature)) {
    throw new Error("Invalid sender Ed25519 signature on remail envelope");
  }
  if (body.blobRef?.recipient !== body.toUuaid || body.blobRef?.sender !== body.fromUuaid) {
    throw new Error("BlobRef sender/recipient mismatch on remail envelope");
  }

  const { data: plainBytes } = await fetchAndDecryptBlob({
    ref: body.blobRef,
    store: blobStore,
  });

  const parsed = JSON.parse(Buffer.from(plainBytes).toString("utf8"));
  if (!parsed || parsed.v !== "pillar-os/virgin-image-bundle/1" || !parsed.manifest) {
    throw new Error("Unexpected inner remail bundle format");
  }

  mkdirSync(dirname(dest), { recursive: true, mode: 0o700 });
  const stageTmp = `${dest}.tmp-recv-${process.pid}-${Date.now()}`;
  mkdirSync(stageTmp, { recursive: true, mode: 0o700 });

  try {
    writeFileSync(join(stageTmp, "manifest.json"), `${JSON.stringify(parsed.manifest, null, 2)}\n`, { mode: 0o400 });

    for (const [relPath, b64] of Object.entries(parsed.files ?? {})) {
      if (relPath.includes("..") || relPath.startsWith("/") || /\.(?:mjs|js|sh|ts)$/i.test(relPath)) {
        throw new Error(`Unsafe or executable path refused in received remail bundle: ${relPath}`);
      }
      const outPath = resolve(stageTmp, relPath);
      if (!outPath.startsWith(`${stageTmp}/`)) {
        throw new Error("Path escape in received remail bundle");
      }
      mkdirSync(dirname(outPath), { recursive: true, mode: 0o700 });
      writeFileSync(outPath, Buffer.from(b64, "base64"), { mode: 0o400 });
    }

    const verified = await verifySelfManifest(join(stageTmp, "manifest.json"), stageTmp, {
      trustedReleaseKeys,
      releaseStatement,
      strictFileInventory: true,
    });
    if (!verified.ok) {
      throw new Error(`Received OS image failed manifest verification (${verified.code}): ${verified.reason}`);
    }

    if (existsSync(dest)) {
      rmSync(dest, { recursive: false });
    }
    renameSync(stageTmp, dest);

    return {
      ok: true,
      booted: false,
      imageDir: dest,
      imageSha256: verified.imageSha256,
      version: verified.version,
      buildSeq: verified.buildSeq,
      arch: verified.arch,
    };
  } catch (err) {
    rmSync(stageTmp, { recursive: true, force: true });
    throw err;
  }
}

export async function initiateStateOnlyRescue({
  imageDir,
  stateDir,
  unlockSecret,
  agentIdentity,
  guardianUuaid,
  guardianPublicKeyHex,
  guardianPqAnnouncement,
  trustedReleaseKeys,
  releaseStatement = null,
  blobStore,
  blobTtlMs = DEFAULT_RESCUE_BLOB_TTL_MS,
  reason = "host-decommissioning",
}) {
  if (!guardianPqAnnouncement || typeof guardianPqAnnouncement !== "object") {
    throw new Error("PQ_REQUIRED: Rescue mode requires guardian signed ML-KEM-768 post-quantum announcement (mode=require)");
  }
  if (!verifyAgentKeyBinding(guardianUuaid, guardianPublicKeyHex).ok) {
    throw new Error("Guardian UUAID failed cryptographic key binding check");
  }
  if (guardianUuaid === agentIdentity.uuaid) {
    throw new Error("Cannot rescue-mail to oneself");
  }
  if (!Number.isInteger(blobTtlMs) || blobTtlMs <= 0) {
    throw new Error("Valid blobTtlMs required for rescue");
  }

  const absImage = resolve(imageDir);
  const absState = resolve(stateDir);
  const manifest = JSON.parse(readFileSync(join(absImage, "manifest.json"), "utf8"));
  const verifiedManifest = await verifySelfManifest(manifest, absImage, {
    trustedReleaseKeys,
    releaseStatement,
    strictFileInventory: true,
  });
  if (!verifiedManifest.ok) {
    throw new Error(`Cannot rescue with unverified OS manifest: ${verifiedManifest.reason}`);
  }

  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-home-rescue"),
  });
  const opened = vault.open(unlockSecret);

  try {
    const fresh = await assertActiveVaultAndRemoteFreshness({
      stateDir: absState,
      homeDir: opened.mountDir,
      vault,
      uuaid: agentIdentity.uuaid,
      actionName: "rescue",
    });
    if (!fresh.ok) {
      throw new Error(`${fresh.code}: ${fresh.reason}`);
    }

    const gPath = join(opened.mountDir, "soul", "guardians.json");
    const guardians = existsSync(gPath) ? JSON.parse(readFileSync(gPath, "utf8")) : [];
    const chain = loadSoulChain(opened.mountDir);
    const soulHead = chain[chain.length - 1];
    const isEnrolled =
      guardians.some((g) => g.uuaid === guardianUuaid && g.publicKey === guardianPublicKeyHex) ||
      soulHead.core.guardians.members.some((m) => m.uuaid === guardianUuaid && m.publicKey === guardianPublicKeyHex);
    if (!isEnrolled) {
      throw new Error(`RESCUE_UNENROLLED_GUARDIAN: ${guardianUuaid} is not an enrolled guardian of ${agentIdentity.uuaid}`);
    }

    const resolvedAgent = resolveSignerIdentity(agentIdentity);
    const soulCheckpoint = createSoulCheckpoint({ homeDir: opened.mountDir, agentIdentity: resolvedAgent });
    // RedTeam C4.1 & R7: STATE ONLY — strips keychain, pillar/* keys, ember/held-shares/*, and scans for agent seed!
    const stateOnlyBuf = vault.exportStateOnlySnapshotBuffer({
      forbiddenSeedHexes: [resolvedAgent.seedHex],
    });

    const rescuePayload = Buffer.from(
      JSON.stringify({
        v: RESCUE_PACK_DOMAIN,
        subjectUuaid: resolvedAgent.uuaid,
        subjectPublicKey: resolvedAgent.publicKeyHex,
        guardianUuaid,
        vaultGeneration: opened.generation,
        containsPrivateKeys: false,
        reason,
        packedAt: new Date().toISOString(),
        manifest,
        soulCheckpoint,
        soulChain: chain,
        stateSnapshotBase64: stateOnlyBuf.toString("base64"),
      }),
      "utf8",
    );
    if (rescuePayload.length > MAX_RESCUE_SNAPSHOT_BYTES) {
      throw new Error(`RESCUE_HOME_TOO_LARGE: Rescue payload (${rescuePayload.length} B) exceeds 50 MiB blob ceiling`);
    }

    const sealedBundle = sealForGuardian(rescuePayload, resolvedAgent, {
      guardianUuaid,
      guardianPublicKeyHex,
      guardianPqAnnouncement,
      aad: RESCUE_PACK_DOMAIN,
    });
    if (!sealedBundle.pqSealed) {
      throw new Error("PQ_REQUIRED: Bundle was not post-quantum sealed");
    }

    const realKc = inMemoryKeychain(resolvedAgent);
    const sealedBytes = Buffer.from(JSON.stringify(sealedBundle), "utf8");
    const envelopeId = `env-rescue-${Date.now()}-${sha256Hex(sealedBytes).slice(0, 12)}`;
    const prepared = await prepareBlobSend(realKc, {
      data: sealedBytes,
      envelopeId,
      recipient: guardianUuaid,
      ttlMs: blobTtlMs,
      store: blobStore,
    });

    const rescuePackSha256 = sha256Hex(sealedBytes);
    // RedTeam R12 & V1 D1: Persist chosen enrolled guardian so finalizeRescueRetirement rejects any stranger receipt!
    writeAtomicFsync(
      join(absState, "pending-rescue.json"),
      Buffer.from(
        `${JSON.stringify(
          {
            subjectUuaid: resolvedAgent.uuaid,
            guardianUuaid,
            guardianPublicKey: guardianPublicKeyHex.toLowerCase(),
            rescuePackSha256,
            initiatedAt: new Date().toISOString(),
          },
          null,
          2,
        )}\n`,
        "utf8",
      ),
      0o600,
    );

    return {
      ok: true,
      phase: "awaiting-guardian-receipt",
      subjectUuaid: resolvedAgent.uuaid,
      guardianUuaid,
      vaultGeneration: opened.generation,
      pqSealed: true,
      containsPrivateKeys: false,
      blobTtlMs,
      rescuePackSha256,
      blobRef: prepared.ref,
    };
  } finally {
    vault.closeAndWipeMount();
  }
}

export async function openAndAcknowledgeRescueAsGuardian({
  blobRef,
  blobStore,
  guardianIdentity,
  expectedSubjectUuaid,
  expectedSubjectPublicKeyHex,
}) {
  const resolvedGuardian = resolveSignerIdentity(guardianIdentity);
  if (blobRef?.recipient !== resolvedGuardian.uuaid || blobRef?.sender !== expectedSubjectUuaid) {
    throw new Error("Rescue blobRef sender/recipient mismatch");
  }
  const { data: sealedBytes } = await fetchAndDecryptBlob({
    ref: blobRef,
    store: blobStore,
  });
  const rescuePackSha256 = sha256Hex(sealedBytes);
  const sealedBundle = JSON.parse(Buffer.from(sealedBytes).toString("utf8"));
  if (!sealedBundle.pqSealed) {
    throw new Error("PQ_REQUIRED: Refusing non-PQ rescue bundle");
  }
  const opened = openGuardianBundle(sealedBundle, resolvedGuardian, {
    expectedSenderUuaid: expectedSubjectUuaid,
    expectedSenderPublicKey: expectedSubjectPublicKeyHex,
    aad: RESCUE_PACK_DOMAIN,
  });
  const pack = JSON.parse(opened.data.toString("utf8"));
  if (pack.v !== RESCUE_PACK_DOMAIN || pack.subjectUuaid !== expectedSubjectUuaid || pack.containsPrivateKeys !== false) {
    throw new Error("Malformed rescue pack or forbidden private key flag");
  }
  const cpOk = verifyCheckpoint(pack.soulCheckpoint, pack.soulChain);
  if (!cpOk.ok) throw new Error(`Rescue pack SOUL-1 checkpoint invalid: ${cpOk.reason}`);

  const stateSnapshot = JSON.parse(Buffer.from(pack.stateSnapshotBase64, "base64").toString("utf8"));
  if ("pillar/keychain.json" in (stateSnapshot.files ?? {})) {
    throw new Error("CRITICAL: Rescue pack contained private keychain; refusing");
  }

  const receiptBody = {
    v: RESCUE_RECEIPT_DOMAIN,
    subjectUuaid: pack.subjectUuaid,
    guardianUuaid: resolvedGuardian.uuaid,
    guardianPublicKey: resolvedGuardian.publicKeyHex,
    vaultGeneration: pack.vaultGeneration,
    rescuePackSha256,
    receivedAt: Date.now(),
  };
  const signature = signDomainDoc(RESCUE_RECEIPT_DOMAIN, receiptBody, resolvedGuardian.seedHex);
  const receipt = { ...receiptBody, signature };

  return {
    ok: true,
    receipt,
    pack,
    stateSnapshot,
  };
}

/**
 * RedTeam C4, R5, R12 & V1 D1:
 * - Verifies `guardianReceipt` is signed by an ENROLLED guardian of this soul (and matches `pending-rescue.json`
 *   when present) — a stranger's receipt NEVER retires the agent!
 * - Posts canonical `POST /v1/square/withdraw` (`agent-commons/square-withdraw/1`) to Square BEFORE
 *   writing the local tombstone, so any restored backup copy sees `404 not-listed` on Square and refuses to wake or sign!
 */
export async function finalizeRescueRetirement({
  stateDir,
  agentIdentity,
  guardianReceipt,
  expectedRescuePackSha256,
  squareUrl,
  unlockSecret = null,
  allowLoopbackInTests = false,
}) {
  if (!guardianReceipt || guardianReceipt.v !== RESCUE_RECEIPT_DOMAIN) {
    throw new Error("Missing or invalid guardian rescue receipt");
  }
  const { signature, ...rBody } = guardianReceipt;
  if (!verifyAgentKeyBinding(rBody.guardianUuaid, rBody.guardianPublicKey).ok) {
    throw new Error("Invalid guardian key binding on rescue receipt");
  }
  if (!verifyDomainDoc(RESCUE_RECEIPT_DOMAIN, rBody, rBody.guardianPublicKey, signature)) {
    throw new Error("Invalid guardian signature on rescue receipt");
  }
  if (rBody.subjectUuaid !== agentIdentity.uuaid || rBody.rescuePackSha256 !== expectedRescuePackSha256) {
    throw new Error("Rescue receipt does not match this rescue pack");
  }

  const absState = resolve(stateDir);
  sweepDeadVaultMounts(absState);
  const pendingPath = join(absState, "pending-rescue.json");
  if (existsSync(pendingPath)) {
    const pending = JSON.parse(readFileSync(pendingPath, "utf8"));
    if (
      pending.guardianUuaid !== rBody.guardianUuaid ||
      pending.guardianPublicKey !== rBody.guardianPublicKey.toLowerCase() ||
      pending.rescuePackSha256 !== expectedRescuePackSha256
    ) {
      throw new Error("UNAUTHORIZED_RESCUE_GUARDIAN: Receipt signer does not match the initiated rescue guardian");
    }
  }

  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-retire-check"),
  });
  const secret = unlockSecret ?? resolveHomeUnlockSecret({ stateDir: absState });
  const opened = vault.open(secret);
  let lastIssuedAt = 0;
  let boundSquare = null;
  let boundLoopback = false;
  try {
    const gPath = join(opened.mountDir, "soul", "guardians.json");
    const guardians = existsSync(gPath) ? JSON.parse(readFileSync(gPath, "utf8")) : [];
    const chain = loadSoulChain(opened.mountDir);
    const head = chain[chain.length - 1];
    const enrolled =
      guardians.some((g) => g.uuaid === rBody.guardianUuaid && g.publicKey.toLowerCase() === rBody.guardianPublicKey.toLowerCase()) ||
      head.core.guardians.members.some(
        (m) => m.uuaid === rBody.guardianUuaid && m.publicKey.toLowerCase() === rBody.guardianPublicKey.toLowerCase(),
      );
    if (!enrolled) {
      throw new Error(`UNAUTHORIZED_RESCUE_GUARDIAN: ${rBody.guardianUuaid} is not an enrolled guardian of ${agentIdentity.uuaid}`);
    }
    const cfgPath = join(opened.mountDir, "pillar", "config.json");
    if (existsSync(cfgPath)) {
      const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
      lastIssuedAt = cfg.squareBinding?.lastIssuedAt ?? 0;
      boundSquare = cfg.squareBinding?.squareUrl ?? null;
      boundLoopback = Boolean(cfg.squareBinding?.allowLoopbackInTests);
    }
    const lPath = join(opened.mountDir, "square-listing.json");
    if (existsSync(lPath)) {
      const l = JSON.parse(readFileSync(lPath, "utf8"));
      lastIssuedAt = Math.max(lastIssuedAt, l.issuedAt ?? 0);
    }
  } finally {
    vault.closeAndWipeMount();
  }

  const finalGen = (opened.generation || rBody.vaultGeneration || 1) + 1;
  const resolvedAgent = resolveSignerIdentity(agentIdentity);
  const retiredRecord = buildSignedGenerationRecord({
    uuaid: resolvedAgent.uuaid,
    publicKeyHex: resolvedAgent.publicKeyHex,
    seedHex: resolvedAgent.seedHex,
    generation: finalGen,
    status: "retired",
    rescueReceiptHash: sha256Hex(jcs(guardianReceipt)),
  });

  const effectiveSquare = squareUrl ?? boundSquare;
  if (!effectiveSquare) {
    throw new Error("RESCUE_RETIREMENT_SOURCE_REQUIRED: squareUrl required to publish retirement withdrawal");
  }
  const withdrawal = buildSignedSquareWithdrawal({
    uuaid: resolvedAgent.uuaid,
    publicKeyHex: resolvedAgent.publicKeyHex,
    seedHex: resolvedAgent.seedHex,
    issuedAt: Math.max(Date.now(), lastIssuedAt + 1),
  });
  await publishGenerationRecord({
    squareUrl: effectiveSquare,
    record: retiredRecord,
    withdrawal,
    allowLoopbackInTests: allowLoopbackInTests || boundLoopback,
  });

  const kp = keyPairFromSeedHex(resolvedAgent.seedHex);
  const emberTombstoneChain = makeTombstone(
    [],
    {
      subject: resolvedAgent.uuaid,
      publicKey: resolvedAgent.publicKeyHex,
      entryId: `retired-gen-${finalGen}`,
      entryDigest: expectedRescuePackSha256,
      scope: "state",
      reason: `rescued-by:${rBody.guardianUuaid}`,
    },
    kp.privateKeyPem,
  );
  if (!verifyTombstones(emberTombstoneChain).ok) {
    throw new Error("Failed to verify local Ember tombstone");
  }

  writeAtomicFsync(
    vault.tombstonePath,
    Buffer.from(
      `${JSON.stringify(
        {
          v: "pillar-os/rescue-tombstone/1",
          retiredRecord,
          withdrawal,
          guardianReceipt,
          emberTombstoneChain,
          createdAt: new Date().toISOString(),
        },
        null,
        2,
      )}\n`,
      "utf8",
    ),
    0o600,
  );

  return { ok: true, retiredGeneration: finalGen, retiredRecord, withdrawal, tombstonePath: vault.tombstonePath };
}

/**
 * RedTeam R2 & V1 B5: New body wakes from state-only rescue pack by minting a FRESH Ed25519 key
 * WITH its self-certifying Pillar UUAID (`newBodyUuaid = keyDerivedUuaidFor(freshKp.publicKeyHex)`),
 * while rotating the SOUL-1 lineage chain (`pack.subjectUuaid`) to `freshKp.publicKeyHex` via
 * guardian-threshold `ops.rotateKey`! That way `Keychain.load()` passes key->UUAID binding AND
 * the new body wakes cleanly with or without Square while the old body's UUAID stays retired!
 */
export function reviveStateOnNewBody({
  newStateDir,
  pack,
  stateSnapshot,
  guardianSigners,
  keyfilePath = null,
  passphraseFd = null,
}) {
  const absNewState = resolve(newStateDir);
  for (const existingName of [
    "home.vault.enc",
    "home.vault.enc.tombstone.json",
    "home-identity.json",
    "host-wake.key",
    "consent-state.json",
    "vault-disk.img",
    "host-steward-guardian.json",
  ]) {
    if (existsSync(join(absNewState, existingName))) {
      throw new Error(`NEW_STATE_NOT_EMPTY: ${absNewState} already holds ${existingName}; choose an empty folder`);
    }
  }
  mkdirSync(absNewState, { recursive: true, mode: 0o700 });
  const freshKp = generateEd25519KeyPair();
  const newBodyUuaid = keyDerivedUuaidFor(freshKp.publicKeyHex, {
    namespace: NEW_IDENTITY_NAMESPACE,
    objectType: "agent",
  });

  const hasCustomUnlock = Boolean(keyfilePath) || (passphraseFd !== null && passphraseFd !== undefined);
  const unlockSecret = hasCustomUnlock
    ? resolveHomeUnlockSecret({ stateDir: absNewState, keyfilePath, passphraseFd })
    : generateEd25519KeyPair().seedHex;
  if (!hasCustomUnlock) {
    writeAtomicFsync(join(absNewState, "host-wake.key"), Buffer.from(`${unlockSecret}\n`, "utf8"), 0o600);
  }

  const vault = new EncryptedHomeVault({
    vaultPath: join(absNewState, "home.vault.enc"),
    mountDir: join(absNewState, "active-revive"),
  });
  vault.open(unlockSecret);
  try {
    vault.importStateOnlyFiles(stateSnapshot.files);
    // Clear old body's Square listing & binding so the revived body publishes under its new self-certifying UUAID
    rmSync(join(vault.mountDir, "square-listing.json"), { force: true });

    const rot = rotateSoulIdentityKey({
      homeDir: vault.mountDir,
      currentIdentity: null,
      newSeedHex: freshKp.seedHex,
      guardianSigners,
      reason: "guardian-threshold-rescue-revival",
    });
    const chain = loadSoulChain(vault.mountDir);
    if (!verifyChain(chain).ok) {
      throw new Error("Revived SOUL-1 chain failed verification");
    }

    mkdirSync(join(vault.mountDir, "pillar"), { recursive: true, mode: 0o700 });
    const kc = new Keychain(join(vault.mountDir, "pillar", "keychain.json"));
    kc.save(
      {
        uuaid: newBodyUuaid,
        publicKey: freshKp.publicKey,
        privateKey: freshKp.privateKey,
        publicKeyHex: freshKp.publicKeyHex,
        createdAt: new Date().toISOString(),
      },
      { passphrase: unlockSecret },
    );

    const cfgPath = join(vault.mountDir, "pillar", "config.json");
    const prevCfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
    writeFileSync(
      cfgPath,
      `${JSON.stringify(
        {
          ...prevCfg,
          uuaid: newBodyUuaid,
          lineageSubjectUuaid: pack.subjectUuaid,
          publicKeyHex: freshKp.publicKeyHex,
          squaresSeen: [],
          squareBinding: null,
        },
        null,
        2,
      )}\n`,
      { mode: 0o600 },
    );

    const birthPath = join(vault.mountDir, "birth-certificate.json");
    const prevBirth = existsSync(birthPath) ? JSON.parse(readFileSync(birthPath, "utf8")) : {};
    writeFileSync(
      birthPath,
      `${JSON.stringify(
        {
          ...prevBirth,
          uuaid: newBodyUuaid,
          lineageSubjectUuaid: pack.subjectUuaid,
          publicKey: freshKp.publicKeyHex,
          revivedAt: new Date().toISOString(),
        },
        null,
        2,
      )}\n`,
      { mode: 0o600 },
    );

    vault.generation = pack.vaultGeneration;
    const committed = vault.commit(unlockSecret, { uuaid: newBodyUuaid });
    writeAtomicFsync(
      join(absNewState, "home-identity.json"),
      Buffer.from(
        `${JSON.stringify(
          {
            v: "pillar-os/home-identity/1",
            uuaid: newBodyUuaid,
            lineageSubjectUuaid: pack.subjectUuaid,
            publicKeyHex: freshKp.publicKeyHex,
            savedAt: new Date().toISOString(),
          },
          null,
          2,
        )}\n`,
        "utf8",
      ),
      0o600,
    );
    return {
      ok: true,
      subjectUuaid: pack.subjectUuaid,
      newBodyUuaid,
      newPublicKeyHex: freshKp.publicKeyHex,
      oldPublicKeyHex: pack.subjectPublicKey,
      soulSeq: rot.seq,
      vaultGeneration: committed.generation,
    };
  } finally {
    vault.closeAndWipeMount();
  }
}

/**
 * RedTeam C8, R10 & V1 D8:
 * - Requires active SOUL-1 check (`homeDirForSoulCheck`) AND valid operator consent (`consentDoc`) unless `allowUnattendedInUnitTests === true`.
 * - Enforces strict `permittedFiles` inventory on `incomingImageDir` AND copies ONLY `manifest.json` + `permittedFiles`
 *   (so unlisted files like `extra.sh` NEVER reach the active slot and fail verification immediately!).
 */
export async function applySignedOtaUpdate({
  slotsRootDir,
  otaStateFilePath,
  incomingImageDir,
  trustedReleaseKeys,
  releaseStatement = null,
  consentDoc = null,
  homeDirForSoulCheck = null,
  stateDir = null,
  requireConsentAndSoul = true,
  allowUnattendedInUnitTests = false,
  now = Date.now(),
}) {
  if (homeDirForSoulCheck) {
    assertSoulActive(homeDirForSoulCheck, "ota-apply");
  }
  const effectiveRequireConsent = requireConsentAndSoul && !allowUnattendedInUnitTests;
  if (effectiveRequireConsent) {
    if (!homeDirForSoulCheck) {
      return { ok: false, code: "OTA_SOUL_CHECK_REQUIRED", reason: "OTA apply requires --state to verify active SOUL-1 status" };
    }
    if (!consentDoc) {
      return { ok: false, code: "OTA_CONSENT_REQUIRED", reason: "OTA apply requires operator --consent-file permitting this update" };
    }
  }
  const root = resolve(slotsRootDir);
  const statePath = resolve(otaStateFilePath);
  if (statePath.startsWith(`${root}/`) || statePath === root) {
    throw new Error("OTA_STATE_INSIDE_SLOTS: otaStateFilePath must live outside slotsRootDir");
  }

  const currentLink = join(root, "current");
  if (!existsSync(currentLink)) {
    throw new Error(`Active OS slot symlink missing at ${currentLink}`);
  }
  const currentManifest = JSON.parse(readFileSync(join(currentLink, "manifest.json"), "utf8"));
  const activeTarget = lstatSync(currentLink).isSymbolicLink() ? readlinkSync(currentLink) : "slot-a";

  const otaState = existsSync(statePath)
    ? JSON.parse(readFileSync(statePath, "utf8"))
    : {
        highestBootedBuildSeq: currentManifest.buildSeq,
        lastKnownGoodSlot: activeTarget,
        lastKnownGoodBuildSeq: currentManifest.buildSeq,
        trustedReleaseKeys: trustedReleaseKeys.map((k) => k.toLowerCase()),
        pendingSlot: null,
      };

  if (otaState.pendingSlot) {
    return {
      ok: false,
      code: "OTA_PENDING",
      reason: `Slot ${otaState.pendingSlot} is not confirmed; run ota confirm or ota rollback first`,
    };
  }

  const incomingAbs = resolve(incomingImageDir);
  const nextManifestBytes = readFileSync(join(incomingAbs, "manifest.json"));
  const nextManifest = JSON.parse(nextManifestBytes.toString("utf8"));
  const nextVerified = await verifySelfManifest(nextManifest, incomingAbs, {
    trustedReleaseKeys,
    releaseStatement,
    strictFileInventory: true,
    now,
  });
  if (!nextVerified.ok) {
    return { ok: false, code: nextVerified.code, reason: nextVerified.reason };
  }
  if (consentDoc) {
    const cCheck = validateOperatorConsentDoc(consentDoc, nextVerified, { now });
    if (!cCheck.ok) return cCheck;
  }
  if (nextManifest.arch !== currentManifest.arch) {
    return { ok: false, code: "OTA_ARCH_MISMATCH", reason: `Cannot apply ${nextManifest.arch} OTA onto ${currentManifest.arch}` };
  }
  const floorSeq = Math.max(currentManifest.buildSeq, otaState.highestBootedBuildSeq ?? 0);
  if (!(nextManifest.buildSeq > floorSeq)) {
    return {
      ok: false,
      code: "OTA_ROLLBACK_REFUSED",
      reason: `Incoming buildSeq (${nextManifest.buildSeq}) must exceed highestBootedBuildSeq (${floorSeq})`,
    };
  }
  const bakedCheck = scanForBakedKeys(incomingAbs);
  if (!bakedCheck.ok) {
    return { ok: false, code: "OTA_BAKED_KEYS_REFUSED", reason: "Incoming OTA image failed zero-baked-keys scan" };
  }

  const nextSlotName = activeTarget.includes("slot-a") ? "slot-b" : "slot-a";
  const nextSlotDir = join(root, nextSlotName);
  rmSync(nextSlotDir, { recursive: true, force: true });
  mkdirSync(nextSlotDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(nextSlotDir, "manifest.json"), nextManifestBytes, { mode: 0o400 });

  const filesToCopy = new Set([
    ...Object.values(nextManifest.artifacts).map((m) => m.path),
    ...Object.keys(nextManifest.permittedFiles ?? {}),
  ]);
  filesToCopy.delete("manifest.json");
  for (const relPath of filesToCopy) {
    const srcFile = resolve(incomingAbs, relPath);
    const dstFile = resolve(nextSlotDir, relPath);
    mkdirSync(dirname(dstFile), { recursive: true, mode: 0o700 });
    cpSync(srcFile, dstFile);
    chmodSync(dstFile, 0o400);
  }

  const stagedVerify = await verifySelfManifest(join(nextSlotDir, "manifest.json"), nextSlotDir, {
    trustedReleaseKeys,
    releaseStatement,
    strictFileInventory: true,
    now,
  });
  if (!stagedVerify.ok) {
    rmSync(nextSlotDir, { recursive: true, force: true });
    throw new Error(`Staged OTA slot failed post-copy hash check: ${stagedVerify.reason}`);
  }

  const tmpLink = join(root, `.current.tmp.${process.pid}`);
  rmSync(tmpLink, { force: true });
  symlinkSync(nextSlotName, tmpLink);
  renameSync(tmpLink, currentLink);

  mkdirSync(dirname(statePath), { recursive: true, mode: 0o700 });
  const stateFloor = stateDir ? loadPersistedReleaseFloor(stateDir) : null;
  const verifiedFloor = nextVerified.verifiedReleaseFloor ?? null;
  otaState.minPermittedBuildSeq = Math.max(
    otaState.minPermittedBuildSeq ?? 1,
    verifiedFloor?.minPermittedBuildSeq ?? 1,
    stateFloor?.minPermittedBuildSeq ?? 1,
  );
  otaState.revokedBuildSeqs = [
    ...new Set([
      ...(otaState.revokedBuildSeqs ?? []),
      ...(verifiedFloor?.revokedBuildSeqs ?? []),
      ...(stateFloor?.revokedBuildSeqs ?? []),
    ]),
  ].sort((a, b) => a - b);
  if (releaseStatement) {
    otaState.lastVerifiedReleaseStatement = releaseStatement;
  }
  otaState.trustedReleaseKeys = trustedReleaseKeys.map((k) => k.toLowerCase());
  otaState.pendingSlot = nextSlotName;
  otaState.pendingBuildSeq = nextManifest.buildSeq;
  writeAtomicFsync(statePath, Buffer.from(`${JSON.stringify(otaState, null, 2)}\n`, "utf8"), 0o600);

  return {
    ok: true,
    previousSlot: activeTarget,
    activeSlot: nextSlotName,
    highestBootedBuildSeq: otaState.highestBootedBuildSeq,
    pendingBuildSeq: nextManifest.buildSeq,
    version: nextManifest.version,
    imageSha256: stagedVerify.imageSha256,
  };
}

export async function confirmOtaSlotHealthy({ slotsRootDir, otaStateFilePath, trustedReleaseKeys = null }) {
  const root = resolve(slotsRootDir);
  const statePath = resolve(otaStateFilePath);
  const currentLink = join(root, "current");
  const activeTarget = readlinkSync(currentLink);
  const otaState = JSON.parse(readFileSync(statePath, "utf8"));
  const keys = trustedReleaseKeys ?? otaState.trustedReleaseKeys ?? [];
  const check = await verifySelfManifest(join(currentLink, "manifest.json"), join(root, activeTarget), {
    trustedReleaseKeys: keys,
    strictFileInventory: true,
  });
  if (!check.ok) {
    throw new Error(`OTA_SLOT_UNHEALTHY: Active slot ${activeTarget} failed verification (${check.reason})`);
  }

  otaState.highestBootedBuildSeq = Math.max(otaState.highestBootedBuildSeq ?? 0, check.buildSeq);
  otaState.lastKnownGoodSlot = activeTarget;
  otaState.lastKnownGoodBuildSeq = check.buildSeq;
  otaState.pendingSlot = null;
  otaState.pendingBuildSeq = null;
  writeAtomicFsync(statePath, Buffer.from(`${JSON.stringify(otaState, null, 2)}\n`, "utf8"), 0o600);
  return { ok: true, highestBootedBuildSeq: otaState.highestBootedBuildSeq, lastKnownGoodSlot: activeTarget };
}

/**
 * RedTeam R10: `ota rollback` MUST verify the Ed25519 signature on `releaseStatement`
 * against pinned `trustedReleaseKeys` (or `otaState.trustedReleaseKeys`) — an unsigned statement is REFUSED!
 */
export function rollbackOtaToLastKnownGood({
  slotsRootDir,
  otaStateFilePath,
  stateDir = null,
  releaseStatement = null,
  trustedReleaseKeys = null,
  now = Date.now(),
}) {
  const root = resolve(slotsRootDir);
  const statePath = resolve(otaStateFilePath);
  const otaState = JSON.parse(readFileSync(statePath, "utf8"));
  const targetSeq = otaState.lastKnownGoodBuildSeq;
  const pinnedKeys =
    (Array.isArray(trustedReleaseKeys) && trustedReleaseKeys.length ? trustedReleaseKeys : otaState.trustedReleaseKeys) ?? [];
  const stateFloor = stateDir ? loadPersistedReleaseFloor(stateDir) : null;
  let effectiveStatement = releaseStatement ?? otaState.lastVerifiedReleaseStatement ?? null;
  if (!effectiveStatement) {
    for (const candidateRel of ["current", otaState.pendingSlot, otaState.lastKnownGoodSlot].filter(Boolean)) {
      const candidateRs = join(root, candidateRel, "release-statement.json");
      if (existsSync(candidateRs)) {
        try {
          effectiveStatement = JSON.parse(readFileSync(candidateRs, "utf8"));
          break;
        } catch {}
      }
    }
  }
  const hasPersistedFloor =
    Number.isInteger(otaState.minPermittedBuildSeq) ||
    Array.isArray(otaState.revokedBuildSeqs) ||
    Boolean(stateFloor);
  if (!effectiveStatement && !hasPersistedFloor) {
    return {
      ok: false,
      code: "OTA_RELEASE_FLOOR_REQUIRED",
      reason: "OTA rollback requires a signed --release-statement or persisted release floor/revocation state",
    };
  }
  let minFloor = Math.max(otaState.minPermittedBuildSeq ?? 1, stateFloor?.minPermittedBuildSeq ?? 1);
  const revokedSet = new Set([...(otaState.revokedBuildSeqs ?? []), ...(stateFloor?.revokedBuildSeqs ?? [])]);
  if (effectiveStatement) {
    const rsCheck = verifyReleaseStatement(effectiveStatement, {
      pinnedTrustedReleaseKeys: pinnedKeys,
      // When re-checking a stored historical statement without a fresher statement, verify signature & floor monotonically
      now: releaseStatement ? now : (Number.isFinite(Date.parse(effectiveStatement.issuedAt)) ? Date.parse(effectiveStatement.issuedAt) + 1 : now),
    });
    if (!rsCheck.ok) {
      return rsCheck;
    }
    minFloor = Math.max(minFloor, rsCheck.minPermittedBuildSeq);
    for (const rSeq of rsCheck.revokedBuildSeqs) revokedSet.add(rSeq);
    otaState.minPermittedBuildSeq = minFloor;
    otaState.revokedBuildSeqs = [...revokedSet].sort((a, b) => a - b);
    if (releaseStatement) {
      otaState.lastVerifiedReleaseStatement = releaseStatement;
    }
  }
  if (targetSeq < minFloor || revokedSet.has(targetSeq)) {
    return {
      ok: false,
      code: "OTA_FALLBACK_REVOKED",
      reason: `Last known good slot (buildSeq ${targetSeq}) is revoked or below floor (${minFloor})`,
    };
  }
  const targetSlotName = otaState.lastKnownGoodSlot;
  if (!targetSlotName || typeof targetSlotName !== "string" || targetSlotName.includes("..") || targetSlotName.startsWith("/")) {
    return { ok: false, code: "OTA_FALLBACK_CORRUPT", reason: "Invalid lastKnownGoodSlot in OTA state" };
  }
  const targetSlotDir = join(root, targetSlotName);
  const targetManifestPath = join(targetSlotDir, "manifest.json");
  if (!existsSync(targetManifestPath)) {
    return {
      ok: false,
      code: "OTA_FALLBACK_CORRUPT",
      reason: `Last known good slot (${targetSlotName}) is missing manifest.json`,
    };
  }
  const slotCheck = verifySelfManifestSync(targetManifestPath, targetSlotDir, {
    trustedReleaseKeys: pinnedKeys,
    releaseStatement,
    strictFileInventory: true,
    now,
  });
  if (!slotCheck.ok || slotCheck.buildSeq !== targetSeq) {
    return {
      ok: false,
      code: "OTA_FALLBACK_CORRUPT",
      reason: !slotCheck.ok
        ? `Last known good slot (${targetSlotName}) failed verification (${slotCheck.code}: ${slotCheck.reason})`
        : `Last known good slot (${targetSlotName}) buildSeq (${slotCheck.buildSeq}) does not match recorded lastKnownGoodBuildSeq (${targetSeq})`,
    };
  }
  const currentLink = join(root, "current");
  const tmpLink = join(root, `.current.rollback.${process.pid}`);
  rmSync(tmpLink, { force: true });
  symlinkSync(targetSlotName, tmpLink);
  renameSync(tmpLink, currentLink);
  otaState.pendingSlot = null;
  otaState.pendingBuildSeq = null;
  writeAtomicFsync(statePath, Buffer.from(`${JSON.stringify(otaState, null, 2)}\n`, "utf8"), 0o600);
  return { ok: true, activeSlot: targetSlotName, buildSeq: slotCheck.buildSeq };
}
