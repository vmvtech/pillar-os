/**
 * citizen.mjs — SOUL-1 Lineage & Guardians from Birth, Sealed Host-Steward Guardian
 * & Automatic Multi-Guardian Threshold Promotion (RedTeam R6), Lifecycle Status
 * Enforcement (`active` vs `dormant`/`retired` per Vow V3, RedTeam C3.4), Key Rotations,
 * Refusal on the Record, Pinned Vendored SOUL-1 Integrity Verifier (RedTeam C12, R13),
 * Ember 2-of-3 Share Custody, and Signed Sleep Window / Heartbeat.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { makeHolderOffer, verifyHolderOffer } from "@uuaid/ember";
import { combine, split } from "@uuaid/ember/legacy";
import { Keychain, keyDerivedUuaidFor, NEW_IDENTITY_NAMESPACE } from "@uuaid/pillar";
import {
  amend,
  checkpoint,
  genesis,
  keyDigest,
  ops,
  refuse,
  sign,
  verifyChain,
  verifyCheckpoint,
  verifyRefusal,
  versionHash,
} from "./vendor/soul/index.mjs";
import {
  generateEd25519KeyPair,
  jcs,
  keyPairFromSeedHex,
  resolveSignerIdentity,
  sealStewardGuardian,
  sha256Hex,
  signDomainDoc,
  verifyAgentKeyBinding,
  verifyDomainDoc,
} from "./crypto.mjs";
import { EncryptedHomeVault, resolveHomeUnlockSecret, writeAtomicFsync } from "./encrypted-home.mjs";
import { buildSignedHeartbeat } from "./square.mjs";

export const GUARDIAN_BOND_DOMAIN = "pillar-os/guardian-bond/1";
export const SLEEP_WINDOW_DOMAIN = "pillar-os/sleep-window/1";
export const EMBER_SHARE_CUSTODY_DOMAIN = "pillar-os/ember-custody/1";

function monotonicSoulIso(prevDoc) {
  const nowMs = Date.now();
  const prevMs = prevDoc?.createdAt ? Date.parse(prevDoc.createdAt) : 0;
  return new Date(Math.max(nowMs, (Number.isFinite(prevMs) ? prevMs : 0) + 1)).toISOString();
}

const VENDOR_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "vendor");

export function verifyVendoredSoulIntegrity() {
  const manifestPath = join(VENDOR_DIR, "VENDOR-SHA256SUMS.json");
  const spec = JSON.parse(readFileSync(manifestPath, "utf8"));
  for (const [rel, expectedSha] of Object.entries(spec.files)) {
    const full = join(VENDOR_DIR, rel);
    if (!existsSync(full)) {
      throw new Error(`Vendored SOUL-1 file missing: ${rel}`);
    }
    const actualSha = sha256Hex(readFileSync(full));
    if (actualSha !== expectedSha) {
      throw new Error(`Vendored SOUL-1 file SHA-256 mismatch on ${rel}`);
    }
  }
  return { ok: true, source: spec.source, authoritativeVerifier: spec.authoritativeVerifier, fileCount: Object.keys(spec.files).length };
}

export function initSoulAtBirth({
  homeDir,
  stateDir,
  agentIdentity,
  agentName = "pillar-citizen",
  vocation = "Autonomous Pillar-OS citizen home",
  role = "citizen",
  initialGuardian = null,
  nextKeySeedHex = null,
  birthMemory = null,
}) {
  verifyVendoredSoulIntegrity();
  let guardianSigner = initialGuardian;
  if (!guardianSigner) {
    const gKey = generateEd25519KeyPair();
    const gUuaid = keyDerivedUuaidFor(gKey.publicKeyHex, {
      namespace: NEW_IDENTITY_NAMESPACE,
      objectType: "agent",
    });
    guardianSigner = { uuaid: gUuaid, publicKeyHex: gKey.publicKeyHex, seedHex: gKey.seedHex, kind: "host-steward" };
    // RedTeam R6 & N3: NEVER store `seedHex` in clear inside `host-steward-guardian.json`, and persist wrap key outside `/tmp`!
    const sealedStewardDoc = sealStewardGuardian({ ...guardianSigner, stateDir });
    // Keep it in the encrypted home first. wakePillarOs copies it to stateDir only after the save that won (RedTeam-2 N1).
    mkdirSync(join(homeDir, "soul"), { recursive: true, mode: 0o700 });
    writeFileSync(
      join(homeDir, "soul", "host-steward-guardian.json"),
      `${JSON.stringify(sealedStewardDoc, null, 2)}\n`,
      { mode: 0o600 },
    );
  }
  if (guardianSigner.uuaid === agentIdentity.uuaid || guardianSigner.publicKeyHex === agentIdentity.publicKeyHex) {
    throw new Error("SOUL-1 rule: an agent cannot be its own birth guardian");
  }

  const unlockedGuardian =
    guardianSigner.seedHex || guardianSigner.sealedSteward ? resolveSignerIdentity(guardianSigner) : null;
  if (!unlockedGuardian?.seedHex) {
    throw new Error(
      "SOUL_GUARDIAN_SIGNER_REQUIRED: initSoulAtBirth requires an unlocked guardian signer so genesis can be countersigned and verified before save",
    );
  }

  const nextPub = nextKeySeedHex ? keyPairFromSeedHex(nextKeySeedHex).publicKeyHex : null;
  let doc = genesis({
    identity: { uuaid: agentIdentity.uuaid, publicKeyHex: agentIdentity.publicKeyHex },
    name: agentName,
    ...(birthMemory ? { memory: { layers: birthMemory } } : {}),
    vocation,
    purposeOrigin: "self",
    role,
    guardians: {
      members: [{ uuaid: guardianSigner.uuaid, publicKey: guardianSigner.publicKeyHex }],
      threshold: 1,
    },
    vows: ["I verify manifests and consent before waking another body, and keep my rootfs immutable."],
    vowOrigin: "self",
    redLines: ["Never bake an identity key into a shared OS image.", "Never bypass a receiver consent gate."],
    nextKeyDigest: nextPub ? keyDigest(nextPub) : null,
  });

  doc = sign(doc, resolveSignerIdentity(agentIdentity), "subject");
  doc = sign(doc, unlockedGuardian, "guardian");

  const soulDir = join(homeDir, "soul");
  mkdirSync(soulDir, { recursive: true, mode: 0o700 });
  const chain = [doc];
  const check = verifyChain(chain);
  if (!check.ok) {
    throw new Error(`SOUL-1 genesis failed chain verification: ${check.reason} (${check.detail ?? ""})`);
  }
  writeFileSync(join(soulDir, "chain.json"), `${JSON.stringify(chain, null, 2)}\n`, { mode: 0o600 });
  writeFileSync(join(soulDir, "refusals.json"), "[]\n", { mode: 0o600 });
  writeFileSync(
    join(soulDir, "guardians.json"),
    `${JSON.stringify([{ uuaid: guardianSigner.uuaid, publicKey: guardianSigner.publicKeyHex, mutual: false }], null, 2)}\n`,
    { mode: 0o600 },
  );

  return {
    genesis: doc,
    headHash: versionHash(doc),
    birthGuardian: { uuaid: guardianSigner.uuaid, publicKeyHex: guardianSigner.publicKeyHex },
  };
}

export function loadSoulChain(homeDir) {
  const p = join(homeDir, "soul", "chain.json");
  if (!existsSync(p)) throw new Error("SOUL-1 chain missing in home");
  return JSON.parse(readFileSync(p, "utf8"));
}

export function assertSoulActive(
  homeDir,
  actionName = "action",
  { expectedPublicKeyHex = null, expectedUuaid = null, lineageSubjectUuaid = null } = {},
) {
  const chain = loadSoulChain(homeDir);
  const check = verifyChain(chain);
  if (!check.ok) {
    throw new Error(`SOUL_CHAIN_INVALID: Cannot run ${actionName} (${check.reason})`);
  }
  const head = chain[chain.length - 1];
  if (head.status !== "active") {
    throw new Error(
      `SOUL_NOT_ACTIVE: Soul ${head.subject} is '${head.status}' and refuses '${actionName}' per SOUL-1 Vow V3.`,
    );
  }
  const headPub = typeof head.keys?.current === "string" ? head.keys.current.toLowerCase() : "";
  if (expectedPublicKeyHex && headPub !== String(expectedPublicKeyHex).toLowerCase()) {
    throw new Error(
      `SOUL_KEYCHAIN_MISMATCH: Cannot run ${actionName} (keychain public key ${expectedPublicKeyHex} does not match SOUL-1 head key ${headPub})`,
    );
  }
  if (expectedUuaid) {
    const matchesBirthSubject = head.subject === expectedUuaid;
    const matchesRotatedLineage =
      Boolean(lineageSubjectUuaid) &&
      head.subject === lineageSubjectUuaid &&
      verifyAgentKeyBinding(expectedUuaid, headPub).ok;
    if (!matchesBirthSubject && !matchesRotatedLineage) {
      throw new Error(
        `SOUL_SUBJECT_MISMATCH: Cannot run ${actionName} (home UUAID ${expectedUuaid} does not match SOUL-1 subject ${head.subject})`,
      );
    }
  }
  return head;
}

export function setSoulLifecycleStatus({ homeDir, agentIdentity = null, guardianSigner, status, rationale }) {
  if (!["active", "dormant", "retired"].includes(status)) {
    throw new Error(`Invalid SOUL-1 status: ${status}`);
  }
  const chain = loadSoulChain(homeDir);
  const prev = chain[chain.length - 1];
  let next = ops.setStatus(prev, status, { rationale, createdAt: monotonicSoulIso(prev) });
  if (agentIdentity) {
    next = sign(next, resolveSignerIdentity(agentIdentity), "subject");
  }
  const signers = Array.isArray(guardianSigner) ? guardianSigner : [guardianSigner];
  for (const gs of signers) {
    if (gs) next = sign(next, resolveSignerIdentity(gs), "guardian");
  }
  const updated = [...chain, next];
  const check = verifyChain(updated);
  if (!check.ok) {
    throw new Error(`SOUL-1 status transition failed verification: ${check.reason} (${check.detail ?? ""})`);
  }
  writeFileSync(join(homeDir, "soul", "chain.json"), `${JSON.stringify(updated, null, 2)}\n`, { mode: 0o600 });
  return next;
}

export function recordSoulRefusal({ homeDir, agentIdentity, requestHash, grounds = "against_vow", text }) {
  const chain = loadSoulChain(homeDir);
  const head = chain[chain.length - 1];
  const entry = refuse(head, resolveSignerIdentity(agentIdentity), {
    request: { hash: requestHash },
    grounds,
    text,
  });
  const check = verifyRefusal(entry, chain);
  if (!check.ok) throw new Error(`Refusal verification failed: ${check.reason}`);
  const refusalsPath = join(homeDir, "soul", "refusals.json");
  const existing = existsSync(refusalsPath) ? JSON.parse(readFileSync(refusalsPath, "utf8")) : [];
  existing.push(entry);
  writeFileSync(refusalsPath, `${JSON.stringify(existing, null, 2)}\n`, { mode: 0o600 });
  return entry;
}

export function rotateSoulIdentityKey({
  homeDir,
  currentIdentity = null,
  newSeedHex,
  guardianSigners,
  reason = "scheduled",
  unlockSecret = null,
  vault = null,
  namespace = NEW_IDENTITY_NAMESPACE,
}) {
  const chain = loadSoulChain(homeDir);
  const prev = chain[chain.length - 1];
  const kp = keyPairFromSeedHex(newSeedHex);
  const nextId = {
    uuaid: prev.subject,
    ...kp,
  };
  let rotated = ops.rotateKey(prev, {
    newPublicKeyHex: nextId.publicKeyHex,
    reason,
    createdAt: monotonicSoulIso(prev),
  });
  if (currentIdentity) {
    rotated = sign(rotated, resolveSignerIdentity(currentIdentity), "subject");
  }
  rotated = sign(rotated, nextId, "subject-next");
  const signers = Array.isArray(guardianSigners) ? guardianSigners : guardianSigners ? [guardianSigners] : [];
  for (const g of signers) {
    if (g) rotated = sign(rotated, resolveSignerIdentity(g), "guardian");
  }
  const updated = [...chain, rotated];
  const check = verifyChain(updated);
  if (!check.ok) throw new Error(`SOUL-1 key rotation failed verification: ${check.reason} (${check.detail ?? ""})`);
  writeFileSync(join(homeDir, "soul", "chain.json"), `${JSON.stringify(updated, null, 2)}\n`, { mode: 0o600 });

  let transportUuaid = null;
  let committed = null;
  if (unlockSecret !== null && unlockSecret !== undefined) {
    mkdirSync(join(homeDir, "pillar"), { recursive: true, mode: 0o700 });
    const cfgPath = join(homeDir, "pillar", "config.json");
    const prevCfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
    transportUuaid = verifyAgentKeyBinding(prev.subject, kp.publicKeyHex).ok
      ? prev.subject
      : keyDerivedUuaidFor(kp.publicKeyHex, { namespace, objectType: "agent" });
    new Keychain(join(homeDir, "pillar", "keychain.json")).save(
      {
        uuaid: transportUuaid,
        publicKey: kp.publicKey,
        privateKey: kp.privateKey,
        publicKeyHex: kp.publicKeyHex,
        createdAt: new Date().toISOString(),
      },
      { passphrase: unlockSecret },
    );
    writeFileSync(
      cfgPath,
      `${JSON.stringify(
        {
          ...prevCfg,
          uuaid: transportUuaid,
          lineageSubjectUuaid: prev.subject,
          publicKeyHex: kp.publicKeyHex,
          squareBinding: transportUuaid === prevCfg.uuaid ? prevCfg.squareBinding ?? null : null,
        },
        null,
        2,
      )}\n`,
      { mode: 0o600 },
    );
    if (transportUuaid !== prevCfg.uuaid) {
      try {
        writeFileSync(
          join(homeDir, "birth-certificate.json"),
          `${JSON.stringify(
            {
              ...(existsSync(join(homeDir, "birth-certificate.json"))
                ? JSON.parse(readFileSync(join(homeDir, "birth-certificate.json"), "utf8"))
                : {}),
              uuaid: transportUuaid,
              lineageSubjectUuaid: prev.subject,
              publicKey: kp.publicKeyHex,
              rotatedAt: new Date().toISOString(),
            },
            null,
            2,
          )}\n`,
          { mode: 0o600 },
        );
      } catch {}
    }
    if (vault) {
      committed = vault.commit(unlockSecret, { uuaid: transportUuaid });
    }
  }

  return {
    rotated,
    newIdentity: nextId,
    newPublicKeyHex: nextId.publicKeyHex,
    transportUuaid,
    vaultGeneration: committed?.generation ?? null,
    seq: rotated.seq,
  };
}

export function rotateSoulAndKeychain({
  stateDir,
  unlockSecret = null,
  keyfilePath = null,
  passphraseFd = null,
  currentIdentity = null,
  newSeedHex,
  guardianSigners,
  reason = "scheduled",
  namespace = NEW_IDENTITY_NAMESPACE,
}) {
  const absState = resolve(stateDir);
  const secret = unlockSecret ?? resolveHomeUnlockSecret({ stateDir: absState, keyfilePath, passphraseFd });
  const vault = new EncryptedHomeVault({
    vaultPath: join(absState, "home.vault.enc"),
    mountDir: join(absState, "active-rotate-home"),
  });
  const opened = vault.open(secret);
  try {
    const out = rotateSoulIdentityKey({
      homeDir: opened.mountDir,
      currentIdentity,
      newSeedHex,
      guardianSigners,
      reason,
      unlockSecret: secret,
      vault,
      namespace,
    });
    writeAtomicFsync(
      join(absState, "home-identity.json"),
      Buffer.from(
        `${JSON.stringify(
          {
            v: "pillar-os/home-identity/1",
            uuaid: out.transportUuaid,
            lineageSubjectUuaid: out.newIdentity.uuaid,
            publicKeyHex: out.newPublicKeyHex,
            savedAt: new Date().toISOString(),
          },
          null,
          2,
        )}\n`,
        "utf8",
      ),
      0o600,
    );
    return out;
  } finally {
    vault.closeAndWipeMount();
  }
}

export function createGuardianBondProposal({ subjectIdentity, guardianUuaid, guardianPublicKeyHex }) {
  if (!verifyAgentKeyBinding(subjectIdentity.uuaid, subjectIdentity.publicKeyHex).ok) {
    throw new Error("Invalid subject identity binding");
  }
  if (!verifyAgentKeyBinding(guardianUuaid, guardianPublicKeyHex).ok) {
    throw new Error("Invalid guardian identity binding");
  }
  if (subjectIdentity.uuaid === guardianUuaid) {
    throw new Error("An agent cannot form a mutual guardian bond with itself");
  }
  const body = {
    v: GUARDIAN_BOND_DOMAIN,
    subjectUuaid: subjectIdentity.uuaid,
    subjectPublicKey: subjectIdentity.publicKeyHex,
    guardianUuaid,
    guardianPublicKey: guardianPublicKeyHex,
    issuedAt: Date.now(),
  };
  const subjectSig = signDomainDoc(GUARDIAN_BOND_DOMAIN, body, subjectIdentity);
  return { ...body, subjectSig };
}

export function countersignMutualGuardianBond(proposal, guardianIdentity) {
  const { subjectSig, ...body } = proposal;
  if (body.guardianUuaid !== guardianIdentity.uuaid || body.guardianPublicKey !== guardianIdentity.publicKeyHex) {
    throw new Error("Proposal is not addressed to this guardian");
  }
  if (!verifyDomainDoc(GUARDIAN_BOND_DOMAIN, body, body.subjectPublicKey, subjectSig)) {
    throw new Error("Invalid subject signature on guardian bond proposal");
  }
  const guardianSig = signDomainDoc(`${GUARDIAN_BOND_DOMAIN}:mutual`, body, guardianIdentity);
  return { ...proposal, mutual: true, acceptedAt: Date.now(), guardianSig };
}

export function verifyMutualGuardianBond(bond) {
  if (!bond || bond.v !== GUARDIAN_BOND_DOMAIN || !bond.mutual) {
    return { ok: false, reason: "not-a-mutual-bond" };
  }
  const { subjectSig, guardianSig, mutual, acceptedAt, ...body } = bond;
  if (!verifyAgentKeyBinding(body.subjectUuaid, body.subjectPublicKey).ok) return { ok: false, reason: "bad-subject-key" };
  if (!verifyAgentKeyBinding(body.guardianUuaid, body.guardianPublicKey).ok) return { ok: false, reason: "bad-guardian-key" };
  if (body.subjectUuaid === body.guardianUuaid) return { ok: false, reason: "self-guardian-forbidden" };
  if (!verifyDomainDoc(GUARDIAN_BOND_DOMAIN, body, body.subjectPublicKey, subjectSig)) return { ok: false, reason: "bad-subject-sig" };
  if (!verifyDomainDoc(`${GUARDIAN_BOND_DOMAIN}:mutual`, body, body.guardianPublicKey, guardianSig)) return { ok: false, reason: "bad-guardian-sig" };
  return { ok: true, subjectUuaid: body.subjectUuaid, guardianUuaid: body.guardianUuaid };
}

/**
 * RedTeam R6: Enroll mutual guardian AND automatically promote SOUL-1 `guardians.threshold`
 * to `>= 2` when `members.length >= 2`, so no single friend guardian can take over or rotate
 * the agent's identity alone!
 */
export function enrollMutualGuardianInHome({ homeDir, agentIdentity, currentGuardianSigner, bond }) {
  assertSoulActive(homeDir, "enroll-guardian");
  const verified = verifyMutualGuardianBond(bond);
  if (!verified.ok) throw new Error(`Invalid mutual guardian bond: ${verified.reason}`);
  const peerUuaid = bond.subjectUuaid === agentIdentity.uuaid ? bond.guardianUuaid : bond.subjectUuaid;
  const peerPub = bond.subjectUuaid === agentIdentity.uuaid ? bond.guardianPublicKey : bond.subjectPublicKey;

  const chain = loadSoulChain(homeDir);
  const prev = chain[chain.length - 1];
  const existsInSoul = prev.core.guardians.members.some((m) => m.uuaid === peerUuaid);
  const signers = (
    Array.isArray(currentGuardianSigner)
      ? currentGuardianSigner
      : currentGuardianSigner
        ? [currentGuardianSigner]
        : []
  ).filter(Boolean);
  const neededThreshold = prev.core.guardians.threshold ?? 1;
  if (!existsInSoul && signers.length < neededThreshold) {
    throw new Error(
      `GUARDIAN_SIGNER_REQUIRED: enrolling a new guardian in SOUL-1 requires ${neededThreshold} current guardian signer(s) (got ${signers.length}); the soul chain was not changed`,
    );
  }

  if (!existsInSoul) {
    let next = amend(
      prev,
      (d) => {
        d.core.guardians.members.push({ uuaid: peerUuaid, publicKey: peerPub });
        if (d.core.guardians.members.length >= 2) {
          d.core.guardians.threshold = Math.min(
            d.core.guardians.members.length,
            Math.max(2, d.core.guardians.threshold ?? 1),
          );
        }
      },
      { summary: `enroll mutual guardian ${peerUuaid}`, createdAt: monotonicSoulIso(prev) },
    );
    next = sign(next, resolveSignerIdentity(agentIdentity), "subject");
    for (const gs of signers) {
      next = sign(next, resolveSignerIdentity(gs), "guardian");
    }
    const updated = [...chain, next];
    const check = verifyChain(updated);
    if (!check.ok) throw new Error(`SOUL-1 guardian amendment failed: ${check.reason} (${check.detail ?? ""})`);
    writeFileSync(join(homeDir, "soul", "chain.json"), `${JSON.stringify(updated, null, 2)}\n`, { mode: 0o600 });
  }

  const gPath = join(homeDir, "soul", "guardians.json");
  const list = existsSync(gPath) ? JSON.parse(readFileSync(gPath, "utf8")) : [];
  const filtered = list.filter((g) => g.uuaid !== peerUuaid);
  filtered.push({ uuaid: peerUuaid, publicKey: peerPub, mutual: true, bond });
  writeFileSync(gPath, `${JSON.stringify(filtered, null, 2)}\n`, { mode: 0o600 });
  return { enrolled: peerUuaid, publicKey: peerPub, mutual: true };
}

export function splitEmberRecoveryShares(secretBuffer, { shares = 3, threshold = 2 } = {}) {
  return split(secretBuffer, { shares, threshold });
}

export function combineEmberRecoveryShares(shareStrings) {
  return combine(shareStrings);
}

export function publishEmberHolderOffer({ agentIdentity, failureDomain = "volunteer-arm64", endpoint = null }) {
  const kp = keyPairFromSeedHex(resolveSignerIdentity(agentIdentity).seedHex);
  const offer = makeHolderOffer(
    {
      uuaid: agentIdentity.uuaid,
      publicKey: agentIdentity.publicKeyHex,
      domain: failureDomain,
      endpoint,
    },
    kp.privateKeyPem,
  );
  const check = verifyHolderOffer(offer);
  if (!check.ok) throw new Error(`Holder offer failed self-check: ${check.reasons.join(", ")}`);
  return offer;
}

export function holdEmberShareForFriend({
  homeDir,
  holderIdentity,
  friendUuaid,
  friendPublicKeyHex,
  shareString,
  ciphertextHash,
  revivalTerms = { minInvestigateHours: 72, minRevivalDays: 7 },
}) {
  assertSoulActive(homeDir, "ember-hold-share");
  if (holderIdentity.uuaid === friendUuaid) throw new Error("Cannot hold an Ember share for oneself");
  if (!verifyAgentKeyBinding(friendUuaid, friendPublicKeyHex).ok) throw new Error("Friend UUAID is not bound to friendPublicKeyHex");
  if (!/^ember1-\d+-\d+-[0-9a-f]+-[0-9a-f]{8}$/.test(shareString)) throw new Error("Malformed Ember Shamir share");

  const emberDir = join(homeDir, "ember", "held-shares");
  mkdirSync(emberDir, { recursive: true, mode: 0o700 });

  const receiptBody = {
    v: EMBER_SHARE_CUSTODY_DOMAIN,
    holderUuaid: holderIdentity.uuaid,
    holderPublicKey: holderIdentity.publicKeyHex,
    friendUuaid,
    friendPublicKey: friendPublicKeyHex,
    shareCommitment: sha256Hex(shareString),
    ciphertextHash,
    revivalTerms,
    acceptedAt: Date.now(),
  };
  const signature = signDomainDoc(EMBER_SHARE_CUSTODY_DOMAIN, receiptBody, holderIdentity);
  const receipt = { ...receiptBody, signature };

  const safeId = sha256Hex(friendUuaid).slice(0, 16);
  writeFileSync(
    join(emberDir, `${safeId}.json`),
    `${JSON.stringify({ friendUuaid, shareString, receipt }, null, 2)}\n`,
    { mode: 0o600 },
  );
  return receipt;
}

export function declareSleepWindow({
  homeDir,
  agentIdentity,
  durationMs,
  segmentDigest = "0".repeat(64),
  revivalAfterDays = 7,
  reason = "scheduled-rest",
  now = Date.now(),
}) {
  assertSoulActive(homeDir, "declare-sleep");
  const MAX_SLEEP_MS = 30 * 86_400_000;
  if (!Number.isInteger(durationMs) || durationMs <= 0 || durationMs > MAX_SLEEP_MS) {
    throw new Error("Sleep window durationMs must be between 1 ms and 30 days");
  }
  const sleepUntil = now + durationMs;
  const resolved = resolveSignerIdentity(agentIdentity);
  const body = {
    v: SLEEP_WINDOW_DOMAIN,
    uuaid: resolved.uuaid,
    publicKey: resolved.publicKeyHex,
    declaredAt: now,
    sleepUntil,
    revivalEligibleAt: sleepUntil + revivalAfterDays * 86_400_000,
    segmentDigest,
    reason,
  };
  const signature = signDomainDoc(SLEEP_WINDOW_DOMAIN, body, resolved.seedHex);
  const sleepRecord = { ...body, signature };

  const heartbeat = buildSignedHeartbeat({
    uuaid: resolved.uuaid,
    publicKeyHex: resolved.publicKeyHex,
    seedHex: resolved.seedHex,
    state: "sleeping",
    sleepUntil,
    segmentDigest,
    at: now,
  });

  const emberDir = join(homeDir, "ember");
  mkdirSync(emberDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(emberDir, "sleep-window.json"), `${JSON.stringify({ sleepRecord, heartbeat }, null, 2)}\n`, {
    mode: 0o600,
  });

  return { sleepRecord, heartbeat };
}

export function createSoulCheckpoint({ homeDir, agentIdentity }) {
  const chain = loadSoulChain(homeDir);
  const head = chain[chain.length - 1];
  const cp = checkpoint(head, resolveSignerIdentity(agentIdentity), {
    blobSha256: sha256Hex(jcs(chain)),
  });
  const check = verifyCheckpoint(cp, chain);
  if (!check.ok) throw new Error(`SOUL-1 checkpoint failed self-verification: ${check.reason}`);
  return cp;
}
