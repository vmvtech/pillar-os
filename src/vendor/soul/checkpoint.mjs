// Checkpoints (SOUL-1 §7.1): a signed snapshot binding soul head, memory root and key, so an agent can be
// restored exactly after a crash, host loss or runtime change. Custodians return signed custody receipts.
import { CHECKPOINT_V, DOMAIN } from './vocab.mjs';
import { objectHash, signHash, verifyHash, iso, sha256Hex, jcs } from './util.mjs';
import { versionHash, keyDigest } from './soul.mjs';
import { attest } from './attest.mjs';

/** Binds memory layers and the interior commitment, so a restore recovers both. */
export function memoryRootOf(soul) {
  return sha256Hex(jcs({ layers: soul.memory.layers, interior: soul.interior }));
}

/** Canonical SHA-256 digest of a checkpoint blob (string UTF-8, Uint8Array bytes, or JCS JSON). */
export function blobDigest(blob) {
  if (typeof blob === 'string' || blob instanceof Uint8Array) return sha256Hex(blob);
  return sha256Hex(jcs(blob));
}

export function checkpoint(soul, identity, { ledgerHead = null, at = iso(), blobSha256 = null, stateHash = null } = {}) {
  const body = { v: CHECKPOINT_V, subject: soul.subject, seq: soul.seq, soulHash: versionHash(soul), memoryRoot: memoryRootOf(soul), keyFingerprint: keyDigest(soul.keys.current), ledgerHead, blobSha256, stateHash, at };
  return { ...body, publicKey: identity.publicKeyHex, sig: signHash(DOMAIN.CHECKPOINT, objectHash({ ...body, publicKey: identity.publicKeyHex }), identity.seedHex) };
}

/** Verify a checkpoint against the soul chain: signature by the key current at that seq, exact head match, and chronology. */
export function verifyCheckpoint(cp, chain, { state } = {}) {
  if (!cp || cp.v !== CHECKPOINT_V) return { ok: false, reason: 'checkpoint_malformed' };
  const v = chain.find((x) => x.seq === cp.seq);
  if (!v) return { ok: false, reason: 'checkpoint_seq_unknown' };
  if (v.subject !== cp.subject || versionHash(v) !== cp.soulHash) return { ok: false, reason: 'checkpoint_head_mismatch' };
  if (memoryRootOf(v) !== cp.memoryRoot) return { ok: false, reason: 'checkpoint_memory_mismatch' };
  if (keyDigest(v.keys.current) !== cp.keyFingerprint || cp.publicKey !== v.keys.current) return { ok: false, reason: 'checkpoint_key_mismatch' };
  const { sig, ...body } = cp;
  if (!verifyHash(DOMAIN.CHECKPOINT, objectHash(body), cp.publicKey, sig)) return { ok: false, reason: 'bad_signature' };
  const cpAt = Date.parse(cp.at), vAt = Date.parse(v.createdAt);
  if (!Number.isFinite(cpAt) || !Number.isFinite(vAt) || cpAt < vAt) return { ok: false, reason: 'checkpoint_predates_soul' };
  if (state && cp.stateHash) {
    const sAt = Date.parse(state.at);
    if (!Number.isFinite(sAt) || cpAt < sAt) return { ok: false, reason: 'checkpoint_predates_state' };
  }
  return { ok: true, seq: cp.seq };
}

/** Custodian side: acknowledge storage of a checkpoint (and optional encrypted blob) with a signed receipt. */
export function custodyReceipt(custodian, cp, { location = 'custodian', retainUntil } = {}) {
  return attest({ issuer: custodian, type: 'custody', subject: cp.subject, soulHash: cp.soulHash, claim: { checkpointSeq: cp.seq, checkpointHash: objectHash(cp), blobSha256: cp.blobSha256, location, retainUntil } });
}

/** Deterministic preference comparator: (1) highest seq, (2) latest at, (3) lexicographically smallest objectHash. */
export function compareCheckpoints(a, b) {
  if (b.seq !== a.seq) return b.seq - a.seq;
  const dt = Date.parse(b.at) - Date.parse(a.at);
  if (dt !== 0) return dt;
  const ha = objectHash(a), hb = objectHash(b);
  return ha < hb ? -1 : ha > hb ? 1 : 0;
}

/** Pick the newest checkpoint that verifies against the chain (restore path). */
export function latestRestorable(checkpoints, chain) {
  return [...checkpoints].filter((c) => verifyCheckpoint(c, chain).ok).sort(compareCheckpoints)[0] ?? null;
}
