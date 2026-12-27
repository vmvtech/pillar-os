// Third-party attestations (SOUL-1 §7): reviews, corrections, re-attestation, vitals, custody, drift.
import { ATTEST_V, ATTEST_TYPES, DOMAIN, UUAID_RE } from './vocab.mjs';
import { objectHash, signHash, verifyHash, keyBindsUuaid, iso } from './util.mjs';

// Draft §2 uses UTC milliseconds. Round-trip to reject impossible calendar values.
function validInstant(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString() === value;
}

function correctionValid(claim) {
  if (!claim || typeof claim !== 'object' || Array.isArray(claim)) return false;
  if (!['wrong', 'right'].every(k => Object.hasOwn(claim, k) && typeof claim[k] === 'string' && claim[k].trim())) return false;
  return claim.wrong.trim().normalize('NFC') !== claim.right.trim().normalize('NFC');
}

/**
 * @param {object} a
 * @param {{uuaid:string, publicKeyHex:string, seedHex:string}} a.issuer
 * @param {string} a.type      one of ATTEST_TYPES
 * @param {string} a.subject   UUAID the attestation is about
 * @param {string} [a.soulHash] version hash the claim refers to
 * @param {object} a.claim
 */
export function attest({ issuer, type, subject, soulHash, claim = {}, evidence = [], issuedAt = iso() }) {
  if (type === 'state-accepted') throw new Error('verified_handoff_required: use SoulService for state-accepted');
  if (!validInstant(issuedAt)) throw new Error('attestation_malformed');
  if (!ATTEST_TYPES.includes(type)) throw new Error(`unknown attestation type ${type}`);
  if (type === 'correction' && !correctionValid(claim)) throw new Error('correction_invalid');
  const body = { v: ATTEST_V, type, subject, soulHash, issuer: issuer.uuaid, issuerPublicKey: issuer.publicKeyHex, claim, evidence, issuedAt };
  const hash = objectHash(body);
  return { ...body, sig: signHash(DOMAIN.ATTEST, hash, issuer.seedHex) };
}

export function attestationHash(a) {
  return objectHash(a);
}

/** @returns {{ok:true}|{ok:false, reason:string}} */
export function verifyAttestation(a, { resolveKeys } = {}) {
  if (!a || !validInstant(a.issuedAt) || a.v !== ATTEST_V || !ATTEST_TYPES.includes(a.type) ||
      typeof a.subject !== 'string' || !UUAID_RE.test(a.subject)) return { ok: false, reason: 'attestation_malformed' };
  const context = { kind: 'attestation', issuedAt: a.issuedAt, subject: a.subject, soulHash: a.soulHash };
  if (!keyBindsUuaid(a.issuer, a.issuerPublicKey, resolveKeys, context)) return { ok: false, reason: 'key_not_bound_to_uuaid' };
  if (!verifyHash(DOMAIN.ATTEST, objectHash(a), a.issuerPublicKey, a.sig)) return { ok: false, reason: 'bad_signature' };
  if (a.type === 'correction' && !correctionValid(a.claim)) return { ok: false, reason: 'correction_invalid' };
  return { ok: true };
}
