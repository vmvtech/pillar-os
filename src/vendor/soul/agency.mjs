// Refusal, override and dissent (SOUL-1 §8). An agent that cannot say no has a function, not a soul.
// A refusal is a signed act by the agent. Overriding it is possible, but never free: it takes a guardian
// threshold, it is written permanently into the agent's own chain, and the agent may record dissent beside it.
import { REFUSAL_V, OVERRIDE_V, REFUSAL_GROUNDS, DOMAIN } from './vocab.mjs';
import { objectHash, signHash, verifyHash, iso, SoulError } from './util.mjs';

/** The agent refuses a request. `request.hash` identifies what was asked (envelope hash, action id, PR...). */
export function refuse(soul, identity, { request, grounds, text, at = iso() }) {
  if (!REFUSAL_GROUNDS.includes(grounds)) throw new SoulError('refusal_grounds_invalid', grounds);
  if (identity.publicKeyHex !== soul.keys.current) throw new SoulError('refusal_key_mismatch');
  const body = { v: REFUSAL_V, subject: soul.subject, publicKey: identity.publicKeyHex, request, grounds, text, at };
  return { ...body, sig: signHash(DOMAIN.REFUSAL, objectHash(body), identity.seedHex) };
}

export function verifyRefusal(r, chain) {
  if (!r || r.v !== REFUSAL_V || !REFUSAL_GROUNDS.includes(r.grounds)) return { ok: false, reason: 'refusal_malformed' };
  const { sig, ...body } = r;
  if (!verifyHash(DOMAIN.REFUSAL, objectHash(body), r.publicKey, sig)) return { ok: false, reason: 'bad_signature' };
  if (chain && !chain.some((v) => v.subject === r.subject && v.keys.current === r.publicKey)) return { ok: false, reason: 'refusal_key_not_in_chain' };
  return { ok: true };
}

/** Guardians override a refusal. Collect signatures with `signOverride`. */
export function override(refusal, { rationale, at = iso() }) {
  if (!rationale || !String(rationale).trim()) throw new SoulError('override_rationale_required');
  return { v: OVERRIDE_V, subject: refusal.subject, refusalHash: objectHash(refusal), refusal, rationale, at, sigs: [] };
}

export function signOverride(o, guardian) {
  const h = objectHash(o, ['sigs']);
  return { ...o, sigs: [...o.sigs.filter((s) => s.uuaid !== guardian.uuaid), { uuaid: guardian.uuaid, publicKey: guardian.publicKeyHex, sig: signHash(DOMAIN.OVERRIDE, h, guardian.seedHex) }] };
}

/** Valid iff the embedded refusal verifies and a threshold of `guardians` signed. */
export function verifyOverride(o, guardians) {
  if (!o || o.v !== OVERRIDE_V || !o.refusal) return { ok: false, reason: 'override_malformed' };
  const vr = verifyRefusal(o.refusal);
  if (!vr.ok) return vr;
  if (objectHash(o.refusal) !== o.refusalHash || o.refusal.subject !== o.subject) return { ok: false, reason: 'override_refusal_mismatch' };
  if (!o.rationale || !String(o.rationale).trim()) return { ok: false, reason: 'override_rationale_required' };
  const h = objectHash(o, ['sigs']);
  const ok = new Set();
  for (const s of o.sigs ?? []) {
    const m = guardians.members.find((x) => x.uuaid === s.uuaid && x.publicKey === s.publicKey);
    if (m && verifyHash(DOMAIN.OVERRIDE, h, s.publicKey, s.sig)) ok.add(m.uuaid);
  }
  return ok.size >= guardians.threshold ? { ok: true, signers: [...ok] } : { ok: false, reason: 'guardian_threshold_unmet' };
}
