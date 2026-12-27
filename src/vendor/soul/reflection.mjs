// Reflections (SOUL-1 §5.1): the agent's signed account of a work period, citable as amendment evidence.
import { REFLECTION_V, DOMAIN } from './vocab.mjs';
import { objectHash, signHash, verifyHash, iso } from './util.mjs';
import { versionHash } from './soul.mjs';

export function reflect(soul, identity, { period, wentWell = [], wentBadly = [], learned = [], vowsHeld = [], vowsStrained = [], proposals = [], sources = [], at = iso() }) {
  const body = { v: REFLECTION_V, subject: soul.subject, soulHash: versionHash(soul), period, wentWell, wentBadly, learned, vowsHeld, vowsStrained, proposals, sources, at, publicKey: identity.publicKeyHex };
  return { ...body, sig: signHash(DOMAIN.REFLECTION, objectHash(body), identity.seedHex) };
}

export function verifyReflection(r, chain) {
  const v = chain.find((x) => versionHash(x) === r.soulHash);
  if (!v || v.subject !== r.subject || v.keys.current !== r.publicKey) return { ok: false, reason: 'reflection_not_bound' };
  const { sig, ...body } = r;
  if (!verifyHash(DOMAIN.REFLECTION, objectHash(body), r.publicKey, sig)) return { ok: false, reason: 'bad_signature' };
  const rAt = Date.parse(r.at), vAt = Date.parse(v.createdAt);
  if (!Number.isFinite(rAt) || !Number.isFinite(vAt) || rAt < vAt) return { ok: false, reason: 'reflection_predates_soul' };
  return { ok: true };
}
