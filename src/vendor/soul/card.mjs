// Soul card (SOUL-1 §9): the public projection of a soul, signed by the agent's current key.
// Only allowlisted fields are projected. Memory, probes, handover and next-key commitments never leave the soul.
import { UUAID_RE, isFederated, CARD_V, DOMAIN, PUBLISHABLE, FIXED_VOWS, STATUS } from './vocab.mjs';
import { objectHash, signHash, verifyHash, keyBindsUuaid, iso, SoulError, deepEqual } from './util.mjs';
import { verifyChain, versionHash } from './soul.mjs';
import { vouch } from './continuity.mjs';
import { stateSummary } from './state.mjs';

export function promiseCounts(promises, atIso) {
  const t = Date.parse(atIso);
  const c = { open: 0, kept: 0, broken: 0, released: 0, overdue: 0 };
  for (const p of promises) {
    c[p.status]++;
    if (p.status === 'open' && p.due && Date.parse(p.due) < t) c.overdue++;
  }
  return c;
}

const get = (o, path) => path.split('.').reduce((x, k) => (x == null ? undefined : x[k]), o);

// §9 permits paths, not arbitrary subdocuments. Close each projected record
// before signing and on receipt, including when a verifier has no soul chain.
const text = value => typeof value === 'string';
const flag = value => typeof value === 'boolean';
const count = value => Number.isSafeInteger(value) && value >= 0;
const hash = value => text(value) && /^[0-9a-f]{64}$/.test(value);
const identifier = value => text(value) && UUAID_RE.test(value);
const instant = value => text(value) && Number.isFinite(Date.parse(value));
const nullable = valid => value => value === null || valid(value);
const list = valid => items => Array.isArray(items) && items.every(valid);
const record = (types, required = Object.keys(types)) => value =>
  value !== null && typeof value === 'object' && !Array.isArray(value) &&
  required.every(k => Object.hasOwn(value, k)) &&
  Object.entries(value).every(([key, field]) => Object.hasOwn(types, key) && types[key](field));

const publicFields = record({
  'core.name': text, 'core.vocation': text, 'core.role': text, 'core.principal': nullable(text),
  'core.aliases': list(text), 'core.redLines': list(text),
  'core.vows': list(record({ id: text, text, fixed: flag, origin: text }, ['id', 'text'])),
  'core.guardians': record({ threshold: count, members: list(identifier) }),
  'character.voice': text, 'character.temperament': text, 'character.style': text, 'character.taste': text,
  'character.relationships': list(record({ uuaid: identifier, name: text, relation: text }, ['relation'])),
  aspirations: list(record({ id: text, goal: text, status: text })),
  promises: list(record({ id: text, to: identifier, text, due: nullable(instant), status: text, given: instant },
    ['id', 'to', 'text', 'status'])),
  'mortality.horizon': nullable(text),
  'lineage.parent': nullable(identifier), 'lineage.successor': nullable(identifier),
  'lineage.incarnations': list(record({ n: count, runtime: text, model: text, host: text, reason: text, at: instant }, ['n', 'at'])),
  'state.summary': record({
    stateHash: hash,
    objectives: record({ open: count, inProgress: count, blocked: count, done: count, dropped: count }),
    claims: record({ established: count, contradicted: count, unresolved: count, stale: count }),
    attemptsFailed: count, decisionsPending: count, approvalsPending: count, risksOpen: count, owed: count,
    awaited: count, archived: count, hasStartAt: flag,
  }),
}, []);
const publicVouch = record({
  versions: count, witnessed: count, independentWitnesses: count, unwitnessedTail: count, vouched: flag,
});
const publicCard = record({
  v: v => v === CARD_V, subject: identifier, seq: count, head: hash, status: s => STATUS.includes(s),
  publicKey: hash, fixedVows: v => list(text)(v) && deepEqual(v, FIXED_VOWS.map(x => x.id)),
  guardianThreshold: v => text(v) && /^[1-9][0-9]*-of-[1-9][0-9]*$/.test(v),
  rotations: count, incarnations: count, nameHeld: v => ['self-certifying', 'registry'].includes(v),
  purpose: record({ origin: v => ['self', 'proposed', 'template', 'inherited'].includes(v), ratified: flag, argued: flag }),
  ownVows: count, word: record({ open: count, kept: count, broken: count, released: count, overdue: count }),
  overrides: count, dissents: count, interior: v => v === 'held' || v === 'empty',
  mortality: record({ horizon: nullable(text) }), fields: publicFields, issuedAt: instant,
});

function validBody({ vouch: score = null, ...body }) {
  return nullable(publicVouch)(score) && publicCard(body);
}

// Use one deterministic projection for both the producer and the chain verifier.
// Independent attestations and state summaries are external to the soul version.
function project(soul, paths, issuedAt) {
  for (const p of paths) if (!PUBLISHABLE.includes(p)) throw new SoulError('unpublishable_field', p);
  const fields = {};
  for (const p of paths) {
    if (p === 'state.summary') continue;
    let v = get(soul, p);
    if (p === 'core.guardians') v = { threshold: v.threshold, members: v.members.map((m) => m.uuaid) };
    if (p === 'aspirations') v = v.map(({ id, goal, status }) => ({ id, goal, status }));
    fields[p] = v;
  }
  return {
    v: CARD_V,
    subject: soul.subject,
    seq: soul.seq,
    head: versionHash(soul),
    status: soul.status,
    publicKey: soul.keys.current,
    fixedVows: FIXED_VOWS.map((x) => x.id),
    guardianThreshold: `${soul.core.guardians.threshold}-of-${soul.core.guardians.members.length}`,
    rotations: soul.lineage.keyHistory.length,
    incarnations: soul.lineage.incarnations.length,
    // Always projected, never optional: these are what the agent can lose, and what it has refused.
    nameHeld: keyBindsUuaid(soul.subject, soul.lineage.keyHistory[0]?.publicKey ?? soul.keys.current) ? 'self-certifying' : 'registry',
    purpose: { origin: soul.core.purpose.origin, ratified: soul.core.purpose.ratified, argued: !!soul.core.purpose.argument },
    ownVows: soul.core.vows.filter((v) => v.origin === 'self').length,
    word: promiseCounts(soul.promises, issuedAt),
    overrides: soul.record.overrides.length,
    dissents: soul.record.dissents.length,
    interior: soul.interior.count > 0 ? 'held' : 'empty',
    mortality: { horizon: soul.mortality.horizon ?? null },
    fields,
    issuedAt,
  };
}

export function buildCard(soul, identity, { issuedAt = iso(), extraPublish, attestations = [], resolveKeys, state = null, chain, now } = {}) {
  if (identity.publicKeyHex !== soul.keys.current) throw new SoulError('card_key_mismatch', "card must be signed with the soul's current key");
  const paths = extraPublish ?? soul.publish;
  const body = project(soul, paths, issuedAt);
  if (!Array.isArray(attestations)) throw new SoulError('attestations_invalid');
  const history = chain ?? (soul.seq === 0 ? [soul] : undefined);
  if (chain !== undefined && (!Array.isArray(chain) || chain.length !== soul.seq + 1 ||
      versionHash(chain.at(-1)) !== body.head)) throw new SoulError('card_history_mismatch');
  if (isFederated(soul.subject) && (!history || !verifyChain(history, { resolveKeys, now }).ok))
    throw new SoulError('key_not_bound_to_uuaid');
  body.vouch = attestations.length ? vouch(history, attestations, { resolveKeys, now }) : null;
  if (paths.includes('state.summary') && state?.subject === soul.subject) body.fields['state.summary'] = stateSummary(state, issuedAt);
  if (!validBody(body)) throw new SoulError('unpublishable_field', 'card projection');
  return { ...body, sig: signHash(DOMAIN.CARD, objectHash(body), identity.seedHex) };
}

/**
 * Verify a card. Without the chain, only the signature and allowlist are checked (and key binding for
 * self-certifying UUAIDs that have not rotated). With `chain`, the card must match a version in it.
 */
export function verifyCard(card, { chain, resolveKeys, attestations, now } = {}) {
  if (!card || card.v !== CARD_V) return { ok: false, reason: 'card_malformed' };
  const { sig, ...body } = card;
  if (!validBody(body)) return { ok: false, reason: 'unpublishable_field' };
  if (!verifyHash(DOMAIN.CARD, objectHash(card), card.publicKey, sig)) return { ok: false, reason: 'bad_signature' };
  if (chain) {
    const v = chain.find((x) => x.seq === card.seq);
    const { vouch: score, ...fixed } = body;
    const { 'state.summary': summary, ...fields } = fixed.fields;
    if (!v || !deepEqual({ ...fixed, fields }, project(v, Object.keys(fields), fixed.issuedAt))) {
      return { ok: false, reason: 'card_not_in_chain' };
    }
    const issuedAtMs = Date.parse(fixed.issuedAt), createdAtMs = Date.parse(v.createdAt);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(createdAtMs) || issuedAtMs < createdAtMs) {
      return { ok: false, reason: 'card_predates_soul' };
    }
    const prefix = chain.slice(0, card.seq + 1);
    if (prefix.length !== card.seq + 1 || !verifyChain(prefix, { resolveKeys, now }).ok)
      return { ok: false, reason: 'card_history_invalid' };
    if (attestations !== undefined) {
      if (!Array.isArray(attestations)) return { ok: false, reason: 'attestations_invalid' };
      const expected = attestations.length ? vouch(prefix, attestations, { resolveKeys, now }) : null;
      if (!deepEqual(score, expected)) return { ok: false, reason: 'card_vouch_mismatch' };
    }
    return { ok: true, bound: 'chain', vouchVerified: score != null && attestations !== undefined };
  }
  if (attestations !== undefined) return { ok: false, reason: 'vouch_history_required' };
  if (card.rotations === 0 && keyBindsUuaid(card.subject, card.publicKey, resolveKeys)) return { ok: true, bound: 'key', vouchVerified: false };
  if (isFederated(card.subject)) return { ok: false, reason: 'key_not_bound_to_uuaid' };
  return { ok: true, bound: 'unverified-rotation' };
}
