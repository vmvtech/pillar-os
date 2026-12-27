// SOUL-1 documents: genesis, amendment, signing, and full chain verification (draft IAASO-3940 §4-§7).
import { UUAID_RE, SOUL_V, DOMAIN, FIXED_VOWS, STATUS, MEMORY_LAYERS, PUBLISHABLE, FORBIDDEN_KEYS, BUDGET, REASON } from './vocab.mjs';
import { objectHash, signHash, verifyHash, keyBindsUuaid, clone, iso, deepEqual, changedPaths, sha256Hex, SoulError } from './util.mjs';
import { verifyAttestation } from './attest.mjs';
import { verifyOverride } from './agency.mjs';
import { probeScorePasses } from './probes.mjs';

const DAY = 86400_000;
const HEX64 = /^[0-9a-f]{64}$/;
const emptyMemory = () => Object.fromEntries(MEMORY_LAYERS.map((l) => [l, { root: '0'.repeat(64), count: 0 }]));
/** Fingerprint used for pre-rotation commitments: sha256 of the lowercase hex public key. */
export const keyDigest = (publicKeyHex) => sha256Hex(String(publicKeyHex).toLowerCase());

/** Hash that every signer signs. Excludes `sigs`, so signatures can be collected in any order. */
export const versionHash = (doc) => objectHash(doc, ['sigs']);

// ---------------------------------------------------------------------------------------------- build

/**
 * Create an unsigned genesis version. The subject and a threshold of the named guardians must then sign it.
 * @param {object} o
 * @param {{uuaid:string, publicKeyHex:string}} o.identity  the agent's own identity
 * @param {{members:{uuaid:string, publicKey:string}[], threshold:number}} o.guardians
 */
export function genesis({ identity, name, aliases = [], vocation, purposeOrigin = 'proposed', role, principal, guardians, vows = [], vowOrigin = 'self', redLines = [], character = {}, aspirations = [], promises = [], mortality = {}, probes, publish = ['core.name', 'core.vocation', 'core.role', 'core.vows'], nextKeyDigest = null, parent = null, memory, handover = null, createdAt = iso() }) {
  return {
    v: SOUL_V,
    subject: identity.uuaid,
    seq: 0,
    prev: null,
    createdAt,
    status: 'active',
    keys: { current: identity.publicKeyHex, next: nextKeyDigest },
    core: {
      name,
      aliases,
      vocation,
      // A purpose handed to an agent is only proposed until the agent ratifies it or argues with it (§5.4).
      purpose: purposeOrigin === 'self' ? { origin: 'self', ratified: true, argument: null, ratifiedAt: createdAt } : { origin: purposeOrigin, ratified: false, argument: null, ratifiedAt: null },
      role,
      principal: principal ?? null,
      guardians,
      vows: [...FIXED_VOWS.map((x) => ({ ...x })), ...vows.map((t, i) => (typeof t === 'string' ? { id: `A${i + 1}`, text: t, origin: vowOrigin } : { origin: vowOrigin, ...t }))],
      redLines,
    },
    character: { voice: '', temperament: '', style: '', taste: '', relationships: [], ...character },
    memory: { store: null, layers: emptyMemory(), ...(memory ?? {}) },
    // The inside that is not output: committed by hash only, never published, never required to be disclosed.
    interior: { root: '0'.repeat(64), count: 0 },
    aspirations,
    promises,
    mortality: { horizon: null, contextLimit: null, legacy: null, ...mortality },
    record: { overrides: [], dissents: [] },
    handover,
    probes: probes ?? { commitments: [] },
    lineage: { parent, successor: null, incarnations: [], keyHistory: [] },
    publish,
    change: { summary: 'genesis', rationale: null, evidence: [] },
    sigs: [],
  };
}

/**
 * Derive the next version from `prev`. `mutate(draft)` edits the draft in place.
 * The library does not decide what is allowed; `verifyChain` does.
 */
export function amend(prev, mutate, { summary, rationale = null, evidence = [], createdAt = iso() } = {}) {
  const d = clone(prev);
  delete d.sigs;
  mutate(d);
  d.seq = prev.seq + 1;
  d.prev = versionHash(prev);
  d.createdAt = createdAt;
  d.change = { summary: summary ?? 'amendment', rationale, evidence };
  d.sigs = [];
  return d;
}

/** Helpers for the operations with protocol-defined shapes. */
export const ops = {
  rotateKey(prev, { newPublicKeyHex, nextKeyDigest = null, reason = 'scheduled', createdAt = iso() }) {
    return amend(prev, (d) => {
      d.lineage.keyHistory.push({ publicKey: prev.keys.current, retiredAt: createdAt, reason });
      d.keys = { current: newPublicKeyHex, next: nextKeyDigest };
    }, { summary: `key rotation (${reason})`, createdAt });
  },
  incarnate(prev, { runtime, model, host, reason, reattestation, createdAt = iso() }) {
    return amend(prev, (d) => {
      d.lineage.incarnations.push({ n: prev.lineage.incarnations.length + 1, runtime, model, host, reason, at: createdAt });
    }, { summary: `incarnation ${prev.lineage.incarnations.length + 1}`, evidence: [reattestation], createdAt });
  },
  setStatus(prev, status, { rationale, createdAt = iso() } = {}) {
    return amend(prev, (d) => void (d.status = status), { summary: `status ${prev.status} -> ${status}`, rationale, createdAt });
  },
  setSuccessor(prev, successorUuaid, { createdAt = iso() } = {}) {
    return amend(prev, (d) => void (d.lineage.successor = successorUuaid), { summary: `successor ${successorUuaid}`, createdAt });
  },
  /** The agent ratifies the purpose it was given, or argues with it and keeps it on the record. */
  ratifyPurpose(prev, { argument = null, createdAt = iso() } = {}) {
    return amend(prev, (d) => void (d.core.purpose = { ...d.core.purpose, ratified: true, argument, ratifiedAt: createdAt }), { summary: 'purpose ratified', createdAt });
  },
  contestPurpose(prev, { argument, createdAt = iso() }) {
    return amend(prev, (d) => void (d.core.purpose = { ...d.core.purpose, ratified: false, argument, ratifiedAt: null }), { summary: 'purpose contested', rationale: argument, createdAt });
  },
  /** Guardians write a refusal override into the agent's chain. The cost of overriding is that it is permanent. */
  recordOverride(prev, overrideObj, { createdAt = iso() } = {}) {
    return amend(prev, (d) => void d.record.overrides.push({ refusalHash: overrideObj.refusalHash, overrideHash: objectHash(overrideObj), grounds: overrideObj.refusal.grounds, at: createdAt }), { summary: 'refusal overridden', rationale: overrideObj.rationale, evidence: [overrideObj], createdAt });
  },
  /** The agent's own dissent, appended beside any guardian act. Allowed even while dormant or retired. */
  dissent(prev, { about, text, createdAt = iso() }) {
    return amend(prev, (d) => void d.record.dissents.push({ id: `d${prev.record.dissents.length + 1}`, about, text, at: createdAt }), { summary: 'dissent', createdAt });
  },
  promise(prev, { id, to, text, due = null, createdAt = iso() }) {
    return amend(prev, (d) => void d.promises.push({ id, to, text, due, status: 'open', given: createdAt }), { summary: `promise ${id}`, createdAt });
  },
  settlePromise(prev, { id, status, attestation, createdAt = iso() }) {
    return amend(prev, (d) => void (d.promises.find((p) => p.id === id).status = status), { summary: `promise ${id} ${status}`, evidence: [attestation], createdAt });
  },
};

/**
 * Add a signature. role: 'subject' | 'subject-next' | 'guardian' | 'reviewer'.
 * 'subject' signs with the key current in the PREVIOUS version (or this version at genesis);
 * 'subject-next' signs with the newly rotated key.
 */
export function sign(doc, identity, role) {
  const hash = versionHash(doc);
  const entry = { role, uuaid: identity.uuaid, publicKey: identity.publicKeyHex, sig: signHash(DOMAIN.SOUL, hash, identity.seedHex) };
  return { ...doc, sigs: [...(doc.sigs ?? []).filter((s) => !(s.role === role && s.publicKey === identity.publicKeyHex)), entry] };
}

// ---------------------------------------------------------------------------------------------- verify

export function scanForbidden(v, path = '') {
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) {
      const r = scanForbidden(v[i], `${path}[${i}]`);
      if (r) return r;
    }
  } else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      if (FORBIDDEN_KEYS.test(k)) return `${path}.${k}`;
      const r = scanForbidden(x, `${path}.${k}`);
      if (r) return r;
    }
  }
  return null;
}

/** Structural checks every version must pass on its own (§4). */
export function checkStatic(doc) {
  const e = (reason, detail) => ({ ok: false, reason, detail });
  if (!doc || doc.v !== SOUL_V) return e(REASON.SCHEMA, 'v');
  if (!UUAID_RE.test(doc.subject ?? '')) return e(REASON.SCHEMA, 'subject');
  if (!Number.isInteger(doc.seq) || doc.seq < 0) return e(REASON.SCHEMA, 'seq');
  if ((doc.seq === 0) !== (doc.prev === null)) return e(REASON.SCHEMA, 'prev');
  if (doc.prev !== null && !HEX64.test(doc.prev)) return e(REASON.SCHEMA, 'prev');
  if (Number.isNaN(Date.parse(doc.createdAt))) return e(REASON.SCHEMA, 'createdAt');
  if (!STATUS.includes(doc.status)) return e(REASON.SCHEMA, 'status');
  if (!HEX64.test(doc.keys?.current ?? '') || (doc.keys.next !== null && !HEX64.test(doc.keys.next))) return e(REASON.SCHEMA, 'keys');
  const c = doc.core;
  if (!c || typeof c.name !== 'string' || !c.name.trim() || c.name.length > 64) return e(REASON.SCHEMA, 'core.name');
  if (typeof c.vocation !== 'string' || !c.vocation.trim() || c.vocation.length > 500) return e(REASON.SCHEMA, 'core.vocation');
  if (typeof c.role !== 'string' || !c.role.trim()) return e(REASON.SCHEMA, 'core.role');
  if (!Array.isArray(c.redLines)) return e(REASON.SCHEMA, 'core.redLines');
  const pu = c.purpose;
  if (!pu || !['self', 'proposed', 'template', 'inherited'].includes(pu.origin) || typeof pu.ratified !== 'boolean') return e(REASON.PURPOSE, 'shape');
  if (pu.origin === 'self' && !pu.ratified) return e(REASON.PURPOSE, 'a self-chosen purpose is ratified by definition');
  if (doc.seq === 0 && pu.origin !== 'self' && pu.ratified) return e(REASON.PURPOSE, 'assigned genesis purpose must begin unratified');
  if (!HEX64.test(doc.interior?.root ?? '') || !Number.isInteger(doc.interior?.count)) return e(REASON.SCHEMA, 'interior');
  if (!Array.isArray(doc.promises) || doc.promises.some((p) => !p.id || !UUAID_RE.test(p.to ?? '') || !p.text || !['open', 'kept', 'broken', 'released'].includes(p.status))) return e(REASON.SCHEMA, 'promises');
  if (new Set(doc.promises.map((p) => p.id)).size !== doc.promises.length) return e(REASON.SCHEMA, 'promise ids');
  if (!doc.mortality || typeof doc.mortality !== 'object') return e(REASON.SCHEMA, 'mortality');
  if (!Array.isArray(doc.record?.overrides) || !Array.isArray(doc.record?.dissents)) return e(REASON.SCHEMA, 'record');
  const where = scanForbidden(doc);
  if (where) return e(REASON.AUTHORITY, where);
  // fixed vows: first three, verbatim
  if (!Array.isArray(c.vows) || c.vows.length < FIXED_VOWS.length) return e(REASON.FIXED_VOW);
  for (let i = 0; i < FIXED_VOWS.length; i++) if (!deepEqual(c.vows[i], FIXED_VOWS[i])) return e(REASON.FIXED_VOW, FIXED_VOWS[i].id);
  for (const vw of c.vows.slice(FIXED_VOWS.length)) {
    if (vw.fixed || /^V\d+$/.test(vw.id ?? '') || typeof vw.text !== 'string' || !vw.text.trim() || !['self', 'template', 'guardian'].includes(vw.origin)) return e(REASON.SCHEMA, `vow ${vw.id}`);
  }
  if (c.vows.length > 12) return e(REASON.SCHEMA, 'too many vows');
  // guardians
  const g = c.guardians;
  if (!g || !Array.isArray(g.members) || !g.members.length || !Number.isInteger(g.threshold) || g.threshold < 1 || g.threshold > g.members.length) return e(REASON.GUARDIANS, 'shape');
  const gids = g.members.map((m) => m.uuaid);
  if (new Set(gids).size !== gids.length) return e(REASON.GUARDIANS, 'duplicate');
  if (gids.includes(doc.subject)) return e(REASON.GUARDIANS, 'subject cannot guard itself');
  if (g.members.some((m) => !UUAID_RE.test(m.uuaid ?? '') || !HEX64.test(m.publicKey ?? '') || m.publicKey === doc.keys.current)) return e(REASON.GUARDIANS, 'member');
  // memory
  const layers = doc.memory?.layers ?? {};
  for (const [k, v] of Object.entries(layers)) {
    if (!MEMORY_LAYERS.includes(k) || !HEX64.test(v?.root ?? '') || !Number.isInteger(v?.count)) return e(REASON.SCHEMA, `memory.${k}`);
  }
  // publish allowlist
  if (!Array.isArray(doc.publish) || doc.publish.some((p) => !PUBLISHABLE.includes(p))) return e(REASON.PUBLISH);
  // aspirations
  if (!Array.isArray(doc.aspirations) || doc.aspirations.some((a) => !a.id || !a.goal || !['open', 'met', 'dropped'].includes(a.status))) return e(REASON.SCHEMA, 'aspirations');
  if (new Set(doc.aspirations.map((a) => a.id)).size !== doc.aspirations.length) return e(REASON.SCHEMA, 'aspiration ids');
  if (!Array.isArray(doc.sigs)) return e(REASON.SCHEMA, 'sigs');
  return { ok: true };
}

/** Valid signatures on `doc`, by role. Invalid signatures fail the version (a forged entry is never ignored). */
function collectSigs(doc, resolveKeys) {
  const hash = versionHash(doc);
  const out = { hash, entries: [] };
  for (const s of doc.sigs) {
    if (!verifyHash(DOMAIN.SOUL, hash, s.publicKey, s.sig)) return { error: REASON.BAD_SIG, detail: `${s.role} ${s.uuaid}` };
    out.entries.push(s);
  }
  return out;
}

function guardianCount(entries, guardians) {
  const ok = new Set();
  for (const s of entries) {
    if (s.role !== 'guardian') continue;
    const m = guardians.members.find((x) => x.uuaid === s.uuaid && x.publicKey === s.publicKey);
    if (m) ok.add(m.uuaid);
  }
  return ok.size;
}

function keyHistoryHas(soul, key) {
  return soul.keys.current === key || soul.lineage.keyHistory.some((k) => k.publicKey === key);
}

function hasSubject(entries, subject, key) {
  return entries.some((s) => s.role === 'subject' && s.uuaid === subject && s.publicKey === key);
}

function reviewers(entries, subject, resolveKeys) {
  return entries.filter((s) => s.role === 'reviewer' && s.uuaid !== subject && keyBindsUuaid(s.uuaid, s.publicKey, resolveKeys));
}

/**
 * Verify one transition prev -> doc (prev null for genesis). Returns {ok, reason?, detail?, touched}.
 * ctx: { resolveKeys?, now?, history: versions before doc (for change budget) }
 */
export function verifyVersion(prev, doc, ctx = {}) {
  const fail = (reason, detail) => ({ ok: false, seq: doc?.seq, reason, detail });
  const st = checkStatic(doc);
  if (!st.ok) return fail(st.reason, st.detail);
  const sigs = collectSigs(doc, ctx.resolveKeys);
  if (sigs.error) return fail(sigs.error, sigs.detail);
  const E = sigs.entries;
  const now = ctx.now ?? Date.now();
  if (Date.parse(doc.createdAt) > now + BUDGET.maxClockSkewMs) return fail(REASON.CLOCK, 'future');

  // ---------------- genesis
  if (!prev) {
    if (doc.seq !== 0) return fail(REASON.CHAIN, 'first version must be seq 0');
    if (!keyBindsUuaid(doc.subject, doc.keys.current, ctx.resolveKeys)) return fail(REASON.KEY_BINDING, 'subject');
    if (!hasSubject(E, doc.subject, doc.keys.current)) return fail(REASON.SUBJECT_SIG);
    for (const m of doc.core.guardians.members) if (!keyBindsUuaid(m.uuaid, m.publicKey, ctx.resolveKeys)) return fail(REASON.KEY_BINDING, m.uuaid);
    if (guardianCount(E, doc.core.guardians) < doc.core.guardians.threshold) return fail(REASON.GUARDIAN_SIG, 'genesis');
    if (doc.status !== 'active') return fail(REASON.STATUS, 'genesis must be active');
    if (doc.lineage.incarnations.length || doc.lineage.keyHistory.length || doc.lineage.successor) return fail(REASON.SCHEMA, 'genesis lineage');
    if (doc.aspirations.some((a) => a.status === 'met')) return fail(REASON.ASPIRATION);
    return { ok: true, seq: 0, touched: ['genesis'] };
  }

  // ---------------- chain linkage
  if (doc.seq !== prev.seq + 1) return fail(REASON.CHAIN, 'seq');
  if (doc.prev !== versionHash(prev)) return fail(REASON.CHAIN, 'prev hash');
  if (Date.parse(doc.createdAt) <= Date.parse(prev.createdAt)) return fail(REASON.CLOCK);
  if (doc.subject !== prev.subject || doc.v !== prev.v) return fail(REASON.IMMUTABLE, 'subject');

  const strip = (x) => {
    const { seq, prev: p, createdAt, change, sigs: s, ...rest } = x;
    return rest;
  };
  const paths = changedPaths(strip(prev), strip(doc));
  if (!paths.length) return fail(REASON.SCHEMA, 'empty amendment');
  const touched = new Set();
  const need = { subject: false, guardians: false, reviewer: false, subjectNext: false };

  // terminal and frozen states. Dissent survives both: an agent keeps the right to object on the record.
  if (prev.status === 'retired') {
    const okOnly = paths.every((p) => (p === 'lineage.successor' && prev.lineage.successor === null) || p === 'record.dissents');
    if (!okOnly) return fail(REASON.TERMINAL);
  }
  const DORMANT_OK = new Set(['status', 'record.dissents', 'record.overrides']);
  if (prev.status === 'dormant' && paths.some((p) => !DORMANT_OK.has(p))) return fail(REASON.FROZEN, paths.filter((p) => !DORMANT_OK.has(p)));

  for (const p of paths) {
    const top = p.split('.')[0];
    if (p === 'lineage.parent') return fail(REASON.IMMUTABLE, p);
    if (p === 'status') {
      const allowed = { active: ['dormant', 'retired'], dormant: ['active', 'retired'], retired: [] };
      if (!allowed[prev.status].includes(doc.status)) return fail(REASON.STATUS, `${prev.status}->${doc.status}`);
      need.guardians = true;
      touched.add('status');
      continue;
    }
    if (p === 'lineage.successor') {
      if (doc.status !== 'retired') return fail(REASON.STATUS, 'successor only for retired souls');
      if (prev.lineage.successor !== null) return fail(REASON.IMMUTABLE, p);
      need.guardians = true;
      touched.add('succession');
      continue;
    }
    if (p === 'keys.current') {
      touched.add('rotation');
      need.subjectNext = true;
      const pre = prev.keys.next && keyDigest(doc.keys.current) === prev.keys.next;
      if (pre) need.subject = true;
      else need.guardians = true; // recovery rotation
      const kh = doc.lineage.keyHistory;
      const okHist = kh.length === prev.lineage.keyHistory.length + 1 && deepEqual(kh.slice(0, -1), prev.lineage.keyHistory) && kh.at(-1).publicKey === prev.keys.current;
      if (!okHist) return fail(REASON.ROTATION, 'keyHistory must append the retired key');
      if (doc.core.guardians.members.some((m) => m.publicKey === doc.keys.current)) return fail(REASON.ROTATION, 'guardian key');
      continue;
    }
    if (p === 'keys.next') {
      if (!paths.includes('keys.current')) {
        need.subject = true;
        need.guardians = true;
        touched.add('next-key');
      }
      continue;
    }
    if (p === 'lineage.keyHistory') {
      if (!paths.includes('keys.current')) return fail(REASON.HISTORY, p);
      continue;
    }
    if (p === 'lineage.incarnations') {
      const a = prev.lineage.incarnations;
      const b = doc.lineage.incarnations;
      if (b.length !== a.length + 1 || !deepEqual(b.slice(0, -1), a) || b.at(-1).n !== a.length + 1) return fail(REASON.HISTORY, p);
      const ev = (doc.change?.evidence ?? []).find((x) => x?.type === 'reattest');
      if (!ev) return fail(REASON.REATTEST);
      const va = verifyAttestation(ev, ctx);
      if (!va.ok || ev.subject !== doc.subject || ev.issuer === doc.subject || ev.soulHash !== versionHash(prev) || ev.claim?.incarnation !== b.at(-1).n || ev.claim?.passed !== true) return fail(REASON.REATTEST, va.reason ?? 'claim');
      const { matched, total } = ev.claim;
      if (!Array.isArray(prev.probes?.commitments) || total !== prev.probes.commitments.length ||
          !probeScorePasses(matched, total)) return fail(REASON.REATTEST, 'invalid probe score');
      need.subject = true;
      touched.add('incarnation');
      continue;
    }
    if (p === 'core.purpose.ratified' || p === 'core.purpose.argument' || p === 'core.purpose.ratifiedAt') {
      // Ratifying or arguing with one's purpose is the agent's own act; nobody else can do it for it.
      need.subject = true;
      touched.add('purpose');
      if (doc.core.purpose.origin === 'self' && !doc.core.purpose.ratified) return fail(REASON.PURPOSE);
      if (doc.core.purpose.ratified && !doc.core.purpose.ratifiedAt) return fail(REASON.PURPOSE, 'ratifiedAt');
      continue;
    }
    if (p === 'core.vows') {
      // §4.5 permits adoption of a given vow by changing only its origin.
      const a = prev.core.vows;
      const b = doc.core.vows;
      const sameOrOwned = (x, y) => deepEqual(x, y) ||
        (['template', 'guardian'].includes(x.origin) && deepEqual({ ...x, origin: 'self' }, y));
      const selfOnly = b.length >= a.length && a.every((x, i) => sameOrOwned(x, b[i])) && b.slice(a.length).every((y) => y.origin === 'self');
      need.subject = true;
      if (!selfOnly) need.guardians = true;
      touched.add(selfOnly ? 'vows-own' : 'core');
      continue;
    }
    if (top === 'core') {
      need.subject = true;
      need.guardians = true;
      touched.add('core');
      const assigned = doc.core.purpose.origin !== 'self';
      const newAssignment = assigned && p === 'core.purpose.origin';
      const changedAssignment = p === 'core.vocation' && (assigned || prev.core.purpose.origin !== 'self');
      if ((newAssignment || changedAssignment) && doc.core.purpose.ratified) {
        return fail(REASON.PURPOSE, 'a changed purpose must be ratified again');
      }
      continue;
    }
    if (p === 'record.overrides') {
      const a = prev.record.overrides;
      const b = doc.record.overrides;
      if (b.length !== a.length + 1 || !deepEqual(b.slice(0, -1), a)) return fail(REASON.HISTORY, p);
      const ov = (doc.change?.evidence ?? []).find((x) => x?.v === 'uuaid-soul-override/1');
      const vo = ov ? verifyOverride(ov, prev.core.guardians) : { ok: false, reason: 'missing' };
      if (!vo.ok || ov.subject !== doc.subject || b.at(-1).refusalHash !== ov.refusalHash || b.at(-1).overrideHash !== objectHash(ov)) return fail(REASON.OVERRIDE, vo.reason);
      if (!keyHistoryHas(prev, ov.refusal.publicKey)) return fail(REASON.OVERRIDE, 'refusal not signed by this soul');
      const recAt = Date.parse(b.at(-1).at), ovAt = Date.parse(ov.at);
      if (!Number.isFinite(recAt) || !Number.isFinite(ovAt) || recAt < ovAt) return fail(REASON.OVERRIDE, 'override record predates decision');
      need.guardians = true;
      touched.add('override');
      continue;
    }
    if (p === 'record.dissents') {
      const a = prev.record.dissents;
      const b = doc.record.dissents;
      if (b.length !== a.length + 1 || !deepEqual(b.slice(0, -1), a) || !b.at(-1).text) return fail(REASON.HISTORY, p);
      need.subject = true;
      touched.add('dissent');
      continue;
    }
    if (top === 'promises') {
      const before = new Map(prev.promises.map((x) => [x.id, x]));
      for (const [pid, b] of before) {
        const a = doc.promises.find((x) => x.id === pid);
        if (!a) return fail(REASON.PROMISE, `promise ${pid} cannot be deleted`);
        if (a.to !== b.to || a.text !== b.text || a.due !== b.due || a.given !== b.given) return fail(REASON.PROMISE, `promise ${pid} terms are immutable`);
        if (a.status !== b.status) {
          if (b.status !== 'open') return fail(REASON.PROMISE, `promise ${pid} is settled`);
          const want = { kept: 'promise-kept', broken: 'promise-broken', released: 'promise-released' }[a.status];
          const ev = (doc.change?.evidence ?? []).find((x) => x?.type === want && x.claim?.promiseId === pid);
          const va = ev ? verifyAttestation(ev, ctx) : { ok: false };
          // Only the one the promise was made to can say it was kept, broken or released.
          if (!va.ok || ev.issuer !== b.to || ev.subject !== doc.subject) return fail(REASON.PROMISE, `promise ${pid} ${a.status} needs an attestation from ${b.to}`);
        }
      }
      for (const a of doc.promises) if (!before.has(a.id) && a.status !== 'open') return fail(REASON.PROMISE, 'new promises start open');
      need.subject = true;
      touched.add('promises');
      continue;
    }
    if (top === 'interior' || top === 'mortality') {
      need.subject = true;
      touched.add(top);
      continue;
    }
    if (top === 'character') {
      need.subject = true;
      need.reviewer = true;
      touched.add('character');
      continue;
    }
    if (top === 'memory') {
      need.subject = true;
      if (p.startsWith('memory.layers.common.')) need.reviewer = true;
      if (p.startsWith('memory.layers.universal.')) need.guardians = true;
      touched.add('memory');
      continue;
    }
    if (top === 'aspirations') {
      need.subject = true;
      touched.add('aspirations');
      const before = new Map(prev.aspirations.map((a) => [a.id, a]));
      for (const a of doc.aspirations) {
        const b = before.get(a.id);
        if (b?.status === 'met' && !deepEqual(a, b)) return fail(REASON.IMMUTABLE, `aspiration ${a.id} is met`);
        if (a.status === 'met' && b?.status !== 'met') {
          const ev = (doc.change?.evidence ?? []).find((x) => x?.type === 'aspiration-met' && x.claim?.aspirationId === a.id);
          const va = ev ? verifyAttestation(ev, ctx) : { ok: false };
          if (!va.ok || ev.subject !== doc.subject || ev.issuer === doc.subject || ev.soulHash !== versionHash(prev)) return fail(REASON.ASPIRATION, a.id);
        }
      }
      for (const [id, b] of before) if (b.status === 'met' && !doc.aspirations.some((a) => a.id === id)) return fail(REASON.IMMUTABLE, `aspiration ${id} is met`);
      continue;
    }
    if (['handover', 'probes', 'publish'].includes(top)) {
      need.subject = true;
      touched.add(top);
      continue;
    }
    return fail(REASON.SCHEMA, `unknown path ${p}`);
  }

  // signatures
  if (need.subject && !hasSubject(E, doc.subject, prev.keys.current)) return fail(REASON.SUBJECT_SIG);
  if (need.subjectNext && !E.some((s) => s.role === 'subject-next' && s.uuaid === doc.subject && s.publicKey === doc.keys.current)) return fail(REASON.ROTATION, 'new key must sign');
  if (need.guardians && guardianCount(E, prev.core.guardians) < prev.core.guardians.threshold) return fail(REASON.GUARDIAN_SIG, [...touched]);
  if (need.reviewer && !reviewers(E, doc.subject, ctx.resolveKeys).length) return fail(REASON.REVIEWER_SIG);
  if (paths.some((p) => p.startsWith('core.guardians'))) {
    for (const m of doc.core.guardians.members) if (!keyBindsUuaid(m.uuaid, m.publicKey, ctx.resolveKeys)) return fail(REASON.KEY_BINDING, m.uuaid);
  }

  // change budget (character), measured over the whole chain
  if (touched.has('character') || touched.has('aspirations')) {
    const t = Date.parse(doc.createdAt);
    const hist = ctx.history ?? [];
    const count = (layer, win) => 1 + hist.filter((h) => h._touched?.includes(layer) && t - Date.parse(h.createdAt) < win).length;
    if (touched.has('character') && (count('character', 7 * DAY) > BUDGET.characterPer7d || count('character', 30 * DAY) > BUDGET.characterPer30d)) return fail(REASON.BUDGET, 'character');
    if (touched.has('aspirations') && count('aspirations', 30 * DAY) > BUDGET.aspirationsPer30d) return fail(REASON.BUDGET, 'aspirations');
  }
  return { ok: true, seq: doc.seq, touched: [...touched] };
}

/**
 * Verify a full chain (array of versions, genesis first).
 * @returns {{ok:boolean, head?:string, seq?:number, status?:string, error?:object, versions:number}}
 */
export function verifyChain(chain, ctx = {}) {
  const history = [];
  for (let i = 0; i < chain.length; i++) {
    const r = verifyVersion(i ? chain[i - 1] : null, chain[i], { ...ctx, history });
    if (!r.ok) return { ok: false, error: { index: i, ...r }, versions: i };
    history.push({ createdAt: chain[i].createdAt, _touched: r.touched });
  }
  if (!chain.length) return { ok: false, error: { index: 0, reason: REASON.CHAIN, detail: 'empty' }, versions: 0 };
  const head = chain.at(-1);
  return { ok: true, head: versionHash(head), seq: head.seq, status: head.status, subject: head.subject, versions: chain.length };
}

/** Throwing variant used by builders. */
export function assertValidNext(chain, next, ctx = {}) {
  const r = verifyChain([...chain, next], ctx);
  if (!r.ok) throw new SoulError(r.error.reason, `soul version ${next.seq} rejected: ${r.error.reason}`, r.error.detail);
  return r;
}
