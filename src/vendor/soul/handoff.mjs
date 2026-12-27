// SOUL-1 §§17, 20, 21, 23. Pins, source evidence and the acceptance store are local dependencies.
// A peer may provide history but cannot provide the current trust anchor or a state acceptance.
import { verifyChain } from './soul.mjs';
import { checkState, stateHash, verifyStateChain } from './state.mjs';
import { keyBindsUuaid, SoulError } from './util.mjs';

const fail = code => { throw new SoulError(code); };
const requireValid = result => {
  if (!result.ok) fail(result.error?.reason ?? result.reason ?? 'state_malformed');
};

function trustedSoul(chain, subject, ctx) {
  if (!Array.isArray(chain) || !chain.length) fail('soul_chain_required');
  const verified = verifyChain(chain, { resolveKeys: ctx.resolveKeys });
  requireValid(verified);
  if (verified.subject !== subject) fail('state_subject_not_sender');
  if (ctx.resolveHead?.(subject) !== verified.head) fail('untrusted_soul_head');
  return chain.at(-1);
}

function guardian(soul, recipient) {
  return soul?.core.guardians.members.some(m => m.uuaid === recipient.uuaid && m.publicKey === recipient.publicKeyHex);
}

function checkAudience(state, recipient, soulChain, guardianOnly) {
  requireValid(checkState(state));
  const head = soulChain.at(-1);
  const currentGuardian = guardian(head, recipient);
  if (guardianOnly && !currentGuardian) fail('not_a_guardian');
  if (state.audience.length) {
    if (!state.audience.includes(recipient.uuaid)) fail('not_in_audience');
  } else if (recipient.uuaid !== state.subject) {
    // A new guardian cannot retroactively read an earlier guardian's working state.
    if (!currentGuardian || !guardian(soulChain[state.soulSeq], recipient)) fail('not_in_audience');
  } else if (recipient.publicKeyHex !== head.keys.current) fail('state_key_mismatch');
}

// The local resolver supplies all source chains and pins. A reference supplied on
// the wire cannot substitute for the source signature or its complete history.
export function authenticate(states, soulChain, ctx, path = new Set()) {
  if (!Array.isArray(states) || !states.length) fail('state_history_required');
  function resolve({ from, stateHash: hash }, merge = false) {
    if (path.has(hash)) fail('inheritance_cycle');
    const proof = ctx.resolveSource?.(from, hash);
    if (!proof?.state || stateHash(proof.state) !== hash || proof.state.subject !== from) fail('source_required');
    trustedSoul(proof.soulChain, from, ctx);
    const chain = [...(proof.history ?? []), proof.state];
    authenticate(chain, proof.soulChain, ctx, new Set(path).add(hash));
    if (merge) {
      const merger = soulChain.at(-1);
      checkAudience(proof.state, { uuaid: merger.subject, publicKeyHex: merger.keys.current }, proof.soulChain, false);
    }
    return proof.state;
  }
  const source = states[0].inherit ? resolve(states[0].inherit) : undefined;
  requireValid(verifyStateChain(states, { soulChain, source, resolveMerge: ref => resolve(ref, true) }));
}

// history excludes the transmitted head. A sender may keep a local proof private when the recipient
// already has the verified predecessor. No wire flag permits the receiver to skip history checks.
export function verifyTransfer(packet, sender, recipient, ctx, { localHistory = false, guardianOnly = false, record } = {}) {
  const { state, history = [], soulChain } = packet;
  if (!Array.isArray(history) || !state || !Number.isSafeInteger(state.seq)) fail('state_malformed');
  if (state.subject !== sender.uuaid) fail('state_subject_not_sender');
  const head = trustedSoul(soulChain, sender.uuaid, ctx);
  if (head.keys.current !== sender.publicKeyHex || state.publicKey !== head.keys.current
      || !keyBindsUuaid(sender.uuaid, sender.publicKeyHex, ctx.resolveKeys)) fail('state_key_mismatch');
  if (!keyBindsUuaid(recipient.uuaid, recipient.publicKeyHex, ctx.resolveKeys)) fail('recipient_key_mismatch');
  if (head.status === 'retired' && state.reason !== 'retirement') fail('state_status_forbids');
  if (head.status === 'dormant' && !['pause', 'retirement'].includes(state.reason)) fail('state_status_forbids');
  checkAudience(state, recipient, soulChain, guardianOnly);
  if (!localHistory) for (const item of history) checkAudience(item, recipient, soulChain, guardianOnly);

  const hash = stateHash(state);
  // The state hash excludes its signature. A reconciled decline covers every encoding of that body.
  if (record?.declines?.[hash]) fail('reconciled_decline');
  const prior = record?.receipts?.[hash];
  // Exact redelivery still requires the current trust and disclosure checks above.
  if (prior && prior.sig === state.sig && !history.length) return { hash, response: prior.response };
  // Keep the local signed prefix so an omitted predecessor cannot hide a fork.
  // An in-flight offer is already authenticated, even before the callback returns.
  const known = record?.pendingChain ?? (record?.head ? [...(record.history ?? []), record.head] : []);
  const prefix = history.length || !state.seq ? history : known.slice(0, state.seq);
  if (state.seq && !prefix.length) fail('state_history_required');
  const branch = [...prefix, state];
  authenticate(branch, soulChain, ctx);
  if (prior) return { hash, response: prior.response };
  for (let i = 0; i < Math.min(known.length, branch.length); i++) {
    const previous = stateHash(known[i]), rival = stateHash(branch[i]);
    if (previous !== rival) {
      return { hash, conflict: { previous, hash: rival }, evidence: [known[i], branch[i]] };
    }
  }
  if (record?.head && state.seq <= record.head.seq) fail('state_obsolete');
  return { hash, branch };
}

const denied = reason => ({ accepted: false, reason });

// Retry only the compare-and-set race. A losing offer must still be evaluated
// against the winning signed branch. Never run a callback on this retry path.
async function reserve(store, key, service, sender, packet) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const record = await store.get(key);
    if (record !== undefined && (!Number.isSafeInteger(record?.revision) || record.revision < 1)) fail('bad_store');
    let verified;
    try {
      verified = verifyTransfer(packet, sender, service.identity, service, { record });
    } catch (error) {
      return { response: denied(error instanceof SoulError ? error.code : 'state_malformed') };
    }
    const { hash, conflict, evidence, branch, response } = verified;
    if (response) return { response };
    if (record?.conflict) return { response: denied('state_conflict') };
    const revision = record?.revision ?? 0;
    const next = { ...record, revision: revision + 1 };
    if (conflict) {
      next.conflict = conflict;
      next.conflictingStates = evidence;
    } else {
      if (record?.pending) return { response: denied('handoff_pending') };
      next.pending = hash;
      next.pendingChain = branch;
    }
    if (await store.compareAndSet(key, revision, next) === true) {
      return conflict ? { response: denied('state_conflict') } : { hash };
    }
  }
  return { response: denied('handoff_pending') };
}

// A rival can persist a conflict during the callback. Finish the original
// reservation once, carrying that conflict forward to stop all progression.
async function settle(store, key, hash, result) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const current = await store.get(key);
    if (current?.pending !== hash) return false;
    const { pending, pendingChain, ...next } = current;
    const state = pendingChain.at(-1);
    if (stateHash(state) !== pending) return false;
    next.revision++;
    next.receipts = { ...current.receipts, [hash]: { sig: state.sig, response: result } };
    if (result.accepted) {
      next.head = state;
      next.history = pendingChain.slice(0, -1);
    }
    if (await store.compareAndSet(key, current.revision, structuredClone(next)) === true) return true;
  }
  return false;
}

export async function receiveHandoff(service, sender, packet, issue) {
  const store = service.handoffStore;
  const key = JSON.stringify([service.identity.uuaid, sender.uuaid]);
  let offer;
  try {
    offer = await reserve(store, key, service, sender, packet);
  } catch {
    return denied('handoff_store_unavailable');
  }
  if (offer.response) return offer.response;
  try {
    const { state, soulChain } = packet;
    const event = { from: sender.uuaid, state: structuredClone(state) };
    const decision = await service.onStateHandoff?.(event);
    // Recheck the trusted head after the application decision.
    trustedSoul(soulChain, state.subject, service);
    const result = decision?.accept === true
      ? { accepted: true, attestation: issue(state, decision.note ?? null) }
      : { ...denied('declined'), note: decision?.note ?? null };
    if (!await settle(store, key, offer.hash, result)) return denied('handoff_pending');
    if (result.accepted) service.received.push({ state, soulChain, from: sender.uuaid });
    return result;
  } catch {
    return denied('handoff_pending');
  }
}
