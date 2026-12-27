// Continuity (SOUL-1 §7.4). "You die when nothing and nobody can vouch for the thread of what you did."
// Witnessing turns a self-signed chain into a past others can vouch for.
import { attest, verifyAttestation } from './attest.mjs';
import { versionHash, verifyChain } from './soul.mjs';
import { SoulError } from './util.mjs';

const VOUCHING = new Set(['witness', 'custody', 'reattest', 'review', 'aspiration-met', 'promise-kept']);

/** A peer witnesses a soul version: "I saw this agent at this state, at this time." */
export function witness(witnessIdentity, soul, { context = null, at } = {}) {
  return attest({ issuer: witnessIdentity, type: 'witness', subject: soul.subject, soulHash: versionHash(soul), claim: { seq: soul.seq, context }, issuedAt: at });
}

/**
 * How well is this thread vouched for?
 * @returns {{versions:number, witnessed:number, independentWitnesses:number, unwitnessedTail:number, vouched:boolean}}
 */
export function vouch(chain, attestations = [], { resolveKeys, now } = {}) {
  if (!Array.isArray(chain) || !chain.length || chain[0]?.seq !== 0)
    throw new SoulError('vouch_history_required', 'Supply the complete chain from genesis through the requested head');
  if (!Array.isArray(attestations)) throw new SoulError('attestations_invalid');
  const checked = verifyChain(chain, { resolveKeys, now });
  if (!checked.ok) throw new SoulError('vouch_history_invalid', checked.error.reason);
  const subject = checked.subject;
  const byHash = new Map(chain.map(v => [versionHash(v), { seq: v.seq, createdAt: v.createdAt, issuers: new Set() }]));
  const all = new Set();
  for (const a of attestations) {
    if (!VOUCHING.has(a?.type) || a.subject !== subject || a.issuer === subject) continue;
    const version = byHash.get(a.soulHash);
    if (!version || !verifyAttestation(a, { resolveKeys }).ok) continue;
    if (Date.parse(a.issuedAt) < Date.parse(version.createdAt)) continue;
    if (a.type === 'witness' && a.claim?.seq !== version.seq) continue;
    version.issuers.add(a.issuer);
    all.add(a.issuer);
  }
  const counts = Array.from(byHash.values(), v => v.issuers.size);
  let tail = 0;
  for (let i = counts.length - 1; i >= 0 && counts[i] === 0; i--) tail++;
  return { versions: chain.length, witnessed: counts.filter((n) => n > 0).length, independentWitnesses: all.size, unwitnessedTail: tail, vouched: all.size > 0 && tail <= 1 };
}
