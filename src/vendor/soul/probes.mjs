// Identity probes (SOUL-1 §7.3): salted commitments to answers only the genuine agent's memory should hold.
// Used to re-attest a new incarnation (new model, runtime or host) before it resumes full duties.
import { randomBytes } from 'node:crypto';
import { sha256Hex } from './util.mjs';
import { REATTEST } from './vocab.mjs';

export const normaliseAnswer = (a) => String(a ?? '').normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
export const answerHash = (salt, answer) => sha256Hex(`${salt}\n${normaliseAnswer(answer)}`);

/** @param {{id:string, question:string, answer:string}[]} items */
export function commitProbes(items) {
  return {
    commitments: items.map(({ id, question, answer }) => {
      const salt = randomBytes(16).toString('hex');
      return { id, question, salt, answerHash: answerHash(salt, answer) };
    }),
  };
}

/** §7.3. Apply the same integer threshold to local scores and witnessed counts. */
export function probeScorePasses(matched, total) {
  return Number.isSafeInteger(total) && total >= REATTEST.minProbes &&
    Number.isSafeInteger(matched) && matched >= 0 && matched <= total &&
    matched * REATTEST.passDenominator >= total * REATTEST.passNumerator;
}

/** Score answers from a candidate incarnation. Returns {matched,total,passed}. */
export function scoreProbes(probes, answers) {
  const cs = probes?.commitments ?? [];
  let matched = 0;
  for (const c of cs) if (answers[c.id] !== undefined && answerHash(c.salt, answers[c.id]) === c.answerHash) matched++;
  const total = cs.length;
  return { matched, total, passed: probeScorePasses(matched, total) };
}
