// SOUL-1 over Pillar (§§12, 23): any UUAID agent can ask another for its soul card, deliver attestations,
// request reviews, and deposit checkpoints with a custodian. Payload member: `soul`.
import { seal, verify, decrypt, newReply, newRequest } from '@uuaid/pillar-client';
import { buildCard } from './card.mjs';
import { verifyCheckpoint, custodyReceipt, blobDigest, latestRestorable, compareCheckpoints } from './checkpoint.mjs';
import { verifyChain } from './soul.mjs';
import { verifyAttestation } from './attest.mjs';
import { strip, SoulError, objectHash, signHash, iso } from './util.mjs';
import { stateHash } from './state.mjs';
import { ATTEST_V, DOMAIN, isFederated } from './vocab.mjs';
import { receiveHandoff, verifyTransfer } from './handoff.mjs';

export const SOUL_PAYLOAD_V = 'soul/1';

export class SoulService {
  /**
   * @param {object} o
   * @param {object} o.identity         this agent's identity
   * @param {() => object[]} o.chain    returns this agent's current soul chain
   * @param {object} o.carrier          CarrierClient-compatible {deliver, poll}
   * @param {boolean} [o.custodian]     accept checkpoint deposits from other agents
   * @param {function} [o.resolveHead]  local, synchronous subject -> trusted current soul hash
   * @param {function} [o.resolveSource] local (subject, stateHash) -> {state, history, soulChain}
   * @param {object} [o.handoffStore]   durable get and compareAndSet for handoff receivers
   * @param {object} [o.custodyStore]   durable {get(subject), put(subject, entries)} for checkpoint custodians
   * @param {number} [o.now]            optional verification clock override (epoch ms)
   * @param {function} [o.history]      prior states of this subject, used only to verify guardian reads
   */
  constructor({ identity, chain, carrier, custodian = false, resolveKeys, resolveHead, resolveSource, handoffStore, custodyStore, now, history = () => [], onReviewRequest, onAttestation, state = () => null, onStateHandoff }) {
    Object.assign(this, { identity, chain, carrier, custodian, resolveKeys, resolveHead, resolveSource, handoffStore, custodyStore, now, history, onReviewRequest, onAttestation, state, onStateHandoff });
    this.received = []; // accepted states only
    this.peers = new Map();
    this.deposits = new Map(); // subject -> [{checkpoint, blob, receipt}]
    this.inbox = []; // attestations received about me
    this.seen = new Set();
    this.since = 0;
  }
  head() {
    const c = this.chain();
    return c[c.length - 1];
  }
  async _send(to, publicKey, kp) {
    const env = await seal({ identity: this.identity, recipient: to, recipientPublicKey: publicKey, kind: kp.kind, payload: strip(kp.payload) });
    return this.carrier.deliver(env);
  }
  async handleEnvelope(env) {
    if (!verify(env, { strict: true }).ok || env.recipient !== this.identity.uuaid) return null;
    const repeated = this.seen.has(env.id);
    this.seen.add(env.id);
    if (env.kind === 'reply' || env.kind === 'ack') return null;
    const p = await decrypt(this.identity, env);
    const s = p?.soul;
    if (!s || s.v !== SOUL_PAYLOAD_V) return null;
    // Handoff retries use the durable receipt store, even if the carrier reuses an envelope.
    if (repeated && s.op !== 'state.handoff') return null;
    const pk = env.transportSignature.publicKey;
    let res;
    switch (s.op) {
      case 'card.get': {
        const chain = this.chain();
        res = { v: SOUL_PAYLOAD_V, op: 'card', card: buildCard(chain.at(-1), this.identity,
          { chain, attestations: this.inbox, resolveKeys: this.resolveKeys }) };
        break;
      }
      case 'attest.deliver': {
        const a = s.attestation;
        const ok = verifyAttestation(a, { resolveKeys: this.resolveKeys });
        if (ok.ok && a.subject === this.identity.uuaid && a.issuer === env.sender) {
          this.inbox.push(a);
          await this.onAttestation?.(a);
          res = { v: SOUL_PAYLOAD_V, op: 'attest.ack', accepted: true };
        } else res = { v: SOUL_PAYLOAD_V, op: 'attest.ack', accepted: false, reason: ok.reason ?? 'issuer_or_subject_mismatch' };
        break;
      }
      case 'review.request': {
        // A reviewer never signs automatically: the request is queued for the reviewer's own judgement.
        await this.onReviewRequest?.({ from: env.sender, version: s.version, chainTail: s.chainTail });
        res = { v: SOUL_PAYLOAD_V, op: 'review.queued' };
        break;
      }
      case 'checkpoint.deposit': {
        if (!this.custodian) {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: 'not_a_custodian' };
          break;
        }
        if (this.identity.uuaid === env.sender) {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: 'self_custody_forbidden' };
          break;
        }
        const cp = s.checkpoint;
        if (!cp || cp.subject !== env.sender || !Array.isArray(s.chain) || !s.chain.length) {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: 'checkpoint_subject_mismatch' };
          break;
        }
        const verifyNow = this.now ?? Math.max(Date.now(), Date.parse(cp.at) || 0, Date.parse(s.chain.at(-1)?.createdAt) || 0);
        const vc = verifyChain(s.chain, { resolveKeys: this.resolveKeys, now: verifyNow });
        if (!vc.ok || vc.subject !== env.sender) {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: 'checkpoint_chain_invalid' };
          break;
        }
        const vr = verifyCheckpoint(cp, s.chain);
        if (!vr.ok) {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: vr.reason };
          break;
        }
        if (cp.blobSha256 !== null && cp.blobSha256 !== undefined) {
          if (s.blob === undefined || s.blob === null || blobDigest(s.blob) !== cp.blobSha256) {
            res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: 'checkpoint_blob_mismatch' };
            break;
          }
        }
        const receipt = custodyReceipt(this.identity, cp, { location: this.identity.uuaid });
        try {
          const existing = this.custodyStore ? (await this.custodyStore.get(env.sender)) ?? [] : this.deposits.get(env.sender) ?? [];
          const next = [...existing, { checkpoint: cp, blob: s.blob, chain: s.chain, receipt }];
          if (this.custodyStore) await this.custodyStore.put(env.sender, next);
          else this.deposits.set(env.sender, next);
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: true, receipt };
        } catch {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.receipt', accepted: false, reason: 'custody_store_unavailable' };
        }
        break;
      }
      case 'checkpoint.fetch': {
        if (s.subject && s.subject !== env.sender) {
          res = { v: SOUL_PAYLOAD_V, op: 'checkpoint.restore', found: false, reason: 'unauthorized_fetch' };
          break;
        }
        const list = this.custodyStore ? (await this.custodyStore.get(env.sender)) ?? [] : this.deposits.get(env.sender) ?? [];
        const valid = [];
        for (const entry of list) {
          const cp = entry?.checkpoint;
          if (!cp || cp.subject !== env.sender || !Array.isArray(entry.chain) || !entry.chain.length) continue;
          const verifyNow = this.now ?? Math.max(Date.now(), Date.parse(cp.at) || 0, Date.parse(entry.chain.at(-1)?.createdAt) || 0);
          const vc = verifyChain(entry.chain, { resolveKeys: this.resolveKeys, now: verifyNow });
          if (!vc.ok || vc.subject !== env.sender) continue;
          if (!latestRestorable([cp], entry.chain)) continue;
          if (cp.blobSha256 !== null && cp.blobSha256 !== undefined) {
            if (entry.blob === undefined || entry.blob === null || blobDigest(entry.blob) !== cp.blobSha256) continue;
          }
          valid.push(entry);
        }
        valid.sort((a, b) => compareCheckpoints(a.checkpoint, b.checkpoint));
        const best = valid[0];
        res = best
          ? { v: SOUL_PAYLOAD_V, op: 'checkpoint.restore', found: true, checkpoint: best.checkpoint, blob: best.blob, chain: best.chain }
          : { v: SOUL_PAYLOAD_V, op: 'checkpoint.restore', found: false };
        break;
      }
      case 'state.handoff': {
        const issuer = this.identity;
        const sender = { uuaid: env.sender, publicKeyHex: pk };
        const result = await receiveHandoff(this, sender, s, (state, note) => {
          // Private signing path. Only the durable, reserved delivery can reach this point.
          const body = {
            v: ATTEST_V, type: 'state-accepted', issuer: issuer.uuaid, issuerPublicKey: issuer.publicKeyHex,
            subject: state.subject, soulHash: state.soulHash, evidence: [], issuedAt: iso(),
            claim: { stateHash: stateHash(state), seq: state.seq, note },
          };
          return { ...body, sig: signHash(DOMAIN.ATTEST, objectHash(body), issuer.seedHex) };
        });
        res = { v: SOUL_PAYLOAD_V, op: 'state.ack', ...result };
        break;
      }
      case 'state.request': {
        res = { v: SOUL_PAYLOAD_V, op: 'state.current', found: false };
        const guardian = this.head()?.core?.guardians?.members?.some(m => m.uuaid === env.sender && m.publicKey === pk);
        if (!guardian) {
          res.reason = 'not_a_guardian';
          break;
        }
        const state = this.state();
        if (!state) break;
        try {
          const packet = { state, history: this.history(), soulChain: this.chain() };
          const recipient = { uuaid: env.sender, publicKeyHex: pk };
          const { hash } = verifyTransfer(packet, this.identity, recipient, this, { guardianOnly: true, localHistory: true });
          Object.assign(res, { found: true, state, stateHash: hash });
        } catch (error) {
          res.reason = error instanceof SoulError ? error.code : 'state_malformed';
        }
        break;
      }
      default:
        res = { v: SOUL_PAYLOAD_V, op: 'error', reason: 'unknown_op' };
    }
    await this._send(env.sender, pk, newReply(env, res.op, { soul: res }));
    return res;
  }
  async pollOnce() {
    const r = await this.carrier.poll({ since: this.since, waitSeconds: 0 });
    this.since = r.next_seq;
    const out = [];
    for (const env of r.envelopes) out.push(await this.handleEnvelope(env));
    return out.filter(Boolean);
  }
}

/** Client helpers: send a soul request to `to` and collect replies via the caller's carrier. */
export async function soulRequest({ identity, carrier, to, toPublicKey, op, resolveHead, resolveKeys, resolveSource, sendHistory = true, ...rest }) {
  // Pillar 0.4.1 requires compact transport addresses. Never truncate a registered name.
  if (isFederated(to) || isFederated(identity.uuaid)) throw new SoulError('federated_transport_unsupported');
  if (op === 'state.handoff') {
    // Resolve trust locally and send only the authenticated transfer, never callbacks or local proofs.
    const { state, history = [], soulChain } = rest;
    const packet = structuredClone({ state, history, soulChain });
    const recipient = { uuaid: to, publicKeyHex: toPublicKey };
    verifyTransfer(packet, identity, recipient, { resolveHead, resolveKeys, resolveSource }, { localHistory: sendHistory === false });
    if (sendHistory === false || packet.history.length === 0) delete packet.history;
    rest = packet;
  }
  const kp = newRequest(op, { soul: { ...rest, v: SOUL_PAYLOAD_V, op } });
  const env = await seal({ identity, recipient: to, recipientPublicKey: toPublicKey, kind: kp.kind, payload: strip(kp.payload) });
  await carrier.deliver(env);
  return env.id;
}

export async function collectSoulReplies({ identity, carrier, since = 0 }) {
  const r = await carrier.poll({ since, waitSeconds: 0 });
  const out = [];
  for (const env of r.envelopes) {
    if (env?.recipient !== identity.uuaid || !verify(env, { strict: true }).ok) continue;
    const p = await decrypt(identity, env);
    if (p?.soul) out.push({
      from: env.sender, fromPublicKey: env.transportSignature.publicKey,
      kind: env.kind, inReplyTo: p.inReplyTo, soul: p.soul,
    });
  }
  return { replies: out, next: r.next_seq };
}

// Use the authenticated reply from collectSoulReplies and the locally retained
// request. A valid attestation for some other state cannot settle this handoff.
export function verifyHandoffReceipt(reply, { requestId, state, expectedIssuer, expectedPublicKey, resolveKeys } = {}) {
  const reject = reason => ({ ok: false, reason });
  if (typeof requestId !== 'string' || !requestId || reply?.kind !== 'reply' || reply.inReplyTo !== requestId) {
    return reject('handoff_request_mismatch');
  }
  const ack = reply.soul;
  if (ack?.v !== SOUL_PAYLOAD_V || ack.op !== 'state.ack' || ack.accepted !== true) return reject('handoff_not_accepted');
  const receipt = ack.attestation;
  if (!expectedIssuer || !expectedPublicKey || reply.from !== expectedIssuer || receipt?.issuer !== expectedIssuer ||
      reply.fromPublicKey !== expectedPublicKey || receipt?.issuerPublicKey !== expectedPublicKey) {
    return reject('handoff_issuer_mismatch');
  }
  try {
    if (!state || receipt.type !== 'state-accepted' || receipt.subject !== state.subject ||
        receipt.soulHash !== state.soulHash || receipt.claim?.seq !== state.seq ||
        receipt.claim?.stateHash !== stateHash(state)) return reject('handoff_state_mismatch');
    const verified = verifyAttestation(receipt, { resolveKeys });
    return verified.ok ? { ok: true, attestation: receipt } : verified;
  } catch {
    return reject('attestation_malformed');
  }
}
