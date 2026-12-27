// Memory roots (SOUL-1 §6). The soul never stores memory content; it binds Merkle roots over memory leaves
// held by the agent's memory system (Hermes-HK ledger, Letta blocks, Agent Commons continuity, a vector store...).
import { MEMORY_LAYERS, MEMORY_TYPES, MEMLEAF_V } from './vocab.mjs';
import { jcs, sha256Hex, SoulError } from './util.mjs';

const PROVENANCE = ['self', 'principal', 'peer', 'platform', 'untrusted', 'governance'];

/**
 * A memory leaf. `contentHash` is sha256 of the memory content; content itself stays in the memory store.
 * provenance:'untrusted' marks text that came from outside the agent's trust boundary (platform comments,
 * unknown peers, web pages).
 */
export function memoryLeaf({ id, layer, type, contentHash, sources = [], confidence = 50, provenance = 'self', corroborations = 0, at }) {
  if (!MEMORY_LAYERS.includes(layer)) throw new SoulError('memory_layer_invalid', layer);
  if (!MEMORY_TYPES.includes(type)) throw new SoulError('memory_type_invalid', type);
  if (!PROVENANCE.includes(provenance)) throw new SoulError('memory_provenance_invalid', provenance);
  if (!/^[0-9a-f]{64}$/.test(contentHash)) throw new SoulError('memory_content_hash_invalid');
  if (!Number.isInteger(confidence) || confidence < 0 || confidence > 100) throw new SoulError('memory_confidence_invalid', 'integer percent 0-100');
  const leaf = { v: MEMLEAF_V, id, layer, type, contentHash, sources, confidence, provenance, corroborations, at };
  checkPromotion(leaf);
  return leaf;
}

/**
 * Promotion rules (SOUL-1 §6.3):
 *  - untrusted provenance never enters self.good or universal.* directly;
 *  - common.* needs at least 1 corroboration, universal.* at least 2 and provenance 'governance'.
 */
export function checkPromotion(leaf) {
  if (leaf.provenance === 'untrusted' && (leaf.layer === 'self.good' || leaf.layer.startsWith('universal.'))) {
    throw new SoulError('untrusted_memory_promotion', `untrusted leaf ${leaf.id} cannot enter ${leaf.layer}`);
  }
  if (leaf.layer.startsWith('common.') && leaf.corroborations < 1) throw new SoulError('memory_uncorroborated', leaf.id);
  if (leaf.layer.startsWith('universal.') && (leaf.corroborations < 2 || leaf.provenance !== 'governance')) {
    throw new SoulError('memory_not_governed', leaf.id);
  }
  return true;
}

export const leafHash = (leaf) => sha256Hex(jcs(leaf));
const pair = (a, b) => sha256Hex(`${a}${b}`);

/** Merkle root over sorted leaf hashes (odd node carried up unchanged). Empty set root = 64 zeros. */
export function merkleRoot(hashes) {
  let level = [...hashes].sort();
  if (!level.length) return '0'.repeat(64);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? pair(level[i], level[i + 1]) : level[i]);
    level = next;
  }
  return level[0];
}

export function merkleProof(hashes, target) {
  let level = [...hashes].sort();
  let idx = level.indexOf(target);
  if (idx < 0) return null;
  const proof = [];
  while (level.length > 1) {
    const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
    if (sib < level.length) proof.push({ side: idx % 2 === 0 ? 'R' : 'L', hash: level[sib] });
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? pair(level[i], level[i + 1]) : level[i]);
    level = next;
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function verifyMerkleProof(target, proof, root) {
  let h = target;
  for (const p of proof) h = p.side === 'R' ? pair(h, p.hash) : pair(p.hash, h);
  return h === root;
}

/** Build the `memory.layers` object for a soul version from a set of leaves. */
export function layerRoots(leaves) {
  const out = {};
  for (const layer of MEMORY_LAYERS) {
    const hs = leaves.filter((l) => l.layer === layer).map((l) => (checkPromotion(l), leafHash(l)));
    out[layer] = { root: merkleRoot(hs), count: hs.length };
  }
  return out;
}
