// Canonicalisation, hashing and domain-separated signing shared by every SOUL-1 object.
import { UUAID_RE, isFederated } from './vocab.mjs';
import { createHash } from 'node:crypto';
import { jcs as rawJcs, signBytes, verifyBytes, isKeyDerivedUuaid } from '@uuaid/pillar-client';

/** JSON semantics: drop undefined members so JCS input is well-defined. */
export function strip(v) {
  if (Array.isArray(v)) return v.map((x) => (x === undefined ? null : strip(x)));
  if (v && typeof v === 'object' && v.constructor === Object) {
    const o = {};
    for (const [k, x] of Object.entries(v)) if (x !== undefined) o[k] = strip(x);
    return o;
  }
  return v;
}
export const jcs = (v) => rawJcs(strip(v));
export const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
export const clone = (v) => JSON.parse(JSON.stringify(v));
export const iso = (ms = Date.now()) => new Date(ms).toISOString();
const enc = (s) => new TextEncoder().encode(s);

/** hash = sha256(JCS(obj without `omit` members)). */
export function objectHash(obj, omit = ['sigs', 'sig']) {
  const body = { ...obj };
  for (const k of omit) delete body[k];
  return sha256Hex(jcs(body));
}
/** Signature over "<domain>\n<hash>" so a soul signature can never be replayed as another object type. */
export const signHash = (domain, hash, seedHex) => signBytes(seedHex, enc(`${domain}\n${hash}`));
export function verifyHash(domain, hash, publicKeyHex, sig) {
  try {
    return verifyBytes(publicKeyHex, enc(`${domain}\n${hash}`), sig);
  } catch {
    return false;
  }
}

/**
 * Key binding for an arbitrary UUAID. Self-certifying namespaces (foundation, pillar, agentnet) are checked
 * locally; any other namespace needs a resolver (registry, directory, or the subject's own soul chain).
 * @param {string} uuaid
 * @param {string} publicKeyHex
 * @param {(uuaid:string)=>string[]|undefined} [resolveKeys]
 */
export function keyBindsUuaid(uuaid, publicKeyHex, resolveKeys, context) {
  if (typeof uuaid !== 'string' || !UUAID_RE.test(uuaid) ||
      typeof publicKeyHex !== 'string' || !/^[0-9a-f]{64}$/.test(publicKeyHex)) return false;
  try {
    const federated = isFederated(uuaid);
    if (!federated && isKeyDerivedUuaid(uuaid, publicKeyHex)) return true;
    // Callers supply a trusted lookup scoped to the verification context.
    // A federated name cannot identify itself or pick among multiple current keys.
    const ks = resolveKeys?.(uuaid, context);
    return Array.isArray(ks) && (!federated || ks.length === 1) && ks.includes(publicKeyHex);
  } catch {
    return false;
  }
}

export function deepEqual(a, b) {
  return jcs(a ?? null) === jcs(b ?? null);
}

/** Paths (dot notation, arrays treated as leaves) whose values differ between a and b. */
export function changedPaths(a, b, prefix = '') {
  const out = [];
  const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
  if (isObj(a) && isObj(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) out.push(...changedPaths(a[k], b[k], prefix ? `${prefix}.${k}` : k));
    return out;
  }
  return deepEqual(a, b) ? [] : [prefix];
}

export class SoulError extends Error {
  constructor(code, message, detail) {
    super(message ? `${code}: ${message}` : code);
    this.code = code;
    this.detail = detail;
  }
}
