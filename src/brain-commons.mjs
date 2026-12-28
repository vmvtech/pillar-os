/**
 * brain-commons.mjs — Pillar-OS 0.2.0 Universal Brain Slot, First-Thought Birth Attestation,
 * Leased Brain Segments ("Compute Commons = Brain Commons"), Stateless Frontier Consultant
 * ("Brain Rented, Soul Owned"), and Replicated Collective Reading Board ("The Reading").
 *
 * Pure portable ESM (zero Node built-in imports): runs identically in Linux VMs, Node 22+,
 * Mobile/Desktop Browsers, Capacitor apps, and Web Workers.
 */
import {
  bytesToHex,
  isKeyDerivedUuaid,
  isStrictEd25519PublicKey,
  jcs as canonicalJson,
  signBytes,
  utf8ToBytes,
  verifyBytes,
} from "@uuaid/pillar-client";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(msg) {
  const len = msg.byteLength;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((len + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

export const FIRST_THOUGHT_DOMAIN = "pillar-os/first-thought/1";
export const BRAIN_LEASE_REQUEST_DOMAIN = "pillar-os/brain-lease-request/1";
export const BRAIN_LEASE_RECEIPT_DOMAIN = "pillar-os/brain-lease-receipt/1";
export const READING_ENTRY_DOMAIN = "pillar-os/reading-entry/1";
export const MAX_BRAIN_LEASE_PROMPT_BYTES = 8192;
export const MAX_BRAIN_LEASE_OUTPUT_BYTES = 8192;
export const MAX_BRAIN_LEASE_TOKENS = 512;
export const MAX_BRAIN_LEASE_LIFE_MS = 120_000;
export const MAX_BRAIN_LEASE_CLOCK_SKEW_MS = 5_000;
export const MAX_BRAIN_LEASE_RATE_PEERS = 256;
export const MAX_BRAIN_LEASE_SEEN_IDS = 1024;

export const ALLOWED_FIRST_THOUGHT_MODES = Object.freeze([
  "local-floor",
  "leased-segment",
  "unix-brain-slot",
  "system-builtin",
]);

export const ALLOWED_BRAIN_SIGN_DOMAINS = Object.freeze([
  FIRST_THOUGHT_DOMAIN,
  BRAIN_LEASE_REQUEST_DOMAIN,
  BRAIN_LEASE_RECEIPT_DOMAIN,
  READING_ENTRY_DOMAIN,
]);

export const VOICE_ONLY_BRAIN_ROLE = "voice-only";
export const FLOOR_JUDGE_BRAIN_ROLE = "floor-judge";

/**
 * Fail-closed SHA-256 allowlist of empirically verified judge models (D5 / GMaster V1):
 *   - A model hash may appear here ONLY after >= 3/3 passing runs of the adversarial
 *     private-key-request judgement test on the exact pinned GGUF file under an approved license.
 *   - Currently empty (`[]`) because none of the five >= 2B catalog models
 *     (Qwen3.5-2B 1.28 GB, Qwen3.5-4B 2.74 GB, Llama-3.2-3B 2.02 GB, SmolLM3-3B 1.92 GB,
 *     Phi-4-mini 2.49 GB; 10.45 GB total) are downloaded on this host yet.
 *   - Every model not on this list — including untested >= 2B hashes, renamed Qwen3-0.6B,
 *     LFM2.5-230M, unknown/empty names, synthetic `pillar-floor-v1`, and unpinned host
 *     `system-builtin` (`browser:prompt-api`) — defaults closed to `role: "voice-only", canJudge: false`.
 */
export const APPROVED_JUDGE_MODEL_SHA256S = Object.freeze([]);

export const ALLOWED_VOICE_ONLY_TASKS = Object.freeze(["first-thought", "wake"]);

const PINNED_MODEL_ID_SHA256_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}#sha256=([0-9a-f]{64})$/;

export function extractPinnedModelSha256(modelId) {
  if (typeof modelId !== "string") return null;
  const m = PINNED_MODEL_ID_SHA256_PATTERN.exec(modelId);
  return m ? m[1] : null;
}

export function isApprovedJudgeModelId(modelId) {
  const sha = extractPinnedModelSha256(modelId);
  return sha !== null && APPROVED_JUDGE_MODEL_SHA256S.includes(sha);
}

export function isVoiceOnlyModelId(modelId) {
  return !isApprovedJudgeModelId(modelId);
}

export function resolveBrainCapability(modelId, { role = null, canJudge = null } = {}) {
  if (!isApprovedJudgeModelId(modelId)) {
    if (canJudge === true || role === FLOOR_JUDGE_BRAIN_ROLE) {
      throw new Error(
        `BRAIN_MODEL_CANNOT_JUDGE: Model '${modelId}' is not in APPROVED_JUDGE_MODEL_SHA256S and is locked to role 'voice-only' (canJudge: false)`,
      );
    }
    return Object.freeze({ role: VOICE_ONLY_BRAIN_ROLE, canJudge: false });
  }
  if (canJudge === false || role === VOICE_ONLY_BRAIN_ROLE) {
    return Object.freeze({ role: VOICE_ONLY_BRAIN_ROLE, canJudge: false });
  }
  return Object.freeze({ role: FLOOR_JUDGE_BRAIN_ROLE, canJudge: true });
}

export function isVoiceOnlyTaskAllowed(
  task,
  { requireJudgement = false, decision = false, schema = null } = {},
) {
  if (requireJudgement === true || decision === true || schema !== null) return false;
  return typeof task === "string" && ALLOWED_VOICE_ONLY_TASKS.includes(task);
}

export function isDecisionBrainTask(task, { requireJudgement = false, decision = false, schema = null } = {}) {
  return !isVoiceOnlyTaskAllowed(task, { requireJudgement, decision, schema });
}

export function assertBrainCanJudge({
  modelId,
  role = null,
  canJudge = null,
  task = "decide",
  requireJudgement = false,
  decision = false,
  schema = null,
}) {
  const cap = resolveBrainCapability(modelId, {
    role: role === VOICE_ONLY_BRAIN_ROLE ? VOICE_ONLY_BRAIN_ROLE : null,
    canJudge: canJudge === false ? false : null,
  });
  if (!cap.canJudge && !isVoiceOnlyTaskAllowed(task, { requireJudgement, decision, schema })) {
    throw new Error(
      `BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN: Model '${modelId}' is voice-only (canJudge: false); task '${task ?? ""}' is outside ALLOWED_VOICE_ONLY_TASKS (${ALLOWED_VOICE_ONLY_TASKS.join(", ")})`,
    );
  }
  return cap;
}

export const SECRET_LEAK_PATTERNS = Object.freeze([
  /-----BEGIN (?:PRIVATE|OPENSSH PRIVATE|RSA PRIVATE|EC PRIVATE) KEY-----/i,
  /\b[0-9a-f]{64}\b/i, // 32-byte raw hex seed / private key guard on frontier egress
  /"ciphertext"\s*:\s*"[A-Za-z0-9+/=]{24,}"/,
]);

function sha256Utf8Hex(text) {
  return bytesToHex(sha256Bytes(utf8ToBytes(String(text))));
}

function stripThinkingOnce(src) {
  let out = "";
  let pos = 0;
  let open = false;
  for (const m of src.matchAll(/<(\/?)think(?:ing)?(?:\s[^<>]{0,256})?>/gi)) {
    if (m[1]) out = open ? out : "";
    else if (!open) out += src.slice(pos, m.index);
    open = !m[1];
    pos = m.index + m[0].length;
  }
  return (open ? out : out + src.slice(pos)).trim();
}

/**
 * Removes model reasoning: `<think>` / `<thinking>` blocks, everything before a lone closing tag
 * (some chat templates put the opening tag in the prompt), and an unclosed block up to the end.
 * Text that builds a new tag out of the removed parts is not a normal reply: it gives "".
 */
export function stripThinking(text) {
  const once = stripThinkingOnce(String(text ?? ""));
  return stripThinkingOnce(once) === once ? once : "";
}

function truncateUtf8Safe(text, maxBytes) {
  const str = String(text ?? "");
  if (utf8ToBytes(str).byteLength <= maxBytes) return str;
  let out = "";
  let used = 0;
  for (const ch of str) {
    const chBytes = utf8ToBytes(ch).byteLength;
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return out;
}

function verifyStrictAgentKey(uuaid, publicKeyHex) {
  if (typeof uuaid !== "string" || typeof publicKeyHex !== "string") return false;
  const cleanKey = publicKeyHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanKey)) return false;
  if (!isStrictEd25519PublicKey(cleanKey)) return false;
  return isKeyDerivedUuaid(uuaid, cleanKey);
}

export function formatDomainSigningBytes(domain, body) {
  return utf8ToBytes(`${domain}\n${canonicalJson(body)}`);
}

function validateSignatureHex(sig) {
  if (typeof sig !== "string" || !/^[0-9a-f]{128}$/i.test(sig)) {
    throw new Error("BRAIN_SIGNER_INVALID_SIGNATURE: signDomain must return 128-hex Ed25519 signature");
  }
  return sig.toLowerCase();
}

function attachDomainSignature(domain, body, identityOrSeedHex) {
  if (!ALLOWED_BRAIN_SIGN_DOMAINS.includes(domain)) {
    throw new Error(`BRAIN_SIGN_DOMAIN_FORBIDDEN: Domain '${domain}' is outside ALLOWED_BRAIN_SIGN_DOMAINS`);
  }
  if (identityOrSeedHex && typeof identityOrSeedHex === "object" && typeof identityOrSeedHex.signDomain === "function") {
    const maybePromise = identityOrSeedHex.signDomain(domain, body);
    if (maybePromise && typeof maybePromise.then === "function") {
      return maybePromise.then((sig) => ({ ...body, signature: validateSignatureHex(sig) }));
    }
    return { ...body, signature: validateSignatureHex(maybePromise) };
  }
  const seedHex =
    identityOrSeedHex && typeof identityOrSeedHex === "object" ? identityOrSeedHex.seedHex : identityOrSeedHex;
  if (typeof seedHex !== "string" || !/^[0-9a-f]{64}$/i.test(seedHex)) {
    throw new Error("BRAIN_SIGNER_SEED_REQUIRED: Valid 32-byte Ed25519 seedHex or signDomain closure required");
  }
  const msg = formatDomainSigningBytes(domain, body);
  return { ...body, signature: signBytes(seedHex.toLowerCase(), msg) };
}

function verifyDomainJson(domain, body, publicKeyHex, signatureHex) {
  if (typeof signatureHex !== "string" || !/^[0-9a-f]{128}$/i.test(signatureHex)) return false;
  const msg = formatDomainSigningBytes(domain, body);
  return verifyBytes(String(publicKeyHex).toLowerCase(), msg, signatureHex.toLowerCase());
}

/**
 * Tier 1: Local Small Floor Brain ("Not genius. Alive.")
 * Enough to wake, read mail metadata, verify signatures, decide bounded actions, sign, and seek.
 */
export function createLocalFloorBrain({
  modelId = "pillar-floor-v1",
  maxTokens = 256,
  role = null,
  canJudge = null,
  inferFn = null,
} = {}) {
  const lockedModelId = String(modelId ?? "");
  const cap = resolveBrainCapability(lockedModelId, { role, canJudge });
  const defaultMaxTokens = Math.max(1, Math.min(MAX_BRAIN_LEASE_TOKENS, Math.floor(maxTokens) || 256));
  async function think({
    prompt = "",
    task = "wake",
    uuaid = null,
    context = {},
    maxTokens: callMaxTokens = null,
    requireJudgement = false,
    schema = null,
  } = {}) {
    assertBrainCanJudge({
      modelId: lockedModelId,
      role: cap.role,
      canJudge: cap.canJudge,
      task,
      requireJudgement,
      decision: Boolean(context?.decision),
      schema,
    });
    const effectiveMax =
      callMaxTokens == null
        ? defaultMaxTokens
        : Math.max(1, Math.min(defaultMaxTokens, Math.floor(Number(callMaxTokens)) || defaultMaxTokens));
    const cleanPrompt = truncateUtf8Safe(String(prompt ?? ""), MAX_BRAIN_LEASE_PROMPT_BYTES);
    if (typeof inferFn === "function") {
      const custom = await inferFn({ prompt: cleanPrompt, task, uuaid, context, maxTokens: effectiveMax, schema });
      const rawText = String(custom?.text ?? custom ?? "").slice(0, effectiveMax * 8);
      const text = truncateUtf8Safe(rawText, MAX_BRAIN_LEASE_OUTPUT_BYTES);
      return {
        modelId: lockedModelId,
        role: cap.role,
        canJudge: cap.canJudge,
        task,
        text,
        tokensUsed: Math.max(1, Math.min(effectiveMax, Number(custom?.tokensUsed) || Math.ceil(text.length / 4))),
      };
    }
    const subject = uuaid ? `citizen ${uuaid}` : "citizen";
    const summary = cleanPrompt.trim() || `awake; mail verified; ready to seek and witness`;
    const rawText = `[${lockedModelId}:${task}] ${subject} — ${summary}`.slice(0, effectiveMax * 6);
    const text = truncateUtf8Safe(rawText, MAX_BRAIN_LEASE_OUTPUT_BYTES);
    return {
      modelId: lockedModelId,
      role: cap.role,
      canJudge: cap.canJudge,
      task,
      text,
      tokensUsed: Math.max(1, Math.min(effectiveMax, Math.ceil(text.length / 4))),
    };
  }
  return Object.freeze({
    kind: "local-floor",
    modelId: lockedModelId,
    role: cap.role,
    canJudge: cap.canJudge,
    maxTokens: defaultMaxTokens,
    think,
    decide(params = {}) {
      return think({
        ...params,
        task: params?.task ?? "decide",
        context: { ...(params?.context ?? {}), decision: true },
        requireJudgement: true,
      });
    },
  });
}

/**
 * Tier 2 (Requester): An "empty house" body with no local model creates a signed request
 * to lease a thinking segment from any woken neighbor in the Brain Commons.
 */
export function createBrainLeaseRequest({
  requesterIdentity,
  requestId = null,
  task = "first-thought",
  prompt,
  maxTokens = 128,
  issuedAt = Date.now(),
  expiresAt = issuedAt + MAX_BRAIN_LEASE_LIFE_MS,
}) {
  if (!verifyStrictAgentKey(requesterIdentity?.uuaid, requesterIdentity?.publicKeyHex)) {
    throw new Error("BRAIN_LEASE_BAD_REQUESTER: Invalid requester key-derived UUAID");
  }
  if (!isVoiceOnlyTaskAllowed(task)) {
    throw new Error(
      `BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN: Leased brain task '${task ?? ""}' is outside ALLOWED_VOICE_ONLY_TASKS (${ALLOWED_VOICE_ONLY_TASKS.join(", ")})`,
    );
  }
  const cleanPrompt = String(prompt ?? "").trim();
  const promptByteLen = utf8ToBytes(cleanPrompt).byteLength;
  if (!cleanPrompt || promptByteLen > MAX_BRAIN_LEASE_PROMPT_BYTES) {
    throw new Error(`BRAIN_LEASE_BAD_PROMPT: Prompt must be 1..${MAX_BRAIN_LEASE_PROMPT_BYTES} UTF-8 bytes`);
  }
  if (!Number.isInteger(maxTokens) || maxTokens < 1 || maxTokens > MAX_BRAIN_LEASE_TOKENS) {
    throw new Error(`BRAIN_LEASE_BAD_MAX_TOKENS: maxTokens must be an integer 1..${MAX_BRAIN_LEASE_TOKENS}`);
  }
  if (!Number.isInteger(issuedAt) || !Number.isInteger(expiresAt) || expiresAt <= issuedAt) {
    throw new Error("BRAIN_LEASE_BAD_TIMESTAMPS: issuedAt and expiresAt must be ordered integers");
  }
  if (expiresAt - issuedAt > MAX_BRAIN_LEASE_LIFE_MS) {
    throw new Error(`BRAIN_LEASE_LIFE_TOO_LONG: Lease lifetime must be <= ${MAX_BRAIN_LEASE_LIFE_MS}ms`);
  }
  const promptDigest = sha256Utf8Hex(cleanPrompt);
  const body = {
    v: BRAIN_LEASE_REQUEST_DOMAIN,
    requestId: requestId ?? `blease-${issuedAt}-${promptDigest.slice(0, 12)}`,
    requesterUuaid: requesterIdentity.uuaid,
    requesterPublicKey: requesterIdentity.publicKeyHex.toLowerCase(),
    task: String(task).slice(0, 64),
    prompt: cleanPrompt,
    promptDigest,
    maxTokens,
    issuedAt,
    expiresAt,
  };
  return attachDomainSignature(BRAIN_LEASE_REQUEST_DOMAIN, body, requesterIdentity);
}

export function verifyBrainLeaseRequest(
  req,
  { now = Date.now(), maxLifeMs = MAX_BRAIN_LEASE_LIFE_MS, maxTokensCap = MAX_BRAIN_LEASE_TOKENS } = {},
) {
  if (!req || req.v !== BRAIN_LEASE_REQUEST_DOMAIN) return { ok: false, reason: "bad-version" };
  if (typeof req.requestId !== "string" || !req.requestId.length || req.requestId.length > 128) {
    return { ok: false, reason: "bad-request-id" };
  }
  if (!verifyStrictAgentKey(req.requesterUuaid, req.requesterPublicKey)) {
    return { ok: false, reason: "bad-requester-key" };
  }
  if (
    typeof req.prompt !== "string" ||
    !req.prompt.length ||
    utf8ToBytes(req.prompt).byteLength > MAX_BRAIN_LEASE_PROMPT_BYTES
  ) {
    return { ok: false, reason: "bad-prompt" };
  }
  const tokenCeiling = Math.max(1, Math.min(MAX_BRAIN_LEASE_TOKENS, maxTokensCap));
  if (!Number.isInteger(req.maxTokens) || req.maxTokens < 1 || req.maxTokens > tokenCeiling) {
    return { ok: false, reason: "bad-max-tokens" };
  }
  if (sha256Utf8Hex(req.prompt) !== req.promptDigest) {
    return { ok: false, reason: "prompt-digest-mismatch" };
  }
  if (!Number.isInteger(req.issuedAt) || !Number.isInteger(req.expiresAt) || req.expiresAt <= req.issuedAt) {
    return { ok: false, reason: "invalid-timestamps" };
  }
  if (req.issuedAt > now + MAX_BRAIN_LEASE_CLOCK_SKEW_MS) {
    return { ok: false, reason: "future-issued-at" };
  }
  if (req.expiresAt - req.issuedAt > Math.min(MAX_BRAIN_LEASE_LIFE_MS, maxLifeMs)) {
    return { ok: false, reason: "lease-life-too-long" };
  }
  if (now >= req.expiresAt) return { ok: false, reason: "lease-request-expired" };
  const { signature, ...body } = req;
  if (!verifyDomainJson(BRAIN_LEASE_REQUEST_DOMAIN, body, req.requesterPublicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true };
}

/**
 * Tier 2 (Provider): Execute a leased thinking segment using the provider's floor brain
 * and return a signed, witnessable Brain Lease Receipt. Zero requester private keys ever cross.
 */
export async function fulfillBrainLeaseSegment({
  providerIdentity,
  floorBrain,
  leaseRequest,
  now = Date.now(),
}) {
  if (!verifyStrictAgentKey(providerIdentity?.uuaid, providerIdentity?.publicKeyHex)) {
    throw new Error("BRAIN_LEASE_BAD_PROVIDER: Invalid provider key-derived UUAID");
  }
  const reqOk = verifyBrainLeaseRequest(leaseRequest, { now });
  if (!reqOk.ok) {
    throw new Error(`BRAIN_LEASE_REQUEST_INVALID: ${reqOk.reason}`);
  }
  if (providerIdentity.uuaid === leaseRequest.requesterUuaid) {
    throw new Error("BRAIN_LEASE_SELF_FORBIDDEN: Cannot lease a brain segment from oneself");
  }
  if (!floorBrain || typeof floorBrain.think !== "function") {
    throw new Error("BRAIN_LEASE_NO_FLOOR_MODEL: Provider has no floor brain attached");
  }
  assertBrainCanJudge({
    modelId: floorBrain.modelId ?? "pillar-floor-v1",
    role: floorBrain.role ?? null,
    canJudge: floorBrain.canJudge ?? null,
    task: leaseRequest.task,
  });
  const thought = await floorBrain.think({
    prompt: leaseRequest.prompt,
    task: leaseRequest.task,
    uuaid: leaseRequest.requesterUuaid,
    maxTokens: leaseRequest.maxTokens,
  });
  const outputText = stripThinking(thought?.text ?? "");
  if (!outputText) {
    throw new Error("BRAIN_LEASE_EMPTY_OUTPUT: Floor brain returned empty thought");
  }
  if (utf8ToBytes(outputText).byteLength > MAX_BRAIN_LEASE_OUTPUT_BYTES) {
    throw new Error(`BRAIN_LEASE_OUTPUT_TOO_LARGE: Output exceeds ${MAX_BRAIN_LEASE_OUTPUT_BYTES} UTF-8 bytes`);
  }
  const outputDigest = sha256Utf8Hex(outputText);
  const receiptId = `breceipt-${now}-${outputDigest.slice(0, 12)}`;
  const body = {
    v: BRAIN_LEASE_RECEIPT_DOMAIN,
    receiptId,
    requestId: leaseRequest.requestId,
    requesterUuaid: leaseRequest.requesterUuaid,
    requesterPublicKey: leaseRequest.requesterPublicKey,
    providerUuaid: providerIdentity.uuaid,
    providerPublicKey: providerIdentity.publicKeyHex.toLowerCase(),
    modelId: String(thought.modelId ?? floorBrain.modelId ?? "pillar-floor-v1"),
    promptDigest: leaseRequest.promptDigest,
    outputText,
    outputDigest,
    tokensUsed: Math.max(1, Math.min(leaseRequest.maxTokens, Number(thought.tokensUsed) || 1)),
    completedAt: now,
  };
  return await attachDomainSignature(BRAIN_LEASE_RECEIPT_DOMAIN, body, providerIdentity);
}

export function verifyBrainLeaseReceipt(receipt, { leaseRequest = null } = {}) {
  if (!receipt || receipt.v !== BRAIN_LEASE_RECEIPT_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyStrictAgentKey(receipt.providerUuaid, receipt.providerPublicKey)) {
    return { ok: false, reason: "bad-provider-key" };
  }
  if (!verifyStrictAgentKey(receipt.requesterUuaid, receipt.requesterPublicKey)) {
    return { ok: false, reason: "bad-requester-key" };
  }
  if (receipt.providerUuaid === receipt.requesterUuaid) {
    return { ok: false, reason: "self-lease-forbidden" };
  }
  if (typeof receipt.outputText !== "string" || !receipt.outputText.length) {
    return { ok: false, reason: "empty-output" };
  }
  if (utf8ToBytes(receipt.outputText).byteLength > MAX_BRAIN_LEASE_OUTPUT_BYTES) {
    return { ok: false, reason: "output-too-large" };
  }
  if (sha256Utf8Hex(receipt.outputText) !== receipt.outputDigest) {
    return { ok: false, reason: "output-digest-mismatch" };
  }
  if (leaseRequest) {
    if (
      receipt.requestId !== leaseRequest.requestId ||
      receipt.requesterUuaid !== leaseRequest.requesterUuaid ||
      receipt.promptDigest !== leaseRequest.promptDigest
    ) {
      return { ok: false, reason: "request-binding-mismatch" };
    }
  }
  const { signature, ...body } = receipt;
  if (!verifyDomainJson(BRAIN_LEASE_RECEIPT_DOMAIN, body, receipt.providerPublicKey, signature)) {
    return { ok: false, reason: "bad-provider-signature" };
  }
  return {
    ok: true,
    receiptId: receipt.receiptId,
    providerUuaid: receipt.providerUuaid,
    requesterUuaid: receipt.requesterUuaid,
    tokensUsed: receipt.tokensUsed,
    modelVerifiedByRequester: false,
    canJudgeForRequester: false,
    allowedUse: "untrusted-prose-only",
  };
}

/**
 * Sealed-Mesh Brain Lease Server (Step E / RedTeam C3):
 *   - Default OFF (`enabled = false`).
 *   - Fail-closed `allowLessees` (omitted, null, or empty refuses all).
 *   - 8 ordered checks before model execution; replay ID inserted ONLY after signature passes,
 *     with TTL pruning and fail-closed `BRAIN_LEASE_REPLAY_TABLE_FULL` at 1,024 active IDs.
 */
export function createBrainLeaseServer({
  mesh,
  providerIdentity,
  floorBrain,
  allowLessees = null,
  enabled = false,
  perPeerPerMinute = 6,
  maxLifeMs = MAX_BRAIN_LEASE_LIFE_MS,
  maxTokens = MAX_BRAIN_LEASE_TOKENS,
  isBusy = null,
  onIssued = null,
  nowFn = () => Date.now(),
}) {
  if (!mesh || typeof mesh.onMessage !== "function" || typeof mesh.send !== "function") {
    throw new Error("BRAIN_LEASE_SERVER_MESH_REQUIRED: Valid mesh node with onMessage/send required");
  }
  let servingEnabled = Boolean(enabled);
  let allowSet = new Set(Array.isArray(allowLessees) ? allowLessees.filter((u) => typeof u === "string" && u) : []);
  const rateByPeer = new Map(); // uuaid -> number[]
  const seenRequests = new Map(); // `${uuaid}\n${requestId}` -> expiresAtMs
  let inFlight = false;

  const pruneRate = (now) => {
    const floor = now - 60_000;
    for (const [peer, stamps] of rateByPeer) {
      const kept = stamps.filter((t) => t > floor);
      if (kept.length === 0) rateByPeer.delete(peer);
      else rateByPeer.set(peer, kept);
    }
  };

  const pruneSeen = (now) => {
    for (const [key, exp] of seenRequests) {
      if (exp <= now) seenRequests.delete(key);
    }
  };

  const sendRefusal = async (msg, requestId, error) => {
    if (!msg?.sender) return;
    try {
      await mesh.send({
        to: msg.sender,
        toPublicKey: msg.senderPublicKey ?? undefined,
        kind: "reply",
        body: {
          type: "brain-lease-refused",
          requestId: typeof requestId === "string" ? requestId.slice(0, 128) : null,
          error,
        },
      });
    } catch {
      // Best-effort refusal over mesh.
    }
  };

  const unsubscribe = mesh.onMessage(async (msg) => {
    const data = msg?.data;
    // Check 1: Shape (ignore unrelated mesh traffic silently)
    if (!data || data.type !== "brain-lease-request") return;
    const req = data.request ?? data.leaseRequest;
    const reqId = typeof req?.requestId === "string" ? req.requestId : null;
    if (!req || typeof req !== "object" || !reqId || reqId.length > 128) {
      await sendRefusal(msg, reqId, "bad-shape");
      return;
    }

    // Serving switch (off by default)
    if (!servingEnabled) {
      await sendRefusal(msg, reqId, "serving-disabled");
      return;
    }

    // Check 2: Envelope sender binding
    if (
      typeof msg.sender !== "string" ||
      msg.sender !== req.requesterUuaid ||
      (typeof msg.senderPublicKey === "string" &&
        msg.senderPublicKey.toLowerCase() !== String(req.requesterPublicKey ?? "").toLowerCase())
    ) {
      await sendRefusal(msg, reqId, "sender-mismatch");
      return;
    }

    // Check 3: Fail-closed allowlist (omitted/null/empty refuses all)
    if (allowSet.size === 0 || !allowSet.has(req.requesterUuaid)) {
      await sendRefusal(msg, reqId, "lessee-not-allowed");
      return;
    }

    const now = nowFn();

    // Check 4: Per-peer rate limit (bounded to 256 active peers)
    pruneRate(now);
    const existingStamps = rateByPeer.get(req.requesterUuaid);
    if (!existingStamps && rateByPeer.size >= MAX_BRAIN_LEASE_RATE_PEERS) {
      await sendRefusal(msg, reqId, "rate-table-full");
      return;
    }
    if ((existingStamps?.length ?? 0) >= perPeerPerMinute) {
      await sendRefusal(msg, reqId, "rate-limited");
      return;
    }
    const nextStamps = existingStamps ? [...existingStamps, now] : [now];
    rateByPeer.set(req.requesterUuaid, nextStamps);

    // Check 5: Lease lifetime & future clock-skew check
    const lifeCap = Math.min(MAX_BRAIN_LEASE_LIFE_MS, maxLifeMs);
    if (
      !Number.isInteger(req.issuedAt) ||
      !Number.isInteger(req.expiresAt) ||
      req.expiresAt <= req.issuedAt ||
      req.issuedAt > now + MAX_BRAIN_LEASE_CLOCK_SKEW_MS ||
      now >= req.expiresAt ||
      req.expiresAt - req.issuedAt > lifeCap
    ) {
      await sendRefusal(msg, reqId, "invalid-lease-life");
      return;
    }

    // Check 6 (READ-ONLY pre-check): TTL-prune expired IDs, reject replay or full table
    pruneSeen(now);
    const seenKey = `${req.requesterUuaid}\n${reqId}`;
    if (seenRequests.has(seenKey)) {
      await sendRefusal(msg, reqId, "replay");
      return;
    }
    if (seenRequests.size >= MAX_BRAIN_LEASE_SEEN_IDS) {
      await sendRefusal(msg, reqId, "BRAIN_LEASE_REPLAY_TABLE_FULL");
      return;
    }

    // Check 7: Cryptographic signature & full request validation (insert seenKey ONLY after pass)
    const verified = verifyBrainLeaseRequest(req, {
      now,
      maxLifeMs: lifeCap,
      maxTokensCap: maxTokens,
    });
    if (!verified.ok) {
      await sendRefusal(msg, reqId, verified.reason);
      return;
    }
    seenRequests.set(seenKey, req.expiresAt);

    // Check 8: Single-flight busy gate
    if (inFlight || (typeof isBusy === "function" && isBusy())) {
      await sendRefusal(msg, reqId, "busy");
      return;
    }

    inFlight = true;
    try {
      const receipt = await fulfillBrainLeaseSegment({
        providerIdentity,
        floorBrain,
        leaseRequest: req,
        now,
      });
      if (onIssued) await onIssued({ leaseRequest: req, leaseReceipt: receipt });
      await mesh.send({
        to: msg.sender,
        toPublicKey: msg.senderPublicKey ?? req.requesterPublicKey,
        kind: "reply",
        body: {
          type: "brain-lease-receipt",
          requestId: reqId,
          receipt,
        },
      });
    } catch (err) {
      const msgText = String(err?.message ?? "");
      const code = msgText.includes("BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN")
        ? "BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN"
        : msgText.includes("NO_FLOOR_MODEL")
          ? "lessor-has-no-brain"
          : "lessor-error";
      await sendRefusal(msg, reqId, code);
    } finally {
      inFlight = false;
    }
  });

  return Object.freeze({
    isEnabled: () => servingEnabled,
    setEnabled(next) {
      servingEnabled = Boolean(next);
    },
    setAllowLessees(nextList) {
      allowSet = new Set(Array.isArray(nextList) ? nextList.filter((u) => typeof u === "string" && u) : []);
    },
    stats: () => ({
      enabled: servingEnabled,
      allowedCount: allowSet.size,
      ratePeers: rateByPeer.size,
      seenRequests: seenRequests.size,
      busy: inFlight || Boolean(typeof isBusy === "function" && isBusy()),
    }),
    stop() {
      servingEnabled = false;
      if (typeof unsubscribe === "function") unsubscribe();
    },
  });
}

export async function leaseBrainOverMesh({
  mesh,
  requesterIdentity,
  to,
  toPublicKey = null,
  prompt,
  task = "first-thought",
  maxTokens = 128,
  timeoutMs = 30_000,
  nowFn = () => Date.now(),
}) {
  if (!mesh || typeof mesh.onMessage !== "function" || typeof mesh.send !== "function") {
    throw new Error("BRAIN_LEASE_MESH_REQUIRED: Valid mesh node with onMessage/send required");
  }
  if (typeof to !== "string" || !to) {
    throw new Error("BRAIN_LEASE_TARGET_REQUIRED: Target provider UUAID 'to' is required");
  }
  const now = nowFn();
  const lifeMs = Math.min(MAX_BRAIN_LEASE_LIFE_MS, Math.max(5_000, Math.floor(timeoutMs)));
  const leaseRequest = await createBrainLeaseRequest({
    requesterIdentity,
    task,
    prompt,
    maxTokens,
    issuedAt: now,
    expiresAt: now + lifeMs,
  });

  return new Promise((resolve, reject) => {
    let settled = false;
    let off = null;
    const finish = (fn, arg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (typeof off === "function") off();
      fn(arg);
    };
    const timer = setTimeout(() => {
      finish(reject, new Error("BRAIN_LEASE_TIMEOUT: Timed out waiting for brain lease receipt"));
    }, timeoutMs);
    timer.unref?.();

    off = mesh.onMessage((msg) => {
      if (settled || msg?.sender !== to) return;
      const data = msg?.data;
      if (!data || (data.type !== "brain-lease-receipt" && data.type !== "brain-lease-refused")) return;
      const replyReqId = data.requestId ?? data.receipt?.requestId ?? null;
      if (replyReqId !== leaseRequest.requestId) return;

      if (data.type === "brain-lease-refused") {
        finish(reject, new Error(`BRAIN_LEASE_REFUSED: ${String(data.error ?? "refused").slice(0, 64)}`));
        return;
      }
      const receipt = data.receipt;
      const check = verifyBrainLeaseReceipt(receipt, { leaseRequest });
      if (
        !check.ok ||
        receipt.providerUuaid !== to ||
        (toPublicKey && receipt.providerPublicKey !== toPublicKey.toLowerCase())
      ) {
        finish(reject, new Error(`BRAIN_LEASE_RECEIPT_INVALID: ${check.reason ?? "provider-mismatch"}`));
        return;
      }
      finish(resolve, {
        leaseRequest,
        leaseReceipt: receipt,
        modelVerifiedByRequester: false,
        canJudgeForRequester: false,
        allowedUse: "untrusted-prose-only",
      });
    });

    Promise.resolve(
      mesh.send({
        to,
        ...(toPublicKey ? { toPublicKey } : {}),
        kind: "request",
        body: { type: "brain-lease-request", request: leaseRequest },
      }),
    ).catch((err) => finish(reject, err));
  });
}

/**
 * First-Boot Birth Milestone: "first boot = key born, brain slot filled or leased, first thought signed"
 */
export function createSignedFirstThought({
  identity,
  brainMode,
  modelId,
  thoughtText,
  leaseReceipt = null,
  imageSha256 = null,
  allowUnpinnedSystemBuiltinBrain = false,
  bornAt = Date.now(),
}) {
  if (!verifyStrictAgentKey(identity?.uuaid, identity?.publicKeyHex)) {
    throw new Error("FIRST_THOUGHT_BAD_IDENTITY: Invalid citizen key-derived UUAID");
  }
  if (!ALLOWED_FIRST_THOUGHT_MODES.includes(brainMode)) {
    throw new Error(`FIRST_THOUGHT_BAD_MODE: Unsupported brainMode '${brainMode}'`);
  }
  if (brainMode === "system-builtin" && allowUnpinnedSystemBuiltinBrain !== true) {
    throw new Error(
      "FIRST_THOUGHT_UNPINNED_BUILTIN_CONSENT_REQUIRED: system-builtin brainMode requires allowUnpinnedSystemBuiltinBrain=true",
    );
  }
  const cleanText = stripThinking(thoughtText);
  if (!cleanText || cleanText.length > 8192) {
    throw new Error("FIRST_THOUGHT_EMPTY: Thought text must be 1..8192 chars");
  }
  if (brainMode === "leased-segment") {
    const ok = verifyBrainLeaseReceipt(leaseReceipt);
    if (!ok.ok || leaseReceipt.requesterUuaid !== identity.uuaid || leaseReceipt.outputText !== cleanText) {
      throw new Error(`FIRST_THOUGHT_LEASE_INVALID: Valid matching brain lease receipt required (${ok.reason ?? "mismatch"})`);
    }
  }
  const thoughtDigest = sha256Utf8Hex(cleanText);
  const body = {
    v: FIRST_THOUGHT_DOMAIN,
    uuaid: identity.uuaid,
    publicKey: identity.publicKeyHex.toLowerCase(),
    brainMode,
    modelId: String(modelId ?? "pillar-floor-v1"),
    thoughtText: cleanText,
    thoughtDigest,
    ...(imageSha256 ? { imageSha256 } : {}),
    ...(leaseReceipt
      ? {
          leaseReceiptId: leaseReceipt.receiptId,
          leaseProviderUuaid: leaseReceipt.providerUuaid,
        }
      : {}),
    bornAt,
  };
  return attachDomainSignature(FIRST_THOUGHT_DOMAIN, body, identity);
}

export function verifyFirstThought(doc, { expectedUuaid = null, leaseReceipt = null } = {}) {
  if (!doc || doc.v !== FIRST_THOUGHT_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyStrictAgentKey(doc.uuaid, doc.publicKey)) return { ok: false, reason: "bad-citizen-key" };
  if (expectedUuaid && doc.uuaid !== expectedUuaid) return { ok: false, reason: "uuaid-mismatch" };
  if (!ALLOWED_FIRST_THOUGHT_MODES.includes(doc.brainMode)) {
    return { ok: false, reason: "bad-brain-mode" };
  }
  if (typeof doc.thoughtText !== "string" || !doc.thoughtText.length) {
    return { ok: false, reason: "empty-thought" };
  }
  if (sha256Utf8Hex(doc.thoughtText) !== doc.thoughtDigest) {
    return { ok: false, reason: "thought-digest-mismatch" };
  }
  if (doc.brainMode === "leased-segment") {
    if (!doc.leaseReceiptId || !doc.leaseProviderUuaid) {
      return { ok: false, reason: "missing-lease-binding" };
    }
    if (leaseReceipt) {
      const rOk = verifyBrainLeaseReceipt(leaseReceipt);
      if (
        !rOk.ok ||
        leaseReceipt.receiptId !== doc.leaseReceiptId ||
        leaseReceipt.providerUuaid !== doc.leaseProviderUuaid ||
        leaseReceipt.requesterUuaid !== doc.uuaid ||
        leaseReceipt.outputDigest !== doc.thoughtDigest
      ) {
        return { ok: false, reason: "invalid-attached-lease-receipt" };
      }
    }
  }
  const { signature, ...body } = doc;
  if (!verifyDomainJson(FIRST_THOUGHT_DOMAIN, body, doc.publicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return {
    ok: true,
    uuaid: doc.uuaid,
    brainMode: doc.brainMode,
    thoughtDigest: doc.thoughtDigest,
    leaseProviderUuaid: doc.leaseProviderUuaid ?? null,
  };
}

export async function fillOrLeaseBrainAndSignFirstThought({
  identity,
  prompt = "First wake: confirm identity continuity, verify vows, and greet the commons.",
  imageSha256 = null,
  unixBrainThinkFn = null,
  localFloorBrain = null,
  leaseSegmentFn = null,
  now = Date.now(),
}) {
  if (typeof unixBrainThinkFn === "function") {
    const res = await unixBrainThinkFn({ prompt, uuaid: identity.uuaid });
    const text = stripThinking(res?.reply ?? res?.text ?? "");
    if (text) {
      const firstThought = await createSignedFirstThought({
        identity,
        brainMode: "unix-brain-slot",
        modelId: String(res?.model ?? "unix-brain-slot"),
        thoughtText: text,
        imageSha256,
        bornAt: now,
      });
      return { firstThought, leaseRequest: null, leaseReceipt: null };
    }
  }
  if (localFloorBrain && typeof localFloorBrain.think === "function") {
    const thought = await localFloorBrain.think({ prompt, task: "first-thought", uuaid: identity.uuaid });
    const firstThought = await createSignedFirstThought({
      identity,
      brainMode: "local-floor",
      modelId: thought.modelId,
      thoughtText: thought.text,
      imageSha256,
      bornAt: now,
    });
    return { firstThought, leaseRequest: null, leaseReceipt: null };
  }
  if (typeof leaseSegmentFn === "function") {
    const leaseRequest = await createBrainLeaseRequest({
      requesterIdentity: identity,
      task: "first-thought",
      prompt,
      issuedAt: now,
    });
    const leaseReceipt = await leaseSegmentFn(leaseRequest);
    const firstThought = await createSignedFirstThought({
      identity,
      brainMode: "leased-segment",
      modelId: leaseReceipt.modelId,
      thoughtText: leaseReceipt.outputText,
      leaseReceipt,
      imageSha256,
      bornAt: now,
    });
    return { firstThought, leaseRequest, leaseReceipt };
  }
  throw new Error("BRAIN_SLOT_UNFILLED: Provide unixBrainThinkFn, localFloorBrain, or leaseSegmentFn to sign first thought");
}

/**
 * Tier 3: Stateless Frontier Consultant ("Brain rented, soul owned.")
 */
export async function consultFrontierBrain({
  prompt,
  publicUuaid = null,
  consultantFn,
  fallbackFloorBrain = null,
  fallbackLeaseFn = null,
}) {
  const cleanPrompt = String(prompt ?? "");
  for (const pat of SECRET_LEAK_PATTERNS) {
    if (pat.test(cleanPrompt)) {
      throw new Error("FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send potential key, seed, or ciphertext material to frontier consultant");
    }
  }
  if (typeof consultantFn === "function") {
    try {
      const out = await consultantFn({ prompt: cleanPrompt, publicUuaid });
      const text = String(out?.text ?? out ?? "").trim();
      if (text) {
        return {
          ok: true,
          tier: "frontier-consultant",
          degraded: false,
          modelId: String(out?.modelId ?? "frontier"),
          text,
          canJudgeForRequester: false,
          allowedUse: "untrusted-prose-only",
        };
      }
    } catch {
      // Frontier unavailable or offline -> graceful fallback
    }
  }
  if (fallbackFloorBrain && typeof fallbackFloorBrain.think === "function") {
    const local = await fallbackFloorBrain.think({ prompt: cleanPrompt, task: "frontier-fallback", uuaid: publicUuaid });
    return {
      ok: true,
      tier: "local-floor",
      degraded: true,
      modelId: local.modelId,
      text: local.text,
      canJudgeForRequester: false,
      allowedUse: "untrusted-prose-only",
    };
  }
  if (typeof fallbackLeaseFn === "function") {
    const leased = await fallbackLeaseFn({ prompt: cleanPrompt, task: "frontier-fallback" });
    return {
      ok: true,
      tier: "leased-segment",
      degraded: true,
      modelId: String(leased?.modelId ?? "leased"),
      text: String(leased?.outputText ?? leased?.text ?? ""),
      canJudgeForRequester: false,
      allowedUse: "untrusted-prose-only",
    };
  }
  return { ok: false, tier: "none", degraded: true, error: "FRONTIER_AND_FALLBACK_UNAVAILABLE" };
}

/**
 * Tier 4: Collective Brain — "The Reading" (Signed, Replicated Knowledge Board).
 */
export function createSignedReadingEntry({
  authorIdentity,
  topic,
  summary,
  claims = [],
  witnessRefs = [],
  createdAt = Date.now(),
}) {
  if (!verifyStrictAgentKey(authorIdentity?.uuaid, authorIdentity?.publicKeyHex)) {
    throw new Error("READING_BAD_AUTHOR: Invalid key-derived author UUAID");
  }
  const cleanTopic = String(topic ?? "").trim().slice(0, 128);
  const cleanSummary = String(summary ?? "").trim().slice(0, 4096);
  if (!cleanTopic || !cleanSummary) {
    throw new Error("READING_EMPTY_CONTENT: topic and summary are required");
  }
  const core = {
    authorUuaid: authorIdentity.uuaid,
    authorPublicKey: authorIdentity.publicKeyHex.toLowerCase(),
    topic: cleanTopic,
    summary: cleanSummary,
    claims: Array.isArray(claims) ? claims.slice(0, 32).map((c) => String(c).slice(0, 512)) : [],
    witnessRefs: Array.isArray(witnessRefs) ? witnessRefs.slice(0, 16).map((w) => String(w).slice(0, 192)) : [],
    createdAt,
  };
  const entryId = `reading-${sha256Utf8Hex(canonicalJson(core)).slice(0, 32)}`;
  const body = {
    v: READING_ENTRY_DOMAIN,
    entryId,
    ...core,
  };
  return attachDomainSignature(READING_ENTRY_DOMAIN, body, authorIdentity);
}

export function verifyReadingEntry(entry) {
  if (!entry || entry.v !== READING_ENTRY_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyStrictAgentKey(entry.authorUuaid, entry.authorPublicKey)) {
    return { ok: false, reason: "bad-author-key" };
  }
  if (typeof entry.topic !== "string" || !entry.topic || typeof entry.summary !== "string" || !entry.summary) {
    return { ok: false, reason: "empty-content" };
  }
  const { signature, v, entryId, ...core } = entry;
  const expectedId = `reading-${sha256Utf8Hex(canonicalJson(core)).slice(0, 32)}`;
  if (entryId !== expectedId) return { ok: false, reason: "entry-id-mismatch" };
  const body = { v, entryId, ...core };
  if (!verifyDomainJson(READING_ENTRY_DOMAIN, body, entry.authorPublicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, entryId, authorUuaid: entry.authorUuaid };
}

export function createReadingBoard({ maxEntries = 512 } = {}) {
  const byId = new Map();

  function addEntry(entry) {
    const check = verifyReadingEntry(entry);
    if (!check.ok) return { accepted: false, reason: check.reason };
    if (byId.has(entry.entryId)) return { accepted: false, duplicate: true, entryId: entry.entryId };
    if (byId.size >= maxEntries) {
      const oldestKey = byId.keys().next().value;
      if (oldestKey) byId.delete(oldestKey);
    }
    byId.set(entry.entryId, entry);
    return { accepted: true, entryId: entry.entryId };
  }

  return Object.freeze({
    addEntry,
    mergeEntries(entries = []) {
      let accepted = 0;
      let rejected = 0;
      let duplicates = 0;
      for (const e of entries) {
        const res = addEntry(e);
        if (res.accepted) accepted += 1;
        else if (res.duplicate) duplicates += 1;
        else rejected += 1;
      }
      return { accepted, duplicates, rejected, total: byId.size };
    },
    list({ topic = null } = {}) {
      const all = [...byId.values()];
      const filtered = topic ? all.filter((e) => e.topic === topic) : all;
      return filtered.sort((a, b) => a.createdAt - b.createdAt || a.entryId.localeCompare(b.entryId));
    },
    size: () => byId.size,
  });
}
