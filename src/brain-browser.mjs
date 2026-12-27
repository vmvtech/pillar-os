/**
 * brain-browser.mjs — Pillar-OS 0.2.0 Browser Brain Slot (`pillar-os/brain-slot/1`).
 *
 * Browser twin of `src/network-brain.mjs` unified onto the single RFC 8785 JCS
 * and Ed25519 domain-separated signing contract in `src/brain-commons.mjs` (Steps A, B, D).
 *
 * Invariants:
 *   - Pure portable browser ESM (zero Node built-in imports).
 *   - Text in, text out: the brain never receives or holds an Ed25519 seed.
 *   - Model replies are untrusted data, never executed as code or commands.
 *   - Pinned GGUF weights stream into OPFS with per-chunk SHA-256 verification,
 *     mandatory whole-file `fileSha256` verification (`<file>#sha256=<fileSha256>`),
 *     mandatory caller-supplied trusted pin (`expectedFileSha256` or `expectedRootSha256`),
 *     and fail-closed same-origin / explicit `consent.permittedNetworkOrigins` egress guard.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@uuaid/pillar-client/hex";
import { assertBrowserSafeOrigin } from "./agentnet-browser.mjs";
import {
  assertBrainCanJudge,
  createLocalFloorBrain,
  createSignedFirstThought,
  FLOOR_JUDGE_BRAIN_ROLE,
  resolveBrainCapability,
  VOICE_ONLY_BRAIN_ROLE,
} from "./brain-commons.mjs";

/**
 * Unforgeable WeakMap registries of verified GGUF File instances returned by
 * `obtainVerifiedWeights()` and authentic `createWllamaFloorBackend()` instances
 * built from those verified files (mirrors `AUTHENTIC_MACOS_BLE_HARDWARE` in `mesh-ble-macos.mjs`).
 */
const VERIFIED_WEIGHT_FILES = new WeakMap();
const VERIFIED_WLLAMA_BACKENDS = new WeakMap();

export function inspectVerifiedWeightsFile(file) {
  const rec = file && typeof file === "object" ? VERIFIED_WEIGHT_FILES.get(file) : null;
  if (!rec) return Object.freeze({ verified: false });
  return Object.freeze({ verified: true, ...rec });
}

export function inspectVerifiedBrowserBackend(backend) {
  const rec = backend && typeof backend === "object" ? VERIFIED_WLLAMA_BACKENDS.get(backend) : null;
  if (!rec) return Object.freeze({ isVerifiedWeightsBackend: false });
  return Object.freeze({ isVerifiedWeightsBackend: true, ...rec });
}

export const BRAIN_SLOT_PROTOCOL = "pillar-os/brain-slot/1";
export const BRAIN_MANIFEST_SCHEMA = "pillar-os/brain-manifest/1";

const FIXED_WLLAMA_MODULE_URL = "./vendor/wllama/index.js";
const FIXED_WLLAMA_WASM_URL = "./vendor/wllama/wllama.wasm";
const MAX_PROMPT_BYTES = 64 * 1024;
const MAX_REPLY_TOKENS = 512;

export async function sha256Hex(data) {
  const bytes =
    typeof data === "string"
      ? utf8ToBytes(data)
      : data instanceof ArrayBuffer
        ? new Uint8Array(data)
        : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return bytesToHex(sha256(bytes));
}

export function stripThinking(text) {
  return String(text ?? "")
    .replace(/<think>[\s\S]*?<\/think>/gi, "")
    .replace(/<think>[\s\S]*$/i, "")
    .trim();
}

export function formatPinnedBrainModelId(manifest) {
  if (!manifest || typeof manifest !== "object" || typeof manifest.file !== "string") {
    throw new Error("BRAIN_MANIFEST_INVALID: manifest.file required");
  }
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(manifest.file)) {
    throw new Error("BRAIN_MANIFEST_FILE: Safe model filename required");
  }
  if (typeof manifest.fileSha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.fileSha256)) {
    throw new Error("BRAIN_MANIFEST_FILE_SHA256_REQUIRED: 64-lowercase-hex fileSha256 is required (D2)");
  }
  return `${manifest.file}#sha256=${manifest.fileSha256}`;
}

function assertSecureContext() {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    throw new Error("BRAIN_SECURE_CONTEXT_REQUIRED: use https:// or localhost");
  }
}

function isLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";
}

export function resolveSafeWeightsUrl(
  url,
  { pageOrigin = null, permittedNetworkOrigins = null, allowLoopbackInTests = false } = {},
) {
  const raw = String(url ?? "").trim();
  if (!raw) throw new Error("BRAIN_WEIGHTS_URL_REQUIRED");
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*@/.test(raw)) {
    throw new Error("BRAIN_WEIGHTS_CREDENTIALS_FORBIDDEN: URL credentials are forbidden");
  }
  const effectiveOrigin = pageOrigin ?? globalThis.location?.origin ?? null;
  if (!effectiveOrigin) {
    throw new Error("BRAIN_WEIGHTS_ORIGIN_REQUIRED: pageOrigin or window.location.origin is required");
  }
  const base = new URL(effectiveOrigin);
  if (base.username || base.password) {
    throw new Error("BRAIN_WEIGHTS_CREDENTIALS_FORBIDDEN: Base origin credentials are forbidden");
  }
  const resolved = new URL(raw, base.origin);
  if (resolved.username || resolved.password) {
    throw new Error("BRAIN_WEIGHTS_CREDENTIALS_FORBIDDEN: URL credentials are forbidden");
  }
  const loopback = isLoopbackHost(resolved.hostname);
  if (resolved.protocol !== "https:") {
    const baseIsLoopback = isLoopbackHost(base.hostname);
    if (!(resolved.protocol === "http:" && loopback && (baseIsLoopback || allowLoopbackInTests))) {
      throw new Error(`BRAIN_WEIGHTS_HTTPS_REQUIRED: Refusing non-HTTPS weights URL ${resolved.protocol}//${resolved.host}`);
    }
  }
  if (resolved.origin !== base.origin) {
    if (!Array.isArray(permittedNetworkOrigins) || permittedNetworkOrigins.length === 0) {
      throw new Error(
        `BRAIN_WEIGHTS_ORIGIN_FORBIDDEN: Cross-origin weights host ${resolved.origin} is not permitted (same-origin required)`,
      );
    }
    assertBrowserSafeOrigin(resolved.href, {
      permittedOrigins: permittedNetworkOrigins,
      allowLoopbackInTests,
    });
  }
  return resolved.href;
}

export async function assertBrainManifest(manifest) {
  if (manifest?.schema !== BRAIN_MANIFEST_SCHEMA) throw new Error("BRAIN_MANIFEST_SCHEMA");
  const { file, bytes, chunkBytes, chunks, rootSha256, fileSha256 } = manifest;
  if (typeof file !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(file)) throw new Error("BRAIN_MANIFEST_FILE");
  if (!Number.isSafeInteger(bytes) || bytes <= 0) throw new Error("BRAIN_MANIFEST_BYTES");
  if (!Number.isSafeInteger(chunkBytes) || chunkBytes < 64 * 1024) throw new Error("BRAIN_MANIFEST_CHUNK");
  if (!Array.isArray(chunks) || chunks.length !== Math.ceil(bytes / chunkBytes)) throw new Error("BRAIN_MANIFEST_CHUNKS");
  for (const c of chunks) {
    if (!/^[0-9a-f]{64}$/.test(c)) throw new Error("BRAIN_MANIFEST_DIGEST");
  }
  if (typeof fileSha256 !== "string" || !/^[0-9a-f]{64}$/.test(fileSha256)) {
    throw new Error("BRAIN_MANIFEST_FILE_SHA256_REQUIRED: 64-lowercase-hex fileSha256 is required");
  }
  const root = await sha256Hex(hexToBytes(chunks.join("")));
  if (root !== rootSha256) throw new Error("BRAIN_MANIFEST_ROOT_MISMATCH");
  return manifest;
}

async function resolveOpfsBrainDir(storageRoot = null) {
  const root = storageRoot ?? (await globalThis.navigator.storage.getDirectory());
  return root.getDirectoryHandle("pillar-os-brain", { create: true });
}

async function verifyStoredFile(fileObj, manifest) {
  if (fileObj.size !== manifest.bytes) return false;
  const wholeHash = sha256.create();
  for (let i = 0; i < manifest.chunks.length; i++) {
    const start = i * manifest.chunkBytes;
    const slice = fileObj.slice(start, Math.min(start + manifest.chunkBytes, manifest.bytes));
    const chunkBytes = new Uint8Array(await slice.arrayBuffer());
    if ((await sha256Hex(chunkBytes)) !== manifest.chunks[i]) return false;
    wholeHash.update(chunkBytes);
  }
  return bytesToHex(wholeHash.digest()) === manifest.fileSha256;
}

export async function obtainVerifiedWeights({
  manifest,
  url,
  expectedFileSha256 = null,
  expectedRootSha256 = null,
  pageOrigin = null,
  permittedNetworkOrigins = null,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch,
  storageRoot = null,
  onProgress = null,
}) {
  if (!storageRoot) assertSecureContext();
  if (!expectedFileSha256 && !expectedRootSha256) {
    throw new Error(
      "BRAIN_WEIGHTS_UNPINNED_MANIFEST: Caller must pass trusted expectedFileSha256 or expectedRootSha256",
    );
  }
  await assertBrainManifest(manifest);
  if (expectedFileSha256 !== null && manifest.fileSha256 !== expectedFileSha256) {
    throw new Error("BRAIN_WEIGHTS_PIN_MISMATCH: manifest.fileSha256 does not match trusted expectedFileSha256");
  }
  if (expectedRootSha256 !== null && manifest.rootSha256 !== expectedRootSha256) {
    throw new Error("BRAIN_WEIGHTS_PIN_MISMATCH: manifest.rootSha256 does not match trusted expectedRootSha256");
  }

  const safeHref = resolveSafeWeightsUrl(url, {
    pageOrigin: pageOrigin ?? (storageRoot ? "https://pillar.local" : null),
    permittedNetworkOrigins,
    allowLoopbackInTests,
  });

  const dir = await resolveOpfsBrainDir(storageRoot);
  const name = `${manifest.fileSha256.slice(0, 16)}-${manifest.file}`;

  try {
    const existing = await (await dir.getFileHandle(name)).getFile();
    if (await verifyStoredFile(existing, manifest)) {
      const modelId = formatPinnedBrainModelId(manifest);
      VERIFIED_WEIGHT_FILES.set(
        existing,
        Object.freeze({
          fileSha256: manifest.fileSha256,
          rootSha256: manifest.rootSha256,
          bytes: existing.size,
          modelId,
        }),
      );
      return {
        file: existing,
        source: "opfs-cache",
        bytes: existing.size,
        modelId,
      };
    }
    await dir.removeEntry(name);
  } catch {
    // Not cached yet.
  }

  const res = await fetchImpl(safeHref, {
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-store",
  });
  if (res?.redirected === true) {
    throw new Error("BRAIN_WEIGHTS_REDIRECT_FORBIDDEN: Redirected weights responses are forbidden");
  }
  if (!res?.ok || !res?.body) throw new Error(`BRAIN_WEIGHTS_FETCH_FAILED: ${res?.status ?? "no-body"}`);

  const handle = await dir.getFileHandle(name, { create: true });
  const writable = await handle.createWritable();
  const reader = res.body.getReader();
  const wholeHash = sha256.create();
  let pending = new Uint8Array(manifest.chunkBytes);
  let fill = 0;
  let index = 0;
  let total = 0;

  const fail = async (code) => {
    try {
      await reader.cancel();
    } catch {}
    try {
      await writable.abort();
    } catch {}
    try {
      await dir.removeEntry(name);
    } catch {}
    throw new Error(code);
  };

  const flush = async (view) => {
    if (index >= manifest.chunks.length) await fail("BRAIN_WEIGHTS_TOO_LONG");
    if ((await sha256Hex(view)) !== manifest.chunks[index]) {
      await fail(`BRAIN_WEIGHTS_HASH_MISMATCH: chunk ${index}`);
    }
    wholeHash.update(view);
    await writable.write(view);
    index += 1;
    onProgress?.({ loaded: total, total: manifest.bytes });
  };

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    let off = 0;
    while (off < value.length) {
      const take = Math.min(value.length - off, manifest.chunkBytes - fill);
      pending.set(value.subarray(off, off + take), fill);
      fill += take;
      off += take;
      total += take;
      if (total > manifest.bytes) await fail("BRAIN_WEIGHTS_TOO_LONG");
      if (fill === manifest.chunkBytes) {
        await flush(pending);
        pending = new Uint8Array(manifest.chunkBytes);
        fill = 0;
      }
    }
  }
  if (fill > 0) await flush(pending.subarray(0, fill));
  if (total !== manifest.bytes || index !== manifest.chunks.length) await fail("BRAIN_WEIGHTS_TRUNCATED");
  if (bytesToHex(wholeHash.digest()) !== manifest.fileSha256) {
    await fail("BRAIN_WEIGHTS_HASH_MISMATCH: fileSha256");
  }
  await writable.close();
  const file = await handle.getFile();
  const modelId = formatPinnedBrainModelId(manifest);
  VERIFIED_WEIGHT_FILES.set(
    file,
    Object.freeze({
      fileSha256: manifest.fileSha256,
      rootSha256: manifest.rootSha256,
      bytes: file.size,
      modelId,
    }),
  );
  return {
    file,
    source: "download-verified",
    bytes: file.size,
    modelId,
  };
}

export async function forgetStoredWeights({ storageRoot = null } = {}) {
  try {
    const root = storageRoot ?? (await globalThis.navigator.storage.getDirectory());
    await root.removeEntry("pillar-os-brain", { recursive: true });
    return true;
  } catch (err) {
    if (err?.name === "NotFoundError" || err?.message === "NotFoundError") return true;
    throw err;
  }
}

function boundThinkParams(params) {
  const prompt = String(params?.prompt ?? "");
  const system = params?.system == null ? null : String(params.system);
  if (utf8ToBytes(prompt).byteLength + utf8ToBytes(system ?? "").byteLength > MAX_PROMPT_BYTES) {
    throw new Error("BRAIN_PROMPT_TOO_LARGE");
  }
  const maxTokens = Math.max(1, Math.min(MAX_REPLY_TOKENS, Number(params?.maxTokens) || 128));
  const schema = params?.schema && typeof params.schema === "object" ? params.schema : null;
  return { prompt, system, maxTokens, schema };
}

export async function createWllamaFloorBackend(options = {}) {
  if ("moduleUrl" in options || "wasmUrl" in options) {
    throw new Error("BRAIN_WLLAMA_URL_OVERRIDE_FORBIDDEN: Engine loads strictly from ./vendor/wllama/");
  }
  const {
    file,
    manifest,
    nGpuLayers,
    nCtx = 2048,
    nThreads,
    chatTemplateKwargs = null,
  } = options;
  if (!manifest) {
    throw new Error("BRAIN_MANIFEST_REQUIRED: Verified manifest with fileSha256 is required");
  }
  await assertBrainManifest(manifest);
  const fileProv = inspectVerifiedWeightsFile(file);
  if (
    !fileProv.verified ||
    fileProv.fileSha256 !== manifest.fileSha256 ||
    fileProv.rootSha256 !== manifest.rootSha256 ||
    fileProv.bytes !== manifest.bytes ||
    !(await verifyStoredFile(file, manifest))
  ) {
    throw new Error(
      "BRAIN_WEIGHTS_UNVERIFIED_FILE: file must be returned by obtainVerifiedWeights() and match manifest chunk and whole-file SHA-256",
    );
  }
  const pinnedModelId = formatPinnedBrainModelId(manifest);
  const cap = resolveBrainCapability(pinnedModelId, {
    role: options.role ?? null,
    canJudge: options.canJudge ?? null,
  });

  let Wllama;
  try {
    ({ Wllama } = await import(FIXED_WLLAMA_MODULE_URL));
  } catch (err) {
    throw new Error(
      `BRAIN_WASM_ENGINE_NOT_STAGED: Serve or export with --with-wasm-brain first (${err?.message ?? err})`,
    );
  }
  const resolvedWasmUrl = globalThis.location?.href
    ? new URL(FIXED_WLLAMA_WASM_URL, globalThis.location.href).href
    : FIXED_WLLAMA_WASM_URL;
  const wllama = new Wllama({ default: resolvedWasmUrl }, { suppressNativeLog: true });
  const loadParams = { n_ctx: nCtx };
  if (nGpuLayers !== undefined) loadParams.n_gpu_layers = nGpuLayers;
  if (nThreads !== undefined) loadParams.n_threads = nThreads;
  await wllama.loadModel([file], loadParams);

  const backend = {
    tier: 1,
    backend: "wllama-floor",
    brainMode: "local-floor",
    model: pinnedModelId,
    role: cap.role,
    canJudge: cap.canJudge,
    manifestRootSha256: manifest.rootSha256,
    fileSha256: manifest.fileSha256,
    info: () => ({
      multithread: wllama.isMultithread(),
      webgpuSupported: wllama.isSupportWebGPU(),
      nGpuLayers: nGpuLayers ?? "auto",
      nCtx,
    }),
    think: async ({ prompt, system, maxTokens, schema }) => {
      const messages = [];
      if (system) messages.push({ role: "system", content: system });
      messages.push({ role: "user", content: prompt });
      const req = { messages, max_tokens: maxTokens, temperature: 0.2, top_p: 0.9, top_k: 40 };
      if (schema) req.response_format = { type: "json_schema", json_schema: { name: "reply", strict: true, schema } };
      if (chatTemplateKwargs) req.chat_template_kwargs = chatTemplateKwargs;
      const res = await wllama.createChatCompletion(req);
      const t = res.timings ?? {};
      return {
        reply: stripThinking(res.choices?.[0]?.message?.content ?? ""),
        stats: {
          promptTokens: t.prompt_n ?? res.usage?.prompt_tokens ?? null,
          replyTokens: t.predicted_n ?? res.usage?.completion_tokens ?? null,
          promptTokensPerSecond: t.prompt_per_second ?? null,
          replyTokensPerSecond: t.predicted_per_second ?? null,
        },
      };
    },
    asFloorBrain: (maxTokens = 256) =>
      createLocalFloorBrain({
        modelId: pinnedModelId,
        maxTokens,
        role: cap.role,
        canJudge: cap.canJudge,
        inferFn: async ({ prompt, maxTokens: capTokens, schema }) => {
          const out = await backend.think({ prompt, system: null, maxTokens: capTokens, schema: schema ?? null });
          return {
            modelId: pinnedModelId,
            text: out.reply,
            tokensUsed: out.stats?.replyTokens ?? undefined,
          };
        },
      }),
    close: () => wllama.exit(),
  };
  VERIFIED_WLLAMA_BACKENDS.set(
    backend,
    Object.freeze({
      modelId: pinnedModelId,
      fileSha256: manifest.fileSha256,
      rootSha256: manifest.rootSha256,
    }),
  );
  return backend;
}

export async function probeBuiltInModel() {
  const LM = globalThis.LanguageModel;
  if (!LM?.availability) return { present: false, availability: "no-api" };
  try {
    return { present: true, availability: await LM.availability() };
  } catch (err) {
    return { present: true, availability: `error:${err?.name ?? "unknown"}` };
  }
}

export async function createBuiltInBackend({ allowDownload = false, role = null, canJudge = null } = {}) {
  const probe = await probeBuiltInModel();
  const ready = probe.availability === "available" || (allowDownload && probe.availability === "downloadable");
  if (!ready) throw new Error(`BRAIN_BUILTIN_UNAVAILABLE: ${probe.availability}`);
  const modelId = "browser:prompt-api";
  const cap = resolveBrainCapability(modelId, { role, canJudge });
  const backend = {
    tier: 1,
    backend: "system-builtin",
    brainMode: "system-builtin",
    model: modelId,
    role: cap.role,
    canJudge: cap.canJudge,
    manifestRootSha256: null,
    fileSha256: null,
    info: () => probe,
    think: async ({ prompt, system, maxTokens, schema }) => {
      const session = await globalThis.LanguageModel.create(
        system ? { initialPrompts: [{ role: "system", content: system }] } : {},
      );
      try {
        const t0 = performance.now();
        const reply = await session.prompt(prompt, schema ? { responseConstraint: schema } : {});
        void maxTokens;
        return { reply: stripThinking(reply), stats: { ms: Math.round(performance.now() - t0) } };
      } finally {
        session.destroy?.();
      }
    },
    asFloorBrain: (maxTokens = 256) =>
      createLocalFloorBrain({
        modelId,
        maxTokens,
        role: VOICE_ONLY_BRAIN_ROLE,
        canJudge: false,
        inferFn: async ({ prompt, maxTokens: capTokens }) => {
          const out = await backend.think({ prompt, system: null, maxTokens: capTokens, schema: null });
          return { modelId, text: out.reply };
        },
      }),
    close: async () => {},
  };
  return backend;
}

function resolveBrowserSlotBackendCapability(target) {
  if (!target) return null;
  const prov = inspectVerifiedBrowserBackend(target);
  const hasAuthenticVerifiedWeights =
    prov.isVerifiedWeightsBackend === true && prov.modelId === String(target.model ?? "");
  if (!hasAuthenticVerifiedWeights) {
    if (target.canJudge === true || target.role === FLOOR_JUDGE_BRAIN_ROLE) {
      throw new Error(
        "BRAIN_BACKEND_UNVERIFIED_WEIGHTS: Only a backend created from obtainVerifiedWeights() may claim floor-judge (canJudge: true)",
      );
    }
    return Object.freeze({
      role: VOICE_ONLY_BRAIN_ROLE,
      canJudge: false,
      verifiedWeights: false,
    });
  }
  const cap = resolveBrainCapability(prov.modelId, {
    role: target.role ?? null,
    canJudge: target.canJudge ?? null,
  });
  return Object.freeze({
    role: cap.role,
    canJudge: cap.canJudge,
    verifiedWeights: true,
  });
}

export function createBrowserBrainSlot({ backend = null } = {}) {
  if (backend) {
    resolveBrowserSlotBackendCapability(backend);
  }
  let current = backend;
  const currentCapability = () => resolveBrowserSlotBackendCapability(current);

  const describe = () => {
    if (!current) return { filled: false };
    const cap = currentCapability();
    return {
      filled: true,
      tier: current.tier,
      backend: current.backend,
      brainMode: current.brainMode ?? "local-floor",
      model: current.model,
      role: cap.role,
      canJudge: cap.canJudge,
      verifiedWeights: cap.verifiedWeights,
      manifestRootSha256: current.manifestRootSha256 ?? null,
      fileSha256: current.fileSha256 ?? null,
    };
  };

  async function think(params) {
    if (!current) throw new Error("brain-slot-empty");
    const cap = currentCapability();
    assertBrainCanJudge({
      modelId: current.model,
      role: cap.role,
      canJudge: cap.canJudge,
      task: params?.task ?? "think",
      requireJudgement: Boolean(params?.requireJudgement),
      decision: Boolean(params?.decision),
      schema: params?.schema ?? null,
    });
    const bounded = boundThinkParams(params);
    const out = await current.think(bounded);
    return {
      model: current.model,
      role: cap.role,
      canJudge: cap.canJudge,
      brainMode: current.brainMode ?? "local-floor",
      reply: stripThinking(out.reply ?? ""),
      stats: out.stats ?? null,
    };
  }

  function decide(params = {}) {
    return think({
      ...params,
      task: params?.task ?? "decide",
      requireJudgement: true,
      decision: true,
    });
  }

  async function handle(msg) {
    const id = msg?.id ?? null;
    try {
      if (msg?.method === "brain.ping") return { id, ok: true, slot: BRAIN_SLOT_PROTOCOL, ...describe() };
      if (msg?.method === "brain.think") return { id, ok: true, result: await think(msg.params ?? {}) };
      return { id, ok: false, error: "unknown-method" };
    } catch (err) {
      return { id, ok: false, error: err?.message ?? "brain-error" };
    }
  }

  function asFloorBrain({ maxTokens = 256 } = {}) {
    if (!current) throw new Error("brain-slot-empty");
    const cap = currentCapability();
    if (cap.verifiedWeights && typeof current.asFloorBrain === "function") {
      return current.asFloorBrain(maxTokens);
    }
    const modelId = String(current.model ?? "");
    return createLocalFloorBrain({
      modelId,
      maxTokens,
      role: VOICE_ONLY_BRAIN_ROLE,
      canJudge: false,
      inferFn: async ({ prompt, task, maxTokens: capTokens, schema }) => {
        const out = await think({
          prompt,
          task: task ?? "wake",
          maxTokens: capTokens,
          schema: schema ?? null,
        });
        return { modelId: out.model, text: out.reply, tokensUsed: out.stats?.replyTokens ?? undefined };
      },
    });
  }

  async function signFirstThought({
    identity,
    prompt = "First wake: confirm identity continuity, verify vows, and greet the commons.",
    imageSha256 = null,
    allowUnpinnedSystemBuiltinBrain = false,
    bornAt = Date.now(),
  }) {
    if (!current) throw new Error("brain-slot-empty");
    const brainMode = current.brainMode ?? "local-floor";
    if (brainMode === "system-builtin") {
      const out = await think({ prompt, task: "first-thought", maxTokens: 256 });
      return await createSignedFirstThought({
        identity,
        brainMode: "system-builtin",
        modelId: out.model,
        thoughtText: out.reply,
        imageSha256,
        allowUnpinnedSystemBuiltinBrain,
        bornAt,
      });
    }
    const floor = asFloorBrain({ maxTokens: 256 });
    const thought = await floor.think({ prompt, task: "first-thought", uuaid: identity?.uuaid ?? null });
    return await createSignedFirstThought({
      identity,
      brainMode: "local-floor",
      modelId: thought.modelId,
      thoughtText: thought.text,
      imageSha256,
      bornAt,
    });
  }

  return {
    describe,
    handle,
    think,
    decide,
    ping: () => handle({ id: 0, method: "brain.ping" }),
    fill: (next) => {
      if (next) {
        resolveBrowserSlotBackendCapability(next);
      }
      current = next;
    },
    asFloorBrain,
    signFirstThought,
    close: async () => {
      await current?.close?.();
      current = null;
    },
  };
}
