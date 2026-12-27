import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@uuaid/pillar-client/hex";
import { generateIdentity, identityFromSeed, signBytes } from "@uuaid/pillar-client/identity";

import {
  ALLOWED_BRAIN_SIGN_DOMAINS,
  BRAIN_LEASE_RECEIPT_DOMAIN,
  createBrainLeaseRequest,
  createLocalFloorBrain,
  createSignedFirstThought,
  formatDomainSigningBytes,
  fulfillBrainLeaseSegment,
  MAX_BRAIN_LEASE_PROMPT_BYTES,
  verifyBrainLeaseReceipt,
  verifyBrainLeaseRequest,
  verifyFirstThought,
} from "../src/brain-commons.mjs";
import {
  BRAIN_MANIFEST_SCHEMA,
  BRAIN_SLOT_PROTOCOL,
  createBrowserBrainSlot,
  forgetStoredWeights,
  formatPinnedBrainModelId,
  obtainVerifiedWeights,
  sha256Hex,
  stripThinking,
} from "../src/brain-browser.mjs";

const PKG_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function createFakeOpfsRoot() {
  const dirs = new Map();
  return {
    dirs,
    async getDirectoryHandle(dirName, { create = false } = {}) {
      if (!dirs.has(dirName)) {
        if (!create) throw new Error("NotFoundError");
        dirs.set(dirName, new Map());
      }
      const files = dirs.get(dirName);
      return {
        async getFileHandle(fileName, { create: createFile = false } = {}) {
          if (!files.has(fileName)) {
            if (!createFile) throw new Error("NotFoundError");
            files.set(fileName, new Uint8Array(0));
          }
          return {
            async getFile() {
              const bytes = files.get(fileName);
              if (!bytes) throw new Error("NotFoundError");
              return new File([bytes], fileName);
            },
            async createWritable() {
              const chunks = [];
              return {
                async write(view) {
                  chunks.push(new Uint8Array(view));
                },
                async close() {
                  const total = chunks.reduce((s, c) => s + c.byteLength, 0);
                  const merged = new Uint8Array(total);
                  let off = 0;
                  for (const c of chunks) {
                    merged.set(c, off);
                    off += c.byteLength;
                  }
                  files.set(fileName, merged);
                },
                async abort() {
                  files.delete(fileName);
                },
              };
            },
          };
        },
        async removeEntry(fileName) {
          files.delete(fileName);
        },
      };
    },
    async removeEntry(dirName) {
      if (!dirs.has(dirName)) throw new Error("NotFoundError");
      dirs.delete(dirName);
    },
  };
}

test("Browser Brain Step A (T1.1-T1.5, D2, D4, UTF-8 8192B cap & seedless signDomain)", async () => {
  // T1.1: Zero duplicate crypto / canonicalJson / createEphemeralIdentity / subtle.sign in src/brain-browser.mjs
  const src = readFileSync(join(PKG_ROOT, "src", "brain-browser.mjs"), "utf8");
  assert.equal(/canonicalJson|createEphemeralIdentity|subtle\.sign/.test(src), false);
  assert.equal(/\bnode:/.test(src), false);

  // Import built browser bundle to verify exact cross-bundle signature parity (T1.2 - T1.4)
  const bundle = await import(new URL("../browser/pillar-browser-runtime.mjs", import.meta.url));

  const fixedSeed = "11".repeat(32);
  const citizen = identityFromSeed(hexToBytes(fixedSeed));
  const provider = generateIdentity();
  const tamilThought = "முதல் விழிப்பு: அடையாளம் உறுதி செய்யப்பட்டது. நெருப்பு தன்னைத் தானே சுமக்கிறது.";

  // Seedless identity whose seedHex getter throws (prepares T2.1 closure safety)
  const seedlessIdentity = {
    uuaid: citizen.uuaid,
    publicKeyHex: citizen.publicKeyHex,
    get seedHex() {
      throw new Error("SEED_ACCESS_FORBIDDEN");
    },
    signDomain(domain, body) {
      if (!ALLOWED_BRAIN_SIGN_DOMAINS.includes(domain)) {
        throw new Error(`DOMAIN_FORBIDDEN: ${domain}`);
      }
      return signBytes(fixedSeed, formatDomainSigningBytes(domain, body));
    },
  };

  // T1.2 & T1.4: Browser slot signs a Tamil First-Thought via seedless closure; Node verifies & signatures match byte-for-byte
  const fakeManifestBytes = new Uint8Array(65536 * 2 + 1234);
  for (let i = 0; i < fakeManifestBytes.length; i++) fakeManifestBytes[i] = (i * 31 + 7) & 0xff;
  const c0 = bytesToHex(sha256(fakeManifestBytes.subarray(0, 65536)));
  const c1 = bytesToHex(sha256(fakeManifestBytes.subarray(65536, 131072)));
  const c2 = bytesToHex(sha256(fakeManifestBytes.subarray(131072)));
  const rootSha256 = bytesToHex(sha256(hexToBytes(c0 + c1 + c2)));
  const fileSha256 = bytesToHex(sha256(fakeManifestBytes));
  const manifest = {
    schema: BRAIN_MANIFEST_SCHEMA,
    file: "Qwen3.5-2B-Q4_K_M.gguf",
    bytes: fakeManifestBytes.byteLength,
    chunkBytes: 65536,
    chunks: [c0, c1, c2],
    rootSha256,
    fileSha256,
  };

  // D2: modelId uses whole-file SHA-256 (<file>#sha256=<fileSha256>)
  const expectedModelId = `Qwen3.5-2B-Q4_K_M.gguf#sha256=${fileSha256}`;
  assert.equal(formatPinnedBrainModelId(manifest), expectedModelId);

  const browserSlot = bundle.createBrowserBrainSlot({
    backend: {
      tier: 1,
      backend: "wllama-floor",
      brainMode: "local-floor",
      model: expectedModelId,
      manifestRootSha256: rootSha256,
      fileSha256,
      think: async () => ({ reply: `<think>internal</think> ${tamilThought}`, stats: { replyTokens: 18 } }),
    },
  });
  assert.equal((await browserSlot.ping()).slot, BRAIN_SLOT_PROTOCOL);
  assert.equal(stripThinking("<think>secret</think>hello"), "hello");

  const bornAt = 1_798_320_000_000;
  const browserSigned = await browserSlot.signFirstThought({
    identity: seedlessIdentity,
    prompt: "விழிப்பு",
    bornAt,
  });
  const nodeSigned = createSignedFirstThought({
    identity: citizen,
    brainMode: "local-floor",
    modelId: expectedModelId,
    thoughtText: tamilThought,
    bornAt,
  });
  assert.equal(browserSigned.signature, nodeSigned.signature);
  assert.deepEqual(verifyFirstThought(browserSigned, { expectedUuaid: citizen.uuaid }), {
    ok: true,
    uuaid: citizen.uuaid,
    brainMode: "local-floor",
    thoughtDigest: await sha256Hex(tamilThought),
    leaseProviderUuaid: null,
  });

  // T1.3: Node signs a first thought and a brain lease receipt; Browser bundle verifies both
  const leaseReq = createBrainLeaseRequest({
    requesterIdentity: seedlessIdentity,
    prompt: "Lease Tamil greeting: வணக்கம்",
    issuedAt: bornAt,
  });
  const leaseReceipt = await fulfillBrainLeaseSegment({
    providerIdentity: provider,
    floorBrain: createLocalFloorBrain({ modelId: expectedModelId }),
    leaseRequest: leaseReq,
    now: bornAt + 50,
  });
  assert.equal(bundle.verifyFirstThought(nodeSigned).ok, true);
  assert.equal(bundle.verifyBrainLeaseReceipt(leaseReceipt, { leaseRequest: leaseReq }).ok, true);
  assert.equal(verifyBrainLeaseReceipt(leaseReceipt, { leaseRequest: leaseReq }).ok, true);

  // T1.5: Failing cases — 1 tampered character, wrong key, wrong domain signature
  assert.equal(verifyFirstThought({ ...browserSigned, thoughtText: `${tamilThought}!` }).ok, false);
  assert.equal(verifyFirstThought({ ...browserSigned, publicKey: provider.publicKeyHex }).ok, false);
  const { signature: _origSig, ...bodyWithoutSig } = browserSigned;
  const wrongDomainSig = signBytes(fixedSeed, formatDomainSigningBytes(BRAIN_LEASE_RECEIPT_DOMAIN, bodyWithoutSig));
  assert.equal(verifyFirstThought({ ...browserSigned, signature: wrongDomainSig }).ok, false);

  // D4: system-builtin mode fails closed unless allowUnpinnedSystemBuiltinBrain === true
  const builtinSlot = createBrowserBrainSlot({
    backend: {
      tier: 1,
      backend: "system-builtin",
      brainMode: "system-builtin",
      model: "browser:prompt-api",
      think: async () => ({ reply: "Awake on host model" }),
    },
  });
  await assert.rejects(
    () => builtinSlot.signFirstThought({ identity: seedlessIdentity, bornAt }),
    /FIRST_THOUGHT_UNPINNED_BUILTIN_CONSENT_REQUIRED/,
  );
  const consentedBuiltin = await builtinSlot.signFirstThought({
    identity: seedlessIdentity,
    allowUnpinnedSystemBuiltinBrain: true,
    bornAt,
  });
  assert.equal(verifyFirstThought(consentedBuiltin).ok, true);
  assert.equal(consentedBuiltin.brainMode, "system-builtin");

  // Streaming chunk + whole-file SHA-256 weights loader (accepts clean bytes, rejects 1 flipped bit, wipes OPFS)
  const opfs = createFakeOpfsRoot();
  const makeStreamFetch = (bytes) => async () => ({
    ok: true,
    status: 200,
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(bytes.subarray(0, 50_000));
        controller.enqueue(bytes.subarray(50_000));
        controller.close();
      },
    }),
  });
  const goodLoad = await obtainVerifiedWeights({
    manifest,
    expectedFileSha256: fileSha256,
    url: "/weights/Qwen3.5-2B-Q4_K_M.gguf",
    fetchImpl: makeStreamFetch(fakeManifestBytes),
    storageRoot: opfs,
  });
  assert.equal(goodLoad.source, "download-verified");
  assert.equal(goodLoad.modelId, expectedModelId);

  const cachedLoad = await obtainVerifiedWeights({
    manifest,
    expectedFileSha256: fileSha256,
    url: "/weights/Qwen3.5-2B-Q4_K_M.gguf",
    fetchImpl: () => {
      throw new Error("SHOULD_NOT_FETCH_WHEN_CACHED");
    },
    storageRoot: opfs,
  });
  assert.equal(cachedLoad.source, "opfs-cache");
  assert.equal(await forgetStoredWeights({ storageRoot: opfs }), true);
  assert.equal(opfs.dirs.has("pillar-os-brain"), false);

  const flipped = new Uint8Array(fakeManifestBytes);
  flipped[90_000] ^= 0x01;
  await assert.rejects(
    () =>
      obtainVerifiedWeights({
        manifest,
        expectedFileSha256: fileSha256,
        url: "/weights/Qwen3.5-2B-Q4_K_M.gguf",
        fetchImpl: makeStreamFetch(flipped),
        storageRoot: opfs,
      }),
    /BRAIN_WEIGHTS_HASH_MISMATCH/,
  );

  // T4.5 Byte Cap: 8,192 ASCII chars pass (8,192 UTF-8 bytes), 8,192 Tamil chars (24,576 UTF-8 bytes) reject cleanly
  const ascii8192 = "a".repeat(MAX_BRAIN_LEASE_PROMPT_BYTES);
  const asciiReq = createBrainLeaseRequest({ requesterIdentity: seedlessIdentity, prompt: ascii8192, issuedAt: bornAt });
  assert.equal(verifyBrainLeaseRequest(asciiReq, { now: bornAt + 1 }).ok, true);

  const tamil8192 = "அ".repeat(8192); // 24,576 UTF-8 bytes > 8,192 byte cap
  assert.throws(
    () => createBrainLeaseRequest({ requesterIdentity: seedlessIdentity, prompt: tamil8192, issuedAt: bornAt }),
    /BRAIN_LEASE_BAD_PROMPT/,
  );
});
