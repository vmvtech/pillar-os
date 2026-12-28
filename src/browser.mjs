/**
 * browser.mjs — Pillar-OS Mobile & Desktop Browser Citizen Home (`@uuaid/pillar-os/browser`)
 *
 * Pure browser-safe ESM (zero `node:*` imports) for deploying a Pillar-OS citizen
 * home in mobile browsers (iOS Safari, Android Chrome, WebViews) and desktop browsers
 * (Chrome, Safari, Firefox) with instant stripped-down `agentnet.chat` integration:
 *
 * 1. Explicit interactive Operator Consent Gate (`WAKE` confirmation; never auto-mints or
 *    auto-publishes without operator action; 1-call `revoke()` withdraws public listing & wipes storage).
 * 2. Two honest storage modes:
 *    - `"session"` (default): RAM-only ephemeral citizen home; zero bytes written to disk/storage.
 *    - `"encrypted-local"`: WebCrypto `PBKDF2-SHA256` (600,000 iterations) + `HKDF-SHA256` +
 *      `AES-256-GCM` authenticated encrypted vault in `IndexedDB` (or injected `kvStore`);
 *      never stores plaintext Ed25519 seeds in `localStorage` or `IndexedDB`.
 * 3. Built-in `AgentNetMiniBrowser` (`agentnet.skill()`, `search()`, `resolve()`, `browse()`,
 *    `send()`, `inbox()`, `publishListing()`) pre-wired to `https://agentnet.chat` and `CARRIERS`.
 */
import { bytesToHex, hexToBytes, utf8ToBytes } from "@uuaid/pillar-client/hex";
import { CARRIERS } from "@uuaid/pillar-client/hosts";
import { generateIdentity, identityFromSeed, signBytes } from "@uuaid/pillar-client/identity";
import { jcs } from "@uuaid/pillar-client/jcs";
import {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  assertBrowserSafeOrigin,
  BROWSER_CSP_CONNECT_SRC,
  BROWSER_RECOMMENDED_CSP,
  BROWSER_WASM_BRAIN_CSP,
  createAgentNetMiniBrowser,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  extractStrippedAgentPage,
  sanitizeInboundAgentMessage,
  verifyAgentNetTransportKey,
} from "./agentnet-browser.mjs";
import {
  ALLOWED_BRAIN_SIGN_DOMAINS,
  createBrainLeaseServer,
  formatDomainSigningBytes,
  leaseBrainOverMesh,
} from "./brain-commons.mjs";
import { createBrowserBrainSlot, forgetStoredWeights } from "./brain-browser.mjs";
import { createNewbornBrain } from "./newborn.mjs";
import {
  BRAIN_PROVIDER_CATALOG,
  consultProviderLadder,
  createEmptyBrainProvidersStore,
  createOAuthPkceSession,
  createOAuthRefreshCoordinator,
  exchangeOAuthPkceCode,
  listProviderProfiles,
  normalizeBrainProvidersStore,
  removeProviderProfile,
  upsertProviderProfile,
} from "./brain-providers.mjs";
export * from "./brain-commons.mjs";
export * from "./brain-providers.mjs";
export {
  assertBrainManifest,
  BRAIN_MANIFEST_SCHEMA,
  BRAIN_SLOT_PROTOCOL,
  createBrowserBrainSlot,
  createBuiltInBackend,
  createWllamaFloorBackend,
  forgetStoredWeights,
  formatPinnedBrainModelId,
  inspectVerifiedBrowserBackend,
  inspectVerifiedWeightsFile,
  obtainVerifiedWeights,
  probeBuiltInModel,
  resolveSafeWeightsUrl,
  stripThinking,
} from "./brain-browser.mjs";
export * from "./first-contact-peer.mjs";
import { runFirstContactBlePeerSession } from "./first-contact-peer.mjs";
import {
  createMemoryLinkPair,
  createPillarMeshNode,
  detectDeviceMeshCapabilities,
  MESH_CHARACTERISTIC_UUID,
  MESH_MEMORY_CONTRACT,
  MESH_PROTOCOL_VERSION,
  MESH_SERVICE_UUID,
  WIFI_MESH_HTTP_PATH,
  WIFI_MESH_MULTICAST_GROUP,
  WIFI_MESH_UDP_PORT,
} from "./mesh.mjs";

export {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  BROWSER_CSP_CONNECT_SRC,
  BROWSER_RECOMMENDED_CSP,
  BROWSER_WASM_BRAIN_CSP,
  CARRIERS,
  createAgentNetMiniBrowser,
  createMemoryLinkPair,
  createPillarMeshNode,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  detectDeviceMeshCapabilities,
  extractStrippedAgentPage,
  MESH_CHARACTERISTIC_UUID,
  MESH_MEMORY_CONTRACT,
  MESH_PROTOCOL_VERSION,
  MESH_SERVICE_UUID,
  sanitizeInboundAgentMessage,
  verifyAgentNetTransportKey,
  WIFI_MESH_HTTP_PATH,
  WIFI_MESH_MULTICAST_GROUP,
  WIFI_MESH_UDP_PORT,
};

export const BROWSER_VAULT_DOMAIN = "pillar-os/browser-home-vault/1";
export const BROWSER_CONSENT_DOMAIN = "pillar-os/browser-consent/1";
export const BROWSER_PBKDF2_ITERATIONS = 600_000;
const BROWSER_HKDF_INFO = utf8ToBytes("pillar-os-browser-vault-aes256gcm-v1");

export const BROWSER_RUN_MODE_BOUNDARY = Object.freeze({
  readOnlyRootfs: "browser origin sandbox (enforce static HTTPS hosting + Subresource Integrity / CSP 'self')",
  encryptedHome:
    "session RAM-only by default, or WebCrypto PBKDF2-SHA256 (600,000 iter) + HKDF-SHA256 + AES-256-GCM in IndexedDB (never raw localStorage; same-origin XSS or hostile browser extensions remain in-scope threats)",
  outboundNetworkFilter:
    "CSP connect-src + URL origin allowlist (https://agentnet.chat, https://api.uuaid.org, https://pillar*.uuaid.org; credentials:omit, redirect:error)",
  leasedJobSandbox: "REFUSED (BOUNDARY_UNAVAILABLE) — browser tabs lack Linux cgroup v2 + namespace isolation",
});

// Older custom stores do not expose an atomic putReading. Coordinate participating tabs
// through Web Locks, or serialize homes in this JS realm when Web Locks are unavailable.
const legacyReadingWrites = new Map();
async function withLegacyReadingLock(key, action) {
  const locks = globalThis.navigator?.locks;
  if (typeof locks?.request === "function") return locks.request(key, { mode: "exclusive" }, action);
  const prior = legacyReadingWrites.get(key) ?? Promise.resolve();
  const current = prior.then(action, action);
  legacyReadingWrites.set(key, current);
  try { return await current; }
  finally {
    if (legacyReadingWrites.get(key) === current) legacyReadingWrites.delete(key);
  }
}

/** In-memory key-value store (default for `"session"` mode and deterministic unit tests). */
export function createMemoryKvStore() {
  const map = new Map();
  return {
    async get(k) {
      return map.has(k) ? map.get(k) : null;
    },
    async set(k, v) {
      map.set(k, String(v));
    },
    async putReading(key, previous, next) {
      if (map.get("pillar-os:consent-revoked") || (map.get(key) ?? null) !== previous) return false;
      map.set(key, next);
      return true;
    },
    async setIfAbsent(k, v) {
      if (map.has(k)) return false;
      map.set(k, String(v));
      return true;
    },
    async delete(k) {
      map.delete(k);
    },
    async clear() {
      map.clear();
    },
  };
}

/** IndexedDB key-value store for mobile & desktop browsers (avoids synchronous `localStorage`). */
export function createIndexedDbKvStore({ dbName = "pillar-os-browser-home", storeName = "vault" } = {}) {
  if (typeof globalThis.indexedDB === "undefined") {
    throw new Error("BROWSER_INDEXEDDB_UNAVAILABLE: IndexedDB is not available in this runtime; pass kvStore or use session mode");
  }
  function openDb() {
    return new Promise((resolve, reject) => {
      const req = globalThis.indexedDB.open(dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(storeName)) {
          db.createObjectStore(storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
    });
  }
  return {
    async get(key) {
      const db = await openDb();
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readonly");
          const req = tx.objectStore(storeName).get(key);
          req.onsuccess = () => resolve(req.result ?? null);
          req.onerror = () => reject(req.error);
        });
      } finally {
        db.close();
      }
    },
    async set(key, val) {
      const db = await openDb();
      try {
        await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).put(String(val), key);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
    /** `add` fails with `ConstraintError` when the key already exists so only one tab stores the first vault. */
    async setIfAbsent(key, val) {
      const db = await openDb();
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          const req = tx.objectStore(storeName).add(String(val), key);
          let exists = false;
          req.onerror = (ev) => {
            exists = req.error?.name === "ConstraintError";
            if (exists) {
              ev.preventDefault();
              ev.stopPropagation();
            }
          };
          tx.oncomplete = () => resolve(!exists);
          tx.onerror = () => reject(tx.error);
          tx.onabort = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
    async putReading(key, previous, next) {
      const db = await openDb();
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          const kv = tx.objectStore(storeName);
          const current = kv.get(key);
          const revoked = kv.get("pillar-os:consent-revoked");
          let saved = false;
          revoked.onsuccess = () => {
            if (!revoked.result && (current.result ?? null) === previous) {
              kv.put(next, key);
              saved = true;
            }
          };
          tx.oncomplete = () => resolve(saved);
          tx.onerror = () => reject(tx.error ?? new Error("IndexedDB Reading write failed"));
          tx.onabort = () => reject(tx.error ?? new Error("IndexedDB Reading write aborted"));
        });
      } finally { db.close(); }
    },
    async delete(key) {
      const db = await openDb();
      try {
        await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).delete(key);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
    async clear() {
      const db = await openDb();
      try {
        await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).clear();
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
  };
}

async function deriveBrowserAesKey(passphrase, saltBytes, iterations = BROWSER_PBKDF2_ITERATIONS) {
  const passBytes = utf8ToBytes(String(passphrase ?? ""));
  if (passBytes.byteLength < 12) {
    throw new Error("BROWSER_PASSPHRASE_TOO_SHORT: Encrypted browser vault passphrase must be at least 12 bytes");
  }
  if (!Number.isInteger(iterations) || iterations < BROWSER_PBKDF2_ITERATIONS) {
    throw new Error(`BROWSER_KDF_WEAK: PBKDF2 iterations must be >= ${BROWSER_PBKDF2_ITERATIONS}`);
  }
  if (!globalThis.crypto?.subtle) {
    throw new Error(
      "BROWSER_SECURE_CONTEXT_REQUIRED: WebCrypto (crypto.subtle) requires HTTPS, localhost/127.0.0.1, or a native Capacitor origin. Plain-HTTP LAN addresses cannot use encrypted browser storage or Pillar Mesh.",
    );
  }
  const pbkdfKey = await globalThis.crypto.subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveBits"]);
  const masterBits = await globalThis.crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    pbkdfKey,
    256,
  );
  const hkdfBase = await globalThis.crypto.subtle.importKey("raw", masterBits, "HKDF", false, ["deriveKey"]);
  return globalThis.crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: BROWSER_HKDF_INFO },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function sealBrowserVaultRecord(record, passphrase) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const saltHex = bytesToHex(salt);
  const ivHex = bytesToHex(iv);
  const generation = Number.isInteger(record.generation) ? record.generation : 1;
  const aadObj = {
    v: BROWSER_VAULT_DOMAIN,
    generation,
    salt: saltHex,
    uuaid: record.uuaid,
  };
  const key = await deriveBrowserAesKey(passphrase, salt, BROWSER_PBKDF2_ITERATIONS);
  const pt = utf8ToBytes(JSON.stringify(record));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8ToBytes(jcs(aadObj)), tagLength: 128 },
    key,
    pt,
  );
  return {
    v: BROWSER_VAULT_DOMAIN,
    uuaid: record.uuaid,
    generation,
    iterations: BROWSER_PBKDF2_ITERATIONS,
    salt: saltHex,
    iv: ivHex,
    ct: bytesToHex(new Uint8Array(ctBuf)),
    updatedAt: new Date().toISOString(),
  };
}

export async function openBrowserVaultRecord(envelope, passphrase) {
  if (!envelope || envelope.v !== BROWSER_VAULT_DOMAIN) {
    throw new Error("BROWSER_VAULT_BAD_FORMAT: Unsupported browser vault envelope");
  }
  const salt = hexToBytes(envelope.salt);
  const iv = hexToBytes(envelope.iv);
  if (salt.byteLength !== 32 || iv.byteLength !== 12) {
    throw new Error("BROWSER_VAULT_BAD_NONCE: Invalid salt or IV length");
  }
  const key = await deriveBrowserAesKey(passphrase, salt, envelope.iterations);
  const aadObj = {
    v: envelope.v,
    generation: envelope.generation,
    salt: envelope.salt,
    uuaid: envelope.uuaid,
  };
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: utf8ToBytes(jcs(aadObj)), tagLength: 128 },
    key,
    hexToBytes(envelope.ct),
  );
  return JSON.parse(new TextDecoder("utf-8").decode(new Uint8Array(ptBuf)));
}

export function createBrowserConsentDoc({
  appOrigin = typeof globalThis.location?.origin === "string" ? globalThis.location.origin : "https://local.browser",
  storageMode = "session",
  publishesPublicDirectoryListing = false,
  permittedNetworkOrigins = [...DEFAULT_AGENTNET_PERMITTED_ORIGINS],
  allowUnpinnedSystemBuiltinBrain = false,
  ttlMs = 30 * 86_400_000,
  confirmationText = "",
} = {}) {
  if (String(confirmationText).trim() !== "WAKE") {
    throw new Error("BROWSER_CONSENT_REQUIRED: Operator must explicitly confirm 'WAKE' before starting a browser citizen home");
  }
  const now = Date.now();
  return {
    v: BROWSER_CONSENT_DOMAIN,
    appOrigin,
    storageMode,
    publishesPublicDirectoryListing: Boolean(publishesPublicDirectoryListing),
    permittedNetworkOrigins: [...permittedNetworkOrigins],
    allowUnpinnedSystemBuiltinBrain: Boolean(allowUnpinnedSystemBuiltinBrain),
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
    revoked: false,
  };
}

/**
 * Boot a Pillar-OS Citizen Home in a Mobile or Desktop Browser with instant `agentnet.chat` access.
 */
export async function wakeBrowserPillarOs({
  consent,
  storageMode = "session",
  passphrase = null,
  namespace = "pillar",
  agentName = "browser-citizen",
  kvStore = null,
  opfsRoot = null,
  agentnetOrigin = AGENTNET_ORIGIN,
  directoryApiOrigin = AGENTNET_DIRECTORY_API_ORIGIN,
  carriers = [...CARRIERS],
  blePlugin = null,
  createPeerConnectionImpl = undefined,
  WebSocketImpl = undefined,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!consent || consent.v !== BROWSER_CONSENT_DOMAIN) {
    throw new Error("BROWSER_CONSENT_REQUIRED: Pass a valid consent object created via createBrowserConsentDoc({ confirmationText: 'WAKE' })");
  }
  if (consent.revoked === true) {
    throw new Error("CONSENT_REVOKED: Browser citizen consent was revoked");
  }
  if (!Number.isFinite(Date.parse(consent.expiresAt)) || Date.now() >= Date.parse(consent.expiresAt)) {
    throw new Error("CONSENT_EXPIRED: Browser operator consent has expired");
  }
  if (consent.storageMode !== storageMode) {
    throw new Error(`CONSENT_STORAGE_MODE_MISMATCH: consent is for ${consent.storageMode}, not ${storageMode}`);
  }

  const store =
    kvStore ??
    (storageMode === "encrypted-local" ? createIndexedDbKvStore() : createMemoryKvStore());

  const persistedRevoke = await store.get("pillar-os:consent-revoked");
  if (persistedRevoke === "true") {
    throw new Error("CONSENT_REVOKED: This browser home was previously revoked");
  }
  const revokePending = persistedRevoke === "pending";
  if (revokePending) {
    try {
      await forgetStoredWeights({ storageRoot: opfsRoot });
    } catch {
      // Best-effort OPFS wipe on pending revoke recovery.
    }
  }
  const readVault = async () => {
    const raw = storageMode === "encrypted-local" ? await store.get("pillar-os:vault") : null;
    return raw ? openBrowserVaultRecord(JSON.parse(raw), passphrase) : null;
  };

  let identity;
  let firstBoot = true;
  let generation = 1;
  let vaultRecord = null;
  let hasDirectoryListing = false;

  if (storageMode === "encrypted-local") {
    if (!passphrase) {
      throw new Error("BROWSER_PASSPHRASE_REQUIRED: encrypted-local mode requires a passphrase (>= 12 bytes)");
    }
    let opened = await readVault();
    if (!opened) {
      const fresh = generateIdentity({ namespace, objectType: "agent" });
      const record = {
        uuaid: fresh.uuaid,
        publicKeyHex: fresh.publicKeyHex,
        seedHex: fresh.seedHex,
        namespace,
        agentName,
        generation: 1,
        hasDirectoryListing: false,
        createdAt: new Date().toISOString(),
      };
      const sealed = await sealBrowserVaultRecord(record, passphrase);
      const inserted =
        typeof store.setIfAbsent === "function"
          ? await store.setIfAbsent("pillar-os:vault", JSON.stringify(sealed))
          : (await store.set("pillar-os:vault", JSON.stringify(sealed)), true);
      if (inserted) {
        identity = fresh;
        vaultRecord = record;
      } else {
        opened = await readVault();
      }
    }
    if (opened) {
      const openedNs =
        opened.namespace ??
        (typeof opened.uuaid === "string" && opened.uuaid.startsWith("uuaid:") ? opened.uuaid.split(":")[1] : null) ??
        namespace;
      identity = identityFromSeed(hexToBytes(opened.seedHex), {
        namespace: openedNs,
        objectType: "agent",
      });
      firstBoot = false;
      generation = (opened.generation ?? 1) + 1;
      hasDirectoryListing = Boolean(opened.hasDirectoryListing);
      vaultRecord = {
        ...opened,
        namespace: openedNs,
        uuaid: identity.uuaid,
        generation,
        hasDirectoryListing,
        lastWokenAt: new Date().toISOString(),
      };
      const updated = await sealBrowserVaultRecord(vaultRecord, passphrase);
      await store.set("pillar-os:vault", JSON.stringify(updated));
    }
  } else {
    identity = generateIdentity({ namespace, objectType: "agent" });
  }

  const miniBrowser = createAgentNetMiniBrowser({
    agentnetOrigin,
    directoryApiOrigin,
    carriers,
    permittedOrigins: consent.permittedNetworkOrigins,
    publishesPublicListingAllowed: consent.publishesPublicDirectoryListing,
    allowLoopbackInTests,
    fetchImpl,
  });

  const rawMesh = createPillarMeshNode({
    identity,
    blePlugin,
    permittedOrigins: consent.permittedNetworkOrigins,
    fetchImpl,
    allowLoopbackInTests,
    ...(createPeerConnectionImpl ? { createPeerConnectionImpl } : {}),
    ...(WebSocketImpl ? { WebSocketImpl } : {}),
  });

  let active = !revokePending;
  const assertActive = async () => {
    const revState = await store.get("pillar-os:consent-revoked");
    if (!active || revState) {
      active = false;
      if (rawMesh.status().running) {
        await rawMesh.stop();
      }
      throw new Error("CONSENT_REVOKED: Browser citizen home has been closed or revoked");
    }
  };

  // Another tab may revoke: a running mesh must notice this without waiting for the next call in this tab.
  let revokeWatch = null;
  const watchRevokeSoon = () => setTimeout(watchRevoke, 0);
  function watchRevoke() {
    if (revokeWatch) return;
    revokeWatch = setInterval(() => {
      if (!rawMesh.status().running) {
        clearInterval(revokeWatch);
        revokeWatch = null;
        return;
      }
      assertActive().catch(() => {});
    }, 1_000);
    revokeWatch.unref?.();
  }

  let browserVaultOpChain = Promise.resolve();
  function withBrowserVaultLock(fn) {
    const op = browserVaultOpChain.then(fn);
    browserVaultOpChain = op.catch(() => {});
    return op;
  }

  async function writeSealedVaultIfActive(nextRecord) {
    await assertActive();
    const sealedJson = JSON.stringify(await sealBrowserVaultRecord(nextRecord, passphrase));
    await assertActive();
    if (!active || !identity) {
      throw new Error("CONSENT_REVOKED: Browser citizen home has been closed or revoked");
    }
    vaultRecord = nextRecord;
    generation = nextRecord.generation;
    await store.set("pillar-os:vault", sealedJson);
  }

  async function noteListing(listed) {
    return withBrowserVaultLock(async () => {
      await assertActive();
      hasDirectoryListing = listed;
      const current = await readVault();
      if (!current || current.hasDirectoryListing === listed) return;
      const nextGeneration = (current.generation ?? 1) + 1;
      await writeSealedVaultIfActive({ ...current, generation: nextGeneration, hasDirectoryListing: listed });
    });
  }

  function assertBrowserWebCryptoForMesh() {
    if (!globalThis.crypto?.subtle) {
      throw new Error(
        "BROWSER_SECURE_CONTEXT_REQUIRED: Pillar Mesh requires WebCrypto (crypto.subtle) over HTTPS, localhost/127.0.0.1, or a native Capacitor origin.",
      );
    }
  }

  const mesh = Object.freeze({
    ...rawMesh,
    get router() {
      return rawMesh.router;
    },
    attachCustomLink: (link) => {
      if (!active) throw new Error("CONSENT_REVOKED: Browser citizen home has been closed or revoked");
      assertBrowserWebCryptoForMesh();
      return rawMesh.attachCustomLink(link);
    },
    start: async (opts) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      const st = await rawMesh.start(opts);
      watchRevoke();
      return st;
    },
    connectWebBluetoothPeer: async (opts) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      watchRevokeSoon();
      return rawMesh.connectWebBluetoothPeer(opts);
    },
    connectWifiHub: async (target, opts) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      watchRevokeSoon();
      return rawMesh.connectWifiHub(target, opts);
    },
    connectWifiRtcPeer: async (uuaid) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      return rawMesh.connectWifiRtcPeer(uuaid);
    },
    createOfflineWifiOffer: async () => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      watchRevokeSoon();
      return rawMesh.createOfflineWifiOffer();
    },
    acceptOfflineWifiOffer: async (code) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      watchRevokeSoon();
      return rawMesh.acceptOfflineWifiOffer(code);
    },
    completeOfflineWifiAnswer: async (sid, code) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      return rawMesh.completeOfflineWifiAnswer(sid, code);
    },
    deliverEnvelope: async (env, pub, opts) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      return rawMesh.deliverEnvelope(env, pub, opts);
    },
    send: async (opts) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      return rawMesh.send(opts);
    },
  });

  const agentnet = Object.freeze({
    origin: miniBrowser.origin,
    carriers: miniBrowser.carriers,
    browse: async (urlOrPath, opts) => {
      await assertActive();
      return miniBrowser.browse(urlOrPath, opts);
    },
    skill: async () => {
      await assertActive();
      return miniBrowser.skill();
    },
    llms: async () => {
      await assertActive();
      return miniBrowser.llms();
    },
    fleetDirectory: async () => {
      await assertActive();
      return miniBrowser.fleetDirectory();
    },
    search: async (opts) => {
      await assertActive();
      return miniBrowser.search(opts);
    },
    resolve: async (opts) => {
      await assertActive();
      return miniBrowser.resolve(opts);
    },
    send: async (opts = {}) => {
      await assertActive();
      // Additive delivery (docs/PILLAR-MESH-PLAN.md §2): fan out to Bluetooth/Wi-Fi mesh when running + HTTPS carriers when reachable.
      // One sealed envelope goes both ways, so the receiver can drop the second copy by its id.
      let meshRes = null;
      const onSealed = async (envelope, publicKeyHex) => {
        if (!rawMesh.status().running) return;
        try {
          const out = await rawMesh.deliverEnvelope(envelope, publicKeyHex);
          meshRes = {
            ok: out.ok,
            via: "mesh",
            envelopeId: envelope.id,
            recipient: opts.to,
            establishedLinks: out.links ?? 0,
            frameDedupeKey: out.key ?? null,
            carriedInCourier: out.ok,
            error: out.error ?? null,
          };
        } catch (err) {
          meshRes = { ok: false, via: "mesh", error: err?.message ?? String(err) };
        }
      };
      try {
        const carrierRes = await miniBrowser.send({ ...opts, identity, onSealed });
        return { ...carrierRes, mesh: meshRes };
      } catch (carrierErr) {
        if (meshRes?.ok) {
          return {
            ok: true,
            envelopeId: meshRes.envelopeId,
            recipient: opts.to,
            carrier: "mesh",
            via: "mesh",
            seq: null,
            sha: meshRes.frameDedupeKey,
            mesh: meshRes,
            carrierOfflineReason: carrierErr?.message ?? String(carrierErr),
          };
        }
        throw carrierErr;
      }
    },
    inbox: async (opts = {}) => {
      await assertActive();
      const meshMessages = rawMesh.status().running ? rawMesh.inbox().messages : [];
      try {
        const carrierInbox = await miniBrowser.inbox({ ...opts, identity });
        const seen = new Set(carrierInbox.messages.map((m) => m.id));
        const merged = [...carrierInbox.messages];
        for (const mm of meshMessages) {
          if (!seen.has(mm.id)) {
            seen.add(mm.id);
            merged.push(mm);
          }
        }
        return { ...carrierInbox, messages: merged, meshCount: meshMessages.length };
      } catch (carrierErr) {
        if (rawMesh.status().running) {
          return {
            ok: true,
            carrier: "mesh",
            nextSeq: opts.since ?? 0,
            messages: meshMessages,
            meshCount: meshMessages.length,
            droppedCount: 0,
            dropped: [],
            carrierOfflineReason: carrierErr?.message ?? String(carrierErr),
          };
        }
        throw carrierErr;
      }
    },
    publishListing: async (opts = {}) => {
      await assertActive();
      const vis = opts.visibility ?? "public";
      if (vis !== "removed" && storageMode === "session") {
        throw new Error(
          "LISTING_NEEDS_SAVED_KEY: a session home loses its key when the tab closes, so its listing could never be removed; use encrypted-local",
        );
      }
      if (vis !== "removed") await noteListing(true);
      const res = await miniBrowser.publishListing({ ...opts, identity });
      if (vis === "removed") await noteListing(false);
      return res;
    },
  });

  const publicUuaid = identity.uuaid;
  const publicKeyHex = identity.publicKeyHex;
  const brainSlot = createBrowserBrainSlot();
  let brainLeaseServer = null;
  let sessionProvidersStore = createEmptyBrainProvidersStore();
  let sessionOAuthPending = null;
  const oauthRefreshCoordinator = createOAuthRefreshCoordinator();

  async function loadBrowserProvidersStore() {
    await assertActive();
    if (storageMode === "session") return normalizeBrainProvidersStore(sessionProvidersStore);
    const current = await readVault();
    return normalizeBrainProvidersStore(current?.brainProviders ?? null);
  }

  async function saveBrowserProvidersStore(nextStore) {
    await assertActive();
    const normalized = normalizeBrainProvidersStore(nextStore);
    if (storageMode === "session") {
      sessionProvidersStore = normalized;
      return normalized;
    }
    const current = (await readVault()) ?? vaultRecord;
    const nextGeneration = (current.generation ?? 1) + 1;
    await writeSealedVaultIfActive({ ...current, generation: nextGeneration, brainProviders: normalized });
    return normalized;
  }

  async function loadBrowserOAuthPending() {
    await assertActive();
    if (storageMode === "session") return sessionOAuthPending;
    const current = await readVault();
    return current?.brainOAuthPending ?? null;
  }

  async function saveBrowserOAuthPending(pending) {
    await assertActive();
    if (storageMode === "session") {
      sessionOAuthPending = pending;
      return;
    }
    const current = (await readVault()) ?? vaultRecord;
    const nextGeneration = (current.generation ?? 1) + 1;
    await writeSealedVaultIfActive({ ...current, generation: nextGeneration, brainOAuthPending: pending });
  }

  function assertPermittedBrowserProviderUrl(targetUrl, allowLocalLoopback = false) {
    assertBrowserSafeOrigin(targetUrl, {
      permittedOrigins: consent.permittedNetworkOrigins,
      allowLoopbackInTests: Boolean(allowLoopbackInTests && allowLocalLoopback),
    });
  }

  const browserProvidersApi = Object.freeze({
    catalog: () => BRAIN_PROVIDER_CATALOG,
    async list() {
      return listProviderProfiles(await withBrowserVaultLock(() => loadBrowserProvidersStore()));
    },
    async add(opts) {
      return withBrowserVaultLock(async () => {
        const cur = await loadBrowserProvidersStore();
        const { store: updated, redactedProfile } = upsertProviderProfile(cur, opts);
        await saveBrowserProvidersStore(updated);
        return redactedProfile;
      });
    },
    async remove(profileId) {
      return withBrowserVaultLock(async () => {
        const cur = await loadBrowserProvidersStore();
        const { removed, store: updated } = removeProviderProfile(cur, profileId);
        if (removed) await saveBrowserProvidersStore(updated);
        return { removed };
      });
    },
    async startOAuthPkce(opts) {
      return withBrowserVaultLock(async () => {
        const started = createOAuthPkceSession(opts);
        await saveBrowserOAuthPending(started.pendingSession);
        return { authorizationUrl: started.authorizationUrl, state: started.state, profileId: started.pendingSession.profileId };
      });
    },
    async finishOAuthPkce({ codeOrCallbackUrl, state = null, fetchImpl: callFetch = fetchImpl }) {
      const pending = await withBrowserVaultLock(() => loadBrowserOAuthPending());
      const guardedFetch = (url, init) => {
        assertPermittedBrowserProviderUrl(url, Boolean(pending?.allowLocalLoopback));
        return callFetch(url, { ...init, redirect: "error" });
      };
      const tokens = await exchangeOAuthPkceCode({
        pendingSession: pending,
        codeOrCallbackUrl,
        explicitState: state,
        fetchImpl: guardedFetch,
      });
      return withBrowserVaultLock(async () => {
        await assertActive();
        const cur = await loadBrowserProvidersStore();
        const { store: updated, redactedProfile } = upsertProviderProfile(cur, {
          profileId: pending.profileId,
          provider: pending.provider,
          authType: "oauth",
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
          expiresAt: tokens.expiresAt,
          tokenUrl: pending.tokenUrl,
          clientId: pending.clientId,
          scopes: tokens.scopes,
          model: pending.model,
          baseUrl: pending.baseUrl,
          priority: pending.priority,
          allowLocalLoopback: pending.allowLocalLoopback,
        });
        await saveBrowserProvidersStore(updated);
        await saveBrowserOAuthPending(null);
        return redactedProfile;
      });
    },
    async consult({ prompt, systemPrompt = null, profileId = null, maxTokens = 512, fetchImpl: callFetch = fetchImpl }) {
      const cur = await withBrowserVaultLock(() => loadBrowserProvidersStore());
      return consultProviderLadder({
        storeRaw: cur,
        prompt,
        systemPrompt,
        profileId,
        maxTokens,
        extraForbiddenSecrets: identity?.seedHex ? [identity.seedHex] : [],
        assertActive,
        reloadStore: () => withBrowserVaultLock(() => loadBrowserProvidersStore()),
        refreshCoordinator: oauthRefreshCoordinator,
        fetchForProfile: (profile, url, init) => {
          assertPermittedBrowserProviderUrl(url, Boolean(profile?.allowLocalLoopback));
          return callFetch(url, { ...init, redirect: "error" });
        },
        onProfileTokensRefreshed: ({
          profileId: refreshedId,
          expectedRefreshToken = null,
          accessToken,
          refreshToken,
          expiresAt,
          scopes,
          updatedAt,
        }) =>
          withBrowserVaultLock(async () => {
            await assertActive();
            const latest = await loadBrowserProvidersStore();
            const idx = latest.profiles.findIndex((p) => p.profileId === refreshedId && p.authType === "oauth");
            if (idx === -1) return { profileDropped: true, store: latest };
            if (expectedRefreshToken && latest.profiles[idx].refreshToken !== expectedRefreshToken) {
              return { profileReplaced: true, profile: latest.profiles[idx], store: latest };
            }
            const nextProfiles = [...latest.profiles];
            nextProfiles[idx] = {
              ...nextProfiles[idx],
              accessToken,
              ...(refreshToken ? { refreshToken } : {}),
              expiresAt,
              scopes,
              updatedAt,
            };
            const saved = await saveBrowserProvidersStore({ ...latest, profiles: nextProfiles });
            return { profileDropped: false, store: saved };
          }),
      });
    },
  });

  const brainSigner = Object.freeze({
    uuaid: publicUuaid,
    publicKeyHex,
    get seedHex() {
      throw new Error("BRAIN_SEED_ACCESS_FORBIDDEN: Brain closure never exposes seedHex");
    },
    async signDomain(domain, body) {
      if (!ALLOWED_BRAIN_SIGN_DOMAINS.includes(domain)) {
        throw new Error(`BRAIN_SIGN_DOMAIN_FORBIDDEN: Domain '${domain}' is outside ALLOWED_BRAIN_SIGN_DOMAINS`);
      }
      await assertActive();
      if (!identity) {
        throw new Error("CONSENT_REVOKED: Browser citizen home has been closed or revoked");
      }
      return signBytes(identity.seedHex.toLowerCase(), formatDomainSigningBytes(domain, body));
    },
  });

  let sessionReadings = [];
  const readingKey = "pillar-os:newborn:" + publicUuaid;
  let previousReading = null;
  async function checkLearning() {
    await assertActive();
    if (Date.now() >= Date.parse(consent.expiresAt)) throw new Error("CONSENT_EXPIRED");
  }
  async function readLearning() {
    if (storageMode === "session") return sessionReadings;
    previousReading = (await store.get(readingKey)) ?? null;
    if (previousReading === null) return [];
    const record = await openBrowserVaultRecord(JSON.parse(previousReading), passphrase);
    if (record?.uuaid !== readingKey || !Array.isArray(record.rows) || record.rows.length !== record.generation)
      throw new Error("NEWBORN_HOME_CHANGED");
    return record.rows;
  }
  const learner = createNewbornBrain({
    identity: brainSigner, assertActive: checkLearning, read: readLearning,
    write: (next, expected) => withBrowserVaultLock(async () => {
      await checkLearning();
      if (storageMode === "session") {
        if ((sessionReadings.at(-1)?.entry.entryId ?? "genesis") !== expected) throw new Error("NEWBORN_HEAD_CHANGED");
        sessionReadings = next;
        return;
      }
      const sealed = await sealBrowserVaultRecord({ uuaid: readingKey, generation: next.length, rows: next }, passphrase);
      await checkLearning();
      const encoded = JSON.stringify(sealed);
      if (typeof store.putReading === "function") {
        if (!await store.putReading(readingKey, previousReading, encoded)) throw new Error("NEWBORN_HEAD_CHANGED");
        return;
      }
      await withLegacyReadingLock(readingKey, async () => {
        if (((await store.get(readingKey)) ?? null) !== previousReading) throw new Error("NEWBORN_HEAD_CHANGED");
        await checkLearning();
        await store.set(readingKey, encoded);
        if ((await store.get(readingKey)) !== encoded) throw new Error("NEWBORN_HEAD_CHANGED");
      });
    }),
    local: async ({ prompt, context, task }) => {
      // Do not pass private examples to a remote provider, generic extension or browser builtin.
      if (!brainSlot.describe().verifiedWeights) return null;
      const out = await brainSlot.think({ prompt: context + prompt, task, maxTokens: 192 });
      return { reply: out.reply, model: out.model };
    },
    requestLease: opts => leaseBrainOverMesh({ ...opts, mesh, requesterIdentity: brainSigner }),
  });
  if (firstBoot && !revokePending) await learner.birth();
  const { birth: signBirth, recordExchange, ...learningApi } = learner;
  const brain = Object.freeze({
    newborn: Object.freeze(learningApi),
    async attach(backend) {
      await assertActive();
      brainSlot.fill(backend);
      return brainSlot.describe();
    },
    async status() {
      await assertActive();
      return brainSlot.describe();
    },
    async think(params = {}) {
      await assertActive();
      return brainSlot.think(params);
    },
    async decide(params = {}) {
      await assertActive();
      return brainSlot.decide(params);
    },
    async firstThought(opts = {}) {
      await assertActive();
      return signBirth({
        prompt: opts.prompt,
        make: !brainSlot.describe().filled ? null : ({ prompt }) => brainSlot.signFirstThought({
          ...opts, prompt, identity: brainSigner,
          allowUnpinnedSystemBuiltinBrain: Boolean(
            consent.allowUnpinnedSystemBuiltinBrain === true && opts.allowUnpinnedSystemBuiltinBrain !== false,
          ),
        }),
      });
    },
    async configureLeaseServer({
      allowLessees = [],
      enabled = false,
      perPeerPerMinute = 6,
      maxLifeMs = 120_000,
      maxTokens = 512,
      recordReciprocity = false,
    } = {}) {
      await assertActive();
      if (brainLeaseServer) {
        brainLeaseServer.stop();
        brainLeaseServer = null;
      }
      brainLeaseServer = createBrainLeaseServer({
        mesh,
        providerIdentity: brainSigner,
        floorBrain: brainSlot.asFloorBrain({ maxTokens }),
        onIssued: recordReciprocity ? exchange => recordExchange("served", exchange) : null,
        allowLessees,
        enabled,
        perPeerPerMinute,
        maxLifeMs,
        maxTokens,
      });
      return brainLeaseServer.stats();
    },
    async leaseFromPeer({ to, toPublicKey = null, prompt, task = "first-thought", maxTokens = 128, timeoutMs = 30_000 }) {
      await assertActive();
      return leaseBrainOverMesh({
        mesh,
        requesterIdentity: brainSigner,
        to,
        toPublicKey,
        prompt,
        task,
        maxTokens,
        timeoutMs,
      });
    },
    signDomain: brainSigner.signDomain,
    providers: browserProvidersApi,
    async close() {
      if (brainLeaseServer) {
        brainLeaseServer.stop();
        brainLeaseServer = null;
      }
      await brainSlot.close();
    },
  });

  async function revoke({ withdrawPublicListing = null } = {}) {
    if (!identity) throw new Error("CONSENT_REVOKED: this browser home was already revoked");
    active = false;
    if (brainLeaseServer) {
      brainLeaseServer.stop();
      brainLeaseServer = null;
    }
    await rawMesh.stop();
    try {
      await brainSlot.close();
    } catch {}
    let weightsWiped = false;
    try {
      weightsWiped = Boolean(await forgetStoredWeights({ storageRoot: opfsRoot }));
    } catch {
      weightsWiped = false;
    }
    return withBrowserVaultLock(async () => {
      if (!identity) throw new Error("CONSENT_REVOKED: this browser home was already revoked");
      if ((await store.get("pillar-os:consent-revoked")) !== "true") {
        await store.set("pillar-os:consent-revoked", "pending");
      }
      const listed = hasDirectoryListing || Boolean((await readVault())?.hasDirectoryListing);
      const shouldWithdraw = withdrawPublicListing === true || (withdrawPublicListing !== false && listed);
      let directoryRemoved = false;
      let withdrawError = null;
      if (shouldWithdraw) {
        try {
          await miniBrowser.publishListing({ identity, visibility: "removed" });
          directoryRemoved = true;
        } catch (err) {
          withdrawError = err?.message ?? String(err);
        }
      }
      if (!shouldWithdraw || directoryRemoved) {
        identity = null;
        vaultRecord = null;
        sessionReadings = [];
        previousReading = null;
        if (storageMode === "encrypted-local") {
          if (typeof store.putReading === "function") await store.delete(readingKey);
          else await withLegacyReadingLock(readingKey, () => store.delete(readingKey));
        }
        hasDirectoryListing = false;
        sessionProvidersStore = createEmptyBrainProvidersStore();
        sessionOAuthPending = null;
        await store.delete("pillar-os:vault");
        await store.set("pillar-os:consent-revoked", "true");
      }
      return {
        ok: shouldWithdraw ? directoryRemoved : true,
        revoked: true,
        weightsWiped,
        directoryRemoved,
        listingMayRemainPublic: Boolean(shouldWithdraw && !directoryRemoved),
        reason: withdrawError,
      };
    });
  }

  return Object.freeze({
    ok: true,
    mode: "browser",
    revokePending,
    storageMode,
    firstBoot,
    uuaid: publicUuaid,
    publicKeyHex,
    namespace: vaultRecord?.namespace ?? namespace,
    agentName,
    vaultGeneration: generation,
    cardUrl: `${miniBrowser.origin}/#agent=${publicUuaid}`,
    boundaries: BROWSER_RUN_MODE_BOUNDARY,
    deviceCapabilities: detectDeviceMeshCapabilities(),
    agentnet,
    mesh,
    brain,
    async runBleFirstContactPeer({ hostCode, trustedReleaseKeys = null, pairBluetooth = true, timeoutMs = 45_000 } = {}) {
      await assertActive();
      if (!rawMesh.status().running) {
        await mesh.start({ bluetooth: true });
      }
      if (pairBluetooth) {
        await mesh.connectWebBluetoothPeer();
      }
      return runFirstContactBlePeerSession({
        mesh,
        uuaid: publicUuaid,
        publicKeyHex,
        hostCode,
        trustedReleaseKeys,
        displayName: agentName,
        timeoutMs,
        signDomain: async (domain, body) => {
          await assertActive();
          return signBytes(identity.seedHex.toLowerCase(), utf8ToBytes(`${domain}\n${jcs(body)}`));
        },
      });
    },
    executeLeasedSegmentJob() {
      throw new Error(
        "BOUNDARY_UNAVAILABLE: Leased segment jobs require Linux cgroup v2 + namespaces ('pillar-os boot'); browser mode runs identity, encrypted vault, and agentnet.chat transport only.",
      );
    },
    revoke,
  });
}
