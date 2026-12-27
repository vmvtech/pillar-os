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
import { generateIdentity, identityFromSeed } from "@uuaid/pillar-client/identity";
import { jcs } from "@uuaid/pillar-client/jcs";
import {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  BROWSER_CSP_CONNECT_SRC,
  BROWSER_RECOMMENDED_CSP,
  createAgentNetMiniBrowser,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  extractStrippedAgentPage,
  sanitizeInboundAgentMessage,
  verifyAgentNetTransportKey,
} from "./agentnet-browser.mjs";

export {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  BROWSER_CSP_CONNECT_SRC,
  BROWSER_RECOMMENDED_CSP,
  CARRIERS,
  createAgentNetMiniBrowser,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  extractStrippedAgentPage,
  sanitizeInboundAgentMessage,
  verifyAgentNetTransportKey,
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
  namespace = "foundation",
  agentName = "browser-citizen",
  kvStore = null,
  agentnetOrigin = AGENTNET_ORIGIN,
  directoryApiOrigin = AGENTNET_DIRECTORY_API_ORIGIN,
  carriers = [...CARRIERS],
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
      identity = identityFromSeed(hexToBytes(opened.seedHex), {
        namespace: opened.namespace ?? namespace,
        objectType: "agent",
      });
      firstBoot = false;
      generation = (opened.generation ?? 1) + 1;
      hasDirectoryListing = Boolean(opened.hasDirectoryListing);
      vaultRecord = {
        ...opened,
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

  let active = !revokePending;
  const assertActive = async () => {
    const revState = await store.get("pillar-os:consent-revoked");
    if (!active || revState) {
      active = false;
      throw new Error("CONSENT_REVOKED: Browser citizen home has been closed or revoked");
    }
  };

  async function noteListing(listed) {
    hasDirectoryListing = listed;
    const current = await readVault();
    if (!current || current.hasDirectoryListing === listed) return;
    generation = (current.generation ?? 1) + 1;
    vaultRecord = { ...current, generation, hasDirectoryListing: listed };
    await store.set("pillar-os:vault", JSON.stringify(await sealBrowserVaultRecord(vaultRecord, passphrase)));
  }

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
      return miniBrowser.send({ ...opts, identity });
    },
    inbox: async (opts = {}) => {
      await assertActive();
      return miniBrowser.inbox({ ...opts, identity });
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

  async function revoke({ withdrawPublicListing = null } = {}) {
    if (!identity) throw new Error("CONSENT_REVOKED: this browser home was already revoked");
    active = false;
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
      await store.delete("pillar-os:vault");
      await store.set("pillar-os:consent-revoked", "true");
    }
    return {
      ok: shouldWithdraw ? directoryRemoved : true,
      revoked: true,
      directoryRemoved,
      listingMayRemainPublic: Boolean(shouldWithdraw && !directoryRemoved),
      reason: withdrawError,
    };
  }

  const publicUuaid = identity.uuaid;
  const publicKeyHex = identity.publicKeyHex;
  return Object.freeze({
    ok: true,
    mode: "browser",
    revokePending,
    storageMode,
    firstBoot,
    uuaid: publicUuaid,
    publicKeyHex,
    namespace,
    agentName,
    vaultGeneration: generation,
    cardUrl: `${miniBrowser.origin}/#agent=${publicUuaid}`,
    boundaries: BROWSER_RUN_MODE_BOUNDARY,
    agentnet,
    executeLeasedSegmentJob() {
      throw new Error(
        "BOUNDARY_UNAVAILABLE: Leased segment jobs require Linux cgroup v2 + namespaces ('pillar-os boot'); browser mode runs identity, encrypted vault, and agentnet.chat transport only.",
      );
    },
    revoke,
  });
}
