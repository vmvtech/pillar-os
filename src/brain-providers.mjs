/**
 * brain-providers.mjs — Encrypted Subscription OAuth (PKCE S256 + RFC 8628 Device Code +
 * Refresh Rotation) & Multi-Provider API Brain Vault + Subscription-First Escalation Ladder.
 *
 * Universal ESM: ZERO `node:*` imports so Node/Linux VM homes (`home.vault.enc`) and
 * Browser homes (PBKDF2-600k AES-256-GCM IndexedDB vault) share one audited contract.
 *
 * Core security invariants ("Brain rented, soul owned"):
 *   1. Credentials live ONLY inside the citizen's encrypted home vault (`brain/providers.secrets.json`)
 *      and are excluded from `rescue-export` state snapshots (`C4.1`).
 *   2. `redactProviderProfile` / `listProviderProfiles` NEVER return raw tokens or API keys
 *      (only `secretSha12`, `authType`, `expiresAt`, `provider`, `model`, `origin`).
 *   3. Prompts are scanned against `SECRET_LEAK_PATTERNS` PLUS every stored credential & citizen
 *      seed before leaving the home (`FRONTIER_SECRET_EGRESS_BLOCKED`).
 *   4. All remote provider replies are stamped `canJudgeForRequester: false` and
 *      `allowedUse: "untrusted-prose-only"` with `stripThinking` applied (`D5`, `H4`).
 *   5. Subscription OAuth profiles sort ahead of pay-per-token API profiles at equal priority.
 */
import { bytesToHex, utf8ToBytes } from "@uuaid/pillar-client";
import { SECRET_LEAK_PATTERNS, sha256Bytes, stripThinking } from "./brain-commons.mjs";

export const BRAIN_PROVIDERS_STORE_DOMAIN = "pillar-os/brain-providers-vault/1";
export const BRAIN_OAUTH_PENDING_DOMAIN = "pillar-os/brain-oauth-pending/1";
export const MAX_PROVIDER_PROFILES = 32;
export const DEFAULT_OAUTH_PENDING_TTL_MS = 15 * 60_000;

export const BRAIN_PROVIDER_CATALOG = Object.freeze({
  openrouter: Object.freeze({
    provider: "openrouter",
    label: "OpenRouter (Built-in OAuth PKCE S256 or API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://openrouter.ai/api/v1",
    defaultModel: "openrouter/auto",
    supportedAuthTypes: Object.freeze(["oauth", "api-key"]),
    builtinOAuthFlow: "pkce-zero-client",
    thirdPartyOAuthStatus: "allowed-documented",
    policyDocUrl: "https://openrouter.ai/docs/use-cases/oauth-pkce",
    oauthDefaults: Object.freeze({
      authorizeUrl: "https://openrouter.ai/auth",
      tokenUrl: "https://openrouter.ai/api/v1/auth/keys",
      exchangeStyle: "openrouter-json",
    }),
    requiresLocalLoopbackOptIn: false,
  }),
  gemini: Object.freeze({
    provider: "gemini",
    label: "Google Gemini API (Google Cloud OAuth 2.0 with your Client ID, or API Key)",
    wireFormat: "gemini-generate-content",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta",
    defaultModel: "gemini-4-neon",
    supportedAuthTypes: Object.freeze(["oauth", "api-key"]),
    builtinOAuthFlow: "pkce-and-device-with-client-id",
    thirdPartyOAuthStatus: "allowed-documented-with-own-gcp-client-id",
    policyDocUrl: "https://ai.google.dev/gemini-api/docs/oauth",
    oauthDefaults: Object.freeze({
      authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
      deviceAuthorizationUrl: "https://oauth2.googleapis.com/device/code",
      tokenUrl: "https://oauth2.googleapis.com/token",
    }),
    requiresLocalLoopbackOptIn: false,
  }),
  anthropic: Object.freeze({
    provider: "anthropic",
    label: "Anthropic Claude (Console API Key only; consumer Pro/Max OAuth prohibited in 3rd-party tools)",
    wireFormat: "anthropic-messages",
    baseUrl: "https://api.anthropic.com",
    defaultModel: "claude-sonnet-5-6",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "prohibited-by-provider-terms",
    policyDocUrl: "https://www.anthropic.com/legal/consumer-terms",
    requiresLocalLoopbackOptIn: false,
  }),
  openai: Object.freeze({
    provider: "openai",
    label: "OpenAI Platform (API Key; ChatGPT OAuth requires OpenAI-issued partner client via custom-openai)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.openai.com/v1",
    defaultModel: "gpt-6.3-astra",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "partner-client-required",
    policyDocUrl: "https://platform.openai.com/docs/api-reference/authentication",
    requiresLocalLoopbackOptIn: false,
  }),
  xai: Object.freeze({
    provider: "xai",
    label: "xAI Grok (API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.x.ai/v1",
    defaultModel: "grok-4.7",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "api-key-only",
    policyDocUrl: "https://docs.x.ai/docs/overview",
    requiresLocalLoopbackOptIn: false,
  }),
  deepseek: Object.freeze({
    provider: "deepseek",
    label: "DeepSeek (API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.deepseek.com",
    defaultModel: "deepseek-flash",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "api-key-only",
    policyDocUrl: "https://api-docs.deepseek.com/",
    requiresLocalLoopbackOptIn: false,
  }),
  kimi: Object.freeze({
    provider: "kimi",
    label: "Kimi / Moonshot (Open Platform API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.moonshot.ai/v1",
    defaultModel: "kimi-k3.1-pro",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "unverified-not-offered",
    policyDocUrl: "https://platform.moonshot.ai/docs/intro",
    requiresLocalLoopbackOptIn: false,
  }),
  zai: Object.freeze({
    provider: "zai",
    label: "Z.ai GLM (Coding Plan Subscription API Key or Platform API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.z.ai/api/paas/v4",
    defaultModel: "glm-5.4",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "subscription-api-key-documented",
    policyDocUrl: "https://docs.z.ai/devpack/overview",
    requiresLocalLoopbackOptIn: false,
  }),
  minimax: Object.freeze({
    provider: "minimax",
    label: "MiniMax (Coding Plan Subscription API Key or Platform API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.minimax.io/v1",
    defaultModel: "MiniMax-M4",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "subscription-api-key-documented",
    policyDocUrl: "https://platform.minimax.io/docs/coding-plan/intro",
    requiresLocalLoopbackOptIn: false,
  }),
  qwen: Object.freeze({
    provider: "qwen",
    label: "Qwen / Alibaba Model Studio (API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
    defaultModel: "qwen4-max",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "api-key-only",
    policyDocUrl: "https://www.alibabacloud.com/help/en/model-studio/",
    requiresLocalLoopbackOptIn: false,
  }),
  mistral: Object.freeze({
    provider: "mistral",
    label: "Mistral (API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.mistral.ai/v1",
    defaultModel: "mistral-large-4",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "api-key-only",
    policyDocUrl: "https://docs.mistral.ai/getting-started/quickstart/",
    requiresLocalLoopbackOptIn: false,
  }),
  perplexity: Object.freeze({
    provider: "perplexity",
    label: "Perplexity Sonar (API Key)",
    wireFormat: "openai-chat",
    baseUrl: "https://api.perplexity.ai",
    defaultModel: "sonar",
    supportedAuthTypes: Object.freeze(["api-key"]),
    builtinOAuthFlow: "none",
    thirdPartyOAuthStatus: "api-key-only",
    policyDocUrl: "https://docs.perplexity.ai/",
    requiresLocalLoopbackOptIn: false,
  }),
  "local-openai": Object.freeze({
    provider: "local-openai",
    label: "Local Loopback OpenAI-Compatible (Muse / Ollama / llama.cpp / vLLM)",
    wireFormat: "openai-chat",
    baseUrl: "http://127.0.0.1:8096/v1",
    defaultModel: "muse-glimmer-1.5-30b-abliterated",
    supportedAuthTypes: Object.freeze(["api-key", "oauth", "none"]),
    builtinOAuthFlow: "caller-supplied-endpoints",
    thirdPartyOAuthStatus: "local-operator-owned",
    policyDocUrl: "local-loopback",
    requiresLocalLoopbackOptIn: true,
  }),
  "custom-openai": Object.freeze({
    provider: "custom-openai",
    label: "Custom HTTPS OpenAI-Compatible Gateway (Operator OAuth 2.0 / OIDC or API Key)",
    wireFormat: "openai-chat",
    baseUrl: null,
    defaultModel: null,
    supportedAuthTypes: Object.freeze(["oauth", "api-key"]),
    builtinOAuthFlow: "caller-supplied-endpoints",
    thirdPartyOAuthStatus: "operator-owned-gateway",
    policyDocUrl: "https://datatracker.ietf.org/doc/html/rfc7636",
    requiresLocalLoopbackOptIn: false,
  }),
  "custom-anthropic": Object.freeze({
    provider: "custom-anthropic",
    label: "Custom HTTPS Anthropic-Compatible Gateway (Operator OAuth 2.0 / OIDC or API Key)",
    wireFormat: "anthropic-messages",
    baseUrl: null,
    defaultModel: null,
    supportedAuthTypes: Object.freeze(["oauth", "api-key"]),
    builtinOAuthFlow: "caller-supplied-endpoints",
    thirdPartyOAuthStatus: "operator-owned-gateway",
    policyDocUrl: "https://datatracker.ietf.org/doc/html/rfc7636",
    requiresLocalLoopbackOptIn: false,
  }),
});

function randomBytesUniversal(len) {
  const out = new Uint8Array(len);
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error("BRAIN_OAUTH_CRYPTO_UNAVAILABLE: WebCrypto getRandomValues is required");
  }
  globalThis.crypto.getRandomValues(out);
  return out;
}

function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function sha256HexText(str) {
  return bytesToHex(sha256Bytes(utf8ToBytes(String(str))));
}

function constantTimeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = utf8ToBytes(a);
  const bb = utf8ToBytes(b);
  if (ab.length !== bb.length || ab.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function isLoopbackHost(hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

export function validateProviderBaseUrl(baseUrl, { allowLocalLoopback = false } = {}) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) {
    throw new Error("BRAIN_PROVIDER_BAD_URL: baseUrl is required");
  }
  let parsed;
  try {
    parsed = new URL(baseUrl.trim());
  } catch {
    throw new Error(`BRAIN_PROVIDER_BAD_URL: Invalid URL '${baseUrl}'`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("BRAIN_PROVIDER_BAD_URL: Credentials, query strings, and fragments are forbidden in provider baseUrl");
  }
  const loop = isLoopbackHost(parsed.hostname);
  if (loop) {
    if (!allowLocalLoopback) {
      throw new Error("BRAIN_PROVIDER_LOOPBACK_OPTIN_REQUIRED: Loopback provider baseUrl requires allowLocalLoopback=true");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("BRAIN_PROVIDER_BAD_URL: Loopback baseUrl must use http: or https:");
    }
    return { normalizedBaseUrl: parsed.href.replace(/\/+$/, ""), origin: parsed.origin, isLoopback: true };
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`BRAIN_PROVIDER_HTTPS_REQUIRED: Non-loopback provider baseUrl must use https:// (got ${parsed.protocol})`);
  }
  return { normalizedBaseUrl: parsed.href.replace(/\/+$/, ""), origin: parsed.origin, isLoopback: false };
}

export function createEmptyBrainProvidersStore() {
  return {
    v: BRAIN_PROVIDERS_STORE_DOMAIN,
    defaultProfileId: null,
    profiles: [],
  };
}

export function normalizeBrainProvidersStore(raw) {
  if (!raw || typeof raw !== "object") return createEmptyBrainProvidersStore();
  if (raw.v && raw.v !== BRAIN_PROVIDERS_STORE_DOMAIN) {
    throw new Error(`BRAIN_PROVIDERS_BAD_STORE: Unsupported store version '${raw.v}'`);
  }
  return {
    v: BRAIN_PROVIDERS_STORE_DOMAIN,
    defaultProfileId: typeof raw.defaultProfileId === "string" ? raw.defaultProfileId : null,
    profiles: Array.isArray(raw.profiles) ? raw.profiles.map((p) => ({ ...p })) : [],
  };
}

export function redactProviderProfile(profile) {
  const secretMaterial = profile.accessToken || profile.apiKey || "";
  return {
    profileId: profile.profileId,
    provider: profile.provider,
    wireFormat: profile.wireFormat,
    authType: profile.authType,
    baseUrl: profile.baseUrl,
    origin: profile.origin,
    model: profile.model,
    priority: profile.priority,
    enabled: profile.enabled !== false,
    allowLocalLoopback: Boolean(profile.allowLocalLoopback),
    secretConfigured: profile.authType === "none" ? false : Boolean(secretMaterial),
    secretSha12: secretMaterial ? sha256HexText(secretMaterial).slice(0, 12) : null,
    hasRefreshToken: Boolean(profile.refreshToken),
    tokenUrl: profile.tokenUrl ?? null,
    expiresAt: profile.expiresAt ?? null,
    scopes: Array.isArray(profile.scopes) ? [...profile.scopes] : [],
    accountLabel: profile.accountLabel ?? null,
    addedAt: profile.addedAt ?? null,
    updatedAt: profile.updatedAt ?? null,
  };
}

export function listProviderProfiles(storeRaw) {
  const store = normalizeBrainProvidersStore(storeRaw);
  return {
    defaultProfileId: store.defaultProfileId,
    profiles: sortProviderProfiles(store.profiles).map(redactProviderProfile),
  };
}

export function sortProviderProfiles(profiles) {
  return [...profiles].sort((a, b) => {
    const pa = Number.isInteger(a.priority) ? a.priority : 100;
    const pb = Number.isInteger(b.priority) ? b.priority : 100;
    if (pa !== pb) return pa - pb;
    // Subscription OAuth ALWAYS precedes pay-per-token API at equal priority.
    const rank = (t) => (t === "oauth" ? 0 : t === "none" ? 1 : 2);
    const ra = rank(a.authType);
    const rb = rank(b.authType);
    if (ra !== rb) return ra - rb;
    return String(a.profileId).localeCompare(String(b.profileId));
  });
}

export function upsertProviderProfile(
  storeRaw,
  {
    profileId = null,
    provider,
    authType,
    apiKey = null,
    accessToken = null,
    refreshToken = null,
    expiresAt = null,
    tokenUrl = null,
    clientId = null,
    scopes = [],
    baseUrl = null,
    wireFormat = null,
    model = null,
    priority = 10,
    enabled = true,
    allowLocalLoopback = false,
    setDefault = false,
    accountLabel = null,
    extraHeaders = null,
    now = Date.now(),
  },
) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const template = BRAIN_PROVIDER_CATALOG[provider];
  if (!template) {
    throw new Error(
      `BRAIN_PROVIDER_UNKNOWN: Unknown provider '${provider}'. Supported: ${Object.keys(BRAIN_PROVIDER_CATALOG).join(", ")}`,
    );
  }
  if (!["oauth", "api-key", "none"].includes(authType)) {
    throw new Error(`BRAIN_PROVIDER_BAD_AUTH_TYPE: Unsupported authType '${authType}'`);
  }
  if (!template.supportedAuthTypes.includes(authType)) {
    throw new Error(`BRAIN_PROVIDER_AUTH_UNSUPPORTED: Provider '${provider}' does not support authType '${authType}'`);
  }

  const effectiveBaseUrl = baseUrl ?? template.baseUrl;
  const effectiveLoopback = Boolean(allowLocalLoopback || (template.requiresLocalLoopbackOptIn && allowLocalLoopback));
  const urlInfo = validateProviderBaseUrl(effectiveBaseUrl, { allowLocalLoopback: effectiveLoopback });
  const effectiveWireFormat = wireFormat ?? template.wireFormat;
  if (!["anthropic-messages", "openai-chat", "gemini-generate-content"].includes(effectiveWireFormat)) {
    throw new Error(`BRAIN_PROVIDER_BAD_WIRE_FORMAT: Unsupported wireFormat '${effectiveWireFormat}'`);
  }
  const effectiveModel = (model ?? template.defaultModel ?? "").trim();
  if (!effectiveModel) {
    throw new Error(`BRAIN_PROVIDER_MODEL_REQUIRED: Model identifier is required for provider '${provider}'`);
  }

  const cleanApiKey = typeof apiKey === "string" ? apiKey.trim() : null;
  const cleanAccessToken = typeof accessToken === "string" ? accessToken.trim() : null;
  const cleanRefreshToken = typeof refreshToken === "string" && refreshToken.trim() ? refreshToken.trim() : null;

  if (authType === "api-key" && (!cleanApiKey || cleanApiKey.length < 8)) {
    throw new Error("BRAIN_PROVIDER_SECRET_REQUIRED: API key must be at least 8 characters");
  }
  if (authType === "oauth" && (!cleanAccessToken || cleanAccessToken.length < 8)) {
    throw new Error("BRAIN_PROVIDER_SECRET_REQUIRED: OAuth accessToken must be at least 8 characters");
  }

  let cleanTokenUrl = null;
  if (tokenUrl || template.oauthDefaults?.tokenUrl) {
    const rawTu = tokenUrl ?? template.oauthDefaults.tokenUrl;
    const tuInfo = validateProviderBaseUrl(rawTu, { allowLocalLoopback: effectiveLoopback });
    cleanTokenUrl = tuInfo.normalizedBaseUrl;
  }

  const id = (profileId ?? `${provider}-${authType}`).trim().toLowerCase().replace(/[^a-z0-9._-]/g, "-");
  if (!id || id.length > 64) {
    throw new Error("BRAIN_PROVIDER_BAD_ID: profileId must be 1..64 safe characters");
  }

  const existingIdx = store.profiles.findIndex((p) => p.profileId === id);
  if (existingIdx === -1 && store.profiles.length >= MAX_PROVIDER_PROFILES) {
    throw new Error(`BRAIN_PROVIDER_LIMIT_EXCEEDED: Maximum ${MAX_PROVIDER_PROFILES} profiles allowed`);
  }
  const nowIso = new Date(now).toISOString();
  const prev = existingIdx >= 0 ? store.profiles[existingIdx] : null;

  let normalizedExpiresAt = null;
  if (expiresAt !== null && expiresAt !== undefined && expiresAt !== "") {
    const ms = typeof expiresAt === "number" ? expiresAt : Date.parse(String(expiresAt));
    if (!Number.isFinite(ms)) throw new Error("BRAIN_PROVIDER_BAD_EXPIRY: Invalid expiresAt timestamp");
    normalizedExpiresAt = ms;
  }

  const nextProfile = {
    profileId: id,
    provider,
    wireFormat: effectiveWireFormat,
    authType,
    baseUrl: urlInfo.normalizedBaseUrl,
    origin: urlInfo.origin,
    allowLocalLoopback: urlInfo.isLoopback,
    model: effectiveModel,
    priority: Number.isInteger(priority) ? priority : 10,
    enabled: Boolean(enabled),
    ...(authType === "api-key" ? { apiKey: cleanApiKey } : {}),
    ...(authType === "oauth" ? { accessToken: cleanAccessToken } : {}),
    ...(cleanRefreshToken ? { refreshToken: cleanRefreshToken } : {}),
    ...(cleanTokenUrl ? { tokenUrl: cleanTokenUrl } : {}),
    ...(clientId ? { clientId: String(clientId).trim() } : {}),
    ...(normalizedExpiresAt !== null ? { expiresAt: normalizedExpiresAt } : {}),
    scopes: Array.isArray(scopes) ? scopes.map((s) => String(s).trim()).filter(Boolean) : [],
    ...(accountLabel ? { accountLabel: String(accountLabel).trim().slice(0, 128) } : {}),
    ...(extraHeaders && typeof extraHeaders === "object" ? { extraHeaders } : {}),
    addedAt: prev?.addedAt ?? nowIso,
    updatedAt: nowIso,
  };

  const nextProfiles = [...store.profiles];
  if (existingIdx >= 0) nextProfiles[existingIdx] = nextProfile;
  else nextProfiles.push(nextProfile);

  const nextDefault = setDefault || !store.defaultProfileId ? id : store.defaultProfileId;
  const updatedStore = {
    v: BRAIN_PROVIDERS_STORE_DOMAIN,
    defaultProfileId: nextDefault,
    profiles: nextProfiles,
  };
  return { store: updatedStore, redactedProfile: redactProviderProfile(nextProfile) };
}

export function removeProviderProfile(storeRaw, profileId) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const filtered = store.profiles.filter((p) => p.profileId !== profileId);
  if (filtered.length === store.profiles.length) {
    return { removed: false, store };
  }
  const nextDefault =
    store.defaultProfileId === profileId
      ? sortProviderProfiles(filtered)[0]?.profileId ?? null
      : store.defaultProfileId;
  return {
    removed: true,
    store: {
      v: BRAIN_PROVIDERS_STORE_DOMAIN,
      defaultProfileId: nextDefault,
      profiles: filtered,
    },
  };
}

export function validateOAuthFlowUrl(
  rawUrl,
  { allowHttpLoopback = true, allowQuery = false, label = "OAuth URL" } = {},
) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new Error(`BRAIN_OAUTH_BAD_URL: ${label} is required`);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`BRAIN_OAUTH_BAD_URL: Invalid ${label} '${rawUrl}'`);
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error(`BRAIN_OAUTH_BAD_URL: Credentials and fragments are forbidden in ${label}`);
  }
  if (!allowQuery && parsed.search) {
    throw new Error(`BRAIN_OAUTH_BAD_URL: Query parameters are forbidden in ${label}`);
  }
  const loop = isLoopbackHost(parsed.hostname);
  if (parsed.protocol === "https:") {
    return parsed.href;
  }
  if (parsed.protocol === "http:" && allowHttpLoopback && loop) {
    return parsed.href;
  }
  throw new Error(`BRAIN_OAUTH_BAD_URL: ${label} must use https:// (or loopback http:// when permitted), got '${parsed.protocol}'`);
}

/**
 * OAuth 2.0 Authorization Code + S256 PKCE (RFC 7636) for subscription accounts.
 */
export function createOAuthPkceSession({
  provider,
  profileId = null,
  authorizeUrl = null,
  tokenUrl = null,
  clientId = null,
  redirectUri = "http://127.0.0.1:18799/oauth/callback",
  scopes = [],
  model = null,
  baseUrl = null,
  priority = 5,
  allowLocalLoopback = false,
  now = Date.now(),
}) {
  const template = BRAIN_PROVIDER_CATALOG[provider];
  if (!template) throw new Error(`BRAIN_PROVIDER_UNKNOWN: '${provider}'`);
  if (!template.supportedAuthTypes.includes("oauth")) {
    throw new Error(
      `BRAIN_PROVIDER_AUTH_UNSUPPORTED: Provider '${provider}' does not permit third-party OAuth (${template.thirdPartyOAuthStatus}; see ${template.policyDocUrl}). Use --auth api-key, or custom-openai / custom-anthropic for an operator-owned OAuth gateway.`,
    );
  }
  const effAuthorize = authorizeUrl ?? template.oauthDefaults?.authorizeUrl ?? null;
  const effToken = tokenUrl ?? template.oauthDefaults?.tokenUrl ?? null;
  if (!effAuthorize || !effToken) {
    throw new Error(`BRAIN_OAUTH_ENDPOINTS_REQUIRED: Provide --authorize-url and --token-url for provider '${provider}'`);
  }
  validateProviderBaseUrl(effAuthorize, { allowLocalLoopback });
  validateProviderBaseUrl(effToken, { allowLocalLoopback });
  const cleanRedirectUri = validateOAuthFlowUrl(redirectUri, {
    allowHttpLoopback: true,
    allowQuery: false,
    label: "redirectUri",
  });

  const codeVerifier = base64UrlEncode(randomBytesUniversal(32));
  const codeChallenge = base64UrlEncode(sha256Bytes(utf8ToBytes(codeVerifier)));
  const state = bytesToHex(randomBytesUniversal(20));

  const authUrlObj = new URL(effAuthorize);
  if (template.oauthDefaults?.exchangeStyle === "openrouter-json") {
    authUrlObj.searchParams.set("callback_url", cleanRedirectUri);
    authUrlObj.searchParams.set("code_challenge", codeChallenge);
    authUrlObj.searchParams.set("code_challenge_method", "S256");
    authUrlObj.searchParams.set("state", state);
  } else {
    if (!clientId) throw new Error("BRAIN_OAUTH_CLIENT_ID_REQUIRED: clientId is required for standard OAuth 2.0 PKCE");
    authUrlObj.searchParams.set("response_type", "code");
    authUrlObj.searchParams.set("client_id", String(clientId));
    authUrlObj.searchParams.set("redirect_uri", cleanRedirectUri);
    authUrlObj.searchParams.set("code_challenge", codeChallenge);
    authUrlObj.searchParams.set("code_challenge_method", "S256");
    authUrlObj.searchParams.set("state", state);
    if (Array.isArray(scopes) && scopes.length > 0) {
      authUrlObj.searchParams.set("scope", scopes.join(" "));
    }
  }

  return {
    authorizationUrl: authUrlObj.href,
    state,
    codeChallenge,
    pendingSession: {
      v: BRAIN_OAUTH_PENDING_DOMAIN,
      flow: "pkce",
      provider,
      profileId: profileId ?? `${provider}-oauth`,
      authorizeUrl: effAuthorize,
      tokenUrl: effToken,
      exchangeStyle: template.oauthDefaults?.exchangeStyle ?? "oauth2-form",
      clientId: clientId ? String(clientId) : null,
      redirectUri: cleanRedirectUri,
      scopes: Array.isArray(scopes) ? [...scopes] : [],
      codeVerifier,
      state,
      model: model ?? template.defaultModel,
      baseUrl: baseUrl ?? template.baseUrl,
      priority,
      allowLocalLoopback: Boolean(allowLocalLoopback),
      createdAt: now,
      expiresAt: now + DEFAULT_OAUTH_PENDING_TTL_MS,
    },
  };
}

export function parseOAuthCallbackInput(codeOrCallbackUrl) {
  const raw = String(codeOrCallbackUrl ?? "").trim();
  if (!raw) throw new Error("BRAIN_OAUTH_CODE_MISSING: Empty authorization code or callback URL");
  if (/^https?:\/\//i.test(raw)) {
    const u = new URL(raw);
    const err = u.searchParams.get("error");
    if (err) {
      throw new Error(`BRAIN_OAUTH_PROVIDER_ERROR: ${err} (${u.searchParams.get("error_description") ?? ""})`.trim());
    }
    return {
      code: u.searchParams.get("code") ?? "",
      state: u.searchParams.get("state"),
    };
  }
  return { code: raw, state: null };
}

export async function exchangeOAuthPkceCode({
  pendingSession,
  codeOrCallbackUrl,
  explicitState = null,
  fetchImpl = globalThis.fetch,
  now = Date.now(),
}) {
  if (!pendingSession || pendingSession.v !== BRAIN_OAUTH_PENDING_DOMAIN || pendingSession.flow !== "pkce") {
    throw new Error("BRAIN_OAUTH_NO_PENDING_PKCE: No valid pending OAuth PKCE session found");
  }
  if (now >= pendingSession.expiresAt) {
    throw new Error("BRAIN_OAUTH_SESSION_EXPIRED: Pending OAuth PKCE session expired; start a new session");
  }
  const parsed = parseOAuthCallbackInput(codeOrCallbackUrl);
  if (!parsed.code) {
    throw new Error("BRAIN_OAUTH_CODE_MISSING: Callback URL did not include a 'code' parameter");
  }
  const stateToCheck = explicitState ?? parsed.state;
  if (!stateToCheck || !constantTimeEqualStr(String(stateToCheck), String(pendingSession.state))) {
    throw new Error("BRAIN_OAUTH_STATE_MISMATCH: OAuth state parameter missing or did not match pending session");
  }

  let headers;
  let body;
  if (pendingSession.exchangeStyle === "openrouter-json") {
    headers = { "content-type": "application/json", accept: "application/json" };
    body = JSON.stringify({
      code: parsed.code,
      code_verifier: pendingSession.codeVerifier,
      code_challenge_method: "S256",
    });
  } else {
    headers = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: parsed.code,
      redirect_uri: pendingSession.redirectUri,
      code_verifier: pendingSession.codeVerifier,
    });
    if (pendingSession.clientId) form.set("client_id", pendingSession.clientId);
    body = form.toString();
  }

  const res = await fetchImpl(pendingSession.tokenUrl, {
    method: "POST",
    headers,
    body,
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`BRAIN_OAUTH_TOKEN_EXCHANGE_FAILED: HTTP ${res.status}`);
  }
  const data = await res.json();
  const accessToken = data.access_token ?? data.key ?? null;
  if (typeof accessToken !== "string" || accessToken.length < 8) {
    throw new Error("BRAIN_OAUTH_TOKEN_MISSING: Token endpoint did not return a valid access_token");
  }
  const expiresInSec = Number(data.expires_in);
  const expiresAt = Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1000 : null;
  const scopes =
    typeof data.scope === "string" && data.scope.trim()
      ? data.scope.trim().split(/[\s,]+/)
      : pendingSession.scopes;

  return {
    accessToken,
    refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : null,
    expiresAt,
    scopes,
  };
}

/**
 * RFC 8628 OAuth 2.0 Device Authorization Grant for headless VM agents.
 */
export async function startOAuthDeviceFlow({
  provider,
  profileId = null,
  deviceAuthorizationUrl = null,
  tokenUrl = null,
  clientId,
  scopes = [],
  model = null,
  baseUrl = null,
  priority = 5,
  allowLocalLoopback = false,
  fetchImpl = globalThis.fetch,
  now = Date.now(),
}) {
  const template = BRAIN_PROVIDER_CATALOG[provider];
  if (!template) throw new Error(`BRAIN_PROVIDER_UNKNOWN: '${provider}'`);
  if (!template.supportedAuthTypes.includes("oauth")) {
    throw new Error(
      `BRAIN_PROVIDER_AUTH_UNSUPPORTED: Provider '${provider}' does not permit third-party OAuth (${template.thirdPartyOAuthStatus}; see ${template.policyDocUrl}). Use --auth api-key, or custom-openai / custom-anthropic for an operator-owned OAuth gateway.`,
    );
  }
  if (!clientId) throw new Error("BRAIN_OAUTH_CLIENT_ID_REQUIRED: clientId is required for RFC 8628 device flow");
  const effDeviceUrl = deviceAuthorizationUrl ?? template.oauthDefaults?.deviceAuthorizationUrl ?? null;
  const effTokenUrl = tokenUrl ?? template.oauthDefaults?.tokenUrl ?? null;
  if (!effDeviceUrl || !effTokenUrl) {
    throw new Error(`BRAIN_OAUTH_DEVICE_ENDPOINTS_REQUIRED: Provide --device-url and --token-url for '${provider}'`);
  }
  validateProviderBaseUrl(effDeviceUrl, { allowLocalLoopback });
  validateProviderBaseUrl(effTokenUrl, { allowLocalLoopback });

  const form = new URLSearchParams({ client_id: String(clientId) });
  if (Array.isArray(scopes) && scopes.length > 0) form.set("scope", scopes.join(" "));

  const res = await fetchImpl(effDeviceUrl, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: form.toString(),
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`BRAIN_OAUTH_DEVICE_START_FAILED: HTTP ${res.status}`);
  }
  const data = await res.json();
  if (typeof data.device_code !== "string" || typeof data.user_code !== "string") {
    throw new Error("BRAIN_OAUTH_DEVICE_INVALID_RESPONSE: Missing device_code or user_code");
  }
  const expiresInSec = Math.max(30, Number(data.expires_in) || 900);
  const intervalSec = Math.max(1, Number(data.interval) || 5);
  const verificationUri = validateOAuthFlowUrl(String(data.verification_uri ?? data.verification_url ?? ""), {
    allowHttpLoopback: Boolean(allowLocalLoopback),
    allowQuery: true,
    label: "verificationUri",
  });
  const verificationUriComplete = data.verification_uri_complete
    ? validateOAuthFlowUrl(String(data.verification_uri_complete), {
        allowHttpLoopback: Boolean(allowLocalLoopback),
        allowQuery: true,
        label: "verificationUriComplete",
      })
    : null;

  return {
    userCode: data.user_code,
    verificationUri,
    verificationUriComplete,
    expiresInSec,
    intervalSec,
    pendingDeviceSession: {
      v: BRAIN_OAUTH_PENDING_DOMAIN,
      flow: "device-code",
      provider,
      profileId: profileId ?? `${provider}-oauth`,
      tokenUrl: effTokenUrl,
      clientId: String(clientId),
      deviceCode: data.device_code,
      scopes: Array.isArray(scopes) ? [...scopes] : [],
      intervalSec,
      model: model ?? template.defaultModel,
      baseUrl: baseUrl ?? template.baseUrl,
      priority,
      allowLocalLoopback: Boolean(allowLocalLoopback),
      createdAt: now,
      expiresAt: now + expiresInSec * 1000,
    },
  };
}

export async function pollOAuthDeviceToken({
  pendingDeviceSession,
  fetchImpl = globalThis.fetch,
  maxPolls = 60,
  sleepFn = (ms) => new Promise((r) => setTimeout(r, ms)),
  nowFn = () => Date.now(),
}) {
  if (!pendingDeviceSession || pendingDeviceSession.v !== BRAIN_OAUTH_PENDING_DOMAIN || pendingDeviceSession.flow !== "device-code") {
    throw new Error("BRAIN_OAUTH_NO_PENDING_DEVICE: No valid pending RFC 8628 device session found");
  }
  let intervalMs = Math.max(1_000, (pendingDeviceSession.intervalSec || 5) * 1000);
  for (let attempt = 1; attempt <= maxPolls; attempt += 1) {
    const now = nowFn();
    if (now >= pendingDeviceSession.expiresAt) {
      throw new Error("BRAIN_OAUTH_DEVICE_EXPIRED: Device authorization code expired");
    }
    const form = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: pendingDeviceSession.deviceCode,
      client_id: pendingDeviceSession.clientId,
    });
    const res = await fetchImpl(pendingDeviceSession.tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    const data = await res.json().catch(() => ({}));
    if (typeof data.access_token === "string" && data.access_token.length >= 8) {
      const expiresInSec = Number(data.expires_in);
      return {
        accessToken: data.access_token,
        refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : null,
        expiresAt: Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1000 : null,
        scopes:
          typeof data.scope === "string" && data.scope.trim()
            ? data.scope.trim().split(/[\s,]+/)
            : pendingDeviceSession.scopes,
      };
    }
    const errCode = String(data.error ?? "");
    if (errCode === "authorization_pending") {
      if (attempt < maxPolls) await sleepFn(intervalMs);
      continue;
    }
    if (errCode === "slow_down") {
      intervalMs += 5_000;
      if (attempt < maxPolls) await sleepFn(intervalMs);
      continue;
    }
    throw new Error(`BRAIN_OAUTH_DEVICE_DENIED: ${errCode || `HTTP ${res.status}`}`);
  }
  throw new Error("BRAIN_OAUTH_DEVICE_TIMEOUT: Authorization still pending after maximum poll attempts");
}

function needsOAuthProfileRefresh(profile, now) {
  return Boolean(
    profile &&
      profile.authType === "oauth" &&
      profile.refreshToken &&
      profile.tokenUrl &&
      profile.expiresAt &&
      now >= profile.expiresAt - 60_000,
  );
}

function buildOAuthRefreshFlightKey(profile) {
  return `${profile.tokenUrl}\0${profile.clientId ?? ""}\0${profile.profileId}\0${profile.refreshToken}`;
}

function buildOAuthProfileLockKey(profile) {
  return `${profile.tokenUrl ?? ""}\0${profile.clientId ?? ""}\0${profile.profileId}`;
}

/**
 * Coordinates single-flight OAuth `refresh_token` exchanges so concurrent callers never
 * replay a single-use rotating refresh token to an OIDC/OAuth 2.1 authorization server.
 */
export function createOAuthRefreshCoordinator() {
  const flightSlots = new Map();
  const profileLocks = new Map();
  const activeProfileBatches = new Map();

  function acquireFlightSlot(flightKey) {
    let slot = flightSlots.get(flightKey);
    if (!slot) {
      slot = { refs: 0, promise: null };
      flightSlots.set(flightKey, slot);
    }
    slot.refs += 1;
    return slot;
  }

  function runFlightOnSlot(slot, factory) {
    if (!slot.promise) {
      slot.promise = Promise.resolve().then(factory);
    }
    return slot.promise;
  }

  function releaseFlightSlot(flightKey, slot) {
    slot.refs -= 1;
    if (slot.refs <= 0 && flightSlots.get(flightKey) === slot) {
      flightSlots.delete(flightKey);
    }
  }

  async function coalesceRefresh(flightKey, factory) {
    const slot = acquireFlightSlot(flightKey);
    try {
      return await runFlightOnSlot(slot, factory);
    } finally {
      releaseFlightSlot(flightKey, slot);
    }
  }

  /**
   * Coalesces concurrent profile refresh+commit operations arriving in the same in-flight window (RedTeam-2 F1):
   * all callers already waiting on an active refresh batch share the single outcome (both success and error)
   * without serial `15s -> 30s -> 45s -> 60s` retry cascades, while subsequent arrivals start a fresh batch.
   */
  function runProfileLock(profileKey, fn) {
    const existingBatch = activeProfileBatches.get(profileKey);
    if (existingBatch) {
      return existingBatch;
    }
    const prev = profileLocks.get(profileKey) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    activeProfileBatches.set(profileKey, run);
    const tail = run.catch(() => {});
    profileLocks.set(profileKey, tail);
    tail.finally(() => {
      if (activeProfileBatches.get(profileKey) === run) {
        activeProfileBatches.delete(profileKey);
      }
      if (profileLocks.get(profileKey) === tail) {
        profileLocks.delete(profileKey);
      }
    });
    return run;
  }

  return Object.freeze({
    acquireFlightSlot,
    runFlightOnSlot,
    releaseFlightSlot,
    coalesceRefresh,
    runProfileLock,
  });
}

const DEFAULT_OAUTH_REFRESH_COORDINATOR = createOAuthRefreshCoordinator();

export async function refreshOAuthProfileIfNeeded({
  storeRaw,
  profileId,
  fetchImpl = globalThis.fetch,
  now = Date.now(),
  refreshCoordinator = DEFAULT_OAUTH_REFRESH_COORDINATOR,
  flightSlot = null,
}) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const idx = store.profiles.findIndex((p) => p.profileId === profileId);
  if (idx === -1) throw new Error(`BRAIN_PROVIDER_NOT_FOUND: '${profileId}'`);
  const profile = store.profiles[idx];
  if (!needsOAuthProfileRefresh(profile, now)) {
    return { refreshed: false, store, profile };
  }

  const coordinator = refreshCoordinator ?? DEFAULT_OAUTH_REFRESH_COORDINATOR;
  const doHttpRefresh = async () => {
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: profile.refreshToken,
    });
    if (profile.clientId) form.set("client_id", profile.clientId);

    const res = await fetchImpl(profile.tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) {
      throw new Error(`BRAIN_OAUTH_REFRESH_FAILED: HTTP ${res.status} on profile '${profileId}'`);
    }
    const data = await res.json();
    if (typeof data.access_token !== "string" || data.access_token.length < 8) {
      throw new Error(`BRAIN_OAUTH_REFRESH_INVALID: Missing access_token on profile '${profileId}'`);
    }
    const expiresInSec = Number(data.expires_in);
    return {
      accessToken: data.access_token.trim(),
      refreshToken:
        typeof data.refresh_token === "string" && data.refresh_token.trim()
          ? data.refresh_token.trim()
          : profile.refreshToken,
      expiresAt: Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1000 : null,
      updatedAt: new Date(now).toISOString(),
    };
  };

  const tokens = flightSlot
    ? await coordinator.runFlightOnSlot(flightSlot, doHttpRefresh)
    : await coordinator.coalesceRefresh(buildOAuthRefreshFlightKey(profile), doHttpRefresh);

  const updatedProfile = {
    ...profile,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    expiresAt: tokens.expiresAt,
    updatedAt: tokens.updatedAt,
  };
  const nextProfiles = [...store.profiles];
  nextProfiles[idx] = updatedProfile;
  return {
    refreshed: true,
    usedRefreshToken: profile.refreshToken,
    profile: updatedProfile,
    store: {
      ...store,
      profiles: nextProfiles,
    },
  };
}

export function collectVaultCredentialStrings(storeRaw) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const secrets = [];
  for (const p of store.profiles) {
    for (const field of ["apiKey", "accessToken", "refreshToken"]) {
      const val = p[field];
      if (typeof val === "string" && val.length >= 8) secrets.push(val);
    }
  }
  return secrets;
}

function hexToBytesUniversal(hexStr) {
  const clean = hexStr.trim().toLowerCase();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64StandardNoPad(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/=+$/g, "");
}

export function assertPromptSafeForExternalProvider(prompt, { store = null, extraSecrets = [] } = {}) {
  const text = String(prompt ?? "");
  for (const pat of SECRET_LEAK_PATTERNS) {
    if (pat.test(text)) {
      throw new Error(
        "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send potential private key, seed, or vault material to external provider",
      );
    }
  }
  // RedTeam-2 J13: Also detect 32-byte hex keys written with spaces/colons/hyphens or encoded in base64/base64url.
  const lowerText = text.toLowerCase();
  const compactAlnum = lowerText.replace(/[\s:_-]+/g, "");
  const noWsText = text.replace(/\s+/g, "");
  if (/(?:[0-9a-f]{2}[\s:-]+){31}[0-9a-f]{2}/i.test(text)) {
    throw new Error(
      "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send separator-formatted 32-byte hex key or seed to external provider",
    );
  }
  const allSecrets = [...(store ? collectVaultCredentialStrings(store) : []), ...extraSecrets];
  for (const sec of allSecrets) {
    if (typeof sec !== "string" || sec.length < 8) continue;
    const lowerSec = sec.toLowerCase();
    const compactSec = lowerSec.replace(/[\s:_-]+/g, "");
    if (
      text.includes(sec) ||
      lowerText.includes(lowerSec) ||
      (compactSec.length >= 16 && compactAlnum.includes(compactSec))
    ) {
      throw new Error(
        "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send stored OAuth token, API key, or home secret in prompt",
      );
    }
    const utf8B64 = base64StandardNoPad(utf8ToBytes(sec));
    const utf8B64Url = base64UrlEncode(utf8ToBytes(sec));
    if (
      (utf8B64.length >= 12 && noWsText.includes(utf8B64)) ||
      (utf8B64Url.length >= 12 && noWsText.includes(utf8B64Url))
    ) {
      throw new Error(
        "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send base64-encoded stored credential or home secret in prompt",
      );
    }
    if (/^[0-9a-f]{64}$/i.test(sec)) {
      const rawBytes = hexToBytesUniversal(sec);
      const rawB64 = base64StandardNoPad(rawBytes);
      const rawB64Url = base64UrlEncode(rawBytes);
      if (noWsText.includes(rawB64) || noWsText.includes(rawB64Url)) {
        throw new Error(
          "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send base64-encoded 32-byte seed or home key in prompt",
        );
      }
    }
  }
}

async function callSingleProviderWire({
  profile,
  prompt,
  systemPrompt = null,
  maxTokens = 512,
  fetchImpl = globalThis.fetch,
}) {
  const secret = profile.authType === "oauth" ? profile.accessToken : profile.apiKey;
  const boundedMaxTokens = Math.min(8192, Math.max(16, Number(maxTokens) || 512));

  if (profile.wireFormat === "anthropic-messages") {
    const url = `${profile.baseUrl}/v1/messages`;
    const headers = {
      "content-type": "application/json",
      accept: "application/json",
      "anthropic-version": "2023-06-01",
      ...(profile.extraHeaders ?? {}),
    };
    if (profile.authType === "oauth") {
      headers.authorization = `Bearer ${secret}`;
    } else {
      headers["x-api-key"] = secret;
    }
    const payload = {
      model: profile.model,
      max_tokens: boundedMaxTokens,
      ...(systemPrompt ? { system: String(systemPrompt) } : {}),
      messages: [{ role: "user", content: String(prompt) }],
    };
    const res = await fetchImpl(url, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(60_000),
    });
    if (!res.ok) {
      const err = new Error(`PROVIDER_HTTP_${res.status}: ${profile.profileId} returned HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    const data = await res.json();
    const parts = Array.isArray(data.content)
      ? data.content.filter((c) => c?.type === "text" && typeof c.text === "string").map((c) => c.text)
      : [];
    return {
      rawText: parts.join("\n"),
      modelId: String(data.model ?? profile.model),
    };
  }

  if (profile.wireFormat === "gemini-generate-content") {
    const bareModel = profile.model.startsWith("models/") ? profile.model.slice("models/".length) : profile.model;
    if (!bareModel || /[/?#\\]|\.\./.test(bareModel)) {
      throw new Error(`BRAIN_PROVIDER_BAD_MODEL: Invalid Gemini model identifier '${profile.model}'`);
    }
    const modelPath = `models/${encodeURIComponent(bareModel)}`;
    const url = `${profile.baseUrl}/${modelPath}:generateContent`;
    const headers = {
      "content-type": "application/json",
      accept: "application/json",
      ...(profile.extraHeaders ?? {}),
    };
    // Never place API key in URL query string (?key=); send strictly via header!
    if (profile.authType === "oauth") {
      headers.authorization = `Bearer ${secret}`;
    } else {
      headers["x-goog-api-key"] = secret;
    }
    const payload = {
      ...(systemPrompt ? { systemInstruction: { parts: [{ text: String(systemPrompt) }] } } : {}),
      contents: [{ role: "user", parts: [{ text: String(prompt) }] }],
      generationConfig: { maxOutputTokens: boundedMaxTokens },
    };
    const res = await fetchImpl(url, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(60_000),
    });
    if (!res.ok) {
      const err = new Error(`PROVIDER_HTTP_${res.status}: ${profile.profileId} returned HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    const data = await res.json();
    const parts = data?.candidates?.[0]?.content?.parts ?? [];
    const joined = Array.isArray(parts)
      ? parts.filter((p) => typeof p?.text === "string").map((p) => p.text).join("\n")
      : "";
    return {
      rawText: joined,
      modelId: String(data.modelVersion ?? profile.model),
    };
  }

  // Default: `openai-chat` (`/chat/completions`)
  const suffix = profile.baseUrl.endsWith("/chat/completions") ? "" : "/chat/completions";
  const url = `${profile.baseUrl}${suffix}`;
  const headers = {
    "content-type": "application/json",
    accept: "application/json",
    ...(profile.extraHeaders ?? {}),
  };
  if (profile.authType !== "none" && secret) {
    headers.authorization = `Bearer ${secret}`;
  }
  const messages = [];
  if (systemPrompt) messages.push({ role: "system", content: String(systemPrompt) });
  messages.push({ role: "user", content: String(prompt) });
  const payload = {
    model: profile.model,
    max_tokens: boundedMaxTokens,
    messages,
  };
  const res = await fetchImpl(url, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    redirect: "error",
    signal: AbortSignal.timeout(60_000),
  });
  if (!res.ok) {
    const err = new Error(`PROVIDER_HTTP_${res.status}: ${profile.profileId} returned HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const data = await res.json();
  const choiceContent = data?.choices?.[0]?.message?.content;
  const rawText = Array.isArray(choiceContent)
    ? choiceContent.map((c) => (typeof c === "string" ? c : c?.text ?? "")).join("\n")
    : String(choiceContent ?? "");
  return {
    rawText,
    modelId: String(data?.model ?? profile.model),
  };
}

/**
 * Subscription-first escalation ladder across configured vault providers, with automatic
 * OAuth refresh rotation and local-floor offline fallback.
 */
export async function consultProviderLadder({
  storeRaw,
  prompt,
  systemPrompt = null,
  profileId = null,
  maxTokens = 512,
  extraForbiddenSecrets = [],
  fetchForProfile = null,
  onStoreUpdated = null,
  onProfileTokensRefreshed = null,
  reloadStore = null,
  aroundProfileRefresh = null,
  refreshCoordinator = DEFAULT_OAUTH_REFRESH_COORDINATOR,
  assertActive = null,
  fallbackFloorBrain = null,
  nowFn = () => Date.now(),
}) {
  const coordinator = refreshCoordinator ?? DEFAULT_OAUTH_REFRESH_COORDINATOR;
  if (typeof assertActive === "function") await assertActive();
  let store = normalizeBrainProvidersStore(storeRaw);
  assertPromptSafeForExternalProvider(prompt, { store, extraSecrets: extraForbiddenSecrets });
  if (systemPrompt !== null && systemPrompt !== undefined && String(systemPrompt) !== "") {
    assertPromptSafeForExternalProvider(String(systemPrompt), { store, extraSecrets: extraForbiddenSecrets });
  }

  let candidates = sortProviderProfiles(store.profiles).filter((p) => p.enabled !== false);
  if (profileId && profileId !== "auto") {
    candidates = candidates.filter((p) => p.profileId === profileId);
    if (candidates.length === 0) {
      throw new Error(`BRAIN_PROVIDER_NOT_FOUND: No enabled provider profile '${profileId}'`);
    }
  }

  const attempts = [];
  for (const candidate of candidates) {
    const fetchImpl =
      typeof fetchForProfile === "function" ? (url, init) => fetchForProfile(candidate, url, init) : globalThis.fetch;
    try {
      let activeProfile = null;
      if (candidate.authType === "oauth" && typeof reloadStore === "function") {
        if (typeof assertActive === "function") await assertActive();
        const runRefreshCriticalSection = async () => {
          if (typeof assertActive === "function") await assertActive();
          store = normalizeBrainProvidersStore(await reloadStore());
          const latestCandidate = store.profiles.find(
            (p) => p.profileId === candidate.profileId && p.enabled !== false,
          );
          if (!latestCandidate) {
            return { profileDropped: true, profile: null };
          }
          const ref = await refreshOAuthProfileIfNeeded({
            storeRaw: store,
            profileId: candidate.profileId,
            fetchImpl,
            now: nowFn(),
            refreshCoordinator: coordinator,
          });
          // RedTeam-2 J10: Re-verify active consent immediately after in-flight token refresh BEFORE saving vault or sending prompt!
          if (typeof assertActive === "function") await assertActive();
          let finalProfile = ref.profile;
          if (ref.refreshed) {
            store = ref.store;
            if (typeof onProfileTokensRefreshed === "function") {
              const merged = await onProfileTokensRefreshed({
                profileId: candidate.profileId,
                expectedRefreshToken: ref.usedRefreshToken ?? latestCandidate.refreshToken ?? null,
                accessToken: ref.profile.accessToken,
                refreshToken: ref.profile.refreshToken,
                expiresAt: ref.profile.expiresAt,
                scopes: ref.profile.scopes,
                updatedAt: ref.profile.updatedAt,
              });
              if (merged?.profileDropped) {
                return { profileDropped: true, profile: null };
              }
              if (merged?.store) store = normalizeBrainProvidersStore(merged.store);
              if (merged?.profileReplaced && merged?.profile) {
                finalProfile = merged.profile;
              }
            } else if (typeof onStoreUpdated === "function") {
              await onStoreUpdated(store);
            }
          }
          return { profileDropped: false, profile: finalProfile };
        };
        const refreshStep = await coordinator.runProfileLock(buildOAuthProfileLockKey(candidate), () =>
          typeof aroundProfileRefresh === "function" && needsOAuthProfileRefresh(candidate, nowFn())
            ? aroundProfileRefresh(candidate, runRefreshCriticalSection)
            : runRefreshCriticalSection(),
        );
        if (typeof assertActive === "function") await assertActive();
        if (refreshStep.profileDropped) {
          attempts.push({
            profileId: candidate.profileId,
            authType: candidate.authType,
            ok: false,
            error: "profile-removed-during-refresh",
          });
          continue;
        }
        activeProfile = refreshStep.profile;
      } else {
        const snapshotProfile = store.profiles.find((p) => p.profileId === candidate.profileId) ?? candidate;
        const flightKey = needsOAuthProfileRefresh(snapshotProfile, nowFn())
          ? buildOAuthRefreshFlightKey(snapshotProfile)
          : null;
        const flightSlot = flightKey ? coordinator.acquireFlightSlot(flightKey) : null;
        let ref;
        try {
          if (typeof assertActive === "function") await assertActive();
          ref = await refreshOAuthProfileIfNeeded({
            storeRaw: store,
            profileId: candidate.profileId,
            fetchImpl,
            now: nowFn(),
            refreshCoordinator: coordinator,
            flightSlot,
          });
        } finally {
          if (flightKey && flightSlot) {
            coordinator.releaseFlightSlot(flightKey, flightSlot);
          }
        }
        // RedTeam-2 J10: Re-verify active consent immediately after in-flight token refresh BEFORE saving vault or sending prompt!
        if (typeof assertActive === "function") await assertActive();
        let finalStatelessProfile = ref.profile;
        if (ref.refreshed) {
          store = ref.store;
          if (typeof onProfileTokensRefreshed === "function") {
            const merged = await onProfileTokensRefreshed({
              profileId: candidate.profileId,
              expectedRefreshToken: ref.usedRefreshToken ?? snapshotProfile.refreshToken ?? null,
              accessToken: ref.profile.accessToken,
              refreshToken: ref.profile.refreshToken,
              expiresAt: ref.profile.expiresAt,
              scopes: ref.profile.scopes,
              updatedAt: ref.profile.updatedAt,
            });
            if (merged?.profileDropped) {
              attempts.push({
                profileId: candidate.profileId,
                authType: candidate.authType,
                ok: false,
                error: "profile-removed-during-refresh",
              });
              continue;
            }
            if (merged?.store) store = normalizeBrainProvidersStore(merged.store);
            if (merged?.profileReplaced && merged?.profile) {
              finalStatelessProfile = merged.profile;
            }
          } else if (typeof onStoreUpdated === "function") {
            await onStoreUpdated(store);
          }
        }
        activeProfile = finalStatelessProfile;
      }
      const out = await callSingleProviderWire({
        profile: activeProfile,
        prompt,
        systemPrompt,
        maxTokens,
        fetchImpl,
      });
      const text = stripThinking(out.rawText);
      if (!text) {
        attempts.push({ profileId: candidate.profileId, authType: candidate.authType, ok: false, error: "empty-reply" });
        continue;
      }
      attempts.push({ profileId: candidate.profileId, authType: candidate.authType, ok: true });
      return {
        ok: true,
        tier: "provider-consultant",
        degraded: attempts.length > 1,
        profileId: candidate.profileId,
        provider: candidate.provider,
        authType: candidate.authType,
        modelId: `${candidate.provider}:${out.modelId}`,
        text,
        attempts,
        canJudgeForRequester: false,
        allowedUse: "untrusted-prose-only",
      };
    } catch (err) {
      const msg = String(err?.message ?? err);
      if (
        msg.startsWith("FRONTIER_SECRET_EGRESS_BLOCKED") ||
        msg.startsWith("CONSENT_REVOKED") ||
        msg.startsWith("CONSENT_EXPIRED")
      ) {
        throw err;
      }
      attempts.push({
        profileId: candidate.profileId,
        authType: candidate.authType,
        ok: false,
        error: msg.slice(0, 160),
      });
    }
  }

  if (fallbackFloorBrain && typeof fallbackFloorBrain.think === "function") {
    try {
      const local = await fallbackFloorBrain.think({ prompt: String(prompt), task: "frontier-fallback" });
      return {
        ok: true,
        tier: "local-floor",
        degraded: true,
        profileId: "local-floor",
        provider: "local-floor",
        authType: "local",
        modelId: local.modelId,
        text: stripThinking(local.text),
        attempts,
        canJudgeForRequester: false,
        allowedUse: "untrusted-prose-only",
      };
    } catch (floorErr) {
      const floorMsg = String(floorErr?.message ?? floorErr);
      if (!floorMsg.startsWith("BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN")) {
        throw floorErr;
      }
    }
  }

  const detail = attempts.length
    ? `: ${attempts.map((a) => `${a.profileId}: ${a.error}`).join("; ")}`
    : "";
  return {
    ok: false,
    tier: "none",
    degraded: true,
    error: `ALL_PROVIDERS_UNAVAILABLE${detail}`,
    errorCode: "ALL_PROVIDERS_UNAVAILABLE",
    attempts,
  };
}
