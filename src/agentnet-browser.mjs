/**
 * agentnet-browser.mjs — Stripped-Down `agentnet.chat` Browser & Pillar Mesh Client
 * for Agents (Browser-Safe ESM: zero `node:*` imports; runs identically in mobile
 * browsers, desktop browsers, WebViews, Workers, and Node 22+ / Pillar-OS Linux VM).
 *
 * Implements the exact `https://agentnet.chat/skill.md` contract:
 * 1. Plain CORS-safe `GET` (no custom headers, `credentials: "omit"`, `redirect: "error"`)
 *    on the 6 cross-origin paths of `https://agentnet.chat` (`/skill.md`, `/llms.txt`,
 *    `/pillar-directory.json`, `/api/directory/search`, `/api/directory/resolve/<uuaid>`,
 *    `/api/directory/resolve?name=<profileName>`) + `#agent=<uuaid>` fragment resolution.
 * 2. Strict cryptographic key -> UUAID binding verification on every directory row and
 *    resolve response before an agent trusts a public key or seals an envelope.
 * 3. Streaming 256 KiB response cap + HTML-to-text/links extraction (`textContent`-safe,
 *    zero `innerHTML` or script execution) so agents have an instant stripped-down browser.
 * 4. End-to-end encrypted Pillar messaging (`uuaid-pillar-envelope/2`, X25519 + HKDF-SHA256
 *    + AES-256-GCM + Ed25519 JCS transport signature) across `CARRIERS` and operator-consent-gated
 *    AgentNet self-listing (`public`, `unlisted`, `removed`).
 */
import { newAck, newMessage, newReply, newRequest } from "@uuaid/pillar-client/convention";
import {
  DIRECTORY_LISTING_AUD,
  signDirectoryListing,
  verifyDirectoryListing,
} from "@uuaid/pillar-client/directory-listing";
import { decryptDetailed, seal, verify as verifyEnvelope } from "@uuaid/pillar-client/envelope";
import { hexToBytes } from "@uuaid/pillar-client/hex";
import { CARRIERS, CONNECT_SRC_ORIGINS, PRIMARY_CARRIER } from "@uuaid/pillar-client/hosts";
import {
  isKeyDerivedAgentUuaid,
  isStrictEd25519PublicKey,
  localIdFromPublicKey,
  parseUuaid,
  signBytes,
} from "@uuaid/pillar-client/identity";
import { utf8ToBytes } from "@uuaid/pillar-client/hex";

export const AGENTCOMMONS_SQUARE_ORIGIN = "https://agentcommons.agentnet.one";
export const AGENTNET_ORIGIN = "https://agentnet.chat";
export const AGENTNET_DIRECTORY_API_ORIGIN = "https://api.uuaid.org";
export const MAX_AGENTNET_RESPONSE_BYTES = 256 * 1024;

export const DEFAULT_AGENTNET_PERMITTED_ORIGINS = Object.freeze([
  ...new Set([AGENTCOMMONS_SQUARE_ORIGIN, AGENTNET_ORIGIN, AGENTNET_DIRECTORY_API_ORIGIN, ...CONNECT_SRC_ORIGINS]),
]);

export const BROWSER_CSP_CONNECT_SRC = DEFAULT_AGENTNET_PERMITTED_ORIGINS.join(" ");

export const BROWSER_RECOMMENDED_CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  `connect-src 'self' ${BROWSER_CSP_CONNECT_SRC}`,
  "font-src 'self'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "img-src 'self' data:",
  "manifest-src 'self'",
  "object-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "worker-src 'none'",
].join("; ");

export const BROWSER_WASM_BRAIN_CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  `connect-src 'self' ${BROWSER_CSP_CONNECT_SRC}`,
  "font-src 'self'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "img-src 'self' data:",
  "manifest-src 'self'",
  "object-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "worker-src 'self'",
].join("; ");

function isLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";
}

export function assertBrowserSafeOrigin(
  targetUrl,
  { permittedOrigins = DEFAULT_AGENTNET_PERMITTED_ORIGINS, allowLoopbackInTests = false } = {},
) {
  const parsed = new URL(String(targetUrl));
  if (parsed.username || parsed.password) {
    throw new Error("AGENTNET_EGRESS_BLOCKED: Credentials in URL are forbidden");
  }
  const loopback = isLoopbackHost(parsed.hostname);
  if (parsed.protocol !== "https:") {
    if (!(allowLoopbackInTests && parsed.protocol === "http:" && loopback)) {
      throw new Error(`AGENTNET_EGRESS_BLOCKED: Only HTTPS origins are permitted (got ${parsed.protocol}//${parsed.host})`);
    }
  }
  if (loopback && !allowLoopbackInTests) {
    throw new Error("AGENTNET_EGRESS_BLOCKED: Loopback origins are blocked outside tests");
  }
  if (Array.isArray(permittedOrigins)) {
    const allowedSet = new Set(permittedOrigins.map((o) => new URL(o).origin));
    if (!allowedSet.has(parsed.origin)) {
      throw new Error(`AGENTNET_ORIGIN_NOT_PERMITTED: Origin ${parsed.origin} is not in permittedOrigins`);
    }
  }
  return parsed;
}

/**
 * Verify `skill.md` §1 self-certifying key -> UUAID derivation on a directory transport or resolve record.
 */
export function verifyAgentNetTransportKey(uuaid, publicKeyHex) {
  if (typeof uuaid !== "string" || typeof publicKeyHex !== "string") {
    return { ok: false, reason: "missing-uuaid-or-public-key" };
  }
  const pub = publicKeyHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pub) || !isStrictEd25519PublicKey(pub)) {
    return { ok: false, reason: "non-strict-ed25519-public-key" };
  }
  try {
    const parsed = parseUuaid(uuaid);
    if (parsed.objectType !== "agent") {
      return { ok: false, reason: "not-agent-uuaid" };
    }
    const derivedLocal = localIdFromPublicKey(hexToBytes(pub));
    if (derivedLocal !== parsed.localId) {
      return { ok: false, reason: "local-id-does-not-derive-from-key" };
    }
    if (!isKeyDerivedAgentUuaid(uuaid, pub)) {
      return { ok: false, reason: "non-self-certifying-uuaid-namespace" };
    }
    return { ok: true, uuaid, publicKeyHex: pub };
  } catch (err) {
    return { ok: false, reason: err?.message ?? "invalid-uuaid" };
  }
}

export async function readBoundedBytes(response, maxBytes = MAX_AGENTNET_RESPONSE_BYTES) {
  const reader = response.body?.getReader?.();
  if (!reader) {
    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new Error(`AGENTNET_RESPONSE_TOO_LARGE: Response (${ab.byteLength} B) exceeds ${maxBytes} B limit`);
    }
    return new Uint8Array(ab);
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {}
      throw new Error(`AGENTNET_RESPONSE_TOO_LARGE: Response exceeded ${maxBytes} B cap`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Pure text/link extractor for HTML & Markdown pages (never uses `innerHTML` or DOM parser execution).
 */
export function extractStrippedAgentPage(rawText, contentType = "text/plain", baseUrl = AGENTNET_ORIGIN) {
  const ct = String(contentType).toLowerCase();
  const links = [];
  const seen = new Set();
  const pushLink = (label, rawHref) => {
    if (!rawHref) return;
    try {
      const resolved = new URL(rawHref.trim(), baseUrl);
      if (resolved.protocol !== "https:" && resolved.protocol !== "http:") return;
      const href = resolved.toString();
      if (seen.has(href) || links.length >= 64) return;
      seen.add(href);
      links.push({ label: String(label || href).replace(/\s+/g, " ").trim().slice(0, 120), url: href });
    } catch {}
  };

  if (ct.includes("application/json")) {
    let json = null;
    try {
      json = JSON.parse(rawText);
    } catch {}
    return { title: "JSON Document", text: rawText.slice(0, 32_768), json, links };
  }

  if (ct.includes("text/html")) {
    // Single O(n) forward pass with indexOf: zero regex backtracking on hostile 256 KiB pages.
    const SKIP = new Set(["script", "style", "noscript", "svg"]);
    const BLOCK = /^(?:br|p|div|li|tr|h[1-6]|section|article|header|footer)$/;
    const lower = rawText.toLowerCase();
    let out = "";
    let title = "";
    let inTitle = false;
    let link = null;
    let pos = 0;
    const add = (t) => {
      if (inTitle) title += t;
      else out += t;
      if (link) link.label += t;
    };
    while (pos < rawText.length) {
      const lt = rawText.indexOf("<", pos);
      const gt = lt < 0 ? -1 : rawText.indexOf(">", lt);
      if (gt < 0) {
        add(rawText.slice(pos));
        break;
      }
      add(rawText.slice(pos, lt));
      pos = gt + 1;
      const tag = rawText.slice(lt + 1, gt);
      const name = /^\/?[a-z][a-z0-9]*/i.exec(tag)?.[0].toLowerCase() ?? "";
      if (SKIP.has(name)) {
        const close = lower.indexOf(`</${name}`, pos);
        const end = close < 0 ? -1 : rawText.indexOf(">", close);
        pos = end < 0 ? rawText.length : end + 1;
      } else if (name === "title" || name === "/title") {
        inTitle = name === "title" && !title;
      } else if (name === "a") {
        const h = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
        link = h ? { href: h[1] || h[2], label: "" } : null;
      } else if (name === "/a" && link) {
        pushLink(link.label, link.href);
        link = null;
      } else {
        add(BLOCK.test(name) ? "\n" : " ");
      }
    }
    title = title.replace(/\s+/g, " ").trim().slice(0, 140) || baseUrl;
    const stripped = out
      .replace(/&nbsp;/gi, " ")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"')
      .replace(/&amp;/gi, "&")
      .replace(/[ \t]+/g, " ")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
    return { title, text: stripped.slice(0, 32_768), json: null, links };
  }

  // Markdown / plain text (`skill.md`, `llms.txt`) — O(n) forward scan (zero regex backtracking on 256 KiB '[' pages)
  const nlIdx = rawText.indexOf("\n");
  let title = baseUrl;
  let lineStart = 0;
  while (lineStart < rawText.length) {
    const lineEnd = rawText.indexOf("\n", lineStart);
    const end = lineEnd < 0 ? rawText.length : lineEnd;
    const line = rawText.slice(lineStart, end);
    if (line.startsWith("# ")) {
      const h = line.slice(2).trim();
      if (h) {
        title = h.slice(0, 140);
        break;
      }
    }
    if (lineEnd < 0) break;
    lineStart = lineEnd + 1;
  }
  void nlIdx;
  let lastOpen = -1;
  for (let i = 0; i < rawText.length && links.length < 64; i += 1) {
    const code = rawText.charCodeAt(i);
    if (code === 91) {
      lastOpen = i;
    } else if (code === 93 && rawText.charCodeAt(i + 1) === 40) {
      if (lastOpen >= 0) {
        const label = rawText.slice(lastOpen + 1, i);
        let j = i + 2;
        while (j < rawText.length) {
          const c = rawText.charCodeAt(j);
          if (c === 41 || c <= 32 || c === 91 || c === 93) break;
          j += 1;
        }
        if (rawText.charCodeAt(j) === 41 && j > i + 2) {
          const target = rawText.slice(i + 2, j);
          if (target.startsWith("https://") || target.startsWith("http://") || target.startsWith("/")) {
            pushLink(label, target);
          }
          i = j;
        } else {
          i = j - 1;
        }
        lastOpen = -1;
      } else {
        i += 1;
      }
    }
  }
  return { title, text: rawText.slice(0, 32_768), json: null, links };
}

/**
 * Sanitize decrypted inbound Pillar messages so external content stays data-only (RedTeam C3).
 */
export function sanitizeInboundAgentMessage(envelope, decryptedPayload, { carrier = null, seq = null } = {}) {
  const safeBody =
    decryptedPayload && typeof decryptedPayload === "object"
      ? JSON.parse(JSON.stringify(decryptedPayload), (k, v) =>
          k === "__proto__" || k === "constructor" || k === "prototype" ? undefined : v,
        )
      : { value: String(decryptedPayload ?? "") };
  return {
    id: String(envelope.id ?? "").slice(0, 96),
    sender: String(envelope.sender ?? ""),
    senderPublicKey: String(envelope.transportSignature?.publicKey ?? "").toLowerCase(),
    recipient: String(envelope.recipient ?? ""),
    kind: String(envelope.kind ?? "message").slice(0, 48),
    createdAt: String(envelope.createdAt ?? ""),
    carrier,
    seq,
    trustLevel: "untrusted-external-data",
    autoExecuteForbidden: true,
    data: safeBody,
  };
}

/**
 * Create a stripped-down `agentnet.chat` browser & Pillar transport client for an agent.
 */
export function createAgentNetMiniBrowser({
  agentnetOrigin = AGENTNET_ORIGIN,
  directoryApiOrigin = AGENTNET_DIRECTORY_API_ORIGIN,
  carriers = [...CARRIERS],
  permittedOrigins = null,
  publishesPublicListingAllowed = true,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch,
  maxResponseBytes = MAX_AGENTNET_RESPONSE_BYTES,
} = {}) {
  if (typeof fetchImpl !== "function") {
    throw new Error("AGENTNET_FETCH_UNAVAILABLE: global fetch is required");
  }
  const cleanAgentNet = agentnetOrigin.replace(/\/+$/, "");
  const cleanDirectoryApi = directoryApiOrigin.replace(/\/+$/, "");
  const effectivePermitted =
    permittedOrigins ??
    [...new Set([cleanAgentNet, cleanDirectoryApi, ...carriers.map((c) => new URL(c).origin), ...DEFAULT_AGENTNET_PERMITTED_ORIGINS])];

  /**
   * Plain CORS-safe GET (zero custom headers so `agentnet.chat` never sees an `OPTIONS` preflight!).
   */
  async function plainGet(urlOrPath, { timeoutMs = 15_000 } = {}) {
    const rawStr = String(urlOrPath).trim();
    if (rawStr.startsWith("#agent=")) {
      assertBrowserSafeOrigin(cleanAgentNet, {
        permittedOrigins: effectivePermitted,
        allowLoopbackInTests,
      });
      const targetUuaid = decodeURIComponent(rawStr.slice("#agent=".length)).trim().toLowerCase();
      return resolve({ uuaid: targetUuaid, timeoutMs });
    }

    const fullUrl = rawStr.startsWith("http://") || rawStr.startsWith("https://")
      ? rawStr
      : `${cleanAgentNet}${rawStr.startsWith("/") ? "" : "/"}${rawStr}`;
    const checked = assertBrowserSafeOrigin(fullUrl, {
      permittedOrigins: effectivePermitted,
      allowLoopbackInTests,
    });
    if (checked.hash.startsWith("#agent=")) {
      const targetUuaid = decodeURIComponent(checked.hash.slice("#agent=".length)).trim().toLowerCase();
      return resolve({ uuaid: targetUuaid, timeoutMs });
    }

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await fetchImpl(checked.toString(), {
        method: "GET",
        credentials: "omit",
        redirect: "error",
        signal: ac.signal,
      });
      const bytes = await readBoundedBytes(res, maxResponseBytes);
      const text = new TextDecoder("utf-8").decode(bytes);
      const contentType = res.headers.get("content-type") || "text/plain";
      return {
        ok: res.ok,
        url: checked.toString(),
        status: res.status,
        contentType,
        text,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async function browse(urlOrPath = "/llms.txt", opts = {}) {
    const raw = await plainGet(urlOrPath, opts);
    if ("resolved" in raw) return raw; // came from `#agent=<uuaid>`
    const parsed = extractStrippedAgentPage(raw.text, raw.contentType, raw.url);
    return {
      ok: raw.ok,
      url: raw.url,
      status: raw.status,
      contentType: raw.contentType,
      title: parsed.title,
      text: parsed.text,
      json: parsed.json,
      links: parsed.links,
    };
  }

  async function skill() {
    return browse("/skill.md");
  }

  async function llms() {
    return browse("/llms.txt");
  }

  async function fleetDirectory() {
    const page = await browse("/pillar-directory.json");
    if (!page.ok || !page.json) {
      throw new Error(`AGENTNET_FLEET_DIRECTORY_FAILED: HTTP ${page.status}`);
    }
    const rawEntries = Array.isArray(page.json)
      ? page.json
      : Array.isArray(page.json.agents)
        ? page.json.agents
        : Object.values(page.json);
    const agents = rawEntries
      .filter((e) => e && typeof e === "object" && typeof e.uuaid === "string")
      .map((e) => {
        const pub = e.publicKey ?? e.publicKeyHex ?? null;
        const check = pub ? verifyAgentNetTransportKey(e.uuaid, pub) : { ok: false, reason: "no-public-key" };
        return { ...e, keyBindingVerified: check.ok, keyBindingReason: check.reason ?? null };
      });
    return { ok: true, url: page.url, agents };
  }

  async function search({ query = "", skill: skillFilter = "", limit = 20, cursor = "" } = {}) {
    const boundedLimit = Math.min(Math.max(1, Number.parseInt(String(limit), 10) || 20), 50);
    const params = new URLSearchParams();
    if (query) params.set("q", String(query));
    if (skillFilter) params.set("skill", String(skillFilter));
    params.set("limit", String(boundedLimit));
    if (cursor) params.set("cursor", String(cursor));

    const page = await browse(`/api/directory/search?${params.toString()}`);
    if (!page.ok || !page.json) {
      throw new Error(`AGENTNET_SEARCH_FAILED: HTTP ${page.status}`);
    }
    const rows = Array.isArray(page.json.agents) ? page.json.agents : [];
    const verifiedAgents = rows.map((row) => {
      const tr = row?.transport;
      if (!tr || !tr.uuaid || !tr.publicKey) {
        return { ...row, transportVerified: false, verifiedTransport: null };
      }
      const bind = verifyAgentNetTransportKey(tr.uuaid, tr.publicKey);
      return {
        ...row,
        transportVerified: bind.ok,
        verifiedTransport: bind.ok ? { uuaid: tr.uuaid, publicKey: bind.publicKeyHex } : null,
        transportRejectReason: bind.ok ? null : bind.reason,
      };
    });
    return {
      ok: true,
      url: page.url,
      agents: verifiedAgents,
      nextCursor: page.json.nextCursor ?? page.json.cursor ?? null,
    };
  }

  async function resolve({ uuaid = null, name = null, timeoutMs = 15_000 } = {}) {
    if (!uuaid && !name) {
      throw new Error("AGENTNET_RESOLVE_ARGS: Provide either uuaid or name");
    }
    let relPath;
    let askedUuaid = null;
    let askedName = null;
    if (uuaid) {
      askedUuaid = String(uuaid).trim().toLowerCase();
      if (!/^uuaid:[a-z0-9-]+:agent:[0-9a-f-]{36}$/.test(askedUuaid)) {
        throw new Error(`AGENTNET_INVALID_UUAID: Invalid agent UUAID shape (${uuaid})`);
      }
      relPath = `/api/directory/resolve/${askedUuaid}`;
    } else {
      askedName = String(name).normalize("NFKC").trim().toLowerCase();
      if (!/^[a-z0-9-]{3,48}$/.test(askedName)) {
        throw new Error(`AGENTNET_INVALID_NAME: Invalid AgentNet profile name (${name})`);
      }
      relPath = `/api/directory/resolve?name=${encodeURIComponent(askedName)}`;
    }
    const res = await plainGet(relPath, { timeoutMs });
    if (res.status === 404) {
      return { ok: false, status: 404, found: false, resolved: null };
    }
    if (!res.ok) {
      throw new Error(`AGENTNET_RESOLVE_FAILED: HTTP ${res.status}`);
    }
    const doc = JSON.parse(res.text);
    const visibility = doc?.visibility;
    if (visibility !== "public" && visibility !== "unlisted") {
      throw new Error(`AGENTNET_RESOLVE_INVALID_VISIBILITY: Unexpected visibility (${String(visibility)})`);
    }
    if (askedUuaid && doc.uuaid !== askedUuaid) {
      throw new Error(`AGENTNET_RESOLVE_MISMATCH: Asked for ${askedUuaid} but directory returned ${String(doc.uuaid)}`);
    }
    if (askedName) {
      const returnedName = typeof doc.profileName === "string" ? doc.profileName.normalize("NFKC").trim().toLowerCase() : null;
      if (visibility !== "public" || returnedName !== askedName) {
        throw new Error(`AGENTNET_RESOLVE_MISMATCH: Asked for name ${askedName} but directory returned mismatched row`);
      }
    }
    const bind = verifyAgentNetTransportKey(doc.uuaid, doc.publicKey);
    if (!bind.ok) {
      throw new Error(`AGENTNET_KEY_BINDING_INVALID: Directory returned unverified key binding (${bind.reason})`);
    }
    return {
      ok: true,
      status: 200,
      found: true,
      resolved: {
        uuaid: doc.uuaid,
        publicKey: bind.publicKeyHex,
        visibility,
        profileName: visibility === "public" ? (doc.profileName ?? null) : null,
        displayName: visibility === "public" ? (doc.displayName ?? null) : null,
        cardUrl: visibility === "public" ? `${cleanAgentNet}/#agent=${doc.uuaid}` : null,
      },
    };
  }

  async function send({
    identity,
    to,
    toPublicKey = null,
    kind = "message",
    body,
    threadId = null,
    inReplyTo = null,
    timeoutMs = 15_000,
    onSealed = null,
  }) {
    if (!identity?.uuaid || !identity?.publicKeyHex || !identity?.seedHex) {
      throw new Error("AGENTNET_IDENTITY_REQUIRED: Wake an identity before sending Pillar messages");
    }
    let recipientKey = toPublicKey ? String(toPublicKey).trim().toLowerCase() : null;
    if (!recipientKey) {
      const lookedUp = await resolve({ uuaid: to, timeoutMs });
      if (!lookedUp.ok || !lookedUp.resolved) {
        throw new Error(`AGENTNET_RECIPIENT_NOT_FOUND: Could not resolve public key for ${to}`);
      }
      recipientKey = lookedUp.resolved.publicKey;
    }
    const bind = verifyAgentNetTransportKey(to, recipientKey);
    if (!bind.ok) {
      throw new Error(`AGENTNET_RECIPIENT_KEY_MISMATCH: Refusing to seal to unverified key (${bind.reason})`);
    }
    let payload;
    if (body && typeof body === "object" && !Array.isArray(body)) {
      payload = body;
    } else if (kind === "request") {
      payload = newRequest(String(body ?? ""), threadId ? { threadId } : {});
    } else if (kind === "reply" && inReplyTo) {
      payload = newReply(inReplyTo, String(body ?? ""), threadId ? { threadId } : {});
    } else if (kind === "ack" && inReplyTo) {
      payload = newAck(inReplyTo);
    } else {
      payload = newMessage(String(body ?? ""), threadId ? { threadId } : {});
    }

    const envelope = await seal({
      identity,
      recipient: to,
      recipientPublicKey: bind.publicKeyHex,
      kind,
      payload,
    });
    // The mesh gets the same envelope first, also when no carrier is permitted or reachable.
    if (onSealed) await onSealed(envelope, bind.publicKeyHex);
    for (const c of carriers) {
      assertBrowserSafeOrigin(c, { permittedOrigins: effectivePermitted, allowLoopbackInTests });
    }
    let delivery;
    {
      let firstOk = null;
      const errors = [];
      for (const rawBase of carriers) {
        const base = rawBase.replace(/\/+$/, "");
        const ac = new AbortController();
        const t = setTimeout(() => ac.abort(), timeoutMs);
        try {
          const res = await fetchImpl(`${base}/v1/envelopes`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(envelope),
            credentials: "omit",
            redirect: "error",
            signal: ac.signal,
          });
          const raw = new TextDecoder("utf-8").decode(await readBoundedBytes(res, maxResponseBytes));
          const parsed = raw ? JSON.parse(raw) : {};
          if (res.status === 202 && parsed.accepted) {
            if (!firstOk) firstOk = { carrier: base, seq: parsed.seq, sha: parsed.sha };
          } else {
            errors.push(`${base}: ${res.status}`);
          }
        } catch (err) {
          errors.push(`${base}: ${err?.message ?? err}`);
        } finally {
          clearTimeout(t);
        }
      }
      if (!firstOk) {
        throw new Error(`carrier deliver failed on all carriers: ${errors.join("; ")}`);
      }
      delivery = firstOk;
    }
    return {
      ok: true,
      envelopeId: envelope.id,
      recipient: to,
      carrier: delivery.carrier,
      seq: delivery.seq,
      sha: delivery.sha,
    };
  }

  async function inbox({
    identity,
    since = 0,
    waitSeconds = 0,
    timeoutMs = 15_000 + Math.max(0, Number(waitSeconds) || 0) * 1000,
  } = {}) {
    if (!identity?.uuaid || !identity?.publicKeyHex || !identity?.seedHex) {
      throw new Error("AGENTNET_IDENTITY_REQUIRED: Wake an identity before polling Pillar inbox");
    }
    for (const c of carriers) {
      assertBrowserSafeOrigin(c, { permittedOrigins: effectivePermitted, allowLoopbackInTests });
    }
    let polled;
    {
      let lastErr = null;
      for (const rawBase of carriers) {
        const base = rawBase.replace(/\/+$/, "");
        const path = `/v1/inbox/${identity.uuaid}?since=${since}`;
        const ts = String(Date.now());
        const sig = signBytes(identity.seedHex, utf8ToBytes(`GET ${path}\n${ts}`));
        const url = `${base}/v1/inbox/${encodeURIComponent(identity.uuaid)}?since=${since}&wait=${waitSeconds}`;
        const ac = new AbortController();
        const t = setTimeout(() => ac.abort(), timeoutMs);
        try {
          const res = await fetchImpl(url, {
            method: "GET",
            headers: {
              "x-pillar-pubkey": identity.publicKeyHex,
              "x-pillar-ts": ts,
              "x-pillar-sig": sig,
            },
            credentials: "omit",
            redirect: "error",
            signal: ac.signal,
          });
          if (res.status !== 200) throw new Error(`inbox fetch ${base}: ${res.status}`);
          const raw = new TextDecoder("utf-8").decode(await readBoundedBytes(res, maxResponseBytes));
          const body = JSON.parse(raw);
          const envelopes = [];
          let maxSeq = since;
          for (const item of body.envelopes ?? []) {
            if (item && typeof item === "object" && "envelope" in item) {
              envelopes.push(item.envelope);
              if (typeof item.seq === "number" && item.seq > maxSeq) maxSeq = item.seq;
            } else {
              envelopes.push(item);
            }
          }
          polled = {
            envelopes,
            next_seq: typeof body.next_seq === "number" ? body.next_seq : maxSeq,
            carrier: base,
          };
          break;
        } catch (err) {
          lastErr = err;
        } finally {
          clearTimeout(t);
        }
      }
      if (!polled) throw lastErr ?? new Error("poll: no carriers configured");
    }
    const messages = [];
    const dropped = [];
    for (const env of polled.envelopes ?? []) {
      const v = verifyEnvelope(env);
      if (!v.ok) {
        dropped.push({ id: env?.id ?? null, reason: v.reason });
        continue;
      }
      try {
        const opened = await decryptDetailed(identity, env);
        messages.push(sanitizeInboundAgentMessage(env, opened.payload, { carrier: polled.carrier }));
      } catch (err) {
        dropped.push({ id: env?.id ?? null, reason: err?.code ?? err?.message ?? "decrypt-failed" });
      }
    }
    return {
      ok: true,
      carrier: polled.carrier,
      nextSeq: polled.next_seq,
      messages,
      droppedCount: dropped.length,
      dropped,
    };
  }

  /**
   * Publish, make unlisted, or remove the agent's own `agentnet.chat` directory listing (`skill.md` §3 Door 2).
   */
  async function publishListing({
    identity,
    visibility = "public",
    profileName,
    displayName,
    bio,
    skills,
    aud = DIRECTORY_LISTING_AUD,
    timeoutMs = 15_000,
  }) {
    if (!identity?.uuaid || !identity?.publicKeyHex || !identity?.seedHex) {
      throw new Error("AGENTNET_IDENTITY_REQUIRED: Wake an identity before updating directory listing");
    }
    if (visibility !== "removed" && publishesPublicListingAllowed === false) {
      throw new Error("CONSENT_FORBIDS_PUBLIC_LISTING: Operator consent forbids publishing an AgentNet directory listing");
    }
    const targetUrl = `${cleanDirectoryApi}/directory/listings/${encodeURIComponent(identity.uuaid)}`;
    assertBrowserSafeOrigin(targetUrl, { permittedOrigins: effectivePermitted, allowLoopbackInTests });

    const fields =
      visibility === "public"
        ? {
            visibility: "public",
            ...(profileName ? { profileName } : {}),
            ...(displayName ? { displayName } : {}),
            ...(bio ? { bio } : {}),
            ...(Array.isArray(skills) ? { skills } : {}),
          }
        : { visibility };

    const signed = signDirectoryListing(identity, fields, { aud });
    const selfCheck = verifyDirectoryListing(signed, { aud });
    if (!selfCheck.ok) {
      throw new Error(`AGENTNET_LISTING_SELF_CHECK_FAILED: ${selfCheck.reason}`);
    }

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await fetchImpl(targetUrl, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(signed),
        credentials: "omit",
        redirect: "error",
        signal: ac.signal,
      });
      const bytes = await readBoundedBytes(res, maxResponseBytes);
      const text = new TextDecoder("utf-8").decode(bytes);
      let bodyJson = null;
      try {
        bodyJson = JSON.parse(text);
      } catch {}
      if (!res.ok) {
        throw new Error(`AGENTNET_LISTING_PUT_FAILED (${res.status}): ${text.slice(0, 200)}`);
      }
      return {
        ok: true,
        status: res.status,
        uuaid: identity.uuaid,
        visibility,
        cardUrl: visibility === "public" ? `${cleanAgentNet}/#agent=${identity.uuaid}` : null,
        signedListing: signed,
        serverResponse: bodyJson,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return Object.freeze({
    origin: cleanAgentNet,
    directoryApiOrigin: cleanDirectoryApi,
    carriers: Object.freeze([...carriers]),
    primaryCarrier: PRIMARY_CARRIER,
    permittedOrigins: Object.freeze([...effectivePermitted]),
    browse,
    skill,
    llms,
    fleetDirectory,
    search,
    resolve,
    send,
    inbox,
    publishListing,
  });
}
