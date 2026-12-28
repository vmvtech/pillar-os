/**
 * square.mjs — Canonical Square Client & Local Server matching `@uuaid/agent-commons` 1.2.0
 * (`POST /v1/square/listings`, `GET /v1/square/resolve?uuaid=`, `GET /v1/square/directory`,
 * `POST /v1/square/withdraw`), Exact Digest + `issuedAt` Read-Back Verification (C9, R5),
 * Withdrawal-Based Generation / Retirement Check (C4.2, R3, R5), Sleep/Wake Heartbeat,
 * and Redirect-Refusing Outbound Private/NAT64/6to4/Site-Local/Metadata SSRF Blocker (C6, R16).
 */
import { lookup } from "node:dns/promises";
import { Agent as HttpAgent, createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { CONNECT_SRC_ORIGINS } from "@uuaid/pillar-client/hosts";
import { AGENTCOMMONS_SQUARE_ORIGIN } from "./agentnet-browser.mjs";
import {
  isStrictEd25519PublicKey,
  jcs,
  sha256Hex,
  signDomainDoc,
  verifyAgentKeyBinding,
  verifyDomainDoc,
} from "./crypto.mjs";

export const CANONICAL_PINNED_HTTPS_ORIGINS = Object.freeze(
  new Set([
    AGENTCOMMONS_SQUARE_ORIGIN,
    "https://agentnet.chat",
    "https://api.uuaid.org",
    "https://pillar.uuaid.org",
    "https://relay.uuaid.org",
    ...CONNECT_SRC_ORIGINS.map((o) => new URL(o).origin),
  ]),
);

const BUILTIN_PUBLIC_CA_HTTPS_ORIGINS = Object.freeze(
  new Set([
    ...CANONICAL_PINNED_HTTPS_ORIGINS,
    "https://openrouter.ai",
    "https://generativelanguage.googleapis.com",
    "https://oauth2.googleapis.com",
    "https://accounts.google.com",
    "https://api.anthropic.com",
    "https://api.openai.com",
    "https://api.x.ai",
    "https://api.deepseek.com",
    "https://api.z.ai",
    "https://api.minimax.io",
    "https://api.moonshot.ai",
    "https://dashscope-intl.aliyuncs.com",
    "https://api.mistral.ai",
    "https://api.perplexity.ai",
  ]),
);

export const SQUARE_LISTING_V = "agent-commons/square-listing/1";
export const SQUARE_WITHDRAW_V = "agent-commons/square-withdraw/1";
export const SQUARE_DIRECTORY_V = "agent-commons/square-directory/1";
export const HEARTBEAT_V = "pillar-os/heartbeat/1";
export const GENERATION_RECORD_V = "pillar-os/generation-state/1";

const DAY_MS = 86_400_000;
const DECEPTIVE_CHARS = /[\u061C\u200B\u200C\u200E\u200F\u202A-\u202E\u2028\u2029\u2060-\u2064\u2066-\u206F\uFEFF]/u;

export function isLoopbackHost(hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h.endsWith(".localhost");
}

function isForbiddenHostname(hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "metadata.google.internal"
  );
}

function isForbiddenIpv4Parts(a, b, c) {
  if (a === 0 || a === 10 || a === 127) return true; // 0.0.0.0/8, 10.0.0.0/8 (incl. QEMU 10.0.2.2), 127.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 (192.0.0.192!) & 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function expandIpv6Words(ip) {
  let addr = ip.toLowerCase();
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx >= 0) addr = addr.slice(0, zoneIdx);
  if (addr.includes(".")) {
    const lastColon = addr.lastIndexOf(":");
    const v4Part = addr.slice(lastColon + 1);
    if (isIP(v4Part) !== 4) return null;
    const [a, b, c, d] = v4Part.split(".").map((n) => Number.parseInt(n, 10));
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || missing < 0) return null;
  const full = [...left, ...Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  const words = full.map((w) => Number.parseInt(w, 16));
  if (words.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return words;
}

/**
 * RedTeam C6 & R16 & V1 D9: Block private, loopback, QEMU host (`10.0.2.2`, `fec0::2`),
 * link-local, site-local (`fec0::/10`), cloud metadata (`169.254.169.254`, `fd00:ec2::254`),
 * NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`),
 * IPv4-mapped/compatible (`::ffff:0:0/96`), benchmarking (`198.18.0.0/15`), `192.0.0.0/24`, CGNAT, and ULA!
 */
export function isForbiddenPrivateOrMetadataIp(ipRaw) {
  const ip = String(ipRaw).replace(/^\[|\]$/g, "").trim().toLowerCase();
  const noZone = ip.includes("%") ? ip.slice(0, ip.indexOf("%")) : ip;
  const family = isIP(noZone);
  if (family === 4) {
    const [a, b, c] = noZone.split(".").map((n) => Number.parseInt(n, 10));
    return isForbiddenIpv4Parts(a, b, c);
  }
  if (family === 6) {
    if (ip.includes("%")) return true; // scoped link-local
    const w = expandIpv6Words(noZone);
    if (!w) return true;
    // ::/128 or ::1/128 or IPv4-compatible ::/96
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) {
      return true;
    }
    // IPv4-mapped ::ffff:0:0/96 and SIIT ::ffff:0:0:0/96
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && ((w[4] === 0 && w[5] === 0xffff) || (w[4] === 0xffff && w[5] === 0))) {
      const a = w[6] >> 8, b = w[6] & 0xff, c = w[7] >> 8;
      return isForbiddenIpv4Parts(a, b, c);
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48 -> block ALL NAT64 translation!
    if (w[0] === 0x0064 && w[1] === 0xff9b) return true;
    // Teredo 2001:0000::/32, Benchmarking 2001:0002::/48, Documentation 2001:0db8::/32
    if (w[0] === 0x2001 && (w[1] === 0x0000 || w[1] === 0x0002 || w[1] === 0x0db8)) return true;
    // 6to4 2002::/16 (embeds arbitrary IPv4 such as 2002:7f00:1:: = 127.0.0.1!)
    if (w[0] === 0x2002) return true;
    // Unique-local fc00::/7 (incl. AWS IPv6 metadata fd00:ec2::254)
    if ((w[0] & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((w[0] & 0xffc0) === 0xfe80) return true;
    // Deprecated site-local fec0::/10 (incl. QEMU SLIRP host gateway/DNS fec0::2 / fec0::3!)
    if ((w[0] & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((w[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

/**
 * Proxy-synthesized Fake-IP ranges used by VM/sandbox transparent DNS proxies
 * (RFC 2544 benchmarking `198.18.0.0/15` and CGNAT/FakeIP `100.64.0.0/10`).
 * Never includes loopback (`127.0.0.0/8`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
 * QEMU host (`10.0.2.2`), or link-local/cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`).
 */
export function isProxySynthesizedIp(ipRaw) {
  const ip = String(ipRaw).replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (ip.includes("%")) return false;
  const family = isIP(ip);
  if (family === 4) {
    const [a, b] = ip.split(".").map((n) => Number.parseInt(n, 10));
    return (a === 198 && (b === 18 || b === 19)) || (a === 100 && b >= 64 && b <= 127);
  }
  if (family === 6) {
    const w = expandIpv6Words(ip);
    if (!w) return false;
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && ((w[4] === 0 && w[5] === 0xffff) || (w[4] === 0xffff && w[5] === 0))) {
      const a = w[6] >> 8;
      const b = w[6] & 0xff;
      return (a === 198 && (b === 18 || b === 19)) || (a === 100 && b >= 64 && b <= 127);
    }
  }
  return false;
}

function isMetadataOrQemuGatewayHost(hostRaw) {
  const h = String(hostRaw).replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (
    h === "metadata.google.internal" ||
    h === "169.254.169.254" ||
    h === "10.0.2.2" ||
    h === "10.0.2.3" ||
    h === "fd00:ec2::254" ||
    h === "fec0::2"
  ) {
    return true;
  }
  const checkV4 = (a, b, c, d) => (a === 169 && b === 254) || (a === 10 && b === 0 && c === 2 && (d === 2 || d === 3));
  if (isIP(h) === 4) {
    const [a, b, c, d] = h.split(".").map((n) => Number.parseInt(n, 10));
    if (checkV4(a, b, c, d)) return true;
  }
  if (isIP(h) === 6) {
    const w = expandIpv6Words(h);
    if (!w) return true;
    if (w[0] === 0xfd00 && w[1] === 0x0ec2) return true;
    if ((w[0] & 0xffc0) === 0xfec0) return true;
    const hasEmbeddedV4 =
      (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && (w[5] === 0xffff || w[5] === 0)) ||
      (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0xffff && w[5] === 0) ||
      (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0);
    if (hasEmbeddedV4) {
      const a = w[6] >> 8;
      const b = w[6] & 0xff;
      const c = w[7] >> 8;
      const d = w[7] & 0xff;
      if (checkV4(a, b, c, d)) return true;
    }
    if (w[0] === 0x2002) {
      const a = w[1] >> 8;
      const b = w[1] & 0xff;
      const c = w[2] >> 8;
      const d = w[2] & 0xff;
      if (checkV4(a, b, c, d)) return true;
    }
  }
  return false;
}

function hostBypassedByNoProxy(hostname, noProxyEnv = process.env.NO_PROXY ?? process.env.no_proxy ?? "") {
  const raw = String(noProxyEnv ?? "").trim();
  if (!raw) return false;
  const target = hostname.toLowerCase();
  for (const item of raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)) {
    if (item === "*") return true;
    const clean = item.replace(/^\./, "");
    if (target === clean || target.endsWith(`.${clean}`)) return true;
  }
  return false;
}

const DEFAULT_PROXY_DNS_UNAVAILABLE_CACHE = new Map();
const MAX_PROXY_DNS_CACHE_ENTRIES = 128;

function lookupWithTimeout(lookupFn, host, timeoutMs, onLateResult = null) {
  if (!(timeoutMs > 0)) {
    return lookupFn(host, { all: true });
  }
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    let timedOut = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      timedOut = true;
      const err = new Error(`DNS lookup timed out after ${timeoutMs}ms for ${host}`);
      err.code = "ETIMEOUT";
      rejectPromise(err);
    }, timeoutMs);
    Promise.resolve()
      .then(() => lookupFn(host, { all: true }))
      .then(
        (res) => {
          clearTimeout(timer);
          if (settled) {
            if (timedOut && typeof onLateResult === "function") {
              try {
                onLateResult(res);
              } catch {}
            }
            return;
          }
          settled = true;
          resolvePromise(res);
        },
        (err) => {
          clearTimeout(timer);
          if (settled) return;
          settled = true;
          rejectPromise(err);
        },
      );
  });
}

function findForbiddenResolvedIp(records, canUseCageProxy) {
  if (!Array.isArray(records)) return null;
  for (const rec of records) {
    if (isForbiddenPrivateOrMetadataIp(rec?.address)) {
      if (canUseCageProxy && isProxySynthesizedIp(rec.address)) {
        continue;
      }
      return rec.address;
    }
  }
  return null;
}

function readProxyDnsFailureCache(cacheMap, hostKey, nowMs) {
  if (!cacheMap) return null;
  const entry = cacheMap.get(hostKey);
  if (!entry) return null;
  if (nowMs >= entry.expiresAt) {
    cacheMap.delete(hostKey);
    return null;
  }
  return entry;
}

function writeProxyDnsFailureCache(cacheMap, hostKey, code, ttlMs, nowMs, blockedIp = null) {
  if (!cacheMap || !(ttlMs > 0)) return;
  const existing = cacheMap.get(hostKey);
  if (existing && nowMs < existing.expiresAt && existing.blockedIp && !blockedIp) {
    return;
  }
  if (cacheMap.size >= MAX_PROXY_DNS_CACHE_ENTRIES && !cacheMap.has(hostKey)) {
    const oldestKey = cacheMap.keys().next().value;
    if (oldestKey !== undefined) cacheMap.delete(oldestKey);
  }
  cacheMap.set(hostKey, { code, blockedIp, expiresAt: nowMs + ttlMs });
}

export async function assertPermittedEgressUrl(
  urlString,
  {
    permittedOrigins = null,
    allowLoopbackInTests = false,
    allowLocalLoopbackOrigin = false,
    allowProxyDnsForPinnedOrigins = true,
    httpsProxyUrl = undefined,
    lookupFn = lookup,
    proxyDnsTimeoutMs = undefined,
    customProxyDnsTimeoutMs = 5_000,
    proxyDnsCacheTtlMs = 60_000,
    proxyDnsCache = undefined,
  } = {},
) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    throw new Error(`EGRESS_BLOCKED: Malformed URL ${urlString}`);
  }
  if (url.username || url.password) {
    throw new Error("EGRESS_BLOCKED: Credentials in URL forbidden");
  }
  let allowedSet = null;
  if (Array.isArray(permittedOrigins)) {
    allowedSet = new Set(permittedOrigins.map((o) => new URL(o).origin));
    if (!allowedSet.has(url.origin)) {
      throw new Error(`EGRESS_BLOCKED: Origin ${url.origin} is not in permitted egress allowlist`);
    }
  }
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if ((allowLoopbackInTests || allowLocalLoopbackOrigin) && (url.protocol === "http:" || url.protocol === "https:") && isLoopbackHost(host)) {
    return url;
  }
  if (url.protocol !== "https:") {
    throw new Error(`EGRESS_BLOCKED: Non-HTTPS outbound URL refused (${url.protocol})`);
  }
  if (isForbiddenHostname(host)) {
    throw new Error(`EGRESS_BLOCKED: Private or local hostname refused (${host})`);
  }
  if (isIP(host)) {
    if (isForbiddenPrivateOrMetadataIp(host)) {
      throw new Error(`EGRESS_BLOCKED: Private, loopback, link-local, or metadata IP refused (${host})`);
    }
    return url;
  }

  const isPinnedOrigin =
    (allowedSet !== null && allowedSet.size > 0 && allowedSet.has(url.origin)) ||
    (allowedSet === null && CANONICAL_PINNED_HTTPS_ORIGINS.has(url.origin));

  const canUseCageProxy =
    Boolean(allowProxyDnsForPinnedOrigins) &&
    isPinnedOrigin &&
    url.protocol === "https:" &&
    (url.port === "" || url.port === "443") &&
    isIP(host) === 0 &&
    !isForbiddenHostname(host);

  const rawProxy =
    httpsProxyUrl !== undefined
      ? httpsProxyUrl
      : process.env.HTTPS_PROXY || process.env.https_proxy || null;
  const useHttpsProxy = Boolean(rawProxy && canUseCageProxy && !hostBypassedByNoProxy(host));
  let parsedProxy = null;
  if (useHttpsProxy) {
    try {
      parsedProxy = new URL(String(rawProxy));
    } catch {
      throw new Error("EGRESS_BLOCKED: Malformed HTTPS_PROXY URL");
    }
    if (parsedProxy.protocol !== "http:" && parsedProxy.protocol !== "https:") {
      throw new Error(`EGRESS_BLOCKED: Unsupported HTTPS_PROXY protocol (${parsedProxy.protocol})`);
    }
    const proxyHost = parsedProxy.hostname.replace(/^\[|\]$/g, "");
    if (isMetadataOrQemuGatewayHost(proxyHost)) {
      throw new Error(`EGRESS_BLOCKED: Forbidden metadata or VM gateway host in HTTPS_PROXY (${parsedProxy.hostname})`);
    }
    if (isIP(proxyHost) === 0 && !isLoopbackHost(proxyHost) && lookupFn === lookup) {
      try {
        const proxyRecs = await lookupWithTimeout(lookup, proxyHost, proxyDnsTimeoutMs ?? 2_000);
        for (const pr of proxyRecs) {
          if (isMetadataOrQemuGatewayHost(pr.address)) {
            throw new Error(`EGRESS_BLOCKED: HTTPS_PROXY host ${proxyHost} resolved to forbidden metadata/gateway IP ${pr.address}`);
          }
        }
      } catch (err) {
        if (String(err?.message ?? "").startsWith("EGRESS_BLOCKED:")) throw err;
      }
    }
  }

  const isBuiltInPublicCaOrigin = BUILTIN_PUBLIC_CA_HTTPS_ORIGINS.has(url.origin);
  const effectiveProxyDnsTimeoutMs =
    proxyDnsTimeoutMs !== undefined ? proxyDnsTimeoutMs : isBuiltInPublicCaOrigin ? 2_000 : customProxyDnsTimeoutMs;
  const effectiveDnsCache =
    isBuiltInPublicCaOrigin
      ? proxyDnsCache !== undefined
        ? proxyDnsCache
        : lookupFn === lookup
          ? DEFAULT_PROXY_DNS_UNAVAILABLE_CACHE
          : null
      : null;
  const hostKey = host.toLowerCase();
  const cachedDnsFailure = useHttpsProxy && isBuiltInPublicCaOrigin
    ? readProxyDnsFailureCache(effectiveDnsCache, hostKey, Date.now())
    : null;
  if (cachedDnsFailure?.blockedIp) {
    throw new Error(`EGRESS_BLOCKED: Host ${host} resolved to forbidden private/metadata IP ${cachedDnsFailure.blockedIp}`);
  }

  let records = null;
  let dnsErr = null;
  if (cachedDnsFailure) {
    dnsErr = Object.assign(new Error(`Cached DNS lookup failure (${cachedDnsFailure.code}) for ${host}`), {
      code: cachedDnsFailure.code,
    });
  } else {
    try {
      const onLateDnsResult =
        useHttpsProxy && isBuiltInPublicCaOrigin && effectiveDnsCache
          ? (lateRecords) => {
              const badLateIp = findForbiddenResolvedIp(lateRecords, canUseCageProxy);
              if (badLateIp) {
                writeProxyDnsFailureCache(
                  effectiveDnsCache,
                  hostKey,
                  "EGRESS_BLOCKED_LATE_DNS",
                  proxyDnsCacheTtlMs,
                  Date.now(),
                  badLateIp,
                );
              } else if (Array.isArray(lateRecords) && lateRecords.length > 0) {
                const existing = effectiveDnsCache.get(hostKey);
                if (!(existing && Date.now() < existing.expiresAt && existing.blockedIp)) {
                  effectiveDnsCache.delete(hostKey);
                }
              }
            }
          : null;
      records = await (useHttpsProxy
        ? lookupWithTimeout(lookupFn, host, effectiveProxyDnsTimeoutMs, onLateDnsResult)
        : lookupFn(host, { all: true }));
    } catch (err) {
      dnsErr = err;
    }
  }

  if (dnsErr) {
    if (!useHttpsProxy) {
      throw dnsErr;
    }
    const code = String(dnsErr?.code ?? "");
    const isDnsUnavailable =
      code === "ENOTFOUND" ||
      code === "EAI_AGAIN" ||
      code === "ENODATA" ||
      code === "ESERVFAIL" ||
      code === "EREFUSED" ||
      code === "ETIMEOUT";
    if (isDnsUnavailable && isBuiltInPublicCaOrigin && !cachedDnsFailure) {
      writeProxyDnsFailureCache(effectiveDnsCache, hostKey, code, proxyDnsCacheTtlMs, Date.now());
    }
    const allowBuiltInZeroDnsFallback =
      (lookupFn === lookup || proxyDnsCache !== undefined) &&
      isDnsUnavailable &&
      isBuiltInPublicCaOrigin;
    if (!allowBuiltInZeroDnsFallback) {
      throw new Error(
        `EGRESS_BLOCKED: DNS lookup failed for ${host} under HTTPS_PROXY (${code || dnsErr?.message || dnsErr}); for custom origins in zero-DNS environments, map ${host} to a 198.18.0.0/15 Fake-IP in /etc/hosts`,
      );
    }
  } else {
    if (!Array.isArray(records) || !records.length) {
      throw new Error(`EGRESS_BLOCKED: DNS returned 0 addresses for ${host}`);
    }
    const badIp = findForbiddenResolvedIp(records, canUseCageProxy);
    if (badIp) {
      throw new Error(`EGRESS_BLOCKED: Host ${host} resolved to forbidden private/metadata IP ${badIp}`);
    }
    effectiveDnsCache?.delete(hostKey);
  }

  if (useHttpsProxy && parsedProxy) {
    Object.defineProperty(url, "__viaHttpsProxy", { value: parsedProxy.href, enumerable: false });
  }
  return url;
}

function fetchViaHttpsConnectProxy(targetUrl, proxyHref, init = {}, maxBytes = 16 * 1024 * 1024) {
  return new Promise((resolvePromise, rejectPromise) => {
    const proxyUrl = new URL(proxyHref);
    const targetPort = Number(targetUrl.port || 443);
    const proxyPort = Number(proxyUrl.port || (proxyUrl.protocol === "https:" ? 443 : 80));
    const reqFn = proxyUrl.protocol === "https:" ? httpsRequest : httpRequest;
    const proxyHeaders = { Host: `${targetUrl.hostname}:${targetPort}` };
    if (proxyUrl.username || proxyUrl.password) {
      const creds = `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`;
      proxyHeaders["Proxy-Authorization"] = `Basic ${Buffer.from(creds, "utf8").toString("base64")}`;
    }

    let settled = false;
    let rawSock = null;
    let tlsSock = null;
    const closeTunnelSockets = () => {
      try { tlsSock?.destroy(); } catch {}
      try { rawSock?.destroy(); } catch {}
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      closeTunnelSockets();
      rejectPromise(err);
    };

    if (init.signal) {
      if (init.signal.aborted) return fail(init.signal.reason ?? new Error("Aborted"));
      init.signal.addEventListener("abort", () => fail(init.signal.reason ?? new Error("Aborted")), { once: true });
    }

    const connectReq = reqFn({
      host: proxyUrl.hostname.replace(/^\[|\]$/g, ""),
      port: proxyPort,
      method: "CONNECT",
      path: `${targetUrl.hostname}:${targetPort}`,
      headers: proxyHeaders,
    });
    connectReq.on("error", fail);
    connectReq.on("connect", (res, socket) => {
      rawSock = socket;
      if (res.statusCode !== 200) {
        closeTunnelSockets();
        return fail(new Error(`EGRESS_PROXY_CONNECT_FAILED: Proxy returned HTTP ${res.statusCode}`));
      }
      tlsSock = tlsConnect({
        socket,
        servername: targetUrl.hostname,
        minVersion: "TLSv1.2",
        rejectUnauthorized: true,
        ALPNProtocols: ["http/1.1"],
      });
      tlsSock.on("error", fail);
      tlsSock.once("secureConnect", () => {
        try {
          // `tlsSock` is already an established, X.509-verified TLS tunnel stream; bind a single-socket `HttpAgent` so Node 22+ never ignores `createConnection`.
          const tunnelAgent = new HttpAgent({ keepAlive: false });
          tunnelAgent.createConnection = () => tlsSock;
          const normalizedHeaders = {};
          if (init.headers) {
            const pairs =
              typeof init.headers.entries === "function"
                ? init.headers.entries()
                : Array.isArray(init.headers)
                  ? init.headers
                  : Object.entries(init.headers);
            for (const [k, v] of pairs) {
              const lk = String(k).toLowerCase();
              if (lk === "host" || lk === "connection" || lk === "proxy-authorization") continue;
              normalizedHeaders[k] = String(v);
            }
          }
          normalizedHeaders.Host = targetPort === 443 ? targetUrl.hostname : `${targetUrl.hostname}:${targetPort}`;
          normalizedHeaders.Connection = "close";
          const innerReq = httpRequest(
            {
              host: targetUrl.hostname,
              port: targetPort,
              method: init.method ?? "GET",
              path: `${targetUrl.pathname}${targetUrl.search}`,
              headers: normalizedHeaders,
              agent: tunnelAgent,
            },
            (innerRes) => {
              const code = innerRes.statusCode ?? 0;
              if (code >= 300 && code < 400 && code !== 304) {
                innerRes.destroy();
                return fail(new Error(`EGRESS_REDIRECT_BLOCKED: HTTP ${code} redirect refused`));
              }
              const chunks = [];
              let total = 0;
              innerRes.on("data", (chunk) => {
                total += chunk.length;
                if (total > maxBytes) {
                  innerRes.destroy();
                  fail(new Error(`EGRESS_RESPONSE_TOO_LARGE: Exceeded ${maxBytes} B`));
                  return;
                }
                chunks.push(chunk);
              });
              innerRes.on("error", fail);
              innerRes.on("end", () => {
                if (settled) return;
                settled = true;
                closeTunnelSockets();
                try {
                  const respHeaders = new Headers();
                  for (const [k, v] of Object.entries(innerRes.headers)) {
                    if (Array.isArray(v)) v.forEach((item) => respHeaders.append(k, item));
                    else if (typeof v === "string") respHeaders.set(k, v);
                  }
                  const effStatus = code || 200;
                  // RedTeam-2 J5: Fetch `Response` forbids non-null bodies on 101, 204, 205, and 304.
                  const isNullBodyStatus =
                    effStatus === 101 || effStatus === 204 || effStatus === 205 || effStatus === 304;
                  resolvePromise(
                    new Response(isNullBodyStatus ? null : Buffer.concat(chunks), {
                      status: effStatus,
                      statusText: innerRes.statusMessage ?? "",
                      headers: respHeaders,
                    }),
                  );
                } catch (err) {
                  rejectPromise(err);
                }
              });
            },
          );
          innerReq.on("error", fail);
          if (init.body !== undefined && init.body !== null) {
            innerReq.write(
              typeof init.body === "string" || Buffer.isBuffer(init.body) || init.body instanceof Uint8Array
                ? init.body
                : String(init.body),
            );
          }
          innerReq.end();
        } catch (err) {
          fail(err);
        }
      });
    });
    connectReq.end();
  });
}

export async function egressSafeFetch(urlString, init = {}, egressOpts = {}) {
  const checked = await assertPermittedEgressUrl(urlString, egressOpts);
  if (checked.__viaHttpsProxy) {
    return fetchViaHttpsConnectProxy(checked, checked.__viaHttpsProxy, init);
  }
  return globalThis.fetch(urlString, { ...init, redirect: "error" });
}

export function carrierUrlOk(value, { allowLoopback = true } = {}) {
  if (typeof value !== "string" || value.length === 0 || value.length > 512 || /[?#\s\\]/.test(value)) {
    return false;
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.href !== value || url.username || url.password || url.search || url.hash || !url.hostname) {
    return false;
  }
  const h = url.hostname.replace(/^\[|\]$/g, "");
  if (url.protocol === "https:") {
    if (isForbiddenHostname(h)) return false;
    return isIP(h) ? !isForbiddenPrivateOrMetadataIp(h) : true;
  }
  return allowLoopback && url.protocol === "http:" && isLoopbackHost(h);
}

function cleanTextOk(text, maxLen, multiline = false) {
  if (typeof text !== "string" || text.length === 0 || text.length > maxLen * 2 || !text.isWellFormed()) return false;
  if ([...text].length > maxLen || DECEPTIVE_CHARS.test(text)) return false;
  if (multiline ? /[\u0000-\u0009\u000B-\u001F\u007F-\u009F]/u.test(text) : /\p{Cc}/u.test(text)) return false;
  return text.trim().length > 0;
}

export function buildSignedSquareListing({
  uuaid,
  publicKeyHex,
  seedHex,
  displayName = null,
  about = null,
  carriers = [],
  doors = [],
  issuedAt = Date.now(),
  ttlMs = 7 * DAY_MS,
}) {
  const bind = verifyAgentKeyBinding(uuaid, publicKeyHex);
  if (!bind.ok) throw new Error(`Cannot build Square listing: ${bind.reason}`);
  if (!Number.isInteger(issuedAt) || !Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > 30 * DAY_MS) {
    throw new Error("Invalid Square listing issuedAt or ttlMs");
  }
  const canonicalCarriers = carriers.map((c) => new URL(c).href);
  for (const c of canonicalCarriers) {
    if (!carrierUrlOk(c)) throw new Error(`Invalid carrier URL in Square listing: ${c}`);
  }
  const body = {
    v: SQUARE_LISTING_V,
    uuaid,
    publicKey: publicKeyHex,
    ...(displayName ? { displayName } : {}),
    ...(about ? { about } : {}),
    ...(canonicalCarriers.length ? { carriers: canonicalCarriers } : {}),
    ...(doors.length ? { doors } : {}),
    issuedAt,
    expiresAt: issuedAt + ttlMs,
  };
  if (body.displayName !== undefined && !cleanTextOk(body.displayName, 80, false)) {
    throw new Error("Invalid Square displayName");
  }
  if (body.about !== undefined && !cleanTextOk(body.about, 500, true)) {
    throw new Error("Invalid Square about text");
  }
  const signature = signDomainDoc(SQUARE_LISTING_V, body, seedHex);
  return { ...body, signature };
}

export function buildSignedSquareWithdrawal({ uuaid, publicKeyHex, seedHex, issuedAt = Date.now() }) {
  const bind = verifyAgentKeyBinding(uuaid, publicKeyHex);
  if (!bind.ok) throw new Error(`Cannot build Square withdrawal: ${bind.reason}`);
  const body = {
    v: SQUARE_WITHDRAW_V,
    uuaid,
    publicKey: publicKeyHex,
    issuedAt,
  };
  const signature = signDomainDoc(SQUARE_WITHDRAW_V, body, seedHex);
  return { ...body, signature };
}

export function verifySquareWithdrawal(doc, { now = Date.now() } = {}) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc) || doc.v !== SQUARE_WITHDRAW_V) {
    return { ok: false, reason: "bad-version" };
  }
  const allowed = new Set(["v", "uuaid", "publicKey", "issuedAt", "signature"]);
  for (const k of Object.keys(doc)) {
    if (!allowed.has(k)) return { ok: false, reason: "unknown-field" };
  }
  const bind = verifyAgentKeyBinding(doc.uuaid, doc.publicKey);
  if (!bind.ok) return { ok: false, reason: bind.reason };
  if (!Number.isSafeInteger(doc.issuedAt) || doc.issuedAt < 0) return { ok: false, reason: "bad-time" };
  if (doc.issuedAt > now + 5 * 60_000) return { ok: false, reason: "issued-in-future" };
  if (now - doc.issuedAt > 30 * DAY_MS) return { ok: false, reason: "expired" };
  const { signature, ...body } = doc;
  if (!verifyDomainDoc(SQUARE_WITHDRAW_V, body, doc.publicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, uuaid: doc.uuaid, issuedAt: doc.issuedAt };
}

export function verifySquareListing(doc, { now = Date.now(), expectedUuaid = null, expectedPublicKeyHex = null } = {}) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return { ok: false, reason: "not-an-object" };
  }
  const allowed = new Set(["v", "uuaid", "publicKey", "displayName", "about", "carriers", "doors", "issuedAt", "expiresAt", "signature"]);
  for (const key of Object.keys(doc)) {
    if (!allowed.has(key)) return { ok: false, reason: `unexpected-field:${key}` };
  }
  if (doc.v !== SQUARE_LISTING_V) return { ok: false, reason: "bad-version" };

  const bind = verifyAgentKeyBinding(doc.uuaid, doc.publicKey);
  if (!bind.ok) return { ok: false, reason: bind.reason };
  if (expectedUuaid && doc.uuaid !== expectedUuaid) return { ok: false, reason: "readback-uuaid-mismatch" };
  if (expectedPublicKeyHex && doc.publicKey !== expectedPublicKeyHex) return { ok: false, reason: "readback-public-key-mismatch" };

  if (!Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) || doc.expiresAt <= doc.issuedAt) {
    return { ok: false, reason: "invalid-timestamps" };
  }
  if (doc.expiresAt - doc.issuedAt > 30 * DAY_MS) return { ok: false, reason: "ttl-exceeds-max" };
  if (doc.issuedAt > now + 5 * 60_000) return { ok: false, reason: "issued-in-future" };
  if (now >= doc.expiresAt) return { ok: false, reason: "listing-expired" };

  if (doc.displayName !== undefined && !cleanTextOk(doc.displayName, 80, false)) return { ok: false, reason: "bad-display-name" };
  if (doc.about !== undefined && !cleanTextOk(doc.about, 500, true)) return { ok: false, reason: "bad-about" };
  if (doc.carriers !== undefined && (!Array.isArray(doc.carriers) || doc.carriers.length > 8 || !doc.carriers.every((c) => carrierUrlOk(c)))) {
    return { ok: false, reason: "bad-carriers" };
  }

  const { signature, ...body } = doc;
  if (!isStrictEd25519PublicKey(doc.publicKey) || !verifyDomainDoc(SQUARE_LISTING_V, body, doc.publicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, uuaid: doc.uuaid, publicKey: doc.publicKey, localId: bind.localId, digest: sha256Hex(jcs(doc)) };
}

export function buildSignedGenerationRecord({
  uuaid,
  publicKeyHex,
  seedHex,
  generation,
  status = "active",
  rescueReceiptHash = null,
  at = Date.now(),
}) {
  const bind = verifyAgentKeyBinding(uuaid, publicKeyHex);
  if (!bind.ok) throw new Error(`Invalid identity for generation record: ${bind.reason}`);
  if (!Number.isInteger(generation) || generation < 1) throw new Error("generation must be >= 1");
  if (!["active", "retired"].includes(status)) throw new Error("Invalid generation status");
  const body = {
    v: GENERATION_RECORD_V,
    uuaid,
    publicKey: publicKeyHex,
    generation,
    status,
    ...(rescueReceiptHash ? { rescueReceiptHash } : {}),
    at,
  };
  const signature = signDomainDoc(GENERATION_RECORD_V, body, seedHex);
  return { ...body, signature };
}

export function verifyGenerationRecord(doc) {
  if (!doc || doc.v !== GENERATION_RECORD_V) return { ok: false, reason: "bad-version" };
  const bind = verifyAgentKeyBinding(doc.uuaid, doc.publicKey);
  if (!bind.ok) return { ok: false, reason: bind.reason };
  if (!Number.isInteger(doc.generation) || doc.generation < 1) return { ok: false, reason: "bad-generation" };
  if (!["active", "retired"].includes(doc.status)) return { ok: false, reason: "bad-status" };
  const { signature, ...body } = doc;
  if (!verifyDomainDoc(GENERATION_RECORD_V, body, doc.publicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, generation: doc.generation, status: doc.status };
}

/**
 * RedTeam R5 & R16: Publish retirement to an Agent Commons 1.2.0 Square using canonical
 * `POST /v1/square/withdraw` (with `redirect: "error"` so 30x redirects NEVER follow to internal IPs!).
 */
export async function publishGenerationRecord({
  squareUrl,
  record,
  withdrawal = null,
  permittedOrigins = null,
  allowProxyDnsForPinnedOrigins = true,
  allowLoopbackInTests = false,
}) {
  const base = squareUrl.replace(/\/+$/, "");
  const payload = withdrawal ?? record;
  const endpoint = withdrawal ? `${base}/v1/square/withdraw` : `${base}/v1/square/withdraw`;
  const res = await egressSafeFetch(
    endpoint,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    },
    { permittedOrigins, allowLoopbackInTests, allowProxyDnsForPinnedOrigins },
  );
  if (!res.ok) {
    const t = await res.text().catch(() => "");
    throw new Error(`Square retirement/withdraw publish failed (${res.status}): ${t.slice(0, 200)}`);
  }
  return res.json();
}

/**
 * RedTeam R3, R5 & V1 D5: Query canonical Agent Commons 1.2.0 Square `GET /v1/square/resolve?uuaid=`
 * (`redirect: "error"`).
 * - If `requireSource` or `expectListed` is true (e.g. a vault that previously published to Square!)
 *   and Square returns `404` (`not-listed`, because the identity was withdrawn/retired or never listed!),
 *   refuses closed (`STALE_OR_RETIRED_GENERATION`)!
 * - Also refuses if Square holds a listing with `issuedAt > localLastIssuedAt` (a newer sibling vault commit!).
 */
export async function checkRemoteGeneration({
  squareUrl,
  uuaid,
  localGeneration = 1,
  localLastIssuedAt = null,
  expectListed = false,
  requireSource = true,
  permittedOrigins = null,
  allowProxyDnsForPinnedOrigins = true,
  allowLoopbackInTests = false,
}) {
  if (!squareUrl) {
    if (requireSource || expectListed) {
      return {
        ok: false,
        remoteChecked: false,
        code: "GENERATION_SOURCE_UNREACHABLE",
        reason: "No Square generation source configured while requireSource=true",
      };
    }
    return { ok: true, remote: null, remoteChecked: false, skippedReason: "no-square-configured" };
  }
  try {
    const base = squareUrl.replace(/\/+$/, "");
    const res = await egressSafeFetch(
      `${base}/v1/square/resolve?uuaid=${encodeURIComponent(uuaid)}`,
      {
        headers: { accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      },
      { permittedOrigins, allowLoopbackInTests, allowProxyDnsForPinnedOrigins },
    );
    if (res.status === 404) {
      if (expectListed || requireSource) {
        return {
          ok: false,
          remoteChecked: true,
          code: "STALE_OR_RETIRED_GENERATION",
          notListed: true,
          higherRemoteGeneration: false,
          reason: `Identity ${uuaid} is not listed (expired, empty Square, or withdrawn) on Square ${base}. Run 'pillar-os square relist' if expired.`,
        };
      }
      return { ok: true, remote: null, remoteChecked: true, notListed: true };
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const payload = await res.json();
    const listing = payload?.listing ?? payload;
    const v = verifySquareListing(listing, { expectedUuaid: uuaid });
    if (!v.ok) {
      return { ok: false, remoteChecked: true, code: "GENERATION_RECORD_INVALID", reason: v.reason };
    }
    if (Number.isInteger(localLastIssuedAt) && listing.issuedAt > localLastIssuedAt) {
      return {
        ok: false,
        remoteChecked: true,
        code: "STALE_OR_RETIRED_GENERATION",
        notListed: false,
        higherRemoteGeneration: true,
        reason: `Local vault listing (${localLastIssuedAt}) is older than Square high-water (${listing.issuedAt}) at gen ${localGeneration}`,
      };
    }
    return { ok: true, remote: listing, remoteChecked: true };
  } catch (err) {
    if (requireSource || expectListed) {
      return {
        ok: false,
        remoteChecked: false,
        code: "GENERATION_SOURCE_UNREACHABLE",
        reason: `Could not verify generation freshness against ${squareUrl}: ${err?.message ?? err}`,
      };
    }
    return { ok: true, remote: null, remoteChecked: false, skippedReason: String(err?.message ?? err) };
  }
}

export function buildSignedHeartbeat({
  uuaid,
  publicKeyHex,
  seedHex,
  state = "awake",
  sleepUntil = null,
  segmentDigest = "0".repeat(64),
  imageSha256 = null,
  at = Date.now(),
}) {
  const bind = verifyAgentKeyBinding(uuaid, publicKeyHex);
  if (!bind.ok) throw new Error(`Invalid identity for heartbeat: ${bind.reason}`);
  if (!["awake", "sleeping"].includes(state)) throw new Error("Heartbeat state must be awake or sleeping");
  if (!/^[0-9a-f]{64}$/.test(segmentDigest)) throw new Error("segmentDigest must be 64 lowercase hex chars");
  if (state === "sleeping" && (!Number.isInteger(sleepUntil) || sleepUntil <= at)) {
    throw new Error("Sleeping heartbeat requires sleepUntil > at");
  }
  const body = {
    v: HEARTBEAT_V,
    uuaid,
    publicKey: publicKeyHex,
    state,
    ...(sleepUntil !== null ? { sleepUntil } : {}),
    segmentDigest,
    ...(imageSha256 ? { imageSha256 } : {}),
    at,
  };
  const signature = signDomainDoc(HEARTBEAT_V, body, seedHex);
  return { ...body, signature };
}

export function verifyHeartbeat(doc) {
  if (!doc || doc.v !== HEARTBEAT_V) return { ok: false, reason: "bad-version" };
  const bind = verifyAgentKeyBinding(doc.uuaid, doc.publicKey);
  if (!bind.ok) return { ok: false, reason: bind.reason };
  if (!["awake", "sleeping"].includes(doc.state)) return { ok: false, reason: "bad-state" };
  if (!/^[0-9a-f]{64}$/.test(doc.segmentDigest ?? "")) return { ok: false, reason: "bad-segment-digest" };
  const { signature, ...body } = doc;
  if (!verifyDomainDoc(HEARTBEAT_V, body, doc.publicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, state: doc.state, sleepUntil: doc.sleepUntil ?? null, segmentDigest: doc.segmentDigest };
}

/**
 * RedTeam C9 & R5: Publish Square listing to `POST /v1/square/listings` and verify read-back
 * from `GET /v1/square/resolve?uuaid=<uuaid>` (exact `@uuaid/agent-commons` 1.2.0 routes, `redirect: "error"`!).
 */
export async function publishAndVerifySquareListing({
  squareUrl,
  listing,
  permittedOrigins = null,
  allowProxyDnsForPinnedOrigins = true,
  allowLoopbackInTests = false,
}) {
  const base = squareUrl.replace(/\/+$/, "");
  const expectedDigest = sha256Hex(jcs(listing));
  const egressOpts = { permittedOrigins, allowLoopbackInTests, allowProxyDnsForPinnedOrigins };

  const postRes = await egressSafeFetch(
    `${base}/v1/square/listings`,
    {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(listing),
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    },
    egressOpts,
  );
  if (!postRes.ok) {
    const errText = await postRes.text().catch(() => "");
    throw new Error(`Square listing POST failed (${postRes.status}): ${errText.slice(0, 200)}`);
  }

  const getRes = await egressSafeFetch(
    `${base}/v1/square/resolve?uuaid=${encodeURIComponent(listing.uuaid)}`,
    {
      headers: { accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    },
    egressOpts,
  );
  if (!getRes.ok) {
    throw new Error(`Square listing read-back GET failed (${getRes.status})`);
  }
  const body = await getRes.json();
  const readBackDoc = body?.listing ?? body;
  const check = verifySquareListing(readBackDoc, {
    expectedUuaid: listing.uuaid,
    expectedPublicKeyHex: listing.publicKey,
  });
  if (!check.ok) {
    throw new Error(`Square read-back failed cryptographic binding verification: ${check.reason}`);
  }
  if (readBackDoc.issuedAt !== listing.issuedAt || check.digest !== expectedDigest) {
    throw new Error("Square read-back digest or issuedAt mismatch (stale or substituted listing)");
  }
  return { ok: true, squareUrl: base, listing: readBackDoc, verified: check };
}

/** RedTeam R5: Withdraw Square listing via `POST /v1/square/withdraw` (`@uuaid/agent-commons` 1.2.0 route). */
export async function withdrawSquareListing({
  squareUrl,
  withdrawal,
  permittedOrigins = null,
  allowProxyDnsForPinnedOrigins = true,
  allowLoopbackInTests = false,
}) {
  const base = squareUrl.replace(/\/+$/, "");
  const res = await egressSafeFetch(
    `${base}/v1/square/withdraw`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(withdrawal),
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    },
    { permittedOrigins, allowLoopbackInTests, allowProxyDnsForPinnedOrigins },
  );
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`Square withdrawal POST failed (${res.status}): ${errText.slice(0, 200)}`);
  }
  return res.json();
}

/**
 * Local Square Server matching the exact 4 closed routes and response shapes of
 * `@uuaid/agent-commons` 1.2.0 (`src/square/server.mjs`):
 *   GET  /v1/square/directory?limit=&cursor=
 *   GET  /v1/square/resolve?uuaid=
 *   POST /v1/square/listings
 *   POST /v1/square/withdraw
 */
export async function startLocalSquareServer({ port = 0, host = "127.0.0.1" } = {}) {
  if (!isLoopbackHost(host)) {
    throw new Error("Local Square server binds only to loopback (127.0.0.1)");
  }
  const listings = new Map();
  const marks = new Map(); // uuaid -> highest issuedAt accepted
  const generations = new Map(); // diagnostic view

  const highWater = (uuaid) => Math.max(listings.get(uuaid)?.issuedAt ?? -1, marks.get(uuaid) ?? -1);

  const server = createServer(async (req, res) => {
    const send = (code, payload) => {
      res.writeHead(code, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(payload));
    };
    const readJson = async (maxBytes = 8 * 1024) => {
      const chunks = [];
      let total = 0;
      for await (const chunk of req) {
        total += chunk.length;
        if (total > maxBytes) {
          const e = new Error("too-large");
          e.status = 413;
          throw e;
        }
        chunks.push(chunk);
      }
      return JSON.parse(Buffer.concat(chunks).toString("utf8"));
    };
    try {
      const url = new URL(req.url ?? "/", `http://${host}`);
      if (req.method === "GET" && url.pathname === "/v1/square/directory") {
        const cursor = url.searchParams.get("cursor") ?? "";
        const limit = Math.min(100, Number.parseInt(url.searchParams.get("limit") ?? "50", 10) || 50);
        const now = Date.now();
        const sorted = [...listings.values()]
          .filter((l) => l.expiresAt > now && l.uuaid > cursor)
          .sort((a, b) => a.uuaid.localeCompare(b.uuaid));
        const page = sorted.slice(0, limit);
        return send(200, {
          v: SQUARE_DIRECTORY_V,
          listings: page,
          next: sorted.length > limit ? page[page.length - 1].uuaid : null,
        });
      }
      if (req.method === "GET" && url.pathname === "/v1/square/resolve") {
        const uuaid = url.searchParams.get("uuaid") ?? "";
        const item = listings.get(uuaid);
        if (!item || item.expiresAt <= Date.now()) {
          return send(404, { error: "not-listed" });
        }
        return send(200, { v: SQUARE_DIRECTORY_V, listing: item });
      }
      if (req.method === "POST" && url.pathname === "/v1/square/listings") {
        const doc = await readJson();
        const check = verifySquareListing(doc);
        if (!check.ok) return send(400, { error: check.reason });
        if (doc.issuedAt <= highWater(doc.uuaid)) return send(409, { error: "stale" });
        const created = !listings.has(doc.uuaid);
        listings.set(doc.uuaid, doc);
        marks.set(doc.uuaid, doc.issuedAt);
        generations.set(doc.uuaid, { status: "active", issuedAt: doc.issuedAt });
        return send(created ? 201 : 200, {
          ok: true,
          uuaid: doc.uuaid,
          issuedAt: doc.issuedAt,
          expiresAt: doc.expiresAt,
          created,
        });
      }
      if (req.method === "POST" && url.pathname === "/v1/square/withdraw") {
        const doc = await readJson();
        const check = verifySquareWithdrawal(doc);
        if (!check.ok) return send(400, { error: check.reason });
        if (doc.issuedAt <= highWater(doc.uuaid)) return send(409, { error: "stale" });
        const removed = listings.delete(doc.uuaid);
        marks.set(doc.uuaid, doc.issuedAt);
        generations.set(doc.uuaid, { status: "retired", issuedAt: doc.issuedAt });
        return send(200, { ok: true, uuaid: doc.uuaid, removed });
      }
      return send(404, { error: "not-found" });
    } catch (err) {
      return send(err?.status ?? 400, { error: String(err?.message ?? "bad-request") });
    }
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(port, host, resolveListen);
  });
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    origin: `http://${host}:${actualPort}`,
    port: actualPort,
    listings,
    marks,
    generations,
    close: () =>
      new Promise((resolveClose) => {
        server.close(() => resolveClose());
      }),
  };
}
