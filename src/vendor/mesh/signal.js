/**
 * Compact signalling for a LAN-only, data-channel-only peer session (plan §5.2–5.3).
 *
 * Two devices connect with NO STUN/TURN server: the offer and the answer
 * travel as a short base64url string, in a QR code or inside a Pillar
 * envelope, instead of raw SDP (which does not fit one QR code).
 *
 * LAN POLICY, enforced by every entry point in both directions (encode,
 * decode, signalFromSdp, sdpFromSignal): only host candidates whose address is
 * an mDNS `<uuid>.local` name or a private address travel —
 *   IPv4 10/8, 172.16/12, 192.168/16 (RFC 1918) and 169.254/16 (link-local);
 *   IPv6 fc00::/7 (ULA) and fe80::/10 (link-local).
 * Public addresses (and loopback, unspecified, mapped …) are refused; at most
 * 4 candidates, at least 1. ufrag/pwd are ice-chars (ALPHA / DIGIT / "+" /
 * "/"), ufrag 4–256 and pwd 22–256 characters. An offer's setup is "actpass";
 * an answer's is "active" or "passive" (RFC 8842).
 *
 * Wire format v1 (then base64url, unpadded):
 *   version u8 = 1
 *   flags   u8: bit 0 role (0 offer, 1 answer); bits 1–2 setup (0 actpass,
 *           1 active, 2 passive); bits 3–7 zero
 *   ufrag   u8 (length − 4), then the characters packed 6 bits each (ice-chars
 *           are exactly 64 symbols), zero-padded to a byte
 *   pwd     u8 (length − 22), then packed the same way
 *   fingerprint 32 bytes (SHA-256 of the DTLS certificate)
 *   count   u8 (1..4), then per candidate: kind u8 (1 IPv4 + 4 bytes,
 *           2 IPv6 + 16 bytes, 3 mDNS UUID + 16 bytes) and port u16 BE
 * Decoding is strict: every length, flag, kind and trailing byte is checked,
 * and the result passes the same policy as encoding. Addresses come back in
 * canonical text: dotted quad, RFC 5952 IPv6, lower-case UUID.
 */
import { base64Decode, base64Encode } from "./bytes.js";
export const SIGNAL_VERSION = 1;
export const MAX_SIGNAL_CANDIDATES = 4;
export const UFRAG_MIN = 4;
export const UFRAG_MAX = 256;
export const PWD_MIN = 22;
export const PWD_MAX = 256;
const FINGERPRINT_BYTES = 32;
/** Longer than any valid v1 signal (497 bytes → 663 characters). */
const MAX_ENCODED_LENGTH = 1024;
/** Raw SDP larger than this is refused before parsing. */
const MAX_SDP_LENGTH = 64 * 1024;
export class SignalError extends Error {
    code;
    constructor(code, detail) {
        super(`pillar-mesh signal: ${code}: ${detail}`);
        this.name = "SignalError";
        this.code = code;
    }
}
// ─── addresses ──────────────────────────────────────────────────────────────
const KIND_IPV4 = 1;
const KIND_IPV6 = 2;
const KIND_MDNS = 3;
const MDNS_UUID = /^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\.local$/i;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
function parseHex(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++)
        out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    return out;
}
function toHex(bytes) {
    let out = "";
    for (const b of bytes)
        out += b.toString(16).padStart(2, "0");
    return out;
}
function parseIPv4(s) {
    const m = IPV4.exec(s);
    if (!m)
        return null;
    const out = new Uint8Array(4);
    for (let i = 0; i < 4; i++) {
        const part = m[i + 1];
        // No leading zeros: "010" is octal to some parsers and decimal to others.
        if (part.length > 1 && part[0] === "0")
            return null;
        const n = Number(part);
        if (n > 255)
            return null;
        out[i] = n;
    }
    return out;
}
function parseIPv6(s) {
    if (s.length < 2 || s.length > 39 || !/^[0-9a-fA-F:]+$/.test(s))
        return null;
    const halves = s.split("::");
    if (halves.length > 2)
        return null;
    const groups = (part) => {
        if (part === "")
            return [];
        const out = [];
        for (const g of part.split(":")) {
            if (!/^[0-9a-fA-F]{1,4}$/.test(g))
                return null;
            out.push(parseInt(g, 16));
        }
        return out;
    };
    const head = groups(halves[0]);
    if (!head)
        return null;
    let all;
    if (halves.length === 2) {
        const tail = groups(halves[1]);
        if (!tail || head.length + tail.length > 7)
            return null;
        all = [...head, ...new Array(8 - head.length - tail.length).fill(0), ...tail];
    }
    else {
        if (head.length !== 8)
            return null;
        all = head;
    }
    const out = new Uint8Array(16);
    for (let i = 0; i < 8; i++) {
        out[2 * i] = all[i] >> 8;
        out[2 * i + 1] = all[i] & 0xff;
    }
    return out;
}
/** RFC 5952: lower case, no leading zeros, the longest (first on a tie) run of 2+ zero groups as "::". */
function formatIPv6(b) {
    const g = [];
    for (let i = 0; i < 8; i++)
        g.push((b[2 * i] << 8) | b[2 * i + 1]);
    let bestStart = -1;
    let bestLen = 1;
    for (let i = 0; i < 8;) {
        if (g[i] !== 0) {
            i++;
            continue;
        }
        let j = i;
        while (j < 8 && g[j] === 0)
            j++;
        if (j - i > bestLen) {
            bestStart = i;
            bestLen = j - i;
        }
        i = j;
    }
    const hex = (xs) => xs.map((x) => x.toString(16)).join(":");
    if (bestStart < 0)
        return hex(g);
    return `${hex(g.slice(0, bestStart))}::${hex(g.slice(bestStart + bestLen))}`;
}
function parseAddress(address) {
    if (address.length > 64)
        return null;
    const m = MDNS_UUID.exec(address);
    if (m)
        return { kind: KIND_MDNS, bytes: parseHex(m.slice(1, 6).join("")) };
    if (address.includes(":")) {
        const bytes = parseIPv6(address);
        return bytes ? { kind: KIND_IPV6, bytes } : null;
    }
    const bytes = parseIPv4(address);
    return bytes ? { kind: KIND_IPV4, bytes } : null;
}
function formatAddress(a) {
    if (a.kind === KIND_IPV4)
        return Array.from(a.bytes).join(".");
    if (a.kind === KIND_IPV6)
        return formatIPv6(a.bytes);
    const h = toHex(a.bytes);
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}.local`;
}
/** The LAN policy: mDNS names, RFC 1918 + IPv4 link-local, IPv6 ULA + link-local. */
function isLanAddress(a) {
    const [b0, b1] = a.bytes;
    if (a.kind === KIND_MDNS)
        return true;
    if (a.kind === KIND_IPV4) {
        return b0 === 10 || (b0 === 172 && (b1 & 0xf0) === 16) || (b0 === 192 && b1 === 168) || (b0 === 169 && b1 === 254);
    }
    return (b0 & 0xfe) === 0xfc || (b0 === 0xfe && (b1 & 0xc0) === 0x80);
}
// ─── validation (the one policy gate every entry point goes through) ────────
const ICE_CHARS = /^[A-Za-z0-9+/]+$/;
const ICE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const SETUPS = ["actpass", "active", "passive"];
function isRecord(x) {
    return typeof x === "object" && x !== null;
}
function checkIce(value, code, min, max) {
    if (typeof value !== "string" || value.length < min || value.length > max || !ICE_CHARS.test(value)) {
        throw new SignalError(code, `${code} must be ${min}–${max} ice-chars`);
    }
    return value;
}
function normalize(input) {
    if (!isRecord(input))
        throw new SignalError("role", "signal must be an object");
    const role = input.role;
    if (role !== "offer" && role !== "answer")
        throw new SignalError("role", "role must be offer or answer");
    const setup = input.setup;
    if (!SETUPS.includes(setup))
        throw new SignalError("setup", "setup must be actpass, active or passive");
    if ((role === "offer") !== (setup === "actpass")) {
        throw new SignalError("setup", "an offer must use setup actpass, and an answer active or passive");
    }
    const ufrag = checkIce(input.ufrag, "ufrag", UFRAG_MIN, UFRAG_MAX);
    const pwd = checkIce(input.pwd, "pwd", PWD_MIN, PWD_MAX);
    const fp = input.fingerprint;
    if (!(fp instanceof Uint8Array) || fp.length !== FINGERPRINT_BYTES) {
        throw new SignalError("fingerprint", `fingerprint must be ${FINGERPRINT_BYTES} bytes`);
    }
    const cands = input.candidates;
    if (!Array.isArray(cands) || cands.length < 1 || cands.length > MAX_SIGNAL_CANDIDATES) {
        throw new SignalError("candidates", `1–${MAX_SIGNAL_CANDIDATES} candidates required`);
    }
    const addresses = [];
    const candidates = [];
    for (const c of cands) {
        if (!isRecord(c) || typeof c.address !== "string")
            throw new SignalError("address", "candidate address must be a string");
        const parsed = parseAddress(c.address);
        if (!parsed)
            throw new SignalError("address", `not an IPv4, IPv6 or <uuid>.local address: ${JSON.stringify(c.address)}`);
        if (!isLanAddress(parsed))
            throw new SignalError("policy", `public address refused: ${formatAddress(parsed)}`);
        const port = c.port;
        if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
            throw new SignalError("port", "port must be an integer 1–65535");
        }
        addresses.push(parsed);
        candidates.push({ address: formatAddress(parsed), port });
    }
    return { signal: { role, ufrag, pwd, fingerprint: fp.slice(), setup, candidates }, addresses };
}
// ─── ice-char packing (6 bits per character) ────────────────────────────────
function packIce(s) {
    const out = new Uint8Array(Math.ceil((s.length * 6) / 8));
    let o = 0;
    let acc = 0;
    let bits = 0;
    for (let i = 0; i < s.length; i++) {
        acc = (acc << 6) | ICE_ALPHABET.indexOf(s[i]);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (acc >>> bits) & 0xff;
        }
        acc &= (1 << bits) - 1;
    }
    if (bits > 0)
        out[o] = (acc << (8 - bits)) & 0xff;
    return out;
}
/** Null when the padding bits are not zero (non-canonical). */
function unpackIce(bytes, n) {
    let out = "";
    let acc = 0;
    let bits = 0;
    let i = 0;
    for (let k = 0; k < n; k++) {
        while (bits < 6) {
            acc = (acc << 8) | bytes[i++];
            bits += 8;
        }
        bits -= 6;
        out += ICE_ALPHABET[(acc >>> bits) & 63];
        acc &= (1 << bits) - 1;
    }
    return acc === 0 && i === bytes.length ? out : null;
}
// ─── binary codec ───────────────────────────────────────────────────────────
class Reader {
    b;
    off = 0;
    constructor(b) {
        this.b = b;
    }
    u8(what) {
        if (this.off >= this.b.length)
            throw new SignalError("truncated", `input ends before ${what}`);
        return this.b[this.off++];
    }
    bytes(n, what) {
        if (this.off + n > this.b.length)
            throw new SignalError("truncated", `input ends inside ${what}`);
        const out = this.b.slice(this.off, this.off + n);
        this.off += n;
        return out;
    }
    get remaining() {
        return this.b.length - this.off;
    }
}
/** Encode a signal (validated against the LAN policy) as an unpadded base64url string. */
export function encodeSignal(s) {
    const { signal, addresses } = normalize(s);
    const ufrag = packIce(signal.ufrag);
    const pwd = packIce(signal.pwd);
    const out = [
        SIGNAL_VERSION,
        (signal.role === "answer" ? 1 : 0) | (SETUPS.indexOf(signal.setup) << 1),
        signal.ufrag.length - UFRAG_MIN,
        ...ufrag,
        signal.pwd.length - PWD_MIN,
        ...pwd,
        ...signal.fingerprint,
        addresses.length,
    ];
    addresses.forEach((a, i) => {
        const port = signal.candidates[i].port;
        out.push(a.kind, ...a.bytes, port >> 8, port & 0xff);
    });
    return base64Encode(Uint8Array.from(out), "url");
}
/** Decode and validate a signal. Throws `SignalError` on anything malformed or outside the LAN policy. */
export function decodeSignal(str) {
    if (typeof str !== "string" || str.length === 0 || str.length > MAX_ENCODED_LENGTH) {
        throw new SignalError("encoding", "signal must be a non-empty string of plausible length");
    }
    let bytes;
    try {
        bytes = base64Decode(str, "url");
    }
    catch {
        throw new SignalError("encoding", "signal is not canonical unpadded base64url");
    }
    const r = new Reader(bytes);
    const version = r.u8("version");
    if (version !== SIGNAL_VERSION)
        throw new SignalError("version", `unknown signal version ${version}`);
    const flags = r.u8("flags");
    if (flags & 0xf8)
        throw new SignalError("reserved", "reserved flag bits set");
    const setup = SETUPS[(flags >> 1) & 3];
    if (!setup)
        throw new SignalError("setup", "unknown setup code 3");
    const ufragLen = r.u8("ufrag length") + UFRAG_MIN;
    if (ufragLen > UFRAG_MAX)
        throw new SignalError("ufrag", `ufrag length ${ufragLen} over ${UFRAG_MAX}`);
    const ufrag = unpackIce(r.bytes(Math.ceil((ufragLen * 6) / 8), "ufrag"), ufragLen);
    if (ufrag === null)
        throw new SignalError("ufrag", "non-canonical ufrag packing");
    const pwdLen = r.u8("pwd length") + PWD_MIN;
    if (pwdLen > PWD_MAX)
        throw new SignalError("pwd", `pwd length ${pwdLen} over ${PWD_MAX}`);
    const pwd = unpackIce(r.bytes(Math.ceil((pwdLen * 6) / 8), "pwd"), pwdLen);
    if (pwd === null)
        throw new SignalError("pwd", "non-canonical pwd packing");
    const fingerprint = r.bytes(FINGERPRINT_BYTES, "fingerprint");
    const count = r.u8("candidate count");
    if (count < 1 || count > MAX_SIGNAL_CANDIDATES) {
        throw new SignalError("candidates", `candidate count ${count} outside 1–${MAX_SIGNAL_CANDIDATES}`);
    }
    const candidates = [];
    for (let i = 0; i < count; i++) {
        const kind = r.u8("candidate kind");
        let size;
        if (kind === KIND_IPV4)
            size = 4;
        else if (kind === KIND_IPV6 || kind === KIND_MDNS)
            size = 16;
        else
            throw new SignalError("reserved", `unknown candidate kind ${kind}`);
        const address = formatAddress({ kind, bytes: r.bytes(size, "candidate address") });
        const port = (r.u8("candidate port") << 8) | r.u8("candidate port");
        candidates.push({ address, port });
    }
    if (r.remaining > 0)
        throw new SignalError("trailing", `${r.remaining} bytes after the last candidate`);
    const role = flags & 1 ? "answer" : "offer";
    return normalize({ role, ufrag, pwd, fingerprint, setup, candidates }).signal;
}
const FINGERPRINT_HEX = /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}$/;
/**
 * Extract a compact signal from a browser's data-channel SDP (offer or
 * answer; the role follows from `a=setup`). Refuses audio/video or any m-line
 * but one `UDP/DTLS/SCTP webrtc-datachannel`, a fingerprint that is not
 * sha-256, and an SDP with no usable host candidate. srflx / relay / prflx,
 * TCP and non-RTP-component candidates are skipped silently; duplicates too.
 */
export function signalFromSdp(sdp, opts = {}) {
    if (typeof sdp !== "string" || sdp.length > MAX_SDP_LENGTH)
        throw new SignalError("sdp", "SDP must be a string under 64 KiB");
    const lines = sdp.split(/\r?\n/);
    if (lines[0] !== "v=0")
        throw new SignalError("sdp", "SDP must start with v=0");
    const attrs = { session: new Map(), media: new Map() };
    let section = "session";
    let mediaLines = 0;
    const candidateValues = [];
    for (const line of lines) {
        if (line === "")
            continue;
        if (!/^[a-z]=/.test(line))
            throw new SignalError("sdp", `malformed line ${JSON.stringify(line.slice(0, 40))}`);
        const value = line.slice(2);
        if (line[0] === "m") {
            const parts = value.split(" ");
            if (parts[0] !== "application")
                throw new SignalError("media", `${parts[0]} m-line refused: data channels only`);
            if (++mediaLines > 1)
                throw new SignalError("media", "more than one m-line");
            if (parts.length !== 4 || parts[2].toUpperCase() !== "UDP/DTLS/SCTP" || parts[3] !== "webrtc-datachannel") {
                throw new SignalError("media", "m-line must be UDP/DTLS/SCTP webrtc-datachannel");
            }
            section = "media";
            continue;
        }
        if (line[0] !== "a")
            continue;
        const colon = value.indexOf(":");
        const name = colon < 0 ? value : value.slice(0, colon);
        const val = colon < 0 ? "" : value.slice(colon + 1);
        if (name === "candidate") {
            if (section !== "media")
                throw new SignalError("sdp", "candidate outside the m-section");
            candidateValues.push(val);
            continue;
        }
        if (name === "ice-ufrag" || name === "ice-pwd" || name === "fingerprint" || name === "setup") {
            const map = attrs[section];
            map.set(name, [...(map.get(name) ?? []), val.trim()]);
        }
    }
    if (mediaLines === 0)
        throw new SignalError("media", "no data-channel m-line");
    // Media-level attributes win over session-level ones (Firefox puts the fingerprint at session level).
    const one = (name, code) => {
        const vals = attrs.media.get(name) ?? attrs.session.get(name) ?? [];
        if (vals.length !== 1)
            throw new SignalError(code, `expected exactly one a=${name}, found ${vals.length}`);
        return vals[0];
    };
    const ufrag = one("ice-ufrag", "ufrag");
    const pwd = one("ice-pwd", "pwd");
    const fpParts = one("fingerprint", "fingerprint").split(/\s+/);
    if (fpParts.length !== 2 || fpParts[0].toLowerCase() !== "sha-256") {
        throw new SignalError("fingerprint", `fingerprint must be sha-256, got ${JSON.stringify(fpParts[0])}`);
    }
    if (!FINGERPRINT_HEX.test(fpParts[1]))
        throw new SignalError("fingerprint", "fingerprint must be 32 colon-separated hex bytes");
    const fingerprint = parseHex(fpParts[1].replace(/:/g, ""));
    const setup = one("setup", "setup");
    if (!SETUPS.includes(setup))
        throw new SignalError("setup", `unsupported setup ${JSON.stringify(setup)}`);
    const candidates = [];
    const seen = new Set();
    for (const val of candidateValues) {
        const f = val.trim().split(/\s+/);
        if (f.length < 8 || f[6] !== "typ")
            throw new SignalError("sdp", "malformed candidate line");
        const [, component, transport, , address, portText, , type] = f;
        if (component !== "1" || transport.toLowerCase() !== "udp" || type !== "host")
            continue;
        if (!/^\d{1,5}$/.test(portText))
            throw new SignalError("port", `bad candidate port ${JSON.stringify(portText)}`);
        const port = Number(portText);
        if (port < 1 || port > 65535)
            throw new SignalError("port", `candidate port ${port} out of range`);
        const parsed = parseAddress(address);
        if (!parsed) {
            // Q8: lenient skips what it cannot parse (e.g. an mDNS .local name); strict refuses.
            if (opts.lenient)
                continue;
            throw new SignalError("address", `unparseable host candidate address ${JSON.stringify(address)}`);
        }
        if (!isLanAddress(parsed)) {
            if (opts.lenient)
                continue;
            throw new SignalError("policy", `public host candidate refused: ${formatAddress(parsed)}`);
        }
        const canonical = formatAddress(parsed);
        const key = `${canonical} ${port}`;
        if (seen.has(key))
            continue;
        seen.add(key);
        candidates.push({ address: canonical, port });
    }
    if (candidates.length === 0)
        throw new SignalError("candidates", "no usable host candidate");
    if (candidates.length > MAX_SIGNAL_CANDIDATES) {
        if (!opts.lenient) {
            throw new SignalError("candidates", `${candidates.length} host candidates, at most ${MAX_SIGNAL_CANDIDATES}`);
        }
        candidates.length = MAX_SIGNAL_CANDIDATES;
    }
    const role = setup === "actpass" ? "offer" : "answer";
    return normalize({ role, ufrag, pwd, fingerprint, setup, candidates }).signal;
}
/** RFC 8445 host priority for component 1: type preference 126, local preference 65535 − index. */
const HOST_PRIORITY = 126 * 2 ** 24 + 65535 * 2 ** 8 + 255;
/**
 * A minimal, valid data-channel SDP for `setRemoteDescription`, CRLF line
 * endings. Deterministic: the session id comes from the fingerprint, and
 * candidate foundations and priorities from their order.
 */
export function sdpFromSignal(s) {
    const { signal } = normalize(s);
    const fp = Array.from(signal.fingerprint, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":");
    // 48 bits of the fingerprint: a stable, exact-in-a-double session id.
    let sessionId = 0;
    for (let i = 0; i < 6; i++)
        sessionId = sessionId * 256 + signal.fingerprint[i];
    const lines = [
        "v=0",
        `o=- ${sessionId} 0 IN IP4 127.0.0.1`,
        "s=-",
        "t=0 0",
        "a=group:BUNDLE 0",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
        "c=IN IP4 0.0.0.0",
        `a=ice-ufrag:${signal.ufrag}`,
        `a=ice-pwd:${signal.pwd}`,
        `a=fingerprint:sha-256 ${fp}`,
        `a=setup:${signal.setup}`,
        "a=mid:0",
        "a=sctp-port:5000",
        "a=max-message-size:262144",
        ...signal.candidates.map((c, i) => `a=candidate:${i + 1} 1 udp ${HOST_PRIORITY - 256 * i} ${c.address} ${c.port} typ host`),
        "a=end-of-candidates",
    ];
    return `${lines.join("\r\n")}\r\n`;
}
