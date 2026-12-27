/**
 * Byte helpers for the mesh modules: hex, concat, compare, and strict
 * RFC 4648 base64 (used by the BLE link and the signal codec).
 *
 * Kept local rather than imported from @uuaid/pillar-client so the mesh core
 * depends on nothing but @noble/hashes. No Buffer, no Node: this package runs
 * in browsers and in the Capacitor WebView.
 */
export function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
        out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
}
export function concatBytes(...parts) {
    let n = 0;
    for (const p of parts)
        n += p.length;
    const out = new Uint8Array(n);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}
/**
 * Lexicographic byte comparison (shorter prefix sorts first). HELLO duplicate
 * resolution depends on both ends ordering nonces identically, so this must
 * be a plain unsigned byte order with no locale or string conversion.
 */
export function compareBytes(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
        if (a[i] !== b[i])
            return a[i] - b[i];
    }
    return a.length - b.length;
}
export function equalBytes(a, b) {
    return a.length === b.length && compareBytes(a, b) === 0;
}
// ─── base64 (RFC 4648), browser-safe ────────────────────────────────────────
const STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function reverseTable(alphabet) {
    const t = new Int8Array(128).fill(-1);
    for (let i = 0; i < 64; i++)
        t[alphabet.charCodeAt(i)] = i;
    return t;
}
const STD_REVERSE = reverseTable(STD_ALPHABET);
const URL_REVERSE = reverseTable(URL_ALPHABET);
/** Thrown by `base64Decode`. */
export class Base64Error extends Error {
    constructor(detail) {
        super(`pillar-mesh base64: ${detail}`);
        this.name = "Base64Error";
    }
}
export function base64Encode(bytes, variant = "std") {
    const a = variant === "url" ? URL_ALPHABET : STD_ALPHABET;
    let out = "";
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += a[n >>> 18] + a[(n >>> 12) & 63] + a[(n >>> 6) & 63] + a[n & 63];
    }
    const rest = bytes.length - i;
    if (rest === 1) {
        const n = bytes[i] << 16;
        out += a[n >>> 18] + a[(n >>> 12) & 63];
        if (variant === "std")
            out += "==";
    }
    else if (rest === 2) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out += a[n >>> 18] + a[(n >>> 12) & 63] + a[(n >>> 6) & 63];
        if (variant === "std")
            out += "=";
    }
    return out;
}
/**
 * Strict decode: only the variant's alphabet, no whitespace, no impossible
 * length, and canonical (the unused low bits of the last character must be
 * zero), so every byte string has exactly one accepted encoding. "std"
 * accepts input with or without padding (padding only when the length is a
 * multiple of 4); "url" refuses padding.
 */
export function base64Decode(s, variant = "std") {
    if (typeof s !== "string")
        throw new Base64Error("not a string");
    const rev = variant === "url" ? URL_REVERSE : STD_REVERSE;
    let len = s.length;
    if (variant === "std" && len > 0 && len % 4 === 0 && s.charCodeAt(len - 1) === 61) {
        len--;
        if (s.charCodeAt(len - 1) === 61)
            len--;
    }
    if (len % 4 === 1)
        throw new Base64Error(`impossible length ${s.length}`);
    const out = new Uint8Array(Math.floor((len * 3) / 4));
    let o = 0;
    let acc = 0;
    let bits = 0;
    for (let i = 0; i < len; i++) {
        const code = s.charCodeAt(i);
        const v = code < 128 ? rev[code] : -1;
        if (v < 0)
            throw new Base64Error(`invalid character at ${i}`);
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (acc >>> bits) & 0xff;
        }
        acc &= (1 << bits) - 1;
    }
    if (acc !== 0)
        throw new Base64Error("non-canonical trailing bits");
    return out;
}
