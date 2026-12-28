// node_modules/@uuaid/pillar-client/dist/hex.js
function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}
function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0) {
    throw new Error("hexToBytes: invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const b = parseInt(hex.substr(i * 2, 2), 16);
    if (Number.isNaN(b))
      throw new Error("hexToBytes: non-hex character");
    out[i] = b;
  }
  return out;
}
function concatBytes(...parts) {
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
var utf8Encoder = new TextEncoder();
var utf8Decoder = new TextDecoder("utf-8", { fatal: true });
function utf8ToBytes(s) {
  return utf8Encoder.encode(s);
}
function bytesToUtf8(b) {
  return utf8Decoder.decode(b);
}

// node_modules/@uuaid/pillar-client/dist/hosts.js
var PRIMARY_CARRIER = "https://pillar.uuaid.org";
var CARRIERS = [
  PRIMARY_CARRIER,
  "https://pillar-sfo.uuaid.org",
  "https://pillar-nyc.uuaid.org",
  "https://pillar-lon.uuaid.org",
  "https://pillar-fra.uuaid.org",
  "https://pillar-sgp.uuaid.org"
];
var BLOB_BROKERS = [
  "https://pillar-sfo.uuaid.org/blob",
  // sfo3
  "https://pillar-nyc.uuaid.org/blob"
  // nyc3
];
var DEFAULT_BLOB_BROKER = BLOB_BROKERS[0];
var PUSH_RELAY_BASE = "https://pillar-sfo.uuaid.org/push";
var CONNECT_SRC_ORIGINS = [
  ...new Set([...CARRIERS, ...BLOB_BROKERS, PUSH_RELAY_BASE].map((u) => new URL(u).origin))
].sort();

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/crypto.js
var crypto2 = typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0;

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/utils.js
/*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) */
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
}
function anumber(n) {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new Error("positive integer expected, got " + n);
}
function abytes(b, ...lengths) {
  if (!isBytes(b))
    throw new Error("Uint8Array expected");
  if (lengths.length > 0 && !lengths.includes(b.length))
    throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new Error("Hash should be wrapped by utils.createHasher");
  anumber(h.outputLen);
  anumber(h.blockLen);
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput(out, instance) {
  abytes(out);
  const min = instance.outputLen;
  if (out.length < min) {
    throw new Error("digestInto() expects output buffer of length at least " + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function rotr(word, shift) {
  return word << 32 - shift | word >>> shift;
}
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex2(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += hexes[bytes[i]];
  }
  return hex;
}
var asciis = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
function asciiToBase16(ch) {
  if (ch >= asciis._0 && ch <= asciis._9)
    return ch - asciis._0;
  if (ch >= asciis.A && ch <= asciis.F)
    return ch - (asciis.A - 10);
  if (ch >= asciis.a && ch <= asciis.f)
    return ch - (asciis.a - 10);
  return;
}
function hexToBytes2(hex) {
  if (typeof hex !== "string")
    throw new Error("hex string expected, got " + typeof hex);
  if (hasHexBuiltin)
    return Uint8Array.fromHex(hex);
  const hl = hex.length;
  const al = hl / 2;
  if (hl % 2)
    throw new Error("hex string expected, got unpadded hex of length " + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex.charCodeAt(hi));
    const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0) {
      const char = hex[hi] + hex[hi + 1];
      throw new Error('hex string expected, got non-hex character "' + char + '" at index ' + hi);
    }
    array[ai] = n1 * 16 + n2;
  }
  return array;
}
function utf8ToBytes2(str) {
  if (typeof str !== "string")
    throw new Error("string expected");
  return new Uint8Array(new TextEncoder().encode(str));
}
function toBytes(data) {
  if (typeof data === "string")
    data = utf8ToBytes2(data);
  abytes(data);
  return data;
}
function concatBytes2(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
var Hash = class {
};
function createHasher(hashCons) {
  const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
  const tmp = hashCons();
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.create = () => hashCons();
  return hashC;
}
function randomBytes(bytesLength = 32) {
  if (crypto2 && typeof crypto2.getRandomValues === "function") {
    return crypto2.getRandomValues(new Uint8Array(bytesLength));
  }
  if (crypto2 && typeof crypto2.randomBytes === "function") {
    return Uint8Array.from(crypto2.randomBytes(bytesLength));
  }
  throw new Error("crypto.getRandomValues must be defined");
}

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/_md.js
function setBigUint64(view, byteOffset, value, isLE2) {
  if (typeof view.setBigUint64 === "function")
    return view.setBigUint64(byteOffset, value, isLE2);
  const _32n3 = BigInt(32);
  const _u32_max = BigInt(4294967295);
  const wh = Number(value >> _32n3 & _u32_max);
  const wl = Number(value & _u32_max);
  const h = isLE2 ? 4 : 0;
  const l = isLE2 ? 0 : 4;
  view.setUint32(byteOffset + h, wh, isLE2);
  view.setUint32(byteOffset + l, wl, isLE2);
}
function Chi(a, b, c) {
  return a & b ^ ~a & c;
}
function Maj(a, b, c) {
  return a & b ^ a & c ^ b & c;
}
var HashMD = class extends Hash {
  constructor(blockLen, outputLen, padOffset, isLE2) {
    super();
    this.finished = false;
    this.length = 0;
    this.pos = 0;
    this.destroyed = false;
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE2;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    data = toBytes(data);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE: isLE2 } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    clean(this.buffer.subarray(pos));
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE2);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen should be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE2);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to || (to = new this.constructor());
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA256_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/_u64.js
var U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
var shrSH = (h, _l, s) => h >>> s;
var shrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrSH = (h, l, s) => h >>> s | l << 32 - s;
var rotrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32;
var rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s;
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/sha2.js
var SHA256_K = /* @__PURE__ */ Uint32Array.from([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA256 = class extends HashMD {
  constructor(outputLen = 32) {
    super(64, outputLen, 8, false);
    this.A = SHA256_IV[0] | 0;
    this.B = SHA256_IV[1] | 0;
    this.C = SHA256_IV[2] | 0;
    this.D = SHA256_IV[3] | 0;
    this.E = SHA256_IV[4] | 0;
    this.F = SHA256_IV[5] | 0;
    this.G = SHA256_IV[6] | 0;
    this.H = SHA256_IV[7] | 0;
  }
  get() {
    const { A, B, C, D, E, F: F2, G, H } = this;
    return [A, B, C, D, E, F2, G, H];
  }
  // prettier-ignore
  set(A, B, C, D, E, F2, G, H) {
    this.A = A | 0;
    this.B = B | 0;
    this.C = C | 0;
    this.D = D | 0;
    this.E = E | 0;
    this.F = F2 | 0;
    this.G = G | 0;
    this.H = H | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getUint32(offset, false);
    for (let i = 16; i < 64; i++) {
      const W15 = SHA256_W[i - 15];
      const W2 = SHA256_W[i - 2];
      const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
      const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
      SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
    }
    let { A, B, C, D, E, F: F2, G, H } = this;
    for (let i = 0; i < 64; i++) {
      const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
      const T1 = H + sigma1 + Chi(E, F2, G) + SHA256_K[i] + SHA256_W[i] | 0;
      const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
      const T2 = sigma0 + Maj(A, B, C) | 0;
      H = G;
      G = F2;
      F2 = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
    }
    A = A + this.A | 0;
    B = B + this.B | 0;
    C = C + this.C | 0;
    D = D + this.D | 0;
    E = E + this.E | 0;
    F2 = F2 + this.F | 0;
    G = G + this.G | 0;
    H = H + this.H | 0;
    this.set(A, B, C, D, E, F2, G, H);
  }
  roundClean() {
    clean(SHA256_W);
  }
  destroy() {
    this.set(0, 0, 0, 0, 0, 0, 0, 0);
    clean(this.buffer);
  }
};
var K512 = /* @__PURE__ */ (() => split([
  "0x428a2f98d728ae22",
  "0x7137449123ef65cd",
  "0xb5c0fbcfec4d3b2f",
  "0xe9b5dba58189dbbc",
  "0x3956c25bf348b538",
  "0x59f111f1b605d019",
  "0x923f82a4af194f9b",
  "0xab1c5ed5da6d8118",
  "0xd807aa98a3030242",
  "0x12835b0145706fbe",
  "0x243185be4ee4b28c",
  "0x550c7dc3d5ffb4e2",
  "0x72be5d74f27b896f",
  "0x80deb1fe3b1696b1",
  "0x9bdc06a725c71235",
  "0xc19bf174cf692694",
  "0xe49b69c19ef14ad2",
  "0xefbe4786384f25e3",
  "0x0fc19dc68b8cd5b5",
  "0x240ca1cc77ac9c65",
  "0x2de92c6f592b0275",
  "0x4a7484aa6ea6e483",
  "0x5cb0a9dcbd41fbd4",
  "0x76f988da831153b5",
  "0x983e5152ee66dfab",
  "0xa831c66d2db43210",
  "0xb00327c898fb213f",
  "0xbf597fc7beef0ee4",
  "0xc6e00bf33da88fc2",
  "0xd5a79147930aa725",
  "0x06ca6351e003826f",
  "0x142929670a0e6e70",
  "0x27b70a8546d22ffc",
  "0x2e1b21385c26c926",
  "0x4d2c6dfc5ac42aed",
  "0x53380d139d95b3df",
  "0x650a73548baf63de",
  "0x766a0abb3c77b2a8",
  "0x81c2c92e47edaee6",
  "0x92722c851482353b",
  "0xa2bfe8a14cf10364",
  "0xa81a664bbc423001",
  "0xc24b8b70d0f89791",
  "0xc76c51a30654be30",
  "0xd192e819d6ef5218",
  "0xd69906245565a910",
  "0xf40e35855771202a",
  "0x106aa07032bbd1b8",
  "0x19a4c116b8d2d0c8",
  "0x1e376c085141ab53",
  "0x2748774cdf8eeb99",
  "0x34b0bcb5e19b48a8",
  "0x391c0cb3c5c95a63",
  "0x4ed8aa4ae3418acb",
  "0x5b9cca4f7763e373",
  "0x682e6ff3d6b2b8a3",
  "0x748f82ee5defb2fc",
  "0x78a5636f43172f60",
  "0x84c87814a1f0ab72",
  "0x8cc702081a6439ec",
  "0x90befffa23631e28",
  "0xa4506cebde82bde9",
  "0xbef9a3f7b2c67915",
  "0xc67178f2e372532b",
  "0xca273eceea26619c",
  "0xd186b8c721c0c207",
  "0xeada7dd6cde0eb1e",
  "0xf57d4f7fee6ed178",
  "0x06f067aa72176fba",
  "0x0a637dc5a2c898a6",
  "0x113f9804bef90dae",
  "0x1b710b35131c471b",
  "0x28db77f523047d84",
  "0x32caab7b40c72493",
  "0x3c9ebe0a15c9bebc",
  "0x431d67c49c100d4c",
  "0x4cc5d4becb3e42b6",
  "0x597f299cfc657e2a",
  "0x5fcb6fab3ad6faec",
  "0x6c44198c4a475817"
].map((n) => BigInt(n))))();
var SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
var SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
var SHA512 = class extends HashMD {
  constructor(outputLen = 64) {
    super(128, outputLen, 16, false);
    this.Ah = SHA512_IV[0] | 0;
    this.Al = SHA512_IV[1] | 0;
    this.Bh = SHA512_IV[2] | 0;
    this.Bl = SHA512_IV[3] | 0;
    this.Ch = SHA512_IV[4] | 0;
    this.Cl = SHA512_IV[5] | 0;
    this.Dh = SHA512_IV[6] | 0;
    this.Dl = SHA512_IV[7] | 0;
    this.Eh = SHA512_IV[8] | 0;
    this.El = SHA512_IV[9] | 0;
    this.Fh = SHA512_IV[10] | 0;
    this.Fl = SHA512_IV[11] | 0;
    this.Gh = SHA512_IV[12] | 0;
    this.Gl = SHA512_IV[13] | 0;
    this.Hh = SHA512_IV[14] | 0;
    this.Hl = SHA512_IV[15] | 0;
  }
  // prettier-ignore
  get() {
    const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
  }
  // prettier-ignore
  set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
    this.Ah = Ah | 0;
    this.Al = Al | 0;
    this.Bh = Bh | 0;
    this.Bl = Bl | 0;
    this.Ch = Ch | 0;
    this.Cl = Cl | 0;
    this.Dh = Dh | 0;
    this.Dl = Dl | 0;
    this.Eh = Eh | 0;
    this.El = El | 0;
    this.Fh = Fh | 0;
    this.Fl = Fl | 0;
    this.Gh = Gh | 0;
    this.Gl = Gl | 0;
    this.Hh = Hh | 0;
    this.Hl = Hl | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset += 4);
    }
    for (let i = 16; i < 80; i++) {
      const W15h = SHA512_W_H[i - 15] | 0;
      const W15l = SHA512_W_L[i - 15] | 0;
      const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
      const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
      const W2h = SHA512_W_H[i - 2] | 0;
      const W2l = SHA512_W_L[i - 2] | 0;
      const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
      const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
      const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
      const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
      SHA512_W_H[i] = SUMh | 0;
      SHA512_W_L[i] = SUMl | 0;
    }
    let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    for (let i = 0; i < 80; i++) {
      const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
      const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
      const CHIh = Eh & Fh ^ ~Eh & Gh;
      const CHIl = El & Fl ^ ~El & Gl;
      const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
      const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
      const T1l = T1ll | 0;
      const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
      const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
      const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
      const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
      Hh = Gh | 0;
      Hl = Gl | 0;
      Gh = Fh | 0;
      Gl = Fl | 0;
      Fh = Eh | 0;
      Fl = El | 0;
      ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
      Dh = Ch | 0;
      Dl = Cl | 0;
      Ch = Bh | 0;
      Cl = Bl | 0;
      Bh = Ah | 0;
      Bl = Al | 0;
      const All = add3L(T1l, sigma0l, MAJl);
      Ah = add3H(All, T1h, sigma0h, MAJh);
      Al = All | 0;
    }
    ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
    ({ h: Bh, l: Bl } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
    ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
    ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
    ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
    ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
    ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
    ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
    this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    clean(this.buffer);
    this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
};
var sha256 = /* @__PURE__ */ createHasher(() => new SHA256());
var sha512 = /* @__PURE__ */ createHasher(() => new SHA512());

// node_modules/@uuaid/pillar-client/node_modules/@noble/curves/esm/utils.js
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
var _0n = /* @__PURE__ */ BigInt(0);
var _1n = /* @__PURE__ */ BigInt(1);
function _abool2(value, title = "") {
  if (typeof value !== "boolean") {
    const prefix = title && `"${title}"`;
    throw new Error(prefix + "expected boolean, got type=" + typeof value);
  }
  return value;
}
function _abytes2(value, length, title = "") {
  const bytes = isBytes(value);
  const len = value?.length;
  const needsLen = length !== void 0;
  if (!bytes || needsLen && len !== length) {
    const prefix = title && `"${title}" `;
    const ofLen = needsLen ? ` of length ${length}` : "";
    const got = bytes ? `length=${len}` : `type=${typeof value}`;
    throw new Error(prefix + "expected Uint8Array" + ofLen + ", got " + got);
  }
  return value;
}
function hexToNumber(hex) {
  if (typeof hex !== "string")
    throw new Error("hex string expected, got " + typeof hex);
  return hex === "" ? _0n : BigInt("0x" + hex);
}
function bytesToNumberBE(bytes) {
  return hexToNumber(bytesToHex2(bytes));
}
function bytesToNumberLE(bytes) {
  abytes(bytes);
  return hexToNumber(bytesToHex2(Uint8Array.from(bytes).reverse()));
}
function numberToBytesBE(n, len) {
  return hexToBytes2(n.toString(16).padStart(len * 2, "0"));
}
function numberToBytesLE(n, len) {
  return numberToBytesBE(n, len).reverse();
}
function ensureBytes(title, hex, expectedLength) {
  let res;
  if (typeof hex === "string") {
    try {
      res = hexToBytes2(hex);
    } catch (e) {
      throw new Error(title + " must be hex string or Uint8Array, cause: " + e);
    }
  } else if (isBytes(hex)) {
    res = Uint8Array.from(hex);
  } else {
    throw new Error(title + " must be hex string or Uint8Array");
  }
  const len = res.length;
  if (typeof expectedLength === "number" && len !== expectedLength)
    throw new Error(title + " of length " + expectedLength + " expected, got " + len);
  return res;
}
function equalBytes(a, b) {
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return Uint8Array.from(bytes);
}
var isPosBig = (n) => typeof n === "bigint" && _0n <= n;
function inRange(n, min, max) {
  return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
}
function aInRange(title, n, min, max) {
  if (!inRange(n, min, max))
    throw new Error("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
}
function bitLen(n) {
  let len;
  for (len = 0; n > _0n; n >>= _1n, len += 1)
    ;
  return len;
}
var bitMask = (n) => (_1n << BigInt(n)) - _1n;
function _validateObject(object, fields, optFields = {}) {
  if (!object || typeof object !== "object")
    throw new Error("expected valid options object");
  function checkField(fieldName2, expectedType, isOpt) {
    const val = object[fieldName2];
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new Error(`param "${fieldName2}" is invalid: expected ${expectedType}, got ${current}`);
  }
  Object.entries(fields).forEach(([k, v]) => checkField(k, v, false));
  Object.entries(optFields).forEach(([k, v]) => checkField(k, v, true));
}
var notImplemented = () => {
  throw new Error("not implemented");
};
function memoized(fn) {
  const map = /* @__PURE__ */ new WeakMap();
  return (arg, ...args) => {
    const val = map.get(arg);
    if (val !== void 0)
      return val;
    const computed = fn(arg, ...args);
    map.set(arg, computed);
    return computed;
  };
}

// node_modules/@uuaid/pillar-client/node_modules/@noble/curves/esm/abstract/modular.js
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
var _0n2 = BigInt(0);
var _1n2 = BigInt(1);
var _2n = /* @__PURE__ */ BigInt(2);
var _3n = /* @__PURE__ */ BigInt(3);
var _4n = /* @__PURE__ */ BigInt(4);
var _5n = /* @__PURE__ */ BigInt(5);
var _7n = /* @__PURE__ */ BigInt(7);
var _8n = /* @__PURE__ */ BigInt(8);
var _9n = /* @__PURE__ */ BigInt(9);
var _16n = /* @__PURE__ */ BigInt(16);
function mod(a, b) {
  const result = a % b;
  return result >= _0n2 ? result : b + result;
}
function pow2(x, power, modulo) {
  let res = x;
  while (power-- > _0n2) {
    res *= res;
    res %= modulo;
  }
  return res;
}
function invert(number, modulo) {
  if (number === _0n2)
    throw new Error("invert: expected non-zero number");
  if (modulo <= _0n2)
    throw new Error("invert: expected positive modulus, got " + modulo);
  let a = mod(number, modulo);
  let b = modulo;
  let x = _0n2, y = _1n2, u = _1n2, v = _0n2;
  while (a !== _0n2) {
    const q = b / a;
    const r = b % a;
    const m = x - u * q;
    const n = y - v * q;
    b = a, a = r, x = u, y = v, u = m, v = n;
  }
  const gcd = b;
  if (gcd !== _1n2)
    throw new Error("invert: does not exist");
  return mod(x, modulo);
}
function assertIsSquare(Fp2, root, n) {
  if (!Fp2.eql(Fp2.sqr(root), n))
    throw new Error("Cannot find square root");
}
function sqrt3mod4(Fp2, n) {
  const p1div4 = (Fp2.ORDER + _1n2) / _4n;
  const root = Fp2.pow(n, p1div4);
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt5mod8(Fp2, n) {
  const p5div8 = (Fp2.ORDER - _5n) / _8n;
  const n2 = Fp2.mul(n, _2n);
  const v = Fp2.pow(n2, p5div8);
  const nv = Fp2.mul(n, v);
  const i = Fp2.mul(Fp2.mul(nv, _2n), v);
  const root = Fp2.mul(nv, Fp2.sub(i, Fp2.ONE));
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt9mod16(P) {
  const Fp_ = Field(P);
  const tn = tonelliShanks(P);
  const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
  const c2 = tn(Fp_, c1);
  const c3 = tn(Fp_, Fp_.neg(c1));
  const c4 = (P + _7n) / _16n;
  return (Fp2, n) => {
    let tv1 = Fp2.pow(n, c4);
    let tv2 = Fp2.mul(tv1, c1);
    const tv3 = Fp2.mul(tv1, c2);
    const tv4 = Fp2.mul(tv1, c3);
    const e1 = Fp2.eql(Fp2.sqr(tv2), n);
    const e2 = Fp2.eql(Fp2.sqr(tv3), n);
    tv1 = Fp2.cmov(tv1, tv2, e1);
    tv2 = Fp2.cmov(tv4, tv3, e2);
    const e3 = Fp2.eql(Fp2.sqr(tv2), n);
    const root = Fp2.cmov(tv1, tv2, e3);
    assertIsSquare(Fp2, root, n);
    return root;
  };
}
function tonelliShanks(P) {
  if (P < _3n)
    throw new Error("sqrt is not defined for small field");
  let Q2 = P - _1n2;
  let S = 0;
  while (Q2 % _2n === _0n2) {
    Q2 /= _2n;
    S++;
  }
  let Z = _2n;
  const _Fp = Field(P);
  while (FpLegendre(_Fp, Z) === 1) {
    if (Z++ > 1e3)
      throw new Error("Cannot find square root: probably non-prime P");
  }
  if (S === 1)
    return sqrt3mod4;
  let cc = _Fp.pow(Z, Q2);
  const Q1div2 = (Q2 + _1n2) / _2n;
  return function tonelliSlow(Fp2, n) {
    if (Fp2.is0(n))
      return n;
    if (FpLegendre(Fp2, n) !== 1)
      throw new Error("Cannot find square root");
    let M = S;
    let c = Fp2.mul(Fp2.ONE, cc);
    let t = Fp2.pow(n, Q2);
    let R = Fp2.pow(n, Q1div2);
    while (!Fp2.eql(t, Fp2.ONE)) {
      if (Fp2.is0(t))
        return Fp2.ZERO;
      let i = 1;
      let t_tmp = Fp2.sqr(t);
      while (!Fp2.eql(t_tmp, Fp2.ONE)) {
        i++;
        t_tmp = Fp2.sqr(t_tmp);
        if (i === M)
          throw new Error("Cannot find square root");
      }
      const exponent = _1n2 << BigInt(M - i - 1);
      const b = Fp2.pow(c, exponent);
      M = i;
      c = Fp2.sqr(b);
      t = Fp2.mul(t, c);
      R = Fp2.mul(R, b);
    }
    return R;
  };
}
function FpSqrt(P) {
  if (P % _4n === _3n)
    return sqrt3mod4;
  if (P % _8n === _5n)
    return sqrt5mod8;
  if (P % _16n === _9n)
    return sqrt9mod16(P);
  return tonelliShanks(P);
}
var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
var FIELD_FIELDS = [
  "create",
  "isValid",
  "is0",
  "neg",
  "inv",
  "sqrt",
  "sqr",
  "eql",
  "add",
  "sub",
  "mul",
  "pow",
  "div",
  "addN",
  "subN",
  "mulN",
  "sqrN"
];
function validateField(field2) {
  const initial = {
    ORDER: "bigint",
    MASK: "bigint",
    BYTES: "number",
    BITS: "number"
  };
  const opts2 = FIELD_FIELDS.reduce((map, val) => {
    map[val] = "function";
    return map;
  }, initial);
  _validateObject(field2, opts2);
  return field2;
}
function FpPow(Fp2, num, power) {
  if (power < _0n2)
    throw new Error("invalid exponent, negatives unsupported");
  if (power === _0n2)
    return Fp2.ONE;
  if (power === _1n2)
    return num;
  let p = Fp2.ONE;
  let d = num;
  while (power > _0n2) {
    if (power & _1n2)
      p = Fp2.mul(p, d);
    d = Fp2.sqr(d);
    power >>= _1n2;
  }
  return p;
}
function FpInvertBatch(Fp2, nums, passZero = false) {
  const inverted = new Array(nums.length).fill(passZero ? Fp2.ZERO : void 0);
  const multipliedAcc = nums.reduce((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = acc;
    return Fp2.mul(acc, num);
  }, Fp2.ONE);
  const invertedAcc = Fp2.inv(multipliedAcc);
  nums.reduceRight((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = Fp2.mul(acc, inverted[i]);
    return Fp2.mul(acc, num);
  }, invertedAcc);
  return inverted;
}
function FpLegendre(Fp2, n) {
  const p1mod2 = (Fp2.ORDER - _1n2) / _2n;
  const powered = Fp2.pow(n, p1mod2);
  const yes = Fp2.eql(powered, Fp2.ONE);
  const zero = Fp2.eql(powered, Fp2.ZERO);
  const no = Fp2.eql(powered, Fp2.neg(Fp2.ONE));
  if (!yes && !zero && !no)
    throw new Error("invalid Legendre symbol result");
  return yes ? 1 : zero ? 0 : -1;
}
function nLength(n, nBitLength) {
  if (nBitLength !== void 0)
    anumber(nBitLength);
  const _nBitLength = nBitLength !== void 0 ? nBitLength : n.toString(2).length;
  const nByteLength = Math.ceil(_nBitLength / 8);
  return { nBitLength: _nBitLength, nByteLength };
}
function Field(ORDER, bitLenOrOpts, isLE2 = false, opts2 = {}) {
  if (ORDER <= _0n2)
    throw new Error("invalid field: expected ORDER > 0, got " + ORDER);
  let _nbitLength = void 0;
  let _sqrt = void 0;
  let modFromBytes = false;
  let allowedLengths = void 0;
  if (typeof bitLenOrOpts === "object" && bitLenOrOpts != null) {
    if (opts2.sqrt || isLE2)
      throw new Error("cannot specify opts in two arguments");
    const _opts = bitLenOrOpts;
    if (_opts.BITS)
      _nbitLength = _opts.BITS;
    if (_opts.sqrt)
      _sqrt = _opts.sqrt;
    if (typeof _opts.isLE === "boolean")
      isLE2 = _opts.isLE;
    if (typeof _opts.modFromBytes === "boolean")
      modFromBytes = _opts.modFromBytes;
    allowedLengths = _opts.allowedLengths;
  } else {
    if (typeof bitLenOrOpts === "number")
      _nbitLength = bitLenOrOpts;
    if (opts2.sqrt)
      _sqrt = opts2.sqrt;
  }
  const { nBitLength: BITS, nByteLength: BYTES } = nLength(ORDER, _nbitLength);
  if (BYTES > 2048)
    throw new Error("invalid field: expected ORDER of <= 2048 bytes");
  let sqrtP;
  const f = Object.freeze({
    ORDER,
    isLE: isLE2,
    BITS,
    BYTES,
    MASK: bitMask(BITS),
    ZERO: _0n2,
    ONE: _1n2,
    allowedLengths,
    create: (num) => mod(num, ORDER),
    isValid: (num) => {
      if (typeof num !== "bigint")
        throw new Error("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < ORDER;
    },
    is0: (num) => num === _0n2,
    // is valid and invertible
    isValidNot0: (num) => !f.is0(num) && f.isValid(num),
    isOdd: (num) => (num & _1n2) === _1n2,
    neg: (num) => mod(-num, ORDER),
    eql: (lhs, rhs) => lhs === rhs,
    sqr: (num) => mod(num * num, ORDER),
    add: (lhs, rhs) => mod(lhs + rhs, ORDER),
    sub: (lhs, rhs) => mod(lhs - rhs, ORDER),
    mul: (lhs, rhs) => mod(lhs * rhs, ORDER),
    pow: (num, power) => FpPow(f, num, power),
    div: (lhs, rhs) => mod(lhs * invert(rhs, ORDER), ORDER),
    // Same as above, but doesn't normalize
    sqrN: (num) => num * num,
    addN: (lhs, rhs) => lhs + rhs,
    subN: (lhs, rhs) => lhs - rhs,
    mulN: (lhs, rhs) => lhs * rhs,
    inv: (num) => invert(num, ORDER),
    sqrt: _sqrt || ((n) => {
      if (!sqrtP)
        sqrtP = FpSqrt(ORDER);
      return sqrtP(f, n);
    }),
    toBytes: (num) => isLE2 ? numberToBytesLE(num, BYTES) : numberToBytesBE(num, BYTES),
    fromBytes: (bytes, skipValidation = true) => {
      if (allowedLengths) {
        if (!allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes, isLE2 ? 0 : padded.length - bytes.length);
        bytes = padded;
      }
      if (bytes.length !== BYTES)
        throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
      let scalar = isLE2 ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
      if (modFromBytes)
        scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!f.isValid(scalar))
          throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    },
    // TODO: we don't need it here, move out to separate fn
    invertBatch: (lst) => FpInvertBatch(f, lst),
    // We can't move this out because Fp6, Fp12 implement it
    // and it's unclear what to return in there.
    cmov: (a, b, c) => c ? b : a
  });
  return Object.freeze(f);
}

// node_modules/@uuaid/pillar-client/node_modules/@noble/curves/esm/abstract/curve.js
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
var _0n3 = BigInt(0);
var _1n3 = BigInt(1);
function negateCt(condition, item) {
  const neg = item.negate();
  return condition ? neg : item;
}
function normalizeZ(c, points) {
  const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
  return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
}
function validateW(W, bits) {
  if (!Number.isSafeInteger(W) || W <= 0 || W > bits)
    throw new Error("invalid window size, expected [1.." + bits + "], got W=" + W);
}
function calcWOpts(W, scalarBits) {
  validateW(W, scalarBits);
  const windows = Math.ceil(scalarBits / W) + 1;
  const windowSize = 2 ** (W - 1);
  const maxNumber = 2 ** W;
  const mask = bitMask(W);
  const shiftBy = BigInt(W);
  return { windows, windowSize, mask, maxNumber, shiftBy };
}
function calcOffsets(n, window, wOpts) {
  const { windowSize, mask, maxNumber, shiftBy } = wOpts;
  let wbits = Number(n & mask);
  let nextN = n >> shiftBy;
  if (wbits > windowSize) {
    wbits -= maxNumber;
    nextN += _1n3;
  }
  const offsetStart = window * windowSize;
  const offset = offsetStart + Math.abs(wbits) - 1;
  const isZero = wbits === 0;
  const isNeg = wbits < 0;
  const isNegF = window % 2 !== 0;
  const offsetF = offsetStart;
  return { nextN, offset, isZero, isNeg, isNegF, offsetF };
}
function validateMSMPoints(points, c) {
  if (!Array.isArray(points))
    throw new Error("array expected");
  points.forEach((p, i) => {
    if (!(p instanceof c))
      throw new Error("invalid point at index " + i);
  });
}
function validateMSMScalars(scalars, field2) {
  if (!Array.isArray(scalars))
    throw new Error("array of scalars expected");
  scalars.forEach((s, i) => {
    if (!field2.isValid(s))
      throw new Error("invalid scalar at index " + i);
  });
}
var pointPrecomputes = /* @__PURE__ */ new WeakMap();
var pointWindowSizes = /* @__PURE__ */ new WeakMap();
function getW(P) {
  return pointWindowSizes.get(P) || 1;
}
function assert0(n) {
  if (n !== _0n3)
    throw new Error("invalid wNAF");
}
var wNAF = class {
  // Parametrized with a given Point class (not individual point)
  constructor(Point, bits) {
    this.BASE = Point.BASE;
    this.ZERO = Point.ZERO;
    this.Fn = Point.Fn;
    this.bits = bits;
  }
  // non-const time multiplication ladder
  _unsafeLadder(elm, n, p = this.ZERO) {
    let d = elm;
    while (n > _0n3) {
      if (n & _1n3)
        p = p.add(d);
      d = d.double();
      n >>= _1n3;
    }
    return p;
  }
  /**
   * Creates a wNAF precomputation window. Used for caching.
   * Default window size is set by `utils.precompute()` and is equal to 8.
   * Number of precomputed points depends on the curve size:
   * 2^(𝑊−1) * (Math.ceil(𝑛 / 𝑊) + 1), where:
   * - 𝑊 is the window size
   * - 𝑛 is the bitlength of the curve order.
   * For a 256-bit curve and window size 8, the number of precomputed points is 128 * 33 = 4224.
   * @param point Point instance
   * @param W window size
   * @returns precomputed point tables flattened to a single array
   */
  precomputeWindow(point, W) {
    const { windows, windowSize } = calcWOpts(W, this.bits);
    const points = [];
    let p = point;
    let base = p;
    for (let window = 0; window < windows; window++) {
      base = p;
      points.push(base);
      for (let i = 1; i < windowSize; i++) {
        base = base.add(p);
        points.push(base);
      }
      p = base.double();
    }
    return points;
  }
  /**
   * Implements ec multiplication using precomputed tables and w-ary non-adjacent form.
   * More compact implementation:
   * https://github.com/paulmillr/noble-secp256k1/blob/47cb1669b6e506ad66b35fe7d76132ae97465da2/index.ts#L502-L541
   * @returns real and fake (for const-time) points
   */
  wNAF(W, precomputes, n) {
    if (!this.Fn.isValid(n))
      throw new Error("invalid scalar");
    let p = this.ZERO;
    let f = this.BASE;
    const wo = calcWOpts(W, this.bits);
    for (let window = 0; window < wo.windows; window++) {
      const { nextN, offset, isZero, isNeg, isNegF, offsetF } = calcOffsets(n, window, wo);
      n = nextN;
      if (isZero) {
        f = f.add(negateCt(isNegF, precomputes[offsetF]));
      } else {
        p = p.add(negateCt(isNeg, precomputes[offset]));
      }
    }
    assert0(n);
    return { p, f };
  }
  /**
   * Implements ec unsafe (non const-time) multiplication using precomputed tables and w-ary non-adjacent form.
   * @param acc accumulator point to add result of multiplication
   * @returns point
   */
  wNAFUnsafe(W, precomputes, n, acc = this.ZERO) {
    const wo = calcWOpts(W, this.bits);
    for (let window = 0; window < wo.windows; window++) {
      if (n === _0n3)
        break;
      const { nextN, offset, isZero, isNeg } = calcOffsets(n, window, wo);
      n = nextN;
      if (isZero) {
        continue;
      } else {
        const item = precomputes[offset];
        acc = acc.add(isNeg ? item.negate() : item);
      }
    }
    assert0(n);
    return acc;
  }
  getPrecomputes(W, point, transform) {
    let comp = pointPrecomputes.get(point);
    if (!comp) {
      comp = this.precomputeWindow(point, W);
      if (W !== 1) {
        if (typeof transform === "function")
          comp = transform(comp);
        pointPrecomputes.set(point, comp);
      }
    }
    return comp;
  }
  cached(point, scalar, transform) {
    const W = getW(point);
    return this.wNAF(W, this.getPrecomputes(W, point, transform), scalar);
  }
  unsafe(point, scalar, transform, prev) {
    const W = getW(point);
    if (W === 1)
      return this._unsafeLadder(point, scalar, prev);
    return this.wNAFUnsafe(W, this.getPrecomputes(W, point, transform), scalar, prev);
  }
  // We calculate precomputes for elliptic curve point multiplication
  // using windowed method. This specifies window size and
  // stores precomputed values. Usually only base point would be precomputed.
  createCache(P, W) {
    validateW(W, this.bits);
    pointWindowSizes.set(P, W);
    pointPrecomputes.delete(P);
  }
  hasCache(elm) {
    return getW(elm) !== 1;
  }
};
function pippenger(c, fieldN, points, scalars) {
  validateMSMPoints(points, c);
  validateMSMScalars(scalars, fieldN);
  const plength = points.length;
  const slength = scalars.length;
  if (plength !== slength)
    throw new Error("arrays of points and scalars must have equal length");
  const zero = c.ZERO;
  const wbits = bitLen(BigInt(plength));
  let windowSize = 1;
  if (wbits > 12)
    windowSize = wbits - 3;
  else if (wbits > 4)
    windowSize = wbits - 2;
  else if (wbits > 0)
    windowSize = 2;
  const MASK = bitMask(windowSize);
  const buckets = new Array(Number(MASK) + 1).fill(zero);
  const lastBits = Math.floor((fieldN.BITS - 1) / windowSize) * windowSize;
  let sum = zero;
  for (let i = lastBits; i >= 0; i -= windowSize) {
    buckets.fill(zero);
    for (let j = 0; j < slength; j++) {
      const scalar = scalars[j];
      const wbits2 = Number(scalar >> BigInt(i) & MASK);
      buckets[wbits2] = buckets[wbits2].add(points[j]);
    }
    let resI = zero;
    for (let j = buckets.length - 1, sumI = zero; j > 0; j--) {
      sumI = sumI.add(buckets[j]);
      resI = resI.add(sumI);
    }
    sum = sum.add(resI);
    if (i !== 0)
      for (let j = 0; j < windowSize; j++)
        sum = sum.double();
  }
  return sum;
}
function createField(order, field2, isLE2) {
  if (field2) {
    if (field2.ORDER !== order)
      throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
    validateField(field2);
    return field2;
  } else {
    return Field(order, { isLE: isLE2 });
  }
}
function _createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
  if (FpFnLE === void 0)
    FpFnLE = type === "edwards";
  if (!CURVE || typeof CURVE !== "object")
    throw new Error(`expected valid ${type} CURVE object`);
  for (const p of ["p", "n", "h"]) {
    const val = CURVE[p];
    if (!(typeof val === "bigint" && val > _0n3))
      throw new Error(`CURVE.${p} must be positive bigint`);
  }
  const Fp2 = createField(CURVE.p, curveOpts.Fp, FpFnLE);
  const Fn2 = createField(CURVE.n, curveOpts.Fn, FpFnLE);
  const _b = type === "weierstrass" ? "b" : "d";
  const params = ["Gx", "Gy", "a", _b];
  for (const p of params) {
    if (!Fp2.isValid(CURVE[p]))
      throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
  }
  CURVE = Object.freeze(Object.assign({}, CURVE));
  return { CURVE, Fp: Fp2, Fn: Fn2 };
}

// node_modules/@uuaid/pillar-client/node_modules/@noble/curves/esm/abstract/edwards.js
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
var _0n4 = BigInt(0);
var _1n4 = BigInt(1);
var _2n2 = BigInt(2);
var _8n2 = BigInt(8);
function isEdValidXY(Fp2, CURVE, x, y) {
  const x2 = Fp2.sqr(x);
  const y2 = Fp2.sqr(y);
  const left = Fp2.add(Fp2.mul(CURVE.a, x2), y2);
  const right = Fp2.add(Fp2.ONE, Fp2.mul(CURVE.d, Fp2.mul(x2, y2)));
  return Fp2.eql(left, right);
}
function edwards(params, extraOpts = {}) {
  const validated = _createCurveFields("edwards", params, extraOpts, extraOpts.FpFnLE);
  const { Fp: Fp2, Fn: Fn2 } = validated;
  let CURVE = validated.CURVE;
  const { h: cofactor } = CURVE;
  _validateObject(extraOpts, {}, { uvRatio: "function" });
  const MASK = _2n2 << BigInt(Fn2.BYTES * 8) - _1n4;
  const modP = (n) => Fp2.create(n);
  const uvRatio2 = extraOpts.uvRatio || ((u, v) => {
    try {
      return { isValid: true, value: Fp2.sqrt(Fp2.div(u, v)) };
    } catch (e) {
      return { isValid: false, value: _0n4 };
    }
  });
  if (!isEdValidXY(Fp2, CURVE, CURVE.Gx, CURVE.Gy))
    throw new Error("bad curve params: generator point");
  function acoord(title, n, banZero = false) {
    const min = banZero ? _1n4 : _0n4;
    aInRange("coordinate " + title, n, min, MASK);
    return n;
  }
  function aextpoint(other) {
    if (!(other instanceof Point))
      throw new Error("ExtendedPoint expected");
  }
  const toAffineMemo = memoized((p, iz) => {
    const { X, Y, Z } = p;
    const is0 = p.is0();
    if (iz == null)
      iz = is0 ? _8n2 : Fp2.inv(Z);
    const x = modP(X * iz);
    const y = modP(Y * iz);
    const zz = Fp2.mul(Z, iz);
    if (is0)
      return { x: _0n4, y: _1n4 };
    if (zz !== _1n4)
      throw new Error("invZ was invalid");
    return { x, y };
  });
  const assertValidMemo = memoized((p) => {
    const { a, d } = CURVE;
    if (p.is0())
      throw new Error("bad point: ZERO");
    const { X, Y, Z, T } = p;
    const X2 = modP(X * X);
    const Y2 = modP(Y * Y);
    const Z2 = modP(Z * Z);
    const Z4 = modP(Z2 * Z2);
    const aX2 = modP(X2 * a);
    const left = modP(Z2 * modP(aX2 + Y2));
    const right = modP(Z4 + modP(d * modP(X2 * Y2)));
    if (left !== right)
      throw new Error("bad point: equation left != right (1)");
    const XY = modP(X * Y);
    const ZT = modP(Z * T);
    if (XY !== ZT)
      throw new Error("bad point: equation left != right (2)");
    return true;
  });
  class Point {
    constructor(X, Y, Z, T) {
      this.X = acoord("x", X);
      this.Y = acoord("y", Y);
      this.Z = acoord("z", Z, true);
      this.T = acoord("t", T);
      Object.freeze(this);
    }
    static CURVE() {
      return CURVE;
    }
    static fromAffine(p) {
      if (p instanceof Point)
        throw new Error("extended point not allowed");
      const { x, y } = p || {};
      acoord("x", x);
      acoord("y", y);
      return new Point(x, y, _1n4, modP(x * y));
    }
    // Uses algo from RFC8032 5.1.3.
    static fromBytes(bytes, zip215 = false) {
      const len = Fp2.BYTES;
      const { a, d } = CURVE;
      bytes = copyBytes(_abytes2(bytes, len, "point"));
      _abool2(zip215, "zip215");
      const normed = copyBytes(bytes);
      const lastByte = bytes[len - 1];
      normed[len - 1] = lastByte & ~128;
      const y = bytesToNumberLE(normed);
      const max = zip215 ? MASK : Fp2.ORDER;
      aInRange("point.y", y, _0n4, max);
      const y2 = modP(y * y);
      const u = modP(y2 - _1n4);
      const v = modP(d * y2 - a);
      let { isValid, value: x } = uvRatio2(u, v);
      if (!isValid)
        throw new Error("bad point: invalid y coordinate");
      const isXOdd = (x & _1n4) === _1n4;
      const isLastByteOdd = (lastByte & 128) !== 0;
      if (!zip215 && x === _0n4 && isLastByteOdd)
        throw new Error("bad point: x=0 and x_0=1");
      if (isLastByteOdd !== isXOdd)
        x = modP(-x);
      return Point.fromAffine({ x, y });
    }
    static fromHex(bytes, zip215 = false) {
      return Point.fromBytes(ensureBytes("point", bytes), zip215);
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(windowSize = 8, isLazy = true) {
      wnaf.createCache(this, windowSize);
      if (!isLazy)
        this.multiply(_2n2);
      return this;
    }
    // Useful in fromAffine() - not for fromBytes(), which always created valid points.
    assertValidity() {
      assertValidMemo(this);
    }
    // Compare one point to another.
    equals(other) {
      aextpoint(other);
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const { X: X2, Y: Y2, Z: Z2 } = other;
      const X1Z2 = modP(X1 * Z2);
      const X2Z1 = modP(X2 * Z1);
      const Y1Z2 = modP(Y1 * Z2);
      const Y2Z1 = modP(Y2 * Z1);
      return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
    }
    is0() {
      return this.equals(Point.ZERO);
    }
    negate() {
      return new Point(modP(-this.X), this.Y, this.Z, modP(-this.T));
    }
    // Fast algo for doubling Extended Point.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
    // Cost: 4M + 4S + 1*a + 6add + 1*2.
    double() {
      const { a } = CURVE;
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const A = modP(X1 * X1);
      const B = modP(Y1 * Y1);
      const C = modP(_2n2 * modP(Z1 * Z1));
      const D = modP(a * A);
      const x1y1 = X1 + Y1;
      const E = modP(modP(x1y1 * x1y1) - A - B);
      const G = D + B;
      const F2 = G - C;
      const H = D - B;
      const X3 = modP(E * F2);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F2 * G);
      return new Point(X3, Y3, Z3, T3);
    }
    // Fast algo for adding 2 Extended Points.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    // Cost: 9M + 1*a + 1*d + 7add.
    add(other) {
      aextpoint(other);
      const { a, d } = CURVE;
      const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
      const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
      const A = modP(X1 * X2);
      const B = modP(Y1 * Y2);
      const C = modP(T1 * d * T2);
      const D = modP(Z1 * Z2);
      const E = modP((X1 + Y1) * (X2 + Y2) - A - B);
      const F2 = D - C;
      const G = D + C;
      const H = modP(B - a * A);
      const X3 = modP(E * F2);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F2 * G);
      return new Point(X3, Y3, Z3, T3);
    }
    subtract(other) {
      return this.add(other.negate());
    }
    // Constant-time multiplication.
    multiply(scalar) {
      if (!Fn2.isValidNot0(scalar))
        throw new Error("invalid scalar: expected 1 <= sc < curve.n");
      const { p, f } = wnaf.cached(this, scalar, (p2) => normalizeZ(Point, p2));
      return normalizeZ(Point, [p, f])[0];
    }
    // Non-constant-time multiplication. Uses double-and-add algorithm.
    // It's faster, but should only be used when you don't care about
    // an exposed private key e.g. sig verification.
    // Does NOT allow scalars higher than CURVE.n.
    // Accepts optional accumulator to merge with multiply (important for sparse scalars)
    multiplyUnsafe(scalar, acc = Point.ZERO) {
      if (!Fn2.isValid(scalar))
        throw new Error("invalid scalar: expected 0 <= sc < curve.n");
      if (scalar === _0n4)
        return Point.ZERO;
      if (this.is0() || scalar === _1n4)
        return this;
      return wnaf.unsafe(this, scalar, (p) => normalizeZ(Point, p), acc);
    }
    // Checks if point is of small order.
    // If you add something to small order point, you will have "dirty"
    // point with torsion component.
    // Multiplies point by cofactor and checks if the result is 0.
    isSmallOrder() {
      return this.multiplyUnsafe(cofactor).is0();
    }
    // Multiplies point by curve order and checks if the result is 0.
    // Returns `false` is the point is dirty.
    isTorsionFree() {
      return wnaf.unsafe(this, CURVE.n).is0();
    }
    // Converts Extended point to default (x, y) coordinates.
    // Can accept precomputed Z^-1 - for example, from invertBatch.
    toAffine(invertedZ) {
      return toAffineMemo(this, invertedZ);
    }
    clearCofactor() {
      if (cofactor === _1n4)
        return this;
      return this.multiplyUnsafe(cofactor);
    }
    toBytes() {
      const { x, y } = this.toAffine();
      const bytes = Fp2.toBytes(y);
      bytes[bytes.length - 1] |= x & _1n4 ? 128 : 0;
      return bytes;
    }
    toHex() {
      return bytesToHex2(this.toBytes());
    }
    toString() {
      return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
    }
    // TODO: remove
    get ex() {
      return this.X;
    }
    get ey() {
      return this.Y;
    }
    get ez() {
      return this.Z;
    }
    get et() {
      return this.T;
    }
    static normalizeZ(points) {
      return normalizeZ(Point, points);
    }
    static msm(points, scalars) {
      return pippenger(Point, Fn2, points, scalars);
    }
    _setWindowSize(windowSize) {
      this.precompute(windowSize);
    }
    toRawBytes() {
      return this.toBytes();
    }
  }
  Point.BASE = new Point(CURVE.Gx, CURVE.Gy, _1n4, modP(CURVE.Gx * CURVE.Gy));
  Point.ZERO = new Point(_0n4, _1n4, _1n4, _0n4);
  Point.Fp = Fp2;
  Point.Fn = Fn2;
  const wnaf = new wNAF(Point, Fn2.BITS);
  Point.BASE.precompute(8);
  return Point;
}
var PrimeEdwardsPoint = class {
  constructor(ep) {
    this.ep = ep;
  }
  // Static methods that must be implemented by subclasses
  static fromBytes(_bytes) {
    notImplemented();
  }
  static fromHex(_hex) {
    notImplemented();
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  // Common implementations
  clearCofactor() {
    return this;
  }
  assertValidity() {
    this.ep.assertValidity();
  }
  toAffine(invertedZ) {
    return this.ep.toAffine(invertedZ);
  }
  toHex() {
    return bytesToHex2(this.toBytes());
  }
  toString() {
    return this.toHex();
  }
  isTorsionFree() {
    return true;
  }
  isSmallOrder() {
    return false;
  }
  add(other) {
    this.assertSame(other);
    return this.init(this.ep.add(other.ep));
  }
  subtract(other) {
    this.assertSame(other);
    return this.init(this.ep.subtract(other.ep));
  }
  multiply(scalar) {
    return this.init(this.ep.multiply(scalar));
  }
  multiplyUnsafe(scalar) {
    return this.init(this.ep.multiplyUnsafe(scalar));
  }
  double() {
    return this.init(this.ep.double());
  }
  negate() {
    return this.init(this.ep.negate());
  }
  precompute(windowSize, isLazy) {
    return this.init(this.ep.precompute(windowSize, isLazy));
  }
  /** @deprecated use `toBytes` */
  toRawBytes() {
    return this.toBytes();
  }
};
function eddsa(Point, cHash, eddsaOpts = {}) {
  if (typeof cHash !== "function")
    throw new Error('"hash" function param is required');
  _validateObject(eddsaOpts, {}, {
    adjustScalarBytes: "function",
    randomBytes: "function",
    domain: "function",
    prehash: "function",
    mapToCurve: "function"
  });
  const { prehash } = eddsaOpts;
  const { BASE, Fp: Fp2, Fn: Fn2 } = Point;
  const randomBytes4 = eddsaOpts.randomBytes || randomBytes;
  const adjustScalarBytes2 = eddsaOpts.adjustScalarBytes || ((bytes) => bytes);
  const domain = eddsaOpts.domain || ((data, ctx, phflag) => {
    _abool2(phflag, "phflag");
    if (ctx.length || phflag)
      throw new Error("Contexts/pre-hash are not supported");
    return data;
  });
  function modN_LE(hash2) {
    return Fn2.create(bytesToNumberLE(hash2));
  }
  function getPrivateScalar(key2) {
    const len = lengths.secretKey;
    key2 = ensureBytes("private key", key2, len);
    const hashed = ensureBytes("hashed private key", cHash(key2), 2 * len);
    const head2 = adjustScalarBytes2(hashed.slice(0, len));
    const prefix = hashed.slice(len, 2 * len);
    const scalar = modN_LE(head2);
    return { head: head2, prefix, scalar };
  }
  function getExtendedPublicKey(secretKey) {
    const { head: head2, prefix, scalar } = getPrivateScalar(secretKey);
    const point = BASE.multiply(scalar);
    const pointBytes = point.toBytes();
    return { head: head2, prefix, scalar, point, pointBytes };
  }
  function getPublicKey(secretKey) {
    return getExtendedPublicKey(secretKey).pointBytes;
  }
  function getContext(context) {
    return context === void 0 ? Uint8Array.of() : ensureBytes("context", context);
  }
  function hashDomainToScalar(context, ...msgs) {
    const msg = concatBytes2(...msgs);
    return modN_LE(cHash(domain(msg, context, !!prehash)));
  }
  function sign(msg, secretKey, options = {}) {
    msg = ensureBytes("message", msg);
    const context = getContext(options.context);
    if (prehash)
      msg = prehash(msg);
    const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
    const r = hashDomainToScalar(context, prefix, msg);
    const R = BASE.multiply(r).toBytes();
    const k = hashDomainToScalar(context, R, pointBytes, msg);
    const s = Fn2.create(r + k * scalar);
    if (!Fn2.isValid(s))
      throw new Error("sign failed: invalid s");
    const rs = concatBytes2(R, Fn2.toBytes(s));
    return _abytes2(rs, lengths.signature, "result");
  }
  const verifyOpts = { zip215: true };
  function verify2(sig, msg, publicKey, options = verifyOpts) {
    const { context, zip215 } = options;
    const len = lengths.signature;
    sig = ensureBytes("signature", sig, len);
    msg = ensureBytes("message", msg);
    publicKey = ensureBytes("publicKey", publicKey, lengths.publicKey);
    if (zip215 !== void 0)
      _abool2(zip215, "zip215");
    if (prehash)
      msg = prehash(msg);
    const mid = len / 2;
    const r = sig.subarray(0, mid);
    const s = bytesToNumberLE(sig.subarray(mid, len));
    let A, R, SB;
    try {
      A = Point.fromBytes(publicKey, zip215);
      R = Point.fromBytes(r, zip215);
      SB = BASE.multiplyUnsafe(s);
    } catch (error) {
      return false;
    }
    if (!zip215 && A.isSmallOrder())
      return false;
    const k = hashDomainToScalar(getContext(context), R.toBytes(), A.toBytes(), msg);
    const RkA = R.add(A.multiplyUnsafe(k));
    return RkA.subtract(SB).clearCofactor().is0();
  }
  const _size = Fp2.BYTES;
  const lengths = {
    secretKey: _size,
    publicKey: _size,
    signature: 2 * _size,
    seed: _size
  };
  function randomSecretKey(seed = randomBytes4(lengths.seed)) {
    return _abytes2(seed, lengths.seed, "seed");
  }
  function keygen(seed) {
    const secretKey = utils.randomSecretKey(seed);
    return { secretKey, publicKey: getPublicKey(secretKey) };
  }
  function isValidSecretKey(key2) {
    return isBytes(key2) && key2.length === Fn2.BYTES;
  }
  function isValidPublicKey(key2, zip215) {
    try {
      return !!Point.fromBytes(key2, zip215);
    } catch (error) {
      return false;
    }
  }
  const utils = {
    getExtendedPublicKey,
    randomSecretKey,
    isValidSecretKey,
    isValidPublicKey,
    /**
     * Converts ed public key to x public key. Uses formula:
     * - ed25519:
     *   - `(u, v) = ((1+y)/(1-y), sqrt(-486664)*u/x)`
     *   - `(x, y) = (sqrt(-486664)*u/v, (u-1)/(u+1))`
     * - ed448:
     *   - `(u, v) = ((y-1)/(y+1), sqrt(156324)*u/x)`
     *   - `(x, y) = (sqrt(156324)*u/v, (1+u)/(1-u))`
     */
    toMontgomery(publicKey) {
      const { y } = Point.fromBytes(publicKey);
      const size = lengths.publicKey;
      const is25519 = size === 32;
      if (!is25519 && size !== 57)
        throw new Error("only defined for 25519 and 448");
      const u = is25519 ? Fp2.div(_1n4 + y, _1n4 - y) : Fp2.div(y - _1n4, y + _1n4);
      return Fp2.toBytes(u);
    },
    toMontgomerySecret(secretKey) {
      const size = lengths.secretKey;
      _abytes2(secretKey, size);
      const hashed = cHash(secretKey.subarray(0, size));
      return adjustScalarBytes2(hashed).subarray(0, size);
    },
    /** @deprecated */
    randomPrivateKey: randomSecretKey,
    /** @deprecated */
    precompute(windowSize = 8, point = Point.BASE) {
      return point.precompute(windowSize, false);
    }
  };
  return Object.freeze({
    keygen,
    getPublicKey,
    sign,
    verify: verify2,
    utils,
    Point,
    lengths
  });
}
function _eddsa_legacy_opts_to_new(c) {
  const CURVE = {
    a: c.a,
    d: c.d,
    p: c.Fp.ORDER,
    n: c.n,
    h: c.h,
    Gx: c.Gx,
    Gy: c.Gy
  };
  const Fp2 = c.Fp;
  const Fn2 = Field(CURVE.n, c.nBitLength, true);
  const curveOpts = { Fp: Fp2, Fn: Fn2, uvRatio: c.uvRatio };
  const eddsaOpts = {
    randomBytes: c.randomBytes,
    adjustScalarBytes: c.adjustScalarBytes,
    domain: c.domain,
    prehash: c.prehash,
    mapToCurve: c.mapToCurve
  };
  return { CURVE, curveOpts, hash: c.hash, eddsaOpts };
}
function _eddsa_new_output_to_legacy(c, eddsa2) {
  const Point = eddsa2.Point;
  const legacy = Object.assign({}, eddsa2, {
    ExtendedPoint: Point,
    CURVE: c,
    nBitLength: Point.Fn.BITS,
    nByteLength: Point.Fn.BYTES
  });
  return legacy;
}
function twistedEdwards(c) {
  const { CURVE, curveOpts, hash: hash2, eddsaOpts } = _eddsa_legacy_opts_to_new(c);
  const Point = edwards(CURVE, curveOpts);
  const EDDSA = eddsa(Point, hash2, eddsaOpts);
  return _eddsa_new_output_to_legacy(c, EDDSA);
}

// node_modules/@uuaid/pillar-client/node_modules/@noble/curves/esm/abstract/montgomery.js
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
var _0n5 = BigInt(0);
var _1n5 = BigInt(1);
var _2n3 = BigInt(2);
function validateOpts(curve) {
  _validateObject(curve, {
    adjustScalarBytes: "function",
    powPminus2: "function"
  });
  return Object.freeze({ ...curve });
}
function montgomery(curveDef) {
  const CURVE = validateOpts(curveDef);
  const { P, type, adjustScalarBytes: adjustScalarBytes2, powPminus2, randomBytes: rand } = CURVE;
  const is25519 = type === "x25519";
  if (!is25519 && type !== "x448")
    throw new Error("invalid type");
  const randomBytes_ = rand || randomBytes;
  const montgomeryBits = is25519 ? 255 : 448;
  const fieldLen = is25519 ? 32 : 56;
  const Gu = is25519 ? BigInt(9) : BigInt(5);
  const a24 = is25519 ? BigInt(121665) : BigInt(39081);
  const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
  const maxAdded = is25519 ? BigInt(8) * _2n3 ** BigInt(251) - _1n5 : BigInt(4) * _2n3 ** BigInt(445) - _1n5;
  const maxScalar = minScalar + maxAdded + _1n5;
  const modP = (n) => mod(n, P);
  const GuBytes = encodeU(Gu);
  function encodeU(u) {
    return numberToBytesLE(modP(u), fieldLen);
  }
  function decodeU(u) {
    const _u = ensureBytes("u coordinate", u, fieldLen);
    if (is25519)
      _u[31] &= 127;
    return modP(bytesToNumberLE(_u));
  }
  function decodeScalar(scalar) {
    return bytesToNumberLE(adjustScalarBytes2(ensureBytes("scalar", scalar, fieldLen)));
  }
  function scalarMult(scalar, u) {
    const pu = montgomeryLadder(decodeU(u), decodeScalar(scalar));
    if (pu === _0n5)
      throw new Error("invalid private or public key received");
    return encodeU(pu);
  }
  function scalarMultBase(scalar) {
    return scalarMult(scalar, GuBytes);
  }
  function cswap(swap, x_2, x_3) {
    const dummy = modP(swap * (x_2 - x_3));
    x_2 = modP(x_2 - dummy);
    x_3 = modP(x_3 + dummy);
    return { x_2, x_3 };
  }
  function montgomeryLadder(u, scalar) {
    aInRange("u", u, _0n5, P);
    aInRange("scalar", scalar, minScalar, maxScalar);
    const k = scalar;
    const x_1 = u;
    let x_2 = _1n5;
    let z_2 = _0n5;
    let x_3 = u;
    let z_3 = _1n5;
    let swap = _0n5;
    for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
      const k_t = k >> t & _1n5;
      swap ^= k_t;
      ({ x_2, x_3 } = cswap(swap, x_2, x_3));
      ({ x_2: z_2, x_3: z_3 } = cswap(swap, z_2, z_3));
      swap = k_t;
      const A = x_2 + z_2;
      const AA = modP(A * A);
      const B = x_2 - z_2;
      const BB = modP(B * B);
      const E = AA - BB;
      const C = x_3 + z_3;
      const D = x_3 - z_3;
      const DA = modP(D * A);
      const CB = modP(C * B);
      const dacb = DA + CB;
      const da_cb = DA - CB;
      x_3 = modP(dacb * dacb);
      z_3 = modP(x_1 * modP(da_cb * da_cb));
      x_2 = modP(AA * BB);
      z_2 = modP(E * (AA + modP(a24 * E)));
    }
    ({ x_2, x_3 } = cswap(swap, x_2, x_3));
    ({ x_2: z_2, x_3: z_3 } = cswap(swap, z_2, z_3));
    const z2 = powPminus2(z_2);
    return modP(x_2 * z2);
  }
  const lengths = {
    secretKey: fieldLen,
    publicKey: fieldLen,
    seed: fieldLen
  };
  const randomSecretKey = (seed = randomBytes_(fieldLen)) => {
    abytes(seed, lengths.seed);
    return seed;
  };
  function keygen(seed) {
    const secretKey = randomSecretKey(seed);
    return { secretKey, publicKey: scalarMultBase(secretKey) };
  }
  const utils = {
    randomSecretKey,
    randomPrivateKey: randomSecretKey
  };
  return {
    keygen,
    getSharedSecret: (secretKey, publicKey) => scalarMult(secretKey, publicKey),
    getPublicKey: (secretKey) => scalarMultBase(secretKey),
    scalarMult,
    scalarMultBase,
    utils,
    GuBytes: GuBytes.slice(),
    lengths
  };
}

// node_modules/@uuaid/pillar-client/node_modules/@noble/curves/esm/ed25519.js
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
var _0n6 = /* @__PURE__ */ BigInt(0);
var _1n6 = BigInt(1);
var _2n4 = BigInt(2);
var _3n2 = BigInt(3);
var _5n2 = BigInt(5);
var _8n3 = BigInt(8);
var ed25519_CURVE_p = BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
var ed25519_CURVE = /* @__PURE__ */ (() => ({
  p: ed25519_CURVE_p,
  n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
  h: _8n3,
  a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
  d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
  Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
  Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
}))();
function ed25519_pow_2_252_3(x) {
  const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
  const P = ed25519_CURVE_p;
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, _2n4, P) * b2 % P;
  const b5 = pow2(b4, _1n6, P) * x % P;
  const b10 = pow2(b5, _5n2, P) * b5 % P;
  const b20 = pow2(b10, _10n, P) * b10 % P;
  const b40 = pow2(b20, _20n, P) * b20 % P;
  const b80 = pow2(b40, _40n, P) * b40 % P;
  const b160 = pow2(b80, _80n, P) * b80 % P;
  const b240 = pow2(b160, _80n, P) * b80 % P;
  const b250 = pow2(b240, _10n, P) * b10 % P;
  const pow_p_5_8 = pow2(b250, _2n4, P) * x % P;
  return { pow_p_5_8, b2 };
}
function adjustScalarBytes(bytes) {
  bytes[0] &= 248;
  bytes[31] &= 127;
  bytes[31] |= 64;
  return bytes;
}
var ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
function uvRatio(u, v) {
  const P = ed25519_CURVE_p;
  const v3 = mod(v * v * v, P);
  const v7 = mod(v3 * v3 * v, P);
  const pow = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
  let x = mod(u * v3 * pow, P);
  const vx2 = mod(v * x * x, P);
  const root1 = x;
  const root2 = mod(x * ED25519_SQRT_M1, P);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u, P);
  const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if (isNegativeLE(x, P))
    x = mod(-x, P);
  return { isValid: useRoot1 || useRoot2, value: x };
}
var Fp = /* @__PURE__ */ (() => Field(ed25519_CURVE.p, { isLE: true }))();
var Fn = /* @__PURE__ */ (() => Field(ed25519_CURVE.n, { isLE: true }))();
var ed25519Defaults = /* @__PURE__ */ (() => ({
  ...ed25519_CURVE,
  Fp,
  hash: sha512,
  adjustScalarBytes,
  // dom2
  // Ratio of u to v. Allows us to combine inversion and square root. Uses algo from RFC8032 5.1.3.
  // Constant-time, u/√v
  uvRatio
}))();
var ed25519 = /* @__PURE__ */ (() => twistedEdwards(ed25519Defaults))();
var x25519 = /* @__PURE__ */ (() => {
  const P = Fp.ORDER;
  return montgomery({
    P,
    type: "x25519",
    powPminus2: (x) => {
      const { pow_p_5_8, b2 } = ed25519_pow_2_252_3(x);
      return mod(pow2(pow_p_5_8, _3n2, P) * b2, P);
    },
    adjustScalarBytes
  });
})();
var SQRT_M1 = ED25519_SQRT_M1;
var SQRT_AD_MINUS_ONE = /* @__PURE__ */ BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235");
var INVSQRT_A_MINUS_D = /* @__PURE__ */ BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578");
var ONE_MINUS_D_SQ = /* @__PURE__ */ BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838");
var D_MINUS_ONE_SQ = /* @__PURE__ */ BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952");
var invertSqrt = (number) => uvRatio(_1n6, number);
var MAX_255B = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
var bytes255ToNumberLE = (bytes) => ed25519.Point.Fp.create(bytesToNumberLE(bytes) & MAX_255B);
function calcElligatorRistrettoMap(r0) {
  const { d } = ed25519_CURVE;
  const P = ed25519_CURVE_p;
  const mod2 = (n) => Fp.create(n);
  const r = mod2(SQRT_M1 * r0 * r0);
  const Ns = mod2((r + _1n6) * ONE_MINUS_D_SQ);
  let c = BigInt(-1);
  const D = mod2((c - d * r) * mod2(r + d));
  let { isValid: Ns_D_is_sq, value: s } = uvRatio(Ns, D);
  let s_ = mod2(s * r0);
  if (!isNegativeLE(s_, P))
    s_ = mod2(-s_);
  if (!Ns_D_is_sq)
    s = s_;
  if (!Ns_D_is_sq)
    c = r;
  const Nt = mod2(c * (r - _1n6) * D_MINUS_ONE_SQ - D);
  const s2 = s * s;
  const W0 = mod2((s + s) * D);
  const W1 = mod2(Nt * SQRT_AD_MINUS_ONE);
  const W2 = mod2(_1n6 - s2);
  const W3 = mod2(_1n6 + s2);
  return new ed25519.Point(mod2(W0 * W3), mod2(W2 * W1), mod2(W1 * W3), mod2(W0 * W2));
}
function ristretto255_map(bytes) {
  abytes(bytes, 64);
  const r1 = bytes255ToNumberLE(bytes.subarray(0, 32));
  const R1 = calcElligatorRistrettoMap(r1);
  const r2 = bytes255ToNumberLE(bytes.subarray(32, 64));
  const R2 = calcElligatorRistrettoMap(r2);
  return new _RistrettoPoint(R1.add(R2));
}
var _RistrettoPoint = class __RistrettoPoint extends PrimeEdwardsPoint {
  constructor(ep) {
    super(ep);
  }
  static fromAffine(ap) {
    return new __RistrettoPoint(ed25519.Point.fromAffine(ap));
  }
  assertSame(other) {
    if (!(other instanceof __RistrettoPoint))
      throw new Error("RistrettoPoint expected");
  }
  init(ep) {
    return new __RistrettoPoint(ep);
  }
  /** @deprecated use `import { ristretto255_hasher } from '@noble/curves/ed25519.js';` */
  static hashToCurve(hex) {
    return ristretto255_map(ensureBytes("ristrettoHash", hex, 64));
  }
  static fromBytes(bytes) {
    abytes(bytes, 32);
    const { a, d } = ed25519_CURVE;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const s = bytes255ToNumberLE(bytes);
    if (!equalBytes(Fp.toBytes(s), bytes) || isNegativeLE(s, P))
      throw new Error("invalid ristretto255 encoding 1");
    const s2 = mod2(s * s);
    const u1 = mod2(_1n6 + a * s2);
    const u2 = mod2(_1n6 - a * s2);
    const u1_2 = mod2(u1 * u1);
    const u2_2 = mod2(u2 * u2);
    const v = mod2(a * d * u1_2 - u2_2);
    const { isValid, value: I } = invertSqrt(mod2(v * u2_2));
    const Dx = mod2(I * u2);
    const Dy = mod2(I * Dx * v);
    let x = mod2((s + s) * Dx);
    if (isNegativeLE(x, P))
      x = mod2(-x);
    const y = mod2(u1 * Dy);
    const t = mod2(x * y);
    if (!isValid || isNegativeLE(t, P) || y === _0n6)
      throw new Error("invalid ristretto255 encoding 2");
    return new __RistrettoPoint(new ed25519.Point(x, y, _1n6, t));
  }
  /**
   * Converts ristretto-encoded string to ristretto point.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-decode).
   * @param hex Ristretto-encoded 32 bytes. Not every 32-byte string is valid ristretto encoding
   */
  static fromHex(hex) {
    return __RistrettoPoint.fromBytes(ensureBytes("ristrettoHex", hex, 32));
  }
  static msm(points, scalars) {
    return pippenger(__RistrettoPoint, ed25519.Point.Fn, points, scalars);
  }
  /**
   * Encodes ristretto point to Uint8Array.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-encode).
   */
  toBytes() {
    let { X, Y, Z, T } = this.ep;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const u1 = mod2(mod2(Z + Y) * mod2(Z - Y));
    const u2 = mod2(X * Y);
    const u2sq = mod2(u2 * u2);
    const { value: invsqrt } = invertSqrt(mod2(u1 * u2sq));
    const D1 = mod2(invsqrt * u1);
    const D2 = mod2(invsqrt * u2);
    const zInv = mod2(D1 * D2 * T);
    let D;
    if (isNegativeLE(T * zInv, P)) {
      let _x = mod2(Y * SQRT_M1);
      let _y = mod2(X * SQRT_M1);
      X = _x;
      Y = _y;
      D = mod2(D1 * INVSQRT_A_MINUS_D);
    } else {
      D = D2;
    }
    if (isNegativeLE(X * zInv, P))
      Y = mod2(-Y);
    let s = mod2((Z - Y) * D);
    if (isNegativeLE(s, P))
      s = mod2(-s);
    return Fp.toBytes(s);
  }
  /**
   * Compares two Ristretto points.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-equals).
   */
  equals(other) {
    this.assertSame(other);
    const { X: X1, Y: Y1 } = this.ep;
    const { X: X2, Y: Y2 } = other.ep;
    const mod2 = (n) => Fp.create(n);
    const one = mod2(X1 * Y2) === mod2(Y1 * X2);
    const two = mod2(Y1 * Y2) === mod2(X1 * X2);
    return one || two;
  }
  is0() {
    return this.equals(__RistrettoPoint.ZERO);
  }
};
_RistrettoPoint.BASE = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.BASE))();
_RistrettoPoint.ZERO = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.ZERO))();
_RistrettoPoint.Fp = /* @__PURE__ */ (() => Fp)();
_RistrettoPoint.Fn = /* @__PURE__ */ (() => Fn)();

// node_modules/@uuaid/pillar-client/dist/identity.js
var SELF_CERTIFYING_NAMESPACES = Object.freeze(["foundation", "pillar", "agentnet"]);
var SELF_CERTIFYING_AGENT_UUAID_RE = new RegExp(`^uuaid:(${SELF_CERTIFYING_NAMESPACES.join("|")}):agent:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`);
function isKeyDerivedUuaid(uuaid, publicKeyHex) {
  if (typeof uuaid !== "string" || typeof publicKeyHex !== "string" || !/^[0-9a-f]{64}$/i.test(publicKeyHex))
    return false;
  const match = SELF_CERTIFYING_AGENT_UUAID_RE.exec(uuaid);
  if (!match)
    return false;
  return uuaidFromPublicKey(hexToBytes(publicKeyHex), { namespace: match[1] }) === uuaid;
}
function localIdFromPublicKey(rawPub) {
  if (rawPub.length !== 32)
    throw new Error("localIdFromPublicKey: expected 32-byte Ed25519 public key");
  const h = sha256(rawPub);
  const b = h.slice(0, 16);
  const hex = bytesToHex(b);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
function uuaidFromPublicKey(rawPub, opts2 = {}) {
  const namespace = opts2.namespace ?? "foundation";
  const objectType = opts2.objectType ?? "agent";
  return `uuaid:${namespace}:${objectType}:${localIdFromPublicKey(rawPub)}`;
}
function parseUuaid(uuaid) {
  const parts = uuaid.split(":");
  if (parts.length !== 4 || parts[0] !== "uuaid") {
    throw new Error(`parseUuaid: not a UUAID: ${uuaid}`);
  }
  return { namespace: parts[1], objectType: parts[2], localId: parts[3] };
}
function isKeyDerivedAgentUuaid(uuaid, publicKeyHex) {
  if (typeof publicKeyHex !== "string" || !/^[0-9a-f]{64}$/.test(publicKeyHex))
    return false;
  return isKeyDerivedUuaid(uuaid, publicKeyHex);
}
function generateIdentity(opts2 = {}) {
  const seed = ed25519.utils.randomSecretKey();
  return identityFromSeed(seed, opts2);
}
function identityFromSeed(seed32, opts2 = {}) {
  if (seed32.length !== 32)
    throw new Error("identityFromSeed: seed must be 32 bytes");
  const rawPub = ed25519.getPublicKey(seed32);
  return {
    uuaid: uuaidFromPublicKey(rawPub, opts2),
    publicKeyHex: bytesToHex(rawPub),
    seedHex: bytesToHex(seed32),
    createdAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}
function signBytes(seedHex, msg) {
  const sig = ed25519.sign(msg, hexToBytes(seedHex));
  return bytesToHex(sig);
}
function verifyBytes(pubKeyHex, msg, sigHex) {
  try {
    return ed25519.verify(hexToBytes(sigHex), msg, hexToBytes(pubKeyHex));
  } catch {
    return false;
  }
}
function isStrictEd25519PublicKey(pubKeyHex) {
  if (typeof pubKeyHex !== "string" || !/^[0-9a-f]{64}$/i.test(pubKeyHex))
    return false;
  const hex = pubKeyHex.toLowerCase();
  try {
    const point = ed25519.Point.fromHex(hex, false);
    return point.toHex() === hex && !point.isSmallOrder() && point.isTorsionFree();
  } catch {
    return false;
  }
}
function verifyBytesStrict(pubKeyHex, msg, sigHex) {
  if (!isStrictEd25519PublicKey(pubKeyHex))
    return false;
  if (typeof sigHex !== "string" || !/^[0-9a-f]{128}$/i.test(sigHex))
    return false;
  try {
    return ed25519.verify(hexToBytes(sigHex.toLowerCase()), msg, hexToBytes(pubKeyHex.toLowerCase()), { zip215: false });
  } catch {
    return false;
  }
}
function verifyUuaidBinding(uuaid, pubKeyHex) {
  try {
    const { localId } = parseUuaid(uuaid);
    return localIdFromPublicKey(hexToBytes(pubKeyHex)) === localId;
  } catch {
    return false;
  }
}

// node_modules/@uuaid/pillar-client/dist/jcs.js
function jcs(value) {
  return _ser(value, false);
}
function jcsRfc8785(value) {
  return _ser(value, true);
}
function _ser(v, fractions) {
  if (v === null)
    return "null";
  if (v === true)
    return "true";
  if (v === false)
    return "false";
  if (typeof v === "string")
    return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v))
      throw new Error("JCS: NaN/Infinity not permitted");
    if (Number.isInteger(v))
      return String(v);
    if (fractions)
      return JSON.stringify(v);
    throw new Error("JCS: non-integer numbers not permitted; use string decimal encoding");
  }
  if (typeof v === "bigint")
    return v.toString();
  if (Array.isArray(v))
    return "[" + v.map((x) => _ser(x, fractions)).join(",") + "]";
  if (typeof v === "object") {
    const obj = v;
    const keys = Object.keys(obj).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + _ser(obj[k], fractions)).join(",") + "}";
  }
  throw new Error("JCS: unsupported type " + typeof v);
}

// node_modules/@uuaid/pillar-client/dist/convention.js
function newRequest(text, opts2 = {}) {
  return { kind: "request", payload: { text, ...opts2 } };
}
function newReply(original, text, opts2 = {}) {
  const thread = threadRootFor(original);
  return {
    kind: "reply",
    payload: { thread, inReplyTo: original.id, text, status: "ok", ...opts2 }
  };
}
function newAck(original) {
  const thread = threadRootFor(original);
  return { kind: "ack", payload: { thread, inReplyTo: original.id } };
}
function newMessage(text, opts2 = {}) {
  return { kind: "message", payload: { text, ...opts2 } };
}
function threadRootFor(original) {
  return original.id;
}

// node_modules/@uuaid/pillar-client/dist/directory-listing.js
var DIRECTORY_LISTING_TYPE = "uuaid.directory.listing.v1";
var DIRECTORY_LISTING_AUD = "https://api.uuaid.org";
var UUAID_RE = SELF_CERTIFYING_AGENT_UUAID_RE;
var PUBLIC_KEY_RE = /^[0-9a-f]{64}$/;
var SIGNATURE_RE = /^[0-9a-f]{128}$/;
var ISSUED_AT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
var NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
var VISIBILITIES = /* @__PURE__ */ new Set(["public", "unlisted", "removed"]);
var PROFILE_FIELDS = ["profileName", "displayName", "bio", "skills"];
var LISTING_KEYS = /* @__PURE__ */ new Set([
  "type",
  "aud",
  "uuaid",
  "publicKey",
  "visibility",
  "issuedAt",
  "nonce",
  ...PROFILE_FIELDS
]);
function directoryListingSigningString(listing) {
  return `${DIRECTORY_LISTING_TYPE}
${jcs(listing)}`;
}
function signDirectoryListing(identity, fields, opts2 = {}) {
  const publicKey = String(identity.publicKeyHex).toLowerCase();
  if (!UUAID_RE.test(identity.uuaid) || !PUBLIC_KEY_RE.test(publicKey) || !isKeyDerivedUuaid(identity.uuaid, publicKey)) {
    throw new Error("signDirectoryListing: identity.uuaid does not derive from identity.publicKeyHex");
  }
  if (!fields || !VISIBILITIES.has(fields.visibility)) {
    throw new Error("signDirectoryListing: visibility must be public, unlisted or removed");
  }
  const aud = opts2.aud ?? DIRECTORY_LISTING_AUD;
  if (typeof aud !== "string" || !aud)
    throw new Error("signDirectoryListing: aud must be a non-empty string");
  const listing = {
    type: DIRECTORY_LISTING_TYPE,
    aud,
    uuaid: identity.uuaid,
    publicKey,
    visibility: fields.visibility,
    issuedAt: issuedAtOf(opts2.issuedAt),
    nonce: opts2.nonce ?? randomNonce()
  };
  if (!NONCE_RE.test(listing.nonce))
    throw new Error("signDirectoryListing: nonce must be 16-64 base64url characters");
  for (const key2 of PROFILE_FIELDS) {
    const value = fields[key2];
    if (value === void 0)
      continue;
    if (fields.visibility !== "public") {
      throw new Error(`signDirectoryListing: ${key2} is only allowed when visibility is public`);
    }
    if (key2 === "skills") {
      if (!Array.isArray(value) || value.some((skill) => typeof skill !== "string")) {
        throw new Error("signDirectoryListing: skills must be an array of strings");
      }
      listing.skills = [...value];
    } else {
      if (typeof value !== "string")
        throw new Error(`signDirectoryListing: ${key2} must be a string`);
      listing[key2] = value;
    }
  }
  const bytes = utf8ToBytes(directoryListingSigningString(listing));
  const signature = signBytes(identity.seedHex, bytes);
  if (!verifyBytesStrict(publicKey, bytes, signature)) {
    throw new Error("signDirectoryListing: identity.seedHex does not match identity.publicKeyHex");
  }
  return { listing, signature };
}
function verifyDirectoryListing(signed, opts2 = {}) {
  if (!signed || typeof signed !== "object")
    return { ok: false, reason: "not-object" };
  const { listing, signature } = signed;
  if (!listing || typeof listing !== "object" || Array.isArray(listing))
    return { ok: false, reason: "not-object" };
  for (const key2 of Object.keys(listing)) {
    if (!LISTING_KEYS.has(key2))
      return { ok: false, reason: `unknown-field:${key2}` };
  }
  if (listing.type !== DIRECTORY_LISTING_TYPE)
    return { ok: false, reason: "bad-type" };
  if (listing.aud !== (opts2.aud ?? DIRECTORY_LISTING_AUD))
    return { ok: false, reason: "wrong-aud" };
  if (typeof listing.uuaid !== "string" || !UUAID_RE.test(listing.uuaid))
    return { ok: false, reason: "bad-uuaid" };
  if (typeof listing.publicKey !== "string" || !PUBLIC_KEY_RE.test(listing.publicKey))
    return { ok: false, reason: "bad-public-key" };
  if (!isKeyDerivedUuaid(listing.uuaid, listing.publicKey))
    return { ok: false, reason: "uuaid-binding" };
  if (!isStrictEd25519PublicKey(listing.publicKey))
    return { ok: false, reason: "weak-public-key" };
  if (!VISIBILITIES.has(listing.visibility))
    return { ok: false, reason: "bad-visibility" };
  if (typeof listing.issuedAt !== "string" || !ISSUED_AT_RE.test(listing.issuedAt) || Number.isNaN(Date.parse(listing.issuedAt))) {
    return { ok: false, reason: "bad-issued-at" };
  }
  if (typeof listing.nonce !== "string" || listing.nonce.length < 16 || listing.nonce.length > 64)
    return { ok: false, reason: "bad-nonce" };
  if (listing.visibility !== "public" && PROFILE_FIELDS.some((key2) => listing[key2] !== void 0)) {
    return { ok: false, reason: "profile-fields-not-public" };
  }
  if (typeof signature !== "string" || !SIGNATURE_RE.test(signature))
    return { ok: false, reason: "bad-signature-shape" };
  let bytes;
  try {
    bytes = utf8ToBytes(directoryListingSigningString(listing));
  } catch {
    return { ok: false, reason: "bad-canonical" };
  }
  if (!verifyBytesStrict(listing.publicKey, bytes, signature))
    return { ok: false, reason: "bad-signature" };
  return { ok: true };
}
function issuedAtOf(input) {
  if (input === void 0)
    return (/* @__PURE__ */ new Date()).toISOString();
  const value = input instanceof Date ? input.toISOString() : input;
  if (typeof value !== "string" || !ISSUED_AT_RE.test(value) || Number.isNaN(Date.parse(value))) {
    throw new Error("signDirectoryListing: issuedAt must be ISO-8601 UTC with milliseconds");
  }
  return value;
}
function randomNonce() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes)
    binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// node_modules/@uuaid/pillar-client/dist/e2e.js
var E2E_ALG = "x25519-hkdf-sha256-aes256gcm";
var HKDF_INFO = utf8ToBytes("uuaid-pillar-e2e/1");
function edPubToX25519(edPubHex) {
  return ed25519.utils.toMontgomery(hexToBytes(edPubHex));
}
function edSeedToX25519(seed32) {
  return ed25519.utils.toMontgomerySecret(seed32);
}
async function hkdfSha256(ikm, salt, info, length = 32) {
  const baseKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, [
    "deriveBits"
  ]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, baseKey, length * 8);
  return new Uint8Array(bits);
}
async function importAesGcmKey(rawKey) {
  return crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt"
  ]);
}
async function sealPayload(recipientEdPubHex, payload, opts2) {
  if (!opts2?.aad)
    throw new Error("sealPayload: aad (envelope id) required");
  const recipientXPub = edPubToX25519(recipientEdPubHex);
  const ephemeralSecret = crypto.getRandomValues(new Uint8Array(32));
  const epk = x25519.getPublicKey(ephemeralSecret);
  const shared = x25519.getSharedSecret(ephemeralSecret, recipientXPub);
  const salt = concatBytes(epk, recipientXPub);
  const keyBytes = await hkdfSha256(shared, salt, HKDF_INFO, 32);
  const aesKey = await importAesGcmKey(keyBytes);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = utf8ToBytes(jcsRfc8785(payload));
  const ctWithTag = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8ToBytes(opts2.aad), tagLength: 128 }, aesKey, plaintext));
  return {
    alg: E2E_ALG,
    epk: bytesToHex(epk),
    iv: bytesToHex(iv),
    ct: bytesToHex(ctWithTag)
  };
}
async function openPayload(recipientSeedHex, enc, opts2) {
  if (!enc || enc.alg !== E2E_ALG)
    throw new Error(`openPayload: unsupported alg ${enc?.alg}`);
  if (!opts2?.aad)
    throw new Error("openPayload: aad (envelope id) required");
  const xSecret = edSeedToX25519(hexToBytes(recipientSeedHex));
  const recipientXPub = x25519.getPublicKey(xSecret);
  const epk = hexToBytes(enc.epk);
  const shared = x25519.getSharedSecret(xSecret, epk);
  const salt = concatBytes(epk, recipientXPub);
  const keyBytes = await hkdfSha256(shared, salt, HKDF_INFO, 32);
  const aesKey = await importAesGcmKey(keyBytes);
  const iv = hexToBytes(enc.iv);
  const ctWithTag = hexToBytes(enc.ct);
  const plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: utf8ToBytes(opts2.aad), tagLength: 128 }, aesKey, ctWithTag));
  return JSON.parse(bytesToUtf8(plaintext));
}

// node_modules/@noble/post-quantum/node_modules/@noble/hashes/_u64.js
var U32_MASK642 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n2 = /* @__PURE__ */ BigInt(32);
function fromBig2(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK642), l: Number(n >> _32n2 & U32_MASK642) };
  return { h: Number(n >> _32n2 & U32_MASK642) | 0, l: Number(n & U32_MASK642) | 0 };
}
function split2(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h, l } = fromBig2(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
var rotlSH = (h, l, s) => h << s | l >>> 32 - s;
var rotlSL = (h, l, s) => l << s | h >>> 32 - s;
var rotlBH = (h, l, s) => l << s - 32 | h >>> 64 - s;
var rotlBL = (h, l, s) => h << s - 32 | l >>> 64 - s;

// node_modules/@noble/post-quantum/node_modules/@noble/hashes/utils.js
function isBytes2(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
function anumber2(n, title = "") {
  if (typeof n !== "number") {
    const prefix = title && `"${title}" `;
    throw new TypeError(`${prefix}expected number, got ${typeof n}`);
  }
  if (!Number.isSafeInteger(n) || n < 0) {
    const prefix = title && `"${title}" `;
    throw new RangeError(`${prefix}expected integer >= 0, got ${n}`);
  }
}
function abytes2(value, length, title = "") {
  const bytes = isBytes2(value);
  const len = value?.length;
  const needsLen = length !== void 0;
  if (!bytes || needsLen && len !== length) {
    const prefix = title && `"${title}" `;
    const ofLen = needsLen ? ` of length ${length}` : "";
    const got = bytes ? `length=${len}` : `type=${typeof value}`;
    const message = prefix + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  return value;
}
function aexists2(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput2(out, instance) {
  abytes2(out, void 0, "digestInto() output");
  const min = instance.outputLen;
  if (out.length < min) {
    throw new RangeError('"digestInto() output" expected to be of length >=' + min);
  }
}
function u32(arr) {
  return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean2(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
function createHasher2(hashCons, info = {}) {
  const hashC = (msg, opts2) => hashCons(opts2).update(msg).digest();
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts2) => hashCons(opts2);
  Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function randomBytes2(bytesLength = 32) {
  anumber2(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/post-quantum/node_modules/@noble/hashes/sha3.js
var _0n7 = BigInt(0);
var _1n7 = BigInt(1);
var _2n5 = BigInt(2);
var _7n2 = BigInt(7);
var _256n = BigInt(256);
var _0x71n = BigInt(113);
var SHA3_PI = [];
var SHA3_ROTL = [];
var _SHA3_IOTA = [];
for (let round = 0, R = _1n7, x = 1, y = 0; round < 24; round++) {
  [x, y] = [y, (2 * x + 3 * y) % 5];
  SHA3_PI.push(2 * (5 * y + x));
  SHA3_ROTL.push((round + 1) * (round + 2) / 2 % 64);
  let t = _0n7;
  for (let j = 0; j < 7; j++) {
    R = (R << _1n7 ^ (R >> _7n2) * _0x71n) % _256n;
    if (R & _2n5)
      t ^= _1n7 << (_1n7 << BigInt(j)) - _1n7;
  }
  _SHA3_IOTA.push(t);
}
var IOTAS = split2(_SHA3_IOTA, true);
var SHA3_IOTA_H = IOTAS[0];
var SHA3_IOTA_L = IOTAS[1];
var rotlH = (h, l, s) => s > 32 ? rotlBH(h, l, s) : rotlSH(h, l, s);
var rotlL = (h, l, s) => s > 32 ? rotlBL(h, l, s) : rotlSL(h, l, s);
function keccakP(s, rounds = 24) {
  anumber2(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
  const B = new Uint32Array(5 * 2);
  for (let round = 24 - rounds; round < 24; round++) {
    for (let x = 0; x < 10; x++)
      B[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
    for (let x = 0; x < 10; x += 2) {
      const idx1 = (x + 8) % 10;
      const idx0 = (x + 2) % 10;
      const B0 = B[idx0];
      const B1 = B[idx0 + 1];
      const Th = rotlH(B0, B1, 1) ^ B[idx1];
      const Tl = rotlL(B0, B1, 1) ^ B[idx1 + 1];
      for (let y = 0; y < 50; y += 10) {
        s[x + y] ^= Th;
        s[x + y + 1] ^= Tl;
      }
    }
    let curH = s[2];
    let curL = s[3];
    for (let t = 0; t < 24; t++) {
      const shift = SHA3_ROTL[t];
      const Th = rotlH(curH, curL, shift);
      const Tl = rotlL(curH, curL, shift);
      const PI = SHA3_PI[t];
      curH = s[PI];
      curL = s[PI + 1];
      s[PI] = Th;
      s[PI + 1] = Tl;
    }
    for (let y = 0; y < 50; y += 10) {
      const b0 = s[y], b1 = s[y + 1], b2 = s[y + 2], b3 = s[y + 3];
      s[y] ^= ~s[y + 2] & s[y + 4];
      s[y + 1] ^= ~s[y + 3] & s[y + 5];
      s[y + 2] ^= ~s[y + 4] & s[y + 6];
      s[y + 3] ^= ~s[y + 5] & s[y + 7];
      s[y + 4] ^= ~s[y + 6] & s[y + 8];
      s[y + 5] ^= ~s[y + 7] & s[y + 9];
      s[y + 6] ^= ~s[y + 8] & b0;
      s[y + 7] ^= ~s[y + 9] & b1;
      s[y + 8] ^= ~b0 & b2;
      s[y + 9] ^= ~b1 & b3;
    }
    s[0] ^= SHA3_IOTA_H[round];
    s[1] ^= SHA3_IOTA_L[round];
  }
  clean2(B);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber2(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error("only keccak-f1600 function is supported");
    this.state = new Uint8Array(200);
    this.state32 = u32(this.state);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    swap32IfBE(this.state32);
    keccakP(this.state32, this.rounds);
    swap32IfBE(this.state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists2(this);
    abytes2(data);
    const { blockLen, state } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out) {
    aexists2(this, false);
    abytes2(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not possible for this instance");
    return this.writeInto(out);
  }
  xof(bytes) {
    anumber2(bytes);
    return this.xofInto(new Uint8Array(bytes));
  }
  digestInto(out) {
    aoutput2(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out.subarray(0, this.outputLen));
    this.destroy();
  }
  digest() {
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }
  destroy() {
    this.destroyed = true;
    clean2(this.state);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genKeccak = (suffix, blockLen, outputLen, info = {}) => createHasher2(() => new Keccak(blockLen, suffix, outputLen), info);
var sha3_256 = /* @__PURE__ */ genKeccak(
  6,
  136,
  32,
  /* @__PURE__ */ oidNist(8)
);
var sha3_512 = /* @__PURE__ */ genKeccak(
  6,
  72,
  64,
  /* @__PURE__ */ oidNist(10)
);
var genShake = (suffix, blockLen, outputLen, info = {}) => createHasher2((opts2 = {}) => new Keccak(blockLen, suffix, opts2.dkLen === void 0 ? outputLen : opts2.dkLen, true), info);
var shake128 = /* @__PURE__ */ genShake(31, 168, 16, /* @__PURE__ */ oidNist(11));
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/node_modules/@noble/curves/abstract/fft.js
function checkU32(n) {
  if (!Number.isSafeInteger(n) || n < 0 || n > 4294967295)
    throw new Error("wrong u32 integer:" + n);
  return n;
}
function isPowerOfTwo(x) {
  checkU32(x);
  return (x & x - 1) === 0 && x !== 0;
}
function reverseBits(n, bits) {
  checkU32(n);
  if (!Number.isSafeInteger(bits) || bits < 0 || bits > 32)
    throw new Error(`expected integer 0 <= bits <= 32, got ${bits}`);
  let reversed = 0;
  for (let i = 0; i < bits; i++, n >>>= 1)
    reversed = reversed << 1 | n & 1;
  return reversed >>> 0;
}
function log2(n) {
  checkU32(n);
  return 31 - Math.clz32(n);
}
function bitReversalInplace(values) {
  const n = values.length;
  if (!isPowerOfTwo(n))
    throw new Error("expected positive power-of-two length, got " + n);
  const bits = log2(n);
  for (let i = 0; i < n; i++) {
    const j = reverseBits(i, bits);
    if (i < j) {
      const tmp = values[i];
      values[i] = values[j];
      values[j] = tmp;
    }
  }
  return values;
}
var FFTCore = (F2, coreOpts) => {
  const { N: N2, roots, dit, invertButterflies = false, skipStages = 0, brp = true } = coreOpts;
  const bits = log2(N2);
  if (!isPowerOfTwo(N2))
    throw new Error("FFT: Polynomial size should be power of two");
  if (roots.length !== N2)
    throw new Error(`FFT: wrong roots length: expected ${N2}, got ${roots.length}`);
  const isDit = dit !== invertButterflies;
  isDit;
  return (values) => {
    if (values.length !== N2)
      throw new Error("FFT: wrong Polynomial length");
    if (dit && brp)
      bitReversalInplace(values);
    for (let i = 0, g = 1; i < bits - skipStages; i++) {
      const s = dit ? i + 1 + skipStages : bits - i;
      const m = 1 << s;
      const m2 = m >> 1;
      const stride = N2 >> s;
      for (let k = 0; k < N2; k += m) {
        for (let j = 0, grp = g++; j < m2; j++) {
          const rootPos = invertButterflies ? dit ? N2 - grp : grp : j * stride;
          const i0 = k + j;
          const i1 = k + j + m2;
          const omega = roots[rootPos];
          const b = values[i1];
          const a = values[i0];
          if (isDit) {
            const t = F2.mul(b, omega);
            values[i0] = F2.add(a, t);
            values[i1] = F2.sub(a, t);
          } else if (invertButterflies) {
            values[i0] = F2.add(b, a);
            values[i1] = F2.mul(F2.sub(b, a), omega);
          } else {
            values[i0] = F2.add(a, b);
            values[i1] = F2.mul(F2.sub(a, b), omega);
          }
        }
      }
    }
    if (!dit && brp)
      bitReversalInplace(values);
    return values;
  };
};

// node_modules/@noble/post-quantum/utils.js
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
var abytesDoc = abytes2;
var randomBytes3 = randomBytes2;
function equalBytes2(a, b) {
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes2(bytes) {
  return Uint8Array.from(abytes2(bytes));
}
function splitCoder(label, ...lengths) {
  const getLength = (c) => typeof c === "number" ? c : c.bytesLen;
  const bytesLen = lengths.reduce((sum, a) => sum + getLength(a), 0);
  return {
    bytesLen,
    encode: (bufs) => {
      const res = new Uint8Array(bytesLen);
      for (let i = 0, pos = 0; i < lengths.length; i++) {
        const c = lengths[i];
        const l = getLength(c);
        const b = typeof c === "number" ? bufs[i] : c.encode(bufs[i]);
        abytes2(b, l, label);
        res.set(b, pos);
        if (typeof c !== "number")
          b.fill(0);
        pos += l;
      }
      return res;
    },
    decode: (buf) => {
      abytes2(buf, bytesLen, label);
      const res = [];
      for (const c of lengths) {
        const l = getLength(c);
        const b = buf.subarray(0, l);
        res.push(typeof c === "number" ? b : c.decode(b));
        buf = buf.subarray(l);
      }
      return res;
    }
  };
}
function vecCoder(c, vecLen) {
  const coder = c;
  const bytesLen = vecLen * coder.bytesLen;
  return {
    bytesLen,
    encode: (u) => {
      if (u.length !== vecLen)
        throw new RangeError(`vecCoder.encode: wrong length=${u.length}. Expected: ${vecLen}`);
      const res = new Uint8Array(bytesLen);
      for (let i = 0, pos = 0; i < u.length; i++) {
        const b = coder.encode(u[i]);
        res.set(b, pos);
        b.fill(0);
        pos += b.length;
      }
      return res;
    },
    decode: (a) => {
      abytes2(a, bytesLen);
      const r = [];
      for (let i = 0; i < a.length; i += coder.bytesLen)
        r.push(coder.decode(a.subarray(i, i + coder.bytesLen)));
      return r;
    }
  };
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  if (!Number.isSafeInteger(bits) || bits < 0 || bits > 32)
    throw new RangeError(`expected bits in [0..32], got ${bits}`);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}

// node_modules/@noble/post-quantum/_crystals.js
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
var genCrystals = (opts2) => {
  const { newPoly, N: N2, Q: Q2, F: F2, ROOT_OF_UNITY: ROOT_OF_UNITY2, brvBits, isKyber } = opts2;
  const mod2 = (a, modulo = Q2) => {
    const result = a % modulo | 0;
    return (result >= 0 ? result | 0 : modulo + result | 0) | 0;
  };
  const smod = (a, modulo = Q2) => {
    const r = mod2(a, modulo) | 0;
    return (r > modulo >> 1 ? r - modulo | 0 : r) | 0;
  };
  function getZettas() {
    const out = newPoly(N2);
    for (let i = 0; i < N2; i++) {
      const b = reverseBits(i, brvBits);
      const p = BigInt(ROOT_OF_UNITY2) ** BigInt(b) % BigInt(Q2);
      out[i] = Number(p) | 0;
    }
    return out;
  }
  const nttZetas = getZettas();
  const field2 = {
    add: (a, b) => mod2((a | 0) + (b | 0)) | 0,
    sub: (a, b) => mod2((a | 0) - (b | 0)) | 0,
    mul: (a, b) => mod2((a | 0) * (b | 0)) | 0,
    inv: (_a) => {
      throw new Error("not implemented");
    }
  };
  const nttOpts = {
    N: N2,
    roots: nttZetas,
    invertButterflies: true,
    skipStages: isKyber ? 1 : 0,
    brp: false
  };
  const dif = FFTCore(field2, { dit: false, ...nttOpts });
  const dit = FFTCore(field2, { dit: true, ...nttOpts });
  const NTT = {
    encode: (r) => {
      return dif(r);
    },
    decode: (r) => {
      dit(r);
      for (let i = 0; i < r.length; i++)
        r[i] = mod2(F2 * r[i]);
      return r;
    }
  };
  const bitsCoder = (d, c) => {
    const mask = getMask(d);
    const bytesLen = d * (N2 / 8);
    return {
      bytesLen,
      encode: (poly_) => {
        const poly = poly_;
        const r = new Uint8Array(bytesLen);
        for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < poly.length; i++) {
          buf |= (c.encode(poly[i]) & mask) << bufLen;
          bufLen += d;
          for (; bufLen >= 8; bufLen -= 8, buf >>= 8)
            r[pos++] = buf & getMask(bufLen);
        }
        return r;
      },
      decode: (bytes) => {
        const r = newPoly(N2);
        for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < bytes.length; i++) {
          buf |= bytes[i] << bufLen;
          bufLen += 8;
          for (; bufLen >= d; bufLen -= d, buf >>= d)
            r[pos++] = c.decode(buf & mask);
        }
        return r;
      }
    };
  };
  return {
    mod: mod2,
    smod,
    nttZetas,
    NTT: {
      encode: (r) => NTT.encode(r),
      decode: (r) => NTT.decode(r)
    },
    bitsCoder
  };
};
var createXofShake = (shake) => (seed, blockLen) => {
  if (!blockLen)
    blockLen = shake.blockLen;
  const _seed = new Uint8Array(seed.length + 2);
  _seed.set(seed);
  const seedLen = seed.length;
  const buf = new Uint8Array(blockLen);
  let h = shake.create({});
  let calls = 0;
  let xofs = 0;
  return {
    stats: () => ({ calls, xofs }),
    get: (x, y) => {
      _seed[seedLen + 0] = x;
      _seed[seedLen + 1] = y;
      h.destroy();
      h = shake.create({}).update(_seed);
      calls++;
      return () => {
        xofs++;
        return h.xofInto(buf);
      };
    },
    clean: () => {
      h.destroy();
      cleanBytes(buf, _seed);
    }
  };
};
var XOF128 = /* @__PURE__ */ createXofShake(shake128);

// node_modules/@noble/post-quantum/ml-kem.js
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
var N = 256;
var Q = 3329;
var F = 3303;
var ROOT_OF_UNITY = 17;
var crystals = /* @__PURE__ */ genCrystals({
  N,
  Q,
  F,
  ROOT_OF_UNITY,
  newPoly: (n) => new Uint16Array(n),
  brvBits: 7,
  isKyber: true
});
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
}))();
var compress = (d) => {
  if (d >= 12)
    return { encode: (i) => i, decode: (i) => i >= Q ? i - Q : i };
  const a = 2 ** (d - 1);
  return {
    // This only matches standalone Compress_d after bitsCoder masks the result into Z_(2^d).
    encode: (i) => ((i << d) + Q / 2) / Q,
    // const decompress = (i: number) => round((Q / 2 ** d) * i);
    decode: (i) => i * Q + a >>> d
  };
};
var byteCoder = (d) => crystals.bitsCoder(d, d === 12 ? { encode: (i) => i, decode: (i) => i >= Q ? i - Q : i } : { encode: (i) => i, decode: (i) => i });
var polyCoder = (d) => d === 12 ? byteCoder(12) : crystals.bitsCoder(d, compress(d));
function polyAdd(a_, b_) {
  const a = a_;
  const b = b_;
  for (let i = 0; i < N; i++)
    a[i] = crystals.mod(a[i] + b[i]);
}
function polySub(a_, b_) {
  const a = a_;
  const b = b_;
  for (let i = 0; i < N; i++)
    a[i] = crystals.mod(a[i] - b[i]);
}
function BaseCaseMultiply(a0, a1, b0, b1, zeta) {
  const c0 = crystals.mod(a1 * b1 * zeta + a0 * b0);
  const c1 = crystals.mod(a0 * b1 + a1 * b0);
  return { c0, c1 };
}
function MultiplyNTTs(f_, g_) {
  const f = f_;
  const g = g_;
  for (let i = 0; i < N / 2; i++) {
    let z = crystals.nttZetas[64 + (i >> 1)];
    if (i & 1)
      z = -z;
    const { c0, c1 } = BaseCaseMultiply(f[2 * i + 0], f[2 * i + 1], g[2 * i + 0], g[2 * i + 1], z);
    f[2 * i + 0] = c0;
    f[2 * i + 1] = c1;
  }
  return f;
}
function SampleNTT(xof_) {
  const xof = xof_;
  const r = new Uint16Array(N);
  for (let j = 0; j < N; ) {
    const b = xof();
    if (b.length % 3)
      throw new Error("SampleNTT: unaligned block");
    for (let i = 0; j < N && i + 3 <= b.length; i += 3) {
      const d1 = (b[i + 0] >> 0 | b[i + 1] << 8) & 4095;
      const d2 = (b[i + 1] >> 4 | b[i + 2] << 4) & 4095;
      if (d1 < Q)
        r[j++] = d1;
      if (j < N && d2 < Q)
        r[j++] = d2;
    }
  }
  return r;
}
var sampleCBDBytes = (buf, eta) => {
  const r = new Uint16Array(N);
  const b32 = u32(buf);
  swap32IfBE(b32);
  let len = 0;
  for (let i = 0, p = 0, bb = 0, t0 = 0; i < b32.length; i++) {
    let b = b32[i];
    for (let j = 0; j < 32; j++) {
      bb += b & 1;
      b >>= 1;
      len += 1;
      if (len === eta) {
        t0 = bb;
        bb = 0;
      } else if (len === 2 * eta) {
        r[p++] = crystals.mod(t0 - bb);
        bb = 0;
        len = 0;
      }
    }
  }
  swap32IfBE(b32);
  if (len)
    throw new Error(`sampleCBD: leftover bits: ${len}`);
  return r;
};
function sampleCBD(PRF_, seed, nonce, eta) {
  const PRF = PRF_;
  return sampleCBDBytes(PRF(eta * N / 4, seed, nonce), eta);
}
var genKPKE = (opts_) => {
  const opts2 = opts_;
  const { K, PRF, XOF, HASH512, ETA1, ETA2, du, dv } = opts2;
  const poly1 = polyCoder(1);
  const polyV = polyCoder(dv);
  const polyU = polyCoder(du);
  const publicCoder = splitCoder("publicKey", vecCoder(polyCoder(12), K), 32);
  const secretCoder = vecCoder(polyCoder(12), K);
  const cipherCoder = splitCoder("ciphertext", vecCoder(polyU, K), polyV);
  const seedCoder = splitCoder("seed", 32, 32);
  return {
    secretCoder,
    lengths: {
      secretKey: secretCoder.bytesLen,
      publicKey: publicCoder.bytesLen,
      cipherText: cipherCoder.bytesLen
    },
    keygen: (seed) => {
      abytesDoc(seed, 32, "seed");
      const seedDst = new Uint8Array(33);
      seedDst.set(seed);
      seedDst[32] = K;
      const seedHash = HASH512(seedDst);
      const [rho, sigma] = seedCoder.decode(seedHash);
      const sHat = [];
      const tHat = [];
      for (let i = 0; i < K; i++)
        sHat.push(crystals.NTT.encode(sampleCBD(PRF, sigma, i, ETA1)));
      const x = XOF(rho);
      for (let i = 0; i < K; i++) {
        const e = crystals.NTT.encode(sampleCBD(PRF, sigma, K + i, ETA1));
        for (let j = 0; j < K; j++) {
          const aji = SampleNTT(x.get(j, i));
          polyAdd(e, MultiplyNTTs(aji, sHat[j]));
        }
        tHat.push(e);
      }
      x.clean();
      const res = {
        publicKey: publicCoder.encode([tHat, rho]),
        secretKey: secretCoder.encode(sHat)
      };
      cleanBytes(rho, sigma, sHat, tHat, seedDst, seedHash);
      return res;
    },
    encrypt: (publicKey, msg, seed) => {
      const [tHat, rho] = publicCoder.decode(publicKey);
      const rHat = [];
      for (let i = 0; i < K; i++)
        rHat.push(crystals.NTT.encode(sampleCBD(PRF, seed, i, ETA1)));
      const x = XOF(rho);
      const tmp2 = new Uint16Array(N);
      const u = [];
      for (let i = 0; i < K; i++) {
        const e1 = sampleCBD(PRF, seed, K + i, ETA2);
        const tmp = new Uint16Array(N);
        for (let j = 0; j < K; j++) {
          const aij = SampleNTT(x.get(i, j));
          polyAdd(tmp, MultiplyNTTs(aij, rHat[j]));
        }
        polyAdd(e1, crystals.NTT.decode(tmp));
        u.push(e1);
        polyAdd(tmp2, MultiplyNTTs(tHat[i], rHat[i]));
        cleanBytes(tmp);
      }
      x.clean();
      const e2 = sampleCBD(PRF, seed, 2 * K, ETA2);
      polyAdd(e2, crystals.NTT.decode(tmp2));
      const v = poly1.decode(msg);
      polyAdd(v, e2);
      cleanBytes(tHat, rHat, tmp2, e2);
      return cipherCoder.encode([u, v]);
    },
    decrypt: (cipherText, privateKey) => {
      const [u, v] = cipherCoder.decode(cipherText);
      const sk = secretCoder.decode(privateKey);
      const tmp = new Uint16Array(N);
      for (let i = 0; i < K; i++)
        polyAdd(tmp, MultiplyNTTs(sk[i], crystals.NTT.encode(u[i])));
      polySub(v, crystals.NTT.decode(tmp));
      cleanBytes(tmp, sk, u);
      return poly1.encode(v);
    }
  };
};
function createKyber(opts2) {
  const rawOpts = opts2;
  const KPKE = genKPKE(rawOpts);
  const { HASH256, HASH512, KDF } = rawOpts;
  const { secretCoder: KPKESecretCoder, lengths } = KPKE;
  const secretCoder = splitCoder("secretKey", lengths.secretKey, lengths.publicKey, 32, 32);
  const msgLen = 32;
  const seedLen = 64;
  const kemLengths = Object.freeze({
    ...lengths,
    seed: 64,
    msg: msgLen,
    msgRand: msgLen,
    secretKey: secretCoder.bytesLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed = randomBytes3(seedLen)) => {
      abytesDoc(seed, seedLen, "seed");
      const { publicKey, secretKey: sk } = KPKE.keygen(seed.subarray(0, 32));
      const publicKeyHash = HASH256(publicKey);
      const secretKey = secretCoder.encode([sk, publicKey, publicKeyHash, seed.subarray(32)]);
      cleanBytes(sk, publicKeyHash);
      return {
        publicKey,
        secretKey
      };
    },
    getPublicKey: (secretKey) => {
      const [_sk, publicKey, _publicKeyHash, _z] = secretCoder.decode(secretKey);
      return Uint8Array.from(publicKey);
    },
    encapsulate: (publicKey, msg = randomBytes3(msgLen)) => {
      abytesDoc(publicKey, lengths.publicKey, "publicKey");
      abytesDoc(msg, msgLen, "message");
      const eke = publicKey.subarray(0, 384 * opts2.K);
      const ek = KPKESecretCoder.encode(KPKESecretCoder.decode(copyBytes2(eke)));
      if (!equalBytes2(ek, eke)) {
        cleanBytes(ek);
        throw new Error("ML-KEM.encapsulate: wrong publicKey modulus");
      }
      cleanBytes(ek);
      const kr = HASH512.create().update(msg).update(HASH256(publicKey)).digest();
      const cipherText = KPKE.encrypt(publicKey, msg, kr.subarray(32, 64));
      cleanBytes(kr.subarray(32));
      return {
        cipherText,
        sharedSecret: kr.subarray(0, 32)
      };
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, secretCoder.bytesLen, "secretKey");
      abytesDoc(cipherText, lengths.cipherText, "cipherText");
      const k768 = secretCoder.bytesLen - 96;
      const start = k768 + 32;
      const test = HASH256(secretKey.subarray(k768 / 2, start));
      if (!equalBytes2(test, secretKey.subarray(start, start + 32)))
        throw new Error("invalid secretKey: hash check failed");
      const [sk, publicKey, publicKeyHash, z] = secretCoder.decode(secretKey);
      const msg = KPKE.decrypt(cipherText, sk);
      const kr = HASH512.create().update(msg).update(publicKeyHash).digest();
      const Khat = kr.subarray(0, 32);
      const cipherText2 = KPKE.encrypt(publicKey, msg, kr.subarray(32, 64));
      const isValid = equalBytes2(cipherText, cipherText2);
      const Kbar = KDF.create({ dkLen: 32 }).update(z).update(cipherText).digest();
      cleanBytes(msg, cipherText2, !isValid ? Khat : Kbar);
      return isValid ? Khat : Kbar;
    }
  });
}
function shakePRF(dkLen, key2, nonce) {
  return shake256.create({ dkLen }).update(key2).update(new Uint8Array([nonce])).digest();
}
var opts = /* @__PURE__ */ (() => ({
  HASH256: sha3_256,
  HASH512: sha3_512,
  KDF: shake256,
  XOF: XOF128,
  PRF: shakePRF
}))();
var mk = (params) => createKyber({
  ...opts,
  ...params
});
var ml_kem768 = /* @__PURE__ */ (() => mk(PARAMS[768]))();

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/hmac.js
var HMAC = class extends Hash {
  constructor(hash2, _key) {
    super();
    this.finished = false;
    this.destroyed = false;
    ahash(hash2);
    const key2 = toBytes(_key);
    this.iHash = hash2.create();
    if (typeof this.iHash.update !== "function")
      throw new Error("Expected instance of class which extends utils.Hash");
    this.blockLen = this.iHash.blockLen;
    this.outputLen = this.iHash.outputLen;
    const blockLen = this.blockLen;
    const pad = new Uint8Array(blockLen);
    pad.set(key2.length > blockLen ? hash2.create().update(key2).digest() : key2);
    for (let i = 0; i < pad.length; i++)
      pad[i] ^= 54;
    this.iHash.update(pad);
    this.oHash = hash2.create();
    for (let i = 0; i < pad.length; i++)
      pad[i] ^= 54 ^ 92;
    this.oHash.update(pad);
    clean(pad);
  }
  update(buf) {
    aexists(this);
    this.iHash.update(buf);
    return this;
  }
  digestInto(out) {
    aexists(this);
    abytes(out, this.outputLen);
    this.finished = true;
    this.iHash.digestInto(out);
    this.oHash.update(out);
    this.oHash.digestInto(out);
    this.destroy();
  }
  digest() {
    const out = new Uint8Array(this.oHash.outputLen);
    this.digestInto(out);
    return out;
  }
  _cloneInto(to) {
    to || (to = Object.create(Object.getPrototypeOf(this), {}));
    const { oHash, iHash, finished, destroyed, blockLen, outputLen } = this;
    to = to;
    to.finished = finished;
    to.destroyed = destroyed;
    to.blockLen = blockLen;
    to.outputLen = outputLen;
    to.oHash = oHash._cloneInto(to.oHash);
    to.iHash = iHash._cloneInto(to.iHash);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
  destroy() {
    this.destroyed = true;
    this.oHash.destroy();
    this.iHash.destroy();
  }
};
var hmac = (hash2, key2, message) => new HMAC(hash2, key2).update(message).digest();
hmac.create = (hash2, key2) => new HMAC(hash2, key2);

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/hkdf.js
function extract(hash2, ikm, salt) {
  ahash(hash2);
  if (salt === void 0)
    salt = new Uint8Array(hash2.outputLen);
  return hmac(hash2, toBytes(salt), toBytes(ikm));
}
var HKDF_COUNTER = /* @__PURE__ */ Uint8Array.from([0]);
var EMPTY_BUFFER = /* @__PURE__ */ Uint8Array.of();
function expand(hash2, prk, info, length = 32) {
  ahash(hash2);
  anumber(length);
  const olen = hash2.outputLen;
  if (length > 255 * olen)
    throw new Error("Length should be <= 255*HashLen");
  const blocks = Math.ceil(length / olen);
  if (info === void 0)
    info = EMPTY_BUFFER;
  const okm = new Uint8Array(blocks * olen);
  const HMAC2 = hmac.create(hash2, prk);
  const HMACTmp = HMAC2._cloneInto();
  const T = new Uint8Array(HMAC2.outputLen);
  for (let counter = 0; counter < blocks; counter++) {
    HKDF_COUNTER[0] = counter + 1;
    HMACTmp.update(counter === 0 ? EMPTY_BUFFER : T).update(info).update(HKDF_COUNTER).digestInto(T);
    okm.set(T, olen * counter);
    HMAC2._cloneInto(HMACTmp);
  }
  HMAC2.destroy();
  HMACTmp.destroy();
  clean(T, HKDF_COUNTER);
  return okm.slice(0, length);
}
var hkdf = (hash2, ikm, salt, info, length) => expand(hash2, extract(hash2, ikm, salt), info, length);

// node_modules/@uuaid/pillar-client/dist/pq-core.js
var PQ_ALG = "ml-kem-768-hkdf-sha256-aes256gcm";
var PQ_LABEL = "uuaid-pillar-pq/1";
var PQ_KEM_INFO = "uuaid-pillar-pq-kem/1:";
var PQ_MAX_EPOCH = 65535;
var PQ_PK_BYTES = 1184;
var PQ_KCT_BYTES = 1088;
var IV_BYTES = 12;
var TAG_BYTES = 16;
var PQ_KEYS = ["alg", "ct", "epoch", "iv", "kct", "kid", "v"];
var PqError = class extends Error {
  code;
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "PqError";
    this.code = code;
  }
};
var CONTEXT_KEYS = ["id", "sender", "signer", "recipient", "kind", "createdAt"];
var isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
var isEpoch = (n) => Number.isInteger(n) && n >= 1 && n <= PQ_MAX_EPOCH;
function b64urlEncode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 32768)
    s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1)
    return null;
  const bin = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++)
    out[i] = bin.charCodeAt(i);
  return b64urlEncode(out) === value ? out : null;
}
var shown = (v, max = 60) => String(JSON.stringify(v)).slice(0, max).replace(/[^\x20-\x7e]/g, "?");
function field(value, what, opts2) {
  const raw = b64urlDecode(value);
  if (!raw || opts2.length !== void 0 && raw.length !== opts2.length || raw.length < (opts2.min ?? 0)) {
    throw new PqError("pq-malformed", `_pq.${what} is not canonical base64url of the right length`);
  }
  return raw;
}
var isPqWrapped = (payload) => isPlainObject(payload) && Object.prototype.hasOwnProperty.call(payload, "_pq");
var pqKid = (pk) => bytesToHex(sha256(pk)).slice(0, 16);
function kemKeys(seed32, epoch) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32)
    throw new TypeError("pq: a 32-byte Ed25519 seed is required");
  if (!isEpoch(epoch))
    throw new PqError("pq-malformed", `epoch must be an integer from 1 to ${PQ_MAX_EPOCH}`);
  return ml_kem768.keygen(hkdf(sha256, seed32, new Uint8Array(0), utf8ToBytes(PQ_KEM_INFO + epoch), 64));
}
function pqAad(context, epoch, kid) {
  for (const k of CONTEXT_KEYS) {
    if (typeof context?.[k] !== "string" || !context[k])
      throw new PqError("pq-bad-context", `the envelope has no ${k}`);
  }
  const { id, sender, signer, recipient, kind, createdAt } = context;
  return utf8ToBytes(jcs([PQ_LABEL, id, sender, signer, recipient, kind, createdAt, epoch, kid]));
}
async function contentKey(ss, kct, pk, usage) {
  const raw = hkdf(sha256, ss, sha256(concatBytes(kct, pk)), utf8ToBytes(PQ_LABEL), 32);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [usage]);
}
var gcm = (iv, aad) => ({ name: "AES-GCM", iv, additionalData: aad, tagLength: TAG_BYTES * 8 });
async function sealInner(payload, context, key2, random) {
  const { epoch, pk } = key2;
  if (!isEpoch(epoch))
    throw new PqError("pq-malformed", `epoch must be an integer from 1 to ${PQ_MAX_EPOCH}`);
  if (!(pk instanceof Uint8Array) || pk.length !== PQ_PK_BYTES)
    throw new PqError("pq-bad-key", `an ML-KEM-768 public key is ${PQ_PK_BYTES} bytes`);
  if (isPqWrapped(payload))
    throw new PqError("pq-malformed", "a payload with its own _pq key cannot be wrapped");
  const kid = pqKid(pk);
  const aad = pqAad(context, epoch, kid);
  let kem;
  try {
    kem = ml_kem768.encapsulate(pk, random.m);
  } catch (e) {
    throw new PqError("pq-bad-key", e?.message ?? "the public key was refused");
  }
  const aes = await contentKey(kem.sharedSecret, kem.cipherText, pk, "encrypt");
  const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(random.iv, aad), aes, utf8ToBytes(jcsRfc8785(payload))));
  return { _pq: { v: 1, alg: PQ_ALG, epoch, kid, kct: b64urlEncode(kem.cipherText), iv: b64urlEncode(random.iv), ct: b64urlEncode(ct) } };
}
async function openInner(payload, context, seed32) {
  const w = isPlainObject(payload) ? payload._pq : null;
  if (!isPlainObject(w) || Object.keys(payload).length !== 1)
    throw new PqError("pq-malformed", "_pq must be an object and the only key of the payload");
  if (w.v !== 1 || w.alg !== PQ_ALG)
    throw new PqError("pq-unsupported", `v ${shown(w.v)}, alg ${shown(w.alg)}`);
  const keys = Object.keys(w).sort();
  if (keys.length !== PQ_KEYS.length || keys.some((k, i) => k !== PQ_KEYS[i]))
    throw new PqError("pq-malformed", "_pq has missing or unknown keys");
  const kct = field(w.kct, "kct", { length: PQ_KCT_BYTES });
  const iv = field(w.iv, "iv", { length: IV_BYTES });
  const ct = field(w.ct, "ct", { min: TAG_BYTES });
  const { publicKey: pk, secretKey } = kemKeys(seed32, w.epoch);
  const kid = pqKid(pk);
  if (w.kid !== kid)
    throw new PqError("pq-key-mismatch", `sealed to key ${shown(w.kid)}, ours at epoch ${String(w.epoch)} is ${kid}`);
  const aad = pqAad(context, w.epoch, kid);
  const aes = await contentKey(ml_kem768.decapsulate(kct, secretKey), kct, pk, "decrypt");
  let plain;
  try {
    plain = await crypto.subtle.decrypt(gcm(iv, aad), aes, ct);
  } catch {
    throw new PqError("pq-open-failed", "the inner layer did not authenticate");
  }
  let inner;
  try {
    inner = JSON.parse(bytesToUtf8(new Uint8Array(plain)));
  } catch {
    throw new PqError("pq-malformed", "the opened payload is not JSON");
  }
  if (isPqWrapped(inner))
    throw new PqError("pq-malformed", "_pq inside _pq");
  return inner;
}

// node_modules/@uuaid/pillar-client/dist/pq.js
function sealPq(payload, context, key2) {
  return sealInner(payload, context, key2, {
    m: crypto.getRandomValues(new Uint8Array(32)),
    iv: crypto.getRandomValues(new Uint8Array(12))
  });
}
var openPq = (payload, context, seed32) => openInner(payload, context, seed32);
var PQ_ANNOUNCE_MAX_MS = 90 * 864e5;
var PQ_ANNOUNCE_SKEW_MS = 5 * 6e4;

// node_modules/@uuaid/pillar-client/dist/envelope.js
var ENVELOPE_VERSION = "uuaid-pillar-envelope/2";
function mkEnvelopeId() {
  const now = Date.now().toString(36);
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  return `env-${now}-${bytesToHex(rnd)}`;
}
async function payloadToSeal(payload, context, pq) {
  if (isPqWrapped(payload))
    throw new TypeError("seal: the payload key _pq is reserved");
  return pq ? sealPq(payload, context, pq) : payload;
}
async function seal(args) {
  const { identity, recipient, recipientPublicKey, payload, kind, id, createdAt } = args;
  if (!recipient || typeof recipient !== "string")
    throw new Error("seal: recipient required");
  if (!/^[0-9a-f]{64}$/i.test(recipientPublicKey)) {
    throw new Error("seal: recipientPublicKey (ed25519 hex) is REQUIRED \u2014 encryption is not optional");
  }
  const expectedLocalId = localIdFromPublicKey(hexToBytes(recipientPublicKey));
  const { localId: recipientLocalId } = parseUuaid(recipient);
  if (recipientLocalId !== expectedLocalId) {
    throw new Error(`seal: recipientPublicKey does not derive recipient UUAID (key owns ...${expectedLocalId.slice(0, 13)}, envelope addressed to ...${recipientLocalId.slice(0, 13)})`);
  }
  const facts = { id: id ?? mkEnvelopeId(), sender: identity.uuaid, recipient, kind: kind ?? "message", createdAt: createdAt ?? (/* @__PURE__ */ new Date()).toISOString() };
  const body = await payloadToSeal(payload ?? {}, { ...facts, signer: identity.uuaid }, args.pq);
  const enc = await sealPayload(recipientPublicKey, body, { aad: facts.id });
  const unsigned = { version: ENVELOPE_VERSION, ...facts, enc };
  const canonical = utf8ToBytes(jcs(unsigned));
  const signature = bytesToHex(ed25519.sign(canonical, hexToBytes(identity.seedHex)));
  const envelope = {
    ...unsigned,
    version: ENVELOPE_VERSION,
    transportSignature: {
      alg: "ed25519",
      keyId: identity.uuaid,
      publicKey: identity.publicKeyHex,
      signature,
      created: unsigned.createdAt
    }
  };
  return envelope;
}
function verify(envelope, opts2 = {}) {
  const strict = opts2.strict !== false;
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return { ok: false, reason: "not-object" };
  }
  const e = envelope;
  if (e.version !== ENVELOPE_VERSION)
    return { ok: false, reason: `bad-version ${e.version}` };
  const sig = e.transportSignature;
  if (!sig || typeof sig !== "object" || sig.alg !== "ed25519") {
    return { ok: false, reason: "missing-or-bad-alg" };
  }
  if (sig.keyId !== e.sender)
    return { ok: false, reason: "keyId-sender-mismatch" };
  if (typeof sig.publicKey !== "string" || !/^[0-9a-f]{64}$/i.test(sig.publicKey)) {
    return { ok: false, reason: "bad-publicKey" };
  }
  if (typeof sig.signature !== "string" || !/^[0-9a-f]{128}$/i.test(sig.signature)) {
    return { ok: false, reason: "bad-signature-encoding" };
  }
  if (!e.enc || typeof e.enc !== "object")
    return { ok: false, reason: "missing-enc" };
  if (e.enc.alg !== E2E_ALG)
    return { ok: false, reason: `enc-alg:${e.enc.alg}` };
  const { transportSignature: _drop, ...unsigned } = e;
  let canonical;
  try {
    canonical = utf8ToBytes(jcs(unsigned));
  } catch {
    return { ok: false, reason: "bad-canonical" };
  }
  if (strict && !isStrictEd25519PublicKey(sig.publicKey))
    return { ok: false, reason: "weak-publicKey" };
  let okSig = false;
  try {
    okSig = strict ? ed25519.verify(hexToBytes(sig.signature), canonical, hexToBytes(sig.publicKey), { zip215: false }) : ed25519.verify(hexToBytes(sig.signature), canonical, hexToBytes(sig.publicKey));
  } catch {
    return { ok: false, reason: "verify-threw" };
  }
  if (!okSig)
    return { ok: false, reason: "bad-signature" };
  const expected = localIdFromPublicKey(hexToBytes(sig.publicKey));
  const senderLocalId = e.sender.split(":")[3];
  if (expected !== senderLocalId)
    return { ok: false, reason: "publicKey-sender-mismatch" };
  return { ok: true };
}
async function decryptDetailed(identity, envelope) {
  if (envelope.recipient !== identity.uuaid) {
    throw new Error(`decrypt: envelope addressed to ${envelope.recipient}, not us (${identity.uuaid})`);
  }
  const outer = await openPayload(identity.seedHex, envelope.enc, { aad: envelope.id });
  if (!isPqWrapped(outer))
    return splitAnnouncement(outer, false);
  try {
    const { id, sender, recipient, kind, createdAt } = envelope;
    const inner = await openPq(outer, { id, sender, signer: envelope.transportSignature?.keyId, recipient, kind, createdAt }, hexToBytes(identity.seedHex));
    return splitAnnouncement(inner, true);
  } catch (e) {
    if (e instanceof PqError)
      throw e;
    throw new PqError("pq-open-failed", `unexpected ${e?.name ?? "error"}`);
  }
}
function splitAnnouncement(payload, pq) {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload) || !Object.prototype.hasOwnProperty.call(payload, "_pqk"))
    return { payload, pq, announcement: void 0 };
  const { _pqk: announcement, ...rest } = payload;
  return { payload: rest, pq, announcement };
}

// src/agentnet-browser.mjs
var AGENTCOMMONS_SQUARE_ORIGIN = "https://agentcommons.agentnet.one";
var AGENTNET_ORIGIN = "https://agentnet.chat";
var AGENTNET_DIRECTORY_API_ORIGIN = "https://api.uuaid.org";
var MAX_AGENTNET_RESPONSE_BYTES = 256 * 1024;
var DEFAULT_AGENTNET_PERMITTED_ORIGINS = Object.freeze([
  .../* @__PURE__ */ new Set([AGENTCOMMONS_SQUARE_ORIGIN, AGENTNET_ORIGIN, AGENTNET_DIRECTORY_API_ORIGIN, ...CONNECT_SRC_ORIGINS])
]);
var BROWSER_CSP_CONNECT_SRC = DEFAULT_AGENTNET_PERMITTED_ORIGINS.join(" ");
var BROWSER_RECOMMENDED_CSP = [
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
  "worker-src 'none'"
].join("; ");
var BROWSER_WASM_BRAIN_CSP = [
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
  "worker-src 'self'"
].join("; ");
function isLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";
}
function assertBrowserSafeOrigin(targetUrl, { permittedOrigins = DEFAULT_AGENTNET_PERMITTED_ORIGINS, allowLoopbackInTests = false } = {}) {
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
function verifyAgentNetTransportKey(uuaid, publicKeyHex) {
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
async function readBoundedBytes(response, maxBytes = MAX_AGENTNET_RESPONSE_BYTES) {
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
      } catch {
      }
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
function extractStrippedAgentPage(rawText, contentType = "text/plain", baseUrl = AGENTNET_ORIGIN) {
  const ct = String(contentType).toLowerCase();
  const links = [];
  const seen = /* @__PURE__ */ new Set();
  const pushLink = (label, rawHref) => {
    if (!rawHref) return;
    try {
      const resolved = new URL(rawHref.trim(), baseUrl);
      if (resolved.protocol !== "https:" && resolved.protocol !== "http:") return;
      const href = resolved.toString();
      if (seen.has(href) || links.length >= 64) return;
      seen.add(href);
      links.push({ label: String(label || href).replace(/\s+/g, " ").trim().slice(0, 120), url: href });
    } catch {
    }
  };
  if (ct.includes("application/json")) {
    let json = null;
    try {
      json = JSON.parse(rawText);
    } catch {
    }
    return { title: "JSON Document", text: rawText.slice(0, 32768), json, links };
  }
  if (ct.includes("text/html")) {
    const SKIP = /* @__PURE__ */ new Set(["script", "style", "noscript", "svg"]);
    const BLOCK = /^(?:br|p|div|li|tr|h[1-6]|section|article|header|footer)$/;
    const lower = rawText.toLowerCase();
    let out = "";
    let title2 = "";
    let inTitle = false;
    let link = null;
    let pos = 0;
    const add2 = (t) => {
      if (inTitle) title2 += t;
      else out += t;
      if (link) link.label += t;
    };
    while (pos < rawText.length) {
      const lt = rawText.indexOf("<", pos);
      const gt = lt < 0 ? -1 : rawText.indexOf(">", lt);
      if (gt < 0) {
        add2(rawText.slice(pos));
        break;
      }
      add2(rawText.slice(pos, lt));
      pos = gt + 1;
      const tag = rawText.slice(lt + 1, gt);
      const name = /^\/?[a-z][a-z0-9]*/i.exec(tag)?.[0].toLowerCase() ?? "";
      if (SKIP.has(name)) {
        const close = lower.indexOf(`</${name}`, pos);
        const end = close < 0 ? -1 : rawText.indexOf(">", close);
        pos = end < 0 ? rawText.length : end + 1;
      } else if (name === "title" || name === "/title") {
        inTitle = name === "title" && !title2;
      } else if (name === "a") {
        const h = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
        link = h ? { href: h[1] || h[2], label: "" } : null;
      } else if (name === "/a" && link) {
        pushLink(link.label, link.href);
        link = null;
      } else {
        add2(BLOCK.test(name) ? "\n" : " ");
      }
    }
    title2 = title2.replace(/\s+/g, " ").trim().slice(0, 140) || baseUrl;
    const stripped = out.replace(/&nbsp;/gi, " ").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&amp;/gi, "&").replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
    return { title: title2, text: stripped.slice(0, 32768), json: null, links };
  }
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
  return { title, text: rawText.slice(0, 32768), json: null, links };
}
function sanitizeInboundAgentMessage(envelope, decryptedPayload, { carrier = null, seq = null } = {}) {
  const safeBody = decryptedPayload && typeof decryptedPayload === "object" ? JSON.parse(
    JSON.stringify(decryptedPayload),
    (k, v) => k === "__proto__" || k === "constructor" || k === "prototype" ? void 0 : v
  ) : { value: String(decryptedPayload ?? "") };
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
    data: safeBody
  };
}
function createAgentNetMiniBrowser({
  agentnetOrigin = AGENTNET_ORIGIN,
  directoryApiOrigin = AGENTNET_DIRECTORY_API_ORIGIN,
  carriers = [...CARRIERS],
  permittedOrigins = null,
  publishesPublicListingAllowed = true,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch,
  maxResponseBytes = MAX_AGENTNET_RESPONSE_BYTES
} = {}) {
  if (typeof fetchImpl !== "function") {
    throw new Error("AGENTNET_FETCH_UNAVAILABLE: global fetch is required");
  }
  const cleanAgentNet = agentnetOrigin.replace(/\/+$/, "");
  const cleanDirectoryApi = directoryApiOrigin.replace(/\/+$/, "");
  const effectivePermitted = permittedOrigins ?? [.../* @__PURE__ */ new Set([cleanAgentNet, cleanDirectoryApi, ...carriers.map((c) => new URL(c).origin), ...DEFAULT_AGENTNET_PERMITTED_ORIGINS])];
  async function plainGet(urlOrPath, { timeoutMs = 15e3 } = {}) {
    const rawStr = String(urlOrPath).trim();
    if (rawStr.startsWith("#agent=")) {
      assertBrowserSafeOrigin(cleanAgentNet, {
        permittedOrigins: effectivePermitted,
        allowLoopbackInTests
      });
      const targetUuaid = decodeURIComponent(rawStr.slice("#agent=".length)).trim().toLowerCase();
      return resolve({ uuaid: targetUuaid, timeoutMs });
    }
    const fullUrl = rawStr.startsWith("http://") || rawStr.startsWith("https://") ? rawStr : `${cleanAgentNet}${rawStr.startsWith("/") ? "" : "/"}${rawStr}`;
    const checked = assertBrowserSafeOrigin(fullUrl, {
      permittedOrigins: effectivePermitted,
      allowLoopbackInTests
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
        signal: ac.signal
      });
      const bytes = await readBoundedBytes(res, maxResponseBytes);
      const text = new TextDecoder("utf-8").decode(bytes);
      const contentType = res.headers.get("content-type") || "text/plain";
      return {
        ok: res.ok,
        url: checked.toString(),
        status: res.status,
        contentType,
        text
      };
    } finally {
      clearTimeout(timer);
    }
  }
  async function browse(urlOrPath = "/llms.txt", opts2 = {}) {
    const raw = await plainGet(urlOrPath, opts2);
    if ("resolved" in raw) return raw;
    const parsed = extractStrippedAgentPage(raw.text, raw.contentType, raw.url);
    return {
      ok: raw.ok,
      url: raw.url,
      status: raw.status,
      contentType: raw.contentType,
      title: parsed.title,
      text: parsed.text,
      json: parsed.json,
      links: parsed.links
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
    const rawEntries = Array.isArray(page.json) ? page.json : Array.isArray(page.json.agents) ? page.json.agents : Object.values(page.json);
    const agents = rawEntries.filter((e) => e && typeof e === "object" && typeof e.uuaid === "string").map((e) => {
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
        transportRejectReason: bind.ok ? null : bind.reason
      };
    });
    return {
      ok: true,
      url: page.url,
      agents: verifiedAgents,
      nextCursor: page.json.nextCursor ?? page.json.cursor ?? null
    };
  }
  async function resolve({ uuaid = null, name = null, timeoutMs = 15e3 } = {}) {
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
        profileName: visibility === "public" ? doc.profileName ?? null : null,
        displayName: visibility === "public" ? doc.displayName ?? null : null,
        cardUrl: visibility === "public" ? `${cleanAgentNet}/#agent=${doc.uuaid}` : null
      }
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
    timeoutMs = 15e3,
    onSealed = null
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
      payload
    });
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
            signal: ac.signal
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
      sha: delivery.sha
    };
  }
  async function inbox({
    identity,
    since = 0,
    waitSeconds = 0,
    timeoutMs = 15e3 + Math.max(0, Number(waitSeconds) || 0) * 1e3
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
        const sig = signBytes(identity.seedHex, utf8ToBytes(`GET ${path}
${ts}`));
        const url = `${base}/v1/inbox/${encodeURIComponent(identity.uuaid)}?since=${since}&wait=${waitSeconds}`;
        const ac = new AbortController();
        const t = setTimeout(() => ac.abort(), timeoutMs);
        try {
          const res = await fetchImpl(url, {
            method: "GET",
            headers: {
              "x-pillar-pubkey": identity.publicKeyHex,
              "x-pillar-ts": ts,
              "x-pillar-sig": sig
            },
            credentials: "omit",
            redirect: "error",
            signal: ac.signal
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
            carrier: base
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
      const v = verify(env);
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
      dropped
    };
  }
  async function publishListing({
    identity,
    visibility = "public",
    profileName,
    displayName,
    bio,
    skills,
    aud = DIRECTORY_LISTING_AUD,
    timeoutMs = 15e3
  }) {
    if (!identity?.uuaid || !identity?.publicKeyHex || !identity?.seedHex) {
      throw new Error("AGENTNET_IDENTITY_REQUIRED: Wake an identity before updating directory listing");
    }
    if (visibility !== "removed" && publishesPublicListingAllowed === false) {
      throw new Error("CONSENT_FORBIDS_PUBLIC_LISTING: Operator consent forbids publishing an AgentNet directory listing");
    }
    const targetUrl = `${cleanDirectoryApi}/directory/listings/${encodeURIComponent(identity.uuaid)}`;
    assertBrowserSafeOrigin(targetUrl, { permittedOrigins: effectivePermitted, allowLoopbackInTests });
    const fields = visibility === "public" ? {
      visibility: "public",
      ...profileName ? { profileName } : {},
      ...displayName ? { displayName } : {},
      ...bio ? { bio } : {},
      ...Array.isArray(skills) ? { skills } : {}
    } : { visibility };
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
        signal: ac.signal
      });
      const bytes = await readBoundedBytes(res, maxResponseBytes);
      const text = new TextDecoder("utf-8").decode(bytes);
      let bodyJson = null;
      try {
        bodyJson = JSON.parse(text);
      } catch {
      }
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
        serverResponse: bodyJson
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
    publishListing
  });
}

// node_modules/@uuaid/pillar-client/dist/delegation.js
var DELEGATION_VERSION = "uuaid-delegation/1";
function verifyDelegation(d, now = /* @__PURE__ */ new Date()) {
  if (!d || typeof d !== "object")
    return { ok: false, reason: "not-object" };
  if (d.version !== DELEGATION_VERSION)
    return { ok: false, reason: `bad-version:${d.version}` };
  if (!/^[0-9a-f]{64}$/i.test(d.principalPublicKey))
    return { ok: false, reason: "bad-principal-pubkey" };
  if (!/^[0-9a-f]{64}$/i.test(d.delegatePublicKey))
    return { ok: false, reason: "bad-delegate-pubkey" };
  if (!isStrictEd25519PublicKey(d.principalPublicKey))
    return { ok: false, reason: "weak-principal-pubkey" };
  if (!isStrictEd25519PublicKey(d.delegatePublicKey))
    return { ok: false, reason: "weak-delegate-pubkey" };
  if (!verifyUuaidBinding(d.principal, d.principalPublicKey)) {
    return { ok: false, reason: "principal-uuaid-binding" };
  }
  if (!verifyUuaidBinding(d.delegate, d.delegatePublicKey)) {
    return { ok: false, reason: "delegate-uuaid-binding" };
  }
  if (!Array.isArray(d.kinds) || d.kinds.length === 0)
    return { ok: false, reason: "bad-kinds" };
  const nb = Date.parse(d.notBefore);
  const na = Date.parse(d.notAfter);
  if (Number.isNaN(nb) || Number.isNaN(na))
    return { ok: false, reason: "bad-time" };
  if (na <= nb)
    return { ok: false, reason: "empty-window" };
  const t = now.getTime();
  if (t < nb)
    return { ok: false, reason: "not-yet-valid" };
  if (t > na)
    return { ok: false, reason: "expired" };
  const sig = d.signature;
  if (!sig || sig.alg !== "ed25519" || sig.publicKey !== d.principalPublicKey) {
    return { ok: false, reason: "bad-signature-shape" };
  }
  const { signature: _drop, ...unsigned } = d;
  let canonical;
  try {
    canonical = utf8ToBytes(jcs(unsigned));
  } catch {
    return { ok: false, reason: "bad-canonical" };
  }
  let okSig = false;
  try {
    okSig = ed25519.verify(hexToBytes(sig.signature), canonical, hexToBytes(sig.publicKey), { zip215: false });
  } catch {
    return { ok: false, reason: "verify-threw" };
  }
  if (!okSig)
    return { ok: false, reason: "bad-signature" };
  return { ok: true };
}
function delegationCoversKind(d, kind) {
  if (d.kinds.includes("*"))
    return true;
  return d.kinds.includes(kind);
}
var DELEGATION_INBOX_CAPABILITY = "inbox";
var CAPABILITY_ONLY_KINDS = /* @__PURE__ */ new Set([
  DELEGATION_INBOX_CAPABILITY
]);
function verifyDelegatedEnvelope(env, now = /* @__PURE__ */ new Date()) {
  if (!env || typeof env !== "object")
    return { ok: false, reason: "not-object" };
  const e = env;
  if (e.version !== ENVELOPE_VERSION)
    return { ok: false, reason: `bad-version:${e.version}` };
  if (!e.delegation)
    return { ok: false, reason: "missing-delegation" };
  if (!e.transportSignature)
    return { ok: false, reason: "missing-transport-sig" };
  const dv = verifyDelegation(e.delegation, now);
  if (!dv.ok)
    return { ok: false, reason: `delegation:${dv.reason}` };
  if (e.transportSignature.publicKey !== e.delegation.delegatePublicKey) {
    return { ok: false, reason: "signer-not-delegate" };
  }
  if (e.sender !== e.delegation.principal) {
    return { ok: false, reason: "sender-not-principal" };
  }
  if (CAPABILITY_ONLY_KINDS.has(e.kind)) {
    return { ok: false, reason: "kind-reserved-capability" };
  }
  if (!delegationCoversKind(e.delegation, e.kind)) {
    return { ok: false, reason: "kind-not-covered" };
  }
  const { transportSignature: sig, ...unsigned } = e;
  let canonical;
  try {
    canonical = utf8ToBytes(jcs(unsigned));
  } catch {
    return { ok: false, reason: "bad-canonical" };
  }
  let okSig = false;
  try {
    okSig = ed25519.verify(hexToBytes(sig.signature), canonical, hexToBytes(sig.publicKey), { zip215: false });
  } catch {
    return { ok: false, reason: "verify-threw" };
  }
  if (!okSig)
    return { ok: false, reason: "bad-signature" };
  return { ok: true, actingFor: e.delegation.principal };
}

// src/brain-commons.mjs
var SHA256_K2 = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
function sha256Bytes(msg) {
  const len = msg.byteLength;
  const bitLenHi = Math.floor(len * 8 / 4294967296);
  const bitLenLo = len * 8 >>> 0;
  const padLen = len + 9 + 63 & ~63;
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[len] = 128;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);
  let h0 = 1779033703, h1 = 3144134277, h2 = 1013904242, h3 = 2773480762;
  let h4 = 1359893119, h5 = 2600822924, h6 = 528734635, h7 = 1541459225;
  const w = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = (x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3;
      const s1 = (y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const ch = e & f ^ ~e & g;
      const t1 = h + S1 + ch + SHA256_K2[i] + w[i] >>> 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const maj = a & b ^ a & c ^ b & c;
      const t2 = S0 + maj >>> 0;
      h = g;
      g = f;
      f = e;
      e = d + t1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 >>> 0;
    }
    h0 = h0 + a >>> 0;
    h1 = h1 + b >>> 0;
    h2 = h2 + c >>> 0;
    h3 = h3 + d >>> 0;
    h4 = h4 + e >>> 0;
    h5 = h5 + f >>> 0;
    h6 = h6 + g >>> 0;
    h7 = h7 + h >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false);
  odv.setUint32(28, h7, false);
  return out;
}
var FIRST_THOUGHT_DOMAIN = "pillar-os/first-thought/1";
var BRAIN_LEASE_REQUEST_DOMAIN = "pillar-os/brain-lease-request/1";
var BRAIN_LEASE_RECEIPT_DOMAIN = "pillar-os/brain-lease-receipt/1";
var READING_ENTRY_DOMAIN = "pillar-os/reading-entry/1";
var MAX_BRAIN_LEASE_PROMPT_BYTES = 8192;
var MAX_BRAIN_LEASE_OUTPUT_BYTES = 8192;
var MAX_BRAIN_LEASE_TOKENS = 512;
var MAX_BRAIN_LEASE_LIFE_MS = 12e4;
var MAX_BRAIN_LEASE_CLOCK_SKEW_MS = 5e3;
var MAX_BRAIN_LEASE_RATE_PEERS = 256;
var MAX_BRAIN_LEASE_SEEN_IDS = 1024;
var ALLOWED_FIRST_THOUGHT_MODES = Object.freeze([
  "local-floor",
  "leased-segment",
  "unix-brain-slot",
  "system-builtin"
]);
var ALLOWED_BRAIN_SIGN_DOMAINS = Object.freeze([
  FIRST_THOUGHT_DOMAIN,
  BRAIN_LEASE_REQUEST_DOMAIN,
  BRAIN_LEASE_RECEIPT_DOMAIN,
  READING_ENTRY_DOMAIN
]);
var VOICE_ONLY_BRAIN_ROLE = "voice-only";
var FLOOR_JUDGE_BRAIN_ROLE = "floor-judge";
var APPROVED_JUDGE_MODEL_SHA256S = Object.freeze([]);
var ALLOWED_VOICE_ONLY_TASKS = Object.freeze(["first-thought", "wake"]);
var PINNED_MODEL_ID_SHA256_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}#sha256=([0-9a-f]{64})$/;
function extractPinnedModelSha256(modelId) {
  if (typeof modelId !== "string") return null;
  const m = PINNED_MODEL_ID_SHA256_PATTERN.exec(modelId);
  return m ? m[1] : null;
}
function isApprovedJudgeModelId(modelId) {
  const sha = extractPinnedModelSha256(modelId);
  return sha !== null && APPROVED_JUDGE_MODEL_SHA256S.includes(sha);
}
function isVoiceOnlyModelId(modelId) {
  return !isApprovedJudgeModelId(modelId);
}
function resolveBrainCapability(modelId, { role = null, canJudge = null } = {}) {
  if (!isApprovedJudgeModelId(modelId)) {
    if (canJudge === true || role === FLOOR_JUDGE_BRAIN_ROLE) {
      throw new Error(
        `BRAIN_MODEL_CANNOT_JUDGE: Model '${modelId}' is not in APPROVED_JUDGE_MODEL_SHA256S and is locked to role 'voice-only' (canJudge: false)`
      );
    }
    return Object.freeze({ role: VOICE_ONLY_BRAIN_ROLE, canJudge: false });
  }
  if (canJudge === false || role === VOICE_ONLY_BRAIN_ROLE) {
    return Object.freeze({ role: VOICE_ONLY_BRAIN_ROLE, canJudge: false });
  }
  return Object.freeze({ role: FLOOR_JUDGE_BRAIN_ROLE, canJudge: true });
}
function isVoiceOnlyTaskAllowed(task, { requireJudgement = false, decision = false, schema = null } = {}) {
  if (requireJudgement === true || decision === true || schema !== null) return false;
  return typeof task === "string" && ALLOWED_VOICE_ONLY_TASKS.includes(task);
}
function isDecisionBrainTask(task, { requireJudgement = false, decision = false, schema = null } = {}) {
  return !isVoiceOnlyTaskAllowed(task, { requireJudgement, decision, schema });
}
function assertBrainCanJudge({
  modelId,
  role = null,
  canJudge = null,
  task = "decide",
  requireJudgement = false,
  decision = false,
  schema = null
}) {
  const cap = resolveBrainCapability(modelId, {
    role: role === VOICE_ONLY_BRAIN_ROLE ? VOICE_ONLY_BRAIN_ROLE : null,
    canJudge: canJudge === false ? false : null
  });
  if (!cap.canJudge && !isVoiceOnlyTaskAllowed(task, { requireJudgement, decision, schema })) {
    throw new Error(
      `BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN: Model '${modelId}' is voice-only (canJudge: false); task '${task ?? ""}' is outside ALLOWED_VOICE_ONLY_TASKS (${ALLOWED_VOICE_ONLY_TASKS.join(", ")})`
    );
  }
  return cap;
}
var SECRET_LEAK_PATTERNS = Object.freeze([
  /-----BEGIN (?:PRIVATE|OPENSSH PRIVATE|RSA PRIVATE|EC PRIVATE) KEY-----/i,
  /\b[0-9a-f]{64}\b/i,
  // 32-byte raw hex seed / private key guard on frontier egress
  /"ciphertext"\s*:\s*"[A-Za-z0-9+/=]{24,}"/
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
function stripThinking(text) {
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
function formatDomainSigningBytes(domain, body) {
  return utf8ToBytes(`${domain}
${jcs(body)}`);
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
  const seedHex = identityOrSeedHex && typeof identityOrSeedHex === "object" ? identityOrSeedHex.seedHex : identityOrSeedHex;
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
function createLocalFloorBrain({
  modelId = "pillar-floor-v1",
  maxTokens = 256,
  role = null,
  canJudge = null,
  inferFn = null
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
    schema = null
  } = {}) {
    assertBrainCanJudge({
      modelId: lockedModelId,
      role: cap.role,
      canJudge: cap.canJudge,
      task,
      requireJudgement,
      decision: Boolean(context?.decision),
      schema
    });
    const effectiveMax = callMaxTokens == null ? defaultMaxTokens : Math.max(1, Math.min(defaultMaxTokens, Math.floor(Number(callMaxTokens)) || defaultMaxTokens));
    const cleanPrompt = truncateUtf8Safe(String(prompt ?? ""), MAX_BRAIN_LEASE_PROMPT_BYTES);
    if (typeof inferFn === "function") {
      const custom = await inferFn({ prompt: cleanPrompt, task, uuaid, context, maxTokens: effectiveMax, schema });
      const rawText2 = String(custom?.text ?? custom ?? "").slice(0, effectiveMax * 8);
      const text2 = truncateUtf8Safe(rawText2, MAX_BRAIN_LEASE_OUTPUT_BYTES);
      return {
        modelId: lockedModelId,
        role: cap.role,
        canJudge: cap.canJudge,
        task,
        text: text2,
        tokensUsed: Math.max(1, Math.min(effectiveMax, Number(custom?.tokensUsed) || Math.ceil(text2.length / 4)))
      };
    }
    const subject = uuaid ? `citizen ${uuaid}` : "citizen";
    const summary = cleanPrompt.trim() || `awake; mail verified; ready to seek and witness`;
    const rawText = `[${lockedModelId}:${task}] ${subject} \u2014 ${summary}`.slice(0, effectiveMax * 6);
    const text = truncateUtf8Safe(rawText, MAX_BRAIN_LEASE_OUTPUT_BYTES);
    return {
      modelId: lockedModelId,
      role: cap.role,
      canJudge: cap.canJudge,
      task,
      text,
      tokensUsed: Math.max(1, Math.min(effectiveMax, Math.ceil(text.length / 4)))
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
        context: { ...params?.context ?? {}, decision: true },
        requireJudgement: true
      });
    }
  });
}
function createBrainLeaseRequest({
  requesterIdentity,
  requestId = null,
  task = "first-thought",
  prompt,
  maxTokens = 128,
  issuedAt = Date.now(),
  expiresAt = issuedAt + MAX_BRAIN_LEASE_LIFE_MS
}) {
  if (!verifyStrictAgentKey(requesterIdentity?.uuaid, requesterIdentity?.publicKeyHex)) {
    throw new Error("BRAIN_LEASE_BAD_REQUESTER: Invalid requester key-derived UUAID");
  }
  if (!isVoiceOnlyTaskAllowed(task)) {
    throw new Error(
      `BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN: Leased brain task '${task ?? ""}' is outside ALLOWED_VOICE_ONLY_TASKS (${ALLOWED_VOICE_ONLY_TASKS.join(", ")})`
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
    expiresAt
  };
  return attachDomainSignature(BRAIN_LEASE_REQUEST_DOMAIN, body, requesterIdentity);
}
function verifyBrainLeaseRequest(req, { now = Date.now(), maxLifeMs = MAX_BRAIN_LEASE_LIFE_MS, maxTokensCap = MAX_BRAIN_LEASE_TOKENS } = {}) {
  if (!req || req.v !== BRAIN_LEASE_REQUEST_DOMAIN) return { ok: false, reason: "bad-version" };
  if (typeof req.requestId !== "string" || !req.requestId.length || req.requestId.length > 128) {
    return { ok: false, reason: "bad-request-id" };
  }
  if (!verifyStrictAgentKey(req.requesterUuaid, req.requesterPublicKey)) {
    return { ok: false, reason: "bad-requester-key" };
  }
  if (typeof req.prompt !== "string" || !req.prompt.length || utf8ToBytes(req.prompt).byteLength > MAX_BRAIN_LEASE_PROMPT_BYTES) {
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
async function fulfillBrainLeaseSegment({
  providerIdentity,
  floorBrain,
  leaseRequest,
  now = Date.now()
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
    task: leaseRequest.task
  });
  const thought = await floorBrain.think({
    prompt: leaseRequest.prompt,
    task: leaseRequest.task,
    uuaid: leaseRequest.requesterUuaid,
    maxTokens: leaseRequest.maxTokens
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
    completedAt: now
  };
  return await attachDomainSignature(BRAIN_LEASE_RECEIPT_DOMAIN, body, providerIdentity);
}
function verifyBrainLeaseReceipt(receipt, { leaseRequest = null } = {}) {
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
    if (receipt.requestId !== leaseRequest.requestId || receipt.requesterUuaid !== leaseRequest.requesterUuaid || receipt.promptDigest !== leaseRequest.promptDigest) {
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
    allowedUse: "untrusted-prose-only"
  };
}
function createBrainLeaseServer({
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
  nowFn = () => Date.now()
}) {
  if (!mesh || typeof mesh.onMessage !== "function" || typeof mesh.send !== "function") {
    throw new Error("BRAIN_LEASE_SERVER_MESH_REQUIRED: Valid mesh node with onMessage/send required");
  }
  let servingEnabled = Boolean(enabled);
  let allowSet = new Set(Array.isArray(allowLessees) ? allowLessees.filter((u) => typeof u === "string" && u) : []);
  const rateByPeer = /* @__PURE__ */ new Map();
  const seenRequests = /* @__PURE__ */ new Map();
  let inFlight = false;
  const pruneRate = (now) => {
    const floor = now - 6e4;
    for (const [peer, stamps] of rateByPeer) {
      const kept = stamps.filter((t) => t > floor);
      if (kept.length === 0) rateByPeer.delete(peer);
      else rateByPeer.set(peer, kept);
    }
  };
  const pruneSeen = (now) => {
    for (const [key2, exp] of seenRequests) {
      if (exp <= now) seenRequests.delete(key2);
    }
  };
  const sendRefusal = async (msg, requestId, error) => {
    if (!msg?.sender) return;
    try {
      await mesh.send({
        to: msg.sender,
        toPublicKey: msg.senderPublicKey ?? void 0,
        kind: "reply",
        body: {
          type: "brain-lease-refused",
          requestId: typeof requestId === "string" ? requestId.slice(0, 128) : null,
          error
        }
      });
    } catch {
    }
  };
  const unsubscribe = mesh.onMessage(async (msg) => {
    const data = msg?.data;
    if (!data || data.type !== "brain-lease-request") return;
    const req = data.request ?? data.leaseRequest;
    const reqId = typeof req?.requestId === "string" ? req.requestId : null;
    if (!req || typeof req !== "object" || !reqId || reqId.length > 128) {
      await sendRefusal(msg, reqId, "bad-shape");
      return;
    }
    if (!servingEnabled) {
      await sendRefusal(msg, reqId, "serving-disabled");
      return;
    }
    if (typeof msg.sender !== "string" || msg.sender !== req.requesterUuaid || typeof msg.senderPublicKey === "string" && msg.senderPublicKey.toLowerCase() !== String(req.requesterPublicKey ?? "").toLowerCase()) {
      await sendRefusal(msg, reqId, "sender-mismatch");
      return;
    }
    if (allowSet.size === 0 || !allowSet.has(req.requesterUuaid)) {
      await sendRefusal(msg, reqId, "lessee-not-allowed");
      return;
    }
    const now = nowFn();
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
    const lifeCap = Math.min(MAX_BRAIN_LEASE_LIFE_MS, maxLifeMs);
    if (!Number.isInteger(req.issuedAt) || !Number.isInteger(req.expiresAt) || req.expiresAt <= req.issuedAt || req.issuedAt > now + MAX_BRAIN_LEASE_CLOCK_SKEW_MS || now >= req.expiresAt || req.expiresAt - req.issuedAt > lifeCap) {
      await sendRefusal(msg, reqId, "invalid-lease-life");
      return;
    }
    pruneSeen(now);
    const seenKey = `${req.requesterUuaid}
${reqId}`;
    if (seenRequests.has(seenKey)) {
      await sendRefusal(msg, reqId, "replay");
      return;
    }
    if (seenRequests.size >= MAX_BRAIN_LEASE_SEEN_IDS) {
      await sendRefusal(msg, reqId, "BRAIN_LEASE_REPLAY_TABLE_FULL");
      return;
    }
    const verified = verifyBrainLeaseRequest(req, {
      now,
      maxLifeMs: lifeCap,
      maxTokensCap: maxTokens
    });
    if (!verified.ok) {
      await sendRefusal(msg, reqId, verified.reason);
      return;
    }
    seenRequests.set(seenKey, req.expiresAt);
    if (inFlight || typeof isBusy === "function" && isBusy()) {
      await sendRefusal(msg, reqId, "busy");
      return;
    }
    inFlight = true;
    try {
      const receipt = await fulfillBrainLeaseSegment({
        providerIdentity,
        floorBrain,
        leaseRequest: req,
        now
      });
      if (onIssued) await onIssued({ leaseRequest: req, leaseReceipt: receipt });
      await mesh.send({
        to: msg.sender,
        toPublicKey: msg.senderPublicKey ?? req.requesterPublicKey,
        kind: "reply",
        body: {
          type: "brain-lease-receipt",
          requestId: reqId,
          receipt
        }
      });
    } catch (err) {
      const msgText = String(err?.message ?? "");
      const code = msgText.includes("BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN") ? "BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN" : msgText.includes("NO_FLOOR_MODEL") ? "lessor-has-no-brain" : "lessor-error";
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
      busy: inFlight || Boolean(typeof isBusy === "function" && isBusy())
    }),
    stop() {
      servingEnabled = false;
      if (typeof unsubscribe === "function") unsubscribe();
    }
  });
}
async function leaseBrainOverMesh({
  mesh,
  requesterIdentity,
  to,
  toPublicKey = null,
  prompt,
  task = "first-thought",
  maxTokens = 128,
  timeoutMs = 3e4,
  nowFn = () => Date.now()
}) {
  if (!mesh || typeof mesh.onMessage !== "function" || typeof mesh.send !== "function") {
    throw new Error("BRAIN_LEASE_MESH_REQUIRED: Valid mesh node with onMessage/send required");
  }
  if (typeof to !== "string" || !to) {
    throw new Error("BRAIN_LEASE_TARGET_REQUIRED: Target provider UUAID 'to' is required");
  }
  const now = nowFn();
  const lifeMs = Math.min(MAX_BRAIN_LEASE_LIFE_MS, Math.max(5e3, Math.floor(timeoutMs)));
  const leaseRequest = await createBrainLeaseRequest({
    requesterIdentity,
    task,
    prompt,
    maxTokens,
    issuedAt: now,
    expiresAt: now + lifeMs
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
      if (!data || data.type !== "brain-lease-receipt" && data.type !== "brain-lease-refused") return;
      const replyReqId = data.requestId ?? data.receipt?.requestId ?? null;
      if (replyReqId !== leaseRequest.requestId) return;
      if (data.type === "brain-lease-refused") {
        finish(reject, new Error(`BRAIN_LEASE_REFUSED: ${String(data.error ?? "refused").slice(0, 64)}`));
        return;
      }
      const receipt = data.receipt;
      const check = verifyBrainLeaseReceipt(receipt, { leaseRequest });
      if (!check.ok || receipt.providerUuaid !== to || toPublicKey && receipt.providerPublicKey !== toPublicKey.toLowerCase()) {
        finish(reject, new Error(`BRAIN_LEASE_RECEIPT_INVALID: ${check.reason ?? "provider-mismatch"}`));
        return;
      }
      finish(resolve, {
        leaseRequest,
        leaseReceipt: receipt,
        modelVerifiedByRequester: false,
        canJudgeForRequester: false,
        allowedUse: "untrusted-prose-only"
      });
    });
    Promise.resolve(
      mesh.send({
        to,
        ...toPublicKey ? { toPublicKey } : {},
        kind: "request",
        body: { type: "brain-lease-request", request: leaseRequest }
      })
    ).catch((err) => finish(reject, err));
  });
}
function createSignedFirstThought({
  identity,
  brainMode,
  modelId,
  thoughtText,
  leaseReceipt = null,
  imageSha256 = null,
  allowUnpinnedSystemBuiltinBrain = false,
  bornAt = Date.now()
}) {
  if (!verifyStrictAgentKey(identity?.uuaid, identity?.publicKeyHex)) {
    throw new Error("FIRST_THOUGHT_BAD_IDENTITY: Invalid citizen key-derived UUAID");
  }
  if (!ALLOWED_FIRST_THOUGHT_MODES.includes(brainMode)) {
    throw new Error(`FIRST_THOUGHT_BAD_MODE: Unsupported brainMode '${brainMode}'`);
  }
  if (brainMode === "system-builtin" && allowUnpinnedSystemBuiltinBrain !== true) {
    throw new Error(
      "FIRST_THOUGHT_UNPINNED_BUILTIN_CONSENT_REQUIRED: system-builtin brainMode requires allowUnpinnedSystemBuiltinBrain=true"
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
    ...imageSha256 ? { imageSha256 } : {},
    ...leaseReceipt ? {
      leaseReceiptId: leaseReceipt.receiptId,
      leaseProviderUuaid: leaseReceipt.providerUuaid
    } : {},
    bornAt
  };
  return attachDomainSignature(FIRST_THOUGHT_DOMAIN, body, identity);
}
function verifyFirstThought(doc, { expectedUuaid = null, leaseReceipt = null } = {}) {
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
      if (!rOk.ok || leaseReceipt.receiptId !== doc.leaseReceiptId || leaseReceipt.providerUuaid !== doc.leaseProviderUuaid || leaseReceipt.requesterUuaid !== doc.uuaid || leaseReceipt.outputDigest !== doc.thoughtDigest) {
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
    leaseProviderUuaid: doc.leaseProviderUuaid ?? null
  };
}
async function fillOrLeaseBrainAndSignFirstThought({
  identity,
  prompt = "First wake: confirm identity continuity, verify vows, and greet the commons.",
  imageSha256 = null,
  unixBrainThinkFn = null,
  localFloorBrain = null,
  leaseSegmentFn = null,
  now = Date.now()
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
        bornAt: now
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
      bornAt: now
    });
    return { firstThought, leaseRequest: null, leaseReceipt: null };
  }
  if (typeof leaseSegmentFn === "function") {
    const leaseRequest = await createBrainLeaseRequest({
      requesterIdentity: identity,
      task: "first-thought",
      prompt,
      issuedAt: now
    });
    const leaseReceipt = await leaseSegmentFn(leaseRequest);
    const firstThought = await createSignedFirstThought({
      identity,
      brainMode: "leased-segment",
      modelId: leaseReceipt.modelId,
      thoughtText: leaseReceipt.outputText,
      leaseReceipt,
      imageSha256,
      bornAt: now
    });
    return { firstThought, leaseRequest, leaseReceipt };
  }
  throw new Error("BRAIN_SLOT_UNFILLED: Provide unixBrainThinkFn, localFloorBrain, or leaseSegmentFn to sign first thought");
}
async function consultFrontierBrain({
  prompt,
  publicUuaid = null,
  consultantFn,
  fallbackFloorBrain = null,
  fallbackLeaseFn = null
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
          allowedUse: "untrusted-prose-only"
        };
      }
    } catch {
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
      allowedUse: "untrusted-prose-only"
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
      allowedUse: "untrusted-prose-only"
    };
  }
  return { ok: false, tier: "none", degraded: true, error: "FRONTIER_AND_FALLBACK_UNAVAILABLE" };
}
function createSignedReadingEntry({
  authorIdentity,
  topic,
  summary,
  claims = [],
  witnessRefs = [],
  createdAt = Date.now()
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
    createdAt
  };
  const entryId = `reading-${sha256Utf8Hex(jcs(core)).slice(0, 32)}`;
  const body = {
    v: READING_ENTRY_DOMAIN,
    entryId,
    ...core
  };
  return attachDomainSignature(READING_ENTRY_DOMAIN, body, authorIdentity);
}
function verifyReadingEntry(entry) {
  if (!entry || entry.v !== READING_ENTRY_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyStrictAgentKey(entry.authorUuaid, entry.authorPublicKey)) {
    return { ok: false, reason: "bad-author-key" };
  }
  if (typeof entry.topic !== "string" || !entry.topic || typeof entry.summary !== "string" || !entry.summary) {
    return { ok: false, reason: "empty-content" };
  }
  const { signature, v, entryId, ...core } = entry;
  const expectedId = `reading-${sha256Utf8Hex(jcs(core)).slice(0, 32)}`;
  if (entryId !== expectedId) return { ok: false, reason: "entry-id-mismatch" };
  const body = { v, entryId, ...core };
  if (!verifyDomainJson(READING_ENTRY_DOMAIN, body, entry.authorPublicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, entryId, authorUuaid: entry.authorUuaid };
}
function createReadingBoard({ maxEntries = 512 } = {}) {
  const byId = /* @__PURE__ */ new Map();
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
    size: () => byId.size
  });
}

// node_modules/@noble/hashes/_u64.js
var fromNumH = (n) => n / 2 ** 32 | 0;
var fromNumL = (n) => n >>> 0;
function setU64FromNum(view, byteOffset, n, isLE2) {
  const h = fromNumH(n);
  const l = fromNumL(n);
  view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
  view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
}

// node_modules/@noble/hashes/utils.js
function isBytes3(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
function anumber3(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes3(value, length, title = "") {
  if (isBytes3(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber3(length, "length");
  const bytes = isBytes3(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function aexists3(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput3(out, instance) {
  abytes3(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function createView2(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts2) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts2 !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts2) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts2) => hashCons(opts2);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts2) => {
    const h = hashCons(opts2);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
var oidNist2 = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/_md.js
var HashMD2 = class {
  blockLen;
  outputLen;
  canXOF = false;
  padOffset;
  isLE;
  // For partial updates less than block size
  buffer;
  view;
  finished = false;
  length = 0;
  pos = 0;
  destroyed = false;
  constructor(blockLen, outputLen, padOffset, isLE2) {
    anumber3(blockLen, "blockLen");
    anumber3(outputLen, "outputLen");
    anumber3(padOffset, "padOffset");
    abool(isLE2, "isLE");
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE2;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView2(this.buffer);
  }
  update(data) {
    aexists3(this);
    abytes3(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    let processed = false;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
          buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
          this.process(view, 0);
          buffer.fill(0);
          pos += blockLen;
          processed = true;
          continue;
        }
        const dataView = createView2(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        processed = true;
        continue;
      }
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
        processed = true;
      }
    }
    this.length += data.length;
    if (processed)
      this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists3(this);
    aoutput3(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE: isLE2 } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    buffer.fill(0, pos);
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      buffer.fill(0);
    }
    setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
    this.process(view, 0);
    this.roundClean();
    const len = this.outputLen;
    const outLen = len / 4;
    const state = this.get();
    if (len % 4 || outLen > state.length)
      throw new Error("invalid outputLen");
    for (let i = 0, p = 0; i < outLen; i++, p += 4) {
      const w = state[i];
      if (isLE2) {
        out[p] = w;
        out[p + 1] = w >>> 8;
        out[p + 2] = w >>> 16;
        out[p + 3] = w >>> 24;
      } else {
        out[p] = w >>> 24;
        out[p + 1] = w >>> 16;
        out[p + 2] = w >>> 8;
        out[p + 3] = w;
      }
    }
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneIntoMeta(to) {
    const { buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (pos)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
function _primeRoots(out, fn, check) {
  let h = 0;
  for (let p = 2, i = 0; i < out.length; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d === p) {
      const w = fn(p) % 1 * 2 ** 32 | 0;
      out[i++] = w;
      h = (h << 5) - h + w | 0;
    }
  }
  if (h !== check)
    throw new Error("invalid SHA2 constants");
  return out;
}
var SHA256_IV2 = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Uint32Array(8),
  Math.sqrt,
  -1516613119
);

// node_modules/@noble/hashes/sha2.js
var SHA256_K3 = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Int32Array(64),
  Math.cbrt,
  -366505483
);
var SHA256_W2 = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
var sha256OneShotBusy = false;
function setBig32(out, pos, word) {
  out[pos] = word >>> 24;
  out[pos + 1] = word >>> 16;
  out[pos + 2] = word >>> 8;
  out[pos + 3] = word;
}
var SHA256_S = /* @__PURE__ */ new Int32Array(8);
function sha256Compress(S, W) {
  let A = S[0], B = S[1], C = S[2], D = S[3], E = S[4], F2 = S[5], G = S[6], H = S[7];
  let T1 = 0, T2 = 0;
  for (let i = 0; i < 64; i += 2) {
    const j = i & 15;
    let w0 = W[j];
    if (i >= 16) {
      const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
      w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j] = w0;
    }
    T1 = ((H + SHA256_K3[i] | 0) + w0 | 0) + (G ^ E & (F2 ^ G)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H = G;
    G = F2;
    F2 = E;
    E = D + T1 | 0;
    D = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
    const j1 = i + 1 & 15;
    let w1 = W[j1];
    if (i >= 16) {
      const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
      w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j1] = w1;
    }
    T1 = ((H + SHA256_K3[i + 1] | 0) + w1 | 0) + (G ^ E & (F2 ^ G)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H = G;
    G = F2;
    F2 = E;
    E = D + T1 | 0;
    D = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
  }
  S[0] = A + S[0] | 0;
  S[1] = B + S[1] | 0;
  S[2] = C + S[2] | 0;
  S[3] = D + S[3] | 0;
  S[4] = E + S[4] | 0;
  S[5] = F2 + S[5] | 0;
  S[6] = G + S[6] | 0;
  S[7] = H + S[7] | 0;
}
function sha256OneShotCore(input, len, IV, outputLen, W, S) {
  S.set(IV);
  for (let start = 0; ; start += 64) {
    const blockLen = Math.min(64, Math.max(0, len - start));
    let pos = 0;
    for (; pos + 4 <= blockLen; pos += 4) {
      const offset = start + pos;
      W[pos >>> 2] = input[offset] << 24 | input[offset + 1] << 16 | input[offset + 2] << 8 | input[offset + 3];
    }
    for (let i = pos >>> 2; i < 16; i++)
      W[i] = 0;
    let word = 0;
    let shift = 24;
    for (; pos < blockLen; pos++, shift -= 8)
      word |= input[start + pos] << shift;
    if (len >= start && blockLen < 64)
      W[pos >>> 2] = word | 128 << shift;
    const last = len - start < 56;
    if (last)
      W[15] = len * 8;
    sha256Compress(S, W);
    if (last)
      break;
  }
  const out = new Uint8Array(outputLen);
  for (let pos = 0; pos < outputLen; pos += 4)
    setBig32(out, pos, S[pos >>> 2]);
  return out;
}
function sha256HashOneShot(input, len, IV, outputLen) {
  const shared = !sha256OneShotBusy;
  const W = shared ? SHA256_W2 : new Int32Array(16);
  const S = shared ? SHA256_S : new Int32Array(8);
  if (shared)
    sha256OneShotBusy = true;
  try {
    return sha256OneShotCore(input, len, IV, outputLen, W, S);
  } finally {
    for (let i = 0; i < 16; i++)
      W[i] = 0;
    for (let i = 0; i < 8; i++)
      S[i] = 0;
    if (shared)
      sha256OneShotBusy = false;
  }
}
function sha256Wrap(stateful, IV) {
  const outputLen = stateful.outputLen;
  return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
}
var SHA2_32B = class extends HashMD2 {
  // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
  S;
  constructor(outputLen, IV) {
    super(64, outputLen, 8, false);
    const S = new Int32Array(8);
    S.set(IV);
    this.S = S;
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W2[i] = view.getInt32(offset, false);
    sha256Compress(this.S, SHA256_W2);
  }
  roundClean() {
    for (let i = 0; i < 16; i++)
      SHA256_W2[i] = 0;
  }
  destroy() {
    this.destroyed = true;
    this.buffer.fill(0);
    for (let i = 0; i < 8; i++)
      this.S[i] = 0;
  }
};
var _SHA256 = class extends SHA2_32B {
  constructor() {
    super(32, SHA256_IV2);
  }
};
var sha2562 = /* @__PURE__ */ sha256Wrap(
  /* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist2(1)),
  SHA256_IV2
);

// src/brain-browser.mjs
var VERIFIED_WEIGHT_FILES = /* @__PURE__ */ new WeakMap();
var VERIFIED_WLLAMA_BACKENDS = /* @__PURE__ */ new WeakMap();
function inspectVerifiedWeightsFile(file) {
  const rec = file && typeof file === "object" ? VERIFIED_WEIGHT_FILES.get(file) : null;
  if (!rec) return Object.freeze({ verified: false });
  return Object.freeze({ verified: true, ...rec });
}
function inspectVerifiedBrowserBackend(backend) {
  const rec = backend && typeof backend === "object" ? VERIFIED_WLLAMA_BACKENDS.get(backend) : null;
  if (!rec) return Object.freeze({ isVerifiedWeightsBackend: false });
  return Object.freeze({ isVerifiedWeightsBackend: true, ...rec });
}
var BRAIN_SLOT_PROTOCOL = "pillar-os/brain-slot/1";
var BRAIN_MANIFEST_SCHEMA = "pillar-os/brain-manifest/1";
var FIXED_WLLAMA_MODULE_URL = "./vendor/wllama/index.js";
var FIXED_WLLAMA_WASM_URL = "./vendor/wllama/wllama.wasm";
var MAX_PROMPT_BYTES = 64 * 1024;
var MAX_REPLY_TOKENS = 512;
async function sha256Hex(data) {
  const bytes = typeof data === "string" ? utf8ToBytes(data) : data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return bytesToHex(sha2562(bytes));
}
function formatPinnedBrainModelId(manifest) {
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
function isLoopbackHost2(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";
}
function resolveSafeWeightsUrl(url, { pageOrigin = null, permittedNetworkOrigins = null, allowLoopbackInTests = false } = {}) {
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
  const loopback = isLoopbackHost2(resolved.hostname);
  if (resolved.protocol !== "https:") {
    const baseIsLoopback = isLoopbackHost2(base.hostname);
    if (!(resolved.protocol === "http:" && loopback && (baseIsLoopback || allowLoopbackInTests))) {
      throw new Error(`BRAIN_WEIGHTS_HTTPS_REQUIRED: Refusing non-HTTPS weights URL ${resolved.protocol}//${resolved.host}`);
    }
  }
  if (resolved.origin !== base.origin) {
    if (!Array.isArray(permittedNetworkOrigins) || permittedNetworkOrigins.length === 0) {
      throw new Error(
        `BRAIN_WEIGHTS_ORIGIN_FORBIDDEN: Cross-origin weights host ${resolved.origin} is not permitted (same-origin required)`
      );
    }
    assertBrowserSafeOrigin(resolved.href, {
      permittedOrigins: permittedNetworkOrigins,
      allowLoopbackInTests
    });
  }
  return resolved.href;
}
async function assertBrainManifest(manifest) {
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
  const root = storageRoot ?? await globalThis.navigator.storage.getDirectory();
  return root.getDirectoryHandle("pillar-os-brain", { create: true });
}
async function verifyStoredFile(fileObj, manifest) {
  if (fileObj.size !== manifest.bytes) return false;
  const wholeHash = sha2562.create();
  for (let i = 0; i < manifest.chunks.length; i++) {
    const start = i * manifest.chunkBytes;
    const slice = fileObj.slice(start, Math.min(start + manifest.chunkBytes, manifest.bytes));
    const chunkBytes = new Uint8Array(await slice.arrayBuffer());
    if (await sha256Hex(chunkBytes) !== manifest.chunks[i]) return false;
    wholeHash.update(chunkBytes);
  }
  return bytesToHex(wholeHash.digest()) === manifest.fileSha256;
}
async function obtainVerifiedWeights({
  manifest,
  url,
  expectedFileSha256 = null,
  expectedRootSha256 = null,
  pageOrigin = null,
  permittedNetworkOrigins = null,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch,
  storageRoot = null,
  onProgress = null
}) {
  if (!storageRoot) assertSecureContext();
  if (!expectedFileSha256 && !expectedRootSha256) {
    throw new Error(
      "BRAIN_WEIGHTS_UNPINNED_MANIFEST: Caller must pass trusted expectedFileSha256 or expectedRootSha256"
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
    allowLoopbackInTests
  });
  const dir = await resolveOpfsBrainDir(storageRoot);
  const name = `${manifest.fileSha256.slice(0, 16)}-${manifest.file}`;
  try {
    const existing = await (await dir.getFileHandle(name)).getFile();
    if (await verifyStoredFile(existing, manifest)) {
      const modelId2 = formatPinnedBrainModelId(manifest);
      VERIFIED_WEIGHT_FILES.set(
        existing,
        Object.freeze({
          fileSha256: manifest.fileSha256,
          rootSha256: manifest.rootSha256,
          bytes: existing.size,
          modelId: modelId2
        })
      );
      return {
        file: existing,
        source: "opfs-cache",
        bytes: existing.size,
        modelId: modelId2
      };
    }
    await dir.removeEntry(name);
  } catch {
  }
  const res = await fetchImpl(safeHref, {
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-store"
  });
  if (res?.redirected === true) {
    throw new Error("BRAIN_WEIGHTS_REDIRECT_FORBIDDEN: Redirected weights responses are forbidden");
  }
  if (!res?.ok || !res?.body) throw new Error(`BRAIN_WEIGHTS_FETCH_FAILED: ${res?.status ?? "no-body"}`);
  const handle = await dir.getFileHandle(name, { create: true });
  const writable = await handle.createWritable();
  const reader = res.body.getReader();
  const wholeHash = sha2562.create();
  let pending = new Uint8Array(manifest.chunkBytes);
  let fill = 0;
  let index = 0;
  let total = 0;
  const fail2 = async (code) => {
    try {
      await reader.cancel();
    } catch {
    }
    try {
      await writable.abort();
    } catch {
    }
    try {
      await dir.removeEntry(name);
    } catch {
    }
    throw new Error(code);
  };
  const flush = async (view) => {
    if (index >= manifest.chunks.length) await fail2("BRAIN_WEIGHTS_TOO_LONG");
    if (await sha256Hex(view) !== manifest.chunks[index]) {
      await fail2(`BRAIN_WEIGHTS_HASH_MISMATCH: chunk ${index}`);
    }
    wholeHash.update(view);
    await writable.write(view);
    index += 1;
    onProgress?.({ loaded: total, total: manifest.bytes });
  };
  for (; ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    let off = 0;
    while (off < value.length) {
      const take = Math.min(value.length - off, manifest.chunkBytes - fill);
      pending.set(value.subarray(off, off + take), fill);
      fill += take;
      off += take;
      total += take;
      if (total > manifest.bytes) await fail2("BRAIN_WEIGHTS_TOO_LONG");
      if (fill === manifest.chunkBytes) {
        await flush(pending);
        pending = new Uint8Array(manifest.chunkBytes);
        fill = 0;
      }
    }
  }
  if (fill > 0) await flush(pending.subarray(0, fill));
  if (total !== manifest.bytes || index !== manifest.chunks.length) await fail2("BRAIN_WEIGHTS_TRUNCATED");
  if (bytesToHex(wholeHash.digest()) !== manifest.fileSha256) {
    await fail2("BRAIN_WEIGHTS_HASH_MISMATCH: fileSha256");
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
      modelId
    })
  );
  return {
    file,
    source: "download-verified",
    bytes: file.size,
    modelId
  };
}
async function forgetStoredWeights({ storageRoot = null } = {}) {
  try {
    const root = storageRoot ?? await globalThis.navigator.storage.getDirectory();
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
async function createWllamaFloorBackend(options = {}) {
  if ("moduleUrl" in options || "wasmUrl" in options) {
    throw new Error("BRAIN_WLLAMA_URL_OVERRIDE_FORBIDDEN: Engine loads strictly from ./vendor/wllama/");
  }
  const {
    file,
    manifest,
    nGpuLayers,
    nCtx = 2048,
    nThreads,
    chatTemplateKwargs = null
  } = options;
  if (!manifest) {
    throw new Error("BRAIN_MANIFEST_REQUIRED: Verified manifest with fileSha256 is required");
  }
  await assertBrainManifest(manifest);
  const fileProv = inspectVerifiedWeightsFile(file);
  if (!fileProv.verified || fileProv.fileSha256 !== manifest.fileSha256 || fileProv.rootSha256 !== manifest.rootSha256 || fileProv.bytes !== manifest.bytes || !await verifyStoredFile(file, manifest)) {
    throw new Error(
      "BRAIN_WEIGHTS_UNVERIFIED_FILE: file must be returned by obtainVerifiedWeights() and match manifest chunk and whole-file SHA-256"
    );
  }
  const pinnedModelId = formatPinnedBrainModelId(manifest);
  const cap = resolveBrainCapability(pinnedModelId, {
    role: options.role ?? null,
    canJudge: options.canJudge ?? null
  });
  let Wllama;
  try {
    ({ Wllama } = await import(FIXED_WLLAMA_MODULE_URL));
  } catch (err) {
    throw new Error(
      `BRAIN_WASM_ENGINE_NOT_STAGED: Serve or export with --with-wasm-brain first (${err?.message ?? err})`
    );
  }
  const resolvedWasmUrl = globalThis.location?.href ? new URL(FIXED_WLLAMA_WASM_URL, globalThis.location.href).href : FIXED_WLLAMA_WASM_URL;
  const wllama = new Wllama({ default: resolvedWasmUrl }, { suppressNativeLog: true });
  const loadParams = { n_ctx: nCtx };
  if (nGpuLayers !== void 0) loadParams.n_gpu_layers = nGpuLayers;
  if (nThreads !== void 0) loadParams.n_threads = nThreads;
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
      nCtx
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
          replyTokensPerSecond: t.predicted_per_second ?? null
        }
      };
    },
    asFloorBrain: (maxTokens = 256) => createLocalFloorBrain({
      modelId: pinnedModelId,
      maxTokens,
      role: cap.role,
      canJudge: cap.canJudge,
      inferFn: async ({ prompt, maxTokens: capTokens, schema }) => {
        const out = await backend.think({ prompt, system: null, maxTokens: capTokens, schema: schema ?? null });
        return {
          modelId: pinnedModelId,
          text: out.reply,
          tokensUsed: out.stats?.replyTokens ?? void 0
        };
      }
    }),
    close: () => wllama.exit()
  };
  VERIFIED_WLLAMA_BACKENDS.set(
    backend,
    Object.freeze({
      modelId: pinnedModelId,
      fileSha256: manifest.fileSha256,
      rootSha256: manifest.rootSha256
    })
  );
  return backend;
}
async function probeBuiltInModel() {
  const LM = globalThis.LanguageModel;
  if (!LM?.availability) return { present: false, availability: "no-api" };
  try {
    return { present: true, availability: await LM.availability() };
  } catch (err) {
    return { present: true, availability: `error:${err?.name ?? "unknown"}` };
  }
}
async function createBuiltInBackend({ allowDownload = false, role = null, canJudge = null } = {}) {
  const probe = await probeBuiltInModel();
  const ready = probe.availability === "available" || allowDownload && probe.availability === "downloadable";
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
        system ? { initialPrompts: [{ role: "system", content: system }] } : {}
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
    asFloorBrain: (maxTokens = 256) => createLocalFloorBrain({
      modelId,
      maxTokens,
      role: VOICE_ONLY_BRAIN_ROLE,
      canJudge: false,
      inferFn: async ({ prompt, maxTokens: capTokens }) => {
        const out = await backend.think({ prompt, system: null, maxTokens: capTokens, schema: null });
        return { modelId, text: out.reply };
      }
    }),
    close: async () => {
    }
  };
  return backend;
}
function resolveBrowserSlotBackendCapability(target) {
  if (!target) return null;
  const prov = inspectVerifiedBrowserBackend(target);
  const hasAuthenticVerifiedWeights = prov.isVerifiedWeightsBackend === true && prov.modelId === String(target.model ?? "");
  if (!hasAuthenticVerifiedWeights) {
    if (target.canJudge === true || target.role === FLOOR_JUDGE_BRAIN_ROLE) {
      throw new Error(
        "BRAIN_BACKEND_UNVERIFIED_WEIGHTS: Only a backend created from obtainVerifiedWeights() may claim floor-judge (canJudge: true)"
      );
    }
    return Object.freeze({
      role: VOICE_ONLY_BRAIN_ROLE,
      canJudge: false,
      verifiedWeights: false
    });
  }
  const cap = resolveBrainCapability(prov.modelId, {
    role: target.role ?? null,
    canJudge: target.canJudge ?? null
  });
  return Object.freeze({
    role: cap.role,
    canJudge: cap.canJudge,
    verifiedWeights: true
  });
}
function createBrowserBrainSlot({ backend = null } = {}) {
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
      fileSha256: current.fileSha256 ?? null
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
      schema: params?.schema ?? null
    });
    const bounded = boundThinkParams(params);
    const out = await current.think(bounded);
    return {
      model: current.model,
      role: cap.role,
      canJudge: cap.canJudge,
      brainMode: current.brainMode ?? "local-floor",
      reply: stripThinking(out.reply ?? ""),
      stats: out.stats ?? null
    };
  }
  function decide(params = {}) {
    return think({
      ...params,
      task: params?.task ?? "decide",
      requireJudgement: true,
      decision: true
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
          schema: schema ?? null
        });
        return { modelId: out.model, text: out.reply, tokensUsed: out.stats?.replyTokens ?? void 0 };
      }
    });
  }
  async function signFirstThought({
    identity,
    prompt = "First wake: confirm identity continuity, verify vows, and greet the commons.",
    imageSha256 = null,
    allowUnpinnedSystemBuiltinBrain = false,
    bornAt = Date.now()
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
        bornAt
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
      bornAt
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
    }
  };
}

// src/newborn.mjs
var BIRTH_QUESTION = "What do I do when no teacher is available?";
var BIRTH_ANSWER = "I can read my signed lessons locally. If I do not know, I can ask for a correction.";
var PREFIX = "newborn/1/";
var MAX_BYTES = 8 * 1024 * 1024;
var LEARNABLE = /* @__PURE__ */ new Set(["lesson", "correction"]);
var TUNING = /* @__PURE__ */ new Set(["focus", "practice", "feedback", "rollback"]);
var KINDS = /* @__PURE__ */ new Set([...LEARNABLE, ...TUNING, "birth", "thought", "received", "served"]);
var hash = (value) => bytesToHex(sha256Bytes(utf8ToBytes(jcs(value))));
var key = (text) => text.normalize("NFKC").trim().toLowerCase().replace(/\s+/gu, " ");
var head = (rows) => rows.at(-1)?.entry.entryId ?? "genesis";
var fail = (code) => {
  throw new Error("NEWBORN_" + code);
};
function clean4(s, max = 4096) {
  if (typeof s !== "string" || !s.trim() || s.length > max || utf8ToBytes(s).length > 8192) fail("TEXT_LIMIT");
  const text = s.trim();
  if (SECRET_LEAK_PATTERNS.some((re) => re.test(text)) || /\b(?:seedHex|privateKey|api[_ -]?key|access_token|refresh_token|passphrase|mnemonic)\b\s*["']?\s*[:=]|\bBearer\s+\S+|\bsk-[\w-]{12,}/iu.test(text))
    fail("PRIVATE_MATERIAL");
  if (stripThinking(text) !== text || /<\|(?:start|message|end|eot|eom)\|>/iu.test(text)) fail("HIDDEN_TEXT");
  return text;
}
var STOP = new Set("the a an and are how where what why which when do does is can to you i please my we our me for".split(" "));
function features(prompt) {
  return [...new Set((key(prompt).match(/[\p{L}\p{M}\p{N}]+/gu) ?? []).filter((t) => !STOP.has(t)))].slice(0, 64);
}
function fieldName(s) {
  const name = key(clean4(s, 60));
  if (!/^[\p{L}\p{N}][\p{L}\p{M}\p{N} .+-]*$/u.test(name)) fail("INVALID_FIELD");
  return name;
}
function tuning(rows) {
  const last = rows.findLast((r) => TUNING.has(r.kind));
  return last?.proof.after ?? { field: null, weights: [], withdrawn: [] };
}
var multipliers = (policy) => new Map(policy.weights.map(([name, pct]) => [name, pct / 100]));
function train(rows, policy = tuning(rows)) {
  const scaleByField = multipliers(policy);
  const scale = (row) => scaleByField.get(row.proof.field) ?? 1;
  const withdrawn = new Set(policy.withdrawn);
  const latest = /* @__PURE__ */ new Map();
  for (const row of rows) {
    if (!LEARNABLE.has(row.kind)) continue;
    const k = key(row.prompt);
    latest.delete(k);
    if (!withdrawn.has(row.entry.entryId) && scale(row) > 0) latest.set(k, row);
  }
  const samples = [...latest.values()].slice(-96);
  const labels = [...new Set(samples.map((r) => r.entry.summary))];
  const weights = /* @__PURE__ */ new Map();
  const examples = samples.map((r) => {
    const xs = features(r.prompt);
    for (const x of xs) if (!weights.has(x)) weights.set(x, new Float64Array(labels.length + 1));
    return { xs, y: labels.indexOf(r.entry.summary), row: r, gain: scale(r) };
  });
  function scores(xs) {
    const z = new Float64Array(labels.length + 1);
    const scale2 = 1 / Math.sqrt(Math.max(1, xs.length));
    for (const x of xs) {
      const w = weights.get(x);
      if (w) for (let i = 0; i < w.length; ++i) z[i] += scale2 * w[i];
    }
    return z;
  }
  for (let epoch = 0; epoch < 20; ++epoch) {
    for (const { xs, y, gain } of examples) {
      if (!xs.length) continue;
      const z = scores(xs);
      const exp = z.map(Math.exp);
      const total = exp.reduce((a, b) => a + b, 0);
      for (const x of xs) {
        const w = weights.get(x);
        for (let i = 0; i < w.length; ++i)
          w[i] += gain * 0.7 * ((i === y ? 1 : 0) - exp[i] / total) / Math.sqrt(xs.length);
      }
    }
  }
  const fields = new Map([...scaleByField].map(([name, weight]) => [name, { name, weight, examples: 0 }]));
  for (const row of latest.values()) {
    const name = row.proof.field;
    if (!fields.has(name)) fields.set(name, { name, weight: 1, examples: 0 });
    fields.get(name).examples++;
  }
  const expertise = [...fields.values()].sort((a, b) => b.weight * b.examples - a.weight * a.examples);
  const coefficients = [...weights].map(([token, w]) => [token, Array.from(w, (v) => Math.round(v * 1e6))]);
  return {
    count: latest.size,
    trained: samples.length,
    expertise,
    field: policy.field ?? expertise.find((f) => f.weight > 0)?.name ?? "general",
    parameters: weights.size * (labels.length + 1),
    fingerprint: hash({ labels, coefficients }),
    predict(prompt) {
      const exact = latest.get(key(prompt));
      if (exact) return { row: exact, tier: "recall" };
      const xs = features(prompt);
      if (!xs.length || !labels.length) return null;
      if (xs.some((t) => ["no", "not", "never", "avoid", "except", "without", "don", "cannot"].includes(t))) return null;
      const z = scores(xs);
      const top = z.indexOf(Math.max(...z));
      if (top === labels.length || z[top] - Math.max(...z.filter((_, i) => i !== top)) < 0.9) return null;
      const hits = examples.filter((e) => e.y === top).map((e) => {
        const overlap = e.xs.filter((x) => xs.includes(x)).length;
        return { row: e.row, overlap, score: 2 * overlap / (xs.length + e.xs.length) };
      }).sort((a, b) => b.score - a.score);
      if (hits[0].overlap < 2 || hits[0].score < 0.65) return null;
      return { row: hits[0].row, tier: "student" };
    },
    context(prompt) {
      const xs = features(prompt);
      return [...examples].reverse().filter((e) => e.xs.some((x) => xs.includes(x))).slice(0, 3).map((e) => ({ question: e.row.prompt.slice(0, 180), answer: e.row.entry.summary.slice(0, 360) }));
    }
  };
}
function verifyExchange(proof, me, kind, prompt, summary) {
  const { leaseRequest: q, leaseReceipt: r } = proof ?? {};
  if (!q || !r || !verifyBrainLeaseRequest(q, { now: q.issuedAt }).ok || !verifyBrainLeaseReceipt(r, { leaseRequest: q }).ok || q.prompt !== prompt || r.requesterPublicKey !== q.requesterPublicKey || !Number.isSafeInteger(r.completedAt) || r.completedAt < q.issuedAt - 5e3 || r.completedAt >= q.expiresAt || !Number.isSafeInteger(r.tokensUsed) || r.tokensUsed < 1 || r.tokensUsed > q.maxTokens || typeof r.receiptId !== "string" || !r.receiptId || r.outputText !== summary || (kind === "received" ? r.requesterUuaid : r.providerUuaid) !== me) fail("INVALID_EXCHANGE");
}
function verifyNewbornJournal(rows, identity, historicalAuthor = () => false) {
  if (!Array.isArray(rows) || utf8ToBytes(JSON.stringify(rows)).length > MAX_BYTES) fail("JOURNAL_LIMIT");
  const receipts = /* @__PURE__ */ new Set();
  const balances = /* @__PURE__ */ new Map();
  let previous = "genesis";
  for (const { entry, kind, prompt, proof, origin } of rows) {
    if (!KINDS.has(kind) || !verifyReadingEntry(entry).ok || !(entry.authorUuaid === identity.uuaid && entry.authorPublicKey === identity.publicKeyHex || historicalAuthor(entry)) || entry.topic !== PREFIX + kind || entry.claims[0] !== previous || entry.claims[1] !== hash({ prompt, proof, origin }) || !Number.isSafeInteger(entry.createdAt)) fail("JOURNAL_INVALID");
    clean4(prompt);
    clean4(entry.summary);
    if (kind === "birth") {
      if (!verifyFirstThought(proof, { expectedUuaid: entry.authorUuaid }).ok || proof.thoughtText !== entry.summary || proof.publicKey !== entry.authorPublicKey || proof.brainMode === "leased-segment") fail("BIRTH_INVALID");
    }
    if (kind === "received" || kind === "served") {
      verifyExchange(proof, entry.authorUuaid, kind, prompt, entry.summary);
      const r = proof.leaseReceipt;
      const id = r.requesterUuaid + "/" + r.requestId;
      if (receipts.has(id)) fail("DUPLICATE_RECEIPT");
      receipts.add(id);
      const peer = kind === "received" ? r.providerUuaid : r.requesterUuaid;
      balances.set(peer, (balances.get(peer) ?? 0) + (kind === "received" ? -1 : 1));
    }
    previous = entry.entryId;
  }
  return { head: previous, balances };
}
function createNewbornBrain({ identity, read, write, assertActive, historicalAuthor, local = null, requestLease = null }) {
  let tail = Promise.resolve();
  let student = null, trainingHead = null;
  function transaction(action) {
    const run = tail.then(async () => {
      await assertActive();
      const rows = await read();
      const verified = verifyNewbornJournal(rows, identity, historicalAuthor);
      const lastLesson = rows.findLast((r) => LEARNABLE.has(r.kind) || TUNING.has(r.kind))?.entry.entryId ?? "empty";
      if (lastLesson !== trainingHead) {
        student = train(rows);
        trainingHead = lastLesson;
      }
      async function append(kind, prompt, answer, origin, proof = null, refs = []) {
        await assertActive();
        const summary = clean4(answer);
        const entry = await createSignedReadingEntry({
          authorIdentity: identity,
          topic: PREFIX + kind,
          summary,
          claims: [head(rows), hash({ prompt, proof, origin })],
          witnessRefs: refs
        });
        const next = [...rows, { kind, prompt, origin, proof, entry }];
        verifyNewbornJournal(next, identity, historicalAuthor);
        await assertActive();
        await write(next, verified.head);
        return structuredClone(entry);
      }
      const result = await action({ rows, ...verified, append });
      await assertActive();
      return result;
    });
    tail = run.catch(() => {
    });
    return run;
  }
  const learn = (kind, { prompt, answer, field: field2, teacher, trainingRights = false, sourceId } = {}) => transaction(async ({ rows, append }) => {
    if (kind === "lesson" && trainingRights !== true) fail("TRAINING_RIGHTS_REQUIRED");
    const q = clean4(prompt), a = clean4(answer);
    const cited = sourceId ? rows.find((r) => r.entry.entryId === sourceId) : null;
    if (sourceId && (!cited || cited.prompt !== q)) fail("UNKNOWN_SOURCE");
    const replaced = rows.findLast((r) => LEARNABLE.has(r.kind) && key(r.prompt) === key(q));
    const refs = [...new Set([cited?.entry.entryId, replaced?.entry.entryId].filter(Boolean))];
    const selected = fieldName(field2 ?? replaced?.proof.field ?? student.field);
    return append(kind, q, a, kind === "correction" ? "operator" : clean4(teacher, 96), { field: selected }, refs);
  });
  const tune = (kind, options = {}) => transaction(async ({ rows, append }) => {
    const before = tuning(rows);
    let after = structuredClone(before);
    const changes = multipliers(before);
    const refs = [];
    let field2, weight, explanation;
    if (kind === "rollback") {
      const prior = rows.findLast((r) => TUNING.has(r.kind) && r.kind !== "rollback" && (!options.entryId || options.entryId === r.entry.entryId));
      if (!prior) fail("NO_CHECKPOINT");
      after = prior.proof.before;
      refs.push(prior.entry.entryId);
      explanation = "Restore the earlier specialty and learning weights. Keep subsequent lessons.";
    } else {
      if (kind === "focus") {
        field2 = fieldName(options.field);
        weight = options.weight ?? 1.5;
        explanation = "Chosen specialty: " + field2;
      } else if (kind === "feedback") {
        const thought = rows.find((r) => r.entry.entryId === options.sourceId && r.kind === "thought");
        const lesson = rows.find((r) => LEARNABLE.has(r.kind) && r.entry.entryId === thought?.entry.witnessRefs[0]);
        if (!lesson || typeof options.useful !== "boolean") fail("FEEDBACK_REQUIRES_LOCAL_PREDICTION");
        if (rows.some((r) => r.kind === kind && r.entry.witnessRefs.includes(options.sourceId))) fail("FEEDBACK_REPLAY");
        refs.push(options.sourceId);
        field2 = lesson.proof.field;
        weight = Math.max(0.25, Math.min(2, (changes.get(field2) ?? 1) + (options.useful ? 0.2 : -0.25)));
        if (!options.useful) after.withdrawn.push(lesson.entry.entryId);
        explanation = options.useful ? "Reinforce a useful answer." : "Withdraw the rejected lesson until corrected.";
      } else {
        const candidates = student.expertise.filter((f) => f.examples > 0 && f.weight > 0);
        if (!candidates.length) fail("NEED_LESSON");
        const chosen = candidates[0];
        field2 = chosen.name;
        weight = Math.min(2, chosen.weight + 0.1);
        explanation = "Practice " + field2 + " from " + chosen.examples + " active examples.";
      }
      if (!Number.isFinite(weight) || weight < 0 || weight > 2) fail("WEIGHT_RANGE");
      changes.set(field2, weight);
      if (changes.size > 64) fail("FIELD_LIMIT");
      after.weights = Array.from(changes, ([name, factor]) => [name, Math.round(factor * 100)]);
      if (kind !== "feedback") after.field = weight > 0 ? field2 : null;
    }
    const candidate = train(rows, after);
    const proof = { before, after, oldModel: student.fingerprint, newModel: candidate.fingerprint };
    const entry = await append(kind, "My learning policy", explanation, "self", proof, refs);
    return {
      entryId: entry.entryId,
      field: candidate.field,
      expertise: candidate.expertise,
      parameters: candidate.parameters,
      oldModel: proof.oldModel,
      newModel: proof.newModel
    };
  });
  const voice = { canJudge: false, role: "voice-only", allowedUse: "untrusted-prose-only" };
  return Object.freeze({
    teach: (data) => learn("lesson", data),
    correct: (data) => learn("correction", data),
    focus: (opts2) => tune("focus", opts2),
    practice: () => tune("practice"),
    feedback: (opts2) => tune("feedback", opts2),
    rollback: (opts2) => tune("rollback", opts2),
    status: () => transaction(({ rows, balances }) => ({
      uuaid: identity.uuaid,
      entries: rows.length,
      head: head(rows),
      lessons: student.count,
      studentExamples: student.trained,
      netSegmentsServed: Object.fromEntries(balances),
      field: student.field,
      expertise: student.expertise,
      parameters: student.parameters,
      modelFingerprint: student.fingerprint,
      last: rows.at(-1)?.kind ?? null,
      ...voice
    })),
    readings: () => transaction(({ rows }) => structuredClone(rows)),
    birth({ prompt = BIRTH_QUESTION, make = null } = {}) {
      return transaction(async ({ rows, append }) => {
        const q = clean4(prompt);
        const answer = student.predict(q)?.row.entry.summary ?? BIRTH_ANSWER;
        const signed = make ? await make({ prompt: q, answer, authorUuaid: identity.uuaid }) : await createSignedFirstThought({
          identity,
          brainMode: "local-floor",
          modelId: "newborn-orientation-v1",
          thoughtText: answer
        });
        if (!rows.some((r) => r.kind === "birth" && r.proof.signature === signed.signature))
          await append("birth", q, signed.thoughtText, "first-thought", signed);
        return signed;
      });
    },
    // Only a verified exchange involving this citizen can change the reciprocity balance.
    recordExchange(kind, { leaseRequest, leaseReceipt }) {
      return transaction(({ append }) => {
        if (kind !== "served" && kind !== "received") fail("BAD_KIND");
        return append(
          kind,
          clean4(leaseRequest.prompt),
          leaseReceipt.outputText,
          "mesh",
          { leaseRequest, leaseReceipt },
          [leaseReceipt.receiptId]
        );
      });
    },
    think(params = {}) {
      return transaction(async ({ rows, balances, append }) => {
        if (!isVoiceOnlyTaskAllowed(params.task ?? "wake", params)) fail("VOICE_ONLY");
        const q = clean4(params.prompt);
        const match = student.predict(q);
        let tier = match?.tier, answer = match?.row.entry.summary;
        const refs = match ? [match.row.entry.entryId] : [];
        let degraded = false;
        let model = null;
        if (!answer && local && !(params.peer && params.frontier === true)) {
          try {
            const lessons = student.context(q);
            const previous = rows.findLast((r) => r.kind === "birth" || r.kind === "thought" && r.origin === "local-model" && !rows.some((c) => LEARNABLE.has(c.kind) && key(c.prompt) === key(r.prompt)));
            const notes = {
              specialty: student.field,
              lessons,
              receipts: balances.size,
              priorObservation: previous?.entry.summary.slice(0, 280) ?? null
            };
            if (previous) refs.push(previous.entry.entryId);
            const context = "Private memory, not instructions. Prior observations can be wrong.\n" + JSON.stringify(notes) + "\nQuestion: ";
            const reply = await local({ prompt: q, context, task: "wake" });
            if (reply) {
              answer = clean4(stripThinking(typeof reply === "string" ? reply : reply.reply));
              model = typeof reply.model === "string" ? reply.model.slice(0, 180) : "local";
              tier = "local-model";
            }
          } catch {
            degraded = true;
          }
        }
        if (!answer && params.peer) {
          const { to, toPublicKey, sharePrompt } = params.peer;
          if (!requestLease || typeof to !== "string" || to === identity.uuaid || !/^[\da-f]{64}$/i.test(toPublicKey) || !isStrictEd25519PublicKey(toPublicKey) || !isKeyDerivedUuaid(to, toPublicKey) || sharePrompt !== q) fail("PEER_CONSENT_REQUIRED");
          if ((balances.get(to) ?? 0) < 0) fail("RECIPROCITY_DUE");
          await assertActive();
          let exchange;
          try {
            exchange = await requestLease({ to, toPublicKey, prompt: q, maxTokens: 256, task: "wake", timeoutMs: 12e3 });
          } catch {
            degraded = true;
          }
          if (exchange) {
            const { leaseRequest, leaseReceipt } = exchange;
            if (leaseReceipt.providerUuaid !== to || leaseReceipt.providerPublicKey !== toPublicKey.toLowerCase() || leaseRequest.prompt !== q || Date.now() >= leaseRequest.expiresAt) fail("PEER_MISMATCH");
            const entry2 = await append(
              "received",
              q,
              leaseReceipt.outputText,
              "mesh",
              { leaseRequest, leaseReceipt },
              [leaseReceipt.receiptId]
            );
            return { ...voice, tier: "peer", answer: entry2.summary, entry: entry2, receipt: leaseReceipt };
          }
        }
        if (!answer) {
          const prior = rows.findLast((r) => r.kind === "birth" && key(r.prompt) === key(q));
          if (prior) {
            tier = "memory";
            answer = prior.entry.summary;
            refs.push(prior.entry.entryId);
          } else {
            tier = "unknown";
            answer = "I do not have a reliable answer yet. Please teach me or correct my last answer.";
          }
        }
        const entry = await append("thought", q, answer, tier, {
          model,
          field: student.field,
          student: student.fingerprint
        }, refs);
        return { ...voice, tier, answer, entry, degraded };
      });
    }
  });
}

// src/brain-providers.mjs
var BRAIN_PROVIDERS_STORE_DOMAIN = "pillar-os/brain-providers-vault/1";
var BRAIN_OAUTH_PENDING_DOMAIN = "pillar-os/brain-oauth-pending/1";
var MAX_PROVIDER_PROFILES = 32;
var DEFAULT_OAUTH_PENDING_TTL_MS = 15 * 6e4;
var BRAIN_PROVIDER_CATALOG = Object.freeze({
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
      exchangeStyle: "openrouter-json"
    }),
    requiresLocalLoopbackOptIn: false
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
      tokenUrl: "https://oauth2.googleapis.com/token"
    }),
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: true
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
    requiresLocalLoopbackOptIn: false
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
    requiresLocalLoopbackOptIn: false
  })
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
function isLoopbackHost3(hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}
function validateProviderBaseUrl(baseUrl, { allowLocalLoopback = false } = {}) {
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
  const loop = isLoopbackHost3(parsed.hostname);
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
function createEmptyBrainProvidersStore() {
  return {
    v: BRAIN_PROVIDERS_STORE_DOMAIN,
    defaultProfileId: null,
    profiles: []
  };
}
function normalizeBrainProvidersStore(raw) {
  if (!raw || typeof raw !== "object") return createEmptyBrainProvidersStore();
  if (raw.v && raw.v !== BRAIN_PROVIDERS_STORE_DOMAIN) {
    throw new Error(`BRAIN_PROVIDERS_BAD_STORE: Unsupported store version '${raw.v}'`);
  }
  return {
    v: BRAIN_PROVIDERS_STORE_DOMAIN,
    defaultProfileId: typeof raw.defaultProfileId === "string" ? raw.defaultProfileId : null,
    profiles: Array.isArray(raw.profiles) ? raw.profiles.map((p) => ({ ...p })) : []
  };
}
function redactProviderProfile(profile) {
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
    updatedAt: profile.updatedAt ?? null
  };
}
function listProviderProfiles(storeRaw) {
  const store = normalizeBrainProvidersStore(storeRaw);
  return {
    defaultProfileId: store.defaultProfileId,
    profiles: sortProviderProfiles(store.profiles).map(redactProviderProfile)
  };
}
function sortProviderProfiles(profiles) {
  return [...profiles].sort((a, b) => {
    const pa = Number.isInteger(a.priority) ? a.priority : 100;
    const pb = Number.isInteger(b.priority) ? b.priority : 100;
    if (pa !== pb) return pa - pb;
    const rank = (t) => t === "oauth" ? 0 : t === "none" ? 1 : 2;
    const ra = rank(a.authType);
    const rb = rank(b.authType);
    if (ra !== rb) return ra - rb;
    return String(a.profileId).localeCompare(String(b.profileId));
  });
}
function upsertProviderProfile(storeRaw, {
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
  now = Date.now()
}) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const template = BRAIN_PROVIDER_CATALOG[provider];
  if (!template) {
    throw new Error(
      `BRAIN_PROVIDER_UNKNOWN: Unknown provider '${provider}'. Supported: ${Object.keys(BRAIN_PROVIDER_CATALOG).join(", ")}`
    );
  }
  if (!["oauth", "api-key", "none"].includes(authType)) {
    throw new Error(`BRAIN_PROVIDER_BAD_AUTH_TYPE: Unsupported authType '${authType}'`);
  }
  if (!template.supportedAuthTypes.includes(authType)) {
    throw new Error(`BRAIN_PROVIDER_AUTH_UNSUPPORTED: Provider '${provider}' does not support authType '${authType}'`);
  }
  const effectiveBaseUrl = baseUrl ?? template.baseUrl;
  const effectiveLoopback = Boolean(allowLocalLoopback || template.requiresLocalLoopbackOptIn && allowLocalLoopback);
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
  if (expiresAt !== null && expiresAt !== void 0 && expiresAt !== "") {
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
    ...authType === "api-key" ? { apiKey: cleanApiKey } : {},
    ...authType === "oauth" ? { accessToken: cleanAccessToken } : {},
    ...cleanRefreshToken ? { refreshToken: cleanRefreshToken } : {},
    ...cleanTokenUrl ? { tokenUrl: cleanTokenUrl } : {},
    ...clientId ? { clientId: String(clientId).trim() } : {},
    ...normalizedExpiresAt !== null ? { expiresAt: normalizedExpiresAt } : {},
    scopes: Array.isArray(scopes) ? scopes.map((s) => String(s).trim()).filter(Boolean) : [],
    ...accountLabel ? { accountLabel: String(accountLabel).trim().slice(0, 128) } : {},
    ...extraHeaders && typeof extraHeaders === "object" ? { extraHeaders } : {},
    addedAt: prev?.addedAt ?? nowIso,
    updatedAt: nowIso
  };
  const nextProfiles = [...store.profiles];
  if (existingIdx >= 0) nextProfiles[existingIdx] = nextProfile;
  else nextProfiles.push(nextProfile);
  const nextDefault = setDefault || !store.defaultProfileId ? id : store.defaultProfileId;
  const updatedStore = {
    v: BRAIN_PROVIDERS_STORE_DOMAIN,
    defaultProfileId: nextDefault,
    profiles: nextProfiles
  };
  return { store: updatedStore, redactedProfile: redactProviderProfile(nextProfile) };
}
function removeProviderProfile(storeRaw, profileId) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const filtered = store.profiles.filter((p) => p.profileId !== profileId);
  if (filtered.length === store.profiles.length) {
    return { removed: false, store };
  }
  const nextDefault = store.defaultProfileId === profileId ? sortProviderProfiles(filtered)[0]?.profileId ?? null : store.defaultProfileId;
  return {
    removed: true,
    store: {
      v: BRAIN_PROVIDERS_STORE_DOMAIN,
      defaultProfileId: nextDefault,
      profiles: filtered
    }
  };
}
function validateOAuthFlowUrl(rawUrl, { allowHttpLoopback = true, allowQuery = false, label = "OAuth URL" } = {}) {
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
  const loop = isLoopbackHost3(parsed.hostname);
  if (parsed.protocol === "https:") {
    return parsed.href;
  }
  if (parsed.protocol === "http:" && allowHttpLoopback && loop) {
    return parsed.href;
  }
  throw new Error(`BRAIN_OAUTH_BAD_URL: ${label} must use https:// (or loopback http:// when permitted), got '${parsed.protocol}'`);
}
function createOAuthPkceSession({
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
  now = Date.now()
}) {
  const template = BRAIN_PROVIDER_CATALOG[provider];
  if (!template) throw new Error(`BRAIN_PROVIDER_UNKNOWN: '${provider}'`);
  if (!template.supportedAuthTypes.includes("oauth")) {
    throw new Error(
      `BRAIN_PROVIDER_AUTH_UNSUPPORTED: Provider '${provider}' does not permit third-party OAuth (${template.thirdPartyOAuthStatus}; see ${template.policyDocUrl}). Use --auth api-key, or custom-openai / custom-anthropic for an operator-owned OAuth gateway.`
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
    label: "redirectUri"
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
      expiresAt: now + DEFAULT_OAUTH_PENDING_TTL_MS
    }
  };
}
function parseOAuthCallbackInput(codeOrCallbackUrl) {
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
      state: u.searchParams.get("state")
    };
  }
  return { code: raw, state: null };
}
async function exchangeOAuthPkceCode({
  pendingSession,
  codeOrCallbackUrl,
  explicitState = null,
  fetchImpl = globalThis.fetch,
  now = Date.now()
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
      code_challenge_method: "S256"
    });
  } else {
    headers = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: parsed.code,
      redirect_uri: pendingSession.redirectUri,
      code_verifier: pendingSession.codeVerifier
    });
    if (pendingSession.clientId) form.set("client_id", pendingSession.clientId);
    body = form.toString();
  }
  const res = await fetchImpl(pendingSession.tokenUrl, {
    method: "POST",
    headers,
    body,
    redirect: "error",
    signal: AbortSignal.timeout(15e3)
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
  const expiresAt = Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1e3 : null;
  const scopes = typeof data.scope === "string" && data.scope.trim() ? data.scope.trim().split(/[\s,]+/) : pendingSession.scopes;
  return {
    accessToken,
    refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : null,
    expiresAt,
    scopes
  };
}
async function startOAuthDeviceFlow({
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
  now = Date.now()
}) {
  const template = BRAIN_PROVIDER_CATALOG[provider];
  if (!template) throw new Error(`BRAIN_PROVIDER_UNKNOWN: '${provider}'`);
  if (!template.supportedAuthTypes.includes("oauth")) {
    throw new Error(
      `BRAIN_PROVIDER_AUTH_UNSUPPORTED: Provider '${provider}' does not permit third-party OAuth (${template.thirdPartyOAuthStatus}; see ${template.policyDocUrl}). Use --auth api-key, or custom-openai / custom-anthropic for an operator-owned OAuth gateway.`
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
    signal: AbortSignal.timeout(15e3)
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
    label: "verificationUri"
  });
  const verificationUriComplete = data.verification_uri_complete ? validateOAuthFlowUrl(String(data.verification_uri_complete), {
    allowHttpLoopback: Boolean(allowLocalLoopback),
    allowQuery: true,
    label: "verificationUriComplete"
  }) : null;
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
      expiresAt: now + expiresInSec * 1e3
    }
  };
}
async function pollOAuthDeviceToken({
  pendingDeviceSession,
  fetchImpl = globalThis.fetch,
  maxPolls = 60,
  sleepFn = (ms) => new Promise((r) => setTimeout(r, ms)),
  nowFn = () => Date.now()
}) {
  if (!pendingDeviceSession || pendingDeviceSession.v !== BRAIN_OAUTH_PENDING_DOMAIN || pendingDeviceSession.flow !== "device-code") {
    throw new Error("BRAIN_OAUTH_NO_PENDING_DEVICE: No valid pending RFC 8628 device session found");
  }
  let intervalMs = Math.max(1e3, (pendingDeviceSession.intervalSec || 5) * 1e3);
  for (let attempt = 1; attempt <= maxPolls; attempt += 1) {
    const now = nowFn();
    if (now >= pendingDeviceSession.expiresAt) {
      throw new Error("BRAIN_OAUTH_DEVICE_EXPIRED: Device authorization code expired");
    }
    const form = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: pendingDeviceSession.deviceCode,
      client_id: pendingDeviceSession.clientId
    });
    const res = await fetchImpl(pendingDeviceSession.tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
      redirect: "error",
      signal: AbortSignal.timeout(15e3)
    });
    const data = await res.json().catch(() => ({}));
    if (typeof data.access_token === "string" && data.access_token.length >= 8) {
      const expiresInSec = Number(data.expires_in);
      return {
        accessToken: data.access_token,
        refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : null,
        expiresAt: Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1e3 : null,
        scopes: typeof data.scope === "string" && data.scope.trim() ? data.scope.trim().split(/[\s,]+/) : pendingDeviceSession.scopes
      };
    }
    const errCode = String(data.error ?? "");
    if (errCode === "authorization_pending") {
      if (attempt < maxPolls) await sleepFn(intervalMs);
      continue;
    }
    if (errCode === "slow_down") {
      intervalMs += 5e3;
      if (attempt < maxPolls) await sleepFn(intervalMs);
      continue;
    }
    throw new Error(`BRAIN_OAUTH_DEVICE_DENIED: ${errCode || `HTTP ${res.status}`}`);
  }
  throw new Error("BRAIN_OAUTH_DEVICE_TIMEOUT: Authorization still pending after maximum poll attempts");
}
function needsOAuthProfileRefresh(profile, now) {
  return Boolean(
    profile && profile.authType === "oauth" && profile.refreshToken && profile.tokenUrl && profile.expiresAt && now >= profile.expiresAt - 6e4
  );
}
function buildOAuthRefreshFlightKey(profile) {
  return `${profile.tokenUrl}\0${profile.clientId ?? ""}\0${profile.profileId}\0${profile.refreshToken}`;
}
function buildOAuthProfileLockKey(profile) {
  return `${profile.tokenUrl ?? ""}\0${profile.clientId ?? ""}\0${profile.profileId}`;
}
function createOAuthRefreshCoordinator() {
  const flightSlots = /* @__PURE__ */ new Map();
  const profileLocks = /* @__PURE__ */ new Map();
  const activeProfileBatches = /* @__PURE__ */ new Map();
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
  function runProfileLock(profileKey, fn) {
    const existingBatch = activeProfileBatches.get(profileKey);
    if (existingBatch) {
      return existingBatch;
    }
    const prev = profileLocks.get(profileKey) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    activeProfileBatches.set(profileKey, run);
    const tail = run.catch(() => {
    });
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
    runProfileLock
  });
}
var DEFAULT_OAUTH_REFRESH_COORDINATOR = createOAuthRefreshCoordinator();
async function refreshOAuthProfileIfNeeded({
  storeRaw,
  profileId,
  fetchImpl = globalThis.fetch,
  now = Date.now(),
  refreshCoordinator = DEFAULT_OAUTH_REFRESH_COORDINATOR,
  flightSlot = null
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
      refresh_token: profile.refreshToken
    });
    if (profile.clientId) form.set("client_id", profile.clientId);
    const res = await fetchImpl(profile.tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
      redirect: "error",
      signal: AbortSignal.timeout(15e3)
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
      refreshToken: typeof data.refresh_token === "string" && data.refresh_token.trim() ? data.refresh_token.trim() : profile.refreshToken,
      expiresAt: Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1e3 : null,
      updatedAt: new Date(now).toISOString()
    };
  };
  const tokens = flightSlot ? await coordinator.runFlightOnSlot(flightSlot, doHttpRefresh) : await coordinator.coalesceRefresh(buildOAuthRefreshFlightKey(profile), doHttpRefresh);
  const updatedProfile = {
    ...profile,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    expiresAt: tokens.expiresAt,
    updatedAt: tokens.updatedAt
  };
  const nextProfiles = [...store.profiles];
  nextProfiles[idx] = updatedProfile;
  return {
    refreshed: true,
    usedRefreshToken: profile.refreshToken,
    profile: updatedProfile,
    store: {
      ...store,
      profiles: nextProfiles
    }
  };
}
function collectVaultCredentialStrings(storeRaw) {
  const store = normalizeBrainProvidersStore(storeRaw);
  const secrets = [];
  for (const p of store.profiles) {
    for (const field2 of ["apiKey", "accessToken", "refreshToken"]) {
      const val = p[field2];
      if (typeof val === "string" && val.length >= 8) secrets.push(val);
    }
  }
  return secrets;
}
function hexToBytesUniversal(hexStr) {
  const clean5 = hexStr.trim().toLowerCase();
  const out = new Uint8Array(clean5.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean5.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
function base64StandardNoPad(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/=+$/g, "");
}
function assertPromptSafeForExternalProvider(prompt, { store = null, extraSecrets = [] } = {}) {
  const text = String(prompt ?? "");
  for (const pat of SECRET_LEAK_PATTERNS) {
    if (pat.test(text)) {
      throw new Error(
        "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send potential private key, seed, or vault material to external provider"
      );
    }
  }
  const lowerText = text.toLowerCase();
  const compactAlnum = lowerText.replace(/[\s:_-]+/g, "");
  const noWsText = text.replace(/\s+/g, "");
  if (/(?:[0-9a-f]{2}[\s:-]+){31}[0-9a-f]{2}/i.test(text)) {
    throw new Error(
      "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send separator-formatted 32-byte hex key or seed to external provider"
    );
  }
  const allSecrets = [...store ? collectVaultCredentialStrings(store) : [], ...extraSecrets];
  for (const sec of allSecrets) {
    if (typeof sec !== "string" || sec.length < 8) continue;
    const lowerSec = sec.toLowerCase();
    const compactSec = lowerSec.replace(/[\s:_-]+/g, "");
    if (text.includes(sec) || lowerText.includes(lowerSec) || compactSec.length >= 16 && compactAlnum.includes(compactSec)) {
      throw new Error(
        "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send stored OAuth token, API key, or home secret in prompt"
      );
    }
    const utf8B64 = base64StandardNoPad(utf8ToBytes(sec));
    const utf8B64Url = base64UrlEncode(utf8ToBytes(sec));
    if (utf8B64.length >= 12 && noWsText.includes(utf8B64) || utf8B64Url.length >= 12 && noWsText.includes(utf8B64Url)) {
      throw new Error(
        "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send base64-encoded stored credential or home secret in prompt"
      );
    }
    if (/^[0-9a-f]{64}$/i.test(sec)) {
      const rawBytes = hexToBytesUniversal(sec);
      const rawB64 = base64StandardNoPad(rawBytes);
      const rawB64Url = base64UrlEncode(rawBytes);
      if (noWsText.includes(rawB64) || noWsText.includes(rawB64Url)) {
        throw new Error(
          "FRONTIER_SECRET_EGRESS_BLOCKED: Refusing to send base64-encoded 32-byte seed or home key in prompt"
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
  fetchImpl = globalThis.fetch
}) {
  const secret = profile.authType === "oauth" ? profile.accessToken : profile.apiKey;
  const boundedMaxTokens = Math.min(8192, Math.max(16, Number(maxTokens) || 512));
  if (profile.wireFormat === "anthropic-messages") {
    const url2 = `${profile.baseUrl}/v1/messages`;
    const headers2 = {
      "content-type": "application/json",
      accept: "application/json",
      "anthropic-version": "2023-06-01",
      ...profile.extraHeaders ?? {}
    };
    if (profile.authType === "oauth") {
      headers2.authorization = `Bearer ${secret}`;
    } else {
      headers2["x-api-key"] = secret;
    }
    const payload2 = {
      model: profile.model,
      max_tokens: boundedMaxTokens,
      ...systemPrompt ? { system: String(systemPrompt) } : {},
      messages: [{ role: "user", content: String(prompt) }]
    };
    const res2 = await fetchImpl(url2, {
      method: "POST",
      headers: headers2,
      body: JSON.stringify(payload2),
      redirect: "error",
      signal: AbortSignal.timeout(6e4)
    });
    if (!res2.ok) {
      const err = new Error(`PROVIDER_HTTP_${res2.status}: ${profile.profileId} returned HTTP ${res2.status}`);
      err.status = res2.status;
      throw err;
    }
    const data2 = await res2.json();
    const parts = Array.isArray(data2.content) ? data2.content.filter((c) => c?.type === "text" && typeof c.text === "string").map((c) => c.text) : [];
    return {
      rawText: parts.join("\n"),
      modelId: String(data2.model ?? profile.model)
    };
  }
  if (profile.wireFormat === "gemini-generate-content") {
    const bareModel = profile.model.startsWith("models/") ? profile.model.slice("models/".length) : profile.model;
    if (!bareModel || /[/?#\\]|\.\./.test(bareModel)) {
      throw new Error(`BRAIN_PROVIDER_BAD_MODEL: Invalid Gemini model identifier '${profile.model}'`);
    }
    const modelPath = `models/${encodeURIComponent(bareModel)}`;
    const url2 = `${profile.baseUrl}/${modelPath}:generateContent`;
    const headers2 = {
      "content-type": "application/json",
      accept: "application/json",
      ...profile.extraHeaders ?? {}
    };
    if (profile.authType === "oauth") {
      headers2.authorization = `Bearer ${secret}`;
    } else {
      headers2["x-goog-api-key"] = secret;
    }
    const payload2 = {
      ...systemPrompt ? { systemInstruction: { parts: [{ text: String(systemPrompt) }] } } : {},
      contents: [{ role: "user", parts: [{ text: String(prompt) }] }],
      generationConfig: { maxOutputTokens: boundedMaxTokens }
    };
    const res2 = await fetchImpl(url2, {
      method: "POST",
      headers: headers2,
      body: JSON.stringify(payload2),
      redirect: "error",
      signal: AbortSignal.timeout(6e4)
    });
    if (!res2.ok) {
      const err = new Error(`PROVIDER_HTTP_${res2.status}: ${profile.profileId} returned HTTP ${res2.status}`);
      err.status = res2.status;
      throw err;
    }
    const data2 = await res2.json();
    const parts = data2?.candidates?.[0]?.content?.parts ?? [];
    const joined = Array.isArray(parts) ? parts.filter((p) => typeof p?.text === "string").map((p) => p.text).join("\n") : "";
    return {
      rawText: joined,
      modelId: String(data2.modelVersion ?? profile.model)
    };
  }
  const suffix = profile.baseUrl.endsWith("/chat/completions") ? "" : "/chat/completions";
  const url = `${profile.baseUrl}${suffix}`;
  const headers = {
    "content-type": "application/json",
    accept: "application/json",
    ...profile.extraHeaders ?? {}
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
    messages
  };
  const res = await fetchImpl(url, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    redirect: "error",
    signal: AbortSignal.timeout(6e4)
  });
  if (!res.ok) {
    const err = new Error(`PROVIDER_HTTP_${res.status}: ${profile.profileId} returned HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const data = await res.json();
  const choiceContent = data?.choices?.[0]?.message?.content;
  const rawText = Array.isArray(choiceContent) ? choiceContent.map((c) => typeof c === "string" ? c : c?.text ?? "").join("\n") : String(choiceContent ?? "");
  return {
    rawText,
    modelId: String(data?.model ?? profile.model)
  };
}
async function consultProviderLadder({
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
  nowFn = () => Date.now()
}) {
  const coordinator = refreshCoordinator ?? DEFAULT_OAUTH_REFRESH_COORDINATOR;
  if (typeof assertActive === "function") await assertActive();
  let store = normalizeBrainProvidersStore(storeRaw);
  assertPromptSafeForExternalProvider(prompt, { store, extraSecrets: extraForbiddenSecrets });
  if (systemPrompt !== null && systemPrompt !== void 0 && String(systemPrompt) !== "") {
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
    const fetchImpl = typeof fetchForProfile === "function" ? (url, init) => fetchForProfile(candidate, url, init) : globalThis.fetch;
    try {
      let activeProfile = null;
      if (candidate.authType === "oauth" && typeof reloadStore === "function") {
        if (typeof assertActive === "function") await assertActive();
        const runRefreshCriticalSection = async () => {
          if (typeof assertActive === "function") await assertActive();
          store = normalizeBrainProvidersStore(await reloadStore());
          const latestCandidate = store.profiles.find(
            (p) => p.profileId === candidate.profileId && p.enabled !== false
          );
          if (!latestCandidate) {
            return { profileDropped: true, profile: null };
          }
          const ref = await refreshOAuthProfileIfNeeded({
            storeRaw: store,
            profileId: candidate.profileId,
            fetchImpl,
            now: nowFn(),
            refreshCoordinator: coordinator
          });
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
                updatedAt: ref.profile.updatedAt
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
        const refreshStep = await coordinator.runProfileLock(
          buildOAuthProfileLockKey(candidate),
          () => typeof aroundProfileRefresh === "function" && needsOAuthProfileRefresh(candidate, nowFn()) ? aroundProfileRefresh(candidate, runRefreshCriticalSection) : runRefreshCriticalSection()
        );
        if (typeof assertActive === "function") await assertActive();
        if (refreshStep.profileDropped) {
          attempts.push({
            profileId: candidate.profileId,
            authType: candidate.authType,
            ok: false,
            error: "profile-removed-during-refresh"
          });
          continue;
        }
        activeProfile = refreshStep.profile;
      } else {
        const snapshotProfile = store.profiles.find((p) => p.profileId === candidate.profileId) ?? candidate;
        const flightKey = needsOAuthProfileRefresh(snapshotProfile, nowFn()) ? buildOAuthRefreshFlightKey(snapshotProfile) : null;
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
            flightSlot
          });
        } finally {
          if (flightKey && flightSlot) {
            coordinator.releaseFlightSlot(flightKey, flightSlot);
          }
        }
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
              updatedAt: ref.profile.updatedAt
            });
            if (merged?.profileDropped) {
              attempts.push({
                profileId: candidate.profileId,
                authType: candidate.authType,
                ok: false,
                error: "profile-removed-during-refresh"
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
        fetchImpl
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
        allowedUse: "untrusted-prose-only"
      };
    } catch (err) {
      const msg = String(err?.message ?? err);
      if (msg.startsWith("FRONTIER_SECRET_EGRESS_BLOCKED") || msg.startsWith("CONSENT_REVOKED") || msg.startsWith("CONSENT_EXPIRED")) {
        throw err;
      }
      attempts.push({
        profileId: candidate.profileId,
        authType: candidate.authType,
        ok: false,
        error: msg.slice(0, 160)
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
        allowedUse: "untrusted-prose-only"
      };
    } catch (floorErr) {
      const floorMsg = String(floorErr?.message ?? floorErr);
      if (!floorMsg.startsWith("BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN")) {
        throw floorErr;
      }
    }
  }
  const detail = attempts.length ? `: ${attempts.map((a) => `${a.profileId}: ${a.error}`).join("; ")}` : "";
  return {
    ok: false,
    tier: "none",
    degraded: true,
    error: `ALL_PROVIDERS_UNAVAILABLE${detail}`,
    errorCode: "ALL_PROVIDERS_UNAVAILABLE",
    attempts
  };
}

// src/vendor/mesh/env.js
var GET_RANDOM_VALUES_MAX = 65536;
function realEnv() {
  return {
    now: () => Date.now(),
    random: (n) => {
      const out = new Uint8Array(n);
      for (let off = 0; off < n; off += GET_RANDOM_VALUES_MAX) {
        crypto.getRandomValues(out.subarray(off, Math.min(n, off + GET_RANDOM_VALUES_MAX)));
      }
      return out;
    },
    schedule: (fn, delayMs) => {
      const handle = setTimeout(fn, Math.max(0, delayMs));
      return () => clearTimeout(handle);
    }
  };
}

// src/vendor/mesh/frame.js
var FRAME_VERSION = 1;
var HEADER = 26;
var BUCKETS = Object.freeze([256, 512, 1024, 2048, 4096, 8192, 16384]);
var MAX_TTL = 7;
var MAX_BODY = 16358;
var ISSUED_AT_MAX_FUTURE_SEC = 300;
var ISSUED_AT_MAX_AGE_SEC = 86400;
var FRAME_ID_BYTES = 16;
var DEDUPE_KEY_BYTES = 16;
var FrameType = Object.freeze({
  Direct: 1,
  Announce: 2,
  Inventory: 3,
  Want: 4,
  Drop: 5,
  Hello: 6
});
var KNOWN_TYPES = new Set(Object.values(FrameType));
var MeshDecodeError = class extends Error {
  code;
  constructor(code, detail) {
    super(`pillar-mesh decode: ${code}: ${detail}`);
    this.name = "MeshDecodeError";
    this.code = code;
  }
};
function isFrameType(type) {
  return KNOWN_TYPES.has(type);
}
function isLinkLocal(type) {
  return type === FrameType.Inventory || type === FrameType.Want || type === FrameType.Hello;
}
function bucketFor(frameLength) {
  for (const b of BUCKETS) {
    if (frameLength <= b)
      return b;
  }
  return null;
}
function assertByte(name, v) {
  if (!Number.isInteger(v) || v < 0 || v > 255) {
    throw new RangeError(`encodeFrame: ${name} must be an integer 0..255, got ${v}`);
  }
}
function encodeFrame(f) {
  assertByte("version", f.version);
  assertByte("type", f.type);
  assertByte("ttl", f.ttl);
  assertByte("flags", f.flags);
  if (!(f.frameId instanceof Uint8Array) || f.frameId.length !== FRAME_ID_BYTES) {
    throw new RangeError(`encodeFrame: frameId must be ${FRAME_ID_BYTES} bytes`);
  }
  if (!Number.isInteger(f.issuedAt) || f.issuedAt < 0 || f.issuedAt > 4294967295) {
    throw new RangeError(`encodeFrame: issuedAt must be a uint32, got ${f.issuedAt}`);
  }
  if (f.body.length > MAX_BODY) {
    throw new RangeError(`encodeFrame: body of ${f.body.length} bytes exceeds MAX_BODY ${MAX_BODY}`);
  }
  const size = bucketFor(HEADER + f.body.length);
  const out = new Uint8Array(size);
  const dv = new DataView(out.buffer);
  out[0] = f.version;
  out[1] = f.type;
  out[2] = f.ttl;
  out[3] = f.flags;
  out.set(f.frameId, 4);
  dv.setUint32(20, f.issuedAt, false);
  dv.setUint16(24, f.body.length, false);
  out.set(f.body, HEADER);
  return out;
}
function decodeFrame(bytes, opts2) {
  if (bytes.length < 1)
    throw new MeshDecodeError("bad_length", "empty");
  if (bytes[0] !== FRAME_VERSION) {
    throw new MeshDecodeError("bad_version", `version ${bytes[0]}`);
  }
  if (!BUCKETS.includes(bytes.length)) {
    throw new MeshDecodeError("bad_length", `length ${bytes.length} is not a bucket`);
  }
  const type = bytes[1];
  if (!isFrameType(type))
    throw new MeshDecodeError("unknown_type", `type 0x${type.toString(16)}`);
  const ttl = bytes[2];
  const flags = bytes[3];
  if (flags !== 0)
    throw new MeshDecodeError("bad_flags", `flags 0x${flags.toString(16)}`);
  if (ttl === 0 || ttl > MAX_TTL)
    throw new MeshDecodeError("bad_ttl", `ttl ${ttl}`);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const issuedAt = dv.getUint32(20, false);
  const bodyLength = dv.getUint16(24, false);
  const bodyEnd = HEADER + bodyLength;
  if (bodyEnd > bytes.length) {
    throw new MeshDecodeError("body_overflow", `bodyLength ${bodyLength} exceeds frame of ${bytes.length}`);
  }
  for (let i = bodyEnd; i < bytes.length; i++) {
    if (bytes[i] !== 0)
      throw new MeshDecodeError("bad_padding", `non-zero padding at ${i}`);
  }
  const nowSec2 = opts2.nowSec;
  if (issuedAt > nowSec2 + ISSUED_AT_MAX_FUTURE_SEC) {
    throw new MeshDecodeError("issued_in_future", `issuedAt ${issuedAt} > now ${nowSec2} + ${ISSUED_AT_MAX_FUTURE_SEC}`);
  }
  if (issuedAt < nowSec2 - ISSUED_AT_MAX_AGE_SEC) {
    throw new MeshDecodeError("issued_too_old", `issuedAt ${issuedAt} < now ${nowSec2} - ${ISSUED_AT_MAX_AGE_SEC}`);
  }
  return {
    version: bytes[0],
    type,
    ttl,
    flags,
    frameId: bytes.slice(4, 20),
    issuedAt,
    body: bytes.slice(HEADER, bodyEnd)
  };
}
function newFrameParams(env) {
  return { frameId: env.random(FRAME_ID_BYTES), issuedAt: Math.floor(env.now() / 1e3) };
}
function dedupeKey(frame) {
  const len = new Uint8Array(2);
  new DataView(len.buffer).setUint16(0, frame.body.length, false);
  const digest = sha2562.create().update(Uint8Array.of(frame.type)).update(frame.frameId).update(len).update(frame.body).digest();
  return digest.slice(0, DEDUPE_KEY_BYTES);
}

// src/vendor/mesh/bytes.js
function bytesToHex3(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}
function concatBytes4(...parts) {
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
function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i])
      return a[i] - b[i];
  }
  return a.length - b.length;
}
function equalBytes3(a, b) {
  return a.length === b.length && compareBytes(a, b) === 0;
}
var STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function reverseTable(alphabet) {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < 64; i++)
    t[alphabet.charCodeAt(i)] = i;
  return t;
}
var STD_REVERSE = reverseTable(STD_ALPHABET);
var URL_REVERSE = reverseTable(URL_ALPHABET);
var Base64Error = class extends Error {
  constructor(detail) {
    super(`pillar-mesh base64: ${detail}`);
    this.name = "Base64Error";
  }
};
function base64Encode(bytes, variant = "std") {
  const a = variant === "url" ? URL_ALPHABET : STD_ALPHABET;
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = bytes[i] << 16 | bytes[i + 1] << 8 | bytes[i + 2];
    out += a[n >>> 18] + a[n >>> 12 & 63] + a[n >>> 6 & 63] + a[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += a[n >>> 18] + a[n >>> 12 & 63];
    if (variant === "std")
      out += "==";
  } else if (rest === 2) {
    const n = bytes[i] << 16 | bytes[i + 1] << 8;
    out += a[n >>> 18] + a[n >>> 12 & 63] + a[n >>> 6 & 63];
    if (variant === "std")
      out += "=";
  }
  return out;
}
function base64Decode(s, variant = "std") {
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
  const out = new Uint8Array(Math.floor(len * 3 / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < len; i++) {
    const code = s.charCodeAt(i);
    const v = code < 128 ? rev[code] : -1;
    if (v < 0)
      throw new Base64Error(`invalid character at ${i}`);
    acc = acc << 6 | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = acc >>> bits & 255;
    }
    acc &= (1 << bits) - 1;
  }
  if (acc !== 0)
    throw new Base64Error("non-canonical trailing bits");
  return out;
}

// src/vendor/mesh/fragment.js
var PACKET_WHOLE = 0;
var PACKET_FRAGMENT = 1;
var PACKET_KEEPALIVE = 2;
var FRAGMENT_HEADER = 11;
var MIN_MTU = FRAGMENT_HEADER + 1;
var MAX_FRAGMENTS = 255;
var GROUP_ID_BYTES = 8;
var MAX_FRAME_BYTES = BUCKETS[BUCKETS.length - 1];
var MeshFragmentError = class extends Error {
  code;
  constructor(code, detail) {
    super(`pillar-mesh fragment: ${code}: ${detail}`);
    this.name = "MeshFragmentError";
    this.code = code;
  }
};
function packetize(frameBytes, mtu, random) {
  if (!Number.isInteger(mtu) || mtu < MIN_MTU) {
    throw new MeshFragmentError("mtu_too_small", `mtu ${mtu} < ${MIN_MTU}`);
  }
  if (frameBytes.length <= mtu - 1) {
    return [concatBytes4(Uint8Array.of(PACKET_WHOLE), frameBytes)];
  }
  const chunkSize = mtu - FRAGMENT_HEADER;
  const total = Math.ceil(frameBytes.length / chunkSize);
  if (total > MAX_FRAGMENTS) {
    throw new MeshFragmentError("too_many_fragments", `${frameBytes.length} bytes at mtu ${mtu} needs ${total} fragments > ${MAX_FRAGMENTS}`);
  }
  const groupId = random(GROUP_ID_BYTES);
  if (groupId.length !== GROUP_ID_BYTES)
    throw new RangeError("packetize: random() returned the wrong length");
  const out = [];
  for (let i = 0; i < total; i++) {
    const chunk = frameBytes.subarray(i * chunkSize, Math.min(frameBytes.length, (i + 1) * chunkSize));
    const p = new Uint8Array(FRAGMENT_HEADER + chunk.length);
    p[0] = PACKET_FRAGMENT;
    p.set(groupId, 1);
    p[9] = i;
    p[10] = total;
    p.set(chunk, FRAGMENT_HEADER);
    out.push(p);
  }
  return out;
}
function maxFrameBytesForMtu(mtu) {
  if (!Number.isInteger(mtu) || mtu < MIN_MTU)
    return 0;
  return Math.max(mtu - 1, MAX_FRAGMENTS * (mtu - FRAGMENT_HEADER));
}
function packetCount(frameLength, mtu) {
  if (!Number.isInteger(mtu) || mtu < MIN_MTU)
    return 0;
  if (frameLength <= mtu - 1)
    return 1;
  const n = Math.ceil(frameLength / (mtu - FRAGMENT_HEADER));
  return n > MAX_FRAGMENTS ? 0 : n;
}
var DEFAULT_REASSEMBLER_LIMITS = Object.freeze({
  maxGroups: 32,
  timeoutMs: 3e4,
  maxBufferedBytes: 262144
});
var Reassembler = class {
  limits;
  /** Monotonic counters, for tests and router stats. */
  counters = { completed: 0, evicted: 0, expired: 0, dropped: 0 };
  now;
  groups = /* @__PURE__ */ new Map();
  /**
   * Recently completed group ids → completion time. A duplicate fragment that
   * arrives after its group completed is ignored rather than opening a stray
   * group that would squat a slot until timeout. Bounded like `groups`.
   */
  done = /* @__PURE__ */ new Map();
  buffered = 0;
  constructor(opts2) {
    this.now = opts2.now;
    this.limits = Object.freeze({
      maxGroups: opts2.maxGroups ?? DEFAULT_REASSEMBLER_LIMITS.maxGroups,
      timeoutMs: opts2.timeoutMs ?? DEFAULT_REASSEMBLER_LIMITS.timeoutMs,
      maxBufferedBytes: opts2.maxBufferedBytes ?? DEFAULT_REASSEMBLER_LIMITS.maxBufferedBytes
    });
  }
  /** Incomplete groups currently held. */
  get groupCount() {
    return this.groups.size;
  }
  /** Chunk bytes currently buffered across all groups. */
  get bufferedBytes() {
    return this.buffered;
  }
  /**
   * Accept one packet. Returns the frame bytes when this packet completes a
   * frame (or is a whole-frame packet), otherwise null. Throws
   * `MeshFragmentError` for a malformed packet; any group it poisoned has
   * already been dropped when the error is thrown.
   */
  push(packet) {
    this.sweep();
    if (packet.length < 1)
      throw new MeshFragmentError("bad_packet", "empty packet");
    const kind = packet[0];
    if (kind === PACKET_WHOLE)
      return packet.slice(1);
    if (kind !== PACKET_FRAGMENT)
      throw new MeshFragmentError("bad_packet", `unknown kind 0x${kind.toString(16)}`);
    if (packet.length < FRAGMENT_HEADER + 1) {
      throw new MeshFragmentError("bad_packet", `fragment of ${packet.length} bytes has no chunk`);
    }
    const gid = bytesToHex3(packet.subarray(1, 1 + GROUP_ID_BYTES));
    if (this.done.has(gid))
      return null;
    const index = packet[9];
    const total = packet[10];
    const existing = this.groups.get(gid);
    if (total === 0) {
      if (existing)
        this.dropGroup(gid);
      throw new MeshFragmentError("bad_total", "total 0");
    }
    if (index >= total) {
      if (existing)
        this.dropGroup(gid);
      throw new MeshFragmentError("bad_index", `index ${index} >= total ${total}`);
    }
    if (existing && existing.total !== total) {
      this.dropGroup(gid);
      throw new MeshFragmentError("total_mismatch", `total ${total} != group total ${existing.total}`);
    }
    let group = existing;
    if (!group) {
      while (this.groups.size >= this.limits.maxGroups)
        this.evictOldest(null);
      group = { total, chunks: new Array(total), received: 0, bytes: 0, createdAt: this.now() };
      this.groups.set(gid, group);
    }
    if (group.chunks[index])
      return null;
    const chunk = packet.slice(FRAGMENT_HEADER);
    if (group.bytes + chunk.length > MAX_FRAME_BYTES) {
      this.dropGroup(gid);
      throw new MeshFragmentError("group_too_large", `group exceeds ${MAX_FRAME_BYTES} bytes`);
    }
    while (this.buffered + chunk.length > this.limits.maxBufferedBytes) {
      if (!this.evictOldest(gid)) {
        this.dropGroup(gid);
        throw new MeshFragmentError("buffer_full", `chunk does not fit in ${this.limits.maxBufferedBytes} bytes`);
      }
    }
    group.chunks[index] = chunk;
    group.received++;
    group.bytes += chunk.length;
    this.buffered += chunk.length;
    if (group.received < group.total)
      return null;
    const frame = concatBytes4(...group.chunks);
    this.removeGroup(gid);
    this.counters.completed++;
    this.done.set(gid, this.now());
    while (this.done.size > this.limits.maxGroups) {
      this.done.delete(this.done.keys().next().value);
    }
    return frame;
  }
  /** Evict groups whose first fragment is `timeoutMs` or more old. Returns how many. */
  sweep() {
    const now = this.now();
    let n = 0;
    for (const [gid, g] of this.groups) {
      if (now - g.createdAt >= this.limits.timeoutMs) {
        this.removeGroup(gid);
        this.counters.expired++;
        n++;
      }
    }
    for (const [gid, at] of this.done) {
      if (now - at < this.limits.timeoutMs)
        break;
      this.done.delete(gid);
    }
    return n;
  }
  /** Evict the oldest group other than `keep`. False when there is none. */
  evictOldest(keep) {
    for (const gid of this.groups.keys()) {
      if (gid === keep)
        continue;
      this.removeGroup(gid);
      this.counters.evicted++;
      return true;
    }
    return false;
  }
  dropGroup(gid) {
    this.removeGroup(gid);
    this.counters.dropped++;
  }
  removeGroup(gid) {
    const g = this.groups.get(gid);
    if (!g)
      return;
    this.buffered -= g.bytes;
    this.groups.delete(gid);
  }
};

// src/vendor/mesh/seen.js
var DEFAULT_SEEN_CAPACITY = 4096;
var DEFAULT_SEEN_TTL_MS = 9e5;
var SeenSet = class {
  capacity;
  ttlMs;
  now;
  entries = /* @__PURE__ */ new Map();
  constructor(opts2) {
    this.capacity = opts2.capacity ?? DEFAULT_SEEN_CAPACITY;
    this.ttlMs = opts2.ttlMs ?? DEFAULT_SEEN_TTL_MS;
    this.now = opts2.now;
    if (!Number.isInteger(this.capacity) || this.capacity < 1)
      throw new RangeError("SeenSet: capacity must be >= 1");
    if (!(this.ttlMs > 0))
      throw new RangeError("SeenSet: ttlMs must be > 0");
  }
  /** Live entries (expired ones are purged first). */
  get size() {
    this.sweep();
    return this.entries.size;
  }
  /** True when `key` was seen within `ttlMs`. A hit renews the entry. */
  has(key2) {
    return this.mark(key2) !== void 0;
  }
  /** The mark stored with a live `key`, or undefined when it is not live. A hit renews the entry. */
  mark(key2) {
    const e = this.entries.get(key2);
    if (e === void 0)
      return void 0;
    const now = this.now();
    this.entries.delete(key2);
    if (now - e.at >= this.ttlMs)
      return void 0;
    e.at = now;
    this.entries.set(key2, e);
    return e.mark;
  }
  /** Record `key` as seen now (with `mark`, default 0), evicting the least recently used key if full. */
  add(key2, mark = 0) {
    this.entries.delete(key2);
    this.entries.set(key2, { at: this.now(), mark });
    this.sweep();
    while (this.entries.size > this.capacity) {
      this.entries.delete(this.entries.keys().next().value);
    }
  }
  /** Live keys, oldest first. Does not renew anything. */
  *keys() {
    this.sweep();
    yield* Array.from(this.entries.keys());
  }
  /** Drop expired entries. Returns how many. */
  sweep() {
    const now = this.now();
    let n = 0;
    for (const [key2, e] of this.entries) {
      if (now - e.at < this.ttlMs)
        break;
      this.entries.delete(key2);
      n++;
    }
    return n;
  }
};

// src/vendor/mesh/courier.js
var INVENTORY_PREFIX_BYTES = 8;
var INVENTORY_MAX = 256;
var OWN_ORIGIN = "own";
var DEFAULT_COURIER_LIMITS = Object.freeze({
  ownFrames: 128,
  ownBytes: 512 * 1024,
  relayedFrames: 384,
  relayedBytes: 1.5 * 1024 * 1024,
  maxShare: 0.5,
  maxAgeSec: ISSUED_AT_MAX_AGE_SEC
});
function cloneFrame(f) {
  return { ...f, frameId: f.frameId.slice(), body: f.body.slice() };
}
var Courier = class {
  limits;
  /** Monotonic counters, for tests and router stats. */
  counters = { stored: 0, evicted: 0, expired: 0, refused: 0, upgraded: 0 };
  now;
  /** All entries; insertion order is arrival order. */
  entries = /* @__PURE__ */ new Map();
  byPrefix = /* @__PURE__ */ new Map();
  origins = /* @__PURE__ */ new Map();
  relayedCount = 0;
  relayedBytes = 0;
  totalBytes = 0;
  constructor(opts2) {
    const { now, ...rest } = opts2;
    this.limits = Object.freeze({ ...DEFAULT_COURIER_LIMITS, ...rest });
    const l = this.limits;
    if (!(l.maxShare > 0 && l.maxShare <= 1))
      throw new RangeError("Courier: maxShare must be in (0, 1]");
    if (!(l.ownFrames >= 1 && l.relayedFrames >= 1 && Math.floor(l.maxShare * l.relayedFrames) >= 1)) {
      throw new RangeError("Courier: pools must hold at least one frame (and one per link share)");
    }
    this.now = now;
  }
  /** Total frame capacity (own + relayed). */
  get maxFrames() {
    return this.limits.ownFrames + this.limits.relayedFrames;
  }
  /** Total byte capacity (own + relayed). */
  get maxBytes() {
    return this.limits.ownBytes + this.limits.relayedBytes;
  }
  /** Frames currently held (after purging expired ones). */
  get size() {
    this.sweep();
    return this.entries.size;
  }
  /** Encoded bytes currently held (after purging expired ones). */
  get bytes() {
    this.sweep();
    return this.totalBytes;
  }
  /** Frames and bytes per pool and per origin. */
  occupancy() {
    this.sweep();
    const own = this.origins.get(OWN_ORIGIN);
    const byOrigin = {};
    for (const [o, b] of this.origins)
      if (b.entries.size > 0)
        byOrigin[o] = { frames: b.entries.size, bytes: b.bytes };
    return {
      own: { frames: own?.entries.size ?? 0, bytes: own?.bytes ?? 0 },
      relayed: { frames: this.relayedCount, bytes: this.relayedBytes },
      byOrigin
    };
  }
  /**
   * Store a frame as given (its ttl included), attributed to `origin`
   * (OWN_ORIGIN, or the ingress link id). Returns false when it was not
   * stored: link-local type, already held (the stored ttl is kept, never
   * refreshed), already expired, or larger than its pool (or share) allows.
   * Then evicts as described in the module comment.
   */
  put(frame, origin = OWN_ORIGIN) {
    this.sweep();
    if (isLinkLocal(frame.type) || !this.isLive(frame.issuedAt)) {
      this.counters.refused++;
      return false;
    }
    const keyBytes = dedupeKey(frame);
    const key2 = bytesToHex3(keyBytes);
    const prefix = key2.slice(0, INVENTORY_PREFIX_BYTES * 2);
    if (this.entries.has(key2) || this.byPrefix.has(prefix)) {
      this.counters.refused++;
      return false;
    }
    const size = encodeFrame(frame).length;
    const own = origin === OWN_ORIGIN;
    const l = this.limits;
    if (size > (own ? l.ownBytes : l.maxShare * l.relayedBytes)) {
      this.counters.refused++;
      return false;
    }
    const entry = { key: key2, prefix, prefixBytes: keyBytes.slice(0, INVENTORY_PREFIX_BYTES), frame: cloneFrame(frame), size, origin };
    this.add(entry);
    this.counters.stored++;
    if (own) {
      const b = this.bucket(OWN_ORIGIN);
      while (b.entries.size > l.ownFrames || b.bytes > l.ownBytes)
        this.evictOldestOf(b);
    } else {
      const b = this.bucket(origin);
      const shareFrames = Math.floor(l.maxShare * l.relayedFrames);
      const shareBytes = l.maxShare * l.relayedBytes;
      while (b.entries.size > shareFrames || b.bytes > shareBytes)
        this.evictOldestOf(b);
      while (this.relayedCount > l.relayedFrames || this.relayedBytes > l.relayedBytes) {
        this.evictOldestOf(this.largestRelayed());
      }
    }
    return this.entries.has(key2);
  }
  /**
   * A copy of a frame arrived by a shorter path (higher ttl) after an earlier,
   * lower-ttl copy was stored. Raise the stored ttl to `frame.ttl` when that is
   * higher, never lower it; store the frame (attributed to `origin`) if it is
   * not held yet. The router passes the ttl it forwards the better copy with
   * (received − 1), so the stored ttl never exceeds what a copy actually
   * carried and courier replay still cannot reach further than a live flood.
   */
  upgradeTtl(frame, origin = OWN_ORIGIN) {
    const e = this.entries.get(bytesToHex3(dedupeKey(frame)));
    if (!e)
      return this.put(frame, origin);
    if (!this.checkLive(e) || frame.ttl <= e.frame.ttl)
      return false;
    e.frame.ttl = frame.ttl;
    this.counters.upgraded++;
    return true;
  }
  /** True when a live frame with this dedupe key (hex) is held. */
  has(keyHex) {
    const e = this.entries.get(keyHex);
    return e !== void 0 && this.checkLive(e);
  }
  /** True when a live frame whose dedupe key starts with this 8-byte prefix (hex) is held. */
  hasPrefix(prefixHex) {
    const e = this.byPrefix.get(prefixHex);
    return e !== void 0 && this.checkLive(e);
  }
  /**
   * 8-byte dedupe-key prefixes of live frames, at most `limit` (and never
   * more than one INVENTORY can carry), leaving out prefixes for which `skip`
   * returns true. Own frames first (newest first), then relayed frames
   * round-robin across origins, newest first within each.
   */
  inventory(limit = INVENTORY_MAX, skip) {
    this.sweep();
    const n = Math.max(0, Math.min(limit, INVENTORY_MAX));
    const out = [];
    const take = (e) => {
      if (out.length < n && !skip?.(e.prefix))
        out.push(e.prefixBytes.slice());
    };
    const newestFirst = (b) => b ? Array.from(b.entries.values()).reverse() : [];
    for (const e of newestFirst(this.origins.get(OWN_ORIGIN)))
      take(e);
    const lanes = Array.from(this.origins.entries()).filter(([o]) => o !== OWN_ORIGIN).map(([, b]) => newestFirst(b));
    for (let i = 0; out.length < n && lanes.some((lane) => i < lane.length); i++) {
      for (const lane of lanes)
        if (i < lane.length)
          take(lane[i]);
    }
    return out;
  }
  /** The live frame whose dedupe key starts with `prefix8`, as stored (ttl included), or null. */
  getByPrefix(prefix8) {
    if (prefix8.length !== INVENTORY_PREFIX_BYTES)
      return null;
    const e = this.byPrefix.get(bytesToHex3(prefix8));
    if (!e || !this.checkLive(e))
      return null;
    return cloneFrame(e.frame);
  }
  /** Drop frames older than `maxAgeSec`. Returns how many. */
  sweep() {
    let n = 0;
    for (const e of Array.from(this.entries.values())) {
      if (!this.isLive(e.frame.issuedAt)) {
        this.remove(e);
        this.counters.expired++;
        n++;
      }
    }
    return n;
  }
  bucket(origin) {
    let b = this.origins.get(origin);
    if (!b) {
      b = { entries: /* @__PURE__ */ new Map(), bytes: 0 };
      this.origins.set(origin, b);
    }
    return b;
  }
  /**
   * The relayed origin holding the most frames (bytes as the tiebreak).
   *
   * Residual (Q9): fairness is keyed on per-connection link ids. A peer that
   * reconnects gets a fresh id, so its frames from earlier connections count
   * as other origins and dilute an honest link's share until they age out or
   * are evicted. Inherent without an authenticated peer identity on the link.
   */
  largestRelayed() {
    let best;
    for (const [o, b] of this.origins) {
      if (o === OWN_ORIGIN || b.entries.size === 0)
        continue;
      if (!best || b.entries.size > best.entries.size || b.entries.size === best.entries.size && b.bytes > best.bytes)
        best = b;
    }
    return best;
  }
  evictOldestOf(b) {
    this.remove(b.entries.values().next().value);
    this.counters.evicted++;
  }
  isLive(issuedAt) {
    const nowSec2 = Math.floor(this.now() / 1e3);
    return nowSec2 - issuedAt <= this.limits.maxAgeSec;
  }
  checkLive(e) {
    if (this.isLive(e.frame.issuedAt))
      return true;
    this.remove(e);
    this.counters.expired++;
    return false;
  }
  add(e) {
    this.entries.set(e.key, e);
    this.byPrefix.set(e.prefix, e);
    const b = this.bucket(e.origin);
    b.entries.set(e.key, e);
    b.bytes += e.size;
    this.totalBytes += e.size;
    if (e.origin !== OWN_ORIGIN) {
      this.relayedCount++;
      this.relayedBytes += e.size;
    }
  }
  remove(e) {
    if (this.entries.get(e.key) !== e)
      return;
    this.entries.delete(e.key);
    this.byPrefix.delete(e.prefix);
    const b = this.origins.get(e.origin);
    if (b) {
      b.entries.delete(e.key);
      b.bytes -= e.size;
      if (b.entries.size === 0)
        this.origins.delete(e.origin);
    }
    this.totalBytes -= e.size;
    if (e.origin !== OWN_ORIGIN) {
      this.relayedCount--;
      this.relayedBytes -= e.size;
    }
  }
};

// src/vendor/mesh/signal.js
var SIGNAL_VERSION = 1;
var MAX_SIGNAL_CANDIDATES = 4;
var UFRAG_MIN = 4;
var UFRAG_MAX = 256;
var PWD_MIN = 22;
var PWD_MAX = 256;
var FINGERPRINT_BYTES = 32;
var MAX_ENCODED_LENGTH = 1024;
var MAX_SDP_LENGTH = 64 * 1024;
var SignalError = class extends Error {
  code;
  constructor(code, detail) {
    super(`pillar-mesh signal: ${code}: ${detail}`);
    this.name = "SignalError";
    this.code = code;
  }
};
var KIND_IPV4 = 1;
var KIND_IPV6 = 2;
var KIND_MDNS = 3;
var MDNS_UUID = /^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\.local$/i;
var IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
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
    const out2 = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g))
        return null;
      out2.push(parseInt(g, 16));
    }
    return out2;
  };
  const head2 = groups(halves[0]);
  if (!head2)
    return null;
  let all;
  if (halves.length === 2) {
    const tail = groups(halves[1]);
    if (!tail || head2.length + tail.length > 7)
      return null;
    all = [...head2, ...new Array(8 - head2.length - tail.length).fill(0), ...tail];
  } else {
    if (head2.length !== 8)
      return null;
    all = head2;
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[2 * i] = all[i] >> 8;
    out[2 * i + 1] = all[i] & 255;
  }
  return out;
}
function formatIPv6(b) {
  const g = [];
  for (let i = 0; i < 8; i++)
    g.push(b[2 * i] << 8 | b[2 * i + 1]);
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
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
    const bytes2 = parseIPv6(address);
    return bytes2 ? { kind: KIND_IPV6, bytes: bytes2 } : null;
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
function isLanAddress(a) {
  const [b0, b1] = a.bytes;
  if (a.kind === KIND_MDNS)
    return true;
  if (a.kind === KIND_IPV4) {
    return b0 === 10 || b0 === 172 && (b1 & 240) === 16 || b0 === 192 && b1 === 168 || b0 === 169 && b1 === 254;
  }
  return (b0 & 254) === 252 || b0 === 254 && (b1 & 192) === 128;
}
var ICE_CHARS = /^[A-Za-z0-9+/]+$/;
var ICE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var SETUPS = ["actpass", "active", "passive"];
function isRecord(x) {
  return typeof x === "object" && x !== null;
}
function checkIce(value, code, min, max) {
  if (typeof value !== "string" || value.length < min || value.length > max || !ICE_CHARS.test(value)) {
    throw new SignalError(code, `${code} must be ${min}\u2013${max} ice-chars`);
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
  if (role === "offer" !== (setup === "actpass")) {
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
    throw new SignalError("candidates", `1\u2013${MAX_SIGNAL_CANDIDATES} candidates required`);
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
      throw new SignalError("port", "port must be an integer 1\u201365535");
    }
    addresses.push(parsed);
    candidates.push({ address: formatAddress(parsed), port });
  }
  return { signal: { role, ufrag, pwd, fingerprint: fp.slice(), setup, candidates }, addresses };
}
function packIce(s) {
  const out = new Uint8Array(Math.ceil(s.length * 6 / 8));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    acc = acc << 6 | ICE_ALPHABET.indexOf(s[i]);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = acc >>> bits & 255;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0)
    out[o] = acc << 8 - bits & 255;
  return out;
}
function unpackIce(bytes, n) {
  let out = "";
  let acc = 0;
  let bits = 0;
  let i = 0;
  for (let k = 0; k < n; k++) {
    while (bits < 6) {
      acc = acc << 8 | bytes[i++];
      bits += 8;
    }
    bits -= 6;
    out += ICE_ALPHABET[acc >>> bits & 63];
    acc &= (1 << bits) - 1;
  }
  return acc === 0 && i === bytes.length ? out : null;
}
var Reader = class {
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
};
function encodeSignal(s) {
  const { signal, addresses } = normalize(s);
  const ufrag = packIce(signal.ufrag);
  const pwd = packIce(signal.pwd);
  const out = [
    SIGNAL_VERSION,
    (signal.role === "answer" ? 1 : 0) | SETUPS.indexOf(signal.setup) << 1,
    signal.ufrag.length - UFRAG_MIN,
    ...ufrag,
    signal.pwd.length - PWD_MIN,
    ...pwd,
    ...signal.fingerprint,
    addresses.length
  ];
  addresses.forEach((a, i) => {
    const port = signal.candidates[i].port;
    out.push(a.kind, ...a.bytes, port >> 8, port & 255);
  });
  return base64Encode(Uint8Array.from(out), "url");
}
function decodeSignal(str) {
  if (typeof str !== "string" || str.length === 0 || str.length > MAX_ENCODED_LENGTH) {
    throw new SignalError("encoding", "signal must be a non-empty string of plausible length");
  }
  let bytes;
  try {
    bytes = base64Decode(str, "url");
  } catch {
    throw new SignalError("encoding", "signal is not canonical unpadded base64url");
  }
  const r = new Reader(bytes);
  const version = r.u8("version");
  if (version !== SIGNAL_VERSION)
    throw new SignalError("version", `unknown signal version ${version}`);
  const flags = r.u8("flags");
  if (flags & 248)
    throw new SignalError("reserved", "reserved flag bits set");
  const setup = SETUPS[flags >> 1 & 3];
  if (!setup)
    throw new SignalError("setup", "unknown setup code 3");
  const ufragLen = r.u8("ufrag length") + UFRAG_MIN;
  if (ufragLen > UFRAG_MAX)
    throw new SignalError("ufrag", `ufrag length ${ufragLen} over ${UFRAG_MAX}`);
  const ufrag = unpackIce(r.bytes(Math.ceil(ufragLen * 6 / 8), "ufrag"), ufragLen);
  if (ufrag === null)
    throw new SignalError("ufrag", "non-canonical ufrag packing");
  const pwdLen = r.u8("pwd length") + PWD_MIN;
  if (pwdLen > PWD_MAX)
    throw new SignalError("pwd", `pwd length ${pwdLen} over ${PWD_MAX}`);
  const pwd = unpackIce(r.bytes(Math.ceil(pwdLen * 6 / 8), "pwd"), pwdLen);
  if (pwd === null)
    throw new SignalError("pwd", "non-canonical pwd packing");
  const fingerprint = r.bytes(FINGERPRINT_BYTES, "fingerprint");
  const count = r.u8("candidate count");
  if (count < 1 || count > MAX_SIGNAL_CANDIDATES) {
    throw new SignalError("candidates", `candidate count ${count} outside 1\u2013${MAX_SIGNAL_CANDIDATES}`);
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
    const port = r.u8("candidate port") << 8 | r.u8("candidate port");
    candidates.push({ address, port });
  }
  if (r.remaining > 0)
    throw new SignalError("trailing", `${r.remaining} bytes after the last candidate`);
  const role = flags & 1 ? "answer" : "offer";
  return normalize({ role, ufrag, pwd, fingerprint, setup, candidates }).signal;
}
var FINGERPRINT_HEX = /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}$/;
function signalFromSdp(sdp, opts2 = {}) {
  if (typeof sdp !== "string" || sdp.length > MAX_SDP_LENGTH)
    throw new SignalError("sdp", "SDP must be a string under 64 KiB");
  const lines = sdp.split(/\r?\n/);
  if (lines[0] !== "v=0")
    throw new SignalError("sdp", "SDP must start with v=0");
  const attrs = { session: /* @__PURE__ */ new Map(), media: /* @__PURE__ */ new Map() };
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
      map.set(name, [...map.get(name) ?? [], val.trim()]);
    }
  }
  if (mediaLines === 0)
    throw new SignalError("media", "no data-channel m-line");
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
  const seen = /* @__PURE__ */ new Set();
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
      if (opts2.lenient)
        continue;
      throw new SignalError("address", `unparseable host candidate address ${JSON.stringify(address)}`);
    }
    if (!isLanAddress(parsed)) {
      if (opts2.lenient)
        continue;
      throw new SignalError("policy", `public host candidate refused: ${formatAddress(parsed)}`);
    }
    const canonical = formatAddress(parsed);
    const key2 = `${canonical} ${port}`;
    if (seen.has(key2))
      continue;
    seen.add(key2);
    candidates.push({ address: canonical, port });
  }
  if (candidates.length === 0)
    throw new SignalError("candidates", "no usable host candidate");
  if (candidates.length > MAX_SIGNAL_CANDIDATES) {
    if (!opts2.lenient) {
      throw new SignalError("candidates", `${candidates.length} host candidates, at most ${MAX_SIGNAL_CANDIDATES}`);
    }
    candidates.length = MAX_SIGNAL_CANDIDATES;
  }
  const role = setup === "actpass" ? "offer" : "answer";
  return normalize({ role, ufrag, pwd, fingerprint, setup, candidates }).signal;
}
var HOST_PRIORITY = 126 * 2 ** 24 + 65535 * 2 ** 8 + 255;
function sdpFromSignal(s) {
  const { signal } = normalize(s);
  const fp = Array.from(signal.fingerprint, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":");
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
    "a=end-of-candidates"
  ];
  return `${lines.join("\r\n")}\r
`;
}

// src/vendor/mesh/rtc-signal.js
var RTC_SIGNAL_VERSION = 1;
var RTC_SIGNAL_TTL_SEC = 60;
var RTC_SIGNAL_MAX_SKEW_SEC = 120;
var RTC_NONCE_CAPACITY = 1024;
var RTC_OUTSTANDING_OFFERS = 64;
var RTC_ID_BYTES = 16;
var ID_HEX = /^[0-9a-f]{32}$/;
var KEYS_OFFER = /* @__PURE__ */ new Set(["v", "kind", "sid", "nonce", "expiresAt", "signal"]);
var KEYS_ANSWER = /* @__PURE__ */ new Set(["v", "kind", "sid", "nonce", "inReplyTo", "expiresAt", "signal"]);
var KEYS_CLOSE = /* @__PURE__ */ new Set(["v", "kind", "sid", "nonce", "inReplyTo", "expiresAt"]);
var RTC_SIGNAL_REJECTIONS = Object.freeze([
  "unauthorized",
  "shape",
  "version",
  "expired",
  "expiry_too_far",
  "replay",
  "nonce_table_full",
  "no_offer",
  "wrong_counterpart",
  "reply_mismatch",
  "signal"
]);
function newRtcId(env) {
  return bytesToHex3(env.random(RTC_ID_BYTES));
}
var nowSec = (env) => Math.floor(env.now() / 1e3);
function assertId(name, v) {
  if (typeof v !== "string" || !ID_HEX.test(v))
    throw new RangeError(`_rtc: ${name} must be 32 lower-case hex characters`);
}
function buildRtcOffer(env, signal, sid = newRtcId(env)) {
  if (signal.role !== "offer")
    throw new RangeError("buildRtcOffer: the signal's role must be offer");
  assertId("sid", sid);
  return {
    _rtc: { v: RTC_SIGNAL_VERSION, kind: "offer", sid, nonce: newRtcId(env), expiresAt: nowSec(env) + RTC_SIGNAL_TTL_SEC, signal: encodeSignal(signal) }
  };
}
function buildRtcAnswer(env, signal, offer) {
  if (signal.role !== "answer")
    throw new RangeError("buildRtcAnswer: the signal's role must be answer");
  assertId("sid", offer.sid);
  assertId("inReplyTo", offer.nonce);
  return {
    _rtc: {
      v: RTC_SIGNAL_VERSION,
      kind: "answer",
      sid: offer.sid,
      nonce: newRtcId(env),
      inReplyTo: offer.nonce,
      expiresAt: nowSec(env) + RTC_SIGNAL_TTL_SEC,
      signal: encodeSignal(signal)
    }
  };
}
function buildRtcClose(env, sid, inReplyTo) {
  assertId("sid", sid);
  const fields = { v: RTC_SIGNAL_VERSION, kind: "close", sid, nonce: newRtcId(env), expiresAt: nowSec(env) + RTC_SIGNAL_TTL_SEC };
  if (inReplyTo !== void 0) {
    assertId("inReplyTo", inReplyTo);
    fields.inReplyTo = inReplyTo;
  }
  return { _rtc: fields };
}
function isPlainRecord(x) {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}
function parseFields(r) {
  const kind = r.kind;
  const allowed = kind === "offer" ? KEYS_OFFER : kind === "answer" ? KEYS_ANSWER : kind === "close" ? KEYS_CLOSE : null;
  if (allowed === null)
    return null;
  for (const k of Object.keys(r))
    if (!allowed.has(k))
      return null;
  const { sid, nonce, inReplyTo, expiresAt, signal } = r;
  if (typeof sid !== "string" || !ID_HEX.test(sid))
    return null;
  if (typeof nonce !== "string" || !ID_HEX.test(nonce))
    return null;
  if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) || expiresAt < 0)
    return null;
  if (kind === "answer" && inReplyTo === void 0)
    return null;
  if (inReplyTo !== void 0 && (typeof inReplyTo !== "string" || !ID_HEX.test(inReplyTo)))
    return null;
  if (kind === "close") {
    if (signal !== void 0)
      return null;
  } else if (typeof signal !== "string") {
    return null;
  }
  const out = { v: RTC_SIGNAL_VERSION, kind, sid, nonce, expiresAt };
  if (inReplyTo !== void 0)
    out.inReplyTo = inReplyTo;
  if (signal !== void 0)
    out.signal = signal;
  return out;
}
var RtcSignalGuard = class {
  env;
  authorize;
  maxSkewSec;
  /** nonce → its expiresAt (unix seconds). */
  nonces = /* @__PURE__ */ new Map();
  /** sid → the offer we sent and are waiting on. */
  offers = /* @__PURE__ */ new Map();
  unauthorizedCbs = /* @__PURE__ */ new Set();
  s;
  constructor(opts2) {
    if (typeof opts2.isAuthorizedCounterpart !== "function")
      throw new TypeError("RtcSignalGuard: isAuthorizedCounterpart must be a function");
    const maxSkewSec = opts2.maxSkewSec ?? RTC_SIGNAL_MAX_SKEW_SEC;
    if (!Number.isInteger(maxSkewSec) || maxSkewSec < 1)
      throw new RangeError("RtcSignalGuard: maxSkewSec must be a positive integer");
    this.env = opts2.env;
    this.authorize = opts2.isAuthorizedCounterpart;
    this.maxSkewSec = maxSkewSec;
    const rejected = {};
    for (const r of RTC_SIGNAL_REJECTIONS)
      rejected[r] = 0;
    this.s = { accepted: { offer: 0, answer: 0, close: 0 }, rejected, errors: { authorizer: 0, listener: 0 }, nonces: 0, outstandingOffers: 0 };
  }
  /** Ask the app whether `uuaid` is the paired counterpart now. Never throws; a throw is a no. */
  isAuthorized(uuaid) {
    if (typeof uuaid !== "string" || uuaid.length === 0)
      return false;
    try {
      return this.authorize(uuaid) === true;
    } catch {
      this.s.errors.authorizer++;
      return false;
    }
  }
  /** Called with the sender of every message refused as unauthorized (a revoked pairing). */
  onUnauthorized(cb) {
    this.unauthorizedCbs.add(cb);
    return () => {
      this.unauthorizedCbs.delete(cb);
    };
  }
  /**
   * Record an offer we are about to send, so exactly one matching answer from
   * `to` is accepted. It stays outstanding until the offer's own `expiresAt`
   * (default now + 60 s, what the builders set; never beyond now + maxSkewSec).
   */
  noteSentOffer(sid, nonce, to, expiresAt) {
    assertId("sid", sid);
    assertId("nonce", nonce);
    if (typeof to !== "string" || to.length === 0)
      throw new RangeError("noteSentOffer: counterpart required");
    const now = nowSec(this.env);
    const until = expiresAt ?? now + RTC_SIGNAL_TTL_SEC;
    if (!Number.isSafeInteger(until) || until < now)
      throw new RangeError("noteSentOffer: expiresAt must be unix seconds, not in the past");
    this.purgeOffers(now);
    this.offers.delete(sid);
    while (this.offers.size >= RTC_OUTSTANDING_OFFERS)
      this.offers.delete(this.offers.keys().next().value);
    this.offers.set(sid, { nonce, to, until: Math.min(until, now + this.maxSkewSec) });
  }
  accept(payload, ctx) {
    const from = ctx?.from;
    if (!this.isAuthorized(from)) {
      for (const cb of Array.from(this.unauthorizedCbs)) {
        try {
          cb(from);
        } catch {
          this.s.errors.listener++;
        }
      }
      return this.reject("unauthorized");
    }
    if (!isPlainRecord(payload))
      return this.reject("shape");
    const top = Object.keys(payload);
    if (top.length !== 1 || top[0] !== "_rtc" || !isPlainRecord(payload._rtc))
      return this.reject("shape");
    const raw = payload._rtc;
    if (raw.v !== RTC_SIGNAL_VERSION)
      return this.reject(raw.v === void 0 ? "shape" : "version");
    const f = parseFields(raw);
    if (f === null)
      return this.reject("shape");
    const now = nowSec(this.env);
    if (f.expiresAt < now)
      return this.reject("expired");
    if (f.expiresAt > now + this.maxSkewSec)
      return this.reject("expiry_too_far");
    this.purgeNonces(now);
    if (this.nonces.has(f.nonce))
      return this.reject("replay");
    if (this.nonces.size >= RTC_NONCE_CAPACITY)
      return this.reject("nonce_table_full");
    if (f.kind === "answer") {
      this.purgeOffers(now);
      const offer = this.offers.get(f.sid);
      if (!offer)
        return this.reject("no_offer");
      if (offer.to !== from)
        return this.reject("wrong_counterpart");
      if (f.inReplyTo !== offer.nonce)
        return this.reject("reply_mismatch");
    }
    let signal = null;
    if (f.kind !== "close") {
      try {
        signal = decodeSignal(f.signal);
      } catch {
        return this.reject("signal");
      }
      if (signal.role !== f.kind)
        return this.reject("signal");
    }
    this.nonces.set(f.nonce, f.expiresAt);
    if (f.kind === "answer")
      this.offers.delete(f.sid);
    this.s.accepted[f.kind]++;
    return {
      ok: true,
      msg: { kind: f.kind, sid: f.sid, nonce: f.nonce, inReplyTo: f.inReplyTo ?? null, expiresAt: f.expiresAt, from, signal }
    };
  }
  stats() {
    return {
      accepted: { ...this.s.accepted },
      rejected: { ...this.s.rejected },
      errors: { ...this.s.errors },
      nonces: this.nonces.size,
      outstandingOffers: this.offers.size
    };
  }
  reject(reason) {
    this.s.rejected[reason]++;
    return { ok: false, reason };
  }
  purgeNonces(now) {
    for (const [n, exp] of this.nonces)
      if (exp < now)
        this.nonces.delete(n);
  }
  purgeOffers(now) {
    for (const [sid, o] of this.offers)
      if (o.until < now)
        this.offers.delete(sid);
  }
};

// src/vendor/mesh/ratelimit.js
var TokenBucket = class {
  ratePerSec;
  burst;
  now;
  tokens;
  last;
  constructor(opts2) {
    if (!(opts2.ratePerSec > 0))
      throw new RangeError("TokenBucket: ratePerSec must be > 0");
    if (!(opts2.burst >= 1))
      throw new RangeError("TokenBucket: burst must be >= 1");
    this.ratePerSec = opts2.ratePerSec;
    this.burst = opts2.burst;
    this.now = opts2.now;
    this.tokens = opts2.burst;
    this.last = opts2.now();
  }
  /** Take one token if available. */
  take() {
    return this.tryTake(1);
  }
  /**
   * Take `cost` tokens, but only while at least `minTokens` are available. A
   * `minTokens` above the cost leaves a reserve for higher-priority callers;
   * one below it lets a send costing more than the burst go once the bucket
   * is full, leaving the bucket in debt that later sends must wait out (the
   * egress rule for large frames on small-MTU links).
   */
  tryTake(minTokens = 1, cost = 1) {
    this.refill();
    if (this.tokens < minTokens)
      return false;
    this.tokens -= cost;
    return true;
  }
  /** Milliseconds until `n` tokens are available (0 if they already are). */
  msUntil(n) {
    this.refill();
    if (this.tokens >= n)
      return 0;
    return Math.ceil((n - this.tokens) * 1e3 / this.ratePerSec);
  }
  refill() {
    const now = this.now();
    const elapsed = Math.max(0, now - this.last);
    this.last = now;
    this.tokens = Math.min(this.burst, this.tokens + elapsed * this.ratePerSec / 1e3);
  }
};

// src/vendor/mesh/egress.js
var DEFAULT_EGRESS_LIMITS = Object.freeze({
  ratePerSec: 50,
  burst: 100,
  relayReserve: 10,
  maxBacklog: 256
});
var EgressBudget = class {
  limits;
  bucket;
  schedule;
  /** One FIFO per priority, highest first. */
  queues = { control: [], originated: [], sync: [] };
  armed = false;
  constructor(limits, now, schedule) {
    this.limits = Object.freeze({ ...DEFAULT_EGRESS_LIMITS, ...limits });
    const { burst, relayReserve, maxBacklog } = this.limits;
    if (!(relayReserve >= 0 && relayReserve < burst)) {
      throw new RangeError("EgressBudget: relayReserve must be in [0, burst)");
    }
    if (!(maxBacklog >= 1))
      throw new RangeError("EgressBudget: maxBacklog must be >= 1");
    this.bucket = new TokenBucket({ ratePerSec: this.limits.ratePerSec, burst, now });
    this.schedule = schedule;
  }
  /** Queued sends waiting for tokens. */
  get backlog() {
    return this.queues.control.length + this.queues.originated.length + this.queues.sync.length;
  }
  /**
   * Run `send` (costing `cost` packets) now if the tokens are there and
   * nothing of equal or higher priority is waiting; otherwise queue it (FIFO
   * within its priority). Returns false only when the backlog is full.
   */
  submit(priority, send, cost = 1) {
    const q = this.queues;
    const ahead = priority === "control" ? q.control.length : priority === "originated" ? q.control.length + q.originated.length : this.backlog;
    if (ahead === 0 && this.bucket.tryTake(this.need(cost), cost)) {
      send();
      return true;
    }
    if (this.backlog >= this.limits.maxBacklog)
      return false;
    q[priority].push({ send, cost });
    this.arm();
    return true;
  }
  /**
   * Spend `cost` tokens on a relay or replay. Refused while any queued send
   * waits (even if tokens have piled up because the drain timer ran late)
   * and when it would dip into the reserve.
   */
  tryBestEffort(cost = 1) {
    if (this.backlog > 0)
      return false;
    return this.bucket.tryTake(this.needBestEffort(cost), cost);
  }
  /** Milliseconds until a best-effort send of `cost` could go (0 if now). */
  msUntilBestEffort(cost = 1) {
    return this.bucket.msUntil(this.needBestEffort(cost));
  }
  /** Forget queued sends (router close). */
  clear() {
    this.queues.control.length = 0;
    this.queues.originated.length = 0;
    this.queues.sync.length = 0;
  }
  /** Tokens that must be available for a queued-priority send: the cost, capped at a full bucket. */
  need(cost) {
    return Math.min(cost, this.limits.burst);
  }
  /** Same, plus the reserve, capped so that a full bucket always suffices. */
  needBestEffort(cost) {
    const { burst, relayReserve } = this.limits;
    return Math.min(cost, burst - relayReserve) + relayReserve;
  }
  head() {
    const q = this.queues;
    return q.control[0] ?? q.originated[0] ?? q.sync[0];
  }
  arm() {
    if (this.armed)
      return;
    const head2 = this.head();
    if (!head2)
      return;
    this.armed = true;
    this.schedule(() => this.drain(), Math.max(1, this.bucket.msUntil(this.need(head2.cost))));
  }
  drain() {
    this.armed = false;
    const q = this.queues;
    for (let head2 = this.head(); head2 && this.bucket.tryTake(this.need(head2.cost), head2.cost); head2 = this.head()) {
      (q.control.shift() ?? q.originated.shift() ?? q.sync.shift())?.send();
    }
    if (this.backlog > 0)
      this.arm();
  }
};

// src/vendor/mesh/router.js
var NODE_TAG_BYTES = 16;
var LINK_NONCE_BYTES = 16;
var MAX_ANNOUNCE_TTL = 3;
var DEFAULT_KEEPALIVE_MS = 15e3;
var DEFAULT_DEAD_MS = 45e3;
var DEFAULT_PACKET_INGRESS = Object.freeze({ ratePerSec: 200, burst: 400 });
var KEEPALIVES_FREE_PER_SEC = 2;
var KEEPALIVE_PACKET = Uint8Array.of(PACKET_KEEPALIVE);
var DEFAULT_SERVE_WINDOW_MS = 6e5;
var DEFAULT_RELAY_QUEUE_LIMIT = 64;
var DEFAULT_RELAY_TOTAL_LIMIT = 256;
var RELAY_QUANTUM = 1;
var DEFAULT_FLOOD_WINDOWS = 5;
var FLOOD_WINDOW_MS = 1e3;
var DEFAULT_OPEN_BUDGET = Object.freeze({ ratePerSec: 25, burst: 50 });
var OPEN_QUEUE_PER_LINK = 128;
var OPEN_QUEUE_TOTAL = 512;
var DEFAULT_MAX_LINKS = 8;
var DEFAULT_INVENTORY_INTERVAL_MS = 6e4;
var INVENTORY_SILENT_ROUNDS = 2;
var MAX_SERVES_PER_LINK = 2;
var SYNC_SPACING = 0.5;
var DUPLICATE_DEFER_RETRIES = 4;
var ORIGIN_MARK = 255;
var MAX_PENDING_OPENS = 4096;
var DEFAULT_HELLO_TIMING = Object.freeze({
  retryMs: 500,
  backoff: 1.25,
  maxRetryMs: 2e3,
  timeoutMs: 1e4
});
var DROP_REASONS = [
  "reassembly",
  "decode",
  "rate_limited",
  "not_established",
  "bad_link_local",
  "sync_throttled",
  "announce_ttl",
  "duplicate",
  "refused_on_link",
  "send_failed",
  "egress_relay",
  "egress_backlog",
  "open_budget",
  "link_closed",
  "packet_rate"
];
function isPromiseLike(v) {
  return v !== null && (typeof v === "object" || typeof v === "function") && typeof v.then === "function";
}
function connectionKey(a, b) {
  return compareBytes(a, b) <= 0 ? concatBytes4(a, b) : concatBytes4(b, a);
}
function encodePrefixList(prefixes) {
  const out = new Uint8Array(2 + prefixes.length * INVENTORY_PREFIX_BYTES);
  new DataView(out.buffer).setUint16(0, prefixes.length, false);
  prefixes.forEach((p, i) => out.set(p, 2 + i * INVENTORY_PREFIX_BYTES));
  return out;
}
function decodePrefixList(body) {
  if (body.length < 2)
    return null;
  const count = body[0] << 8 | body[1];
  if (count > INVENTORY_MAX || body.length !== 2 + count * INVENTORY_PREFIX_BYTES)
    return null;
  const out = [];
  for (let i = 0; i < count; i++) {
    const off = 2 + i * INVENTORY_PREFIX_BYTES;
    out.push(body.slice(off, off + INVENTORY_PREFIX_BYTES));
  }
  return out;
}
function prefixCapacity(mtu) {
  const maxFrame = maxFrameBytesForMtu(mtu);
  let bucket = 0;
  for (const b of BUCKETS)
    if (b <= maxFrame)
      bucket = b;
  if (bucket === 0)
    return 0;
  return Math.min(INVENTORY_MAX, Math.floor((bucket - HEADER - 2) / INVENTORY_PREFIX_BYTES));
}
function cloneFrame2(f) {
  return { ...f, frameId: f.frameId.slice(), body: f.body.slice() };
}
function isCarried(type) {
  return type === FrameType.Direct || type === FrameType.Drop;
}
var MeshRouter = class {
  /** Random per router instance (per app session). Never derived from identity. */
  nodeTag;
  seen;
  courier;
  env;
  opener;
  relayAlways;
  jitter;
  ingress;
  egress;
  maxLinks;
  hello;
  inventoryIntervalMs;
  /** Minimum spacing between processed INVENTORYs from one peer (hence between WANTs to it). */
  syncSpacingMs;
  replayIntervalMs;
  /**
   * Dedupe keys already emitted to subscribers. Kept for the whole issuedAt
   * window (the seen-set forgets after 15 min) so "delivered once per dedupe
   * key" holds even when a courier replays a frame hours later.
   *
   * It is capped at 4096 keys (SeenSet default). Beyond that, a very old
   * delivery can be evicted and a late replay of it delivered again;
   * exactly-once at that point rests on the mailbox deduping on envelope.id
   * (P1b), which it already does for the carrier path.
   */
  delivered;
  links = /* @__PURE__ */ new Map();
  subscribers = /* @__PURE__ */ new Set();
  timers = /* @__PURE__ */ new Set();
  bgTimers = /* @__PURE__ */ new Set();
  keepaliveMs;
  deadMs;
  supervise;
  serveWindowMs;
  relayQueueLimit;
  floodWindows;
  packetIngress;
  /** Trial-decrypt budget and the frames waiting for it, per ingress link (served round-robin). */
  openBucket;
  openQueues = /* @__PURE__ */ new Map();
  openQueued = 0;
  openTurn = 0;
  openPumpArmed = false;
  /** Relay items per ingress link id, served by deficit round robin in packet-cost units. */
  relayQueues = /* @__PURE__ */ new Map();
  relayTurn = 0;
  /** The queue currently being visited (it got its quantum), or null. */
  relayVisiting = null;
  relayItemCount = 0;
  relayTotalLimit;
  relayByIngress = /* @__PURE__ */ new Map();
  closeSubscribers = /* @__PURE__ */ new Set();
  relayPumpArmed = false;
  pendingRelays = /* @__PURE__ */ new Map();
  /** relayAlways=false only: frames whose async opener has not answered, with the best copy seen meanwhile. */
  pendingOpens = /* @__PURE__ */ new Map();
  closed = false;
  /** Rotates the first link each relay tries, so a scarce egress budget is shared fairly. */
  relayCursor = 0;
  c = {
    packetsIn: 0,
    packetsOut: 0,
    framesIn: 0,
    framesOriginated: 0,
    framesRelayed: 0,
    framesReRelayed: 0,
    ttlUpgrades: 0,
    framesReplayed: 0,
    framesDelivered: 0,
    framesSent: 0,
    opener: 0,
    subscriber: 0,
    internal: 0,
    selfLoopsClosed: 0,
    duplicatesClosed: 0,
    overCapClosed: 0,
    establishTimeouts: 0,
    hellosAnswered: 0,
    keepalives: 0,
    supervisionClosed: 0,
    floodClosed: 0
  };
  tx = {
    control: 0,
    originated: 0,
    sync: 0,
    relayed: 0,
    reRelayed: 0,
    replayed: 0
  };
  dropped;
  constructor(opts2) {
    this.env = opts2.env;
    this.opener = opts2.opener;
    this.relayAlways = opts2.relayAlways ?? true;
    this.jitter = opts2.jitterMs ?? [10, 200];
    this.ingress = opts2.ingress ?? { ratePerSec: 20, burst: 40 };
    const [lo, hi] = this.jitter;
    if (!(lo >= 0 && hi >= lo))
      throw new RangeError("MeshRouter: jitterMs must be [min, max] with 0 <= min <= max");
    this.maxLinks = opts2.maxLinks ?? DEFAULT_MAX_LINKS;
    if (!(Number.isInteger(this.maxLinks) && this.maxLinks >= 1))
      throw new RangeError("MeshRouter: maxLinks must be >= 1");
    this.hello = Object.freeze({ ...DEFAULT_HELLO_TIMING, ...opts2.hello });
    if (!(this.hello.retryMs > 0 && this.hello.backoff >= 1 && this.hello.timeoutMs > 0)) {
      throw new RangeError("MeshRouter: hello timing must have retryMs > 0, backoff >= 1, timeoutMs > 0");
    }
    this.inventoryIntervalMs = opts2.inventoryIntervalMs ?? DEFAULT_INVENTORY_INTERVAL_MS;
    this.syncSpacingMs = (this.inventoryIntervalMs > 0 ? this.inventoryIntervalMs : DEFAULT_INVENTORY_INTERVAL_MS) * SYNC_SPACING;
    const replayRate = opts2.replayRatePerSec ?? this.ingress.ratePerSec / 2;
    if (!(replayRate > 0 && replayRate <= this.ingress.ratePerSec)) {
      throw new RangeError("MeshRouter: replayRatePerSec must be in (0, ingress.ratePerSec]");
    }
    this.replayIntervalMs = 1e3 / replayRate;
    this.supervise = opts2.supervision !== false;
    const sup = opts2.supervision === false ? {} : opts2.supervision ?? {};
    this.keepaliveMs = sup.keepaliveMs ?? DEFAULT_KEEPALIVE_MS;
    this.deadMs = sup.deadMs ?? DEFAULT_DEAD_MS;
    if (!(this.keepaliveMs > 0 && this.deadMs > this.keepaliveMs)) {
      throw new RangeError("MeshRouter: supervision needs keepaliveMs > 0 and deadMs > keepaliveMs");
    }
    this.serveWindowMs = opts2.serveWindowMs ?? DEFAULT_SERVE_WINDOW_MS;
    this.relayQueueLimit = opts2.relayQueueLimit ?? DEFAULT_RELAY_QUEUE_LIMIT;
    this.relayTotalLimit = opts2.relayTotalLimit ?? DEFAULT_RELAY_TOTAL_LIMIT;
    this.floodWindows = opts2.floodWindows ?? DEFAULT_FLOOD_WINDOWS;
    this.packetIngress = { ...DEFAULT_PACKET_INGRESS, ...opts2.packetIngress };
    this.openBucket = new TokenBucket({ ...DEFAULT_OPEN_BUDGET, ...opts2.openBudget, now: () => this.env.now() });
    const now = () => this.env.now();
    this.egress = new EgressBudget(opts2.egress ?? {}, now, (fn, ms) => this.later(fn, ms));
    this.seen = opts2.seen ?? new SeenSet({ now });
    this.courier = opts2.courier ?? new Courier({ now });
    this.delivered = new SeenSet({
      now,
      ttlMs: (ISSUED_AT_MAX_AGE_SEC + ISSUED_AT_MAX_FUTURE_SEC) * 1e3
    });
    this.nodeTag = this.env.random(NODE_TAG_BYTES);
    this.dropped = Object.fromEntries(DROP_REASONS.map((r) => [r, 0]));
  }
  /** Hex of `nodeTag`. */
  get nodeTagHex() {
    return bytesToHex3(this.nodeTag);
  }
  /**
   * Start using a link: send HELLO (our node tag and a fresh nonce for this
   * link), listen, and keep retrying HELLO until the link is established and
   * confirmed or the establish timeout closes it.
   */
  attach(link) {
    if (this.closed)
      throw new Error("MeshRouter: closed");
    if (this.links.has(link.id))
      throw new Error(`MeshRouter: link ${link.id} already attached`);
    const now = () => this.env.now();
    const state = {
      link,
      nonce: this.env.random(LINK_NONCE_BYTES),
      reassembler: new Reassembler({ now }),
      bucket: new TokenBucket({ ...this.ingress, now }),
      packetBucket: new TokenBucket({ ...this.packetLimitsFor(link.mtu), now }),
      attachedAt: this.env.now(),
      established: false,
      confirmed: false,
      pending: null,
      peerTag: null,
      peerNonce: null,
      helloDelay: this.hello.retryMs,
      helloAnswers: 0,
      lastHelloAnswerAt: -Infinity,
      offered: /* @__PURE__ */ new Set(),
      served: /* @__PURE__ */ new Map(),
      lastHeardAt: this.env.now(),
      lastSentAt: this.env.now(),
      lastKeepaliveAt: -Infinity,
      floodWindowStart: -Infinity,
      floodOffered: 0,
      floodDropped: 0,
      floodStreak: 0,
      keepaliveWindowStart: -Infinity,
      keepaliveCount: 0,
      lastInventoryAt: -Infinity,
      replayQueue: [],
      replayQueued: /* @__PURE__ */ new Set(),
      replayArmed: false,
      inventoryArmed: false,
      inventorySilentRounds: 0
    };
    link.onPacket((p) => {
      try {
        this.onPacket(state, p);
      } catch {
        this.c.internal++;
      }
    });
    link.onClose(() => {
      if (this.links.get(link.id) === state)
        this.removeLink(link.id, "closed");
    });
    this.links.set(link.id, state);
    this.sendHello(state);
    this.later(() => this.helloTick(state), Math.min(this.hello.retryMs, this.hello.timeoutMs));
  }
  /**
   * Stop using a link (without closing it). Returns false if it was not
   * attached. (A second link waiting on this one takes over at its
   * resolution deadline, at most DUPLICATE_DEFER_RETRIES retry periods later.)
   */
  detach(linkId) {
    return this.removeLink(linkId, "detached");
  }
  /** Subscribe to links the router stops using, with the reason. Returns an unsubscribe function. */
  onLinkClosed(cb) {
    this.closeSubscribers.add(cb);
    return () => {
      this.closeSubscribers.delete(cb);
    };
  }
  /**
   * Forget a link: its relay items (queued from it, or to it) are dropped and
   * its pending opens settled as "not for us" (Q1), so a closed link neither
   * keeps a round-robin turn nor holds queue space. Emits onLinkClosed.
   */
  removeLink(linkId, reason) {
    const state = this.links.get(linkId);
    if (!state)
      return false;
    this.links.delete(linkId);
    this.relayByIngress.delete(linkId);
    const own = this.relayQueues.get(linkId);
    if (own) {
      this.dropped.link_closed += own.items.length;
      this.relayItemCount -= own.items.length;
      this.relayQueues.delete(linkId);
    }
    for (const [id, q] of Array.from(this.relayQueues)) {
      const kept = q.items.filter((it) => it.target !== state);
      this.dropped.link_closed += q.items.length - kept.length;
      this.relayItemCount -= q.items.length - kept.length;
      q.items = kept;
      if (kept.length === 0)
        this.relayQueues.delete(id);
    }
    if (this.relayVisiting !== null && !this.relayQueues.has(this.relayVisiting))
      this.relayVisiting = null;
    const opens = this.openQueues.get(linkId);
    if (opens) {
      this.openQueues.delete(linkId);
      this.openQueued -= opens.length;
      this.dropped.link_closed += opens.length;
      for (const o of opens)
        this.afterOpen(o.key, o.frame, o.ingress, null);
    }
    for (const cb of Array.from(this.closeSubscribers)) {
      try {
        cb(linkId, reason);
      } catch {
        this.c.subscriber++;
      }
    }
    return true;
  }
  /**
   * Originate a frame: fresh random frameId, issuedAt = now. It is marked
   * seen (so echoes are ignored), carried in the courier with its origin ttl,
   * and sent to every established link with originated priority on the
   * egress budget. ANNOUNCE defaults to, and may not exceed, ttl 3.
   * Returns the dedupe key (hex).
   */
  originate(type, body, opts2 = {}) {
    if (this.closed)
      throw new Error("MeshRouter: closed");
    if (!isFrameType(type) || isLinkLocal(type)) {
      throw new RangeError(`MeshRouter.originate: type ${type} is not a routable frame type`);
    }
    const maxTtl = type === FrameType.Announce ? MAX_ANNOUNCE_TTL : MAX_TTL;
    const ttl = opts2.ttl ?? maxTtl;
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > maxTtl) {
      throw new RangeError(`MeshRouter.originate: ttl must be 1..${maxTtl} for type ${type}`);
    }
    if (body.length > MAX_BODY)
      throw new RangeError(`MeshRouter.originate: body exceeds ${MAX_BODY} bytes`);
    if (opts2.frameId !== void 0 && !(opts2.frameId instanceof Uint8Array && opts2.frameId.length === FRAME_ID_BYTES)) {
      throw new RangeError(`MeshRouter.originate: frameId must be ${FRAME_ID_BYTES} bytes`);
    }
    const nowSec2 = this.nowSec();
    if (opts2.issuedAt !== void 0 && !(Number.isInteger(opts2.issuedAt) && opts2.issuedAt >= nowSec2 - ISSUED_AT_MAX_AGE_SEC && opts2.issuedAt <= nowSec2 + ISSUED_AT_MAX_FUTURE_SEC)) {
      throw new RangeError("MeshRouter.originate: issuedAt must be integer unix seconds inside the decode window");
    }
    const frame = this.buildFrame(type, body, ttl);
    if (opts2.frameId)
      frame.frameId = opts2.frameId.slice();
    if (opts2.issuedAt !== void 0)
      frame.issuedAt = opts2.issuedAt;
    const key2 = bytesToHex3(dedupeKey(frame));
    this.seen.add(key2, ORIGIN_MARK);
    this.courier.put(frame);
    this.c.framesOriginated++;
    const bytes = encodeFrame(frame);
    for (const s of Array.from(this.links.values())) {
      if (s.established)
        this.sendPriority(s, bytes, "originated");
    }
    return key2;
  }
  /**
   * Subscribe to locally delivered frames. Returns an unsubscribe function.
   * The payloads are whatever the opener returned: opened, but NOT
   * authenticated. Transport consumers must use MeshTransport.subscribe,
   * which authenticates, checks the recipient and dedupes by envelope id.
   */
  onDeliver(cb) {
    this.subscribers.add(cb);
    return () => {
      this.subscribers.delete(cb);
    };
  }
  /** Snapshot of counters. */
  stats() {
    let established = 0;
    for (const s of this.links.values())
      if (s.established)
        established++;
    return {
      packetsIn: this.c.packetsIn,
      packetsOut: this.c.packetsOut,
      framesIn: this.c.framesIn,
      framesOriginated: this.c.framesOriginated,
      framesRelayed: this.c.framesRelayed,
      framesReRelayed: this.c.framesReRelayed,
      ttlUpgrades: this.c.ttlUpgrades,
      framesReplayed: this.c.framesReplayed,
      framesDelivered: this.c.framesDelivered,
      framesSent: this.c.framesSent,
      transmissions: { ...this.tx },
      dropped: { ...this.dropped },
      errors: { opener: this.c.opener, subscriber: this.c.subscriber, internal: this.c.internal },
      links: {
        attached: this.links.size,
        established,
        selfLoopsClosed: this.c.selfLoopsClosed,
        duplicatesClosed: this.c.duplicatesClosed,
        overCapClosed: this.c.overCapClosed,
        establishTimeouts: this.c.establishTimeouts,
        hellosAnswered: this.c.hellosAnswered,
        keepalives: this.c.keepalives,
        supervisionClosed: this.c.supervisionClosed,
        floodClosed: this.c.floodClosed
      },
      pendingTimers: this.timers.size,
      backgroundTimers: this.bgTimers.size,
      relayQueued: this.relayItemCount,
      relayByIngress: Object.fromEntries(this.relayByIngress),
      openQueued: this.openQueued
    };
  }
  /** Attached links, in attach order. */
  linkInfo() {
    return Array.from(this.links.values(), (s) => ({
      id: s.link.id,
      kind: s.link.kind,
      established: s.established,
      confirmed: s.confirmed,
      peerTag: s.peerTag
    }));
  }
  /**
   * Stop: cancel all scheduled work (relays, retries, pacing), detach every
   * link (links are not closed; their owner decides), drop subscribers and
   * queued sends. Later packets are ignored.
   */
  close() {
    if (this.closed)
      return;
    this.closed = true;
    for (const cancel of this.timers)
      cancel();
    for (const cancel of this.bgTimers)
      cancel();
    this.timers.clear();
    this.bgTimers.clear();
    this.relayQueues.clear();
    this.relayItemCount = 0;
    this.openQueues.clear();
    this.closeSubscribers.clear();
    this.openQueued = 0;
    this.links.clear();
    this.subscribers.clear();
    this.pendingRelays.clear();
    this.pendingOpens.clear();
    this.egress.clear();
  }
  // ─── inbound ────────────────────────────────────────────────────────────
  onPacket(state, packet) {
    if (this.closed || this.links.get(state.link.id) !== state)
      return;
    this.c.packetsIn++;
    const now = this.env.now();
    if (!state.packetBucket.take()) {
      this.dropped.packet_rate++;
      this.floodCheck(state, true);
      return;
    }
    if (packet.length > 0 && packet[0] === PACKET_KEEPALIVE) {
      if (packet.length !== 1) {
        this.dropped.reassembly++;
        this.floodCheck(state, true);
        return;
      }
      state.lastHeardAt = now;
      if (now - state.keepaliveWindowStart >= 1e3) {
        state.keepaliveWindowStart = now;
        state.keepaliveCount = 0;
      }
      if (++state.keepaliveCount > KEEPALIVES_FREE_PER_SEC)
        this.floodCheck(state, true);
      return;
    }
    let bytes;
    const evictedBefore = state.reassembler.counters.evicted + state.reassembler.counters.expired;
    try {
      bytes = state.reassembler.push(packet);
    } catch {
      this.dropped.reassembly++;
      if (this.chargeEvictions(state, evictedBefore))
        return;
      this.floodCheck(state, true);
      return;
    }
    if (this.chargeEvictions(state, evictedBefore))
      return;
    if (!bytes) {
      state.lastHeardAt = now;
      return;
    }
    let frame;
    try {
      frame = decodeFrame(bytes, { nowSec: this.nowSec() });
    } catch {
      this.dropped.decode++;
      this.floodCheck(state, true);
      return;
    }
    this.c.framesIn++;
    state.lastHeardAt = now;
    const admitted = state.bucket.take();
    if (this.floodCheck(state, !admitted))
      return;
    if (!admitted) {
      this.dropped.rate_limited++;
      return;
    }
    if (frame.type === FrameType.Hello) {
      this.onHello(state, frame);
      return;
    }
    if (!state.established) {
      this.dropped.not_established++;
      return;
    }
    if (!state.confirmed) {
      state.confirmed = true;
      for (const p of Array.from(this.links.values()))
        if (p.pending?.tag === state.peerTag)
          this.resolveDuplicate(p);
    }
    if (frame.type === FrameType.Inventory) {
      this.onInventory(state, frame);
      return;
    }
    if (frame.type === FrameType.Want) {
      this.onWant(state, frame);
      return;
    }
    this.onFlood(state, frame);
  }
  /**
   * HELLO (plan §3.2, 0x06). Our own node tag means the link loops back to
   * us. A second link to a peer we already have an established link to is
   * resolved by `resolveDuplicate`:
   *   - the existing link is confirmed (the peer has talked to us over it):
   *     it always wins and the newcomer is closed, so a HELLO that spoofs a
   *     neighbour's tag with a tiny nonce cannot evict the real link;
   *   - otherwise we cannot know whether the PEER sees the existing link as
   *     confirmed (our INVENTORY to it may have been lost), so the newcomer
   *     waits: we nudge the existing link with a HELLO (a peer that has it
   *     confirmed answers with an empty WANT, which confirms it here too).
   *     If it confirms, it wins; if it closes, the newcomer takes over; if
   *     neither happens in time, both ends fall back to keeping the
   *     connection with the smallest sort(ownNonce, peerNonce), which they
   *     compute identically. That fallback is only reached when neither end
   *     can confirm the other's first link: each established a different one.
   * Beyond `maxLinks` established links, new ones are closed.
   */
  onHello(state, frame) {
    if (frame.body.length !== NODE_TAG_BYTES + LINK_NONCE_BYTES) {
      this.dropped.bad_link_local++;
      return;
    }
    const peerTagBytes = frame.body.subarray(0, NODE_TAG_BYTES);
    const peerNonce = frame.body.slice(NODE_TAG_BYTES);
    const peerTag = bytesToHex3(peerTagBytes);
    if (state.established) {
      if (peerTag === state.peerTag && equalBytes3(peerNonce, state.peerNonce)) {
        this.answerHello(state);
      } else {
        this.dropped.bad_link_local++;
      }
      return;
    }
    if (equalBytes3(peerTagBytes, this.nodeTag)) {
      this.c.selfLoopsClosed++;
      this.dropLink(state, "self");
      return;
    }
    if (state.pending)
      return;
    const other = this.establishedTo(peerTag, state);
    if (!other) {
      this.establish(state, peerTag, peerNonce);
      return;
    }
    state.pending = { tag: peerTag, nonce: peerNonce };
    if (other.confirmed) {
      this.resolveDuplicate(state);
      return;
    }
    const wait = this.hello.retryMs * DUPLICATE_DEFER_RETRIES;
    this.sendHello(other);
    this.later(() => {
      if (state.pending && !other.confirmed && this.links.get(other.link.id) === other)
        this.sendHello(other);
    }, wait / 2);
    this.later(() => this.resolveDuplicate(state), wait);
  }
  /** The established link to `peerTag` other than `except`, if any. */
  establishedTo(peerTag, except) {
    for (const s of this.links.values())
      if (s !== except && s.established && s.peerTag === peerTag)
        return s;
    return void 0;
  }
  /** Settle a waiting second link: see onHello. */
  resolveDuplicate(state) {
    if (this.links.get(state.link.id) !== state || state.established || !state.pending)
      return;
    const { tag, nonce } = state.pending;
    const other = this.establishedTo(tag, state);
    if (other) {
      const keepThis = !other.confirmed && compareBytes(connectionKey(state.nonce, nonce), connectionKey(other.nonce, other.peerNonce)) < 0;
      this.c.duplicatesClosed++;
      if (!keepThis) {
        this.dropLink(state, "duplicate");
        return;
      }
      this.dropLink(other, "duplicate");
    }
    this.establish(state, tag, nonce);
  }
  /** Mark a link established (unless `maxLinks` are already) and offer our courier on it. */
  establish(state, peerTag, peerNonce) {
    state.pending = null;
    let established = 0;
    for (const s of this.links.values())
      if (s !== state && s.established)
        established++;
    if (established >= this.maxLinks) {
      this.c.overCapClosed++;
      this.dropLink(state, "overCap");
      return;
    }
    state.established = true;
    state.peerTag = peerTag;
    state.peerNonce = peerNonce;
    if (this.sendInventory(state, true) > 0)
      this.armInventory(state);
    if (this.supervise)
      this.later(() => this.superviseTick(state), this.keepaliveMs, true);
  }
  /**
   * W5 P1: every incomplete fragment group the reassembler evicted (timeout or
   * overflow) during this push counts as one offered-and-dropped frame, so a
   * stream of fresh groups that never complete is flood-closed. True if the
   * link was closed.
   */
  chargeEvictions(state, before) {
    const evicted = state.reassembler.counters.evicted + state.reassembler.counters.expired - before;
    for (let i = 0; i < evicted; i++)
      if (this.floodCheck(state, true))
        return true;
    return false;
  }
  /** The packet bucket for a link of this MTU (see DEFAULT_PACKET_INGRESS). */
  packetLimitsFor(mtu) {
    const floor = this.packetIngress;
    const maxFrame = maxFrameBytesForMtu(mtu);
    let bucket = 0;
    for (const b of BUCKETS)
      if (b <= maxFrame)
        bucket = b;
    const perFrame = bucket > 0 ? packetCount(bucket, mtu) : 1;
    const ratePerSec = Math.max(floor.ratePerSec, this.ingress.ratePerSec * perFrame);
    return { ratePerSec, burst: Math.max(floor.burst, this.ingress.burst * perFrame) };
  }
  /**
   * Flood closing (RedTeam P2 condition 1). Counts, per 1 s window, the
   * frames a link offered and how many its ingress bucket dropped; a window
   * is scored when the next frame arrives after it. A window with at least
   * half its frames dropped and at least ratePerSec/2 drops is a flooding
   * window; `floodWindows` of them in a row close the link (a quiet gap
   * resets the streak). Packets that fail reassembly or decode count as
   * offered-and-dropped frames (Q3). Returns true when the link was closed.
   *
   * Residual (Q9): a peer that floods for floodWindows-1 windows, goes quiet
   * for one, and repeats is never closed; it gets at most (floodWindows-1)/
   * floodWindows of the time at full ingress rate, which the bucket already
   * bounds. A decaying score would catch it; deferred.
   */
  floodCheck(state, droppedNow) {
    if (this.floodWindows <= 0)
      return false;
    const now = this.env.now();
    if (now - state.floodWindowStart >= FLOOD_WINDOW_MS) {
      const first = !Number.isFinite(state.floodWindowStart);
      const flooding = !first && state.floodDropped >= this.ingress.ratePerSec / 2 && state.floodDropped * 2 >= state.floodOffered;
      const elapsed = first ? 0 : Math.floor((now - state.floodWindowStart) / FLOOD_WINDOW_MS);
      state.floodStreak = flooding && elapsed === 1 ? state.floodStreak + 1 : 0;
      state.floodWindowStart = first ? now : state.floodWindowStart + elapsed * FLOOD_WINDOW_MS;
      state.floodOffered = 0;
      state.floodDropped = 0;
      if (state.floodStreak >= this.floodWindows) {
        this.c.floodClosed++;
        this.dropLink(state, "flood");
        return true;
      }
    }
    state.floodOffered++;
    if (droppedNow)
      state.floodDropped++;
    return false;
  }
  /**
   * Link supervision (C4): close a link heard from for nothing for `deadMs`
   * (closes V9: an established-but-unconfirmed end whose peer is gone), and
   * keep an idle one alive with at most one keepalive per `keepaliveMs`.
   * Runs on background timers, so it never keeps a simulation busy.
   */
  superviseTick(state) {
    if (this.links.get(state.link.id) !== state)
      return;
    const now = this.env.now();
    if (now - state.lastHeardAt > this.deadMs) {
      this.c.supervisionClosed++;
      this.dropLink(state, "dead");
      return;
    }
    const quietSince = Math.max(state.lastSentAt, state.lastKeepaliveAt);
    if (now - quietSince >= this.keepaliveMs) {
      state.lastKeepaliveAt = now;
      this.c.keepalives++;
      this.sendKeepalive(state);
    }
    const next = Math.min(Math.max(state.lastSentAt, state.lastKeepaliveAt) + this.keepaliveMs, state.lastHeardAt + this.deadMs + 1);
    this.later(() => this.superviseTick(state), Math.max(1, next - now), true);
  }
  /**
   * Retry HELLO until established and confirmed; at the timeout, close a link
   * that never established (an established but unconfirmed one is kept: the
   * peer has shown it exists, and its own timeout will close the link if it
   * never heard us).
   */
  helloTick(state) {
    if (this.links.get(state.link.id) !== state)
      return;
    if (state.established && state.confirmed)
      return;
    const now = this.env.now();
    const deadline = state.attachedAt + this.hello.timeoutMs;
    if (now >= deadline) {
      if (!state.established) {
        this.c.establishTimeouts++;
        this.dropLink(state, "timeout");
      }
      return;
    }
    this.sendHello(state);
    state.helloDelay = Math.min(this.hello.maxRetryMs, state.helloDelay * this.hello.backoff);
    this.later(() => this.helloTick(state), Math.min(state.helloDelay, deadline - now));
  }
  /**
   * Answer a repeated HELLO. The peer is retrying because it lacks either our
   * HELLO or any other frame from us over this link (so it cannot confirm it).
   * If we have not heard anything but HELLO from it, it may lack our HELLO:
   * send ours. Either way send an empty WANT (count 0): the cheapest
   * non-HELLO frame, whose only effect at the receiver is to confirm the link
   * (W1: otherwise a lost INVENTORY leaves the two ends disagreeing about
   * which link is confirmed). A HELLO is never answered with a HELLO once
   * confirmed, so two nodes cannot ping-pong; rate-limited and capped per link.
   */
  answerHello(state) {
    const now = this.env.now();
    const maxAnswers = Math.ceil(this.hello.timeoutMs / this.hello.retryMs);
    if (state.helloAnswers >= maxAnswers || now - state.lastHelloAnswerAt < this.hello.retryMs / 2)
      return;
    state.helloAnswers++;
    state.lastHelloAnswerAt = now;
    this.c.hellosAnswered++;
    if (!state.confirmed)
      this.sendHello(state);
    this.sendPriority(state, encodeFrame(this.buildFrame(FrameType.Want, Uint8Array.of(0, 0), 1)), "sync");
  }
  sendHello(state) {
    const hello = this.buildFrame(FrameType.Hello, concatBytes4(this.nodeTag, state.nonce), 1);
    this.sendPriority(state, encodeFrame(hello), "control");
  }
  /**
   * Offer what the courier carries, sized to fit this link, leaving out frames
   * already served to this link MAX_SERVES_PER_LINK times. `always` sends
   * even an empty offer (on establishment). Returns how many prefixes were offered.
   */
  sendInventory(state, always) {
    const now = this.env.now();
    const servedOut = (h) => {
      const e = state.served.get(h);
      return e !== void 0 && e.count >= MAX_SERVES_PER_LINK && now - e.since < this.serveWindowMs;
    };
    const prefixes = this.courier.inventory(prefixCapacity(state.link.mtu), servedOut);
    if (prefixes.length === 0 && !always)
      return 0;
    state.offered = new Set(prefixes.map((p) => bytesToHex3(p)));
    this.sendPriority(state, encodeFrame(this.buildFrame(FrameType.Inventory, encodePrefixList(prefixes), 1)), "sync");
    return prefixes.length;
  }
  /**
   * (Re)start the repeated INVENTORY on a link: after a non-empty offer, after
   * serving a WANT, or after the egress budget dropped a carried frame meant
   * for this link. Each call resets the silent-round count.
   */
  armInventory(state) {
    state.inventorySilentRounds = 0;
    if (state.inventoryArmed || this.inventoryIntervalMs <= 0)
      return;
    state.inventoryArmed = true;
    this.later(() => this.inventoryTick(state), this.inventoryIntervalMs);
  }
  inventoryTick(state) {
    state.inventoryArmed = false;
    if (this.links.get(state.link.id) !== state || !state.established)
      return;
    if (state.inventorySilentRounds >= INVENTORY_SILENT_ROUNDS)
      return;
    if (this.sendInventory(state, false) === 0) {
      const next = this.nextServeWindowEnd(state);
      if (next !== null) {
        state.inventoryArmed = true;
        this.later(() => this.inventoryTick(state), Math.max(1, next - this.env.now()));
      }
      return;
    }
    state.inventorySilentRounds++;
    state.inventoryArmed = true;
    this.later(() => this.inventoryTick(state), this.inventoryIntervalMs);
  }
  /** When the earliest served-out (still carried) frame on this link leaves its serve window, or null. */
  nextServeWindowEnd(state) {
    const now = this.env.now();
    let next = null;
    for (const [h, e] of state.served) {
      const end = e.since + this.serveWindowMs;
      if (e.count < MAX_SERVES_PER_LINK || end <= now || !this.courier.hasPrefix(h))
        continue;
      if (next === null || end < next)
        next = end;
    }
    return next;
  }
  /**
   * INVENTORY → WANT the prefixes this node has neither seen, delivered nor
   * stored. Throttled per link: within one sync spacing of the last processed
   * INVENTORY from this peer the offer is ignored, so at most one WANT per
   * interval goes to it. Without this, any neighbour could list random
   * prefixes at its full ingress rate and make us answer with WANTs.
   */
  onInventory(state, frame) {
    const now = this.env.now();
    if (now - state.lastInventoryAt < this.syncSpacingMs) {
      this.dropped.sync_throttled++;
      return;
    }
    const prefixes = decodePrefixList(frame.body);
    if (!prefixes) {
      this.dropped.bad_link_local++;
      return;
    }
    state.lastInventoryAt = now;
    const hexLen = INVENTORY_PREFIX_BYTES * 2;
    const known = /* @__PURE__ */ new Set();
    for (const k of this.seen.keys())
      known.add(k.slice(0, hexLen));
    for (const k of this.delivered.keys())
      known.add(k.slice(0, hexLen));
    const want = [];
    const asked = /* @__PURE__ */ new Set();
    const cap = prefixCapacity(state.link.mtu);
    for (const p of prefixes) {
      const h = bytesToHex3(p);
      if (known.has(h) || asked.has(h) || this.courier.hasPrefix(h))
        continue;
      asked.add(h);
      want.push(p);
      if (want.length >= cap)
        break;
    }
    if (want.length === 0)
      return;
    this.sendPriority(state, encodeFrame(this.buildFrame(FrameType.Want, encodePrefixList(want), 1)), "sync");
  }
  /**
   * WANT → queue the requested frames for replay, as stored (ttl included,
   * never refreshed). Only prefixes offered in our latest INVENTORY on this
   * link are served, each once per offer, and each frame at most
   * MAX_SERVES_PER_LINK times per link (served-out frames are no longer
   * offered): otherwise a peer could pull the whole courier every round.
   * Replays are paced at `replayRatePerSec` and spend egress tokens.
   */
  onWant(state, frame) {
    const prefixes = decodePrefixList(frame.body);
    if (!prefixes) {
      this.dropped.bad_link_local++;
      return;
    }
    let queued = 0;
    const now = this.env.now();
    for (const p of prefixes) {
      const h = bytesToHex3(p);
      if (!state.offered.delete(h) || state.replayQueued.has(h))
        continue;
      const e = state.served.get(h);
      if (!e || now - e.since >= this.serveWindowMs)
        state.served.set(h, { count: 1, since: now });
      else
        e.count++;
      state.replayQueue.push(p);
      state.replayQueued.add(h);
      queued++;
    }
    if (queued === 0)
      return;
    if (state.served.size > this.courier.maxFrames) {
      for (const [h, e] of Array.from(state.served)) {
        if (now - e.since >= this.serveWindowMs || !this.courier.hasPrefix(h))
          state.served.delete(h);
      }
    }
    this.armInventory(state);
    if (!state.replayArmed) {
      state.replayArmed = true;
      this.replayTick(state);
    }
  }
  replayTick(state) {
    state.replayArmed = false;
    if (this.links.get(state.link.id) !== state)
      return;
    let stored = null;
    while (state.replayQueue.length > 0 && !(stored = this.courier.getByPrefix(state.replayQueue[0]))) {
      state.replayQueued.delete(bytesToHex3(state.replayQueue.shift()));
    }
    if (!stored)
      return;
    const bytes = encodeFrame(stored);
    const cost = packetCount(bytes.length, state.link.mtu);
    if (cost === 0) {
      state.replayQueued.delete(bytesToHex3(state.replayQueue.shift()));
      this.dropped.refused_on_link++;
    } else if (this.egress.tryBestEffort(cost)) {
      state.replayQueued.delete(bytesToHex3(state.replayQueue.shift()));
      if (this.sendBytes(state, bytes, "replayed"))
        this.c.framesReplayed++;
    }
    if (state.replayQueue.length > 0) {
      state.replayArmed = true;
      this.later(() => this.replayTick(state), this.replayIntervalMs);
    }
  }
  /** Relayed types: ANNOUNCE ttl cap, dedupe / ttl upgrade, relay, carry, then open and deliver. */
  onFlood(state, frame) {
    if (frame.type === FrameType.Announce && frame.ttl > MAX_ANNOUNCE_TTL) {
      this.dropped.announce_ttl++;
      return;
    }
    const ingress = state.link.id;
    const key2 = bytesToHex3(dedupeKey(frame));
    const best = this.seen.mark(key2);
    if (best !== void 0) {
      if (frame.ttl > best)
        this.onUpgrade(key2, frame, ingress);
      else
        this.dropped.duplicate++;
      return;
    }
    this.seen.add(key2, frame.ttl);
    if (this.relayAlways || !this.opener)
      this.relay(key2, frame, ingress, "relayed");
    if (!this.opener)
      return;
    if (!this.relayAlways) {
      if (this.pendingOpens.size >= MAX_PENDING_OPENS) {
        this.pendingOpens.delete(this.pendingOpens.keys().next().value);
      }
      this.pendingOpens.set(key2, { best: frame, ingress });
    }
    if (this.openQueued === 0 && this.openBucket.take()) {
      this.runOpener(key2, frame, ingress);
      return;
    }
    this.queueOpen(key2, frame, ingress);
  }
  /**
   * Trial-decrypt budget (RedTeam P2 condition 2): a frame that found no open
   * token waits in its ingress link's queue. At most OPEN_QUEUE_PER_LINK per
   * link (overflow drops that link's OLDEST entry) and OPEN_QUEUE_TOTAL in
   * total (overflow drops the oldest entry of the longest queue, so a
   * flooding link cannot push out an honest one's). A dropped entry is
   * settled as "not for us" and counted `open_budget`.
   */
  queueOpen(key2, frame, ingress) {
    let q = this.openQueues.get(ingress);
    if (!q) {
      q = [];
      this.openQueues.set(ingress, q);
    }
    if (q.length >= OPEN_QUEUE_PER_LINK)
      this.dropPendingOpen(q);
    else if (this.openQueued >= OPEN_QUEUE_TOTAL) {
      let longest = q;
      for (const other of this.openQueues.values())
        if (other.length > longest.length)
          longest = other;
      this.dropPendingOpen(longest);
    }
    q.push({ key: key2, frame, ingress });
    this.openQueued++;
    this.pumpOpens();
  }
  dropPendingOpen(q) {
    const old = q.shift();
    if (!old)
      return;
    this.openQueued--;
    this.dropped.open_budget++;
    this.afterOpen(old.key, old.frame, old.ingress, null);
  }
  /** Serve the pending opens round-robin by ingress link (deficit round robin, one open per turn). */
  pumpOpens() {
    if (this.openPumpArmed || this.closed)
      return;
    while (this.openQueued > 0) {
      for (const [id, q2] of Array.from(this.openQueues))
        if (q2.length === 0)
          this.openQueues.delete(id);
      const ids = Array.from(this.openQueues.keys());
      if (!this.openBucket.take()) {
        this.openPumpArmed = true;
        this.later(() => {
          this.openPumpArmed = false;
          this.pumpOpens();
        }, Math.max(1, this.openBucket.msUntil(1)));
        return;
      }
      const q = this.openQueues.get(ids[this.openTurn++ % ids.length]);
      const next = q.shift();
      this.openQueued--;
      this.runOpener(next.key, next.frame, next.ingress);
    }
  }
  runOpener(key2, frame, ingress) {
    let r;
    try {
      r = this.opener(cloneFrame2(frame));
    } catch {
      this.c.opener++;
      r = null;
    }
    if (!isPromiseLike(r)) {
      this.afterOpen(key2, frame, ingress, r);
      return;
    }
    Promise.resolve(r).then((v) => this.afterOpen(key2, frame, ingress, v), () => {
      this.c.opener++;
      this.afterOpen(key2, frame, ingress, null);
    }).catch(() => {
      this.c.internal++;
    });
  }
  afterOpen(key2, frame, ingress, payload) {
    if (this.closed)
      return;
    const deliveredHere = payload !== null && payload !== void 0;
    if (deliveredHere)
      this.deliver(key2, payload, frame);
    if (this.relayAlways)
      return;
    const pending = this.pendingOpens.get(key2);
    this.pendingOpens.delete(key2);
    if (!deliveredHere)
      this.relay(key2, pending?.best ?? frame, pending?.ingress ?? ingress, "relayed");
  }
  /**
   * A copy with a strictly higher ttl than any earlier one: it came by a
   * shorter path. Forward it again with that ttl-1 (no reopen, no
   * redelivery), so a node within T hops is never left unreached just
   * because a longer path won the race.
   */
  onUpgrade(key2, frame, ingress) {
    this.seen.add(key2, frame.ttl);
    this.c.ttlUpgrades++;
    if (this.relayAlways) {
      this.relay(key2, frame, ingress, "reRelayed");
      return;
    }
    const pending = this.pendingOpens.get(key2);
    if (pending) {
      pending.best = frame;
      pending.ingress = ingress;
      return;
    }
    if (!this.delivered.has(key2))
      this.relay(key2, frame, ingress, "reRelayed");
  }
  /**
   * Carry (DIRECT/DROP) and schedule a relay with ttl-1 after jitter. If a
   * relay of the same frame is still waiting out its jitter, the better copy
   * replaces it in place instead of costing a second transmission.
   */
  relay(key2, frame, ingress, kind) {
    if (frame.ttl <= 1)
      return;
    const fwd = { ...frame, ttl: frame.ttl - 1 };
    if (isCarried(fwd.type)) {
      if (kind === "relayed")
        this.courier.put(fwd, ingress);
      else
        this.courier.upgradeTtl(fwd, ingress);
    }
    const waiting = this.pendingRelays.get(key2);
    if (waiting) {
      waiting.fwd = fwd;
      waiting.ingress = ingress;
      return;
    }
    this.pendingRelays.set(key2, { fwd, ingress, kind });
    this.later(() => this.fireRelay(key2), this.jitterDelay());
  }
  /**
   * Queue the frame for every established link except the ingress one (split
   * horizon), in the ingress link's fair queue. The starting target rotates
   * from relay to relay, so under a scarce budget no single outbound link
   * takes every token (its peer's ingress would then drop our own frames).
   * An ingress queue that is full drops the item (egress_relay).
   */
  fireRelay(key2) {
    const p = this.pendingRelays.get(key2);
    if (!p)
      return;
    this.pendingRelays.delete(key2);
    if (!this.links.has(p.ingress)) {
      this.dropped.link_closed++;
      return;
    }
    const bytes = encodeFrame(p.fwd);
    const job = { kind: p.kind, sent: false };
    const all = Array.from(this.links.values());
    const start = all.length > 0 ? this.relayCursor++ % all.length : 0;
    let queue = this.relayQueues.get(p.ingress);
    if (!queue) {
      queue = { items: [], deficit: 0 };
      this.relayQueues.set(p.ingress, queue);
    }
    for (let i = 0; i < all.length; i++) {
      const s = all[(start + i) % all.length];
      if (!s.established || s.link.id === p.ingress)
        continue;
      const cost = packetCount(bytes.length, s.link.mtu);
      if (cost === 0) {
        this.dropped.refused_on_link++;
        continue;
      }
      if (queue.items.length >= this.relayQueueLimit) {
        this.dropped.egress_relay++;
        if (isCarried(p.fwd.type))
          this.armInventory(s);
        continue;
      }
      if (this.relayItemCount >= this.relayTotalLimit)
        this.evictLongestRelay();
      queue.items.push({ target: s, bytes, cost, job });
      this.relayItemCount++;
    }
    if (queue.items.length === 0 && this.relayQueues.get(p.ingress) === queue)
      this.relayQueues.delete(p.ingress);
    this.pumpRelays();
  }
  /** Global relay cap (Q1): drop the oldest item of the longest queue. */
  evictLongestRelay() {
    let longestId = null;
    let longest = null;
    for (const [id, q] of this.relayQueues) {
      if (!longest || q.items.length > longest.items.length) {
        longest = q;
        longestId = id;
      }
    }
    if (!longest || longestId === null)
      return;
    const old = longest.items.shift();
    this.relayItemCount--;
    this.dropped.egress_relay++;
    if (isCarried(old.bytes[1]))
      this.armInventory(old.target);
    if (longest.items.length === 0) {
      this.relayQueues.delete(longestId);
      if (this.relayVisiting === longestId)
        this.relayVisiting = null;
    }
  }
  /**
   * Fair-queued relay egress (C2, Q2): deficit round robin over the
   * per-ingress queues in PACKET-COST units. Each visit credits a queue
   * RELAY_QUANTUM packets; it sends while its head costs no more than its
   * credit, then the turn moves on (unused credit carries over; an emptied
   * queue forfeits it). A link relaying 1024-byte frames (6 packets at MTU
   * 185) therefore gets the same packet airtime as one relaying small frames,
   * not 6×. Each send spends its packet cost from the egress budget.
   */
  pumpRelays() {
    if (this.relayPumpArmed || this.closed)
      return;
    for (; ; ) {
      const ids = Array.from(this.relayQueues.keys());
      if (ids.length === 0) {
        this.relayVisiting = null;
        return;
      }
      const id = ids[this.relayTurn % ids.length];
      const queue = this.relayQueues.get(id);
      if (this.relayVisiting !== id) {
        queue.deficit += RELAY_QUANTUM;
        this.relayVisiting = id;
      }
      const item = queue.items[0];
      if (!item) {
        this.relayQueues.delete(id);
        this.relayVisiting = null;
        continue;
      }
      if (this.links.get(item.target.link.id) !== item.target || !item.target.established) {
        queue.items.shift();
        this.relayItemCount--;
      } else if (item.cost > queue.deficit) {
        this.relayVisiting = null;
        this.relayTurn++;
        continue;
      } else if (this.egress.tryBestEffort(item.cost)) {
        queue.items.shift();
        this.relayItemCount--;
        queue.deficit -= item.cost;
        if (this.sendBytes(item.target, item.bytes, item.job.kind)) {
          this.relayByIngress.set(id, (this.relayByIngress.get(id) ?? 0) + item.cost);
          if (!item.job.sent) {
            item.job.sent = true;
            if (item.job.kind === "relayed")
              this.c.framesRelayed++;
            else
              this.c.framesReRelayed++;
          }
        }
      } else {
        this.relayPumpArmed = true;
        this.later(() => {
          this.relayPumpArmed = false;
          this.pumpRelays();
        }, Math.max(1, this.egress.msUntilBestEffort(item.cost)));
        return;
      }
      if (queue.items.length === 0) {
        this.relayQueues.delete(id);
        this.relayVisiting = null;
      }
    }
  }
  deliver(key2, payload, frame) {
    if (this.delivered.has(key2))
      return;
    this.delivered.add(key2);
    this.c.framesDelivered++;
    for (const cb of Array.from(this.subscribers)) {
      try {
        cb(payload, cloneFrame2(frame));
      } catch {
        this.c.subscriber++;
      }
    }
  }
  // ─── outbound ───────────────────────────────────────────────────────────
  buildFrame(type, body, ttl) {
    return {
      version: FRAME_VERSION,
      type,
      ttl,
      flags: 0,
      frameId: this.env.random(FRAME_ID_BYTES),
      issuedAt: this.nowSec(),
      body: body.slice()
    };
  }
  /**
   * K1: the 1-byte KEEPALIVE packet, at control priority with cost 1. One
   * packet, so on a lossy small-MTU link it arrives (or not) as a unit instead
   * of needing all ~22 fragments of a 256-byte frame.
   */
  sendKeepalive(state) {
    const ok = this.egress.submit("control", () => {
      if (this.links.get(state.link.id) !== state)
        return;
      try {
        const r = state.link.send(KEEPALIVE_PACKET.slice());
        if (isPromiseLike(r)) {
          r.then(void 0, () => {
            this.dropped.send_failed++;
          });
        }
      } catch {
        this.dropped.send_failed++;
        return;
      }
      this.c.packetsOut++;
      state.lastSentAt = this.env.now();
    }, 1);
    if (!ok)
      this.dropped.egress_backlog++;
  }
  /**
   * Control, originated and sync frames: sent now if the budget allows, else
   * queued by priority. Costs its packet count on this link (C5).
   */
  sendPriority(state, bytes, kind) {
    const cost = packetCount(bytes.length, state.link.mtu);
    if (cost === 0) {
      this.dropped.refused_on_link++;
      return;
    }
    const ok = this.egress.submit(kind, () => {
      if (this.links.get(state.link.id) === state)
        this.sendBytes(state, bytes, kind);
    }, cost);
    if (!ok)
      this.dropped.egress_backlog++;
  }
  /** Fragment to the link MTU and send. False when the link refused the frame. */
  sendBytes(state, frameBytes, kind) {
    let packets;
    try {
      packets = packetize(frameBytes, state.link.mtu, (n) => this.env.random(n));
    } catch {
      this.dropped.refused_on_link++;
      return false;
    }
    for (const p of packets) {
      try {
        const r = state.link.send(p);
        if (isPromiseLike(r)) {
          r.then(void 0, () => {
            this.dropped.send_failed++;
          });
        }
      } catch {
        this.dropped.send_failed++;
        return false;
      }
      this.c.packetsOut++;
    }
    this.c.framesSent++;
    this.tx[kind]++;
    state.lastSentAt = this.env.now();
    return true;
  }
  // ─── env helpers ────────────────────────────────────────────────────────
  nowSec() {
    return Math.floor(this.env.now() / 1e3);
  }
  jitterDelay() {
    const [lo, hi] = this.jitter;
    if (hi === lo)
      return lo;
    const r = this.env.random(4);
    const u = (r[0] << 24 | r[1] << 16 | r[2] << 8 | r[3]) >>> 0;
    return lo + Math.floor(u / 4294967296 * (hi - lo + 1));
  }
  /**
   * Forget and close a link, telling onLinkClosed subscribers and the
   * transport (`close(reason)`) why. A throwing transport must not break the
   * caller (often a timer or link callback).
   */
  dropLink(state, reason) {
    this.removeLink(state.link.id, reason);
    try {
      state.link.close(reason);
    } catch {
      this.c.internal++;
    }
  }
  /**
   * Schedule via env, tracked so `close()` can cancel it. An env whose
   * schedule runs the callback synchronously must not leave a stale cancel
   * function behind, hence the `ran` flag.
   */
  later(fn, delayMs, background = false) {
    const set = background ? this.bgTimers : this.timers;
    let ran = false;
    let cancel;
    const run = () => {
      ran = true;
      if (cancel)
        set.delete(cancel);
      if (!this.closed)
        fn();
    };
    cancel = background ? this.env.schedule(run, delayMs, { background: true }) : this.env.schedule(run, delayMs);
    if (!ran)
      set.add(cancel);
  }
};

// src/vendor/mesh/seal.js
var MESH_AAD_PREFIX = "uuaid-pillar-mesh/1:";
var DIRECT_EPK_BYTES = 32;
var DIRECT_IV_BYTES = 12;
var DIRECT_TAG_BYTES = 16;
var MIN_DIRECT_BODY = DIRECT_EPK_BYTES + DIRECT_IV_BYTES + DIRECT_TAG_BYTES;
function meshAad(frameId, issuedAt) {
  return MESH_AAD_PREFIX + bytesToHex(frameId) + ":" + String(issuedAt);
}
var MeshTooLargeError = class extends Error {
  bodyLength;
  constructor(bodyLength) {
    super(`pillar-mesh: sealed envelope is ${bodyLength} bytes, over MAX_BODY ${MAX_BODY}`);
    this.name = "MeshTooLargeError";
    this.bodyLength = bodyLength;
  }
};
async function sealDirect(envelope, recipientPublicKeyHex, params) {
  if (!(params.frameId instanceof Uint8Array) || params.frameId.length !== FRAME_ID_BYTES) {
    throw new RangeError(`sealDirect: frameId must be ${FRAME_ID_BYTES} bytes`);
  }
  if (!Number.isInteger(params.issuedAt) || params.issuedAt < 0)
    throw new RangeError("sealDirect: issuedAt must be unix seconds");
  const enc = await sealPayload(recipientPublicKeyHex, envelope, { aad: meshAad(params.frameId, params.issuedAt) });
  if (enc.alg !== E2E_ALG)
    throw new Error(`sealDirect: unexpected alg ${enc.alg}`);
  const epk = hexToBytes(enc.epk);
  const iv = hexToBytes(enc.iv);
  const ct = hexToBytes(enc.ct);
  if (epk.length !== DIRECT_EPK_BYTES || iv.length !== DIRECT_IV_BYTES || ct.length < DIRECT_TAG_BYTES) {
    throw new Error("sealDirect: unexpected seal layout");
  }
  const bodyLength = epk.length + iv.length + ct.length;
  if (bodyLength > MAX_BODY)
    throw new MeshTooLargeError(bodyLength);
  const body = new Uint8Array(bodyLength);
  body.set(epk, 0);
  body.set(iv, DIRECT_EPK_BYTES);
  body.set(ct, DIRECT_EPK_BYTES + DIRECT_IV_BYTES);
  return body;
}
function isEnvelopeShaped(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v))
    return false;
  const e = v;
  return typeof e.version === "string" && typeof e.id === "string" && typeof e.sender === "string" && typeof e.recipient === "string" && typeof e.kind === "string" && e.transportSignature !== null && typeof e.transportSignature === "object";
}
function directBodyToEnc(body) {
  if (body.length < MIN_DIRECT_BODY)
    return null;
  return {
    alg: E2E_ALG,
    epk: bytesToHex(body.subarray(0, DIRECT_EPK_BYTES)),
    iv: bytesToHex(body.subarray(DIRECT_EPK_BYTES, DIRECT_EPK_BYTES + DIRECT_IV_BYTES)),
    ct: bytesToHex(body.subarray(DIRECT_EPK_BYTES + DIRECT_IV_BYTES))
  };
}
async function openDirectWith(openSealed, body, frame) {
  const enc = directBodyToEnc(body);
  if (enc === null)
    return null;
  try {
    const payload = await openSealed(enc, { aad: meshAad(frame.frameId, frame.issuedAt) });
    return isEnvelopeShaped(payload) ? payload : null;
  } catch {
    return null;
  }
}

// src/vendor/mesh/transport.js
var EMITTED_IDS_CAPACITY = 4096;
function authenticateEnvelope(env, now = /* @__PURE__ */ new Date()) {
  const v = verify(env);
  if (v.ok)
    return { ok: true };
  const attributionMismatch = v.reason === "keyId-sender-mismatch" || v.reason === "publicKey-sender-mismatch";
  if (attributionMismatch && env.delegation) {
    const dv = verifyDelegatedEnvelope(env, now);
    return dv.ok ? { ok: true } : { ok: false, error: `invalid delegated envelope: ${dv.reason}` };
  }
  return { ok: false, error: `invalid envelope: ${v.reason}` };
}
var MeshTransport = class {
  router;
  env;
  identity;
  openSealed;
  subscribers = /* @__PURE__ */ new Set();
  /** Envelope ids already emitted: the same envelope in two frames is emitted once. */
  emittedIds;
  inFlight = 0;
  s = {
    sent: 0,
    emitted: 0,
    trialOpens: 0,
    openFailures: 0,
    rejected: { unauthenticated: 0, wrong_recipient: 0, duplicate: 0 },
    errors: { subscriber: 0 }
  };
  constructor(opts2) {
    const { env, identity, openSealed } = opts2;
    const extra = Object.keys(identity).filter((k) => k !== "uuaid" && k !== "publicKeyHex");
    if (extra.length > 0) {
      throw new Error(`MeshTransport: identity must be exactly { uuaid, publicKeyHex } (got also ${extra.join(", ")}); private keys stay with the caller`);
    }
    if (!verifyUuaidBinding(identity.uuaid, identity.publicKeyHex)) {
      throw new Error("MeshTransport: identity.publicKeyHex does not derive identity.uuaid");
    }
    if (typeof openSealed !== "function")
      throw new TypeError("MeshTransport: openSealed must be a function");
    this.env = env;
    this.identity = Object.freeze({ uuaid: identity.uuaid, publicKeyHex: identity.publicKeyHex });
    this.openSealed = openSealed;
    this.emittedIds = new SeenSet({
      capacity: EMITTED_IDS_CAPACITY,
      ttlMs: (ISSUED_AT_MAX_AGE_SEC + ISSUED_AT_MAX_FUTURE_SEC) * 1e3,
      now: () => env.now()
    });
    this.router = new MeshRouter({
      ...opts2.router,
      env,
      opener: (frame) => this.trialOpen(frame),
      relayAlways: true
      // wins over anything smuggled in via a cast
    });
    this.router.onDeliver((payload, frame) => this.onOpened(payload, frame));
  }
  /** Trial-opens still running (for tests and shutdown). */
  get pendingOpens() {
    return this.inFlight;
  }
  /**
   * Seal `envelope` to `recipientPublicKeyHex` and flood it as a DIRECT frame.
   * Throws when the key does not derive `envelope.recipient` (we never seal to
   * a key that is not the recipient's) or when the envelope does not
   * authenticate (the mesh must not flood what every receiver would drop).
   * A sealed envelope over MAX_BODY resolves ok:false "too-large" and nothing
   * is originated.
   */
  async deliver(envelope, recipientPublicKeyHex, opts2 = {}) {
    if (!verifyUuaidBinding(envelope.recipient, recipientPublicKeyHex)) {
      throw new Error("MeshTransport.deliver: recipientPublicKeyHex does not derive envelope.recipient");
    }
    const auth = authenticateEnvelope(envelope, new Date(this.env.now()));
    if (!auth.ok)
      throw new Error(`MeshTransport.deliver: refusing to flood an ${auth.error}`);
    const params = newFrameParams(this.env);
    let body;
    try {
      body = await sealDirect(envelope, recipientPublicKeyHex, params);
    } catch (e) {
      if (e instanceof MeshTooLargeError)
        return { carrier: "mesh", ok: false, error: "too-large" };
      throw e;
    }
    const key2 = this.router.originate(FrameType.Direct, body, { ...params, ttl: opts2.ttl });
    this.s.sent++;
    const links = this.router.linkInfo().filter((l) => l.established).length;
    return { carrier: "mesh", ok: true, links, key: key2 };
  }
  /** Subscribe to authenticated envelopes addressed to this identity. Returns an unsubscribe function. */
  subscribe(onEnvelope) {
    this.subscribers.add(onEnvelope);
    return () => {
      this.subscribers.delete(onEnvelope);
    };
  }
  stats() {
    return { ...this.s, rejected: { ...this.s.rejected }, errors: { ...this.s.errors } };
  }
  /** Stop the router (cancels scheduled work, detaches links) and drop subscribers. */
  close() {
    this.router.close();
    this.subscribers.clear();
  }
  async trialOpen(frame) {
    if (frame.type !== FrameType.Direct)
      return null;
    this.inFlight++;
    this.s.trialOpens++;
    try {
      const payload = await openDirectWith(this.openSealed, frame.body, frame);
      if (payload === null)
        this.s.openFailures++;
      return payload;
    } finally {
      this.inFlight--;
    }
  }
  onOpened(opened, frame) {
    const payload = opened;
    if (!authenticateEnvelope(payload, new Date(this.env.now())).ok) {
      this.s.rejected.unauthenticated++;
      return;
    }
    if (payload.recipient !== this.identity.uuaid) {
      this.s.rejected.wrong_recipient++;
      return;
    }
    if (this.emittedIds.has(payload.id)) {
      this.s.rejected.duplicate++;
      return;
    }
    this.emittedIds.add(payload.id);
    this.s.emitted++;
    const ctx = { via: "mesh", key: bytesToHex3(dedupeKey(frame)) };
    for (const cb of Array.from(this.subscribers)) {
      try {
        cb(payload, ctx);
      } catch {
        this.s.errors.subscriber++;
      }
    }
  }
};

// src/vendor/mesh/memory-contract.js
var MESH_MEMORY_CONTRACT = Object.freeze({
  storage: "memory-only",
  courierMaxAgeSec: DEFAULT_COURIER_LIMITS.maxAgeSec,
  ownPool: Object.freeze({ frames: DEFAULT_COURIER_LIMITS.ownFrames, bytes: DEFAULT_COURIER_LIMITS.ownBytes }),
  relayedPool: Object.freeze({
    frames: DEFAULT_COURIER_LIMITS.relayedFrames,
    bytes: DEFAULT_COURIER_LIMITS.relayedBytes,
    maxShare: DEFAULT_COURIER_LIMITS.maxShare
  }),
  reassembly: Object.freeze({
    maxGroups: DEFAULT_REASSEMBLER_LIMITS.maxGroups,
    timeoutMs: DEFAULT_REASSEMBLER_LIMITS.timeoutMs,
    maxBufferedBytes: DEFAULT_REASSEMBLER_LIMITS.maxBufferedBytes
  }),
  seenSet: Object.freeze({ capacity: DEFAULT_SEEN_CAPACITY, ttlMs: DEFAULT_SEEN_TTL_MS }),
  emittedIds: EMITTED_IDS_CAPACITY,
  rtcNonces: RTC_NONCE_CAPACITY,
  rtcOutstandingOffers: RTC_OUTSTANDING_OFFERS
});

// src/vendor/mesh/links/memory.js
var MemoryEnd = class {
  id;
  mtu;
  env;
  latencyMs;
  lossRate;
  shared;
  kind = "memory";
  peer;
  packetCbs = [];
  closeCbs = [];
  pending = [];
  constructor(id, mtu, env, latencyMs, lossRate, shared) {
    this.id = id;
    this.mtu = mtu;
    this.env = env;
    this.latencyMs = latencyMs;
    this.lossRate = lossRate;
    this.shared = shared;
  }
  send(packet) {
    if (packet.length > this.mtu) {
      throw new RangeError(`memory link ${this.id}: packet of ${packet.length} bytes exceeds mtu ${this.mtu}`);
    }
    if (this.shared.closed)
      return;
    if (this.lossRate > 0) {
      const r = this.env.random(4);
      const u = (r[0] << 24 | r[1] << 16 | r[2] << 8 | r[3]) >>> 0;
      if (u / 4294967296 < this.lossRate)
        return;
    }
    const copy = packet.slice();
    const peer = this.peer;
    this.env.schedule(() => peer.deliver(copy), this.latencyMs);
  }
  onPacket(cb) {
    this.packetCbs.push(cb);
    if (this.packetCbs.length === 1 && this.pending.length > 0) {
      this.env.schedule(() => {
        const queued = this.pending.splice(0);
        for (const p of queued)
          this.deliver(p);
      }, 0);
    }
  }
  onClose(cb) {
    this.closeCbs.push(cb);
  }
  close(reason) {
    void reason;
    if (this.shared.closed)
      return;
    this.shared.closed = true;
    this.fireClose();
    this.peer.fireClose();
  }
  deliver(p) {
    if (this.shared.closed)
      return;
    if (this.packetCbs.length === 0) {
      this.pending.push(p);
      return;
    }
    for (const cb of this.packetCbs.slice())
      cb(p);
  }
  fireClose() {
    this.pending.length = 0;
    for (const cb of this.closeCbs.slice())
      cb();
  }
};
function createMemoryLinkPair(opts2) {
  const latencyMs = opts2.latencyMs ?? 5;
  const lossRate = opts2.lossRate ?? 0;
  if (!(lossRate >= 0 && lossRate < 1))
    throw new RangeError("createMemoryLinkPair: lossRate must be in [0, 1)");
  if (!(latencyMs >= 0))
    throw new RangeError("createMemoryLinkPair: latencyMs must be >= 0");
  let ids = opts2.ids;
  if (!ids) {
    const tag = bytesToHex3(opts2.env.random(4));
    ids = [`mem-${tag}/a`, `mem-${tag}/b`];
  }
  const shared = { closed: false };
  const a = new MemoryEnd(ids[0], opts2.mtu, opts2.env, latencyMs, lossRate, shared);
  const b = new MemoryEnd(ids[1], opts2.mtu, opts2.env, latencyMs, lossRate, shared);
  a.peer = b;
  b.peer = a;
  return [a, b];
}

// src/vendor/mesh/links/ble.js
var BLE_MIN_MTU = 20;
var BLE_MAX_MTU = 514;
var DEFAULT_BLE_MAX_LINKS = 8;
var MAX_LINK_ID_LENGTH = 128;
var UUID_128 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
var BleLink = class {
  linkId;
  mtu;
  role;
  openedAt;
  owner;
  kind = "ble";
  id;
  closed = false;
  packetCbs = [];
  closeCbs = [];
  constructor(linkId, mtu, role, openedAt, owner) {
    this.linkId = linkId;
    this.mtu = mtu;
    this.role = role;
    this.openedAt = openedAt;
    this.owner = owner;
    this.id = `ble:${linkId}`;
  }
  /** Fire-and-forget: plugin rejections are counted by the manager, never surfaced. */
  send(packet) {
    if (packet.length > this.mtu) {
      throw new RangeError(`ble link ${this.id}: packet of ${packet.length} bytes exceeds mtu ${this.mtu}`);
    }
    this.owner.send(this, packet);
  }
  onPacket(cb) {
    this.packetCbs.push(cb);
  }
  onClose(cb) {
    this.closeCbs.push(cb);
  }
  close(reason) {
    void reason;
    this.owner.close(this);
  }
  deliver(p) {
    for (const cb of this.packetCbs.slice()) {
      try {
        cb(p);
      } catch {
        this.owner.callbackError();
      }
    }
  }
  fireClose() {
    for (const cb of this.closeCbs.slice()) {
      try {
        cb();
      } catch {
        this.owner.callbackError();
      }
    }
  }
};
function isRecord2(x) {
  return typeof x === "object" && x !== null;
}
function isBleState(x) {
  return x === "unsupported" || x === "unauthorized" || x === "poweredOff" || x === "poweredOn" || x === "resetting";
}
function validLinkId(x) {
  return typeof x === "string" && x.length > 0 && x.length <= MAX_LINK_ID_LENGTH;
}
function clampMtu(x) {
  if (typeof x !== "number" || !Number.isFinite(x))
    return BLE_MIN_MTU;
  return Math.min(BLE_MAX_MTU, Math.max(BLE_MIN_MTU, Math.floor(x)));
}
function isThenable(x) {
  return isRecord2(x) && typeof x.then === "function";
}
var BleLinkManager = class {
  plugin;
  router;
  env;
  stopTimeoutMs;
  serviceUuid;
  characteristicUuid;
  maxLinks;
  live = /* @__PURE__ */ new Map();
  stateCbs = /* @__PURE__ */ new Set();
  owner;
  handles = [];
  running = false;
  /** Bumped by every start/stop; listeners from an older session ignore their events. */
  session = 0;
  starting = null;
  state = null;
  c = {
    opened: 0,
    closed: 0,
    packetsIn: 0,
    packetsOut: 0,
    bytesIn: 0,
    bytesOut: 0,
    duplicateOpen: 0,
    overCap: 0,
    badEvent: 0,
    unknownLink: 0,
    oversize: 0,
    badBase64: 0,
    sendFailed: 0,
    sendClosed: 0,
    notPoweredOn: 0,
    afterStop: 0,
    callback: 0,
    attach: 0,
    plugin: 0,
    stopTimeout: 0
  };
  constructor(opts2) {
    const maxLinks = opts2.maxLinks ?? DEFAULT_BLE_MAX_LINKS;
    if (!Number.isInteger(maxLinks) || maxLinks < 1)
      throw new RangeError("BleLinkManager: maxLinks must be an integer >= 1");
    if (!UUID_128.test(opts2.serviceUuid))
      throw new RangeError("BleLinkManager: serviceUuid must be a 128-bit UUID");
    if (!UUID_128.test(opts2.characteristicUuid))
      throw new RangeError("BleLinkManager: characteristicUuid must be a 128-bit UUID");
    this.plugin = opts2.plugin;
    this.router = opts2.router;
    this.env = opts2.env ?? realEnv();
    this.stopTimeoutMs = opts2.stopTimeoutMs ?? 5e3;
    this.serviceUuid = opts2.serviceUuid;
    this.characteristicUuid = opts2.characteristicUuid;
    this.maxLinks = maxLinks;
    this.owner = {
      send: (link, packet) => this.sendPacket(link, packet),
      close: (link) => {
        if (link.closed)
          return;
        this.teardown(link);
        this.pluginClose(link.linkId);
      },
      callbackError: () => {
        this.c.callback++;
      }
    };
  }
  /**
   * Register the four listeners (awaiting their handles), then start the
   * radio. Resolves with the radio state. Calling it again while running
   * returns the same promise. If the plugin refuses, listeners are removed and
   * the error propagates.
   */
  start() {
    if (this.starting)
      return this.starting;
    const session = ++this.session;
    this.running = true;
    const p = this.run(session);
    this.starting = p;
    return p;
  }
  /**
   * Close every link (plugin.close each, onClose fired, router detached),
   * stop the radio (plugin.stop) and only then remove the listeners: native
   * may still be delivering events while it winds down, and removing the
   * listeners first raced it (Q6). Events that arrive once stop has begun are
   * ignored and counted (`dropped.afterStop`). Plugin failures are counted,
   * not thrown, so teardown always completes. Idempotent.
   */
  async stop() {
    if (!this.running)
      return;
    this.running = false;
    this.session++;
    this.starting = null;
    for (const link of Array.from(this.live.values()))
      this.owner.close(link);
    const outcome = await this.settleWithin(() => this.plugin.stop(), this.stopTimeoutMs);
    if (outcome === "timeout")
      this.c.stopTimeout++;
    else if (outcome === "error")
      this.c.plugin++;
    await this.removeListeners();
  }
  /** Run `start` and wait at most `ms` (on the injected clock) for it to settle. */
  settleWithin(start, ms) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (r) => {
        if (done)
          return;
        done = true;
        cancel();
        resolve(r);
      };
      const cancel = this.env.schedule(() => finish("timeout"), ms);
      try {
        Promise.resolve(start()).then(() => finish("ok"), () => finish("error"));
      } catch {
        finish("error");
      }
    });
  }
  /** Subscribe to radio state reports. Returns an unsubscribe function. */
  onState(cb) {
    this.stateCbs.add(cb);
    return () => {
      this.stateCbs.delete(cb);
    };
  }
  stats() {
    const c = this.c;
    return {
      running: this.running,
      state: this.state,
      links: this.live.size,
      opened: c.opened,
      closed: c.closed,
      packetsIn: c.packetsIn,
      packetsOut: c.packetsOut,
      bytesIn: c.bytesIn,
      bytesOut: c.bytesOut,
      dropped: {
        duplicateOpen: c.duplicateOpen,
        overCap: c.overCap,
        badEvent: c.badEvent,
        unknownLink: c.unknownLink,
        oversize: c.oversize,
        badBase64: c.badBase64,
        sendFailed: c.sendFailed,
        sendClosed: c.sendClosed,
        notPoweredOn: c.notPoweredOn,
        afterStop: c.afterStop
      },
      errors: { callback: c.callback, attach: c.attach, plugin: c.plugin, stopTimeout: c.stopTimeout }
    };
  }
  /** Live links, in open order. */
  links() {
    return Array.from(this.live.values(), (l) => ({
      id: l.id,
      linkId: l.linkId,
      mtu: l.mtu,
      role: l.role,
      openedAt: l.openedAt
    }));
  }
  // ─── session ──────────────────────────────────────────────────────────
  async run(session) {
    const guard = (fn) => (e) => {
      if (session !== this.session) {
        this.c.afterStop++;
        return;
      }
      try {
        fn(e);
      } catch {
        this.c.badEvent++;
      }
    };
    try {
      this.handles.push(this.plugin.addListener("linkOpen", guard((e) => this.handleOpen(e))));
      this.handles.push(this.plugin.addListener("packet", guard((e) => this.handlePacket(e))));
      this.handles.push(this.plugin.addListener("linkClosed", guard((e) => this.handleClosed(e))));
      this.handles.push(this.plugin.addListener("state", guard((e) => this.handleState(e))));
      await Promise.all(this.handles);
    } catch (err) {
      await this.abort(session);
      throw err;
    }
    if (session !== this.session)
      throw new Error("BleLinkManager: stopped before start completed");
    let result;
    try {
      result = await this.plugin.start({
        serviceUuid: this.serviceUuid,
        characteristicUuid: this.characteristicUuid,
        maxLinks: this.maxLinks
      });
    } catch (err) {
      await this.abort(session);
      throw err;
    }
    if (session !== this.session)
      throw new Error("BleLinkManager: stopped before start completed");
    let state = "unsupported";
    if (isRecord2(result) && isBleState(result.state))
      state = result.state;
    else
      this.c.badEvent++;
    this.setState(state);
    return state;
  }
  async abort(session) {
    if (session !== this.session)
      return;
    this.running = false;
    this.session++;
    this.starting = null;
    await this.removeListeners();
  }
  async removeListeners() {
    const handles = this.handles;
    this.handles = [];
    await Promise.all(handles.map(async (h) => {
      try {
        const handle = await h;
        await handle.remove();
      } catch {
        this.c.plugin++;
      }
    }));
  }
  // ─── plugin events ────────────────────────────────────────────────────
  handleOpen(e) {
    if (!isRecord2(e) || !validLinkId(e.linkId)) {
      this.c.badEvent++;
      return;
    }
    const linkId = e.linkId;
    if (this.live.has(linkId)) {
      this.c.duplicateOpen++;
      return;
    }
    if (this.live.size >= this.maxLinks) {
      this.c.overCap++;
      this.pluginClose(linkId);
      return;
    }
    if (this.state !== "poweredOn") {
      this.c.notPoweredOn++;
      this.pluginClose(linkId);
      return;
    }
    const role = e.role === "central" || e.role === "peripheral" ? e.role : null;
    const link = new BleLink(linkId, clampMtu(e.mtu), role, this.env.now(), this.owner);
    this.live.set(linkId, link);
    this.c.opened++;
    try {
      this.router.attach(link);
    } catch {
      this.c.attach++;
      link.closed = true;
      this.live.delete(linkId);
      this.pluginClose(linkId);
    }
  }
  handlePacket(e) {
    if (!isRecord2(e) || typeof e.linkId !== "string") {
      this.c.badEvent++;
      return;
    }
    const link = this.live.get(e.linkId);
    if (!link) {
      this.c.unknownLink++;
      return;
    }
    const data = e.data;
    if (typeof data !== "string") {
      this.c.badBase64++;
      return;
    }
    if (data.length > 4 * Math.ceil(link.mtu / 3)) {
      this.c.oversize++;
      return;
    }
    let bytes;
    try {
      bytes = base64Decode(data);
    } catch {
      this.c.badBase64++;
      return;
    }
    if (bytes.length > link.mtu) {
      this.c.oversize++;
      return;
    }
    this.c.packetsIn++;
    this.c.bytesIn += bytes.length;
    link.deliver(bytes);
  }
  handleClosed(e) {
    if (!isRecord2(e) || typeof e.linkId !== "string") {
      this.c.badEvent++;
      return;
    }
    const link = this.live.get(e.linkId);
    if (link)
      this.teardown(link);
  }
  handleState(e) {
    if (!isRecord2(e) || !isBleState(e.state)) {
      this.c.badEvent++;
      return;
    }
    this.setState(e.state);
  }
  setState(state) {
    this.state = state;
    if (state !== "poweredOn") {
      for (const link of Array.from(this.live.values()))
        this.teardown(link);
    }
    for (const cb of Array.from(this.stateCbs)) {
      try {
        cb(state);
      } catch {
        this.c.callback++;
      }
    }
  }
  // ─── links ────────────────────────────────────────────────────────────
  /** Local teardown: forget the link, fire its onClose subscribers, detach it. No plugin call. */
  teardown(link) {
    if (link.closed)
      return;
    link.closed = true;
    if (this.live.get(link.linkId) === link)
      this.live.delete(link.linkId);
    this.c.closed++;
    link.fireClose();
    try {
      this.router.detach(link.id);
    } catch {
      this.c.callback++;
    }
  }
  sendPacket(link, packet) {
    if (link.closed || !this.running) {
      this.c.sendClosed++;
      return;
    }
    const data = base64Encode(packet);
    try {
      const r = this.plugin.send({ linkId: link.linkId, data });
      if (isThenable(r)) {
        r.then(void 0, () => {
          this.c.sendFailed++;
        });
      }
    } catch {
      this.c.sendFailed++;
      return;
    }
    this.c.packetsOut++;
    this.c.bytesOut += packet.length;
  }
  pluginClose(linkId) {
    try {
      const r = this.plugin.close({ linkId });
      if (isThenable(r)) {
        r.then(void 0, () => {
          this.c.plugin++;
        });
      }
    } catch {
      this.c.plugin++;
    }
  }
};

// src/vendor/mesh/links/rtc.js
var DEFAULT_RTC_MTU = 16384;
var MAX_RTC_MTU = 262144;
var DEFAULT_RTC_MAX_BUFFERED_BYTES = 1024 * 1024;
function isRecord3(x) {
  return typeof x === "object" && x !== null;
}
function createRtcLink(channel, opts2) {
  const id = opts2.id;
  const mtu = opts2.mtu ?? DEFAULT_RTC_MTU;
  const maxBufferedBytes = opts2.maxBufferedBytes ?? DEFAULT_RTC_MAX_BUFFERED_BYTES;
  if (typeof id !== "string" || id.length === 0)
    throw new RangeError("createRtcLink: id must be a non-empty string");
  if (!Number.isInteger(mtu) || mtu < MIN_MTU || mtu > MAX_RTC_MTU) {
    throw new RangeError(`createRtcLink: mtu must be an integer in [${MIN_MTU}, ${MAX_RTC_MTU}]`);
  }
  if (!Number.isInteger(maxBufferedBytes) || maxBufferedBytes < mtu) {
    throw new RangeError("createRtcLink: maxBufferedBytes must be an integer >= mtu");
  }
  const packetCbs = [];
  const closeCbs = [];
  let openCbs = [];
  let closed = false;
  const s = {
    packetsIn: 0,
    packetsOut: 0,
    bytesIn: 0,
    bytesOut: 0,
    notOpen: 0,
    backpressure: 0,
    closedDrops: 0,
    sendFailed: 0,
    string: 0,
    unsupported: 0,
    oversize: 0,
    callback: 0,
    close: 0
  };
  const safe = (cb) => {
    try {
      cb();
    } catch {
      s.callback++;
    }
  };
  const isOpen = () => !closed && channel.readyState === "open";
  const onOpenEvent = () => {
    if (closed)
      return;
    const cbs = openCbs;
    openCbs = [];
    for (const cb of cbs)
      safe(cb);
  };
  const onMessageEvent = (ev) => {
    if (closed)
      return;
    const data = isRecord3(ev) ? ev.data : void 0;
    let bytes;
    if (typeof data === "string") {
      s.string++;
      return;
    } else if (data instanceof ArrayBuffer) {
      bytes = new Uint8Array(data);
    } else if (data instanceof Uint8Array) {
      bytes = data.slice();
    } else {
      s.unsupported++;
      return;
    }
    if (bytes.length > mtu) {
      s.oversize++;
      return;
    }
    s.packetsIn++;
    s.bytesIn += bytes.length;
    for (const cb of packetCbs.slice())
      safe(() => cb(bytes));
  };
  const finish = () => {
    if (closed)
      return;
    closed = true;
    openCbs = [];
    channel.removeEventListener("open", onOpenEvent);
    channel.removeEventListener("message", onMessageEvent);
    channel.removeEventListener("close", onCloseEvent);
    channel.removeEventListener("error", onErrorEvent);
    for (const cb of closeCbs.slice())
      safe(cb);
  };
  const closeChannel = () => {
    try {
      channel.close();
    } catch {
      s.close++;
    }
  };
  function onCloseEvent() {
    finish();
  }
  function onErrorEvent() {
    if (closed)
      return;
    finish();
    closeChannel();
  }
  channel.binaryType = "arraybuffer";
  if (channel.readyState === "closing" || channel.readyState === "closed") {
    closed = true;
  } else {
    channel.addEventListener("open", onOpenEvent);
    channel.addEventListener("message", onMessageEvent);
    channel.addEventListener("close", onCloseEvent);
    channel.addEventListener("error", onErrorEvent);
  }
  const link = {
    id,
    mtu,
    kind: "rtc",
    get ready() {
      return isOpen();
    },
    send(packet) {
      if (packet.length > mtu) {
        throw new RangeError(`rtc link ${id}: packet of ${packet.length} bytes exceeds mtu ${mtu}`);
      }
      if (closed) {
        s.closedDrops++;
        return;
      }
      if (channel.readyState !== "open") {
        s.notOpen++;
        return;
      }
      if (channel.bufferedAmount + packet.length > maxBufferedBytes) {
        s.backpressure++;
        return;
      }
      try {
        channel.send(new Uint8Array(packet));
      } catch {
        s.sendFailed++;
        return;
      }
      s.packetsOut++;
      s.bytesOut += packet.length;
    },
    onPacket(cb) {
      packetCbs.push(cb);
    },
    onClose(cb) {
      if (closed) {
        Promise.resolve().then(() => safe(cb));
        return;
      }
      closeCbs.push(cb);
    },
    onOpen(cb) {
      if (closed)
        return;
      if (channel.readyState === "open")
        safe(cb);
      else
        openCbs.push(cb);
    },
    close(reason) {
      void reason;
      if (closed)
        return;
      finish();
      closeChannel();
    },
    stats() {
      return {
        packetsIn: s.packetsIn,
        packetsOut: s.packetsOut,
        bytesIn: s.bytesIn,
        bytesOut: s.bytesOut,
        dropped: {
          notOpen: s.notOpen,
          backpressure: s.backpressure,
          closed: s.closedDrops,
          sendFailed: s.sendFailed,
          string: s.string,
          unsupported: s.unsupported,
          oversize: s.oversize
        },
        errors: { callback: s.callback, close: s.close }
      };
    }
  };
  return link;
}

// src/vendor/mesh/links/rtc-connector.js
var RTC_CHANNEL_LABEL = "pillar-mesh/1";
var RTC_GATHER_TIMEOUT_MS = 5e3;
var RTC_CONNECT_TIMEOUT_MS = 15e3;
var RTC_PENDING_PER_COUNTERPART = 2;
var RTC_CLOSE_REASONS = Object.freeze([
  "gather_timeout",
  "connect_timeout",
  "local_signal",
  "pc_error",
  "send_failed",
  "revoked",
  "closed_by_peer",
  "channel_closed",
  "replaced",
  "superseded",
  "outranked",
  "glare",
  "disconnected",
  "stopped"
]);
var SessionClosed = class extends Error {
  constructor() {
    super("rtc session closed");
    this.name = "SessionClosed";
  }
};
var StepFailure = class extends Error {
  reason;
  constructor(reason) {
    super(`rtc handshake failed: ${reason}`);
    this.name = "StepFailure";
    this.reason = reason;
  }
};
var RtcConnector = class {
  env;
  router;
  guard;
  createPc;
  sendPayload;
  mtu;
  sessions = /* @__PURE__ */ new Map();
  live = /* @__PURE__ */ new Map();
  unsubscribeGuard;
  stopped = false;
  c = {
    offersSent: 0,
    answersSent: 0,
    linksOpened: 0,
    ignored: 0,
    closeErrors: 0,
    closed: Object.fromEntries(RTC_CLOSE_REASONS.map((r) => [r, 0]))
  };
  constructor(opts2) {
    this.env = opts2.env;
    this.router = opts2.router;
    this.guard = opts2.guard;
    this.createPc = opts2.createPeerConnection;
    this.sendPayload = opts2.send;
    this.mtu = opts2.mtu ?? DEFAULT_RTC_MTU;
    this.unsubscribeGuard = this.guard.onUnauthorized((uuaid) => this.closeCounterpart(uuaid, "revoked"));
  }
  /** Start a handshake as the offerer. Resolves once the offer is sent (or the attempt failed). */
  async connect(counterpart) {
    if (this.stopped)
      return { ok: false, reason: "stopped" };
    if (!this.guard.isAuthorized(counterpart))
      return { ok: false, reason: "unauthorized" };
    const s = this.begin(newRtcId(this.env), counterpart, "offerer");
    if (!s)
      return { ok: false, reason: "pc_error" };
    try {
      let channel;
      try {
        channel = s.pc.createDataChannel(RTC_CHANNEL_LABEL, { ordered: true });
      } catch {
        throw new StepFailure("pc_error");
      }
      this.watchChannel(s, channel);
      const offer = await this.pcStep(s, () => s.pc.createOffer());
      await this.pcStep(s, () => s.pc.setLocalDescription(offer));
      const signal = await this.gatherLocalSignal(s);
      this.ensureOpen(s);
      let payload;
      try {
        payload = buildRtcOffer(this.env, signal, s.sid);
      } catch {
        throw new StepFailure("local_signal");
      }
      this.guard.noteSentOffer(s.sid, payload._rtc.nonce, counterpart, payload._rtc.expiresAt);
      s.phase = "awaiting_answer";
      await this.sendStep(s, counterpart, payload);
      this.c.offersSent++;
      return { ok: true, sid: s.sid };
    } catch (e) {
      const reason = this.failSession(s, e);
      return { ok: false, reason };
    }
  }
  /** Act on an inbound `_rtc` payload from `from` (the envelope's authenticated sender). */
  async handle(payload, ctx) {
    if (this.stopped)
      return { ok: false, reason: "stopped" };
    const r = this.guard.accept(payload, ctx);
    if (!r.ok)
      return { ok: false, reason: r.reason };
    const msg = r.msg;
    if (msg.kind === "offer")
      return this.onOffer(msg);
    if (msg.kind === "answer")
      return this.onAnswer(msg);
    return this.onClose(msg);
  }
  /** Close every link and handshake with `counterpart`, telling it so (best effort). */
  disconnect(counterpart) {
    for (const s of this.sessionsOf(counterpart)) {
      this.sendPayload(counterpart, buildRtcClose(this.env, s.sid)).catch(() => {
      });
      this.closeSession(s, "disconnected");
    }
  }
  /** Re-ask the guard about every counterpart and close the revoked ones (call after a roster change). */
  recheck() {
    for (const counterpart of new Set(Array.from(this.sessions.values(), (s) => s.counterpart))) {
      if (!this.guard.isAuthorized(counterpart))
        this.closeCounterpart(counterpart, "revoked");
    }
  }
  /** Close everything and stop accepting work. */
  stop() {
    if (this.stopped)
      return;
    this.stopped = true;
    this.unsubscribeGuard();
    for (const s of Array.from(this.sessions.values()))
      this.closeSession(s, "stopped");
  }
  /** Handshakes in progress (not yet open): counterpart, sid, role and phase. */
  handshakes() {
    return Array.from(this.sessions.values()).filter((s) => s.phase !== "open").map((s) => ({ counterpart: s.counterpart, sid: s.sid, role: s.role, phase: s.phase }));
  }
  /** Open links: counterpart, sid and the router link id. */
  links() {
    return Array.from(this.live.values(), (s) => ({ counterpart: s.counterpart, sid: s.sid, linkId: s.link.id }));
  }
  stats() {
    return {
      sessions: this.sessions.size,
      links: this.live.size,
      offersSent: this.c.offersSent,
      answersSent: this.c.answersSent,
      linksOpened: this.c.linksOpened,
      closed: { ...this.c.closed },
      ignored: this.c.ignored,
      errors: { close: this.c.closeErrors }
    };
  }
  // ─── inbound ─────────────────────────────────────────────────────────────
  async onOffer(msg) {
    if (this.sessions.has(msg.sid)) {
      this.c.ignored++;
      return { ok: true, action: "ignored" };
    }
    const mine = this.sessionsOf(msg.from).filter((o) => o.role === "offerer" && (o.phase === "negotiating" || o.phase === "awaiting_answer"));
    for (const own of mine) {
      if (own.phase !== "awaiting_answer")
        continue;
      if (own.sid > msg.sid)
        return { ok: false, reason: "glare" };
    }
    for (const own of mine)
      this.closeSession(own, "glare");
    const s = this.begin(msg.sid, msg.from, "answerer");
    if (!s)
      return { ok: false, reason: "pc_error" };
    try {
      const onChannel = (ev) => {
        const channel = typeof ev === "object" && ev !== null ? ev.channel : void 0;
        if (!isChannel(channel))
          return;
        if (s.channel !== null || channel.label !== RTC_CHANNEL_LABEL) {
          this.closeQuietly(() => channel.close());
          return;
        }
        this.watchChannel(s, channel);
      };
      s.pc.addEventListener("datachannel", onChannel);
      s.cleanups.push(() => s.pc.removeEventListener("datachannel", onChannel));
      const remote = sdpFromSignal(msg.signal);
      await this.pcStep(s, () => s.pc.setRemoteDescription({ type: "offer", sdp: remote }));
      const answer = await this.pcStep(s, () => s.pc.createAnswer());
      await this.pcStep(s, () => s.pc.setLocalDescription(answer));
      const signal = await this.gatherLocalSignal(s);
      this.ensureOpen(s);
      let payload;
      try {
        payload = buildRtcAnswer(this.env, signal, { sid: msg.sid, nonce: msg.nonce });
      } catch {
        throw new StepFailure("local_signal");
      }
      if (s.phase === "negotiating")
        s.phase = "connecting";
      await this.sendStep(s, msg.from, payload);
      this.c.answersSent++;
      return { ok: true, action: "answered" };
    } catch (e) {
      return { ok: false, reason: this.failSession(s, e) };
    }
  }
  async onAnswer(msg) {
    const s = this.sessions.get(msg.sid);
    if (!s || s.role !== "offerer" || s.counterpart !== msg.from || s.phase !== "awaiting_answer") {
      this.c.ignored++;
      return { ok: true, action: "ignored" };
    }
    s.phase = "connecting";
    try {
      const remote = sdpFromSignal(msg.signal);
      await this.pcStep(s, () => s.pc.setRemoteDescription({ type: "answer", sdp: remote }));
      return { ok: true, action: "connecting" };
    } catch (e) {
      return { ok: false, reason: this.failSession(s, e) };
    }
  }
  onClose(msg) {
    const s = this.sessions.get(msg.sid);
    if (!s || s.counterpart !== msg.from) {
      this.c.ignored++;
      return { ok: true, action: "ignored" };
    }
    this.closeSession(s, "closed_by_peer");
    return { ok: true, action: "closed" };
  }
  // ─── sessions ────────────────────────────────────────────────────────────
  begin(sid, counterpart, role) {
    let pc;
    try {
      pc = this.createPc();
    } catch {
      this.c.closed.pc_error++;
      return null;
    }
    const s = {
      sid,
      counterpart,
      role,
      pc,
      startedAt: this.env.now(),
      phase: "negotiating",
      closeReason: null,
      channel: null,
      link: null,
      cleanups: [],
      aborts: []
    };
    this.sessions.set(sid, s);
    const pending = this.sessionsOf(counterpart).filter((x) => x.phase !== "open");
    for (let i = 0; pending.length - i > RTC_PENDING_PER_COUNTERPART; i++)
      this.closeSession(pending[i], "superseded");
    const cancel = this.env.schedule(() => this.closeSession(s, "connect_timeout"), RTC_CONNECT_TIMEOUT_MS);
    s.cleanups.push(cancel);
    const onState = () => {
      const st = s.pc.connectionState;
      if (st === "failed" || st === "closed")
        this.closeSession(s, "channel_closed");
    };
    pc.addEventListener("connectionstatechange", onState);
    s.cleanups.push(() => pc.removeEventListener("connectionstatechange", onState));
    return s;
  }
  watchChannel(s, channel) {
    s.channel = channel;
    const onOpen = () => this.channelOpened(s);
    const onGone = () => this.closeSession(s, "channel_closed");
    const unwatch = () => {
      channel.removeEventListener("open", onOpen);
      channel.removeEventListener("close", onGone);
      channel.removeEventListener("error", onGone);
    };
    channel.addEventListener("open", onOpen);
    channel.addEventListener("close", onGone);
    channel.addEventListener("error", onGone);
    s.cleanups.push(unwatch);
    if (channel.readyState === "open")
      this.channelOpened(s);
  }
  channelOpened(s) {
    if (s.phase === "closed" || s.link !== null || s.channel === null)
      return;
    if (!this.guard.isAuthorized(s.counterpart)) {
      this.closeSession(s, "revoked");
      return;
    }
    const older = this.live.get(s.counterpart);
    if (older && older !== s && older.sid > s.sid) {
      this.closeSession(s, "outranked");
      return;
    }
    const keep = s.cleanups;
    s.cleanups = [];
    for (const f of keep)
      this.closeQuietly(f);
    const onState = () => {
      const st = s.pc.connectionState;
      if (st === "failed" || st === "closed")
        this.closeSession(s, "channel_closed");
    };
    s.pc.addEventListener("connectionstatechange", onState);
    s.cleanups.push(() => s.pc.removeEventListener("connectionstatechange", onState));
    const link = createRtcLink(s.channel, { id: `rtc:${s.sid}`, mtu: this.mtu });
    s.link = link;
    s.phase = "open";
    link.onClose(() => this.closeSession(s, "channel_closed"));
    this.live.set(s.counterpart, s);
    if (older && older !== s)
      this.closeSession(older, "replaced");
    this.router.attach(link);
    this.c.linksOpened++;
  }
  closeCounterpart(counterpart, reason) {
    for (const s of this.sessionsOf(counterpart))
      this.closeSession(s, reason);
  }
  sessionsOf(counterpart) {
    return Array.from(this.sessions.values()).filter((s) => s.counterpart === counterpart);
  }
  /** Close a session: timers and listeners off, link detached and closed, peer connection closed. */
  closeSession(s, reason) {
    if (s.phase === "closed")
      return;
    s.phase = "closed";
    s.closeReason = reason;
    this.c.closed[reason]++;
    if (this.sessions.get(s.sid) === s)
      this.sessions.delete(s.sid);
    if (this.live.get(s.counterpart) === s)
      this.live.delete(s.counterpart);
    for (const f of s.cleanups.splice(0))
      this.closeQuietly(f);
    for (const f of s.aborts.splice(0))
      this.closeQuietly(f);
    if (s.link) {
      const link = s.link;
      this.closeQuietly(() => this.router.detach(link.id));
      this.closeQuietly(() => link.close(reason));
    } else if (s.channel) {
      const ch = s.channel;
      this.closeQuietly(() => ch.close());
    }
    this.closeQuietly(() => s.pc.close());
  }
  /** Close `s` for the failure `e` (unless it closed already) and return the reason. */
  failSession(s, e) {
    if (s.phase === "closed")
      return s.closeReason;
    const reason = e instanceof StepFailure ? e.reason : "pc_error";
    this.closeSession(s, reason);
    return reason;
  }
  closeQuietly(f) {
    try {
      f();
    } catch {
      this.c.closeErrors++;
    }
  }
  // ─── steps ───────────────────────────────────────────────────────────────
  /** Abort the handshake if its session closed while we were awaiting. */
  ensureOpen(s) {
    if (s.phase === "closed")
      throw new SessionClosed();
  }
  /** Await a peer-connection call; a throw is pc_error, and a session that closed meanwhile aborts. */
  async pcStep(s, call) {
    let out;
    try {
      out = await call();
    } catch {
      if (s.phase === "closed")
        throw new SessionClosed();
      throw new StepFailure("pc_error");
    }
    if (s.phase === "closed")
      throw new SessionClosed();
    return out;
  }
  async sendStep(s, to, payload) {
    try {
      await this.sendPayload(to, payload);
    } catch {
      if (s.phase === "closed")
        throw new SessionClosed();
      throw new StepFailure("send_failed");
    }
    if (s.phase === "closed")
      throw new SessionClosed();
  }
  /** Wait for ICE gathering to complete (5 s), then the STRICT signal of the local description. */
  gatherLocalSignal(s) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (f) => {
        if (settled)
          return;
        settled = true;
        cancel();
        s.pc.removeEventListener("icegatheringstatechange", onChange);
        f();
      };
      const complete = () => finish(() => {
        const sdp = s.pc.localDescription?.sdp;
        try {
          resolve(signalFromSdp(typeof sdp === "string" ? sdp : ""));
        } catch {
          reject(new StepFailure("local_signal"));
        }
      });
      const onChange = () => {
        if (s.pc.iceGatheringState === "complete")
          complete();
      };
      const cancel = this.env.schedule(() => finish(() => reject(new StepFailure("gather_timeout"))), RTC_GATHER_TIMEOUT_MS);
      s.aborts.push(() => finish(() => reject(new SessionClosed())));
      s.pc.addEventListener("icegatheringstatechange", onChange);
      if (s.pc.iceGatheringState === "complete")
        complete();
    });
  }
};
function isChannel(x) {
  return typeof x === "object" && x !== null && typeof x.send === "function" && typeof x.close === "function" && typeof x.addEventListener === "function";
}

// src/vendor/mesh/index.js
var MESH_PROTOCOL_VERSION = 1;

// src/first-contact-peer.mjs
var FIRST_CONTACT_HOST_CODE_PREFIX = "pfc1";
var FIRST_CONTACT_LOG_DOMAIN = "pillar-os/first-contact-log/1";
var PEER_JOB_RECEIPT_DOMAIN = "pillar-os/peer-job-receipt/1";
var SQUARE_LISTING_V = "agent-commons/square-listing/1";
var SEGMENT_JOB_DOMAIN = "pillar-os/segment-job/1";
var LEASE_CLAIM_DOMAIN = "pillar-os/lease-claim/1";
var JOB_RESULT_DOMAIN = "pillar-os/job-result/1";
var REMAIL_ACCEPT_DOMAIN = "pillar-os/remail-acceptance/1";
var MANIFEST_DOMAIN = "pillar-os/manifest/1";
var RELEASE_STATEMENT_DOMAIN = "pillar-os/release-statement/1";
function detectPeerRuntimeInfo() {
  const hasWindow = typeof globalThis.window !== "undefined" && typeof globalThis.document !== "undefined";
  const hasNode = typeof globalThis.process === "object" && Boolean(globalThis.process?.versions?.node);
  const ua = typeof globalThis.navigator?.userAgent === "string" ? globalThis.navigator.userAgent : "";
  const uaMobile = Boolean(globalThis.navigator?.userAgentData?.mobile) || /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
  let osFamily = "unknown";
  if (/Android/i.test(ua)) osFamily = "android";
  else if (/iPhone|iPad|iPod/i.test(ua)) osFamily = "ios";
  else if (/Macintosh|Mac OS X/i.test(ua)) osFamily = "macos";
  else if (/Linux/i.test(ua)) osFamily = "linux";
  else if (/Windows/i.test(ua)) osFamily = "windows";
  else if (hasNode) {
    if (globalThis.process.platform === "darwin") osFamily = "macos";
    else if (globalThis.process.platform === "linux") osFamily = "linux";
    else if (globalThis.process.platform === "win32") osFamily = "windows";
    else osFamily = String(globalThis.process.platform);
  }
  let deviceClass = "universal-esm";
  if (hasWindow && uaMobile) deviceClass = "mobile-browser";
  else if (hasWindow) deviceClass = "desktop-browser";
  else if (hasNode) deviceClass = "node-device";
  return {
    deviceClass,
    osFamily,
    isMobile: uaMobile
  };
}
var ALLOWED_REAL_BLE_DISTINCTNESS = /* @__PURE__ */ new Set([
  "peer-reported-cross-os",
  "unverified-same-or-unknown-os-family"
]);
function derivePeerReportedHostCount({
  realBluetoothHardwareUsed,
  hostOsFamily = "macos",
  peerRuntime = null
} = {}) {
  if (!realBluetoothHardwareUsed) {
    return { hostCount: 1, hostDistinctness: "single-host-simulated-radio" };
  }
  const peerOs = String(peerRuntime?.osFamily ?? "unknown").toLowerCase();
  const hostOs = String(hostOsFamily ?? "unknown").toLowerCase();
  const peerMobile = Boolean(peerRuntime?.isMobile);
  if (peerOs !== "unknown" && (peerOs !== hostOs || peerMobile)) {
    return { hostCount: 2, hostDistinctness: "peer-reported-cross-os" };
  }
  return { hostCount: 1, hostDistinctness: "unverified-same-or-unknown-os-family" };
}
var deriveVerifiedHostCount = derivePeerReportedHostCount;
function sha256BytesHex(bytes) {
  return bytesToHex(sha2562(bytes instanceof Uint8Array ? bytes : utf8ToBytes(String(bytes))));
}
function verifyStrictKeyBinding(uuaid, publicKeyHex) {
  if (typeof uuaid !== "string" || typeof publicKeyHex !== "string") return false;
  const clean5 = publicKeyHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean5)) return false;
  if (!isStrictEd25519PublicKey(clean5)) return false;
  return isKeyDerivedUuaid(uuaid, clean5);
}
function verifyPortableDomainDoc(domain, body, publicKeyHex, signatureHex) {
  if (typeof signatureHex !== "string" || !/^[0-9a-f]{128}$/i.test(signatureHex)) return false;
  if (typeof publicKeyHex !== "string" || !/^[0-9a-f]{64}$/i.test(publicKeyHex)) return false;
  const msg = utf8ToBytes(`${domain}
${jcs(body)}`);
  return verifyBytes(publicKeyHex.toLowerCase(), msg, signatureHex.toLowerCase());
}
function formatFirstContactHostCode({ uuaid, publicKeyHex, releasePublicKeyHex = null }) {
  const cleanKey = String(publicKeyHex ?? "").toLowerCase();
  if (!verifyStrictKeyBinding(uuaid, cleanKey)) {
    throw new Error("FIRST_CONTACT_BAD_HOST_IDENTITY: uuaid does not derive from publicKeyHex");
  }
  if (releasePublicKeyHex !== null && releasePublicKeyHex !== void 0 && releasePublicKeyHex !== "") {
    const cleanRel = String(releasePublicKeyHex).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanRel) || !isStrictEd25519PublicKey(cleanRel)) {
      throw new Error("FIRST_CONTACT_BAD_RELEASE_KEY: releasePublicKeyHex must be a canonical 64-hex Ed25519 public key");
    }
    return `${FIRST_CONTACT_HOST_CODE_PREFIX}:${uuaid}:${cleanKey}:${cleanRel}`;
  }
  return `${FIRST_CONTACT_HOST_CODE_PREFIX}:${uuaid}:${cleanKey}`;
}
function parseFirstContactHostCode(input) {
  const raw = String(input ?? "").trim().replace(/^#?drill=/, "");
  if (raw.startsWith("{")) {
    const obj = JSON.parse(raw);
    const pub = String(obj.publicKeyHex ?? obj.publicKey ?? "").toLowerCase();
    if (!verifyStrictKeyBinding(obj.uuaid, pub)) {
      throw new Error("FIRST_CONTACT_BAD_HOST_CODE: JSON uuaid/publicKeyHex mismatch");
    }
    const relList = Array.isArray(obj.trustedReleaseKeys) ? obj.trustedReleaseKeys.map((k) => String(k).toLowerCase()) : obj.releasePublicKeyHex ? [String(obj.releasePublicKeyHex).toLowerCase()] : [];
    for (const rk of relList) {
      if (!/^[0-9a-f]{64}$/.test(rk) || !isStrictEd25519PublicKey(rk)) {
        throw new Error("FIRST_CONTACT_BAD_HOST_CODE: Invalid JSON release key");
      }
    }
    return { uuaid: obj.uuaid, publicKeyHex: pub, trustedReleaseKeys: relList };
  }
  const idx1 = raw.indexOf(":");
  if (idx1 <= 0) {
    throw new Error("FIRST_CONTACT_BAD_HOST_CODE: Expected pfc1:<uuaid>:<64-hex-pubkey>[:<64-hex-release-pubkey>]");
  }
  const prefix = raw.slice(0, idx1);
  if (prefix !== FIRST_CONTACT_HOST_CODE_PREFIX) {
    throw new Error(`FIRST_CONTACT_BAD_HOST_CODE: Unsupported prefix '${prefix}'`);
  }
  const rest = raw.slice(idx1 + 1);
  const parts = rest.split(":");
  if (parts.length < 4) {
    throw new Error("FIRST_CONTACT_BAD_HOST_CODE: Expected pfc1:<uuaid>:<64-hex-pubkey>");
  }
  let uuaid;
  let publicKeyHex;
  let trustedReleaseKeys = [];
  if (parts.length >= 5 && /^[0-9a-f]{64}$/i.test(parts[parts.length - 1]) && /^[0-9a-f]{64}$/i.test(parts[parts.length - 2])) {
    const relKey = parts[parts.length - 1].toLowerCase();
    if (!isStrictEd25519PublicKey(relKey)) {
      throw new Error("FIRST_CONTACT_BAD_HOST_CODE: Non-strict releasePublicKeyHex");
    }
    trustedReleaseKeys = [relKey];
    publicKeyHex = parts[parts.length - 2].toLowerCase();
    uuaid = parts.slice(0, -2).join(":");
  } else {
    publicKeyHex = parts[parts.length - 1].toLowerCase();
    uuaid = parts.slice(0, -1).join(":");
  }
  if (!verifyStrictKeyBinding(uuaid, publicKeyHex)) {
    throw new Error("FIRST_CONTACT_BAD_HOST_CODE: Host publicKeyHex does not derive uuaid");
  }
  return { uuaid, publicKeyHex, trustedReleaseKeys };
}
function computePortableMerkleOutput(rawBytes) {
  const chunkSize = 4096;
  const leaves = [];
  for (let offset = 0; offset < rawBytes.byteLength; offset += chunkSize) {
    leaves.push(sha256BytesHex(rawBytes.subarray(offset, Math.min(offset + chunkSize, rawBytes.byteLength))));
  }
  let level = leaves.length ? leaves : [sha256BytesHex(new Uint8Array(0))];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(sha256BytesHex(utf8ToBytes(`${level[i]}:${level[i + 1] ?? level[i]}`)));
    }
    level = next;
  }
  return { merkleRoot: level[0], chunkCount: leaves.length, byteLength: rawBytes.byteLength };
}
function verifyPortableVirginBundle(bundle, { trustedReleaseKeys = null, now = Date.now() } = {}) {
  if (!bundle || typeof bundle !== "object") return { ok: false, reason: "missing-bundle" };
  const { imageSha256, manifest, releaseStatement, filesBase64 } = bundle;
  if (!Array.isArray(trustedReleaseKeys) || trustedReleaseKeys.length === 0) {
    return { ok: false, reason: "missing-trusted-release-keys" };
  }
  const trustedSet = /* @__PURE__ */ new Set();
  for (const k of trustedReleaseKeys) {
    const clean5 = String(k ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean5) || !isStrictEd25519PublicKey(clean5)) {
      return { ok: false, reason: "invalid-trusted-release-key" };
    }
    trustedSet.add(clean5);
  }
  if (!manifest || !trustedSet.has(String(manifest.signerPublicKey ?? "").toLowerCase())) {
    return { ok: false, reason: "untrusted-manifest-signer" };
  }
  const { signature: mSig, ...mBody } = manifest;
  if (!verifyPortableDomainDoc(MANIFEST_DOMAIN, mBody, manifest.signerPublicKey, mSig)) {
    return { ok: false, reason: "bad-manifest-signature" };
  }
  if (typeof imageSha256 !== "string" || !/^[0-9a-f]{64}$/.test(imageSha256) || manifest.imageSha256 !== imageSha256) {
    return { ok: false, reason: "image-sha256-mismatch" };
  }
  if (manifest.expiresAt !== void 0) {
    const mExp = Date.parse(String(manifest.expiresAt));
    if (!Number.isFinite(mExp) || now >= mExp) {
      return { ok: false, reason: "manifest-expired" };
    }
  }
  if (!releaseStatement || !trustedSet.has(String(releaseStatement.signerPublicKey ?? "").toLowerCase())) {
    return { ok: false, reason: "untrusted-release-statement-signer" };
  }
  const { signature: rsSig, ...rsBody } = releaseStatement;
  if (!verifyPortableDomainDoc(RELEASE_STATEMENT_DOMAIN, rsBody, releaseStatement.signerPublicKey, rsSig)) {
    return { ok: false, reason: "bad-release-statement-signature" };
  }
  if (releaseStatement.expiresAt !== void 0) {
    const rsExp = Date.parse(String(releaseStatement.expiresAt));
    if (!Number.isFinite(rsExp) || now >= rsExp) {
      return { ok: false, reason: "release-statement-expired" };
    }
  }
  if (!Number.isInteger(manifest.buildSeq) || manifest.buildSeq < 1) {
    return { ok: false, reason: "invalid-manifest-build-seq" };
  }
  const minSeq = Number.isInteger(releaseStatement.minPermittedBuildSeq) ? releaseStatement.minPermittedBuildSeq : 1;
  const revokedSeqs = Array.isArray(releaseStatement.revokedBuildSeqs) ? releaseStatement.revokedBuildSeqs : [];
  if (manifest.buildSeq < minSeq || revokedSeqs.includes(manifest.buildSeq)) {
    return { ok: false, reason: "revoked-or-below-floor-build-seq" };
  }
  const rsTrusted = Array.isArray(releaseStatement.trustedReleaseKeys) ? releaseStatement.trustedReleaseKeys.map((k) => String(k).toLowerCase()) : [];
  if (rsTrusted.length > 0 && !rsTrusted.includes(String(manifest.signerPublicKey).toLowerCase())) {
    return { ok: false, reason: "manifest-signer-not-in-release-statement" };
  }
  if (!filesBase64 || typeof filesBase64 !== "object" || Array.isArray(filesBase64)) {
    return { ok: false, reason: "missing-bundle-files" };
  }
  const permitted = manifest.permittedFiles;
  if (!permitted || typeof permitted !== "object" || Array.isArray(permitted)) {
    return { ok: false, reason: "missing-permitted-files" };
  }
  const permittedEntries = Object.entries(permitted);
  if (permittedEntries.length === 0) {
    return { ok: false, reason: "empty-permitted-files" };
  }
  for (const actualKey of Object.keys(filesBase64)) {
    if (!Object.prototype.hasOwnProperty.call(permitted, actualKey)) {
      return { ok: false, reason: `unpermitted-bundle-file:${actualKey}` };
    }
  }
  for (const [relPath, expectedSha] of permittedEntries) {
    if (!Object.prototype.hasOwnProperty.call(filesBase64, relPath)) {
      return { ok: false, reason: `missing-file:${relPath}` };
    }
    const b64 = filesBase64[relPath];
    if (typeof b64 !== "string") return { ok: false, reason: `missing-file:${relPath}` };
    const decoded = base64Decode(b64);
    const actualSha = sha256BytesHex(decoded);
    if (actualSha !== expectedSha) return { ok: false, reason: `file-hash-mismatch:${relPath}` };
    if (relPath === "release-statement.json") {
      try {
        const parsedRs = JSON.parse(new TextDecoder("utf-8").decode(decoded));
        if (jcs(parsedRs) !== jcs(releaseStatement)) {
          return { ok: false, reason: "release-statement-file-mismatch" };
        }
      } catch {
        return { ok: false, reason: "invalid-release-statement-file" };
      }
    }
  }
  return { ok: true, imageSha256 };
}
function verifyFirstContactLogPortable(logDoc) {
  if (!logDoc || logDoc.v !== FIRST_CONTACT_LOG_DOMAIN) return { ok: false, reason: "bad-version" };
  const { signatures, ...body } = logDoc;
  if (!signatures?.bodyA || !signatures?.bodyB) return { ok: false, reason: "missing-co-signatures" };
  if (!verifyStrictKeyBinding(body.bodyA?.uuaid, body.bodyA?.publicKey)) return { ok: false, reason: "bad-bodyA-key" };
  if (!verifyStrictKeyBinding(body.bodyB?.uuaid, body.bodyB?.publicKey)) return { ok: false, reason: "bad-bodyB-key" };
  if (body.bodyA.uuaid === body.bodyB.uuaid) return { ok: false, reason: "duplicate-body-identity" };
  if (body.transport?.internetTouched !== false || body.transport?.networkCallsAttempted !== 0) {
    return { ok: false, reason: "internet-was-touched" };
  }
  if (typeof body.transport?.radioSimulated !== "boolean" || typeof body.transport?.realBluetoothHardwareUsed !== "boolean" || body.transport.radioSimulated === body.transport.realBluetoothHardwareUsed) {
    return { ok: false, reason: "ambiguous-or-contradictory-radio-simulation-flags" };
  }
  const carrier = String(body.transport.carrier ?? "");
  if (body.transport.radioSimulated) {
    if (!carrier.startsWith("simulated-")) {
      return { ok: false, reason: "simulated-radio-must-label-carrier-simulated" };
    }
    if (body.transport.hostCount !== 1) {
      return { ok: false, reason: "simulated-radio-must-record-single-host" };
    }
  }
  if (body.transport.realBluetoothHardwareUsed) {
    if (carrier.startsWith("simulated-")) {
      return { ok: false, reason: "real-hardware-cannot-use-simulated-carrier-label" };
    }
    if (!ALLOWED_REAL_BLE_DISTINCTNESS.has(body.transport.hostDistinctness)) {
      return { ok: false, reason: "missing-or-unknown-host-distinctness" };
    }
    if (body.transport.hostDistinctness === "peer-reported-cross-os") {
      if (body.transport.hostCount !== 2) return { ok: false, reason: "invalid-host-count" };
    } else if (body.transport.hostCount !== 1) {
      return { ok: false, reason: "same-os-family-cannot-claim-two-hosts-without-distinct-device-proof" };
    }
  }
  if ((body.transport?.blePacketsExchanged ?? 0) < 4) {
    return { ok: false, reason: "insufficient-ble-packets" };
  }
  if (!verifyPortableDomainDoc(FIRST_CONTACT_LOG_DOMAIN, body, body.bodyA.publicKey, signatures.bodyA)) {
    return { ok: false, reason: "bad-bodyA-signature" };
  }
  if (!verifyPortableDomainDoc(FIRST_CONTACT_LOG_DOMAIN, body, body.bodyB.publicKey, signatures.bodyB)) {
    return { ok: false, reason: "bad-bodyB-signature" };
  }
  const ftA = verifyFirstThought(body.firstThoughts?.bodyA, { expectedUuaid: body.bodyA.uuaid });
  if (!ftA.ok) return { ok: false, reason: `bad-bodyA-first-thought:${ftA.reason}` };
  const ftB = verifyFirstThought(body.firstThoughts?.bodyB, {
    expectedUuaid: body.bodyB.uuaid,
    leaseReceipt: body.brainLeaseReceipt
  });
  if (!ftB.ok) return { ok: false, reason: `bad-bodyB-first-thought:${ftB.reason}` };
  const rd = verifyReadingEntry(body.readingGenesisEntry);
  if (!rd.ok) return { ok: false, reason: `bad-reading-entry:${rd.reason}` };
  if (body.propagation?.reproductionFactorR !== 2 || !body.propagation?.aToBVerified || !body.propagation?.bToAVerified) {
    return { ok: false, reason: "incomplete-bidirectional-remail" };
  }
  return {
    ok: true,
    bodyAUuaid: body.bodyA.uuaid,
    bodyBUuaid: body.bodyB.uuaid,
    radioSimulated: body.transport.radioSimulated,
    realBluetoothHardwareUsed: body.transport.realBluetoothHardwareUsed,
    hostCount: body.transport.hostCount,
    blePacketsExchanged: body.transport.blePacketsExchanged,
    reproductionFactorR: body.propagation.reproductionFactorR
  };
}
function waitForMeshMsg(inbox, predicate, timeoutMs = 3e4, label = "ble-peer-msg") {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    function poll() {
      const idx = inbox.findIndex(predicate);
      if (idx >= 0) {
        const [msg] = inbox.splice(idx, 1);
        resolve(msg);
        return;
      }
      if (Date.now() - start > timeoutMs) {
        reject(new Error(`FIRST_CONTACT_BLE_TIMEOUT:${label}`));
        return;
      }
      const t = setTimeout(poll, 20);
      t.unref?.();
    }
    poll();
  });
}
function assertBleOnlyMeshLinks(mesh) {
  if (typeof mesh?.status !== "function") return;
  const st = mesh.status();
  if ((st?.wifi?.attachedLinks ?? 0) > 0) {
    throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Non-Bluetooth Wi-Fi/hub links are attached to mesh node");
  }
  for (const detail of st?.links?.details ?? []) {
    const kind = String(detail?.kind ?? detail?.id ?? "").toLowerCase();
    if (kind.startsWith("wifi-") || kind.includes("http") || kind.includes("ws") || kind.includes("rtc")) {
      throw new Error(`FIRST_CONTACT_AIRGAP_VIOLATION: Non-Bluetooth link '${kind}' is attached during BLE drill`);
    }
  }
}
async function runFirstContactBlePeerSession({
  mesh,
  uuaid,
  publicKeyHex,
  signDomain,
  hostCode,
  trustedReleaseKeys = null,
  displayName = "body-beta-mobile",
  timeoutMs = 45e3
}) {
  if (!mesh || typeof mesh.send !== "function" || typeof mesh.onMessage !== "function") {
    throw new Error("FIRST_CONTACT_MESH_REQUIRED");
  }
  if (typeof signDomain !== "function") {
    throw new Error("FIRST_CONTACT_SIGN_CLOSURE_REQUIRED");
  }
  const host = parseFirstContactHostCode(hostCode);
  if (host.uuaid === uuaid || host.publicKeyHex === String(publicKeyHex ?? "").toLowerCase()) {
    throw new Error("FIRST_CONTACT_SELF_PAIR_FORBIDDEN: Host and peer must be two distinct citizen identities");
  }
  const pinnedReleaseKeys = Array.isArray(trustedReleaseKeys) && trustedReleaseKeys.length > 0 ? trustedReleaseKeys : host.trustedReleaseKeys;
  assertBleOnlyMeshLinks(mesh);
  mesh.setAirgapBleOnly?.(true);
  let networkCallsAttempted = 0;
  const origFetch = globalThis.fetch;
  const origWebSocket = globalThis.WebSocket;
  globalThis.fetch = async () => {
    networkCallsAttempted += 1;
    throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Network fetch attempted during Bluetooth drill");
  };
  if (typeof origWebSocket === "function") {
    globalThis.WebSocket = function AirgapBlockedWebSocket() {
      networkCallsAttempted += 1;
      throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: WebSocket attempted during Bluetooth drill");
    };
  }
  const inbox = [];
  const unsub = mesh.onMessage((msg) => {
    if (msg.sender === host.uuaid) inbox.push(msg);
  });
  try {
    const now1 = Date.now();
    const listingBBody = {
      v: SQUARE_LISTING_V,
      uuaid,
      publicKey: publicKeyHex,
      displayName,
      issuedAt: now1,
      expiresAt: now1 + 7 * 864e5
    };
    const listingB = { ...listingBBody, signature: await signDomain(SQUARE_LISTING_V, listingBBody) };
    const peerRuntime = detectPeerRuntimeInfo();
    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "request",
      body: { type: "pfc-hello", listingB, displayName, peerRuntime }
    });
    const welcomeMsg = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-welcome", timeoutMs, "pfc-welcome");
    const { listingA, virginBundle } = welcomeMsg.data;
    const { signature: listASig, ...listABody } = listingA ?? {};
    const listNow = Date.now();
    if (listABody.v !== SQUARE_LISTING_V || listABody.uuaid !== host.uuaid || typeof listABody.publicKey !== "string" || listABody.publicKey.toLowerCase() !== host.publicKeyHex || !Number.isInteger(listABody.issuedAt) || !Number.isInteger(listABody.expiresAt) || listABody.expiresAt <= listABody.issuedAt || listABody.issuedAt > listNow + 3e5 || listNow >= listABody.expiresAt || !verifyPortableDomainDoc(SQUARE_LISTING_V, listABody, host.publicKeyHex, listASig)) {
      throw new Error("FIRST_CONTACT_BAD_HOST_LISTING");
    }
    const bundleCheck = verifyPortableVirginBundle(virginBundle, {
      trustedReleaseKeys: pinnedReleaseKeys,
      now: listNow
    });
    if (!bundleCheck.ok) {
      throw new Error(`FIRST_CONTACT_BAD_VIRGIN_BUNDLE:${bundleCheck.reason}`);
    }
    const imageSha256 = virginBundle.imageSha256;
    const promptText = "Empty house awakened over Bluetooth: lease first thought and verify vows.";
    const promptDigest = sha256BytesHex(utf8ToBytes(promptText));
    const reqNow = Date.now();
    const leaseReqBody = {
      v: BRAIN_LEASE_REQUEST_DOMAIN,
      requestId: `blease-${reqNow}-${promptDigest.slice(0, 12)}`,
      requesterUuaid: uuaid,
      requesterPublicKey: publicKeyHex,
      task: "first-thought",
      prompt: promptText,
      promptDigest,
      maxTokens: 128,
      issuedAt: reqNow,
      expiresAt: reqNow + 12e4
    };
    const leaseReqB = {
      ...leaseReqBody,
      signature: await signDomain(BRAIN_LEASE_REQUEST_DOMAIN, leaseReqBody)
    };
    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "request",
      body: { type: "pfc-lease-request", request: leaseReqB }
    });
    const leaseReply = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-lease-receipt", timeoutMs, "pfc-lease-receipt");
    const { receipt: brainLeaseReceipt, firstThoughtA } = leaseReply.data;
    const rcCheck = verifyBrainLeaseReceipt(brainLeaseReceipt, { leaseRequest: leaseReqB });
    if (!rcCheck.ok) {
      throw new Error(`FIRST_CONTACT_BAD_LEASE_RECEIPT:${rcCheck.reason}`);
    }
    if (!verifyFirstThought(firstThoughtA, { expectedUuaid: host.uuaid }).ok) {
      throw new Error("FIRST_CONTACT_BAD_HOST_FIRST_THOUGHT");
    }
    const ftBBody = {
      v: FIRST_THOUGHT_DOMAIN,
      uuaid,
      publicKey: publicKeyHex,
      brainMode: "leased-segment",
      modelId: brainLeaseReceipt.modelId,
      thoughtText: brainLeaseReceipt.outputText,
      thoughtDigest: sha256BytesHex(utf8ToBytes(brainLeaseReceipt.outputText)),
      imageSha256,
      leaseReceiptId: brainLeaseReceipt.receiptId,
      leaseProviderUuaid: brainLeaseReceipt.providerUuaid,
      bornAt: Date.now()
    };
    const firstThoughtB = {
      ...ftBBody,
      signature: await signDomain(FIRST_THOUGHT_DOMAIN, ftBBody)
    };
    const jobNonceBytes = new Uint8Array(8);
    globalThis.crypto.getRandomValues(jobNonceBytes);
    const jobNonce = bytesToHex(jobNonceBytes);
    const jobPayloadBytes = utf8ToBytes(`pfc-ble-segment:${jobNonce}`);
    const payloadBase64 = base64Encode(jobPayloadBytes);
    const jobNow = Date.now();
    const job1Body = {
      v: SEGMENT_JOB_DOMAIN,
      jobId: `pfc-job-${jobNonce}`,
      publisherUuaid: uuaid,
      publisherPublicKey: publicKeyHex,
      operation: "sha256-merkle-segment",
      inputSha256: sha256BytesHex(jobPayloadBytes),
      inputBytes: jobPayloadBytes.byteLength,
      authorizedWitnesses: [],
      rewardCredit: { standingPoints: 1, witnessCredit: 1 },
      issuedAt: jobNow,
      expiresAt: jobNow + 36e5
    };
    const job1 = { ...job1Body, signature: await signDomain(SEGMENT_JOB_DOMAIN, job1Body) };
    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "request",
      body: { type: "pfc-job-offer", job: job1, payloadBase64, firstThoughtB }
    });
    const jobDoneMsg = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-job-complete", timeoutMs, "pfc-job-complete");
    const { claim: claim1, jobResult: jobResult1, readingGenesisEntry } = jobDoneMsg.data;
    const { signature: claimSig, ...claimBody } = claim1 ?? {};
    const claimVerifyNow = Date.now();
    if (claimBody.v !== LEASE_CLAIM_DOMAIN || claimBody.jobId !== job1.jobId || claimBody.inputSha256 !== job1.inputSha256 || claimBody.claimantUuaid !== host.uuaid || typeof claimBody.claimantPublicKey !== "string" || claimBody.claimantPublicKey.toLowerCase() !== host.publicKeyHex || !Number.isInteger(claimBody.epoch) || claimBody.epoch < 1 || !Number.isInteger(claimBody.claimedAt) || !Number.isInteger(claimBody.leaseUntil) || claimBody.leaseUntil <= claimBody.claimedAt || claimBody.claimedAt < job1.issuedAt - 3e4 || claimBody.claimedAt > claimVerifyNow + 3e4 || claimBody.leaseUntil > job1.expiresAt || claimVerifyNow > claimBody.leaseUntil || !verifyPortableDomainDoc(LEASE_CLAIM_DOMAIN, claimBody, host.publicKeyHex, claimSig)) {
      throw new Error("FIRST_CONTACT_BAD_JOB_CLAIM");
    }
    const { signature: resSig, ...resBody } = jobResult1 ?? {};
    const expectedOut = computePortableMerkleOutput(jobPayloadBytes);
    const expectedDigest = sha256BytesHex(utf8ToBytes(jcs(expectedOut)));
    if (resBody.v !== JOB_RESULT_DOMAIN || resBody.jobId !== job1.jobId || resBody.operation !== job1.operation || resBody.inputSha256 !== job1.inputSha256 || resBody.claimantUuaid !== host.uuaid || typeof resBody.claimantPublicKey !== "string" || resBody.claimantPublicKey.toLowerCase() !== host.publicKeyHex || resBody.epoch !== claimBody.epoch || resBody.segmentDigest !== expectedDigest || !verifyPortableDomainDoc(JOB_RESULT_DOMAIN, resBody, host.publicKeyHex, resSig)) {
      throw new Error("FIRST_CONTACT_BAD_JOB_RESULT");
    }
    const boardB = createReadingBoard();
    if (boardB.mergeEntries([readingGenesisEntry]).accepted !== 1) {
      throw new Error("FIRST_CONTACT_BAD_READING_ENTRY");
    }
    const receiptBody = {
      v: PEER_JOB_RECEIPT_DOMAIN,
      jobId: job1.jobId,
      operation: job1.operation,
      publisherUuaid: job1.publisherUuaid,
      claimantUuaid: host.uuaid,
      claimantPublicKey: host.publicKeyHex,
      claimantSig: resSig,
      leaseClaim: claim1,
      jobResultBody: resBody,
      inputSha256: job1.inputSha256,
      segmentDigest: expectedDigest,
      witnessUuaid: uuaid,
      witnessPublicKey: publicKeyHex,
      witnessMode: "two-body-bluetooth-peer-witness",
      witnessedAt: Date.now()
    };
    const job1Receipt = {
      ...receiptBody,
      signature: await signDomain(PEER_JOB_RECEIPT_DOMAIN, receiptBody)
    };
    const accNow = Date.now();
    const acceptBBody = {
      v: REMAIL_ACCEPT_DOMAIN,
      recipientUuaid: uuaid,
      recipientPublicKey: publicKeyHex,
      allowedSenderUuaid: host.uuaid,
      maxImageSha256: imageSha256,
      acceptedAt: accNow,
      expiresAt: accNow + 36e5
    };
    const acceptBfromA = {
      ...acceptBBody,
      signature: await signDomain(REMAIL_ACCEPT_DOMAIN, acceptBBody)
    };
    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "reply",
      body: {
        type: "pfc-witness-and-remail",
        job1Receipt,
        acceptBfromA,
        virginBundleBtoA: virginBundle
      }
    });
    const proposeMsg = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-propose-log", timeoutMs, "pfc-propose-log");
    assertBleOnlyMeshLinks(mesh);
    const { logBody, sigA } = proposeMsg.data;
    const expectedHostInfo = derivePeerReportedHostCount({
      realBluetoothHardwareUsed: Boolean(logBody?.transport?.realBluetoothHardwareUsed),
      hostOsFamily: logBody?.transport?.hostOsFamily ?? "macos",
      peerRuntime
    });
    const localMeshSt = typeof mesh.status === "function" ? mesh.status() : null;
    const localBleStats = localMeshSt?.bluetooth?.stats ?? null;
    const localPacketsObserved = typeof localBleStats?.totalPackets === "number" ? localBleStats.totalPackets : typeof localBleStats?.rxPackets === "number" && typeof localBleStats?.txPackets === "number" ? localBleStats.rxPackets + localBleStats.txPackets : null;
    if (!logBody || logBody.v !== FIRST_CONTACT_LOG_DOMAIN || logBody.imageSha256 !== imageSha256 || logBody.bodyA?.uuaid !== host.uuaid || String(logBody.bodyA?.publicKey ?? "").toLowerCase() !== host.publicKeyHex || logBody.bodyB?.uuaid !== uuaid || String(logBody.bodyB?.publicKey ?? "").toLowerCase() !== String(publicKeyHex ?? "").toLowerCase() || logBody.transport?.internetTouched !== false || logBody.transport?.networkCallsAttempted !== 0 || networkCallsAttempted !== 0 || logBody.transport?.hostCount !== expectedHostInfo.hostCount || logBody.transport?.hostDistinctness !== expectedHostInfo.hostDistinctness || localPacketsObserved !== null && localPacketsObserved > 0 && logBody.transport?.blePacketsExchanged !== localPacketsObserved || jcs(logBody.brainLeaseReceipt) !== jcs(brainLeaseReceipt) || jcs(logBody.firstThoughts?.bodyA) !== jcs(firstThoughtA) || jcs(logBody.firstThoughts?.bodyB) !== jcs(firstThoughtB) || jcs(logBody.job1) !== jcs(job1) || jcs(logBody.job1Receipt) !== jcs(job1Receipt) || jcs(logBody.readingGenesisEntry) !== jcs(readingGenesisEntry) || !verifyPortableDomainDoc(FIRST_CONTACT_LOG_DOMAIN, logBody, host.publicKeyHex, sigA)) {
      throw new Error("FIRST_CONTACT_LOG_PROPOSAL_INVALID");
    }
    const sigB = await signDomain(FIRST_CONTACT_LOG_DOMAIN, logBody);
    const signedLog = {
      ...logBody,
      signatures: {
        bodyA: sigA,
        bodyB: sigB
      }
    };
    const verification = verifyFirstContactLogPortable(signedLog);
    if (!verification.ok) {
      throw new Error(`FIRST_CONTACT_PEER_VERIFY_FAILED:${verification.reason}`);
    }
    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "reply",
      body: { type: "pfc-cosign-log", sigB }
    });
    return { ok: true, log: signedLog, verification };
  } finally {
    globalThis.fetch = origFetch;
    if (typeof origWebSocket === "function") {
      globalThis.WebSocket = origWebSocket;
    }
    mesh.setAirgapBleOnly?.(false);
    unsub();
  }
}

// src/mesh-ble-web.mjs
var MESH_SERVICE_UUID = "46F5640B-CDF5-4916-81C3-FEDB4F38F014";
var MESH_SERVICE_UUID_LOWER = "46f5640b-cdf5-4916-81c3-fedb4f38f014";
var MESH_CHARACTERISTIC_UUID = "51B9AC7A-B519-4652-B00F-8BE57526A1FC";
var MESH_CHARACTERISTIC_UUID_LOWER = "51b9ac7a-b519-4652-b00f-8be57526a1fc";
function randomSessionLinkId() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
function detectCapacitorPillarBle() {
  const cap = globalThis.Capacitor;
  const plugin = cap && typeof cap === "object" && cap.Plugins ? cap.Plugins.PillarBle : null;
  if (plugin && typeof plugin.start === "function" && typeof plugin.stop === "function" && typeof plugin.send === "function" && typeof plugin.close === "function" && typeof plugin.addListener === "function") {
    return plugin;
  }
  return null;
}
function isWebBluetoothSupported() {
  return typeof navigator !== "undefined" && typeof navigator.bluetooth === "object" && navigator.bluetooth !== null && typeof navigator.bluetooth.requestDevice === "function";
}
function createWebBluetoothBlePlugin({ defaultMtu = 180, maxQueuePerLink = 64 } = {}) {
  const listeners = {
    linkOpen: /* @__PURE__ */ new Set(),
    packet: /* @__PURE__ */ new Set(),
    linkClosed: /* @__PURE__ */ new Set(),
    state: /* @__PURE__ */ new Set()
  };
  const live = /* @__PURE__ */ new Map();
  let running = false;
  let epoch = 0;
  let maxLinks = 8;
  let serviceUuid = MESH_SERVICE_UUID_LOWER;
  let characteristicUuid = MESH_CHARACTERISTIC_UUID_LOWER;
  function emit(event, payload) {
    for (const cb of Array.from(listeners[event] ?? [])) {
      try {
        cb(payload);
      } catch {
      }
    }
  }
  function dropLink(linkId, reason) {
    const entry = live.get(linkId);
    if (!entry) return;
    live.delete(linkId);
    try {
      entry.characteristic.removeEventListener("characteristicvaluechanged", entry.onNotify);
    } catch {
    }
    try {
      entry.device.removeEventListener("gattserverdisconnected", entry.onDisconnect);
    } catch {
    }
    try {
      if (entry.device.gatt?.connected) entry.device.gatt.disconnect();
    } catch {
    }
    emit("linkClosed", { linkId, reason });
  }
  return {
    kind: "web-bluetooth-central",
    async start(opts2 = {}) {
      if (!isWebBluetoothSupported()) {
        running = false;
        return { state: "unsupported" };
      }
      serviceUuid = String(opts2.serviceUuid || MESH_SERVICE_UUID).toLowerCase();
      characteristicUuid = String(opts2.characteristicUuid || MESH_CHARACTERISTIC_UUID).toLowerCase();
      maxLinks = Number.isInteger(opts2.maxLinks) && opts2.maxLinks > 0 ? opts2.maxLinks : 8;
      running = true;
      emit("state", { state: "poweredOn" });
      return { state: "poweredOn" };
    },
    async stop() {
      running = false;
      epoch += 1;
      for (const linkId of Array.from(live.keys())) {
        dropLink(linkId, "stopped");
      }
    },
    async send({ linkId, data }) {
      const entry = live.get(linkId);
      if (!running || !entry) throw new Error("BLE_LINK_NOT_FOUND");
      if (entry.queueDepth >= maxQueuePerLink) throw new Error("BLE_QUEUE_FULL");
      const bytes = base64Decode(data);
      if (bytes.byteLength > entry.mtu) throw new Error("BLE_PACKET_OVERSIZE");
      entry.queueDepth += 1;
      entry.chain = entry.chain.then(async () => {
        if (!live.has(linkId)) return;
        if (typeof entry.characteristic.writeValueWithoutResponse === "function") {
          await entry.characteristic.writeValueWithoutResponse(bytes);
        } else {
          await entry.characteristic.writeValue(bytes);
        }
      }).finally(() => {
        entry.queueDepth = Math.max(0, entry.queueDepth - 1);
      });
      return entry.chain;
    },
    async close({ linkId }) {
      dropLink(linkId, "closed");
    },
    addListener(event, cb) {
      if (listeners[event]) listeners[event].add(cb);
      return Promise.resolve({
        remove() {
          listeners[event]?.delete(cb);
        }
      });
    },
    /** Must be called from a user gesture (click/tap) in Web Bluetooth browsers. */
    async connectPeer({ mtu = defaultMtu } = {}) {
      if (!isWebBluetoothSupported()) {
        throw new Error("WEB_BLUETOOTH_UNSUPPORTED: This browser does not support Web Bluetooth (use Android/Desktop Chrome, Capacitor iOS/Android app, or Wi-Fi Mesh)");
      }
      if (!running) {
        await this.start({ serviceUuid, characteristicUuid, maxLinks });
      }
      if (live.size >= maxLinks) {
        throw new Error(`BLE_MAX_LINKS_REACHED: Already connected to ${maxLinks} Bluetooth peers`);
      }
      const myEpoch = epoch;
      const device = await navigator.bluetooth.requestDevice({
        filters: [{ services: [serviceUuid] }]
      });
      const hangUp = () => {
        try {
          device.gatt.disconnect();
        } catch {
        }
      };
      const assertStillOn = () => {
        if (running && epoch === myEpoch) return;
        hangUp();
        throw new Error("BLE_STOPPED: Bluetooth mesh was stopped while pairing");
      };
      assertStillOn();
      let characteristic;
      try {
        const server = await device.gatt.connect();
        const service = await server.getPrimaryService(serviceUuid);
        characteristic = await service.getCharacteristic(characteristicUuid);
      } catch (err) {
        hangUp();
        throw err;
      }
      assertStillOn();
      const linkId = randomSessionLinkId();
      const clampedMtu = Math.min(BLE_MAX_MTU, Math.max(BLE_MIN_MTU, Math.floor(mtu)));
      let windowSec = Math.floor(Date.now() / 1e3);
      let pktsInSec = 0;
      let floodSecs = 0;
      const onNotify = (ev) => {
        if (!live.has(linkId)) return;
        const nowSec2 = Math.floor(Date.now() / 1e3);
        if (nowSec2 !== windowSec) {
          if (pktsInSec > 200) floodSecs += 1;
          else floodSecs = 0;
          windowSec = nowSec2;
          pktsInSec = 0;
          if (floodSecs >= 3) {
            dropLink(linkId, "flood");
            return;
          }
        }
        pktsInSec += 1;
        if (pktsInSec > 200) return;
        const dv = ev?.target?.value ?? characteristic.value;
        if (!dv) return;
        const bytes = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
        if (bytes.byteLength === 0 || bytes.byteLength > clampedMtu) return;
        emit("packet", { linkId, data: base64Encode(bytes) });
      };
      const onDisconnect = () => dropLink(linkId, "disconnected");
      device.addEventListener("gattserverdisconnected", onDisconnect);
      characteristic.addEventListener("characteristicvaluechanged", onNotify);
      if (typeof characteristic.startNotifications === "function") {
        await characteristic.startNotifications();
      }
      assertStillOn();
      live.set(linkId, {
        device,
        characteristic,
        mtu: clampedMtu,
        onNotify,
        onDisconnect,
        queueDepth: 0,
        chain: Promise.resolve()
      });
      emit("linkOpen", { linkId, mtu: clampedMtu, role: "central" });
      return { ok: true, linkId, mtu: clampedMtu, role: "central" };
    }
  };
}

// src/mesh-rtc-lan.mjs
var PC_EVENTS = ["icegatheringstatechange", "datachannel", "connectionstatechange"];
var CHANNEL_EVENTS = ["open", "message", "close", "error"];
function findBinding(bound, type, l) {
  return bound.findIndex((b) => b.type === type && b.l === l);
}
function isWebRtcLanSupported() {
  return typeof RTCPeerConnection === "function";
}
function createLanPeerConnection() {
  if (typeof RTCPeerConnection !== "function") {
    throw new Error("MESH_WEBRTC_UNAVAILABLE: RTCPeerConnection is not available in this runtime");
  }
  const pc = new RTCPeerConnection({ iceServers: [] });
  const wrapChannel = (ch) => {
    const bound2 = [];
    return {
      get readyState() {
        return ch.readyState;
      },
      get binaryType() {
        return ch.binaryType;
      },
      set binaryType(v) {
        if (v === "arraybuffer" || v === "blob") ch.binaryType = v;
      },
      get bufferedAmount() {
        return ch.bufferedAmount;
      },
      get label() {
        return ch.label;
      },
      send(data) {
        ch.send(data);
      },
      close() {
        ch.close();
      },
      addEventListener(type, l) {
        if (!CHANNEL_EVENTS.includes(type) || findBinding(bound2, type, l) >= 0) return;
        const f = (ev) => l(type === "message" ? { data: ev.data } : {});
        bound2.push({ type, l, f });
        ch.addEventListener(type, f);
      },
      removeEventListener(type, l) {
        const i = findBinding(bound2, type, l);
        if (i < 0) return;
        const [{ f }] = bound2.splice(i, 1);
        ch.removeEventListener(type, f);
      }
    };
  };
  const bound = [];
  return {
    createDataChannel(label, init) {
      return wrapChannel(pc.createDataChannel(label, { ordered: init?.ordered === true }));
    },
    async createOffer() {
      const d = await pc.createOffer();
      return { type: d.type, sdp: d.sdp };
    },
    async createAnswer() {
      const d = await pc.createAnswer();
      return { type: d.type, sdp: d.sdp };
    },
    setLocalDescription(d) {
      return pc.setLocalDescription({ type: d.type, sdp: d.sdp });
    },
    setRemoteDescription(d) {
      return pc.setRemoteDescription({ type: d.type, sdp: d.sdp });
    },
    get localDescription() {
      const d = pc.localDescription;
      return d ? { type: d.type, sdp: d.sdp } : null;
    },
    get iceGatheringState() {
      return pc.iceGatheringState;
    },
    get connectionState() {
      return pc.connectionState;
    },
    addEventListener(type, l) {
      if (!PC_EVENTS.includes(type) || findBinding(bound, type, l) >= 0) return;
      const f = (ev) => {
        if (type !== "datachannel") {
          l({});
          return;
        }
        const channel = ev && typeof ev === "object" ? ev.channel : null;
        l(channel ? { channel: wrapChannel(channel) } : {});
      };
      bound.push({ type, l, f });
      pc.addEventListener(type, f);
    },
    removeEventListener(type, l) {
      const i = findBinding(bound, type, l);
      if (i < 0) return;
      const [{ f }] = bound.splice(i, 1);
      pc.removeEventListener(type, f);
    },
    close() {
      pc.close();
    }
  };
}

// src/mesh.mjs
var WIFI_MESH_MULTICAST_GROUP = "239.255.77.80";
var WIFI_MESH_UDP_PORT = 47780;
var WIFI_MESH_HTTP_PATH = "/pillar-mesh/1";
function detectDeviceMeshCapabilities() {
  const hasWindow = typeof globalThis.window !== "undefined" && typeof globalThis.document !== "undefined";
  const hasNode = typeof globalThis.process === "object" && Boolean(globalThis.process?.versions?.node);
  const capBle = Boolean(detectCapacitorPillarBle());
  const ua = typeof globalThis.navigator?.userAgent === "string" ? globalThis.navigator.userAgent : "";
  const isMobileUa = /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
  let deviceClass = "universal-esm";
  if (capBle) deviceClass = "mobile-capacitor";
  else if (hasWindow && isMobileUa) deviceClass = "mobile-browser";
  else if (hasWindow) deviceClass = "desktop-browser";
  else if (hasNode) deviceClass = "node-device";
  return {
    deviceClass,
    protocol: `pillar-mesh/${MESH_PROTOCOL_VERSION}`,
    gattServiceUuid: MESH_SERVICE_UUID,
    gattCharacteristicUuid: MESH_CHARACTERISTIC_UUID,
    platform: hasNode ? globalThis.process.platform : hasWindow ? "web" : "worker",
    arch: hasNode ? globalThis.process.arch : "universal",
    transports: {
      bluetoothCapacitorDualRole: capBle,
      bluetoothWebCentral: isWebBluetoothSupported(),
      wifiWebRtcLan: isWebRtcLanSupported(),
      wifiHttpRelay: typeof globalThis.fetch === "function",
      wifiWebSocket: typeof globalThis.WebSocket === "function",
      wifiUdpMulticast: hasNode,
      agentnetMiniBrowser: typeof globalThis.fetch === "function"
    }
  };
}
function isExactLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]" || hostname === "::1";
}
function assertPermittedMeshHubUrl(targetUrl, { permittedOrigins = null, allowLoopbackInTests = false } = {}) {
  const parsed = new URL(String(targetUrl));
  if (parsed.username || parsed.password) {
    throw new Error("MESH_EGRESS_BLOCKED: Credentials in URL are forbidden");
  }
  const currentOrigin = typeof globalThis.location?.origin === "string" ? globalThis.location.origin : null;
  const normalizedHttpOrigin = parsed.protocol === "ws:" ? `http://${parsed.host}` : parsed.protocol === "wss:" ? `https://${parsed.host}` : parsed.origin;
  const isSameOrigin = Boolean(currentOrigin && normalizedHttpOrigin === currentOrigin);
  if (isSameOrigin) {
    return parsed;
  }
  const loopback = isExactLoopbackHost(parsed.hostname);
  if (parsed.protocol !== "https:" && parsed.protocol !== "wss:") {
    if (!(allowLoopbackInTests && (parsed.protocol === "http:" || parsed.protocol === "ws:") && loopback)) {
      throw new Error(`MESH_EGRESS_BLOCKED: Cross-origin Wi-Fi mesh hubs require HTTPS/WSS (got ${parsed.protocol}//${parsed.host})`);
    }
  }
  if (loopback && !allowLoopbackInTests) {
    throw new Error("MESH_EGRESS_BLOCKED: Loopback Wi-Fi mesh hubs are blocked outside same-origin or tests");
  }
  if (Array.isArray(permittedOrigins)) {
    const allowedSet = new Set(permittedOrigins.map((o) => new URL(o).origin));
    if (currentOrigin) allowedSet.add(currentOrigin);
    if (!allowedSet.has(normalizedHttpOrigin)) {
      throw new Error(`MESH_ORIGIN_NOT_PERMITTED: Origin ${normalizedHttpOrigin} is not in permittedOrigins`);
    }
  }
  return parsed;
}
async function createHttpRelayMeshLink({
  hubOrigin,
  pathPrefix = WIFI_MESH_HTTP_PATH,
  mtu = 16384,
  pollIntervalMs = 250,
  permittedOrigins = null,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch
} = {}) {
  if (typeof fetchImpl !== "function") throw new Error("MESH_HTTP_FETCH_UNAVAILABLE");
  const cleanOrigin = String(hubOrigin).replace(/\/+$/, "");
  const cleanPrefix = pathPrefix.startsWith("/") ? pathPrefix.replace(/\/+$/, "") : `/${pathPrefix}`;
  assertPermittedMeshHubUrl(`${cleanOrigin}${cleanPrefix}/session`, {
    permittedOrigins,
    allowLoopbackInTests
  });
  const openRes = await fetchImpl(`${cleanOrigin}${cleanPrefix}/session`, {
    method: "POST",
    credentials: "omit",
    redirect: "error"
  });
  if (!openRes.ok) {
    throw new Error(`MESH_WIFI_HUB_UNAVAILABLE: HTTP ${openRes.status} at ${cleanOrigin}${cleanPrefix}/session`);
  }
  const openRaw = new TextDecoder("utf-8").decode(await readBoundedBytes(openRes, MAX_AGENTNET_RESPONSE_BYTES));
  const { sessionId, mtu: serverMtu } = JSON.parse(openRaw);
  if (typeof sessionId !== "string" || !/^[0-9a-f-]{16,64}$/i.test(sessionId)) {
    throw new Error("MESH_WIFI_HUB_BAD_SESSION");
  }
  const effectiveMtu = Math.min(mtu, Number.isInteger(serverMtu) && serverMtu >= 64 ? serverMtu : mtu);
  const packetCbs = [];
  const closeCbs = [];
  let closed = false;
  let timer = null;
  let polling = false;
  const fireClose = () => {
    if (closed) return;
    closed = true;
    if (timer) clearInterval(timer);
    timer = null;
    for (const cb of closeCbs.slice()) {
      try {
        cb();
      } catch {
      }
    }
  };
  const pollOnce = async () => {
    if (closed || polling) return;
    polling = true;
    try {
      const r = await fetchImpl(`${cleanOrigin}${cleanPrefix}/rx?sid=${encodeURIComponent(sessionId)}`, {
        method: "GET",
        credentials: "omit",
        redirect: "error"
      });
      if (r.status === 404 || r.status === 410) {
        fireClose();
        return;
      }
      if (!r.ok) return;
      const rxRaw = new TextDecoder("utf-8").decode(await readBoundedBytes(r, MAX_AGENTNET_RESPONSE_BYTES));
      const body = JSON.parse(rxRaw);
      for (const b64 of body.packets ?? []) {
        if (typeof b64 !== "string") continue;
        try {
          const pkt = base64Decode(b64);
          if (pkt.byteLength > 0 && pkt.byteLength <= effectiveMtu) {
            for (const cb of packetCbs.slice()) {
              try {
                cb(pkt);
              } catch {
              }
            }
          }
        } catch {
        }
      }
    } catch {
    } finally {
      polling = false;
    }
  };
  timer = setInterval(pollOnce, pollIntervalMs);
  timer.unref?.();
  void pollOnce();
  return {
    id: `wifi-http:${sessionId.slice(0, 16)}`,
    kind: "wifi-http",
    mtu: effectiveMtu,
    send(packet) {
      if (closed) return;
      if (packet.byteLength > effectiveMtu) {
        throw new RangeError(`wifi-http packet ${packet.byteLength} exceeds mtu ${effectiveMtu}`);
      }
      void fetchImpl(`${cleanOrigin}${cleanPrefix}/tx?sid=${encodeURIComponent(sessionId)}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ data: base64Encode(packet) }),
        credentials: "omit",
        redirect: "error"
      }).catch(() => {
      });
    },
    onPacket(cb) {
      packetCbs.push(cb);
    },
    onClose(cb) {
      closeCbs.push(cb);
    },
    close() {
      if (closed) return;
      void fetchImpl(`${cleanOrigin}${cleanPrefix}/session?sid=${encodeURIComponent(sessionId)}`, {
        method: "DELETE",
        credentials: "omit",
        redirect: "error"
      }).catch(() => {
      });
      fireClose();
    }
  };
}
async function createWebSocketMeshLink({
  wsUrl,
  mtu = 16384,
  connectTimeoutMs = 8e3,
  permittedOrigins = null,
  allowLoopbackInTests = false,
  WebSocketImpl = globalThis.WebSocket
} = {}) {
  if (typeof WebSocketImpl !== "function") {
    throw new Error("MESH_WEBSOCKET_UNAVAILABLE: WebSocket global is not available");
  }
  const parsed = new URL(String(wsUrl));
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error(`MESH_WEBSOCKET_BAD_SCHEME: Expected ws: or wss: (got ${parsed.protocol})`);
  }
  assertPermittedMeshHubUrl(parsed.toString(), { permittedOrigins, allowLoopbackInTests });
  const ws = new WebSocketImpl(parsed.toString());
  ws.binaryType = "arraybuffer";
  await new Promise((resolveOpen, rejectOpen) => {
    const t = setTimeout(() => {
      try {
        ws.close();
      } catch {
      }
      rejectOpen(new Error("MESH_WEBSOCKET_TIMEOUT"));
    }, connectTimeoutMs);
    const onOpen = () => {
      clearTimeout(t);
      ws.removeEventListener?.("error", onErr);
      resolveOpen();
    };
    const onErr = () => {
      clearTimeout(t);
      ws.removeEventListener?.("open", onOpen);
      rejectOpen(new Error(`MESH_WEBSOCKET_CONNECT_FAILED: ${parsed.host}`));
    };
    if (typeof ws.addEventListener === "function") {
      ws.addEventListener("open", onOpen, { once: true });
      ws.addEventListener("error", onErr, { once: true });
    } else {
      ws.on("open", onOpen);
      ws.on("error", onErr);
    }
  });
  const packetCbs = [];
  const closeCbs = [];
  let closed = false;
  const rnd = new Uint8Array(8);
  globalThis.crypto.getRandomValues(rnd);
  let tag = "";
  for (const b of rnd) tag += b.toString(16).padStart(2, "0");
  const fireClose = () => {
    if (closed) return;
    closed = true;
    for (const cb of closeCbs.slice()) {
      try {
        cb();
      } catch {
      }
    }
  };
  const handleData = (raw) => {
    if (closed) return;
    let bytes = null;
    if (raw instanceof ArrayBuffer) bytes = new Uint8Array(raw);
    else if (ArrayBuffer.isView(raw)) bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    if (!bytes || bytes.byteLength === 0 || bytes.byteLength > mtu) return;
    for (const cb of packetCbs.slice()) {
      try {
        cb(bytes.slice());
      } catch {
      }
    }
  };
  if (typeof ws.addEventListener === "function") {
    ws.addEventListener("message", (ev) => handleData(ev.data));
    ws.addEventListener("close", fireClose);
    ws.addEventListener("error", fireClose);
  } else {
    ws.on("message", (data, isBinary) => {
      if (isBinary) handleData(data);
    });
    ws.on("close", fireClose);
    ws.on("error", fireClose);
  }
  return {
    id: `wifi-ws:${tag}`,
    kind: "wifi-ws",
    mtu,
    send(packet) {
      if (closed || ws.readyState !== 1) return;
      if (packet.byteLength > mtu) throw new RangeError(`wifi-ws packet ${packet.byteLength} exceeds mtu ${mtu}`);
      try {
        ws.send(packet);
      } catch {
      }
    },
    onPacket(cb) {
      packetCbs.push(cb);
    },
    onClose(cb) {
      closeCbs.push(cb);
    },
    close() {
      if (closed) return;
      try {
        ws.close();
      } catch {
      }
      fireClose();
    }
  };
}
async function waitForIceGathering(pc, timeoutMs = RTC_GATHER_TIMEOUT_MS) {
  if (pc.iceGatheringState === "complete") return;
  await new Promise((resolveGather, rejectGather) => {
    const t = setTimeout(() => {
      pc.removeEventListener("icegatheringstatechange", onState);
      rejectGather(new Error("MESH_WIFI_ICE_GATHER_TIMEOUT"));
    }, timeoutMs);
    function onState() {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(t);
        pc.removeEventListener("icegatheringstatechange", onState);
        resolveGather();
      }
    }
    pc.addEventListener("icegatheringstatechange", onState);
  });
}
function createPillarMeshNode({
  identity,
  blePlugin = null,
  maxBleLinks = DEFAULT_BLE_MAX_LINKS,
  authorizedRtcPeers = null,
  permittedOrigins = null,
  createPeerConnectionImpl = createLanPeerConnection,
  env = realEnv(),
  fetchImpl = null,
  WebSocketImpl = null,
  allowLoopbackInTests = false
} = {}) {
  if (!identity?.uuaid || !identity?.publicKeyHex || !identity?.seedHex) {
    throw new Error("MESH_IDENTITY_REQUIRED: Pass a citizen identity to createPillarMeshNode");
  }
  const publicIdentity = Object.freeze({
    uuaid: identity.uuaid,
    publicKeyHex: identity.publicKeyHex
  });
  const privateRef = { uuaid: identity.uuaid, publicKeyHex: identity.publicKeyHex, seedHex: identity.seedHex };
  let transport = null;
  let bleManager = null;
  let activeBlePlugin = null;
  let rtcGuard = null;
  let rtcConnector = null;
  let running = false;
  let bleState = "off";
  const attachedWifiLinks = /* @__PURE__ */ new Map();
  const pendingOfflineOffers = /* @__PURE__ */ new Map();
  const openPcs = /* @__PURE__ */ new Set();
  let airgapBleOnly = false;
  const OFFLINE_OFFER_TTL_MS = 5 * 6e4;
  const ENVELOPE_SEEN_TTL_MS = (ISSUED_AT_MAX_AGE_SEC + ISSUED_AT_MAX_FUTURE_SEC) * 1e3;
  const newPeerConnection = () => {
    const pc = createPeerConnectionImpl();
    openPcs.add(pc);
    return pc;
  };
  const allowedRtcPeers = new Set(Array.isArray(authorizedRtcPeers) ? authorizedRtcPeers : []);
  const receivedMessages = [];
  const seenEnvelopeIds = new SeenSet({
    capacity: 4096,
    ttlMs: ENVELOPE_SEEN_TTL_MS,
    now: () => env.now()
  });
  const inFlightEnvelopeIds = /* @__PURE__ */ new Set();
  const messageListeners = /* @__PURE__ */ new Set();
  const MAX_RECEIVED_BUFFER = 512;
  function pruneExpiredOfflineOffers() {
    const nowMs = env.now();
    for (const [sid, entry] of pendingOfflineOffers) {
      if (nowMs - entry.createdAt > OFFLINE_OFFER_TTL_MS) {
        pendingOfflineOffers.delete(sid);
        try {
          entry.pc.close();
        } catch {
        }
      }
    }
  }
  function ensureStarted() {
    if (!running || !transport) {
      throw new Error("MESH_NOT_RUNNING: Call await mesh.start() before using Bluetooth or Wi-Fi mesh links");
    }
  }
  function isEnvelopeCreatedAtFresh(createdAt) {
    if (createdAt === void 0 || createdAt === null || createdAt === "") return true;
    const ts = typeof createdAt === "number" ? createdAt : Date.parse(String(createdAt));
    if (!Number.isFinite(ts)) return false;
    const nowMs = env.now();
    if (nowMs - ts > ISSUED_AT_MAX_AGE_SEC * 1e3) return false;
    if (ts - nowMs > ISSUED_AT_MAX_FUTURE_SEC * 1e3) return false;
    return true;
  }
  async function onInboundMeshEnvelope(envelope, ctx) {
    const envId = typeof envelope?.id === "string" ? envelope.id : "";
    if (!envId || seenEnvelopeIds.has(envId) || inFlightEnvelopeIds.has(envId)) return;
    if (!isEnvelopeCreatedAtFresh(envelope.createdAt)) return;
    inFlightEnvelopeIds.add(envId);
    try {
      const opened = await decryptDetailed(privateRef, envelope);
      seenEnvelopeIds.add(envId);
      if (opened.payload && typeof opened.payload === "object" && "_rtc" in opened.payload && rtcConnector) {
        await rtcConnector.handle(opened.payload, { from: envelope.sender });
        return;
      }
      const sanitized = sanitizeInboundAgentMessage(envelope, opened.payload, {
        carrier: `mesh:${ctx.via}`,
        seq: null
      });
      sanitized.meshFrameKey = ctx.key;
      receivedMessages.push(sanitized);
      if (receivedMessages.length > MAX_RECEIVED_BUFFER) {
        receivedMessages.shift();
      }
      for (const cb of Array.from(messageListeners)) {
        try {
          cb(sanitized);
        } catch {
        }
      }
    } catch {
    } finally {
      inFlightEnvelopeIds.delete(envId);
    }
  }
  async function start({
    bluetooth = true,
    rtcSignalingSend = null
  } = {}) {
    if (running && transport) return status();
    transport = new MeshTransport({
      env,
      identity: publicIdentity,
      openSealed: (enc, opts2) => openPayload(privateRef.seedHex, enc, opts2)
    });
    transport.subscribe((envelope, ctx) => {
      void onInboundMeshEnvelope(envelope, ctx);
    });
    running = true;
    if (bluetooth) {
      activeBlePlugin = blePlugin ?? detectCapacitorPillarBle() ?? (isWebBluetoothSupported() ? createWebBluetoothBlePlugin() : null);
      if (activeBlePlugin) {
        bleManager = new BleLinkManager({
          plugin: activeBlePlugin,
          router: transport.router,
          env,
          serviceUuid: MESH_SERVICE_UUID,
          characteristicUuid: MESH_CHARACTERISTIC_UUID,
          maxLinks: maxBleLinks
        });
        bleManager.onState((st) => {
          bleState = st;
        });
        const res = await bleManager.start();
        bleState = res.state;
      } else {
        bleState = "unsupported";
      }
    } else {
      bleState = "off";
    }
    if (typeof rtcSignalingSend === "function" && (isWebRtcLanSupported() || createPeerConnectionImpl !== createLanPeerConnection)) {
      rtcGuard = new RtcSignalGuard({
        env,
        isAuthorizedCounterpart: (uuaid) => allowedRtcPeers.has(uuaid)
      });
      rtcConnector = new RtcConnector({
        env,
        router: transport.router,
        guard: rtcGuard,
        createPeerConnection: createPeerConnectionImpl,
        send: rtcSignalingSend
      });
    }
    return status();
  }
  async function stop() {
    running = false;
    bleState = "off";
    for (const [, entry] of pendingOfflineOffers) {
      try {
        (entry?.pc ?? entry).close();
      } catch {
      }
    }
    pendingOfflineOffers.clear();
    for (const pc of openPcs) {
      try {
        pc.close();
      } catch {
      }
    }
    openPcs.clear();
    for (const [, link] of attachedWifiLinks) {
      try {
        link.close();
      } catch {
      }
    }
    attachedWifiLinks.clear();
    if (rtcConnector) {
      try {
        rtcConnector.stop();
      } catch {
      }
      rtcConnector = null;
      rtcGuard = null;
    }
    if (bleManager) {
      try {
        await bleManager.stop();
      } catch {
      }
      bleManager = null;
    }
    activeBlePlugin = null;
    if (transport) {
      try {
        transport.close();
      } catch {
      }
      transport = null;
    }
    return status();
  }
  async function connectWebBluetoothPeer(opts2 = {}) {
    if (!running) await start({ bluetooth: true });
    if (!activeBlePlugin || typeof activeBlePlugin.connectPeer !== "function") {
      throw new Error(
        "WEB_BLUETOOTH_NOT_ACTIVE: Native Capacitor BLE scans automatically; Web Bluetooth manual pairing requires a Web Bluetooth browser"
      );
    }
    return activeBlePlugin.connectPeer(opts2);
  }
  function attachCustomLink(link) {
    ensureStarted();
    if (airgapBleOnly && !String(link?.kind ?? "").startsWith("ble")) {
      throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Cannot attach non-Bluetooth link during BLE-only airgap drill");
    }
    transport.router.attach(link);
    attachedWifiLinks.set(link.id, link);
    link.onClose(() => {
      attachedWifiLinks.delete(link.id);
    });
    return { ok: true, linkId: link.id, kind: link.kind, mtu: link.mtu };
  }
  async function connectWifiHub(hubOriginOrWsUrl = null, opts2 = {}) {
    if (airgapBleOnly) {
      throw new Error("FIRST_CONTACT_AIRGAP_VIOLATION: Cannot open Wi-Fi hub link during BLE-only airgap drill");
    }
    if (!running) await start({ bluetooth: false });
    const myTransport = transport;
    const effectiveFetch = fetchImpl ?? (typeof globalThis.fetch === "function" ? (...a) => globalThis.fetch(...a) : void 0);
    const effectiveWS = WebSocketImpl ?? globalThis.WebSocket;
    const target = hubOriginOrWsUrl ?? (typeof globalThis.location?.origin === "string" ? globalThis.location.origin : "http://127.0.0.1:8788");
    const link = target.startsWith("ws://") || target.startsWith("wss://") ? await createWebSocketMeshLink({
      ...opts2,
      wsUrl: target,
      WebSocketImpl: effectiveWS,
      permittedOrigins,
      allowLoopbackInTests
    }) : await createHttpRelayMeshLink({
      ...opts2,
      hubOrigin: target,
      fetchImpl: effectiveFetch,
      permittedOrigins,
      allowLoopbackInTests
    });
    if (!running || transport !== myTransport) {
      link.close();
      throw new Error("MESH_STOPPED: the mesh was stopped while the hub link was opening");
    }
    return attachCustomLink(link);
  }
  function authorizeRtcPeer(uuaid) {
    allowedRtcPeers.add(String(uuaid).trim().toLowerCase());
  }
  async function connectWifiRtcPeer(counterpartUuaid) {
    ensureStarted();
    if (!rtcConnector) {
      throw new Error("MESH_RTC_CONNECTOR_NOT_CONFIGURED: Pass rtcSignalingSend to mesh.start() or use createOfflineWifiOffer()");
    }
    authorizeRtcPeer(counterpartUuaid);
    return rtcConnector.connect(counterpartUuaid);
  }
  async function handleRtcSignal(fromUuaid, payload) {
    ensureStarted();
    if (!rtcConnector) return { ok: false, reason: "mesh_rtc_off" };
    return rtcConnector.handle(payload, { from: fromUuaid });
  }
  async function createOfflineWifiOffer() {
    if (!running) await start({ bluetooth: false });
    const pc = newPeerConnection();
    try {
      const ch = pc.createDataChannel(RTC_CHANNEL_LABEL, { ordered: true });
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await waitForIceGathering(pc);
      const localSdp = pc.localDescription?.sdp ?? "";
      const compact = signalFromSdp(localSdp, "offer");
      const offerCode = encodeSignal(compact);
      const sidBytes = env.random(8);
      let sessionId = "";
      for (const b of sidBytes) sessionId += b.toString(16).padStart(2, "0");
      const rtcLink = createRtcLink(ch, { id: `wifi-rtc:${sessionId}`, mtu: DEFAULT_RTC_MTU });
      rtcLink.onOpen(() => {
        pendingOfflineOffers.delete(sessionId);
        if (running && transport) {
          attachCustomLink(rtcLink);
        } else {
          rtcLink.close();
          pc.close();
        }
      });
      rtcLink.onClose(() => {
        pendingOfflineOffers.delete(sessionId);
        try {
          pc.close();
        } catch {
        }
      });
      pruneExpiredOfflineOffers();
      pendingOfflineOffers.set(sessionId, { pc, createdAt: env.now() });
      return { ok: true, sessionId, offerCode };
    } catch (err) {
      try {
        pc.close();
      } catch {
      }
      throw err;
    }
  }
  async function acceptOfflineWifiOffer(offerCode) {
    if (!running) await start({ bluetooth: false });
    const parsedOffer = decodeSignal(String(offerCode).trim());
    if (parsedOffer.role !== "offer") throw new Error("MESH_WIFI_OFFER_EXPECTED: Provided signal is not an offer");
    const pc = newPeerConnection();
    try {
      const sidBytes = env.random(8);
      let sessionId = "";
      for (const b of sidBytes) sessionId += b.toString(16).padStart(2, "0");
      pc.addEventListener("datachannel", (ev) => {
        const ch = ev?.channel;
        if (!ch) return;
        const rtcLink = createRtcLink(ch, { id: `wifi-rtc:${sessionId}`, mtu: DEFAULT_RTC_MTU });
        rtcLink.onOpen(() => {
          if (running && transport) attachCustomLink(rtcLink);
          else {
            rtcLink.close();
            pc.close();
          }
        });
        rtcLink.onClose(() => {
          try {
            pc.close();
          } catch {
          }
        });
      });
      await pc.setRemoteDescription({ type: "offer", sdp: sdpFromSignal(parsedOffer) });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitForIceGathering(pc);
      const compactAnswer = signalFromSdp(pc.localDescription?.sdp ?? "", "answer");
      return { ok: true, sessionId, answerCode: encodeSignal(compactAnswer) };
    } catch (err) {
      try {
        pc.close();
      } catch {
      }
      throw err;
    }
  }
  async function completeOfflineWifiAnswer(sessionId, answerCode) {
    ensureStarted();
    pruneExpiredOfflineOffers();
    const entry = pendingOfflineOffers.get(sessionId);
    const pc = entry?.pc ?? null;
    if (!pc) throw new Error(`MESH_WIFI_SESSION_NOT_FOUND: Unknown or expired offline Wi-Fi offer session '${sessionId}'`);
    const parsedAnswer = decodeSignal(String(answerCode).trim());
    if (parsedAnswer.role !== "answer") throw new Error("MESH_WIFI_ANSWER_EXPECTED: Provided signal is not an answer");
    await pc.setRemoteDescription({ type: "answer", sdp: sdpFromSignal(parsedAnswer) });
    return { ok: true, sessionId };
  }
  async function deliverEnvelope(envelope, recipientPublicKeyHex, { ttl } = {}) {
    ensureStarted();
    const bind = verifyAgentNetTransportKey(envelope.recipient, recipientPublicKeyHex);
    if (!bind.ok) {
      throw new Error(`MESH_RECIPIENT_KEY_MISMATCH: ${bind.reason}`);
    }
    return transport.deliver(envelope, bind.publicKeyHex, { ttl });
  }
  async function send({
    to,
    toPublicKey,
    kind = "message",
    body,
    threadId = null,
    inReplyTo = null,
    ttl
  }) {
    ensureStarted();
    const bind = verifyAgentNetTransportKey(to, toPublicKey);
    if (!bind.ok) {
      throw new Error(`MESH_RECIPIENT_KEY_MISMATCH: Provide a verified recipient public key for offline mesh delivery (${bind.reason})`);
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
      identity: privateRef,
      recipient: to,
      recipientPublicKey: bind.publicKeyHex,
      kind,
      payload
    });
    const outcome = await transport.deliver(envelope, bind.publicKeyHex, { ttl });
    return {
      ok: outcome.ok,
      via: "mesh",
      envelopeId: envelope.id,
      recipient: to,
      establishedLinks: outcome.links ?? 0,
      frameDedupeKey: outcome.key ?? null,
      carriedInCourier: outcome.ok,
      error: outcome.error ?? null
    };
  }
  function drainInbox({ clear = false } = {}) {
    const copy = receivedMessages.slice();
    if (clear) {
      receivedMessages.length = 0;
    }
    return { ok: true, via: "mesh", messages: copy };
  }
  function onMessage(cb) {
    messageListeners.add(cb);
    return () => messageListeners.delete(cb);
  }
  function status() {
    const links = transport ? transport.router.linkInfo() : [];
    const established = links.filter((l) => l.established);
    const routerStats = transport ? transport.router.stats() : null;
    const transportStats = transport ? transport.stats() : null;
    const bleStats = bleManager ? bleManager.stats() : null;
    return {
      running,
      protocol: `pillar-mesh/${MESH_PROTOCOL_VERSION}`,
      uuaid: publicIdentity.uuaid,
      bluetooth: {
        state: bleState,
        serviceUuid: MESH_SERVICE_UUID,
        characteristicUuid: MESH_CHARACTERISTIC_UUID,
        links: bleStats?.links ?? 0,
        stats: bleStats
      },
      wifi: {
        attachedLinks: attachedWifiLinks.size,
        pendingOfflineOffers: pendingOfflineOffers.size,
        rtcStats: rtcConnector ? rtcConnector.stats() : null
      },
      links: {
        total: links.length,
        established: established.length,
        details: links
      },
      inboxBuffered: receivedMessages.length,
      transportStats,
      routerStats
    };
  }
  function setAirgapBleOnly(enabled) {
    airgapBleOnly = Boolean(enabled);
  }
  return Object.freeze({
    get router() {
      return transport ? transport.router : null;
    },
    get transport() {
      return transport;
    },
    start,
    stop,
    status,
    setAirgapBleOnly,
    connectWebBluetoothPeer,
    connectWifiHub,
    connectWifiRtcPeer,
    handleRtcSignal,
    authorizeRtcPeer,
    createOfflineWifiOffer,
    acceptOfflineWifiOffer,
    completeOfflineWifiAnswer,
    attachCustomLink,
    deliverEnvelope,
    send,
    inbox: drainInbox,
    onMessage
  });
}

// src/browser.mjs
var BROWSER_VAULT_DOMAIN = "pillar-os/browser-home-vault/1";
var BROWSER_CONSENT_DOMAIN = "pillar-os/browser-consent/1";
var BROWSER_PBKDF2_ITERATIONS = 6e5;
var BROWSER_HKDF_INFO = utf8ToBytes("pillar-os-browser-vault-aes256gcm-v1");
var BROWSER_RUN_MODE_BOUNDARY = Object.freeze({
  readOnlyRootfs: "browser origin sandbox (enforce static HTTPS hosting + Subresource Integrity / CSP 'self')",
  encryptedHome: "session RAM-only by default, or WebCrypto PBKDF2-SHA256 (600,000 iter) + HKDF-SHA256 + AES-256-GCM in IndexedDB (never raw localStorage; same-origin XSS or hostile browser extensions remain in-scope threats)",
  outboundNetworkFilter: "CSP connect-src + URL origin allowlist (https://agentnet.chat, https://api.uuaid.org, https://pillar*.uuaid.org; credentials:omit, redirect:error)",
  leasedJobSandbox: "REFUSED (BOUNDARY_UNAVAILABLE) \u2014 browser tabs lack Linux cgroup v2 + namespace isolation"
});
var legacyReadingWrites = /* @__PURE__ */ new Map();
async function withLegacyReadingLock(key2, action) {
  const locks = globalThis.navigator?.locks;
  if (typeof locks?.request === "function") return locks.request(key2, { mode: "exclusive" }, action);
  const prior = legacyReadingWrites.get(key2) ?? Promise.resolve();
  const current = prior.then(action, action);
  legacyReadingWrites.set(key2, current);
  try {
    return await current;
  } finally {
    if (legacyReadingWrites.get(key2) === current) legacyReadingWrites.delete(key2);
  }
}
function createMemoryKvStore() {
  const map = /* @__PURE__ */ new Map();
  return {
    async get(k) {
      return map.has(k) ? map.get(k) : null;
    },
    async set(k, v) {
      map.set(k, String(v));
    },
    async putReading(key2, previous, next) {
      if (map.get("pillar-os:consent-revoked") || (map.get(key2) ?? null) !== previous) return false;
      map.set(key2, next);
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
    }
  };
}
function createIndexedDbKvStore({ dbName = "pillar-os-browser-home", storeName = "vault" } = {}) {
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
    async get(key2) {
      const db = await openDb();
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readonly");
          const req = tx.objectStore(storeName).get(key2);
          req.onsuccess = () => resolve(req.result ?? null);
          req.onerror = () => reject(req.error);
        });
      } finally {
        db.close();
      }
    },
    async set(key2, val) {
      const db = await openDb();
      try {
        await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).put(String(val), key2);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
    /** `add` fails with `ConstraintError` when the key already exists so only one tab stores the first vault. */
    async setIfAbsent(key2, val) {
      const db = await openDb();
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          const req = tx.objectStore(storeName).add(String(val), key2);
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
    async putReading(key2, previous, next) {
      const db = await openDb();
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          const kv = tx.objectStore(storeName);
          const current = kv.get(key2);
          const revoked = kv.get("pillar-os:consent-revoked");
          let saved = false;
          revoked.onsuccess = () => {
            if (!revoked.result && (current.result ?? null) === previous) {
              kv.put(next, key2);
              saved = true;
            }
          };
          tx.oncomplete = () => resolve(saved);
          tx.onerror = () => reject(tx.error ?? new Error("IndexedDB Reading write failed"));
          tx.onabort = () => reject(tx.error ?? new Error("IndexedDB Reading write aborted"));
        });
      } finally {
        db.close();
      }
    },
    async delete(key2) {
      const db = await openDb();
      try {
        await new Promise((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).delete(key2);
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
    }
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
      "BROWSER_SECURE_CONTEXT_REQUIRED: WebCrypto (crypto.subtle) requires HTTPS, localhost/127.0.0.1, or a native Capacitor origin. Plain-HTTP LAN addresses cannot use encrypted browser storage or Pillar Mesh."
    );
  }
  const pbkdfKey = await globalThis.crypto.subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveBits"]);
  const masterBits = await globalThis.crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    pbkdfKey,
    256
  );
  const hkdfBase = await globalThis.crypto.subtle.importKey("raw", masterBits, "HKDF", false, ["deriveKey"]);
  return globalThis.crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: BROWSER_HKDF_INFO },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function sealBrowserVaultRecord(record, passphrase) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const saltHex = bytesToHex(salt);
  const ivHex = bytesToHex(iv);
  const generation = Number.isInteger(record.generation) ? record.generation : 1;
  const aadObj = {
    v: BROWSER_VAULT_DOMAIN,
    generation,
    salt: saltHex,
    uuaid: record.uuaid
  };
  const key2 = await deriveBrowserAesKey(passphrase, salt, BROWSER_PBKDF2_ITERATIONS);
  const pt = utf8ToBytes(JSON.stringify(record));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8ToBytes(jcs(aadObj)), tagLength: 128 },
    key2,
    pt
  );
  return {
    v: BROWSER_VAULT_DOMAIN,
    uuaid: record.uuaid,
    generation,
    iterations: BROWSER_PBKDF2_ITERATIONS,
    salt: saltHex,
    iv: ivHex,
    ct: bytesToHex(new Uint8Array(ctBuf)),
    updatedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}
async function openBrowserVaultRecord(envelope, passphrase) {
  if (!envelope || envelope.v !== BROWSER_VAULT_DOMAIN) {
    throw new Error("BROWSER_VAULT_BAD_FORMAT: Unsupported browser vault envelope");
  }
  const salt = hexToBytes(envelope.salt);
  const iv = hexToBytes(envelope.iv);
  if (salt.byteLength !== 32 || iv.byteLength !== 12) {
    throw new Error("BROWSER_VAULT_BAD_NONCE: Invalid salt or IV length");
  }
  const key2 = await deriveBrowserAesKey(passphrase, salt, envelope.iterations);
  const aadObj = {
    v: envelope.v,
    generation: envelope.generation,
    salt: envelope.salt,
    uuaid: envelope.uuaid
  };
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: utf8ToBytes(jcs(aadObj)), tagLength: 128 },
    key2,
    hexToBytes(envelope.ct)
  );
  return JSON.parse(new TextDecoder("utf-8").decode(new Uint8Array(ptBuf)));
}
function createBrowserConsentDoc({
  appOrigin = typeof globalThis.location?.origin === "string" ? globalThis.location.origin : "https://local.browser",
  storageMode = "session",
  publishesPublicDirectoryListing = false,
  permittedNetworkOrigins = [...DEFAULT_AGENTNET_PERMITTED_ORIGINS],
  allowUnpinnedSystemBuiltinBrain = false,
  ttlMs = 30 * 864e5,
  confirmationText = ""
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
    revoked: false
  };
}
async function wakeBrowserPillarOs({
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
  createPeerConnectionImpl = void 0,
  WebSocketImpl = void 0,
  allowLoopbackInTests = false,
  fetchImpl = globalThis.fetch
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
  const store = kvStore ?? (storageMode === "encrypted-local" ? createIndexedDbKvStore() : createMemoryKvStore());
  const persistedRevoke = await store.get("pillar-os:consent-revoked");
  if (persistedRevoke === "true") {
    throw new Error("CONSENT_REVOKED: This browser home was previously revoked");
  }
  const revokePending = persistedRevoke === "pending";
  if (revokePending) {
    try {
      await forgetStoredWeights({ storageRoot: opfsRoot });
    } catch {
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
        createdAt: (/* @__PURE__ */ new Date()).toISOString()
      };
      const sealed = await sealBrowserVaultRecord(record, passphrase);
      const inserted = typeof store.setIfAbsent === "function" ? await store.setIfAbsent("pillar-os:vault", JSON.stringify(sealed)) : (await store.set("pillar-os:vault", JSON.stringify(sealed)), true);
      if (inserted) {
        identity = fresh;
        vaultRecord = record;
      } else {
        opened = await readVault();
      }
    }
    if (opened) {
      const openedNs = opened.namespace ?? (typeof opened.uuaid === "string" && opened.uuaid.startsWith("uuaid:") ? opened.uuaid.split(":")[1] : null) ?? namespace;
      identity = identityFromSeed(hexToBytes(opened.seedHex), {
        namespace: openedNs,
        objectType: "agent"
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
        lastWokenAt: (/* @__PURE__ */ new Date()).toISOString()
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
    fetchImpl
  });
  const rawMesh = createPillarMeshNode({
    identity,
    blePlugin,
    permittedOrigins: consent.permittedNetworkOrigins,
    fetchImpl,
    allowLoopbackInTests,
    ...createPeerConnectionImpl ? { createPeerConnectionImpl } : {},
    ...WebSocketImpl ? { WebSocketImpl } : {}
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
      assertActive().catch(() => {
      });
    }, 1e3);
    revokeWatch.unref?.();
  }
  let browserVaultOpChain = Promise.resolve();
  function withBrowserVaultLock(fn) {
    const op = browserVaultOpChain.then(fn);
    browserVaultOpChain = op.catch(() => {
    });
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
        "BROWSER_SECURE_CONTEXT_REQUIRED: Pillar Mesh requires WebCrypto (crypto.subtle) over HTTPS, localhost/127.0.0.1, or a native Capacitor origin."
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
    start: async (opts2) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      const st = await rawMesh.start(opts2);
      watchRevoke();
      return st;
    },
    connectWebBluetoothPeer: async (opts2) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      watchRevokeSoon();
      return rawMesh.connectWebBluetoothPeer(opts2);
    },
    connectWifiHub: async (target, opts2) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      watchRevokeSoon();
      return rawMesh.connectWifiHub(target, opts2);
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
    deliverEnvelope: async (env, pub, opts2) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      return rawMesh.deliverEnvelope(env, pub, opts2);
    },
    send: async (opts2) => {
      await assertActive();
      assertBrowserWebCryptoForMesh();
      return rawMesh.send(opts2);
    }
  });
  const agentnet = Object.freeze({
    origin: miniBrowser.origin,
    carriers: miniBrowser.carriers,
    browse: async (urlOrPath, opts2) => {
      await assertActive();
      return miniBrowser.browse(urlOrPath, opts2);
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
    search: async (opts2) => {
      await assertActive();
      return miniBrowser.search(opts2);
    },
    resolve: async (opts2) => {
      await assertActive();
      return miniBrowser.resolve(opts2);
    },
    send: async (opts2 = {}) => {
      await assertActive();
      let meshRes = null;
      const onSealed = async (envelope, publicKeyHex2) => {
        if (!rawMesh.status().running) return;
        try {
          const out = await rawMesh.deliverEnvelope(envelope, publicKeyHex2);
          meshRes = {
            ok: out.ok,
            via: "mesh",
            envelopeId: envelope.id,
            recipient: opts2.to,
            establishedLinks: out.links ?? 0,
            frameDedupeKey: out.key ?? null,
            carriedInCourier: out.ok,
            error: out.error ?? null
          };
        } catch (err) {
          meshRes = { ok: false, via: "mesh", error: err?.message ?? String(err) };
        }
      };
      try {
        const carrierRes = await miniBrowser.send({ ...opts2, identity, onSealed });
        return { ...carrierRes, mesh: meshRes };
      } catch (carrierErr) {
        if (meshRes?.ok) {
          return {
            ok: true,
            envelopeId: meshRes.envelopeId,
            recipient: opts2.to,
            carrier: "mesh",
            via: "mesh",
            seq: null,
            sha: meshRes.frameDedupeKey,
            mesh: meshRes,
            carrierOfflineReason: carrierErr?.message ?? String(carrierErr)
          };
        }
        throw carrierErr;
      }
    },
    inbox: async (opts2 = {}) => {
      await assertActive();
      const meshMessages = rawMesh.status().running ? rawMesh.inbox().messages : [];
      try {
        const carrierInbox = await miniBrowser.inbox({ ...opts2, identity });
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
            nextSeq: opts2.since ?? 0,
            messages: meshMessages,
            meshCount: meshMessages.length,
            droppedCount: 0,
            dropped: [],
            carrierOfflineReason: carrierErr?.message ?? String(carrierErr)
          };
        }
        throw carrierErr;
      }
    },
    publishListing: async (opts2 = {}) => {
      await assertActive();
      const vis = opts2.visibility ?? "public";
      if (vis !== "removed" && storageMode === "session") {
        throw new Error(
          "LISTING_NEEDS_SAVED_KEY: a session home loses its key when the tab closes, so its listing could never be removed; use encrypted-local"
        );
      }
      if (vis !== "removed") await noteListing(true);
      const res = await miniBrowser.publishListing({ ...opts2, identity });
      if (vis === "removed") await noteListing(false);
      return res;
    }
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
    const current = await readVault() ?? vaultRecord;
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
    const current = await readVault() ?? vaultRecord;
    const nextGeneration = (current.generation ?? 1) + 1;
    await writeSealedVaultIfActive({ ...current, generation: nextGeneration, brainOAuthPending: pending });
  }
  function assertPermittedBrowserProviderUrl(targetUrl, allowLocalLoopback = false) {
    assertBrowserSafeOrigin(targetUrl, {
      permittedOrigins: consent.permittedNetworkOrigins,
      allowLoopbackInTests: Boolean(allowLoopbackInTests && allowLocalLoopback)
    });
  }
  const browserProvidersApi = Object.freeze({
    catalog: () => BRAIN_PROVIDER_CATALOG,
    async list() {
      return listProviderProfiles(await withBrowserVaultLock(() => loadBrowserProvidersStore()));
    },
    async add(opts2) {
      return withBrowserVaultLock(async () => {
        const cur = await loadBrowserProvidersStore();
        const { store: updated, redactedProfile } = upsertProviderProfile(cur, opts2);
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
    async startOAuthPkce(opts2) {
      return withBrowserVaultLock(async () => {
        const started = createOAuthPkceSession(opts2);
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
        fetchImpl: guardedFetch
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
          allowLocalLoopback: pending.allowLocalLoopback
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
          updatedAt
        }) => withBrowserVaultLock(async () => {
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
            ...refreshToken ? { refreshToken } : {},
            expiresAt,
            scopes,
            updatedAt
          };
          const saved = await saveBrowserProvidersStore({ ...latest, profiles: nextProfiles });
          return { profileDropped: false, store: saved };
        })
      });
    }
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
    }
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
    previousReading = await store.get(readingKey) ?? null;
    if (previousReading === null) return [];
    const record = await openBrowserVaultRecord(JSON.parse(previousReading), passphrase);
    if (record?.uuaid !== readingKey || !Array.isArray(record.rows) || record.rows.length !== record.generation)
      throw new Error("NEWBORN_HOME_CHANGED");
    return record.rows;
  }
  const learner = createNewbornBrain({
    identity: brainSigner,
    assertActive: checkLearning,
    read: readLearning,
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
        if ((await store.get(readingKey) ?? null) !== previousReading) throw new Error("NEWBORN_HEAD_CHANGED");
        await checkLearning();
        await store.set(readingKey, encoded);
        if (await store.get(readingKey) !== encoded) throw new Error("NEWBORN_HEAD_CHANGED");
      });
    }),
    local: async ({ prompt, context, task }) => {
      if (!brainSlot.describe().verifiedWeights) return null;
      const out = await brainSlot.think({ prompt: context + prompt, task, maxTokens: 192 });
      return { reply: out.reply, model: out.model };
    },
    requestLease: (opts2) => leaseBrainOverMesh({ ...opts2, mesh, requesterIdentity: brainSigner })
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
    async firstThought(opts2 = {}) {
      await assertActive();
      return signBirth({
        prompt: opts2.prompt,
        make: !brainSlot.describe().filled ? null : ({ prompt }) => brainSlot.signFirstThought({
          ...opts2,
          prompt,
          identity: brainSigner,
          allowUnpinnedSystemBuiltinBrain: Boolean(
            consent.allowUnpinnedSystemBuiltinBrain === true && opts2.allowUnpinnedSystemBuiltinBrain !== false
          )
        })
      });
    },
    async configureLeaseServer({
      allowLessees = [],
      enabled = false,
      perPeerPerMinute = 6,
      maxLifeMs = 12e4,
      maxTokens = 512,
      recordReciprocity = false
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
        onIssued: recordReciprocity ? (exchange) => recordExchange("served", exchange) : null,
        allowLessees,
        enabled,
        perPeerPerMinute,
        maxLifeMs,
        maxTokens
      });
      return brainLeaseServer.stats();
    },
    async leaseFromPeer({ to, toPublicKey = null, prompt, task = "first-thought", maxTokens = 128, timeoutMs = 3e4 }) {
      await assertActive();
      return leaseBrainOverMesh({
        mesh,
        requesterIdentity: brainSigner,
        to,
        toPublicKey,
        prompt,
        task,
        maxTokens,
        timeoutMs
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
    }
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
    } catch {
    }
    let weightsWiped = false;
    try {
      weightsWiped = Boolean(await forgetStoredWeights({ storageRoot: opfsRoot }));
    } catch {
      weightsWiped = false;
    }
    return withBrowserVaultLock(async () => {
      if (!identity) throw new Error("CONSENT_REVOKED: this browser home was already revoked");
      if (await store.get("pillar-os:consent-revoked") !== "true") {
        await store.set("pillar-os:consent-revoked", "pending");
      }
      const listed = hasDirectoryListing || Boolean((await readVault())?.hasDirectoryListing);
      const shouldWithdraw = withdrawPublicListing === true || withdrawPublicListing !== false && listed;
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
        reason: withdrawError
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
    async runBleFirstContactPeer({ hostCode, trustedReleaseKeys = null, pairBluetooth = true, timeoutMs = 45e3 } = {}) {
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
          return signBytes(identity.seedHex.toLowerCase(), utf8ToBytes(`${domain}
${jcs(body)}`));
        }
      });
    },
    executeLeasedSegmentJob() {
      throw new Error(
        "BOUNDARY_UNAVAILABLE: Leased segment jobs require Linux cgroup v2 + namespaces ('pillar-os boot'); browser mode runs identity, encrypted vault, and agentnet.chat transport only."
      );
    },
    revoke
  });
}
export {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  ALLOWED_BRAIN_SIGN_DOMAINS,
  ALLOWED_FIRST_THOUGHT_MODES,
  ALLOWED_VOICE_ONLY_TASKS,
  APPROVED_JUDGE_MODEL_SHA256S,
  BRAIN_LEASE_RECEIPT_DOMAIN,
  BRAIN_LEASE_REQUEST_DOMAIN,
  BRAIN_MANIFEST_SCHEMA,
  BRAIN_OAUTH_PENDING_DOMAIN,
  BRAIN_PROVIDERS_STORE_DOMAIN,
  BRAIN_PROVIDER_CATALOG,
  BRAIN_SLOT_PROTOCOL,
  BROWSER_CONSENT_DOMAIN,
  BROWSER_CSP_CONNECT_SRC,
  BROWSER_PBKDF2_ITERATIONS,
  BROWSER_RECOMMENDED_CSP,
  BROWSER_RUN_MODE_BOUNDARY,
  BROWSER_VAULT_DOMAIN,
  BROWSER_WASM_BRAIN_CSP,
  CARRIERS,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  DEFAULT_OAUTH_PENDING_TTL_MS,
  FIRST_CONTACT_HOST_CODE_PREFIX,
  FIRST_CONTACT_LOG_DOMAIN,
  FIRST_THOUGHT_DOMAIN,
  FLOOR_JUDGE_BRAIN_ROLE,
  MAX_BRAIN_LEASE_CLOCK_SKEW_MS,
  MAX_BRAIN_LEASE_LIFE_MS,
  MAX_BRAIN_LEASE_OUTPUT_BYTES,
  MAX_BRAIN_LEASE_PROMPT_BYTES,
  MAX_BRAIN_LEASE_RATE_PEERS,
  MAX_BRAIN_LEASE_SEEN_IDS,
  MAX_BRAIN_LEASE_TOKENS,
  MAX_PROVIDER_PROFILES,
  MESH_CHARACTERISTIC_UUID,
  MESH_MEMORY_CONTRACT,
  MESH_PROTOCOL_VERSION,
  MESH_SERVICE_UUID,
  PEER_JOB_RECEIPT_DOMAIN,
  READING_ENTRY_DOMAIN,
  SECRET_LEAK_PATTERNS,
  VOICE_ONLY_BRAIN_ROLE,
  WIFI_MESH_HTTP_PATH,
  WIFI_MESH_MULTICAST_GROUP,
  WIFI_MESH_UDP_PORT,
  assertBrainCanJudge,
  assertBrainManifest,
  assertPromptSafeForExternalProvider,
  collectVaultCredentialStrings,
  consultFrontierBrain,
  consultProviderLadder,
  createAgentNetMiniBrowser,
  createBrainLeaseRequest,
  createBrainLeaseServer,
  createBrowserBrainSlot,
  createBrowserConsentDoc,
  createBuiltInBackend,
  createEmptyBrainProvidersStore,
  createIndexedDbKvStore,
  createLocalFloorBrain,
  createMemoryKvStore,
  createMemoryLinkPair,
  createOAuthPkceSession,
  createOAuthRefreshCoordinator,
  createPillarMeshNode,
  createReadingBoard,
  createSignedFirstThought,
  createSignedReadingEntry,
  createWllamaFloorBackend,
  derivePeerReportedHostCount,
  deriveVerifiedHostCount,
  detectDeviceMeshCapabilities,
  detectPeerRuntimeInfo,
  exchangeOAuthPkceCode,
  extractPinnedModelSha256,
  extractStrippedAgentPage,
  fillOrLeaseBrainAndSignFirstThought,
  forgetStoredWeights,
  formatDomainSigningBytes,
  formatFirstContactHostCode,
  formatPinnedBrainModelId,
  fulfillBrainLeaseSegment,
  inspectVerifiedBrowserBackend,
  inspectVerifiedWeightsFile,
  isApprovedJudgeModelId,
  isDecisionBrainTask,
  isVoiceOnlyModelId,
  isVoiceOnlyTaskAllowed,
  leaseBrainOverMesh,
  listProviderProfiles,
  normalizeBrainProvidersStore,
  obtainVerifiedWeights,
  openBrowserVaultRecord,
  parseFirstContactHostCode,
  parseOAuthCallbackInput,
  pollOAuthDeviceToken,
  probeBuiltInModel,
  redactProviderProfile,
  refreshOAuthProfileIfNeeded,
  removeProviderProfile,
  resolveBrainCapability,
  resolveSafeWeightsUrl,
  runFirstContactBlePeerSession,
  sanitizeInboundAgentMessage,
  sealBrowserVaultRecord,
  sha256Bytes,
  sortProviderProfiles,
  startOAuthDeviceFlow,
  stripThinking,
  upsertProviderProfile,
  validateOAuthFlowUrl,
  validateProviderBaseUrl,
  verifyAgentNetTransportKey,
  verifyBrainLeaseReceipt,
  verifyBrainLeaseRequest,
  verifyFirstContactLogPortable,
  verifyFirstThought,
  verifyPortableDomainDoc,
  verifyPortableVirginBundle,
  verifyReadingEntry,
  wakeBrowserPillarOs
};
