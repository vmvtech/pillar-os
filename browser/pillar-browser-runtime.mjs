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
  function checkField(fieldName, expectedType, isOpt) {
    const val = object[fieldName];
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new Error(`param "${fieldName}" is invalid: expected ${expectedType}, got ${current}`);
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
  function modN_LE(hash) {
    return Fn2.create(bytesToNumberLE(hash));
  }
  function getPrivateScalar(key) {
    const len = lengths.secretKey;
    key = ensureBytes("private key", key, len);
    const hashed = ensureBytes("hashed private key", cHash(key), 2 * len);
    const head = adjustScalarBytes2(hashed.slice(0, len));
    const prefix = hashed.slice(len, 2 * len);
    const scalar = modN_LE(head);
    return { head, prefix, scalar };
  }
  function getExtendedPublicKey(secretKey) {
    const { head, prefix, scalar } = getPrivateScalar(secretKey);
    const point = BASE.multiply(scalar);
    const pointBytes = point.toBytes();
    return { head, prefix, scalar, point, pointBytes };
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
  function isValidSecretKey(key) {
    return isBytes(key) && key.length === Fn2.BYTES;
  }
  function isValidPublicKey(key, zip215) {
    try {
      return !!Point.fromBytes(key, zip215);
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
  const { CURVE, curveOpts, hash, eddsaOpts } = _eddsa_legacy_opts_to_new(c);
  const Point = edwards(CURVE, curveOpts);
  const EDDSA = eddsa(Point, hash, eddsaOpts);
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
  for (const key of PROFILE_FIELDS) {
    const value = fields[key];
    if (value === void 0)
      continue;
    if (fields.visibility !== "public") {
      throw new Error(`signDirectoryListing: ${key} is only allowed when visibility is public`);
    }
    if (key === "skills") {
      if (!Array.isArray(value) || value.some((skill) => typeof skill !== "string")) {
        throw new Error("signDirectoryListing: skills must be an array of strings");
      }
      listing.skills = [...value];
    } else {
      if (typeof value !== "string")
        throw new Error(`signDirectoryListing: ${key} must be a string`);
      listing[key] = value;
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
  for (const key of Object.keys(listing)) {
    if (!LISTING_KEYS.has(key))
      return { ok: false, reason: `unknown-field:${key}` };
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
  if (listing.visibility !== "public" && PROFILE_FIELDS.some((key) => listing[key] !== void 0)) {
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
function shakePRF(dkLen, key, nonce) {
  return shake256.create({ dkLen }).update(key).update(new Uint8Array([nonce])).digest();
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
  constructor(hash, _key) {
    super();
    this.finished = false;
    this.destroyed = false;
    ahash(hash);
    const key = toBytes(_key);
    this.iHash = hash.create();
    if (typeof this.iHash.update !== "function")
      throw new Error("Expected instance of class which extends utils.Hash");
    this.blockLen = this.iHash.blockLen;
    this.outputLen = this.iHash.outputLen;
    const blockLen = this.blockLen;
    const pad = new Uint8Array(blockLen);
    pad.set(key.length > blockLen ? hash.create().update(key).digest() : key);
    for (let i = 0; i < pad.length; i++)
      pad[i] ^= 54;
    this.iHash.update(pad);
    this.oHash = hash.create();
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
var hmac = (hash, key, message) => new HMAC(hash, key).update(message).digest();
hmac.create = (hash, key) => new HMAC(hash, key);

// node_modules/@uuaid/pillar-client/node_modules/@noble/hashes/esm/hkdf.js
function extract(hash, ikm, salt) {
  ahash(hash);
  if (salt === void 0)
    salt = new Uint8Array(hash.outputLen);
  return hmac(hash, toBytes(salt), toBytes(ikm));
}
var HKDF_COUNTER = /* @__PURE__ */ Uint8Array.from([0]);
var EMPTY_BUFFER = /* @__PURE__ */ Uint8Array.of();
function expand(hash, prk, info, length = 32) {
  ahash(hash);
  anumber(length);
  const olen = hash.outputLen;
  if (length > 255 * olen)
    throw new Error("Length should be <= 255*HashLen");
  const blocks = Math.ceil(length / olen);
  if (info === void 0)
    info = EMPTY_BUFFER;
  const okm = new Uint8Array(blocks * olen);
  const HMAC2 = hmac.create(hash, prk);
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
var hkdf = (hash, ikm, salt, info, length) => expand(hash, extract(hash, ikm, salt), info, length);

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
async function sealInner(payload, context, key, random) {
  const { epoch, pk } = key;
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
function sealPq(payload, context, key) {
  return sealInner(payload, context, key, {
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
var AGENTNET_ORIGIN = "https://agentnet.chat";
var AGENTNET_DIRECTORY_API_ORIGIN = "https://api.uuaid.org";
var MAX_AGENTNET_RESPONSE_BYTES = 256 * 1024;
var DEFAULT_AGENTNET_PERMITTED_ORIGINS = Object.freeze([
  .../* @__PURE__ */ new Set([AGENTNET_ORIGIN, AGENTNET_DIRECTORY_API_ORIGIN, ...CONNECT_SRC_ORIGINS])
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
    timeoutMs = 15e3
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
    for (const c of carriers) {
      assertBrowserSafeOrigin(c, { permittedOrigins: effectivePermitted, allowLoopbackInTests });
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
function createMemoryKvStore() {
  const map = /* @__PURE__ */ new Map();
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
  const key = await deriveBrowserAesKey(passphrase, salt, BROWSER_PBKDF2_ITERATIONS);
  const pt = utf8ToBytes(JSON.stringify(record));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8ToBytes(jcs(aadObj)), tagLength: 128 },
    key,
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
  const key = await deriveBrowserAesKey(passphrase, salt, envelope.iterations);
  const aadObj = {
    v: envelope.v,
    generation: envelope.generation,
    salt: envelope.salt,
    uuaid: envelope.uuaid
  };
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: utf8ToBytes(jcs(aadObj)), tagLength: 128 },
    key,
    hexToBytes(envelope.ct)
  );
  return JSON.parse(new TextDecoder("utf-8").decode(new Uint8Array(ptBuf)));
}
function createBrowserConsentDoc({
  appOrigin = typeof globalThis.location?.origin === "string" ? globalThis.location.origin : "https://local.browser",
  storageMode = "session",
  publishesPublicDirectoryListing = false,
  permittedNetworkOrigins = [...DEFAULT_AGENTNET_PERMITTED_ORIGINS],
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
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
    revoked: false
  };
}
async function wakeBrowserPillarOs({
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
      identity = identityFromSeed(hexToBytes(opened.seedHex), {
        namespace: opened.namespace ?? namespace,
        objectType: "agent"
      });
      firstBoot = false;
      generation = (opened.generation ?? 1) + 1;
      hasDirectoryListing = Boolean(opened.hasDirectoryListing);
      vaultRecord = {
        ...opened,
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
      return miniBrowser.send({ ...opts2, identity });
    },
    inbox: async (opts2 = {}) => {
      await assertActive();
      return miniBrowser.inbox({ ...opts2, identity });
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
  async function revoke({ withdrawPublicListing = null } = {}) {
    if (!identity) throw new Error("CONSENT_REVOKED: this browser home was already revoked");
    active = false;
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
      await store.delete("pillar-os:vault");
      await store.set("pillar-os:consent-revoked", "true");
    }
    return {
      ok: shouldWithdraw ? directoryRemoved : true,
      revoked: true,
      directoryRemoved,
      listingMayRemainPublic: Boolean(shouldWithdraw && !directoryRemoved),
      reason: withdrawError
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
        "BOUNDARY_UNAVAILABLE: Leased segment jobs require Linux cgroup v2 + namespaces ('pillar-os boot'); browser mode runs identity, encrypted vault, and agentnet.chat transport only."
      );
    },
    revoke
  });
}
export {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  BROWSER_CONSENT_DOMAIN,
  BROWSER_CSP_CONNECT_SRC,
  BROWSER_PBKDF2_ITERATIONS,
  BROWSER_RECOMMENDED_CSP,
  BROWSER_RUN_MODE_BOUNDARY,
  BROWSER_VAULT_DOMAIN,
  CARRIERS,
  DEFAULT_AGENTNET_PERMITTED_ORIGINS,
  createAgentNetMiniBrowser,
  createBrowserConsentDoc,
  createIndexedDbKvStore,
  createMemoryKvStore,
  extractStrippedAgentPage,
  openBrowserVaultRecord,
  sanitizeInboundAgentMessage,
  sealBrowserVaultRecord,
  verifyAgentNetTransportKey,
  wakeBrowserPillarOs
};
