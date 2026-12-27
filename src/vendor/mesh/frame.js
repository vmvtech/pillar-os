/**
 * Frame codec — `pillar-mesh/1` (plan §3.1, §3.2).
 *
 * A frame is the unit of routing: it keeps its `frameId` across hops and only
 * its `ttl` is rewritten by relays. Every encoded frame is exactly one bucket
 * long (256 … 16384 bytes) so a radio bystander learns a size class, not a
 * size. Decoding is strict: anything outside the v1 grammar throws a typed
 * `MeshDecodeError`, because a relay that is lenient about what it forwards
 * becomes an amplifier for whatever it was lenient about.
 *
 * All integers are big-endian.
 *
 *   off  size  field
 *   0    1     version (0x01)
 *   1    1     type
 *   2    1     ttl (1..7 on the wire)
 *   3    1     flags (must be 0 in v1)
 *   4    16    frameId
 *   20   4     issuedAt (uint32 unix seconds)
 *   24   2     bodyLength
 *   26   n     body
 *   26+n p     zero padding up to the bucket
 */
import { sha256 } from "@noble/hashes/sha2.js";
/** Wire version carried in byte 0. */
export const FRAME_VERSION = 1;
/** Bytes before the body. */
export const HEADER = 26;
/** Allowed total frame lengths. The encoder pads to the smallest one that fits. */
export const BUCKETS = Object.freeze([256, 512, 1024, 2048, 4096, 8192, 16384]);
/** Largest ttl a frame may carry. A frame originated with ttl T reaches nodes up to T hops away. */
export const MAX_TTL = 7;
/** Largest body that travels on the mesh (largest bucket minus the header). */
export const MAX_BODY = 16358;
/** Frames issued further than this into the future are dropped (clock-skew allowance). */
export const ISSUED_AT_MAX_FUTURE_SEC = 300;
/** Frames older than this are dropped. Also the courier's default age limit, so the two agree. */
export const ISSUED_AT_MAX_AGE_SEC = 86400;
/** Bytes of `frameId`. */
export const FRAME_ID_BYTES = 16;
/** Bytes of a full dedupe key. INVENTORY/WANT carry only the first 8. */
export const DEDUPE_KEY_BYTES = 16;
/**
 * Frame types (plan §3.2). A const object rather than a TS `enum` so the
 * emitted JS is a plain frozen table and the type is erasable under
 * `isolatedModules`.
 */
export const FrameType = Object.freeze({
    Direct: 0x01,
    Announce: 0x02,
    Inventory: 0x03,
    Want: 0x04,
    Drop: 0x05,
    Hello: 0x06,
});
const KNOWN_TYPES = new Set(Object.values(FrameType));
/** Thrown by `decodeFrame`. Callers branch on `code`, never on the message text. */
export class MeshDecodeError extends Error {
    code;
    constructor(code, detail) {
        super(`pillar-mesh decode: ${code}: ${detail}`);
        this.name = "MeshDecodeError";
        this.code = code;
    }
}
/** True for the six v1 frame types. */
export function isFrameType(type) {
    return KNOWN_TYPES.has(type);
}
/**
 * INVENTORY, WANT and HELLO describe one link, not the mesh. They are
 * handled by the receiving router and never relayed, stored in the courier
 * or entered in the seen-set (plan §3.4.1).
 */
export function isLinkLocal(type) {
    return type === FrameType.Inventory || type === FrameType.Want || type === FrameType.Hello;
}
/** Smallest bucket that holds `frameLength` bytes, or null when none does. */
export function bucketFor(frameLength) {
    for (const b of BUCKETS) {
        if (frameLength <= b)
            return b;
    }
    return null;
}
function assertByte(name, v) {
    if (!Number.isInteger(v) || v < 0 || v > 0xff) {
        throw new RangeError(`encodeFrame: ${name} must be an integer 0..255, got ${v}`);
    }
}
/**
 * Encode a frame, zero-padded to the smallest bucket that fits.
 *
 * Only structural limits are enforced here (field widths, body size). The
 * semantic rules (ttl range, flags, issuedAt window) are the decoder's job,
 * which keeps the encoder usable for building rejection fixtures.
 */
export function encodeFrame(f) {
    assertByte("version", f.version);
    assertByte("type", f.type);
    assertByte("ttl", f.ttl);
    assertByte("flags", f.flags);
    if (!(f.frameId instanceof Uint8Array) || f.frameId.length !== FRAME_ID_BYTES) {
        throw new RangeError(`encodeFrame: frameId must be ${FRAME_ID_BYTES} bytes`);
    }
    if (!Number.isInteger(f.issuedAt) || f.issuedAt < 0 || f.issuedAt > 0xffffffff) {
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
/**
 * Decode and validate one frame. Throws `MeshDecodeError` on any violation.
 * The returned `frameId` and `body` are copies, so the caller's packet buffer
 * can be reused or mutated without corrupting a frame held in the courier.
 */
export function decodeFrame(bytes, opts) {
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
    const nowSec = opts.nowSec;
    if (issuedAt > nowSec + ISSUED_AT_MAX_FUTURE_SEC) {
        throw new MeshDecodeError("issued_in_future", `issuedAt ${issuedAt} > now ${nowSec} + ${ISSUED_AT_MAX_FUTURE_SEC}`);
    }
    if (issuedAt < nowSec - ISSUED_AT_MAX_AGE_SEC) {
        throw new MeshDecodeError("issued_too_old", `issuedAt ${issuedAt} < now ${nowSec} - ${ISSUED_AT_MAX_AGE_SEC}`);
    }
    return {
        version: bytes[0],
        type,
        ttl,
        flags,
        frameId: bytes.slice(4, 20),
        issuedAt,
        body: bytes.slice(HEADER, bodyEnd),
    };
}
/**
 * A fresh frameId and issuedAt for a frame about to be originated. P1b seals
 * the envelope with an AAD that binds both, so it needs them before the body
 * exists: `params = newFrameParams(env); body = seal(..., params);
 * router.originate(type, body, { ...params })`.
 */
export function newFrameParams(env) {
    return { frameId: env.random(FRAME_ID_BYTES), issuedAt: Math.floor(env.now() / 1000) };
}
/**
 * dedupeKey = SHA-256(type ‖ frameId ‖ bodyLength(u16 BE) ‖ body)[0..16).
 *
 * Content-addressed so a forged frame that reuses a genuine frameId gets a
 * different key and cannot pre-empt the genuine one in anyone's seen-set.
 * The ttl is excluded because relays rewrite it; padding is excluded because
 * it is implied by the bucket.
 */
export function dedupeKey(frame) {
    const len = new Uint8Array(2);
    new DataView(len.buffer).setUint16(0, frame.body.length, false);
    const digest = sha256
        .create()
        .update(Uint8Array.of(frame.type))
        .update(frame.frameId)
        .update(len)
        .update(frame.body)
        .digest();
    return digest.slice(0, DEDUPE_KEY_BYTES);
}
