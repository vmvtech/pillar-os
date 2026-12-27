/**
 * DIRECT outer seal (plan §3.2 row 0x01, P1b).
 *
 * Design rule 2 of the plan: no new cryptography. The whole signed Pillar
 * envelope is sealed with pillar-client's `sealPayload` (X25519 + HKDF-SHA256
 * + AES-256-GCM) to the recipient's key, under a mesh-specific AAD, and
 * carried as a binary body `epk(32) ‖ iv(12) ‖ ct` (ct includes the 16-byte
 * GCM tag). A relay sees a size bucket and a timestamp; sender, recipient,
 * kind and signer key are inside the seal.
 *
 * AAD = "uuaid-pillar-mesh/1:" + hex(frameId) + ":" + issuedAt
 *   - Domain separation: the inner seal's AAD is the envelope id
 *     ("env-<base36>-<hex>"), which contains non-hex characters and never
 *     starts with this prefix, so an inner `enc` transplanted into a DIRECT
 *     body can never authenticate, and vice versa.
 *   - frameId binds the ciphertext to its frame, so a relay cannot lift the
 *     body into a new frame (fresh frameId → fresh dedupe key → re-flood).
 *   - issuedAt is bound too (RedTeam condition): the dedupe key does not
 *     cover issuedAt, so without it a relay could re-originate a captured
 *     frame with a fresh issuedAt, keep it inside the decode window long past
 *     24 h, and still have it open.
 */
import { E2E_ALG, sealPayload } from "@uuaid/pillar-client/e2e";
import { bytesToHex, hexToBytes } from "@uuaid/pillar-client/hex";
import { FRAME_ID_BYTES, MAX_BODY } from "./frame.js";
export const MESH_AAD_PREFIX = "uuaid-pillar-mesh/1:";
/** Ephemeral X25519 public key, GCM nonce and GCM tag sizes of the E2E_ALG seal. */
export const DIRECT_EPK_BYTES = 32;
export const DIRECT_IV_BYTES = 12;
export const DIRECT_TAG_BYTES = 16;
/** Smallest body that can hold a seal at all (empty plaintext). */
export const MIN_DIRECT_BODY = DIRECT_EPK_BYTES + DIRECT_IV_BYTES + DIRECT_TAG_BYTES;
/** The AAD for a DIRECT body: see the module comment for why both fields are bound. */
export function meshAad(frameId, issuedAt) {
    return MESH_AAD_PREFIX + bytesToHex(frameId) + ":" + String(issuedAt);
}
/** Thrown by `sealDirect` when the sealed envelope would not fit in one frame. */
export class MeshTooLargeError extends Error {
    bodyLength;
    constructor(bodyLength) {
        super(`pillar-mesh: sealed envelope is ${bodyLength} bytes, over MAX_BODY ${MAX_BODY}`);
        this.name = "MeshTooLargeError";
        this.bodyLength = bodyLength;
    }
}
/**
 * Seal a (signed) envelope to the recipient's Ed25519 public key for a
 * DIRECT frame with the given frameId and issuedAt. Returns the binary body.
 * The caller must originate the frame with exactly these params
 * (`router.originate(FrameType.Direct, body, { ...params })`).
 */
export async function sealDirect(envelope, recipientPublicKeyHex, params) {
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
/**
 * True for an object shaped like a Pillar envelope: string version, id,
 * sender, recipient and kind, and an object transportSignature. Shape only;
 * authentication is the transport's job.
 */
export function isEnvelopeShaped(v) {
    if (v === null || typeof v !== "object" || Array.isArray(v))
        return false;
    const e = v;
    return (typeof e.version === "string" &&
        typeof e.id === "string" &&
        typeof e.sender === "string" &&
        typeof e.recipient === "string" &&
        typeof e.kind === "string" &&
        e.transportSignature !== null &&
        typeof e.transportSignature === "object");
}
/** The Enc a DIRECT body carries (`epk(32) ‖ iv(12) ‖ ct`), or null if it is too short to hold a seal. */
export function directBodyToEnc(body) {
    if (body.length < MIN_DIRECT_BODY)
        return null;
    return {
        alg: E2E_ALG,
        epk: bytesToHex(body.subarray(0, DIRECT_EPK_BYTES)),
        iv: bytesToHex(body.subarray(DIRECT_EPK_BYTES, DIRECT_EPK_BYTES + DIRECT_IV_BYTES)),
        ct: bytesToHex(body.subarray(DIRECT_EPK_BYTES + DIRECT_IV_BYTES)),
    };
}
/**
 * Trial-open a DIRECT body with an injected open capability. Returns the
 * payload (the envelope object) or null on ANY failure: every relay tries
 * every DIRECT frame, and a failed open simply means "not for us". A payload
 * that opens but is not envelope-shaped (sealed junk such as `1` or `{}`) is
 * also null, so it never reaches the router's delivered set.
 */
export async function openDirectWith(openSealed, body, frame) {
    const enc = directBodyToEnc(body);
    if (enc === null)
        return null;
    try {
        const payload = await openSealed(enc, { aad: meshAad(frame.frameId, frame.issuedAt) });
        return isEnvelopeShaped(payload) ? payload : null;
    }
    catch {
        return null;
    }
}
