/**
 * first-contact-peer.mjs — Zero-`node:*` Portable Two-Device Bluetooth LE First-Contact Peer
 * & Verifier (`pillar-os/first-contact-log/1`).
 *
 * Runs identically in Mobile Chrome (S24 Ultra WebBLE Central), Desktop Chrome, Capacitor,
 * and Node 22+ peers without exposing raw Ed25519 `seedHex` outside the citizen vault closure.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@uuaid/pillar-client/hex";
import { isKeyDerivedUuaid, isStrictEd25519PublicKey, verifyBytes } from "@uuaid/pillar-client/identity";
import { jcs } from "@uuaid/pillar-client/jcs";
import {
  BRAIN_LEASE_REQUEST_DOMAIN,
  createReadingBoard,
  FIRST_THOUGHT_DOMAIN,
   verifyBrainLeaseReceipt,
  verifyFirstThought,
  verifyReadingEntry,
} from "./brain-commons.mjs";
import { base64Decode, base64Encode } from "./vendor/mesh/index.js";

export const FIRST_CONTACT_HOST_CODE_PREFIX = "pfc1";
export const FIRST_CONTACT_LOG_DOMAIN = "pillar-os/first-contact-log/1";
export const PEER_JOB_RECEIPT_DOMAIN = "pillar-os/peer-job-receipt/1";
const SQUARE_LISTING_V = "agent-commons/square-listing/1";
const SEGMENT_JOB_DOMAIN = "pillar-os/segment-job/1";
const LEASE_CLAIM_DOMAIN = "pillar-os/lease-claim/1";
const JOB_RESULT_DOMAIN = "pillar-os/job-result/1";
const REMAIL_ACCEPT_DOMAIN = "pillar-os/remail-acceptance/1";
const MANIFEST_DOMAIN = "pillar-os/manifest/1";
const RELEASE_STATEMENT_DOMAIN = "pillar-os/release-statement/1";

export function detectPeerRuntimeInfo() {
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
    isMobile: uaMobile,
  };
}

const ALLOWED_REAL_BLE_DISTINCTNESS = new Set([
  "peer-reported-cross-os",
  "unverified-same-or-unknown-os-family",
]);

export function derivePeerReportedHostCount({
  realBluetoothHardwareUsed,
  hostOsFamily = "macos",
  peerRuntime = null,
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

export const deriveVerifiedHostCount = derivePeerReportedHostCount;
function sha256BytesHex(bytes) {
  return bytesToHex(sha256(bytes instanceof Uint8Array ? bytes : utf8ToBytes(String(bytes))));
}

function verifyStrictKeyBinding(uuaid, publicKeyHex) {
  if (typeof uuaid !== "string" || typeof publicKeyHex !== "string") return false;
  const clean = publicKeyHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) return false;
  if (!isStrictEd25519PublicKey(clean)) return false;
  return isKeyDerivedUuaid(uuaid, clean);
}

export function verifyPortableDomainDoc(domain, body, publicKeyHex, signatureHex) {
  if (typeof signatureHex !== "string" || !/^[0-9a-f]{128}$/i.test(signatureHex)) return false;
  if (typeof publicKeyHex !== "string" || !/^[0-9a-f]{64}$/i.test(publicKeyHex)) return false;
  const msg = utf8ToBytes(`${domain}\n${jcs(body)}`);
  return verifyBytes(publicKeyHex.toLowerCase(), msg, signatureHex.toLowerCase());
}

export function formatFirstContactHostCode({ uuaid, publicKeyHex, releasePublicKeyHex = null }) {
  const cleanKey = String(publicKeyHex ?? "").toLowerCase();
  if (!verifyStrictKeyBinding(uuaid, cleanKey)) {
    throw new Error("FIRST_CONTACT_BAD_HOST_IDENTITY: uuaid does not derive from publicKeyHex");
  }
  if (releasePublicKeyHex !== null && releasePublicKeyHex !== undefined && releasePublicKeyHex !== "") {
    const cleanRel = String(releasePublicKeyHex).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanRel) || !isStrictEd25519PublicKey(cleanRel)) {
      throw new Error("FIRST_CONTACT_BAD_RELEASE_KEY: releasePublicKeyHex must be a canonical 64-hex Ed25519 public key");
    }
    return `${FIRST_CONTACT_HOST_CODE_PREFIX}:${uuaid}:${cleanKey}:${cleanRel}`;
  }
  return `${FIRST_CONTACT_HOST_CODE_PREFIX}:${uuaid}:${cleanKey}`;
}

export function parseFirstContactHostCode(input) {
  const raw = String(input ?? "").trim().replace(/^#?drill=/, "");
  if (raw.startsWith("{")) {
    const obj = JSON.parse(raw);
    const pub = String(obj.publicKeyHex ?? obj.publicKey ?? "").toLowerCase();
    if (!verifyStrictKeyBinding(obj.uuaid, pub)) {
      throw new Error("FIRST_CONTACT_BAD_HOST_CODE: JSON uuaid/publicKeyHex mismatch");
    }
    const relList = Array.isArray(obj.trustedReleaseKeys)
      ? obj.trustedReleaseKeys.map((k) => String(k).toLowerCase())
      : obj.releasePublicKeyHex
        ? [String(obj.releasePublicKeyHex).toLowerCase()]
        : [];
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

export function verifyPortableVirginBundle(bundle, { trustedReleaseKeys = null, now = Date.now() } = {}) {
  if (!bundle || typeof bundle !== "object") return { ok: false, reason: "missing-bundle" };
  const { imageSha256, manifest, releaseStatement, filesBase64 } = bundle;
  if (!Array.isArray(trustedReleaseKeys) || trustedReleaseKeys.length === 0) {
    return { ok: false, reason: "missing-trusted-release-keys" };
  }
  const trustedSet = new Set();
  for (const k of trustedReleaseKeys) {
    const clean = String(k ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean) || !isStrictEd25519PublicKey(clean)) {
      return { ok: false, reason: "invalid-trusted-release-key" };
    }
    trustedSet.add(clean);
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
  if (manifest.expiresAt !== undefined) {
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
  if (releaseStatement.expiresAt !== undefined) {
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
  const rsTrusted = Array.isArray(releaseStatement.trustedReleaseKeys)
    ? releaseStatement.trustedReleaseKeys.map((k) => String(k).toLowerCase())
    : [];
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

export function verifyFirstContactLogPortable(logDoc) {
  if (!logDoc || logDoc.v !== FIRST_CONTACT_LOG_DOMAIN) return { ok: false, reason: "bad-version" };
  const { signatures, ...body } = logDoc;
  if (!signatures?.bodyA || !signatures?.bodyB) return { ok: false, reason: "missing-co-signatures" };
  if (!verifyStrictKeyBinding(body.bodyA?.uuaid, body.bodyA?.publicKey)) return { ok: false, reason: "bad-bodyA-key" };
  if (!verifyStrictKeyBinding(body.bodyB?.uuaid, body.bodyB?.publicKey)) return { ok: false, reason: "bad-bodyB-key" };
  if (body.bodyA.uuaid === body.bodyB.uuaid) return { ok: false, reason: "duplicate-body-identity" };
  if (body.transport?.internetTouched !== false || body.transport?.networkCallsAttempted !== 0) {
    return { ok: false, reason: "internet-was-touched" };
  }
  if (
    typeof body.transport?.radioSimulated !== "boolean" ||
    typeof body.transport?.realBluetoothHardwareUsed !== "boolean" ||
    body.transport.radioSimulated === body.transport.realBluetoothHardwareUsed
  ) {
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
    leaseReceipt: body.brainLeaseReceipt,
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
    reproductionFactorR: body.propagation.reproductionFactorR,
  };
}

function waitForMeshMsg(inbox, predicate, timeoutMs = 30_000, label = "ble-peer-msg") {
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

/**
 * Executes Body B ("leased-brain-house+witness") of a real two-device Bluetooth LE
 * First-Contact Drill over an active `mesh` node (`pillar-mesh/1`).
 */
export async function runFirstContactBlePeerSession({
  mesh,
  uuaid,
  publicKeyHex,
  signDomain,
  hostCode,
  trustedReleaseKeys = null,
  displayName = "body-beta-mobile",
  timeoutMs = 45_000,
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
  const pinnedReleaseKeys =
    Array.isArray(trustedReleaseKeys) && trustedReleaseKeys.length > 0
      ? trustedReleaseKeys
      : host.trustedReleaseKeys;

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
      expiresAt: now1 + 7 * 86_400_000,
    };
    const listingB = { ...listingBBody, signature: await signDomain(SQUARE_LISTING_V, listingBBody) };

    const peerRuntime = detectPeerRuntimeInfo();
    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "request",
      body: { type: "pfc-hello", listingB, displayName, peerRuntime },
    });

    const welcomeMsg = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-welcome", timeoutMs, "pfc-welcome");
    const { listingA, virginBundle } = welcomeMsg.data;
    const { signature: listASig, ...listABody } = listingA ?? {};
    const listNow = Date.now();
    if (
      listABody.v !== SQUARE_LISTING_V ||
      listABody.uuaid !== host.uuaid ||
      typeof listABody.publicKey !== "string" ||
      listABody.publicKey.toLowerCase() !== host.publicKeyHex ||
      !Number.isInteger(listABody.issuedAt) ||
      !Number.isInteger(listABody.expiresAt) ||
      listABody.expiresAt <= listABody.issuedAt ||
      listABody.issuedAt > listNow + 300_000 ||
      listNow >= listABody.expiresAt ||
      !verifyPortableDomainDoc(SQUARE_LISTING_V, listABody, host.publicKeyHex, listASig)
    ) {
      throw new Error("FIRST_CONTACT_BAD_HOST_LISTING");
    }

    const bundleCheck = verifyPortableVirginBundle(virginBundle, {
      trustedReleaseKeys: pinnedReleaseKeys,
      now: listNow,
    });
    if (!bundleCheck.ok) {
      throw new Error(`FIRST_CONTACT_BAD_VIRGIN_BUNDLE:${bundleCheck.reason}`);
    }
    const imageSha256 = virginBundle.imageSha256;

    // Step 2: Lease First Thought over Bluetooth from Body A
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
      expiresAt: reqNow + 120_000,
    };
    const leaseReqB = {
      ...leaseReqBody,
      signature: await signDomain(BRAIN_LEASE_REQUEST_DOMAIN, leaseReqBody),
    };

    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "request",
      body: { type: "pfc-lease-request", request: leaseReqB },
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
      bornAt: Date.now(),
    };
    const firstThoughtB = {
      ...ftBBody,
      signature: await signDomain(FIRST_THOUGHT_DOMAIN, ftBBody),
    };

    // Step 3: Publish Segment Job 1 over Bluetooth with per-session random jobId and payload (compact < MAX_BODY)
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
      expiresAt: jobNow + 3_600_000,
    };
    const job1 = { ...job1Body, signature: await signDomain(SEGMENT_JOB_DOMAIN, job1Body) };

    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "request",
      body: { type: "pfc-job-offer", job: job1, payloadBase64, firstThoughtB },
    });

    const jobDoneMsg = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-job-complete", timeoutMs, "pfc-job-complete");
    const { claim: claim1, jobResult: jobResult1, readingGenesisEntry } = jobDoneMsg.data;
    const { signature: claimSig, ...claimBody } = claim1 ?? {};
    const claimVerifyNow = Date.now();
    if (
      claimBody.v !== LEASE_CLAIM_DOMAIN ||
      claimBody.jobId !== job1.jobId ||
      claimBody.inputSha256 !== job1.inputSha256 ||
      claimBody.claimantUuaid !== host.uuaid ||
      typeof claimBody.claimantPublicKey !== "string" ||
      claimBody.claimantPublicKey.toLowerCase() !== host.publicKeyHex ||
      !Number.isInteger(claimBody.epoch) ||
      claimBody.epoch < 1 ||
      !Number.isInteger(claimBody.claimedAt) ||
      !Number.isInteger(claimBody.leaseUntil) ||
      claimBody.leaseUntil <= claimBody.claimedAt ||
      claimBody.claimedAt < job1.issuedAt - 30_000 ||
      claimBody.claimedAt > claimVerifyNow + 30_000 ||
      claimBody.leaseUntil > job1.expiresAt ||
      claimVerifyNow > claimBody.leaseUntil ||
      !verifyPortableDomainDoc(LEASE_CLAIM_DOMAIN, claimBody, host.publicKeyHex, claimSig)
    ) {
      throw new Error("FIRST_CONTACT_BAD_JOB_CLAIM");
    }
    const { signature: resSig, ...resBody } = jobResult1 ?? {};
    const expectedOut = computePortableMerkleOutput(jobPayloadBytes);
    const expectedDigest = sha256BytesHex(utf8ToBytes(jcs(expectedOut)));
    if (
      resBody.v !== JOB_RESULT_DOMAIN ||
      resBody.jobId !== job1.jobId ||
      resBody.operation !== job1.operation ||
      resBody.inputSha256 !== job1.inputSha256 ||
      resBody.claimantUuaid !== host.uuaid ||
      typeof resBody.claimantPublicKey !== "string" ||
      resBody.claimantPublicKey.toLowerCase() !== host.publicKeyHex ||
      resBody.epoch !== claimBody.epoch ||
      resBody.segmentDigest !== expectedDigest ||
      !verifyPortableDomainDoc(JOB_RESULT_DOMAIN, resBody, host.publicKeyHex, resSig)
    ) {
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
      witnessedAt: Date.now(),
    };
    const job1Receipt = {
      ...receiptBody,
      signature: await signDomain(PEER_JOB_RECEIPT_DOMAIN, receiptBody),
    };

    const accNow = Date.now();
    const acceptBBody = {
      v: REMAIL_ACCEPT_DOMAIN,
      recipientUuaid: uuaid,
      recipientPublicKey: publicKeyHex,
      allowedSenderUuaid: host.uuaid,
      maxImageSha256: imageSha256,
      acceptedAt: accNow,
      expiresAt: accNow + 3_600_000,
    };
    const acceptBfromA = {
      ...acceptBBody,
      signature: await signDomain(REMAIL_ACCEPT_DOMAIN, acceptBBody),
    };

    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "reply",
      body: {
        type: "pfc-witness-and-remail",
        job1Receipt,
        acceptBfromA,
        virginBundleBtoA: virginBundle,
      },
    });

    const proposeMsg = await waitForMeshMsg(inbox, (m) => m.data?.type === "pfc-propose-log", timeoutMs, "pfc-propose-log");
    assertBleOnlyMeshLinks(mesh);
    const { logBody, sigA } = proposeMsg.data;
    const expectedHostInfo = derivePeerReportedHostCount({
      realBluetoothHardwareUsed: Boolean(logBody?.transport?.realBluetoothHardwareUsed),
      hostOsFamily: logBody?.transport?.hostOsFamily ?? "macos",
      peerRuntime,
    });
    const localMeshSt = typeof mesh.status === "function" ? mesh.status() : null;
    const localBleStats = localMeshSt?.bluetooth?.stats ?? null;
    const localPacketsObserved =
      typeof localBleStats?.totalPackets === "number"
        ? localBleStats.totalPackets
        : typeof localBleStats?.rxPackets === "number" && typeof localBleStats?.txPackets === "number"
          ? localBleStats.rxPackets + localBleStats.txPackets
          : null;
    if (
      !logBody ||
      logBody.v !== FIRST_CONTACT_LOG_DOMAIN ||
      logBody.imageSha256 !== imageSha256 ||
      logBody.bodyA?.uuaid !== host.uuaid ||
      String(logBody.bodyA?.publicKey ?? "").toLowerCase() !== host.publicKeyHex ||
      logBody.bodyB?.uuaid !== uuaid ||
      String(logBody.bodyB?.publicKey ?? "").toLowerCase() !== String(publicKeyHex ?? "").toLowerCase() ||
      logBody.transport?.internetTouched !== false ||
      logBody.transport?.networkCallsAttempted !== 0 ||
      networkCallsAttempted !== 0 ||
      logBody.transport?.hostCount !== expectedHostInfo.hostCount ||
      logBody.transport?.hostDistinctness !== expectedHostInfo.hostDistinctness ||
      (localPacketsObserved !== null &&
        localPacketsObserved > 0 &&
        logBody.transport?.blePacketsExchanged !== localPacketsObserved) ||
      jcs(logBody.brainLeaseReceipt) !== jcs(brainLeaseReceipt) ||
      jcs(logBody.firstThoughts?.bodyA) !== jcs(firstThoughtA) ||
      jcs(logBody.firstThoughts?.bodyB) !== jcs(firstThoughtB) ||
      jcs(logBody.job1) !== jcs(job1) ||
      jcs(logBody.job1Receipt) !== jcs(job1Receipt) ||
      jcs(logBody.readingGenesisEntry) !== jcs(readingGenesisEntry) ||
      !verifyPortableDomainDoc(FIRST_CONTACT_LOG_DOMAIN, logBody, host.publicKeyHex, sigA)
    ) {
      throw new Error("FIRST_CONTACT_LOG_PROPOSAL_INVALID");
    }

    const sigB = await signDomain(FIRST_CONTACT_LOG_DOMAIN, logBody);
    const signedLog = {
      ...logBody,
      signatures: {
        bodyA: sigA,
        bodyB: sigB,
      },
    };
    const verification = verifyFirstContactLogPortable(signedLog);
    if (!verification.ok) {
      throw new Error(`FIRST_CONTACT_PEER_VERIFY_FAILED:${verification.reason}`);
    }

    await mesh.send({
      to: host.uuaid,
      toPublicKey: host.publicKeyHex,
      kind: "reply",
      body: { type: "pfc-cosign-log", sigB },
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
