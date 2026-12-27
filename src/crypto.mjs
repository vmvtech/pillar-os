/**
 * crypto.mjs — Strict Ed25519, RFC 8785 JCS canonicalization, self-certifying
 * key -> UUAID binding verification, streaming SHA-256, sealed host-steward
 * key wrapping (RedTeam R6), and X25519 / ML-KEM-768 hybrid E2E payload sealing.
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
} from "node:crypto";
import { chmodSync, createReadStream, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve as resolvePath } from "node:path";
import {
  Keychain,
  NEW_IDENTITY_NAMESPACE,
  SELF_CERTIFYING_NAMESPACES,
  jcs,
  keyDerivesUuaid,
  localIdFromKey,
  mintNamespace,
  open,
  seal,
} from "@uuaid/pillar";
import { decryptDetailed } from "@uuaid/pillar/envelope";
import { isStrictEd25519PublicKey } from "@uuaid/pillar/keychain";
import { createPqAnnouncement, pqPublicKey, verifyPqAnnouncement } from "@uuaid/pillar/pq";

export {
  Keychain,
  NEW_IDENTITY_NAMESPACE,
  SELF_CERTIFYING_NAMESPACES,
  isStrictEd25519PublicKey,
  jcs,
  keyDerivesUuaid,
  localIdFromKey,
  mintNamespace,
  createPqAnnouncement,
  pqPublicKey,
  verifyPqAnnouncement,
};

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SELF_CERT_AGENT_RE = new RegExp(
  `^uuaid:(?:${SELF_CERTIFYING_NAMESPACES.join("|")}):agent:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
);

export function sha256Hex(input) {
  return createHash("sha256").update(input).digest("hex");
}

export async function sha256File(filePath) {
  const hash = createHash("sha256");
  let size = 0;
  await new Promise((resolve, reject) => {
    const stream = createReadStream(filePath);
    stream.on("data", (chunk) => {
      size += chunk.length;
      hash.update(chunk);
    });
    stream.on("error", reject);
    stream.on("end", resolve);
  });
  return { sha256: hash.digest("hex"), size };
}

/** Generate a fresh Ed25519 identity from OS CSPRNG (32-byte seed). */
export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubDer = publicKey.export({ type: "spki", format: "der" });
  const privDer = privateKey.export({ type: "pkcs8", format: "der" });
  const rawPub = Buffer.from(pubDer.subarray(pubDer.length - 32));
  const seed = Buffer.from(privDer.subarray(privDer.length - 32));
  const publicKeyHex = rawPub.toString("hex");
  const seedHex = seed.toString("hex");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  return { publicKey, privateKey, publicKeyHex, seedHex, privateKeyPem };
}

export function keyPairFromSeedHex(seedHex) {
  if (typeof seedHex !== "string" || !/^[0-9a-f]{64}$/i.test(seedHex)) {
    throw new Error("Ed25519 seed must be 64 hex characters");
  }
  const seed = Buffer.from(seedHex.toLowerCase(), "hex");
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = createPublicKey(privateKey);
  const pubDer = publicKey.export({ type: "spki", format: "der" });
  const publicKeyHex = Buffer.from(pubDer.subarray(pubDer.length - 32)).toString("hex");
  if (!isStrictEd25519PublicKey(publicKeyHex)) {
    throw new Error("Derived Ed25519 public key failed strict prime-order check");
  }
  return {
    privateKey,
    publicKey,
    publicKeyHex,
    seedHex: seedHex.toLowerCase(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
  };
}

export function publicKeyObjectFromHex(publicKeyHex) {
  if (!isStrictEd25519PublicKey(publicKeyHex)) {
    throw new Error("Invalid or non-strict Ed25519 public key");
  }
  return createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(publicKeyHex.toLowerCase(), "hex")]),
    format: "der",
    type: "spki",
  });
}

/**
 * RedTeam R6 & N3: Seal the default host-steward guardian's seed under a persistent wrap key
 * outside `stateDir` on host (never `/tmp`, which wipes on restart!) and in `.steward-wraps`
 * inside the VM's A/B checksummed vault disk, so `host-steward-guardian.json` NEVER stores
 * `seedHex` in clear AND the guardian still signs across VM/host restarts!
 */
export function sealStewardGuardian({ uuaid, publicKeyHex, seedHex, stateDir = null, guardianWrapDir = null }) {
  const inGuestVm = existsSync("/opt/pillar-os-meta/manifest.json") && existsSync("/run/state");
  const envDir = process.env.PILLAR_OS_GUARDIAN_WRAP_DIR || null;
  const wrapDir = guardianWrapDir
    ? resolvePath(guardianWrapDir)
    : envDir
      ? resolvePath(envDir)
      : inGuestVm
        ? "/run/state/.steward-wraps"
        : stateDir
          ? join(dirname(resolvePath(stateDir)), ".pillar-os-steward-wraps")
          : join(tmpdir(), `pillar-os-steward-wraps-${process.getuid ? process.getuid() : "0"}`);
  mkdirSync(wrapDir, { recursive: true, mode: 0o700 });
  try { chmodSync(wrapDir, 0o700); } catch {}
  const wrapKeyId = sha256Hex(`${uuaid}:${publicKeyHex}:${randomBytes(8).toString("hex")}`).slice(0, 24);
  const wrapKeyPath = join(wrapDir, `${wrapKeyId}.wrap`);
  const wrapSecret = randomBytes(32);
  writeFileSync(wrapKeyPath, wrapSecret, { mode: 0o600 });
  chmodSync(wrapKeyPath, 0o600);

  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const key = scryptSync(wrapSecret, salt, 32, { N: 16384, r: 8, p: 1 });
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const aad = Buffer.from(`pillar-os/steward-seal/1:${uuaid}:${publicKeyHex}`, "utf8");
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(Buffer.from(seedHex, "hex")), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);
  wrapSecret.fill(0);

  return {
    uuaid,
    publicKeyHex,
    kind: "host-steward",
    sealedSteward: {
      v: "pillar-os/steward-seal/1",
      wrapKeyPath,
      salt: salt.toString("hex"),
      iv: iv.toString("hex"),
      tag: tag.toString("hex"),
      ciphertext: ct.toString("base64"),
    },
  };
}

/** Unwrap either `{ uuaid, publicKeyHex, seedHex }` or `{ uuaid, publicKeyHex, sealedSteward }`. */
export function resolveSignerIdentity(identity) {
  if (!identity || typeof identity !== "object") {
    throw new Error("Missing signer identity");
  }
  if (typeof identity.seedHex === "string" && /^[0-9a-f]{64}$/i.test(identity.seedHex)) {
    return identity;
  }
  const s = identity.sealedSteward;
  if (s && s.v === "pillar-os/steward-seal/1" && s.wrapKeyPath && existsSync(s.wrapKeyPath)) {
    const wrapSecret = readFileSync(s.wrapKeyPath);
    const key = scryptSync(wrapSecret, Buffer.from(s.salt, "hex"), 32, { N: 16384, r: 8, p: 1 });
    try {
      const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(s.iv, "hex"));
      decipher.setAAD(Buffer.from(`pillar-os/steward-seal/1:${identity.uuaid}:${identity.publicKeyHex}`, "utf8"));
      decipher.setAuthTag(Buffer.from(s.tag, "hex"));
      const seedBuf = Buffer.concat([decipher.update(Buffer.from(s.ciphertext, "base64")), decipher.final()]);
      const seedHex = seedBuf.toString("hex");
      seedBuf.fill(0);
      return {
        uuaid: identity.uuaid,
        publicKeyHex: identity.publicKeyHex,
        seedHex,
        kind: identity.kind ?? "host-steward",
      };
    } finally {
      key.fill(0);
      wrapSecret.fill(0);
    }
  }
  throw new Error("Signer identity does not contain an unlocked private key or accessible steward wrap key");
}

/**
 * Cryptographic key -> UUAID derivation check.
 * Re-derives localIdFromKey(rawPublicKey) and verifies canonical shape + strict Ed25519 subgroup.
 */
export function verifyAgentKeyBinding(uuaid, publicKeyHex) {
  if (typeof uuaid !== "string" || !SELF_CERT_AGENT_RE.test(uuaid)) {
    return { ok: false, reason: "invalid-uuaid-shape" };
  }
  if (typeof publicKeyHex !== "string" || !/^[0-9a-f]{64}$/.test(publicKeyHex)) {
    return { ok: false, reason: "non-canonical-public-key-hex" };
  }
  if (!isStrictEd25519PublicKey(publicKeyHex)) {
    return { ok: false, reason: "non-strict-ed25519-key" };
  }
  if (!keyDerivesUuaid(publicKeyHex, uuaid, "agent")) {
    return { ok: false, reason: "key-uuaid-mismatch" };
  }
  return { ok: true, localId: localIdFromKey(Buffer.from(publicKeyHex, "hex")) };
}

/** Sign domain-separated JCS document: `${domain}\n${jcs(body)}`. */
export function signDomainDoc(domain, body, seedHexOrIdentityOrPrivateKey) {
  if (typeof domain !== "string" || !domain.includes("/")) {
    throw new Error("Domain tag required for signed document");
  }
  let priv;
  if (typeof seedHexOrIdentityOrPrivateKey === "string") {
    priv = keyPairFromSeedHex(seedHexOrIdentityOrPrivateKey).privateKey;
  } else if (
    seedHexOrIdentityOrPrivateKey &&
    typeof seedHexOrIdentityOrPrivateKey === "object" &&
    ("seedHex" in seedHexOrIdentityOrPrivateKey || "sealedSteward" in seedHexOrIdentityOrPrivateKey)
  ) {
    priv = keyPairFromSeedHex(resolveSignerIdentity(seedHexOrIdentityOrPrivateKey).seedHex).privateKey;
  } else {
    priv = seedHexOrIdentityOrPrivateKey;
  }
  const payload = Buffer.from(`${domain}\n${jcs(body)}`, "utf8");
  return sign(null, payload, priv).toString("hex");
}

/** Verify domain-separated JCS document using strict Ed25519 verification. */
export function verifyDomainDoc(domain, body, publicKeyHex, signatureHex) {
  if (typeof publicKeyHex !== "string" || !/^[0-9a-f]{64}$/.test(publicKeyHex)) return false;
  if (typeof signatureHex !== "string" || !/^[0-9a-f]{128}$/.test(signatureHex)) return false;
  if (!isStrictEd25519PublicKey(publicKeyHex)) return false;
  const payload = Buffer.from(`${domain}\n${jcs(body)}`, "utf8");
  return Keychain.verifyDetached(publicKeyHex, payload, Buffer.from(signatureHex, "hex"));
}

/** Construct an initialized in-memory @uuaid/pillar Keychain from `{ uuaid, publicKeyHex, seedHex | sealedSteward }`. */
export function inMemoryKeychain(identityInput) {
  const resolved = resolveSignerIdentity(identityInput);
  const kp = keyPairFromSeedHex(resolved.seedHex);
  if (resolved.publicKeyHex && kp.publicKeyHex !== resolved.publicKeyHex.toLowerCase()) {
    throw new Error("seedHex does not match publicKeyHex");
  }
  const kc = new Keychain(join(dirname(tmpdir()), "nonexistent-in-memory-keychain"));
  kc._identity = {
    uuaid: resolved.uuaid,
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    publicKeyHex: kp.publicKeyHex,
    createdAt: new Date().toISOString(),
  };
  return kc;
}

/** Create a signed ML-KEM-768 `_pqk` announcement using @uuaid/pillar/pq. */
export function makeSignedPqAnnouncement(identityInput, { epoch = 1 } = {}) {
  const resolved = resolveSignerIdentity(identityInput);
  const kc = inMemoryKeychain(resolved);
  return createPqAnnouncement(kc, Buffer.from(resolved.seedHex, "hex"), { epoch });
}

/**
 * Seal bytes to a guardian using @uuaid/pillar's Envelope v2 (`seal` + mandatory ML-KEM-768 `_pq` wrap).
 * Refuses if `guardianPqAnnouncement` is missing or fails signature/binding verification (RedTeam C4.4).
 */
export function sealForGuardian(
  plaintextBuffer,
  senderIdentity,
  { guardianUuaid, guardianPublicKeyHex, guardianPqAnnouncement, aad = "pillar-os/rescue-pack/1" },
) {
  if (!guardianPqAnnouncement) {
    throw new Error("PQ_REQUIRED: Rescue requires a signed ML-KEM-768 post-quantum announcement from the guardian");
  }
  const pqCheck = verifyPqAnnouncement(guardianPqAnnouncement, {
    signerUuaid: guardianUuaid,
    signerPublicKey: guardianPublicKeyHex,
  });
  if (!pqCheck.ok || !pqCheck.record?.pk) {
    throw new Error(`PQ_REQUIRED: Guardian PQ announcement invalid (${pqCheck.reason ?? "withdrawn"})`);
  }

  const senderKc = inMemoryKeychain(senderIdentity);
  const envelope = seal(senderKc, {
    recipient: guardianUuaid,
    recipientPublicKey: guardianPublicKeyHex,
    kind: "rescue",
    pq: pqCheck.record,
    payload: {
      v: aad,
      dataBase64: Buffer.from(plaintextBuffer).toString("base64"),
      sha256: sha256Hex(plaintextBuffer),
    },
  });

  return {
    v: "pillar-os/sealed-bundle/2",
    pqSealed: true,
    envelope,
  };
}

/** Open and verify a post-quantum sealed guardian rescue envelope (`pq === true` required). */
export function openGuardianBundle(
  bundle,
  guardianIdentity,
  { expectedSenderUuaid = null, expectedSenderPublicKey = null, aad = "pillar-os/rescue-pack/1" } = {},
) {
  if (!bundle || bundle.v !== "pillar-os/sealed-bundle/2" || !bundle.envelope) {
    throw new Error("Unsupported sealed bundle version");
  }
  const envOpen = open(bundle.envelope);
  if (!envOpen.ok) {
    throw new Error(`Invalid outer transport envelope signature: ${envOpen.reason}`);
  }
  if (expectedSenderUuaid && bundle.envelope.sender !== expectedSenderUuaid) {
    throw new Error("Sender UUAID mismatch on sealed bundle");
  }
  if (
    expectedSenderPublicKey &&
    bundle.envelope.transportSignature?.publicKey !== expectedSenderPublicKey
  ) {
    throw new Error("Sender public key mismatch on sealed bundle");
  }
  const guardianKc = inMemoryKeychain(guardianIdentity);
  const { payload, pq } = decryptDetailed(guardianKc, bundle.envelope);
  if (!pq) {
    throw new Error("PQ_REQUIRED: Refusing non-post-quantum sealed rescue bundle");
  }
  if (!payload || payload.v !== aad) {
    throw new Error("Inner rescue AAD version mismatch");
  }
  const data = Buffer.from(payload.dataBase64, "base64");
  if (sha256Hex(data) !== payload.sha256) {
    throw new Error("Inner payload SHA-256 integrity mismatch");
  }
  return {
    data,
    pqSealed: true,
    senderUuaid: bundle.envelope.sender,
    senderPublicKey: bundle.envelope.transportSignature.publicKey,
    createdAt: bundle.envelope.createdAt,
  };
}

export function randomTokenHex(bytes = 16) {
  return randomBytes(bytes).toString("hex");
}
