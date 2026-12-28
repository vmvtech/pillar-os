/**
 * lease-job.mjs — One-Shot Fixed-Data Segment Job, Lease-Claim Checker,
 * Strict Linux Namespace + Cgroup v2 (`cgroup.kill`, `cpu.max`, `memory.max`,
 * `pids.max`, `io.max`, 16 MiB tmpfs disk cap, `setpriv --no-new-privs` +
 * `SECBIT_NOROOT` zero-capability drop so `umount /run` is `EPERM` even inside
 * unprivileged user namespaces!) Fail-Closed Runner, `EPIPE`-safe stdin piping,
 * Run-Mode Boundary Table, and Anti-Self-Dealing Multi-Witness Receipt Tools
 * (RedTeam C3.4, C5, C6, C10, R8, R11).
 */
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  jcs,
  sha256Hex,
  signDomainDoc,
  verifyAgentKeyBinding,
  verifyDomainDoc,
} from "./crypto.mjs";
import { assertSoulActive } from "./citizen.mjs";
import { writeAtomicFsync } from "./encrypted-home.mjs";

export const SEGMENT_JOB_DOMAIN = "pillar-os/segment-job/1";
export const LEASE_CLAIM_DOMAIN = "pillar-os/lease-claim/1";
export const JOB_RESULT_DOMAIN = "pillar-os/job-result/1";
export const WITNESS_RECEIPT_DOMAIN = "pillar-os/witness-receipt/1";

export const MAX_SEGMENT_INPUT_BYTES = 1024 * 1024;
export const MAX_SEGMENT_BASE64_CHARS = Math.ceil((MAX_SEGMENT_INPUT_BYTES * 4) / 3) + 16;
export const MAX_SEGMENT_REWARD_CREDIT = 1_000;
export const ALLOWED_ISOLATION_MODES = Object.freeze(["linux-ns-cgroup2-root", "linux-userns-cgroup2"]);

export const RUN_MODE_BOUNDARIES = Object.freeze({
  vm: Object.freeze({
    readOnlyRootfs: "enforced (SquashFS ro,nosuid,nodev)",
    encryptedHome: "enforced (scrypt N=131072 + AES-256-GCM on ramfs, swap off, core dumps off; persistent /dev/vdb vault disk)",
    outboundNetworkFilter: "enforced (udhcpc IPv4 + kernel unreachable routes for 10.0.2.2, 169.254.0.0/16, fec0::/10 + DNS/IP SSRF block)",
    leasedJobSandbox:
      "enforced (cgroup v2 + cgroup.kill + unshare user/net/pid/mnt/ipc + 16MiB tmpfs + setpriv --no-new-privs + SECBIT_NOROOT CapEff=0; no custom BPF seccomp filter in 0.2.0)",
  }),
  container: Object.freeze({
    readOnlyRootfs: "requires `--read-only`; refuses if writable root asserted as immutable",
    encryptedHome: "enforced (scrypt N=131072 + AES-256-GCM)",
    outboundNetworkFilter: "DNS/IP private/NAT64/6to4/site-local/metadata SSRF block + redirect:error in userland",
    leasedJobSandbox: "REFUSED (`BOUNDARY_UNAVAILABLE`) unless container has writable cgroup v2 + namespace + setpriv support",
  }),
  "host-npm": Object.freeze({
    readOnlyRootfs: "host OS controlled (stages symlink-free 0400 boot copy before QEMU launch)",
    encryptedHome:
      "enforced (scrypt N=131072 + AES-256-GCM; default unattended host-wake.key inside stateDir protects tamper only — pass external --keyfile or --passphrase-fd for stolen-disk confidentiality)",
    outboundNetworkFilter: "DNS/IP private/NAT64/6to4/site-local/metadata SSRF block + redirect:error in Pillar-OS client calls",
    leasedJobSandbox: "REFUSED (`BOUNDARY_UNAVAILABLE`) on host — must boot Linux VM (`pillar-os boot`) to run leased jobs",
  }),
  browser: Object.freeze({
    readOnlyRootfs: "browser origin sandbox (enforce static HTTPS hosting + strict CSP 'self')",
    encryptedHome:
      "session RAM-only by default, or WebCrypto PBKDF2-SHA256 (600,000 iter) + HKDF-SHA256 + AES-256-GCM in IndexedDB (never raw localStorage; same-origin XSS or hostile browser extensions remain in-scope threats)",
    outboundNetworkFilter:
      "CSP connect-src + URL origin allowlist (https://agentnet.chat, https://api.uuaid.org, https://pillar*.uuaid.org; credentials:omit, redirect:error)",
    leasedJobSandbox: "REFUSED (`BOUNDARY_UNAVAILABLE`) — browser tabs lack Linux cgroup v2 + namespace isolation",
  }),
});

export const DEFAULT_LEASE_LIMITS = Object.freeze({
  cpuQuotaUs: 50_000,
  cpuPeriodUs: 100_000,
  memoryMaxBytes: 256 * 1024 * 1024,
  v8HeapMaxMb: 128,
  pidsMax: 32,
  diskTmpfsMb: 16,
  ioMaxBps: 50 * 1024 * 1024,
  timeoutMs: 10_000,
  leaseMaxMs: 3_600_000,
});

const MIN_LEASE_LIMITS = Object.freeze({
  cpuQuotaUs: 1_000,
  cpuPeriodUs: 10_000,
  memoryMaxBytes: 32 * 1024 * 1024,
  v8HeapMaxMb: 16,
  pidsMax: 4,
  diskTmpfsMb: 1,
  ioMaxBps: 64 * 1024,
  timeoutMs: 100,
  leaseMaxMs: 1_000,
});

export const ALLOWED_SEGMENT_OPS = Object.freeze([
  "sha256-merkle-segment",
  "jcs-canonical-digest",
  "line-count-digest",
]);

function normPub(hex) {
  return typeof hex === "string" ? hex.trim().toLowerCase() : "";
}

export function isValidRewardCredit(rewardCredit) {
  if (rewardCredit === null) return true;
  if (!rewardCredit || typeof rewardCredit !== "object" || Array.isArray(rewardCredit)) return false;
  const keys = Object.keys(rewardCredit);
  if (keys.length !== 2 || !keys.includes("standingPoints") || !keys.includes("witnessCredit")) return false;
  const sp = rewardCredit.standingPoints;
  const wc = rewardCredit.witnessCredit;
  return (
    Number.isInteger(sp) &&
    sp >= 0 &&
    sp <= MAX_SEGMENT_REWARD_CREDIT &&
    Number.isInteger(wc) &&
    wc >= 0 &&
    wc <= MAX_SEGMENT_REWARD_CREDIT
  );
}

export function clampLeaseLimits(limits = DEFAULT_LEASE_LIMITS) {
  if (!limits || typeof limits !== "object" || Array.isArray(limits)) {
    throw new Error("INVALID_LEASE_LIMITS: limits must be an object");
  }
  const applied = {};
  for (const key of Object.keys(DEFAULT_LEASE_LIMITS)) {
    const raw = limits[key] ?? DEFAULT_LEASE_LIMITS[key];
    if (!Number.isInteger(raw) || raw < MIN_LEASE_LIMITS[key]) {
      throw new Error(`INVALID_LEASE_LIMITS: ${key} must be an integer >= ${MIN_LEASE_LIMITS[key]}`);
    }
    applied[key] = Math.min(raw, DEFAULT_LEASE_LIMITS[key]);
  }
  return Object.freeze(applied);
}

function assertActiveHomeRequired(homeDir, actionName, allowStatelessInUnitTests = false, expectedPublicKeyHex = null) {
  if (!homeDir) {
    if (allowStatelessInUnitTests === true) return;
    throw new Error(`SOUL_HOME_REQUIRED: ${actionName} requires homeDir to verify active SOUL-1 status`);
  }
  assertSoulActive(homeDir, actionName, expectedPublicKeyHex ? { expectedPublicKeyHex } : {});
}

function jobUniqueKey(publisherPublicKey, jobId) {
  return `${normPub(publisherPublicKey)}:${String(jobId)}`;
}

function recordUniqueHomeJobEvent(homeDir, fileName, key, nowMs, expiryMs = null) {
  const dir = join(homeDir, "leases");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const filePath = join(dir, fileName);
  const current = existsSync(filePath) ? JSON.parse(readFileSync(filePath, "utf8")) : {};
  const existing = current[key];
  if (existing && (existing.expiresAt == null || existing.expiresAt > nowMs)) {
    return false;
  }
  current[key] = { recordedAt: nowMs, ...(expiryMs != null ? { expiresAt: expiryMs } : {}) };
  writeAtomicFsync(filePath, Buffer.from(`${JSON.stringify(current, null, 2)}\n`, "utf8"), 0o600);
  return true;
}

function decodeBoundedPayloadBase64(payloadBase64) {
  if (typeof payloadBase64 !== "string" || payloadBase64.length === 0) {
    throw new Error("WITNESS_PAYLOAD_REQUIRED: payloadBase64 is required");
  }
  if (payloadBase64.length > MAX_SEGMENT_BASE64_CHARS) {
    throw new Error(`SEGMENT_PAYLOAD_TOO_LARGE: payloadBase64 exceeds ${MAX_SEGMENT_INPUT_BYTES} byte limit`);
  }
  const raw = Buffer.from(payloadBase64, "base64");
  if (raw.length === 0 || raw.length > MAX_SEGMENT_INPUT_BYTES) {
    throw new Error(`SEGMENT_PAYLOAD_TOO_LARGE: Segment payload must be between 1 byte and ${MAX_SEGMENT_INPUT_BYTES} bytes`);
  }
  return raw;
}

function detectLinuxRootBlockMajorMinor() {
  if (process.platform !== "linux") return null;
  try {
    const mountInfo = readFileSync("/proc/self/mountinfo", "utf8");
    for (const line of mountInfo.split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 5 && parts[4] === "/") {
        const majMin = parts[2];
        if (/^\d+:\d+$/.test(majMin) && !majMin.startsWith("0:")) {
          return majMin;
        }
      }
    }
  } catch {}
  return null;
}

export function publishSegmentJob({
  publisherIdentity,
  publisherHostId = null,
  jobId,
  operation = "sha256-merkle-segment",
  segmentPayload,
  authorizedWitnesses = [],
  rewardCredit = { standingPoints: 1, witnessCredit: 1 },
  issuedAt = Date.now(),
  expiresAt = issuedAt + 3_600_000,
}) {
  if (!verifyAgentKeyBinding(publisherIdentity.uuaid, publisherIdentity.publicKeyHex).ok) {
    throw new Error("Invalid publisher identity binding");
  }
  if (typeof jobId !== "string" || !jobId.trim()) {
    throw new Error("jobId must be a non-empty string");
  }
  if (!ALLOWED_SEGMENT_OPS.includes(operation)) {
    throw new Error(`Disallowed segment operation: ${operation}`);
  }
  if (!isValidRewardCredit(rewardCredit)) {
    throw new Error(`Invalid rewardCredit: must be null or { standingPoints, witnessCredit } integers in 0..${MAX_SEGMENT_REWARD_CREDIT}`);
  }
  const cleanPubHost =
    publisherHostId !== null && publisherHostId !== undefined ? String(publisherHostId).trim() : null;
  if (publisherHostId !== null && publisherHostId !== undefined && !cleanPubHost) {
    throw new Error("publisherHostId cannot be empty when supplied");
  }
  const pubKeyNorm = normPub(publisherIdentity.publicKeyHex);
  const seenWitnessIds = new Set();
  const seenWitnessKeys = new Set();
  for (const w of authorizedWitnesses) {
    const wKeyNorm = normPub(w?.publicKey);
    if (!verifyAgentKeyBinding(w?.uuaid, wKeyNorm).ok || typeof w?.hostId !== "string" || !w.hostId.trim()) {
      throw new Error("Each authorizedWitness must carry a valid key-bound uuaid, publicKey, and hostId");
    }
    if (w.uuaid === publisherIdentity.uuaid || wKeyNorm === pubKeyNorm) {
      throw new Error("Publisher cannot list itself or its own key as an independent authorizedWitness");
    }
    if (cleanPubHost && w.hostId.trim() === cleanPubHost) {
      throw new Error("Authorized witness hostId must differ from publisherHostId");
    }
    if (seenWitnessIds.has(w.uuaid) || seenWitnessKeys.has(wKeyNorm)) {
      throw new Error("Duplicate authorizedWitness identity or publicKey");
    }
    seenWitnessIds.add(w.uuaid);
    seenWitnessKeys.add(wKeyNorm);
  }
  const raw = Buffer.isBuffer(segmentPayload) ? segmentPayload : Buffer.from(String(segmentPayload), "utf8");
  if (raw.length === 0 || raw.length > MAX_SEGMENT_INPUT_BYTES) {
    throw new Error("Segment payload must be between 1 byte and 1 MiB");
  }
  const body = {
    v: SEGMENT_JOB_DOMAIN,
    jobId,
    publisherUuaid: publisherIdentity.uuaid,
    publisherPublicKey: publisherIdentity.publicKeyHex.toLowerCase(),
    ...(cleanPubHost ? { publisherHostId: cleanPubHost } : {}),
    operation,
    inputSha256: sha256Hex(raw),
    inputBytes: raw.length,
    authorizedWitnesses: authorizedWitnesses.map((w) => ({
      uuaid: w.uuaid,
      publicKey: normPub(w.publicKey),
      hostId: w.hostId.trim(),
    })),
    rewardCredit,
    issuedAt,
    expiresAt,
  };
  const signature = signDomainDoc(SEGMENT_JOB_DOMAIN, body, publisherIdentity);
  return { job: { ...body, signature }, payloadBase64: raw.toString("base64") };
}

export function verifySegmentJob(job, { now = Date.now() } = {}) {
  if (!job || job.v !== SEGMENT_JOB_DOMAIN) return { ok: false, reason: "bad-version" };
  if (typeof job.jobId !== "string" || !job.jobId.trim()) return { ok: false, reason: "bad-job-id" };
  if (!verifyAgentKeyBinding(job.publisherUuaid, normPub(job.publisherPublicKey)).ok) {
    return { ok: false, reason: "bad-publisher-key" };
  }
  if (!ALLOWED_SEGMENT_OPS.includes(job.operation)) return { ok: false, reason: "disallowed-operation" };
  if (!Number.isInteger(job.inputBytes) || job.inputBytes < 1 || job.inputBytes > MAX_SEGMENT_INPUT_BYTES) {
    return { ok: false, reason: "invalid-input-bytes" };
  }
  if (typeof job.inputSha256 !== "string" || !/^[0-9a-f]{64}$/.test(job.inputSha256)) {
    return { ok: false, reason: "invalid-input-sha256" };
  }
  if (!isValidRewardCredit(job.rewardCredit === undefined ? null : job.rewardCredit)) {
    return { ok: false, reason: "invalid-reward-credit" };
  }
  if (job.publisherHostId !== undefined && (typeof job.publisherHostId !== "string" || !job.publisherHostId.trim())) {
    return { ok: false, reason: "invalid-publisher-host-id" };
  }
  if (!Array.isArray(job.authorizedWitnesses)) {
    return { ok: false, reason: "invalid-authorized-witnesses" };
  }
  const pubKeyNorm = normPub(job.publisherPublicKey);
  for (const w of job.authorizedWitnesses) {
    const wKey = normPub(w?.publicKey);
    if (!verifyAgentKeyBinding(w?.uuaid, wKey).ok || typeof w?.hostId !== "string" || !w.hostId.trim()) {
      return { ok: false, reason: "invalid-authorized-witness-entry" };
    }
    if (w.uuaid === job.publisherUuaid || wKey === pubKeyNorm) {
      return { ok: false, reason: "publisher-listed-as-witness" };
    }
    if (job.publisherHostId && w.hostId.trim() === job.publisherHostId.trim()) {
      return { ok: false, reason: "witness-shares-publisher-host" };
    }
  }
  if (!Number.isInteger(job.issuedAt) || !Number.isInteger(job.expiresAt) || job.expiresAt <= job.issuedAt) {
    return { ok: false, reason: "invalid-timestamps" };
  }
  if (now >= job.expiresAt) return { ok: false, reason: "job-expired" };
  const { signature, ...body } = job;
  if (!verifyDomainDoc(SEGMENT_JOB_DOMAIN, body, normPub(job.publisherPublicKey), signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true };
}

export function claimSegmentLease({
  homeDir = null,
  allowStatelessInUnitTests = false,
  job,
  claimantIdentity,
  epoch = 1,
  leaseMs = 300_000,
  now = Date.now(),
  claimedJobsSet = null,
}) {
  assertActiveHomeRequired(homeDir, "claim-job", allowStatelessInUnitTests, claimantIdentity?.publicKeyHex);
  const jobOk = verifySegmentJob(job, { now });
  if (!jobOk.ok) throw new Error(`Cannot claim invalid segment job: ${jobOk.reason}`);
  if (!verifyAgentKeyBinding(claimantIdentity.uuaid, normPub(claimantIdentity.publicKeyHex)).ok) {
    throw new Error("Invalid claimant identity binding");
  }
  if (!Number.isInteger(epoch) || epoch < 1) throw new Error("epoch must be >= 1");
  const boundedLease = Math.min(Math.max(1_000, leaseMs), DEFAULT_LEASE_LIMITS.leaseMaxMs);
  const leaseUntil = Math.min(now + boundedLease, job.expiresAt);
  if (leaseUntil <= now) {
    throw new Error("Cannot claim expired or zero-window segment job");
  }
  const jKey = jobUniqueKey(job.publisherPublicKey, job.jobId);
  if (claimedJobsSet instanceof Set) {
    if (claimedJobsSet.has(jKey)) {
      throw new Error(`LEASE_ALREADY_CLAIMED: Job ${job.jobId} already has an active lease claim`);
    }
    claimedJobsSet.add(jKey);
  }
  if (homeDir) {
    const recorded = recordUniqueHomeJobEvent(homeDir, "claimed-jobs.json", jKey, now, leaseUntil);
    if (!recorded) {
      throw new Error(`LEASE_ALREADY_CLAIMED: Job ${job.jobId} already has an active lease in ${homeDir}`);
    }
  }
  const body = {
    v: LEASE_CLAIM_DOMAIN,
    jobId: job.jobId,
    inputSha256: job.inputSha256,
    claimantUuaid: claimantIdentity.uuaid,
    claimantPublicKey: normPub(claimantIdentity.publicKeyHex),
    epoch,
    claimedAt: now,
    leaseUntil,
  };
  const signature = signDomainDoc(LEASE_CLAIM_DOMAIN, body, claimantIdentity);
  return { ...body, signature };
}

export function checkLeaseClaim(claim, { job = null, now = Date.now(), maxFutureSkewMs = 0 } = {}) {
  if (!claim || claim.v !== LEASE_CLAIM_DOMAIN) return { ok: false, reason: "bad-version" };
  const bind = verifyAgentKeyBinding(claim.claimantUuaid, normPub(claim.claimantPublicKey));
  if (!bind.ok) return { ok: false, reason: bind.reason };
  if (!Number.isInteger(claim.epoch) || claim.epoch < 1) return { ok: false, reason: "bad-epoch" };
  if (!Number.isInteger(claim.claimedAt) || !Number.isInteger(claim.leaseUntil) || claim.leaseUntil <= claim.claimedAt) {
    return { ok: false, reason: "invalid-lease-window" };
  }
  if (claim.leaseUntil - claim.claimedAt > DEFAULT_LEASE_LIMITS.leaseMaxMs) return { ok: false, reason: "lease-exceeds-max" };
  if (claim.claimedAt > now + maxFutureSkewMs) return { ok: false, reason: "lease-claimed-in-future" };
  if (now > claim.leaseUntil) return { ok: false, reason: "lease-expired" };
  if (job) {
    if (claim.jobId !== job.jobId || claim.inputSha256 !== job.inputSha256) {
      return { ok: false, reason: "job-binding-mismatch" };
    }
    if (Number.isInteger(job.issuedAt) && claim.claimedAt < job.issuedAt) {
      return { ok: false, reason: "lease-claimed-before-job-issued" };
    }
    if (Number.isInteger(job.expiresAt) && claim.leaseUntil > job.expiresAt) {
      return { ok: false, reason: "lease-exceeds-job-expiry" };
    }
  }
  const { signature, ...body } = claim;
  if (!verifyDomainDoc(LEASE_CLAIM_DOMAIN, body, normPub(claim.claimantPublicKey), signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true, claimantUuaid: claim.claimantUuaid, leaseUntil: claim.leaseUntil };
}

export function computeDeterministicSegmentOutput(operation, rawBytes) {
  const buf = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);
  if (operation === "sha256-merkle-segment") {
    const chunkSize = 4096;
    const leaves = [];
    for (let offset = 0; offset < buf.length; offset += chunkSize) {
      leaves.push(sha256Hex(buf.subarray(offset, Math.min(offset + chunkSize, buf.length))));
    }
    let level = leaves.length ? leaves : [sha256Hex(Buffer.alloc(0))];
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        next.push(sha256Hex(`${level[i]}:${level[i + 1] ?? level[i]}`));
      }
      level = next;
    }
    return { merkleRoot: level[0], chunkCount: leaves.length, byteLength: buf.length };
  }
  if (operation === "jcs-canonical-digest") {
    const parsed = JSON.parse(buf.toString("utf8"));
    const canonical = jcs(parsed);
    return { jcsSha256: sha256Hex(canonical), canonicalBytes: Buffer.byteLength(canonical, "utf8") };
  }
  if (operation === "line-count-digest") {
    const text = buf.toString("utf8");
    const lines = text.length === 0 ? 0 : text.split("\n").length;
    return { lineCount: lines, sha256: sha256Hex(buf) };
  }
  throw new Error(`Unsupported operation: ${operation}`);
}

/**
 * RedTeam C5, C6 & R8(b)(c)(d): Probe real Linux cgroup v2 INCLUDING actual child migration
 * into `probeSlice/cgroup.procs` + `setpriv` availability + namespace mount/cap-drop!
 */
export function probeLinuxLeaseIsolation({ cgroupRoot = "/sys/fs/cgroup" } = {}) {
  if (process.platform !== "linux") {
    return { available: false, reason: `non-linux-platform:${process.platform}` };
  }
  if (!existsSync(join(cgroupRoot, "cgroup.controllers"))) {
    return { available: false, reason: "cgroup2-not-mounted" };
  }
  const setprivCheck = spawnSync("/bin/sh", ["-c", "command -v setpriv"], { encoding: "utf8", timeout: 2_000 });
  if (setprivCheck.status !== 0 || !(setprivCheck.stdout ?? "").trim()) {
    return { available: false, reason: "setpriv-binary-missing" };
  }

  const leaseParent = join(cgroupRoot, "pillar-lease");
  const probeSlice = join(leaseParent, `probe-${process.pid}-${randomUUID().slice(0, 8)}`);
  try {
    try {
      writeFileSync(join(cgroupRoot, "cgroup.subtree_control"), "+cpu +memory +pids +io\n");
    } catch {
      try {
        writeFileSync(join(cgroupRoot, "cgroup.subtree_control"), "+cpu +memory +pids\n");
      } catch {}
    }
    mkdirSync(leaseParent, { recursive: true });
    try {
      writeFileSync(join(leaseParent, "cgroup.subtree_control"), "+cpu +memory +pids +io\n");
    } catch {
      try {
        writeFileSync(join(leaseParent, "cgroup.subtree_control"), "+cpu +memory +pids\n");
      } catch {}
    }
    mkdirSync(probeSlice, { recursive: true });
    writeFileSync(join(probeSlice, "memory.max"), "67108864\n");
    writeFileSync(join(probeSlice, "pids.max"), "16\n");
    if (!existsSync(join(probeSlice, "cgroup.kill"))) {
      rmdirSync(probeSlice);
      return { available: false, reason: "cgroup-kill-unsupported" };
    }
    const joinCheck = spawnSync("/bin/sh", ["-c", `echo $$ > "${probeSlice}/cgroup.procs" && true`], {
      encoding: "utf8",
      timeout: 2_000,
    });
    try { writeFileSync(join(probeSlice, "cgroup.kill"), "1\n"); } catch {}
    rmdirSync(probeSlice);
    if (joinCheck.status !== 0) {
      return { available: false, reason: "cgroup-procs-join-denied" };
    }
  } catch (err) {
    try { writeFileSync(join(probeSlice, "cgroup.kill"), "1\n"); } catch {}
    try { rmdirSync(probeSlice); } catch {}
    return { available: false, reason: `cgroup2-unwritable:${err?.code ?? err?.message}` };
  }

  const unshareProbe = spawnSync(
    "unshare",
    [
      "--net",
      "--ipc",
      "--pid",
      "--fork",
      "--mount",
      "/bin/sh",
      "-c",
      "mount -t proc proc /proc && mount -t tmpfs -o size=1m,ro tmpfs /run && setpriv --no-new-privs --inh-caps=-all --bounding-set=-all /bin/sh -c 'echo ISOLATION_OK'",
    ],
    { encoding: "utf8", timeout: 3_000 },
  );
  if (unshareProbe.status === 0 && (unshareProbe.stdout ?? "").includes("ISOLATION_OK")) {
    return { available: true, mode: "linux-ns-cgroup2-root" };
  }

  const userNsProbe = spawnSync(
    "unshare",
    [
      "--user",
      "--map-root-user",
      "--net",
      "--ipc",
      "--pid",
      "--fork",
      "--mount",
      "/bin/sh",
      "-c",
      "mount -t proc proc /proc && mount -t tmpfs -o size=1m,ro tmpfs /run && setpriv --no-new-privs --inh-caps=-all --bounding-set=-all --securebits=+noroot,+noroot_locked /bin/sh -c 'echo ISOLATION_OK'",
    ],
    { encoding: "utf8", timeout: 3_000 },
  );
  if (userNsProbe.status === 0 && (userNsProbe.stdout ?? "").includes("ISOLATION_OK")) {
    return { available: true, mode: "linux-userns-cgroup2" };
  }

  return { available: false, reason: "linux-namespaces-unavailable" };
}

export function applyAndVerifyCgroupControls({
  sliceDir,
  appliedLimits,
  blockDeviceMajorMinor = null,
  detectRootBlockFn = detectLinuxRootBlockMajorMinor,
  readBackFn = (p) => readFileSync(p, "utf8"),
}) {
  mkdirSync(sliceDir, { recursive: true });
  writeFileSync(join(sliceDir, "cpu.max"), `${appliedLimits.cpuQuotaUs} ${appliedLimits.cpuPeriodUs}\n`);
  writeFileSync(join(sliceDir, "memory.max"), `${appliedLimits.memoryMaxBytes}\n`);
  writeFileSync(join(sliceDir, "pids.max"), `${appliedLimits.pidsMax}\n`);

  const cpuReadBack = readBackFn(join(sliceDir, "cpu.max")).trim();
  const memReadBack = readBackFn(join(sliceDir, "memory.max")).trim();
  const pidsReadBack = readBackFn(join(sliceDir, "pids.max")).trim();
  if (
    cpuReadBack !== `${appliedLimits.cpuQuotaUs} ${appliedLimits.cpuPeriodUs}` ||
    memReadBack !== String(appliedLimits.memoryMaxBytes) ||
    pidsReadBack !== String(appliedLimits.pidsMax)
  ) {
    try { rmdirSync(sliceDir); } catch {}
    throw new Error("CGROUP_READBACK_MISMATCH: Kernel cgroup v2 controller values did not match applied limits");
  }

  let swapMaxZero = false;
  if (existsSync(join(sliceDir, "memory.swap.max"))) {
    writeFileSync(join(sliceDir, "memory.swap.max"), "0\n");
    if (readBackFn(join(sliceDir, "memory.swap.max")).trim() !== "0") {
      try { rmdirSync(sliceDir); } catch {}
      throw new Error("CGROUP_SWAP_READBACK_MISMATCH: memory.swap.max did not read back 0");
    }
    swapMaxZero = true;
  }

  const effectiveBlockDev = blockDeviceMajorMinor ?? detectRootBlockFn();
  let ioMaxApplied = false;
  if (effectiveBlockDev) {
    if (!/^\d+:\d+$/.test(String(effectiveBlockDev))) {
      try { rmdirSync(sliceDir); } catch {}
      throw new Error("INVALID_BLOCK_DEVICE_MAJOR_MINOR");
    }
    try {
      writeFileSync(
        join(sliceDir, "io.max"),
        `${effectiveBlockDev} rbps=${appliedLimits.ioMaxBps} wbps=${appliedLimits.ioMaxBps}\n`,
      );
      const ioReadBack = readBackFn(join(sliceDir, "io.max"));
      ioMaxApplied = ioReadBack.includes(String(effectiveBlockDev)) && ioReadBack.includes(`wbps=${appliedLimits.ioMaxBps}`);
      if (blockDeviceMajorMinor && !ioMaxApplied) {
        throw new Error("io.max read-back mismatch");
      }
    } catch (ioErr) {
      if (blockDeviceMajorMinor) {
        try { rmdirSync(sliceDir); } catch {}
        throw new Error(`CGROUP_IO_MAX_FAILED: ${ioErr.message}`);
      }
    }
  }
  return { swapMaxZero, ioMaxApplied, effectiveBlockDev: effectiveBlockDev ?? null };
}

export async function executeLeasedSegmentJob({
  homeDir = null,
  allowStatelessInUnitTests = false,
  allowHostCgroupSandbox = false,
  signal = null,
  job,
  claim,
  payloadBase64,
  claimantIdentity,
  limits = DEFAULT_LEASE_LIMITS,
  cgroupRoot = "/sys/fs/cgroup",
  blockDeviceMajorMinor = null,
  leaseUid = 1001,
  leaseGid = 1001,
  now = Date.now(),
}) {
  assertActiveHomeRequired(homeDir, "execute-job", allowStatelessInUnitTests, claimantIdentity?.publicKeyHex);
  if (signal?.aborted) {
    throw new Error("LEASE_ABORTED: Leased segment job aborted before start");
  }
  const appliedLimits = clampLeaseLimits(limits);
  const jobCheck = verifySegmentJob(job, { now });
  if (!jobCheck.ok) {
    throw new Error(`Segment job invalid before execution: ${jobCheck.reason}`);
  }
  const claimCheck = checkLeaseClaim(claim, { job, now });
  if (!claimCheck.ok) throw new Error(`Lease claim invalid before execution: ${claimCheck.reason}`);
  if (
    claim.claimantUuaid !== claimantIdentity.uuaid ||
    normPub(claim.claimantPublicKey) !== normPub(claimantIdentity.publicKeyHex)
  ) {
    throw new Error("Claimant identity does not match lease holder");
  }
  const rawBytes = decodeBoundedPayloadBase64(payloadBase64);
  if (sha256Hex(rawBytes) !== job.inputSha256 || rawBytes.length !== job.inputBytes) {
    throw new Error("Segment payload failed inputSha256 verification");
  }

  const inGuestVm = existsSync("/opt/pillar-os-meta/manifest.json");
  if (process.platform === "linux" && !inGuestVm && !allowHostCgroupSandbox) {
    throw new Error(
      "BOUNDARY_UNAVAILABLE: host-npm mode refuses leased job execution per RUN_MODE_BOUNDARIES; boot Pillar-OS Linux VM ('pillar-os boot') or pass allowHostCgroupSandbox explicitly in a delegated container.",
    );
  }

  const probe = probeLinuxLeaseIsolation({ cgroupRoot });
  if (!probe.available) {
    throw new Error(
      `BOUNDARY_UNAVAILABLE: Leased job execution refused in this run mode (${probe.reason}). Boot Pillar-OS Linux VM ('pillar-os boot') for cgroup v2 + namespace isolation.`,
    );
  }

  const runId = `job-${process.pid}-${randomUUID().slice(0, 12)}`;
  const sliceDir = join(cgroupRoot, "pillar-lease", runId);
  const { swapMaxZero, ioMaxApplied, effectiveBlockDev } = applyAndVerifyCgroupControls({
    sliceDir,
    appliedLimits,
    blockDeviceMajorMinor,
  });

  const fixedWorkerCode = `
    import { createHash } from "node:crypto";
    import { readFileSync } from "node:fs";
    const op = process.argv[1];
    const buf = readFileSync(0);
    const sha256Hex = (x) => createHash("sha256").update(x).digest("hex");
    let out;
    if (op === "sha256-merkle-segment") {
      const leaves = [];
      for (let i = 0; i < buf.length; i += 4096) {
        leaves.push(sha256Hex(buf.subarray(i, Math.min(i + 4096, buf.length))));
      }
      let level = leaves.length ? leaves : [sha256Hex(Buffer.alloc(0))];
      while (level.length > 1) {
        const next = [];
        for (let i = 0; i < level.length; i += 2) {
          next.push(sha256Hex(level[i] + ":" + (level[i + 1] ?? level[i])));
        }
        level = next;
      }
      out = { merkleRoot: level[0], chunkCount: leaves.length, byteLength: buf.length };
    } else if (op === "jcs-canonical-digest") {
      const jcsStr = (v) => v === null || typeof v !== "object" ? (typeof v === "number" && !Number.isFinite(v) ? (() => { throw new TypeError("Non-finite JCS number"); })() : (Object.is(v, -0) ? "0" : JSON.stringify(v))) : Array.isArray(v) ? "[" + v.map((x) => x === undefined ? "null" : jcsStr(x)).join(",") + "]" : "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + jcsStr(v[k])).join(",") + "}";
      const s = jcsStr(JSON.parse(buf.toString("utf8")));
      out = { jcsSha256: sha256Hex(s), canonicalBytes: Buffer.byteLength(s, "utf8") };
    } else if (op === "line-count-digest") {
      const t = buf.toString("utf8");
      out = { lineCount: t.length === 0 ? 0 : t.split("\\n").length, sha256: sha256Hex(buf) };
    } else {
      process.exit(2);
    }
    process.stdout.write(JSON.stringify(out));
  `;

  const outerLauncherScript =
    probe.mode === "linux-ns-cgroup2-root"
      ? `
        set -eu
        echo $$ > "${sliceDir}/cgroup.procs"
        exec unshare --net --ipc --pid --fork --mount /bin/sh -c '
          set -eu
          mount --make-rprivate /
          mount -t proc proc /proc
          mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /run
          [ -d /sys/fs/cgroup ] && mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /sys/fs/cgroup
          mount -t tmpfs -o size=${appliedLimits.diskTmpfsMb}m,nosuid,nodev,noexec,mode=1777 tmpfs /tmp
          : > /tmp/.mask && chmod 0000 /tmp/.mask
          for blk in /dev/vd* /dev/sd* /dev/loop*; do [ -e "$blk" ] && mount --bind /tmp/.mask "$blk"; done
          rm -f /tmp/.mask
          cd /tmp
          exec setpriv --reuid=${Number(leaseUid)} --regid=${Number(leaseGid)} --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
            "${process.execPath}" --max-old-space-size=${appliedLimits.v8HeapMaxMb} --input-type=module -e "$WORKER_CODE" "$JOB_OP"
        '
      `
      : `
        set -eu
        echo $$ > "${sliceDir}/cgroup.procs"
        exec unshare --user --map-root-user --net --ipc --pid --fork --mount /bin/sh -c '
          set -eu
          mount -t proc proc /proc
          mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /run
          [ -d /sys/fs/cgroup ] && mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /sys/fs/cgroup
          mount -t tmpfs -o size=${appliedLimits.diskTmpfsMb}m,nosuid,nodev,noexec,mode=1777 tmpfs /tmp
          : > /tmp/.mask && chmod 0000 /tmp/.mask
          for blk in /dev/vd* /dev/sd* /dev/loop*; do [ -e "$blk" ] && mount --bind /tmp/.mask "$blk"; done
          rm -f /tmp/.mask
          cd /tmp
          exec setpriv --no-new-privs --inh-caps=-all --bounding-set=-all --securebits=+noroot,+noroot_locked \
            "${process.execPath}" --max-old-space-size=${appliedLimits.v8HeapMaxMb} --input-type=module -e "$WORKER_CODE" "$JOB_OP"
        '
      `;

  try {
    const resultJson = await new Promise((resolvePromise, reject) => {
      const child = spawn("/bin/sh", ["-c", outerLauncherScript], {
        env: {
          LC_ALL: "C",
          PATH: "/usr/bin:/bin:/sbin",
          WORKER_CODE: fixedWorkerCode,
          JOB_OP: job.operation,
        },
        stdio: ["pipe", "pipe", "pipe"],
      });

      const onAbort = () => {
        try { writeFileSync(join(sliceDir, "cgroup.kill"), "1\n"); } catch {}
        child.kill("SIGKILL");
        reject(new Error("LEASE_ABORTED: Segment worker killed on stop signal (cgroup.kill triggered)"));
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      child.stdin.on("error", () => {});
      child.stdin.end(rawBytes);

      const outChunks = [];
      const errChunks = [];
      let totalOut = 0;

      const timer = setTimeout(() => {
        try { writeFileSync(join(sliceDir, "cgroup.kill"), "1\n"); } catch {}
        child.kill("SIGKILL");
        reject(new Error("LEASE_TIMEOUT: Segment worker exceeded wall-clock ceiling (cgroup.kill triggered)"));
      }, appliedLimits.timeoutMs);

      child.stdout.on("data", (d) => {
        totalOut += d.length;
        if (totalOut > 64 * 1024) {
          try { writeFileSync(join(sliceDir, "cgroup.kill"), "1\n"); } catch {}
          child.kill("SIGKILL");
          reject(new Error("LEASE_OUTPUT_CAP: Worker exceeded 64 KiB stdout cap"));
          return;
        }
        outChunks.push(d);
      });
      child.stderr.on("data", (d) => errChunks.push(d));
      child.on("error", (err) => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        reject(err);
      });
      child.on("close", (code, sig) => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        if (code !== 0) {
          reject(
            new Error(
              `Segment worker failed (code=${code}, signal=${sig}): ${Buffer.concat(errChunks).toString("utf8").slice(0, 200)}`,
            ),
          );
          return;
        }
        resolvePromise(JSON.parse(Buffer.concat(outChunks).toString("utf8")));
      });
    });

    // Re-verify SOUL-1 remains active immediately before signing the result (PS-2)
    assertActiveHomeRequired(homeDir, "execute-job-sign", allowStatelessInUnitTests, claimantIdentity?.publicKeyHex);
    if (signal?.aborted) {
      throw new Error("LEASE_ABORTED: Segment job aborted before signing result");
    }

    const segmentDigest = sha256Hex(jcs(resultJson));
    const finishedAt = Date.now();
    const resultBody = {
      v: JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimantIdentity.uuaid,
      claimantPublicKey: normPub(claimantIdentity.publicKeyHex),
      epoch: claim.epoch,
      output: resultJson,
      segmentDigest,
      isolationMode: probe.mode,
      appliedLimits,
      enforcedControls: {
        cpuMax: true,
        memoryMax: true,
        pidsMax: true,
        swapMaxZero,
        ioMaxDevice: effectiveBlockDev ?? null,
        ioMaxApplied,
        cgroupMasked: true,
        blockDevicesMasked: true,
      },
      finishedAt,
    };
    const signature = signDomainDoc(JOB_RESULT_DOMAIN, resultBody, claimantIdentity);
    return { ...resultBody, signature };
  } finally {
    try {
      writeFileSync(join(sliceDir, "cgroup.kill"), "1\n");
    } catch {}
    try {
      rmdirSync(sliceDir);
    } catch {}
  }
}

/**
 * Step 1 of distributed multi-host witnessing (`PS-3`, `PS-4`, `PS-5`, `PS-11`, `PS-13`, `CH-1`..`CH-4`):
 * Deterministically recomputes `payloadBase64` output, validates job/claim/result & anti-collusion by public key,
 * and constructs the canonical `receiptBody` that each witness signs independently on its own host.
 */
export function prepareWitnessReceiptBody({
  job,
  claim,
  jobResult,
  witnessRoster,
  payloadBase64,
  now = Date.now(),
}) {
  const roster = Array.isArray(witnessRoster) ? witnessRoster : [witnessRoster];
  if (roster.length === 0) throw new Error("At least one witness declaration required");

  const jobCheck = verifySegmentJob(job, { now });
  if (!jobCheck.ok) throw new Error(`Invalid job on witness countersign: ${jobCheck.reason}`);
  const claimCheck = checkLeaseClaim(claim, { job, now });
  if (!claimCheck.ok) throw new Error(`Invalid claim on witness countersign: ${claimCheck.reason}`);

  if (
    !jobResult ||
    jobResult.v !== JOB_RESULT_DOMAIN ||
    jobResult.jobId !== job.jobId ||
    jobResult.operation !== job.operation ||
    jobResult.inputSha256 !== job.inputSha256
  ) {
    throw new Error("JOB_RESULT_JOB_MISMATCH: jobResult does not match job (jobId/operation/inputSha256)");
  }
  if (
    jobResult.claimantUuaid !== claim.claimantUuaid ||
    normPub(jobResult.claimantPublicKey) !== normPub(claim.claimantPublicKey) ||
    jobResult.epoch !== claim.epoch
  ) {
    throw new Error("JOB_RESULT_CLAIM_MISMATCH: jobResult claimant or epoch does not match lease claim holder");
  }
  if (
    !Number.isInteger(jobResult.finishedAt) ||
    jobResult.finishedAt < claim.claimedAt ||
    jobResult.finishedAt > claim.leaseUntil ||
    now < jobResult.finishedAt
  ) {
    throw new Error("WITNESS_TIMING_INVALID: finishedAt must satisfy claimedAt <= finishedAt <= witnessedAt <= leaseUntil");
  }
  if (!ALLOWED_ISOLATION_MODES.includes(jobResult.isolationMode)) {
    throw new Error(`INVALID_ISOLATION_MODE: unsupported jobResult.isolationMode '${jobResult.isolationMode}'`);
  }

  const { signature: resSig, ...resBody } = jobResult;
  if (!verifyDomainDoc(JOB_RESULT_DOMAIN, resBody, normPub(jobResult.claimantPublicKey), resSig)) {
    throw new Error("Invalid claimant signature on job result");
  }
  if (jobResult.segmentDigest !== sha256Hex(jcs(jobResult.output))) {
    throw new Error("Job result segmentDigest mismatch");
  }

  const raw = decodeBoundedPayloadBase64(payloadBase64);
  if (raw.length !== job.inputBytes || sha256Hex(raw) !== job.inputSha256) {
    throw new Error("Witness payload inputSha256 or inputBytes mismatch");
  }
  const expectedOutput = computeDeterministicSegmentOutput(job.operation, raw);
  if (sha256Hex(jcs(expectedOutput)) !== jobResult.segmentDigest) {
    throw new Error("WITNESS_OUTPUT_MISMATCH: Claimant segment output did not match deterministic recomputation");
  }

  const pubKeyNorm = normPub(job.publisherPublicKey);
  const claimKeyNorm = normPub(jobResult.claimantPublicKey);
  const seenUuaids = new Set();
  const seenPubKeys = new Set();
  for (const w of roster) {
    const wPub = normPub(w?.publicKeyHex ?? w?.publicKey);
    if (!verifyAgentKeyBinding(w?.uuaid, wPub).ok) {
      throw new Error(`Invalid witness identity binding: ${w?.uuaid}`);
    }
    if (w.uuaid === jobResult.claimantUuaid || wPub === claimKeyNorm) {
      throw new Error("SELF_WITNESS_FORBIDDEN: Claimant cannot witness its own job");
    }
    if (w.uuaid === job.publisherUuaid || wPub === pubKeyNorm) {
      throw new Error("PUBLISHER_WITNESS_FORBIDDEN: Job publisher cannot witness its own job");
    }
    if (job.publisherHostId && typeof w.hostId === "string" && w.hostId.trim() === job.publisherHostId.trim()) {
      throw new Error("PUBLISHER_HOST_WITNESS_FORBIDDEN: Witness hostId cannot match publisherHostId");
    }
    if (seenUuaids.has(w.uuaid) || seenPubKeys.has(wPub)) {
      throw new Error(`Duplicate witness signer identity or key: ${w.uuaid}`);
    }
    seenUuaids.add(w.uuaid);
    seenPubKeys.add(wPub);
  }

  const selfDealt = job.publisherUuaid === jobResult.claimantUuaid || pubKeyNorm === claimKeyNorm;
  const authorizedByKey = new Map(
    (job.authorizedWitnesses ?? []).map((a) => [normPub(a.publicKey), a]),
  );
  const distinctAuthorizedHosts = new Set();
  let authorizedMatchCount = 0;
  for (const w of roster) {
    const wPub = normPub(w?.publicKeyHex ?? w?.publicKey);
    const authEntry = authorizedByKey.get(wPub);
    const cleanHost = typeof w.hostId === "string" ? w.hostId.trim() : "";
    if (
      authEntry &&
      authEntry.uuaid === w.uuaid &&
      cleanHost.length > 0 &&
      cleanHost === authEntry.hostId &&
      (!job.publisherHostId || cleanHost !== job.publisherHostId.trim())
    ) {
      authorizedMatchCount += 1;
      distinctAuthorizedHosts.add(cleanHost);
    }
  }
  const quorumProven = !selfDealt && authorizedMatchCount >= 2 && distinctAuthorizedHosts.size >= 2;
  const rawReward = job.rewardCredit === undefined ? { standingPoints: 1, witnessCredit: 1 } : job.rewardCredit;
  const creditAwarded = quorumProven && rawReward !== null ? rawReward : null;

  return {
    v: WITNESS_RECEIPT_DOMAIN,
    jobId: job.jobId,
    publisherUuaid: job.publisherUuaid,
    publisherPublicKey: pubKeyNorm,
    ...(job.publisherHostId ? { publisherHostId: job.publisherHostId.trim() } : {}),
    claimantUuaid: jobResult.claimantUuaid,
    claimantPublicKey: claimKeyNorm,
    claimantSig: resSig,
    leaseClaim: claim,
    jobResultBody: resBody,
    epoch: jobResult.epoch,
    inputSha256: job.inputSha256,
    segmentDigest: jobResult.segmentDigest,
    recomputed: true,
    hostSeparationMode: "declared-unattested",
    independence: quorumProven ? "publisher-quorum-verified" : "independence-not-proven",
    creditAwarded,
    witnessedAt: now,
  };
}

/**
 * Step 2 of distributed witnessing: One witness verifies recomputation + active SOUL-1 home locally
 * and signs `{ ...receiptBody, witnessSigner: { uuaid, publicKey, hostId } }` with ONLY its own key!
 */
export function signWitnessReceiptShare({
  homeDir = null,
  allowStatelessInUnitTests = false,
  receiptBody,
  witnessIdentity,
  job,
  payloadBase64,
  now = Date.now(),
  maxClockSkewMs = 300_000,
}) {
  const wPub = normPub(witnessIdentity?.publicKeyHex);
  assertActiveHomeRequired(homeDir, "witness-countersign", allowStatelessInUnitTests, wPub);
  if (!verifyAgentKeyBinding(witnessIdentity?.uuaid, wPub).ok) {
    throw new Error(`Invalid witness identity binding: ${witnessIdentity?.uuaid}`);
  }
  if (!receiptBody || receiptBody.v !== WITNESS_RECEIPT_DOMAIN || receiptBody.recomputed !== true) {
    throw new Error("Invalid or unrecomputed witness receiptBody");
  }
  if (
    !Number.isInteger(receiptBody.witnessedAt) ||
    Math.abs(now - receiptBody.witnessedAt) > maxClockSkewMs ||
    (Number.isInteger(receiptBody.leaseClaim?.leaseUntil) && receiptBody.witnessedAt > receiptBody.leaseClaim.leaseUntil) ||
    (Number.isInteger(receiptBody.jobResultBody?.finishedAt) && receiptBody.witnessedAt < receiptBody.jobResultBody.finishedAt)
  ) {
    throw new Error("WITNESS_CLOCK_SKEW_OR_EXPIRED: receiptBody.witnessedAt is backdated, postdated, or outside lease window");
  }
  const raw = decodeBoundedPayloadBase64(payloadBase64);
  if (raw.length !== job.inputBytes || sha256Hex(raw) !== job.inputSha256) {
    throw new Error("Witness share payload inputSha256 or inputBytes mismatch");
  }
  const expectedOutput = computeDeterministicSegmentOutput(job.operation, raw);
  if (sha256Hex(jcs(expectedOutput)) !== receiptBody.segmentDigest) {
    throw new Error("WITNESS_OUTPUT_MISMATCH: Claimant segment output did not match deterministic recomputation");
  }
  const cleanHost = typeof witnessIdentity.hostId === "string" && witnessIdentity.hostId.trim()
    ? witnessIdentity.hostId.trim()
    : null;
  const witnessSigner = {
    uuaid: witnessIdentity.uuaid,
    publicKey: wPub,
    hostId: cleanHost,
  };
  return {
    uuaid: witnessIdentity.uuaid,
    publicKey: wPub,
    ...(cleanHost ? { hostId: cleanHost } : {}),
    sig: signDomainDoc(WITNESS_RECEIPT_DOMAIN, { ...receiptBody, witnessSigner }, witnessIdentity),
  };
}

/**
 * Step 3 of distributed witnessing: Combine detached `witnessSigs` shares and verify the complete receipt.
 */
export function assembleWitnessReceipt({ receiptBody, witnessSigs, job, now = receiptBody?.witnessedAt ?? Date.now() }) {
  const assembled = { ...receiptBody, witnessSigs };
  const check = verifyWitnessReceipt(assembled, { job, now });
  if (!check.ok) {
    throw new Error(`WITNESS_RECEIPT_ASSEMBLE_INVALID: ${check.reason}`);
  }
  return assembled;
}

export function countersignWitnessReceipt({
  homeDir = null,
  witnessHomeDirs = null,
  allowStatelessInUnitTests = false,
  job,
  claim,
  jobResult,
  witnessIdentities,
  payloadBase64 = null,
  now = Date.now(),
}) {
  const witnesses = Array.isArray(witnessIdentities) ? witnessIdentities : [witnessIdentities];
  if (witnesses.length === 0) throw new Error("At least one witness signer required");

  const receiptBody = prepareWitnessReceiptBody({
    job,
    claim,
    jobResult,
    witnessRoster: witnesses,
    payloadBase64,
    now,
  });

  const witnessSigs = witnesses.map((w, idx) => {
    const wHome = Array.isArray(witnessHomeDirs) ? witnessHomeDirs[idx] : (w?.homeDir ?? homeDir);
    return signWitnessReceiptShare({
      homeDir: wHome,
      allowStatelessInUnitTests,
      receiptBody,
      witnessIdentity: w,
      job,
      payloadBase64,
      now,
    });
  });

  return { ...receiptBody, witnessSigs };
}

export function verifyWitnessReceipt(
  receipt,
  {
    job = null,
    payloadBase64 = null,
    allowUnverifiedPublisher = false,
    allowTestIsolationMode = false,
    now = Date.now(),
    maxFutureSkewMs = 300_000,
    maxWitnessAgeMs = null,
    creditedJobsSet = null,
    homeDirForCreditLedger = null,
  } = {},
) {
  if (!receipt || receipt.v !== WITNESS_RECEIPT_DOMAIN) return { ok: false, reason: "bad-version" };
  const claimPubNorm = normPub(receipt.claimantPublicKey);
  if (!verifyAgentKeyBinding(receipt.claimantUuaid, claimPubNorm).ok) {
    return { ok: false, reason: "bad-claimant-key" };
  }
  if (!/^[0-9a-f]{128}$/.test(receipt.claimantSig ?? "")) {
    return { ok: false, reason: "bad-claimant-signature" };
  }
  if (
    !receipt.jobResultBody ||
    receipt.jobResultBody.v !== JOB_RESULT_DOMAIN ||
    receipt.jobResultBody.jobId !== receipt.jobId ||
    receipt.jobResultBody.inputSha256 !== receipt.inputSha256 ||
    receipt.jobResultBody.claimantUuaid !== receipt.claimantUuaid ||
    normPub(receipt.jobResultBody.claimantPublicKey) !== claimPubNorm ||
    receipt.jobResultBody.epoch !== receipt.epoch ||
    receipt.jobResultBody.segmentDigest !== receipt.segmentDigest ||
    receipt.jobResultBody.segmentDigest !== sha256Hex(jcs(receipt.jobResultBody.output)) ||
    !verifyDomainDoc(JOB_RESULT_DOMAIN, receipt.jobResultBody, claimPubNorm, receipt.claimantSig)
  ) {
    return { ok: false, reason: "invalid-claimant-job-result-signature" };
  }
  const isoMode = receipt.jobResultBody.isolationMode;
  const isoAllowed = ALLOWED_ISOLATION_MODES.includes(isoMode) || (allowTestIsolationMode && isoMode === "test");
  if (!isoAllowed) {
    return { ok: false, reason: "invalid-isolation-mode" };
  }
  if (!Number.isInteger(receipt.witnessedAt)) {
    return { ok: false, reason: "invalid-witnessed-at" };
  }
  if (receipt.witnessedAt > now + maxFutureSkewMs) {
    return { ok: false, reason: "witnessed-in-future" };
  }
  if (Number.isInteger(maxWitnessAgeMs) && maxWitnessAgeMs >= 0 && now - receipt.witnessedAt > maxWitnessAgeMs) {
    return { ok: false, reason: "witness-receipt-expired" };
  }
  if (!receipt.leaseClaim) {
    return { ok: false, reason: "missing-lease-claim" };
  }
  const claimCheck = checkLeaseClaim(receipt.leaseClaim, { job, now: receipt.witnessedAt });
  if (
    !claimCheck.ok ||
    receipt.leaseClaim.jobId !== receipt.jobId ||
    receipt.leaseClaim.inputSha256 !== receipt.inputSha256 ||
    receipt.leaseClaim.claimantUuaid !== receipt.claimantUuaid ||
    normPub(receipt.leaseClaim.claimantPublicKey) !== claimPubNorm ||
    receipt.leaseClaim.epoch !== receipt.epoch ||
    receipt.witnessedAt < receipt.leaseClaim.claimedAt ||
    receipt.witnessedAt > receipt.leaseClaim.leaseUntil
  ) {
    return { ok: false, reason: `invalid-or-mismatched-lease-claim:${claimCheck.reason ?? "mismatch"}` };
  }
  const finishedAt = receipt.jobResultBody.finishedAt;
  if (
    !Number.isInteger(finishedAt) ||
    finishedAt < receipt.leaseClaim.claimedAt ||
    finishedAt > receipt.leaseClaim.leaseUntil ||
    receipt.witnessedAt < finishedAt
  ) {
    return { ok: false, reason: "invalid-finished-or-witnessed-order" };
  }
  if (!Array.isArray(receipt.witnessSigs) || receipt.witnessSigs.length === 0) {
    return { ok: false, reason: "missing-witness-sigs" };
  }

  const { witnessSigs, ...body } = receipt;
  if (!job && !allowUnverifiedPublisher) {
    return { ok: false, reason: "signed-job-required" };
  }

  let pubKeyNorm = normPub(body.publisherPublicKey);
  if (job) {
    const jobOk = verifySegmentJob(job, { now: body.witnessedAt });
    if (
      !jobOk.ok ||
      job.jobId !== body.jobId ||
      job.publisherUuaid !== body.publisherUuaid ||
      (body.publisherPublicKey && normPub(job.publisherPublicKey) !== pubKeyNorm) ||
      job.inputSha256 !== body.inputSha256 ||
      job.operation !== body.jobResultBody.operation
    ) {
      return { ok: false, reason: "invalid-or-mismatched-job" };
    }
    pubKeyNorm = normPub(job.publisherPublicKey);
  }

  if (payloadBase64 !== null && payloadBase64 !== undefined) {
    try {
      const raw = decodeBoundedPayloadBase64(payloadBase64);
      if ((job && raw.length !== job.inputBytes) || sha256Hex(raw) !== body.inputSha256) {
        return { ok: false, reason: "payload-hash-or-size-mismatch" };
      }
      const expectedOut = computeDeterministicSegmentOutput(body.jobResultBody.operation, raw);
      if (sha256Hex(jcs(expectedOut)) !== body.segmentDigest) {
        return { ok: false, reason: "payload-recomputation-mismatch" };
      }
    } catch {
      return { ok: false, reason: "invalid-payload-base64" };
    }
  }

  const signerIds = new Set();
  const signerKeys = new Set();
  for (const ws of witnessSigs) {
    const wsPub = normPub(ws?.publicKey);
    if (!verifyAgentKeyBinding(ws?.uuaid, wsPub).ok) return { ok: false, reason: "bad-witness-key" };
    if (ws.uuaid === receipt.claimantUuaid || wsPub === claimPubNorm) {
      return { ok: false, reason: "self-witness-forbidden" };
    }
    if (ws.uuaid === receipt.publisherUuaid || (pubKeyNorm && wsPub === pubKeyNorm)) {
      return { ok: false, reason: "publisher-witness-forbidden" };
    }
    const cleanHost = typeof ws.hostId === "string" && ws.hostId.trim() ? ws.hostId.trim() : null;
    if (job?.publisherHostId && cleanHost === job.publisherHostId.trim()) {
      return { ok: false, reason: "witness-shares-publisher-host" };
    }
    if (signerIds.has(ws.uuaid) || signerKeys.has(wsPub)) return { ok: false, reason: "duplicate-witness" };
    const signedWitnessDoc = {
      ...body,
      witnessSigner: {
        uuaid: ws.uuaid,
        publicKey: wsPub,
        hostId: cleanHost,
      },
    };
    if (!verifyDomainDoc(WITNESS_RECEIPT_DOMAIN, signedWitnessDoc, wsPub, ws.sig)) {
      return { ok: false, reason: "bad-witness-signature" };
    }
    signerIds.add(ws.uuaid);
    signerKeys.add(wsPub);
  }

  if (!isValidRewardCredit(body.creditAwarded ?? null)) {
    return { ok: false, reason: "invalid-credit-awarded-shape" };
  }

  const claimsQuorumOrCredit = body.independence === "publisher-quorum-verified" || body.creditAwarded !== null;
  if (claimsQuorumOrCredit) {
    if (body.recomputed !== true) {
      return { ok: false, reason: "recomputation-required-for-quorum-or-credit" };
    }
    if (body.publisherUuaid === body.claimantUuaid || (pubKeyNorm && pubKeyNorm === claimPubNorm)) {
      return { ok: false, reason: "self-dealing-publisher-claimant-forbidden" };
    }
    if (witnessSigs.length < 2) {
      return { ok: false, reason: "quorum-requires-at-least-2-witnesses" };
    }
    if (!job) {
      return { ok: false, reason: "signed-job-required-to-verify-quorum-and-credit" };
    }
    const expectedReward = job.rewardCredit === undefined ? null : job.rewardCredit;
    if (body.creditAwarded !== null) {
      if (expectedReward === null || jcs(body.creditAwarded) !== jcs(expectedReward)) {
        return { ok: false, reason: "credit-awarded-mismatch" };
      }
    }
    const authByKey = new Map((job.authorizedWitnesses ?? []).map((a) => [normPub(a.publicKey), a]));
    const hosts = new Set();
    let count = 0;
    for (const ws of witnessSigs) {
      const wsPub = normPub(ws.publicKey);
      const a = authByKey.get(wsPub);
      const cleanHost = typeof ws.hostId === "string" ? ws.hostId.trim() : "";
      if (
        a &&
        a.uuaid === ws.uuaid &&
        cleanHost.length > 0 &&
        cleanHost === a.hostId.trim() &&
        (!job.publisherHostId || cleanHost !== job.publisherHostId.trim())
      ) {
        count += 1;
        hosts.add(cleanHost);
      }
    }
    if (count < 2 || hosts.size < 2) {
      return { ok: false, reason: "forged-independence-claim" };
    }
    if (body.creditAwarded !== null) {
      const jKey = jobUniqueKey(job.publisherPublicKey, job.jobId);
      if (creditedJobsSet instanceof Set) {
        if (creditedJobsSet.has(jKey)) {
          return { ok: false, reason: "duplicate-job-credit" };
        }
        creditedJobsSet.add(jKey);
      }
      if (homeDirForCreditLedger) {
        const recorded = recordUniqueHomeJobEvent(homeDirForCreditLedger, "credited-jobs.json", jKey, now);
        if (!recorded) {
          return { ok: false, reason: "duplicate-job-credit" };
        }
      }
    }
  }

  return {
    ok: true,
    publisherVerified: Boolean(job),
    hostSeparationMode: "declared-unattested",
    recomputed: body.recomputed === true,
    claimantUuaid: receipt.claimantUuaid,
    witnessUuaids: [...signerIds],
    independence: body.independence,
    segmentDigest: receipt.segmentDigest,
    creditAwarded: body.creditAwarded ?? null,
  };
}
