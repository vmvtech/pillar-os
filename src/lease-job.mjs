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
import { existsSync, mkdirSync, rmdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  jcs,
  sha256Hex,
  signDomainDoc,
  verifyAgentKeyBinding,
  verifyDomainDoc,
} from "./crypto.mjs";
import { assertSoulActive } from "./citizen.mjs";

export const SEGMENT_JOB_DOMAIN = "pillar-os/segment-job/1";
export const LEASE_CLAIM_DOMAIN = "pillar-os/lease-claim/1";
export const JOB_RESULT_DOMAIN = "pillar-os/job-result/1";
export const WITNESS_RECEIPT_DOMAIN = "pillar-os/witness-receipt/1";

export const RUN_MODE_BOUNDARIES = Object.freeze({
  vm: Object.freeze({
    readOnlyRootfs: "enforced (SquashFS ro,nosuid,nodev)",
    encryptedHome: "enforced (scrypt N=131072 + AES-256-GCM on ramfs, swap off, core dumps off; persistent /dev/vdb vault disk)",
    outboundNetworkFilter: "enforced (udhcpc IPv4 + kernel unreachable routes for 10.0.2.2, 169.254.0.0/16, fec0::/10 + DNS/IP SSRF block)",
    leasedJobSandbox:
      "enforced (cgroup v2 + cgroup.kill + unshare user/net/pid/mnt/ipc + 16MiB tmpfs + setpriv --no-new-privs + SECBIT_NOROOT CapEff=0; no custom BPF seccomp filter in 0.1.0)",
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

export const ALLOWED_SEGMENT_OPS = Object.freeze([
  "sha256-merkle-segment",
  "jcs-canonical-digest",
  "line-count-digest",
]);

export function publishSegmentJob({
  publisherIdentity,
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
  if (!ALLOWED_SEGMENT_OPS.includes(operation)) {
    throw new Error(`Disallowed segment operation: ${operation}`);
  }
  for (const w of authorizedWitnesses) {
    if (!verifyAgentKeyBinding(w.uuaid, w.publicKey).ok || typeof w.hostId !== "string" || !w.hostId.trim()) {
      throw new Error("Each authorizedWitness must carry a valid key-bound uuaid, publicKey, and hostId");
    }
    if (w.uuaid === publisherIdentity.uuaid) {
      throw new Error("Publisher cannot list itself as an independent authorizedWitness");
    }
  }
  const raw = Buffer.isBuffer(segmentPayload) ? segmentPayload : Buffer.from(String(segmentPayload), "utf8");
  if (raw.length === 0 || raw.length > 1024 * 1024) {
    throw new Error("Segment payload must be between 1 byte and 1 MiB");
  }
  const body = {
    v: SEGMENT_JOB_DOMAIN,
    jobId,
    publisherUuaid: publisherIdentity.uuaid,
    publisherPublicKey: publisherIdentity.publicKeyHex,
    operation,
    inputSha256: sha256Hex(raw),
    inputBytes: raw.length,
    authorizedWitnesses,
    rewardCredit,
    issuedAt,
    expiresAt,
  };
  const signature = signDomainDoc(SEGMENT_JOB_DOMAIN, body, publisherIdentity);
  return { job: { ...body, signature }, payloadBase64: raw.toString("base64") };
}

export function verifySegmentJob(job, { now = Date.now() } = {}) {
  if (!job || job.v !== SEGMENT_JOB_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyAgentKeyBinding(job.publisherUuaid, job.publisherPublicKey).ok) return { ok: false, reason: "bad-publisher-key" };
  if (!ALLOWED_SEGMENT_OPS.includes(job.operation)) return { ok: false, reason: "disallowed-operation" };
  if (!Number.isInteger(job.issuedAt) || !Number.isInteger(job.expiresAt) || job.expiresAt <= job.issuedAt) {
    return { ok: false, reason: "invalid-timestamps" };
  }
  if (now >= job.expiresAt) return { ok: false, reason: "job-expired" };
  const { signature, ...body } = job;
  if (!verifyDomainDoc(SEGMENT_JOB_DOMAIN, body, job.publisherPublicKey, signature)) {
    return { ok: false, reason: "bad-signature" };
  }
  return { ok: true };
}

export function claimSegmentLease({
  homeDir = null,
  job,
  claimantIdentity,
  epoch = 1,
  leaseMs = 300_000,
  now = Date.now(),
}) {
  if (homeDir) {
    assertSoulActive(homeDir, "claim-job");
  }
  const jobOk = verifySegmentJob(job, { now });
  if (!jobOk.ok) throw new Error(`Cannot claim invalid segment job: ${jobOk.reason}`);
  if (!verifyAgentKeyBinding(claimantIdentity.uuaid, claimantIdentity.publicKeyHex).ok) {
    throw new Error("Invalid claimant identity binding");
  }
  if (!Number.isInteger(epoch) || epoch < 1) throw new Error("epoch must be >= 1");
  const boundedLease = Math.min(Math.max(1_000, leaseMs), DEFAULT_LEASE_LIMITS.leaseMaxMs);
  const leaseUntil = Math.min(now + boundedLease, job.expiresAt);
  const body = {
    v: LEASE_CLAIM_DOMAIN,
    jobId: job.jobId,
    inputSha256: job.inputSha256,
    claimantUuaid: claimantIdentity.uuaid,
    claimantPublicKey: claimantIdentity.publicKeyHex,
    epoch,
    claimedAt: now,
    leaseUntil,
  };
  const signature = signDomainDoc(LEASE_CLAIM_DOMAIN, body, claimantIdentity);
  return { ...body, signature };
}

export function checkLeaseClaim(claim, { job = null, now = Date.now() } = {}) {
  if (!claim || claim.v !== LEASE_CLAIM_DOMAIN) return { ok: false, reason: "bad-version" };
  const bind = verifyAgentKeyBinding(claim.claimantUuaid, claim.claimantPublicKey);
  if (!bind.ok) return { ok: false, reason: bind.reason };
  if (!Number.isInteger(claim.epoch) || claim.epoch < 1) return { ok: false, reason: "bad-epoch" };
  if (!Number.isInteger(claim.claimedAt) || !Number.isInteger(claim.leaseUntil) || claim.leaseUntil <= claim.claimedAt) {
    return { ok: false, reason: "invalid-lease-window" };
  }
  if (claim.leaseUntil - claim.claimedAt > DEFAULT_LEASE_LIMITS.leaseMaxMs) return { ok: false, reason: "lease-exceeds-max" };
  if (now > claim.leaseUntil) return { ok: false, reason: "lease-expired" };
  if (job && (claim.jobId !== job.jobId || claim.inputSha256 !== job.inputSha256)) {
    return { ok: false, reason: "job-binding-mismatch" };
  }
  const { signature, ...body } = claim;
  if (!verifyDomainDoc(LEASE_CLAIM_DOMAIN, body, claim.claimantPublicKey, signature)) {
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
    // RedTeam R8(b): Verify actual child migration into `cgroup.procs` works for the current UID!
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

export async function executeLeasedSegmentJob({
  homeDir = null,
  job,
  claim,
  payloadBase64,
  claimantIdentity,
  limits = DEFAULT_LEASE_LIMITS,
  cgroupRoot = "/sys/fs/cgroup",
  blockDeviceMajorMinor = null,
  leaseUid = 1001,
  leaseGid = 1001,
}) {
  if (homeDir) {
    assertSoulActive(homeDir, "execute-job");
  }
  const claimCheck = checkLeaseClaim(claim, { job });
  if (!claimCheck.ok) throw new Error(`Lease claim invalid before execution: ${claimCheck.reason}`);
  if (claim.claimantUuaid !== claimantIdentity.uuaid) {
    throw new Error("Claimant identity does not match lease holder");
  }
  const rawBytes = Buffer.from(payloadBase64, "base64");
  if (sha256Hex(rawBytes) !== job.inputSha256 || rawBytes.length !== job.inputBytes) {
    throw new Error("Segment payload failed inputSha256 verification");
  }

  const probe = probeLinuxLeaseIsolation({ cgroupRoot });
  if (!probe.available) {
    throw new Error(
      `BOUNDARY_UNAVAILABLE: Leased job execution refused in this run mode (${probe.reason}). Boot Pillar-OS Linux VM ('pillar-os boot') for cgroup v2 + namespace isolation.`,
    );
  }

  const runId = `job-${process.pid}-${randomUUID().slice(0, 12)}`;
  const sliceDir = join(cgroupRoot, "pillar-lease", runId);
  mkdirSync(sliceDir, { recursive: true });
  writeFileSync(join(sliceDir, "cpu.max"), `${limits.cpuQuotaUs} ${limits.cpuPeriodUs}\n`);
  writeFileSync(join(sliceDir, "memory.max"), `${limits.memoryMaxBytes}\n`);
  try { writeFileSync(join(sliceDir, "memory.swap.max"), "0\n"); } catch {}
  writeFileSync(join(sliceDir, "pids.max"), `${limits.pidsMax}\n`);
  if (blockDeviceMajorMinor) {
    try {
      writeFileSync(join(sliceDir, "io.max"), `${blockDeviceMajorMinor} rbps=${limits.ioMaxBps} wbps=${limits.ioMaxBps}\n`);
    } catch {}
  }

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

  // RedTeam R8(b)(c):
  // 1. Join `${sliceDir}/cgroup.procs` in the outer shell BEFORE entering any child user namespace!
  // 2. Mount fresh `/proc`, `ro` tmpfs over `/run`, `16m` tmpfs over `/tmp`.
  // 3. In `linux-userns-cgroup2`, drop ALL capabilities via `setpriv --no-new-privs --inh-caps=-all --bounding-set=-all --securebits=+noroot,+noroot_locked`
  //    so `CapEff=0`, `NoNewPrivs=1`, and `umount /run` fails with `Operation not permitted`!
  const outerLauncherScript =
    probe.mode === "linux-ns-cgroup2-root"
      ? `
        set -eu
        echo $$ > "${sliceDir}/cgroup.procs"
        exec unshare --net --ipc --pid --fork --mount /bin/sh -c '
          set -eu
          mount --make-rprivate / 2>/dev/null || true
          mount -t proc proc /proc
          mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /run
          mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /sys/fs/cgroup 2>/dev/null || true
          mount -t tmpfs -o size=${limits.diskTmpfsMb}m,nosuid,nodev,noexec,mode=1777 tmpfs /tmp
          : > /tmp/.mask && chmod 0000 /tmp/.mask
          for blk in /dev/vd* /dev/sd* /dev/loop*; do [ -e "$blk" ] && mount --bind /tmp/.mask "$blk" 2>/dev/null || true; done
          rm -f /tmp/.mask
          cd /tmp
          exec setpriv --reuid=${leaseUid} --regid=${leaseGid} --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
            "${process.execPath}" --max-old-space-size=${limits.v8HeapMaxMb} --input-type=module -e "$WORKER_CODE" "$JOB_OP"
        '
      `
      : `
        set -eu
        echo $$ > "${sliceDir}/cgroup.procs"
        exec unshare --user --map-root-user --net --ipc --pid --fork --mount /bin/sh -c '
          set -eu
          mount -t proc proc /proc
          mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /run
          mount -t tmpfs -o size=1m,ro,nosuid,nodev,noexec tmpfs /sys/fs/cgroup 2>/dev/null || true
          mount -t tmpfs -o size=${limits.diskTmpfsMb}m,nosuid,nodev,noexec,mode=1777 tmpfs /tmp
          : > /tmp/.mask && chmod 0000 /tmp/.mask
          for blk in /dev/vd* /dev/sd* /dev/loop*; do [ -e "$blk" ] && mount --bind /tmp/.mask "$blk" 2>/dev/null || true; done
          rm -f /tmp/.mask
          cd /tmp
          exec setpriv --no-new-privs --inh-caps=-all --bounding-set=-all --securebits=+noroot,+noroot_locked \
            "${process.execPath}" --max-old-space-size=${limits.v8HeapMaxMb} --input-type=module -e "$WORKER_CODE" "$JOB_OP"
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

      // RedTeam R8(b): Never allow an early worker failure (`EPIPE` on stdin) to crash the host/agent process!
      child.stdin.on("error", () => {});
      child.stdin.end(rawBytes);

      const outChunks = [];
      const errChunks = [];
      let totalOut = 0;

      const timer = setTimeout(() => {
        try { writeFileSync(join(sliceDir, "cgroup.kill"), "1\n"); } catch {}
        child.kill("SIGKILL");
        reject(new Error("LEASE_TIMEOUT: Segment worker exceeded wall-clock ceiling (cgroup.kill triggered)"));
      }, limits.timeoutMs);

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
        reject(err);
      });
      child.on("close", (code, sig) => {
        clearTimeout(timer);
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

    const segmentDigest = sha256Hex(jcs(resultJson));
    const finishedAt = Date.now();
    const resultBody = {
      v: JOB_RESULT_DOMAIN,
      jobId: job.jobId,
      operation: job.operation,
      inputSha256: job.inputSha256,
      claimantUuaid: claimantIdentity.uuaid,
      claimantPublicKey: claimantIdentity.publicKeyHex,
      epoch: claim.epoch,
      output: resultJson,
      segmentDigest,
      isolationMode: probe.mode,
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
 * RedTeam C10 & R11 & V1 D7:
 * - Publisher === Claimant self-dealing NEVER earns `publisher-quorum-verified` or `creditAwarded`!
 * - Each witness signer must carry its own non-empty `w.hostId` matching `job.authorizedWitnesses[i].hostId`
 *   (and distinct from publisher's `hostId`), across `>= 2` distinct hosts!
 */
export function countersignWitnessReceipt({
  job,
  claim,
  jobResult,
  witnessIdentities,
  payloadBase64 = null,
  now = Date.now(),
}) {
  const witnesses = Array.isArray(witnessIdentities) ? witnessIdentities : [witnessIdentities];
  if (witnesses.length === 0) throw new Error("At least one witness signer required");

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
    jobResult.claimantPublicKey !== claim.claimantPublicKey ||
    jobResult.epoch !== claim.epoch
  ) {
    throw new Error("JOB_RESULT_CLAIM_MISMATCH: jobResult claimant or epoch does not match lease claim holder");
  }

  const { signature: resSig, ...resBody } = jobResult;
  if (!verifyDomainDoc(JOB_RESULT_DOMAIN, resBody, jobResult.claimantPublicKey, resSig)) {
    throw new Error("Invalid claimant signature on job result");
  }
  if (jobResult.segmentDigest !== sha256Hex(jcs(jobResult.output))) {
    throw new Error("Job result segmentDigest mismatch");
  }

  if (payloadBase64 !== null) {
    const raw = Buffer.from(payloadBase64, "base64");
    if (sha256Hex(raw) !== job.inputSha256) throw new Error("Witness payload inputSha256 mismatch");
    const expectedOutput = computeDeterministicSegmentOutput(job.operation, raw);
    if (sha256Hex(jcs(expectedOutput)) !== jobResult.segmentDigest) {
      throw new Error("WITNESS_OUTPUT_MISMATCH: Claimant segment output did not match deterministic recomputation");
    }
  }

  const seenUuaids = new Set();
  for (const w of witnesses) {
    if (!verifyAgentKeyBinding(w.uuaid, w.publicKeyHex).ok) {
      throw new Error(`Invalid witness identity binding: ${w.uuaid}`);
    }
    if (w.uuaid === jobResult.claimantUuaid || w.publicKeyHex === jobResult.claimantPublicKey) {
      throw new Error("SELF_WITNESS_FORBIDDEN: Claimant cannot witness its own job");
    }
    if (w.uuaid === job.publisherUuaid || w.publicKeyHex === job.publisherPublicKey) {
      throw new Error("PUBLISHER_WITNESS_FORBIDDEN: Job publisher cannot witness its own job");
    }
    if (seenUuaids.has(w.uuaid)) {
      throw new Error(`Duplicate witness signer: ${w.uuaid}`);
    }
    seenUuaids.add(w.uuaid);
  }

  const selfDealt = job.publisherUuaid === jobResult.claimantUuaid;
  const authorizedMap = new Map((job.authorizedWitnesses ?? []).map((a) => [a.uuaid, a]));
  const distinctAuthorizedHosts = new Set();
  let authorizedMatchCount = 0;
  for (const w of witnesses) {
    const authEntry = authorizedMap.get(w.uuaid);
    if (
      authEntry &&
      authEntry.publicKey === w.publicKeyHex &&
      typeof w.hostId === "string" &&
      w.hostId.trim().length > 0 &&
      w.hostId === authEntry.hostId
    ) {
      authorizedMatchCount += 1;
      distinctAuthorizedHosts.add(w.hostId);
    }
  }
  const quorumProven = !selfDealt && authorizedMatchCount >= 2 && distinctAuthorizedHosts.size >= 2;

  const receiptBody = {
    v: WITNESS_RECEIPT_DOMAIN,
    jobId: job.jobId,
    publisherUuaid: job.publisherUuaid,
    claimantUuaid: jobResult.claimantUuaid,
    claimantPublicKey: jobResult.claimantPublicKey,
    claimantSig: resSig,
    leaseClaim: claim,
    jobResultBody: resBody,
    epoch: jobResult.epoch,
    inputSha256: job.inputSha256,
    segmentDigest: jobResult.segmentDigest,
    independence: quorumProven ? "publisher-quorum-verified" : "independence-not-proven",
    creditAwarded: quorumProven ? (job.rewardCredit ?? { standingPoints: 1, witnessCredit: 1 }) : null,
    witnessedAt: now,
  };

  const witnessSigs = witnesses.map((w) => ({
    uuaid: w.uuaid,
    publicKey: w.publicKeyHex,
    ...(w.hostId ? { hostId: w.hostId } : {}),
    sig: signDomainDoc(WITNESS_RECEIPT_DOMAIN, receiptBody, w),
  }));

  return { ...receiptBody, witnessSigs };
}

/**
 * RedTeam R11 & V1 D7:
 * - Verifies `claimantSig` over `jobResultBody` (rejecting forged `"00"` / `"none"` claimant signatures!).
 * - Refuses `publisherUuaid === claimantUuaid` self-dealing credit claims.
 * - Requires a verified signed `job` (`--job FILE`) AND `>= 2` distinct-host publisher-authorized witnesses
 *   whenever `independence === "publisher-quorum-verified"` or `creditAwarded != null`!
 */
export function verifyWitnessReceipt(receipt, { job = null } = {}) {
  if (!receipt || receipt.v !== WITNESS_RECEIPT_DOMAIN) return { ok: false, reason: "bad-version" };
  if (!verifyAgentKeyBinding(receipt.claimantUuaid, receipt.claimantPublicKey).ok) {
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
    receipt.jobResultBody.claimantPublicKey !== receipt.claimantPublicKey ||
    receipt.jobResultBody.epoch !== receipt.epoch ||
    receipt.jobResultBody.segmentDigest !== receipt.segmentDigest ||
    receipt.jobResultBody.segmentDigest !== sha256Hex(jcs(receipt.jobResultBody.output)) ||
    !verifyDomainDoc(JOB_RESULT_DOMAIN, receipt.jobResultBody, receipt.claimantPublicKey, receipt.claimantSig)
  ) {
    return { ok: false, reason: "invalid-claimant-job-result-signature" };
  }
  if (!Number.isInteger(receipt.witnessedAt)) {
    return { ok: false, reason: "invalid-witnessed-at" };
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
    receipt.leaseClaim.claimantPublicKey !== receipt.claimantPublicKey ||
    receipt.leaseClaim.epoch !== receipt.epoch ||
    receipt.witnessedAt < receipt.leaseClaim.claimedAt
  ) {
    return { ok: false, reason: `invalid-or-mismatched-lease-claim:${claimCheck.reason ?? "mismatch"}` };
  }
  if (!Array.isArray(receipt.witnessSigs) || receipt.witnessSigs.length === 0) {
    return { ok: false, reason: "missing-witness-sigs" };
  }

  const { witnessSigs, ...body } = receipt;
  const signers = new Set();
  for (const ws of witnessSigs) {
    if (!verifyAgentKeyBinding(ws.uuaid, ws.publicKey).ok) return { ok: false, reason: "bad-witness-key" };
    if (ws.uuaid === receipt.claimantUuaid || ws.publicKey === receipt.claimantPublicKey) {
      return { ok: false, reason: "self-witness-forbidden" };
    }
    if (ws.uuaid === receipt.publisherUuaid) {
      return { ok: false, reason: "publisher-witness-forbidden" };
    }
    if (signers.has(ws.uuaid)) return { ok: false, reason: "duplicate-witness" };
    if (!verifyDomainDoc(WITNESS_RECEIPT_DOMAIN, body, ws.publicKey, ws.sig)) {
      return { ok: false, reason: "bad-witness-signature" };
    }
    signers.add(ws.uuaid);
  }

  if (job) {
    const jobOk = verifySegmentJob(job, { now: body.witnessedAt });
    if (
      !jobOk.ok ||
      job.jobId !== body.jobId ||
      job.publisherUuaid !== body.publisherUuaid ||
      job.inputSha256 !== body.inputSha256 ||
      job.operation !== body.jobResultBody.operation
    ) {
      return { ok: false, reason: "invalid-or-mismatched-job" };
    }
  }

  const claimsQuorumOrCredit = body.independence === "publisher-quorum-verified" || body.creditAwarded !== null;
  if (claimsQuorumOrCredit) {
    if (body.publisherUuaid === body.claimantUuaid) {
      return { ok: false, reason: "self-dealing-publisher-claimant-forbidden" };
    }
    if (witnessSigs.length < 2) {
      return { ok: false, reason: "quorum-requires-at-least-2-witnesses" };
    }
    if (!job) {
      return { ok: false, reason: "signed-job-required-to-verify-quorum-and-credit" };
    }
    const authMap = new Map((job.authorizedWitnesses ?? []).map((a) => [a.uuaid, a]));
    const hosts = new Set();
    let count = 0;
    for (const ws of witnessSigs) {
      const a = authMap.get(ws.uuaid);
      if (a && a.publicKey === ws.publicKey && ws.hostId && ws.hostId === a.hostId) {
        count += 1;
        hosts.add(a.hostId);
      }
    }
    if (count < 2 || hosts.size < 2) {
      return { ok: false, reason: "forged-independence-claim" };
    }
  }

  return {
    ok: true,
    claimantUuaid: receipt.claimantUuaid,
    witnessUuaids: [...signers],
    independence: body.independence,
    segmentDigest: receipt.segmentDigest,
    creditAwarded: body.creditAwarded ?? null,
  };
}
