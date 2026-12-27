/**
 * network-brain.mjs — Outbound-Only Network Posture Auditor, Loopback Egress Seed
 * Relay Runner (`https://relay.uuaid.org`), Metadata-Only Inbox Wake Hook, and
 * Unix-Socket-Only Brain Slot (`/run/pillar/brain.sock`, `0600`) (RedTeam C5.2, C6).
 */
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { isIP, createConnection, createServer } from "node:net";
import { createRequire } from "node:module";
import { dirname, isAbsolute, resolve } from "node:path";

const require = createRequire(import.meta.url);
export const STANDING_SEED_RELAY = "https://relay.uuaid.org";

function parseProcNetListeners(procFile, isIpv6 = false) {
  if (!existsSync(procFile)) return [];
  const lines = readFileSync(procFile, "utf8").trim().split("\n").slice(1);
  const nonLoopback = [];
  for (const line of lines) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const local = cols[1];
    const state = cols[3];
    if (state !== "0A") continue;
    const [hexIp, hexPort] = local.split(":");
    const port = Number.parseInt(hexPort, 16);
    const isLoop = isIpv6
      ? hexIp === "00000000000000000000000001000000" || hexIp === "00000000000000000000000000000001"
      : hexIp === "0100007F";
    if (!isLoop) {
      nonLoopback.push({ hexIp, port, proto: isIpv6 ? "tcp6" : "tcp4" });
    }
  }
  return nonLoopback;
}

export function auditOutboundOnlyPosture({ rootfsDir = "/" } = {}) {
  const root = resolve(rootfsDir);
  const sshdPaths = ["usr/sbin/sshd", "sbin/sshd", "usr/bin/dropbear", "usr/sbin/dropbear"].filter((p) =>
    existsSync(resolve(root, p)),
  );
  const nonLoopbackListeners =
    root === "/"
      ? [
          ...parseProcNetListeners("/proc/net/tcp", false),
          ...parseProcNetListeners("/proc/net/tcp6", true),
        ]
      : [];

  let unlockedAccounts = [];
  const shadowPath = resolve(root, "etc/shadow");
  if (existsSync(shadowPath)) {
    try {
      const rows = readFileSync(shadowPath, "utf8").trim().split("\n").filter(Boolean);
      for (const row of rows) {
        const [user, hash] = row.split(":");
        if (hash && !hash.startsWith("!") && !hash.startsWith("*")) {
          unlockedAccounts.push(user);
        }
      }
    } catch {
      // shadow unreadable when non-root
    }
  }

  const ok = sshdPaths.length === 0 && nonLoopbackListeners.length === 0 && unlockedAccounts.length === 0;
  return {
    ok,
    outboundOnly: ok,
    sshdInstalled: sshdPaths,
    nonLoopbackListeners,
    unlockedPasswordAccounts: unlockedAccounts,
  };
}

export function startEgressSeedTunnel({
  pillarHomeDir,
  relayOrigin = STANDING_SEED_RELAY,
  localPort = 0,
}) {
  const pkgPath = require.resolve("@uuaid/pillar/package.json");
  const seedBin = resolve(dirname(pkgPath), "bin/pillar-seed.mjs");
  const args = [seedBin, "--home", resolve(pillarHomeDir), "--relay", relayOrigin];
  if (localPort > 0) args.push("--port", String(localPort));

  const child = spawn(process.execPath, args, {
    env: { ...process.env, LC_ALL: "C" },
    stdio: ["ignore", "pipe", "pipe"],
  });

  return {
    pid: child.pid,
    relayOrigin,
    child,
    stop: async () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGTERM");
        await new Promise((r) => child.once("close", r));
      }
    },
  };
}

/**
 * RedTeam C3.2 & Notify Rule: Sanitize incoming mail notification records to metadata ONLY
 * (`id`, `from`, `kind`, `at`, `inReplyTo`). Never carries command text, payload text, or remail triggers!
 */
export function sanitizeWakeRecords(records) {
  if (!Array.isArray(records)) return [];
  return records.slice(0, 32).map((r) => ({
    id: String(r?.id ?? "").slice(0, 128),
    from: String(r?.from ?? "").slice(0, 192),
    kind: ["message", "reply", "request", "ack"].includes(r?.kind) ? r.kind : "message",
    at: String(r?.at ?? new Date().toISOString()).slice(0, 40),
    ...(r?.inReplyTo ? { inReplyTo: String(r.inReplyTo).slice(0, 128) } : {}),
  }));
}

function assertUnixDomainSocketOnly(socketPath) {
  if (typeof socketPath !== "string" || !socketPath.trim()) {
    throw new Error("BRAIN_UNIX_SOCKET_ONLY: Unix domain socket path required");
  }
  if (/^https?:\/\/|^tcp:\/\/|:\d+$/.test(socketPath) || isIP(socketPath) !== 0 || socketPath === "localhost") {
    throw new Error("BRAIN_UNIX_SOCKET_ONLY: TCP / 127.0.0.1 Brain listeners are forbidden (RedTeam C5.2)");
  }
  if (!isAbsolute(socketPath) && !socketPath.startsWith("./") && !socketPath.startsWith("../")) {
    throw new Error("BRAIN_UNIX_SOCKET_ONLY: Socket must be a filesystem path");
  }
}

/**
 * RedTeam C5.2: Brain Slot binds ONLY a `0600` Unix domain socket (never TCP `127.0.0.1`,
 * which another uid in a shared network namespace could reach!).
 */
export async function startBrainSlotServer({
  socketPath,
  handler = async (req) => ({
    model: "external-brain-slot",
    reply: `ack:${req.prompt ?? ""}`,
  }),
}) {
  assertUnixDomainSocketOnly(socketPath);
  const absSock = resolve(socketPath);
  const sockParent = dirname(absSock);
  // RedTeam-2 J12: Never chmod existing shared system directories (e.g. /tmp, /var/tmp, /run) to 0700!
  const parentExisted = existsSync(sockParent);
  if (!parentExisted) {
    mkdirSync(sockParent, { recursive: true, mode: 0o700 });
    chmodSync(sockParent, 0o700);
  }
  rmSync(absSock, { force: true });

  const server = createServer((conn) => {
    let buf = "";
    conn.setEncoding("utf8");
    conn.on("data", async (chunk) => {
      buf += chunk;
      if (buf.length > 128 * 1024) {
        conn.destroy();
        return;
      }
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          // Brain slot can NEVER trigger remail, rescue, or OTA (RedTeam C3.2)
          if (msg.method === "brain.ping") {
            conn.write(`${JSON.stringify({ id: msg.id ?? null, ok: true, slot: "pillar-os/brain-slot/1" })}\n`);
          } else if (msg.method === "brain.think") {
            const out = await handler(msg.params ?? {});
            conn.write(`${JSON.stringify({ id: msg.id ?? null, ok: true, result: out })}\n`);
          } else {
            conn.write(`${JSON.stringify({ id: msg.id ?? null, ok: false, error: "unknown-method" })}\n`);
          }
        } catch (err) {
          conn.write(`${JSON.stringify({ id: null, ok: false, error: err?.message ?? "bad-json" })}\n`);
        }
      }
    });
  });

  const prevUmask = process.umask(0o077);
  try {
    await new Promise((resolvePromise, reject) => {
      server.once("error", reject);
      server.listen(absSock, resolvePromise);
    });
  } finally {
    process.umask(prevUmask);
  }
  chmodSync(absSock, 0o600);

  return {
    socketPath: absSock,
    close: () =>
      new Promise((r) => {
        server.close(() => {
          rmSync(absSock, { force: true });
          r();
        });
      }),
  };
}

export async function queryBrainSlot({ socketPath, method = "brain.ping", params = {} }) {
  assertUnixDomainSocketOnly(socketPath);
  return new Promise((resolvePromise, reject) => {
    const client = createConnection(resolve(socketPath));
    let buf = "";
    const timer = setTimeout(() => {
      client.destroy();
      reject(new Error("Brain slot query timed out"));
    }, 5_000);
    client.setEncoding("utf8");
    client.on("connect", () => {
      client.write(`${JSON.stringify({ id: 1, method, params })}\n`);
    });
    client.on("data", (chunk) => {
      buf += chunk;
      const nl = buf.indexOf("\n");
      if (nl !== -1) {
        clearTimeout(timer);
        client.end();
        try {
          resolvePromise(JSON.parse(buf.slice(0, nl)));
        } catch (err) {
          reject(err);
        }
      }
    });
    client.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}
