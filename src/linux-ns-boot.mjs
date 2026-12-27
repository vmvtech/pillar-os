/**
 * linux-ns-boot.mjs — Hypervisorless Linux Namespace Boot Backend (`linux-ns`) & Live
 * Host/VM Boot Backend Probe (`pillar-os boot --backend auto|qemu|linux-ns`).
 *
 * When Pillar-OS runs inside a cloud Linux VM or container lacking nested `qemu-system-*`
 * (`apt has no candidate`), `linux-ns` unpacks the signed `rootfs.squashfs` using either
 * host `unsquashfs` or the self-contained musl `unsquashfs` bundled inside `boot/initramfs.cpio.xz`
 * (extracted via a built-in pure-JS `newc` cpio parser so even minimal images without `cpio` work),
 * verifies `rootfsContentsSha256` (RedTeam R17), enters an isolated Linux `unshare` mount/PID/IPC/UTS
 * namespace, remounts `/` read-only (`ro,nosuid,nodev`), runs `/sbin/pillar-guest-entry` against
 * `vault-disk.img` (`vault-ab.mjs`), and stamps `boundaryMode: "linux-namespace"` (honestly distinct
 * from hardware `"vm"`).
 */
import { execFileSync, spawn, spawnSync } from "node:child_process";
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fchmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { arch as hostNodeArch, tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { jcs, sha256Hex } from "./crypto.mjs";
import { scanForBakedKeys } from "./manifest.mjs";

export function normalizePillarArch(nodeArch = hostNodeArch()) {
  if (nodeArch === "arm64" || nodeArch === "aarch64") return "arm64";
  if (nodeArch === "x64" || nodeArch === "x86_64") return "x64";
  return nodeArch;
}

export function shouldWarnLinuxNsSharedNetwork({ selectedBackend, offline, consent } = {}) {
  return selectedBackend === "linux-ns" && !offline && Boolean(consent?.ok) && consent?.promptedOnTty !== true;
}

export function findExecutableOnPath(binName) {
  if (typeof binName !== "string" || !/^[A-Za-z0-9._+-]{1,64}$/.test(binName)) {
    return null;
  }
  const pathEnv = process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, binName);
    try {
      accessSync(candidate, fsConstants.X_OK);
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      // keep scanning PATH entries
    }
  }
  return null;
}

function ensureNoSymlinkAncestors(root, relSegments) {
  let cur = root;
  for (let i = 0; i < relSegments.length - 1; i += 1) {
    cur = join(cur, relSegments[i]);
    let lst = null;
    try {
      lst = lstatSync(cur);
    } catch (err) {
      if (err?.code !== "ENOENT") throw err;
    }
    if (lst) {
      if (lst.isSymbolicLink() || !lst.isDirectory()) {
        throw new Error(`CPIO_SYMLINK_PARENT_FORBIDDEN: Non-directory or symlink ancestor '${relSegments.slice(0, i + 1).join("/")}'`);
      }
    } else {
      mkdirSync(cur, { mode: 0o700 });
    }
  }
}

/**
 * Pure-JS ASCII `newc` (`070701` / `070702`) cpio extractor for `boot/initramfs.cpio.xz`.
 * Avoids requiring external `cpio` in minimal Linux VM containers; rejects `..`, absolute
 * escapes, symlink escapes (`lstatSync` + `O_NOFOLLOW`), device nodes, and setuid bits.
 */
export function extractNewcCpioBuffer(cpioBuf, destDir) {
  const root = resolve(destDir);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const rootLst = lstatSync(root);
  if (rootLst.isSymbolicLink() || !rootLst.isDirectory()) {
    throw new Error("CPIO_BAD_DEST: Destination must be a real directory, not a symlink");
  }
  let offset = 0;
  let extractedFiles = 0;
  const align4 = (n) => (n + 3) & ~3;

  while (offset + 110 <= cpioBuf.length) {
    const magic = cpioBuf.subarray(offset, offset + 6).toString("latin1");
    if (magic !== "070701" && magic !== "070702") {
      throw new Error(`CPIO_BAD_MAGIC: Expected 070701/070702 at offset ${offset}, got '${magic}'`);
    }
    const mode = Number.parseInt(cpioBuf.subarray(offset + 14, offset + 22).toString("latin1"), 16);
    const filesize = Number.parseInt(cpioBuf.subarray(offset + 54, offset + 62).toString("latin1"), 16);
    const namesize = Number.parseInt(cpioBuf.subarray(offset + 94, offset + 102).toString("latin1"), 16);
    if (!Number.isFinite(mode) || !Number.isFinite(filesize) || !Number.isFinite(namesize) || namesize < 1) {
      throw new Error("CPIO_CORRUPT_HEADER: Invalid hex field in initramfs cpio");
    }
    const nameStart = offset + 110;
    const nameEnd = nameStart + namesize;
    if (nameEnd > cpioBuf.length) throw new Error("CPIO_TRUNCATED_NAME");
    const rawName = cpioBuf.subarray(nameStart, nameEnd - 1).toString("utf8");
    const dataStart = align4(nameEnd);
    const dataEnd = dataStart + filesize;
    if (dataEnd > cpioBuf.length) throw new Error("CPIO_TRUNCATED_DATA");
    offset = align4(dataEnd);

    if (rawName === "TRAILER!!!") break;
    if (rawName.includes("\0")) throw new Error("CPIO_NUL_IN_NAME");
    const cleanRel = rawName.replace(/^\.\/+/, "").replace(/^\/+/, "").replace(/\/+$/, "");
    if (!cleanRel || cleanRel === ".") continue;
    const segments = cleanRel.split("/");
    if (segments.some((seg) => seg === ".." || seg === "." || seg === "")) {
      throw new Error(`CPIO_PATH_TRAVERSAL: Unsafe entry '${rawName}'`);
    }
    const target = resolve(root, cleanRel);
    if (!target.startsWith(`${root}/`)) {
      throw new Error(`CPIO_PATH_ESCAPE: '${rawName}'`);
    }

    const fileType = mode & 0o170000;
    const safePerm = (mode & 0o0777) | 0o0600;
    if (fileType === 0o040000) {
      ensureNoSymlinkAncestors(root, segments);
      let existing = null;
      try {
        existing = lstatSync(target);
      } catch (err) {
        if (err?.code !== "ENOENT") throw err;
      }
      if (existing) {
        if (existing.isSymbolicLink() || !existing.isDirectory()) {
          throw new Error(`CPIO_SYMLINK_TARGET_FORBIDDEN: Cannot overwrite non-directory '${rawName}' with directory`);
        }
      } else {
        mkdirSync(target, { mode: 0o700 });
      }
    } else if (fileType === 0o100000) {
      ensureNoSymlinkAncestors(root, segments);
      let existing = null;
      try {
        existing = lstatSync(target);
      } catch (err) {
        if (err?.code !== "ENOENT") throw err;
      }
      if (existing) {
        if (existing.isDirectory() && !existing.isSymbolicLink()) {
          throw new Error(`CPIO_DIR_OVERWRITE_FORBIDDEN: Cannot overwrite directory '${rawName}' with file`);
        }
        unlinkSync(target);
      }
      const noFollow = fsConstants.O_NOFOLLOW ?? 0;
      const fd = openSync(target, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollow, safePerm);
      try {
        const slice = cpioBuf.subarray(dataStart, dataEnd);
        let written = 0;
        while (written < slice.length) {
          const n = writeSync(fd, slice, written, slice.length - written);
          if (n <= 0) throw new Error("CPIO_SHORT_WRITE");
          written += n;
        }
        fchmodSync(fd, safePerm);
      } finally {
        closeSync(fd);
      }
      extractedFiles += 1;
    } else if (fileType === 0o120000) {
      const linkTarget = cpioBuf.subarray(dataStart, dataEnd).toString("utf8");
      if (!linkTarget || linkTarget.includes("\0") || linkTarget.startsWith("/")) {
        throw new Error(`CPIO_SYMLINK_ESCAPE: Absolute or invalid symlink target '${linkTarget}' on '${rawName}'`);
      }
      const resolvedLink = resolve(dirname(target), linkTarget);
      if (resolvedLink !== root && !resolvedLink.startsWith(`${root}/`)) {
        throw new Error(`CPIO_SYMLINK_ESCAPE: Symlink '${rawName}' -> '${linkTarget}' escapes destination root`);
      }
      ensureNoSymlinkAncestors(root, segments);
      let existing = null;
      try {
        existing = lstatSync(target);
      } catch (err) {
        if (err?.code !== "ENOENT") throw err;
      }
      if (existing) {
        if (existing.isDirectory() && !existing.isSymbolicLink()) {
          throw new Error(`CPIO_DIR_OVERWRITE_FORBIDDEN: Cannot overwrite directory '${rawName}' with symlink`);
        }
        unlinkSync(target);
      }
      symlinkSync(linkTarget, target);
    }
    // Character/block special device nodes in initramfs (/dev/*) are intentionally skipped in userland unpack.
  }
  return { ok: true, extractedFiles };
}

function hasInitramfsXzDecompressor() {
  if (findExecutableOnPath("xz")) return "xz";
  if (findExecutableOnPath("unxz")) return "unxz";
  const bb = findExecutableOnPath("busybox");
  if (bb && spawnSync(bb, ["xz", "--help"], { stdio: "ignore", timeout: 2_000 }).status === 0) return "busybox-xz";
  const py = findExecutableOnPath("python3");
  if (py && spawnSync(py, ["-c", "import lzma"], { stdio: "ignore", timeout: 2_000 }).status === 0) return "python3-lzma";
  return null;
}

function decompressXzFile(filePath) {
  if (findExecutableOnPath("xz")) {
    return execFileSync("xz", ["-dc", filePath], { maxBuffer: 128 * 1024 * 1024 });
  }
  if (findExecutableOnPath("unxz")) {
    return execFileSync("unxz", ["-c", filePath], { maxBuffer: 128 * 1024 * 1024 });
  }
  const bb = findExecutableOnPath("busybox");
  if (bb) {
    const r = spawnSync(bb, ["xz", "-dc", filePath], { maxBuffer: 128 * 1024 * 1024 });
    if (r.status === 0 && Buffer.isBuffer(r.stdout)) return r.stdout;
  }
  const py = findExecutableOnPath("python3");
  if (py) {
    return execFileSync(
      py,
      ["-c", "import lzma,sys;sys.stdout.buffer.write(lzma.decompress(open(sys.argv[1],'rb').read()))", filePath],
      { maxBuffer: 128 * 1024 * 1024 },
    );
  }
  throw new Error("LINUX_NS_XZ_MISSING: Need xz, unxz, busybox xz, or python3 lzma to unpack initramfs.cpio.xz");
}

export function probeBootBackends({ arch = normalizePillarArch() } = {}) {
  const qemuBin = arch === "arm64" ? "qemu-system-aarch64" : "qemu-system-x86_64";
  const qemuPath = findExecutableOnPath(qemuBin);
  const hostArch = normalizePillarArch();

  if (process.platform !== "linux") {
    return {
      platform: process.platform,
      hostArch,
      requestedArch: arch,
      qemu: { available: Boolean(qemuPath), binary: qemuBin, path: qemuPath },
      linuxNamespace: { available: false, reason: `non-linux-platform:${process.platform}` },
      recommendedBackend: qemuPath ? "qemu" : null,
    };
  }

  if (hostArch !== arch) {
    return {
      platform: process.platform,
      hostArch,
      requestedArch: arch,
      qemu: { available: Boolean(qemuPath), binary: qemuBin, path: qemuPath },
      linuxNamespace: { available: false, reason: `cross-arch-requires-qemu:${hostArch}->${arch}` },
      recommendedBackend: qemuPath ? "qemu" : null,
    };
  }

  const unsharePath = findExecutableOnPath("unshare");
  const hostUnsquash = findExecutableOnPath("unsquashfs");
  const xzDecomp = hasInitramfsXzDecompressor();
  if (!unsharePath) {
    return {
      platform: process.platform,
      hostArch,
      requestedArch: arch,
      qemu: { available: Boolean(qemuPath), binary: qemuBin, path: qemuPath },
      linuxNamespace: { available: false, reason: "unshare-binary-missing" },
      recommendedBackend: qemuPath ? "qemu" : null,
    };
  }
  if (!hostUnsquash && !xzDecomp) {
    return {
      platform: process.platform,
      hostArch,
      requestedArch: arch,
      qemu: { available: Boolean(qemuPath), binary: qemuBin, path: qemuPath },
      linuxNamespace: { available: false, reason: "unsquashfs-and-xz-decompressor-missing" },
      recommendedBackend: qemuPath ? "qemu" : null,
    };
  }

  const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
  const nsFlags = isRoot
    ? ["--mount", "--pid", "--ipc", "--uts", "--fork"]
    : ["--user", "--map-root-user", "--mount", "--pid", "--ipc", "--uts", "--fork"];

  // RedTeam-2 J2: Probe MUST verify pivot_root + umount -l + ro bind-mount so linux-ns NEVER falls back to uncontained chroot!
  const probeTmp = mkdtempSync(join(tmpdir(), "pillar-ns-probe-"));
  const probeCmd =
    "set -eu; T=\"$1\"; " +
    "if command -v pivot_root >/dev/null 2>&1; then PBIN=\"$(command -v pivot_root)\"; PARG=\"\"; " +
    "elif command -v busybox >/dev/null 2>&1; then PBIN=\"$(command -v busybox)\"; PARG=\"pivot_root\"; " +
    "else echo pivot_root-missing >&2; exit 11; fi; " +
    "mount --make-rprivate / 2>/dev/null || true; " +
    "mount -t tmpfs -o size=2m,nosuid,nodev tmpfs \"$T\" && mkdir -p \"$T/src\" \"$T/ro\" \"$T/proc\" && " +
    "mount -t proc proc \"$T/proc\" && echo ok > \"$T/src/f\" && mount --bind \"$T/src\" \"$T/ro\" && " +
    "mkdir -p \"$T/ro/old\" && mount -o remount,bind,ro,nosuid,nodev \"$T/ro\" && (! touch \"$T/ro/w\" 2>/dev/null) && " +
    "cd \"$T/ro\" && if [ -n \"$PARG\" ]; then \"$PBIN\" \"$PARG\" . old; else \"$PBIN\" . old; fi && " +
    "echo LINUX_NS_PIVOT_RO_OK";

  let probe;
  try {
    probe = spawnSync(unsharePath, [...nsFlags, "/bin/sh", "-c", probeCmd, "pillar-ns-probe", probeTmp], {
      encoding: "utf8",
      timeout: 4_000,
    });
  } finally {
    rmSync(probeTmp, { recursive: true, force: true });
  }
  const nsOk = probe.status === 0 && (probe.stdout ?? "").includes("LINUX_NS_PIVOT_RO_OK");
  const nsReason = nsOk
    ? null
    : `unshare-pivot-root-or-ro-bind-denied:${((probe.stderr || probe.stdout || `rc=${probe.status}`).trim().slice(0, 140))}`;

  return {
    platform: process.platform,
    hostArch,
    requestedArch: arch,
    qemu: { available: Boolean(qemuPath), binary: qemuBin, path: qemuPath },
    linuxNamespace: {
      available: nsOk,
      singleUidUserns: !isRoot,
      hostUnsquashfs: Boolean(hostUnsquash),
      xzDecompressor: xzDecomp,
      filesystemContainment: "pivot_root + umount -l oldroot + setpriv CapEff=0/CapBnd=0/NoNewPrivs=1",
      networkIsolation: "offline-only-via-unshare-net (online mode shares host network stack including 127.0.0.1 and 169.254.169.254; pass --offline for kernel network isolation)",
      reason: nsReason,
    },
    recommendedBackend: qemuPath ? "qemu" : nsOk ? "linux-ns" : null,
  };
}

function unpackSquashfsWithVerification({ stagedBootDir, manifest }) {
  const initrdPath = join(stagedBootDir, manifest.artifacts.initramfs.path);
  const rootfsSqfsPath = join(stagedBootDir, manifest.artifacts.rootfs.path);
  const workDir = join(stagedBootDir, "ns-work");
  const initrdDir = join(workDir, "initramfs");
  const rootfsOutDir = join(workDir, "rootfs");
  mkdirSync(workDir, { recursive: true, mode: 0o700 });

  let unsquashCmd = findExecutableOnPath("unsquashfs");
  let unsquashArgs = ["-no-xattrs", "-f", "-d", rootfsOutDir, rootfsSqfsPath];

  if (!unsquashCmd) {
    const rawCpio = decompressXzFile(initrdPath);
    extractNewcCpioBuffer(rawCpio, initrdDir);
    const bundledUnsquash = join(initrdDir, "usr", "bin", "unsquashfs");
    if (!existsSync(bundledUnsquash)) {
      throw new Error("LINUX_NS_UNSQUASHFS_MISSING: Neither host unsquashfs nor bundled initramfs unsquashfs found");
    }
    const libDir = join(initrdDir, "lib");
    const usrLibDir = join(initrdDir, "usr", "lib");
    const ldMusl = existsSync(libDir)
      ? readdirSync(libDir).find((f) => f.startsWith("ld-musl-") && f.endsWith(".so.1"))
      : null;
    if (ldMusl) {
      unsquashCmd = join(libDir, ldMusl);
      unsquashArgs = ["--library-path", `${libDir}:${usrLibDir}`, bundledUnsquash, "-no-xattrs", "-f", "-d", rootfsOutDir, rootfsSqfsPath];
    } else {
      unsquashCmd = bundledUnsquash;
    }
  }

  const uRes = spawnSync(unsquashCmd, unsquashArgs, { encoding: "utf8", timeout: 30_000 });
  if (uRes.status !== 0) {
    throw new Error(`LINUX_NS_UNSQUASH_FAILED: ${(uRes.stderr || uRes.stdout || `exit ${uRes.status}`).trim().slice(0, 240)}`);
  }

  // RedTeam R17: Verify exact unpacked SquashFS inventory hash matches signed manifest.rootfsContentsSha256!
  const scan = scanForBakedKeys(rootfsOutDir);
  if (!scan.ok) {
    throw new Error(`LINUX_NS_ROOTFS_BAKED_KEY_VIOLATION: ${JSON.stringify(scan.findings[0])}`);
  }
  if (manifest.rootfsContentsSha256) {
    const actualHash = sha256Hex(jcs(scan.observedHashes));
    if (actualHash !== manifest.rootfsContentsSha256) {
      throw new Error(
        `LINUX_NS_ROOTFS_HASH_MISMATCH: Unpacked SquashFS contents (${actualHash}) != signed rootfsContentsSha256 (${manifest.rootfsContentsSha256})`,
      );
    }
  }
  chmodSync(rootfsOutDir, 0o755);
  return rootfsOutDir;
}

export async function runLinuxNamespaceBoot({
  staged,
  vaultDiskPath,
  seedTarPath,
  offline = false,
  oneShot = false,
  pkgRoot,
}) {
  const probe = probeBootBackends({ arch: staged.manifest.arch });
  if (!probe.linuxNamespace.available) {
    throw new Error(`LINUX_NS_UNAVAILABLE: ${probe.linuxNamespace.reason}`);
  }

  const unpackedRootfs = unpackSquashfsWithVerification({
    stagedBootDir: staged.stagedBootDir,
    manifest: staged.manifest,
  });

  const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
  const mntRoot = join(staged.stagedBootDir, "ns-mnt-ro");
  const seedExtractDir = join(staged.stagedBootDir, "ns-boot-seed");
  mkdirSync(mntRoot, { recursive: true, mode: 0o755 });
  chmodSync(mntRoot, 0o755);
  mkdirSync(seedExtractDir, { recursive: true, mode: 0o700 });
  spawnSync("tar", ["-xf", seedTarPath, "-C", seedExtractDir], { stdio: "ignore" });

  // Recover existing A/B vault from vault-disk.img into host-staged state snapshot file before entering chroot,
  // and run vault-ab daemon on the host side bound to a Unix socket mounted into chroot /run/pillar-vault-sync.sock!
  const runtimeRunDir = join(staged.stagedBootDir, "ns-run");
  const pillarRunDir = join(runtimeRunDir, "pillar");
  const stateDirHost = join(runtimeRunDir, "state");
  const bootSeedHost = join(runtimeRunDir, "boot-seed");
  mkdirSync(runtimeRunDir, { recursive: true, mode: 0o755 });
  chmodSync(runtimeRunDir, 0o755);
  mkdirSync(pillarRunDir, { recursive: true, mode: 0o700 });
  mkdirSync(stateDirHost, { recursive: true, mode: 0o700 });
  mkdirSync(bootSeedHost, { recursive: true, mode: 0o700 });
  for (const f of readdirSync(seedExtractDir)) {
    const dst = join(bootSeedHost, f);
    writeFileSync(dst, readFileSync(join(seedExtractDir, f)), { mode: 0o600 });
    chmodSync(dst, 0o600);
  }

  const vaultAbScript = join(pkgRoot, "linux", "vault-ab.mjs");
  const syncSock = join(runtimeRunDir, "pillar-vault-sync.sock");

  // Restore saved vault from vaultDiskPath into /run/state BEFORE launching namespace guest
  const restoreRes = spawnSync(process.execPath, [vaultAbScript, "restore"], {
    env: { ...process.env, PILLAR_VAULT_DEV: vaultDiskPath, PILLAR_STATE_DIR: stateDirHost },
    encoding: "utf8",
  });
  if (restoreRes.status !== 0 && !existsSync(join(stateDirHost, ".VAULT_DISK_CORRUPT"))) {
    writeFileSync(join(stateDirHost, ".VAULT_DISK_CORRUPT"), "corrupt\n", { mode: 0o600 });
  }
  if (isRoot) {
    spawnSync("chown", ["-h", "-R", "1000:1000", pillarRunDir, stateDirHost, bootSeedHost], { stdio: "ignore" });
  }

  const daemonChild = spawn(process.execPath, [vaultAbScript, "daemon"], {
    env: {
      ...process.env,
      PILLAR_VAULT_DEV: vaultDiskPath,
      PILLAR_STATE_DIR: stateDirHost,
      PILLAR_VAULT_SOCK: syncSock,
    },
    stdio: "ignore",
  });

  for (let i = 0; i < 40; i += 1) {
    if (existsSync(syncSock)) break;
    await new Promise((r) => setTimeout(r, 50));
  }

  const nsArgs = [
    ...(isRoot ? [] : ["--user", "--map-root-user"]),
    "--mount",
    "--pid",
    "--ipc",
    "--uts",
    ...(offline ? ["--net"] : []),
    "--fork",
  ];

  const hasHostResolv = !offline && existsSync("/etc/resolv.conf");
  const rawHttpsProxy = !offline ? String(process.env.HTTPS_PROXY || process.env.https_proxy || "") : "";
  // RedTeam P021-B1 + RedTeam-2 J2 & J8:
  // 1. Static shell script ONLY — pass paths/flags via positional parameters ($1..$5); pass HTTPS_PROXY ONLY via clean spawn env (NEVER on argv/cmdline!).
  // 2. Detach host filesystem completely via pivot_root + umount -l /tmp/.oldroot (blocking nsenter --mount=/proc/1/ns/mnt escape!).
  // 3. Drop ALL capabilities (CapInh/CapPrm/CapEff/CapBnd = 0), lock noroot securebits, and set NoNewPrivs=1 via /usr/bin/setpriv BEFORE any guest script runs!
  const innerScript = [
    "set -eu",
    'UNPACKED="$1"',
    'MNT="$2"',
    'RUNDIR="$3"',
    'IS_ROOT="$4"',
    'HAS_RESOLV="$5"',
    "mount --make-rprivate / 2>/dev/null || true",
    'mount --bind "$UNPACKED" "$MNT"',
    'mount -t proc proc "$MNT/proc"',
    'mount -t tmpfs -o size=16m,mode=1777,nosuid,nodev,noexec tmpfs "$MNT/tmp"',
    'mount --bind "$RUNDIR" "$MNT/run"',
    'mount --bind "$MNT/run/boot-seed" "$MNT/run/boot-seed" && mount -o remount,bind,ro,nosuid,nodev,noexec "$MNT/run/boot-seed"',
    'for d in null zero urandom random; do [ -e "/dev/$d" ] && touch "$MNT/dev/$d" 2>/dev/null || true; [ -e "/dev/$d" ] && mount --bind "/dev/$d" "$MNT/dev/$d" 2>/dev/null || true; done',
    'if [ "$HAS_RESOLV" = "1" ]; then cp /etc/resolv.conf "$MNT/run/resolv.conf" && chmod 0644 "$MNT/run/resolv.conf" && mount --bind "$MNT/run/resolv.conf" "$MNT/etc/resolv.conf" 2>/dev/null || true; fi',
    'mkdir -p "$MNT/tmp/.oldroot"',
    'mount -o remount,bind,ro,nosuid,nodev "$MNT"',
    'if touch "$MNT/.ro-must-fail" 2>/dev/null; then echo "LINUX_NS_RO_ENFORCEMENT_FAILED" >&2; exit 3; fi',
    'cd "$MNT"',
    '"$MNT/bin/busybox" pivot_root . tmp/.oldroot',
    "cd /",
    "/bin/busybox umount -l /tmp/.oldroot",
    "rmdir /tmp/.oldroot",
    "export PATH=/usr/local/bin:/usr/bin:/bin:/sbin",
    "export HOME=/run/state",
    "export LC_ALL=C",
    "export PILLAR_OS_DEFAULT_IMAGE=/opt/pillar-os-meta",
    "export PILLAR_OS_LINUX_NS=1",
    "export PILLAR_OS_PRIVS_DROPPED=1",
    'if [ "$IS_ROOT" = "1" ]; then',
    "  exec /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all /sbin/pillar-guest-entry",
    "else",
    "  export PILLAR_OS_SINGLE_UID_USERNS=1",
    "  exec /usr/bin/setpriv --no-new-privs --inh-caps=-all --bounding-set=-all --securebits=+noroot,+noroot_locked /sbin/pillar-guest-entry",
    "fi",
  ].join("\n");

  const cleanSpawnEnv = {
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    HOME: "/run/state",
    LC_ALL: "C",
    PILLAR_OS_DEFAULT_IMAGE: "/opt/pillar-os-meta",
    PILLAR_OS_LINUX_NS: "1",
    PILLAR_OS_PRIVS_DROPPED: "1",
    PILLAR_OS_SINGLE_UID_USERNS: isRoot ? "0" : "1",
    PILLAR_OS_ONE_SHOT: oneShot ? "1" : "0",
    ...(rawHttpsProxy ? { HTTPS_PROXY: rawHttpsProxy } : {}),
  };

  try {
    const child = spawn(
      "unshare",
      [
        ...nsArgs,
        "/bin/sh",
        "-c",
        innerScript,
        "pillar-ns-init",
        unpackedRootfs,
        mntRoot,
        runtimeRunDir,
        isRoot ? "1" : "0",
        hasHostResolv ? "1" : "0",
      ],
      {
        cwd: "/",
        env: cleanSpawnEnv,
        stdio: "inherit",
      },
    );
    const exitCode = await new Promise((resolvePromise, rejectPromise) => {
      child.once("error", rejectPromise);
      child.once("close", (c) => resolvePromise(c ?? 1));
    });
    return { ok: exitCode === 0, exitCode, boundaryMode: "linux-namespace" };
  } finally {
    try {
      daemonChild.kill("SIGTERM");
    } catch {}
  }
}
