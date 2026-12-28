/**
 * build-slim-linux.mjs — Compile bootable Slim Linux `Pillar-OS` (< 45 MB) for arm64 and x64,
 * plus the signed `host-body/` bundle for zero-config npm tarball wakes (RedTeam R1, R8, R13, R17).
 */
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { generateEd25519KeyPair, jcs, keyPairFromSeedHex, sha256File, sha256Hex } from "../src/crypto.mjs";
import {
  buildSignedManifest,
  buildSignedReleaseStatement,
  DEFAULT_KERNEL_CMDLINE_ARM64,
  DEFAULT_KERNEL_CMDLINE_X64,
  scanForBakedKeys,
  verifySelfManifest,
} from "../src/manifest.mjs";
import { verifyVendoredSoulIntegrity } from "../src/citizen.mjs";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PKG_JSON = JSON.parse(readFileSync(join(PKG_ROOT, "package.json"), "utf8"));
const MAX_ARCHIVE_BYTES = 45_000_000;

const { values } = parseArgs({
  options: {
    arch: { type: "string", default: "arm64" },
    out: { type: "string", default: join(PKG_ROOT, "releases") },
    "release-seed-file": { type: "string" },
    "build-seq": { type: "string", default: "5" },
    "min-permitted-build-seq": { type: "string", default: "1" },
  },
});

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { stdio: "inherit", ...opts });
  if (res.error) throw res.error;
  if (res.status !== 0) throw new Error(`${cmd} ${args.join(" ")} exited with ${res.status}`);
}

function stageCleanAppTree(destAppDir) {
  mkdirSync(destAppDir, { recursive: true });
  for (const item of ["package.json", "LICENSE", "bin", "src", "linux", "native", "browser"]) {
    cpSync(join(PKG_ROOT, item), join(destAppDir, item), { recursive: true });
  }
  cpSync(join(PKG_ROOT, "node_modules"), join(destAppDir, "node_modules"), {
    recursive: true,
    dereference: true,
  });

  for (const optionalPkg of ["better-sqlite3", "node-addon-api", "bindings", "file-uri-to-path", "prebuild-install"]) {
    rmSync(join(destAppDir, "node_modules", optionalPkg), { recursive: true, force: true });
  }

  function pruneBloat(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (["test", "tests", "docs", "examples", "vnext-vectors", ".github"].includes(entry.name)) {
          rmSync(full, { recursive: true, force: true });
          continue;
        }
        pruneBloat(full);
      } else if (entry.isFile()) {
        if (/\.(?:map|d\.[cm]?ts|ts|cc|c|h|gyp|node|md)$/i.test(entry.name) && entry.name !== "LICENSE") {
          rmSync(full, { force: true });
        }
      }
    }
  }
  pruneBloat(join(destAppDir, "node_modules"));
}

async function buildHostBodyBundle(releaseKeys, { buildSeq, minPermittedBuildSeq, ephemeralTestSigner }) {
  const hostBodyDir = join(PKG_ROOT, "host-body");
  rmSync(hostBodyDir, { recursive: true, force: true });
  mkdirSync(hostBodyDir, { recursive: true, mode: 0o755 });
  writeFileSync(join(hostBodyDir, "rootfs-marker"), `pillar-os-host-body-${PKG_JSON.version}-seq-${buildSeq}\n`);

  const releaseStatement = buildSignedReleaseStatement({
    minPermittedBuildSeq,
    revokedBuildSeqs: [],
    trustedReleaseKeys: [releaseKeys.publicKeyHex],
    signerSeedHex: releaseKeys.seedHex,
    signerPublicKeyHex: releaseKeys.publicKeyHex,
  });
  writeFileSync(join(hostBodyDir, "release-statement.json"), `${JSON.stringify(releaseStatement, null, 2)}\n`);

  const scan = scanForBakedKeys(hostBodyDir);
  if (!scan.ok) throw new Error(`host-body baked-key scan failed: ${JSON.stringify(scan.findings)}`);

  const hostArch = process.arch === "arm64" ? "arm64" : "x64";
  const manifest = await buildSignedManifest({
    imageDir: hostBodyDir,
    version: PKG_JSON.version,
    buildSeq,
    arch: hostArch,
    artifactPaths: { rootfs: "rootfs-marker" },
    permittedFiles: scan.observedHashes,
    noBakedKeysProof: scan,
    signerSeedHex: releaseKeys.seedHex,
    signerPublicKeyHex: releaseKeys.publicKeyHex,
    ephemeralTestSigner,
  });
  writeFileSync(join(hostBodyDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
}

async function buildArch(arch, outRoot, releaseKeys, { buildSeq, minPermittedBuildSeq, ephemeralTestSigner }) {
  const dockerPlatform = arch === "arm64" ? "linux/arm64" : "linux/amd64";
  const sqBcj = arch === "arm64" ? "arm" : "x86";
  const kernelCmdline = arch === "arm64" ? DEFAULT_KERNEL_CMDLINE_ARM64 : DEFAULT_KERNEL_CMDLINE_X64;
  const scratch = mkdtempSync(join(tmpdir(), `pillar-os-build-${arch}-`));

  try {
    const stagedApp = join(scratch, "app");
    stageCleanAppTree(stagedApp);
    cpSync(join(PKG_ROOT, "linux/init.sh"), join(scratch, "init.sh"));
    chmodSync(join(scratch, "init.sh"), 0o755);

    const udhcpcScript = `#!/bin/sh
case "\${1:-}" in
  bound|renew)
    ip addr flush dev "$interface" 2>/dev/null || true
    ip addr add "$ip/\${mask:-24}" dev "$interface"
    for r in \${router:-}; do
      ip route add default via "$r" dev "$interface" 2>/dev/null || true
    done
    if [ -n "\${dns:-}" ] && [ -w /etc/resolv.conf ] 2>/dev/null; then
      : > /etc/resolv.conf
      for ns in $dns; do echo "nameserver $ns" >> /etc/resolv.conf; done
    fi
    ;;
esac
exit 0
`;
    writeFileSync(join(scratch, "udhcpc.script"), udhcpcScript, { mode: 0o755 });

    const vaultSyncScript = `#!/bin/sh
exec /usr/bin/node /opt/pillar-os/linux/vault-ab.mjs client-sync
`;
    writeFileSync(join(scratch, "pillar-vault-sync"), vaultSyncScript, { mode: 0o755 });
    cpSync(join(PKG_ROOT, "linux/guest-entry.sh"), join(scratch, "pillar-guest-entry"));
    chmodSync(join(scratch, "pillar-guest-entry"), 0o755);

    const hostKeyScan = scanForBakedKeys(stagedApp);
    if (!hostKeyScan.ok) {
      throw new Error(`Zero-baked-keys scan failed on staged app: ${JSON.stringify(hostKeyScan.findings)}`);
    }

    const containerScript = `
      set -eu
      apk add --no-cache -q nodejs icu-data-en busybox-static util-linux-misc setpriv binutils xz squashfs-tools linux-virt ca-certificates cpio kmod >/dev/null

      mkdir -p /work/rootfs/bin /work/rootfs/sbin /work/rootfs/usr/bin /work/rootfs/usr/local/bin \
               /work/rootfs/lib /work/rootfs/usr/lib /work/rootfs/usr/share/icu /work/rootfs/etc/ssl/certs \
               /work/rootfs/proc /work/rootfs/sys /work/rootfs/dev /work/rootfs/tmp /work/rootfs/run \
               /work/rootfs/opt/pillar-os /work/rootfs/opt/pillar-os-meta \
               /work/initramfs/bin /work/initramfs/sbin /work/initramfs/etc /work/initramfs/lib \
               /work/initramfs/proc /work/initramfs/sys /work/initramfs/dev /work/initramfs/mnt/ro \
               /work/out/boot

      cp /bin/busybox.static /work/rootfs/bin/busybox
      chmod 0755 /work/rootfs/bin/busybox
      chroot /work/rootfs /bin/busybox --install -s /bin
      ln -sf /bin/busybox /work/rootfs/sbin/poweroff
      ln -sf /bin/busybox /work/rootfs/sbin/su
      ln -sf /bin/busybox /work/rootfs/usr/bin/env

      # RedTeam R8(d): Locate real node, unshare, AND util-linux setpriv (/bin/setpriv) and overwrite busybox setpriv!
      for name in node unshare setpriv; do
        REAL_BIN="$(command -v "$name")"
        [ -n "$REAL_BIN" ] && [ -f "$REAL_BIN" ]
        cp -f "$REAL_BIN" "/work/rootfs/usr/bin/$name"
        if [ "$name" = "setpriv" ]; then
          cp -f "$REAL_BIN" "/work/rootfs/bin/setpriv"
        fi
        for lib in $(ldd "$REAL_BIN" 2>/dev/null | awk '/=>/{print $3}' | sort -u); do
          cp -L "$lib" /work/rootfs/usr/lib/
        done
      done
      cp -L /lib/ld-musl-*.so.1 /work/rootfs/lib/
      cp -R /usr/share/icu/* /work/rootfs/usr/share/icu/
      strip --strip-unneeded /work/rootfs/usr/bin/* /work/rootfs/bin/setpriv /work/rootfs/usr/lib/*.so* 2>/dev/null || true

      # Build-time NFAE assertions inside target rootfs chroot (including ICU NFKC normalization for RedTeam-2 B1/B1a):
      chroot /work/rootfs /usr/bin/env node -e 'if ("ﬁ".normalize("NFKC") !== "fi") process.exit(1); console.log("NODE_CHROOT_NFKC_OK", process.version)' >/dev/null
      chroot /work/rootfs /usr/bin/setpriv --help | grep -q -- "--securebits"

      cp /etc/ssl/certs/ca-certificates.crt /work/rootfs/etc/ssl/certs/ca-certificates.crt
      cp /in/udhcpc.script /work/rootfs/etc/udhcpc.script
      chmod 0755 /work/rootfs/etc/udhcpc.script
      printf 'root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:pillar-agent:/run/state:/bin/sh\nlease:x:1001:1001:pillar-lease:/tmp:/sbin/nologin\n' > /work/rootfs/etc/passwd
      printf 'root:x:0:\nagent:x:1000:\nlease:x:1001:\n' > /work/rootfs/etc/group
      printf 'root:!:20000:0:99999:7:::\nagent:!:20000:0:99999:7:::\nlease:!:20000:0:99999:7:::\n' > /work/rootfs/etc/shadow
      chmod 0600 /work/rootfs/etc/shadow
      printf 'uninitialized\n' > /work/rootfs/etc/machine-id
      printf '127.0.0.1 localhost pillar-os\n' > /work/rootfs/etc/hosts
      printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /work/rootfs/etc/resolv.conf

      cp -R /in/app/* /work/rootfs/opt/pillar-os/
      ln -sf /opt/pillar-os/bin/pillar-os.mjs /work/rootfs/usr/local/bin/pillar-os
      cp /in/pillar-vault-sync /work/rootfs/usr/local/bin/pillar-vault-sync
      chmod 0755 /work/rootfs/opt/pillar-os/bin/pillar-os.mjs /work/rootfs/opt/pillar-os/bin/wake-hook.mjs /work/rootfs/usr/local/bin/pillar-vault-sync
      cp /in/pillar-guest-entry /work/rootfs/sbin/pillar-guest-entry
      chmod 0755 /work/rootfs/sbin/pillar-guest-entry

      cp /bin/busybox.static /work/initramfs/bin/busybox
      chmod 0755 /work/initramfs/bin/busybox
      ln -sf busybox /work/initramfs/bin/sh
      ln -sf ../bin/busybox /work/initramfs/sbin/switch_root
      cp /in/udhcpc.script /work/initramfs/etc/udhcpc.script
      chmod 0755 /work/initramfs/etc/udhcpc.script
      cp /in/init.sh /work/initramfs/init
      chmod 0755 /work/initramfs/init

      # Bundle self-contained musl unsquashfs inside initramfs for hypervisorless linux-ns boot on VMs without squashfs-tools
      mkdir -p /work/initramfs/usr/bin /work/initramfs/usr/lib
      UNSQ_BIN="$(command -v unsquashfs)"
      [ -n "$UNSQ_BIN" ] && [ -f "$UNSQ_BIN" ]
      cp -f "$UNSQ_BIN" /work/initramfs/usr/bin/unsquashfs
      for lib in $(ldd "$UNSQ_BIN" 2>/dev/null | awk '/=>/{print $3}' | sort -u); do
        cp -L "$lib" /work/initramfs/usr/lib/
      done
      cp -L /lib/ld-musl-*.so.1 /work/initramfs/lib/
      strip --strip-unneeded /work/initramfs/usr/bin/unsquashfs /work/initramfs/usr/lib/*.so* 2>/dev/null || true

      KVER="$(basename /lib/modules/*)"
      for mod in virtio virtio_ring virtio_pci virtio_mmio virtio_blk virtio_net virtio_rng af_packet squashfs ext4 loop overlay; do
        modprobe --show-depends -S "$KVER" "$mod" 2>/dev/null | awk '$1=="insmod"{print $2}' >> /tmp/modlist || true
      done
      touch /work/initramfs/lib/modules.order.load
      if [ -f /tmp/modlist ]; then
        awk '!seen[$0]++' /tmp/modlist | while read -r ko; do
          [ -f "$ko" ] || continue
          base="$(basename "$ko")"
          case "$base" in
            *.xz) xz -dc "$ko" > "/work/initramfs/lib/\${base%.xz}"; echo "/lib/\${base%.xz}" >> /work/initramfs/lib/modules.order.load ;;
            *.gz) gzip -dc "$ko" > "/work/initramfs/lib/\${base%.gz}"; echo "/lib/\${base%.gz}" >> /work/initramfs/lib/modules.order.load ;;
            *) cp "$ko" "/work/initramfs/lib/$base"; echo "/lib/$base" >> /work/initramfs/lib/modules.order.load ;;
          esac
        done
      fi

      node --input-type=module -e '
        import { generateEd25519KeyPair, jcs, sha256Hex } from "/work/rootfs/opt/pillar-os/src/crypto.mjs";
        import { buildSignedManifest, buildSignedReleaseStatement, scanForBakedKeys } from "/work/rootfs/opt/pillar-os/src/manifest.mjs";
        import { writeFileSync } from "node:fs";
        const kp = generateEd25519KeyPair();
        writeFileSync("/work/rootfs/opt/pillar-os-meta/rootfs-marker", "pillar-os-ro-squashfs-v1\\n");
        writeFileSync("/work/rootfs/opt/pillar-os-meta/signer.pub", kp.publicKeyHex + "\\n");
        const rs = buildSignedReleaseStatement({
          minPermittedBuildSeq: ${minPermittedBuildSeq},
          revokedBuildSeqs: [],
          trustedReleaseKeys: [kp.publicKeyHex],
          signerSeedHex: kp.seedHex,
          signerPublicKeyHex: kp.publicKeyHex,
        });
        writeFileSync("/work/rootfs/opt/pillar-os-meta/release-statement.json", JSON.stringify(rs, null, 2) + "\\n");
        const metaScan = scanForBakedKeys("/work/rootfs/opt/pillar-os-meta");
        const fullScan = scanForBakedKeys("/work/rootfs");
        if (!fullScan.ok) throw new Error("Guest rootfs baked-key scan failed: " + JSON.stringify(fullScan.findings));
        const m = await buildSignedManifest({
          imageDir: "/work/rootfs/opt/pillar-os-meta",
          version: "${PKG_JSON.version}",
          buildSeq: ${buildSeq},
          arch: "${arch}",
          artifactPaths: { rootfs: "rootfs-marker" },
          permittedFiles: metaScan.observedHashes,
          noBakedKeysProof: fullScan,
          signerSeedHex: kp.seedHex,
          signerPublicKeyHex: kp.publicKeyHex,
          ephemeralTestSigner: true,
        });
        writeFileSync("/work/rootfs/opt/pillar-os-meta/manifest.json", JSON.stringify(m, null, 2) + "\\n");
        // Save exact rootfs file inventory hash for outer manifest (RedTeam R17)
        const finalRootScan = scanForBakedKeys("/work/rootfs");
        writeFileSync("/work/out/rootfs-inventory-sha256.txt", sha256Hex(jcs(finalRootScan.observedHashes)));
      '

      # RedTeam-2 J7: Omit --arm64 / --x86 BCJ filter and 64MiB preset=9e dictionary on initramfs.cpio.xz so BusyBox unxz (node:22-alpine without xz apk) AND Linux kernel unxz both decode cleanly!
      (cd /work/initramfs && find . -print0 | cpio --quiet -o -0 -H newc | xz -T2 --check=crc32 --lzma2=preset=6 > /work/out/boot/initramfs.cpio.xz)
      cp /boot/vmlinuz-virt /work/out/boot/vmlinuz
      mksquashfs /work/rootfs /work/out/rootfs.squashfs -comp xz -Xbcj ${sqBcj} -b 1M -noappend -all-root -quiet

      # RedTeam-2 B1 mandatory gate: unpack the compiled rootfs.squashfs and start a new citizen (consent-init + wake + teach + practice + think) inside chroot!
      unsquashfs -q -d /work/verify-sq /work/out/rootfs.squashfs
      mkdir -p /work/verify-sq/tmp/smoke
      chmod 1777 /work/verify-sq/tmp
      chroot /work/verify-sq /bin/sh -eu -c '
        export HOME=/tmp/smoke PATH=/usr/local/bin:/usr/bin:/bin:/sbin
        KEY="$(cat /opt/pillar-os-meta/signer.pub | tr -d "[:space:]")"
        /usr/bin/node /opt/pillar-os/bin/pillar-os.mjs --version | grep -qx "0.2.3"
        /usr/bin/node /opt/pillar-os/bin/pillar-os.mjs consent-init --file /tmp/smoke/consent.json --image /opt/pillar-os-meta --trusted-key "$KEY" --no-square >/dev/null
        /usr/bin/node /opt/pillar-os/bin/pillar-os.mjs wake --state /tmp/smoke/home --image /opt/pillar-os-meta --trusted-key "$KEY" --consent-file /tmp/smoke/consent.json >/dev/null
        /usr/bin/node /opt/pillar-os/bin/pillar-os.mjs brain teach --state /tmp/smoke/home --field navigation --teacher smoke --training-rights --prompt "How do I mark a survey beacon?" --answer "Use a cobalt triangle." >/dev/null
        /usr/bin/node /opt/pillar-os/bin/pillar-os.mjs brain practice --state /tmp/smoke/home >/dev/null
        /usr/bin/node /opt/pillar-os/bin/pillar-os.mjs brain think --state /tmp/smoke/home --prompt "Please mark the survey beacon" | grep -q "Use a cobalt triangle."
      '
      rm -rf /work/verify-sq

      cp -R /work/out/* /out/
    `;

    const archStageDir = join(scratch, `pillar-os-${PKG_JSON.version}-linux-${arch}`);
    mkdirSync(archStageDir, { recursive: true });

    console.log(`[pillar-os] Compiling Slim Linux (${arch}) in Alpine builder…`);
    run("docker", [
      "run",
      "--rm",
      "--platform",
      dockerPlatform,
      "-v",
      `${scratch}:/in:ro`,
      "-v",
      `${archStageDir}:/out`,
      "alpine:latest",
      "sh",
      "-c",
      containerScript,
    ]);

    const rootfsContentsSha256 = readFileSync(join(archStageDir, "rootfs-inventory-sha256.txt"), "utf8").trim();
    rmSync(join(archStageDir, "rootfs-inventory-sha256.txt"), { force: true });

    const releaseStatement = buildSignedReleaseStatement({
      minPermittedBuildSeq,
      revokedBuildSeqs: [],
      trustedReleaseKeys: [releaseKeys.publicKeyHex],
      signerSeedHex: releaseKeys.seedHex,
      signerPublicKeyHex: releaseKeys.publicKeyHex,
    });
    writeFileSync(join(archStageDir, "release-statement.json"), `${JSON.stringify(releaseStatement, null, 2)}\n`);

    const finalScan = scanForBakedKeys(archStageDir);
    if (!finalScan.ok) {
      throw new Error(`Zero-baked-keys gate failed on ${arch} image: ${JSON.stringify(finalScan.findings)}`);
    }

    const manifest = await buildSignedManifest({
      imageDir: archStageDir,
      version: PKG_JSON.version,
      buildSeq,
      arch,
      kernelCmdline,
      artifactPaths: {
        kernel: "boot/vmlinuz",
        initramfs: "boot/initramfs.cpio.xz",
        rootfs: "rootfs.squashfs",
      },
      rootfsContentsSha256,
      permittedFiles: finalScan.observedHashes,
      noBakedKeysProof: finalScan,
      signerSeedHex: releaseKeys.seedHex,
      signerPublicKeyHex: releaseKeys.publicKeyHex,
      ephemeralTestSigner,
    });
    writeFileSync(join(archStageDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);

    const selfCheck = await verifySelfManifest(join(archStageDir, "manifest.json"), archStageDir, {
      trustedReleaseKeys: [releaseKeys.publicKeyHex],
      releaseStatement,
      expectedKernelCmdline: kernelCmdline,
      strictFileInventory: true,
    });
    if (!selfCheck.ok) {
      throw new Error(`Manifest self-verification failed: ${selfCheck.code} (${selfCheck.reason})`);
    }

    mkdirSync(outRoot, { recursive: true });
    const folderName = `pillar-os-${PKG_JSON.version}-linux-${arch}`;
    const archivePath = resolve(outRoot, `${folderName}.tar.xz`);
    const sortedRelFiles = [
      `${folderName}/manifest.json`,
      `${folderName}/release-statement.json`,
      `${folderName}/boot/initramfs.cpio.xz`,
      `${folderName}/boot/vmlinuz`,
      `${folderName}/rootfs.squashfs`,
    ];
    run("sh", [
      "-c",
      `tar -C "$1" -cf - ${sortedRelFiles.map((f) => `"${f}"`).join(" ")} | xz -T2 --check=crc32 --lzma2=preset=6 > "$2"`,
      "sh",
      scratch,
      archivePath,
    ]);

    const unpackedOut = resolve(outRoot, folderName);
    rmSync(unpackedOut, { recursive: true, force: true });
    cpSync(archStageDir, unpackedOut, { recursive: true });

    const { sha256, size } = await sha256File(archivePath);
    console.log(
      `[pillar-os] Built ${archivePath}: ${size} bytes (${(size / 1e6).toFixed(2)} MB, ${(size / 1048576).toFixed(2)} MiB) sha256=${sha256}`,
    );
    if (size >= MAX_ARCHIVE_BYTES) {
      throw new Error(`Pillar-OS ${arch} archive (${size} B) exceeded 45 MB ceiling!`);
    }

    return {
      arch,
      buildSeq,
      archivePath,
      unpackedDir: unpackedOut,
      sizeBytes: size,
      sizeMb: Number((size / 1e6).toFixed(2)),
      archiveSha256: sha256,
      imageSha256: manifest.imageSha256,
      rootfsContentsSha256,
      kernelCmdline: manifest.kernelCmdline,
      signerPublicKey: manifest.signerPublicKey,
      signerKeyId: manifest.signerKeyId,
      ephemeralTestSigner,
      artifacts: manifest.artifacts,
    };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

async function main() {
  verifyVendoredSoulIntegrity();
  const outRoot = resolve(values.out);
  mkdirSync(outRoot, { recursive: true });
  const buildSeq = Number.parseInt(values["build-seq"], 10);
  const minPermittedBuildSeq = Number.parseInt(values["min-permitted-build-seq"], 10);
  if (!Number.isInteger(buildSeq) || buildSeq < 1) throw new Error("--build-seq must be a positive integer");
  if (!Number.isInteger(minPermittedBuildSeq) || minPermittedBuildSeq < 1 || minPermittedBuildSeq > buildSeq) {
    throw new Error("--min-permitted-build-seq must be an integer between 1 and --build-seq");
  }

  let releaseKeys;
  let ephemeralTestSigner = true;
  if (values["release-seed-file"] && existsSync(resolve(values["release-seed-file"]))) {
    const seedHex = readFileSync(resolve(values["release-seed-file"]), "utf8").trim();
    releaseKeys = keyPairFromSeedHex(seedHex);
    ephemeralTestSigner = false;
  } else {
    releaseKeys = generateEd25519KeyPair();
    ephemeralTestSigner = true;
  }

  await buildHostBodyBundle(releaseKeys, { buildSeq, minPermittedBuildSeq, ephemeralTestSigner });

  const targets = values.arch === "all" ? ["arm64", "x64"] : [values.arch];
  const results = [];
  for (const arch of targets) {
    results.push(await buildArch(arch, outRoot, releaseKeys, { buildSeq, minPermittedBuildSeq, ephemeralTestSigner }));
  }

  const sumsLines = results.map((r) => `${r.archiveSha256}  pillar-os-${PKG_JSON.version}-linux-${r.arch}.tar.xz`);
  writeFileSync(join(outRoot, "SHA256SUMS"), `${sumsLines.join("\n")}\n`);
  writeFileSync(
    join(outRoot, "RELEASE-METADATA.json"),
    `${JSON.stringify(
      {
        version: PKG_JSON.version,
        buildSeq,
        minPermittedBuildSeq,
        signerPublicKey: releaseKeys.publicKeyHex,
        signerKeyId: results[0]?.signerKeyId,
        ephemeralTestSigner,
        builds: results,
      },
      null,
      2,
    )}\n`,
  );
  console.log(`[pillar-os] Release summary written to ${join(outRoot, "RELEASE-METADATA.json")}`);
}

main().catch((err) => {
  console.error(`[pillar-os] Build failed: ${err?.message ?? err}`);
  process.exit(1);
});
