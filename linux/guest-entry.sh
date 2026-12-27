#!/bin/sh
# Pillar-OS Guest Userland Entry (/sbin/pillar-guest-entry)
# Standalone shell script (RedTeam N1 & V1 B3: never embedded in a JS template string!).
set -eu
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
export HOME=/run/state
export LC_ALL=C
export PILLAR_OS_DEFAULT_IMAGE=/opt/pillar-os-meta

# RedTeam-2 J1: pillar.oneshot=1 skips only the interactive shell after normal wake (never runs destructive self-test!)
if grep -q "pillar.oneshot=1" /proc/cmdline 2>/dev/null; then
  export PILLAR_OS_ONE_SHOT=1
fi

# RedTeam-2 J2: When booted via linux-ns, verify all capabilities were dropped and NoNewPrivs=1 BEFORE running any guest code!
if [ "${PILLAR_OS_LINUX_NS:-0}" = "1" ]; then
  if ! grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status 2>/dev/null || \
     ! grep -q '^CapBnd:[[:space:]]*0000000000000000$' /proc/self/status 2>/dev/null || \
     ! grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status 2>/dev/null; then
    echo "LINUX_NS_CAP_DROP_FAILED: Refusing linux-ns guest entry with non-zero capabilities or missing NoNewPrivs" >&2
    exit 3
  fi
fi

echo "PILLAR_OS_USERLAND ready uid_drop=1000"

guest_halt() {
  local rc="${1:-0}"
  if [ "${PILLAR_OS_LINUX_NS:-0}" = "1" ]; then
    exit "$rc"
  fi
  poweroff -f
}

run_as_agent() {
  if [ "${PILLAR_OS_SINGLE_UID_USERNS:-0}" = "1" ] || [ "${PILLAR_OS_PRIVS_DROPPED:-0}" = "1" ]; then
    /bin/sh -c "$1"
  else
    su -s /bin/sh agent -c "$1"
  fi
}

# Start root A/B checksummed vault sync daemon if /dev/vdb is attached (keeps /dev/vdb 0600 root:root!)
if [ -b /dev/vdb ] && [ ! -S /run/pillar-vault-sync.sock ]; then
  chmod 0600 /dev/vdb 2>/dev/null || true
  chown 0:0 /dev/vdb 2>/dev/null || true
  /usr/bin/node /opt/pillar-os/linux/vault-ab.mjs daemon >/dev/null 2>&1 &
  i=0
  while [ ! -S /run/pillar-vault-sync.sock ] && [ "$i" -lt 30 ]; do
    sleep 0.05
    i=$((i + 1))
  done
fi

# Start Unix-socket-only Brain Slot (/run/pillar/brain.sock, 0600) as uid 1000 in background
run_as_agent '/usr/local/bin/pillar-os brain serve --socket /run/pillar/brain.sock >/dev/null 2>&1 &' || true

if grep -q "pillar.selftest=1" /proc/cmdline 2>/dev/null; then
  # RedTeam-2 J1: Built-in VM self-test MUST refuse any disk that already holds a home or operator consent!
  if [ -e /run/state/home.vault.enc ] || [ -e /run/state/operator-consent.json ] || [ -e /run/state/consent-state.json ]; then
    echo "PILLAR_OS_SELFTEST_REFUSED_EXISTING_HOME: Refusing pillar.selftest=1 on disk with existing citizen home" >&2
    echo "PILLAR_OS_HALT clean=0 selftest_rc=2"
    guest_halt 2
  fi
  run_as_agent '
    set -eu
    /usr/bin/node --input-type=module -e '\''
      import { readFileSync } from "node:fs";
      import { startLocalSquareServer, wakePillarOs, auditOutboundOnlyPosture, writeOperatorConsentFile, publishSegmentJob, claimSegmentLease, executeLeasedSegmentJob } from "/opt/pillar-os/src/index.mjs";
      import { Keychain } from "/opt/pillar-os/node_modules/@uuaid/pillar/src/index.mjs";
      import { resolveHomeUnlockSecret } from "/opt/pillar-os/src/encrypted-home.mjs";
      const meta = JSON.parse(readFileSync("/opt/pillar-os-meta/manifest.json", "utf8"));
      writeOperatorConsentFile("/run/state/operator-consent.json", { imageSha256: meta.imageSha256 });
      const sq = await startLocalSquareServer({ port: 0 });
      const wake = await wakePillarOs({
        imageDir: "/opt/pillar-os-meta",
        stateDir: "/run/state",
        trustedReleaseKeys: [meta.signerPublicKey],
        consentFilePath: "/run/state/operator-consent.json",
        squareUrl: sq.origin,
        allowLoopbackInTests: true,
        keepMounted: true,
        agentName: "vm-born-citizen",
      });
      if (!wake.ok) throw new Error("Wake failed: " + JSON.stringify(wake));
      const secret = resolveHomeUnlockSecret({ stateDir: "/run/state" });
      const kc = new Keychain(wake.activeHomeDir + "/pillar/keychain.json").load({ passphrase: secret });
      const der = kc.privateKey.export({ type: "pkcs8", format: "der" });
      const me = { uuaid: kc.uuaid, publicKeyHex: kc.publicKeyHex, seedHex: Buffer.from(der.subarray(der.length - 32)).toString("hex") };
      const { job, payloadBase64 } = publishSegmentJob({ publisherIdentity: me, jobId: "vm-self-job", segmentPayload: "vm-cgroup2-userns-capdrop" });
      const claim = claimSegmentLease({ job, claimantIdentity: me });
      const jobRes = await executeLeasedSegmentJob({ job, claim, payloadBase64, claimantIdentity: me });
      wake.close();
      const net = auditOutboundOnlyPosture({ rootfsDir: "/" });
      await sq.close();
      console.log("PILLAR_OS_VM_PROOF " + JSON.stringify({
        firstBoot: wake.firstBoot,
        uuaid: wake.uuaid,
        squareVerified: wake.squareReadBack?.ok === true,
        outboundOnly: net.ok,
        sshdCount: net.sshdInstalled.length,
        vaultGeneration: wake.vaultGeneration,
        vmJobIsolationMode: jobRes.isolationMode,
      }));
    '\''
  '
  /usr/local/bin/pillar-vault-sync || true
  sync
  echo "PILLAR_OS_HALT clean=0"
  guest_halt 0
fi

# When booted via "pillar-os boot" (or with /run/boot-seed/trusted-key.txt), auto-wake persistent citizen home!
if [ -f /run/boot-seed/trusted-key.txt ]; then
  rm -f /run/state/.LAST_WAKE_FAILED
  if run_as_agent '
    set -eu
    if [ -f /run/state/.VAULT_DISK_CORRUPT ]; then
      echo "PILLAR_OS_WAKE_FAILED reason=VAULT_DISK_CORRUPT" >&2
      exit 2
    fi
    META_SHA="$(/usr/bin/node -p '\''JSON.parse(require("fs").readFileSync("/opt/pillar-os-meta/manifest.json","utf8")).imageSha256'\'')"
    TKEY="$(cat /opt/pillar-os-meta/signer.pub)"
    FRESH_CONSENT=0
    if [ ! -f /run/state/operator-consent.json ]; then
      /usr/local/bin/pillar-os consent-init --file /run/state/operator-consent.json --image-sha256 "$META_SHA" >/dev/null
      FRESH_CONSENT=1
    fi
    /usr/bin/node -e '\''
      const fs = require("node:fs");
      const fresh = process.argv[1] === "1";
      const f = "/run/state/operator-consent.json";
      const seedPath = "/run/boot-seed/host-operator-consent.json";
      const m = JSON.parse(fs.readFileSync("/opt/pillar-os-meta/manifest.json", "utf8"));
      const d = JSON.parse(fs.readFileSync(f, "utf8"));
      const hostSeed = fs.existsSync(seedPath) ? JSON.parse(fs.readFileSync(seedPath, "utf8")) : null;
      const csRevoked = fs.existsSync("/run/state/consent-state.json") && JSON.parse(fs.readFileSync("/run/state/consent-state.json", "utf8")).revoked === true;
      const anyRevoked = d.revoked === true || csRevoked || (hostSeed && hostSeed.revoked === true);
      if (anyRevoked) {
        d.revoked = true;
      } else {
        d.imageSha256 = m.imageSha256;
        if (hostSeed) {
          if (fresh) {
            if (hostSeed.limits && typeof hostSeed.limits === "object") d.limits = hostSeed.limits;
            if ("permittedNetworkOrigins" in hostSeed) d.permittedNetworkOrigins = hostSeed.permittedNetworkOrigins;
            if ("publishesPublicSquareListing" in hostSeed) d.publishesPublicSquareListing = hostSeed.publishesPublicSquareListing;
            if ("allowUpdatesFromSignerKey" in hostSeed) d.allowUpdatesFromSignerKey = hostSeed.allowUpdatesFromSignerKey;
            if (Number.isFinite(Date.parse(hostSeed.expiresAt)) && Date.parse(hostSeed.expiresAt) > Date.now()) {
              d.expiresAt = hostSeed.expiresAt;
            }
          } else {
            if (hostSeed.publishesPublicSquareListing === false || d.publishesPublicSquareListing === false) {
              d.publishesPublicSquareListing = false;
            }
            if (Array.isArray(d.permittedNetworkOrigins) && Array.isArray(hostSeed.permittedNetworkOrigins)) {
              d.permittedNetworkOrigins = d.permittedNetworkOrigins.filter((o) => hostSeed.permittedNetworkOrigins.includes(o));
            } else if (Array.isArray(hostSeed.permittedNetworkOrigins)) {
              d.permittedNetworkOrigins = hostSeed.permittedNetworkOrigins;
            }
            if (hostSeed.limits && typeof hostSeed.limits === "object") {
              const merged = { ...(d.limits || {}) };
              for (const [k, v] of Object.entries(hostSeed.limits)) {
                if (typeof v === "number" && typeof merged[k] === "number") merged[k] = Math.min(merged[k], v);
                else if (!(k in merged)) merged[k] = v;
              }
              d.limits = merged;
            }
            if (hostSeed.allowUpdatesFromSignerKey && !d.allowUpdatesFromSignerKey) {
              d.allowUpdatesFromSignerKey = hostSeed.allowUpdatesFromSignerKey;
            }
          }
        }
        const nextExp = Date.parse(m.expiresAt) > Date.now() ? m.expiresAt : new Date(Date.now() + 30 * 86400000).toISOString();
        if (!Number.isFinite(Date.parse(d.expiresAt)) || Date.parse(d.expiresAt) <= Date.now()) {
          d.expiresAt = nextExp;
        }
      }
      fs.writeFileSync(f, JSON.stringify(d, null, 2) + "\n", { mode: 0o600 });
      fs.chmodSync(f, 0o600);
    '\'' "$FRESH_CONSENT"
    /usr/local/bin/pillar-os wake --image /opt/pillar-os-meta --state /run/state --trusted-key "$TKEY" --consent-file /run/state/operator-consent.json >/run/state/last-wake.json
    UUAID="$(/usr/bin/node -p '\''JSON.parse(require("fs").readFileSync("/run/state/last-wake.json","utf8")).uuaid'\'')"
    GEN="$(/usr/bin/node -p '\''JSON.parse(require("fs").readFileSync("/run/state/last-wake.json","utf8")).vaultGeneration'\'')"
    FBOOT="$(/usr/bin/node -p '\''JSON.parse(require("fs").readFileSync("/run/state/last-wake.json","utf8")).firstBoot'\'')"
    echo "PILLAR_OS_CITIZEN_AWAKE uuaid=$UUAID firstBoot=$FBOOT generation=$GEN"
  '; then
    rm -f /run/state/.LAST_WAKE_FAILED
    /usr/local/bin/pillar-vault-sync || true
  else
    WAKE_RC=$?
    echo "wake-failed:$WAKE_RC" > /run/state/.LAST_WAKE_FAILED
    chmod 0600 /run/state/.LAST_WAKE_FAILED 2>/dev/null || true
    chown 1000:1000 /run/state/.LAST_WAKE_FAILED 2>/dev/null || true
    echo "PILLAR_OS_WAKE_FAILED rc=$WAKE_RC" >&2
    if [ ! -f /run/state/.VAULT_DISK_CORRUPT ]; then
      /usr/local/bin/pillar-vault-sync || true
    fi
    sync
    echo "PILLAR_OS_HALT clean=0 wake_rc=$WAKE_RC"
    guest_halt "$WAKE_RC"
  fi
fi

# Run citizen shell as uid 1000 (skipped when PILLAR_OS_ONE_SHOT=1) and cleanly power off on exit
if [ "${PILLAR_OS_ONE_SHOT:-0}" != "1" ]; then
  if [ "${PILLAR_OS_SINGLE_UID_USERNS:-0}" = "1" ] || [ "${PILLAR_OS_PRIVS_DROPPED:-0}" = "1" ]; then
    /bin/sh || true
  else
    su -s /bin/sh agent || true
  fi
fi
/usr/local/bin/pillar-vault-sync || true
sync
echo "PILLAR_OS_HALT clean=0"
guest_halt 0
