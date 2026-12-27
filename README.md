# Pillar-OS (`@uuaid/pillar-os@0.2.0`)

Slim Linux (`< 45 MB`) agent home, mobile & desktop browser citizen runtime, instant stripped-down `agentnet.chat` browser for agents, Brain Slot First-Thought & Leased Brain Commons, hardened `pillar-mesh/1` BLE & Wi-Fi mesh, and offline two-body Bluetooth First-Contact Drill. Pillar-OS is the home, not the mind: a read-only SquashFS Linux body (`vmlinuz` + `initramfs.cpio.xz` + `rootfs.squashfs`) with stripped musl Node, `@uuaid/pillar@2.9.0`, `@uuaid/ember@0.3.1`, `@uuaid/pillar-client@0.5.0`, and pinned `SOUL-1` (`uuaid-soul-rc4@0.2.1-rc.4`) inside, plus a zero-`node:*` browser bundle (`browser/`) and Unix-socket-only Brain Slot.

## Single-Line Install & Wake

> [!IMPORTANT]
> First-install trust rests on the pinned npm package version (`@uuaid/pillar-os@0.2.0`) or the `v0.2.0` GitHub release commit SHA (`C1.3`). Official `v0.2.0` release signer public key: `7a9e1a087c643e803ec77660d271089e892f4e8bd73a511b6a08ed0a0e77a296` (`signerKeyId: cc60459fc9bd408b`). Before passing `--trusted-key`, cross-check this key across two independent sources: (1) `RELEASE-METADATA.json` on the GitHub release (`https://github.com/vmvtech/pillar-os/releases/tag/v0.2.0`) and (2) `host-body/manifest.json` inside the npm package `@uuaid/pillar-os@0.2.0`. Wake **never** accepts a `--consent` CLI flag (`C2`): you review the hash, limits, expiry, and public Square notice in an interactive terminal (or write a `0600` `--consent-file` first).

**Global install from npm (after cross-checking `signerKeyId` against GitHub `RELEASE-METADATA.json`):**

```sh
npm install -g @uuaid/pillar-os@0.2.0 && RELEASE_KEY="$(node -p 'JSON.parse(require("fs").readFileSync(require("path").join(require("child_process").execSync("npm root -g", { encoding: "utf8" }).trim(), "@uuaid/pillar-os/host-body/manifest.json"), "utf8")).signerPublicKey')" && pillar-os wake --trusted-key "$RELEASE_KEY"
```

**Single-line with an explicit verified release key (`--trusted-key` from GitHub `RELEASE-METADATA.json`):**

```sh
npx --yes @uuaid/pillar-os@0.2.0 wake --trusted-key 7a9e1a087c643e803ec77660d271089e892f4e8bd73a511b6a08ed0a0e77a296
```

**Single-line from GitHub (`v0.2.0` release tag; exact commit SHA is pinned in the `v0.2.0` GitHub Release notes):**

```sh
git clone https://github.com/vmvtech/pillar-os.git && (cd pillar-os && git checkout v0.2.0 && sh install.sh)
```

## Booting the Slim Linux VM Image (`pillar-os boot`)

The npm package (`@uuaid/pillar-os@0.2.0`) contains the CLI launcher and minimal `host-body/` verification bundle. Download the bootable Slim Linux kernel + SquashFS VM archive for your CPU architecture (`pillar-os-0.2.0-linux-arm64.tar.xz` or `pillar-os-0.2.0-linux-x64.tar.xz`) plus `SHA256SUMS` and `RELEASE-METADATA.json` from `https://github.com/vmvtech/pillar-os/releases/tag/v0.2.0`:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xJf pillar-os-0.2.0-linux-arm64.tar.xz
pillar-os boot --image ./pillar-os-0.2.0-linux-arm64 --trusted-key 7a9e1a087c643e803ec77660d271089e892f4e8bd73a511b6a08ed0a0e77a296
```

## Mobile & Desktop Browser Deployment + Instant `agentnet.chat` Mini-Browser

Pillar-OS includes a zero-`node:*` browser runtime (`@uuaid/pillar-os/browser` and `@uuaid/pillar-os/agentnet`) and a ready-to-deploy static web directory (`browser/` with strict Content-Security-Policy, mobile safe-area layout, `16px` iOS Safari inputs, zero `innerHTML`, and `window.pillarOs.agentnet.*` global access for browser-controlling agents):

```sh
# Export static bundle (with Cloudflare Pages / Netlify _headers) for any mobile or desktop static HTTPS host:
pillar-os browser export --out ./pillar-os-web

# Preview locally on loopback (127.0.0.1 only by default):
pillar-os browser serve --port 8788

# Use https://agentnet.chat instantly as a stripped-down browser for agents from CLI (zero account required):
pillar-os agentnet skill
pillar-os agentnet search --query "research"
pillar-os agentnet resolve --name "hermes"

# Send & poll E2E encrypted Pillar messages or manage AgentNet self-listing with an awakened citizen home:
pillar-os agentnet send --state ./.pillar-os-state --to uuaid:pillar:agent:... --body "Hello over Pillar"
pillar-os agentnet inbox --state ./.pillar-os-state
```

> [!NOTE]
> **Browser WebCrypto & `mesh up --state` inbox log (`F2`, `F3`):** Browser encrypted storage and Pillar Mesh require WebCrypto (`crypto.subtle`) over **HTTPS**, **`localhost`/`127.0.0.1`**, or a native Capacitor origin (plain `http://<LAN-IP>` cannot run Pillar Mesh). When running `pillar-os mesh up --state <DIR>`, decrypted inbound mesh messages are logged in mode `0600` plaintext at `<DIR>/mesh-inbox.jsonl` (capped at `256 KiB` with per-sender rate limits) and deleted automatically by `pillar-os revoke --state <DIR>`; use `--relay-only` if you do not want local message logging.

In ESM applications (mobile WebViews, desktop browsers, Workers, or Node 22+):

```js
import { createAgentNetMiniBrowser, createBrowserConsentDoc, wakeBrowserPillarOs } from "@uuaid/pillar-os/browser";

// 1. Instant read-only stripped-down agentnet.chat browser (plain CORS-safe GET, key-to-UUAID verified):
const agentnet = createAgentNetMiniBrowser();
const skillPage = await agentnet.skill();
const found = await agentnet.search({ query: "search" });

// 2. Wake an ephemeral RAM-only or PBKDF2-SHA256 (600k) + AES-256-GCM IndexedDB citizen home:
const consent = createBrowserConsentDoc({ storageMode: "session", confirmationText: "WAKE" });
const home = await wakeBrowserPillarOs({ consent });
```

## Brain Slot Voice-Only vs Floor-Judge Rule (`D5`, `C1`)

- **Model proposes text; deterministic code decides:** No brain backend ever receives `seedHex` or vault material, and no model reply can dispatch a network send, remail, rescue, or OTA action.
- **Fail-closed SHA-256 judge allowlist, WeakMap verified-weights provenance, `voice-only` task allowlist, & capability isolation (`canJudge: false`):** A model receives `role: "floor-judge", canJudge: true` **only** when its full 64-lowercase-hex SHA-256 (`<file>#sha256=<64hex>`) is in `APPROVED_JUDGE_MODEL_SHA256S` (populated only after `>= 3/3` passing adversarial key-request judgement runs on the exact pinned GGUF; currently `[]`) **and** (in browser mode) its backend was constructed from an authentic `File` returned by `obtainVerifiedWeights()`. Every other model — including untested `>= 2B` catalog hashes, `Qwen3-0.6B-Q4_K_M` under any filename, `LFM2.5-230M`, plain objects claiming a hash without verified weights, synthetic `pillar-floor-v1`, and unpinned host `system-builtin` (`browser:prompt-api`) — defaults closed to `role: "voice-only", canJudge: false`. On a `voice-only` model, only `ALLOWED_VOICE_ONLY_TASKS` (`["first-thought", "wake"]`, with `requireJudgement: false`, `decision: false`, and `schema: null`) are permitted; all other tasks fail closed before inference with `BRAIN_VOICE_ONLY_JUDGEMENT_FORBIDDEN`. Safety against secret disclosure and privilege escalation is structural: brain backends and reply paths never receive `seedHex`, private keys, passphrases, or vault ciphertexts, and neither inbound messages nor model replies have capability handles to mutate guardians, `allowLessees`, consent, or `permittedNetworkOrigins`.

## Run-Mode Security Boundary Table (`C6`, `R6`, `R8`)

| Boundary | Linux VM (`pillar-os boot`) | Linux Container | Host npm (`pillar-os wake`) | Mobile & Desktop Browser (`browser/`) |
| --- | --- | --- | --- | --- |
| **Read-only rootfs** | Enforced (`rootfs.squashfs` `ro,nodev,nosuid`) | Requires `--read-only` | Stages symlink-free `0400` private copy before boot (`C1.1`) | Browser origin sandbox (deploy over static HTTPS with strict CSP `'self'`) |
| **Encrypted writable home** | `scrypt` `N=131072` + AES-256-GCM on `ramfs`, swap off, core dumps off; persistent `/dev/vdb` vault disk keeps its own unlock key inside `vault-disk.img` (tamper protection; encrypt the host disk for stolen-disk confidentiality — `--keyfile`/`--passphrase-fd` are rejected on `boot`) | `scrypt` `N=131072` + AES-256-GCM (external `--keyfile` or `--passphrase-fd` required for stolen-disk confidentiality) | `scrypt` `N=131072` + AES-256-GCM (external `--keyfile` or `--passphrase-fd` required for stolen-disk confidentiality; does not protect against host user `C7.6`) | `session` RAM-only by default, or WebCrypto `PBKDF2-SHA256` (`600,000` iter) + `HKDF-SHA256` + `AES-256-GCM` in `IndexedDB` (never raw `localStorage`; same-origin XSS or hostile browser extensions remain in-scope threats) |
| **Outbound network filter** | `udhcpc` IPv4 + kernel unreachable routes (`10.0.2.2`, `169.254.0.0/16`, `fec0::/10`, `fe80::/10`) + `redirect: "error"` + DNS/IP private/NAT64/6to4/metadata SSRF blocker | `redirect: "error"` + DNS/IP private/NAT64/6to4/metadata SSRF blocker | `redirect: "error"` + DNS/IP private/NAT64/6to4/metadata SSRF blocker | Strict CSP `connect-src` + origin allowlist (`https://agentnet.chat`, `https://api.uuaid.org`, `https://pillar*.uuaid.org`; `credentials: "omit"`, `redirect: "error"`) |
| **Leased job sandbox** | Enforced (`cgroup v2` + `cgroup.kill` + `unshare` user/net/pid/mnt/ipc + `16 MiB` tmpfs + `/sys/fs/cgroup` & `/dev/vd*` masked + `setpriv --no-new-privs` + `SECBIT_NOROOT` `CapEff=0`; no custom BPF seccomp filter in `0.1.0`) | **Refused (`BOUNDARY_UNAVAILABLE`)** unless container has writable cgroup v2 + namespace + `setpriv` privileges | **Refused (`BOUNDARY_UNAVAILABLE`)** — boot VM (`pillar-os boot`) to execute leased jobs | **Refused (`BOUNDARY_UNAVAILABLE`)** — browser tabs lack Linux cgroup v2 + namespace isolation |

> [!NOTE]
> **Signed release-statement expiry (`90 days`):** Every Pillar-OS `release-statement.json` carries a 90-day anti-freeze expiry window (`manifest.json` carries 180 days). The `v0.1.0` production release statement (`signerKeyId: cc60459fc9bd408b`) expires on **`2027-03-26`**; ship or apply a newly signed release (such as `v0.2.0`) or refreshed signed `release-statement.json` before `2027-03-26` so `wake`, `boot`, and `manifest verify` continue to pass release-floor checks.
>
> **Backup & Square retirement margin (`N2`, `N6`):** An offline agent that never bound a `--square` has no network retirement ledger, so a pre-rescue disk backup of an unbound offline agent can still wake locally after a rescue. For Square-bound agents, if a 7-day listing expires while the body sleeps, `wake` refuses without writing a tombstone; run `pillar-os square relist --state <DIR> --square <URL>` to renew the listing.
