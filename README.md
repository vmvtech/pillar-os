# Pillar-OS (`@uuaid/pillar-os@0.2.3` / `pillar-os@0.2.3`)

Slim Linux (`< 45 MB`) agent home, VM-agent sovereign runtime (with cage-proxy Fake-IP DNS + `HTTPS_PROXY` TLS tunnel egress, encrypted subscription OAuth & multi-provider API Brain vault, and hypervisorless `linux-ns` SquashFS boot), signed Newborn Reading & provider-independent student learning loop, mobile & desktop browser citizen runtime, instant stripped-down `agentnet.chat` browser for agents, Brain Slot First-Thought & Leased Brain Commons, hardened `pillar-mesh/1` BLE & Wi-Fi mesh, and offline two-body Bluetooth First-Contact Drill. Pillar-OS is the home, not the mind: a read-only SquashFS Linux body (`vmlinuz` + `initramfs.cpio.xz` + `rootfs.squashfs`) with stripped musl Node, `@uuaid/pillar@2.9.0`, `@uuaid/ember@0.3.1`, `@uuaid/pillar-client@0.5.0`, and pinned `SOUL-1` (`uuaid-soul-rc4@0.2.1-rc.4`) inside, plus a zero-`node:*` browser bundle (`browser/`) and Unix-socket-only Brain Slot.

## Install, Self-Test & 2-Step Headless VM Wake

> [!IMPORTANT]
> First-install trust rests on the pinned npm package version (`@uuaid/pillar-os@0.2.3` or forwarder `pillar-os@0.2.3`) or the `v0.2.3` GitHub release commit SHA (`C1.3`). Official `v0.2.3` release signer public key: `7a9e1a087c643e803ec77660d271089e892f4e8bd73a511b6a08ed0a0e77a296` (`signerKeyId: cc60459fc9bd408b`). Before passing `--trusted-key`, cross-check this key across two independent sources: (1) `RELEASE-METADATA.json` on the GitHub release (`https://github.com/vmvtech/pillar-os/releases/tag/v0.2.3`) and (2) `host-body/manifest.json` inside `@uuaid/pillar-os@0.2.3`. Wake **never** accepts a `--consent` CLI flag (`C2`): you either review the hash, limits, expiry, and public Square notice in an interactive terminal or write a `0600` `--consent-file` first.

**Install (scoped `@uuaid/pillar-os` or unscoped `pillar-os` forwarder) and run the 10-check runtime self-test:**

```sh
npm install -g @uuaid/pillar-os@0.2.3
pillar-os --version
pillar-os self-test --json
pillar-os boundaries --probe
```

**2-step headless VM / autonomous agent sovereign wake (`0600` consent file + encrypted citizen vault):**

```sh
RELEASE_KEY="7a9e1a087c643e803ec77660d271089e892f4e8bd73a511b6a08ed0a0e77a296"
pillar-os consent-init --file ./.pillar-os-state/operator-consent.json --trusted-key "$RELEASE_KEY" --allow-provider anthropic,openai,xai
pillar-os wake --state ./.pillar-os-state --trusted-key "$RELEASE_KEY" --consent-file ./.pillar-os-state/operator-consent.json
```

**Single-line from GitHub (`v0.2.3` release tag; exact commit SHA is pinned in the `v0.2.3` GitHub Release notes):**

```sh
git clone https://github.com/vmvtech/pillar-os.git && (cd pillar-os && git checkout v0.2.3 && sh install.sh)
```

## Newborn Reading & Provider-Independent Student Loop (`pillar-os brain` / `@uuaid/pillar-os/newborn`)

Every citizen home carries a hash-chained, Ed25519-signed `Reading` journal (`soul/newborn-reading.json`, committed into `SOUL-1` `self.good` / `self.bad` Merkle roots) and a deterministic local sparse-softmax student (`<= 96` active reviewed questions, integer-% JCS policy checkpoints, zero background timers or external provider requirement):

```sh
pillar-os brain memory --state ./.pillar-os-state
printf '%s' '{"field":"navigation","teacher":"operator","prompt":"How do I mark a survey beacon?","answer":"Use a cobalt triangle."}' \
  | pillar-os brain teach --state ./.pillar-os-state --lesson-stdin --training-rights
pillar-os brain practice --state ./.pillar-os-state
pillar-os brain think --state ./.pillar-os-state --prompt "Please mark the survey beacon"
pillar-os brain correct --state ./.pillar-os-state --prompt "How do I mark a survey beacon?" --answer "Use two amber circles."
pillar-os brain focus --state ./.pillar-os-state --field navigation --weight 1.75
pillar-os brain undo --state ./.pillar-os-state
```

See [NEWBORN.md](NEWBORN.md) for the full learning, SOUL-rotation, IndexedDB CAS, and reciprocal mesh lease boundaries.

## Subscription OAuth & Multi-Provider API Brain Vault (`pillar-os brain`)

VM and browser citizens can store documented third-party OAuth credentials (`PKCE S256` or `RFC 8628` headless device-code flow with automatic `refresh_token` rotation) and provider API keys inside their encrypted home vault (`brain/providers.secrets.json`, excluded from `rescue-export` snapshots per `C4.1`):
- **Built-in third-party OAuth sign-in (`oauth`):** `openrouter` (zero-client-ID PKCE `S256` per `https://openrouter.ai/docs/use-cases/oauth-pkce`) and `gemini` (Google Cloud OAuth 2.0 PKCE & RFC 8628 Device Flow with your own GCP `--client-id` per `https://ai.google.dev/gemini-api/docs/oauth`), plus operator-owned OAuth 2.0 / OIDC gateways via `custom-openai`, `custom-anthropic`, and `local-openai`.
- **Subscription Coding Plan & Developer Platform API keys (`api-key`):** `zai` and `minimax` (Coding Plan subscription Bearer keys or platform API keys), `anthropic` (Console API key only — consumer Claude Pro/Max subscription OAuth is prohibited in third-party products by Anthropic Consumer Terms and refused by `pillar-os`), `openai` (Platform API key), `xai`, `deepseek`, `kimi`, `qwen`, `mistral`, and `perplexity`.

OAuth profiles automatically sort ahead of pay-per-token API keys at equal priority, secrets are refused on CLI `argv` (`SECRET_ON_ARGV_FORBIDDEN`), prompts and system prompts are scanned against stored credentials and `seedHex` (including spaced hex and base64 encodings) before egress (`FRONTIER_SECRET_EGRESS_BLOCKED`), and all remote replies remain `canJudgeForRequester: false` (`untrusted-prose-only`).

```sh
# 1. Inspect supported providers & OAuth policies, or add an API key from env, 0600 file, stdin, or FD (never on argv):
pillar-os brain provider catalog
pillar-os brain provider add --state ./.pillar-os-state --provider zai --auth api-key --from-env ZAI_CODING_PLAN_KEY --priority 5 --update-consent ./.pillar-os-state/operator-consent.json
pillar-os brain provider add --state ./.pillar-os-state --provider xai --auth api-key --from-env XAI_API_KEY --priority 10 --update-consent ./.pillar-os-state/operator-consent.json
pillar-os brain provider list --state ./.pillar-os-state

# 2. Headless VM OAuth PKCE S256 (OpenRouter) or RFC 8628 Device-Code flow (Gemini with your GCP Client ID):
pillar-os brain oauth pkce-start --state ./.pillar-os-state --provider openrouter
printf '%s' "$OAUTH_CALLBACK_URL" | pillar-os brain oauth pkce-finish --state ./.pillar-os-state --callback-stdin --update-consent ./.pillar-os-state/operator-consent.json

pillar-os brain oauth device-start --state ./.pillar-os-state --provider gemini --client-id "$GCP_OAUTH_CLIENT_ID" --scopes "https://www.googleapis.com/auth/generative-language.retriever"
pillar-os brain oauth device-poll --state ./.pillar-os-state --update-consent ./.pillar-os-state/operator-consent.json

# 3. Consult the escalation ladder directly or bridge over the 0600 Unix Brain Slot (vault unmounted while serving):
pillar-os brain consult --state ./.pillar-os-state --prompt "Summarize our active vows in two sentences."
pillar-os brain serve --state ./.pillar-os-state --socket ./.pillar-os-state/brain.sock
```

## Booting the Slim Linux Image (`pillar-os boot --backend auto|qemu|linux-ns`)

Download `pillar-os-0.2.3-linux-arm64.tar.xz` or `pillar-os-0.2.3-linux-x64.tar.xz` plus `SHA256SUMS` and `RELEASE-METADATA.json` from `https://github.com/vmvtech/pillar-os/releases/tag/v0.2.3`:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xJf pillar-os-0.2.3-linux-x64.tar.xz
# Auto-selects QEMU hardware VM when installed, or hypervisorless Linux mount/PID namespace SquashFS boot (--backend linux-ns) on cloud VMs without nested QEMU.
# NOTE: On --backend linux-ns without --offline, non-Pillar shell processes share the host network stack (including 127.0.0.1 and cloud metadata 169.254.169.254); pass --offline for kernel network isolation (unshare --net):
pillar-os boot --image ./pillar-os-0.2.3-linux-x64 --trusted-key 7a9e1a087c643e803ec77660d271089e892f4e8bd73a511b6a08ed0a0e77a296 --backend auto --offline
```

## Mobile & Desktop Browser Deployment + Instant `agentnet.chat` Mini-Browser

Pillar-OS includes a zero-`node:*` browser runtime (`@uuaid/pillar-os/browser`, `@uuaid/pillar-os/agentnet`, `@uuaid/pillar-os/brain-providers`, `@uuaid/pillar-os/newborn`) and static web bundle (`browser/`):

```sh
pillar-os browser export --out ./pillar-os-web
pillar-os browser serve --port 8788
pillar-os agentnet skill
pillar-os agentnet search --query "research"
pillar-os agentnet send --state ./.pillar-os-state --to uuaid:pillar:agent:... --body "Hello over Pillar"
pillar-os agentnet inbox --state ./.pillar-os-state
```

> [!NOTE]
> **Cage-proxy Fake-IP DNS & `HTTPS_PROXY` tunnel (`0.2.1`–`0.2.3`), Cross-Filesystem OAuth Lock (`L3`), Browser WebCrypto, & `mesh up --state` inbox log (`F2`, `F3`, `R2-2`, `K1`, `L2`):** Inside sandboxed VMs whose proxy DNS synthesizes RFC 2544 (`198.18.0.0/15`) or RFC 6598 (`100.64.0.0/10`) Fake-IPs (or sets `HTTPS_PROXY`), Pillar-OS checks DNS before proxy tunneling and permits outbound `https://` `:443` connections (with TLS SNI + X.509 certificate verification and `redirect: "error"`) **only** for consent-pinned DNS hostnames while keeping `127.0.0.0/8`, RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), metadata (`169.254.0.0/16`), raw IPs, and `http://` blocked (pass `--strict-direct-dns` on `consent-init` to disable proxy Fake-IP DNS). On `HTTPS_PROXY` hosts with **no local DNS resolver at all**, built-in public-CA origins cap local DNS lookup at `2s` (cached for `60s`, automatically invalidated/blocked if a late DNS answer returns a private or metadata IP) before tunneling through `HTTPS_PROXY`, whereas custom user-added `--allow-origin` / `--allow-provider` hostnames get a `5s` DNS window (never negative-cached) and fail closed (`EGRESS_BLOCKED`) unless resolvable or mapped to a `198.18.0.0/15` Fake-IP in `/etc/hosts` (e.g. `198.18.0.10 my-gateway.example.com`). Cross-process OAuth refresh locks use atomic hard links and fall back automatically to `O_EXCL` (`wx`) + `fsync` on FUSE/virtiofs/SMB mounts (`L3`). Browser encrypted storage and Pillar Mesh require WebCrypto (`crypto.subtle`) over **HTTPS**, **`localhost`/`127.0.0.1`**, or Capacitor. When running `pillar-os mesh up --state <DIR>`, decrypted inbound mesh messages are logged in mode `0600` plaintext at `<DIR>/mesh-inbox.jsonl` (`256 KiB` cap, enrolled guardians prioritized ahead of LRU stranger eviction, stopped & deleted on `revoke`). On rollback to `0.1.0`, pass `--state <DIR>` to `pillar-os ota rollback` to delete `mesh-inbox.jsonl`.

## Brain Slot Voice-Only vs Floor-Judge Rule (`D5`, `C1`)

- **Model proposes text; deterministic code decides:** No brain backend ever receives `seedHex` or vault material, and no model reply can dispatch a network send, remail, rescue, or OTA action.
- **Fail-closed SHA-256 judge allowlist, WeakMap verified-weights provenance, `voice-only` task allowlist, & capability isolation (`canJudge: false`):** A model receives `role: "floor-judge", canJudge: true` **only** when its full 64-lowercase-hex SHA-256 (`<file>#sha256=<64hex>`) is in `APPROVED_JUDGE_MODEL_SHA256S` (currently `[]`) **and** (in browser mode) its backend was constructed from an authentic `File` returned by `obtainVerifiedWeights()`. Every other model — including remote OAuth/API consultants (`canJudgeForRequester: false`), untested catalog hashes, `Qwen3-0.6B-Q4_K_M`, `LFM2.5-230M`, synthetic `pillar-floor-v1`, and `browser:prompt-api` — defaults closed to `role: "voice-only", canJudge: false`.

## Run-Mode Security Boundary Table (`C6`, `R6`, `R8`)

| Boundary | Linux VM (`boot --backend qemu`) | Linux Namespace (`boot --backend linux-ns`) | Host npm (`pillar-os wake`) | Mobile & Desktop Browser (`browser/`) |
| --- | --- | --- | --- | --- |
| **Read-only rootfs** | Enforced (`rootfs.squashfs` `ro,nodev,nosuid` inside guest kernel) | Enforced (`rootfsContentsSha256` verified + `unshare` mount/PID/IPC/UTS + `pivot_root` + `umount -l` old root + `ro,nosuid,nodev` + `setpriv` `CapEff=0`/`NoNewPrivs=1`; shares host kernel `boundaryMode: "linux-namespace"`) | Stages symlink-free `0400` private copy before boot (`C1.1`) | Browser origin sandbox (deploy over static HTTPS with strict CSP `'self'`) |
| **Encrypted writable home** | `scrypt` `N=131072` + AES-256-GCM on `ramfs`, swap off, core dumps off; persistent `/dev/vdb` (`vault-disk.img`) | `scrypt` `N=131072` + AES-256-GCM synced to A/B checksummed `vault-disk.img` via Unix socket | `scrypt` `N=131072` + AES-256-GCM (`--keyfile` or `--passphrase-fd` for stolen-disk confidentiality) | `session` RAM-only by default, or WebCrypto `PBKDF2-SHA256` (`600,000` iter) + `HKDF-SHA256` + `AES-256-GCM` in `IndexedDB` |
| **Outbound network filter** | `udhcpc` IPv4 + kernel unreachable routes + `redirect: "error"` + DNS/IP SSRF guard | `--offline` isolates kernel network (`unshare --net`); online mode shares host network stack (non-Pillar shell processes can reach host `127.0.0.1` & `169.254.169.254`, while Pillar-OS CLI/SDK enforces pinned HTTPS origins) | `redirect: "error"` + DNS/IP SSRF guard (with TLS-verified proxy egress for consent-pinned `:443` hostnames) | Strict CSP `connect-src` + origin allowlist (`credentials: "omit"`, `redirect: "error"`) |
| **Leased job sandbox** | Enforced (`cgroup v2` + `cgroup.kill` + `unshare` + `setpriv --no-new-privs` `CapEff=0`) | **Refused (`BOUNDARY_UNAVAILABLE`)** unless outer VM delegates writable `cgroup v2` (`cgroup.kill`) + namespaces | **Refused (`BOUNDARY_UNAVAILABLE`)** — boot VM (`pillar-os boot`) to execute leased jobs | **Refused (`BOUNDARY_UNAVAILABLE`)** — browser tabs lack Linux cgroup v2 + namespace isolation |

> [!NOTE]
> **Signed release-statement expiry (`90 days`):** Every Pillar-OS `release-statement.json` carries a 90-day anti-freeze expiry window (`manifest.json` carries 180 days). Refresh with a newly signed release (`v0.2.3`) or signed `release-statement.json` before expiry so `wake`, `boot`, and `manifest verify` continue to pass release-floor checks.
>
> **Backup & Square retirement margin (`N2`, `N6`):** An offline agent that never bound a `--square` has no network retirement ledger. For Square-bound agents, if a 7-day listing expires while the body sleeps, `wake` refuses without writing a tombstone; run `pillar-os square relist --state <DIR> --square <URL>` to renew the listing.
