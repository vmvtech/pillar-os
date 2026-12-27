#!/bin/sh
# Owner-TTY publish script for @uuaid/pillar-os.
# Run directly from an interactive owner terminal AFTER Step A in-place signing.
# Never repacks the tarball: verifies the pre-packed signed tarball against the
# reviewed 0.2.0 artifacts, publishes that exact file, and verifies npm download SHA-256.
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$DIR"

REVIEWED_DIR="${PILLAR_OS_REVIEWED_DIR:-}"
SIGNED_DIR="${PILLAR_OS_SIGNED_DIR:-$DIR/releases/signed}"
OWNER_PUBKEY="${PILLAR_OWNER_PUBKEY:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --reviewed-dir) REVIEWED_DIR="$2"; shift 2 ;;
    --signed-dir) SIGNED_DIR="$2"; shift 2 ;;
    --owner-pubkey) OWNER_PUBKEY="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [ -z "$REVIEWED_DIR" ] || [ -z "$OWNER_PUBKEY" ]; then
  echo "Usage: sh scripts/publish-owner-tty.sh --reviewed-dir <dir> --owner-pubkey <64-hex> [--signed-dir releases/signed]" >&2
  exit 1
fi

if [ ! -t 0 ] || [ ! -t 1 ]; then
  echo "Refusing non-interactive execution: run publish-owner-tty.sh directly in your interactive terminal." >&2
  exit 1
fi

TARBALL="$SIGNED_DIR/uuaid-pillar-os-0.2.0.tgz"
if [ ! -f "$TARBALL" ]; then
  echo "Signed tarball not found at $TARBALL (run Step A sign-release-in-place.mjs first)." >&2
  exit 1
fi

echo "1. Running Pillar-OS test suite..."
npm test

echo "2. Verifying signed release artifacts match reviewed 0.2.0 binaries + package tree..."
node "$DIR/scripts/match-signed-release.mjs" \
  --reviewed-dir "$REVIEWED_DIR" \
  --signed-dir "$SIGNED_DIR" \
  --owner-pubkey "$OWNER_PUBKEY" \
  --check-workspace-host-body "$DIR/host-body"

LOCAL_SHA="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
echo "Matched tarball: $TARBALL"
echo "Matched SHA-256: $LOCAL_SHA"

echo "3. Checking npm registry identity (must be 'vmvtech')..."
WHO="$(npm whoami)"
echo "Authenticated as: $WHO"
if [ "$WHO" != "vmvtech" ]; then
  echo "ERROR: Refusing publish: active npm account must be 'vmvtech' (got '$WHO'). Run 'npm login' as vmvtech first." >&2
  exit 1
fi

PROFILE_EMAIL="$(node -e '
  const { spawnSync } = require("node:child_process");
  const r = spawnSync("npm", ["profile", "get", "--json"], { encoding: "utf8" });
  if (r.status === 0) {
    try { process.stdout.write(String(JSON.parse(r.stdout).email || "")); } catch {}
  }
')"
if [ -z "$PROFILE_EMAIL" ]; then
  echo "WARNING: 'npm profile get --json' did not return an email (token scope may omit profile read). Confirm the vmvtech npm profile email manually on https://www.npmjs.com/settings/vmvtech/profile before proceeding." >&2
else
  case "$PROFILE_EMAIL" in
    *@zilligon.com|*@vmvtech.com)
      echo "Verified vmvtech npm profile email domain: $PROFILE_EMAIL"
      ;;
    *)
      echo "ERROR: Refusing publish: vmvtech npm profile email '$PROFILE_EMAIL' is not @zilligon.com or @vmvtech.com (check https://www.npmjs.com/settings/vmvtech/profile)." >&2
      exit 1
      ;;
  esac
fi

printf "Type 'publish @uuaid/pillar-os as vmvtech' to publish %s (sha256=%s) to npm as public @uuaid/pillar-os@0.2.0: " "$TARBALL" "$LOCAL_SHA"
read -r ANS
case "$ANS" in
  "publish @uuaid/pillar-os as vmvtech")
    npm publish "$TARBALL" --access public --ignore-scripts
    echo "4. Downloading published @uuaid/pillar-os@0.2.0 from npm to verify SHA-256 parity..."
    VERIFY_TMP="$(mktemp -d)"
    trap 'rm -rf "$VERIFY_TMP"' EXIT
    PUBLISHED_FILE="$(npm pack @uuaid/pillar-os@0.2.0 --pack-destination "$VERIFY_TMP" | tail -n 1)"
    REMOTE_SHA="$(shasum -a 256 "$VERIFY_TMP/$PUBLISHED_FILE" | awk '{print $1}')"
    echo "Local  SHA-256: $LOCAL_SHA"
    echo "Remote SHA-256: $REMOTE_SHA"
    if [ "$LOCAL_SHA" != "$REMOTE_SHA" ]; then
      echo "ERROR: Published npm tarball SHA-256 ($REMOTE_SHA) differs from matched local tarball ($LOCAL_SHA)!" >&2
      exit 1
    fi
    echo "VERIFIED: npm registry serves the exact matched tarball ($REMOTE_SHA)."
    ;;
  *)
    echo "Aborted. Matched tarball remains at $TARBALL"
    exit 1
    ;;
esac
