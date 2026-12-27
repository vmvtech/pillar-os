#!/bin/sh
# Pillar-OS Verified Installer (pinned GitHub commit SHA or local checkout)
# Note on trust (RedTeam C1.3): First install trusts the pinned npm package or pinned GitHub commit
# that delivered this launcher. OS images are separately verified against a pinned Ed25519 release
# public key (--trusted-key) before staging or booting, and NEVER auto-start without interactive
# terminal consent or a pre-written 0600 operator consent file.
set -eu

PREFIX="${PILLAR_OS_PREFIX:-$HOME/.local}"
SHARE_DIR="$PREFIX/share/pillar-os"
BIN_DIR="$PREFIX/bin"
SRC_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ "$(id -u)" = "0" ] && [ "${PILLAR_OS_ALLOW_ROOT_INSTALL:-0}" != "1" ]; then
  echo "pillar-os install: run as a regular user (installs to $SHARE_DIR), not root." >&2
  exit 1
fi

command -v node >/dev/null 2>&1 || {
  echo "pillar-os install: Node.js >= 22 is required on host PATH." >&2
  exit 1
}

NODE_MAJOR="$(node -p 'Number(process.versions.node.split(".")[0])')"
if [ "$NODE_MAJOR" -lt 22 ]; then
  echo "pillar-os install: Node.js >= 22 is required (found $(node -v))." >&2
  exit 1
fi

mkdir -p "$SHARE_DIR" "$BIN_DIR"
chmod 0700 "$SHARE_DIR"

for item in package.json LICENSE README.md bin src linux browser host-body; do
  if [ -e "$SRC_DIR/$item" ]; then
    rm -rf "$SHARE_DIR/$item"
    cp -R "$SRC_DIR/$item" "$SHARE_DIR/$item"
  fi
done

if [ -d "$SRC_DIR/releases" ]; then
  rm -rf "$SHARE_DIR/releases"
  cp -R "$SRC_DIR/releases" "$SHARE_DIR/releases"
fi

if [ -d "$SRC_DIR/node_modules" ]; then
  rm -rf "$SHARE_DIR/node_modules"
  cp -R "$SRC_DIR/node_modules" "$SHARE_DIR/node_modules"
else
  (cd "$SHARE_DIR" && npm install --omit=dev --no-audit --no-fund --ignore-scripts)
fi

chmod 0755 "$SHARE_DIR/bin/pillar-os.mjs" "$SHARE_DIR/bin/wake-hook.mjs"
ln -sf "$SHARE_DIR/bin/pillar-os.mjs" "$BIN_DIR/pillar-os"

# Verify vendored SOUL-1 SHA-256 integrity immediately
node -e "import('$SHARE_DIR/src/citizen.mjs').then(m => m.verifyVendoredSoulIntegrity())"

echo "pillar-os installed to $BIN_DIR/pillar-os"
echo "To inspect boundaries: $BIN_DIR/pillar-os boundaries"
echo "To wake interactively: $BIN_DIR/pillar-os wake --trusted-key <RELEASE_PUBKEY_HEX>"
