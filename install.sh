#!/bin/sh
# Dargah one-line installer bootstrap.
#
#   curl -fsSL https://raw.githubusercontent.com/xnexor/dargah/main/install.sh | sudo sh
#
# This script only downloads the dargah binary, verifies its SHA-256
# checksum against the release checksums.txt, installs it to
# /usr/local/bin/dargah and hands over to the interactive
# `dargah setup` flow (domains, ports, hidden password, certificates,
# apply, health check). Secrets are never command-line arguments:
# the panel password and Cloudflare token are read by setup from
# hidden prompts or DARGAH_PANEL_PASSWORD / CLOUDFLARE_API_TOKEN.
#
# Environment:
#   DARGAH_VERSION        release tag to install (default: latest)
#   DARGAH_DOWNLOAD_BASE  download base URL (mirrors/tests)
# Extra arguments are passed through to `dargah setup`, e.g.:
#   curl -fsSL .../install.sh | sudo sh -s -- --non-interactive --yes \
#       --fake-domain www.example.com
set -eu

REPO="xnexor/dargah"
DARGAH_VER="${DARGAH_VERSION:-latest}"
DARGAH_BASE="${DARGAH_DOWNLOAD_BASE:-https://github.com/${REPO}/releases/download}"
INSTALL_PATH="/usr/local/bin/dargah"

die() { echo "dargah install: $*" >&2; exit 1; }

for arg in "$@"; do
    case "$arg" in
        --password*|--token*)
            die "secrets must not be command-line arguments; use the hidden setup prompt or DARGAH_PANEL_PASSWORD / CLOUDFLARE_API_TOKEN" ;;
    esac
done

[ "$(id -u)" = "0" ] || die "run as root (sudo)"

if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        ubuntu|debian) ;;
        *) die "unsupported OS '${PRETTY_NAME:-unknown}': Ubuntu and Debian only in this phase" ;;
    esac
else
    die "cannot read /etc/os-release"
fi

case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "unsupported architecture $(uname -m)" ;;
esac

ASSET="dargah-linux-${ARCH}"
if [ "$DARGAH_VER" = "latest" ]; then
    URL_BASE="https://github.com/${REPO}/releases/latest/download"
    [ -n "${DARGAH_DOWNLOAD_BASE:-}" ] && URL_BASE="$DARGAH_BASE"
else
    URL_BASE="${DARGAH_BASE}/${DARGAH_VER}"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$1" -O "$2"
    else
        die "curl or wget is required"
    fi
}

echo "Downloading ${ASSET} (${DARGAH_VER})..."
download "${URL_BASE}/${ASSET}" "${TMP}/${ASSET}"
download "${URL_BASE}/checksums.txt" "${TMP}/checksums.txt"

command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
EXPECTED="$(awk -v a="$ASSET" '$2 == a || $2 == "*"a {print $1}' "${TMP}/checksums.txt")"
[ -n "$EXPECTED" ] || die "no checksum for ${ASSET} in checksums.txt"
ACTUAL="$(sha256sum "${TMP}/${ASSET}" | awk '{print $1}')"
[ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch for ${ASSET}: expected ${EXPECTED}, got ${ACTUAL}"
echo "Checksum verified."

install -m 0755 "${TMP}/${ASSET}" "$INSTALL_PATH"
echo "Installed ${INSTALL_PATH}; starting setup..."
exec "$INSTALL_PATH" setup "$@"
