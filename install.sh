#!/bin/sh
set -eu

# whyhttps installer
# Usage: curl -fsSL https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.sh | sh

REPO="GBerghoff/whyhttps"
BINARY="whyhttps"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
    darwin) OS="darwin" ;;
    linux) OS="linux" ;;
    *)
        echo "Unsupported OS for install.sh: $OS (use install.ps1 on Windows)" >&2
        exit 1
        ;;
esac

ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *)
        echo "Unsupported architecture: $ARCH" >&2
        exit 1
        ;;
esac

if [ -z "${VERSION:-}" ]; then
    VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')
fi
if [ -z "$VERSION" ]; then
    echo "Failed to resolve release version" >&2
    exit 1
fi

VER_NO_V="${VERSION#v}"
ARCHIVE_NAME="${BINARY}_${VER_NO_V}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading ${BINARY} ${VERSION} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "${TMPDIR}/${ARCHIVE_NAME}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMPDIR}/checksums.txt"

cd "$TMPDIR"
EXPECTED=$(awk -v f="${ARCHIVE_NAME}" '$2 == f { print $1; exit }' checksums.txt)
if [ -z "$EXPECTED" ]; then
    echo "Checksum entry for ${ARCHIVE_NAME} not found in checksums.txt" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL=$(sha256sum "${ARCHIVE_NAME}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL=$(shasum -a 256 "${ARCHIVE_NAME}" | awk '{print $1}')
else
    echo "Neither sha256sum nor shasum is installed; cannot verify download" >&2
    exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "Checksum verification failed for ${ARCHIVE_NAME} (expected ${EXPECTED}, got ${ACTUAL})" >&2
    exit 1
fi

tar -xzf "${ARCHIVE_NAME}"

mkdir -p "$INSTALL_DIR" 2>/dev/null || true
if [ -w "$INSTALL_DIR" ]; then
    mv "${BINARY}" "${INSTALL_DIR}/${BINARY}"
    chmod 0755 "${INSTALL_DIR}/${BINARY}"
else
    echo "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mkdir -p "$INSTALL_DIR"
    sudo mv "${BINARY}" "${INSTALL_DIR}/${BINARY}"
    sudo chmod 0755 "${INSTALL_DIR}/${BINARY}"
fi

echo "Installed ${BINARY} ${VERSION} to ${INSTALL_DIR}/${BINARY}"
echo "Run '${BINARY} demo' or '${BINARY} --help' to get started."
