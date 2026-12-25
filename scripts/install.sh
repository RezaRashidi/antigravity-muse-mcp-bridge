#!/bin/sh
set -eu

REPO="RezaRashidi/antigravity-muse-mcp-bridge"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
BIN_NAME="agy-muse-mcp"
VERSION="${VERSION:-latest}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac

case "$os" in
  linux|darwin) ;;
  *) echo "Unsupported OS: $os (download Windows .exe from GitHub Releases)" >&2; exit 1 ;;
esac

asset="${BIN_NAME}-${os}-${arch}"
if [ "$VERSION" = "latest" ]; then
  base_url="https://github.com/${REPO}/releases/latest/download"
else
  base_url="https://github.com/${REPO}/releases/download/${VERSION}"
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf -- "$tmpdir"' EXIT INT TERM

echo "Downloading ${asset} (${VERSION})..."
curl -fsSL --proto '=https' --tlsv1.2 -- "${base_url}/${asset}" -o "${tmpdir}/${asset}"
curl -fsSL --proto '=https' --tlsv1.2 -- "${base_url}/checksums.txt" -o "${tmpdir}/checksums.txt"

expected="$(grep -E "[[:space:]]${asset}\$" "${tmpdir}/checksums.txt" | awk '{print $1}' | head -n 1)"
if [ -z "$expected" ]; then
  echo "Checksum entry missing for ${asset}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum -- "${tmpdir}/${asset}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 -- "${tmpdir}/${asset}" | awk '{print $1}')"
else
  echo "sha256sum or shasum is required to verify download integrity" >&2
  exit 1
fi

if [ "$actual" != "$expected" ]; then
  echo "SHA-256 verification failed! expected=${expected} actual=${actual}" >&2
  exit 1
fi

mkdir -p -- "$INSTALL_DIR"
chmod 755 -- "${tmpdir}/${asset}"
mv -f -- "${tmpdir}/${asset}" "${INSTALL_DIR}/${BIN_NAME}.new"
mv -f -- "${INSTALL_DIR}/${BIN_NAME}.new" "${INSTALL_DIR}/${BIN_NAME}"

echo "Installed: $("${INSTALL_DIR}/${BIN_NAME}" version)"
echo "Path: ${INSTALL_DIR}/${BIN_NAME}"
