#!/bin/sh
set -eu

REPO="RezaRashidi/antigravity-muse-mcp-bridge"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
BIN_NAME="agy-muse-mcp"
VERSION="${VERSION:-latest}"

case "$VERSION" in
  latest) ;;
  v[0-9]*)
    if ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$'; then
      echo "Invalid VERSION format: $VERSION" >&2
      exit 1
    fi
    ;;
  *)
    echo "Invalid VERSION format: $VERSION (expected 'latest' or 'vX.Y.Z')" >&2
    exit 1
    ;;
esac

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
  # Resolve 'latest' once to a pinned release tag so binary and checksums.txt always match atomically.
  resolved_url="$(curl -fsSLI --proto '=https' --proto-redir '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  VERSION="${resolved_url##*/}"
  if ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$'; then
    echo "Failed to resolve latest release tag (got: ${VERSION})" >&2
    exit 1
  fi
fi
base_url="https://github.com/${REPO}/releases/download/${VERSION}"

tmpdir="$(mktemp -d)"
staged=""
trap 'rm -rf -- "$tmpdir"; [ -n "$staged" ] && rm -f -- "$staged"' EXIT INT TERM

echo "Downloading ${asset} (${VERSION})..."
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${tmpdir}/${asset}" -- "${base_url}/${asset}"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${tmpdir}/checksums.txt" -- "${base_url}/checksums.txt"

expected="$(awk -v target="$asset" '$2 == target {print $1; exit}' "${tmpdir}/checksums.txt")"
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

VERIFY_ATTESTATION="${VERIFY_ATTESTATION:-auto}"
if [ "$VERIFY_ATTESTATION" = "1" ]; then
  command -v gh >/dev/null 2>&1 || { echo "gh CLI is required when VERIFY_ATTESTATION=1" >&2; exit 1; }
  gh attestation verify --repo "$REPO" "${tmpdir}/${asset}"
elif [ "$VERIFY_ATTESTATION" = "auto" ] && command -v gh >/dev/null 2>&1; then
  if gh auth status >/dev/null 2>&1; then
    gh attestation verify --repo "$REPO" "${tmpdir}/${asset}"
  else
    echo "Skipping SLSA attestation check (gh not authenticated); SHA-256 verified." >&2
  fi
fi

mkdir -p -- "$INSTALL_DIR"
staged="$(mktemp "${INSTALL_DIR}/${BIN_NAME}.XXXXXX")"
cp -- "${tmpdir}/${asset}" "$staged"
chmod 755 -- "$staged"
mv -f -- "$staged" "${INSTALL_DIR}/${BIN_NAME}"
staged=""

echo "Installed: $("${INSTALL_DIR}/${BIN_NAME}" version)"
echo "Path: ${INSTALL_DIR}/${BIN_NAME}"
