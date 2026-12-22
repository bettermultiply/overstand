#!/usr/bin/env bash
set -euo pipefail

# Install Cloud Hypervisor and virtiofsd on Linux (x86_64 / aarch64).
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) CH_ARCH="x86_64" ;;
  aarch64|arm64) CH_ARCH="aarch64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

CH_VERSION="${CH_VERSION:-v43.0}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

echo "==> Checking cloud-hypervisor..."
if ! command -v cloud-hypervisor >/dev/null 2>&1; then
  BIN_NAME="cloud-hypervisor-static"
  if [ "$CH_ARCH" = "aarch64" ]; then
    BIN_NAME="cloud-hypervisor-static-aarch64"
  fi
  URL="https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}/${BIN_NAME}"
  echo "Downloading ${URL}..."
  TMP_BIN="$(mktemp)"
  curl -fsSL "$URL" -o "$TMP_BIN"
  chmod +x "$TMP_BIN"
  $SUDO install -m 0755 "$TMP_BIN" "${INSTALL_DIR}/cloud-hypervisor"
  rm -f "$TMP_BIN"
else
  echo "cloud-hypervisor already installed: $(command -v cloud-hypervisor)"
fi

echo "==> Checking virtiofsd..."
if ! command -v virtiofsd >/dev/null 2>&1 && [ ! -x /usr/libexec/virtiofsd ] && [ ! -x /usr/lib/virtiofsd ]; then
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update && $SUDO apt-get install -y virtiofsd
  elif command -v pacman >/dev/null 2>&1; then
    $SUDO pacman -Sy --noconfirm virtiofsd
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y virtiofsd
  else
    echo "Please install 'virtiofsd' via your package manager or 'cargo install virtiofsd'." >&2
    exit 1
  fi
else
  echo "virtiofsd found."
fi

echo "==> Host dependencies ready."
