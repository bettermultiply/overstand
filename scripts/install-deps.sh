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

# Cloud Hypervisor >= v50 requires KVM_CAP_USER_MEMORY2 (Linux >= 6.8).
# Automatically pick v55.0 on kernels >= 6.8, and v43.0 on older LTS kernels (e.g. 5.15 / 6.1 / 6.6).
if [ -n "${CH_VERSION:-}" ]; then
  CH_VERSION_PINNED=1
else
  KMAJ="$(uname -r | cut -d. -f1)"
  KMIN="$(uname -r | cut -d. -f2 | cut -d- -f1)"
  if [ "$KMAJ" -gt 6 ] || { [ "$KMAJ" -eq 6 ] && [ "$KMIN" -ge 8 ]; }; then
    CH_VERSION="v55.0"
  else
    CH_VERSION="v43.0"
  fi
fi

INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
PKG_SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  PKG_SUDO="sudo"
fi

# Only use sudo for INSTALL_DIR when the target directory is not writable by the current user.
INSTALL_SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if [ -d "$INSTALL_DIR" ]; then
    [ -w "$INSTALL_DIR" ] || INSTALL_SUDO="sudo"
  else
    if ! mkdir -p "$INSTALL_DIR" 2>/dev/null; then
      INSTALL_SUDO="sudo"
    fi
  fi
fi

TMP_BIN=""
cleanup() {
  if [ -n "$TMP_BIN" ]; then
    rm -f "$TMP_BIN"
  fi
}
trap cleanup EXIT

echo "==> Checking cloud-hypervisor (target ${CH_VERSION} for kernel $(uname -r))..."
if ! command -v cloud-hypervisor >/dev/null 2>&1 && [ ! -x "${INSTALL_DIR}/cloud-hypervisor" ]; then
  if [ -z "${CH_VERSION_PINNED:-}" ] && [ "$INSTALL_DIR" = "/usr/local/bin" ] && command -v pacman >/dev/null 2>&1 && $PKG_SUDO pacman -Sy --needed --noconfirm cloud-hypervisor; then
    echo "cloud-hypervisor installed via pacman: $(command -v cloud-hypervisor)"
  else
    BIN_NAME="cloud-hypervisor-static"
    if [ "$CH_ARCH" = "aarch64" ]; then
      BIN_NAME="cloud-hypervisor-static-aarch64"
    fi
    URL="https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}/${BIN_NAME}"
    DL_BASE="${TMPDIR:-${HOME}/.cache/overstand}"
    mkdir -p "$DL_BASE"
    TMP_BIN="$(mktemp "${DL_BASE}/cloud-hypervisor.XXXXXX")"
    echo "Downloading ${URL}..."
    if ! curl -fsSL "$URL" -o "$TMP_BIN"; then
      echo "error: failed to download cloud-hypervisor into ${DL_BASE} (check network or disk space; override temp dir with TMPDIR=...)" >&2
      exit 1
    fi
    chmod +x "$TMP_BIN"
    $INSTALL_SUDO mkdir -p "$INSTALL_DIR"
    $INSTALL_SUDO install -m 0755 "$TMP_BIN" "${INSTALL_DIR}/cloud-hypervisor"
    rm -f "$TMP_BIN"
    TMP_BIN=""
  fi
else
  echo "cloud-hypervisor already installed: $(command -v cloud-hypervisor || echo "${INSTALL_DIR}/cloud-hypervisor")"
fi

echo "==> Checking virtiofsd..."
if ! command -v virtiofsd >/dev/null 2>&1 && [ ! -x /usr/libexec/virtiofsd ] && [ ! -x /usr/lib/virtiofsd ] && [ ! -x /usr/lib/qemu/virtiofsd ]; then
  if command -v apt-get >/dev/null 2>&1; then
    $PKG_SUDO apt-get update && ($PKG_SUDO apt-get install -y virtiofsd || $PKG_SUDO apt-get install -y qemu-system-common)
  elif command -v pacman >/dev/null 2>&1; then
    $PKG_SUDO pacman -Sy --noconfirm virtiofsd
  elif command -v dnf >/dev/null 2>&1; then
    $PKG_SUDO dnf install -y virtiofsd
  else
    echo "Please install 'virtiofsd' via your package manager or 'cargo install virtiofsd'." >&2
    exit 1
  fi
else
  echo "virtiofsd found."
fi

echo "==> Host dependencies ready."
