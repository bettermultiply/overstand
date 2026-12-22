#!/usr/bin/env bash
set -euo pipefail

# Build an eBPF-ready Debian/Ubuntu guest kernel + raw rootfs image with standd & sshd pre-installed.
# Output defaults to ~/.local/share/overstand/images/{vmlinux,rootfs.raw}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OVERSTAND_HOME="${OVERSTAND_HOME:-${HOME}/.local/share/overstand}"
IMAGE_DIR="${OVERSTAND_HOME}/images"
IMAGE_SIZE_MIB="${IMAGE_SIZE_MIB:-4096}"
DISTRO_SUITE="${DISTRO_SUITE:-bookworm}"
DISTRO_MIRROR="${DISTRO_MIRROR:-http://deb.debian.org/debian}"

STANDD_BIN="${REPO_ROOT}/bin/standd"
if [ ! -x "$STANDD_BIN" ]; then
  echo "==> Building static standd guest binary..."
  (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o bin/standd ./cmd/standd)
fi

if ! command -v debootstrap >/dev/null 2>&1; then
  echo "error: 'debootstrap' is required to build the guest rootfs (e.g. sudo apt-get install -y debootstrap e2fsprogs)." >&2
  exit 1
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

mkdir -p "$IMAGE_DIR"
WORKDIR="$(mktemp -d)"
MNTDIR="${WORKDIR}/mnt"
mkdir -p "$MNTDIR"

cleanup() {
  set +e
  $SUDO umount -lf "${MNTDIR}/proc" 2>/dev/null || true
  $SUDO umount -lf "${MNTDIR}/sys" 2>/dev/null || true
  $SUDO umount -lf "${MNTDIR}/dev" 2>/dev/null || true
  $SUDO umount -lf "$MNTDIR" 2>/dev/null || true
  $SUDO rm -rf "$WORKDIR"
}
trap cleanup EXIT

RAW_IMG="${WORKDIR}/rootfs.raw"
echo "==> Allocating sparse ${IMAGE_SIZE_MIB} MiB ext4 rootfs image..."
truncate -s "${IMAGE_SIZE_MIB}M" "$RAW_IMG"
mkfs.ext4 -F -q "$RAW_IMG"

$SUDO mount -o loop "$RAW_IMG" "$MNTDIR"

echo "==> Bootstrapping Debian (${DISTRO_SUITE}) with eBPF & system development toolchain..."
$SUDO debootstrap \
  --include=systemd,systemd-sysv,udev,dbus,iproute2,kmod,procps,ca-certificates,curl,git,vim-tiny,openssh-server,build-essential,clang,llvm,libelf-dev,libbpf-dev,bpftool,bpftrace,strace \
  "$DISTRO_SUITE" "$MNTDIR" "$DISTRO_MIRROR"

# Copy host kernel (with BTF, BPF, virtio-fs, virtio-vsock, overlayfs) or install distro kernel
HOST_VMLINUZ="/boot/vmlinuz-$(uname -r)"
if [ -r "$HOST_VMLINUZ" ]; then
  echo "==> Copying host kernel ${HOST_VMLINUZ} and matching modules..."
  cp "$HOST_VMLINUZ" "${IMAGE_DIR}/vmlinux"
  if [ -d "/lib/modules/$(uname -r)" ]; then
    $SUDO mkdir -p "${MNTDIR}/lib/modules"
    $SUDO cp -a "/lib/modules/$(uname -r)" "${MNTDIR}/lib/modules/"
  fi
else
  echo "==> Installing linux-image-cloud inside guest chroot..."
  ARCH_DEB="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
  $SUDO chroot "$MNTDIR" apt-get update
  $SUDO chroot "$MNTDIR" apt-get install -y "linux-image-cloud-${ARCH_DEB}"
  VMLINUZ_IN_CHROOT="$(ls "${MNTDIR}"/boot/vmlinuz-* | sort -V | tail -n 1)"
  $SUDO cp "$VMLINUZ_IN_CHROOT" "${IMAGE_DIR}/vmlinux"
  $SUDO chown "$(id -u):$(id -g)" "${IMAGE_DIR}/vmlinux"
fi

echo "==> Installing standd and configuring passwordless root SSH over vsock..."
$SUDO install -m 0755 "$STANDD_BIN" "${MNTDIR}/usr/local/bin/standd"
$SUDO mkdir -p "${MNTDIR}/workspace" "${MNTDIR}/mnt/host-ro" "${MNTDIR}/root/.ssh"
$SUDO chmod 0700 "${MNTDIR}/root/.ssh"

$SUDO tee "${MNTDIR}/etc/hostname" >/dev/null << 'EOF'
overstand
EOF

$SUDO tee "${MNTDIR}/etc/ssh/sshd_config.d/overstand.conf" >/dev/null << 'EOF'
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
UseDNS no
EOF

$SUDO tee "${MNTDIR}/etc/systemd/system/standd.service" >/dev/null << 'EOF'
[Unit]
Description=Overstand Guest Agent (OverlayFS Workspace + AF_VSOCK SSH Bridge)
After=local-fs.target ssh.service sshd.service
Wants=ssh.service

[Service]
Type=simple
ExecStart=/usr/local/bin/standd
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
EOF

$SUDO chroot "$MNTDIR" systemctl enable ssh || true
$SUDO chroot "$MNTDIR" systemctl enable standd.service

$SUDO umount "$MNTDIR"
mv "$RAW_IMG" "${IMAGE_DIR}/rootfs.raw"
chmod 0644 "${IMAGE_DIR}/rootfs.raw" "${IMAGE_DIR}/vmlinux"

echo "==> Done!"
echo "    Kernel : ${IMAGE_DIR}/vmlinux"
echo "    Rootfs : ${IMAGE_DIR}/rootfs.raw"
echo "Run 'overstand up ./your-project' to launch your sandbox."
