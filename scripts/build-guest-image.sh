#!/usr/bin/env bash
set -euo pipefail

# Build a minimal, general-purpose Debian guest kernel + initramfs + raw rootfs image
# with standd & sshd. Language/domain toolchains (eBPF, Go, Python, Node, etc.) are
# layered on top via `overstand template build -f templates/<name>.Overstandfile --as <name>`.
# Output defaults to ~/.local/share/overstand/images/{vmlinux,initramfs.img,rootfs.raw}
# (resolving the invoking user's HOME automatically even when executed via `sudo`).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_UID="$(id -u)"
TARGET_GID="$(id -g)"
TARGET_HOME="${HOME}"
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
  TARGET_UID="${SUDO_UID:-$(id -u "$SUDO_USER")}"
  TARGET_GID="${SUDO_GID:-$(id -g "$SUDO_USER")}"
  SUDO_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
  if [ -n "$SUDO_HOME" ]; then
    TARGET_HOME="$SUDO_HOME"
  fi
fi

OVERSTAND_HOME="${OVERSTAND_HOME:-${TARGET_HOME}/.local/share/overstand}"
IMAGE_DIR="${OVERSTAND_HOME}/images"
IMAGE_SIZE_MIB="${IMAGE_SIZE_MIB:-4096}"
DISTRO_SUITE="${DISTRO_SUITE:-bookworm}"
DISTRO_MIRROR="${DISTRO_MIRROR:-http://deb.debian.org/debian}"
EXTRA_PACKAGES="${EXTRA_PACKAGES:-}"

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
WORK_BASE="${TMPDIR:-$OVERSTAND_HOME}"
mkdir -p "$WORK_BASE"
WORKDIR="$(mktemp -d "${WORK_BASE}/.build-rootfs.XXXXXX")"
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

if command -v dpkg >/dev/null 2>&1; then
  ARCH_DEB="$(dpkg --print-architecture)"
else
  case "$(uname -m)" in
    x86_64) ARCH_DEB="amd64" ;;
    aarch64|arm64) ARCH_DEB="arm64" ;;
    *) ARCH_DEB="amd64" ;;
  esac
fi
BASE_PACKAGES="systemd,systemd-sysv,udev,dbus,initramfs-tools,linux-image-cloud-${ARCH_DEB},iproute2,kmod,procps,ca-certificates,curl,git,vim-tiny,openssh-server"
if [ -n "$EXTRA_PACKAGES" ]; then
  BASE_PACKAGES="${BASE_PACKAGES},${EXTRA_PACKAGES}"
fi

DEBOOTSTRAP_CACHE="${OVERSTAND_HOME}/cache/debootstrap"
mkdir -p "$DEBOOTSTRAP_CACHE"

echo "==> Bootstrapping minimal Debian (${DISTRO_SUITE}) base guest image (cache: ${DEBOOTSTRAP_CACHE})..."
$SUDO debootstrap \
  --cache-dir="${DEBOOTSTRAP_CACHE}" \
  --include="${BASE_PACKAGES}" \
  "$DISTRO_SUITE" "$MNTDIR" "$DISTRO_MIRROR"

$SUDO tee -a "${MNTDIR}/etc/initramfs-tools/modules" >/dev/null << 'EOF'
virtio_pci
virtio_blk
ext4
fuse
virtiofs
overlay
tun
vsock
vmw_vsock_virtio_transport
EOF

$SUDO mount --bind /proc "${MNTDIR}/proc"
$SUDO mount --bind /sys "${MNTDIR}/sys"
$SUDO mount --bind /dev "${MNTDIR}/dev"
CHROOT_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
$SUDO chroot "$MNTDIR" /usr/bin/env PATH="$CHROOT_PATH" LC_ALL=C update-initramfs -u -k all

VMLINUZ_IN_CHROOT="$(ls "${MNTDIR}"/boot/vmlinuz-* | sort -V | tail -n 1)"
INITRD_IN_CHROOT="$(ls "${MNTDIR}"/boot/initrd.img-* | sort -V | tail -n 1)"
$SUDO cp "$VMLINUZ_IN_CHROOT" "${IMAGE_DIR}/vmlinux"
$SUDO cp "$INITRD_IN_CHROOT" "${IMAGE_DIR}/initramfs.img"

echo "==> Installing standd and configuring passwordless root SSH over vsock..."
$SUDO install -m 0755 "$STANDD_BIN" "${MNTDIR}/usr/local/bin/standd"
$SUDO mkdir -p "${MNTDIR}/workspace" "${MNTDIR}/mnt/host-ro" "${MNTDIR}/root/.ssh"
$SUDO chmod 0700 "${MNTDIR}/root/.ssh"

$SUDO tee "${MNTDIR}/etc/hostname" >/dev/null << 'EOF'
overstand
EOF

# Comment out Debian's default Subsystem sftp so overstand.conf can set `-d /workspace` without duplicate-Subsystem failure.
$SUDO sed -i 's/^[[:space:]]*Subsystem[[:space:]]\+sftp[[:space:]]/# &/' "${MNTDIR}/etc/ssh/sshd_config"

$SUDO tee "${MNTDIR}/etc/ssh/sshd_config.d/overstand.conf" >/dev/null << 'EOF'
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
UseDNS no
Subsystem sftp internal-sftp -d /workspace
EOF

$SUDO tee "${MNTDIR}/etc/systemd/system/standd.service" >/dev/null << 'EOF'
[Unit]
Description=Overstand Guest Agent (OverlayFS Workspace + User-Space Net + AF_VSOCK SSH Bridge)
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

$SUDO mkdir -p "${MNTDIR}/run/sshd"
$SUDO chroot "$MNTDIR" /usr/bin/env PATH="$CHROOT_PATH" LC_ALL=C /usr/sbin/sshd -t
$SUDO chroot "$MNTDIR" /usr/bin/env PATH="$CHROOT_PATH" LC_ALL=C systemctl enable ssh || true
$SUDO chroot "$MNTDIR" /usr/bin/env PATH="$CHROOT_PATH" LC_ALL=C systemctl enable standd.service

$SUDO umount -lf "${MNTDIR}/proc" "${MNTDIR}/sys" "${MNTDIR}/dev"
$SUDO umount "$MNTDIR"
mv "$RAW_IMG" "${IMAGE_DIR}/rootfs.raw"
$SUDO chown -R "${TARGET_UID}:${TARGET_GID}" "$OVERSTAND_HOME"
chmod 0644 "${IMAGE_DIR}/rootfs.raw" "${IMAGE_DIR}/vmlinux" "${IMAGE_DIR}/initramfs.img"

echo "==> Done!"
echo "    Kernel    : ${IMAGE_DIR}/vmlinux"
echo "    Initramfs : ${IMAGE_DIR}/initramfs.img"
echo "    Rootfs    : ${IMAGE_DIR}/rootfs.raw"
echo "Run 'overstand doctor' and then 'overstand up' inside any project directory."
echo "Optional: layer toolchains with 'overstand template build -f templates/ebpf.Overstandfile --as ebpf'."
