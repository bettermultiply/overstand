#!/usr/bin/env bash
set -euo pipefail

DRY_RUN="${DRY_RUN:-0}"
KEEP_DATA="${KEEP_DATA:-0}"
PURGE_DEPS="${PURGE_DEPS:-0}"

usage() {
  cat <<'EOF'
Usage: uninstall.sh [options]

Cleanly remove overstand from the host:
1. Stop all local running sandboxes (OVERSTAND_HOST=local) and clean SSH config entries
2. Strip any remaining OVERSTAND MANAGED blocks from SSH config
3. Remove the overstand binary
4. Remove runtime socket directories and download cache (~/.cache/overstand)
5. Remove state/images/templates/keys and config/credentials (~/.config/overstand) unless --keep-data
6. Optionally remove cloud-hypervisor and OpenCode plugin (--purge-deps)

Note: Installed AI agent skills (e.g. ~/.pi/agent/skills/overstand) are intentionally left untouched.
      Manage them separately with `overstand skill uninstall --all`.

Options:
  --dry-run      Print actions without deleting or modifying anything
  --keep-data    Keep OVERSTAND_HOME and OVERSTAND_CONFIG_DIR (images, templates, SSH keys, remote config, credentials)
  --purge-deps   Also remove cloud-hypervisor binary and OpenCode plugin
  -h, --help     Show this help message

Environment overrides:
  DRY_RUN=1                 Same as --dry-run
  KEEP_DATA=1               Same as --keep-data
  PURGE_DEPS=1              Same as --purge-deps
  INSTALL_DIR               Binary directory (default: /usr/local/bin)
  OVERSTAND_HOME            Data directory (default: ~/.local/share/overstand)
  OVERSTAND_CONFIG_DIR      Config/credentials directory (default: ~/.config/overstand)
  OVERSTAND_CACHE_DIR       Cache directory (default: ~/.cache/overstand)
  OVERSTAND_RUNTIME_DIR     Runtime socket directory
  OVERSTAND_SSH_CONFIG      SSH config path (default: ~/.ssh/config)
  OPENCODE_PLUGIN           OpenCode plugin path
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)    DRY_RUN=1; shift ;;
    --keep-data)  KEEP_DATA=1; shift ;;
    --purge-deps) PURGE_DEPS=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Resolve target user/home safely when invoked via sudo
TARGET_USER="${SUDO_USER:-$(id -un)}"
if [[ -n "${SUDO_USER:-}" ]] && command -v getent >/dev/null 2>&1; then
  TARGET_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  TARGET_UID="$(id -u "$SUDO_USER")"
  TARGET_GID="$(id -g "$SUDO_USER")"
else
  TARGET_HOME="${HOME}"
  TARGET_UID="$(id -u)"
  TARGET_GID="$(id -g)"
fi

INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
OVERSTAND_HOME="${OVERSTAND_HOME:-${TARGET_HOME}/.local/share/overstand}"
if [[ -z "${OVERSTAND_CONFIG_DIR:-}" ]]; then
  if [[ -z "${SUDO_USER:-}" && -n "${XDG_CONFIG_HOME:-}" ]]; then
    OVERSTAND_CONFIG_DIR="${XDG_CONFIG_HOME}/overstand"
  else
    OVERSTAND_CONFIG_DIR="${TARGET_HOME}/.config/overstand"
  fi
fi
if [[ -z "${OVERSTAND_CACHE_DIR:-}" ]]; then
  if [[ -z "${SUDO_USER:-}" && -n "${XDG_CACHE_HOME:-}" ]]; then
    OVERSTAND_CACHE_DIR="${XDG_CACHE_HOME}/overstand"
  else
    OVERSTAND_CACHE_DIR="${TARGET_HOME}/.cache/overstand"
  fi
fi
OVERSTAND_SSH_CONFIG="${OVERSTAND_SSH_CONFIG:-${TARGET_HOME}/.ssh/config}"
OPENCODE_PLUGIN="${OPENCODE_PLUGIN:-${TARGET_HOME}/.config/opencode/plugins/overstand-session.ts}"

log() {
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] $*"
  else
    echo "[uninstall] $*"
  fi
}

is_unsafe_path() {
  local p="${1%/}"
  [[ -z "$p" ]] && p="/"
  case "$p" in
    "/"|"/tmp"|"/usr"|"/usr/local"|"/etc"|"/var"|"/home"|"/root"|\
    "${HOME%/}"|"${HOME%/}/.config"|"${HOME%/}/.cache"|"${HOME%/}/.local"|"${HOME%/}/.local/share"|"${HOME%/}/.ssh"|\
    "${TARGET_HOME%/}"|"${TARGET_HOME%/}/.config"|"${TARGET_HOME%/}/.cache"|"${TARGET_HOME%/}/.local"|"${TARGET_HOME%/}/.local/share"|"${TARGET_HOME%/}/.ssh")
      return 0
      ;;
  esac
  return 1
}

safe_rm_dir() {
  local dir="$1"
  local label="$2"
  if is_unsafe_path "$dir"; then
    echo "Refusing to remove unsafe ${label} path: ${dir}" >&2
    exit 1
  fi
  if [[ ! -e "$dir" ]]; then
    return 0
  fi
  log "Removing ${label}: ${dir}"
  if [[ "$DRY_RUN" != "1" ]]; then
    rm -rf -- "$dir"
  fi
}

remove_file_maybe_sudo() {
  local file="$1"
  local label="$2"
  if [[ ! -e "$file" && ! -L "$file" ]]; then
    return 0
  fi
  local parent
  parent="$(dirname "$file")"
  log "Removing ${label}: ${file}"
  if [[ "$DRY_RUN" == "1" ]]; then
    return 0
  fi
  if [[ -w "$parent" || "$(id -u)" == "0" ]]; then
    rm -f -- "$file"
  elif command -v sudo >/dev/null 2>&1; then
    sudo rm -f -- "$file"
  else
    echo "Permission denied removing ${file} (install sudo or run with sufficient privileges)" >&2
    exit 1
  fi
}

restore_ssh_config_owner() {
  local cfg="$1"
  if [[ ! -f "$cfg" ]]; then
    return 0
  fi
  chmod 600 "$cfg"
  if [[ "$(id -u)" == "0" && -n "${SUDO_USER:-}" ]]; then
    chown "${TARGET_UID}:${TARGET_GID}" "$cfg"
  fi
}

clean_ssh_config() {
  local cfg="$1"
  if [[ ! -f "$cfg" ]]; then
    return 0
  fi
  if ! grep -q '^# BEGIN OVERSTAND MANAGED:' "$cfg"; then
    return 0
  fi
  log "Stripping OVERSTAND MANAGED blocks from ${cfg}"
  if [[ "$DRY_RUN" == "1" ]]; then
    return 0
  fi
  local tmp
  tmp="$(mktemp "${cfg}.overstand.XXXXXX")"
  awk '
    /^# BEGIN OVERSTAND MANAGED:/ { skip = 1; next }
    /^# END OVERSTAND MANAGED:/   { skip = 0; next }
    !skip { print }
  ' "$cfg" > "$tmp"
  mv -f -- "$tmp" "$cfg"
  restore_ssh_config_owner "$cfg"
}

# Validate target paths early before making any changes
if is_unsafe_path "$OVERSTAND_CACHE_DIR"; then
  echo "Refusing to remove unsafe OVERSTAND_CACHE_DIR path: ${OVERSTAND_CACHE_DIR}" >&2
  exit 1
fi
if [[ "$KEEP_DATA" != "1" ]]; then
  if is_unsafe_path "$OVERSTAND_HOME"; then
    echo "Refusing to remove unsafe OVERSTAND_HOME path: ${OVERSTAND_HOME}" >&2
    exit 1
  fi
  if is_unsafe_path "$OVERSTAND_CONFIG_DIR"; then
    echo "Refusing to remove unsafe OVERSTAND_CONFIG_DIR path: ${OVERSTAND_CONFIG_DIR}" >&2
    exit 1
  fi
fi

# 1. Stop local running sandboxes via overstand binary if available (force OVERSTAND_HOST=local
#    so uninstalling locally never forwards `down --all` to a configured remote KVM server).
OVERSTAND_BIN="${INSTALL_DIR}/overstand"
if [[ -x "$OVERSTAND_BIN" ]]; then
  log "Stopping local running sandboxes via ${OVERSTAND_BIN} down --all --clean-ssh"
  if [[ "$DRY_RUN" != "1" ]]; then
    HOME="$TARGET_HOME" \
    OVERSTAND_HOST=local \
    OVERSTAND_HOME="$OVERSTAND_HOME" \
    OVERSTAND_SSH_CONFIG="$OVERSTAND_SSH_CONFIG" \
    "$OVERSTAND_BIN" down --all --clean-ssh || true
    restore_ssh_config_owner "$OVERSTAND_SSH_CONFIG"
  fi
fi

# 2. Fallback: strip any leftover managed SSH config blocks
clean_ssh_config "$OVERSTAND_SSH_CONFIG"

# 3. Remove overstand binary
remove_file_maybe_sudo "$OVERSTAND_BIN" "overstand binary"

# 4. Remove runtime socket directories and cache directory
if [[ -n "${OVERSTAND_RUNTIME_DIR:-}" ]]; then
  safe_rm_dir "$OVERSTAND_RUNTIME_DIR" "runtime directory"
else
  if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
    safe_rm_dir "${XDG_RUNTIME_DIR}/overstand" "XDG runtime directory"
  fi
  if [[ "${XDG_RUNTIME_DIR:-}" != "/run/user/${TARGET_UID}" ]]; then
    safe_rm_dir "/run/user/${TARGET_UID}/overstand" "user runtime directory"
  fi
  safe_rm_dir "/tmp/overstand-${TARGET_UID}" "fallback runtime directory"
fi
safe_rm_dir "$OVERSTAND_CACHE_DIR" "OVERSTAND_CACHE_DIR"

# 5. Remove data & config directories unless --keep-data
if [[ "$KEEP_DATA" == "1" ]]; then
  log "Keeping OVERSTAND_HOME: ${OVERSTAND_HOME}"
  log "Keeping OVERSTAND_CONFIG_DIR: ${OVERSTAND_CONFIG_DIR}"
else
  safe_rm_dir "$OVERSTAND_HOME" "OVERSTAND_HOME"
  safe_rm_dir "$OVERSTAND_CONFIG_DIR" "OVERSTAND_CONFIG_DIR"
fi

# 6. Optional dependency cleanup
if [[ "$PURGE_DEPS" == "1" ]]; then
  remove_file_maybe_sudo "${INSTALL_DIR}/cloud-hypervisor" "cloud-hypervisor binary"
  remove_file_maybe_sudo "$OPENCODE_PLUGIN" "OpenCode plugin"
  log "Note: system packages (virtiofsd, debootstrap, e2fsprogs) are package-managed; remove them manually with apt/dnf if no longer needed."
fi

log "Uninstall complete."
