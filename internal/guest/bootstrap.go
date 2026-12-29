package guest

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/exportproto"
	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/syncproto"
	"github.com/bettermultiply/overstand/internal/vsock"
)

// WorkspaceTagNone disables virtio-fs + OverlayFS mounting in the guest,
// leaving /workspace as a regular writable directory on the guest rootfs.
const WorkspaceTagNone = "none"

// ReadOnlyMountPrefix is the strict guest mountpoint prefix for all extra --mount directories.
const ReadOnlyMountPrefix = "/data/"

var virtiofsTagRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,35}$`)

// ReadOnlyMountSpec describes an extra host read-only virtio-fs mount passed from the
// host to guest standd via kernel cmdline token `overstand.ro_mounts=<base64-json>`.
type ReadOnlyMountSpec struct {
	Tag    string `json:"tag"`
	Target string `json:"target"`
}

// IsMountlessWorkspaceTag reports whether tag disables host virtio-fs workspace mounting.
func IsMountlessWorkspaceTag(tag string) bool {
	t := strings.ToLower(strings.TrimSpace(tag))
	return t == WorkspaceTagNone || t == "-"
}

// Config holds guest bootstrap parameters parsed from /proc/cmdline and CLI flags.
type Config struct {
	WorkspaceTag     string
	SSHVsockPort     uint32
	NetVsockPort     uint32
	FwdVsockPort     uint32
	CtrlVsockPort    uint32
	SyncVsockPort    uint32
	ExportVsockPort  uint32
	NetMode          string // "user" (default) or "none"
	SSHDAddr         string
	AuthorizedKey    string
	HostROMount      string
	OverlayRoot      string
	WorkspaceDir     string
	SyncManifestPath string
	HostTime         int64               // Unix seconds passed via overstand.time= to seed RTC-less microVMs
	PreserveOverlay  bool                // preserve /workspace OverlayFS upperdir across stop/restart boots
	ReadOnlyMounts   []ReadOnlyMountSpec // extra read-only virtio-fs mounts under /data/...
}

// DefaultConfig returns standard guest defaults matching `overstand up`.
func DefaultConfig() Config {
	return Config{
		WorkspaceTag:     "hostworkspace",
		SSHVsockPort:     vsock.DefaultSSHVsockPort,
		NetVsockPort:     vsock.DefaultNetVsockPort,
		FwdVsockPort:     vsock.DefaultFwdVsockPort,
		CtrlVsockPort:    vsock.DefaultCtrlVsockPort,
		SyncVsockPort:    vsock.DefaultSyncVsockPort,
		ExportVsockPort:  vsock.DefaultExportVsockPort,
		NetMode:          "user",
		SSHDAddr:         "127.0.0.1:22",
		HostROMount:      "/mnt/host-ro",
		OverlayRoot:      "/var/lib/overstand/overlay",
		WorkspaceDir:     "/workspace",
		SyncManifestPath: "/var/lib/overstand/sync-manifest.json",
	}
}

// ParseKernelCmdline extracts `overstand.*` tokens from Linux /proc/cmdline text.
func ParseKernelCmdline(cmdline string) Config {
	cfg := DefaultConfig()
	for _, token := range strings.Fields(cmdline) {
		switch {
		case strings.HasPrefix(token, "overstand.workspace_tag="):
			v := strings.TrimPrefix(token, "overstand.workspace_tag=")
			if v != "" {
				cfg.WorkspaceTag = v
			}
		case strings.HasPrefix(token, "overstand.ssh_port="):
			v := strings.TrimPrefix(token, "overstand.ssh_port=")
			if p, err := strconv.ParseUint(v, 10, 32); err == nil && p > 0 {
				cfg.SSHVsockPort = uint32(p)
			}
		case strings.HasPrefix(token, "overstand.net_port="):
			v := strings.TrimPrefix(token, "overstand.net_port=")
			if p, err := strconv.ParseUint(v, 10, 32); err == nil && p > 0 {
				cfg.NetVsockPort = uint32(p)
			}
		case strings.HasPrefix(token, "overstand.fwd_port="):
			v := strings.TrimPrefix(token, "overstand.fwd_port=")
			if p, err := strconv.ParseUint(v, 10, 32); err == nil && p > 0 {
				cfg.FwdVsockPort = uint32(p)
			}
		case strings.HasPrefix(token, "overstand.ctrl_port="):
			v := strings.TrimPrefix(token, "overstand.ctrl_port=")
			if p, err := strconv.ParseUint(v, 10, 32); err == nil && p > 0 {
				cfg.CtrlVsockPort = uint32(p)
			}
		case strings.HasPrefix(token, "overstand.sync_port="):
			v := strings.TrimPrefix(token, "overstand.sync_port=")
			if p, err := strconv.ParseUint(v, 10, 32); err == nil && p > 0 {
				cfg.SyncVsockPort = uint32(p)
			}
		case strings.HasPrefix(token, "overstand.export_port="):
			v := strings.TrimPrefix(token, "overstand.export_port=")
			if p, err := strconv.ParseUint(v, 10, 32); err == nil && p > 0 {
				cfg.ExportVsockPort = uint32(p)
			}
		case strings.HasPrefix(token, "overstand.net="):
			v := strings.TrimPrefix(token, "overstand.net=")
			if v != "" {
				cfg.NetMode = v
			}
		case strings.HasPrefix(token, "overstand.sshd_addr="):
			v := strings.TrimPrefix(token, "overstand.sshd_addr=")
			if v != "" {
				cfg.SSHDAddr = v
			}
		case strings.HasPrefix(token, "overstand.pubkey="):
			b64 := strings.TrimPrefix(token, "overstand.pubkey=")
			if raw, err := decodeBase64Flexible(b64); err == nil {
				cfg.AuthorizedKey = strings.TrimSpace(string(raw))
			}
		case strings.HasPrefix(token, "overstand.time="):
			v := strings.TrimPrefix(token, "overstand.time=")
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && ts > 0 {
				cfg.HostTime = ts
			}
		case strings.HasPrefix(token, "overstand.preserve_overlay="):
			v := strings.ToLower(strings.TrimPrefix(token, "overstand.preserve_overlay="))
			cfg.PreserveOverlay = (v == "1" || v == "true" || v == "yes")
		case strings.HasPrefix(token, "overstand.ro_mounts="):
			b64 := strings.TrimPrefix(token, "overstand.ro_mounts=")
			if raw, err := decodeBase64Flexible(b64); err == nil {
				var specs []ReadOnlyMountSpec
				if jsonErr := json.Unmarshal(raw, &specs); jsonErr == nil {
					cfg.ReadOnlyMounts = specs
				}
			}
		}
	}
	return cfg
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if raw, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	if raw, err := base64.URLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// LoadKernelModules attempts to modprobe virtio-fs, overlayfs, virtio-vsock, and tun drivers
// in case the guest kernel builds them as loadable modules (.ko) rather than built-ins.
func LoadKernelModules() {
	for _, mod := range []string{
		"fuse",
		"virtiofs",
		"overlay",
		"tun",
		"vsock",
		"vmw_vsock_virtio_transport_common",
		"vmw_vsock_virtio_transport",
	} {
		_ = exec.Command("modprobe", mod).Run()
	}
}

// SetupBPFFileSystems ensures bpffs, debugfs, and tracefs are mounted so kernel/eBPF
// tooling works immediately whenever installed in the sandbox.
func SetupBPFFileSystems() {
	mounts := []struct {
		fstype string
		target string
	}{
		{"bpf", "/sys/fs/bpf"},
		{"debugfs", "/sys/kernel/debug"},
		{"tracefs", "/sys/kernel/tracing"},
	}
	for _, m := range mounts {
		if isMountPoint(m.target) {
			continue
		}
		_ = os.MkdirAll(m.target, 0o755)
		_ = exec.Command("mount", "-t", m.fstype, m.fstype, m.target).Run()
	}
}

// prepareOverlayDirs initializes the OverlayFS upperdir and workdir before mounting.
// On fresh sandbox boots (`preserveUpper == false`), both upperdir and workdir are reset so
// saved templates never leak stale /workspace files into new sandboxes.
// On restarted sandbox boots (`preserveUpper == true`), upperdir is kept intact while workdir
// is recreated empty as required by Linux OverlayFS.
func prepareOverlayDirs(upperDir, workDir string, preserveUpper bool) error {
	if !preserveUpper {
		_ = os.RemoveAll(upperDir)
	}
	_ = os.RemoveAll(workDir)
	for _, dir := range []string{upperDir, workDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	return nil
}

// SetupWorkspaceOverlay mounts the virtio-fs export read-only at cfg.HostROMount and layers
// a writable Linux OverlayFS on top at cfg.WorkspaceDir so guest mutations never touch the host.
// When IsMountlessWorkspaceTag(cfg.WorkspaceTag) is true, it creates cfg.WorkspaceDir directly
// on the guest rootfs without mounting virtio-fs or OverlayFS.
func SetupWorkspaceOverlay(cfg Config) error {
	if cfg.WorkspaceDir == "" {
		cfg.WorkspaceDir = "/workspace"
	}
	if IsMountlessWorkspaceTag(cfg.WorkspaceTag) {
		if err := os.MkdirAll(cfg.WorkspaceDir, 0o755); err != nil {
			return fmt.Errorf("mkdir standalone workspace %s: %w", cfg.WorkspaceDir, err)
		}
		return nil
	}

	upperDir := filepath.Join(cfg.OverlayRoot, "upper")
	workDir := filepath.Join(cfg.OverlayRoot, "work")

	if !isMountPoint(cfg.WorkspaceDir) {
		if err := prepareOverlayDirs(upperDir, workDir, cfg.PreserveOverlay); err != nil {
			return err
		}
		if !cfg.PreserveOverlay && cfg.SyncManifestPath != "" {
			_ = os.Remove(cfg.SyncManifestPath)
		}
	}

	for _, dir := range []string{cfg.HostROMount, upperDir, workDir, cfg.WorkspaceDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}

	if !isMountPoint(cfg.HostROMount) {
		out, err := exec.Command("mount", "-t", "virtiofs", "-o", "ro", cfg.WorkspaceTag, cfg.HostROMount).CombinedOutput()
		if err != nil {
			return fmt.Errorf("mount virtiofs (%s -> %s ro): %w (%s)",
				cfg.WorkspaceTag, cfg.HostROMount, err, strings.TrimSpace(string(out)))
		}
	}

	if !isMountPoint(cfg.WorkspaceDir) {
		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", cfg.HostROMount, upperDir, workDir)
		out, err := exec.Command("mount", "-t", "overlay", "overlay", "-o", opts, cfg.WorkspaceDir).CombinedOutput()
		if err != nil {
			return fmt.Errorf("mount overlay (%s): %w (%s)",
				cfg.WorkspaceDir, err, strings.TrimSpace(string(out)))
		}
	}

	return nil
}

// ValidateGuestMountTarget enforces the hard Fail-Closed guest mountpoint boundary:
// only non-empty absolute subpaths strictly under /data/ without '..' or '.' traversal
// segments are permitted.
func ValidateGuestMountTarget(rawTarget string) (string, error) {
	if rawTarget == "" || strings.TrimSpace(rawTarget) != rawTarget {
		return "", fmt.Errorf("invalid mount target %q: must be a clean absolute path under /data/", rawTarget)
	}
	if strings.ContainsRune(rawTarget, 0) || strings.ContainsRune(rawTarget, '\\') {
		return "", fmt.Errorf("invalid mount target %q: contains forbidden characters", rawTarget)
	}
	if !strings.HasPrefix(rawTarget, "/") {
		return "", fmt.Errorf("invalid mount target %q: must be an absolute path under /data/ (e.g. /data/corpus)", rawTarget)
	}
	for _, seg := range strings.Split(rawTarget, "/") {
		if seg == ".." || seg == "." {
			return "", fmt.Errorf("invalid mount target %q: path traversal segments ('.' / '..') are forbidden", rawTarget)
		}
	}
	clean := path.Clean(rawTarget)
	if clean == "/data" {
		return "", fmt.Errorf("invalid mount target %q: mounting directly on /data root is forbidden (use a subpath like /data/corpus)", rawTarget)
	}
	if !strings.HasPrefix(clean, ReadOnlyMountPrefix) {
		return "", fmt.Errorf("invalid mount target %q: only subpaths under /data/ are permitted (e.g. /data/corpus)", rawTarget)
	}
	sub := strings.TrimPrefix(clean, ReadOnlyMountPrefix)
	if sub == "" || sub == "." || sub == ".." {
		return "", fmt.Errorf("invalid mount target %q: must specify a non-empty subpath under /data/", rawTarget)
	}
	return clean, nil
}

// ValidateGuestReadOnlyMounts validates every tag and target in specs and rejects
// duplicate tags, duplicate targets, and parent/child nested targets (fail-closed).
func ValidateGuestReadOnlyMounts(specs []ReadOnlyMountSpec) ([]ReadOnlyMountSpec, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make([]ReadOnlyMountSpec, 0, len(specs))
	seenTags := make(map[string]bool, len(specs))
	for _, s := range specs {
		tag := strings.TrimSpace(s.Tag)
		if !virtiofsTagRe.MatchString(tag) {
			return nil, fmt.Errorf("invalid virtio-fs mount tag %q", s.Tag)
		}
		if seenTags[tag] {
			return nil, fmt.Errorf("duplicate virtio-fs mount tag %q", tag)
		}
		seenTags[tag] = true

		target, err := ValidateGuestMountTarget(s.Target)
		if err != nil {
			return nil, err
		}
		for _, prev := range out {
			if prev.Target == target {
				return nil, fmt.Errorf("duplicate mount target %q", target)
			}
			if strings.HasPrefix(target, prev.Target+"/") || strings.HasPrefix(prev.Target, target+"/") {
				return nil, fmt.Errorf("overlapping/nested mount targets %q and %q are forbidden", prev.Target, target)
			}
		}
		out = append(out, ReadOnlyMountSpec{
			Tag:    tag,
			Target: target,
		})
	}
	return out, nil
}

// SetupReadOnlyMounts validates and mounts all extra read-only virtio-fs exports directly
// under /data/... using `mount -t virtiofs -o ro` without OverlayFS.
func SetupReadOnlyMounts(cfg Config) error {
	return setupReadOnlyMountsWith(
		cfg.ReadOnlyMounts,
		isMountPoint,
		func(dir string) error { return os.MkdirAll(dir, 0o755) },
		func(tag, target string) error {
			out, err := exec.Command("mount", "-t", "virtiofs", "-o", "ro", tag, target).CombinedOutput()
			if err != nil {
				return fmt.Errorf("mount virtiofs (%s -> %s ro): %w (%s)",
					tag, target, err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	)
}

func setupReadOnlyMountsWith(
	specs []ReadOnlyMountSpec,
	isMounted func(string) bool,
	mkdirFn func(string) error,
	mountFn func(tag, target string) error,
) error {
	if len(specs) == 0 {
		return nil
	}
	validated, err := ValidateGuestReadOnlyMounts(specs)
	if err != nil {
		return err
	}
	var errs []error
	for _, m := range validated {
		if isMounted != nil && isMounted(m.Target) {
			continue
		}
		if mkdirFn != nil {
			if err := mkdirFn(m.Target); err != nil {
				errs = append(errs, fmt.Errorf("mkdir %s: %w", m.Target, err))
				continue
			}
		}
		if err := mountFn(m.Tag, m.Target); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// HandleControlConn processes a single lifecycle control command from the host over AF_VSOCK.
func HandleControlConn(conn io.ReadWriteCloser, triggerPoweroff func()) {
	defer conn.Close()
	if dc, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = dc.SetDeadline(time.Now().Add(5 * time.Second))
	}

	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil && err != io.EOF {
		return
	}
	switch strings.TrimSpace(line) {
	case "ping":
		_, _ = io.WriteString(conn, "PONG\n")
	case "poweroff":
		_, _ = io.WriteString(conn, "OK\n")
		if triggerPoweroff != nil {
			triggerPoweroff()
		}
	default:
		_, _ = io.WriteString(conn, "ERR unknown command\n")
	}
}

// ServeWorkspaceSync listens on AF_VSOCK syncPort for live host-to-guest workspace
// hot-sync requests and applies verified deltas directly into /workspace (OverlayFS upperdir).
func ServeWorkspaceSync(syncPort uint32, workspaceDir, lowerDir, manifestPath string) (io.Closer, error) {
	if syncPort == 0 {
		syncPort = vsock.DefaultSyncVsockPort
	}
	if workspaceDir == "" {
		workspaceDir = "/workspace"
	}
	if lowerDir == "" {
		lowerDir = "/mnt/host-ro"
	}
	if manifestPath == "" {
		manifestPath = "/var/lib/overstand/sync-manifest.json"
	}
	ln, err := vsock.ListenAFVsock(syncPort)
	if err != nil {
		return nil, err
	}
	srv := &syncproto.Server{
		WorkspaceDir: workspaceDir,
		LowerDir:     lowerDir,
		ManifestPath: manifestPath,
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.HandleConn(conn)
		}
	}()
	return ln, nil
}

// ServeExport listens on AF_VSOCK exportPort for read-only host pull-export requests.
func ServeExport(exportPort uint32) (io.Closer, error) {
	if exportPort == 0 {
		exportPort = vsock.DefaultExportVsockPort
	}
	ln, err := vsock.ListenAFVsock(exportPort)
	if err != nil {
		return nil, err
	}
	srv := &exportproto.Server{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.HandleConn(conn)
		}
	}()
	return ln, nil
}

// ServeLifecycleControl listens on AF_VSOCK ctrlPort for graceful guest shutdown requests.
func ServeLifecycleControl(ctrlPort uint32, triggerPoweroff func()) (io.Closer, error) {
	if ctrlPort == 0 {
		ctrlPort = vsock.DefaultCtrlVsockPort
	}
	ln, err := vsock.ListenAFVsock(ctrlPort)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go HandleControlConn(conn, triggerPoweroff)
		}
	}()
	return ln, nil
}

// TriggerGracefulPoweroff trims unused guest blocks (best-effort), flushes filesystem
// buffers, and initiates a clean OS shutdown asynchronously so the control vsock reply
// reaches the host before teardown completes.
func TriggerGracefulPoweroff() {
	_ = exec.Command("sync").Run()
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = exec.Command("fstrim", "/").Run()
		_ = exec.Command("sync").Run()
		if err := exec.Command("systemctl", "poweroff", "--no-wall").Run(); err == nil {
			return
		}
		if err := exec.Command("poweroff").Run(); err == nil {
			return
		}
		_ = exec.Command("shutdown", "-h", "now").Run()
	}()
}

// ConfigureWorkspaceLoginShell installs a lightweight login shell wrapper for root so both
// interactive `ssh overstand` and non-interactive `ssh overstand "make test"` start directly
// in workspaceDir (default /workspace), while preserving full scp/sftp compatibility.
func ConfigureWorkspaceLoginShell(passwdPath, wrapperPath, workspaceDir string) error {
	if workspaceDir == "" {
		workspaceDir = "/workspace"
	}
	script := fmt.Sprintf(`#!/bin/sh
if [ -d %q ]; then
  cd %q 2>/dev/null || true
fi
if [ -r /etc/profile.d/overstand-env.sh ]; then
  . /etc/profile.d/overstand-env.sh
fi
if [ "$#" -eq 0 ]; then
  if [ -x /bin/bash ]; then
    exec /bin/bash -l
  fi
  exec /bin/sh -l
fi
if [ -x /bin/bash ]; then
  exec /bin/bash "$@"
fi
exec /bin/sh "$@"
`, workspaceDir, workspaceDir)

	if err := os.MkdirAll(filepath.Dir(wrapperPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		return err
	}

	raw, err := os.ReadFile(passwdPath)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	changed := false
	for i, line := range lines {
		if !strings.HasPrefix(line, "root:") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) >= 7 && parts[6] != wrapperPath {
			parts[6] = wrapperPath
			lines[i] = strings.Join(parts, ":")
			changed = true
		}
	}
	if !changed {
		return nil
	}
	tmp := passwdPath + ".overstand.tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, passwdPath)
}

// WriteResolvAndHosts configures guest DNS (/etc/resolv.conf -> 10.0.2.2) and adds
// `10.0.2.2 host.overstand` to /etc/hosts so the guest can resolve external domains
// and optionally reach host loopback services via `host.overstand`.
func WriteResolvAndHosts(resolvPath, hostsPath string) error {
	if resolvPath != "" {
		_ = os.Remove(resolvPath)
		if err := os.WriteFile(resolvPath, []byte("nameserver "+netstack.GatewayIP+"\n"), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", resolvPath, err)
		}
	}
	if hostsPath != "" {
		entry := netstack.GatewayIP + " host.overstand"
		raw, _ := os.ReadFile(hostsPath)
		if !strings.Contains(string(raw), "host.overstand") {
			updated := strings.TrimRight(string(raw), "\n")
			if updated != "" {
				updated += "\n"
			}
			updated += entry + "\n"
			if err := os.WriteFile(hostsPath, []byte(updated), 0o644); err != nil {
				return fmt.Errorf("write %s: %w", hostsPath, err)
			}
		}
	}
	return nil
}

// InstallAuthorizedKey writes one or more newline-separated SSH public keys to
// /root/.ssh/authorized_keys (deduplicated) and normalizes ownership/permissions
// so OpenSSH StrictModes always succeeds.
func InstallAuthorizedKey(rootHome, pubKey string) error {
	var incoming []string
	for _, line := range strings.Split(pubKey, "\n") {
		k := strings.TrimSpace(line)
		if k == "" || strings.HasPrefix(k, "#") {
			continue
		}
		incoming = append(incoming, k)
	}
	if len(incoming) == 0 {
		return nil
	}

	sshDir := filepath.Join(rootHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", sshDir, err)
	}
	_ = os.Chmod(sshDir, 0o700)
	if os.Geteuid() == 0 {
		_ = os.Chown(rootHome, 0, 0)
		_ = os.Chmod(rootHome, 0o700)
		_ = os.Chown(sshDir, 0, 0)
	}

	authFile := filepath.Join(sshDir, "authorized_keys")
	existing, _ := os.ReadFile(authFile)
	seen := make(map[string]bool)
	var kept []string
	for _, line := range strings.Split(string(existing), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !seen[trimmed] {
			seen[trimmed] = true
			kept = append(kept, trimmed)
		}
	}

	changed := false
	for _, k := range incoming {
		if !seen[k] {
			seen[k] = true
			kept = append(kept, k)
			changed = true
		}
	}

	if changed || len(existing) == 0 {
		updated := strings.Join(kept, "\n") + "\n"
		if err := os.WriteFile(authFile, []byte(updated), 0o600); err != nil {
			return err
		}
	}
	_ = os.Chmod(authFile, 0o600)
	if os.Geteuid() == 0 {
		_ = os.Chown(authFile, 0, 0)
	}
	return nil
}

// EnsureSSHDRunning checks if sshd is reachable at addr and launches /usr/sbin/sshd if needed.
func EnsureSSHDRunning(addr string) error {
	if conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		_ = conn.Close()
		return nil
	}

	_ = exec.Command("ip", "link", "set", "lo", "up").Run()
	_ = exec.Command("ifconfig", "lo", "127.0.0.1", "up").Run()
	_ = os.MkdirAll("/run/sshd", 0o755)
	_ = exec.Command("ssh-keygen", "-A").Run()

	if sshdBin, err := exec.LookPath("sshd"); err == nil {
		_ = exec.Command(sshdBin).Start()
	} else if _, err := os.Stat("/usr/sbin/sshd"); err == nil {
		_ = exec.Command("/usr/sbin/sshd").Start()
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond); err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("sshd did not start listening on %s", addr)
}

func isMountPoint(target string) bool {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	cleanTarget := filepath.Clean(target)
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && filepath.Clean(fields[1]) == cleanTarget {
			return true
		}
	}
	return false
}
