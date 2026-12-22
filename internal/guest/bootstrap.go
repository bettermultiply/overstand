package guest

import (
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds guest bootstrap parameters parsed from /proc/cmdline and CLI flags.
type Config struct {
	WorkspaceTag  string
	SSHVsockPort  uint32
	SSHDAddr      string
	AuthorizedKey string
	HostROMount   string
	OverlayRoot   string
	WorkspaceDir  string
}

// DefaultConfig returns standard guest defaults matching `overstand up`.
func DefaultConfig() Config {
	return Config{
		WorkspaceTag: "hostworkspace",
		SSHVsockPort: 2222,
		SSHDAddr:     "127.0.0.1:22",
		HostROMount:  "/mnt/host-ro",
		OverlayRoot:  "/var/lib/overstand/overlay",
		WorkspaceDir: "/workspace",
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

// SetupBPFFileSystems ensures bpffs, debugfs, and tracefs are mounted so eBPF tooling
// (bpftool, libbpf, bpftrace) works immediately after SSH login.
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

// SetupWorkspaceOverlay mounts the virtio-fs export read-only at cfg.HostROMount and layers
// a writable Linux OverlayFS on top at cfg.WorkspaceDir so guest mutations never touch the host.
func SetupWorkspaceOverlay(cfg Config) error {
	upperDir := filepath.Join(cfg.OverlayRoot, "upper")
	workDir := filepath.Join(cfg.OverlayRoot, "work")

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

// InstallAuthorizedKey writes the injected SSH public key to /root/.ssh/authorized_keys.
func InstallAuthorizedKey(rootHome, pubKey string) error {
	pubKey = strings.TrimSpace(pubKey)
	if pubKey == "" {
		return nil
	}
	sshDir := filepath.Join(rootHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", sshDir, err)
	}
	authFile := filepath.Join(sshDir, "authorized_keys")

	existing, _ := os.ReadFile(authFile)
	for _, line := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(line) == pubKey {
			return os.Chmod(authFile, 0o600)
		}
	}

	var updated string
	if strings.TrimSpace(string(existing)) == "" {
		updated = pubKey + "\n"
	} else {
		updated = strings.TrimRight(string(existing), "\n") + "\n" + pubKey + "\n"
	}
	return os.WriteFile(authFile, []byte(updated), 0o600)
}

// EnsureSSHDRunning checks if sshd is reachable at addr and launches /usr/sbin/sshd if needed.
func EnsureSSHDRunning(addr string) error {
	if conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		_ = conn.Close()
		return nil
	}

	// Ensure loopback interface is up inside minimal Direct-Kernel-Boot guests!
	_ = exec.Command("ip", "link", "set", "lo", "up").Run()
	_ = os.MkdirAll("/run/sshd", 0o755)
	_ = exec.Command("ssh-keygen", "-A").Run()

	if sshdBin, err := exec.LookPath("sshd"); err == nil {
		_ = exec.Command(sshdBin).Start()
	} else if _, err := os.Stat("/usr/sbin/sshd"); err == nil {
		_ = exec.Command("/usr/sbin/sshd").Start()
	}

	deadline := time.Now().Add(4 * time.Second)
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
