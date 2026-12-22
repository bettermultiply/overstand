package guest

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKernelCmdlineAndAuthorizedKey(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey overstand"
	pubB64 := base64.RawURLEncoding.EncodeToString([]byte(pub))
	cmdline := "console=ttyS0 root=/dev/vda rw overstand.workspace_tag=myproj overstand.ssh_port=2299 overstand.net=none overstand.net_port=2300 overstand.fwd_port=2301 overstand.pubkey=" + pubB64

	cfg := ParseKernelCmdline(cmdline)
	if cfg.WorkspaceTag != "myproj" {
		t.Fatalf("expected myproj, got %q", cfg.WorkspaceTag)
	}
	if cfg.SSHVsockPort != 2299 || cfg.NetVsockPort != 2300 || cfg.FwdVsockPort != 2301 {
		t.Fatalf("unexpected ports: ssh=%d net=%d fwd=%d", cfg.SSHVsockPort, cfg.NetVsockPort, cfg.FwdVsockPort)
	}
	if cfg.NetMode != "none" {
		t.Fatalf("expected net=none, got %q", cfg.NetMode)
	}
	if cfg.AuthorizedKey != pub {
		t.Fatalf("expected %q, got %q", pub, cfg.AuthorizedKey)
	}

	tmp := t.TempDir()
	if err := InstallAuthorizedKey(tmp, pub); err != nil {
		t.Fatalf("InstallAuthorizedKey: %v", err)
	}
	if err := InstallAuthorizedKey(tmp, pub); err != nil {
		t.Fatalf("InstallAuthorizedKey idempotent: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(tmp, ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), pub) != 1 {
		t.Fatalf("expected single key entry, got:\n%s", string(raw))
	}

	passwdPath := filepath.Join(tmp, "passwd")
	wrapperPath := filepath.Join(tmp, "overstand-shell")
	origPasswd := "root:x:0:0:root:/root:/bin/bash\nsshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
	if err := os.WriteFile(passwdPath, []byte(origPasswd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ConfigureWorkspaceLoginShell(passwdPath, wrapperPath, "/workspace"); err != nil {
		t.Fatalf("ConfigureWorkspaceLoginShell: %v", err)
	}
	updatedPasswd, err := os.ReadFile(passwdPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedPasswd), "root:x:0:0:root:/root:"+wrapperPath) {
		t.Fatalf("expected root shell updated to wrapper, got:\n%s", string(updatedPasswd))
	}
	if !strings.Contains(string(updatedPasswd), "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin") {
		t.Fatalf("expected sshd line untouched, got:\n%s", string(updatedPasswd))
	}

	resolvPath := filepath.Join(tmp, "resolv.conf")
	hostsPath := filepath.Join(tmp, "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteResolvAndHosts(resolvPath, hostsPath); err != nil {
		t.Fatalf("WriteResolvAndHosts: %v", err)
	}
	if err := WriteResolvAndHosts(resolvPath, hostsPath); err != nil {
		t.Fatalf("WriteResolvAndHosts idempotent: %v", err)
	}
	resolvRaw, _ := os.ReadFile(resolvPath)
	hostsRaw, _ := os.ReadFile(hostsPath)
	if strings.TrimSpace(string(resolvRaw)) != "nameserver 10.0.2.2" {
		t.Fatalf("unexpected resolv.conf: %q", string(resolvRaw))
	}
	if strings.Count(string(hostsRaw), "host.overstand") != 1 {
		t.Fatalf("expected single host.overstand entry, got:\n%s", string(hostsRaw))
	}
}

func TestParseKernelCmdlineHostTime(t *testing.T) {
	cfg := ParseKernelCmdline("console=ttyS0 overstand.time=1766420911 overstand.net=user")
	if cfg.HostTime != 1766420911 {
		t.Fatalf("HostTime = %d, want 1766420911", cfg.HostTime)
	}
	cfgBad := ParseKernelCmdline("overstand.time=notanumber")
	if cfgBad.HostTime != 0 {
		t.Fatalf("HostTime = %d, want 0 for invalid value", cfgBad.HostTime)
	}
}
