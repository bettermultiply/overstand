package guest

import (
	"encoding/base64"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKernelCmdlineAndAuthorizedKey(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey overstand"
	pubB64 := base64.RawURLEncoding.EncodeToString([]byte(pub))
	cmdline := "console=ttyS0 root=/dev/vda rw overstand.workspace_tag=myproj overstand.ssh_port=2299 overstand.net=none overstand.net_port=2300 overstand.fwd_port=2301 overstand.ctrl_port=2302 overstand.preserve_overlay=1 overstand.pubkey=" + pubB64

	cfg := ParseKernelCmdline(cmdline)
	if cfg.WorkspaceTag != "myproj" {
		t.Fatalf("expected myproj, got %q", cfg.WorkspaceTag)
	}
	if cfg.SSHVsockPort != 2299 || cfg.NetVsockPort != 2300 || cfg.FwdVsockPort != 2301 || cfg.CtrlVsockPort != 2302 {
		t.Fatalf("unexpected ports: ssh=%d net=%d fwd=%d ctrl=%d", cfg.SSHVsockPort, cfg.NetVsockPort, cfg.FwdVsockPort, cfg.CtrlVsockPort)
	}
	if !cfg.PreserveOverlay {
		t.Fatalf("expected PreserveOverlay=true")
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

func TestMountlessWorkspaceAndMultiKeyAuthorizedKeys(t *testing.T) {
	if !IsMountlessWorkspaceTag("none") || !IsMountlessWorkspaceTag("NONE") || !IsMountlessWorkspaceTag("-") {
		t.Fatalf("expected IsMountlessWorkspaceTag to match 'none' and '-'")
	}
	if IsMountlessWorkspaceTag("hostworkspace") {
		t.Fatalf("did not expect hostworkspace to be mountless")
	}

	tmp := t.TempDir()
	wsDir := filepath.Join(tmp, "workspace")
	cfg := DefaultConfig()
	cfg.WorkspaceTag = WorkspaceTagNone
	cfg.WorkspaceDir = wsDir

	if err := SetupWorkspaceOverlay(cfg); err != nil {
		t.Fatalf("SetupWorkspaceOverlay(none): %v", err)
	}
	info, err := os.Stat(wsDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected standalone workspace directory at %s, err=%v", wsDir, err)
	}

	keyServer := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIServerKey overstand-server"
	keyClient := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIClientKey overstand-client"
	combined := keyServer + "\n" + keyClient + "\n" + keyServer
	b64 := base64.RawURLEncoding.EncodeToString([]byte(combined))

	parsed := ParseKernelCmdline("overstand.workspace_tag=none overstand.pubkey=" + b64)
	if !IsMountlessWorkspaceTag(parsed.WorkspaceTag) {
		t.Fatalf("expected mountless tag, got %q", parsed.WorkspaceTag)
	}

	rootHome := filepath.Join(tmp, "root")
	if err := InstallAuthorizedKey(rootHome, parsed.AuthorizedKey); err != nil {
		t.Fatalf("InstallAuthorizedKey multi: %v", err)
	}
	// Re-run with reversed order to verify deduplication.
	if err := InstallAuthorizedKey(rootHome, keyClient+"\n"+keyServer); err != nil {
		t.Fatalf("InstallAuthorizedKey multi idempotent: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(rootHome, ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || lines[0] != keyServer || lines[1] != keyClient {
		t.Fatalf("expected exact 2 deduplicated keys, got %v", lines)
	}
}

func TestParseKernelCmdlineHostTime(t *testing.T) {
	cfg := ParseKernelCmdline("console=ttyS0 overstand.time=1766420911 overstand.net=user")
	if cfg.HostTime != 1766420911 {
		t.Fatalf("HostTime = %d, want 1766420911", cfg.HostTime)
	}
	if cfg.PreserveOverlay {
		t.Fatalf("PreserveOverlay = true by default, want false")
	}
	cfgBad := ParseKernelCmdline("overstand.time=notanumber")
	if cfgBad.HostTime != 0 {
		t.Fatalf("HostTime = %d, want 0 for invalid value", cfgBad.HostTime)
	}
}

func TestPrepareOverlayDirsPreservesUpperOnRestart(t *testing.T) {
	tmp := t.TempDir()
	upper := filepath.Join(tmp, "upper")
	work := filepath.Join(tmp, "work")
	if err := os.MkdirAll(upper, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "stale"), 0o755); err != nil {
		t.Fatal(err)
	}
	editedFile := filepath.Join(upper, "edited.go")
	if err := os.WriteFile(editedFile, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Restart boot (preserveUpper=true) keeps upper/edited.go while resetting work/.
	if err := prepareOverlayDirs(upper, work, true); err != nil {
		t.Fatalf("prepareOverlayDirs(preserve=true): %v", err)
	}
	if got, err := os.ReadFile(editedFile); err != nil || string(got) != "package main\n" {
		t.Fatalf("expected upper/edited.go preserved, got %q (err=%v)", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(work, "stale")); !os.IsNotExist(err) {
		t.Fatalf("expected stale work subdir removed on restart, err=%v", err)
	}

	// Fresh boot (preserveUpper=false) wipes upper/edited.go cleanly.
	if err := prepareOverlayDirs(upper, work, false); err != nil {
		t.Fatalf("prepareOverlayDirs(preserve=false): %v", err)
	}
	if _, err := os.Stat(editedFile); !os.IsNotExist(err) {
		t.Fatalf("expected upper/edited.go wiped on fresh boot, err=%v", err)
	}
}

func TestHandleControlConn(t *testing.T) {
	poweredOff := false
	c1, c2 := net.Pipe()
	go HandleControlConn(c2, func() {
		poweredOff = true
	})

	if _, err := io.WriteString(c1, "poweroff\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(c1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "OK" {
		t.Fatalf("expected OK reply, got %q", string(raw))
	}
	if !poweredOff {
		t.Fatalf("expected triggerPoweroff callback to run")
	}
}
