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
	cmdline := "console=ttyS0 root=/dev/vda rw overstand.workspace_tag=myproj overstand.ssh_port=2299 overstand.pubkey=" + pubB64

	cfg := ParseKernelCmdline(cmdline)
	if cfg.WorkspaceTag != "myproj" {
		t.Fatalf("expected myproj, got %q", cfg.WorkspaceTag)
	}
	if cfg.SSHVsockPort != 2299 {
		t.Fatalf("expected 2299, got %d", cfg.SSHVsockPort)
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
}
