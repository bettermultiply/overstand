package guest

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKernelCmdlineAndAuthorizedKey(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey overstand"
	b64 := base64.RawURLEncoding.EncodeToString([]byte(pub))
	cmdline := "console=ttyS0 root=/dev/vda rw overstand.workspace_tag=myrepo overstand.ssh_port=2299 overstand.pubkey=" + b64

	cfg := ParseKernelCmdline(cmdline)
	if cfg.WorkspaceTag != "myrepo" {
		t.Fatalf("expected tag myrepo, got %q", cfg.WorkspaceTag)
	}
	if cfg.SSHVsockPort != 2299 {
		t.Fatalf("expected port 2299, got %d", cfg.SSHVsockPort)
	}
	if cfg.AuthorizedKey != pub {
		t.Fatalf("expected pubkey %q, got %q", pub, cfg.AuthorizedKey)
	}

	rootHome := t.TempDir()
	if err := InstallAuthorizedKey(rootHome, cfg.AuthorizedKey); err != nil {
		t.Fatalf("InstallAuthorizedKey: %v", err)
	}
	// Calling twice should not duplicate the key.
	if err := InstallAuthorizedKey(rootHome, cfg.AuthorizedKey); err != nil {
		t.Fatalf("second InstallAuthorizedKey: %v", err)
	}

	authPath := filepath.Join(rootHome, ".ssh", "authorized_keys")
	raw, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "ssh-ed25519") != 1 {
		t.Fatalf("expected single key entry, got:\n%s", string(raw))
	}
}
