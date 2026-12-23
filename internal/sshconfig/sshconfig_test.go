package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpsertAndRemoveHostWildcard(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config")
	initial := "Host github.com\n    User git\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	entry := HostEntry{
		Alias:        "overstand",
		User:         "root",
		IdentityFile: "/tmp/id_ed25519",
		OverstandBin: "/usr/local/bin/overstand",
		VsockPort:    2222,
	}
	if err := UpsertHost(cfgPath, entry); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	// Idempotent second call must not duplicate block.
	if err := UpsertHost(cfgPath, entry); err != nil {
		t.Fatalf("UpsertHost second: %v", err)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "Host github.com") {
		t.Fatalf("expected existing user host preserved:\n%s", text)
	}
	if !strings.Contains(text, "Host overstand *.overstand") {
		t.Fatalf("expected wildcard Host overstand *.overstand:\n%s", text)
	}
	if !strings.Contains(text, "ControlMaster no") {
		t.Fatalf("expected ControlMaster no in ssh config:\n%s", text)
	}
	if strings.Count(text, "# BEGIN OVERSTAND MANAGED: overstand") != 1 {
		t.Fatalf("expected single managed block:\n%s", text)
	}

	if err := RemoveHost(cfgPath, "overstand"); err != nil {
		t.Fatalf("RemoveHost: %v", err)
	}
	after, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(after), "Host overstand") {
		t.Fatalf("expected managed block removed:\n%s", string(after))
	}
	if !strings.Contains(string(after), "Host github.com") {
		t.Fatalf("expected existing user host still preserved:\n%s", string(after))
	}
}
