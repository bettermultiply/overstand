package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpsertAndRemoveHostPreservesUserConfig(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".ssh", "config")

	initial := "Host github.com\n    User git\n    IdentityFile ~/.ssh/id_github\n"
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	entry := HostEntry{
		Alias:        "overstand",
		User:         "root",
		IdentityFile: "/home/dev/.local/share/overstand/ssh/id_ed25519",
		OverstandBin: "/usr/local/bin/overstand",
		VsockPort:    2222,
	}
	if err := UpsertHost(cfgPath, entry); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// Upsert again to verify idempotency (no duplicate blocks).
	entry.VsockPort = 2223
	if err := UpsertHost(cfgPath, entry); err != nil {
		t.Fatalf("second UpsertHost: %v", err)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Count(text, "Host overstand") != 1 {
		t.Fatalf("expected exactly 1 Host overstand stanza, got:\n%s", text)
	}
	if !strings.Contains(text, "Host github.com") {
		t.Fatalf("existing user config was lost:\n%s", text)
	}
	if !strings.Contains(text, "--port 2223") {
		t.Fatalf("expected updated port 2223, got:\n%s", text)
	}

	if err := RemoveHost(cfgPath, "overstand"); err != nil {
		t.Fatalf("RemoveHost: %v", err)
	}

	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterRaw)
	if strings.Contains(after, "OVERSTAND") || strings.Contains(after, "Host overstand") {
		t.Fatalf("expected managed block to be removed, got:\n%s", after)
	}
	if !strings.Contains(after, "Host github.com") {
		t.Fatalf("expected user config preserved after removal, got:\n%s", after)
	}
}

func TestEnsureKeypairGeneratesValidEd25519Key(t *testing.T) {
	sshDir := filepath.Join(t.TempDir(), "ssh")
	priv, pub, err := EnsureKeypair(sshDir)
	if err != nil {
		t.Fatalf("EnsureKeypair: %v", err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("unexpected public key format: %q", pub)
	}
	info, err := os.Stat(priv)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 private key permissions, got %o", info.Mode().Perm())
	}

	// Second call reuses the exact same keypair.
	priv2, pub2, err := EnsureKeypair(sshDir)
	if err != nil {
		t.Fatalf("second EnsureKeypair: %v", err)
	}
	if priv != priv2 || pub != pub2 {
		t.Fatalf("expected keypair reuse, got (%s, %s) vs (%s, %s)", priv, pub, priv2, pub2)
	}
}
