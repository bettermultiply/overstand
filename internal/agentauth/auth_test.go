package agentauth

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetProviderStatusPackAndClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pi-creds")

	// Empty / non-existent dir status.
	st, err := Status(dir)
	if err != nil {
		t.Fatalf("Status(missing): %v", err)
	}
	if st.Exists {
		t.Fatalf("expected Exists=false for missing dir")
	}

	// Set two providers and verify permissions + preservation.
	if err := SetProviderAPIKey(dir, "anthropic", "sk-ant-secret-12345"); err != nil {
		t.Fatalf("SetProviderAPIKey anthropic: %v", err)
	}
	if err := SetProviderAPIKey(dir, "openai", "sk-openai-secret-67890"); err != nil {
		t.Fatalf("SetProviderAPIKey openai: %v", err)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat auth dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("auth dir perm = %04o, want 0700", got)
	}
	authInfo, err := os.Stat(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("stat auth.json: %v", err)
	}
	if got := authInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("auth.json perm = %04o, want 0600", got)
	}

	// Add optional settings.json to verify multi-file packing.
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"defaultModel":"claude-sonnet-4-5"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err = Status(dir)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Exists || len(st.Providers) != 2 {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.Providers[0].Name != "anthropic" || st.Providers[1].Name != "openai" {
		t.Fatalf("providers = %+v, want anthropic + openai", st.Providers)
	}
	// Ensure status never contains secret values.
	for _, w := range st.Warnings {
		if strings.Contains(w, "sk-ant") || strings.Contains(w, "sk-openai") {
			t.Fatalf("secret leaked in warnings: %s", w)
		}
	}

	// Pack in memory and inspect tar entries.
	tarBytes, err := PackTarInMemory(dir)
	if err != nil {
		t.Fatalf("PackTarInMemory: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	found := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar body: %v", err)
		}
		if hdr.Mode != 0o600 {
			t.Fatalf("tar entry %s mode = %04o, want 0600", hdr.Name, hdr.Mode)
		}
		found[hdr.Name] = string(body)
	}
	if !strings.Contains(found["auth.json"], "sk-ant-secret-12345") || !strings.Contains(found["auth.json"], "sk-openai-secret-67890") {
		t.Fatalf("auth.json missing expected keys: %q", found["auth.json"])
	}
	if !strings.Contains(found["settings.json"], "claude-sonnet-4-5") {
		t.Fatalf("settings.json missing expected body: %q", found["settings.json"])
	}

	// Clear removes files and empty dir.
	if err := Clear(dir); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := PackTarInMemory(dir); err == nil {
		t.Fatalf("expected error packing cleared dir")
	}
}

func TestBuildTaskSessionKey(t *testing.T) {
	taskID, child, err := BuildTaskSessionKey("PI_SESSION_ID=abc123", "unit-tests")
	if err != nil {
		t.Fatalf("BuildTaskSessionKey: %v", err)
	}
	if taskID != "unit-tests" || child != "PI_SESSION_ID=abc123:task:unit-tests" {
		t.Fatalf("got (%q, %q)", taskID, child)
	}

	// Auto-generated task ID.
	autoID, autoChild, err := BuildTaskSessionKey("OVERSTAND_SESSION=parent1", "")
	if err != nil {
		t.Fatalf("BuildTaskSessionKey auto: %v", err)
	}
	if !strings.HasPrefix(autoID, "task-") || autoChild != "parent1:task:"+autoID {
		t.Fatalf("unexpected auto key: (%q, %q)", autoID, autoChild)
	}

	// Reject invalid task names.
	for _, bad := range []string{"../escape", "bad space", "has:colon", "-starts-with-dash"} {
		if _, _, err := BuildTaskSessionKey("parent", bad); err == nil {
			t.Fatalf("expected error for invalid task name %q", bad)
		}
	}
}

func TestBuildGuestPiScriptFailClosedOnNonTmpfs(t *testing.T) {
	nonTmpfs := t.TempDir()
	// Verify that nonTmpfs is not actually tmpfs on this host before asserting fail-closed.
	fsOut, err := exec.Command("stat", "-f", "-c", "%T", nonTmpfs).Output()
	if err != nil {
		t.Skipf("stat -f unavailable: %v", err)
	}
	fsType := strings.TrimSpace(string(fsOut))
	if fsType == "tmpfs" || fsType == "ramfs" {
		t.Skipf("t.TempDir() is already %s on this host", fsType)
	}

	script := BuildGuestPiScript(GuestPiOptions{
		Prompt:     "hello",
		InjectAuth: true,
		RunRoot:    nonTmpfs,
		SessionDir: filepath.Join(t.TempDir(), "sessions"),
		WorkDir:    t.TempDir(),
		PiBin:      "true",
	})
	cmd := exec.Command("sh", "-c", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected fail-closed non-zero exit when RunRoot is %s", fsType)
	}
	if !strings.Contains(stderr.String(), "expected tmpfs") {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestBuildGuestPiScriptTmpfsInjectionAndCleanup(t *testing.T) {
	// Find a writable tmpfs directory on the test host (e.g. /dev/shm).
	tmpfsBase := ""
	for _, cand := range []string{"/dev/shm", "/tmp"} {
		out, err := exec.Command("stat", "-f", "-c", "%T", cand).Output()
		if err == nil && (strings.TrimSpace(string(out)) == "tmpfs" || strings.TrimSpace(string(out)) == "ramfs") {
			tmpfsBase = cand
			break
		}
	}
	if tmpfsBase == "" {
		t.Skip("no writable tmpfs directory available on test host")
	}

	runRoot, err := os.MkdirTemp(tmpfsBase, "overstand-test-run-*")
	if err != nil {
		t.Fatalf("create tmpfs runRoot: %v", err)
	}
	defer os.RemoveAll(runRoot)

	// Prepare credentials and pack into memory.
	credDir := filepath.Join(t.TempDir(), "creds")
	if err := SetProviderAPIKey(credDir, "anthropic", "sk-test-ephemeral"); err != nil {
		t.Fatal(err)
	}
	tarBytes, err := PackTarInMemory(credDir)
	if err != nil {
		t.Fatal(err)
	}

	// Create a mock pi binary that prints PI_CODING_AGENT_DIR, verifies auth.json exists, and echoes args.
	binDir := t.TempDir()
	mockPi := filepath.Join(binDir, "mock-pi")
	mockScript := `#!/bin/sh
set -eu
echo "AGENT_DIR=$PI_CODING_AGENT_DIR"
test -f "$PI_CODING_AGENT_DIR/auth.json"
echo "ARGS=$*"
`
	if err := os.WriteFile(mockPi, []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}

	sessDir := filepath.Join(t.TempDir(), "pi-sessions")
	workDir := t.TempDir()
	script := BuildGuestPiScript(GuestPiOptions{
		Prompt:     "run unit tests",
		Model:      "anthropic/claude-sonnet-4-5",
		Continue:   true,
		InjectAuth: true,
		RunRoot:    runRoot,
		SessionDir: sessDir,
		WorkDir:    workDir,
		PiBin:      mockPi,
	})

	cmd := exec.Command("sh", "-c", script)
	cmd.Stdin = bytes.NewReader(tarBytes)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guest script failed: %v\noutput:\n%s", err, string(out))
	}
	outStr := string(out)
	if !strings.Contains(outStr, "--session-dir "+sessDir) || !strings.Contains(outStr, "--continue") || !strings.Contains(outStr, "--model anthropic/claude-sonnet-4-5") || !strings.Contains(outStr, "-p run unit tests") {
		t.Fatalf("unexpected mock pi output:\n%s", outStr)
	}

	// Extract AGENT_DIR and verify trap wiped it after exit!
	var injectedDir string
	for _, line := range strings.Split(outStr, "\n") {
		if strings.HasPrefix(line, "AGENT_DIR=") {
			injectedDir = strings.TrimPrefix(line, "AGENT_DIR=")
			break
		}
	}
	if injectedDir == "" {
		t.Fatalf("missing AGENT_DIR in output:\n%s", outStr)
	}
	if _, err := os.Stat(injectedDir); !os.IsNotExist(err) {
		t.Fatalf("expected trap to wipe %s after exit, stat err=%v", injectedDir, err)
	}
}
