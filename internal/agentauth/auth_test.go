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

func TestProfileAuthDirAndValidation(t *testing.T) {
	xdg := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("OVERSTAND_AGENT_AUTH_DIR", "")

	piDir, err := ProfileAuthDir("")
	if err != nil {
		t.Fatalf("ProfileAuthDir(default): %v", err)
	}
	wantPi := filepath.Join(xdg, "overstand", "credentials", "pi")
	if piDir != wantPi {
		t.Fatalf("piDir = %q, want %q", piDir, wantPi)
	}

	codexDir, err := ProfileAuthDir("codex")
	if err != nil {
		t.Fatalf("ProfileAuthDir(codex): %v", err)
	}
	wantCodex := filepath.Join(xdg, "overstand", "credentials", "codex")
	if codexDir != wantCodex {
		t.Fatalf("codexDir = %q, want %q", codexDir, wantCodex)
	}

	// OVERSTAND_AGENT_AUTH_DIR overrides only the default "pi" profile.
	customPi := filepath.Join(t.TempDir(), "legacy-pi")
	t.Setenv("OVERSTAND_AGENT_AUTH_DIR", customPi)
	if got, err := DefaultAuthDir(); err != nil || got != customPi {
		t.Fatalf("DefaultAuthDir() = (%q, %v), want (%q, nil)", got, err, customPi)
	}
	if got, err := ProfileAuthDir("pi"); err != nil || got != customPi {
		t.Fatalf("ProfileAuthDir(pi) = (%q, %v), want (%q, nil)", got, err, customPi)
	}
	if got, err := ProfileAuthDir("codex"); err != nil || got != wantCodex {
		t.Fatalf("ProfileAuthDir(codex) with OVERSTAND_AGENT_AUTH_DIR = (%q, %v), want (%q, nil)", got, err, wantCodex)
	}

	// Reject invalid profile names (path traversal, punctuation, empty, too long).
	for _, bad := range []string{"", "..", "../pi", "a/b", "-dash", "_under", "bad space", "a:b", strings.Repeat("a", 49)} {
		if err := ValidateProfileName(bad); err == nil {
			t.Fatalf("expected ValidateProfileName(%q) to fail", bad)
		}
		if bad != "" {
			if _, err := ProfileAuthDir(bad); err == nil {
				t.Fatalf("expected ProfileAuthDir(%q) to fail", bad)
			}
		}
	}

	// AuthSpec parsing.
	if spec, err := ParseAuthSpec("codex"); err != nil || spec.Profile != "codex" || spec.EnvVar != "" {
		t.Fatalf("ParseAuthSpec(codex) = (%+v, %v)", spec, err)
	}
	if spec, err := ParseAuthSpec("codex:CODEX_HOME"); err != nil || spec.Profile != "codex" || spec.EnvVar != "CODEX_HOME" {
		t.Fatalf("ParseAuthSpec(codex:CODEX_HOME) = (%+v, %v)", spec, err)
	}
	for _, badSpec := range []string{"", "codex:", ":CODEX_HOME", "../evil:OK", "codex:1BAD", "codex:BAD-NAME", "codex:A;B", "codex:A:B"} {
		if _, err := ParseAuthSpec(badSpec); err == nil {
			t.Fatalf("expected ParseAuthSpec(%q) to fail", badSpec)
		}
	}
}

func TestPutFilePackCustomProfileAndRejectSymlinks(t *testing.T) {
	profDir := filepath.Join(t.TempDir(), "custom-prof")
	srcDir := t.TempDir()

	srcToken := filepath.Join(srcDir, "token.json")
	if err := os.WriteFile(srcToken, []byte(`{"token":"secret-tok"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	srcEnv := filepath.Join(srcDir, "my.env")
	if err := os.WriteFile(srcEnv, []byte("API_TOKEN=secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if rel, err := PutFile(profDir, srcToken, ""); err != nil || rel != "token.json" {
		t.Fatalf("PutFile token.json: rel=%q err=%v", rel, err)
	}
	if rel, err := PutFile(profDir, srcEnv, ".env"); err != nil || rel != ".env" {
		t.Fatalf("PutFile .env: rel=%q err=%v", rel, err)
	}
	if rel, err := PutBytes(profDir, "nested/key.pem", []byte("PEM-DATA")); err != nil || rel != "nested/key.pem" {
		t.Fatalf("PutBytes nested/key.pem: rel=%q err=%v", rel, err)
	}

	// Verify strict permissions on disk (0700 dirs, 0600 files).
	for _, d := range []string{profDir, filepath.Join(profDir, "nested")} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatalf("stat %s: %v", d, err)
		}
		if got := fi.Mode().Perm(); got != 0o700 {
			t.Fatalf("dir %s perm = %04o, want 0700", d, got)
		}
	}
	for _, f := range []string{"token.json", ".env", "nested/key.pem"} {
		fi, err := os.Stat(filepath.Join(profDir, f))
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("file %s perm = %04o, want 0600", f, got)
		}
	}

	// Reject traversal destinations in PutBytes.
	for _, badDest := range []string{"", ".", "..", "../escape", "/etc/passwd", "a/../b", `a\b`} {
		if _, err := PutBytes(profDir, badDest, []byte("x")); err == nil {
			t.Fatalf("expected PutBytes(%q) to fail", badDest)
		}
	}

	// StatusForProfile lists all files in custom profile.
	st, err := StatusForProfile("custom", profDir)
	if err != nil {
		t.Fatalf("StatusForProfile: %v", err)
	}
	wantFiles := []string{".env", "nested/key.pem", "token.json"}
	if strings.Join(st.Files, ",") != strings.Join(wantFiles, ",") {
		t.Fatalf("status files = %v, want %v", st.Files, wantFiles)
	}

	// PackProfileTarInMemory packs regular files (0600) and controlled subdirs (0700).
	tarBytes, err := PackProfileTarInMemory("custom", profDir)
	if err != nil {
		t.Fatalf("PackProfileTarInMemory: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	gotFiles := map[string]string{}
	gotDirs := map[string]int64{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			gotDirs[hdr.Name] = hdr.Mode
			if hdr.Mode != 0o700 {
				t.Fatalf("dir %s mode = %04o, want 0700", hdr.Name, hdr.Mode)
			}
			continue
		}
		if hdr.Mode != 0o600 {
			t.Fatalf("file %s mode = %04o, want 0600", hdr.Name, hdr.Mode)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		gotFiles[hdr.Name] = string(body)
	}
	if gotDirs["nested/"] != 0o700 {
		t.Fatalf("expected nested/ dir entry with 0700, got %v", gotDirs)
	}
	if gotFiles["token.json"] != `{"token":"secret-tok"}` || gotFiles[".env"] != "API_TOKEN=secret\n" || gotFiles["nested/key.pem"] != "PEM-DATA" {
		t.Fatalf("unexpected packed files: %+v", gotFiles)
	}

	// Symlink inside custom profile must be rejected (both top-level and nested).
	outside := filepath.Join(srcDir, "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(profDir, "nested", "leak")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := PackProfileTarInMemory("custom", profDir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got err=%v", err)
	}
	_ = os.Remove(linkPath)

	// Symlinked profile root dir must also be rejected.
	linkDir := filepath.Join(t.TempDir(), "linked-prof")
	if err := os.Symlink(profDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := PackProfileTarInMemory("custom", linkDir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink profile dir rejection, got err=%v", err)
	}

	// ClearProfile removes the entire custom profile directory.
	if err := ClearProfile("custom", profDir); err != nil {
		t.Fatalf("ClearProfile: %v", err)
	}
	if _, err := os.Stat(profDir); !os.IsNotExist(err) {
		t.Fatalf("expected custom profile dir removed, stat err=%v", err)
	}
}

func TestBuildGuestExecScriptBehaviorAndSecurity(t *testing.T) {
	// 1. Validate error cases.
	if _, err := BuildGuestExecScript(GuestExecOptions{}); err == nil {
		t.Fatal("expected error for empty command")
	}
	if _, err := BuildGuestExecScript(GuestExecOptions{Command: []string{"true"}, InjectAuth: true, Profile: "../bad"}); err == nil {
		t.Fatal("expected error for invalid profile")
	}
	if _, err := BuildGuestExecScript(GuestExecOptions{Command: []string{"true"}, InjectAuth: true, Profile: "codex", EnvVar: "BAD-VAR"}); err == nil {
		t.Fatal("expected error for invalid env var")
	}

	// 2. Assert script checks tmpfs/ramfs, does NOT include swapon check, uses trap, and quotes args safely.
	script, err := BuildGuestExecScript(GuestExecOptions{
		Command:    []string{"sh", "-c", "printf '%s' \"$1\"", "--", "a'b $(touch /tmp/should_not_exist) `id`; echo hi"},
		Profile:    "pi",
		InjectAuth: true,
	})
	if err != nil {
		t.Fatalf("BuildGuestExecScript(pi): %v", err)
	}
	for _, want := range []string{
		"stat -f -c %T",
		"tmpfs|ramfs",
		`AUTH_DIR="$RUN_ROOT/overstand/auth-pi-$$"`,
		`trap 'rm -rf "$AUTH_DIR"' EXIT INT TERM HUP`,
		`export PI_CODING_AGENT_DIR="$AUTH_DIR"`,
		`export OVERSTAND_AUTH_DIR="$AUTH_DIR"`,
		"</dev/null",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected script to contain %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "swapon") {
		t.Fatalf("guest exec script must NOT include swapon check:\n%s", script)
	}

	// 3. Find writable tmpfs and run end-to-end shell tests.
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
	runRoot, err := os.MkdirTemp(tmpfsBase, "overstand-exec-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runRoot)

	profDir := filepath.Join(t.TempDir(), "codex-prof")
	if _, err := PutBytes(profDir, "auth.json", []byte(`{"token":"abc"}`)); err != nil {
		t.Fatal(err)
	}
	tarBytes, err := PackProfileTarInMemory("codex", profDir)
	if err != nil {
		t.Fatal(err)
	}

	// 3a. Custom profile with custom ENV_VAR, shell-escaped metacharacters, and non-zero exit code + trap cleanup.
	workDir := t.TempDir()
	evilArg := "hello 'world' $(echo pwn) `echo pwn`; echo pwn"
	customScript, err := BuildGuestExecScript(GuestExecOptions{
		Command: []string{
			"sh", "-c",
			`printf 'CODEX=%s\nDEFAULT=%s\nPI=%s\nPWD=%s\nARG=%s\nCONTENT=%s\n' "${CODEX_HOME:-}" "${OVERSTAND_AUTH_DIR:-}" "${PI_CODING_AGENT_DIR:-}" "$(pwd)" "$1" "$(cat "$CODEX_HOME/auth.json")"; exit 42`,
			"--",
			evilArg,
		},
		Profile:         "codex",
		EnvVar:          "CODEX_HOME",
		InjectAuth:      true,
		RunRoot:         runRoot,
		WorkDir:         workDir,
		WorkDirExplicit: true,
	})
	if err != nil {
		t.Fatalf("BuildGuestExecScript(custom): %v", err)
	}

	cmd := exec.Command("sh", "-c", customScript)
	cmd.Stdin = bytes.NewReader(tarBytes)
	out, err := cmd.CombinedOutput()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 42 {
		t.Fatalf("expected exit code 42, got err=%v\noutput:\n%s", err, string(out))
	}
	outStr := string(out)
	var codexDir string
	for _, line := range strings.Split(outStr, "\n") {
		if strings.HasPrefix(line, "CODEX=") {
			codexDir = strings.TrimPrefix(line, "CODEX=")
		}
	}
	if !strings.HasPrefix(codexDir, filepath.Join(runRoot, "overstand", "auth-codex-")) {
		t.Fatalf("unexpected CODEX_HOME=%q\noutput:\n%s", codexDir, outStr)
	}
	if !strings.Contains(outStr, "DEFAULT=\n") || !strings.Contains(outStr, "PI=\n") {
		t.Fatalf("expected only explicit CODEX_HOME to be exported, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "PWD="+workDir+"\n") {
		t.Fatalf("expected PWD=%s, got:\n%s", workDir, outStr)
	}
	if !strings.Contains(outStr, "ARG="+evilArg+"\n") {
		t.Fatalf("shell metacharacters were not preserved verbatim:\n%s", outStr)
	}
	if !strings.Contains(outStr, `CONTENT={"token":"abc"}`) {
		t.Fatalf("missing extracted auth.json content:\n%s", outStr)
	}
	if _, statErr := os.Stat(codexDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected trap to wipe %s even on exit 42, stat err=%v", codexDir, statErr)
	}

	// 3b. Without InjectAuth, stdin passes through cleanly to the command.
	plainScript, err := BuildGuestExecScript(GuestExecOptions{
		Command:    []string{"cat"},
		InjectAuth: false,
		WorkDir:    workDir,
	})
	if err != nil {
		t.Fatalf("BuildGuestExecScript(plain): %v", err)
	}
	plainCmd := exec.Command("sh", "-c", plainScript)
	plainCmd.Stdin = strings.NewReader("stdin-passthrough-ok\n")
	plainOut, err := plainCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("plain exec failed: %v\n%s", err, string(plainOut))
	}
	if string(plainOut) != "stdin-passthrough-ok\n" {
		t.Fatalf("plain stdin passthrough = %q, want %q", string(plainOut), "stdin-passthrough-ok\n")
	}
}
