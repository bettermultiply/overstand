package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bettermultiply/overstand/internal/agentauth"
	"github.com/bettermultiply/overstand/internal/remote"
)

func TestAuthCLIMultiProfilePutStatusClear(t *testing.T) {
	xdg := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("OVERSTAND_AGENT_AUTH_DIR", "")

	srcDir := t.TempDir()
	tokFile := filepath.Join(srcDir, "token.json")
	if err := os.WriteFile(tokFile, []byte(`{"token":"super-secret"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Reject invalid profile name (path traversal).
	var out, errBuf bytes.Buffer
	if err := runAuthWithIO([]string{"put", "--profile", "../escape", tokFile}, strings.NewReader(""), &out, &errBuf); err == nil {
		t.Fatal("expected invalid profile name '../escape' to fail")
	}
	if err := runAuthWithIO([]string{"status", "--profile", "bad/name"}, strings.NewReader(""), &out, &errBuf); err == nil {
		t.Fatal("expected invalid profile name 'bad/name' to fail")
	}

	// Put file and put from stdin into custom profile "codex".
	out.Reset()
	if err := runAuthWithIO([]string{"put", "--profile", "codex", tokFile, "--as", "auth.json"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("auth put file: %v", err)
	}
	out.Reset()
	if err := runAuthWithIO([]string{"put", "--profile", "codex", "-", "--as", ".env"}, strings.NewReader("OPENAI_API_KEY=sk-test\n"), &out, &errBuf); err != nil {
		t.Fatalf("auth put stdin: %v", err)
	}

	// Verify status --profile codex --json.
	out.Reset()
	if err := runAuthWithIO([]string{"status", "--profile", "codex", "--json"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("auth status --json: %v", err)
	}
	var st agentauth.AuthStatus
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("decode status json: %v\nraw:\n%s", err, out.String())
	}
	if st.Profile != "codex" || !st.Exists {
		t.Fatalf("unexpected status: %+v", st)
	}
	if !reflect.DeepEqual(st.Files, []string{".env", "auth.json"}) {
		t.Fatalf("files = %v, want [.env auth.json]", st.Files)
	}
	if strings.Contains(out.String(), "super-secret") || strings.Contains(out.String(), "sk-test") {
		t.Fatalf("status output leaked secrets:\n%s", out.String())
	}

	// Default pi profile remains unaffected.
	out.Reset()
	if err := runAuthWithIO([]string{"status", "--json"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("auth status default pi: %v", err)
	}
	var piSt agentauth.AuthStatus
	if err := json.Unmarshal(out.Bytes(), &piSt); err != nil {
		t.Fatal(err)
	}
	if piSt.Profile != "pi" || piSt.Exists {
		t.Fatalf("expected default pi profile untouched, got %+v", piSt)
	}

	// Clear custom profile.
	out.Reset()
	if err := runAuthWithIO([]string{"clear", "--profile", "codex"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("auth clear --profile codex: %v", err)
	}
	if _, err := os.Stat(st.Dir); !os.IsNotExist(err) {
		t.Fatalf("expected cleared profile dir %s to be removed, err=%v", st.Dir, err)
	}
}

func TestParseExecArgs(t *testing.T) {
	cfg := &remote.Config{
		Hosts: map[string]remote.HostConfig{
			"lab": {Host: "dev@kvm-lab"},
		},
	}

	// Full flags with `--` separator; guest flags after `--` are never swallowed.
	opts, help, err := parseExecArgs(cfg, []string{
		"--name", "dev-sb",
		"-H", "lab",
		"--auth", "codex:CODEX_HOME",
		"--work-dir", "/workspace/sub",
		"--",
		"codex", "--model", "o3", "-H", "guest-arg",
	})
	if err != nil || help {
		t.Fatalf("parseExecArgs: opts=%+v help=%v err=%v", opts, help, err)
	}
	if opts.name != "dev-sb" || !opts.explicitRemote || opts.remoteSelector != "lab" ||
		opts.authRaw != "codex:CODEX_HOME" || opts.workDir != "/workspace/sub" || !opts.workDirExplicit {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	wantCmd := []string{"codex", "--model", "o3", "-H", "guest-arg"}
	if !reflect.DeepEqual(opts.command, wantCmd) {
		t.Fatalf("command = %v, want %v", opts.command, wantCmd)
	}

	// Bare `-R` followed by a command (not a configured alias) does NOT swallow the command.
	opts2, _, err := parseExecArgs(cfg, []string{"-R", "uname", "-a"})
	if err != nil {
		t.Fatalf("parseExecArgs(-R uname -a): %v", err)
	}
	if !opts2.explicitRemote || opts2.remoteSelector != "" || !reflect.DeepEqual(opts2.command, []string{"uname", "-a"}) {
		t.Fatalf("unexpected opts2: %+v", opts2)
	}

	// `-R lab` consumes configured alias `lab`.
	opts3, _, err := parseExecArgs(cfg, []string{"-R", "lab", "--", "ls", "-la"})
	if err != nil {
		t.Fatalf("parseExecArgs(-R lab): %v", err)
	}
	if !opts3.explicitRemote || opts3.remoteSelector != "lab" || !reflect.DeepEqual(opts3.command, []string{"ls", "-la"}) {
		t.Fatalf("unexpected opts3: %+v", opts3)
	}

	// Help flag before `--` returns help=true; `--help` after `--` belongs to guest command.
	if _, h, err := parseExecArgs(cfg, []string{"--help"}); err != nil || !h {
		t.Fatalf("expected help=true for --help, got h=%v err=%v", h, err)
	}
	if o, h, err := parseExecArgs(cfg, []string{"--", "git", "--help"}); err != nil || h || !reflect.DeepEqual(o.command, []string{"git", "--help"}) {
		t.Fatalf("expected guest --help preserved, got o=%+v h=%v err=%v", o, h, err)
	}

	// Error cases.
	for _, bad := range [][]string{
		{},
		{"--auth", "pi"},
		{"--local", "-R", "lab", "--", "true"},
		{"-R", "lab", "-H", "other", "--", "true"},
		{"--unknown-flag", "--", "true"},
		{"--auth", "", "--", "true"},
	} {
		if _, _, err := parseExecArgs(cfg, bad); err == nil {
			t.Fatalf("expected parseExecArgs(%v) to fail", bad)
		}
	}
}

func TestExecNeverForwardedByMaybeForwardRemote(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &remote.Config{ClientID: "cid-local"}
	if err := cfg.AddOrUpdateHost("srv", "dev@kvm-srv", "overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_CONFIG", cfgPath)

	handled, err := maybeForwardRemote(context.Background(), "exec", []string{"--auth", "codex", "--", "env"})
	if handled || err != nil {
		t.Fatalf("overstand exec must NEVER be forwarded via maybeForwardRemote (credentials stay local); handled=%v err=%v", handled, err)
	}
}

func TestExecHelpAndEndToEndMockSSHStreamingInjection(t *testing.T) {
	// Verify help returns flag.ErrHelp cleanly.
	var helpOut bytes.Buffer
	if err := runExecWithIO(context.Background(), []string{"--help"}, strings.NewReader(""), &helpOut, &helpOut); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp from exec --help, got %v", err)
	}
	if !strings.Contains(helpOut.String(), "--auth <profile>[:<ENV_VAR>]") {
		t.Fatalf("exec help missing --auth usage:\n%s", helpOut.String())
	}

	// Find a writable tmpfs directory on the test host so mock SSH can run the real guest script end-to-end.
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
	tmpfsRunRoot, err := os.MkdirTemp(tmpfsBase, "overstand-mock-run-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpfsRunRoot)

	tmp := t.TempDir()
	xdg := filepath.Join(tmp, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("OVERSTAND_AGENT_AUTH_DIR", "")
	t.Setenv("OVERSTAND_HOST", "")
	t.Setenv("OVERSTAND_INSTANCE", "")
	t.Setenv("OVERSTAND_CONFIG", filepath.Join(tmp, "config.json"))
	t.Setenv("OVERSTAND_HOME", filepath.Join(tmp, "state"))

	// Create custom profile "myapi" and default "pi" profile.
	myapiDir, err := agentauth.ProfileAuthDir("myapi")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentauth.PutBytes(myapiDir, "token.json", []byte(`{"api_key":"live-secret-999"}`)); err != nil {
		t.Fatal(err)
	}
	piDir, err := agentauth.ProfileAuthDir("pi")
	if err != nil {
		t.Fatal(err)
	}
	if err := agentauth.SetProviderAPIKey(piDir, "anthropic", "sk-ant-mock-123"); err != nil {
		t.Fatal(err)
	}

	// Mock SSH captures target host, env overrides, and executes the guest script locally with
	// RUN_ROOT redirected to tmpfsRunRoot (preserving stdin tar streaming, stdout, stderr, and exit code).
	metaLog := filepath.Join(tmp, "ssh-meta.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	pyScript := fmt.Sprintf(`#!/usr/bin/env python3
import os, subprocess, sys

args = sys.argv[1:]
assert len(args) == 3 and args[0] == "-T", f"unexpected ssh args: {args}"
host, script = args[1], args[2]
with open(%q, "a") as f:
    f.write(f"HOST={host} OVERSTAND_HOST={os.environ.get('OVERSTAND_HOST','')} OVERSTAND_INSTANCE={os.environ.get('OVERSTAND_INSTANCE','')}\n")

patched = script.replace("RUN_ROOT='/run'", "RUN_ROOT=%q")
proc = subprocess.run(["sh", "-c", patched], stdin=sys.stdin.buffer)
sys.exit(proc.returncode)
`, metaLog, "'"+tmpfsRunRoot+"'")
	if err := os.WriteFile(mockSSH, []byte(pyScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	workDir := t.TempDir()

	// 1. Custom profile default export (OVERSTAND_AUTH_DIR) + 0600 mode check + trap cleanup + stdout/stderr/exit code.
	var stdout, stderr bytes.Buffer
	err = runExecWithIO(
		context.Background(),
		[]string{
			"--local",
			"--name", "sandbox-a",
			"--auth", "myapi",
			"--work-dir", workDir,
			"--",
			"sh", "-c",
			`echo "DIR=$OVERSTAND_AUTH_DIR"; echo "PERM=$(stat -c %a "$OVERSTAND_AUTH_DIR/token.json")"; echo "BODY=$(cat "$OVERSTAND_AUTH_DIR/token.json")"; echo "STDIN=$(cat)"; echo "err-msg" >&2; exit 7`,
		},
		strings.NewReader("should-not-reach-cmd"),
		&stdout,
		&stderr,
	)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Fatalf("expected exit code 7, got err=%v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	outStr := stdout.String()
	if !strings.Contains(outStr, "PERM=600\n") || !strings.Contains(outStr, `BODY={"api_key":"live-secret-999"}`) || !strings.Contains(outStr, "STDIN=\n") {
		t.Fatalf("unexpected stdout:\n%s", outStr)
	}
	if strings.TrimSpace(stderr.String()) != "err-msg" {
		t.Fatalf("stderr = %q, want 'err-msg'", stderr.String())
	}
	var injectedDir string
	for _, line := range strings.Split(outStr, "\n") {
		if strings.HasPrefix(line, "DIR=") {
			injectedDir = strings.TrimPrefix(line, "DIR=")
		}
	}
	if injectedDir == "" {
		t.Fatalf("missing DIR= in output:\n%s", outStr)
	}
	if _, statErr := os.Stat(injectedDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected tmpfs dir %s to be wiped on exit, stat err=%v", injectedDir, statErr)
	}

	// 2. Default `pi` profile exports both PI_CODING_AGENT_DIR and OVERSTAND_AUTH_DIR.
	stdout.Reset()
	stderr.Reset()
	err = runExecWithIO(
		context.Background(),
		[]string{
			"--auth", "pi",
			"--work-dir", workDir,
			"--",
			"sh", "-c",
			`test "$PI_CODING_AGENT_DIR" = "$OVERSTAND_AUTH_DIR" && grep -q sk-ant-mock-123 "$PI_CODING_AGENT_DIR/auth.json" && echo "PI_OK"`,
		},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("exec --auth pi failed: %v\nstderr:\n%s", err, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "PI_OK" {
		t.Fatalf("stdout = %q, want PI_OK", stdout.String())
	}

	// 3. Custom `<profile>:<ENV_VAR>` exports custom variable.
	stdout.Reset()
	stderr.Reset()
	err = runExecWithIO(
		context.Background(),
		[]string{
			"--auth", "myapi:MY_CUSTOM_AUTH",
			"--work-dir", workDir,
			"--",
			"sh", "-c",
			`printf 'CUSTOM=%s DEFAULT=%s\n' "${MY_CUSTOM_AUTH:-}" "${OVERSTAND_AUTH_DIR:-}"`,
		},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("exec --auth myapi:MY_CUSTOM_AUTH failed: %v\nstderr:\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CUSTOM="+filepath.Join(tmpfsRunRoot, "overstand", "auth-myapi-")) || !strings.Contains(stdout.String(), "DEFAULT=\n") {
		t.Fatalf("unexpected custom env output: %q", stdout.String())
	}

	// 4. Without --auth, stdin passes through cleanly to guest command.
	stdout.Reset()
	stderr.Reset()
	err = runExecWithIO(
		context.Background(),
		[]string{"--work-dir", workDir, "--", "cat"},
		strings.NewReader("hello-from-stdin\n"),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("exec without --auth failed: %v\nstderr:\n%s", err, stderr.String())
	}
	if stdout.String() != "hello-from-stdin\n" {
		t.Fatalf("stdin passthrough = %q, want 'hello-from-stdin\\n'", stdout.String())
	}

	metaRaw, err := os.ReadFile(metaLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(metaRaw), "HOST=sandbox-a.overstand OVERSTAND_HOST=local OVERSTAND_INSTANCE=sandbox-a") {
		t.Fatalf("unexpected ssh routing meta log:\n%s", string(metaRaw))
	}
}

func TestExecRemoteHostStrictCwdRoutingAndFailClosed(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	stateRoot := filepath.Join(tmp, "state")
	cfg := &remote.Config{ClientID: "cid-exec"}
	if err := cfg.AddOrUpdateHost("lab", "dev@kvm-lab", "overstand", false); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	repoA := filepath.Join(tmp, "repoA")
	repoB := filepath.Join(tmp, "repoB")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := remote.UpsertSessionRoute(stateRoot, remote.SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@kvm-lab",
		ClientID:       "cid-exec",
		RemoteInstance: "repoA-11111111",
		LocalWorkDir:   repoA,
	}); err != nil {
		t.Fatal(err)
	}

	sshLog := filepath.Join(tmp, "ssh.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	if err := os.WriteFile(mockSSH, []byte(fmt.Sprintf(`#!/usr/bin/env python3
import os, sys
with open(%q, "a") as f:
    f.write(f"HOST={sys.argv[2]} OVERSTAND_HOST={os.environ.get('OVERSTAND_HOST','')} OVERSTAND_INSTANCE={os.environ.get('OVERSTAND_INSTANCE','')}\n")
`, sshLog)), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_HOST", "")
	t.Setenv("OVERSTAND_INSTANCE", "")

	origCwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origCwd) }()

	// Inside repoB (unbound): `-H lab` MUST fail closed and never cross-route to repoA!
	if err := os.Chdir(repoB); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if err := runExecWithIO(context.Background(), []string{"-H", "lab", "--", "echo", "hi"}, strings.NewReader(""), &out, &errBuf); err == nil {
		t.Fatal("expected -H lab from unbound repoB to fail closed")
	}
	if _, statErr := os.Stat(sshLog); !os.IsNotExist(statErr) {
		t.Fatal("fail-closed routing must not invoke ssh")
	}

	// Inside repoA (bound): `-H lab` resolves repoA-11111111 cleanly.
	if err := os.Chdir(repoA); err != nil {
		t.Fatal(err)
	}
	if err := runExecWithIO(context.Background(), []string{"-H", "lab", "--", "echo", "hi"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("exec -H lab from bound repoA failed: %v", err)
	}
	// Explicit `--name` works from repoB too.
	if err := os.Chdir(repoB); err != nil {
		t.Fatal(err)
	}
	if err := runExecWithIO(context.Background(), []string{"-H", "lab", "--name", "manual-sb", "--", "echo", "hi"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("exec -H lab --name manual-sb failed: %v", err)
	}

	raw, err := os.ReadFile(sshLog)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 ssh calls, got %d:\n%s", len(lines), string(raw))
	}
	if lines[0] != "HOST=repoA-11111111.overstand OVERSTAND_HOST=lab OVERSTAND_INSTANCE=repoA-11111111" {
		t.Fatalf("line 0 = %q", lines[0])
	}
	if lines[1] != "HOST=manual-sb.overstand OVERSTAND_HOST=lab OVERSTAND_INSTANCE=manual-sb" {
		t.Fatalf("line 1 = %q", lines[1])
	}
}
