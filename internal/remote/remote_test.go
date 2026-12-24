package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

func TestConfigAndTargetResolution(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	// Missing config returns empty host cleanly.
	tgt, err := ResolveTarget(cfgPath)
	if err != nil {
		t.Fatalf("ResolveTarget empty: %v", err)
	}
	if tgt != nil {
		t.Fatalf("expected nil target when unconfigured, got %+v", tgt)
	}

	// Persist remote host and verify resolution.
	if err := SaveConfig(cfgPath, &Config{
		RemoteHost: "ssh://dev@kvm-box",
		RemoteBin:  "/usr/local/bin/overstand",
	}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	t.Setenv("OVERSTAND_HOST", "")
	t.Setenv("OVERSTAND_REMOTE_BIN", "")
	tgt, err = ResolveTarget(cfgPath)
	if err != nil {
		t.Fatalf("ResolveTarget saved: %v", err)
	}
	if tgt == nil || tgt.Host != "dev@kvm-box" || tgt.RemoteBin != "/usr/local/bin/overstand" || tgt.ClientID == "" {
		t.Fatalf("unexpected target: %+v", tgt)
	}

	// OVERSTAND_HOST=local overrides persistent config.
	t.Setenv("OVERSTAND_HOST", "local")
	tgtLocal, err := ResolveTarget(cfgPath)
	if err != nil {
		t.Fatalf("ResolveTarget local override: %v", err)
	}
	if tgtLocal != nil {
		t.Fatalf("expected nil target for OVERSTAND_HOST=local, got %+v", tgtLocal)
	}

	// OVERSTAND_HOST overrides host directly.
	t.Setenv("OVERSTAND_HOST", "root@other-server")
	tgtEnv, err := ResolveTarget(cfgPath)
	if err != nil {
		t.Fatalf("ResolveTarget env override: %v", err)
	}
	if tgtEnv == nil || tgtEnv.Host != "root@other-server" {
		t.Fatalf("expected root@other-server, got %+v", tgtEnv)
	}
}

func TestNormalizeClientSessionAndCommandQuoting(t *testing.T) {
	// Native session env var passes through cleanly.
	got := NormalizeClientSession(sandbox.SessionContext{
		SessionKey: "PI_SESSION_ID=sess-123",
	}, "cid1")
	if got != "PI_SESSION_ID=sess-123" {
		t.Fatalf("unexpected normalized native session: %q", got)
	}

	// Existing OVERSTAND_SESSION does not double-prefix.
	got = NormalizeClientSession(sandbox.SessionContext{
		SessionKey: "OVERSTAND_SESSION=custom-42",
	}, "cid1")
	if got != "custom-42" {
		t.Fatalf("unexpected normalized OVERSTAND_SESSION: %q", got)
	}

	// Fallback to non-transient local process anchor.
	got = NormalizeClientSession(sandbox.SessionContext{
		Ancestors: []sandbox.ProcessAnchor{
			{PID: 500, StartTime: 100, Comm: "bash"},
			{PID: 420, StartTime: 90, Comm: "pi"},
		},
	}, "abc123")
	if got != "client:abc123:420:90" {
		t.Fatalf("unexpected ancestor session: %q", got)
	}

	cmd := BuildRemoteCommand("overstand", map[string]string{
		"OVERSTAND_SESSION": "pi's session",
	}, []string{"up", "--work-dir", "none"})
	if !strings.Contains(cmd, `env "PATH=$PATH:$HOME/.local/bin:/usr/local/bin" 'OVERSTAND_SESSION=pi'\''s session' 'overstand' 'up' '--work-dir' 'none'`) {
		t.Fatalf("unexpected remote command: %s", cmd)
	}

	// ForwardEnv includes OVERSTAND_CLIENT_ID when valid.
	fenv := ForwardEnv("client_42")
	if fenv["OVERSTAND_CLIENT_ID"] != "client_42" {
		t.Fatalf("expected OVERSTAND_CLIENT_ID=client_42, got %+v", fenv)
	}
}

func TestBuildRemoteCommandDiscoversLocalBinAndExpandsTilde(t *testing.T) {
	fakeHome := t.TempDir()
	localBin := filepath.Join(fakeHome, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(localBin, "overstand")
	if err := os.WriteFile(fakeExe, []byte("#!/bin/sh\necho \"RAN:$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Bare "overstand" (no --bin) discovers ~/.local/bin/overstand even when PATH lacks ~/.local/bin.
	cmdStr := BuildRemoteCommand("overstand", map[string]string{"OVERSTAND_CLIENT_ID": "c1"}, []string{"version"})
	sh := exec.Command("sh", "-c", cmdStr)
	sh.Env = []string{"HOME=" + fakeHome, "PATH=/usr/bin:/bin"}
	out, err := sh.CombinedOutput()
	if err != nil {
		t.Fatalf("auto-discover ~/.local/bin failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "RAN:version" {
		t.Fatalf("unexpected output: %q", string(out))
	}

	// 2. Explicit "~/..." expands $HOME properly instead of failing inside single quotes.
	cmdTilde := BuildRemoteCommand("~/.local/bin/overstand", nil, []string{"doctor"})
	sh2 := exec.Command("sh", "-c", cmdTilde)
	sh2.Env = []string{"HOME=" + fakeHome, "PATH=/usr/bin:/bin"}
	out2, err := sh2.CombinedOutput()
	if err != nil {
		t.Fatalf("tilde remoteBin failed: %v\n%s", err, string(out2))
	}
	if strings.TrimSpace(string(out2)) != "RAN:doctor" {
		t.Fatalf("unexpected tilde output: %q", string(out2))
	}
}

func TestCleanClientStateWithMockSSH(t *testing.T) {
	tmp := t.TempDir()
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := `#!/usr/bin/env python3
import json, sys
remote_cmd = sys.argv[-1]
assert "clean-client" in remote_cmd and "cid-99" in remote_cmd, remote_cmd
print(json.dumps({
    "client_id": "cid-99",
    "dry_run": "--dry-run" in remote_cmd,
    "sandboxes": ["app-123"],
    "workspace_slots": ["app-abcdef123456"]
}))
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	rep, err := CleanClientState(context.Background(), Target{
		Host:      "dev@server",
		RemoteBin: "overstand",
		ClientID:  "cid-99",
	}, true)
	if err != nil {
		t.Fatalf("CleanClientState: %v", err)
	}
	if !rep.DryRun || rep.ClientID != "cid-99" || len(rep.Sandboxes) != 1 || len(rep.WorkspaceSlots) != 1 {
		t.Fatalf("unexpected CleanClientState report: %+v", rep)
	}
}

func TestDialBridgeAndDoctorRemoteWithMockSSH(t *testing.T) {
	tmp := t.TempDir()
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := `#!/usr/bin/env python3
import json, sys

args = sys.argv[1:]
# Last arg is the remote command string.
remote_cmd = args[-1]
if "doctor" in remote_cmd:
    rep = {
        "ok": True,
        "checks": [
            {"id": "kvm", "name": "KVM acceleration (/dev/kvm)", "status": "pass", "detail": "/dev/kvm ok"}
        ],
        "templates": [{"name": "pi", "default_cpus": 4, "default_mem_mib": 4096}]
    }
    print(json.dumps(rep))
    sys.exit(0)
if "dial" in remote_cmd:
    data = sys.stdin.read()
    sys.stdout.write("BRIDGED:" + remote_cmd + "|" + data)
    sys.stdout.flush()
    sys.exit(0)
sys.stderr.write("unexpected cmd: " + remote_cmd + "\n")
sys.exit(1)
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	target := Target{Host: "dev@server", RemoteBin: "overstand", ClientID: "testcid"}

	// 1. Verify DialBridge streams stdin/stdout and forwards OVERSTAND_SESSION.
	var outBuf, errBuf bytes.Buffer
	err := DialBridge(
		ctx,
		target,
		map[string]string{"OVERSTAND_SESSION": "PI_SESSION_ID=s1"},
		[]string{"overstand", "--port", "2222"},
		strings.NewReader("SSH-2.0-Client\n"),
		&outBuf,
		&errBuf,
	)
	if err != nil {
		t.Fatalf("DialBridge failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "OVERSTAND_SESSION=PI_SESSION_ID=s1") || !strings.Contains(outBuf.String(), "|SSH-2.0-Client\n") {
		t.Fatalf("unexpected DialBridge output: %q", outBuf.String())
	}

	// 2. Verify DoctorRemote aggregates local SSH + remote doctor --json.
	mgr := &sandbox.Manager{
		StateRoot:     filepath.Join(tmp, "state"),
		SocketRoot:    filepath.Join(tmp, "run"),
		SSHConfigPath: filepath.Join(tmp, "ssh_config"),
	}
	rep := DoctorRemote(ctx, mgr, target, "")
	if !rep.OK {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("expected DoctorRemote OK, got:\n%s", string(raw))
	}
	foundRemoteKVM := false
	for _, c := range rep.Checks {
		if c.ID == "remote-kvm" && c.Status == "pass" {
			foundRemoteKVM = true
		}
	}
	if !foundRemoteKVM {
		t.Fatalf("expected remote-kvm check in report: %+v", rep.Checks)
	}
	if len(rep.Templates) != 1 || rep.Templates[0].Name != "pi" {
		t.Fatalf("expected remote templates forwarded, got %+v", rep.Templates)
	}
}

func TestRunCommandPassesDashNWhenStdinNil(t *testing.T) {
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "ssh_args.txt")
	mockSSH := filepath.Join(dir, "mock-ssh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsLog + "\n"
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	// Stdin == nil must pass -n so ssh never consumes caller stdin in pipelines/heredocs.
	if err := RunCommand(context.Background(), ExecOptions{
		Target: Target{Host: "dev@kvm-box", RemoteBin: "overstand"},
		Args:   []string{"list"},
	}); err != nil {
		t.Fatalf("RunCommand(Stdin=nil): %v", err)
	}
	raw, _ := os.ReadFile(argsLog)
	if !strings.Contains(string(raw), "\n-n\n") && !strings.HasPrefix(string(raw), "-n\n") {
		t.Fatalf("expected -n flag when Stdin is nil, got:\n%s", string(raw))
	}

	// Stdin != nil (e.g. DialBridge) must NOT pass -n.
	if err := RunCommand(context.Background(), ExecOptions{
		Target: Target{Host: "dev@kvm-box", RemoteBin: "overstand"},
		Args:   []string{"dial", "overstand"},
		Stdin:  strings.NewReader("CONNECT"),
	}); err != nil {
		t.Fatalf("RunCommand(Stdin!=nil): %v", err)
	}
	raw2, _ := os.ReadFile(argsLog)
	if strings.Contains(string(raw2), "\n-n\n") || strings.HasPrefix(string(raw2), "-n\n") {
		t.Fatalf("expected no -n flag when Stdin is provided, got:\n%s", string(raw2))
	}
}
