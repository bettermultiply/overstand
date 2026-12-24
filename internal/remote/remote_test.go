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

func TestMultiHostConfigAndLocalByDefault(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	t.Setenv("OVERSTAND_HOST", "")
	t.Setenv("OVERSTAND_REMOTE_BIN", "")

	// 1. Legacy single-host config migrates to alias "default" WITHOUT hijacking DefaultHost.
	legacyJSON := `{"remote_host":"ssh://dev@kvm-box","remote_bin":"/usr/local/bin/overstand","client_id":"cid-legacy"}`
	if err := os.WriteFile(cfgPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig legacy: %v", err)
	}
	if cfg.DefaultHost != "" || cfg.PrimaryAlias != "default" || cfg.Hosts["default"].Host != "dev@kvm-box" {
		t.Fatalf("unexpected migrated config: %+v", cfg)
	}

	// Default top-level target must remain nil (local!) when DefaultHost is empty.
	defTgt, err := ResolveEnvOrDefaultTarget(cfgPath, true)
	if err != nil {
		t.Fatalf("ResolveEnvOrDefaultTarget: %v", err)
	}
	if defTgt != nil {
		t.Fatalf("expected nil default target (local-by-default), got %+v", defTgt)
	}

	// Explicit remote target without selector picks PrimaryAlias ("default").
	expTgt, err := ResolveExplicitTarget(cfgPath, "")
	if err != nil {
		t.Fatalf("ResolveExplicitTarget empty selector: %v", err)
	}
	if expTgt == nil || expTgt.Alias != "default" || expTgt.Host != "dev@kvm-box" {
		t.Fatalf("unexpected explicit target: %+v", expTgt)
	}

	// 2. Add multiple named hosts ("mini" and "lab" with --default on "lab").
	if err := cfg.AddOrUpdateHost("mini", "user@mini-pc", "", false); err != nil {
		t.Fatal(err)
	}
	if err := cfg.AddOrUpdateHost("lab", "dev@gpu-lab", "~/.local/bin/overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	miniTgt, err := ResolveExplicitTarget(cfgPath, "mini")
	if err != nil || miniTgt.Host != "user@mini-pc" || miniTgt.Alias != "mini" {
		t.Fatalf("ResolveExplicitTarget(mini): %+v, err=%v", miniTgt, err)
	}
	defTgt2, err := ResolveEnvOrDefaultTarget(cfgPath, true)
	if err != nil || defTgt2 == nil || defTgt2.Alias != "lab" || defTgt2.Host != "dev@gpu-lab" {
		t.Fatalf("expected DefaultHost=lab, got %+v, err=%v", defTgt2, err)
	}

	// OVERSTAND_HOST=local overrides even an explicit DefaultHost.
	t.Setenv("OVERSTAND_HOST", "local")
	localOverride, err := ResolveEnvOrDefaultTarget(cfgPath, true)
	if err != nil || localOverride != nil {
		t.Fatalf("expected nil target for OVERSTAND_HOST=local, got %+v, err=%v", localOverride, err)
	}
	t.Setenv("OVERSTAND_HOST", "")

	// Removing "lab" clears DefaultHost and leaves "default" and "mini".
	cfg2, _ := LoadConfig(cfgPath)
	if _, _, err := cfg2.RemoveHost("lab"); err != nil {
		t.Fatalf("RemoveHost(lab): %v", err)
	}
	if cfg2.DefaultHost != "" {
		t.Fatalf("expected DefaultHost cleared after removing lab, got %q", cfg2.DefaultHost)
	}
}

func TestConcurrentLocalAndMultiRemoteSessionRouting(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfgPath := filepath.Join(root, "config.json")
	stateRoot := filepath.Join(root, "state")
	repoDir := filepath.Join(root, "repo")
	for _, d := range []string{stateRoot, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonRepo, _ := sandbox.CanonicalDir(repoDir)

	cfg := &Config{ClientID: "cid-local"}
	_ = cfg.AddOrUpdateHost("mini", "user@mini", "", false)
	_ = cfg.AddOrUpdateHost("lab", "dev@lab", "", false)
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_HOST", "")

	mgr := &sandbox.Manager{
		StateRoot:     stateRoot,
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}

	// Create a local stopped sandbox in canonRepo owned by PI_SESSION_ID=sess-local.
	localInstDir := filepath.Join(stateRoot, "instances", "repo-local")
	if err := os.MkdirAll(localInstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	localDisk := filepath.Join(localInstDir, "rootfs.raw")
	if err := os.WriteFile(localDisk, []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	localState := sandbox.InstanceState{
		Name:        "repo-local",
		WorkDir:     canonRepo,
		SessionKey:  "PI_SESSION_ID=sess-local",
		InstanceDir: localInstDir,
		RuntimeDir:  filepath.Join(root, "run", "repo-local"),
		RootfsCopy:  localDisk,
	}
	rawState, _ := json.MarshalIndent(localState, "", "  ")
	if err := os.WriteFile(filepath.Join(localInstDir, "state.json"), rawState, 0o600); err != nil {
		t.Fatal(err)
	}

	// Register two concurrent remote session routes in the SAME repository for different sessions!
	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-local",
		RemoteInstance: "repo-lab-1",
		LocalWorkDir:   canonRepo,
		RawSessionKey:  "PI_SESSION_ID=sess-lab",
		NormSessionKey: "PI_SESSION_ID=sess-lab",
	}); err != nil {
		t.Fatal(err)
	}
	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "mini",
		Host:           "user@mini",
		ClientID:       "cid-local",
		RemoteInstance: "repo-mini-1",
		LocalWorkDir:   canonRepo,
		RawSessionKey:  "PI_SESSION_ID=sess-mini",
		NormSessionKey: "PI_SESSION_ID=sess-mini",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Session 1 (sess-local) resolves to nil (LOCAL sandbox).
	tgtLocal, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonRepo,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=sess-local"},
	})
	if err != nil || tgtLocal != nil {
		t.Fatalf("expected local target (nil) for sess-local, got %+v, err=%v", tgtLocal, err)
	}

	// 2. Session 2 (sess-lab) resolves to remote "lab".
	tgtLab, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonRepo,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=sess-lab"},
	})
	if err != nil || tgtLab == nil || tgtLab.Host != "dev@lab" || tgtLab.Alias != "lab" {
		t.Fatalf("expected lab remote target for sess-lab, got %+v, err=%v", tgtLab, err)
	}

	// 3. Session 3 (sess-mini) resolves to remote "mini", including for subsequent `overstand up`.
	tgtMiniUp, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonRepo,
		ForUp:   true,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=sess-mini"},
	})
	if err != nil || tgtMiniUp == nil || tgtMiniUp.Host != "user@mini" {
		t.Fatalf("expected mini remote target on repeat ForUp for sess-mini, got %+v, err=%v", tgtMiniUp, err)
	}

	// 4. Unrelated Session 4 in canonRepo fails closed instead of guessing between local, lab, and mini!
	_, ambigErr := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonRepo,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=unrelated"},
	})
	if ambigErr == nil {
		t.Fatal("expected fail-closed ambiguity error when local and remote sandboxes share cwd without session match")
	}

	// 5. Direct instance name routing (`ssh repo-lab-1.overstand`) routes directly to lab.
	tgtDirect, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		ExplicitInstance: "repo-lab-1.overstand",
		Cwd:              root,
		Session:          &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=unrelated"},
	})
	if err != nil || tgtDirect == nil || tgtDirect.Host != "dev@lab" {
		t.Fatalf("expected direct instance route to dev@lab, got %+v, err=%v", tgtDirect, err)
	}

	// 6. Verify ParseUpSandboxName across ready/reused/restarted banners.
	for _, tc := range []struct {
		out  string
		want string
	}{
		{`Sandbox "app-1234abcd" is ready!`, "app-1234abcd"},
		{`Sandbox "app-1234abcd" already running for /workspace`, "app-1234abcd"},
		{`Sandbox "app-1234abcd" restarted from archived state!`, "app-1234abcd"},
	} {
		if got := ParseUpSandboxName(tc.out); got != tc.want {
			t.Fatalf("ParseUpSandboxName(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func TestNormalizeClientSessionAndCommandQuoting(t *testing.T) {
	got := NormalizeClientSession(sandbox.SessionContext{
		SessionKey: "PI_SESSION_ID=sess-123",
	}, "cid1")
	if got != "PI_SESSION_ID=sess-123" {
		t.Fatalf("unexpected normalized native session: %q", got)
	}

	got = NormalizeClientSession(sandbox.SessionContext{
		SessionKey: "OVERSTAND_SESSION=custom-42",
	}, "cid1")
	if got != "custom-42" {
		t.Fatalf("unexpected normalized OVERSTAND_SESSION: %q", got)
	}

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

func TestSSHMuxArgsAndDisable(t *testing.T) {
	t.Setenv("OVERSTAND_SSH_MUX", "")
	args := SSHMuxArgs("dev@kvm-server")
	if len(args) != 6 {
		t.Fatalf("expected 6 mux args, got %v", args)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "ControlMaster=auto") || !strings.Contains(joined, "ControlPersist=60s") {
		t.Fatalf("missing ControlMaster/ControlPersist in %q", joined)
	}
	var sockPath string
	for _, a := range args {
		if strings.HasPrefix(a, "ControlPath=") {
			sockPath = strings.TrimPrefix(a, "ControlPath=")
		}
	}
	if sockPath == "" || len(sockPath) >= 100 {
		t.Fatalf("expected short ControlPath (< 100 bytes), got %q (len=%d)", sockPath, len(sockPath))
	}
	if !strings.Contains(SSHRsyncCommand("dev@kvm-server"), "ControlMaster=auto") {
		t.Fatalf("expected SSHRsyncCommand to include mux args, got %q", SSHRsyncCommand("dev@kvm-server"))
	}

	t.Setenv("OVERSTAND_SSH_MUX", "0")
	if got := SSHMuxArgs("dev@kvm-server"); len(got) != 0 {
		t.Fatalf("expected no mux args when OVERSTAND_SSH_MUX=0, got %v", got)
	}
	if strings.Contains(SSHRsyncCommand("dev@kvm-server"), "ControlMaster") {
		t.Fatalf("expected no mux args in SSHRsyncCommand when disabled, got %q", SSHRsyncCommand("dev@kvm-server"))
	}
}
