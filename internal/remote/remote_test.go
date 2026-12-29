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
	if cfg.DefaultHost != "" || cfg.PrimaryAlias != "" || cfg.Hosts["default"].Host != "dev@kvm-box" {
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

	// Explicit remote target without selector picks sole configured host ("default").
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
	if err := SaveConfig(cfgPath, cfg2); err != nil {
		t.Fatal(err)
	}

	// With multiple hosts and no DefaultHost, ResolveExplicitTarget and RemoveHost("") fail closed.
	if _, err := ResolveExplicitTarget(cfgPath, ""); err == nil || !strings.Contains(err.Error(), "remote use") {
		t.Fatalf("expected fail-closed error suggesting remote use, got %v", err)
	}
	if _, _, err := cfg2.RemoveHost(""); err == nil {
		t.Fatal("expected fail-closed error from RemoveHost(\"\") with multiple hosts")
	}

	// Legacy primary_alias in JSON deserializes cleanly but does NOT act as implicit fallback.
	legacyPrimaryJSON := `{"hosts":{"a":{"host":"u@a"},"b":{"host":"u@b"}},"primary_alias":"a"}`
	legacyPrimaryPath := filepath.Join(tmp, "legacy_primary.json")
	if err := os.WriteFile(legacyPrimaryPath, []byte(legacyPrimaryJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveExplicitTarget(legacyPrimaryPath, ""); err == nil {
		t.Fatal("expected fail-closed error even when legacy primary_alias is set in config.json")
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

func TestResolveRemoteHostFromRoutes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfgPath := filepath.Join(root, "config.json")
	stateRoot := filepath.Join(root, "state")
	repoA := filepath.Join(root, "repoA")
	repoB := filepath.Join(root, "repoB")
	for _, d := range []string{stateRoot, repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonA, _ := sandbox.CanonicalDir(repoA)
	canonB, _ := sandbox.CanonicalDir(repoB)

	cfg := &Config{ClientID: "cid-1"}
	_ = cfg.AddOrUpdateHost("mini", "user@mini", "", false)
	_ = cfg.AddOrUpdateHost("lab", "dev@lab", "", false)
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	mgr := &sandbox.Manager{StateRoot: stateRoot}

	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "mini",
		Host:           "user@mini",
		ClientID:       "cid-1",
		RemoteInstance: "sb-mini",
		LocalWorkDir:   canonA,
		RawSessionKey:  "PI_SESSION_ID=s-mini",
		NormSessionKey: "PI_SESSION_ID=s-mini",
	}); err != nil {
		t.Fatal(err)
	}
	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-1",
		RemoteInstance: "sb-lab",
		LocalWorkDir:   canonA,
		RawSessionKey:  "PI_SESSION_ID=s-lab",
		NormSessionKey: "PI_SESSION_ID=s-lab",
	}); err != nil {
		t.Fatal(err)
	}

	// Unique match by explicit instance.
	tgt, err := ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, RouteResolveOptions{
		ExplicitInstance: "sb-mini",
		Cwd:              canonB,
		Session:          &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=other"},
	})
	if err != nil || tgt == nil || tgt.Alias != "mini" {
		t.Fatalf("expected mini by instance, got %+v, err=%v", tgt, err)
	}

	// Unique match by session when cwd overlaps two hosts.
	tgt, err = ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonA,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=s-lab"},
	})
	if err != nil || tgt == nil || tgt.Alias != "lab" {
		t.Fatalf("expected lab by session, got %+v, err=%v", tgt, err)
	}

	// Ambiguous cwd with unrelated session fails closed.
	_, err = ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonA,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=unrelated"},
		ProbeRemote: func(context.Context, Target) ([]string, bool) {
			return nil, false // simulate unreachable probe
		},
	})
	if err == nil || !strings.Contains(err.Error(), "-H <alias>") {
		t.Fatalf("expected fail-closed ambiguity error, got %v", err)
	}

	// Unmatched cwd and session returns (nil, nil) so caller falls back to ResolveExplicitTarget.
	tgt, err = ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=unrelated"},
	})
	if err != nil || tgt != nil {
		t.Fatalf("expected (nil, nil) when unmatched, got %+v, err=%v", tgt, err)
	}
}

func TestThreeLayerStaleRouteHealing(t *testing.T) {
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

	cfg := &Config{ClientID: "cid-me"}
	_ = cfg.AddOrUpdateHost("mini", "user@mini", "", false)
	_ = cfg.AddOrUpdateHost("lab", "dev@lab", "", false)
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	mgr := &sandbox.Manager{
		StateRoot:     stateRoot,
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}

	// Layer 1: ReconcileHostRoutes removes only dead routes for the matching client.
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "mini",
		Host:           "user@mini",
		ClientID:       "cid-me",
		RemoteInstance: "dead-1",
		LocalWorkDir:   canonRepo,
		NormSessionKey: "PI_SESSION_ID=s1",
	})
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "mini",
		Host:           "user@mini",
		ClientID:       "cid-other",
		RemoteInstance: "other-1",
		LocalWorkDir:   canonRepo,
		NormSessionKey: "PI_SESSION_ID=s2",
	})
	removed, err := ReconcileHostRoutes(stateRoot, "user@mini", "cid-me", []string{"alive-1"})
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 route reconciled, got removed=%d, err=%v", removed, err)
	}
	routes, _ := ListRoutes(stateRoot)
	if len(routes) != 1 || routes[0].RemoteInstance != "other-1" {
		t.Fatalf("expected other client's route preserved, got %+v", routes)
	}

	// Layer 2: IsRemoteInstanceNotFoundError distinguishes not-found vs SSH exit code 255.
	shExit1 := exec.Command("sh", "-c", "exit 1").Run()
	shExit255 := exec.Command("sh", "-c", "exit 255").Run()
	if !IsRemoteInstanceNotFoundError(shExit1, `sandbox "sb-gone" not found (destroyed at 2026-12-24T00:00:00Z via down)`) {
		t.Fatal("expected not-found stderr with exit 1 to be recognized")
	}
	if IsRemoteInstanceNotFoundError(shExit255, `ssh: sandbox not found`) {
		t.Fatal("expected SSH exit code 255 NOT to trigger stale-route eviction")
	}
	if IsRemoteInstanceNotFoundError(shExit1, `ssh: connect to host example port 22: Connection refused`) {
		t.Fatal("expected connection refused NOT to trigger stale-route eviction")
	}
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "sb-gone",
		LocalWorkDir:   canonRepo,
		NormSessionKey: "PI_SESSION_ID=s-gone",
	})
	evicted, err := EvictStaleRoute(stateRoot, Target{Host: "dev@lab"}, "sb-gone", "", canonRepo)
	if err != nil || evicted != 1 {
		t.Fatalf("expected 1 stale route evicted, got evicted=%d, err=%v", evicted, err)
	}

	// Layer 3: ResolveExecutionTarget prunes dead remote route on conflict via ProbeRemote.
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "mini",
		Host:           "user@mini",
		ClientID:       "cid-me",
		RemoteInstance: "dead-mini",
		LocalWorkDir:   canonRepo,
		NormSessionKey: "PI_SESSION_ID=s-dead-mini",
	})
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "live-lab",
		LocalWorkDir:   canonRepo,
		NormSessionKey: "PI_SESSION_ID=s-live-lab",
	})
	// Network failure probe keeps routes conservatively and fails closed.
	_, err = ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonRepo,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=unrelated"},
		ProbeRemote: func(context.Context, Target) ([]string, bool) {
			return nil, false
		},
	})
	if err == nil {
		t.Fatal("expected ambiguity error when remote probe fails")
	}

	// Successful probe confirms dead-mini is gone and resolves directly to live-lab.
	tgt, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonRepo,
		Session: &sandbox.SessionContext{SessionKey: "PI_SESSION_ID=unrelated"},
		ProbeRemote: func(_ context.Context, target Target) ([]string, bool) {
			if target.Host == "user@mini" {
				return []string{}, true
			}
			if target.Host == "dev@lab" {
				return []string{"live-lab"}, true
			}
			return nil, false
		},
	})
	if err != nil || tgt == nil || tgt.Host != "dev@lab" {
		t.Fatalf("expected live-lab after pruning dead-mini, got %+v, err=%v", tgt, err)
	}
}

func TestSSHConnectTimeoutAndTransportArgs(t *testing.T) {
	t.Setenv("OVERSTAND_SSH_CONNECT_TIMEOUT", "")
	if got := SSHConnectTimeout(); got != DefaultSSHConnectTimeout {
		t.Fatalf("default SSHConnectTimeout = %d, want %d", got, DefaultSSHConnectTimeout)
	}

	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"15", 15},
		{" 3 ", 3},
		{"1", 1},
		{"0", DefaultSSHConnectTimeout},
		{"-5", DefaultSSHConnectTimeout},
		{"abc", DefaultSSHConnectTimeout},
		{"3.5", DefaultSSHConnectTimeout},
	} {
		t.Setenv("OVERSTAND_SSH_CONNECT_TIMEOUT", tc.raw)
		if got := SSHConnectTimeout(); got != tc.want {
			t.Fatalf("SSHConnectTimeout(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	t.Setenv("OVERSTAND_SSH_CONNECT_TIMEOUT", "12")
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	dir := t.TempDir()
	argsLog := filepath.Join(dir, "ssh_args.log")
	mockSSH := filepath.Join(dir, "mock-ssh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsLog + "\n"
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	tgt := Target{Alias: "lab", Host: "dev@kvm-lab", Port: 22222, RemoteBin: "overstand"}

	wantFlags := []string{
		"ConnectTimeout=12",
		"ServerAliveInterval=15",
		"ServerAliveCountMax=3",
		"TCPKeepAlive=yes",
	}

	// 1. RunCommand (non-batch)
	if err := RunCommand(context.Background(), ExecOptions{Target: tgt, Args: []string{"list"}}); err != nil {
		t.Fatalf("RunCommand(non-batch): %v", err)
	}
	raw, _ := os.ReadFile(argsLog)
	gotArgs := string(raw)
	for _, want := range wantFlags {
		if !strings.Contains(gotArgs, want) {
			t.Fatalf("RunCommand(non-batch) missing %q in:\n%s", want, gotArgs)
		}
	}
	if strings.Contains(gotArgs, "BatchMode=yes") {
		t.Fatalf("RunCommand(non-batch) must not pass BatchMode=yes:\n%s", gotArgs)
	}

	// 2. RunCommand (batch) must include BatchMode=yes and exactly one ConnectTimeout
	if err := RunCommand(context.Background(), ExecOptions{Target: tgt, Args: []string{"doctor"}, Batch: true}); err != nil {
		t.Fatalf("RunCommand(batch): %v", err)
	}
	rawBatch, _ := os.ReadFile(argsLog)
	gotBatch := string(rawBatch)
	for _, want := range append(wantFlags, "BatchMode=yes") {
		if !strings.Contains(gotBatch, want) {
			t.Fatalf("RunCommand(batch) missing %q in:\n%s", want, gotBatch)
		}
	}
	if strings.Count(gotBatch, "ConnectTimeout=") != 1 {
		t.Fatalf("expected exactly one ConnectTimeout in batch mode, got:\n%s", gotBatch)
	}

	// 3. DialBridge
	var outBuf, errBuf bytes.Buffer
	if err := DialBridge(context.Background(), tgt, nil, []string{"overstand"}, strings.NewReader(""), &outBuf, &errBuf); err != nil {
		t.Fatalf("DialBridge: %v", err)
	}
	rawDial, _ := os.ReadFile(argsLog)
	for _, want := range wantFlags {
		if !strings.Contains(string(rawDial), want) {
			t.Fatalf("DialBridge missing %q in:\n%s", want, string(rawDial))
		}
	}

	// 4. SSHRsyncCommandForTarget
	rsyncCmd := SSHRsyncCommandForTarget(tgt)
	for _, want := range wantFlags {
		if !strings.Contains(rsyncCmd, want) {
			t.Fatalf("SSHRsyncCommandForTarget missing %q in %q", want, rsyncCmd)
		}
	}
}

func TestRunCommandAndDialBridgeSSHFailureHint(t *testing.T) {
	tmp := t.TempDir()
	encKey := filepath.Join(tmp, "id_locked")
	if err := os.WriteFile(encKey, makeSyntheticOpenSSHKey("aes256-ctr"), 0o600); err != nil {
		t.Fatal(err)
	}

	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := `#!/usr/bin/env python3
import os, sys

args = sys.argv[1:]
if "-G" in args:
    print("identityfile ` + encKey + `")
    sys.exit(0)

mode = os.environ.get("MOCK_SSH_MODE", "")
if mode == "timeout255":
    sys.stderr.write("ssh: connect to host kvm-lab port 22222: Connection timed out\n")
    sys.exit(255)
if mode == "auth255":
    sys.stderr.write("dev@kvm-lab: Permission denied (publickey).")
    sys.exit(255)
if mode == "refused1":
    sys.stderr.write("ssh: connect to host kvm-lab port 22222: Connection refused\n")
    sys.exit(1)
if mode == "app1":
    sys.stderr.write('error: sandbox "sb-1" not found\n')
    sys.exit(1)
if mode == "large255":
    sys.stderr.write("ssh: connect to host kvm-lab port 22222: Connection timed out\n")
    sys.stderr.write("X" * 20000 + "\n")
    sys.exit(255)
sys.exit(0)
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	tgt := Target{Alias: "lab", Host: "dev@kvm-lab", Port: 22222, RemoteBin: "overstand"}

	// 1. RunCommand exit 255 timeout -> hint on stderr, stdout completely clean.
	t.Setenv("MOCK_SSH_MODE", "timeout255")
	var out1, err1 bytes.Buffer
	err := RunCommand(context.Background(), ExecOptions{
		Target: tgt,
		Args:   []string{"list"},
		Stdout: &out1,
		Stderr: &err1,
	})
	if err == nil {
		t.Fatal("expected error on timeout255")
	}
	if out1.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out1.String())
	}
	for _, want := range []string{
		"[overstand] hint:",
		"connection timeout",
		"dev@kvm-lab:22222",
		"Could not reach dev@kvm-lab over SSH",
		"overstand remote doctor -H lab --json",
	} {
		if !strings.Contains(err1.String(), want) {
			t.Fatalf("expected %q in stderr, got:\n%s", want, err1.String())
		}
	}

	// 2. DialBridge exit 255 auth failure -> hint on stderr with newline separation, stdout clean.
	t.Setenv("MOCK_SSH_MODE", "auth255")
	var out2, err2 bytes.Buffer
	err = DialBridge(context.Background(), tgt, nil, []string{"overstand"}, strings.NewReader(""), &out2, &err2)
	if err == nil {
		t.Fatal("expected error on auth255")
	}
	if out2.Len() != 0 {
		t.Fatalf("expected empty stdout from DialBridge, got %q", out2.String())
	}
	for _, want := range []string{
		"\n[overstand] hint:",
		"auth failure",
		"dev@kvm-lab:22222",
		"overstand remote set lab dev@kvm-lab -p 22222 -i " + encKey,
		"overstand remote doctor -H lab --json",
	} {
		if !strings.Contains(err2.String(), want) {
			t.Fatalf("expected %q in DialBridge stderr, got:\n%s", want, err2.String())
		}
	}

	// 3. Connection refused even without exit 255 still emits hint.
	t.Setenv("MOCK_SSH_MODE", "refused1")
	var out3, err3 bytes.Buffer
	if err := RunCommand(context.Background(), ExecOptions{Target: tgt, Args: []string{"list"}, Stdout: &out3, Stderr: &err3}); err == nil {
		t.Fatal("expected error on refused1")
	}
	if out3.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out3.String())
	}
	if !strings.Contains(err3.String(), "[overstand] hint:") || !strings.Contains(err3.String(), "connection refused") {
		t.Fatalf("expected connection refused hint, got:\n%s", err3.String())
	}

	// 4. Normal remote application failure (exit 1, not SSH error) must NOT emit SSH hint.
	t.Setenv("MOCK_SSH_MODE", "app1")
	var out4, err4 bytes.Buffer
	if err := RunCommand(context.Background(), ExecOptions{Target: tgt, Args: []string{"down"}, Stdout: &out4, Stderr: &err4}); err == nil {
		t.Fatal("expected error on app1")
	}
	if strings.Contains(err4.String(), "[overstand] hint:") {
		t.Fatalf("did not expect SSH hint for normal exit-1 app error, got:\n%s", err4.String())
	}

	// 5. RunCommandCapture must NOT append hint (prevents duplicate hints in remote doctor).
	t.Setenv("MOCK_SSH_MODE", "timeout255")
	capOut, capErr, err := RunCommandCapture(context.Background(), ExecOptions{
		Target: tgt,
		Args:   []string{"doctor", "--json"},
		Batch:  true,
	})
	if err == nil {
		t.Fatal("expected error from RunCommandCapture on timeout255")
	}
	if len(capOut) != 0 {
		t.Fatalf("expected empty captured stdout, got %q", string(capOut))
	}
	if strings.Contains(string(capErr), "[overstand] hint:") {
		t.Fatalf("RunCommandCapture must not append [overstand] hint:, got:\n%s", string(capErr))
	}

	// 6. Large stderr exceeding bounded tee buffer cap still succeeds and emits hint.
	t.Setenv("MOCK_SSH_MODE", "large255")
	var out6, err6 bytes.Buffer
	if err := RunCommand(context.Background(), ExecOptions{Target: tgt, Args: []string{"list"}, Stdout: &out6, Stderr: &err6}); err == nil {
		t.Fatal("expected error on large255")
	}
	if err6.Len() < 20000 {
		t.Fatalf("expected full stderr streamed to opts.Stderr, got len=%d", err6.Len())
	}
	if !strings.Contains(err6.String(), "[overstand] hint:") || !strings.Contains(err6.String(), "connection timeout") {
		t.Fatalf("expected timeout hint after large stderr")
	}
}

func TestStrictDirectoryFirstFailClosedRoutingRemote(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfgPath := filepath.Join(root, "config.json")
	stateRoot := filepath.Join(root, "state")
	repoA := filepath.Join(root, "repoA")
	repoB := filepath.Join(root, "repoB")
	for _, d := range []string{stateRoot, repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonA, _ := sandbox.CanonicalDir(repoA)
	canonB, _ := sandbox.CanonicalDir(repoB)
	t.Setenv("OVERSTAND_HOST", "")

	cfg := &Config{ClientID: "cid-me"}
	_ = cfg.AddOrUpdateHost("lab", "dev@lab", "", true) // even with --default set!
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	mgr := &sandbox.Manager{
		StateRoot:     stateRoot,
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}

	sessA := &sandbox.SessionContext{
		SessionKey:    "T3CODE_THREAD_ID=thread-a",
		SessionSource: "T3CODE_THREAD_ID",
		Ancestors:     []sandbox.ProcessAnchor{{PID: 500, StartTime: 10, Comm: "t3code"}},
	}
	sessB := &sandbox.SessionContext{
		SessionKey:    "T3CODE_THREAD_ID=thread-b",
		SessionSource: "T3CODE_THREAD_ID",
		Ancestors:     []sandbox.ProcessAnchor{{PID: 500, StartTime: 10, Comm: "t3code"}},
	}

	// Single remote route bound to repoA by sessA.
	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "repoA-sb",
		LocalWorkDir:   canonA,
		RawSessionKey:  sessA.SessionKey,
		NormSessionKey: sessA.SessionKey,
		OwnerAncestors: sessA.Ancestors,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Unrelated repoB with only 1 remote sandbox in the entire machine -> Fail-Closed (no single-instance fallback).
	_, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: sessB,
	})
	if err == nil {
		t.Fatal("expected Fail-Closed error for unrelated repoB with single remote sandbox in repoA")
	}
	for _, want := range []string{canonB, "overstand up", "repoA-sb", canonA, "repoA-sb.overstand", "--name repoA-sb"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected Fail-Closed error to contain %q, got:\n%v", want, err)
		}
	}

	// 2. SAME session (sessA) switching from repoA to repoB -> MUST Fail-Closed (never cross-route back to repoA).
	_, err = ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: sessA,
	})
	if err == nil {
		t.Fatal("expected Fail-Closed error when same session switches from repoA to repoB")
	}
	if tgt, rErr := ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: sessA,
	}); rErr != nil || tgt != nil {
		t.Fatalf("expected ResolveRemoteHostFromRoutes to return (nil, nil) across dirs for bound route, got %+v, err=%v", tgt, rErr)
	}

	// 3. Add a mountless (--work-dir none) remote sandbox owned by sessA.
	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "standalone-a",
		LocalWorkDir:   "",
		RawSessionKey:  sessA.SessionKey,
		NormSessionKey: sessA.SessionKey,
		OwnerAncestors: sessA.Ancestors,
	}); err != nil {
		t.Fatal(err)
	}

	// sessA from repoB (no repoB sandbox) matches its own mountless sandbox.
	tgt, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: sessA,
	})
	if err != nil || tgt == nil || tgt.RemoteInstance != "standalone-a" {
		t.Fatalf("expected sessA to match mountless standalone-a from repoB, got %+v, err=%v", tgt, err)
	}
	tgtFromRoutes, err := ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: sessA,
	})
	if err != nil || tgtFromRoutes == nil || tgtFromRoutes.RemoteInstance != "standalone-a" {
		t.Fatalf("expected ResolveRemoteHostFromRoutes to match standalone-a for sessA, got %+v, err=%v", tgtFromRoutes, err)
	}

	// sessB (different session under same parent PID 500) from repoB MUST NOT cross-match standalone-a!
	if _, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonB,
		Session: sessB,
	}); err == nil {
		t.Fatal("expected sessB from repoB to Fail-Closed instead of matching sessA's mountless sandbox")
	}

	// 4. Same-directory disambiguation via T3CODE_THREAD_ID / ANTIGRAVITY_CONVERSATION_ID.
	sessAgy := &sandbox.SessionContext{
		SessionKey:    "ANTIGRAVITY_CONVERSATION_ID=conv-xyz",
		SessionSource: "ANTIGRAVITY_CONVERSATION_ID",
		Ancestors:     []sandbox.ProcessAnchor{{PID: 500, StartTime: 10, Comm: "t3code"}},
	}
	if err := UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "repoA-agy",
		LocalWorkDir:   canonA,
		RawSessionKey:  sessAgy.SessionKey,
		NormSessionKey: sessAgy.SessionKey,
		OwnerAncestors: sessAgy.Ancestors,
	}); err != nil {
		t.Fatal(err)
	}
	tgtT3, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonA,
		Session: sessA,
	})
	if err != nil || tgtT3 == nil || tgtT3.RemoteInstance != "repoA-sb" {
		t.Fatalf("expected T3CODE_THREAD_ID to select repoA-sb, got %+v, err=%v", tgtT3, err)
	}
	tgtAgy, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonA,
		Session: sessAgy,
	})
	if err != nil || tgtAgy == nil || tgtAgy.RemoteInstance != "repoA-agy" {
		t.Fatalf("expected ANTIGRAVITY_CONVERSATION_ID to select repoA-agy, got %+v, err=%v", tgtAgy, err)
	}
	// Third unrelated session in repoA must Fail-Closed (not cross-match via shared parent PID 500).
	if _, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonA,
		Session: sessB,
		ProbeRemote: func(context.Context, Target) ([]string, bool) {
			return []string{"repoA-sb", "repoA-agy"}, true
		},
	}); err == nil {
		t.Fatal("expected Fail-Closed ambiguity error for unrelated session in repoA")
	}
}

func TestStaleMissingWorkDirRouteIsolationAndPruning(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfgPath := filepath.Join(root, "config.json")
	stateRoot := filepath.Join(root, "state")
	liveRepo := filepath.Join(root, "live-repo")
	staleRepo := filepath.Join(root, "stale-worktree")
	for _, d := range []string{stateRoot, liveRepo, staleRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonLive, _ := sandbox.CanonicalDir(liveRepo)
	canonStale, _ := sandbox.CanonicalDir(staleRepo)
	t.Setenv("OVERSTAND_HOST", "")

	cfg := &Config{ClientID: "cid-me"}
	_ = cfg.AddOrUpdateHost("mini", "user@mini", "", false)
	_ = cfg.AddOrUpdateHost("lab", "dev@lab", "", false)
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	mgr := &sandbox.Manager{
		StateRoot:     stateRoot,
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}

	sess := &sandbox.SessionContext{SessionKey: "T3CODE_THREAD_ID=t-stale"}
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "stale-dead",
		LocalWorkDir:   canonStale,
		RawSessionKey:  sess.SessionKey,
		NormSessionKey: sess.SessionKey,
	})
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "mini",
		Host:           "user@mini",
		ClientID:       "cid-me",
		RemoteInstance: "stale-alive",
		LocalWorkDir:   canonStale,
		RawSessionKey:  "T3CODE_THREAD_ID=t-other",
		NormSessionKey: "T3CODE_THREAD_ID=t-other",
	})
	_ = UpsertSessionRoute(stateRoot, SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-me",
		RemoteInstance: "live-sb",
		LocalWorkDir:   canonLive,
		RawSessionKey:  sess.SessionKey,
		NormSessionKey: sess.SessionKey,
	})

	// Delete staleRepo from local disk to simulate a removed worktree.
	if err := os.RemoveAll(staleRepo); err != nil {
		t.Fatal(err)
	}

	// 1. AnnotateRouteStatuses marks missing-workdir routes as stale.
	routes, err := ListRoutes(stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	statuses := AnnotateRouteStatuses(routes)
	staleByName := map[string]RouteStatus{}
	for _, s := range statuses {
		staleByName[s.RemoteInstance] = s
	}
	if !staleByName["stale-dead"].Stale || staleByName["stale-dead"].StaleReason != "missing workdir" {
		t.Fatalf("expected stale-dead marked stale, got %+v", staleByName["stale-dead"])
	}
	if staleByName["live-sb"].Stale {
		t.Fatalf("expected live-sb NOT marked stale, got %+v", staleByName["live-sb"])
	}

	// 2. Stale route is excluded from implicit cwd matching (even if caller passes canonStale).
	_, err = ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		Cwd:     canonStale,
		Session: sess,
	})
	if err == nil || !strings.Contains(err.Error(), "[stale: missing workdir]") {
		t.Fatalf("expected Fail-Closed error annotating stale route for deleted cwd, got: %v", err)
	}

	// 3. Explicit instance name STILL locates the remote host for a stale route!
	tgtExplicit, err := ResolveExecutionTarget(ctx, mgr, cfgPath, RouteResolveOptions{
		ExplicitInstance: "stale-dead.overstand",
		Cwd:              canonLive,
		Session:          sess,
	})
	if err != nil || tgtExplicit == nil || tgtExplicit.Host != "dev@lab" || tgtExplicit.RemoteInstance != "stale-dead" {
		t.Fatalf("expected explicit lookup of stale-dead to route to dev@lab, got %+v, err=%v", tgtExplicit, err)
	}

	// 4. PruneStaleLocalRoutes:
	//    - network failure keeps all routes conservatively;
	removed, err := PruneStaleLocalRoutes(ctx, stateRoot, "cid-me", func(context.Context, Target) ([]string, bool) {
		return nil, false
	})
	if err != nil || removed != 0 {
		t.Fatalf("expected 0 pruned on probe failure, got removed=%d, err=%v", removed, err)
	}

	//    - confirmed remote absence prunes stale-dead while preserving stale-alive (still running on mini) and live-sb!
	removed, err = PruneStaleLocalRoutes(ctx, stateRoot, "cid-me", func(_ context.Context, target Target) ([]string, bool) {
		if target.Host == "dev@lab" {
			return []string{"live-sb"}, true
		}
		if target.Host == "user@mini" {
			return []string{"stale-alive"}, true
		}
		return nil, false
	})
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 confirmed-dead stale route pruned, got removed=%d, err=%v", removed, err)
	}
	remaining, _ := ListRoutes(stateRoot)
	names := map[string]bool{}
	for _, r := range remaining {
		names[r.RemoteInstance] = true
	}
	if names["stale-dead"] || !names["stale-alive"] || !names["live-sb"] {
		t.Fatalf("unexpected remaining routes after PruneStaleLocalRoutes: %+v", remaining)
	}

	// 5. Explicit `not found` error evicts stale-alive immediately via EvictStaleRoute.
	evicted, err := EvictStaleRoute(stateRoot, Target{Host: "user@mini"}, "stale-alive.overstand", "", canonLive)
	if err != nil || evicted != 1 {
		t.Fatalf("expected EvictStaleRoute to remove stale-alive, got evicted=%d, err=%v", evicted, err)
	}
	remaining2, _ := ListRoutes(stateRoot)
	if len(remaining2) != 1 || remaining2[0].RemoteInstance != "live-sb" {
		t.Fatalf("expected only live-sb remaining after eviction, got %+v", remaining2)
	}
}
