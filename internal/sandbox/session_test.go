package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDetectSessionContextPriority(t *testing.T) {
	env := map[string]string{
		"TMUX_PANE":              "%3",
		"CLAUDE_CODE_SESSION_ID": "claude-1",
		"CODEX_THREAD_ID":        "codex-thread-1",
		"PI_SESSION_ID":          "pi-sess-1",
	}
	sc := DetectSessionContext(func(k string) string { return env[k] })
	if sc.SessionSource != "PI_SESSION_ID" || sc.SessionKey != "PI_SESSION_ID=pi-sess-1" {
		t.Fatalf("expected PI_SESSION_ID to win over CODEX/CLAUDE/TMUX, got %+v", sc)
	}

	env["OVERSTAND_SESSION"] = "custom-99"
	sc2 := DetectSessionContext(func(k string) string { return env[k] })
	if sc2.SessionSource != "OVERSTAND_SESSION" || sc2.SessionKey != "OVERSTAND_SESSION=custom-99" {
		t.Fatalf("expected OVERSTAND_SESSION to win highest priority, got %+v", sc2)
	}
}

func TestResolveImageOption(t *testing.T) {
	// Template name
	o1 := UpOptions{Image: "go"}
	if err := resolveImageOption(&o1); err != nil {
		t.Fatalf("resolveImageOption(go): %v", err)
	}
	if o1.Template != "go" || o1.BaseRootfsPath != "" {
		t.Fatalf("expected template=go, got %+v", o1)
	}

	// File path
	o2 := UpOptions{Image: "./images/custom.raw"}
	if err := resolveImageOption(&o2); err != nil {
		t.Fatalf("resolveImageOption(path): %v", err)
	}
	if o2.BaseRootfsPath != "./images/custom.raw" || o2.Template != "" {
		t.Fatalf("expected rootfs path, got %+v", o2)
	}

	// Extension-based file name
	o3 := UpOptions{Image: "debian-dev.raw"}
	if err := resolveImageOption(&o3); err != nil {
		t.Fatalf("resolveImageOption(ext): %v", err)
	}
	if o3.BaseRootfsPath != "debian-dev.raw" || o3.Template != "" {
		t.Fatalf("expected rootfs by extension, got %+v", o3)
	}

	// Conflict with --template
	o4 := UpOptions{Image: "go", Template: "ebpf"}
	if err := resolveImageOption(&o4); err == nil {
		t.Fatalf("expected error when combining --image and --template")
	}
}

func TestSessionAutoIsolationAndReverseLookupSameDir(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "shared-repo")
	repoSub := filepath.Join(repo, "pkg", "api")
	if err := os.MkdirAll(repoSub, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sessA := &SessionContext{
		SessionKey:    "PI_SESSION_ID=pi-session-aaa",
		SessionSource: "PI_SESSION_ID",
	}
	sessB := &SessionContext{
		SessionKey:    "CODEX_THREAD_ID=codex-thread-bbb",
		SessionSource: "CODEX_THREAD_ID",
	}

	// Both sessions run bare `overstand up` (no --name, no --new) in the EXACT same repo.
	stA, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sessA,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up sessA: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, stA.Name) }()

	stB, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sessB,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up sessB: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, stB.Name) }()

	if stA.Name == stB.Name {
		t.Fatalf("expected distinct auto-isolated sandboxes for sessA and sessB, both got %q", stA.Name)
	}

	// Repeating bare `overstand up` in sessB must idempotently reuse stB (not create a 3rd sandbox).
	stB2, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sessB,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up sessB second time: %v", err)
	}
	if !stB2.ReusedExisting || stB2.Name != stB.Name {
		t.Fatalf("expected idempotent reuse of %q, got reused=%v name=%q", stB.Name, stB2.ReusedExisting, stB2.Name)
	}

	// Reverse-lookup via bare `ssh overstand` resolves each session to its own sandbox.
	gotA, err := mgr.ResolveInstance(ctx, ResolveOptions{
		ExplicitTarget: "overstand",
		Cwd:            repoSub,
		Session:        sessA,
		RunningOnly:    true,
	})
	if err != nil || gotA.Name != stA.Name {
		t.Fatalf("expected sessA -> %q, got %+v (err=%v)", stA.Name, gotA, err)
	}

	gotB, err := mgr.ResolveInstance(ctx, ResolveOptions{
		ExplicitTarget: "overstand",
		Cwd:            repoSub,
		Session:        sessB,
		RunningOnly:    true,
	})
	if err != nil || gotB.Name != stB.Name {
		t.Fatalf("expected sessB -> %q, got %+v (err=%v)", stB.Name, gotB, err)
	}

	// Unrelated caller with no session key & no distinguishing ancestry must Fail-Closed.
	_, err = mgr.ResolveInstance(ctx, ResolveOptions{
		ExplicitTarget: "overstand",
		Cwd:            repoSub,
		Session:        &SessionContext{},
		RunningOnly:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "OVERSTAND_SESSION") {
		t.Fatalf("expected Fail-Closed disambiguation error mentioning OVERSTAND_SESSION, got: %v", err)
	}
}

func TestSelectBySessionDeepestSharedAncestor(t *testing.T) {
	vscode := ProcessAnchor{PID: 500, StartTime: 1000, Comm: "code"}
	gemini1 := ProcessAnchor{PID: 1001, StartTime: 2001, Comm: "node"}
	gemini2 := ProcessAnchor{PID: 1002, StartTime: 2002, Comm: "node"}

	candidates := []InstanceState{
		{
			Name: "repo-1",
			OwnerAncestors: []ProcessAnchor{
				{PID: 2001, StartTime: 3001, Comm: "bash"},
				gemini1,
				vscode,
			},
		},
		{
			Name: "repo-2",
			OwnerAncestors: []ProcessAnchor{
				{PID: 2002, StartTime: 3002, Comm: "bash"},
				gemini2,
				vscode,
			},
		},
	}

	// Caller under gemini1 invoking `ssh overstand` -> `sh` -> `overstand dial`
	caller1 := SessionContext{
		Ancestors: []ProcessAnchor{
			{PID: 3001, StartTime: 4001, Comm: "sh"},
			{PID: 3000, StartTime: 4000, Comm: "ssh"},
			{PID: 2999, StartTime: 3999, Comm: "bash"},
			gemini1,
			vscode,
		},
	}
	got, ok := selectBySession(candidates, caller1)
	if !ok || got.Name != "repo-1" {
		t.Fatalf("expected deepest shared ancestor gemini1 -> repo-1, got ok=%v st=%+v", ok, got)
	}

	// Caller directly under vscode (same depth tie with both repo-1 and repo-2) -> Fail-Closed
	callerTie := SessionContext{
		Ancestors: []ProcessAnchor{
			{PID: 4001, StartTime: 5001, Comm: "bash"},
			vscode,
		},
	}
	if gotTie, ok := selectBySession(candidates, callerTie); ok {
		t.Fatalf("expected Fail-Closed tie when only shared root matches equally, got %+v", gotTie)
	}
}
