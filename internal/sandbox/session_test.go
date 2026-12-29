package sandbox

import (
	"context"
	"encoding/json"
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

	env["ANTIGRAVITY_CONVERSATION_ID"] = "agy-conv-1"
	scAgy := DetectSessionContext(func(k string) string { return env[k] })
	if scAgy.SessionSource != "ANTIGRAVITY_CONVERSATION_ID" || scAgy.SessionKey != "ANTIGRAVITY_CONVERSATION_ID=agy-conv-1" {
		t.Fatalf("expected ANTIGRAVITY_CONVERSATION_ID to win over PI_SESSION_ID, got %+v", scAgy)
	}

	env["T3CODE_THREAD_ID"] = "t3-thread-1"
	scT3 := DetectSessionContext(func(k string) string { return env[k] })
	if scT3.SessionSource != "T3CODE_THREAD_ID" || scT3.SessionKey != "T3CODE_THREAD_ID=t3-thread-1" {
		t.Fatalf("expected T3CODE_THREAD_ID to win over ANTIGRAVITY_CONVERSATION_ID, got %+v", scT3)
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

func TestStrictDirectoryFirstFailClosedRoutingLocal(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(root, "state"),
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}
	repoA := filepath.Join(root, "repoA")
	repoB := filepath.Join(root, "repoB")
	deletedDir := filepath.Join(root, "deleted-repo")
	for _, d := range []string{repoA, repoB, deletedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonA, _ := CanonicalDir(repoA)
	canonB, _ := CanonicalDir(repoB)
	canonDeleted, _ := CanonicalDir(deletedDir)

	writeInst := func(st InstanceState) {
		t.Helper()
		dir := filepath.Join(mgr.StateRoot, "instances", st.Name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		st.InstanceDir = dir
		st.RuntimeDir = filepath.Join(mgr.SocketRoot, st.Name)
		st.StoppedAt = &now
		raw, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sharedHost := ProcessAnchor{PID: 500, StartTime: 1000, Comm: "t3code"}
	sessT3A := &SessionContext{
		SessionKey:    "T3CODE_THREAD_ID=thread-a",
		SessionSource: "T3CODE_THREAD_ID",
		Ancestors:     []ProcessAnchor{{PID: 601, StartTime: 2001, Comm: "bash"}, sharedHost},
	}
	sessAgyB := &SessionContext{
		SessionKey:    "ANTIGRAVITY_CONVERSATION_ID=conv-b",
		SessionSource: "ANTIGRAVITY_CONVERSATION_ID",
		Ancestors:     []ProcessAnchor{{PID: 602, StartTime: 2002, Comm: "bash"}, sharedHost},
	}
	sessOther := &SessionContext{
		SessionKey:    "T3CODE_THREAD_ID=thread-other",
		SessionSource: "T3CODE_THREAD_ID",
		Ancestors:     []ProcessAnchor{{PID: 603, StartTime: 2003, Comm: "bash"}, sharedHost},
	}

	// 1. Single local sandbox bound to repoA owned by sessT3A.
	writeInst(InstanceState{
		Name:           "repoA-t3",
		WorkDir:        canonA,
		SessionKey:     sessT3A.SessionKey,
		OwnerAncestors: sessT3A.Ancestors,
	})

	// Unrelated directory repoB with a different session -> Fail-Closed (no single-instance fallback).
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonB, Session: sessOther}); err == nil {
		t.Fatal("expected Fail-Closed error for unrelated repoB with single local sandbox in repoA")
	} else {
		for _, want := range []string{canonB, "overstand up", "repoA-t3", canonA, "repoA-t3.overstand", "--name repoA-t3"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("expected Fail-Closed error to contain %q, got:\n%v", want, err)
			}
		}
	}

	// SAME session (sessT3A) switching from repoA to repoB -> MUST Fail-Closed (never cross-route back to repoA).
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonB, Session: sessT3A}); err == nil {
		t.Fatal("expected Fail-Closed error when same session switches from repoA to repoB")
	}

	// 2. Concurrent sandboxes in repoA: T3CODE_THREAD_ID vs ANTIGRAVITY_CONVERSATION_ID disambiguation.
	writeInst(InstanceState{
		Name:           "repoA-agy",
		WorkDir:        canonA,
		SessionKey:     sessAgyB.SessionKey,
		OwnerAncestors: sessAgyB.Ancestors,
	})
	gotT3, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonA, Session: sessT3A})
	if err != nil || gotT3.Name != "repoA-t3" {
		t.Fatalf("expected T3CODE_THREAD_ID -> repoA-t3, got %+v, err=%v", gotT3, err)
	}
	gotAgy, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonA, Session: sessAgyB})
	if err != nil || gotAgy.Name != "repoA-agy" {
		t.Fatalf("expected ANTIGRAVITY_CONVERSATION_ID -> repoA-agy, got %+v, err=%v", gotAgy, err)
	}
	// Third unrelated session (even sharing parent PID 500) must Fail-Closed.
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonA, Session: sessOther}); err == nil {
		t.Fatal("expected Fail-Closed ambiguity error for unrelated session in repoA")
	}
	// Untagged caller sharing parent PID 500 must also Fail-Closed against tagged sandboxes.
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{
		Cwd:     canonA,
		Session: &SessionContext{Ancestors: []ProcessAnchor{{PID: 604, StartTime: 2004, Comm: "bash"}, sharedHost}},
	}); err == nil {
		t.Fatal("expected Fail-Closed error for untagged caller when candidates have explicit SessionKeys")
	}

	// 3. Mountless (--work-dir none) sandbox: exact same-session match across directories, never cross-session.
	writeInst(InstanceState{
		Name:           "standalone-t3",
		WorkDir:        "",
		SessionKey:     sessT3A.SessionKey,
		OwnerAncestors: sessT3A.Ancestors,
	})
	gotNone, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonB, Session: sessT3A})
	if err != nil || gotNone.Name != "standalone-t3" {
		t.Fatalf("expected sessT3A from repoB to match standalone-t3, got %+v, err=%v", gotNone, err)
	}
	// Different session (even sharing parent PID 500) must NOT match standalone-t3.
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonB, Session: sessOther}); err == nil {
		t.Fatal("expected sessOther from repoB to Fail-Closed instead of matching sessT3A's mountless sandbox")
	}

	// Ancestor-only mountless sandbox: primary owner matches, sibling under same IDE does NOT.
	gemini1 := ProcessAnchor{PID: 701, StartTime: 3001, Comm: "gemini"}
	gemini2 := ProcessAnchor{PID: 702, StartTime: 3002, Comm: "gemini"}
	writeInst(InstanceState{
		Name:           "standalone-gemini1",
		WorkDir:        "",
		OwnerAncestors: []ProcessAnchor{{PID: 801, StartTime: 4001, Comm: "bash"}, gemini1, sharedHost},
	})
	gotGem, err := mgr.ResolveInstance(ctx, ResolveOptions{
		Cwd:     canonB,
		Session: &SessionContext{Ancestors: []ProcessAnchor{{PID: 811, StartTime: 4011, Comm: "sh"}, gemini1, sharedHost}},
	})
	if err != nil || gotGem.Name != "standalone-gemini1" {
		t.Fatalf("expected gemini1 to match its own mountless sandbox, got %+v, err=%v", gotGem, err)
	}
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{
		Cwd:     canonB,
		Session: &SessionContext{Ancestors: []ProcessAnchor{{PID: 812, StartTime: 4012, Comm: "sh"}, gemini2, sharedHost}},
	}); err == nil {
		t.Fatal("expected sibling gemini2 under sharedHost NOT to match gemini1's mountless sandbox")
	}

	// 4. Stale local WorkDir (directory deleted from disk) is excluded from implicit cwd matching,
	// but still reachable via explicit name and tagged in Fail-Closed error output.
	writeInst(InstanceState{
		Name:       "deleted-sb",
		WorkDir:    canonDeleted,
		SessionKey: sessOther.SessionKey,
	})
	if err := os.RemoveAll(deletedDir); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: canonDeleted, Session: sessOther}); err == nil || !strings.Contains(err.Error(), "[stale: missing workdir]") {
		t.Fatalf("expected Fail-Closed error with stale annotation for deleted WorkDir, got: %v", err)
	}
	gotExplicit, err := mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "deleted-sb.overstand", Cwd: canonB, Session: sessOther})
	if err != nil || gotExplicit.Name != "deleted-sb" {
		t.Fatalf("expected explicit lookup of deleted-sb to succeed, got %+v, err=%v", gotExplicit, err)
	}
}
