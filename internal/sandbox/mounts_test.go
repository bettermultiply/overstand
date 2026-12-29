package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/chclient"
	"github.com/bettermultiply/overstand/internal/guest"
)

func TestParseMountFlagsAndTargetValidation(t *testing.T) {
	// Repeatable + comma-separated + shorthand
	specs, err := ParseMountFlags([]string{
		"corpus:/data/corpus,logs:/data/logs",
		"bench",
		"/abs/path/to/data:/data/custom/sub",
	})
	if err != nil {
		t.Fatalf("ParseMountFlags valid: %v", err)
	}
	want := []MountSpec{
		{Source: "corpus", Target: "/data/corpus"},
		{Source: "logs", Target: "/data/logs"},
		{Source: "bench", Target: ""},
		{Source: "/abs/path/to/data", Target: "/data/custom/sub"},
	}
	if !reflect.DeepEqual(specs, want) {
		t.Fatalf("got %+v, want %+v", specs, want)
	}

	invalidFlags := [][]string{
		{""},
		{"   "},
		{"corpus,"},
		{",corpus"},
		{"corpus,,logs"},
		{":/data/corpus"},
		{"corpus:"},
		{"corpus:/data/corpus:ro"},
		{"corpus:/data"},
		{"corpus:/data/"},
		{"corpus:/workspace/corpus"},
		{"corpus:/etc/passwd"},
		{"corpus:/tmp/x"},
		{"corpus:/mnt/x"},
		{"corpus:/"},
		{"corpus:data/corpus"},
		{"corpus:/data/../etc"},
		{"corpus:/data/a/../b"},
	}
	for _, flags := range invalidFlags {
		if got, err := ParseMountFlags(flags); err == nil {
			t.Fatalf("ParseMountFlags(%v) unexpectedly succeeded: %+v", flags, got)
		}
	}

	// PreValidateMountFlags detects duplicate and nested targets including shorthand collisions.
	for _, tc := range []struct {
		name   string
		flags  []string
		remote bool
	}{
		{"duplicate explicit", []string{"a:/data/x", "b:/data/x"}, true},
		{"duplicate shorthand", []string{"/one/foo", "/two/foo"}, false},
		{"nested parent child", []string{"a:/data/corpus,b:/data/corpus/runs"}, true},
		{"nested child parent", []string{"a:/data/corpus/runs", "b:/data/corpus"}, true},
		{"remote traversal in source", []string{"corpus/../secret"}, true},
		{"remote tilde source", []string{"~/secret:/data/s"}, true},
		{"remote root source", []string{"/:/data/root"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := PreValidateMountFlags(tc.flags, tc.remote); err == nil {
				t.Fatalf("PreValidateMountFlags(%v, remote=%v) expected error", tc.flags, tc.remote)
			}
		})
	}
}

func TestMountAllowlistAndSymlinkEscapeEnforcement(t *testing.T) {
	tmp := t.TempDir()
	mgr := &Manager{
		StateRoot: filepath.Join(tmp, "state"),
	}

	allowedRoot := filepath.Join(tmp, "datasets", "corpus_v2")
	allowedSub := filepath.Join(allowedRoot, "runs", "2026")
	allowedInternalTarget := filepath.Join(allowedRoot, "v1")
	secretDir := filepath.Join(tmp, "datasets", "corpus_v2-secret") // sibling prefix trap!
	outsideDir := filepath.Join(tmp, "outside-secret")
	regularFile := filepath.Join(allowedRoot, "file.txt")

	for _, d := range []string{allowedSub, allowedInternalTarget, secretDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(regularFile, []byte("not-a-dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink inside allowedRoot escaping outside!
	escapeLink := filepath.Join(allowedRoot, "escape")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	// Symlink inside allowedRoot staying inside allowedRoot (permitted).
	internalLink := filepath.Join(allowedRoot, "latest")
	if err := os.Symlink(allowedInternalTarget, internalLink); err != nil {
		t.Fatal(err)
	}

	// 1. Empty allowlist must fail closed in remote controlled mode with clear admin hint.
	if _, err := mgr.ResolveReadOnlyMounts([]string{"corpus"}, true); err == nil {
		t.Fatal("expected fail-closed error when allowlist is empty")
	} else if !strings.Contains(err.Error(), "overstand mount allow") {
		t.Fatalf("expected admin remediation hint in error, got: %v", err)
	}

	// 2. AllowMount validation checks.
	if _, _, err := mgr.AllowMount("../bad", allowedRoot); err == nil {
		t.Fatal("expected invalid alias error")
	}
	if _, _, err := mgr.AllowMount("root", "/"); err == nil {
		t.Fatal("expected refusal to allow host root '/'")
	}
	if _, _, err := mgr.AllowMount("file", regularFile); err == nil {
		t.Fatal("expected refusal to allow regular file")
	}
	if _, _, err := mgr.AllowMount("missing", filepath.Join(tmp, "does-not-exist")); err == nil {
		t.Fatal("expected error for non-existent dir")
	}

	// 3. Register allowlist entry.
	saved, updated, err := mgr.AllowMount("corpus", allowedRoot)
	if err != nil {
		t.Fatalf("AllowMount: %v", err)
	}
	if updated {
		t.Fatalf("expected updated=false on first allow")
	}
	realAllowed, _ := filepath.EvalSymlinks(allowedRoot)
	if saved.HostPath != realAllowed {
		t.Fatalf("saved.HostPath = %q, want %q", saved.HostPath, realAllowed)
	}

	// Updating preserves CreatedAt.
	saved2, updated2, err := mgr.AllowMount("corpus", allowedRoot)
	if err != nil || !updated2 || !saved2.CreatedAt.Equal(saved.CreatedAt) {
		t.Fatalf("expected idempotent update preserving CreatedAt, got saved2=%+v updated=%v err=%v", saved2, updated2, err)
	}

	list, err := mgr.ListAllowedMounts()
	if err != nil || len(list) != 1 || list[0].Alias != "corpus" {
		t.Fatalf("ListAllowedMounts = %+v, err=%v", list, err)
	}

	// 4. Remote controlled mode: valid alias, alias/subpath, internal symlink, and allowed absolute path.
	resolved, err := mgr.ResolveReadOnlyMounts([]string{
		"corpus",                      // defaults to /data/corpus (alias name, NOT corpus_v2!)
		"corpus/runs/2026",            // defaults to /data/2026
		"corpus/latest:/data/current", // internal symlink stays inside allowedRoot
		allowedSub + ":/data/abs-sub", // absolute path inside allowedRoot
	}, true)
	if err != nil {
		t.Fatalf("ResolveReadOnlyMounts remote valid: %v", err)
	}
	if len(resolved) != 4 {
		t.Fatalf("expected 4 resolved mounts, got %d", len(resolved))
	}
	// Sorted by Target with deterministic rodata0..3 tags.
	realSub, _ := filepath.EvalSymlinks(allowedSub)
	realV1, _ := filepath.EvalSymlinks(allowedInternalTarget)
	wantTargets := []struct {
		tag      string
		target   string
		hostPath string
	}{
		{"rodata0", "/data/2026", realSub},
		{"rodata1", "/data/abs-sub", realSub},
		{"rodata2", "/data/corpus", realAllowed},
		{"rodata3", "/data/current", realV1},
	}
	for i, w := range wantTargets {
		if resolved[i].Tag != w.tag || resolved[i].Target != w.target || resolved[i].HostPath != w.hostPath {
			t.Fatalf("mount[%d] = %+v, want %+v", i, resolved[i], w)
		}
	}

	// 5. Remote controlled mode: fail-closed on every escape & unauthorized path!
	blockedRemote := []struct {
		name string
		spec string
	}{
		{"unlisted alias", "other"},
		{"outside absolute dir", outsideDir + ":/data/out"},
		{"sibling prefix trap", secretDir + ":/data/trap"},
		{"symlink escape via alias subpath", "corpus/escape:/data/esc"},
		{"symlink escape via absolute path", escapeLink + ":/data/esc"},
		{"dotdot traversal via alias", "corpus/../outside-secret:/data/esc"},
		{"dotdot traversal via absolute", allowedRoot + "/../outside-secret:/data/esc"},
		{"regular file via alias", "corpus/file.txt:/data/file"},
		{"relative path", "./datasets:/data/rel"},
		{"host root", "/:/data/root"},
	}
	for _, tc := range blockedRemote {
		t.Run("remote_block_"+tc.name, func(t *testing.T) {
			if got, err := mgr.ResolveReadOnlyMounts([]string{tc.spec}, true); err == nil {
				t.Fatalf("expected %q to be rejected in remote mode, got %+v", tc.spec, got)
			}
		})
	}

	// 6. Local mode: allows arbitrary existing local directory AND local allowlist aliases,
	// still refuses host root '/' and symlink escape through an alias.
	localRes, err := mgr.ResolveReadOnlyMounts([]string{
		outsideDir + ":/data/local-out",
		secretDir, // defaults to /data/corpus_v2-secret
		"corpus",  // resolved via local allowlist -> /data/corpus
	}, false)
	if err != nil {
		t.Fatalf("ResolveReadOnlyMounts local valid: %v", err)
	}
	if len(localRes) != 3 {
		t.Fatalf("expected 3 local resolved mounts, got %d", len(localRes))
	}
	if _, err := mgr.ResolveReadOnlyMounts([]string{"/:/data/root"}, false); err == nil {
		t.Fatal("expected local mode to reject host root '/'")
	}
	if _, err := mgr.ResolveReadOnlyMounts([]string{"corpus/escape:/data/esc"}, false); err == nil {
		t.Fatal("expected alias symlink escape to be rejected even in local mode")
	}

	// 7. RemoveAllowedMount.
	if _, err := mgr.RemoveAllowedMount("corpus"); err != nil {
		t.Fatalf("RemoveAllowedMount: %v", err)
	}
	if _, err := mgr.RemoveAllowedMount("corpus"); err == nil {
		t.Fatal("expected error removing already-deleted alias")
	}
}

func TestMultiVirtiofsdLifecycleAndMountMismatchFailClosed(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "repo")
	dirA := filepath.Join(tmp, "data-corpus")
	dirB := filepath.Join(tmp, "data-logs")
	dirC := filepath.Join(tmp, "data-extra")
	for _, d := range []string{repo, dirA, dirB, dirC} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// 1. Start sandbox with 2 read-only mounts (comma-separated + shorthand mix).
	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Mounts:           []string{dirA + ":/data/corpus," + dirB},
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
		t.Fatalf("Up with 2 mounts: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), st.Name) }()

	if len(st.ReadOnlyMounts) != 2 {
		t.Fatalf("expected 2 ReadOnlyMounts, got %+v", st.ReadOnlyMounts)
	}
	// Sorted by target: /data/corpus (rodata0), /data/data-logs (rodata1)
	if st.ReadOnlyMounts[0].Tag != "rodata0" || st.ReadOnlyMounts[0].Target != "/data/corpus" {
		t.Fatalf("unexpected mount[0]: %+v", st.ReadOnlyMounts[0])
	}
	if st.ReadOnlyMounts[1].Tag != "rodata1" || st.ReadOnlyMounts[1].Target != "/data/data-logs" {
		t.Fatalf("unexpected mount[1]: %+v", st.ReadOnlyMounts[1])
	}
	if filepath.Base(st.ReadOnlyMounts[0].Socket) != "virtiofs-m0.sock" || filepath.Base(st.ReadOnlyMounts[1].Socket) != "virtiofs-m1.sock" {
		t.Fatalf("unexpected mount sockets: %q, %q", st.ReadOnlyMounts[0].Socket, st.ReadOnlyMounts[1].Socket)
	}
	if filepath.Base(st.ReadOnlyMounts[0].Log) != "virtiofs-m0.log" || filepath.Base(st.ReadOnlyMounts[1].Log) != "virtiofs-m1.log" {
		t.Fatalf("unexpected mount logs: %q, %q", st.ReadOnlyMounts[0].Log, st.ReadOnlyMounts[1].Log)
	}
	pid0, pid1 := st.ReadOnlyMounts[0].PID, st.ReadOnlyMounts[1].PID
	if !processAlive(pid0) || !processAlive(pid1) || pid0 == pid1 || pid0 == st.VirtiofsdPID {
		t.Fatalf("expected distinct live virtiofsd PIDs: ws=%d m0=%d m1=%d", st.VirtiofsdPID, pid0, pid1)
	}

	// Verify VmConfig sent to Cloud Hypervisor has Memory.Shared=true, 3 Fs entries, and overstand.ro_mounts cmdline.
	assertVMConfig := func(stage string, cur *InstanceState, wantShared bool, wantTags []string, wantSpecs []guest.ReadOnlyMountSpec) {
		t.Helper()
		info, err := chclient.New(cur.APISocket).Info(ctx)
		if err != nil {
			t.Fatalf("%s: vm.info: %v", stage, err)
		}
		if info.Config.Memory == nil || info.Config.Memory.Shared != wantShared {
			t.Fatalf("%s: Memory.Shared = %+v, want %v", stage, info.Config.Memory, wantShared)
		}
		gotTags := make([]string, 0, len(info.Config.Fs))
		for _, f := range info.Config.Fs {
			gotTags = append(gotTags, f.Tag)
		}
		if !reflect.DeepEqual(gotTags, wantTags) {
			t.Fatalf("%s: VmConfig.Fs tags = %v, want %v", stage, gotTags, wantTags)
		}
		var roB64 string
		for _, tok := range strings.Fields(info.Config.Payload.Cmdline) {
			if strings.HasPrefix(tok, "overstand.ro_mounts=") {
				roB64 = strings.TrimPrefix(tok, "overstand.ro_mounts=")
			}
		}
		if roB64 == "" {
			t.Fatalf("%s: missing overstand.ro_mounts in cmdline %q", stage, info.Config.Payload.Cmdline)
		}
		raw, err := base64.RawURLEncoding.DecodeString(roB64)
		if err != nil {
			t.Fatalf("%s: decode overstand.ro_mounts: %v", stage, err)
		}
		var gotSpecs []guest.ReadOnlyMountSpec
		if err := json.Unmarshal(raw, &gotSpecs); err != nil {
			t.Fatalf("%s: unmarshal overstand.ro_mounts: %v", stage, err)
		}
		if !reflect.DeepEqual(gotSpecs, wantSpecs) {
			t.Fatalf("%s: ro_mounts = %+v, want %+v", stage, gotSpecs, wantSpecs)
		}
	}

	wantSpecs := []guest.ReadOnlyMountSpec{
		{Tag: "rodata0", Target: "/data/corpus"},
		{Tag: "rodata1", Target: "/data/data-logs"},
	}
	assertVMConfig("initial boot", st, true, []string{"hostworkspace", "rodata0", "rodata1"}, wantSpecs)

	// 2. Idempotent reuse with matching mounts in reversed order succeeds.
	reused, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Mounts:           []string{dirB, dirA + ":/data/corpus"},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil || !reused.ReusedExisting || reused.CHPID != st.CHPID {
		t.Fatalf("expected idempotent reuse for matching mounts, got reused=%+v err=%v", reused, err)
	}

	// 3. Running mount mismatch MUST Fail-Closed with --recreate guidance.
	for _, mismatch := range [][]string{
		{dirA + ":/data/corpus"},                          // removed mount
		{dirA + ":/data/corpus", dirB, dirC + ":/data/c"}, // added mount
		{dirC + ":/data/corpus", dirB},                    // changed host source
		{dirA + ":/data/renamed", dirB},                   // changed target
	} {
		_, err := mgr.Up(ctx, UpOptions{
			WorkDir:          repo,
			Mounts:           mismatch,
			KernelPath:       kernel,
			BaseRootfsPath:   rootfs,
			CloudHypervisor:  mockCH,
			Virtiofsd:        mockVirtiofsd,
			WaitSSH:          true,
			WaitTimeout:      5 * time.Second,
			DisableNetDaemon: true,
		})
		if err == nil {
			t.Fatalf("expected Fail-Closed mismatch error for %v", mismatch)
		}
		if !strings.Contains(err.Error(), "--recreate") {
			t.Fatalf("expected --recreate hint in mismatch error, got: %v", err)
		}
	}
	// Original processes must still be alive untouched after rejected mismatch.
	if !processAlive(st.CHPID) || !processAlive(pid0) || !processAlive(pid1) {
		t.Fatalf("rejected mismatch must not tear down running sandbox processes")
	}

	// 4. Stop -> verify all extra virtiofsd PIDs stopped and cleared in state.json -> Wake.
	if _, err := mgr.Stop(ctx, st.Name, StopOptions{GraceTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if processAlive(pid0) || processAlive(pid1) {
		t.Fatalf("expected extra virtiofsd PIDs (%d, %d) terminated on Stop", pid0, pid1)
	}
	stoppedState, err := mgr.LoadState(st.Name)
	if err != nil {
		t.Fatalf("LoadState after stop: %v", err)
	}
	if stoppedState.ReadOnlyMounts[0].PID != 0 || stoppedState.ReadOnlyMounts[1].PID != 0 {
		t.Fatalf("expected cleared mount PIDs after stop, got %+v", stoppedState.ReadOnlyMounts)
	}

	// Wake from stopped restores both extra virtiofsd processes.
	woken, err := mgr.EnsureRunning(ctx, st.Name, WakeOptions{
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("EnsureRunning from stopped: %v", err)
	}
	wPid0, wPid1 := woken.ReadOnlyMounts[0].PID, woken.ReadOnlyMounts[1].PID
	if !processAlive(wPid0) || !processAlive(wPid1) {
		t.Fatalf("expected both extra virtiofsd PIDs alive after wake: %d, %d", wPid0, wPid1)
	}
	assertVMConfig("wake from stopped", woken, true, []string{"hostworkspace", "rodata0", "rodata1"}, wantSpecs)

	// 5. Archive -> verify extra virtiofsd terminated -> Wake from archived -> Down.
	if _, err := mgr.Archive(ctx, st.Name, ArchiveOptions{StopIfRunning: true, GraceTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if processAlive(wPid0) || processAlive(wPid1) {
		t.Fatalf("expected extra virtiofsd PIDs (%d, %d) terminated on Archive", wPid0, wPid1)
	}
	wokenArch, err := mgr.EnsureRunning(ctx, st.Name, WakeOptions{
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("EnsureRunning from archived: %v", err)
	}
	aPid0, aPid1 := wokenArch.ReadOnlyMounts[0].PID, wokenArch.ReadOnlyMounts[1].PID
	if !processAlive(aPid0) || !processAlive(aPid1) {
		t.Fatalf("expected both extra virtiofsd PIDs alive after archived wake: %d, %d", aPid0, aPid1)
	}
	assertVMConfig("wake from archived", wokenArch, true, []string{"hostworkspace", "rodata0", "rodata1"}, wantSpecs)

	// 6. Recreate with a new mount list cleanly replaces old mounts and stops old virtiofsd PIDs.
	recreated, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Mounts:           []string{dirC + ":/data/extra"},
		Recreate:         true,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up --recreate with new mount: %v", err)
	}
	if processAlive(aPid0) || processAlive(aPid1) {
		t.Fatalf("expected old extra virtiofsd PIDs terminated on --recreate")
	}
	if len(recreated.ReadOnlyMounts) != 1 || recreated.ReadOnlyMounts[0].Target != "/data/extra" || !processAlive(recreated.ReadOnlyMounts[0].PID) {
		t.Fatalf("unexpected recreated mounts: %+v", recreated.ReadOnlyMounts)
	}
	rPid := recreated.ReadOnlyMounts[0].PID

	// 7. Down destroys everything including extra virtiofsd.
	if err := mgr.Down(ctx, recreated.Name); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if processAlive(rPid) {
		t.Fatalf("expected extra virtiofsd PID %d terminated on Down", rPid)
	}
}

func TestMountlessWorkDirWithReadOnlyMountsSetsSharedMemory(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	dataDir := filepath.Join(tmp, "corpus")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// --work-dir none + --mount MUST enable Memory.Shared=true and launch virtiofsd for the data mount only.
	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:          WorkDirNone,
		Mounts:           []string{dataDir},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up --work-dir none --mount: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), st.Name) }()

	if st.WorkDir != "" || st.VirtiofsdPID != 0 {
		t.Fatalf("expected mountless workspace (WorkDir='', VirtiofsdPID=0), got WorkDir=%q VirtiofsdPID=%d", st.WorkDir, st.VirtiofsdPID)
	}
	if len(st.ReadOnlyMounts) != 1 || st.ReadOnlyMounts[0].Target != "/data/corpus" || !processAlive(st.ReadOnlyMounts[0].PID) {
		t.Fatalf("expected 1 active read-only mount at /data/corpus, got %+v", st.ReadOnlyMounts)
	}

	info, err := chclient.New(st.APISocket).Info(ctx)
	if err != nil {
		t.Fatalf("vm.info: %v", err)
	}
	if info.Config.Memory == nil || !info.Config.Memory.Shared {
		t.Fatalf("expected Memory.Shared=true when --work-dir none has --mount, got %+v", info.Config.Memory)
	}
	if len(info.Config.Fs) != 1 || info.Config.Fs[0].Tag != "rodata0" {
		t.Fatalf("expected single VmConfig.Fs tag rodata0, got %+v", info.Config.Fs)
	}
	if !strings.Contains(info.Config.Payload.Cmdline, "overstand.workspace_tag=none") ||
		!strings.Contains(info.Config.Payload.Cmdline, "overstand.ro_mounts=") {
		t.Fatalf("unexpected cmdline: %q", info.Config.Payload.Cmdline)
	}

	// Adding a mount to a running mountless sandbox without mounts must also Fail-Closed.
	stPlain, err := mgr.Up(ctx, UpOptions{
		Name:             "plain-mountless",
		WorkDir:          WorkDirNone,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up plain mountless: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), stPlain.Name) }()

	if _, err := mgr.Up(ctx, UpOptions{
		Name:             "plain-mountless",
		WorkDir:          WorkDirNone,
		Mounts:           []string{dataDir},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	}); err == nil || !strings.Contains(err.Error(), "--recreate") {
		t.Fatalf("expected --recreate error when adding --mount to existing sandbox without mounts, got: %v", err)
	}
}

func TestRemoteClientUpEnforcesAllowlistAndRevocationOnWake(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	allowedDir := filepath.Join(tmp, "allowed-corpus")
	secretDir := filepath.Join(tmp, "secret")
	for _, d := range []string{allowedDir, secretDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Remote client without allowlist -> Fail-Closed.
	if _, err := mgr.Up(ctx, UpOptions{
		WorkDir:          WorkDirNone,
		ClientID:         "cid-agent-1",
		Mounts:           []string{secretDir + ":/data/secret"},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	}); err == nil {
		t.Fatal("expected fail-closed rejection for remote client with no allowlist")
	}

	// Host admin allows 'corpus'.
	if _, _, err := mgr.AllowMount("corpus", allowedDir); err != nil {
		t.Fatalf("AllowMount: %v", err)
	}

	// Remote client requesting unlisted path -> still Fail-Closed.
	if _, err := mgr.Up(ctx, UpOptions{
		WorkDir:          WorkDirNone,
		ClientID:         "cid-agent-1",
		Mounts:           []string{secretDir + ":/data/secret"},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	}); err == nil {
		t.Fatal("expected fail-closed rejection for remote client requesting unlisted host path")
	}

	// Remote client requesting allowed alias -> succeeds.
	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:          WorkDirNone,
		ClientID:         "cid-agent-1",
		Mounts:           []string{"corpus"},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("remote Up with allowed alias: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), st.Name) }()

	if _, err := mgr.Stop(ctx, st.Name, StopOptions{GraceTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// Admin revokes 'corpus': waking the stopped remote client sandbox MUST now Fail-Closed!
	if _, err := mgr.RemoveAllowedMount("corpus"); err != nil {
		t.Fatalf("RemoveAllowedMount: %v", err)
	}
	if _, err := mgr.EnsureRunning(ctx, st.Name, WakeOptions{
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	}); err == nil {
		t.Fatal("expected wake to Fail-Closed after host admin revoked mount alias")
	}
}
