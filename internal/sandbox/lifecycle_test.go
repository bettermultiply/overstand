package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestGracefulStopPreservesDiskAndAutoWakesWithNotice(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "proj-stop-wake")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Fresh boot with --net none: cmdline must pass overstand.preserve_overlay=0.
	st1, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		NetMode:          "none",
		NetModeExplicit:  true,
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
		t.Fatalf("initial Up: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st1.Name) }()

	if st1.RestartedFrom != "" || st1.ReusedExisting {
		t.Fatalf("fresh boot should not report RestartedFrom/ReusedExisting: %+v", st1)
	}
	chLog1, err := os.ReadFile(st1.CHLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(chLog1), "overstand.preserve_overlay=0") {
		t.Fatalf("expected preserve_overlay=0 on fresh boot, got log:\n%s", string(chLog1))
	}

	// Simulate mutations written inside the guest's ext4 disk (/workspace upperdir & packages).
	mutatedPayload := "disk-with-workspace-upper-and-installed-packages"
	if err := os.WriteFile(st1.RootfsCopy, []byte(mutatedPayload), 0o600); err != nil {
		t.Fatal(err)
	}

	origCHPID := st1.CHPID
	origVfsPID := st1.VirtiofsdPID

	// 2. Gracefully stop the sandbox.
	stopRes, err := mgr.Stop(ctx, st1.Name, StopOptions{GraceTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if stopRes.AlreadyStopped {
		t.Fatalf("expected AlreadyStopped=false on running sandbox")
	}
	if stopRes.Instance.StoppedAt == nil {
		t.Fatalf("expected StoppedAt timestamp to be recorded")
	}
	if processAlive(origCHPID) || processAlive(origVfsPID) {
		t.Fatalf("expected CH (%d) and virtiofsd (%d) stopped", origCHPID, origVfsPID)
	}

	// Verify graceful shutdown went through standd's control vsock channel before VMM kill.
	chLogAfterStop, _ := os.ReadFile(st1.CHLog)
	if !strings.Contains(string(chLogAfterStop), "SHUTDOWN_VIA=ctrl_vsock") {
		t.Fatalf("expected graceful shutdown via standd control vsock, got log:\n%s", string(chLogAfterStop))
	}

	// Stopping an already stopped sandbox is idempotent.
	stopRes2, err := mgr.Stop(ctx, st1.Name, StopOptions{GraceTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("idempotent Stop: %v", err)
	}
	if !stopRes2.AlreadyStopped {
		t.Fatalf("expected AlreadyStopped=true on second Stop")
	}

	// List must report status="stopped" while preserving RootfsCopy on disk.
	items, err := mgr.List(ctx)
	if err != nil || len(items) != 1 || items[0].Status != "stopped" {
		t.Fatalf("expected single stopped instance in List, got %+v (err=%v)", items, err)
	}
	diskWhileStopped, err := os.ReadFile(st1.RootfsCopy)
	if err != nil || string(diskWhileStopped) != mutatedPayload {
		t.Fatalf("expected disk preserved while stopped, got %q (err=%v)", string(diskWhileStopped), err)
	}

	// 3. Auto-wake via EnsureRunning (used by `ssh overstand` / `overstand dial`).
	woken, err := mgr.EnsureRunning(ctx, st1.Name, WakeOptions{
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("EnsureRunning: %v", err)
	}
	if woken.RestartedFrom != "stopped" {
		t.Fatalf("expected RestartedFrom=\"stopped\", got %q", woken.RestartedFrom)
	}
	if woken.NetMode != "none" {
		t.Fatalf("expected previous NetMode=\"none\" preserved across wake, got %q", woken.NetMode)
	}
	notice := RestartNoticeText(woken.Name, woken.RestartedFrom)
	if !strings.Contains(notice, "restarted from stopped state") || !strings.Contains(notice, "processes and /tmp state are gone") {
		t.Fatalf("unexpected restart notice: %q", notice)
	}

	// Disk contents must still match mutatedPayload (not re-cloned from base rootfs),
	// and kernel cmdline must pass overstand.preserve_overlay=1.
	diskAfterWake, err := os.ReadFile(woken.RootfsCopy)
	if err != nil || string(diskAfterWake) != mutatedPayload {
		t.Fatalf("expected disk preserved after wake, got %q (err=%v)", string(diskAfterWake), err)
	}
	chLogAfterWake, _ := os.ReadFile(woken.CHLog)
	if !strings.Contains(string(chLogAfterWake), "overstand.preserve_overlay=1") {
		t.Fatalf("expected preserve_overlay=1 on wake boot, got log:\n%s", string(chLogAfterWake))
	}

	// 4. Stop again, then run `Up` without --recreate -> wakes preserved disk;
	// then run `Up --recreate` -> resets disk back to clean base image.
	if _, err := mgr.Stop(ctx, woken.Name, StopOptions{GraceTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	wokenViaUp, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up on stopped sandbox: %v", err)
	}
	if wokenViaUp.RestartedFrom != "stopped" || wokenViaUp.NetMode != "none" {
		t.Fatalf("expected Up to wake stopped sandbox preserving net=none, got %+v", wokenViaUp)
	}

	recreated, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Recreate:         true,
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
		t.Fatalf("Up --recreate: %v", err)
	}
	if recreated.RestartedFrom != "" {
		t.Fatalf("expected fresh boot on --recreate, got RestartedFrom=%q", recreated.RestartedFrom)
	}
	diskAfterRecreate, _ := os.ReadFile(recreated.RootfsCopy)
	if string(diskAfterRecreate) != "fake-rootfs-base" {
		t.Fatalf("expected clean base image after --recreate, got %q", string(diskAfterRecreate))
	}
}

func TestStoppedSandboxMultiSessionIsolation(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "shared-multi-agent")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sess1 := &SessionContext{SessionKey: "PI_SESSION_ID=agent-1", SessionSource: "PI_SESSION_ID"}
	sess2 := &SessionContext{SessionKey: "PI_SESSION_ID=agent-2", SessionSource: "PI_SESSION_ID"}

	// Agent 1 boots and customizes its sandbox, then stops it.
	st1, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sess1,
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
		t.Fatalf("agent-1 Up: %v", err)
	}
	defer func() { _, _ = mgr.DownAll(ctx) }()

	if err := os.WriteFile(st1.RootfsCopy, []byte("agent-1-private-work"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Stop(ctx, st1.Name, StopOptions{GraceTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("agent-1 Stop: %v", err)
	}

	// Agent 2 in the same directory runs `overstand up`: must NOT hijack Agent 1's stopped sandbox!
	st2, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sess2,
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
		t.Fatalf("agent-2 Up: %v", err)
	}
	if st2.Name == st1.Name {
		t.Fatalf("agent-2 hijacked agent-1's stopped sandbox %q", st1.Name)
	}
	if st2.RestartedFrom != "" {
		t.Fatalf("expected fresh sandbox for agent-2, got RestartedFrom=%q", st2.RestartedFrom)
	}

	// Agent 1 resumes and runs `overstand up`: must wake Agent 1's own stopped sandbox with its disk intact.
	st1Woken, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sess1,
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
		t.Fatalf("agent-1 wake Up: %v", err)
	}
	if st1Woken.Name != st1.Name || st1Woken.RestartedFrom != "stopped" {
		t.Fatalf("expected agent-1 to wake %q from stopped, got %+v", st1.Name, st1Woken)
	}
	gotDisk1, _ := os.ReadFile(st1Woken.RootfsCopy)
	if string(gotDisk1) != "agent-1-private-work" {
		t.Fatalf("agent-1 disk corrupted: %q", string(gotDisk1))
	}
}

func TestArchiveAndAutoWakePreservesSparsityAndReportsArchivedNotice(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "proj-archive")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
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
		t.Fatalf("Up: %v", err)
	}
	defer func() { _, _ = mgr.DownAll(ctx) }()

	// Replace RootfsCopy with a 32 MiB sparse disk containing 512 KiB non-zero payload
	// and 4 MiB dense zero blocks to test end-to-end sparse archival & wake.
	const logicalBytes = 32 * 1024 * 1024
	f, err := os.OpenFile(st.RootfsCopy, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(logicalBytes); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("overstand-overlay-upper-file-content!"), 14000) // ~518 KiB
	if _, err := f.WriteAt(payload, 8*1024*1024); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4*1024*1024), 12*1024*1024); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	wantSHA := fileSHA256(t, st.RootfsCopy)

	// 1. Archive directly from running state (StopIfRunning=true gracefully stops first).
	archRes, err := mgr.Archive(ctx, st.Name, ArchiveOptions{
		GraceTimeout:  5 * time.Second,
		StopIfRunning: true,
		ZstdLevel:     3,
	})
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if !archRes.WasRunning || archRes.AlreadyArchived {
		t.Fatalf("unexpected ArchiveResult: %+v", archRes)
	}
	if _, err := os.Stat(st.RootfsCopy); !os.IsNotExist(err) {
		t.Fatalf("expected uncompressed RootfsCopy removed after Archive, err=%v", err)
	}
	if !fileExists(archRes.Instance.RootfsArchive) {
		t.Fatalf("expected archive file at %s", archRes.Instance.RootfsArchive)
	}

	// List must report status="archived".
	items, err := mgr.List(ctx)
	if err != nil || len(items) != 1 || items[0].Status != "archived" {
		t.Fatalf("expected status=\"archived\" in List, got %+v (err=%v)", items, err)
	}

	// Calling Stop on an archived sandbox must keep it in "archived" state.
	stopRes, err := mgr.Stop(ctx, st.Name, StopOptions{GraceTimeout: 2 * time.Second})
	if err != nil || !stopRes.AlreadyStopped {
		t.Fatalf("expected Stop on archived sandbox to report AlreadyStopped, got %+v (err=%v)", stopRes, err)
	}
	itemsAfterStop, _ := mgr.List(ctx)
	if len(itemsAfterStop) != 1 || itemsAfterStop[0].Status != "archived" {
		t.Fatalf("expected archived status preserved after Stop, got %+v", itemsAfterStop)
	}

	// 2. Wake from archived via EnsureRunning -> decompresses sparsely, deletes archive, boots with preserve_overlay=1.
	woken, err := mgr.EnsureRunning(ctx, st.Name, WakeOptions{
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("EnsureRunning from archived: %v", err)
	}
	if woken.RestartedFrom != "archived" {
		t.Fatalf("expected RestartedFrom=\"archived\", got %q", woken.RestartedFrom)
	}
	notice := RestartNoticeText(woken.Name, woken.RestartedFrom)
	if !strings.Contains(notice, "restarted from archived state") {
		t.Fatalf("expected archived restart notice, got %q", notice)
	}
	if fileExists(archRes.Instance.RootfsArchive) {
		t.Fatalf("expected archive file removed after successful wake")
	}

	// Verify restored disk is bit-for-bit identical AND physically sparse on Linux.
	if gotSHA := fileSHA256(t, woken.RootfsCopy); gotSHA != wantSHA {
		t.Fatalf("restored disk SHA-256 mismatch after wake from archived")
	}
	if runtime.GOOS == "linux" {
		info, err := os.Stat(woken.RootfsCopy)
		if err != nil {
			t.Fatal(err)
		}
		if alloc := fileAllocatedBytes(info); alloc > 2*1024*1024 {
			t.Fatalf("expected restored 32 MiB disk to remain sparse (<2 MiB allocated), got %d bytes", alloc)
		}
	}

	// 3. Archive again and verify SaveTemplate works directly from archived state!
	if _, err := mgr.Archive(ctx, woken.Name, ArchiveOptions{StopIfRunning: true}); err != nil {
		t.Fatalf("second Archive: %v", err)
	}
	tplMeta, err := mgr.SaveTemplate(ctx, SaveTemplateOptions{
		InstanceName: woken.Name,
		TemplateName: "from-archive",
	})
	if err != nil {
		t.Fatalf("SaveTemplate from archived sandbox: %v", err)
	}
	if gotTplSHA := fileSHA256(t, tplMeta.RootfsPath); gotTplSHA != wantSHA {
		t.Fatalf("template saved from archived sandbox had mismatched SHA-256")
	}
}

func TestUpRefreshesWorkspaceSnapshotSmoothly(t *testing.T) {
	_, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	slot := "demo-1234567890ab"
	// Prepare & commit rev-1.
	staging1, err := mgr.PrepareWorkspaceStaging(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceStaging 1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staging1.StagingPath, "app.go"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rev1Path, err := mgr.CommitWorkspaceStaging(slot, staging1.RevID)
	if err != nil {
		t.Fatalf("CommitWorkspaceStaging 1: %v", err)
	}

	// 1. Initial boot on rev-1.
	st1, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		WorkspaceRev:     staging1.RevID,
		NetMode:          "none",
		NetModeExplicit:  true,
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
		t.Fatalf("initial Up on rev-1: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st1.Name) }()

	// Write marker into guest rootfs disk to verify disk & caches are preserved across refresh.
	diskMarker := "preserved-guest-disk-and-caches"
	if err := os.WriteFile(st1.RootfsCopy, []byte(diskMarker), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Prepare & commit rev-2 with identical hardlinked file -> must reuse without restarting!
	staging2, err := mgr.PrepareWorkspaceStaging(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceStaging 2: %v", err)
	}
	if err := os.Link(filepath.Join(rev1Path, "app.go"), filepath.Join(staging2.StagingPath, "app.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CommitWorkspaceStaging(slot, staging2.RevID); err != nil {
		t.Fatalf("CommitWorkspaceStaging 2: %v", err)
	}

	st2, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		WorkspaceRev:     staging2.RevID,
		NetMode:          "none",
		NetModeExplicit:  true,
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
		t.Fatalf("Up on identical rev-2: %v", err)
	}
	if !st2.ReusedExisting || st2.CHPID != st1.CHPID || st2.WorkspaceRefreshed {
		t.Fatalf("expected identical snapshot to reuse running sandbox without restart: st2=%+v (orig PID=%d)", st2, st1.CHPID)
	}

	// 3. Prepare & commit rev-3 with modified file -> must smoothly restart onto rev-3 while preserving disk!
	staging3, err := mgr.PrepareWorkspaceStaging(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceStaging 3: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staging3.StagingPath, "app.go"), []byte("v2-changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rev3Path, err := mgr.CommitWorkspaceStaging(slot, staging3.RevID)
	if err != nil {
		t.Fatalf("CommitWorkspaceStaging 3: %v", err)
	}

	st3, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		WorkspaceRev:     staging3.RevID,
		NetMode:          "none",
		NetModeExplicit:  true,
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
		t.Fatalf("Up on modified rev-3: %v", err)
	}
	if st3.ReusedExisting || st3.RestartedFrom != "workspace-refresh" || !st3.WorkspaceRefreshed {
		t.Fatalf("expected workspace-refresh restart, got %+v", st3)
	}
	if filepath.Clean(st3.WorkDir) != filepath.Clean(rev3Path) {
		t.Fatalf("expected WorkDir updated to %s, got %s", rev3Path, st3.WorkDir)
	}
	if st3.CHPID == st1.CHPID {
		t.Fatalf("expected new CHPID after smooth restart, still %d", st3.CHPID)
	}
	diskAfter, err := os.ReadFile(st3.RootfsCopy)
	if err != nil {
		t.Fatal(err)
	}
	if string(diskAfter) != diskMarker {
		t.Fatalf("expected guest disk preserved across workspace refresh, got %q", string(diskAfter))
	}
	chLog3, _ := os.ReadFile(st3.CHLog)
	if !strings.Contains(string(chLog3), "overstand.preserve_overlay=0") {
		t.Fatalf("expected preserve_overlay=0 when refreshing workspace snapshot, got log:\n%s", string(chLog3))
	}
}

func TestStopAllAndArchiveAllFilterByClientID(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer func() { _, _ = mgr.DownAll(ctx) }()

	makeDir := func(sub string) string {
		d := filepath.Join(tmp, sub)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		return d
	}

	boot := func(name, dir, clientID string) *InstanceState {
		st, err := mgr.Up(ctx, UpOptions{
			Name:             name,
			WorkDir:          dir,
			ClientID:         clientID,
			NetMode:          "none",
			NetModeExplicit:  true,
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
			t.Fatalf("Up %s: %v", name, err)
		}
		return st
	}

	stA := boot("sb-client-a", makeDir("dir-a"), "client-a")
	stB := boot("sb-client-b", makeDir("dir-b"), "client-b")
	stLocal := boot("sb-local", makeDir("dir-local"), "")

	// Invalid client ID must be rejected.
	if _, err := mgr.StopAll(ctx, StopOptions{ClientID: "../bad", GraceTimeout: 2 * time.Second}); err == nil {
		t.Fatalf("expected StopAll with invalid client ID to fail")
	}
	if _, err := mgr.ArchiveAll(ctx, ArchiveOptions{ClientID: "../bad", GraceTimeout: 2 * time.Second}); err == nil {
		t.Fatalf("expected ArchiveAll with invalid client ID to fail")
	}

	// StopAll scoped to client-a must only stop sb-client-a.
	stopped, err := mgr.StopAll(ctx, StopOptions{ClientID: "client-a", GraceTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("StopAll(client-a): %v", err)
	}
	if stopped != 1 {
		t.Fatalf("expected 1 stopped sandbox for client-a, got %d", stopped)
	}

	statusByName := func() map[string]string {
		items, err := mgr.List(ctx)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		m := make(map[string]string, len(items))
		for _, it := range items {
			m[it.Name] = it.Status
		}
		return m
	}

	stMap := statusByName()
	if stMap[stA.Name] != "stopped" || stMap[stB.Name] != "running" || stMap[stLocal.Name] != "running" {
		t.Fatalf("unexpected statuses after StopAll(client-a): %v", stMap)
	}

	// ArchiveAll scoped to client-a must only archive sb-client-a.
	archived, err := mgr.ArchiveAll(ctx, ArchiveOptions{ClientID: "client-a", StopIfRunning: true, GraceTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ArchiveAll(client-a): %v", err)
	}
	if len(archived) != 1 || archived[0].Instance.Name != stA.Name {
		t.Fatalf("expected only %s archived for client-a, got %+v", stA.Name, archived)
	}

	stMap = statusByName()
	if stMap[stA.Name] != "archived" || stMap[stB.Name] != "running" || stMap[stLocal.Name] != "running" {
		t.Fatalf("unexpected statuses after ArchiveAll(client-a): %v", stMap)
	}

	// ArchiveAll with StopIfRunning=true scoped to client-b must stop & archive only sb-client-b.
	archivedB, err := mgr.ArchiveAll(ctx, ArchiveOptions{ClientID: "client-b", StopIfRunning: true, GraceTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ArchiveAll(client-b): %v", err)
	}
	if len(archivedB) != 1 || archivedB[0].Instance.Name != stB.Name {
		t.Fatalf("expected only %s archived for client-b, got %+v", stB.Name, archivedB)
	}

	stMap = statusByName()
	if stMap[stA.Name] != "archived" || stMap[stB.Name] != "archived" || stMap[stLocal.Name] != "running" {
		t.Fatalf("unexpected statuses after ArchiveAll(client-b): %v", stMap)
	}
}

