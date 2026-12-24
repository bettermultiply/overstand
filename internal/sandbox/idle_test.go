package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseIdlePolicy(t *testing.T) {
	for _, off := range []string{"0", "0s", "off", "OFF", "none", "false", "disabled"} {
		d, disabled, err := ParseIdlePolicy(off)
		if err != nil || !disabled || d != 0 {
			t.Fatalf("ParseIdlePolicy(%q) = (%v, %v, %v), want (0, true, nil)", off, d, disabled, err)
		}
	}
	d, disabled, err := ParseIdlePolicy("15m")
	if err != nil || disabled || d != 15*time.Minute {
		t.Fatalf("ParseIdlePolicy(\"15m\") = (%v, %v, %v), want (15m, false, nil)", d, disabled, err)
	}
	if _, _, err := ParseIdlePolicy("-5m"); err == nil {
		t.Fatalf("expected error for negative duration")
	}
}

func TestIdleGCRespectsActiveSessionLeaseAndAdvancesRunningToStoppedToArchived(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repoActive := filepath.Join(tmp, "repo-active")
	repoIdle := filepath.Join(tmp, "repo-idle")
	repoPinned := filepath.Join(tmp, "repo-pinned")
	for _, d := range []string{repoActive, repoIdle, repoPinned} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	stActive, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repoActive,
		IdleStop:         "10m",
		IdleArchive:      "1h",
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
		t.Fatalf("Up repoActive: %v", err)
	}

	stIdle, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repoIdle,
		IdleStop:         "10m",
		IdleArchive:      "1h",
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
		t.Fatalf("Up repoIdle: %v", err)
	}

	stPinned, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repoPinned,
		IdleStop:         "off",
		IdleArchive:      "off",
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
		t.Fatalf("Up repoPinned: %v", err)
	}
	defer func() { _, _ = mgr.DownAll(ctx) }()

	// Hold a live SSH session lease on stActive!
	releaseLease, err := mgr.AcquireSessionLease(stActive.Name)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	defer releaseLease()

	// 1. Advance synthetic clock by +15m (>= 10m idle-stop):
	//    - stIdle (0 sessions) must transition running -> stopped
	//    - stActive (1 active session lease) must remain running
	//    - stPinned (idle-stop=off) must remain running
	t15m := time.Now().UTC().Add(15 * time.Minute)
	dryActions, err := mgr.GC(ctx, GCOptions{Now: t15m, DryRun: true})
	if err != nil {
		t.Fatalf("GC dry-run: %v", err)
	}
	if len(dryActions) != 1 || dryActions[0].Name != stIdle.Name || dryActions[0].ToStatus != "stopped" {
		t.Fatalf("expected only stIdle (%s) in dry-run actions, got %+v", stIdle.Name, dryActions)
	}

	actions1, err := mgr.GC(ctx, GCOptions{Now: t15m, GraceTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("GC stage 1: %v", err)
	}
	if len(actions1) != 1 || actions1[0].Name != stIdle.Name || actions1[0].FromStatus != "running" || actions1[0].ToStatus != "stopped" {
		t.Fatalf("unexpected stage 1 GC actions: %+v", actions1)
	}

	items1, err := mgr.ListAt(ctx, t15m)
	if err != nil {
		t.Fatal(err)
	}
	statusByName := map[string]InstanceStatus{}
	for _, it := range items1 {
		statusByName[it.Name] = it
	}
	if statusByName[stActive.Name].Status != "running" || statusByName[stActive.Name].ActiveSessions != 1 {
		t.Fatalf("expected stActive running with ActiveSessions=1, got %+v", statusByName[stActive.Name])
	}
	if statusByName[stPinned.Name].Status != "running" {
		t.Fatalf("expected stPinned running with idle-stop=off, got %+v", statusByName[stPinned.Name])
	}
	if statusByName[stIdle.Name].Status != "stopped" {
		t.Fatalf("expected stIdle stopped, got %+v", statusByName[stIdle.Name])
	}

	// 2. Advance synthetic clock to +2h from stop (>= 1h idle-archive):
	//    - stIdle must transition stopped -> archived
	//    - stActive (lease still held) and stPinned remain running
	t2h := time.Now().UTC().Add(2 * time.Hour)
	actions2, err := mgr.GC(ctx, GCOptions{Now: t2h, GraceTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("GC stage 2: %v", err)
	}
	if len(actions2) != 1 || actions2[0].Name != stIdle.Name || actions2[0].FromStatus != "stopped" || actions2[0].ToStatus != "archived" {
		t.Fatalf("unexpected stage 2 GC actions: %+v", actions2)
	}

	items2, _ := mgr.ListAt(ctx, t2h)
	for _, it := range items2 {
		statusByName[it.Name] = it
	}
	if statusByName[stIdle.Name].Status != "archived" {
		t.Fatalf("expected stIdle archived, got %+v", statusByName[stIdle.Name])
	}

	// 3. Release lease on stActive: once lease is released, ActiveSessions drops to 0.
	releaseLease()
	items3, _ := mgr.List(ctx)
	for _, it := range items3 {
		if it.Name == stActive.Name && it.ActiveSessions != 0 {
			t.Fatalf("expected stActive ActiveSessions=0 after lease release, got %d", it.ActiveSessions)
		}
	}
}

func TestRunGCWatchSelfTerminatesOnceAllSandboxesArchived(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "repo-watch")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		IdleStop:         "60ms",
		IdleArchive:      "60ms",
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

	// RunGCWatch must drive running -> stopped -> archived and then return nil by itself!
	done := make(chan error, 1)
	go func() {
		done <- mgr.RunGCWatch(ctx, 40*time.Millisecond)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunGCWatch returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("RunGCWatch did not self-terminate after archiving idle sandbox")
	}

	items, err := mgr.List(ctx)
	if err != nil || len(items) != 1 || items[0].Name != st.Name || items[0].Status != "archived" {
		t.Fatalf("expected sandbox %q to be archived after RunGCWatch completed, got %+v (err=%v)", st.Name, items, err)
	}
}
