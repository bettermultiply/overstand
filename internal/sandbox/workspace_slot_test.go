package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkspaceSlotValidationAndConfinement(t *testing.T) {
	invalid := []string{
		"",
		"..",
		"../etc",
		"foo/bar",
		"/etc/passwd",
		"UpperCase",
		"-leading-dash",
		"has space",
		"a.b",
	}
	for _, s := range invalid {
		if err := ValidateWorkspaceSlot(s); err == nil {
			t.Fatalf("expected invalid slot %q to be rejected", s)
		}
	}

	slot := DeriveWorkspaceSlot("client-1", "/Users/alice/My Project/overstand")
	if err := ValidateWorkspaceSlot(slot); err != nil {
		t.Fatalf("derived slot %q should be valid: %v", slot, err)
	}
	slot2 := DeriveWorkspaceSlot("client-2", "/Users/alice/My Project/overstand")
	if slot == slot2 {
		t.Fatalf("different client IDs should produce distinct slots, got %q", slot)
	}
}

func TestWorkspaceSnapshotLifecycleAndGCPruning(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVfsd, mgr := setupMockHarness(t)
	_ = tmp

	slot := DeriveWorkspaceSlot("c1", "/Users/me/demo")

	// 1. Prepare and commit rev1.
	st1, err := mgr.PrepareWorkspaceStaging(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceStaging 1: %v", err)
	}
	if st1.CurrentPath != "" {
		t.Fatalf("expected empty CurrentPath on first prepare, got %q", st1.CurrentPath)
	}
	if err := os.WriteFile(filepath.Join(st1.StagingPath, "main.go"), []byte("package main // v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rev1Path, err := mgr.CommitWorkspaceStaging(slot, st1.RevID)
	if err != nil {
		t.Fatalf("CommitWorkspaceStaging 1: %v", err)
	}

	// Boot sandbox A bound to rev1 via WorkspaceSlot + WorkspaceRev.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sessA := &SessionContext{SessionKey: "OVERSTAND_SESSION=s-a", SessionSource: "OVERSTAND_SESSION"}
	instA, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		WorkspaceRev:     st1.RevID,
		Session:          sessA,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up instA: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), instA.Name) }()
	if instA.WorkDir != rev1Path {
		t.Fatalf("expected instA.WorkDir=%q, got %q", rev1Path, instA.WorkDir)
	}

	// 2. Prepare and commit rev2 (simulating incremental hardlink sync).
	st2, err := mgr.PrepareWorkspaceStaging(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceStaging 2: %v", err)
	}
	if st2.CurrentPath != rev1Path {
		t.Fatalf("expected CurrentPath=%q for --link-dest, got %q", rev1Path, st2.CurrentPath)
	}
	if err := os.WriteFile(filepath.Join(st2.StagingPath, "main.go"), []byte("package main // v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rev2Path, err := mgr.CommitWorkspaceStaging(slot, st2.RevID)
	if err != nil {
		t.Fatalf("CommitWorkspaceStaging 2: %v", err)
	}

	// 3. Prepare and commit rev3 (so rev2 becomes unreferenced while rev1 is still held by instA and rev3 is current).
	st3, err := mgr.PrepareWorkspaceStaging(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceStaging 3: %v", err)
	}
	if err := os.WriteFile(filepath.Join(st3.StagingPath, "main.go"), []byte("package main // v3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rev3Path, err := mgr.CommitWorkspaceStaging(slot, st3.RevID)
	if err != nil {
		t.Fatalf("CommitWorkspaceStaging 3: %v", err)
	}

	// Prune must remove ONLY rev2, preserving rev1 (referenced by running instA) and rev3 (current).
	pruned, err := mgr.PruneUnusedWorkspaceSnapshots(ctx, false)
	if err != nil {
		t.Fatalf("PruneUnusedWorkspaceSnapshots: %v", err)
	}
	if len(pruned) != 1 || pruned[0] != rev2Path {
		t.Fatalf("expected only rev2 (%s) pruned, got %v", rev2Path, pruned)
	}
	if _, err := os.Stat(rev1Path); err != nil {
		t.Fatalf("rev1 held by running instance should still exist: %v", err)
	}
	if _, err := os.Stat(rev2Path); !os.IsNotExist(err) {
		t.Fatalf("rev2 should have been removed, err=%v", err)
	}
	if _, err := os.Stat(rev3Path); err != nil {
		t.Fatalf("rev3 (current) should still exist: %v", err)
	}

	// Once instA is destroyed, rev1 becomes eligible for pruning.
	if err := mgr.Down(ctx, instA.Name); err != nil {
		t.Fatalf("Down instA: %v", err)
	}
	pruned2, err := mgr.PruneUnusedWorkspaceSnapshots(ctx, false)
	if err != nil {
		t.Fatalf("PruneUnusedWorkspaceSnapshots after down: %v", err)
	}
	if len(pruned2) != 1 || pruned2[0] != rev1Path {
		t.Fatalf("expected rev1 (%s) pruned after down, got %v", rev1Path, pruned2)
	}
}

func TestLogicalWorkspaceKeyAndInstanceNameStability(t *testing.T) {
	rev1 := "/home/dev/.local/share/overstand/workspaces/demo-repo-ab0d8ca8c3ca/revs/rev-1700000000-101"
	rev2 := "/home/dev/.local/share/overstand/workspaces/demo-repo-ab0d8ca8c3ca/revs/rev-1700000099-202"
	other := "/home/dev/.local/share/overstand/workspaces/other-repo-112233445566/revs/rev-1700000000-101"

	if !SameLogicalWorkspace(rev1, rev2) {
		t.Fatalf("expected rev1 and rev2 of same slot to share logical workspace")
	}
	if SameLogicalWorkspace(rev1, other) {
		t.Fatalf("expected different slots not to match")
	}
	if DeriveInstanceName(rev1) != DeriveInstanceName(rev2) {
		t.Fatalf("instance name changed across snapshot revisions: %q vs %q", DeriveInstanceName(rev1), DeriveInstanceName(rev2))
	}
	if strings.HasPrefix(DeriveInstanceName(rev1), "rev-") {
		t.Fatalf("expected instance name derived from slot name rather than rev-*, got %q", DeriveInstanceName(rev1))
	}
}

func TestCleanClientResourcesIsolatesClientsAndHostAssets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(root, "state"),
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}

	// Host global assets (base image & template) that must NEVER be touched by client cleanup.
	imgDir := filepath.Join(mgr.StateRoot, "images")
	tplDir := filepath.Join(mgr.StateRoot, "templates", "pi")
	for _, d := range []string{imgDir, tplDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	baseImg := filepath.Join(imgDir, "rootfs.raw")
	tplImg := filepath.Join(tplDir, "rootfs.raw")
	if err := os.WriteFile(baseImg, []byte("base"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tplImg, []byte("tpl"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Fail closed on empty or invalid client IDs.
	for _, bad := range []string{"", "   ", "../evil", "-bad"} {
		if _, err := mgr.CleanClientResources(ctx, bad, false); err == nil {
			t.Fatalf("expected error for invalid clientID %q", bad)
		}
	}

	// Prepare workspace slots for clientA and clientB.
	slotA := DeriveWorkspaceSlot("clientA", "/Users/alice/app")
	t.Setenv("OVERSTAND_CLIENT_ID", "clientA")
	stA, err := mgr.PrepareWorkspaceStaging(slotA)
	if err != nil {
		t.Fatal(err)
	}
	revA, err := mgr.CommitWorkspaceStaging(slotA, stA.RevID)
	if err != nil {
		t.Fatal(err)
	}

	slotB := DeriveWorkspaceSlot("clientB", "/Users/bob/app")
	t.Setenv("OVERSTAND_CLIENT_ID", "clientB")
	stB, err := mgr.PrepareWorkspaceStaging(slotB)
	if err != nil {
		t.Fatal(err)
	}
	revB, err := mgr.CommitWorkspaceStaging(slotB, stB.RevID)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_CLIENT_ID", "")

	saveStopped := func(name, clientID, workDir string) {
		instDir := mgr.instanceDir(name)
		if err := os.MkdirAll(instDir, 0o700); err != nil {
			t.Fatal(err)
		}
		disk := filepath.Join(instDir, "rootfs.raw")
		if err := os.WriteFile(disk, []byte("disk"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := mgr.saveState(&InstanceState{
			Name:        name,
			ClientID:    clientID,
			WorkDir:     workDir,
			InstanceDir: instDir,
			RuntimeDir:  mgr.runtimeDir(name),
			RootfsCopy:  disk,
		}); err != nil {
			t.Fatal(err)
		}
	}

	saveStopped("sb-client-a-ws", "clientA", revA)
	saveStopped("sb-client-a-none", "clientA", "")
	saveStopped("sb-client-b", "clientB", revB)
	saveStopped("sb-server-local", "", "/srv/local-project")

	// Dry-run reports only clientA's resources and removes nothing.
	dryRep, err := mgr.CleanClientResources(ctx, "clientA", true)
	if err != nil {
		t.Fatalf("dry-run CleanClientResources: %v", err)
	}
	if strings.Join(dryRep.Sandboxes, ",") != "sb-client-a-none,sb-client-a-ws" {
		t.Fatalf("unexpected dry-run sandboxes: %v", dryRep.Sandboxes)
	}
	if strings.Join(dryRep.WorkspaceSlots, ",") != slotA {
		t.Fatalf("unexpected dry-run slots: %v", dryRep.WorkspaceSlots)
	}
	if _, err := mgr.LoadState("sb-client-a-ws"); err != nil {
		t.Fatalf("dry-run should preserve sb-client-a-ws: %v", err)
	}

	// Real clean for clientA removes ONLY clientA's sandboxes & slot.
	rep, err := mgr.CleanClientResources(ctx, "clientA", false)
	if err != nil {
		t.Fatalf("CleanClientResources(clientA): %v", err)
	}
	if len(rep.Sandboxes) != 2 || len(rep.WorkspaceSlots) != 1 {
		t.Fatalf("unexpected clean report: %+v", rep)
	}
	for _, gone := range []string{"sb-client-a-ws", "sb-client-a-none"} {
		if _, err := mgr.LoadState(gone); err == nil {
			t.Fatalf("expected %s to be destroyed", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(mgr.WorkspacesRoot(), slotA)); !os.IsNotExist(err) {
		t.Fatalf("expected slotA removed, err=%v", err)
	}

	// clientB, server-local sandbox, base image, and templates must remain intact.
	for _, kept := range []string{"sb-client-b", "sb-server-local"} {
		if _, err := mgr.LoadState(kept); err != nil {
			t.Fatalf("expected %s to remain untouched: %v", kept, err)
		}
	}
	for _, asset := range []string{filepath.Join(mgr.WorkspacesRoot(), slotB), baseImg, tplImg} {
		if _, err := os.Stat(asset); err != nil {
			t.Fatalf("expected asset %s to remain untouched: %v", asset, err)
		}
	}
}
