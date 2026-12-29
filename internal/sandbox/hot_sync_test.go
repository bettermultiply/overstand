package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/syncproto"
	"github.com/bettermultiply/overstand/internal/vsock"
)

// startMockVsockMuxWithSync runs a real Unix-socket Cloud Hypervisor vsock mux
// that answers SSH banner probes on port 2222 and runs syncproto.Server on port 2226.
func startMockVsockMuxWithSync(t *testing.T, sockPath string, syncSrv *syncproto.Server) func() {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock vsock mux %s: %v", sockPath, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					_ = c.Close()
					return
				}
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) != 2 || fields[0] != "CONNECT" {
					_ = c.Close()
					return
				}
				port, err := strconv.Atoi(fields[1])
				if err != nil {
					_ = c.Close()
					return
				}
				_, _ = io.WriteString(c, fmt.Sprintf("OK %d\n", 10000+port))
				switch uint32(port) {
				case vsock.DefaultSSHVsockPort:
					_, _ = io.WriteString(c, "SSH-2.0-OverstandMock\r\n")
					_ = c.Close()
				case vsock.DefaultSyncVsockPort:
					// Wrap conn so any buffered bytes from br are preserved.
					syncSrv.HandleConn(&bufferedConn{Conn: c, r: br})
				default:
					_ = c.Close()
				}
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func TestMirrorReflinkCloneIsolationAndCleanup(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVfsd, mgr := setupMockHarness(t)
	_ = tmp
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	slot := DeriveWorkspaceSlot("client-mirror", "/Users/dev/project-mirror")
	t.Setenv("OVERSTAND_CLIENT_ID", "client-mirror")
	t.Setenv("OVERSTAND_SOURCE_DIR", "/Users/dev/project-mirror")

	mirror, err := mgr.PrepareWorkspaceMirror(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceMirror: %v", err)
	}
	if mirror.Initialized {
		t.Fatalf("expected Initialized=false before first commit")
	}
	mirrorMain := filepath.Join(mirror.MirrorPath, "main.go")
	if err := os.WriteFile(mirrorMain, []byte("package main // v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CommitWorkspaceMirror(slot, "fp-v1"); err != nil {
		t.Fatalf("CommitWorkspaceMirror: %v", err)
	}

	// Boot sandbox A from the mirror slot; must create an independent reflink clone under sandboxes/<name>.
	sessA := &SessionContext{SessionKey: "OVERSTAND_SESSION=mirror-a", SessionSource: "OVERSTAND_SESSION"}
	instA, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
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

	gotSlot, gotSB, ok := ParseWorkspaceSandboxClonePath(instA.WorkDir)
	if !ok || gotSlot != slot || gotSB != instA.Name {
		t.Fatalf("expected per-sandbox clone path for slot %q / %q, got %q", slot, instA.Name, instA.WorkDir)
	}

	// Verify independent inodes: modifying mirror/main.go in-place MUST NOT alter instA's clone.
	mirrorInfo, err := os.Stat(mirrorMain)
	if err != nil {
		t.Fatal(err)
	}
	cloneMain := filepath.Join(instA.WorkDir, "main.go")
	cloneInfo, err := os.Stat(cloneMain)
	if err != nil {
		t.Fatal(err)
	}
	mDev, mIno, okM := fileInodeKey(mirrorInfo)
	cDev, cIno, okC := fileInodeKey(cloneInfo)
	if okM && okC && mDev == cDev && mIno == cIno {
		t.Fatalf("expected distinct inodes for mirror and sandbox clone (reflink/copy), got same inode %d", mIno)
	}
	if err := os.WriteFile(mirrorMain, []byte("package main // v2 in mirror\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cloneContent, err := os.ReadFile(cloneMain)
	if err != nil || string(cloneContent) != "package main // v1\n" {
		t.Fatalf("modifying mirror mutated running sandbox clone! got %q (err=%v)", string(cloneContent), err)
	}

	// Create an orphaned sandbox clone and an abandoned .tmp dir in sandboxes/.
	slotDir := filepath.Join(mgr.WorkspacesRoot(), slot)
	orphanDir := filepath.Join(slotDir, "sandboxes", "orphan-sb")
	if err := os.MkdirAll(orphanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	abandonedTmp := filepath.Join(slotDir, "sandboxes", ".tmp-stale-1-1")
	if err := os.MkdirAll(abandonedTmp, 0o755); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * time.Second)
	_ = os.Chtimes(abandonedTmp, oldTime, oldTime)

	// Prune while instA is alive: removes orphan & abandoned .tmp, preserves instA's clone & mirror.
	pruned1, err := mgr.PruneUnusedWorkspaceSnapshots(ctx, false)
	if err != nil {
		t.Fatalf("PruneUnusedWorkspaceSnapshots (while alive): %v", err)
	}
	if len(pruned1) != 2 {
		t.Fatalf("expected 2 pruned entries (orphan + .tmp), got %v", pruned1)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("expected orphan clone dir removed")
	}
	if _, err := os.Stat(abandonedTmp); !os.IsNotExist(err) {
		t.Fatalf("expected abandoned .tmp dir removed")
	}
	if _, err := os.Stat(instA.WorkDir); err != nil {
		t.Fatalf("active sandbox clone should still exist: %v", err)
	}
	if _, err := os.Stat(mirror.MirrorPath); err != nil {
		t.Fatalf("active slot mirror should still exist: %v", err)
	}

	// Down instA: must immediately delete instA's per-sandbox reflink clone directory.
	cloneDir := instA.WorkDir
	if err := mgr.Down(ctx, instA.Name); err != nil {
		t.Fatalf("Down instA: %v", err)
	}
	if _, err := os.Stat(cloneDir); !os.IsNotExist(err) {
		t.Fatalf("expected Down to remove sandbox reflink clone %s, err=%v", cloneDir, err)
	}

	// Now zero sandboxes reference the slot -> Prune (and gc) must remove the unused baseline slot completely.
	pruned2, err := mgr.PruneUnusedWorkspaceSnapshots(ctx, false)
	if err != nil {
		t.Fatalf("PruneUnusedWorkspaceSnapshots (after down): %v", err)
	}
	if len(pruned2) != 1 {
		t.Fatalf("expected unused mirror slot pruned, got %v", pruned2)
	}
	if _, err := os.Stat(slotDir); !os.IsNotExist(err) {
		t.Fatalf("expected unused baseline slot dir %s removed, err=%v", slotDir, err)
	}
}

func TestRunningSandboxLiveVsockHotSyncAndConflicts(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVfsd, mgr := setupMockHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	slot := DeriveWorkspaceSlot("client-hot", "/Users/dev/project-hot")
	mirror, err := mgr.PrepareWorkspaceMirror(slot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mirror.MirrorPath, "app.go"), []byte("package main // v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CommitWorkspaceMirror(slot, "fp-1"); err != nil {
		t.Fatal(err)
	}

	sess := &SessionContext{SessionKey: "OVERSTAND_SESSION=hot-1", SessionSource: "OVERSTAND_SESSION"}
	inst1, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		Session:          sess,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("initial Up: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), inst1.Name) }()
	origPID := inst1.CHPID

	// Simulate guest /workspace + OverlayFS upperdir + build artifacts backed by our mock vsock mux.
	guestWorkspace := filepath.Join(tmp, "guest-workspace")
	if err := cloneDirReflink(inst1.WorkDir, guestWorkspace); err != nil {
		t.Fatal(err)
	}
	buildArtifact := filepath.Join(guestWorkspace, "target", "debug", "app")
	if err := os.MkdirAll(filepath.Dir(buildArtifact), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(buildArtifact, []byte("compiled-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	syncSrv := &syncproto.Server{
		WorkspaceDir: guestWorkspace,
		LowerDir:     inst1.WorkDir,
		ManifestPath: filepath.Join(tmp, "guest-manifest.json"),
	}
	stopMux := startMockVsockMuxWithSync(t, inst1.VsockSocket, syncSrv)
	defer stopMux()

	// 1. Host updates mirror/app.go -> Up must hot-sync over vsock WITHOUT restarting the VM.
	if err := os.WriteFile(filepath.Join(mirror.MirrorPath, "app.go"), []byte("package main // v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inst2, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		Session:          sess,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("hot-sync Up: %v", err)
	}
	if !inst2.ReusedExisting || inst2.CHPID != origPID {
		t.Fatalf("expected VM NOT restarted on hot-sync (origPID=%d, got=%d, reused=%v)", origPID, inst2.CHPID, inst2.ReusedExisting)
	}
	if !inst2.HotSynced || inst2.HotSyncUpdated != 1 || inst2.HotSyncDeleted != 0 {
		t.Fatalf("expected HotSynced=true (1 updated, 0 deleted), got %+v", inst2)
	}
	gotApp, _ := os.ReadFile(filepath.Join(guestWorkspace, "app.go"))
	if string(gotApp) != "package main // v2\n" {
		t.Fatalf("expected guest app.go updated to v2, got %q", string(gotApp))
	}
	if _, err := os.Stat(buildArtifact); err != nil {
		t.Fatalf("expected build artifact preserved across hot-sync: %v", err)
	}

	// 2. Sandbox edits app.go locally; host edits app.go to v3 -> must Fail-Closed!
	if err := os.WriteFile(filepath.Join(guestWorkspace, "app.go"), []byte("package main // sandbox dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mirror.MirrorPath, "app.go"), []byte("package main // v3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		Session:          sess,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err == nil {
		t.Fatalf("expected Fail-Closed conflict error when sandbox edited tracked file")
	}
	var ce *syncproto.ConflictError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "app.go") {
		t.Fatalf("expected ConflictError mentioning app.go, got %v", err)
	}

	// 3. Passing --no-sync skips vsock hot-sync and reuses running VM untouched.
	instNoSync, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		NoSync:           true,
		Session:          sess,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up --no-sync: %v", err)
	}
	if !instNoSync.ReusedExisting || instNoSync.HotSynced || instNoSync.CHPID != origPID {
		t.Fatalf("expected --no-sync to reuse VM without hot-sync, got %+v", instNoSync)
	}

	// 4. Passing --force overwrites conflicting app.go with v3 without restarting VM, keeping buildArtifact.
	instForce, err := mgr.Up(ctx, UpOptions{
		WorkspaceSlot:    slot,
		ForceSync:        true,
		Session:          sess,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up --force: %v", err)
	}
	if !instForce.ReusedExisting || instForce.CHPID != origPID || !instForce.HotSynced {
		t.Fatalf("expected --force hot-sync without VM restart, got %+v", instForce)
	}
	gotAppAfterForce, _ := os.ReadFile(filepath.Join(guestWorkspace, "app.go"))
	if string(gotAppAfterForce) != "package main // v3\n" {
		t.Fatalf("expected guest app.go overwritten to v3, got %q", string(gotAppAfterForce))
	}
	if _, err := os.Stat(buildArtifact); err != nil {
		t.Fatalf("expected build artifact preserved even under --force: %v", err)
	}
}

func TestGCDoesNotPruneFreshlyPreparedMirrorBeforeUp(t *testing.T) {
	_, _, _, _, _, mgr := setupMockHarness(t)
	ctx := context.Background()

	slot := DeriveWorkspaceSlot("client-gc-race", "/Users/dev/fresh-worktree")
	mirror, err := mgr.PrepareWorkspaceMirror(slot)
	if err != nil {
		t.Fatalf("PrepareWorkspaceMirror: %v", err)
	}
	slotDir := filepath.Dir(mirror.MirrorPath)

	// 1. Background RunGC right after prepare-mirror (zero sandboxes exist yet) MUST preserve mirror/.
	if _, err := mgr.GC(ctx, GCOptions{}); err != nil {
		t.Fatalf("RunGC (fresh prepared mirror): %v", err)
	}
	if _, err := os.Stat(mirror.MirrorPath); err != nil {
		t.Fatalf("expected freshly prepared mirror %s to survive RunGC: %v", mirror.MirrorPath, err)
	}

	// 2. Even after CommitWorkspaceMirror (before `up` creates a sandbox), RunGC MUST preserve mirror/ within grace window.
	if err := os.WriteFile(filepath.Join(mirror.MirrorPath, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CommitWorkspaceMirror(slot, "fp-fresh"); err != nil {
		t.Fatalf("CommitWorkspaceMirror: %v", err)
	}
	if _, err := mgr.GC(ctx, GCOptions{}); err != nil {
		t.Fatalf("RunGC (fresh committed mirror): %v", err)
	}
	if _, err := os.Stat(mirror.MirrorPath); err != nil {
		t.Fatalf("expected recently committed mirror %s to survive RunGC within grace window: %v", mirror.MirrorPath, err)
	}

	// 3. Once older than DefaultMirrorGCGrace with zero referencing sandboxes, RunGC prunes the idle slot.
	staleTime := time.Now().Add(-(DefaultMirrorGCGrace + time.Minute))
	meta := readSlotMeta(slotDir, slot)
	meta.UpdatedAt = staleTime.UTC()
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(slotDir, "slot.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(slotDir, "slot.json"), mirror.MirrorPath, slotDir} {
		if err := os.Chtimes(p, staleTime, staleTime); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := mgr.GC(ctx, GCOptions{}); err != nil {
		t.Fatalf("RunGC (stale mirror): %v", err)
	}
	if _, err := os.Stat(slotDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale unreferenced mirror slot %s to be pruned by RunGC, err=%v", slotDir, err)
	}
}
