package syncproto

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustWriteFile(t *testing.T, root, rel, content string, perm os.FileMode) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}

func runSyncPair(t *testing.T, srv *Server, mirrorDir string, force bool) (*ResultResponse, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConn(c1)
	}()
	res, err := SyncToConn(c2, mirrorDir, force)
	<-done
	return res, err
}

func TestHotSyncDeltaAndPreserveBuildArtifacts(t *testing.T) {
	tmp := t.TempDir()
	lowerDir := filepath.Join(tmp, "lower")
	workspaceDir := filepath.Join(tmp, "workspace")
	mirrorDir := filepath.Join(tmp, "mirror")
	manifestPath := filepath.Join(tmp, "var", "sync-manifest.json")

	// Initial state: lowerDir == workspaceDir == mirrorDir (simulating fresh boot).
	for _, dir := range []string{lowerDir, workspaceDir, mirrorDir} {
		mustWriteFile(t, dir, "main.go", "package main\n// v1\n", 0o644)
		mustWriteFile(t, dir, "pkg/util.go", "package pkg\n", 0o644)
		mustWriteFile(t, dir, "old.go", "package main\n", 0o644)
	}

	// Simulate untracked build artifacts created inside sandbox /workspace.
	mustWriteFile(t, workspaceDir, "target/debug/app", "binary-bytes", 0o755)
	mustWriteFile(t, workspaceDir, "node_modules/pkg/index.js", "module.exports = 1;", 0o644)

	// Host modifies main.go, adds new.go, deletes old.go, leaves pkg/util.go unchanged.
	mustWriteFile(t, mirrorDir, "main.go", "package main\n// v2\n", 0o644)
	mustWriteFile(t, mirrorDir, "new.go", "package main\n// new\n", 0o644)
	if err := os.Remove(filepath.Join(mirrorDir, "old.go")); err != nil {
		t.Fatal(err)
	}

	srv := &Server{
		WorkspaceDir: workspaceDir,
		LowerDir:     lowerDir,
		ManifestPath: manifestPath,
	}

	res, err := runSyncPair(t, srv, mirrorDir, false)
	if err != nil {
		t.Fatalf("hot-sync failed: %v", err)
	}
	if res.Updated != 2 || res.Deleted != 1 {
		t.Fatalf("expected 2 updated and 1 deleted, got %+v", res)
	}

	// Verify updated & added files.
	gotMain, err := os.ReadFile(filepath.Join(workspaceDir, "main.go"))
	if err != nil || string(gotMain) != "package main\n// v2\n" {
		t.Fatalf("unexpected main.go: %q err=%v", string(gotMain), err)
	}
	gotNew, err := os.ReadFile(filepath.Join(workspaceDir, "new.go"))
	if err != nil || string(gotNew) != "package main\n// new\n" {
		t.Fatalf("unexpected new.go: %q err=%v", string(gotNew), err)
	}
	if _, err := os.Stat(filepath.Join(workspaceDir, "old.go")); !os.IsNotExist(err) {
		t.Fatalf("expected old.go deleted, err=%v", err)
	}

	// Verify untracked build artifacts were preserved untouched.
	for _, artifact := range []string{"target/debug/app", "node_modules/pkg/index.js"} {
		if _, err := os.Stat(filepath.Join(workspaceDir, filepath.FromSlash(artifact))); err != nil {
			t.Fatalf("expected build artifact %s to survive hot-sync: %v", artifact, err)
		}
	}

	// Verify manifest was persisted and a second sync with no changes is a 0-update no-op.
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("expected manifest saved at %s: %v", manifestPath, err)
	}
	res2, err := runSyncPair(t, srv, mirrorDir, false)
	if err != nil {
		t.Fatalf("second no-op hot-sync failed: %v", err)
	}
	if res2.Updated != 0 || res2.Deleted != 0 {
		t.Fatalf("expected 0 updates/deletes on no-op sync, got %+v", res2)
	}
}

func TestHotSyncFailClosedOnConflictsAndForceOverride(t *testing.T) {
	tmp := t.TempDir()
	lowerDir := filepath.Join(tmp, "lower")
	workspaceDir := filepath.Join(tmp, "workspace")
	mirrorDir := filepath.Join(tmp, "mirror")
	manifestPath := filepath.Join(tmp, "var", "sync-manifest.json")

	for _, dir := range []string{lowerDir, workspaceDir, mirrorDir} {
		mustWriteFile(t, dir, "clean.go", "package main // clean v1\n", 0o644)
		mustWriteFile(t, dir, "edited.go", "package main // v1\n", 0o644)
		mustWriteFile(t, dir, "deleted.go", "package main // v1\n", 0o644)
	}
	// Untracked build artifact that must survive even --force.
	mustWriteFile(t, workspaceDir, "target/cache.o", "obj", 0o644)

	// Sandbox introduces all 3 conflict classes:
	// 1. Modifies tracked edited.go
	mustWriteFile(t, workspaceDir, "edited.go", "package main // SANDBOX EDIT\n", 0o644)
	// 2. Deletes tracked deleted.go
	if err := os.Remove(filepath.Join(workspaceDir, "deleted.go")); err != nil {
		t.Fatal(err)
	}
	// 3. Creates untracked added.go at a path host is about to add
	mustWriteFile(t, workspaceDir, "added.go", "package main // SANDBOX UNTRACKED\n", 0o644)

	// Host updates clean.go, edited.go, and adds added.go.
	mustWriteFile(t, mirrorDir, "clean.go", "package main // clean v2\n", 0o644)
	mustWriteFile(t, mirrorDir, "edited.go", "package main // host v2\n", 0o644)
	mustWriteFile(t, mirrorDir, "added.go", "package main // host added\n", 0o644)

	srv := &Server{
		WorkspaceDir: workspaceDir,
		LowerDir:     lowerDir,
		ManifestPath: manifestPath,
	}

	// Without --force: must Fail-Closed, report all 3 conflicting paths, and make ZERO writes.
	_, err := runSyncPair(t, srv, mirrorDir, false)
	if err == nil {
		t.Fatalf("expected conflict error without --force")
	}
	var ce *ConflictError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ConflictError, got %T: %v", err, err)
	}
	errMsg := ce.Error()
	for _, wantPath := range []string{"added.go", "deleted.go", "edited.go"} {
		if !strings.Contains(errMsg, wantPath) {
			t.Fatalf("expected conflict error to list %q, got:\n%s", wantPath, errMsg)
		}
	}
	// Verify ZERO partial writes (clean.go must still be v1, edited.go untouched).
	gotClean, _ := os.ReadFile(filepath.Join(workspaceDir, "clean.go"))
	if string(gotClean) != "package main // clean v1\n" {
		t.Fatalf("Fail-Closed violated: clean.go was modified despite conflict: %q", string(gotClean))
	}
	gotEdited, _ := os.ReadFile(filepath.Join(workspaceDir, "edited.go"))
	if string(gotEdited) != "package main // SANDBOX EDIT\n" {
		t.Fatalf("Fail-Closed violated: edited.go was overwritten: %q", string(gotEdited))
	}

	// With --force: must overwrite/restore all conflicting files AND preserve target/cache.o.
	res, err := runSyncPair(t, srv, mirrorDir, true)
	if err != nil {
		t.Fatalf("hot-sync --force failed: %v", err)
	}
	if res.Updated != 4 {
		t.Fatalf("expected 4 updated files under --force (clean, edited, deleted restored, added), got %+v", res)
	}
	for rel, want := range map[string]string{
		"clean.go":       "package main // clean v2\n",
		"edited.go":      "package main // host v2\n",
		"deleted.go":     "package main // v1\n",
		"added.go":       "package main // host added\n",
		"target/cache.o": "obj",
	} {
		got, err := os.ReadFile(filepath.Join(workspaceDir, filepath.FromSlash(rel)))
		if err != nil || string(got) != want {
			t.Fatalf("after --force, %s = %q (err=%v), want %q", rel, string(got), err, want)
		}
	}
}

func TestHotSyncDeletedDirPreservesUntrackedFiles(t *testing.T) {
	tmp := t.TempDir()
	lowerDir := filepath.Join(tmp, "lower")
	workspaceDir := filepath.Join(tmp, "workspace")
	mirrorDir := filepath.Join(tmp, "mirror")
	manifestPath := filepath.Join(tmp, "var", "sync-manifest.json")

	for _, dir := range []string{lowerDir, workspaceDir, mirrorDir} {
		mustWriteFile(t, dir, "sub/a.go", "package sub\n", 0o644)
	}
	// Untracked build artifact inside sub/
	mustWriteFile(t, workspaceDir, "sub/build.out", "keep-me", 0o644)

	// Host removes sub/a.go and sub/
	if err := os.RemoveAll(filepath.Join(mirrorDir, "sub")); err != nil {
		t.Fatal(err)
	}

	srv := &Server{
		WorkspaceDir: workspaceDir,
		LowerDir:     lowerDir,
		ManifestPath: manifestPath,
	}
	if _, err := runSyncPair(t, srv, mirrorDir, false); err != nil {
		t.Fatalf("hot-sync failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workspaceDir, "sub/a.go")); !os.IsNotExist(err) {
		t.Fatalf("expected tracked sub/a.go removed")
	}
	if _, err := os.Stat(filepath.Join(workspaceDir, "sub/build.out")); err != nil {
		t.Fatalf("expected untracked sub/build.out preserved: %v", err)
	}
}
