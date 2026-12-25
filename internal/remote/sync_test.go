package remote

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyncWorkspaceWithMockSSHAndRsync(t *testing.T) {
	tmp := t.TempDir()
	localRepo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(localRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRepo, "hello.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	rsyncLog := filepath.Join(tmp, "rsync.args")
	mockRsync := filepath.Join(tmp, "mock-rsync.py")
	// Write valid python quoting for rsyncLog.
	rsyncScript := "#!/usr/bin/env python3\nimport sys\nwith open(" + reprString(rsyncLog) + ", 'w') as f:\n    f.write('\\n'.join(sys.argv[1:]))\n"
	if err := os.WriteFile(mockRsync, []byte(rsyncScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	sshScript := `#!/usr/bin/env python3
import json, sys
cmd = sys.argv[-1]
if "workspace" in cmd and "prepare" in cmd:
    print(json.dumps({
        "slot": "repo-1234567890ab",
        "rev_id": "rev-1000-1",
        "staging_path": "/srv/overstand/workspaces/repo-1234567890ab/revs/.staging-rev-1000-1",
        "current_path": "/srv/overstand/workspaces/repo-1234567890ab/revs/rev-999-1"
    }))
    sys.exit(0)
if "workspace" in cmd and "commit" in cmd:
    print("/srv/overstand/workspaces/repo-1234567890ab/revs/rev-1000-1")
    sys.exit(0)
if "workspace" in cmd and "current" in cmd:
    print("/srv/overstand/workspaces/repo-1234567890ab/revs/rev-1000-1")
    sys.exit(0)
sys.stderr.write("unexpected ssh cmd: " + cmd + "\n")
sys.exit(1)
`
	if err := os.WriteFile(mockSSH, []byte(sshScript), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_RSYNC_BIN", mockRsync)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var progressBuf bytes.Buffer
	target := Target{Host: "dev@server", RemoteBin: "overstand", ClientID: "cid-test"}
	slot, revID, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{
		ProgressWriter: &progressBuf,
	})
	if err != nil {
		t.Fatalf("SyncWorkspace: %v", err)
	}
	if slot == "" || revID != "rev-1000-1" {
		t.Fatalf("unexpected result: slot=%q revID=%q", slot, revID)
	}

	logged, err := os.ReadFile(rsyncLog)
	if err != nil {
		t.Fatal(err)
	}
	argsStr := string(logged)
	if !strings.Contains(argsStr, "--link-dest=/srv/overstand/workspaces/repo-1234567890ab/revs/rev-999-1") {
		t.Fatalf("expected --link-dest in rsync args, got:\n%s", argsStr)
	}
	if !strings.Contains(argsStr, "--filter=:- .gitignore") {
		t.Fatalf("expected .gitignore filter by default, got:\n%s", argsStr)
	}
	if !strings.Contains(argsStr, "--filter=:- .overstandignore") {
		t.Fatalf("expected .overstandignore filter by default, got:\n%s", argsStr)
	}
	if strings.Contains(argsStr, "--info=progress2") || strings.Contains(argsStr, "--progress") {
		t.Fatalf("expected no progress flags for non-TTY writer, got:\n%s", argsStr)
	}
	if !strings.Contains(progressBuf.String(), "Syncing workspace") || !strings.Contains(progressBuf.String(), "Workspace synced to dev@server in ") {
		t.Fatalf("expected concise non-TTY status lines, got:\n%s", progressBuf.String())
	}

	// Verify --no-sync skips rsync and checks remote current.
	slot2, rev2, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{NoSync: true})
	if err != nil {
		t.Fatalf("SyncWorkspace(--no-sync): %v", err)
	}
	if slot2 != slot || rev2 != "" {
		t.Fatalf("expected same slot %q and empty rev, got %q / %q", slot, slot2, rev2)
	}
}

func TestSyncWorkspaceExcludesSyncAllAndMultiLinkDest(t *testing.T) {
	tmp := t.TempDir()
	localRepo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(localRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRepo, "app.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rsyncLog := filepath.Join(tmp, "rsync.args")
	mockRsync := filepath.Join(tmp, "mock-rsync.py")
	rsyncScript := "#!/usr/bin/env python3\nimport sys\nwith open(" + reprString(rsyncLog) + ", 'w') as f:\n    f.write('\\n'.join(sys.argv[1:]))\n"
	if err := os.WriteFile(mockRsync, []byte(rsyncScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate interrupted first sync (no current_path, only link_dest_paths pointing to old staging).
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	sshScript := `#!/usr/bin/env python3
import json, sys
cmd = sys.argv[-1]
if "workspace" in cmd and "prepare" in cmd:
    print(json.dumps({
        "slot": "repo-1234567890ab",
        "rev_id": "rev-2000-2",
        "staging_path": "/srv/overstand/workspaces/repo-1234567890ab/revs/.staging-rev-2000-2",
        "link_dest_paths": [
            "/srv/overstand/workspaces/repo-1234567890ab/revs/rev-1000-1",
            "/srv/overstand/workspaces/repo-1234567890ab/revs/.staging-rev-1500-1"
        ]
    }))
    sys.exit(0)
if "workspace" in cmd and "commit" in cmd:
    print("/srv/overstand/workspaces/repo-1234567890ab/revs/rev-2000-2")
    sys.exit(0)
sys.stderr.write("unexpected ssh cmd: " + cmd + "\n")
sys.exit(1)
`
	if err := os.WriteFile(mockSSH, []byte(sshScript), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_RSYNC_BIN", mockRsync)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var progressBuf bytes.Buffer
	target := Target{Host: "dev@server", RemoteBin: "overstand", ClientID: "cid-test"}
	_, revID, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{
		SyncAll:        true,
		Excludes:       []string{".git", "data/weights.bin", "  "},
		ProgressWriter: &progressBuf,
	})
	if err != nil {
		t.Fatalf("SyncWorkspace: %v", err)
	}
	if revID != "rev-2000-2" {
		t.Fatalf("unexpected revID: %q", revID)
	}

	logged, err := os.ReadFile(rsyncLog)
	if err != nil {
		t.Fatal(err)
	}
	argsStr := string(logged)
	if strings.Contains(argsStr, "--filter=:- .gitignore") || strings.Contains(argsStr, "--filter=:- .overstandignore") {
		t.Fatalf("expected ignore filters omitted with SyncAll, got:\n%s", argsStr)
	}
	for _, want := range []string{
		"--exclude=.git",
		"--exclude=data/weights.bin",
		"--link-dest=/srv/overstand/workspaces/repo-1234567890ab/revs/rev-1000-1",
		"--link-dest=/srv/overstand/workspaces/repo-1234567890ab/revs/.staging-rev-1500-1",
	} {
		if !strings.Contains(argsStr, want) {
			t.Fatalf("expected %q in rsync args, got:\n%s", want, argsStr)
		}
	}
}

func TestInspectWorkspaceLargeItems(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, size int) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".gitignore", 0)
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("# comment\nnode_modules/\n*.log\n!keep.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".overstandignore"), []byte("/datasets/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Ignored large directories/files (must NOT appear).
	mustWrite("node_modules/pkg/index.js", 4096)
	mustWrite("datasets/train.bin", 4096)
	mustWrite("logs/debug.log", 4096)
	mustWrite("excluded_dir/blob.bin", 4096)

	// Re-included via negation rule & unignored large items (MUST appear).
	mustWrite("keep.log", 1500)
	mustWrite(".git/objects/pack/pack-abc.pack", 5000)
	mustWrite("data/weights.bin", 2500)
	mustWrite("src/main.go", 100)

	items := InspectWorkspaceLargeItems(root, InspectOptions{
		Excludes:      []string{"excluded_dir/"},
		FileThreshold: 1024,
		DirThreshold:  2048,
		MaxItems:      10,
	})

	found := make(map[string]bool)
	for _, it := range items {
		found[it.Path] = true
	}

	for _, forbidden := range []string{"node_modules/", "node_modules/pkg/index.js", "datasets/", "datasets/train.bin", "logs/debug.log", "excluded_dir/", "excluded_dir/blob.bin"} {
		if found[forbidden] {
			t.Fatalf("expected %q to be ignored, got items: %+v", forbidden, items)
		}
	}
	for _, expected := range []string{".git/", ".git/objects/pack/pack-abc.pack", "data/", "data/weights.bin", "keep.log"} {
		if !found[expected] {
			t.Fatalf("expected %q to be reported, got items: %+v", expected, items)
		}
	}

	// Explicit --exclude .git hides .git/.
	itemsNoGit := InspectWorkspaceLargeItems(root, InspectOptions{
		Excludes:      []string{"excluded_dir/", ".git"},
		FileThreshold: 1024,
		DirThreshold:  2048,
		MaxItems:      10,
	})
	for _, it := range itemsNoGit {
		if strings.HasPrefix(it.Path, ".git") {
			t.Fatalf("expected .git excluded, got %+v", itemsNoGit)
		}
	}

	var warn bytes.Buffer
	warnLargeWorkspaceItems(&warn, items)
	out := warn.String()
	if !strings.Contains(out, "[sync] Large items included in workspace sync:") || !strings.Contains(out, ".overstandignore") || !strings.Contains(out, "--exclude") {
		t.Fatalf("unexpected warning output:\n%s", out)
	}
}

func reprString(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}
