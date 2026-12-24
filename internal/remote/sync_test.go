package remote

import (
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
	rsyncScript := `#!/usr/bin/env python3
import sys
with open(` + "`" + rsyncLog + "`" + `, "w") as f:
    f.write("\n".join(sys.argv[1:]))
`
	// Write valid python quoting for rsyncLog.
	rsyncScript = "#!/usr/bin/env python3\nimport sys\nwith open(" + reprString(rsyncLog) + ", 'w') as f:\n    f.write('\\n'.join(sys.argv[1:]))\n"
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

	target := Target{Host: "dev@server", RemoteBin: "overstand", ClientID: "cid-test"}
	slot, revID, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{})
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

	// Verify --no-sync skips rsync and checks remote current.
	slot2, rev2, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{NoSync: true})
	if err != nil {
		t.Fatalf("SyncWorkspace(--no-sync): %v", err)
	}
	if slot2 != slot || rev2 != "" {
		t.Fatalf("expected same slot %q and empty rev, got %q / %q", slot, slot2, rev2)
	}
}

func reprString(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}
