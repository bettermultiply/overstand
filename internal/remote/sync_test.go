package remote

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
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
	if err := os.WriteFile(filepath.Join(localRepo, ".gitignore"), []byte("/assets/*\n!/assets/policy/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRepo, ".overstandignore"), []byte(".git\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rsyncLog := filepath.Join(tmp, "rsync.args")
	rsyncFilterCopy := filepath.Join(tmp, "rsync.filter.rules")
	rsyncCount := filepath.Join(tmp, "rsync.count")
	stateFile := filepath.Join(tmp, "remote-mirror.json")
	mockRsync := filepath.Join(tmp, "mock-rsync.py")
	rsyncScript := "#!/usr/bin/env python3\nimport os, shutil, sys\nwith open(" + reprString(rsyncLog) + ", 'w') as f:\n    f.write('\\n'.join(sys.argv[1:]))\nfor a in sys.argv[1:]:\n    if a.startswith('--filter=merge '):\n        shutil.copyfile(a[len('--filter=merge '):], " + reprString(rsyncFilterCopy) + ")\ncnt = 0\nif os.path.exists(" + reprString(rsyncCount) + "):\n    cnt = int(open(" + reprString(rsyncCount) + ").read().strip() or '0')\nwith open(" + reprString(rsyncCount) + ", 'w') as f:\n    f.write(str(cnt + 1))\n"
	if err := os.WriteFile(mockRsync, []byte(rsyncScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	sshScript := `#!/usr/bin/env python3
import json, os, shlex, sys
state_file = ` + reprString(stateFile) + `
cmd = sys.argv[-1]
state = {"initialized": False, "client_fingerprint": ""}
if os.path.exists(state_file):
    state = json.load(open(state_file))

if "prepare-mirror" in cmd:
    print(json.dumps({
        "slot": "repo-1234567890ab",
        "mirror_path": "/srv/overstand/workspaces/repo-1234567890ab/mirror",
        "initialized": state["initialized"],
        "client_fingerprint": state["client_fingerprint"],
    }))
    sys.exit(0)
if "commit-mirror" in cmd:
    toks = shlex.split(cmd)
    fp = ""
    for i, tok in enumerate(toks):
        if tok == "--fingerprint" and i + 1 < len(toks):
            fp = toks[i + 1]
    state["initialized"] = True
    state["client_fingerprint"] = fp
    json.dump(state, open(state_file, "w"))
    print("/srv/overstand/workspaces/repo-1234567890ab/mirror")
    sys.exit(0)
if "mirror-path" in cmd:
    print("/srv/overstand/workspaces/repo-1234567890ab/mirror")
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
	slot, changed, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{
		ProgressWriter: &progressBuf,
	})
	if err != nil {
		t.Fatalf("SyncWorkspace: %v", err)
	}
	if slot == "" || !changed {
		t.Fatalf("unexpected result: slot=%q changed=%v", slot, changed)
	}

	logged, err := os.ReadFile(rsyncLog)
	if err != nil {
		t.Fatal(err)
	}
	argsStr := string(logged)
	if !strings.Contains(argsStr, "dev@server:/srv/overstand/workspaces/repo-1234567890ab/mirror/") {
		t.Fatalf("expected mirror destination in rsync args, got:\n%s", argsStr)
	}
	if !strings.Contains(argsStr, "--filter=merge ") {
		t.Fatalf("expected merged ignore filter by default, got:\n%s", argsStr)
	}
	if strings.Contains(argsStr, "--filter=:- .gitignore") || strings.Contains(argsStr, "--filter=:- .overstandignore") {
		t.Fatalf("expected legacy exclude-only rsync filters to be replaced by merge filter, got:\n%s", argsStr)
	}
	filterContent, err := os.ReadFile(rsyncFilterCopy)
	if err != nil {
		t.Fatalf("read copied rsync filter file: %v", err)
	}
	wantFilter := "- .git\n+ /assets/policy/\n- /assets/*\n"
	if string(filterContent) != wantFilter {
		t.Fatalf("rsync filter content mismatch:\ngot:\n%s\nwant:\n%s", string(filterContent), wantFilter)
	}
	if strings.Contains(argsStr, "--info=progress2") || strings.Contains(argsStr, "--progress") {
		t.Fatalf("expected no progress flags for non-TTY writer, got:\n%s", argsStr)
	}
	if !strings.Contains(progressBuf.String(), "Syncing workspace baseline") || !strings.Contains(progressBuf.String(), "Workspace baseline synced to dev@server in ") {
		t.Fatalf("expected concise non-TTY status lines, got:\n%s", progressBuf.String())
	}

	// Second sync with unchanged workspace MUST skip rsync completely.
	progressBuf.Reset()
	slotSame, changedSame, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{
		ProgressWriter: &progressBuf,
	})
	if err != nil {
		t.Fatalf("SyncWorkspace (unchanged): %v", err)
	}
	if slotSame != slot || changedSame {
		t.Fatalf("expected unchanged sync to report changed=false, got slot=%q changed=%v", slotSame, changedSame)
	}
	cntRaw, _ := os.ReadFile(rsyncCount)
	if strings.TrimSpace(string(cntRaw)) != "1" {
		t.Fatalf("expected rsync to be skipped on unchanged baseline (count=1), got %q", strings.TrimSpace(string(cntRaw)))
	}
	if !strings.Contains(progressBuf.String(), "skipped rsync") {
		t.Fatalf("expected skipped rsync notice, got:\n%s", progressBuf.String())
	}

	// Modifying a file (even same length) triggers incremental rsync again.
	if err := os.WriteFile(filepath.Join(localRepo, "hello.txt"), []byte("yo"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, changedAfterEdit, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{
		ProgressWriter: &progressBuf,
	})
	if err != nil {
		t.Fatalf("SyncWorkspace (after edit): %v", err)
	}
	if !changedAfterEdit {
		t.Fatalf("expected changed=true after local edit")
	}
	cntRaw, _ = os.ReadFile(rsyncCount)
	if strings.TrimSpace(string(cntRaw)) != "2" {
		t.Fatalf("expected rsync count=2 after local edit, got %q", strings.TrimSpace(string(cntRaw)))
	}

	// Verify --no-sync skips rsync and checks remote mirror-path.
	slot2, changed2, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{NoSync: true})
	if err != nil {
		t.Fatalf("SyncWorkspace(--no-sync): %v", err)
	}
	if slot2 != slot || changed2 {
		t.Fatalf("expected same slot %q and changed=false, got %q / %v", slot, slot2, changed2)
	}
}

func TestSyncWorkspaceExcludesAndSyncAll(t *testing.T) {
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

	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	sshScript := `#!/usr/bin/env python3
import json, sys
cmd = sys.argv[-1]
if "prepare-mirror" in cmd:
    print(json.dumps({
        "slot": "repo-1234567890ab",
        "mirror_path": "/srv/overstand/workspaces/repo-1234567890ab/mirror",
        "initialized": False
    }))
    sys.exit(0)
if "commit-mirror" in cmd:
    print("/srv/overstand/workspaces/repo-1234567890ab/mirror")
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
	_, changed, err := SyncWorkspace(ctx, target, localRepo, SyncOptions{
		SyncAll:        true,
		Excludes:       []string{".git", "data/weights.bin", "  "},
		ProgressWriter: &progressBuf,
	})
	if err != nil {
		t.Fatalf("SyncWorkspace: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true on initial sync")
	}

	logged, err := os.ReadFile(rsyncLog)
	if err != nil {
		t.Fatal(err)
	}
	argsStr := string(logged)
	if strings.Contains(argsStr, "--filter=merge ") || strings.Contains(argsStr, "--filter=:- .gitignore") || strings.Contains(argsStr, "--filter=:- .overstandignore") {
		t.Fatalf("expected ignore filters omitted with SyncAll, got:\n%s", argsStr)
	}
	for _, want := range []string{
		"--exclude=.git",
		"--exclude=data/weights.bin",
		"dev@server:/srv/overstand/workspaces/repo-1234567890ab/mirror/",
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

func TestShouldShowSyncProgressAndEnvSuppression(t *testing.T) {
	origIsTTY := isTTYWriterFunc
	defer func() { isTTYWriterFunc = origIsTTY }()

	// 1. Unit checks for shouldShowSyncProgress matrix.
	var buf bytes.Buffer
	isTTYWriterFunc = func(io.Writer) bool { return false }
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("CI", "")
	t.Setenv("OVERSTAND_NO_PROGRESS", "")
	if shouldShowSyncProgress(&buf) {
		t.Fatal("expected non-TTY writer to suppress progress")
	}

	isTTYWriterFunc = func(io.Writer) bool { return true }
	for _, tc := range []struct {
		name       string
		term       string
		ci         string
		noProgress string
		want       bool
	}{
		{"interactive_human_tty", "xterm-256color", "", "", true},
		{"ci_zero_allows_progress", "xterm-256color", "0", "", true},
		{"ci_false_allows_progress", "xterm-256color", "false", "", true},
		{"no_progress_zero_allows", "xterm-256color", "", "0", true},
		{"no_progress_false_allows", "xterm-256color", "", "false", true},
		{"term_dumb_suppresses", "dumb", "", "", false},
		{"term_dumb_case_insensitive", "DUMB", "", "", false},
		{"ci_true_suppresses", "xterm-256color", "true", "", false},
		{"ci_one_suppresses", "xterm-256color", "1", "", false},
		{"ci_custom_suppresses", "xterm-256color", "github", "", false},
		{"no_progress_one_suppresses", "xterm-256color", "", "1", false},
		{"no_progress_true_suppresses", "xterm-256color", "", "true", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TERM", tc.term)
			t.Setenv("CI", tc.ci)
			t.Setenv("OVERSTAND_NO_PROGRESS", tc.noProgress)
			if got := shouldShowSyncProgress(&buf); got != tc.want {
				t.Fatalf("shouldShowSyncProgress(TERM=%q CI=%q OVERSTAND_NO_PROGRESS=%q) = %v, want %v", tc.term, tc.ci, tc.noProgress, got, tc.want)
			}
		})
	}

	// 2. End-to-end SyncWorkspace check on simulated TTY: normal TTY enables --info=progress2,
	// while TERM=dumb / CI=true / OVERSTAND_NO_PROGRESS=1 omit progress flags and keep elapsed line.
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
	rsyncScript := "#!/usr/bin/env python3\nimport sys\nif '--version' in sys.argv[1:]:\n    print('rsync  version 3.2.7  protocol version 31')\n    sys.exit(0)\nwith open(" + reprString(rsyncLog) + ", 'w') as f:\n    f.write('\\n'.join(sys.argv[1:]))\n"
	if err := os.WriteFile(mockRsync, []byte(rsyncScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	sshScript := `#!/usr/bin/env python3
import json, sys
cmd = sys.argv[-1]
if "workspace" in cmd and "prepare-mirror" in cmd:
    print(json.dumps({
        "slot": "repo-1234567890ab",
        "mirror_path": "/srv/overstand/workspaces/repo-1234567890ab/mirror",
        "initialized": False
    }))
    sys.exit(0)
if "workspace" in cmd and "commit-mirror" in cmd:
    print("/srv/overstand/workspaces/repo-1234567890ab/mirror")
    sys.exit(0)
sys.exit(1)
`
	if err := os.WriteFile(mockSSH, []byte(sshScript), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_RSYNC_BIN", mockRsync)

	target := Target{Host: "dev@server", RemoteBin: "overstand", ClientID: "cid-test"}
	for _, tc := range []struct {
		name         string
		term         string
		ci           string
		noProgress   string
		wantProgress bool
	}{
		{"tty_enabled", "xterm-256color", "", "", true},
		{"tty_term_dumb", "dumb", "", "", false},
		{"tty_ci_true", "xterm-256color", "true", "", false},
		{"tty_no_progress_1", "xterm-256color", "", "1", false},
	} {
		t.Run("e2e_"+tc.name, func(t *testing.T) {
			t.Setenv("TERM", tc.term)
			t.Setenv("CI", tc.ci)
			t.Setenv("OVERSTAND_NO_PROGRESS", tc.noProgress)
			var progressBuf bytes.Buffer
			if _, _, err := SyncWorkspace(context.Background(), target, localRepo, SyncOptions{
				ProgressWriter: &progressBuf,
			}); err != nil {
				t.Fatalf("SyncWorkspace: %v", err)
			}
			logged, err := os.ReadFile(rsyncLog)
			if err != nil {
				t.Fatal(err)
			}
			argsStr := string(logged)
			hasProgress := strings.Contains(argsStr, "--info=progress2") || strings.Contains(argsStr, "--progress")
			if hasProgress != tc.wantProgress {
				t.Fatalf("hasProgress=%v, want %v; rsync args:\n%s", hasProgress, tc.wantProgress, argsStr)
			}
			if !strings.Contains(progressBuf.String(), "Workspace baseline synced to dev@server in ") {
				t.Fatalf("expected concise elapsed line, got:\n%s", progressBuf.String())
			}
		})
	}
}

func reprString(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}

func TestBuildRsyncFilterRulesRealRsyncNegation(t *testing.T) {
	rsyncBin, err := exec.LookPath("rsync")
	if err != nil {
		t.Skip("rsync not installed")
	}

	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	dst := filepath.Join(tmp, "dst")
	mustWrite := func(rel, content string) {
		p := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".gitignore", strings.Join([]string{
		"/target/",
		"assets/policy/**/.state/",
		"/assets/*",
		"!/assets/policy/",
		"/assets/policy/*",
		"!/assets/policy/coding/",
		"!/assets/policy/tomasullm/",
		"*.log",
		"!keep.log",
	}, "\n")+"\n")
	mustWrite(".overstandignore", ".git\n.env\n")
	mustWrite("sub/.gitignore", "*.tmp\n!keep.tmp\n")

	// Files that MUST be synced:
	mustWrite("src/main.rs", "fn main() {}\n")
	mustWrite("assets/policy/coding/policy.yaml", "name: coding\n")
	mustWrite("assets/policy/tomasullm/decisions.py", "pass\n")
	mustWrite("keep.log", "keep\n")
	mustWrite("sub/keep.tmp", "keep\n")
	mustWrite("sub/deep/keep.tmp", "keep\n")

	// Files that MUST be excluded:
	mustWrite("target/debug/bin", "elf\n")
	mustWrite("assets/secret.bin", "secret\n")
	mustWrite("assets/policy/unlisted/policy.yaml", "ignored\n")
	mustWrite("assets/policy/coding/.state/cache.json", "{}\n")
	mustWrite("assets/policy/coding/sub/.state/cache.json", "{}\n")
	mustWrite("drop.log", "drop\n")
	mustWrite("sub/drop.tmp", "drop\n")
	mustWrite("sub/deep/drop.tmp", "drop\n")
	mustWrite(".git/HEAD", "ref: refs/heads/main\n")
	mustWrite(".env", "SECRET=1\n")
	mustWrite("assets/policy/tomasullm/cli_excluded.txt", "drop by -x\n")

	// Pre-populate a previously synced excluded file in dst to verify --delete-excluded removes it.
	if err := os.MkdirAll(filepath.Join(dst, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, ".git/HEAD"), []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := InspectOptions{Excludes: []string{"assets/policy/tomasullm/cli_excluded.txt"}}
	rules, err := BuildRsyncFilterRules(src, opts)
	if err != nil {
		t.Fatalf("BuildRsyncFilterRules: %v", err)
	}
	filterPath := filepath.Join(tmp, "filter.rules")
	if err := os.WriteFile(filterPath, []byte(strings.Join(rules, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	args := []string{
		"-a", "--delete", "--delete-excluded",
		"--exclude=assets/policy/tomasullm/cli_excluded.txt",
		"--filter=merge " + filterPath,
		src + string(os.PathSeparator),
		dst + string(os.PathSeparator),
	}
	if out, err := exec.Command(rsyncBin, args...).CombinedOutput(); err != nil {
		t.Fatalf("real rsync failed: %v\noutput:\n%s\nrules:\n%s", err, string(out), strings.Join(rules, "\n"))
	}

	for _, want := range []string{
		"src/main.rs",
		"assets/policy/coding/policy.yaml",
		"assets/policy/tomasullm/decisions.py",
		"keep.log",
		"sub/keep.tmp",
		"sub/deep/keep.tmp",
	} {
		if _, err := os.Stat(filepath.Join(dst, want)); err != nil {
			t.Errorf("expected %q to be synced, stat err: %v", want, err)
		}
	}
	for _, forbidden := range []string{
		"target/debug/bin",
		"assets/secret.bin",
		"assets/policy/unlisted/policy.yaml",
		"assets/policy/coding/.state/cache.json",
		"assets/policy/coding/sub/.state/cache.json",
		"drop.log",
		"sub/drop.tmp",
		"sub/deep/drop.tmp",
		".git/HEAD",
		".env",
		"assets/policy/tomasullm/cli_excluded.txt",
	} {
		if _, err := os.Stat(filepath.Join(dst, forbidden)); !os.IsNotExist(err) {
			t.Errorf("expected %q to be excluded/deleted, stat err: %v", forbidden, err)
		}
	}

	// Verify InspectWorkspaceLargeItems agrees with rsync on assets/policy/**/.state/ and negations.
	items := InspectWorkspaceLargeItems(src, InspectOptions{
		Excludes:      opts.Excludes,
		FileThreshold: 1,
		DirThreshold:  1 << 30,
		MaxItems:      50,
	})
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		seen[it.Path] = true
	}
	if !seen["assets/policy/coding/policy.yaml"] {
		t.Errorf("expected inspector to include negated assets/policy/coding/policy.yaml, got %+v", items)
	}
	if seen["assets/policy/coding/.state/cache.json"] || seen["assets/policy/coding/sub/.state/cache.json"] {
		t.Errorf("expected inspector to ignore assets/policy/**/.state/, got %+v", items)
	}
}
