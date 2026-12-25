package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dirTotalBytes(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return total
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copy %s -> %s: %v", src, dst, err)
	}
}

func TestSynthesizeShallowGitAndUnpushedAutoExtendPush(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	tmp := t.TempDir()
	bareOrigin := filepath.Join(tmp, "origin.git")
	repo := filepath.Join(tmp, "repo")
	sandboxCopy := filepath.Join(tmp, "sandbox")

	runGitTest(t, "", "init", "--bare", "-b", "main", bareOrigin)
	runGitTest(t, "", "clone", bareOrigin, repo)
	runGitTest(t, repo, "checkout", "-b", "main")
	runGitTest(t, repo, "config", "user.name", "Dev User")
	runGitTest(t, repo, "config", "user.email", "dev@example.com")

	// Commit 1: large incompressible blob (1 MiB) that will later be deleted from HEAD.
	bigBlob := make([]byte, 1<<20)
	if _, err := rand.Read(bigBlob); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "old-big.bin"), bigBlob, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "initial with big blob")
	runGitTest(t, repo, "push", "-u", "origin", "main")

	// Commit 2 (pushed): remove big blob so HEAD tree is tiny, while origin/main keeps it in history.
	if err := os.Remove(filepath.Join(repo, "old-big.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "remove big blob")
	runGitTest(t, repo, "push", "origin", "main")

	// Commits 3 and 4 (unpushed local commits: K = 2, so --git-depth 1 must auto-extend to 3).
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "commit", "-am", "unpushed commit 1")

	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "commit", "-am", "unpushed commit 2")

	// Dirty working tree: uncommitted modification + untracked file.
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v4-dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origHead := runGitTest(t, repo, "rev-parse", "HEAD")
	origBranch := runGitTest(t, repo, "symbolic-ref", "--short", "HEAD")
	origOriginURL := runGitTest(t, repo, "remote", "get-url", "origin")
	origStatus := runGitTest(t, repo, "status", "--porcelain")
	origDiff := runGitTest(t, repo, "diff")
	origGitSize := dirTotalBytes(t, filepath.Join(repo, ".git"))

	var logBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	shallowGitDir, cleanup, err := SynthesizeShallowGit(ctx, repo, 1, &logBuf)
	if err != nil {
		t.Fatalf("SynthesizeShallowGit: %v", err)
	}
	defer cleanup()

	if shallowGitDir == "" {
		t.Fatal("expected non-empty shallowGitDir")
	}
	if !strings.Contains(logBuf.String(), "Extending --git-depth from 1 to 3 to cover 2 unpushed local commit(s).") {
		t.Fatalf("expected auto-extend message, got:\n%s", logBuf.String())
	}

	shallowGitSize := dirTotalBytes(t, shallowGitDir)
	if shallowGitSize >= origGitSize/2 {
		t.Fatalf("expected shallow .git (%d B) to be much smaller than original .git (%d B)", shallowGitSize, origGitSize)
	}

	// Build simulated sandbox copy: working tree (without .git) + shallowGitDir as .git.
	if err := os.MkdirAll(sandboxCopy, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app.txt", "untracked.txt"} {
		data, err := os.ReadFile(filepath.Join(repo, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sandboxCopy, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyDirRecursive(t, shallowGitDir, filepath.Join(sandboxCopy, ".git"))

	if got := runGitTest(t, sandboxCopy, "rev-parse", "HEAD"); got != origHead {
		t.Fatalf("sandbox HEAD = %s, want %s", got, origHead)
	}
	if got := runGitTest(t, sandboxCopy, "symbolic-ref", "--short", "HEAD"); got != origBranch {
		t.Fatalf("sandbox branch = %s, want %s", got, origBranch)
	}
	if got := runGitTest(t, sandboxCopy, "remote", "get-url", "origin"); got != origOriginURL || strings.HasPrefix(got, "file://") {
		t.Fatalf("sandbox origin url = %q, want %q (not file://)", got, origOriginURL)
	}
	if got := runGitTest(t, sandboxCopy, "status", "--porcelain"); got != origStatus {
		t.Fatalf("sandbox git status = %q, want %q", got, origStatus)
	}
	if got := runGitTest(t, sandboxCopy, "diff"); got != origDiff {
		t.Fatalf("sandbox git diff = %q, want %q", got, origDiff)
	}

	// Ensure original repo was not modified by synthesis.
	if got := runGitTest(t, repo, "status", "--porcelain"); got != origStatus {
		t.Fatalf("source repo status changed: %q vs %q", got, origStatus)
	}

	// Commit dirty change in sandbox and verify `git push origin main` succeeds cleanly against bareOrigin.
	runGitTest(t, sandboxCopy, "add", "app.txt")
	runGitTest(t, sandboxCopy, "commit", "-m", "sandbox commit")
	runGitTest(t, sandboxCopy, "push", "origin", "main")
	sandboxHead := runGitTest(t, sandboxCopy, "rev-parse", "HEAD")
	originMain := runGitTest(t, bareOrigin, "rev-parse", "refs/heads/main")
	if originMain != sandboxHead {
		t.Fatalf("bare origin main = %s, want %s", originMain, sandboxHead)
	}
}
