package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

// SyncOptions controls one-way local-to-remote workspace snapshot synchronization.
type SyncOptions struct {
	NoSync         bool      // skip rsync and reuse the slot's existing `current` snapshot
	SyncAll        bool      // include .gitignore/.overstandignore-filtered files
	Excludes       []string  // extra rsync --exclude patterns (always applied, even with SyncAll)
	GitDepth       int       // shallow .git history depth (0 = full sync)
	ProgressWriter io.Writer // destination for status/warning/progress output (default: os.Stderr)
}

var (
	rsyncProgress2Mu    sync.Mutex
	rsyncProgress2Cache = make(map[string]bool)
	rsyncVersionRe      = regexp.MustCompile(`version\s+(\d+)\.(\d+)`)
)

func progressWriter(opts SyncOptions) io.Writer {
	if opts.ProgressWriter != nil {
		return opts.ProgressWriter
	}
	return os.Stderr
}

func isTTYWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func rsyncSupportsInfoProgress2(rsyncBin string) bool {
	rsyncProgress2Mu.Lock()
	if cached, ok := rsyncProgress2Cache[rsyncBin]; ok {
		rsyncProgress2Mu.Unlock()
		return cached
	}
	rsyncProgress2Mu.Unlock()

	supported := false
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, rsyncBin, "--version").Output()
	if err == nil {
		s := string(out)
		if m := rsyncVersionRe.FindStringSubmatch(s); len(m) == 3 {
			major, err1 := strconv.Atoi(m[1])
			minor, err2 := strconv.Atoi(m[2])
			if err1 == nil && err2 == nil {
				supported = major > 3 || (major == 3 && minor >= 1)
			}
		}
	}

	rsyncProgress2Mu.Lock()
	rsyncProgress2Cache[rsyncBin] = supported
	rsyncProgress2Mu.Unlock()
	return supported
}

func formatSyncDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

// RsyncBinary returns the local rsync executable (overrideable via OVERSTAND_RSYNC_BIN for tests).
func RsyncBinary() string {
	if v := strings.TrimSpace(os.Getenv("OVERSTAND_RSYNC_BIN")); v != "" {
		return v
	}
	return "rsync"
}

func workspaceSyncEnv(clientID, sourceDir string) map[string]string {
	env := make(map[string]string)
	if cid := strings.TrimSpace(clientID); cid != "" && sandbox.ValidateClientID(cid) == nil {
		env["OVERSTAND_CLIENT_ID"] = cid
	}
	if src := strings.TrimSpace(sourceDir); src != "" {
		env["OVERSTAND_SOURCE_DIR"] = src
	}
	if len(env) == 0 {
		return nil
	}
	return env
}

// SyncWorkspace performs a one-way incremental `rsync --link-dest` upload of localDir
// into a confined immutable snapshot under `$OVERSTAND_HOME/workspaces/<slot>/revs/<rev>`
// on the remote KVM host.
func SyncWorkspace(ctx context.Context, target Target, localDir string, opts SyncOptions) (slot string, revID string, err error) {
	if strings.TrimSpace(localDir) == "" {
		localDir = "."
	}
	absDir, err := sandbox.CanonicalDir(localDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve local work-dir %q: %w", localDir, err)
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return "", "", fmt.Errorf("stat local work-dir %q: %w", absDir, err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("local work-dir %q is not a directory", absDir)
	}
	if absDir == "/" {
		return "", "", fmt.Errorf("refusing to sync local root '/' to remote workspace")
	}

	slot = sandbox.DeriveWorkspaceSlot(target.ClientID, absDir)
	sEnv := workspaceSyncEnv(target.ClientID, absDir)

	if opts.NoSync {
		// Verify a snapshot already exists on the remote host.
		_, stderr, runErr := RunCommandCapture(ctx, ExecOptions{
			Target: target,
			Env:    sEnv,
			Args:   []string{"workspace", "current", "--slot", slot},
		})
		if runErr != nil {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = runErr.Error()
			}
			return "", "", fmt.Errorf("remote workspace slot %q not ready for --no-sync: %s", slot, msg)
		}
		return slot, "", nil
	}

	rsyncBin := RsyncBinary()
	if _, lookErr := exec.LookPath(rsyncBin); lookErr != nil {
		if st, statErr := os.Stat(rsyncBin); statErr != nil || st.IsDir() {
			return "", "", fmt.Errorf("rsync not found (%q); install rsync locally or pass --work-dir none", rsyncBin)
		}
	}

	outW := progressWriter(opts)

	// 1. Allocate staging dir on remote server and discover snapshot/staging dirs for --link-dest.
	prepOut, prepErrBuf, err := RunCommandCapture(ctx, ExecOptions{
		Target: target,
		Env:    sEnv,
		Args:   []string{"workspace", "prepare", "--slot", slot, "--json"},
	})
	if err != nil {
		msg := strings.TrimSpace(string(prepErrBuf))
		if msg == "" {
			msg = err.Error()
		}
		return "", "", fmt.Errorf("remote workspace prepare failed: %s", msg)
	}
	var staging sandbox.WorkspaceStaging
	if err := json.Unmarshal(bytes.TrimSpace(prepOut), &staging); err != nil {
		return "", "", fmt.Errorf("parse remote workspace prepare output: %w (%s)", err, strings.TrimSpace(string(prepOut)))
	}

	// Optionally synthesize a standalone shallow .git directory without touching absDir.
	var shallowGitDir string
	shallowCleanup := func() {}
	if opts.GitDepth > 0 && !isGitDirExcluded(opts.Excludes) {
		sg, cleanup, sgErr := SynthesizeShallowGit(ctx, absDir, opts.GitDepth, outW)
		if sgErr != nil {
			return "", "", fmt.Errorf("prepare shallow git sync (--git-depth %d): %w", opts.GitDepth, sgErr)
		}
		shallowGitDir = sg
		shallowCleanup = cleanup
		defer shallowCleanup()
	}

	// Warn in pure Go about large files/top-level dirs included in the sync before invoking rsync.
	largeItems := InspectWorkspaceLargeItems(absDir, InspectOptions{
		SyncAll:  opts.SyncAll,
		Excludes: opts.Excludes,
		SkipGit:  opts.GitDepth > 0,
	})
	warnLargeWorkspaceItems(outW, largeItems)

	sshRsyncCmd := SSHRsyncCommandForTarget(target)

	// Collect --link-dest candidates.
	var linkDests []string
	if len(staging.LinkDestPaths) > 0 {
		for _, p := range staging.LinkDestPaths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				linkDests = append(linkDests, trimmed)
			}
		}
	} else if strings.TrimSpace(staging.CurrentPath) != "" {
		linkDests = append(linkDests, strings.TrimSpace(staging.CurrentPath))
	}

	// 2. Run one-way incremental rsync into the staging directory.
	rsyncArgs := []string{"-az", "--partial", "--delete", "-e", sshRsyncCmd}
	if !opts.SyncAll {
		rsyncArgs = append(rsyncArgs, "--filter=:- .gitignore", "--filter=:- .overstandignore")
	}
	if shallowGitDir != "" {
		rsyncArgs = append(rsyncArgs, "--exclude=/.git")
	}
	for _, pat := range opts.Excludes {
		if trimmed := strings.TrimSpace(pat); trimmed != "" {
			rsyncArgs = append(rsyncArgs, "--exclude="+trimmed)
		}
	}
	for _, p := range linkDests {
		rsyncArgs = append(rsyncArgs, "--link-dest="+p)
	}

	interactive := isTTYWriter(outW)
	if interactive {
		if rsyncSupportsInfoProgress2(rsyncBin) {
			rsyncArgs = append(rsyncArgs, "--info=progress2")
		} else {
			rsyncArgs = append(rsyncArgs, "--progress")
		}
	}

	src := strings.TrimRight(absDir, string(os.PathSeparator)) + string(os.PathSeparator)
	dst := fmt.Sprintf("%s:%s/", target.Host, staging.StagingPath)
	rsyncArgs = append(rsyncArgs, src, dst)

	fmt.Fprintf(outW, "Syncing workspace %s -> %s...\n", absDir, target.Host)
	syncStart := time.Now()

	cmd := exec.CommandContext(ctx, rsyncBin, rsyncArgs...)
	var rsyncStderr bytes.Buffer
	if interactive {
		cmd.Stdout = outW // never write rsync progress to os.Stdout
	}
	cmd.Stderr = &rsyncStderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(rsyncStderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", "", fmt.Errorf("rsync workspace sync failed: %s", msg)
	}

	// 2b. When --git-depth is active, sync the synthesized shallow .git directory separately.
	if shallowGitDir != "" {
		gitRsyncArgs := []string{"-az", "--partial", "--delete", "-e", sshRsyncCmd}
		for _, p := range linkDests {
			gitRsyncArgs = append(gitRsyncArgs, "--link-dest="+strings.TrimRight(p, "/")+"/.git")
		}
		if interactive {
			if rsyncSupportsInfoProgress2(rsyncBin) {
				gitRsyncArgs = append(gitRsyncArgs, "--info=progress2")
			} else {
				gitRsyncArgs = append(gitRsyncArgs, "--progress")
			}
		}
		gitSrc := strings.TrimRight(shallowGitDir, string(os.PathSeparator)) + string(os.PathSeparator)
		gitDst := fmt.Sprintf("%s:%s/.git/", target.Host, staging.StagingPath)
		gitRsyncArgs = append(gitRsyncArgs, gitSrc, gitDst)

		gitCmd := exec.CommandContext(ctx, rsyncBin, gitRsyncArgs...)
		var gitStderr bytes.Buffer
		if interactive {
			gitCmd.Stdout = outW
		}
		gitCmd.Stderr = &gitStderr
		if err := gitCmd.Run(); err != nil {
			msg := strings.TrimSpace(gitStderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return "", "", fmt.Errorf("rsync shallow .git sync failed: %s", msg)
		}
	}

	// 3. Atomically promote staging dir to immutable rev-<id> and update `current`.
	_, commitErrBuf, err := RunCommandCapture(ctx, ExecOptions{
		Target: target,
		Env:    sEnv,
		Args:   []string{"workspace", "commit", "--slot", slot, "--rev", staging.RevID},
	})
	if err != nil {
		msg := strings.TrimSpace(string(commitErrBuf))
		if msg == "" {
			msg = err.Error()
		}
		return "", "", fmt.Errorf("remote workspace commit failed: %s", msg)
	}

	fmt.Fprintf(outW, "Workspace synced to %s in %s.\n", target.Host, formatSyncDuration(time.Since(syncStart)))
	return slot, staging.RevID, nil
}
