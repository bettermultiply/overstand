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
	ProgressWriter io.Writer // destination for status/warning/progress output (default: os.Stderr)
}

var (
	rsyncProgress2Mu    sync.Mutex
	rsyncProgress2Cache = make(map[string]bool)
	rsyncVersionRe      = regexp.MustCompile(`version\s+(\d+)\.(\d+)`)
	isTTYWriterFunc     = isTTYWriter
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

func shouldShowSyncProgress(w io.Writer) bool {
	if !isTTYWriterFunc(w) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	if ci := strings.ToLower(strings.TrimSpace(os.Getenv("CI"))); ci != "" && ci != "0" && ci != "false" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("OVERSTAND_NO_PROGRESS"))) {
	case "1", "true", "yes", "on":
		return false
	}
	return true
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

// SyncWorkspace performs a one-way incremental `rsync -az --delete` update of localDir
// into the single confined baseline directory `$OVERSTAND_HOME/workspaces/<slot>/mirror`
// on the remote KVM host. When the local workspace fingerprint matches the last committed
// remote baseline, network rsync is skipped completely.
func SyncWorkspace(ctx context.Context, target Target, localDir string, opts SyncOptions) (slot string, changed bool, err error) {
	if strings.TrimSpace(localDir) == "" {
		localDir = "."
	}
	absDir, err := sandbox.CanonicalDir(localDir)
	if err != nil {
		return "", false, fmt.Errorf("resolve local work-dir %q: %w", localDir, err)
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return "", false, fmt.Errorf("stat local work-dir %q: %w", absDir, err)
	}
	if !info.IsDir() {
		return "", false, fmt.Errorf("local work-dir %q is not a directory", absDir)
	}
	if absDir == "/" {
		return "", false, fmt.Errorf("refusing to sync local root '/' to remote workspace")
	}

	slot = sandbox.DeriveWorkspaceSlot(target.ClientID, absDir)
	sEnv := workspaceSyncEnv(target.ClientID, absDir)

	if opts.NoSync {
		// Verify a baseline mirror (or legacy snapshot) already exists on the remote host.
		_, stderr, runErr := RunCommandCapture(ctx, ExecOptions{
			Target: target,
			Env:    sEnv,
			Args:   []string{"workspace", "mirror-path", "--slot", slot},
		})
		if runErr != nil {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = runErr.Error()
			}
			return "", false, fmt.Errorf("remote workspace slot %q not ready for --no-sync: %s", slot, msg)
		}
		return slot, false, nil
	}

	rsyncBin := RsyncBinary()
	if _, lookErr := exec.LookPath(rsyncBin); lookErr != nil {
		if st, statErr := os.Stat(rsyncBin); statErr != nil || st.IsDir() {
			return "", false, fmt.Errorf("rsync not found (%q); install rsync locally or pass --work-dir none", rsyncBin)
		}
	}

	outW := progressWriter(opts)

	// 1. Prepare single baseline mirror directory on remote server and fetch last committed fingerprint.
	prepOut, prepErrBuf, err := RunCommandCapture(ctx, ExecOptions{
		Target: target,
		Env:    sEnv,
		Args:   []string{"workspace", "prepare-mirror", "--slot", slot, "--json"},
	})
	if err != nil {
		msg := strings.TrimSpace(string(prepErrBuf))
		if msg == "" {
			msg = err.Error()
		}
		return "", false, fmt.Errorf("remote workspace prepare-mirror failed: %s", msg)
	}
	var mirror sandbox.WorkspaceMirror
	if err := json.Unmarshal(bytes.TrimSpace(prepOut), &mirror); err != nil {
		return "", false, fmt.Errorf("parse remote workspace prepare-mirror output: %w (%s)", err, strings.TrimSpace(string(prepOut)))
	}

	// 2. Skip network rsync when local workspace matches the committed remote baseline.
	localFP, fpOK := ComputeWorkspaceFingerprint(absDir, InspectOptions{
		SyncAll:  opts.SyncAll,
		Excludes: opts.Excludes,
	})
	if mirror.Initialized && fpOK && localFP != "" && mirror.ClientFingerprint != "" && localFP == mirror.ClientFingerprint {
		fmt.Fprintf(outW, "Workspace baseline on %s is already up to date (skipped rsync).\n", target.Host)
		return slot, false, nil
	}

	// Warn in pure Go about large files/top-level dirs included in the sync before invoking rsync.
	largeItems := InspectWorkspaceLargeItems(absDir, InspectOptions{
		SyncAll:  opts.SyncAll,
		Excludes: opts.Excludes,
	})
	warnLargeWorkspaceItems(outW, largeItems)

	// 3. Run one-way incremental rsync directly into the remote mirror directory.
	rsyncArgs := []string{"-az", "--delete", "--delete-excluded", "-e", SSHRsyncCommandForTarget(target)}
	for _, pat := range opts.Excludes {
		if trimmed := strings.TrimSpace(pat); trimmed != "" {
			rsyncArgs = append(rsyncArgs, "--exclude="+trimmed)
		}
	}
	if !opts.SyncAll {
		filterRules, filterErr := BuildRsyncFilterRules(absDir, InspectOptions{
			SyncAll:  opts.SyncAll,
			Excludes: opts.Excludes,
		})
		if filterErr != nil {
			return "", false, fmt.Errorf("build rsync ignore filters: %w", filterErr)
		}
		if len(filterRules) > 0 {
			filterFile, tmpErr := os.CreateTemp("", "overstand-rsync-filter-*.rules")
			if tmpErr != nil {
				return "", false, fmt.Errorf("create temp rsync filter file: %w", tmpErr)
			}
			filterPath := filterFile.Name()
			defer os.Remove(filterPath)
			_, writeErr := io.WriteString(filterFile, strings.Join(filterRules, "\n")+"\n")
			closeErr := filterFile.Close()
			if writeErr != nil {
				return "", false, fmt.Errorf("write temp rsync filter file: %w", writeErr)
			}
			if closeErr != nil {
				return "", false, fmt.Errorf("close temp rsync filter file: %w", closeErr)
			}
			rsyncArgs = append(rsyncArgs, "--filter=merge "+filterPath)
		}
	}

	interactive := shouldShowSyncProgress(outW)
	if interactive {
		if rsyncSupportsInfoProgress2(rsyncBin) {
			rsyncArgs = append(rsyncArgs, "--info=progress2")
		} else {
			rsyncArgs = append(rsyncArgs, "--progress")
		}
	}

	src := strings.TrimRight(absDir, string(os.PathSeparator)) + string(os.PathSeparator)
	dst := fmt.Sprintf("%s:%s/", target.Host, mirror.MirrorPath)
	rsyncArgs = append(rsyncArgs, src, dst)

	fmt.Fprintf(outW, "Syncing workspace baseline %s -> %s...\n", absDir, target.Host)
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
		return "", false, fmt.Errorf("rsync workspace sync failed: %s", msg)
	}

	// 4. Commit updated mirror metadata & fingerprint on remote host.
	commitArgs := []string{"workspace", "commit-mirror", "--slot", slot}
	if fpOK && localFP != "" {
		commitArgs = append(commitArgs, "--fingerprint", localFP)
	}
	_, commitErrBuf, err := RunCommandCapture(ctx, ExecOptions{
		Target: target,
		Env:    sEnv,
		Args:   commitArgs,
	})
	if err != nil {
		msg := strings.TrimSpace(string(commitErrBuf))
		if msg == "" {
			msg = err.Error()
		}
		return "", false, fmt.Errorf("remote workspace commit-mirror failed: %s", msg)
	}

	fmt.Fprintf(outW, "Workspace baseline synced to %s in %s.\n", target.Host, formatSyncDuration(time.Since(syncStart)))
	return slot, true, nil
}
