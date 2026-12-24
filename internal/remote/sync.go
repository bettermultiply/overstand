package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

// SyncOptions controls one-way local-to-remote workspace snapshot synchronization.
type SyncOptions struct {
	NoSync  bool // skip rsync and reuse the slot's existing `current` snapshot
	SyncAll bool // include .gitignore-filtered files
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

	// 1. Allocate staging dir on remote server and discover current snapshot for --link-dest.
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

	// 2. Run one-way incremental rsync into the staging directory.
	rsyncArgs := []string{"-az", "--delete", "-e", SSHRsyncCommandForTarget(target)}
	if !opts.SyncAll {
		rsyncArgs = append(rsyncArgs, "--filter=:- .gitignore")
	}
	if strings.TrimSpace(staging.CurrentPath) != "" {
		rsyncArgs = append(rsyncArgs, "--link-dest="+staging.CurrentPath)
	}
	src := strings.TrimRight(absDir, string(os.PathSeparator)) + string(os.PathSeparator)
	dst := fmt.Sprintf("%s:%s/", target.Host, staging.StagingPath)
	rsyncArgs = append(rsyncArgs, src, dst)

	cmd := exec.CommandContext(ctx, rsyncBin, rsyncArgs...)
	var rsyncStderr bytes.Buffer
	cmd.Stderr = &rsyncStderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(rsyncStderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", "", fmt.Errorf("rsync workspace sync failed: %s", msg)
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

	return slot, staging.RevID, nil
}
