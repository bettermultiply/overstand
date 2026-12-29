package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultIdleStop is the default inactivity threshold before a running sandbox
	// with zero active SSH connections is gracefully stopped to free guest RAM.
	DefaultIdleStop = 30 * time.Minute

	// DefaultIdleArchive is the default duration a stopped sandbox remains uncompressed
	// before its disk is compressed into sparse zstd storage.
	DefaultIdleArchive = 2 * time.Hour

	// DefaultWatchInterval is the maximum poll cap for `overstand gc --watch`; shorter
	// per-instance idle-stop / idle-archive deadlines wake the timer earlier automatically.
	DefaultWatchInterval = 2 * time.Second
)

// GCOptions configures an idle sandbox lifecycle sweep (`running -> stopped -> archived`).
type GCOptions struct {
	Now              time.Time
	IdleStopOverride string // optional CLI override (e.g. "15m" or "off")
	IdleArchOverride string // optional CLI override (e.g. "1h" or "off")
	GraceTimeout     time.Duration
	ZstdLevel        int
	DryRun           bool
}

// GCAction records a single lifecycle transition performed (or previewed) by GC.
type GCAction struct {
	Name        string              `json:"name"`
	WorkDir     string              `json:"work_dir"`
	FromStatus  string              `json:"from_status"`
	ToStatus    string              `json:"to_status"`
	IdleSeconds int64               `json:"idle_seconds"`
	DryRun      bool                `json:"dry_run,omitempty"`
	Archive     *SparseArchiveStats `json:"archive,omitempty"`
}

// ParseIdlePolicy parses an idle threshold string such as "30m", "2h", "0", or "off".
// Returns (duration, disabled, error). When raw is empty, returns (0, false, nil)
// meaning "inherit default / environment policy".
func ParseIdlePolicy(raw string) (time.Duration, bool, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, false, nil
	}
	switch s {
	case "0", "0s", "0m", "0h", "off", "none", "false", "disable", "disabled":
		return 0, true, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, false, fmt.Errorf("invalid idle duration %q (examples: 30m, 2h, off): %w", raw, err)
	}
	if d < 0 {
		return 0, false, fmt.Errorf("idle duration %q must not be negative (use 'off' or '0' to disable)", raw)
	}
	if d == 0 {
		return 0, true, nil
	}
	return d, false, nil
}

// NormalizeIdlePolicy validates raw and returns its normalized form ("off", duration string, or "").
func NormalizeIdlePolicy(raw string) (string, error) {
	d, disabled, err := ParseIdlePolicy(raw)
	if err != nil {
		return "", err
	}
	if disabled {
		return "off", nil
	}
	if d == 0 {
		return "", nil
	}
	return d.String(), nil
}

func resolveEffectiveThreshold(cliOverride, instanceSetting, envVar string, fallback time.Duration) (time.Duration, error) {
	for _, candidate := range []string{cliOverride, instanceSetting, os.Getenv(envVar)} {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		d, disabled, err := ParseIdlePolicy(candidate)
		if err != nil {
			return 0, err
		}
		if disabled {
			return 0, nil
		}
		return d, nil
	}
	return fallback, nil
}

func (m *Manager) activityFile(name string) string {
	return filepath.Join(m.instanceDir(name), "activity.stamp")
}

func (m *Manager) sessionsDir(name string) string {
	return filepath.Join(m.runtimeDir(name), "sessions")
}

func (m *Manager) gcWatchLockFile() string {
	return filepath.Join(m.StateRoot, "locks", "gc-watch.lock")
}

func (m *Manager) gcWatchPIDFile() string {
	return filepath.Join(m.StateRoot, "locks", "gc-watch.pid")
}

func (m *Manager) gcWatchLogFile() string {
	return filepath.Join(m.StateRoot, "gc-watch.log")
}

// TouchActivity records user/agent interaction timestamp for a sandbox instance
// using an O(1) stamp file update without rewriting state.json on every command.
func (m *Manager) TouchActivity(name string) {
	instDir := m.instanceDir(name)
	if info, err := os.Stat(instDir); err != nil || !info.IsDir() {
		return
	}
	stamp := m.activityFile(name)
	now := time.Now().UTC()
	if err := os.Chtimes(stamp, now, now); err == nil {
		return
	}
	_ = os.WriteFile(stamp, nil, 0o600)
	_ = os.Chtimes(stamp, now, now)
}

// AcquireSessionLease registers a live SSH (`overstand dial`) session using a kernel-backed
// flock lease file. If the SSH/dial process exits normally OR is killed with SIGKILL,
// the kernel automatically releases the lock so active session counts can never get stuck.
func (m *Manager) AcquireSessionLease(name string) (func(), error) {
	sessDir := m.sessionsDir(name)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		return func() {}, err
	}
	leasePath := filepath.Join(sessDir, fmt.Sprintf("%d-%d.lease", os.Getpid(), time.Now().UnixNano()))
	f, ok, err := tryExclusiveLockFile(leasePath)
	if err != nil {
		return func() {}, err
	}
	if !ok {
		return func() {}, fmt.Errorf("failed to lock session lease %s", leasePath)
	}

	m.TouchActivity(name)

	var once sync.Once
	release := func() {
		once.Do(func() {
			m.TouchActivity(name)
			unlockAndCloseFile(f)
			_ = os.Remove(leasePath)
		})
	}
	return release, nil
}

// inspectInstanceActivity computes the live active SSH session count, last activity time,
// and current idle duration for st, automatically reaping stale lease files left by SIGKILL.
func (m *Manager) inspectInstanceActivity(st *InstanceState, now time.Time) (int, time.Time, time.Duration) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	lastActive := st.CreatedAt
	if st.LastActiveAt != nil && st.LastActiveAt.After(lastActive) {
		lastActive = *st.LastActiveAt
	}
	if info, err := os.Stat(m.activityFile(st.Name)); err == nil {
		if mt := info.ModTime().UTC(); mt.After(lastActive) {
			lastActive = mt
		}
	}

	activeSessions := 0
	if processAlive(st.CHPID) {
		entries, err := os.ReadDir(m.sessionsDir(st.Name))
		if err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".lease") {
					continue
				}
				lp := filepath.Join(m.sessionsDir(st.Name), e.Name())
				if isFileExclusivelyLocked(lp) {
					activeSessions++
					continue
				}
				// Lease is not locked -> process already exited; salvage its mtime and remove.
				if info, statErr := os.Stat(lp); statErr == nil {
					if mt := info.ModTime().UTC(); mt.After(lastActive) {
						lastActive = mt
					}
				}
				_ = os.Remove(lp)
			}
		}
	}

	if activeSessions > 0 {
		return activeSessions, now, 0
	}
	if lastActive.IsZero() {
		lastActive = now
	}
	idle := now.Sub(lastActive)
	if idle < 0 {
		idle = 0
	}
	return 0, lastActive, idle
}

// GC evaluates all sandboxes and automatically advances idle ones:
//   - running (0 active sessions, idle >= idle-stop)   -> gracefully stopped
//   - stopped (stopped duration >= idle-archive)       -> sparse-zstd archived
func (m *Manager) GC(ctx context.Context, opts GCOptions) ([]GCAction, error) {
	if _, _, err := ParseIdlePolicy(opts.IdleStopOverride); err != nil {
		return nil, err
	}
	if _, _, err := ParseIdlePolicy(opts.IdleArchOverride); err != nil {
		return nil, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	items, err := m.ListAt(ctx, now)
	if err != nil {
		return nil, err
	}

	var actions []GCAction
	for _, it := range items {
		switch it.Status {
		case "running":
			if it.ActiveSessions > 0 {
				continue
			}
			stopAfter, err := resolveEffectiveThreshold(opts.IdleStopOverride, it.IdleStop, "OVERSTAND_IDLE_STOP", DefaultIdleStop)
			if err != nil || stopAfter <= 0 {
				continue
			}
			idleDur := now.Sub(it.LastActiveAt)
			if idleDur < stopAfter {
				continue
			}
			if opts.DryRun {
				actions = append(actions, GCAction{
					Name:        it.Name,
					WorkDir:     it.WorkDir,
					FromStatus:  "running",
					ToStatus:    "stopped",
					IdleSeconds: int64(idleDur.Seconds()),
					DryRun:      true,
				})
				continue
			}
			res, err := m.Stop(ctx, it.Name, StopOptions{
				GraceTimeout: opts.GraceTimeout,
				SkipIfActive: true,
			})
			if err != nil {
				return actions, err
			}
			if res.SkippedActive || res.AlreadyStopped {
				continue
			}
			actions = append(actions, GCAction{
				Name:        it.Name,
				WorkDir:     it.WorkDir,
				FromStatus:  "running",
				ToStatus:    "stopped",
				IdleSeconds: int64(idleDur.Seconds()),
			})

		case "stopped":
			archAfter, err := resolveEffectiveThreshold(opts.IdleArchOverride, it.IdleArchive, "OVERSTAND_IDLE_ARCHIVE", DefaultIdleArchive)
			if err != nil || archAfter <= 0 {
				continue
			}
			stoppedSince := it.LastActiveAt
			if it.StoppedAt != nil && it.StoppedAt.After(stoppedSince) {
				stoppedSince = *it.StoppedAt
			}
			stoppedDur := now.Sub(stoppedSince)
			if stoppedDur < archAfter {
				continue
			}
			if opts.DryRun {
				actions = append(actions, GCAction{
					Name:        it.Name,
					WorkDir:     it.WorkDir,
					FromStatus:  "stopped",
					ToStatus:    "archived",
					IdleSeconds: int64(stoppedDur.Seconds()),
					DryRun:      true,
				})
				continue
			}
			res, err := m.Archive(ctx, it.Name, ArchiveOptions{
				GraceTimeout:  opts.GraceTimeout,
				StopIfRunning: false,
				ZstdLevel:     opts.ZstdLevel,
			})
			if err != nil {
				// If a concurrent caller woke the sandbox right before Archive acquired the lock, skip harmlessly.
				if strings.Contains(err.Error(), "currently running") {
					continue
				}
				return actions, err
			}
			if res.AlreadyArchived {
				continue
			}
			statsCopy := res.Stats
			actions = append(actions, GCAction{
				Name:        it.Name,
				WorkDir:     it.WorkDir,
				FromStatus:  "stopped",
				ToStatus:    "archived",
				IdleSeconds: int64(stoppedDur.Seconds()),
				Archive:     &statsCopy,
			})
		}
	}
	_, _ = m.PruneUnusedWorkspaceSnapshotsWithGrace(ctx, opts.DryRun, DefaultMirrorGCGrace)
	return actions, nil
}

func (m *Manager) hasPendingIdleWork(items []InstanceStatus) bool {
	for _, it := range items {
		switch it.Status {
		case "running":
			if d, err := resolveEffectiveThreshold("", it.IdleStop, "OVERSTAND_IDLE_STOP", DefaultIdleStop); err == nil && d > 0 {
				return true
			}
			// Even if idle-stop is disabled, keep watching if idle-archive is enabled so manual stop still auto-archives.
			if d, err := resolveEffectiveThreshold("", it.IdleArchive, "OVERSTAND_IDLE_ARCHIVE", DefaultIdleArchive); err == nil && d > 0 {
				return true
			}
		case "stopped":
			if d, err := resolveEffectiveThreshold("", it.IdleArchive, "OVERSTAND_IDLE_ARCHIVE", DefaultIdleArchive); err == nil && d > 0 {
				return true
			}
		}
	}
	return false
}

// nextGCDelay computes how long RunGCWatch should sleep until the earliest sandbox
// becomes due for `running -> stopped` or `stopped -> archived`, bounded by maxInterval
// so newly launched sandboxes with short thresholds are also picked up promptly.
func (m *Manager) nextGCDelay(items []InstanceStatus, now time.Time, maxInterval time.Duration) time.Duration {
	if maxInterval <= 0 {
		maxInterval = DefaultWatchInterval
	}
	delay := maxInterval
	const minDelay = 100 * time.Millisecond
	if delay < minDelay {
		return delay
	}

	for _, it := range items {
		switch it.Status {
		case "running":
			stopAfter, err := resolveEffectiveThreshold("", it.IdleStop, "OVERSTAND_IDLE_STOP", DefaultIdleStop)
			if err != nil || stopAfter <= 0 {
				continue
			}
			var rem time.Duration
			if it.ActiveSessions > 0 {
				rem = stopAfter
			} else {
				rem = stopAfter - now.Sub(it.LastActiveAt)
			}
			if rem < minDelay {
				rem = minDelay
			}
			if rem < delay {
				delay = rem
			}
		case "stopped":
			archAfter, err := resolveEffectiveThreshold("", it.IdleArchive, "OVERSTAND_IDLE_ARCHIVE", DefaultIdleArchive)
			if err != nil || archAfter <= 0 {
				continue
			}
			stoppedSince := it.LastActiveAt
			if it.StoppedAt != nil && it.StoppedAt.After(stoppedSince) {
				stoppedSince = *it.StoppedAt
			}
			rem := archAfter - now.Sub(stoppedSince)
			if rem < minDelay {
				rem = minDelay
			}
			if rem < delay {
				delay = rem
			}
		}
	}
	return delay
}

// RunGCWatch runs a single-instance background idle reaper for m.StateRoot using
// deadline-aware timers, and self-terminates automatically once all sandboxes are
// archived or destroyed.
func (m *Manager) RunGCWatch(ctx context.Context, maxInterval time.Duration) error {
	if maxInterval <= 0 {
		maxInterval = DefaultWatchInterval
	}
	lockFile, acquired, err := tryExclusiveLockFile(m.gcWatchLockFile())
	if err != nil {
		return err
	}
	if !acquired {
		// Another gc --watch process is already active for this StateRoot.
		return nil
	}
	defer unlockAndCloseFile(lockFile)

	pidPath := m.gcWatchPIDFile()
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	defer func() { _ = os.Remove(pidPath) }()

	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if _, err := os.Stat(m.StateRoot); os.IsNotExist(err) {
				return nil
			}
			actions, gcErr := m.GC(ctx, GCOptions{})
			for _, a := range actions {
				fmt.Fprintf(os.Stderr, "[gc-watch %s] %s: %s -> %s (idle %ds)\n",
					time.Now().UTC().Format(time.RFC3339), a.Name, a.FromStatus, a.ToStatus, a.IdleSeconds)
			}
			if gcErr != nil {
				fmt.Fprintf(os.Stderr, "[gc-watch %s] error: %v\n", time.Now().UTC().Format(time.RFC3339), gcErr)
			}
			now := time.Now().UTC()
			items, err := m.ListAt(ctx, now)
			if err != nil || !m.hasPendingIdleWork(items) {
				return nil
			}
			timer.Reset(m.nextGCDelay(items, now, maxInterval))
		}
	}
}

// ensureIdleWatchdog spawns a detached `overstand gc --watch` process if needed
// and none is currently holding gc-watch.lock (restarting if the existing watchdog
// binary was replaced on disk by an upgrade).
func (m *Manager) ensureIdleWatchdog(st *InstanceState, disableBackground bool) {
	if disableBackground || st == nil || os.Getenv("OVERSTAND_DISABLE_WATCHDOG") == "1" {
		return
	}
	if !canSpawnNetDaemon(st.OverstandBin) {
		return
	}
	stopD, _ := resolveEffectiveThreshold("", st.IdleStop, "OVERSTAND_IDLE_STOP", DefaultIdleStop)
	archD, _ := resolveEffectiveThreshold("", st.IdleArchive, "OVERSTAND_IDLE_ARCHIVE", DefaultIdleArchive)
	if stopD <= 0 && archD <= 0 {
		return
	}
	if isFileExclusivelyLocked(m.gcWatchLockFile()) {
		if !m.watchdogBinaryReplaced() {
			return
		}
		m.stopIdleWatchdog()
	}
	if err := os.MkdirAll(m.StateRoot, 0o700); err != nil {
		return
	}

	logFile, err := os.OpenFile(m.gcWatchLogFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	cmd := exec.Command(st.OverstandBin, "gc", "--watch")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	cmd.Env = append(
		os.Environ(),
		"OVERSTAND_HOME="+m.StateRoot,
		"OVERSTAND_RUNTIME_DIR="+m.SocketRoot,
		"OVERSTAND_SSH_CONFIG="+m.SSHConfigPath,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err == nil {
		_ = cmd.Process.Release()
	}
	_ = logFile.Close()
}

func (m *Manager) watchdogBinaryReplaced() bool {
	raw, err := os.ReadFile(m.gcWatchPIDFile())
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return false
	}
	exeLink, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	return strings.HasSuffix(exeLink, " (deleted)")
}

func (m *Manager) stopIdleWatchdog() {
	raw, err := os.ReadFile(m.gcWatchPIDFile())
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err == nil && pid > 1 {
		terminatePID(pid, 1*time.Second)
	}
	_ = os.Remove(m.gcWatchPIDFile())
}
