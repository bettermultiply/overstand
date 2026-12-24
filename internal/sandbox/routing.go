package sandbox

import (
	"context"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
)

// CanonicalSSHHost is the default SSH host alias written to ~/.ssh/config.
// Combined with `*.overstand`, agents can use `ssh overstand` (session/cwd auto-routed)
// or `ssh <name>.overstand` (direct instance routing) with zero config churn.
const CanonicalSSHHost = "overstand"

// DirectSSHAlias returns the direct wildcard SSH host for a specific instance
// (e.g. "issue-101" -> "issue-101.overstand").
func DirectSSHAlias(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || name == DefaultInstanceName {
		return CanonicalSSHHost
	}
	return name + "." + CanonicalSSHHost
}

// CanonicalDir resolves path into an absolute, symlink-resolved, cleaned path
// so cwd-based routing matches reliably even across symlinks.
func CanonicalDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

// DeriveInstanceName generates a deterministic, valid instance name from a
// canonical host workspace directory so multiple project directories can run
// concurrent sandboxes without colliding or requiring manual --name flags.
func DeriveInstanceName(workDir string) string {
	if strings.TrimSpace(workDir) == "" || IsWorkDirNone(workDir) {
		return "sandbox-standalone"
	}
	clean := LogicalWorkspaceKey(workDir)
	if clean == "" {
		return "sandbox-standalone"
	}
	base := filepath.Base(clean)

	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.' || r == ' ':
			b.WriteByte('-')
		}
		if b.Len() >= 24 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "sandbox"
	}

	h := fnv.New32a()
	_, _ = h.Write([]byte(clean))
	return fmt.Sprintf("%s-%08x", slug, h.Sum32())
}

// GenerateUniqueInstanceName returns a fresh instance name for workDir that does
// not collide with any existing sandbox (used by `overstand up --new` or automatic
// multi-session isolation in the same repository).
func GenerateUniqueInstanceName(workDir string, exists func(string) bool) string {
	base := DeriveInstanceName(workDir)
	if exists == nil || !exists(base) {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !exists(cand) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, os.Getpid())
}

// ResolveOptions controls how ResolveInstance selects a sandbox.
type ResolveOptions struct {
	ExplicitTarget string          // optional explicit instance name or <name>.overstand from CLI / SSH %h
	Cwd            string          // caller working directory (defaults to os.Getwd())
	EnvInstance    string          // optional OVERSTAND_INSTANCE override
	Session        *SessionContext // optional caller session context (defaults to CurrentSessionContext())
	RunningOnly           bool            // if true, only consider live running instances
	DisableSingleFallback bool            // if true, do not fall back to an unrelated single sandbox outside cwd/session
}

// ResolveInstance transparently maps a caller context to a sandbox instance:
//  1. Explicit target name or `<name>.overstand` (if provided and not generic "overstand")
//  2. OVERSTAND_INSTANCE environment variable
//  3. Longest-prefix match of caller cwd against each candidate's WorkDir
//     (when multiple sandboxes share the same WorkDir, narrows by caller SessionKey /
//     Linux process ancestry before falling back to a Fail-Closed disambiguation error)
//  4. Single-instance fallback when exactly one candidate exists
//  5. Session match across all candidates when outside all bound workspaces
func (m *Manager) ResolveInstance(ctx context.Context, opts ResolveOptions) (*InstanceState, error) {
	explicit := strings.TrimSpace(opts.ExplicitTarget)
	if explicit != "" && explicit != CanonicalSSHHost {
		st, err := m.LoadState(explicit)
		if err != nil {
			return nil, err
		}
		if opts.RunningOnly && !processAlive(st.CHPID) {
			return nil, fmt.Errorf("sandbox %q is not running (run `overstand up --name %s` first)", st.Name, st.Name)
		}
		return st, nil
	}

	envInst := strings.TrimSpace(opts.EnvInstance)
	if envInst != "" {
		st, err := m.LoadState(envInst)
		if err != nil {
			return nil, fmt.Errorf("OVERSTAND_INSTANCE=%q not found: %w", envInst, err)
		}
		if opts.RunningOnly && !processAlive(st.CHPID) {
			return nil, fmt.Errorf("OVERSTAND_INSTANCE=%q is not running (run `overstand up --name %s` first)", st.Name, st.Name)
		}
		return st, nil
	}

	callerSession := CurrentSessionContext()
	if opts.Session != nil {
		callerSession = *opts.Session
	}

	cwd := opts.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			cwd = ""
		}
	}
	if cwd != "" {
		if canon, err := CanonicalDir(cwd); err == nil {
			cwd = canon
		}
	}

	var items []InstanceStatus
	var err error
	if callerClientID := strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")); callerClientID != "" && ValidateClientID(callerClientID) == nil {
		items, err = m.ListClientSandboxes(ctx, callerClientID)
	} else {
		items, err = m.List(ctx)
	}
	if err != nil {
		return nil, err
	}

	var candidates []InstanceStatus
	for _, it := range items {
		if opts.RunningOnly && it.Status != "running" {
			continue
		}
		candidates = append(candidates, it)
	}

	if len(candidates) == 0 {
		if opts.RunningOnly {
			return nil, fmt.Errorf("no running sandbox found for %s; run `overstand up` first", displayDir(cwd))
		}
		return nil, fmt.Errorf("no sandbox found; run `overstand up` first")
	}

	// Longest-prefix match against each sandbox's bound WorkDir.
	if cwd != "" {
		var matches []InstanceState
		bestLen := -1
		for i := range candidates {
			wd := strings.TrimSpace(candidates[i].WorkDir)
			if wd == "" || IsWorkDirNone(wd) {
				continue
			}
			if canonWD, err := CanonicalDir(wd); err == nil {
				wd = canonWD
			}
			if !isPathWithin(cwd, wd) {
				continue
			}
			if len(wd) > bestLen {
				bestLen = len(wd)
				matches = []InstanceState{candidates[i].InstanceState}
			} else if len(wd) == bestLen {
				matches = append(matches, candidates[i].InstanceState)
			}
		}
		if len(matches) == 1 {
			return &matches[0], nil
		}
		if len(matches) > 1 {
			if matched, ok := selectBySession(matches, callerSession); ok {
				return matched, nil
			}
			var lines []string
			for _, m := range matches {
				lines = append(lines, fmt.Sprintf("  - %-20s ssh %s   (or OVERSTAND_INSTANCE=%s)", m.Name, DirectSSHAlias(m.Name), m.Name))
			}
			return nil, fmt.Errorf(
				"multiple sandboxes are active for %s and could not be distinguished by session:\n%s\nConnect directly with `ssh <name>.overstand`, bind `export OVERSTAND_INSTANCE=<name>`, or isolate parallel agents via `OVERSTAND_SESSION` / `git worktree`.",
				displayDir(cwd),
				strings.Join(lines, "\n"),
			)
		}
	}

	// Single-instance fallback when no cwd match occurred (skipped for destructive actions like `down`).
	if !opts.DisableSingleFallback && len(candidates) == 1 {
		st := candidates[0].InstanceState
		return &st, nil
	}

	// Try session reverse-lookup across all active candidates even when cwd is outside workspaces.
	allStates := make([]InstanceState, len(candidates))
	for i := range candidates {
		allStates[i] = candidates[i].InstanceState
	}
	if matched, ok := selectBySession(allStates, callerSession); ok {
		return matched, nil
	}

	// Outside all workspaces with no session match (Fail-Closed).
	var lines []string
	for _, c := range candidates {
		lines = append(lines, fmt.Sprintf("  - %-20s %s   (ssh %s)", c.Name, c.WorkDir, DirectSSHAlias(c.Name)))
	}
	if len(candidates) == 1 {
		return nil, fmt.Errorf(
			"current directory %s is outside the bound workspace of the only sandbox:\n%s\nChange into its workspace, pass the sandbox name explicitly, or use `--all`.",
			displayDir(cwd),
			strings.Join(lines, "\n"),
		)
	}
	return nil, fmt.Errorf(
		"multiple sandboxes are active and current directory %s is outside all bound workspaces:\n%s\nChange into a workspace, use `ssh <name>.overstand`, or set OVERSTAND_SESSION / OVERSTAND_INSTANCE.",
		displayDir(cwd),
		strings.Join(lines, "\n"),
	)
}

func isPathWithin(path, root string) bool {
	if root == "" {
		return false
	}
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	if path == root {
		return true
	}
	sep := string(os.PathSeparator)
	if !strings.HasSuffix(root, sep) {
		root += sep
	}
	return strings.HasPrefix(path, root)
}

func displayDir(d string) string {
	if strings.TrimSpace(d) == "" {
		return "(none)"
	}
	return d
}
