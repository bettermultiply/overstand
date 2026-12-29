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
	RunningOnly    bool            // if true, only consider live running instances
}

// IsMissingWorkDir reports whether a bound workspace path (non-empty and not "none")
// no longer exists on the local filesystem.
func IsMissingWorkDir(workDir string) bool {
	wd := strings.TrimSpace(workDir)
	if wd == "" || IsWorkDirNone(wd) {
		return false
	}
	_, err := os.Stat(wd)
	return err != nil && os.IsNotExist(err)
}

// ResolveInstance transparently maps a caller context to a sandbox instance
// using strict directory-first Fail-Closed routing:
//  1. Explicit target name (`<name>.overstand`, `--name`) or `OVERSTAND_INSTANCE`:
//     exact match only; fails immediately if not found without falling back.
//  2. Longest-prefix match of caller cwd against bound sandboxes whose WorkDir
//     exists on disk (when multiple sandboxes share the same WorkDir, narrows by
//     caller SessionKey / Linux process ancestry; Fail-Closed on ties).
//  3. When cwd matches 0 bound sandboxes, only allows an exact session match
//     against a mountless (`--work-dir none`) sandbox owned by the caller.
//     Never falls back to an unrelated directory's sandbox (even if only one exists).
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
			return nil, fmt.Errorf("no running sandbox is bound to current directory %s; run `overstand up` first", displayDir(cwd))
		}
		return nil, fmt.Errorf("no sandbox is bound to current directory %s; run `overstand up` first", displayDir(cwd))
	}

	// Longest-prefix match against each sandbox's bound WorkDir (existing directories only).
	if cwd != "" {
		var matches []InstanceState
		bestLen := -1
		for i := range candidates {
			wd := strings.TrimSpace(candidates[i].WorkDir)
			if wd == "" || IsWorkDirNone(wd) || IsMissingWorkDir(wd) {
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
				lines = append(lines, fmt.Sprintf("  - local  %-22s %s   (ssh %s / --name %s)", m.Name, displayDir(m.WorkDir), DirectSSHAlias(m.Name), m.Name))
			}
			return nil, fmt.Errorf(
				"multiple sandboxes are active for %s and could not be distinguished by session:\n%s\nConnect directly with `ssh <name>.overstand`, pass `--name <name>`, bind `export OVERSTAND_INSTANCE=<name>`, or isolate parallel agents via `OVERSTAND_SESSION` / `git worktree`.",
				displayDir(cwd),
				strings.Join(lines, "\n"),
			)
		}
	}

	// No cwd match: only allow exact session ownership of a mountless (--work-dir none) sandbox.
	// Never fall back to a sandbox bound to another directory, even when only one sandbox exists.
	allStates := make([]InstanceState, len(candidates))
	for i := range candidates {
		allStates[i] = candidates[i].InstanceState
	}
	if matched, ok := selectMountlessBySession(allStates, callerSession); ok {
		return matched, nil
	}

	// Outside all bound workspaces with no owned mountless sandbox (Fail-Closed).
	var lines []string
	lines = append(lines, "  HOST   INSTANCE                WORK DIR")
	for _, c := range candidates {
		wd := displayDir(c.WorkDir)
		if IsMissingWorkDir(c.WorkDir) {
			wd += " [stale: missing workdir]"
		}
		lines = append(lines, fmt.Sprintf("  local  %-22s  %s   (ssh %s / --name %s)", c.Name, wd, DirectSSHAlias(c.Name), c.Name))
	}
	return nil, fmt.Errorf(
		"no sandbox is bound to current directory %s; run `overstand up` first.\nKnown sandboxes:\n%s\nTo target one explicitly, use `ssh <name>.overstand`, pass `--name <name>`, or set `OVERSTAND_INSTANCE=<name>`.",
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
