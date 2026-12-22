package sandbox

import (
	"context"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
)

// CanonicalSSHHost is the single SSH host alias written to ~/.ssh/config.
// Agents always connect via `ssh overstand` and never need to know which
// underlying sandbox instance they are routed to.
const CanonicalSSHHost = "overstand"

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
	clean := filepath.Clean(workDir)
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

// ResolveOptions controls how ResolveInstance selects a sandbox.
type ResolveOptions struct {
	ExplicitTarget string // optional explicit instance name from CLI
	Cwd            string // caller working directory (defaults to os.Getwd())
	EnvInstance    string // optional OVERSTAND_INSTANCE override
	RunningOnly    bool   // if true, only consider live running instances
}

// ResolveInstance transparently maps a caller context to a sandbox instance:
//  1. Explicit target name (if provided and not the generic "overstand" alias)
//  2. OVERSTAND_INSTANCE environment variable
//  3. Longest-prefix match of caller cwd against each candidate's WorkDir
//  4. Single-instance fallback when exactly one candidate exists
func (m *Manager) ResolveInstance(ctx context.Context, opts ResolveOptions) (*InstanceState, error) {
	explicit := strings.TrimSpace(opts.ExplicitTarget)
	if explicit != "" && explicit != CanonicalSSHHost {
		name := InstanceNameFromTarget(explicit)
		st, err := m.LoadState(name)
		if err != nil {
			return nil, err
		}
		if opts.RunningOnly && !processAlive(st.CHPID) {
			return nil, fmt.Errorf("sandbox %q is not running (run `overstand up` first)", st.Name)
		}
		return st, nil
	}

	envInst := strings.TrimSpace(opts.EnvInstance)
	if envInst != "" {
		name := InstanceNameFromTarget(envInst)
		st, err := m.LoadState(name)
		if err != nil {
			return nil, fmt.Errorf("OVERSTAND_INSTANCE=%q not found: %w", envInst, err)
		}
		if opts.RunningOnly && !processAlive(st.CHPID) {
			return nil, fmt.Errorf("OVERSTAND_INSTANCE=%q is not running (run `overstand up` first)", st.Name)
		}
		return st, nil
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

	items, err := m.List(ctx)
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
		var best *InstanceState
		bestLen := -1
		for i := range candidates {
			wd := candidates[i].WorkDir
			if canonWD, err := CanonicalDir(wd); err == nil {
				wd = canonWD
			}
			if isPathWithin(cwd, wd) && len(wd) > bestLen {
				st := candidates[i].InstanceState
				best = &st
				bestLen = len(wd)
			}
		}
		if best != nil {
			return best, nil
		}
	}

	// Single-instance fallback when no cwd match occurred.
	if len(candidates) == 1 {
		st := candidates[0].InstanceState
		return &st, nil
	}

	// Ambiguous multi-sandbox situation: list bound workspaces clearly so either
	// a human or an Agent knows to cd into the matching workspace.
	var dirs []string
	for _, c := range candidates {
		dirs = append(dirs, "  - "+c.WorkDir)
	}
	return nil, fmt.Errorf(
		"multiple sandboxes are active and current directory %s is outside all bound workspaces:\n%s\nChange into one of those directories (or set OVERSTAND_INSTANCE) and try again.",
		displayDir(cwd),
		strings.Join(dirs, "\n"),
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
	if d == "" {
		return "<unknown>"
	}
	return d
}
