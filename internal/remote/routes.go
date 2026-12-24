package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

var upSandboxNameRe = regexp.MustCompile(`(?m)^Sandbox "([^"]+)" `)

// SessionRoute records a local session's active remote sandbox binding so that
// `ssh overstand`, `overstand stop`, `overstand archive`, `overstand logs`, and
// `overstand down` automatically route to that session's remote sandbox while
// other local sessions simultaneously use local sandboxes.
type SessionRoute struct {
	HostAlias      string                  `json:"host_alias,omitempty"`
	Host           string                  `json:"host"`
	Port           int                     `json:"port,omitempty"`
	RemoteBin      string                  `json:"remote_bin,omitempty"`
	ClientID       string                  `json:"client_id,omitempty"`
	RemoteInstance string                  `json:"remote_instance,omitempty"`
	LocalWorkDir   string                  `json:"local_work_dir,omitempty"`
	RawSessionKey  string                  `json:"raw_session_key,omitempty"`
	NormSessionKey string                  `json:"norm_session_key,omitempty"`
	OwnerAncestors []sandbox.ProcessAnchor `json:"owner_ancestors,omitempty"`
	UpdatedAt      time.Time               `json:"updated_at"`
}

func (r SessionRoute) target(fallbackClientID string) Target {
	cid := strings.TrimSpace(r.ClientID)
	if cid == "" {
		cid = fallbackClientID
	}
	return Target{
		Alias:          r.HostAlias,
		Host:           r.Host,
		Port:           r.Port,
		RemoteBin:      ResolveHostBin(r.RemoteBin),
		ClientID:       cid,
		RemoteInstance: strings.TrimSpace(r.RemoteInstance),
	}
}

func (r SessionRoute) hostLabel() string {
	if r.HostAlias != "" {
		return fmt.Sprintf("remote:%s (%s)", r.HostAlias, r.Host)
	}
	return fmt.Sprintf("remote:%s", r.Host)
}

// ParseUpSandboxName extracts `<name>` from `overstand up` stdout lines such as:
//   - `Sandbox "<name>" is ready!`
//   - `Sandbox "<name>" already running ...`
//   - `Sandbox "<name>" restarted from ...`
func ParseUpSandboxName(output string) string {
	m := upSandboxNameRe.FindStringSubmatch(output)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func routesFilePath(stateRoot string) string {
	return filepath.Join(stateRoot, "remote-routes", "routes.json")
}

func routesLockPath(stateRoot string) string {
	return filepath.Join(stateRoot, "locks", "remote-routes.lock")
}

// ListRoutes returns all persisted local-to-remote session routes under stateRoot.
func ListRoutes(stateRoot string) ([]SessionRoute, error) {
	if strings.TrimSpace(stateRoot) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(routesFilePath(stateRoot))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var routes []SessionRoute
	if err := json.Unmarshal(raw, &routes); err != nil {
		return nil, err
	}
	return routes, nil
}

func saveRoutesUnlocked(stateRoot string, routes []SessionRoute) error {
	p := routesFilePath(stateRoot)
	if len(routes) == 0 {
		err := os.Remove(p)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Host != routes[j].Host {
			return routes[i].Host < routes[j].Host
		}
		if routes[i].RemoteInstance != routes[j].RemoteInstance {
			return routes[i].RemoteInstance < routes[j].RemoteInstance
		}
		return routes[i].LocalWorkDir < routes[j].LocalWorkDir
	})
	raw, err := json.MarshalIndent(routes, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d.%d", p, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// UpsertSessionRoute records or refreshes a session's remote sandbox binding.
func UpsertSessionRoute(stateRoot string, route SessionRoute) error {
	if strings.TrimSpace(stateRoot) == "" || strings.TrimSpace(route.Host) == "" {
		return nil
	}
	route.UpdatedAt = time.Now().UTC()
	return sandbox.WithFileLock(routesLockPath(stateRoot), func() error {
		existing, _ := ListRoutes(stateRoot)
		var kept []SessionRoute
		for _, r := range existing {
			// Replace previous entry for the same remote instance on the same host,
			// OR the same normalized session + local workspace directory.
			sameRemoteInst := route.RemoteInstance != "" && r.Host == route.Host && r.RemoteInstance == route.RemoteInstance
			sameSessAndDir := route.NormSessionKey != "" && r.NormSessionKey == route.NormSessionKey && r.LocalWorkDir == route.LocalWorkDir
			if sameRemoteInst || sameSessAndDir {
				continue
			}
			kept = append(kept, r)
		}
		kept = append(kept, route)
		return saveRoutesUnlocked(stateRoot, kept)
	})
}

// RemoveRoutes deletes any persisted session routes matching predicate.
func RemoveRoutes(stateRoot string, predicate func(SessionRoute) bool) error {
	if strings.TrimSpace(stateRoot) == "" || predicate == nil {
		return nil
	}
	return sandbox.WithFileLock(routesLockPath(stateRoot), func() error {
		existing, _ := ListRoutes(stateRoot)
		if len(existing) == 0 {
			return nil
		}
		var kept []SessionRoute
		for _, r := range existing {
			if !predicate(r) {
				kept = append(kept, r)
			}
		}
		return saveRoutesUnlocked(stateRoot, kept)
	})
}

// RemoteHostProbeFunc returns the live sandbox instance names currently present on target.
// It returns (names, true) only when the remote host responded with a definitive list;
// otherwise (nil, false) so callers keep routes conservatively.
type RemoteHostProbeFunc func(ctx context.Context, target Target) ([]string, bool)

// ReconcileHostRoutes removes stale routes targeting host whose RemoteInstance is absent
// from liveInstances. When clientIDFilter is non-empty, only routes owned by that client ID
// (or with empty ClientID) are eligible for removal.
func ReconcileHostRoutes(stateRoot, host, clientIDFilter string, liveInstances []string) (int, error) {
	if strings.TrimSpace(stateRoot) == "" || strings.TrimSpace(host) == "" {
		return 0, nil
	}
	liveSet := make(map[string]bool, len(liveInstances))
	for _, name := range liveInstances {
		if n := strings.TrimSpace(name); n != "" {
			liveSet[n] = true
		}
	}
	cidFilter := strings.TrimSpace(clientIDFilter)
	removed := 0
	err := sandbox.WithFileLock(routesLockPath(stateRoot), func() error {
		existing, err := ListRoutes(stateRoot)
		if err != nil || len(existing) == 0 {
			return err
		}
		kept := make([]SessionRoute, 0, len(existing))
		for _, r := range existing {
			if r.Host == host && r.RemoteInstance != "" {
				if cidFilter != "" && r.ClientID != "" && r.ClientID != cidFilter {
					kept = append(kept, r)
					continue
				}
				if !liveSet[r.RemoteInstance] {
					removed++
					continue
				}
			}
			kept = append(kept, r)
		}
		if removed == 0 {
			return nil
		}
		return saveRoutesUnlocked(stateRoot, kept)
	})
	return removed, err
}

// IsRemoteInstanceNotFoundError reports whether a failed remote command stderr clearly
// indicates that the target sandbox no longer exists on the remote host (distinguished
// from SSH transport failures such as exit code 255).
func IsRemoteInstanceNotFoundError(err error, stderr string) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 255 {
		return false
	}
	low := strings.ToLower(stderr)
	if strings.Contains(low, "connection refused") ||
		strings.Contains(low, "connection timed out") ||
		strings.Contains(low, "could not resolve hostname") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "host key verification failed") ||
		strings.Contains(low, "network is unreachable") {
		return false
	}
	return strings.Contains(low, "not found") ||
		strings.Contains(low, "no sandbox found") ||
		strings.Contains(low, "no running sandbox found")
}

// EvictStaleRoute removes stale routes on target.Host matching explicitInst (if provided)
// or the caller's normalized session and local working directory.
func EvictStaleRoute(stateRoot string, target Target, explicitInst, normSess, cwd string) (int, error) {
	if strings.TrimSpace(stateRoot) == "" || strings.TrimSpace(target.Host) == "" {
		return 0, nil
	}
	cleanInst := strings.TrimSuffix(strings.TrimSpace(explicitInst), "."+sandbox.CanonicalSSHHost)
	if cleanInst == sandbox.CanonicalSSHHost {
		cleanInst = ""
	}
	if cleanInst == "" && strings.TrimSpace(target.RemoteInstance) != "" {
		cleanInst = strings.TrimSpace(target.RemoteInstance)
	}
	mappedInst := ""
	if cleanInst != "" {
		mappedInst = sandbox.InstanceNameFromTarget(cleanInst)
	}
	sess := strings.TrimSpace(normSess)
	cleanCwd := strings.TrimSpace(cwd)
	if cleanCwd != "" && !sandbox.IsWorkDirNone(cleanCwd) {
		if canon, err := sandbox.CanonicalDir(cleanCwd); err == nil {
			cleanCwd = canon
		}
	} else {
		cleanCwd = ""
	}
	if cleanInst == "" && sess == "" {
		return 0, nil
	}
	removed := 0
	err := sandbox.WithFileLock(routesLockPath(stateRoot), func() error {
		existing, err := ListRoutes(stateRoot)
		if err != nil || len(existing) == 0 {
			return err
		}
		kept := make([]SessionRoute, 0, len(existing))
		for _, r := range existing {
			match := false
			if r.Host == target.Host {
				if cleanInst != "" && r.RemoteInstance != "" {
					if r.RemoteInstance == cleanInst || (mappedInst != "" && r.RemoteInstance == mappedInst) {
						match = true
					}
				} else if sess != "" && r.NormSessionKey == sess && (r.LocalWorkDir == cleanCwd || r.LocalWorkDir == "" || cleanCwd == "") {
					match = true
				}
			}
			if match {
				removed++
				continue
			}
			kept = append(kept, r)
		}
		if removed == 0 {
			return nil
		}
		return saveRoutesUnlocked(stateRoot, kept)
	})
	return removed, err
}

// ProbeRemoteInstances runs `overstand list --json` in BatchMode against target.
// It returns (names, true) only on clean exit and valid JSON output.
func ProbeRemoteInstances(ctx context.Context, target Target) ([]string, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	args := []string{"list", "--json"}
	if cid := strings.TrimSpace(target.ClientID); cid != "" {
		args = append(args, "--client-id", cid)
	}
	stdout, _, err := RunCommandCapture(probeCtx, ExecOptions{
		Target: target,
		Args:   args,
		Batch:  true,
	})
	if err != nil {
		return nil, false
	}
	var items []sandbox.InstanceStatus
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &items); err != nil {
		return nil, false
	}
	names := make([]string, 0, len(items))
	for _, it := range items {
		names = append(names, it.Name)
	}
	return names, true
}

func pruneConflictingRemoteRoutes(ctx context.Context, stateRoot string, cands []routeCandidate, fallbackClientID string, probe RemoteHostProbeFunc) ([]routeCandidate, bool) {
	if strings.TrimSpace(stateRoot) == "" || len(cands) == 0 {
		return cands, false
	}
	if probe == nil {
		probe = ProbeRemoteInstances
	}
	hostTargets := make(map[string]Target)
	for _, c := range cands {
		if !c.isLocal && c.route.RemoteInstance != "" && c.route.Host != "" {
			if _, ok := hostTargets[c.route.Host]; !ok {
				hostTargets[c.route.Host] = c.route.target(fallbackClientID)
			}
		}
	}
	if len(hostTargets) == 0 {
		return cands, false
	}
	liveByHost := make(map[string]map[string]bool)
	for host, tgt := range hostTargets {
		names, ok := probe(ctx, tgt)
		if !ok {
			continue // conservative: keep routes on probe/network failure
		}
		set := make(map[string]bool, len(names))
		for _, n := range names {
			set[n] = true
		}
		liveByHost[host] = set
		_, _ = ReconcileHostRoutes(stateRoot, host, tgt.ClientID, names)
	}
	if len(liveByHost) == 0 {
		return cands, false
	}
	kept := make([]routeCandidate, 0, len(cands))
	pruned := false
	for _, c := range cands {
		if !c.isLocal && c.route.RemoteInstance != "" {
			if liveSet, probed := liveByHost[c.route.Host]; probed && !liveSet[c.route.RemoteInstance] {
				pruned = true
				continue
			}
		}
		kept = append(kept, c)
	}
	return kept, pruned
}

// RouteResolveOptions configures unified local-vs-remote session/cwd target resolution.
type RouteResolveOptions struct {
	ExplicitLocal         bool
	ExplicitRemote        bool
	RemoteSelector        string
	ExplicitInstance      string // explicit sandbox name or <name>.overstand
	EnvInstance           string // OVERSTAND_INSTANCE
	Cwd                   string // defaults to os.Getwd()
	ForUp                 bool   // true for `up` / `agent run`
	DisableSingleFallback bool   // true for destructive commands like `down`
	Session               *sandbox.SessionContext
	ProbeRemote           RemoteHostProbeFunc // optional conflict-time probe override (tests)
}

type routeCandidate struct {
	isLocal bool
	local   sandbox.InstanceState
	route   SessionRoute
	synth   sandbox.InstanceState
}

// ResolveExecutionTarget decides whether a sandbox lifecycle/dial command should execute
// locally (returning nil, nil) or against a specific remote Target.
func ResolveExecutionTarget(ctx context.Context, mgr *sandbox.Manager, configPath string, opts RouteResolveOptions) (*Target, error) {
	if opts.ExplicitLocal && opts.ExplicitRemote {
		return nil, fmt.Errorf("cannot specify both --local and --remote")
	}
	if opts.ExplicitLocal {
		return nil, nil
	}
	if opts.ExplicitRemote {
		return ResolveExplicitTarget(configPath, opts.RemoteSelector)
	}

	// Explicit OVERSTAND_HOST environment override takes immediate precedence.
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" {
		if IsLocalKeyword(env) {
			return nil, nil
		}
		return ResolveExplicitTarget(configPath, env)
	}

	caller := sandbox.CurrentSessionContext()
	if opts.Session != nil {
		caller = *opts.Session
	}

	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	fallbackClientID := strings.TrimSpace(cfg.ClientID)
	if fallbackClientID == "" && len(cfg.Hosts) > 0 {
		fallbackClientID, _ = EnsureClientID(configPath)
	}

	cwd := strings.TrimSpace(opts.Cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	if cwd != "" && !sandbox.IsWorkDirNone(cwd) {
		if canon, err := sandbox.CanonicalDir(cwd); err == nil {
			cwd = canon
		}
	} else {
		cwd = ""
	}

	var localItems []sandbox.InstanceStatus
	var routes []SessionRoute
	if mgr != nil {
		localItems, _ = mgr.List(ctx)
		routes, _ = ListRoutes(mgr.StateRoot)
	}

	// `overstand up` / `overstand agent run` without --remote or --local:
	//  - If the caller's exact session already owns a remote route for this workspace
	//    (and does NOT own a local sandbox for this workspace), reuse that remote host.
	//  - Else if a remote host was explicitly marked `--default`, use it.
	//  - Otherwise run locally.
	if opts.ForUp {
		normKey := NormalizeClientSession(caller, fallbackClientID)
		hasLocalSameSess := false
		for _, it := range localItems {
			if sandbox.SameLogicalWorkspace(it.WorkDir, cwd) && sandbox.IsSameLiveSession(caller, &it.InstanceState) {
				hasLocalSameSess = true
				break
			}
		}
		if !hasLocalSameSess && normKey != "" {
			var matched []SessionRoute
			for _, r := range routes {
				if r.NormSessionKey == normKey && r.LocalWorkDir == cwd {
					matched = append(matched, r)
				}
			}
			if len(matched) == 1 {
				tgt := matched[0].target(fallbackClientID)
				return &tgt, nil
			}
		}
		return ResolveEnvOrDefaultTarget(configPath, true)
	}

	// 1. Check explicit instance name or OVERSTAND_INSTANCE.
	instTarget := strings.TrimSpace(opts.ExplicitInstance)
	if instTarget == "" || instTarget == sandbox.CanonicalSSHHost {
		instTarget = strings.TrimSpace(opts.EnvInstance)
	}
	if instTarget != "" && instTarget != sandbox.CanonicalSSHHost {
		cleanName := strings.TrimSuffix(instTarget, "."+sandbox.CanonicalSSHHost)
		var localSt *sandbox.InstanceState
		if mgr != nil {
			if st, err := mgr.LoadState(cleanName); err == nil {
				localSt = st
			}
		}
		var routeMatches []SessionRoute
		for _, r := range routes {
			if r.RemoteInstance != "" && (r.RemoteInstance == cleanName || sandbox.InstanceNameFromTarget(cleanName) == r.RemoteInstance) {
				routeMatches = append(routeMatches, r)
			}
		}
		if localSt != nil && len(routeMatches) == 0 {
			return nil, nil
		}
		if localSt == nil && len(routeMatches) == 1 {
			tgt := routeMatches[0].target(fallbackClientID)
			return &tgt, nil
		}
		if localSt != nil || len(routeMatches) > 1 {
			cands := buildUnifiedCandidates(
				func() []sandbox.InstanceStatus {
					if localSt == nil {
						return nil
					}
					return []sandbox.InstanceStatus{{InstanceState: *localSt}}
				}(),
				routeMatches,
			)
			if picked, ok := pickBySession(cands, caller); ok {
				if picked.isLocal {
					return nil, nil
				}
				tgt := picked.route.target(fallbackClientID)
				return &tgt, nil
			}
			if mgr != nil {
				if kept, pruned := pruneConflictingRemoteRoutes(ctx, mgr.StateRoot, cands, fallbackClientID, opts.ProbeRemote); pruned {
					cands = kept
					if len(cands) == 1 {
						if cands[0].isLocal {
							return nil, nil
						}
						tgt := cands[0].route.target(fallbackClientID)
						return &tgt, nil
					}
					if len(cands) == 0 {
						return ResolveEnvOrDefaultTarget(configPath, true)
					}
					if picked, ok := pickBySession(cands, caller); ok {
						if picked.isLocal {
							return nil, nil
						}
						tgt := picked.route.target(fallbackClientID)
						return &tgt, nil
					}
				}
			}
			return nil, fmt.Errorf(
				"sandbox %q exists on both local and remote hosts; pass `--local` or run `overstand remote <command> %s`",
				cleanName, cleanName,
			)
		}
		return ResolveEnvOrDefaultTarget(configPath, true)
	}

	// 2. Unified session + cwd lookup across local sandboxes and remote session routes.
	cands := buildUnifiedCandidates(localItems, routes)
	if len(cands) == 0 {
		return ResolveEnvOrDefaultTarget(configPath, true)
	}

	if cwd != "" {
		var matches []routeCandidate
		bestLen := -1
		for _, c := range cands {
			wd := strings.TrimSpace(c.synth.WorkDir)
			if wd == "" || sandbox.IsWorkDirNone(wd) {
				continue
			}
			if canon, err := sandbox.CanonicalDir(wd); err == nil {
				wd = canon
			}
			if !sandbox.IsPathWithin(cwd, wd) {
				continue
			}
			if len(wd) > bestLen {
				bestLen = len(wd)
				matches = []routeCandidate{c}
			} else if len(wd) == bestLen {
				matches = append(matches, c)
			}
		}
		if len(matches) == 1 {
			if matches[0].isLocal {
				return nil, nil
			}
			tgt := matches[0].route.target(fallbackClientID)
			return &tgt, nil
		}
		if len(matches) > 1 {
			if picked, ok := pickBySession(matches, caller); ok {
				if picked.isLocal {
					return nil, nil
				}
				tgt := picked.route.target(fallbackClientID)
				return &tgt, nil
			}
			hasRemote := false
			for _, m := range matches {
				if !m.isLocal {
					hasRemote = true
					break
				}
			}
			if !hasRemote {
				return nil, nil // let local ResolveInstance format its standard error
			}
			if mgr != nil {
				if kept, pruned := pruneConflictingRemoteRoutes(ctx, mgr.StateRoot, matches, fallbackClientID, opts.ProbeRemote); pruned {
					matches = kept
					if len(matches) == 1 {
						if matches[0].isLocal {
							return nil, nil
						}
						tgt := matches[0].route.target(fallbackClientID)
						return &tgt, nil
					}
					if len(matches) == 0 {
						goto sessionLookup
					}
					if picked, ok := pickBySession(matches, caller); ok {
						if picked.isLocal {
							return nil, nil
						}
						tgt := picked.route.target(fallbackClientID)
						return &tgt, nil
					}
				}
			}
			allLocal := true
			var lines []string
			for _, m := range matches {
				if m.isLocal {
					lines = append(lines, fmt.Sprintf("  - [local] %-18s (pass --local)", m.local.Name))
				} else {
					allLocal = false
					inst := m.route.RemoteInstance
					if inst == "" {
						inst = "(remote)"
					}
					lines = append(lines, fmt.Sprintf("  - [%s] %-18s (use `overstand remote ...`)", m.route.hostLabel(), inst))
				}
			}
			if allLocal {
				return nil, nil // let local ResolveInstance format its standard error
			}
			return nil, fmt.Errorf(
				"multiple local/remote sandboxes match %s and could not be distinguished by session:\n%s\nPass `--local` for local sandboxes or `overstand remote <command>` for remote sandboxes.",
				cwd, strings.Join(lines, "\n"),
			)
		}
	}

sessionLookup:
	// 3. Session reverse-lookup across all candidates (covers `--work-dir none` and out-of-tree cwds).
	if picked, ok := pickBySession(cands, caller); ok {
		if picked.isLocal {
			return nil, nil
		}
		tgt := picked.route.target(fallbackClientID)
		return &tgt, nil
	}

	// 4. Single-candidate fallback for non-destructive commands (`ssh overstand`, `logs`, `env`).
	if !opts.DisableSingleFallback && len(cands) == 1 {
		if cands[0].isLocal {
			return nil, nil
		}
		tgt := cands[0].route.target(fallbackClientID)
		return &tgt, nil
	}

	// If any local sandboxes exist, let local ResolveInstance report its out-of-workspace error.
	if len(localItems) > 0 {
		return nil, nil
	}
	return ResolveEnvOrDefaultTarget(configPath, true)
}

func buildUnifiedCandidates(localItems []sandbox.InstanceStatus, routes []SessionRoute) []routeCandidate {
	out := make([]routeCandidate, 0, len(localItems)+len(routes))
	for i, it := range localItems {
		st := it.InstanceState
		st.Name = fmt.Sprintf("local#%d#%s", i, it.Name)
		out = append(out, routeCandidate{
			isLocal: true,
			local:   it.InstanceState,
			synth:   st,
		})
	}
	for i, r := range routes {
		synth := sandbox.InstanceState{
			Name:           fmt.Sprintf("remote#%d#%s#%s", i, r.Host, r.RemoteInstance),
			WorkDir:        r.LocalWorkDir,
			SessionKey:     r.RawSessionKey,
			OwnerAncestors: r.OwnerAncestors,
		}
		out = append(out, routeCandidate{
			isLocal: false,
			route:   r,
			synth:   synth,
		})
	}
	return out
}

func pickBySession(cands []routeCandidate, caller sandbox.SessionContext) (routeCandidate, bool) {
	states := make([]sandbox.InstanceState, len(cands))
	for i := range cands {
		states[i] = cands[i].synth
	}
	matched, ok := sandbox.SelectCandidateBySession(states, caller)
	if !ok || matched == nil {
		return routeCandidate{}, false
	}
	for _, c := range cands {
		if c.synth.Name == matched.Name {
			return c, true
		}
	}
	return routeCandidate{}, false
}

// ResolveRemoteHostFromRoutes attempts to uniquely identify a remote Target from
// local routes.json using an explicit instance name, the caller's cwd, or the
// caller's session. It returns (target, nil) on a unique match, (nil, nil) when
// routes.json has no matching record, or (nil, err) when multiple remote hosts
// match ambiguously (Fail-Closed).
func ResolveRemoteHostFromRoutes(ctx context.Context, mgr *sandbox.Manager, configPath string, opts RouteResolveOptions) (*Target, error) {
	if mgr == nil {
		return nil, nil
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	fallbackClientID := strings.TrimSpace(cfg.ClientID)
	if fallbackClientID == "" && len(cfg.Hosts) > 0 {
		fallbackClientID, _ = EnsureClientID(configPath)
	}
	routes, err := ListRoutes(mgr.StateRoot)
	if err != nil || len(routes) == 0 {
		return nil, nil
	}

	caller := sandbox.CurrentSessionContext()
	if opts.Session != nil {
		caller = *opts.Session
	}

	cwd := strings.TrimSpace(opts.Cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	if cwd != "" && !sandbox.IsWorkDirNone(cwd) {
		if canon, err := sandbox.CanonicalDir(cwd); err == nil {
			cwd = canon
		}
	} else {
		cwd = ""
	}

	resolveAmbiguousRemote := func(label string, matches []routeCandidate) (*Target, error) {
		if tgt, ok := uniqueRemoteHostTarget(matches, fallbackClientID); ok {
			return tgt, nil
		}
		if picked, ok := pickBySession(matches, caller); ok {
			tgt := picked.route.target(fallbackClientID)
			return &tgt, nil
		}
		if kept, pruned := pruneConflictingRemoteRoutes(ctx, mgr.StateRoot, matches, fallbackClientID, opts.ProbeRemote); pruned {
			matches = kept
			if len(matches) == 0 {
				return nil, nil
			}
			if tgt, ok := uniqueRemoteHostTarget(matches, fallbackClientID); ok {
				return tgt, nil
			}
			if picked, ok := pickBySession(matches, caller); ok {
				tgt := picked.route.target(fallbackClientID)
				return &tgt, nil
			}
		}
		seen := make(map[string]bool)
		var hostList []string
		for _, m := range matches {
			lbl := m.route.Host
			if m.route.HostAlias != "" {
				lbl = fmt.Sprintf("%s (%s)", m.route.HostAlias, m.route.Host)
			}
			if !seen[lbl] {
				seen[lbl] = true
				hostList = append(hostList, lbl)
			}
		}
		sort.Strings(hostList)
		return nil, fmt.Errorf("multiple remote hosts match %s (%s); pass `-H <alias>`", label, strings.Join(hostList, ", "))
	}

	// 1. Explicit instance name or OVERSTAND_INSTANCE.
	instTarget := strings.TrimSpace(opts.ExplicitInstance)
	if instTarget == "" || instTarget == sandbox.CanonicalSSHHost {
		instTarget = strings.TrimSpace(opts.EnvInstance)
	}
	if instTarget != "" && instTarget != sandbox.CanonicalSSHHost {
		cleanName := strings.TrimSuffix(instTarget, "."+sandbox.CanonicalSSHHost)
		var matched []SessionRoute
		for _, r := range routes {
			if r.RemoteInstance != "" && (r.RemoteInstance == cleanName || sandbox.InstanceNameFromTarget(cleanName) == r.RemoteInstance) {
				matched = append(matched, r)
			}
		}
		if len(matched) == 0 {
			return nil, nil
		}
		cands := buildUnifiedCandidates(nil, matched)
		return resolveAmbiguousRemote(fmt.Sprintf("sandbox %q", cleanName), cands)
	}

	// 2. Longest-prefix cwd lookup across remote routes.
	cands := buildUnifiedCandidates(nil, routes)
	if cwd != "" {
		var matches []routeCandidate
		bestLen := -1
		for _, c := range cands {
			wd := strings.TrimSpace(c.synth.WorkDir)
			if wd == "" || sandbox.IsWorkDirNone(wd) {
				continue
			}
			if canon, err := sandbox.CanonicalDir(wd); err == nil {
				wd = canon
			}
			if !sandbox.IsPathWithin(cwd, wd) {
				continue
			}
			if len(wd) > bestLen {
				bestLen = len(wd)
				matches = []routeCandidate{c}
			} else if len(wd) == bestLen {
				matches = append(matches, c)
			}
		}
		if len(matches) == 1 {
			tgt := matches[0].route.target(fallbackClientID)
			return &tgt, nil
		}
		if len(matches) > 1 {
			return resolveAmbiguousRemote(cwd, matches)
		}
	}

	// 3. Session reverse-lookup across all remote routes.
	if picked, ok := pickBySession(cands, caller); ok {
		tgt := picked.route.target(fallbackClientID)
		return &tgt, nil
	}
	return nil, nil
}

func uniqueRemoteHostTarget(cands []routeCandidate, fallbackClientID string) (*Target, bool) {
	if len(cands) == 0 {
		return nil, false
	}
	firstHost := cands[0].route.Host
	for _, c := range cands[1:] {
		if c.route.Host != firstHost {
			return nil, false
		}
	}
	tgt := cands[0].route.target(fallbackClientID)
	return &tgt, true
}
