package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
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
		Alias:     r.HostAlias,
		Host:      r.Host,
		RemoteBin: ResolveHostBin(r.RemoteBin),
		ClientID:  cid,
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
