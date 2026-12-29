package sandbox

import (
	"fmt"
	"os"
	"strings"
)

// ProcessAnchor uniquely identifies a Linux process using (PID, StartTime) so
// PID reuse cannot cause false-positive session matches.
type ProcessAnchor struct {
	PID       int    `json:"pid"`
	StartTime uint64 `json:"start_time"`
	Comm      string `json:"comm,omitempty"`
}

// SessionContext captures the caller's automatic session identity used to bind
// and reverse-lookup sandboxes without requiring agents to remember sandbox names.
type SessionContext struct {
	SessionKey    string          `json:"session_key,omitempty"`
	SessionSource string          `json:"session_source,omitempty"`
	Ancestors     []ProcessAnchor `json:"ancestors,omitempty"`
}

// sessionEnvVars lists environment variables checked in priority order to identify
// the calling agent or terminal session.
// Verified against real coding agent implementations:
//   - OVERSTAND_SESSION          : explicit override / harness-injected session ID (e.g. OpenCode shell.env plugin, Gemini CLI alias)
//   - T3CODE_THREAD_ID           : T3 Code thread session env var
//   - ANTIGRAVITY_CONVERSATION_ID: Antigravity conversation session env var
//   - PI_SESSION_ID              : pi-coding-agent native bash tool env var
//   - CODEX_THREAD_ID            : OpenAI Codex CLI native thread env var
//   - CODEX_SESSION_ID           : OpenAI Codex CLI native session env var
//   - CLAUDE_CODE_SESSION_ID     : Anthropic Claude Code native Bash tool env var
//   - OPENCODE_SESSION_ID        : OpenCode core session env var (when present)
//   - GEMINI_SESSION_ID          : Gemini CLI session env var (when present)
//   - TMUX_PANE / TERM_SESSION_ID / WT_SESSION : interactive terminal multiplexers/emulators
var sessionEnvVars = []string{
	"OVERSTAND_SESSION",
	"T3CODE_THREAD_ID",
	"ANTIGRAVITY_CONVERSATION_ID",
	"PI_SESSION_ID",
	"CODEX_THREAD_ID",
	"CODEX_SESSION_ID",
	"CLAUDE_CODE_SESSION_ID",
	"OPENCODE_SESSION_ID",
	"GEMINI_SESSION_ID",
	"TMUX_PANE",
	"TERM_SESSION_ID",
	"WT_SESSION",
}

// CurrentSessionContext inspects the current process environment and ancestor chain.
func CurrentSessionContext() SessionContext {
	return DetectSessionContext(os.Getenv)
}

// DetectSessionContext builds a SessionContext from the provided env lookup function
// plus the current OS process ancestor chain.
func DetectSessionContext(lookupEnv func(string) string) SessionContext {
	var sc SessionContext
	if lookupEnv != nil {
		for _, key := range sessionEnvVars {
			if val := strings.TrimSpace(lookupEnv(key)); val != "" {
				sc.SessionKey = fmt.Sprintf("%s=%s", key, val)
				sc.SessionSource = key
				break
			}
		}
	}
	sc.Ancestors = currentProcessAncestors()
	return sc
}

// deepestSharedAncestorDepth returns the smallest index in callerAncestors whose
// (PID, StartTime) also appears in ownerAncestors (ignoring PID <= 1).
// A smaller index means a closer (deeper) shared ancestor process.
func deepestSharedAncestorDepth(callerAncestors, ownerAncestors []ProcessAnchor) (int, bool) {
	if len(callerAncestors) == 0 || len(ownerAncestors) == 0 {
		return 0, false
	}
	type pidKey struct {
		pid   int
		start uint64
	}
	ownerSet := make(map[pidKey]struct{}, len(ownerAncestors))
	for _, a := range ownerAncestors {
		if a.PID <= 1 {
			continue
		}
		ownerSet[pidKey{pid: a.PID, start: a.StartTime}] = struct{}{}
	}
	if len(ownerSet) == 0 {
		return 0, false
	}
	for i, a := range callerAncestors {
		if a.PID <= 1 {
			continue
		}
		if _, ok := ownerSet[pidKey{pid: a.PID, start: a.StartTime}]; ok {
			return i, true
		}
	}
	return 0, false
}

// primaryOwnerAnchor picks the closest non-transient-shell ancestor from an
// instance's recorded OwnerAncestors (e.g., the long-lived coding agent process
// rather than the ephemeral `bash -c` subshell).
func primaryOwnerAnchor(ancestors []ProcessAnchor) (ProcessAnchor, bool) {
	for _, a := range ancestors {
		if a.PID <= 1 {
			continue
		}
		if !isTransientShellComm(a.Comm) {
			return a, true
		}
	}
	for _, a := range ancestors {
		if a.PID > 1 {
			return a, true
		}
	}
	return ProcessAnchor{}, false
}

func isTransientShellComm(comm string) bool {
	switch strings.ToLower(strings.TrimSpace(comm)) {
	case "sh", "bash", "dash", "zsh", "ash", "fish", "ksh", "ssh":
		return true
	default:
		return false
	}
}

// isSameLiveSession reports whether a running instance belongs to the caller's session.
func isSameLiveSession(caller SessionContext, st *InstanceState) bool {
	if st == nil {
		return false
	}
	if caller.SessionKey != "" || st.SessionKey != "" {
		return caller.SessionKey != "" && caller.SessionKey == st.SessionKey
	}
	// Neither side has an explicit session env key; compare process ancestry when available.
	if len(caller.Ancestors) == 0 || len(st.OwnerAncestors) == 0 {
		return true
	}
	primary, ok := primaryOwnerAnchor(st.OwnerAncestors)
	if !ok {
		return true
	}
	for _, a := range caller.Ancestors {
		if a.PID == primary.PID && a.StartTime == primary.StartTime {
			return true
		}
	}
	// If the recorded owner process is still alive and is NOT an ancestor of the caller,
	// this sandbox belongs to a different live session.
	if processAnchorAlive(primary) {
		return false
	}
	return true
}

// selectBySession narrows multiple candidate instances down to a single match using
// (1) exact SessionKey match, then (2) strictly deepest shared process ancestor.
// Returns (matched, true) only when a single unambiguous winner exists (Fail-Closed on ties).
// Callers with an explicit SessionKey never cross-match candidates belonging to a different
// session via a distant shared OS ancestor, and untagged callers never match session-tagged
// candidates.
func selectBySession(candidates []InstanceState, caller SessionContext) (*InstanceState, bool) {
	if len(candidates) == 0 {
		return nil, false
	}

	// 1. Exact SessionKey match (covers OVERSTAND_SESSION, T3CODE_THREAD_ID,
	// ANTIGRAVITY_CONVERSATION_ID, pi, Codex, Claude Code, OpenCode plugin, tmux).
	if caller.SessionKey != "" {
		var keyMatches []InstanceState
		for _, c := range candidates {
			if c.SessionKey != "" && c.SessionKey == caller.SessionKey {
				keyMatches = append(keyMatches, c)
			}
		}
		if len(keyMatches) == 1 {
			st := keyMatches[0]
			return &st, true
		}
		if len(keyMatches) == 0 {
			return nil, false
		}
		// Narrow remaining tie-breaking to only the same-session candidates.
		candidates = keyMatches
	} else {
		var untagged []InstanceState
		for _, c := range candidates {
			if c.SessionKey == "" {
				untagged = append(untagged, c)
			}
		}
		if len(untagged) == 0 {
			return nil, false
		}
		candidates = untagged
	}

	// 2. Strictly deepest shared ancestor process (covers Gemini CLI, OpenCode, interactive shells).
	if len(caller.Ancestors) > 0 {
		bestDepth := -1
		var best []InstanceState
		for _, c := range candidates {
			depth, ok := deepestSharedAncestorDepth(caller.Ancestors, c.OwnerAncestors)
			if !ok {
				continue
			}
			if bestDepth == -1 || depth < bestDepth {
				bestDepth = depth
				best = []InstanceState{c}
			} else if depth == bestDepth {
				best = append(best, c)
			}
		}
		if len(best) == 1 {
			st := best[0]
			return &st, true
		}
	}

	return nil, false
}

// selectMountlessBySession matches only mountless (--work-dir none) candidates
// explicitly owned by caller's session. Bound-directory sandboxes are never eligible,
// and untagged callers must share the candidate's primary owner process anchor rather
// than a distant system/IDE root process.
func selectMountlessBySession(candidates []InstanceState, caller SessionContext) (*InstanceState, bool) {
	if len(candidates) == 0 {
		return nil, false
	}
	var owned []InstanceState
	for _, c := range candidates {
		wd := strings.TrimSpace(c.WorkDir)
		if wd != "" && !IsWorkDirNone(wd) {
			continue
		}
		if caller.SessionKey != "" {
			if c.SessionKey != "" && c.SessionKey == caller.SessionKey {
				owned = append(owned, c)
			}
			continue
		}
		if c.SessionKey != "" || len(caller.Ancestors) == 0 || len(c.OwnerAncestors) == 0 {
			continue
		}
		primary, ok := primaryOwnerAnchor(c.OwnerAncestors)
		if !ok {
			continue
		}
		for _, a := range caller.Ancestors {
			if a.PID == primary.PID && a.StartTime == primary.StartTime {
				owned = append(owned, c)
				break
			}
		}
	}
	if len(owned) == 0 {
		return nil, false
	}
	if len(owned) == 1 {
		st := owned[0]
		return &st, true
	}
	return selectBySession(owned, caller)
}

// WithFileLock runs fn under an exclusive advisory file lock on lockPath.
func WithFileLock(lockPath string, fn func() error) error {
	return withInstanceLock(lockPath, fn)
}

// SelectCandidateBySession exports selectBySession for unified local + remote session routing.
func SelectCandidateBySession(candidates []InstanceState, caller SessionContext) (*InstanceState, bool) {
	return selectBySession(candidates, caller)
}

// SelectMountlessCandidateBySession exports selectMountlessBySession for unified local + remote routing.
func SelectMountlessCandidateBySession(candidates []InstanceState, caller SessionContext) (*InstanceState, bool) {
	return selectMountlessBySession(candidates, caller)
}

// IsSameLiveSession exports isSameLiveSession for unified local + remote session routing.
func IsSameLiveSession(caller SessionContext, st *InstanceState) bool {
	return isSameLiveSession(caller, st)
}

// IsPathWithin exports isPathWithin for unified local + remote workspace prefix matching.
func IsPathWithin(path, root string) bool {
	return isPathWithin(path, root)
}
