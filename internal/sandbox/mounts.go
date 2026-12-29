package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/guest"
)

const (
	// ReadOnlyMountTagPrefix is the virtio-fs tag prefix for extra --mount directories (rodata0, rodata1, ...).
	ReadOnlyMountTagPrefix = "rodata"
)

var mountAliasRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// MountSpec represents one parsed `--mount` entry before host source resolution.
type MountSpec struct {
	Source string
	Target string // empty when omitted (defaults to /data/<name>)
}

// AllowedMount records a single host-admin-approved read-only mount root in $OVERSTAND_HOME/mounts.json.
type AllowedMount struct {
	Alias     string    `json:"alias"`
	HostPath  string    `json:"host_path"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// MountAllowlist is persisted at $OVERSTAND_HOME/mounts.json.
type MountAllowlist struct {
	Mounts map[string]AllowedMount `json:"mounts"`
}

// ReadOnlyMount describes a resolved host data directory mounted strictly read-only
// inside the guest under /data/... via a dedicated virtiofsd instance (no OverlayFS).
type ReadOnlyMount struct {
	Source   string `json:"source,omitempty"`
	HostPath string `json:"host_path"`
	Target   string `json:"target"`
	Tag      string `json:"tag"`
	Socket   string `json:"socket,omitempty"`
	Log      string `json:"log,omitempty"`
	PID      int    `json:"pid,omitempty"`
}

// ValidateMountAlias enforces strict naming for host mount allowlist aliases.
func ValidateMountAlias(alias string) error {
	a := strings.TrimSpace(alias)
	if a != alias || !mountAliasRe.MatchString(a) {
		return fmt.Errorf("invalid mount alias %q (must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$)", alias)
	}
	return nil
}

// ValidateMountTarget enforces the hard Fail-Closed guest mountpoint boundary (/data/<subpath>).
func ValidateMountTarget(rawTarget string) (string, error) {
	return guest.ValidateGuestMountTarget(rawTarget)
}

// ValidateMountTargetSet validates every guest target and rejects duplicates and parent/child overlaps.
func ValidateMountTargetSet(targets []string) error {
	cleaned := make([]string, 0, len(targets))
	for _, raw := range targets {
		t, err := ValidateMountTarget(raw)
		if err != nil {
			return err
		}
		for _, prev := range cleaned {
			if prev == t {
				return fmt.Errorf("duplicate mount target %q (specify distinct /data/<name> targets)", t)
			}
			if strings.HasPrefix(t, prev+"/") || strings.HasPrefix(prev, t+"/") {
				return fmt.Errorf("overlapping/nested mount targets %q and %q are forbidden", prev, t)
			}
		}
		cleaned = append(cleaned, t)
	}
	return nil
}

// ParseMountFlags parses repeatable and/or comma-separated `--mount` flag values.
// Supported forms:
//   - `<source>:/data/<target>`
//   - `<source>` (target omitted; defaults to `/data/<name>`)
//   - `<spec1>,<spec2>` (comma-separated, bash unquoted-safe)
func ParseMountFlags(rawFlags []string) ([]MountSpec, error) {
	if len(rawFlags) == 0 {
		return nil, nil
	}
	var specs []MountSpec
	for _, raw := range rawFlags {
		if strings.TrimSpace(raw) == "" {
			return nil, errors.New("empty --mount specification (expected <source>[:/data/<target>])")
		}
		parts := strings.Split(raw, ",")
		for _, part := range parts {
			entry := strings.TrimSpace(part)
			if entry == "" {
				return nil, fmt.Errorf("empty entry in --mount specification %q", raw)
			}
			if strings.ContainsRune(entry, 0) {
				return nil, fmt.Errorf("invalid --mount specification %q: contains NUL byte", entry)
			}
			src, dst, hasColon := strings.Cut(entry, ":")
			src = strings.TrimSpace(src)
			dst = strings.TrimSpace(dst)
			if src == "" {
				return nil, fmt.Errorf("invalid --mount specification %q: missing source", entry)
			}
			if hasColon {
				if dst == "" {
					return nil, fmt.Errorf("invalid --mount specification %q: missing target path after ':'", entry)
				}
				if strings.Contains(dst, ":") {
					return nil, fmt.Errorf("invalid --mount specification %q: unexpected extra ':' (all --mount directories are strictly read-only)", entry)
				}
				validatedDst, err := ValidateMountTarget(dst)
				if err != nil {
					return nil, fmt.Errorf("mount %q: %w", entry, err)
				}
				dst = validatedDst
			}
			specs = append(specs, MountSpec{
				Source: src,
				Target: dst,
			})
		}
	}
	return specs, nil
}

// DeriveDefaultMountTarget derives `/data/<name>` for shorthand `--mount <source>` specs.
func DeriveDefaultMountTarget(src string) (string, error) {
	s := strings.TrimSpace(src)
	if s == "" || strings.ContainsRune(s, 0) || strings.ContainsRune(s, '\\') {
		return "", fmt.Errorf("cannot derive default mount target from %q", src)
	}
	trimmed := strings.TrimRight(s, "/")
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("cannot derive default mount target from %q (specify an explicit /data/<name> target or a subdirectory)", src)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("invalid mount source %q: path traversal ('..') is forbidden", src)
		}
	}
	base := path.Base(trimmed)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", fmt.Errorf("cannot derive default mount target from %q", src)
	}
	return ValidateMountTarget(guest.ReadOnlyMountPrefix + base)
}

// PreValidateMountFlags validates `--mount` syntax, guest `/data/...` target boundaries,
// duplicate/nested targets, and (when remoteMode is true) basic remote source hygiene
// without accessing the local filesystem.
func PreValidateMountFlags(rawFlags []string, remoteMode bool) error {
	specs, err := ParseMountFlags(rawFlags)
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return nil
	}
	var targets []string
	for _, sp := range specs {
		if remoteMode {
			if err := validateRemoteSourceSyntax(sp.Source); err != nil {
				return err
			}
		}
		target := sp.Target
		if target == "" {
			if !remoteMode && (sp.Source == "." || sp.Source == ".." || strings.HasPrefix(sp.Source, "./") || strings.HasPrefix(sp.Source, "../")) {
				// Local relative path: default target is derived from its resolved absolute path in ResolveReadOnlyMounts.
				continue
			}
			derived, err := DeriveDefaultMountTarget(sp.Source)
			if err != nil {
				return err
			}
			target = derived
		}
		targets = append(targets, target)
	}
	return ValidateMountTargetSet(targets)
}

func validateRemoteSourceSyntax(src string) error {
	if src == "" || strings.ContainsRune(src, 0) || strings.ContainsRune(src, '\\') {
		return fmt.Errorf("invalid mount source %q", src)
	}
	if src == "/" {
		return errors.New("refusing to mount host root '/'")
	}
	if strings.HasPrefix(src, "~") {
		return fmt.Errorf("invalid remote mount source %q: tilde paths are not permitted (use an allowed alias or an absolute path inside an allowed root)", src)
	}
	for _, seg := range strings.Split(src, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("invalid mount source %q: path traversal segments ('.' / '..') are forbidden", src)
		}
	}
	return nil
}

func (m *Manager) mountsAllowlistFile() string {
	return filepath.Join(m.StateRoot, "mounts.json")
}

func (m *Manager) mountsLockFile() string {
	return filepath.Join(m.StateRoot, "locks", "mounts.lock")
}

// LoadMountAllowlist reads $OVERSTAND_HOME/mounts.json (returning an empty allowlist if absent).
func (m *Manager) LoadMountAllowlist() (*MountAllowlist, error) {
	path := m.mountsAllowlistFile()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &MountAllowlist{Mounts: map[string]AllowedMount{}}, nil
		}
		return nil, fmt.Errorf("read mount allowlist %s: %w", path, err)
	}
	var al MountAllowlist
	if err := json.Unmarshal(raw, &al); err != nil {
		return nil, fmt.Errorf("parse mount allowlist %s: %w", path, err)
	}
	if al.Mounts == nil {
		al.Mounts = map[string]AllowedMount{}
	}
	for k, v := range al.Mounts {
		if v.Alias == "" {
			v.Alias = k
			al.Mounts[k] = v
		}
	}
	return &al, nil
}

func (m *Manager) saveMountAllowlistLocked(al *MountAllowlist) error {
	if al == nil {
		al = &MountAllowlist{Mounts: map[string]AllowedMount{}}
	}
	if al.Mounts == nil {
		al.Mounts = map[string]AllowedMount{}
	}
	if err := os.MkdirAll(m.StateRoot, 0o700); err != nil {
		return fmt.Errorf("create state root %s: %w", m.StateRoot, err)
	}
	raw, err := json.MarshalIndent(al, "", "  ")
	if err != nil {
		return err
	}
	target := m.mountsAllowlistFile()
	tmp := fmt.Sprintf("%s.tmp.%d.%d", target, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// AllowMount registers (or updates) an alias -> real host directory mapping in $OVERSTAND_HOME/mounts.json.
func (m *Manager) AllowMount(alias, hostDir string) (*AllowedMount, bool, error) {
	if err := ValidateMountAlias(alias); err != nil {
		return nil, false, err
	}
	realDir, err := resolveRealHostDir(hostDir)
	if err != nil {
		return nil, false, err
	}

	var saved AllowedMount
	var updated bool
	err = withInstanceLock(m.mountsLockFile(), func() error {
		al, err := m.LoadMountAllowlist()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		created := now
		if prev, exists := al.Mounts[alias]; exists {
			updated = true
			if !prev.CreatedAt.IsZero() {
				created = prev.CreatedAt
			}
		}
		saved = AllowedMount{
			Alias:     alias,
			HostPath:  realDir,
			CreatedAt: created,
			UpdatedAt: now,
		}
		al.Mounts[alias] = saved
		return m.saveMountAllowlistLocked(al)
	})
	if err != nil {
		return nil, false, err
	}
	return &saved, updated, nil
}

// ListAllowedMounts returns all host-admin-approved mount entries sorted by alias.
func (m *Manager) ListAllowedMounts() ([]AllowedMount, error) {
	al, err := m.LoadMountAllowlist()
	if err != nil {
		return nil, err
	}
	out := make([]AllowedMount, 0, len(al.Mounts))
	for _, entry := range al.Mounts {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Alias < out[j].Alias
	})
	return out, nil
}

// RemoveAllowedMount deletes an alias from $OVERSTAND_HOME/mounts.json.
func (m *Manager) RemoveAllowedMount(alias string) (*AllowedMount, error) {
	if err := ValidateMountAlias(alias); err != nil {
		return nil, err
	}
	var removed AllowedMount
	err := withInstanceLock(m.mountsLockFile(), func() error {
		al, err := m.LoadMountAllowlist()
		if err != nil {
			return err
		}
		entry, ok := al.Mounts[alias]
		if !ok {
			return fmt.Errorf("mount alias %q is not in the allowlist (run `overstand mount list` to inspect)", alias)
		}
		removed = entry
		delete(al.Mounts, alias)
		return m.saveMountAllowlistLocked(al)
	})
	if err != nil {
		return nil, err
	}
	return &removed, nil
}

func resolveRealHostDir(rawDir string) (string, error) {
	trimmed := strings.TrimSpace(rawDir)
	if trimmed == "" {
		return "", errors.New("host directory must not be empty")
	}
	expanded := expandUserHome(trimmed)
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("resolve host directory %q: %w", rawDir, err)
	}
	realPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve real path for %q: %w", rawDir, err)
	}
	realPath = filepath.Clean(realPath)
	if realPath == "/" {
		return "", errors.New("refusing to mount or allow host root '/'")
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return "", fmt.Errorf("stat host directory %q: %w", realPath, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("host mount path %q is not a directory", realPath)
	}
	return realPath, nil
}

// isRealPathWithinRoot enforces a strict containment check between two EvalSymlinks-resolved
// absolute paths using both filepath.Rel and clean separator-bounded prefix checks.
func isRealPathWithinRoot(realPath, allowedReal string) bool {
	if realPath == "" || allowedReal == "" {
		return false
	}
	realPath = filepath.Clean(realPath)
	allowedReal = filepath.Clean(allowedReal)
	if !filepath.IsAbs(realPath) || !filepath.IsAbs(allowedReal) {
		return false
	}
	if allowedReal == "/" || realPath == "/" {
		return false
	}
	rel, err := filepath.Rel(allowedReal, realPath)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return isPathWithin(realPath, allowedReal)
}

func isExplicitLocalPath(src string) bool {
	return filepath.IsAbs(src) ||
		src == "." || src == ".." ||
		strings.HasPrefix(src, "./") ||
		strings.HasPrefix(src, "../") ||
		src == "~" ||
		strings.HasPrefix(src, "~/")
}

func sortedAllowlistAliases(al *MountAllowlist) []string {
	if al == nil || len(al.Mounts) == 0 {
		return nil
	}
	out := make([]string, 0, len(al.Mounts))
	for k := range al.Mounts {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func formatAllowlistHint(al *MountAllowlist) string {
	aliases := sortedAllowlistAliases(al)
	if len(aliases) == 0 {
		return "no host read-only mounts are allowed on this server; an administrator on the KVM host must run `overstand mount allow <alias> <host-dir>` first (inspect allowed aliases with `overstand remote mount list`)"
	}
	return fmt.Sprintf("allowed mount aliases on this host: %s (inspect with `overstand remote mount list`, or ask a host administrator to run `overstand mount allow <alias> <host-dir>`)", strings.Join(aliases, ", "))
}

// resolveSourceAgainstAllowlist resolves `<alias>`, `<alias>/<subpath>`, or an absolute path
// strictly within $OVERSTAND_HOME/mounts.json using EvalSymlinks + filepath.Rel boundary checks.
func resolveSourceAgainstAllowlist(al *MountAllowlist, src string) (realPath string, defaultName string, err error) {
	if al == nil || len(al.Mounts) == 0 {
		return "", "", fmt.Errorf("read-only mount %q rejected: %s", src, formatAllowlistHint(al))
	}
	if err := validateRemoteSourceSyntax(src); err != nil {
		return "", "", err
	}

	if filepath.IsAbs(src) {
		cleanSrc := filepath.Clean(src)
		if cleanSrc == "/" {
			return "", "", errors.New("refusing to mount host root '/'")
		}
		resolved, evalErr := filepath.EvalSymlinks(cleanSrc)
		if evalErr != nil {
			return "", "", fmt.Errorf("read-only mount %q rejected (path does not exist or is outside allowed host mounts): %s", src, formatAllowlistHint(al))
		}
		resolved = filepath.Clean(resolved)
		if resolved == "/" {
			return "", "", errors.New("refusing to mount host root '/'")
		}
		matched := false
		for _, entry := range al.Mounts {
			allowedReal, aErr := resolveRealHostDir(entry.HostPath)
			if aErr != nil {
				continue
			}
			if isRealPathWithinRoot(resolved, allowedReal) {
				matched = true
				break
			}
		}
		if !matched {
			return "", "", fmt.Errorf("read-only mount %q (resolved: %q) is outside the host mount allowlist; %s", src, resolved, formatAllowlistHint(al))
		}
		info, statErr := os.Stat(resolved)
		if statErr != nil || !info.IsDir() {
			return "", "", fmt.Errorf("read-only mount %q must be an existing directory", src)
		}
		return resolved, filepath.Base(cleanSrc), nil
	}

	// Alias or <alias>/<subpath>
	trimmed := strings.TrimRight(src, "/")
	alias, subpath, hasSub := strings.Cut(trimmed, "/")
	entry, ok := al.Mounts[alias]
	if !ok {
		return "", "", fmt.Errorf("read-only mount alias %q is not permitted; %s", alias, formatAllowlistHint(al))
	}
	allowedReal, err := resolveRealHostDir(entry.HostPath)
	if err != nil {
		return "", "", fmt.Errorf("allowed mount %q points to an unavailable host directory %q: %w", alias, entry.HostPath, err)
	}

	candidate := allowedReal
	defaultName = alias
	if hasSub && subpath != "" {
		for _, seg := range strings.Split(subpath, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", "", fmt.Errorf("invalid subpath in mount source %q", src)
			}
		}
		candidate = filepath.Join(allowedReal, filepath.FromSlash(subpath))
		defaultName = path.Base(subpath)
	}

	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", fmt.Errorf("read-only mount %q: %w", src, err)
	}
	resolved = filepath.Clean(resolved)
	if !isRealPathWithinRoot(resolved, allowedReal) {
		return "", "", fmt.Errorf("read-only mount %q rejected: symlink target %q escapes allowed root %q (%s)", src, resolved, allowedReal, alias)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", "", fmt.Errorf("stat read-only mount %q: %w", src, err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("read-only mount %q (%s) is not a directory", src, resolved)
	}
	return resolved, defaultName, nil
}

// ResolveReadOnlyMounts parses, validates, and resolves all `--mount` flags into canonical
// ReadOnlyMount entries sorted by Target with deterministic virtio-fs tags (`rodata0`, `rodata1`, ...).
// When enforceAllowlist is true (remote/client-controlled mode), every source MUST resolve
// strictly within `$OVERSTAND_HOME/mounts.json` after symlink resolution (fail-closed).
// In local mode (enforceAllowlist == false), aliases in local `mounts.json` are resolved if
// present, and local existing directories (except `/`) are also mounted directly.
func (m *Manager) ResolveReadOnlyMounts(rawFlags []string, enforceAllowlist bool) ([]ReadOnlyMount, error) {
	specs, err := ParseMountFlags(rawFlags)
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, nil
	}

	al, err := m.LoadMountAllowlist()
	if err != nil {
		return nil, err
	}

	resolved := make([]ReadOnlyMount, 0, len(specs))
	targets := make([]string, 0, len(specs))

	for _, sp := range specs {
		var (
			hostPath    string
			defaultName string
		)
		if enforceAllowlist {
			hostPath, defaultName, err = resolveSourceAgainstAllowlist(al, sp.Source)
			if err != nil {
				return nil, err
			}
		} else {
			usedAlias := false
			if !isExplicitLocalPath(sp.Source) && len(al.Mounts) > 0 {
				aliasCand, _, _ := strings.Cut(strings.TrimRight(sp.Source, "/"), "/")
				if _, ok := al.Mounts[aliasCand]; ok {
					hostPath, defaultName, err = resolveSourceAgainstAllowlist(al, sp.Source)
					if err != nil {
						return nil, err
					}
					usedAlias = true
				}
			}
			if !usedAlias {
				expanded := expandUserHome(sp.Source)
				abs, absErr := filepath.Abs(expanded)
				if absErr != nil {
					return nil, fmt.Errorf("resolve local mount source %q: %w", sp.Source, absErr)
				}
				hostPath, err = resolveRealHostDir(abs)
				if err != nil {
					return nil, err
				}
				defaultName = filepath.Base(filepath.Clean(abs))
			}
		}

		target := sp.Target
		if target == "" {
			if defaultName == "" || defaultName == "." || defaultName == ".." || defaultName == "/" {
				return nil, fmt.Errorf("cannot derive default /data/<name> target for mount %q", sp.Source)
			}
			target, err = ValidateMountTarget(guest.ReadOnlyMountPrefix + defaultName)
			if err != nil {
				return nil, fmt.Errorf("mount %q: %w", sp.Source, err)
			}
		}

		targets = append(targets, target)
		resolved = append(resolved, ReadOnlyMount{
			Source:   sp.Source,
			HostPath: hostPath,
			Target:   target,
		})
	}

	if err := ValidateMountTargetSet(targets); err != nil {
		return nil, err
	}

	sort.Slice(resolved, func(i, j int) bool {
		return resolved[i].Target < resolved[j].Target
	})
	for i := range resolved {
		resolved[i].Tag = fmt.Sprintf("%s%d", ReadOnlyMountTagPrefix, i)
	}
	return resolved, nil
}

// ValidatePersistedReadOnlyMounts re-validates persisted mounts before booting or waking a sandbox.
// For remote client sandboxes (ClientID != ""), every mount path is also re-checked against the
// current host allowlist so revoking an allowlist entry takes effect on wake as well.
func (m *Manager) ValidatePersistedReadOnlyMounts(st *InstanceState) error {
	if st == nil || len(st.ReadOnlyMounts) == 0 {
		return nil
	}
	targets := make([]string, 0, len(st.ReadOnlyMounts))
	for _, rm := range st.ReadOnlyMounts {
		targets = append(targets, rm.Target)
	}
	if err := ValidateMountTargetSet(targets); err != nil {
		return err
	}

	enforceAllowlist := strings.TrimSpace(st.ClientID) != ""
	var al *MountAllowlist
	if enforceAllowlist {
		var err error
		al, err = m.LoadMountAllowlist()
		if err != nil {
			return err
		}
		if len(al.Mounts) == 0 {
			return fmt.Errorf("cannot boot sandbox %q: read-only mounts are no longer permitted because %s", st.Name, formatAllowlistHint(al))
		}
	}

	for _, rm := range st.ReadOnlyMounts {
		realPath, err := resolveRealHostDir(rm.HostPath)
		if err != nil {
			return fmt.Errorf("read-only mount %s (%s): %w", rm.Target, rm.HostPath, err)
		}
		if enforceAllowlist {
			matched := false
			for _, entry := range al.Mounts {
				allowedReal, aErr := resolveRealHostDir(entry.HostPath)
				if aErr != nil {
					continue
				}
				if isRealPathWithinRoot(realPath, allowedReal) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("read-only mount %s (%s) is no longer permitted by the host mount allowlist; %s", rm.Target, realPath, formatAllowlistHint(al))
			}
		}
	}
	return nil
}

// ReadOnlyMountsEqual compares two mount slices by their canonical (HostPath, Target) sets.
func ReadOnlyMountsEqual(a, b []ReadOnlyMount) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	normalize := func(list []ReadOnlyMount) []string {
		out := make([]string, len(list))
		for i, rm := range list {
			hp := filepath.Clean(rm.HostPath)
			if r, err := filepath.EvalSymlinks(hp); err == nil {
				hp = filepath.Clean(r)
			}
			out[i] = hp + "=>" + path.Clean(rm.Target)
		}
		sort.Strings(out)
		return out
	}
	na := normalize(a)
	nb := normalize(b)
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}

func formatReadOnlyMountsBrief(mounts []ReadOnlyMount) string {
	if len(mounts) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(mounts))
	for _, rm := range mounts {
		parts = append(parts, fmt.Sprintf("%s->%s", rm.HostPath, rm.Target))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func terminateReadOnlyMountDaemons(st *InstanceState, grace time.Duration) {
	if st == nil {
		return
	}
	for _, rm := range st.ReadOnlyMounts {
		terminatePID(rm.PID, grace)
	}
}

func clearReadOnlyMountPIDs(st *InstanceState) {
	if st == nil {
		return
	}
	for i := range st.ReadOnlyMounts {
		st.ReadOnlyMounts[i].PID = 0
	}
}
