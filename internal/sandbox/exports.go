package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bettermultiply/overstand/internal/exportproto"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const (
	// DefaultExportMaxSizeBytes is the default single-export byte limit (2 GiB).
	DefaultExportMaxSizeBytes int64 = 2 * 1024 * 1024 * 1024
	// DefaultExportMaxFiles is the default single-export entry (file + dir) limit.
	DefaultExportMaxFiles int64 = 50000
	// DefaultExportMaxTotalBytes is the default cumulative byte limit per export root (20 GiB).
	DefaultExportMaxTotalBytes int64 = 20 * 1024 * 1024 * 1024

	exportStagePrefix = ".overstand-export-"
	exportStageSuffix = ".tmp"
)

// AllowedExport records a host-admin-approved export root and its quotas in $OVERSTAND_HOME/exports.json.
type AllowedExport struct {
	Alias         string    `json:"alias"`
	HostPath      string    `json:"host_path"`
	MaxSizeBytes  int64     `json:"max_size_bytes"`
	MaxFiles      int64     `json:"max_files"`
	MaxTotalBytes int64     `json:"max_total_bytes"`
	CreatedAt     time.Time `json:"created_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
}

// ExportAllowlist is persisted at $OVERSTAND_HOME/exports.json (completely separate from mounts.json).
type ExportAllowlist struct {
	Exports map[string]AllowedExport `json:"exports"`
}

// AllowExportOptions configures quotas when registering an allowed host export root.
// Zero values fall back to DefaultExportMaxSizeBytes / DefaultExportMaxFiles / DefaultExportMaxTotalBytes.
type AllowExportOptions struct {
	MaxSizeBytes  int64
	MaxFiles      int64
	MaxTotalBytes int64
}

// ExportOptions configures pulling a guest file or directory into a whitelisted host export root.
type ExportOptions struct {
	InstanceName string // optional explicit sandbox name (--name)
	EnvInstance  string // optional OVERSTAND_INSTANCE
	GuestPath    string // clean absolute guest path (e.g. /workspace/out)
	Destination  string // <alias> or <alias>/<subpath>
	DialTimeout  time.Duration
}

// ExportResult summarizes a completed restricted host export.
type ExportResult struct {
	Instance        string `json:"instance"`
	GuestPath       string `json:"guest_path"`
	SourceKind      string `json:"source_kind"` // "file" | "dir"
	Alias           string `json:"alias"`
	HostRoot        string `json:"host_root"`
	DestinationPath string `json:"destination_path"`
	Files           int64  `json:"files"`
	Directories     int64  `json:"directories"`
	Entries         int64  `json:"entries"`
	Bytes           int64  `json:"bytes"`
	RootTotalBytes  int64  `json:"root_total_bytes"`
	MaxSizeBytes    int64  `json:"max_size_bytes"`
	MaxFiles        int64  `json:"max_files"`
	MaxTotalBytes   int64  `json:"max_total_bytes"`
}

// ValidateExportAlias enforces strict naming for host export allowlist aliases.
func ValidateExportAlias(alias string) error {
	a := strings.TrimSpace(alias)
	if a != alias || !mountAliasRe.MatchString(a) {
		return fmt.Errorf("invalid export alias %q (must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$)", alias)
	}
	return nil
}

// ParseByteSize parses intuitive positive byte sizes such as "512", "64KB", "100MiB",
// "2GiB", "2G", "1.5GiB", "1TiB". Values <= 0 or malformed strings are rejected.
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || exportproto.ContainsControlChar(s) {
		return 0, fmt.Errorf("invalid byte size %q (must be a positive size such as 512MiB or 2GiB)", raw)
	}
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return 0, fmt.Errorf("invalid byte size %q: must be strictly positive", raw)
	}

	splitIdx := 0
	dotCount := 0
	for splitIdx < len(s) {
		ch := s[splitIdx]
		if ch >= '0' && ch <= '9' {
			splitIdx++
			continue
		}
		if ch == '.' && dotCount == 0 {
			dotCount++
			splitIdx++
			continue
		}
		break
	}
	numStr := s[:splitIdx]
	unitStr := strings.ToLower(strings.TrimSpace(s[splitIdx:]))
	if numStr == "" || numStr == "." || strings.HasPrefix(numStr, ".") || strings.HasSuffix(numStr, ".") {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}

	var mult int64
	switch unitStr {
	case "", "b":
		mult = 1
	case "k", "kb", "kib":
		mult = 1 << 10
	case "m", "mb", "mib":
		mult = 1 << 20
	case "g", "gb", "gib":
		mult = 1 << 30
	case "t", "tb", "tib":
		mult = 1 << 40
	default:
		return 0, fmt.Errorf("unsupported byte size unit %q in %q (supported: B, K/KB/KiB, M/MB/MiB, G/GB/GiB, T/TB/TiB)", unitStr, raw)
	}

	if dotCount == 0 {
		val, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
		}
		if val <= 0 {
			return 0, fmt.Errorf("invalid byte size %q: must be > 0", raw)
		}
		if val > math.MaxInt64/mult {
			return 0, fmt.Errorf("byte size %q overflows int64", raw)
		}
		return val * mult, nil
	}

	fval, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(fval) || math.IsInf(fval, 0) {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}
	if fval <= 0 {
		return 0, fmt.Errorf("invalid byte size %q: must be > 0", raw)
	}
	maxF := float64(math.MaxInt64) / float64(mult)
	if fval >= maxF {
		return 0, fmt.Errorf("byte size %q overflows int64", raw)
	}
	bytes := int64(math.Round(fval * float64(mult)))
	if bytes <= 0 {
		return 0, fmt.Errorf("invalid byte size %q: must be > 0", raw)
	}
	return bytes, nil
}

// ParseExportDestination parses and strictly validates `<alias>[/<subpath>]`.
// When subpath is omitted, subpath is returned as "".
func ParseExportDestination(raw string) (alias string, subpath string, err error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", "", fmt.Errorf("invalid export destination %q (expected <alias> or <alias>/<subpath>)", raw)
	}
	if exportproto.ContainsControlChar(raw) || strings.ContainsRune(raw, '\\') {
		return "", "", fmt.Errorf("invalid export destination %q: contains forbidden control characters or backslashes", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", "", fmt.Errorf("invalid export destination %q: raw host paths are forbidden; use a whitelisted <alias>[/<subpath>]", raw)
	}

	a, sub, hasSlash := strings.Cut(raw, "/")
	if err := ValidateExportAlias(a); err != nil {
		return "", "", err
	}
	if !hasSlash {
		return a, "", nil
	}
	if sub == "" {
		return "", "", fmt.Errorf("invalid export destination %q: empty subpath after '/' (omit trailing '/' to auto-generate a unique directory)", raw)
	}
	if strings.HasPrefix(sub, "/") {
		return "", "", fmt.Errorf("invalid export destination %q: subpath must not have a leading '/'", raw)
	}
	for _, seg := range strings.Split(sub, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf("invalid export destination %q: subpath contains forbidden segment %q", raw, seg)
		}
		if isExportStageName(seg) {
			return "", "", fmt.Errorf("invalid export destination %q: reserved staging prefix %q is forbidden", raw, exportStagePrefix)
		}
	}
	cleanSub := path.Clean(sub)
	if cleanSub == "" || cleanSub == "." || cleanSub == ".." || strings.HasPrefix(cleanSub, "/") || strings.HasPrefix(cleanSub, "../") {
		return "", "", fmt.Errorf("invalid export destination %q: subpath resolves outside alias root", raw)
	}
	return a, cleanSub, nil
}

// PreValidateExportArgs validates `<guest-path>` and `<alias>[/<subpath>]` syntax before
// performing local or remote execution.
func PreValidateExportArgs(guestPath, destSpec string) error {
	if _, err := exportproto.ValidateGuestSourcePath(guestPath); err != nil {
		return err
	}
	if _, _, err := ParseExportDestination(destSpec); err != nil {
		return err
	}
	return nil
}

func isExportStageName(name string) bool {
	return strings.HasPrefix(name, exportStagePrefix) && strings.HasSuffix(name, exportStageSuffix)
}

func (m *Manager) exportsAllowlistFile() string {
	return filepath.Join(m.StateRoot, "exports.json")
}

func (m *Manager) exportsLockFile() string {
	return filepath.Join(m.StateRoot, "locks", "exports.lock")
}

func (m *Manager) exportRootLockFile(realHostRoot string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(realHostRoot)))
	return filepath.Join(m.StateRoot, "locks", "export-root-"+hex.EncodeToString(sum[:8])+".lock")
}

// LoadExportAllowlist reads $OVERSTAND_HOME/exports.json (returning an empty allowlist if absent).
func (m *Manager) LoadExportAllowlist() (*ExportAllowlist, error) {
	p := m.exportsAllowlistFile()
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &ExportAllowlist{Exports: map[string]AllowedExport{}}, nil
		}
		return nil, fmt.Errorf("read export allowlist %s: %w", p, err)
	}
	var al ExportAllowlist
	if err := json.Unmarshal(raw, &al); err != nil {
		return nil, fmt.Errorf("parse export allowlist %s: %w", p, err)
	}
	if al.Exports == nil {
		al.Exports = map[string]AllowedExport{}
	}
	for k, v := range al.Exports {
		if v.Alias == "" {
			v.Alias = k
			al.Exports[k] = v
		}
	}
	return &al, nil
}

func (m *Manager) saveExportAllowlistLocked(al *ExportAllowlist) error {
	if al == nil {
		al = &ExportAllowlist{Exports: map[string]AllowedExport{}}
	}
	if al.Exports == nil {
		al.Exports = map[string]AllowedExport{}
	}
	if err := os.MkdirAll(m.StateRoot, 0o700); err != nil {
		return fmt.Errorf("create state root %s: %w", m.StateRoot, err)
	}
	raw, err := json.MarshalIndent(al, "", "  ")
	if err != nil {
		return err
	}
	target := m.exportsAllowlistFile()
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

// AllowExport registers or updates an alias -> real host directory + quotas in $OVERSTAND_HOME/exports.json.
func (m *Manager) AllowExport(alias, hostDir string, opts AllowExportOptions) (*AllowedExport, bool, error) {
	if err := ValidateExportAlias(alias); err != nil {
		return nil, false, err
	}
	if opts.MaxSizeBytes < 0 {
		return nil, false, fmt.Errorf("invalid --max-size (%d): must be > 0", opts.MaxSizeBytes)
	}
	if opts.MaxFiles < 0 {
		return nil, false, fmt.Errorf("invalid --max-files (%d): must be > 0", opts.MaxFiles)
	}
	if opts.MaxTotalBytes < 0 {
		return nil, false, fmt.Errorf("invalid --max-total-size (%d): must be > 0", opts.MaxTotalBytes)
	}

	maxSize := opts.MaxSizeBytes
	if maxSize == 0 {
		maxSize = DefaultExportMaxSizeBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles == 0 {
		maxFiles = DefaultExportMaxFiles
	}
	maxTotal := opts.MaxTotalBytes
	if maxTotal == 0 {
		maxTotal = DefaultExportMaxTotalBytes
	}
	if maxSize > maxTotal {
		return nil, false, fmt.Errorf("invalid export quotas: --max-size (%d bytes) must not exceed --max-total-size (%d bytes)", maxSize, maxTotal)
	}

	realDir, err := resolveRealHostDir(hostDir)
	if err != nil {
		return nil, false, err
	}

	var saved AllowedExport
	var updated bool
	err = withInstanceLock(m.exportsLockFile(), func() error {
		al, err := m.LoadExportAllowlist()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		created := now
		if prev, exists := al.Exports[alias]; exists {
			updated = true
			if !prev.CreatedAt.IsZero() {
				created = prev.CreatedAt
			}
		}
		saved = AllowedExport{
			Alias:         alias,
			HostPath:      realDir,
			MaxSizeBytes:  maxSize,
			MaxFiles:      maxFiles,
			MaxTotalBytes: maxTotal,
			CreatedAt:     created,
			UpdatedAt:     now,
		}
		al.Exports[alias] = saved
		return m.saveExportAllowlistLocked(al)
	})
	if err != nil {
		return nil, false, err
	}
	return &saved, updated, nil
}

// ListAllowedExports returns all host-admin-approved export directories sorted by alias.
func (m *Manager) ListAllowedExports() ([]AllowedExport, error) {
	al, err := m.LoadExportAllowlist()
	if err != nil {
		return nil, err
	}
	out := make([]AllowedExport, 0, len(al.Exports))
	for _, entry := range al.Exports {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Alias < out[j].Alias
	})
	return out, nil
}

// RemoveAllowedExport deletes an alias from $OVERSTAND_HOME/exports.json.
func (m *Manager) RemoveAllowedExport(alias string) (*AllowedExport, error) {
	if err := ValidateExportAlias(alias); err != nil {
		return nil, err
	}
	var removed AllowedExport
	err := withInstanceLock(m.exportsLockFile(), func() error {
		al, err := m.LoadExportAllowlist()
		if err != nil {
			return err
		}
		entry, ok := al.Exports[alias]
		if !ok {
			return fmt.Errorf("export alias %q is not in the allowlist (run `overstand export list` to inspect)", alias)
		}
		removed = entry
		delete(al.Exports, alias)
		return m.saveExportAllowlistLocked(al)
	})
	if err != nil {
		return nil, err
	}
	return &removed, nil
}

func formatExportAllowlistHint(al *ExportAllowlist) string {
	if al == nil || len(al.Exports) == 0 {
		return "no host export directories are allowed on this server; an administrator on the KVM host must run `overstand export allow <alias> <host-dir>` first (inspect allowed aliases with `overstand remote export list`)"
	}
	aliases := make([]string, 0, len(al.Exports))
	for k := range al.Exports {
		aliases = append(aliases, k)
	}
	sort.Strings(aliases)
	return fmt.Sprintf("allowed export aliases on this host: %s (inspect with `overstand export list` or `overstand remote export list`)", strings.Join(aliases, ", "))
}

// computeExportRootBytes sums the size of all regular files under allowedReal,
// skipping hidden `.overstand-export-*.tmp` staging directories and never following symlinks.
func computeExportRootBytes(allowedReal string) (int64, error) {
	var total int64
	err := filepath.WalkDir(allowedReal, func(cur string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if cur != allowedReal && d.IsDir() && isExportStageName(d.Name()) {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if info.Size() > 0 {
				total += info.Size()
			}
		}
		return nil
	})
	return total, err
}

// Export pulls a single file or directory from a running sandbox over local AF_VSOCK (port 2227)
// into a whitelisted host export root under strict sanitization, anti-overwrite, and quota enforcement.
func (m *Manager) Export(ctx context.Context, opts ExportOptions) (*ExportResult, error) {
	cleanGuestPath, err := exportproto.ValidateGuestSourcePath(opts.GuestPath)
	if err != nil {
		return nil, err
	}
	alias, subpath, err := ParseExportDestination(opts.Destination)
	if err != nil {
		return nil, err
	}

	st, err := m.ResolveInstance(ctx, ResolveOptions{
		ExplicitTarget: opts.InstanceName,
		EnvInstance:    opts.EnvInstance,
		RunningOnly:    true,
	})
	if err != nil {
		return nil, err
	}

	releaseLease, leaseErr := m.AcquireSessionLease(st.Name)
	if leaseErr == nil {
		defer releaseLease()
	}
	m.TouchActivity(st.Name)

	// Preliminary allowlist lookup so we can lock the exact canonical root directory.
	al, err := m.LoadExportAllowlist()
	if err != nil {
		return nil, err
	}
	entry, ok := al.Exports[alias]
	if !ok {
		return nil, fmt.Errorf("export alias %q is not permitted; %s", alias, formatExportAllowlistHint(al))
	}
	allowedReal, err := resolveRealHostDir(entry.HostPath)
	if err != nil {
		return nil, fmt.Errorf("allowed export %q points to an unavailable host directory %q: %w", alias, entry.HostPath, err)
	}

	var result *ExportResult
	err = withInstanceLock(m.exportRootLockFile(allowedReal), func() error {
		// Re-load allowlist inside root lock to ensure entry was not revoked or changed.
		alLocked, err := m.LoadExportAllowlist()
		if err != nil {
			return err
		}
		curEntry, ok := alLocked.Exports[alias]
		if !ok {
			return fmt.Errorf("export alias %q is no longer permitted; %s", alias, formatExportAllowlistHint(alLocked))
		}
		lockedReal, err := resolveRealHostDir(curEntry.HostPath)
		if err != nil {
			return fmt.Errorf("allowed export %q points to an unavailable host directory %q: %w", alias, curEntry.HostPath, err)
		}
		if lockedReal != allowedReal {
			return fmt.Errorf("allowed export %q target changed concurrently (%q -> %q); retry export", alias, allowedReal, lockedReal)
		}
		if curEntry.MaxSizeBytes <= 0 || curEntry.MaxFiles <= 0 || curEntry.MaxTotalBytes <= 0 || curEntry.MaxSizeBytes > curEntry.MaxTotalBytes {
			return fmt.Errorf("allowed export %q has invalid persisted quotas (max_size=%d, max_files=%d, max_total=%d)",
				alias, curEntry.MaxSizeBytes, curEntry.MaxFiles, curEntry.MaxTotalBytes)
		}

		currentTotal, err := computeExportRootBytes(lockedReal)
		if err != nil {
			return fmt.Errorf("scan export root %q usage: %w", lockedReal, err)
		}
		if currentTotal >= curEntry.MaxTotalBytes {
			return fmt.Errorf("%w: export root %q (%s) already uses %d bytes (limit: %d bytes)",
				exportproto.ErrQuotaExceeded, alias, lockedReal, currentTotal, curEntry.MaxTotalBytes)
		}

		var (
			finalTarget      string
			parentDir        string
			autoGeneratedDir bool
			createdParents   []string
		)
		if subpath == "" {
			autoGeneratedDir = true
			parentDir = lockedReal
			genName, genErr := generateUniqueExportDirName(lockedReal, st.Name)
			if genErr != nil {
				return genErr
			}
			finalTarget = filepath.Join(lockedReal, genName)
		} else {
			finalTarget, parentDir, createdParents, err = prepareExportDestination(lockedReal, opts.Destination, subpath)
			if err != nil {
				return err
			}
		}

		committed := false
		defer func() {
			if !committed {
				removeEmptyDirsReverse(createdParents)
			}
		}()

		tmpDir, err := os.MkdirTemp(parentDir, exportStagePrefix+"*"+exportStageSuffix)
		if err != nil {
			return fmt.Errorf("create staging directory under %q: %w", parentDir, err)
		}
		defer func() {
			if !committed {
				_ = os.RemoveAll(tmpDir)
			}
		}()
		_ = os.Chmod(tmpDir, 0o755)

		exportPort := st.ExportVsockPort
		if exportPort == 0 {
			exportPort = vsock.DefaultExportVsockPort
		}
		dialTimeout := opts.DialTimeout
		if dialTimeout <= 0 {
			dialTimeout = 10 * time.Second
		}
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		conn, err := vsock.DialCloudHypervisor(dialCtx, st.VsockSocket, exportPort)
		cancel()
		if err != nil {
			return fmt.Errorf("connect to guest export vsock port %d: %w (guest standd may be outdated; update /usr/local/bin/standd in the guest image)", exportPort, err)
		}

		stats, err := exportproto.PullFromConn(conn, exportproto.PullOptions{
			GuestPath:       cleanGuestPath,
			StageDir:        tmpDir,
			MaxSizeBytes:    curEntry.MaxSizeBytes,
			MaxFiles:        curEntry.MaxFiles,
			MaxTotalBytes:   curEntry.MaxTotalBytes,
			CurrentRootSize: currentTotal,
		})
		if err != nil {
			return err
		}

		// Re-check right before atomic commit that finalTarget still does not exist.
		if _, statErr := os.Lstat(finalTarget); statErr == nil {
			return fmt.Errorf("export destination %q (%s) already exists; overwriting existing host files or directories is forbidden", opts.Destination, finalTarget)
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("stat export destination %q: %w", finalTarget, statErr)
		}

		if stats.SourceKind == exportproto.SourceKindDir || autoGeneratedDir {
			if err := os.Rename(tmpDir, finalTarget); err != nil {
				return fmt.Errorf("commit exported directory to %q: %w", finalTarget, err)
			}
		} else {
			stagedFile := filepath.Join(tmpDir, stats.SingleFileName)
			if err := commitStagedFileNoClobber(stagedFile, finalTarget); err != nil {
				return fmt.Errorf("commit exported file to %q: %w", finalTarget, err)
			}
			_ = os.RemoveAll(tmpDir)
		}
		committed = true

		result = &ExportResult{
			Instance:        st.Name,
			GuestPath:       cleanGuestPath,
			SourceKind:      stats.SourceKind,
			Alias:           alias,
			HostRoot:        lockedReal,
			DestinationPath: finalTarget,
			Files:           stats.Files,
			Directories:     stats.Directories,
			Entries:         stats.Entries,
			Bytes:           stats.Bytes,
			RootTotalBytes:  currentTotal + stats.Bytes,
			MaxSizeBytes:    curEntry.MaxSizeBytes,
			MaxFiles:        curEntry.MaxFiles,
			MaxTotalBytes:   curEntry.MaxTotalBytes,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// prepareExportDestination verifies that every existing ancestor of subpath stays strictly
// inside allowedReal after EvalSymlinks, verifies that finalTarget does NOT already exist
// (using Lstat so even dangling symlinks are never overwritten), and creates any missing
// intermediate parent directories (returning them for rollback on error).
func prepareExportDestination(allowedReal, rawDest, cleanSub string) (finalTarget, parentDir string, createdParents []string, err error) {
	parts := strings.Split(cleanSub, "/")
	cur := allowedReal
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		next := filepath.Join(cur, seg)
		info, statErr := os.Lstat(next)
		if statErr == nil {
			resolved, evalErr := filepath.EvalSymlinks(next)
			if evalErr != nil {
				return "", "", nil, fmt.Errorf("export destination %q: cannot resolve parent %q: %w", rawDest, next, evalErr)
			}
			resolved = filepath.Clean(resolved)
			if !isRealPathWithinRoot(resolved, allowedReal) {
				return "", "", nil, fmt.Errorf("export destination %q rejected: parent %q resolves to %q outside allowed root %q", rawDest, next, resolved, allowedReal)
			}
			realInfo, realStatErr := os.Stat(resolved)
			if realStatErr != nil || !realInfo.IsDir() {
				return "", "", nil, fmt.Errorf("export destination %q rejected: parent %q is not a directory", rawDest, next)
			}
			_ = info
			cur = resolved
			continue
		}
		if !os.IsNotExist(statErr) {
			return "", "", nil, fmt.Errorf("stat export parent %q: %w", next, statErr)
		}
		if mkErr := os.Mkdir(next, 0o755); mkErr != nil {
			removeEmptyDirsReverse(createdParents)
			return "", "", nil, fmt.Errorf("create export parent %q: %w", next, mkErr)
		}
		createdParents = append(createdParents, next)
		cur = next
	}

	resolvedParent, err := filepath.EvalSymlinks(cur)
	if err != nil {
		removeEmptyDirsReverse(createdParents)
		return "", "", nil, fmt.Errorf("resolve export parent %q: %w", cur, err)
	}
	resolvedParent = filepath.Clean(resolvedParent)
	if !isRealPathWithinRoot(resolvedParent, allowedReal) {
		removeEmptyDirsReverse(createdParents)
		return "", "", nil, fmt.Errorf("export destination %q rejected: parent %q escapes allowed root %q", rawDest, resolvedParent, allowedReal)
	}

	leaf := parts[len(parts)-1]
	finalTarget = filepath.Join(resolvedParent, leaf)
	if !isRealPathWithinRoot(finalTarget, allowedReal) || finalTarget == allowedReal {
		removeEmptyDirsReverse(createdParents)
		return "", "", nil, fmt.Errorf("export destination %q resolves outside allowed root %q", rawDest, allowedReal)
	}

	if _, statErr := os.Lstat(finalTarget); statErr == nil {
		removeEmptyDirsReverse(createdParents)
		return "", "", nil, fmt.Errorf("export destination %q (%s) already exists; overwriting existing host files or directories is forbidden", rawDest, finalTarget)
	} else if !os.IsNotExist(statErr) {
		removeEmptyDirsReverse(createdParents)
		return "", "", nil, fmt.Errorf("stat export destination %q: %w", finalTarget, statErr)
	}

	return finalTarget, resolvedParent, createdParents, nil
}

func commitStagedFileNoClobber(stagedFile, finalTarget string) error {
	// Prefer kernel-enforced atomic link(2) + unlink(2) so EEXIST is guaranteed if a
	// concurrent host process created finalTarget between Lstat and commit.
	err := os.Link(stagedFile, finalTarget)
	if err == nil {
		if rmErr := os.Remove(stagedFile); rmErr != nil && !os.IsNotExist(rmErr) {
			return rmErr
		}
		return nil
	}
	if errors.Is(err, os.ErrExist) || errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("destination %s already exists; overwriting is forbidden", finalTarget)
	}
	// Fallback only when filesystem does not support hardlinks (ENOTSUP / EOPNOTSUPP / EPERM).
	if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EPERM) {
		if _, statErr := os.Lstat(finalTarget); statErr == nil {
			return fmt.Errorf("destination %s already exists; overwriting is forbidden", finalTarget)
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
		return os.Rename(stagedFile, finalTarget)
	}
	return err
}

func generateUniqueExportDirName(rootDir, instanceName string) (string, error) {
	var slug strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(instanceName)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			slug.WriteRune(r)
		} else {
			slug.WriteByte('-')
		}
		if slug.Len() >= 32 {
			break
		}
	}
	prefix := strings.Trim(slug.String(), "-_")
	if prefix == "" {
		prefix = "export"
	}
	ts := time.Now().UTC().Format("20060102-150405")
	for i := 0; i < 16; i++ {
		var randBytes [4]byte
		if _, err := rand.Read(randBytes[:]); err != nil {
			return "", fmt.Errorf("generate random export suffix: %w", err)
		}
		name := fmt.Sprintf("%s-%s-%s", prefix, ts, hex.EncodeToString(randBytes[:]))
		cand := filepath.Join(rootDir, name)
		if _, err := os.Lstat(cand); os.IsNotExist(err) {
			return name, nil
		}
	}
	return "", fmt.Errorf("failed to allocate unique export directory under %q", rootDir)
}

func removeEmptyDirsReverse(dirs []string) {
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i])
	}
}
