package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	workspaceSlotRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	workspaceRevRe  = regexp.MustCompile(`^rev-[0-9]+-[0-9]+$`)
	clientIDRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

// WorkspaceStaging describes a newly prepared staging directory under a confined
// remote workspace slot, ready to receive a one-way `rsync --link-dest` upload.
type WorkspaceStaging struct {
	Slot          string   `json:"slot"`
	RevID         string   `json:"rev_id"`
	StagingPath   string   `json:"staging_path"`
	CurrentPath   string   `json:"current_path,omitempty"`
	LinkDestPaths []string `json:"link_dest_paths,omitempty"`
}

// WorkspaceMirror describes the single mutable baseline directory under a confined
// remote workspace slot (`$OVERSTAND_HOME/workspaces/<slot>/mirror`), updated in-place
// by incremental `rsync -az --delete` and cloned per-sandbox via `cp -a --reflink=auto`.
type WorkspaceMirror struct {
	Slot              string    `json:"slot"`
	MirrorPath        string    `json:"mirror_path"`
	Initialized       bool      `json:"initialized"`
	ClientFingerprint string    `json:"client_fingerprint,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
}

// WorkspaceSlotMeta persists origin metadata for a confined workspace snapshot slot.
type WorkspaceSlotMeta struct {
	Slot              string    `json:"slot"`
	ClientID          string    `json:"client_id,omitempty"`
	SourceDir         string    `json:"source_dir,omitempty"`
	MirrorInitialized bool      `json:"mirror_initialized,omitempty"`
	ClientFingerprint string    `json:"client_fingerprint,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// WorkspaceSlotInfo summarizes a confined workspace snapshot slot for `workspace list`.
type WorkspaceSlotInfo struct {
	Slot           string    `json:"slot"`
	ClientID       string    `json:"client_id,omitempty"`
	SourceDir      string    `json:"source_dir,omitempty"`
	CurrentRev     string    `json:"current_rev,omitempty"`
	RevisionCount  int       `json:"revision_count"`
	AllocatedBytes int64     `json:"allocated_bytes"`
	Sandboxes      []string  `json:"sandboxes"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// WorkspaceSlotRemoveResult reports the outcome of removing a single workspace snapshot slot.
type WorkspaceSlotRemoveResult struct {
	Slot               string   `json:"slot"`
	DestroyedSandboxes []string `json:"destroyed_sandboxes,omitempty"`
}

// ClientCleanReport summarizes client-owned sandboxes and workspace slots cleaned on a host.
type ClientCleanReport struct {
	ClientID       string   `json:"client_id"`
	DryRun         bool     `json:"dry_run,omitempty"`
	Sandboxes      []string `json:"sandboxes"`
	WorkspaceSlots []string `json:"workspace_slots"`
}

// ValidateClientID enforces strict naming on remote client identifiers so
// client-scoped cleanup fails closed on empty or malformed IDs.
func ValidateClientID(clientID string) error {
	if !clientIDRe.MatchString(clientID) {
		return fmt.Errorf("invalid client ID %q (must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$)", clientID)
	}
	return nil
}

// ValidateWorkspaceSlot enforces strict confinement rules on remote workspace slot IDs
// so callers can never traverse outside `$OVERSTAND_HOME/workspaces/`.
func ValidateWorkspaceSlot(slot string) error {
	if !workspaceSlotRe.MatchString(slot) {
		return fmt.Errorf("invalid workspace slot %q (must match ^[a-z0-9][a-z0-9_-]{0,62}$)", slot)
	}
	return nil
}

// ValidateWorkspaceRev enforces strict naming on immutable revision directory names.
func ValidateWorkspaceRev(revID string) error {
	if !workspaceRevRe.MatchString(revID) {
		return fmt.Errorf("invalid workspace revision %q (must match ^rev-[0-9]+-[0-9]+$)", revID)
	}
	return nil
}

// DeriveWorkspaceSlot deterministically maps a client ID and canonical local directory
// into a valid confined workspace slot identifier.
func DeriveWorkspaceSlot(clientID, canonicalWorkDir string) string {
	clean := filepath.Clean(strings.TrimSpace(canonicalWorkDir))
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
	slug := strings.Trim(b.String(), "-_")
	if slug == "" {
		slug = "ws"
	}
	// Ensure first rune is alphanumeric.
	if !((slug[0] >= 'a' && slug[0] <= 'z') || (slug[0] >= '0' && slug[0] <= '9')) {
		slug = "ws-" + slug
	}

	sum := sha256.Sum256([]byte(strings.TrimSpace(clientID) + ":" + clean))
	hashHex := hex.EncodeToString(sum[:])[:12]
	return fmt.Sprintf("%s-%s", slug, hashHex)
}

// LogicalWorkspaceKey normalizes confined remote workspace paths:
//   - `<root>/workspaces/<slot>/mirror`
//   - `<root>/workspaces/<slot>/sandboxes/<name>`
//   - `<root>/workspaces/<slot>/revs/<rev>` (legacy)
// back to their parent `<root>/workspaces/<slot>` so instance naming and session reuse
// remain stable. Non-slot paths are returned cleaned.
func LogicalWorkspaceKey(workDir string) string {
	wd := strings.TrimSpace(workDir)
	if wd == "" || IsWorkDirNone(wd) {
		return ""
	}
	clean := filepath.Clean(wd)
	base := filepath.Base(clean)
	parent := filepath.Dir(clean)
	if base == "mirror" && filepath.Base(filepath.Dir(parent)) == "workspaces" {
		if ValidateWorkspaceSlot(filepath.Base(parent)) == nil {
			return parent
		}
	}
	if filepath.Base(parent) == "sandboxes" {
		slotDir := filepath.Dir(parent)
		if filepath.Base(filepath.Dir(slotDir)) == "workspaces" && ValidateWorkspaceSlot(filepath.Base(slotDir)) == nil {
			return slotDir
		}
	}
	if workspaceRevRe.MatchString(base) && filepath.Base(parent) == "revs" {
		slotDir := filepath.Dir(parent)
		if filepath.Base(filepath.Dir(slotDir)) == "workspaces" {
			return slotDir
		}
	}
	return clean
}

// ParseWorkspaceSandboxClonePath extracts (slot, sandboxName, true) if workDir points to
// a per-sandbox reflink clone at `<root>/workspaces/<slot>/sandboxes/<sandboxName>`.
func ParseWorkspaceSandboxClonePath(workDir string) (slot string, sandboxName string, ok bool) {
	wd := strings.TrimSpace(workDir)
	if wd == "" || IsWorkDirNone(wd) {
		return "", "", false
	}
	clean := filepath.Clean(wd)
	sbName := filepath.Base(clean)
	sandboxesDir := filepath.Dir(clean)
	if filepath.Base(sandboxesDir) != "sandboxes" || !isValidName(sbName) {
		return "", "", false
	}
	slotDir := filepath.Dir(sandboxesDir)
	if filepath.Base(filepath.Dir(slotDir)) != "workspaces" {
		return "", "", false
	}
	slotName := filepath.Base(slotDir)
	if ValidateWorkspaceSlot(slotName) != nil {
		return "", "", false
	}
	return slotName, sbName, true
}

// isWorkspaceMirrorPath reports whether p points to `<root>/workspaces/<slot>/mirror`.
func isWorkspaceMirrorPath(p string) bool {
	clean := filepath.Clean(strings.TrimSpace(p))
	if filepath.Base(clean) != "mirror" {
		return false
	}
	slotDir := filepath.Dir(clean)
	return filepath.Base(filepath.Dir(slotDir)) == "workspaces" && ValidateWorkspaceSlot(filepath.Base(slotDir)) == nil
}

// isConfinedWorkspacePath reports whether workDir is an immutable confined workspace mount
// (either a per-sandbox reflink clone `sandboxes/<name>` or a legacy immutable `revs/<rev>`),
// which can safely enable `virtiofsd --cache always`.
func isConfinedWorkspacePath(workDir string) bool {
	if _, _, ok := ParseWorkspaceSandboxClonePath(workDir); ok {
		return true
	}
	_, rev, ok := ParseWorkspaceSnapshotPath(workDir)
	return ok && rev != "" && rev != "mirror"
}

// ParseWorkspaceSnapshotPath extracts (slot, revOrKind, true) if workDir points to
// `<root>/workspaces/<slot>/sandboxes/<name>`, `<root>/workspaces/<slot>/mirror`,
// or legacy `<root>/workspaces/<slot>/revs/<rev>`.
func ParseWorkspaceSnapshotPath(workDir string) (slot string, rev string, ok bool) {
	if s, sb, ok := ParseWorkspaceSandboxClonePath(workDir); ok {
		return s, sb, true
	}
	wd := strings.TrimSpace(workDir)
	if wd == "" || IsWorkDirNone(wd) {
		return "", "", false
	}
	clean := filepath.Clean(wd)
	if filepath.Base(clean) == "mirror" {
		slotDir := filepath.Dir(clean)
		if filepath.Base(filepath.Dir(slotDir)) == "workspaces" {
			slotName := filepath.Base(slotDir)
			if ValidateWorkspaceSlot(slotName) == nil {
				return slotName, "mirror", true
			}
		}
	}
	revName := filepath.Base(clean)
	revsDir := filepath.Dir(clean)
	if !workspaceRevRe.MatchString(revName) || filepath.Base(revsDir) != "revs" {
		return "", "", false
	}
	slotDir := filepath.Dir(revsDir)
	if filepath.Base(filepath.Dir(slotDir)) != "workspaces" {
		return "", "", false
	}
	slotName := filepath.Base(slotDir)
	if ValidateWorkspaceSlot(slotName) != nil {
		return "", "", false
	}
	return slotName, revName, true
}

// DescribeWorkDir formats a sandbox's WorkDir for human-friendly CLI output.
// Confined remote snapshot paths (`<root>/workspaces/<slot>/revs/<rev>`) display
// `<source_dir> [slot:<slot>]` when source_dir metadata is available, or `slot:<slot>`.
func (m *Manager) DescribeWorkDir(workDir string) string {
	wd := strings.TrimSpace(workDir)
	if wd == "" || IsWorkDirNone(wd) {
		return "(none)"
	}
	slot, _, ok := ParseWorkspaceSnapshotPath(wd)
	if !ok {
		return wd
	}
	if slotDir, err := m.workspaceSlotDir(slot); err == nil {
		meta := readSlotMeta(slotDir, slot)
		if meta.SourceDir != "" {
			return fmt.Sprintf("%s [slot:%s]", meta.SourceDir, slot)
		}
	}
	return fmt.Sprintf("slot:%s", slot)
}

// SameLogicalWorkspace reports whether two WorkDir strings refer to the same workspace
// (either identical canonical directories, both mountless, or two revisions of the same confined slot).
func SameLogicalWorkspace(a, b string) bool {
	ka := LogicalWorkspaceKey(a)
	kb := LogicalWorkspaceKey(b)
	if ka == "" || kb == "" {
		return ka == kb
	}
	if ca, err := CanonicalDir(ka); err == nil {
		ka = ca
	}
	if cb, err := CanonicalDir(kb); err == nil {
		kb = cb
	}
	return ka == kb
}

// WorkspacesRoot returns `$OVERSTAND_HOME/workspaces`.
func (m *Manager) WorkspacesRoot() string {
	return filepath.Join(m.StateRoot, "workspaces")
}

func (m *Manager) workspaceSlotDir(slot string) (string, error) {
	if err := ValidateWorkspaceSlot(slot); err != nil {
		return "", err
	}
	root := filepath.Clean(m.WorkspacesRoot())
	dir := filepath.Clean(filepath.Join(root, slot))
	if !isPathWithin(dir, root) || dir == root {
		return "", fmt.Errorf("workspace slot %q escapes workspaces root", slot)
	}
	return dir, nil
}

func recordSlotMetadata(slotDir, slot, clientID, sourceDir string) {
	recordSlotMetadataEx(slotDir, slot, clientID, sourceDir, nil, nil)
}

func recordSlotMetadataEx(slotDir, slot, clientID, sourceDir string, mirrorInit *bool, clientFingerprint *string) {
	cid := strings.TrimSpace(clientID)
	if cid != "" && ValidateClientID(cid) != nil {
		cid = ""
	}
	src := strings.TrimSpace(sourceDir)

	existing := readSlotMeta(slotDir, slot)
	if cid == "" {
		cid = existing.ClientID
	}
	if src == "" {
		src = existing.SourceDir
	}
	initFlag := existing.MirrorInitialized
	if mirrorInit != nil {
		initFlag = *mirrorInit
	}
	fp := existing.ClientFingerprint
	if clientFingerprint != nil {
		fp = strings.TrimSpace(*clientFingerprint)
	}

	if cid != "" {
		marker := filepath.Join(slotDir, "client_id")
		tmp := fmt.Sprintf("%s.tmp.%d.%d", marker, os.Getpid(), time.Now().UnixNano())
		if err := os.WriteFile(tmp, []byte(cid+"\n"), 0o600); err == nil {
			if renameErr := os.Rename(tmp, marker); renameErr != nil {
				_ = os.Remove(tmp)
			}
		}
	}

	meta := WorkspaceSlotMeta{
		Slot:              slot,
		ClientID:          cid,
		SourceDir:         src,
		MirrorInitialized: initFlag,
		ClientFingerprint: fp,
		UpdatedAt:         time.Now().UTC(),
	}
	if raw, err := json.MarshalIndent(meta, "", "  "); err == nil {
		metaPath := filepath.Join(slotDir, "slot.json")
		tmp := fmt.Sprintf("%s.tmp.%d.%d", metaPath, os.Getpid(), time.Now().UnixNano())
		if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err == nil {
			if renameErr := os.Rename(tmp, metaPath); renameErr != nil {
				_ = os.Remove(tmp)
			}
		}
	}
}

func readSlotMeta(slotDir, slot string) WorkspaceSlotMeta {
	meta := WorkspaceSlotMeta{Slot: slot}
	if raw, err := os.ReadFile(filepath.Join(slotDir, "slot.json")); err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	if meta.Slot == "" {
		meta.Slot = slot
	}
	if strings.TrimSpace(meta.ClientID) == "" {
		if raw, err := os.ReadFile(filepath.Join(slotDir, "client_id")); err == nil {
			meta.ClientID = strings.TrimSpace(string(raw))
		}
	}
	return meta
}

func readSlotClientID(slotDir string) string {
	return strings.TrimSpace(readSlotMeta(slotDir, "").ClientID)
}

func slotAllocatedBytes(revsDir string) int64 {
	type inodeID struct {
		dev uint64
		ino uint64
	}
	seen := make(map[inodeID]bool)
	var total int64
	_ = filepath.WalkDir(revsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".staging-") {
				return filepath.SkipDir
			}
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if dev, ino, ok := fileInodeKey(info); ok {
			key := inodeID{dev: dev, ino: ino}
			if seen[key] {
				return nil
			}
			seen[key] = true
		}
		total += fileAllocatedBytes(info)
		return nil
	})
	return total
}

const stagingCleanupMinAge = 5 * time.Second

func isDirNonEmpty(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	return err == nil && len(names) > 0
}

func latestReusableStagingDir(revsDir, excludeStagingPath string) string {
	entries, err := os.ReadDir(revsDir)
	if err != nil {
		return ""
	}
	cleanExclude := filepath.Clean(excludeStagingPath)
	var bestPath string
	var bestMod time.Time
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), ".staging-rev-") {
			continue
		}
		candidate := filepath.Clean(filepath.Join(revsDir, entry.Name()))
		if candidate == cleanExclude {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		if !isDirNonEmpty(candidate) {
			continue
		}
		if bestPath == "" || info.ModTime().After(bestMod) {
			bestPath = candidate
			bestMod = info.ModTime()
		}
	}
	if bestPath == "" {
		return ""
	}
	if abs, err := filepath.Abs(bestPath); err == nil {
		return filepath.Clean(abs)
	}
	return bestPath
}

func activeProcessCWDs() []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var cwds []string
	add := func(p string) {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		cwds = append(cwds, p)
	}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) == 0 {
			continue
		}
		numeric := true
		for i := 0; i < len(name); i++ {
			if name[i] < '0' || name[i] > '9' {
				numeric = false
				break
			}
		}
		if !numeric {
			continue
		}
		target, err := os.Readlink(filepath.Join("/proc", name, "cwd"))
		if err != nil {
			continue
		}
		// Strip Linux " (deleted)" suffix if present.
		target = strings.TrimSuffix(target, " (deleted)")
		add(target)
		if canon, err := CanonicalDir(target); err == nil {
			add(canon)
		}
	}
	return cwds
}

func isStagingDirInUse(fullPath string, cwds []string) bool {
	if len(cwds) == 0 {
		return false
	}
	clean := filepath.Clean(fullPath)
	canon := clean
	if c, err := CanonicalDir(fullPath); err == nil {
		canon = c
	}
	for _, cwd := range cwds {
		if isPathWithin(cwd, clean) || isPathWithin(cwd, canon) {
			return true
		}
	}
	return false
}

func cleanupAbandonedStagingDirs(revsDir string, minAge time.Duration) {
	entries, err := os.ReadDir(revsDir)
	if err != nil {
		return
	}
	now := time.Now()
	cwds := activeProcessCWDs()
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), ".staging-rev-") {
			continue
		}
		fullPath := filepath.Join(revsDir, entry.Name())
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		if now.Sub(info.ModTime()) < minAge {
			continue
		}
		if isStagingDirInUse(fullPath, cwds) {
			continue
		}
		_ = os.RemoveAll(fullPath)
	}
}

func (m *Manager) slotMirrorLockFile(slotDir string) string {
	return filepath.Join(slotDir, "mirror.lock")
}

// DefaultMirrorGCGrace protects freshly prepared or recently synced mirror baselines
// from being pruned by background `overstand gc --watch` in the window between
// `workspace prepare-mirror` -> `rsync` -> `workspace commit-mirror` -> `up`.
const DefaultMirrorGCGrace = 5 * time.Minute

func latestMirrorActivityTime(slotDir, mirrorDir, slot string) time.Time {
	var latest time.Time
	for _, p := range []string{slotDir, mirrorDir, filepath.Join(slotDir, "slot.json")} {
		if fi, err := os.Stat(p); err == nil {
			if mt := fi.ModTime(); mt.After(latest) {
				latest = mt
			}
		}
	}
	meta := readSlotMeta(slotDir, slot)
	if !meta.UpdatedAt.IsZero() && meta.UpdatedAt.After(latest) {
		latest = meta.UpdatedAt
	}
	return latest
}

// PrepareWorkspaceMirror initializes (if needed) the single mutable baseline directory
// `$OVERSTAND_HOME/workspaces/<slot>/mirror` and returns its path and last committed
// client fingerprint so unchanged local workspaces can skip network rsync.
func (m *Manager) PrepareWorkspaceMirror(slot string) (*WorkspaceMirror, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return nil, err
	}
	mirrorDir := filepath.Join(slotDir, "mirror")
	if err := os.MkdirAll(mirrorDir, 0o755); err != nil {
		return nil, fmt.Errorf("create mirror dir: %w", err)
	}
	now := time.Now()
	_ = os.Chtimes(mirrorDir, now, now)
	recordSlotMetadata(slotDir, slot, os.Getenv("OVERSTAND_CLIENT_ID"), os.Getenv("OVERSTAND_SOURCE_DIR"))
	meta := readSlotMeta(slotDir, slot)

	canonMirror := mirrorDir
	if c, err := CanonicalDir(mirrorDir); err == nil {
		canonMirror = c
	}
	return &WorkspaceMirror{
		Slot:              slot,
		MirrorPath:        canonMirror,
		Initialized:       meta.MirrorInitialized,
		ClientFingerprint: meta.ClientFingerprint,
		UpdatedAt:         meta.UpdatedAt,
	}, nil
}

// CommitWorkspaceMirror marks `$OVERSTAND_HOME/workspaces/<slot>/mirror` as initialized
// and records the client's workspace fingerprint for subsequent no-op sync detection.
func (m *Manager) CommitWorkspaceMirror(slot, clientFingerprint string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	mirrorDir := filepath.Join(slotDir, "mirror")
	info, err := os.Stat(mirrorDir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("workspace mirror directory %s not found: %w", mirrorDir, err)
	}
	initTrue := true
	fp := strings.TrimSpace(clientFingerprint)
	recordSlotMetadataEx(slotDir, slot, os.Getenv("OVERSTAND_CLIENT_ID"), os.Getenv("OVERSTAND_SOURCE_DIR"), &initTrue, &fp)
	cleanupAbandonedStagingDirs(filepath.Join(slotDir, "revs"), stagingCleanupMinAge)

	canonMirror, err := CanonicalDir(mirrorDir)
	if err != nil {
		return mirrorDir, nil
	}
	return canonMirror, nil
}

// MirrorWorkspacePath returns the canonical path of `$OVERSTAND_HOME/workspaces/<slot>/mirror`
// after verifying it is initialized and strictly confined within the slot.
func (m *Manager) MirrorWorkspacePath(slot string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	canonSlot, err := CanonicalDir(slotDir)
	if err != nil {
		return "", fmt.Errorf("workspace slot %q has no synced baseline yet (run `overstand up` without `--no-sync`): %w", slot, err)
	}
	mirrorDir := filepath.Join(canonSlot, "mirror")
	info, err := os.Stat(mirrorDir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("workspace slot %q has no synced baseline yet (run `overstand up` without `--no-sync`)", slot)
	}
	meta := readSlotMeta(canonSlot, slot)
	if !meta.MirrorInitialized && !isDirNonEmpty(mirrorDir) {
		return "", fmt.Errorf("workspace slot %q baseline is not initialized yet (run `overstand up` without `--no-sync`)", slot)
	}
	canonMirror, err := CanonicalDir(mirrorDir)
	if err != nil {
		return "", err
	}
	if !isPathWithin(canonMirror, canonSlot) || canonMirror == canonSlot {
		return "", fmt.Errorf("workspace slot %q mirror path escapes slot directory", slot)
	}
	return canonMirror, nil
}

// CloneWorkspaceMirrorForSandbox creates an independent per-sandbox CoW reflink clone
// of `$OVERSTAND_HOME/workspaces/<slot>/mirror` at `$OVERSTAND_HOME/workspaces/<slot>/sandboxes/<sandboxName>`.
// Distinct inodes ensure subsequent in-place updates to `mirror/` never mutate a running sandbox's lowerdir.
func (m *Manager) CloneWorkspaceMirrorForSandbox(slot, sandboxName string) (string, error) {
	if !isValidName(sandboxName) {
		return "", fmt.Errorf("invalid sandbox name %q", sandboxName)
	}
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	srcDir, err := m.MirrorWorkspacePath(slot)
	if err != nil {
		// Fallback to legacy current revision if only legacy snapshot exists.
		if leg, legErr := m.CurrentWorkspaceSnapshot(slot); legErr == nil {
			srcDir = leg
		} else {
			return "", err
		}
	}

	var finalCanon string
	err = withInstanceLock(m.slotMirrorLockFile(slotDir), func() error {
		sandboxesDir := filepath.Join(slotDir, "sandboxes")
		if err := os.MkdirAll(sandboxesDir, 0o755); err != nil {
			return fmt.Errorf("create sandboxes clone dir: %w", err)
		}
		tmpClone := filepath.Join(sandboxesDir, fmt.Sprintf(".tmp-%s-%d-%d", sandboxName, os.Getpid(), time.Now().UnixNano()))
		if err := cloneDirReflink(srcDir, tmpClone); err != nil {
			_ = os.RemoveAll(tmpClone)
			return fmt.Errorf("reflink-clone workspace mirror for %q: %w", sandboxName, err)
		}
		finalClone := filepath.Join(sandboxesDir, sandboxName)
		_ = os.RemoveAll(finalClone)
		if err := os.Rename(tmpClone, finalClone); err != nil {
			_ = os.RemoveAll(tmpClone)
			return fmt.Errorf("publish workspace clone %s: %w", finalClone, err)
		}
		canon, err := CanonicalDir(finalClone)
		if err != nil {
			finalCanon = finalClone
		} else {
			finalCanon = canon
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return finalCanon, nil
}

func cloneDirReflink(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	if cpBin, err := exec.LookPath("cp"); err == nil {
		// Append "/." without filepath.Join (which strips trailing ".") so cp copies
		// the contents of srcDir (including dotfiles) directly into dstDir.
		srcContents := strings.TrimRight(srcDir, string(os.PathSeparator)) + string(os.PathSeparator) + "."
		cmd := exec.Command(cpBin, "-a", "--reflink=auto", srcContents, dstDir)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	return copyDirFallback(srcDir, dstDir)
}

func copyDirFallback(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(dstDir, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, dst)
		case mode.IsDir():
			return os.MkdirAll(dst, mode.Perm())
		case mode.IsRegular():
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode.Perm())
			if err != nil {
				_ = in.Close()
				return err
			}
			_, copyErr := io.Copy(out, in)
			_ = in.Close()
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			_ = os.Chtimes(dst, info.ModTime(), info.ModTime())
			return nil
		default:
			return nil
		}
	})
}

// PrepareWorkspaceStaging allocates a fresh staging directory under `$OVERSTAND_HOME/workspaces/<slot>/revs/`
// and reports the current immutable snapshot path (and latest non-empty interrupted `.staging-rev-*` dir,
// if any) for `rsync --link-dest`.
func (m *Manager) PrepareWorkspaceStaging(slot string) (*WorkspaceStaging, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return nil, err
	}
	revsDir := filepath.Join(slotDir, "revs")
	if err := os.MkdirAll(revsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create revs dir: %w", err)
	}
	recordSlotMetadata(slotDir, slot, os.Getenv("OVERSTAND_CLIENT_ID"), os.Getenv("OVERSTAND_SOURCE_DIR"))

	revID := fmt.Sprintf("rev-%d-%d", time.Now().UTC().UnixNano(), os.Getpid())
	stagingPath := filepath.Join(revsDir, ".staging-"+revID)
	if err := os.MkdirAll(stagingPath, 0o755); err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}

	currentPath, _ := m.CurrentWorkspaceSnapshot(slot)
	var linkDestPaths []string
	if currentPath != "" {
		linkDestPaths = append(linkDestPaths, currentPath)
	}
	if prevStaging := latestReusableStagingDir(revsDir, stagingPath); prevStaging != "" && prevStaging != currentPath {
		linkDestPaths = append(linkDestPaths, prevStaging)
	}

	return &WorkspaceStaging{
		Slot:          slot,
		RevID:         revID,
		StagingPath:   stagingPath,
		CurrentPath:   currentPath,
		LinkDestPaths: linkDestPaths,
	}, nil
}

// CommitWorkspaceStaging atomically promotes `revs/.staging-<revID>` to `revs/<revID>`,
// atomically updates the slot's `current` symlink, and cleans up abandoned `.staging-rev-*`
// directories that are older than the grace window and not in use by active processes.
func (m *Manager) CommitWorkspaceStaging(slot, revID string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	if err := ValidateWorkspaceRev(revID); err != nil {
		return "", err
	}

	revsDir := filepath.Join(slotDir, "revs")
	stagingPath := filepath.Join(revsDir, ".staging-"+revID)
	finalPath := filepath.Join(revsDir, revID)

	info, err := os.Stat(stagingPath)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("staging directory %s not found: %w", stagingPath, err)
	}

	if err := os.Rename(stagingPath, finalPath); err != nil {
		return "", fmt.Errorf("publish snapshot %s: %w", finalPath, err)
	}

	// Atomically update `current` symlink -> `revs/<revID>`.
	tmpLink := filepath.Join(slotDir, fmt.Sprintf(".current.tmp.%d.%d", os.Getpid(), time.Now().UnixNano()))
	relTarget := filepath.Join("revs", revID)
	_ = os.Remove(tmpLink)
	if err := os.Symlink(relTarget, tmpLink); err != nil {
		return "", fmt.Errorf("create temp current symlink: %w", err)
	}
	if err := os.Rename(tmpLink, filepath.Join(slotDir, "current")); err != nil {
		_ = os.Remove(tmpLink)
		return "", fmt.Errorf("update current symlink: %w", err)
	}
	recordSlotMetadata(slotDir, slot, os.Getenv("OVERSTAND_CLIENT_ID"), os.Getenv("OVERSTAND_SOURCE_DIR"))
	cleanupAbandonedStagingDirs(revsDir, stagingCleanupMinAge)

	canon, err := CanonicalDir(finalPath)
	if err != nil {
		return finalPath, nil
	}
	return canon, nil
}

// CurrentWorkspaceSnapshot returns the canonical path of the slot's `current` snapshot,
// verifying it resides strictly inside `$OVERSTAND_HOME/workspaces/<slot>/revs/`.
func (m *Manager) CurrentWorkspaceSnapshot(slot string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	revsDir, err := CanonicalDir(filepath.Join(slotDir, "revs"))
	if err != nil {
		return "", err
	}
	curLink := filepath.Join(slotDir, "current")
	resolved, err := filepath.EvalSymlinks(curLink)
	if err != nil {
		return "", fmt.Errorf("workspace slot %q has no synced snapshot yet (run `overstand up` without `--no-sync`): %w", slot, err)
	}
	resolved = filepath.Clean(resolved)
	if !isPathWithin(resolved, revsDir) || resolved == revsDir {
		return "", fmt.Errorf("workspace slot %q current symlink escapes revs directory", slot)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("workspace slot %q snapshot %s is unavailable", slot, resolved)
	}
	return resolved, nil
}

// ResolveWorkspaceSlotPath returns the confined workspace baseline or snapshot path for (slot, revID).
// If revID is empty, it prefers the slot's `mirror/` baseline and falls back to legacy `current` snapshot.
func (m *Manager) ResolveWorkspaceSlotPath(slot, revID string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(revID) == "" {
		if mirrorPath, err := m.MirrorWorkspacePath(slot); err == nil {
			return mirrorPath, nil
		}
		return m.CurrentWorkspaceSnapshot(slot)
	}
	if err := ValidateWorkspaceRev(revID); err != nil {
		return "", err
	}
	revsDir, err := CanonicalDir(filepath.Join(slotDir, "revs"))
	if err != nil {
		return "", err
	}
	candidate := filepath.Join(revsDir, revID)
	canon, err := CanonicalDir(candidate)
	if err != nil {
		return "", err
	}
	if !isPathWithin(canon, revsDir) || canon == revsDir {
		return "", fmt.Errorf("workspace revision %q escapes slot %q", revID, slot)
	}
	info, err := os.Stat(canon)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("workspace snapshot %s/%s not found", slot, revID)
	}
	return canon, nil
}

// ListWorkspaceSlots inspects all confined workspace snapshot slots under `$OVERSTAND_HOME/workspaces/`
// (optionally filtered to clientIDFilter when non-empty).
func (m *Manager) ListWorkspaceSlots(ctx context.Context, clientIDFilter string) ([]WorkspaceSlotInfo, error) {
	filterCID := strings.TrimSpace(clientIDFilter)
	if filterCID != "" {
		if err := ValidateClientID(filterCID); err != nil {
			return nil, err
		}
	}

	wsRoot := m.WorkspacesRoot()
	entries, err := os.ReadDir(wsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return []WorkspaceSlotInfo{}, nil
		}
		return nil, err
	}

	// Map slot -> referencing sandbox names.
	slotSandboxes := make(map[string][]string)
	if items, err := m.List(ctx); err == nil {
		for _, it := range items {
			if s, _, ok := ParseWorkspaceSnapshotPath(it.WorkDir); ok {
				slotSandboxes[s] = append(slotSandboxes[s], it.Name)
			}
		}
	}

	var out []WorkspaceSlotInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		slot := entry.Name()
		slotDir, slotErr := m.workspaceSlotDir(slot)
		if slotErr != nil {
			continue
		}
		meta := readSlotMeta(slotDir, slot)
		if filterCID != "" && meta.ClientID != filterCID {
			continue
		}

		curRev := ""
		if _, err := m.MirrorWorkspacePath(slot); err == nil {
			curRev = "mirror"
		} else if curPath, err := m.CurrentWorkspaceSnapshot(slot); err == nil {
			curRev = filepath.Base(curPath)
		}

		revsDir := filepath.Join(slotDir, "revs")
		revCount := 0
		if curRev == "mirror" {
			revCount = 1
		}
		var latestMod time.Time
		if revEntries, err := os.ReadDir(revsDir); err == nil {
			for _, re := range revEntries {
				if re.IsDir() && workspaceRevRe.MatchString(re.Name()) {
					revCount++
					if fi, err := re.Info(); err == nil && fi.ModTime().After(latestMod) {
						latestMod = fi.ModTime().UTC()
					}
				}
			}
		}
		updatedAt := meta.UpdatedAt
		if updatedAt.IsZero() && !latestMod.IsZero() {
			updatedAt = latestMod
		}

		sbs := slotSandboxes[slot]
		if sbs == nil {
			sbs = []string{}
		} else {
			sort.Strings(sbs)
		}

		out = append(out, WorkspaceSlotInfo{
			Slot:           slot,
			ClientID:       meta.ClientID,
			SourceDir:      meta.SourceDir,
			CurrentRev:     curRev,
			RevisionCount:  revCount,
			AllocatedBytes: slotAllocatedBytes(slotDir),
			Sandboxes:      sbs,
			UpdatedAt:      updatedAt,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Slot < out[j].Slot
	})
	return out, nil
}

// RemoveWorkspaceSlot deletes a single confined workspace snapshot slot.
//   - If clientIDFilter is non-empty and the slot records a different non-empty ClientID, removal is refused.
//   - If any sandbox (running, stopped, or archived) mounts a revision in slot and force is false,
//     removal is refused with an actionable error; if force is true, referencing sandboxes are destroyed first.
func (m *Manager) RemoveWorkspaceSlot(ctx context.Context, slot, clientIDFilter string, force bool) (*WorkspaceSlotRemoveResult, error) {
	slot = strings.TrimSpace(slot)
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(slotDir); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("workspace slot %q does not exist", slot)
		}
		return nil, err
	}

	filterCID := strings.TrimSpace(clientIDFilter)
	if filterCID != "" {
		if err := ValidateClientID(filterCID); err != nil {
			return nil, err
		}
		meta := readSlotMeta(slotDir, slot)
		if meta.ClientID != "" && meta.ClientID != filterCID {
			return nil, fmt.Errorf("workspace slot %q belongs to another client (%s)", slot, meta.ClientID)
		}
	}

	var refs []string
	if items, err := m.List(ctx); err == nil {
		for _, it := range items {
			if s, _, ok := ParseWorkspaceSnapshotPath(it.WorkDir); ok && s == slot {
				refs = append(refs, it.Name)
			}
		}
	}
	sort.Strings(refs)

	if len(refs) > 0 && !force {
		return nil, fmt.Errorf("workspace slot %q is currently mounted by sandbox(es) %s (destroy them first or pass --force)", slot, strings.Join(refs, ", "))
	}

	var destroyed []string
	for _, sb := range refs {
		if err := m.Down(ctx, sb); err != nil {
			return nil, fmt.Errorf("destroy referencing sandbox %q for slot %q: %w", sb, slot, err)
		}
		destroyed = append(destroyed, sb)
	}

	if err := os.RemoveAll(slotDir); err != nil {
		return nil, fmt.Errorf("remove workspace slot %q: %w", slot, err)
	}
	return &WorkspaceSlotRemoveResult{
		Slot:               slot,
		DestroyedSandboxes: destroyed,
	}, nil
}

// ListClientSandboxes returns all sandbox statuses owned by clientID on this host.
func (m *Manager) ListClientSandboxes(ctx context.Context, clientID string) ([]InstanceStatus, error) {
	cid := strings.TrimSpace(clientID)
	if err := ValidateClientID(cid); err != nil {
		return nil, err
	}
	ownedSlots := m.ownedSlotPathsForClient(cid)
	items, err := m.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]InstanceStatus, 0, len(items))
	for _, it := range items {
		if instanceOwnedByClient(&it.InstanceState, cid, ownedSlots) {
			out = append(out, it)
		}
	}
	return out, nil
}

// DownClientSandboxes destroys only the sandboxes owned by clientID on this host,
// leaving other clients' sandboxes, local sandboxes, and workspace slots intact.
func (m *Manager) DownClientSandboxes(ctx context.Context, clientID string) ([]string, error) {
	matched, err := m.ListClientSandboxes(ctx, clientID)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(matched))
	for _, it := range matched {
		names = append(names, it.Name)
	}
	sort.Strings(names)
	var destroyed []string
	for _, name := range names {
		if err := m.downWithSource(ctx, name, "clean-client", ""); err != nil {
			return destroyed, fmt.Errorf("destroy sandbox %q: %w", name, err)
		}
		destroyed = append(destroyed, name)
	}
	return destroyed, nil
}

func (m *Manager) ownedSlotPathsForClient(clientID string) map[string]string {
	ownedSlotPaths := make(map[string]string)
	wsRoot := m.WorkspacesRoot()
	entries, err := os.ReadDir(wsRoot)
	if err != nil {
		return ownedSlotPaths
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		slot := entry.Name()
		slotDir, slotErr := m.workspaceSlotDir(slot)
		if slotErr != nil {
			continue
		}
		if readSlotClientID(slotDir) != clientID {
			continue
		}
		ownedSlotPaths[filepath.Clean(slotDir)] = slot
		if canon, err := CanonicalDir(slotDir); err == nil {
			ownedSlotPaths[canon] = slot
		}
	}
	return ownedSlotPaths
}

// CleanClientResources destroys all sandboxes (running, stopped, or archived) and
// confined workspace snapshot slots owned by clientID on this host, while leaving
// host binaries, base images, templates, and other clients' resources untouched.
func (m *Manager) CleanClientResources(ctx context.Context, clientID string, dryRun bool) (*ClientCleanReport, error) {
	cid := strings.TrimSpace(clientID)
	if err := ValidateClientID(cid); err != nil {
		return nil, err
	}

	report := &ClientCleanReport{
		ClientID:       cid,
		DryRun:         dryRun,
		Sandboxes:      []string{},
		WorkspaceSlots: []string{},
	}

	ownedSlotPaths := m.ownedSlotPathsForClient(cid)
	seenSlots := make(map[string]bool)
	for _, slot := range ownedSlotPaths {
		if !seenSlots[slot] {
			seenSlots[slot] = true
			report.WorkspaceSlots = append(report.WorkspaceSlots, slot)
		}
	}
	sort.Strings(report.WorkspaceSlots)

	items, err := m.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if instanceOwnedByClient(&it.InstanceState, cid, ownedSlotPaths) {
			report.Sandboxes = append(report.Sandboxes, it.Name)
		}
	}
	sort.Strings(report.Sandboxes)

	if dryRun {
		return report, nil
	}

	var firstErr error
	for _, name := range report.Sandboxes {
		if err := m.downWithSource(ctx, name, "clean-client", ""); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("destroy sandbox %q: %w", name, err)
		}
	}
	for _, slot := range report.WorkspaceSlots {
		slotDir, err := m.workspaceSlotDir(slot)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.RemoveAll(slotDir); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("remove workspace slot %q: %w", slot, err)
		}
	}
	return report, firstErr
}

func instanceOwnedByClient(st *InstanceState, clientID string, ownedSlotPaths map[string]string) bool {
	if st == nil || clientID == "" {
		return false
	}
	if strings.TrimSpace(st.ClientID) == clientID {
		return true
	}
	sk := strings.TrimSpace(st.SessionKey)
	if strings.HasPrefix(sk, "client:"+clientID+":") ||
		strings.HasPrefix(sk, "OVERSTAND_SESSION=client:"+clientID+":") {
		return true
	}
	if key := LogicalWorkspaceKey(st.WorkDir); key != "" {
		if ownedSlotPaths[filepath.Clean(key)] != "" {
			return true
		}
		if canon, err := CanonicalDir(key); err == nil && ownedSlotPaths[canon] != "" {
			return true
		}
	}
	return false
}

// PruneUnusedWorkspaceSnapshots deletes:
//  1. Orphaned per-sandbox reflink clone directories (`sandboxes/<name>`) not referenced by any
//     existing (running, stopped, or archived) sandbox, plus abandoned `sandboxes/.tmp-*` dirs.
//  2. Legacy unreferenced `revs/rev-*` directories and abandoned `.staging-*` dirs (> 1h old).
//  3. Unused mirror-based workspace slots (`mirror/` and slot dir) that have zero referencing
//     sandboxes and are not actively locked or in use by an in-flight sync/clone.
func (m *Manager) PruneUnusedWorkspaceSnapshots(ctx context.Context, dryRun bool) ([]string, error) {
	return m.PruneUnusedWorkspaceSnapshotsWithGrace(ctx, dryRun, 0)
}

// PruneUnusedWorkspaceSnapshotsWithGrace behaves like PruneUnusedWorkspaceSnapshots,
// additionally preserving unreferenced mirror-based slots whose latest activity is newer
// than mirrorMinAge (preventing background `gc --watch` from racing an in-flight
// `prepare-mirror` -> `rsync` -> `up` sequence).
func (m *Manager) PruneUnusedWorkspaceSnapshotsWithGrace(ctx context.Context, dryRun bool, mirrorMinAge time.Duration) ([]string, error) {
	wsRoot := m.WorkspacesRoot()
	slots, err := os.ReadDir(wsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	referenced := make(map[string]bool)
	referencedSlots := make(map[string]bool)
	if items, err := m.List(ctx); err == nil {
		for _, it := range items {
			wd := strings.TrimSpace(it.WorkDir)
			if wd != "" {
				if canon, err := CanonicalDir(wd); err == nil {
					wd = canon
				}
				referenced[wd] = true
				if s, _, ok := ParseWorkspaceSnapshotPath(wd); ok {
					referencedSlots[s] = true
				}
			}
			if strings.TrimSpace(it.WorkspaceSlot) != "" {
				referencedSlots[strings.TrimSpace(it.WorkspaceSlot)] = true
			}
		}
	}

	var pruned []string
	now := time.Now()
	cwds := activeProcessCWDs()
	for _, slotEntry := range slots {
		if !slotEntry.IsDir() {
			continue
		}
		slot := slotEntry.Name()
		if ValidateWorkspaceSlot(slot) != nil {
			continue
		}
		slotDir := filepath.Join(wsRoot, slot)
		canonSlot := slotDir
		if c, err := CanonicalDir(slotDir); err == nil {
			canonSlot = c
		}

		// Check if this is a mirror-based slot with zero referencing sandboxes.
		mirrorDir := filepath.Join(slotDir, "mirror")
		hasMirror := false
		if fi, err := os.Stat(mirrorDir); err == nil && fi.IsDir() {
			hasMirror = true
		}

		if hasMirror && !referencedSlots[slot] && !isFileExclusivelyLocked(m.slotMirrorLockFile(slotDir)) && !isStagingDirInUse(mirrorDir, cwds) {
			lastActive := latestMirrorActivityTime(slotDir, mirrorDir, slot)
			meta := readSlotMeta(slotDir, slot)
			effectiveGrace := mirrorMinAge
			if !meta.MirrorInitialized && effectiveGrace < stagingCleanupMinAge {
				effectiveGrace = stagingCleanupMinAge
			}
			if effectiveGrace > 0 && !lastActive.IsZero() && now.Sub(lastActive) < effectiveGrace {
				continue
			}
			pruned = append(pruned, canonSlot)
			if !dryRun {
				_ = os.RemoveAll(slotDir)
			}
			continue
		}

		// Prune orphaned per-sandbox reflink clones & abandoned temp dirs under `sandboxes/`.
		sandboxesDir := filepath.Join(slotDir, "sandboxes")
		if sbEntries, err := os.ReadDir(sandboxesDir); err == nil {
			for _, sbEntry := range sbEntries {
				if !sbEntry.IsDir() {
					continue
				}
				name := sbEntry.Name()
				fullPath := filepath.Join(sandboxesDir, name)
				canon := fullPath
				if c, err := CanonicalDir(fullPath); err == nil {
					canon = c
				}
				if strings.HasPrefix(name, ".tmp-") {
					if info, err := sbEntry.Info(); err == nil && now.Sub(info.ModTime()) > stagingCleanupMinAge && !isStagingDirInUse(fullPath, cwds) {
						pruned = append(pruned, canon)
						if !dryRun {
							_ = os.RemoveAll(fullPath)
						}
					}
					continue
				}
				if referenced[canon] {
					continue
				}
				pruned = append(pruned, canon)
				if !dryRun {
					_ = os.RemoveAll(fullPath)
				}
			}
		}

		// Prune legacy unreferenced `revs/rev-*` and abandoned `.staging-*`.
		if !hasMirror {
			if cur, err := m.CurrentWorkspaceSnapshot(slot); err == nil {
				referenced[cur] = true
			}
		}
		revsDir := filepath.Join(slotDir, "revs")
		revEntries, err := os.ReadDir(revsDir)
		if err != nil {
			continue
		}
		for _, revEntry := range revEntries {
			if !revEntry.IsDir() {
				continue
			}
			name := revEntry.Name()
			fullPath := filepath.Join(revsDir, name)
			canon := fullPath
			if c, err := CanonicalDir(fullPath); err == nil {
				canon = c
			}

			if strings.HasPrefix(name, ".staging-") {
				if info, err := revEntry.Info(); err == nil && now.Sub(info.ModTime()) > time.Hour {
					pruned = append(pruned, canon)
					if !dryRun {
						_ = os.RemoveAll(fullPath)
					}
				}
				continue
			}

			if !workspaceRevRe.MatchString(name) {
				continue
			}
			if referenced[canon] {
				continue
			}
			pruned = append(pruned, canon)
			if !dryRun {
				_ = os.RemoveAll(fullPath)
			}
		}
	}
	return pruned, nil
}

// WorkspaceSnapshotsEqual reports whether two confined workspace snapshot directories
// have identical directory trees, file modes, symlink targets, and file contents/hardlinks.
// Because `rsync --link-dest` hardlinks unchanged files to the same (dev, ino), comparing
// inode keys detects unchanged snapshots in pure metadata time with zero file reads, while
// accurately catching file additions, deletions, content edits, and permission/symlink changes.
func WorkspaceSnapshotsEqual(dirA, dirB string) bool {
	a := strings.TrimSpace(dirA)
	b := strings.TrimSpace(dirB)
	if a == "" || b == "" {
		return a == b
	}
	if ca, err := CanonicalDir(a); err == nil {
		a = ca
	}
	if cb, err := CanonicalDir(b); err == nil {
		b = cb
	}
	if a == b {
		return true
	}

	type entryMeta struct {
		mode       fs.FileMode
		size       int64
		dev        uint64
		ino        uint64
		hasIno     bool
		linkTarget string
	}

	collect := func(root string) (map[string]entryMeta, error) {
		entries := make(map[string]entryMeta)
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			if rel == "." {
				return nil
			}
			info, err := os.Lstat(p)
			if err != nil {
				return err
			}
			m := entryMeta{
				mode: info.Mode(),
				size: info.Size(),
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(p)
				if err != nil {
					return err
				}
				m.linkTarget = target
			} else if info.Mode().IsRegular() {
				m.dev, m.ino, m.hasIno = fileInodeKey(info)
			}
			entries[rel] = m
			return nil
		})
		return entries, err
	}

	mapA, err := collect(a)
	if err != nil {
		return false
	}
	mapB, err := collect(b)
	if err != nil {
		return false
	}
	if len(mapA) != len(mapB) {
		return false
	}
	for rel, ea := range mapA {
		eb, ok := mapB[rel]
		if !ok {
			return false
		}
		if ea.mode != eb.mode {
			return false
		}
		if ea.mode&os.ModeSymlink != 0 {
			if ea.linkTarget != eb.linkTarget {
				return false
			}
			continue
		}
		if ea.mode.IsRegular() {
			if ea.size != eb.size {
				return false
			}
			if ea.hasIno && eb.hasIno {
				if ea.dev != eb.dev || ea.ino != eb.ino {
					return false
				}
			} else {
				return false
			}
		}
	}
	return true
}
