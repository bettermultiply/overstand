package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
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
	Slot        string `json:"slot"`
	RevID       string `json:"rev_id"`
	StagingPath string `json:"staging_path"`
	CurrentPath string `json:"current_path,omitempty"`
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

// LogicalWorkspaceKey normalizes a confined revision path `<root>/workspaces/<slot>/revs/<rev>`
// back to its parent `<root>/workspaces/<slot>` so instance naming and session reuse remain
// stable across immutable snapshot generations. Non-snapshot paths are returned cleaned.
func LogicalWorkspaceKey(workDir string) string {
	wd := strings.TrimSpace(workDir)
	if wd == "" || IsWorkDirNone(wd) {
		return ""
	}
	clean := filepath.Clean(wd)
	base := filepath.Base(clean)
	parent := filepath.Dir(clean)
	if workspaceRevRe.MatchString(base) && filepath.Base(parent) == "revs" {
		slotDir := filepath.Dir(parent)
		if filepath.Base(filepath.Dir(slotDir)) == "workspaces" {
			return slotDir
		}
	}
	return clean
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

func recordSlotClientID(slotDir, clientID string) {
	cid := strings.TrimSpace(clientID)
	if cid == "" || ValidateClientID(cid) != nil {
		return
	}
	marker := filepath.Join(slotDir, "client_id")
	tmp := fmt.Sprintf("%s.tmp.%d.%d", marker, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, []byte(cid+"\n"), 0o600); err == nil {
		if renameErr := os.Rename(tmp, marker); renameErr != nil {
			_ = os.Remove(tmp)
		}
	}
}

func readSlotClientID(slotDir string) string {
	raw, err := os.ReadFile(filepath.Join(slotDir, "client_id"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// PrepareWorkspaceStaging allocates a fresh staging directory under `$OVERSTAND_HOME/workspaces/<slot>/revs/`
// and reports the current immutable snapshot path (if any) for `rsync --link-dest`.
func (m *Manager) PrepareWorkspaceStaging(slot string) (*WorkspaceStaging, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return nil, err
	}
	revsDir := filepath.Join(slotDir, "revs")
	if err := os.MkdirAll(revsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create revs dir: %w", err)
	}
	recordSlotClientID(slotDir, os.Getenv("OVERSTAND_CLIENT_ID"))

	revID := fmt.Sprintf("rev-%d-%d", time.Now().UTC().UnixNano(), os.Getpid())
	stagingPath := filepath.Join(revsDir, ".staging-"+revID)
	if err := os.MkdirAll(stagingPath, 0o755); err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}

	currentPath, _ := m.CurrentWorkspaceSnapshot(slot)
	return &WorkspaceStaging{
		Slot:        slot,
		RevID:       revID,
		StagingPath: stagingPath,
		CurrentPath: currentPath,
	}, nil
}

// CommitWorkspaceStaging atomically promotes `revs/.staging-<revID>` to `revs/<revID>`
// and atomically updates the slot's `current` symlink.
func (m *Manager) CommitWorkspaceStaging(slot, revID string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	if err := ValidateWorkspaceRev(revID); err != nil {
		return "", err
	}
	recordSlotClientID(slotDir, os.Getenv("OVERSTAND_CLIENT_ID"))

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

// ResolveWorkspaceSlotPath returns the confined snapshot path for (slot, revID).
// If revID is empty, it resolves the slot's `current` snapshot.
func (m *Manager) ResolveWorkspaceSlotPath(slot, revID string) (string, error) {
	slotDir, err := m.workspaceSlotDir(slot)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(revID) == "" {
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

	ownedSlotPaths := make(map[string]string) // slotDir -> slot
	wsRoot := m.WorkspacesRoot()
	if entries, err := os.ReadDir(wsRoot); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			slot := entry.Name()
			slotDir, slotErr := m.workspaceSlotDir(slot)
			if slotErr != nil {
				continue
			}
			if readSlotClientID(slotDir) != cid {
				continue
			}
			report.WorkspaceSlots = append(report.WorkspaceSlots, slot)
			ownedSlotPaths[filepath.Clean(slotDir)] = slot
			if canon, err := CanonicalDir(slotDir); err == nil {
				ownedSlotPaths[canon] = slot
			}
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
		if err := m.Down(ctx, name); err != nil && firstErr == nil {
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

// PruneUnusedWorkspaceSnapshots deletes historical `rev-*` directories under `$OVERSTAND_HOME/workspaces/`
// that are neither the slot's `current` target nor referenced by any existing (running, stopped, or archived)
// sandbox instance. It also cleans up abandoned `.staging-*` directories older than 1 hour.
func (m *Manager) PruneUnusedWorkspaceSnapshots(ctx context.Context, dryRun bool) ([]string, error) {
	wsRoot := m.WorkspacesRoot()
	slots, err := os.ReadDir(wsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	referenced := make(map[string]bool)
	if items, err := m.List(ctx); err == nil {
		for _, it := range items {
			wd := strings.TrimSpace(it.WorkDir)
			if wd == "" {
				continue
			}
			if canon, err := CanonicalDir(wd); err == nil {
				wd = canon
			}
			referenced[wd] = true
		}
	}

	var pruned []string
	now := time.Now()
	for _, slotEntry := range slots {
		if !slotEntry.IsDir() {
			continue
		}
		slot := slotEntry.Name()
		if ValidateWorkspaceSlot(slot) != nil {
			continue
		}
		if cur, err := m.CurrentWorkspaceSnapshot(slot); err == nil {
			referenced[cur] = true
		}

		revsDir := filepath.Join(wsRoot, slot, "revs")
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
