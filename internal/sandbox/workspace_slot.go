package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	workspaceSlotRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	workspaceRevRe  = regexp.MustCompile(`^rev-[0-9]+-[0-9]+$`)
)

// WorkspaceStaging describes a newly prepared staging directory under a confined
// remote workspace slot, ready to receive a one-way `rsync --link-dest` upload.
type WorkspaceStaging struct {
	Slot        string `json:"slot"`
	RevID       string `json:"rev_id"`
	StagingPath string `json:"staging_path"`
	CurrentPath string `json:"current_path,omitempty"`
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
