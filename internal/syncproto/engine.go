package syncproto

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Server handles host-to-guest workspace hot-sync requests inside standd.
type Server struct {
	WorkspaceDir string
	LowerDir     string
	ManifestPath string

	mu sync.Mutex
}

// SyncPlan holds the conflict check result and delta actions to apply to WorkspaceDir.
type SyncPlan struct {
	Conflicts     []SyncConflict
	NeedFiles     []string
	ApplyDirs     []string
	ApplySymlinks []string
	DeletePaths   []string
	Unchanged     int
}

func (s *Server) loadOrInitPrevManifest() (*SyncManifest, error) {
	if s.ManifestPath != "" {
		m, err := LoadManifest(s.ManifestPath)
		if err == nil {
			return m, nil
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("load sync manifest: %w", err)
		}
	}
	if s.LowerDir != "" {
		if info, err := os.Stat(s.LowerDir); err == nil && info.IsDir() {
			return BuildManifest(s.LowerDir)
		}
	}
	return NewManifest(), nil
}

// PlanSync compares the current guest workspaceDir against prev (last synced manifest)
// and target (new host baseline manifest). Untracked guest files outside prev ∪ target
// (e.g. target/, node_modules/) are never touched or reported as conflicts.
func PlanSync(workspaceDir string, prev, target *SyncManifest, force bool) (*SyncPlan, error) {
	if prev == nil {
		prev = NewManifest()
	}
	if target == nil {
		target = NewManifest()
	}

	// Validate all incoming target paths upfront.
	for rel := range target.Entries {
		if _, err := ValidateRelPath(rel); err != nil {
			return nil, err
		}
	}

	plan := &SyncPlan{}
	conflictSeen := make(map[string]bool)
	addConflict := func(rel, reason string) {
		if !conflictSeen[rel] {
			conflictSeen[rel] = true
			plan.Conflicts = append(plan.Conflicts, SyncConflict{Path: rel, Reason: reason})
		}
	}

	// Check parent/child type collisions for newly added or updated target paths.
	// If any ancestor of a target path currently exists in workspaceDir as a non-directory,
	// that ancestor conflicts (and is deleted/replaced under --force).
	checkedAncestors := make(map[string]bool)
	for rel := range target.Entries {
		dir := path.Dir(rel)
		for dir != "." && dir != "" && dir != "/" {
			if checkedAncestors[dir] {
				break
			}
			checkedAncestors[dir] = true
			cur, exists, err := inspectPath(filepath.Join(workspaceDir, filepath.FromSlash(dir)))
			if err != nil {
				return nil, err
			}
			if exists && cur.Type != "dir" {
				addConflict(dir, "expected directory in sandbox, found "+cur.Type)
			}
			dir = path.Dir(dir)
		}
	}

	// Inspect all paths present in prev ∪ target.
	allPaths := make(map[string]struct{}, len(prev.Entries)+len(target.Entries))
	for rel := range prev.Entries {
		allPaths[rel] = struct{}{}
	}
	for rel := range target.Entries {
		allPaths[rel] = struct{}{}
	}

	sortedPaths := make([]string, 0, len(allPaths))
	for rel := range allPaths {
		sortedPaths = append(sortedPaths, rel)
	}
	sort.Strings(sortedPaths)

	for _, rel := range sortedPaths {
		pEntry, inPrev := prev.Entries[rel]
		tEntry, inTarget := target.Entries[rel]

		fullPath := filepath.Join(workspaceDir, filepath.FromSlash(rel))
		cur, exists, err := inspectPath(fullPath)
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", rel, err)
		}

		switch {
		case inPrev && inTarget:
			// Tracked in both previous and target manifests.
			if exists && cur.Equal(tEntry) {
				plan.Unchanged++
				continue
			}
			if !exists {
				addConflict(rel, "deleted in sandbox")
			} else if !cur.Equal(pEntry) {
				addConflict(rel, "modified in sandbox")
			}
			// Schedule update to match target.
			switch tEntry.Type {
			case "file":
				plan.NeedFiles = append(plan.NeedFiles, rel)
			case "symlink":
				plan.ApplySymlinks = append(plan.ApplySymlinks, rel)
			case "dir":
				plan.ApplyDirs = append(plan.ApplyDirs, rel)
			}

		case inPrev && !inTarget:
			// Deleted on host.
			if !exists {
				// Already absent in sandbox.
				continue
			}
			if !cur.Equal(pEntry) {
				addConflict(rel, "modified in sandbox but deleted on host")
			}
			plan.DeletePaths = append(plan.DeletePaths, rel)

		case !inPrev && inTarget:
			// Newly added on host.
			if exists {
				if tEntry.Type == "dir" && cur.Type == "dir" {
					plan.Unchanged++
					continue
				}
				if cur.Equal(tEntry) {
					plan.Unchanged++
					continue
				}
				addConflict(rel, "untracked path already exists in sandbox")
			}
			switch tEntry.Type {
			case "file":
				plan.NeedFiles = append(plan.NeedFiles, rel)
			case "symlink":
				plan.ApplySymlinks = append(plan.ApplySymlinks, rel)
			case "dir":
				plan.ApplyDirs = append(plan.ApplyDirs, rel)
			}
		}
	}

	sort.Slice(plan.Conflicts, func(i, j int) bool {
		return plan.Conflicts[i].Path < plan.Conflicts[j].Path
	})
	sort.Strings(plan.NeedFiles)
	sort.Strings(plan.ApplyDirs)
	sort.Strings(plan.ApplySymlinks)
	// Sort deletions deepest-first so files inside a removed dir are deleted before the dir.
	sort.Slice(plan.DeletePaths, func(i, j int) bool {
		di := strings.Count(plan.DeletePaths[i], "/")
		dj := strings.Count(plan.DeletePaths[j], "/")
		if di != dj {
			return di > dj
		}
		return plan.DeletePaths[i] > plan.DeletePaths[j]
	})

	_ = force
	return plan, nil
}

// HandleConn processes a single hot-sync session on conn.
func (s *Server) HandleConn(conn io.ReadWriteCloser) {
	defer conn.Close()

	s.mu.Lock()
	defer s.mu.Unlock()

	var req PlanRequest
	if err := ReadFrame(conn, &req); err != nil {
		_ = WriteFrame(conn, PlanResponse{Status: "error", Error: fmt.Sprintf("read plan request: %v", err)})
		return
	}
	if req.Manifest.Entries == nil {
		req.Manifest.Entries = make(map[string]ManifestEntry)
	}

	prev, err := s.loadOrInitPrevManifest()
	if err != nil {
		_ = WriteFrame(conn, PlanResponse{Status: "error", Error: err.Error()})
		return
	}

	plan, err := PlanSync(s.WorkspaceDir, prev, &req.Manifest, req.Force)
	if err != nil {
		_ = WriteFrame(conn, PlanResponse{Status: "error", Error: err.Error()})
		return
	}

	if len(plan.Conflicts) > 0 && !req.Force {
		_ = WriteFrame(conn, PlanResponse{
			Status:    "conflict",
			Conflicts: plan.Conflicts,
		})
		return
	}

	if err := WriteFrame(conn, PlanResponse{
		Status:    "ok",
		NeedFiles: plan.NeedFiles,
	}); err != nil {
		return
	}

	// Ensure directories scheduled for creation exist first.
	for _, rel := range plan.ApplyDirs {
		tEntry := req.Manifest.Entries[rel]
		full := filepath.Join(s.WorkspaceDir, filepath.FromSlash(rel))
		if info, err := os.Lstat(full); err == nil && !info.IsDir() {
			if err := os.Remove(full); err != nil {
				_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("replace %s with dir: %v", rel, err)})
				return
			}
		}
		perm := os.FileMode(tEntry.Mode & 0o777)
		if perm == 0 {
			perm = 0o755
		}
		if err := os.MkdirAll(full, perm); err != nil {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("mkdir %s: %v", rel, err)})
			return
		}
	}

	// Receive each requested regular file in exact NeedFiles order.
	updated := 0
	for _, wantRel := range plan.NeedFiles {
		var hdr FileHeader
		if err := ReadFrame(conn, &hdr); err != nil {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("read file header for %s: %v", wantRel, err)})
			return
		}
		cleanRel, err := ValidateRelPath(hdr.Path)
		if err != nil || cleanRel != wantRel {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("unexpected file header path %q (expected %q)", hdr.Path, wantRel)})
			return
		}
		if hdr.Size < 0 {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("negative file size for %s", cleanRel)})
			return
		}
		if err := writeWorkspaceFile(s.WorkspaceDir, cleanRel, hdr.Size, os.FileMode(hdr.Mode&0o777), conn); err != nil {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("write %s: %v", cleanRel, err)})
			return
		}
		updated++
	}

	// Apply symlinks.
	for _, rel := range plan.ApplySymlinks {
		tEntry := req.Manifest.Entries[rel]
		if err := writeWorkspaceSymlink(s.WorkspaceDir, rel, tEntry.LinkTarget); err != nil {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("symlink %s: %v", rel, err)})
			return
		}
		updated++
	}

	// Apply deletions (deepest-first; directories removed only if empty so untracked build artifacts survive).
	deleted := 0
	for _, rel := range plan.DeletePaths {
		full := filepath.Join(s.WorkspaceDir, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("stat delete target %s: %v", rel, err)})
			return
		}
		if info.IsDir() {
			// Best-effort remove only if empty; keep if untracked build artifacts live inside.
			if err := os.Remove(full); err == nil {
				deleted++
			}
			continue
		}
		if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("remove %s: %v", rel, err)})
			return
		}
		deleted++
	}

	if s.ManifestPath != "" {
		if err := SaveManifestAtomic(s.ManifestPath, &req.Manifest); err != nil {
			_ = WriteFrame(conn, ResultResponse{Status: "error", Error: fmt.Sprintf("save sync manifest: %v", err)})
			return
		}
	}

	_ = WriteFrame(conn, ResultResponse{
		Status:    "ok",
		Updated:   updated,
		Deleted:   deleted,
		Unchanged: plan.Unchanged,
	})
}

func ensureParentDirs(workspaceDir, rel string) error {
	parentRel := path.Dir(rel)
	if parentRel == "." || parentRel == "" {
		return nil
	}
	parts := strings.Split(parentRel, "/")
	cur := workspaceDir
	for _, part := range parts {
		cur = filepath.Join(cur, part)
		if info, err := os.Lstat(cur); err == nil {
			if !info.IsDir() {
				if rmErr := os.Remove(cur); rmErr != nil {
					return rmErr
				}
				if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
					return mkErr
				}
			}
		} else if os.IsNotExist(err) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
				return mkErr
			}
		} else {
			return err
		}
	}
	return nil
}

func writeWorkspaceFile(workspaceDir, rel string, size int64, mode os.FileMode, r io.Reader) error {
	if err := ensureParentDirs(workspaceDir, rel); err != nil {
		return err
	}
	full := filepath.Join(workspaceDir, filepath.FromSlash(rel))
	if info, err := os.Lstat(full); err == nil && info.IsDir() {
		if err := os.RemoveAll(full); err != nil {
			return err
		}
	}
	if mode == 0 {
		mode = 0o644
	}
	tmp := filepath.Join(filepath.Dir(full), fmt.Sprintf(".overstand-sync-%d-%d.tmp", os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(f, r, size); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, full); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeWorkspaceSymlink(workspaceDir, rel, linkTarget string) error {
	if err := ensureParentDirs(workspaceDir, rel); err != nil {
		return err
	}
	full := filepath.Join(workspaceDir, filepath.FromSlash(rel))
	if info, err := os.Lstat(full); err == nil {
		if info.IsDir() {
			if err := os.RemoveAll(full); err != nil {
				return err
			}
		} else {
			if err := os.Remove(full); err != nil {
				return err
			}
		}
	}
	return os.Symlink(linkTarget, full)
}

// SyncToConn drives the host side of the hot-sync protocol against a guest vsock connection.
func SyncToConn(conn io.ReadWriteCloser, mirrorDir string, force bool) (*ResultResponse, error) {
	defer conn.Close()

	manifest, err := BuildManifest(mirrorDir)
	if err != nil {
		return nil, fmt.Errorf("build host mirror manifest: %w", err)
	}

	if err := WriteFrame(conn, PlanRequest{
		Force:    force,
		Manifest: *manifest,
	}); err != nil {
		return nil, fmt.Errorf("send hot-sync plan request: %w", err)
	}

	var planResp PlanResponse
	if err := ReadFrame(conn, &planResp); err != nil {
		return nil, fmt.Errorf("read hot-sync plan response: %w", err)
	}

	switch planResp.Status {
	case "conflict":
		return nil, &ConflictError{Conflicts: planResp.Conflicts}
	case "ok":
	default:
		msg := planResp.Error
		if msg == "" {
			msg = fmt.Sprintf("unexpected status %q", planResp.Status)
		}
		return nil, fmt.Errorf("guest hot-sync rejected plan: %s", msg)
	}

	for _, rel := range planResp.NeedFiles {
		cleanRel, err := ValidateRelPath(rel)
		if err != nil {
			return nil, fmt.Errorf("guest requested invalid path %q: %w", rel, err)
		}
		full := filepath.Join(mirrorDir, filepath.FromSlash(cleanRel))
		info, err := os.Lstat(full)
		if err != nil {
			return nil, fmt.Errorf("stat mirror file %s: %w", cleanRel, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("mirror path %s is not a regular file", cleanRel)
		}
		f, err := os.Open(full)
		if err != nil {
			return nil, fmt.Errorf("open mirror file %s: %w", cleanRel, err)
		}
		if err := WriteFrame(conn, FileHeader{
			Path: cleanRel,
			Size: info.Size(),
			Mode: uint32(info.Mode().Perm()),
		}); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("send file header %s: %w", cleanRel, err)
		}
		if _, err := io.CopyN(conn, f, info.Size()); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stream file %s: %w", cleanRel, err)
		}
		_ = f.Close()
	}

	var result ResultResponse
	if err := ReadFrame(conn, &result); err != nil {
		return nil, fmt.Errorf("read hot-sync result: %w", err)
	}
	if result.Status != "ok" {
		msg := result.Error
		if msg == "" {
			msg = fmt.Sprintf("unexpected result status %q", result.Status)
		}
		return nil, fmt.Errorf("guest hot-sync failed: %s", msg)
	}
	return &result, nil
}
