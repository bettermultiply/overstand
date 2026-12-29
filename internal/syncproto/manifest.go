package syncproto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const ManifestVersion = 1

// ManifestEntry captures the tracked metadata and content digest of a single
// synced path relative to the workspace root.
type ManifestEntry struct {
	Type       string `json:"type"`                  // "file" | "symlink" | "dir"
	Mode       uint32 `json:"mode"`                  // permission bits (os.ModePerm)
	Size       int64  `json:"size,omitempty"`        // regular file byte size
	SHA256     string `json:"sha256,omitempty"`      // regular file hex SHA-256
	LinkTarget string `json:"link_target,omitempty"` // symlink target
}

// Equal reports whether two manifest entries represent identical filesystem state.
// For directories, only type equality is required so incidental directory permission
// or mtime differences never trigger spurious conflicts.
func (e ManifestEntry) Equal(other ManifestEntry) bool {
	if e.Type != other.Type {
		return false
	}
	switch e.Type {
	case "dir":
		return true
	case "symlink":
		return e.LinkTarget == other.LinkTarget
	case "file":
		return e.Size == other.Size && e.SHA256 == other.SHA256 && (e.Mode&0o777) == (other.Mode&0o777)
	default:
		return e == other
	}
}

// SyncManifest records the complete set of tracked source files last synced
// from the host baseline into the guest /workspace.
type SyncManifest struct {
	Version int                      `json:"version"`
	Entries map[string]ManifestEntry `json:"entries"`
}

// NewManifest returns an empty initialized SyncManifest.
func NewManifest() *SyncManifest {
	return &SyncManifest{
		Version: ManifestVersion,
		Entries: make(map[string]ManifestEntry),
	}
}

// ValidateRelPath verifies that rel is a clean, strictly relative forward-slash path
// with no traversal segments or NUL bytes.
func ValidateRelPath(rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("invalid empty or NUL workspace path")
	}
	if strings.ContainsRune(rel, '\\') {
		return "", fmt.Errorf("invalid backslash in workspace path %q", rel)
	}
	if strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("workspace path %q must be relative", rel)
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("workspace path %q escapes workspace root", rel)
	}
	return clean, nil
}

// BuildManifest scans rootDir (without following symlinks) and constructs a
// SyncManifest covering all regular files, symlinks, and subdirectories.
func BuildManifest(rootDir string) (*SyncManifest, error) {
	m := NewManifest()
	info, err := os.Stat(rootDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("manifest root %q is not a directory", rootDir)
	}

	err = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == rootDir {
			return nil
		}
		rel, err := filepath.Rel(rootDir, p)
		if err != nil {
			return err
		}
		relSlash, err := ValidateRelPath(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		entry, ok, err := inspectPath(p)
		if err != nil {
			return err
		}
		if ok {
			m.Entries[relSlash] = entry
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

func inspectPath(fullPath string) (ManifestEntry, bool, error) {
	info, err := os.Lstat(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			return ManifestEntry{}, false, nil
		}
		return ManifestEntry{}, false, err
	}
	mode := info.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		target, err := os.Readlink(fullPath)
		if err != nil {
			return ManifestEntry{}, false, err
		}
		return ManifestEntry{
			Type:       "symlink",
			Mode:       uint32(mode.Perm()),
			LinkTarget: target,
		}, true, nil
	case mode.IsDir():
		return ManifestEntry{
			Type: "dir",
			Mode: uint32(mode.Perm()),
		}, true, nil
	case mode.IsRegular():
		sum, err := hashFileSHA256(fullPath)
		if err != nil {
			return ManifestEntry{}, false, err
		}
		return ManifestEntry{
			Type:   "file",
			Mode:   uint32(mode.Perm()),
			Size:   info.Size(),
			SHA256: sum,
		}, true, nil
	default:
		// Ignore special files (sockets, FIFOs, device nodes).
		return ManifestEntry{}, false, nil
	}
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// LoadManifest reads a persisted SyncManifest from disk.
func LoadManifest(filePath string) (*SyncManifest, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	var m SyncManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse sync manifest %s: %w", filePath, err)
	}
	if m.Entries == nil {
		m.Entries = make(map[string]ManifestEntry)
	}
	if m.Version == 0 {
		m.Version = ManifestVersion
	}
	return &m, nil
}

// SaveManifestAtomic persists m to filePath atomically via a temporary sibling file.
func SaveManifestAtomic(filePath string, m *SyncManifest) error {
	if m == nil {
		m = NewManifest()
	}
	if m.Version == 0 {
		m.Version = ManifestVersion
	}
	if m.Entries == nil {
		m.Entries = make(map[string]ManifestEntry)
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%d", filePath, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
