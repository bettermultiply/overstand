package agentauth

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// DefaultProfile is the default credential profile name, preserving full
	// backward compatibility with ~/.config/overstand/credentials/pi and `overstand agent run`.
	DefaultProfile = "pi"

	// DefaultAuthEnvVar is the default environment variable exported inside the guest
	// pointing to the ephemeral tmpfs credential directory.
	DefaultAuthEnvVar = "OVERSTAND_AUTH_DIR"

	// PiAgentDirEnvVar is the pi-specific environment variable exported alongside
	// OVERSTAND_AUTH_DIR by default when injecting the "pi" profile.
	PiAgentDirEnvVar = "PI_CODING_AGENT_DIR"
)

// CredentialFiles are the exact files packed from the default "pi" auth directory
// and injected into the guest tmpfs directory.
var CredentialFiles = []string{
	"auth.json",
	"models.json",
	"settings.json",
}

var (
	validTaskNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
	validProfileNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
	validEnvVarNameRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// AuthSpec describes a parsed `--auth <profile>[:<ENV_VAR>]` specification.
type AuthSpec struct {
	Profile string
	EnvVar  string
}

// ProviderSummary describes a configured provider in auth.json without exposing secret values.
type ProviderSummary struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// AuthStatus summarizes a local managed credential profile directory without secrets.
type AuthStatus struct {
	Profile     string            `json:"profile,omitempty"`
	Dir         string            `json:"dir"`
	Exists      bool              `json:"exists"`
	Files       []string          `json:"files,omitempty"`
	Providers   []ProviderSummary `json:"providers,omitempty"`
	Permissions string            `json:"permissions,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// ValidateProfileName validates that name is a safe managed credential profile identifier.
func ValidateProfileName(name string) error {
	name = strings.TrimSpace(name)
	if !validProfileNameRe.MatchString(name) {
		return fmt.Errorf("invalid auth profile name %q (must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$)", name)
	}
	return nil
}

// ValidateEnvVarName validates a POSIX shell environment variable name.
func ValidateEnvVarName(name string) error {
	name = strings.TrimSpace(name)
	if !validEnvVarNameRe.MatchString(name) {
		return fmt.Errorf("invalid environment variable name %q (must match ^[A-Za-z_][A-Za-z0-9_]*$)", name)
	}
	return nil
}

// ParseAuthSpec parses `<profile>` or `<profile>:<ENV_VAR>` with strict validation.
func ParseAuthSpec(raw string) (AuthSpec, error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return AuthSpec{}, errors.New("auth spec must not be empty (expected <profile> or <profile>:<ENV_VAR>)")
	}
	profile, envVar, hasColon := strings.Cut(spec, ":")
	if err := ValidateProfileName(profile); err != nil {
		return AuthSpec{}, err
	}
	if hasColon {
		if strings.TrimSpace(envVar) == "" {
			return AuthSpec{}, fmt.Errorf("invalid auth spec %q: missing environment variable name after ':'", raw)
		}
		if err := ValidateEnvVarName(envVar); err != nil {
			return AuthSpec{}, err
		}
	}
	return AuthSpec{
		Profile: strings.TrimSpace(profile),
		EnvVar:  strings.TrimSpace(envVar),
	}, nil
}

// CredentialsRootDir returns the base directory for managed overstand credential profiles:
//  1. $XDG_CONFIG_HOME/overstand/credentials
//  2. ~/.config/overstand/credentials
func CredentialsRootDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(filepath.Clean(xdg), "overstand", "credentials"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "overstand", "credentials"), nil
}

// ProfileAuthDir returns the local managed credential directory for profile.
// An empty profile defaults to DefaultProfile ("pi").
// For the default "pi" profile, $OVERSTAND_AGENT_AUTH_DIR continues to take precedence
// for backward compatibility.
func ProfileAuthDir(profile string) (string, error) {
	p := strings.TrimSpace(profile)
	if p == "" {
		p = DefaultProfile
	}
	if err := ValidateProfileName(p); err != nil {
		return "", err
	}
	if p == DefaultProfile {
		if env := strings.TrimSpace(os.Getenv("OVERSTAND_AGENT_AUTH_DIR")); env != "" {
			return filepath.Clean(env), nil
		}
	}
	root, err := CredentialsRootDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, p), nil
}

// DefaultAuthDir returns the dedicated local credential directory for overstand pi sub-agents:
//  1. $OVERSTAND_AGENT_AUTH_DIR
//  2. $XDG_CONFIG_HOME/overstand/credentials/pi
//  3. ~/.config/overstand/credentials/pi
//
// This directory is intentionally isolated from the user's primary ~/.pi/agent directory.
func DefaultAuthDir() (string, error) {
	return ProfileAuthDir(DefaultProfile)
}

// EnsureAuthDir creates authDir with strict 0700 permissions and rejects symlinks.
func EnsureAuthDir(authDir string) error {
	if strings.TrimSpace(authDir) == "" {
		return errors.New("auth directory path must not be empty")
	}
	if fi, err := os.Lstat(authDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("auth directory %s must not be a symlink", authDir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("auth path %s is not a directory", authDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat auth dir: %w", err)
	}
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		return fmt.Errorf("create auth dir: %w", err)
	}
	if err := os.Chmod(authDir, 0o700); err != nil {
		return fmt.Errorf("chmod auth dir 0700: %w", err)
	}
	return nil
}

// ValidateRelativeCredPath validates and normalizes a relative destination path within
// a managed credential profile directory (for example "auth.json", ".env", or "sub/token.json").
// Rejects absolute paths, path traversal (".."), ".", backslashes, and empty segments.
func ValidateRelativeCredPath(rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", errors.New("destination credential filename must not be empty")
	}
	if strings.ContainsRune(rel, '\x00') || strings.ContainsRune(rel, '\\') {
		return "", fmt.Errorf("invalid destination credential path %q", rel)
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("destination credential path %q must be relative (no leading '/')", rel)
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid destination credential path %q (no empty, '.', or '..' segments)", rel)
		}
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("invalid destination credential path %q", rel)
	}
	return clean, nil
}

// PutFile copies a regular file from srcPath into authDir at destName (defaults to filepath.Base(srcPath))
// with strict 0600 permissions (and 0700 for any controlled subdirectories).
func PutFile(authDir, srcPath, destName string) (string, error) {
	srcPath = strings.TrimSpace(srcPath)
	if srcPath == "" {
		return "", errors.New("source file path must not be empty")
	}
	info, err := os.Stat(srcPath)
	if err != nil {
		return "", fmt.Errorf("stat source file %s: %w", srcPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("source path %s must be a regular file", srcPath)
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return "", fmt.Errorf("read source file %s: %w", srcPath, err)
	}
	if strings.TrimSpace(destName) == "" {
		destName = filepath.Base(srcPath)
	}
	return PutBytes(authDir, destName, data)
}

// PutBytes writes data into authDir at the validated relative path destName with strict 0600
// permissions, rejecting any symlinks along the directory or target path.
func PutBytes(authDir, destName string, data []byte) (string, error) {
	cleanRel, err := ValidateRelativeCredPath(destName)
	if err != nil {
		return "", err
	}
	if err := EnsureAuthDir(authDir); err != nil {
		return "", err
	}

	// Ensure intermediate directories exist with 0700 and contain no symlinks.
	segs := strings.Split(cleanRel, "/")
	cur := authDir
	for _, dirSeg := range segs[:len(segs)-1] {
		cur = filepath.Join(cur, dirSeg)
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("refusing to write through symlink directory %q", dirSeg)
			}
			if !fi.IsDir() {
				return "", fmt.Errorf("parent path %q exists and is not a directory", dirSeg)
			}
			if err := os.Chmod(cur, 0o700); err != nil {
				return "", fmt.Errorf("chmod subdir %q 0700: %w", dirSeg, err)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(cur, 0o700); err != nil {
				return "", fmt.Errorf("create subdir %q: %w", dirSeg, err)
			}
		} else {
			return "", fmt.Errorf("stat subdir %q: %w", dirSeg, err)
		}
	}

	dstPath := filepath.Join(authDir, filepath.FromSlash(cleanRel))
	relCheck, err := filepath.Rel(authDir, dstPath)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("destination path %q escapes auth directory", destName)
	}
	if fi, err := os.Lstat(dstPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to overwrite symlink %q in credential directory", cleanRel)
		}
		if fi.IsDir() {
			return "", fmt.Errorf("destination path %q is a directory", cleanRel)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat destination %q: %w", cleanRel, err)
	}

	if err := writeFileAtomic0600(dstPath, data); err != nil {
		return "", err
	}
	return cleanRel, nil
}

func writeFileAtomic0600(dstPath string, data []byte) error {
	dir := filepath.Dir(dstPath)
	tmpFile, err := os.CreateTemp(dir, ".overstand-cred-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", filepath.Base(dstPath), err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file 0600: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod %s 0600: %w", filepath.Base(dstPath), err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit %s: %w", filepath.Base(dstPath), err)
	}
	return nil
}

// SetProviderAPIKey stores an API key for provider in <authDir>/auth.json with 0600 permissions,
// preserving any other configured providers in auth.json.
func SetProviderAPIKey(authDir, provider, apiKey string) error {
	provider = strings.TrimSpace(provider)
	apiKey = strings.TrimSpace(apiKey)
	if provider == "" {
		return errors.New("provider name must not be empty")
	}
	if apiKey == "" {
		return errors.New("API key must not be empty")
	}
	if err := EnsureAuthDir(authDir); err != nil {
		return err
	}

	authPath := filepath.Join(authDir, "auth.json")
	if fi, err := os.Lstat(authPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink auth.json in %s", authDir)
	}

	doc := make(map[string]any)
	if data, err := os.ReadFile(authPath); err == nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse existing auth.json: %w", err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read existing auth.json: %w", err)
	}

	doc[provider] = map[string]any{
		"type": "api_key",
		"key":  apiKey,
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal auth.json: %w", err)
	}
	encoded = append(encoded, '\n')

	return writeFileAtomic0600(authPath, encoded)
}

// Status inspects authDir (default "pi" profile) and returns a secret-free summary.
func Status(authDir string) (*AuthStatus, error) {
	return StatusForProfile(DefaultProfile, authDir)
}

// StatusForProfile inspects authDir for profile and returns a secret-free summary of configured credentials.
func StatusForProfile(profile, authDir string) (*AuthStatus, error) {
	p := strings.TrimSpace(profile)
	if p == "" {
		p = DefaultProfile
	}
	if err := ValidateProfileName(p); err != nil {
		return nil, err
	}
	st := &AuthStatus{Profile: p, Dir: authDir}
	info, err := os.Lstat(authDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("auth path %s must not be a symlink", authDir)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("auth path %s is not a directory", authDir)
	}
	st.Exists = true
	perm := info.Mode().Perm()
	st.Permissions = fmt.Sprintf("%04o", perm)
	if perm&0o077 != 0 {
		st.Warnings = append(st.Warnings, fmt.Sprintf("directory %s has overly broad permissions %04o (recommend 0700)", authDir, perm))
	}

	if p == DefaultProfile {
		for _, name := range CredentialFiles {
			fp := filepath.Join(authDir, name)
			fi, err := os.Lstat(fp)
			if err != nil {
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				st.Warnings = append(st.Warnings, fmt.Sprintf("file %s is a symlink (will be rejected during packing)", name))
				continue
			}
			if !fi.Mode().IsRegular() {
				continue
			}
			st.Files = append(st.Files, name)
			if fperm := fi.Mode().Perm(); fperm&0o077 != 0 {
				st.Warnings = append(st.Warnings, fmt.Sprintf("file %s has overly broad permissions %04o (recommend 0600)", name, fperm))
			}
		}
	} else {
		if err := inspectProfileTree(authDir, authDir, st); err != nil {
			return nil, err
		}
		sort.Strings(st.Files)
	}

	authPath := filepath.Join(authDir, "auth.json")
	if fi, err := os.Lstat(authPath); err == nil && fi.Mode().IsRegular() {
		if data, err := os.ReadFile(authPath); err == nil && len(bytes.TrimSpace(data)) > 0 {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(data, &raw); err != nil {
				if p == DefaultProfile {
					st.Warnings = append(st.Warnings, fmt.Sprintf("auth.json is not valid JSON: %v", err))
				}
			} else {
				names := make([]string, 0, len(raw))
				for k := range raw {
					names = append(names, k)
				}
				sort.Strings(names)
				for _, k := range names {
					var entry struct {
						Type string `json:"type"`
					}
					if err := json.Unmarshal(raw[k], &entry); err != nil && p != DefaultProfile {
						continue
					}
					typ := strings.TrimSpace(entry.Type)
					if typ == "" {
						if p != DefaultProfile {
							continue
						}
						typ = "configured"
					}
					st.Providers = append(st.Providers, ProviderSummary{
						Name: k,
						Type: typ,
					})
				}
			}
		}
	}
	return st, nil
}

func inspectProfileTree(rootDir, curDir string, st *AuthStatus) error {
	entries, err := os.ReadDir(curDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		full := filepath.Join(curDir, entry.Name())
		rel, err := filepath.Rel(rootDir, full)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("entry %q escapes auth directory", full)
		}
		relSlash := filepath.ToSlash(rel)
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			st.Warnings = append(st.Warnings, fmt.Sprintf("entry %s is a symlink (will be rejected during packing)", relSlash))
			continue
		}
		if fi.IsDir() {
			if dperm := fi.Mode().Perm(); dperm&0o077 != 0 {
				st.Warnings = append(st.Warnings, fmt.Sprintf("directory %s has overly broad permissions %04o (recommend 0700)", relSlash, dperm))
			}
			if err := inspectProfileTree(rootDir, full, st); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			st.Warnings = append(st.Warnings, fmt.Sprintf("entry %s is not a regular file (will be rejected during packing)", relSlash))
			continue
		}
		st.Files = append(st.Files, relSlash)
		if fperm := fi.Mode().Perm(); fperm&0o077 != 0 {
			st.Warnings = append(st.Warnings, fmt.Sprintf("file %s has overly broad permissions %04o (recommend 0600)", relSlash, fperm))
		}
	}
	return nil
}

// Clear removes stored credential files from the default "pi" authDir and removes authDir if empty.
func Clear(authDir string) error {
	return ClearProfile(DefaultProfile, authDir)
}

// ClearProfile removes stored credentials for profile.
// For the default "pi" profile, only known pi CredentialFiles are removed and authDir is removed if empty.
// For custom profiles, all files and subdirectories under authDir are removed (rejecting a symlink authDir).
func ClearProfile(profile, authDir string) error {
	p := strings.TrimSpace(profile)
	if p == "" {
		p = DefaultProfile
	}
	if err := ValidateProfileName(p); err != nil {
		return err
	}
	if p == DefaultProfile {
		for _, name := range CredentialFiles {
			fp := filepath.Join(authDir, name)
			if err := os.Remove(fp); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove %s: %w", name, err)
			}
		}
		_ = os.Remove(authDir) // succeeds only if empty
		return nil
	}

	fi, err := os.Lstat(authDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat auth dir %s: %w", authDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to clear symlink auth dir %s", authDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("auth path %s is not a directory", authDir)
	}
	if err := os.RemoveAll(authDir); err != nil {
		return fmt.Errorf("clear profile %q (%s): %w", p, authDir, err)
	}
	return nil
}

// PackTarInMemory archives the default "pi" credential files present in authDir into an in-memory tar stream.
// No temporary files are created on disk.
func PackTarInMemory(authDir string) ([]byte, error) {
	return PackProfileTarInMemory(DefaultProfile, authDir)
}

// PackProfileTarInMemory archives credentials for profile from authDir into an in-memory tar stream.
//   - For the default "pi" profile, packs auth.json, models.json, and settings.json (backward compatible).
//   - For custom profiles, safely packs all regular files and controlled subdirectories under authDir,
//     rejecting symlinks, special files, and any path escape, while enforcing 0600 file / 0700 dir permissions.
//
// No temporary files are created on disk.
func PackProfileTarInMemory(profile, authDir string) ([]byte, error) {
	p := strings.TrimSpace(profile)
	if p == "" {
		p = DefaultProfile
	}
	if err := ValidateProfileName(p); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	packed := 0

	if p == DefaultProfile {
		if fi, err := os.Lstat(authDir); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("auth directory %s must not be a symlink", authDir)
			}
		}
		for _, name := range CredentialFiles {
			fp := filepath.Join(authDir, name)
			fi, err := os.Lstat(fp)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, fmt.Errorf("stat %s: %w", name, err)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("credential file %s must not be a symlink", name)
			}
			if !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("credential file %s must be a regular file", name)
			}
			data, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", name, err)
			}
			hdr := &tar.Header{
				Name:    name,
				Mode:    0o600,
				Size:    int64(len(data)),
				ModTime: fi.ModTime(),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return nil, fmt.Errorf("write tar header %s: %w", name, err)
			}
			if _, err := io.Copy(tw, bytes.NewReader(data)); err != nil {
				return nil, fmt.Errorf("write tar body %s: %w", name, err)
			}
			packed++
		}
	} else {
		rootInfo, err := os.Lstat(authDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("no credentials found for profile %q in %s (run `overstand auth put --profile %s <file>` or `overstand auth set --profile %s <provider>`)", p, authDir, p, p)
			}
			return nil, fmt.Errorf("stat profile dir %s: %w", authDir, err)
		}
		if rootInfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("credential profile directory %s must not be a symlink", authDir)
		}
		if !rootInfo.IsDir() {
			return nil, fmt.Errorf("credential profile path %s is not a directory", authDir)
		}
		if err := packDirTree(tw, authDir, authDir, &packed); err != nil {
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	if packed == 0 {
		if p == DefaultProfile {
			return nil, fmt.Errorf("no overstand pi credentials found in %s (run `overstand auth set <provider>` or `overstand auth login`, or pass --no-auth)", authDir)
		}
		return nil, fmt.Errorf("no credentials found for profile %q in %s (run `overstand auth put --profile %s <file>` or `overstand auth set --profile %s <provider>`)", p, authDir, p, p)
	}
	return buf.Bytes(), nil
}

func packDirTree(tw *tar.Writer, rootDir, curDir string, packed *int) error {
	entries, err := os.ReadDir(curDir)
	if err != nil {
		return fmt.Errorf("read credential dir %s: %w", curDir, err)
	}
	for _, entry := range entries {
		full := filepath.Join(curDir, entry.Name())
		rel, err := filepath.Rel(rootDir, full)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("credential entry %q escapes profile directory", full)
		}
		relSlash, err := ValidateRelativeCredPath(filepath.ToSlash(rel))
		if err != nil {
			return fmt.Errorf("invalid credential entry %q: %w", rel, err)
		}
		fi, err := os.Lstat(full)
		if err != nil {
			return fmt.Errorf("stat %s: %w", relSlash, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to pack symlink %q in credential directory", relSlash)
		}
		if fi.IsDir() {
			hdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     relSlash + "/",
				Mode:     0o700,
				ModTime:  fi.ModTime(),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return fmt.Errorf("write tar dir header %s: %w", relSlash, err)
			}
			if err := packDirTree(tw, rootDir, full, packed); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("credential entry %q must be a regular file or directory", relSlash)
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("read %s: %w", relSlash, err)
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     relSlash,
			Mode:     0o600,
			Size:     int64(len(data)),
			ModTime:  fi.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("write tar header %s: %w", relSlash, err)
		}
		if _, err := io.Copy(tw, bytes.NewReader(data)); err != nil {
			return fmt.Errorf("write tar body %s: %w", relSlash, err)
		}
		*packed++
	}
	return nil
}

// BuildTaskSessionKey constructs a deterministic, isolated child session key for a sub-agent task:
//   <parentSession>:task:<taskID>
// If taskName is empty, a random 6-hex task ID ("task-<6hex>") is generated.
func BuildTaskSessionKey(parentSession, taskName string) (taskID string, childSession string, err error) {
	taskID = strings.TrimSpace(taskName)
	if taskID == "" {
		var b [3]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", "", fmt.Errorf("generate task id: %w", err)
		}
		taskID = "task-" + hex.EncodeToString(b[:])
	}
	if !validTaskNameRe.MatchString(taskID) {
		return "", "", fmt.Errorf("invalid task name %q (must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$)", taskID)
	}

	parent := strings.TrimSpace(parentSession)
	if parent == "" {
		parent = "default"
	}
	if strings.HasPrefix(parent, "OVERSTAND_SESSION=") {
		parent = strings.TrimPrefix(parent, "OVERSTAND_SESSION=")
	}
	return taskID, parent + ":task:" + taskID, nil
}

// GuestExecOptions configures the POSIX shell script executed inside the guest microVM
// for `overstand exec` (and shared by `overstand agent run`).
type GuestExecOptions struct {
	Command         []string // required command argv to run inside the guest
	Profile         string   // credential profile name (defaults to "pi" when InjectAuth is true)
	EnvVar          string   // optional explicit env var override (must match ^[A-Za-z_][A-Za-z0-9_]*$)
	InjectAuth      bool     // stream tar from stdin into tmpfs under RunRoot and wipe via trap on exit
	RunRoot         string   // defaults to "/run" (must be tmpfs/ramfs when InjectAuth is true)
	WorkDir         string   // defaults to "/workspace"
	WorkDirExplicit bool     // when true, `cd` fails closed if WorkDir does not exist
	EnsureDirs      []string // optional directories to `mkdir -p` before running Command
	ForceStdinNull  bool     // redirect Command stdin from /dev/null even when InjectAuth is false
}

// GuestPiOptions configures the POSIX shell script executed inside the guest microVM to run pi.
type GuestPiOptions struct {
	Prompt     string
	Model      string
	Continue   bool
	InjectAuth bool
	RunRoot    string // defaults to "/run" (must be tmpfs/ramfs when InjectAuth is true)
	SessionDir string // defaults to "/var/lib/overstand/pi-sessions"
	WorkDir    string // defaults to "/workspace" (cd if exists)
	PiBin      string // defaults to "pi"
}

// ShellQuote safely wraps a string in POSIX single quotes.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildGuestExecScript generates the POSIX sh script executed inside the guest over SSH.
// When InjectAuth is true:
//   - Verifies RunRoot (/run) is backed by tmpfs or ramfs (fail-closed otherwise)
//   - Extracts the tar stream from stdin into a private 0700 directory "$RUN_ROOT/overstand/auth-<profile>-$$"
//   - Registers an EXIT/INT/TERM/HUP trap to wipe the credentials directory immediately on exit
//   - Exports environment variable(s) pointing to that tmpfs directory:
//     * Explicit EnvVar if provided
//     * Otherwise PI_CODING_AGENT_DIR and OVERSTAND_AUTH_DIR for profile "pi"
//     * Otherwise OVERSTAND_AUTH_DIR for custom profiles
//   - Redirects the target command's stdin from /dev/null since SSH stdin carries the tar stream
func BuildGuestExecScript(opts GuestExecOptions) (string, error) {
	if len(opts.Command) == 0 {
		return "", errors.New("guest command must not be empty")
	}

	runRoot := strings.TrimSpace(opts.RunRoot)
	if runRoot == "" {
		runRoot = "/run"
	}
	workDir := strings.TrimSpace(opts.WorkDir)
	if workDir == "" {
		workDir = "/workspace"
	}

	var exportVars []string
	var profile string
	if opts.InjectAuth {
		profile = strings.TrimSpace(opts.Profile)
		if profile == "" {
			profile = DefaultProfile
		}
		if err := ValidateProfileName(profile); err != nil {
			return "", err
		}
		envVar := strings.TrimSpace(opts.EnvVar)
		if envVar != "" {
			if err := ValidateEnvVarName(envVar); err != nil {
				return "", err
			}
			exportVars = []string{envVar}
		} else if profile == DefaultProfile {
			exportVars = []string{PiAgentDirEnvVar, DefaultAuthEnvVar}
		} else {
			exportVars = []string{DefaultAuthEnvVar}
		}
	}

	var b strings.Builder
	b.WriteString("set -eu\n")
	if opts.InjectAuth {
		b.WriteString("RUN_ROOT=" + ShellQuote(runRoot) + "\n")
		b.WriteString("FS_TYPE=\"$(stat -f -c %T \"$RUN_ROOT\" 2>/dev/null || true)\"\n")
		b.WriteString("case \"$FS_TYPE\" in\n")
		b.WriteString("  tmpfs|ramfs) ;;\n")
		b.WriteString("  *)\n")
		b.WriteString("    echo \"overstand: refusing to inject credentials: $RUN_ROOT is '$FS_TYPE', expected tmpfs\" >&2\n")
		b.WriteString("    exit 78\n")
		b.WriteString("    ;;\n")
		b.WriteString("esac\n")
		b.WriteString("umask 077\n")
		b.WriteString("AUTH_DIR=\"$RUN_ROOT/overstand/auth-" + profile + "-$$\"\n")
		b.WriteString("mkdir -p \"$AUTH_DIR\"\n")
		b.WriteString("chmod 700 \"$AUTH_DIR\"\n")
		b.WriteString("trap 'rm -rf \"$AUTH_DIR\"' EXIT INT TERM HUP\n")
		b.WriteString("tar -m -xf - -C \"$AUTH_DIR\"\n")
		for _, v := range exportVars {
			b.WriteString("export " + v + "=\"$AUTH_DIR\"\n")
		}
	}

	for _, dir := range opts.EnsureDirs {
		if d := strings.TrimSpace(dir); d != "" {
			b.WriteString("mkdir -p " + ShellQuote(d) + "\n")
		}
	}

	if opts.WorkDirExplicit {
		b.WriteString("cd " + ShellQuote(workDir) + "\n")
	} else {
		b.WriteString("if [ -d " + ShellQuote(workDir) + " ]; then cd " + ShellQuote(workDir) + "; fi\n")
	}

	quotedCmd := make([]string, 0, len(opts.Command)+1)
	for _, arg := range opts.Command {
		quotedCmd = append(quotedCmd, ShellQuote(arg))
	}
	if opts.InjectAuth || opts.ForceStdinNull {
		quotedCmd = append(quotedCmd, "</dev/null")
	}
	b.WriteString(strings.Join(quotedCmd, " ") + "\n")
	return b.String(), nil
}

// BuildGuestPiScript generates the POSIX sh script executed inside the guest over SSH
// for `overstand agent run`, delegating tmpfs injection & cleanup to BuildGuestExecScript.
func BuildGuestPiScript(opts GuestPiOptions) string {
	sessionDir := strings.TrimSpace(opts.SessionDir)
	if sessionDir == "" {
		sessionDir = "/var/lib/overstand/pi-sessions"
	}
	piBin := strings.TrimSpace(opts.PiBin)
	if piBin == "" {
		piBin = "pi"
	}

	cmdArgs := []string{
		piBin,
		"--session-dir", sessionDir,
	}
	if opts.Continue {
		cmdArgs = append(cmdArgs, "--continue")
	}
	if m := strings.TrimSpace(opts.Model); m != "" {
		cmdArgs = append(cmdArgs, "--model", m)
	}
	cmdArgs = append(cmdArgs, "-p", opts.Prompt)

	script, err := BuildGuestExecScript(GuestExecOptions{
		Command:        cmdArgs,
		Profile:        DefaultProfile,
		InjectAuth:     opts.InjectAuth,
		RunRoot:        opts.RunRoot,
		WorkDir:        opts.WorkDir,
		EnsureDirs:     []string{sessionDir},
		ForceStdinNull: true,
	})
	if err != nil {
		panic(fmt.Sprintf("internal error building guest pi script: %v", err))
	}
	return script
}
