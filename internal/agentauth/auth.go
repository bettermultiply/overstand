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

// CredentialFiles are the exact files packed from the dedicated overstand pi auth directory
// and injected into the guest tmpfs directory.
var CredentialFiles = []string{
	"auth.json",
	"models.json",
	"settings.json",
}

var validTaskNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)

// ProviderSummary describes a configured provider in auth.json without exposing secret values.
type ProviderSummary struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// AuthStatus summarizes the local dedicated overstand pi credential directory without secrets.
type AuthStatus struct {
	Dir         string            `json:"dir"`
	Exists      bool              `json:"exists"`
	Files       []string          `json:"files,omitempty"`
	Providers   []ProviderSummary `json:"providers,omitempty"`
	Permissions string            `json:"permissions,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// DefaultAuthDir returns the dedicated local credential directory for overstand sub-agents:
//  1. $OVERSTAND_AGENT_AUTH_DIR
//  2. $XDG_CONFIG_HOME/overstand/credentials/pi
//  3. ~/.config/overstand/credentials/pi
//
// This directory is intentionally isolated from the user's primary ~/.pi/agent directory.
func DefaultAuthDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_AGENT_AUTH_DIR")); env != "" {
		return filepath.Clean(env), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "overstand", "credentials", "pi"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "overstand", "credentials", "pi"), nil
}

// EnsureAuthDir creates authDir with strict 0700 permissions.
func EnsureAuthDir(authDir string) error {
	if strings.TrimSpace(authDir) == "" {
		return errors.New("auth directory path must not be empty")
	}
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		return fmt.Errorf("create auth dir: %w", err)
	}
	if err := os.Chmod(authDir, 0o700); err != nil {
		return fmt.Errorf("chmod auth dir 0700: %w", err)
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

	tmp := authPath + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return fmt.Errorf("write auth.json temp: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod auth.json 0600: %w", err)
	}
	if err := os.Rename(tmp, authPath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit auth.json: %w", err)
	}
	return nil
}

// Status inspects authDir and returns a secret-free summary of configured credentials.
func Status(authDir string) (*AuthStatus, error) {
	st := &AuthStatus{Dir: authDir}
	info, err := os.Stat(authDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, err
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

	for _, name := range CredentialFiles {
		p := filepath.Join(authDir, name)
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		st.Files = append(st.Files, name)
		if fperm := fi.Mode().Perm(); fperm&0o077 != 0 {
			st.Warnings = append(st.Warnings, fmt.Sprintf("file %s has overly broad permissions %04o (recommend 0600)", name, fperm))
		}
	}

	authPath := filepath.Join(authDir, "auth.json")
	if data, err := os.ReadFile(authPath); err == nil && len(bytes.TrimSpace(data)) > 0 {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			st.Warnings = append(st.Warnings, fmt.Sprintf("auth.json is not valid JSON: %v", err))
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
				_ = json.Unmarshal(raw[k], &entry)
				typ := strings.TrimSpace(entry.Type)
				if typ == "" {
					typ = "configured"
				}
				st.Providers = append(st.Providers, ProviderSummary{
					Name: k,
					Type: typ,
				})
			}
		}
	}
	return st, nil
}

// Clear removes stored credential files from authDir and removes authDir if empty.
func Clear(authDir string) error {
	for _, name := range CredentialFiles {
		p := filepath.Join(authDir, name)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", name, err)
		}
	}
	_ = os.Remove(authDir) // succeeds only if empty
	return nil
}

// PackTarInMemory archives the credential files present in authDir into an in-memory tar stream.
// No temporary files are created on disk.
func PackTarInMemory(authDir string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	packed := 0

	for _, name := range CredentialFiles {
		p := filepath.Join(authDir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("stat %s: %w", name, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("credential file %s must be a regular file", name)
		}
		data, err := os.ReadFile(p)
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

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	if packed == 0 {
		return nil, fmt.Errorf("no overstand pi credentials found in %s (run `overstand auth set <provider>` or `overstand auth login`, or pass --no-auth)", authDir)
	}
	return buf.Bytes(), nil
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

// BuildGuestPiScript generates the POSIX sh script executed inside the guest over SSH.
// When InjectAuth is true:
//   - Verifies RunRoot (/run) is backed by tmpfs or ramfs (fail-closed otherwise)
//   - Extracts the tar stream from stdin into a private 0700 directory under RunRoot
//   - Registers an EXIT/INT/TERM/HUP trap to wipe the credentials directory immediately on exit
//   - Sets PI_CODING_AGENT_DIR to that tmpfs directory while keeping session logs on disk at SessionDir
func BuildGuestPiScript(opts GuestPiOptions) string {
	runRoot := strings.TrimSpace(opts.RunRoot)
	if runRoot == "" {
		runRoot = "/run"
	}
	sessionDir := strings.TrimSpace(opts.SessionDir)
	if sessionDir == "" {
		sessionDir = "/var/lib/overstand/pi-sessions"
	}
	workDir := strings.TrimSpace(opts.WorkDir)
	if workDir == "" {
		workDir = "/workspace"
	}
	piBin := strings.TrimSpace(opts.PiBin)
	if piBin == "" {
		piBin = "pi"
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
		b.WriteString("AUTH_DIR=\"$RUN_ROOT/overstand/pi-agent-$$\"\n")
		b.WriteString("mkdir -p \"$AUTH_DIR\"\n")
		b.WriteString("chmod 700 \"$AUTH_DIR\"\n")
		b.WriteString("trap 'rm -rf \"$AUTH_DIR\"' EXIT INT TERM HUP\n")
		b.WriteString("tar -m -xf - -C \"$AUTH_DIR\"\n")
		b.WriteString("export PI_CODING_AGENT_DIR=\"$AUTH_DIR\"\n")
	}

	b.WriteString("mkdir -p " + ShellQuote(sessionDir) + "\n")
	b.WriteString("if [ -d " + ShellQuote(workDir) + " ]; then cd " + ShellQuote(workDir) + "; fi\n")

	args := []string{
		ShellQuote(piBin),
		"--session-dir", ShellQuote(sessionDir),
	}
	if opts.Continue {
		args = append(args, "--continue")
	}
	if m := strings.TrimSpace(opts.Model); m != "" {
		args = append(args, "--model", ShellQuote(m))
	}
	args = append(args, "-p", ShellQuote(opts.Prompt), "</dev/null")
	b.WriteString(strings.Join(args, " ") + "\n")
	return b.String()
}
