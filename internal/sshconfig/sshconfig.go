package sshconfig

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// HostEntry describes a managed SSH config stanza for an overstand sandbox.
type HostEntry struct {
	Alias        string // Marker identity, e.g. "overstand"
	HostPattern  string // SSH Host pattern; defaults to "overstand *.overstand" when Alias == "overstand"
	User         string // default "root"
	IdentityFile string // path to generated ed25519 private key
	OverstandBin string // absolute path to overstand binary for ProxyCommand
	VsockPort    uint32 // default 2222
}

func beginMarker(alias string) string {
	return fmt.Sprintf("# BEGIN OVERSTAND MANAGED: %s", alias)
}

func endMarker(alias string) string {
	return fmt.Sprintf("# END OVERSTAND MANAGED: %s", alias)
}

// RenderBlock formats a deterministic SSH config block for the given sandbox.
func RenderBlock(e HostEntry) string {
	user := e.User
	if user == "" {
		user = "root"
	}
	port := e.VsockPort
	if port == 0 {
		port = 2222
	}
	pattern := strings.TrimSpace(e.HostPattern)
	if pattern == "" {
		if e.Alias == "overstand" {
			pattern = "overstand *.overstand"
		} else {
			pattern = e.Alias
		}
	}
	return fmt.Sprintf(`%s
Host %s
    User %s
    IdentityFile "%s"
    IdentitiesOnly yes
    ProxyCommand "%s" dial %%h --port %d
    ControlMaster no
    ControlPath none
    ServerAliveInterval 15
    ServerAliveCountMax 3
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR
%s`, beginMarker(e.Alias), pattern, user, e.IdentityFile, e.OverstandBin, port, endMarker(e.Alias))
}

// UpsertHost inserts or replaces the managed SSH config block for entry.Alias in configPath.
func UpsertHost(configPath string, entry HostEntry) error {
	if entry.Alias == "" {
		return fmt.Errorf("ssh host alias must not be empty")
	}
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	unlock := acquireDirLock(filepath.Join(dir, "."+filepath.Base(configPath)+".overstand.lock"), 5*time.Second)
	defer unlock()

	existing := ""
	if raw, err := os.ReadFile(configPath); err == nil {
		existing = string(raw)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", configPath, err)
	}

	cleaned := stripBlock(existing, entry.Alias)
	block := RenderBlock(entry)

	var out string
	if strings.TrimSpace(cleaned) == "" {
		out = block + "\n"
	} else {
		out = strings.TrimRight(cleaned, "\n") + "\n\n" + block + "\n"
	}
	if existing == out {
		return nil
	}

	return writeAtomic0600(configPath, []byte(out))
}

// RemoveHost removes the managed SSH config block for alias from configPath if present.
func RemoveHost(configPath, alias string) error {
	dir := filepath.Dir(configPath)
	unlock := acquireDirLock(filepath.Join(dir, "."+filepath.Base(configPath)+".overstand.lock"), 5*time.Second)
	defer unlock()

	raw, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read %s: %w", configPath, err)
	}

	cleaned := stripBlock(string(raw), alias)
	if strings.TrimSpace(cleaned) == "" {
		cleaned = ""
	} else {
		cleaned = strings.TrimRight(cleaned, "\n") + "\n"
	}
	if string(raw) == cleaned {
		return nil
	}
	return writeAtomic0600(configPath, []byte(cleaned))
}

func stripBlock(content, alias string) string {
	startTag := beginMarker(alias)
	endTag := endMarker(alias)

	lines := strings.Split(content, "\n")
	var kept []string
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == startTag {
			inBlock = true
			continue
		}
		if inBlock {
			if trimmed == endTag {
				inBlock = false
			}
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func writeAtomic0600(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".overstand-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp ssh config for %s: %w", path, err)
	}
	tmp := f.Name()
	_ = f.Chmod(0o600)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp ssh config %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp ssh config %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace ssh config %s: %w", path, err)
	}
	return nil
}

// acquireDirLock provides a portable cross-platform lock directory with stale-lock recovery.
func acquireDirLock(lockPath string, timeout time.Duration) func() {
	deadline := time.Now().Add(timeout)
	for {
		if err := os.Mkdir(lockPath, 0o700); err == nil {
			return func() { _ = os.Remove(lockPath) }
		}
		if info, err := os.Stat(lockPath); err == nil && time.Since(info.ModTime()) > timeout {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return func() {}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// EnsureKeypair ensures an Ed25519 SSH keypair exists in sshDir and returns
// (privateKeyPath, publicKeyAuthorizedLine, error). It is safe for concurrent callers.
func EnsureKeypair(sshDir string) (string, string, error) {
	return EnsureKeypairWithComment(sshDir, "overstand")
}

// EnsureKeypairWithComment ensures an Ed25519 SSH keypair exists in sshDir using
// the given SSH public key comment when generating a new keypair.
func EnsureKeypairWithComment(sshDir, comment string) (string, string, error) {
	if strings.TrimSpace(comment) == "" {
		comment = "overstand"
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create ssh key dir %s: %w", sshDir, err)
	}

	privPath := filepath.Join(sshDir, "id_ed25519")
	pubPath := privPath + ".pub"

	readExisting := func() (string, bool) {
		if _, err := os.Stat(privPath); err == nil {
			if pubRaw, err := os.ReadFile(pubPath); err == nil {
				if pubLine := strings.TrimSpace(string(pubRaw)); pubLine != "" {
					return pubLine, true
				}
			}
		}
		return "", false
	}

	if pubLine, ok := readExisting(); ok {
		return privPath, pubLine, nil
	}

	unlock := acquireDirLock(filepath.Join(sshDir, ".keygen.lock"), 10*time.Second)
	defer unlock()

	if pubLine, ok := readExisting(); ok {
		return privPath, pubLine, nil
	}

	tmpDir, err := os.MkdirTemp(sshDir, ".keygen-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp keygen dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpPriv := filepath.Join(tmpDir, "id_ed25519")
	tmpPub := tmpPriv + ".pub"

	cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", strings.TrimSpace(comment), "-f", tmpPriv)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("ssh-keygen failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(tmpPriv, 0o600)

	// Publish pubPath strictly BEFORE privPath so lock-free fast-path readers
	// that observe privPath are guaranteed pubPath is already committed.
	if err := os.Rename(tmpPub, pubPath); err != nil {
		return "", "", fmt.Errorf("commit generated public key %s: %w", pubPath, err)
	}
	if err := os.Rename(tmpPriv, privPath); err != nil {
		return "", "", fmt.Errorf("commit generated private key %s: %w", privPath, err)
	}

	pubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		return "", "", fmt.Errorf("read generated public key %s: %w", pubPath, err)
	}
	return privPath, strings.TrimSpace(string(pubRaw)), nil
}
