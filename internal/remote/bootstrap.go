package remote

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bettermultiply/overstand/internal/sshconfig"
)

// ManagedSSHDir returns the directory holding overstand's dedicated remote client SSH keypair,
// colocated with config.json (default ~/.config/overstand/ssh) so OVERSTAND_CONFIG isolates tests.
func ManagedSSHDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "ssh")
}

// ManagedPrivateKeyPath returns the path to the managed remote Ed25519 private key.
func ManagedPrivateKeyPath(configPath string) string {
	return filepath.Join(ManagedSSHDir(configPath), "id_ed25519")
}

// ManagedPublicKeyPath returns the path to the managed remote Ed25519 public key.
func ManagedPublicKeyPath(configPath string) string {
	return ManagedPrivateKeyPath(configPath) + ".pub"
}

// ManagedSSHKeyPath resolves DefaultConfigPath and returns the managed private key path
// if it exists on disk, or "" otherwise.
func ManagedSSHKeyPath() string {
	cfgPath, err := DefaultConfigPath()
	if err != nil {
		return ""
	}
	priv := ManagedPrivateKeyPath(cfgPath)
	if info, err := os.Stat(priv); err == nil && !info.IsDir() {
		return priv
	}
	return ""
}

// ExpandTildePath expands a leading "~/" or "~" to the current user's home directory.
func ExpandTildePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return trimmed
	}
	if strings.HasPrefix(trimmed, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

// EnsureManagedKeypair creates (if missing) the dedicated passwordless Ed25519 keypair
// under ManagedSSHDir(configPath), tagged with comment "overstand-client:<clientID>".
func EnsureManagedKeypair(configPath, clientID string) (privPath, pubLine string, err error) {
	comment := "overstand-client"
	if cid := strings.TrimSpace(clientID); cid != "" {
		comment = "overstand-client:" + cid
	}
	return sshconfig.EnsureKeypairWithComment(ManagedSSHDir(configPath), comment)
}

func buildInstallAuthorizedKeyCmd(pubLine string) string {
	pub := strings.TrimSpace(pubLine)
	q := ShellQuote(pub)
	return "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF " + q + " ~/.ssh/authorized_keys || printf '%s\\n' " + q + " >> ~/.ssh/authorized_keys)"
}

func buildRemoveAuthorizedKeyCmd(pubLine, clientID string) string {
	pub := strings.TrimSpace(pubLine)
	marker := ""
	if cid := strings.TrimSpace(clientID); cid != "" {
		marker = "overstand-client:" + cid
	}
	return fmt.Sprintf(
		`if [ -f ~/.ssh/authorized_keys ]; then tmp=$(mktemp ~/.ssh/authorized_keys.overstand.XXXXXX) && awk -v k=%s -v m=%s '{ if ($0 == k) next; if (m != "" && $NF == m) next; print }' ~/.ssh/authorized_keys > "$tmp" && chmod 600 "$tmp" && mv "$tmp" ~/.ssh/authorized_keys; fi`,
		ShellQuote(pub),
		ShellQuote(marker),
	)
}

// ProbeSSHAuth tests whether target is reachable using non-interactive BatchMode=yes.
// Returns (true, "") on success or (false, stderr) on failure.
func ProbeSSHAuth(ctx context.Context, target Target) (bool, string) {
	sshArgs := []string{"-T", "-n"}
	sshArgs = append(sshArgs, SSHTargetArgs(target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	sshArgs = append(sshArgs, "-o", "BatchMode=yes", target.Host, "true")
	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return false, msg
	}
	return true, ""
}

// BootstrapManagedKey opens an interactive SSH session (without BatchMode=yes, binding
// os.Stdin/os.Stdout/os.Stderr so OpenSSH prompts natively in the user's terminal for any
// passphrase or password) and idempotently appends pubLine to remote ~/.ssh/authorized_keys.
// bootstrapKeyPath is used only for this invocation and is never persisted.
func BootstrapManagedKey(ctx context.Context, target Target, bootstrapKeyPath, pubLine string) error {
	if strings.TrimSpace(target.Host) == "" {
		return fmt.Errorf("remote host must not be empty")
	}
	if strings.TrimSpace(pubLine) == "" {
		return fmt.Errorf("managed public key must not be empty")
	}
	sshArgs := []string{"-T"}
	if target.Port > 0 {
		sshArgs = append(sshArgs, "-p", strconv.Itoa(target.Port))
	}
	if key := ExpandTildePath(bootstrapKeyPath); key != "" {
		sshArgs = append(sshArgs, "-i", key)
	}
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	remoteCmd := buildInstallAuthorizedKeyCmd(pubLine)
	sshArgs = append(sshArgs, target.Host, remoteCmd)

	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bootstrap SSH key on %s failed: %w", target.Host, err)
	}
	return nil
}

// RemoveManagedKeyFromRemote best-effort removes this client's managed public key line
// (exact key match or trailing "overstand-client:<clientID>" marker) from remote
// ~/.ssh/authorized_keys without touching any other user keys.
func RemoveManagedKeyFromRemote(ctx context.Context, configPath string, target Target) error {
	pubRaw, err := os.ReadFile(ManagedPublicKeyPath(configPath))
	pubLine := ""
	if err == nil {
		pubLine = strings.TrimSpace(string(pubRaw))
	}
	if pubLine == "" && strings.TrimSpace(target.ClientID) == "" {
		return nil
	}
	sshArgs := []string{"-T", "-n"}
	sshArgs = append(sshArgs, SSHTargetArgs(target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	sshArgs = append(sshArgs, "-o", "BatchMode=yes", target.Host, buildRemoveAuthorizedKeyCmd(pubLine, target.ClientID))
	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("remove managed public key from %s: %s", target.Host, msg)
	}
	return nil
}
