package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const opensshKeyV1Magic = "openssh-key-v1\x00"

// IsEncryptedPrivateKeyFile reports whether path appears to be a passphrase-protected
// SSH private key (OpenSSH v1 format with ciphername != "none", or legacy PEM ENCRYPTED).
func IsEncryptedPrivateKeyFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	raw, err := os.ReadFile(ExpandTildePath(path))
	if err != nil || len(raw) == 0 {
		return false
	}
	return isEncryptedPrivateKeyBytes(raw)
}

func isEncryptedPrivateKeyBytes(raw []byte) bool {
	text := string(raw)
	if strings.Contains(text, "-----BEGIN ENCRYPTED PRIVATE KEY-----") ||
		strings.Contains(text, "Proc-Type: 4,ENCRYPTED") {
		return true
	}

	const begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
	const end = "-----END OPENSSH PRIVATE KEY-----"
	startIdx := strings.Index(text, begin)
	if startIdx < 0 {
		return false
	}
	body := text[startIdx+len(begin):]
	endIdx := strings.Index(body, end)
	if endIdx < 0 {
		return false
	}
	b64 := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(body[:endIdx])
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return false
	}
	if !bytes.HasPrefix(decoded, []byte(opensshKeyV1Magic)) {
		return false
	}
	rest := decoded[len(opensshKeyV1Magic):]
	if len(rest) < 4 {
		return false
	}
	cipherLen := binary.BigEndian.Uint32(rest[:4])
	rest = rest[4:]
	if uint64(len(rest)) < uint64(cipherLen) {
		return false
	}
	cipherName := string(rest[:cipherLen])
	return cipherName != "none"
}

// ResolveSSHIdentityFiles invokes `ssh -G` to inspect the effective identityfile list
// configured for target.
func ResolveSSHIdentityFiles(ctx context.Context, target Target) []string {
	if strings.TrimSpace(target.Host) == "" {
		return nil
	}
	args := []string{"-G"}
	if target.Port > 0 {
		args = append(args, "-p", strconv.Itoa(target.Port))
	}
	args = append(args, target.Host)
	cmd := exec.CommandContext(ctx, SSHBinary(), args...)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var files []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(trimmed), "identityfile ") {
			continue
		}
		p := strings.TrimSpace(trimmed[len("identityfile "):])
		if p == "" {
			continue
		}
		expanded := ExpandTildePath(p)
		if !seen[expanded] {
			seen[expanded] = true
			files = append(files, expanded)
		}
	}
	return files
}

func formatRemoveHint(target Target) string {
	if a := strings.TrimSpace(target.Alias); a != "" {
		return fmt.Sprintf("overstand remote rm %s", a)
	}
	return fmt.Sprintf("overstand remote rm %s", target.Host)
}

func formatBootstrapCmd(target Target, keyHint string) string {
	alias := strings.TrimSpace(target.Alias)
	if alias == "" {
		alias = "<alias>"
	}
	cmd := fmt.Sprintf("overstand remote set %s %s", alias, target.Host)
	if target.Port > 0 {
		cmd += fmt.Sprintf(" -p %d", target.Port)
	}
	if keyHint != "" {
		cmd += fmt.Sprintf(" -i %s", keyHint)
	}
	return cmd
}

// DiagnoseRemoteDoctorError maps SSH / remote doctor failure stderr and exit status
// into precise, actionable remediation text for humans and AI agents.
func DiagnoseRemoteDoctorError(ctx context.Context, target Target, stderr string, runErr error) string {
	low := strings.ToLower(stderr)
	rmHint := formatRemoveHint(target)

	var exitCode int
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		exitCode = exitErr.ExitCode()
	}

	// 1. Authentication failure / passphrase-protected key not unlocked or bootstrapped.
	if strings.Contains(low, "permission denied") {
		for _, idFile := range ResolveSSHIdentityFiles(ctx, target) {
			if IsEncryptedPrivateKeyFile(idFile) {
				bootCmd := formatBootstrapCmd(target, idFile)
				return fmt.Sprintf(
					"Detected passphrase-protected SSH private key (%s). Run `%s` once in your terminal to bootstrap a dedicated passwordless overstand key (or run `ssh-add %s`). AI agents: ask the user to run this command in their terminal; never ask for the SSH passphrase. To remove this host, run `%s`.",
					idFile, bootCmd, idFile, rmHint,
				)
			}
		}
		bootCmd := formatBootstrapCmd(target, "<private-key-path>")
		return fmt.Sprintf(
			"SSH authentication failed for %s. Run `%s` once in your terminal to bootstrap a dedicated passwordless overstand key (or verify `~/.ssh/authorized_keys` / `ssh-add`). AI agents: ask the user to run this command in their terminal; never ask for the SSH passphrase. To remove this host, run `%s`.",
			target.Host, bootCmd, rmHint,
		)
	}

	// 2. Network / DNS / port connectivity failure.
	if strings.Contains(low, "connection refused") ||
		strings.Contains(low, "operation timed out") ||
		strings.Contains(low, "connection timed out") ||
		strings.Contains(low, "could not resolve hostname") ||
		strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "no route to host") {
		return fmt.Sprintf(
			"Could not reach %s over SSH. Check the hostname, SSH port (`-p`), firewall rules, or VPN/Tailscale connectivity, or remove with `%s`.",
			target.Host, rmHint,
		)
	}

	// 3. SSH succeeded but remote `overstand` binary is missing.
	if exitCode == 127 ||
		strings.Contains(low, "command not found") ||
		strings.Contains(low, "no such file or directory") {
		return fmt.Sprintf(
			"SSH connected to %s, but `overstand` was not found (%s). Install `overstand` into `/usr/local/bin` or `~/.local/bin` on %s (or set `--bin <path>`), or remove with `%s`.",
			target.Host, target.RemoteBin, target.Host, rmHint,
		)
	}

	return fmt.Sprintf(
		"Failed to reach or invoke `overstand` on %s. Verify SSH connectivity and that `overstand` is installed (`/usr/local/bin` or `~/.local/bin`), or remove with `%s`.",
		target.Host, rmHint,
	)
}
