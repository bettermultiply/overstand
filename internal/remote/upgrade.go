package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// UpgradeReport summarizes an atomic remote binary upgrade.
type UpgradeReport struct {
	Host          string `json:"host"`
	RemotePath    string `json:"remote_path"`
	BeforeVersion string `json:"before_version,omitempty"`
	AfterVersion  string `json:"after_version,omitempty"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
}

func normalizeRemoteOS(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "linux":
		return "linux"
	case "darwin":
		return "darwin"
	case "freebsd":
		return "freebsd"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func normalizeRemoteArch(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "arm":
		return "arm"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func runRawSSHCapture(ctx context.Context, target Target, remoteCmd string) ([]byte, []byte, error) {
	sshArgs := []string{"-T", "-n"}
	sshArgs = append(sshArgs, SSHTargetArgs(target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	sshArgs = append(sshArgs, SSHMuxArgsForTarget(target)...)
	sshArgs = append(sshArgs, target.Host, remoteCmd)
	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func isCharDeviceStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// UpgradeRemote atomically replaces the remote `overstand` binary with localExePath
// over SSH (avoiding ETXTBSY when background `gc --watch` is running).
// If localGOOS or localGOARCH is empty, runtime.GOOS / runtime.GOARCH are used.
func UpgradeRemote(ctx context.Context, target Target, localExePath, localGOOS, localGOARCH string) (*UpgradeReport, error) {
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("remote host must not be empty")
	}
	if strings.TrimSpace(localGOOS) == "" {
		localGOOS = runtime.GOOS
	}
	if strings.TrimSpace(localGOARCH) == "" {
		localGOARCH = runtime.GOARCH
	}
	if strings.TrimSpace(localExePath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate current overstand binary: %w", err)
		}
		localExePath = exe
	}
	info, err := os.Stat(localExePath)
	if err != nil {
		return nil, fmt.Errorf("stat local overstand binary %q: %w", localExePath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("local overstand path %q is a directory", localExePath)
	}

	// 1. Probe remote OS/arch, installed binary path, and current version.
	remoteBinExpr := QuoteRemoteExecutable(target.RemoteBin)
	probeScript := fmt.Sprintf(
		`PATH="$PATH:$HOME/.local/bin:/usr/local/bin"; export PATH; echo "UNAME=$(uname -s) $(uname -m)"; bin=%s; case "$bin" in */*) dest="$bin" ;; *) dest=$(command -v "$bin" 2>/dev/null || echo "$HOME/.local/bin/$bin") ;; esac; echo "DEST=$dest"; if [ -x "$dest" ]; then ver=$("$dest" version 2>/dev/null || true); echo "VER=$ver"; fi`,
		remoteBinExpr,
	)
	probeOut, probeErr, err := runRawSSHCapture(ctx, target, "sh -c "+ShellQuote(probeScript))
	if err != nil {
		msg := strings.TrimSpace(string(probeErr))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("probe remote host %s failed: %s", target.Host, msg)
	}

	var rOS, rArch, destPath, beforeVer string
	for _, line := range strings.Split(string(probeOut), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "UNAME="):
			fields := strings.Fields(strings.TrimPrefix(line, "UNAME="))
			if len(fields) >= 2 {
				rOS = normalizeRemoteOS(fields[0])
				rArch = normalizeRemoteArch(fields[1])
			}
		case strings.HasPrefix(line, "DEST="):
			destPath = strings.TrimSpace(strings.TrimPrefix(line, "DEST="))
		case strings.HasPrefix(line, "VER="):
			beforeVer = strings.TrimSpace(strings.TrimPrefix(line, "VER="))
		}
	}
	if rOS == "" || rArch == "" {
		return nil, fmt.Errorf("could not determine remote OS/arch on %s (output: %q)", target.Host, strings.TrimSpace(string(probeOut)))
	}
	if rOS != localGOOS || rArch != localGOARCH {
		return nil, fmt.Errorf(
			"refusing to upgrade %s: local binary is %s/%s but remote host is %s/%s",
			target.Host, localGOOS, localGOARCH, rOS, rArch,
		)
	}
	destExpr := ShellQuote(destPath)
	if destPath == "" {
		destExpr = `"$HOME/.local/bin/overstand"`
	} else if strings.HasPrefix(destPath, "~/") {
		destExpr = `"$HOME/"` + ShellQuote(strings.TrimPrefix(destPath, "~/"))
	}

	// 2. Stream local executable into temp file, chmod 0755, and atomically replace target.
	// If the destination requires interactive sudo (e.g. /usr/local/bin/overstand without NOPASSWD),
	// leave the staged temp file path in NEED_SUDO_TMP=... so step 3 can invoke `ssh -t sudo install`.
	f, err := os.Open(localExePath)
	if err != nil {
		return nil, fmt.Errorf("open local overstand binary %q: %w", localExePath, err)
	}
	defer f.Close()

	installScript := fmt.Sprintf(
		`set -e; dest=%s; dir=$(dirname "$dest"); if [ ! -d "$dir" ]; then mkdir -p "$dir" 2>/dev/null || true; fi; if [ -w "$dir" ]; then tmp=$(mktemp "$dir/.overstand.upgrade.XXXXXX"); else tmp=$(mktemp "/tmp/overstand.upgrade.XXXXXX"); fi; cleanup=1; trap 'if [ "$cleanup" = "1" ]; then rm -f "$tmp"; fi' EXIT; cat > "$tmp"; chmod 0755 "$tmp"; if [ -w "$dir" ] && mv -f "$tmp" "$dest" 2>/dev/null; then :; elif command -v sudo >/dev/null 2>&1 && sudo -n install -m 0755 "$tmp" "$dest" 2>/dev/null; then rm -f "$tmp"; else cleanup=0; echo "NEED_SUDO_TMP=$tmp"; echo "DEST_RESOLVED=$dest"; exit 0; fi; ver=$("$dest" version 2>/dev/null || true); echo "DEST_RESOLVED=$dest"; echo "AFTER_VER=$ver"`,
		destExpr,
	)

	sshArgs := []string{"-T"}
	sshArgs = append(sshArgs, SSHTargetArgs(target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	sshArgs = append(sshArgs, SSHMuxArgsForTarget(target)...)
	sshArgs = append(sshArgs, target.Host, "sh -c "+ShellQuote(installScript))

	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	cmd.Stdin = f
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("atomic upgrade on %s failed: %s", target.Host, msg)
	}

	var afterVer, needSudoTmp string
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "AFTER_VER="):
			afterVer = strings.TrimSpace(strings.TrimPrefix(line, "AFTER_VER="))
		case strings.HasPrefix(line, "NEED_SUDO_TMP="):
			needSudoTmp = strings.TrimSpace(strings.TrimPrefix(line, "NEED_SUDO_TMP="))
		case strings.HasPrefix(line, "DEST_RESOLVED="):
			if resolved := strings.TrimSpace(strings.TrimPrefix(line, "DEST_RESOLVED=")); resolved != "" {
				destPath = resolved
			}
		}
	}

	// 3. If destination required elevated privileges (e.g. /usr/local/bin/overstand),
	// run interactive `ssh -t ... sudo install` when attached to a user terminal, or clean up and fail closed.
	if needSudoTmp != "" {
		cleanupCmd := "rm -f " + ShellQuote(needSudoTmp)
		if !isCharDeviceStdin() {
			_, _, _ = runRawSSHCapture(ctx, target, cleanupCmd)
			return nil, fmt.Errorf(
				"no write permission to %s on %s (run `overstand remote upgrade` in an interactive terminal to authorize sudo, or install to ~/.local/bin/overstand)",
				destPath, target.Host,
			)
		}
		sudoScript := fmt.Sprintf(
			`trap 'rm -f %s' EXIT; sudo install -m 0755 %s %s`,
			ShellQuote(needSudoTmp), ShellQuote(needSudoTmp), ShellQuote(destPath),
		)
		ttyArgs := []string{"-t"}
		ttyArgs = append(ttyArgs, SSHTargetArgs(target)...)
		ttyArgs = append(ttyArgs, SSHTransportArgs()...)
		ttyArgs = append(ttyArgs, SSHMuxArgsForTarget(target)...)
		ttyArgs = append(ttyArgs, target.Host, "sh -c "+ShellQuote(sudoScript))
		ttyCmd := exec.CommandContext(ctx, SSHBinary(), ttyArgs...)
		ttyCmd.Stdin = os.Stdin
		ttyCmd.Stdout = os.Stdout
		ttyCmd.Stderr = os.Stderr
		if err := ttyCmd.Run(); err != nil {
			_, _, _ = runRawSSHCapture(ctx, target, cleanupCmd)
			return nil, fmt.Errorf("sudo install to %s on %s failed: %w", destPath, target.Host, err)
		}
		verOut, _, verErr := runRawSSHCapture(ctx, target, ShellQuote(destPath)+" version 2>/dev/null || true")
		if verErr == nil {
			afterVer = strings.TrimSpace(string(verOut))
		}
	}

	return &UpgradeReport{
		Host:          target.Host,
		RemotePath:    destPath,
		BeforeVersion: beforeVer,
		AfterVersion:  afterVer,
		OS:            rOS,
		Arch:          rArch,
	}, nil
}
