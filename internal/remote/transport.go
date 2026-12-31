package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/sandbox"
	"github.com/bettermultiply/overstand/internal/sshconfig"
)

const (
	// DefaultSSHConnectTimeout is the default ConnectTimeout (seconds) for outer SSH connections.
	DefaultSSHConnectTimeout = 8

	sshServerAliveInterval = 15
	sshServerAliveCountMax = 3
	maxDiagnosticStderrCap = 8 * 1024
)

// ExecOptions configures a forwarded command execution over SSH.
type ExecOptions struct {
	Target Target
	Env    map[string]string
	Args   []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Batch  bool // pass -o BatchMode=yes for non-interactive probes
}

// SSHBinary returns the local SSH client executable (overrideable via OVERSTAND_SSH_BIN for tests).
func SSHBinary() string {
	if v := strings.TrimSpace(os.Getenv("OVERSTAND_SSH_BIN")); v != "" {
		return v
	}
	return "ssh"
}

// SSHConnectTimeout returns the outer SSH ConnectTimeout in seconds.
// Defaults to DefaultSSHConnectTimeout (8) and can be overridden with a positive
// integer via OVERSTAND_SSH_CONNECT_TIMEOUT; invalid values fall back to default.
func SSHConnectTimeout() int {
	raw := strings.TrimSpace(os.Getenv("OVERSTAND_SSH_CONNECT_TIMEOUT"))
	if raw == "" {
		return DefaultSSHConnectTimeout
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return DefaultSSHConnectTimeout
	}
	return n
}

// SSHTransportArgs returns common timeout and keepalive flags applied to all
// outer SSH connections to prevent OS-default TCP hangs, mid-test broken pipes,
// and zombie ControlMaster sockets.
func SSHTransportArgs() []string {
	return []string{
		"-o", fmt.Sprintf("ConnectTimeout=%d", SSHConnectTimeout()),
		"-o", fmt.Sprintf("ServerAliveInterval=%d", sshServerAliveInterval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", sshServerAliveCountMax),
		"-o", "TCPKeepAlive=yes",
	}
}

// SSHTargetArgs returns per-target SSH flags: optional `-p <port>` and, when the
// managed passwordless remote key exists locally, `-o IdentityFile=<path>`.
// IdentitiesOnly is intentionally NOT set so hosts not yet bootstrapped can still
// fall back smoothly to the user's default keys or ssh-agent.
func SSHTargetArgs(target Target) []string {
	var args []string
	if target.Port > 0 {
		args = append(args, "-p", strconv.Itoa(target.Port))
	}
	if keyPath := ManagedSSHKeyPath(); keyPath != "" {
		args = append(args, "-o", "IdentityFile="+keyPath)
	}
	return args
}

// sshMuxEnabled reports whether outer SSH ControlMaster multiplexing is enabled
// for client -> remote KVM host connections (enabled by default; disable with OVERSTAND_SSH_MUX=0).
// Inner `Host overstand *.overstand` connections remain ControlMaster=no to prevent
// cross-sandbox session bleeding.
func sshMuxEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("OVERSTAND_SSH_MUX")))
	switch v {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// sshMuxSocketPath returns a short Unix socket path (< 90 bytes) for outer SSH
// connection multiplexing to a specific remote KVM host.
func sshMuxSocketPath(hostKey string) (string, error) {
	baseDir := filepath.Join("/tmp", fmt.Sprintf("overstand-%d", os.Getuid()), "mux")
	if rt := strings.TrimSpace(os.Getenv("OVERSTAND_RUNTIME_DIR")); rt != "" {
		cand := filepath.Join(rt, "mux")
		if len(cand)+24 < 96 {
			baseDir = cand
		}
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(hostKey)))
	return filepath.Join(baseDir, hex.EncodeToString(sum[:])[:12]+".sock"), nil
}

// SSHMuxArgs returns OpenSSH ControlMaster flags for reusing outer connections to
// the remote KVM host so frequent agent `ssh overstand` calls avoid repeated handshakes.
func SSHMuxArgs(host string) []string {
	if !sshMuxEnabled() || strings.TrimSpace(host) == "" {
		return nil
	}
	sockPath, err := sshMuxSocketPath(host)
	if err != nil {
		return nil
	}
	return []string{
		"-o", "ControlMaster=auto",
		"-o", "ControlPersist=60s",
		"-o", "ControlPath=" + sockPath,
	}
}

// SSHMuxArgsForTarget returns ControlMaster flags keyed by host and optional port.
func SSHMuxArgsForTarget(target Target) []string {
	key := sshMuxHostKey(target)
	if key == "" {
		return nil
	}
	return SSHMuxArgs(key)
}

func sshMuxHostKey(target Target) string {
	key := strings.TrimSpace(target.Host)
	if key == "" {
		return ""
	}
	if target.Port > 0 {
		key = fmt.Sprintf("%s:%d", key, target.Port)
	}
	return key
}

// ClearSSHMuxSocket removes any existing outer OpenSSH ControlMaster socket for target.
// Used when recovering from a dropped VPN/network link so subsequent SSH connections
// do not stall on a zombie mux master waiting for ServerAlive timeout.
func ClearSSHMuxSocket(target Target) {
	key := sshMuxHostKey(target)
	if key == "" {
		return
	}
	sockPath, err := sshMuxSocketPath(key)
	if err != nil || sockPath == "" {
		return
	}
	_ = os.Remove(sockPath)
}

// SSHRsyncCommand formats the `-e` remote shell command passed to rsync, reusing
// outer SSH multiplexing when enabled.
func SSHRsyncCommand(host string) string {
	return SSHRsyncCommandForTarget(Target{Host: host})
}

// SSHRsyncCommandForTarget formats the `-e` remote shell command passed to rsync
// including optional `-p <port>`, managed IdentityFile, connect timeout/keepalives,
// and outer SSH multiplexing.
func SSHRsyncCommandForTarget(target Target) string {
	parts := []string{ShellQuote(SSHBinary())}
	for _, a := range SSHTargetArgs(target) {
		parts = append(parts, ShellQuote(a))
	}
	for _, a := range SSHTransportArgs() {
		parts = append(parts, ShellQuote(a))
	}
	for _, a := range SSHMuxArgsForTarget(target) {
		parts = append(parts, ShellQuote(a))
	}
	if len(parts) == 1 {
		return SSHBinary()
	}
	return strings.Join(parts, " ")
}

// ShellQuote safely wraps a string in POSIX single quotes.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// QuoteRemoteExecutable quotes a remote executable path while allowing a leading
// `~` or `~/` prefix to expand to `$HOME` on the remote host.
func QuoteRemoteExecutable(remoteBin string) string {
	bin := strings.TrimSpace(remoteBin)
	if bin == "" {
		bin = "overstand"
	}
	if bin == "~" {
		return `"$HOME"`
	}
	if strings.HasPrefix(bin, "~/") {
		return `"$HOME/"` + ShellQuote(strings.TrimPrefix(bin, "~/"))
	}
	return ShellQuote(bin)
}

// BuildRemoteCommand formats an env-prefixed remote overstand invocation suitable for `ssh -T`.
// It automatically appends `$HOME/.local/bin` and `/usr/local/bin` to `PATH` so non-login SSH
// sessions discover rootless `~/.local/bin/overstand` and `~/.local/bin/cloud-hypervisor` installs
// without requiring `--bin`.
func BuildRemoteCommand(remoteBin string, env map[string]string, args []string) string {
	parts := []string{"env"}
	hasCustomPath := false
	if len(env) > 0 {
		if v := strings.TrimSpace(env["PATH"]); v != "" {
			hasCustomPath = true
		}
	}
	if !hasCustomPath {
		parts = append(parts, `"PATH=$PATH:$HOME/.local/bin:/usr/local/bin"`)
	}
	if len(env) > 0 {
		keys := make([]string, 0, len(env))
		for k, v := range env {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, ShellQuote(k+"="+env[k]))
		}
	}
	parts = append(parts, QuoteRemoteExecutable(remoteBin))
	for _, a := range args {
		parts = append(parts, ShellQuote(a))
	}
	return strings.Join(parts, " ")
}

// NormalizeClientSession produces a cross-host-stable session identifier for OVERSTAND_SESSION.
//   - If the caller already has a native SessionKey (e.g. PI_SESSION_ID=..., OVERSTAND_SESSION=...),
//     use it directly (stripping a redundant OVERSTAND_SESSION= prefix so the remote side does not double-wrap).
//   - Otherwise derive a deterministic ancestor key from the closest non-transient local process anchor.
func NormalizeClientSession(sc sandbox.SessionContext, clientID string) string {
	if k := strings.TrimSpace(sc.SessionKey); k != "" {
		if strings.HasPrefix(k, "OVERSTAND_SESSION=") {
			return strings.TrimPrefix(k, "OVERSTAND_SESSION=")
		}
		return k
	}
	if anchor, ok := pickClientPrimaryAnchor(sc.Ancestors); ok {
		cid := strings.TrimSpace(clientID)
		if cid == "" {
			cid = "client"
		}
		return fmt.Sprintf("client:%s:%d:%d", cid, anchor.PID, anchor.StartTime)
	}
	return ""
}

func pickClientPrimaryAnchor(ancestors []sandbox.ProcessAnchor) (sandbox.ProcessAnchor, bool) {
	for _, a := range ancestors {
		if a.PID <= 1 {
			continue
		}
		if !isTransientComm(a.Comm) {
			return a, true
		}
	}
	for _, a := range ancestors {
		if a.PID > 1 {
			return a, true
		}
	}
	return sandbox.ProcessAnchor{}, false
}

func isTransientComm(comm string) bool {
	switch strings.ToLower(strings.TrimSpace(comm)) {
	case "sh", "bash", "dash", "zsh", "ash", "fish", "ksh", "ssh":
		return true
	default:
		return false
	}
}

// ForwardEnv builds the standard environment variables propagated to remote overstand commands.
func ForwardEnv(clientID string) map[string]string {
	env := make(map[string]string)
	if cid := strings.TrimSpace(clientID); cid != "" && sandbox.ValidateClientID(cid) == nil {
		env["OVERSTAND_CLIENT_ID"] = cid
	}
	if sess := NormalizeClientSession(sandbox.CurrentSessionContext(), clientID); sess != "" {
		env["OVERSTAND_SESSION"] = sess
	}
	if inst := strings.TrimSpace(os.Getenv("OVERSTAND_INSTANCE")); inst != "" {
		env["OVERSTAND_INSTANCE"] = inst
	}
	if img := strings.TrimSpace(os.Getenv("OVERSTAND_IMAGE")); img != "" {
		env["OVERSTAND_IMAGE"] = img
	}
	if tpl := strings.TrimSpace(os.Getenv("OVERSTAND_TEMPLATE")); tpl != "" {
		env["OVERSTAND_TEMPLATE"] = tpl
	}
	if idleStop := strings.TrimSpace(os.Getenv("OVERSTAND_IDLE_STOP")); idleStop != "" {
		env["OVERSTAND_IDLE_STOP"] = idleStop
	}
	if idleArch := strings.TrimSpace(os.Getenv("OVERSTAND_IDLE_ARCHIVE")); idleArch != "" {
		env["OVERSTAND_IDLE_ARCHIVE"] = idleArch
	}
	if bootTO := strings.TrimSpace(os.Getenv("OVERSTAND_BOOT_TIMEOUT")); bootTO != "" {
		env["OVERSTAND_BOOT_TIMEOUT"] = bootTO
	}
	return env
}

// EnsureLocalClientSSH guarantees the local Ed25519 keypair and `~/.ssh/config`
// `Host overstand *.overstand` stanza exist, returning the local public key line.
func EnsureLocalClientSSH(mgr *sandbox.Manager, overstandBin string) (string, error) {
	if err := mgr.EnsureSSHConfig(overstandBin); err != nil {
		return "", err
	}
	_, pubLine, err := sshconfig.EnsureKeypair(filepath.Join(mgr.StateRoot, "ssh"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(pubLine), nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if b.max > 0 {
		rem := b.max - b.buf.Len()
		if rem > 0 {
			if len(p) > rem {
				p = p[:rem]
			}
			_, _ = b.buf.Write(p)
		}
	}
	return origLen, nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

func shouldDiagnoseSSHFailure(runErr error, stderr string) bool {
	if runErr == nil {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 255 {
		return true
	}
	low := strings.ToLower(stderr)
	return strings.Contains(low, "connection refused") ||
		strings.Contains(low, "operation timed out") ||
		strings.Contains(low, "connection timed out") ||
		strings.Contains(low, "could not resolve hostname") ||
		strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "no route to host") ||
		strings.Contains(low, "host key verification failed") ||
		strings.Contains(low, "permission denied (") ||
		strings.Contains(low, "authentication failed")
}

func classifySSHFailure(stderr string) string {
	low := strings.ToLower(stderr)
	switch {
	case strings.Contains(low, "permission denied") || strings.Contains(low, "authentication failed"):
		return "auth failure"
	case strings.Contains(low, "operation timed out") || strings.Contains(low, "connection timed out"):
		return "connection timeout"
	case strings.Contains(low, "connection refused"):
		return "connection refused"
	case strings.Contains(low, "could not resolve hostname"):
		return "DNS resolution failure"
	case strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host"):
		return "network unreachable"
	case strings.Contains(low, "host key verification failed"):
		return "host key verification failed"
	case strings.Contains(low, "broken pipe") || strings.Contains(low, "connection closed by") || strings.Contains(low, "connection reset by peer"):
		return "connection dropped"
	default:
		return "transport failure"
	}
}

func formatTargetEndpoint(target Target) string {
	host := strings.TrimSpace(target.Host)
	if target.Port > 0 {
		return fmt.Sprintf("%s:%d", host, target.Port)
	}
	return host
}

func formatRemoteDoctorCmd(target Target) string {
	sel := strings.TrimSpace(target.Alias)
	if sel == "" {
		sel = strings.TrimSpace(target.Host)
	}
	if sel == "" {
		return "overstand remote doctor --json"
	}
	return fmt.Sprintf("overstand remote doctor -H %s --json", sel)
}

func formatSSHFailureHint(target Target, stderr string, runErr error) string {
	diagCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	endpoint := formatTargetEndpoint(target)
	cause := classifySSHFailure(stderr)
	diag := DiagnoseRemoteDoctorError(diagCtx, target, stderr, runErr)
	doctorCmd := formatRemoteDoctorCmd(target)
	prefix := ""
	if len(stderr) > 0 && !strings.HasSuffix(stderr, "\n") {
		prefix = "\n"
	}
	return fmt.Sprintf("%s[overstand] hint: remote SSH %s (%s): %s Diagnose with `%s`.\n", prefix, cause, endpoint, diag, doctorCmd)
}

func runCommand(ctx context.Context, opts ExecOptions, emitDiagnosticHint bool) error {
	if strings.TrimSpace(opts.Target.Host) == "" {
		return errors.New("remote host must not be empty")
	}
	remoteCmd := BuildRemoteCommand(opts.Target.RemoteBin, opts.Env, opts.Args)
	sshArgs := []string{"-T"}
	if opts.Stdin == nil {
		sshArgs = append(sshArgs, "-n")
	}
	sshArgs = append(sshArgs, SSHTargetArgs(opts.Target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	sshArgs = append(sshArgs, SSHMuxArgsForTarget(opts.Target)...)
	if opts.Batch {
		sshArgs = append(sshArgs, "-o", "BatchMode=yes")
	}
	sshArgs = append(sshArgs, opts.Target.Host, remoteCmd)

	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout

	var stderrTee *limitedBuffer
	if emitDiagnosticHint && opts.Stderr != nil {
		stderrTee = &limitedBuffer{max: maxDiagnosticStderrCap}
		cmd.Stderr = io.MultiWriter(opts.Stderr, stderrTee)
	} else {
		cmd.Stderr = opts.Stderr
	}

	err := cmd.Run()
	if err != nil && stderrTee != nil && !errors.Is(ctx.Err(), context.Canceled) {
		snippet := stderrTee.String()
		if shouldDiagnoseSSHFailure(err, snippet) {
			_, _ = io.WriteString(opts.Stderr, formatSSHFailureHint(opts.Target, snippet, err))
		}
	}
	return err
}

// RunCommand executes a remote overstand command over SSH streaming stdio directly.
func RunCommand(ctx context.Context, opts ExecOptions) error {
	return runCommand(ctx, opts, true)
}

// RunCommandCapture executes a remote overstand command and returns (stdout, stderr, err).
func RunCommandCapture(ctx context.Context, opts ExecOptions) ([]byte, []byte, error) {
	var stdout, stderr bytes.Buffer
	opts.Stdout = &stdout
	opts.Stderr = &stderr
	err := runCommand(ctx, opts, false)
	return stdout.Bytes(), stderr.Bytes(), err
}

// DialBridge connects local stdin/stdout to `overstand dial <args...>` on the remote KVM host.
func DialBridge(ctx context.Context, target Target, env map[string]string, dialArgs []string, stdin io.Reader, stdout, stderr io.Writer) error {
	args := append([]string{"dial"}, dialArgs...)
	return RunCommand(ctx, ExecOptions{
		Target: target,
		Env:    env,
		Args:   args,
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	})
}

// CleanClientState destroys only the sandboxes and workspace snapshot slots owned by
// target.ClientID on the remote KVM host, leaving remote binaries, base images,
// templates, and other clients' resources untouched.
func CleanClientState(ctx context.Context, target Target, dryRun bool) (*sandbox.ClientCleanReport, error) {
	cid := strings.TrimSpace(target.ClientID)
	if err := sandbox.ValidateClientID(cid); err != nil {
		return nil, fmt.Errorf("cannot clean remote client state without a valid local client_id: %w", err)
	}
	args := []string{"workspace", "clean-client", "--client-id", cid, "--json"}
	if dryRun {
		args = append(args, "--dry-run")
	}
	stdout, stderr, err := RunCommandCapture(ctx, ExecOptions{
		Target: target,
		Args:   args,
	})
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("remote client cleanup failed on %s: %s", target.Host, msg)
	}
	var report sandbox.ClientCleanReport
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &report); err != nil {
		return nil, fmt.Errorf("parse remote client cleanup report: %w (%s)", err, strings.TrimSpace(string(stdout)))
	}
	return &report, nil
}

// DoctorRemote checks local SSH client prerequisites and merges `overstand doctor --json`
// from the configured remote KVM host into a single DoctorReport.
func DoctorRemote(ctx context.Context, mgr *sandbox.Manager, target Target, template string) *sandbox.DoctorReport {
	report := &sandbox.DoctorReport{OK: true}
	add := func(c sandbox.CheckResult) {
		if c.Status == "fail" {
			report.OK = false
		}
		report.Checks = append(report.Checks, c)
	}

	sshBin := SSHBinary()
	if resolved, err := exec.LookPath(sshBin); err == nil {
		add(sandbox.CheckResult{
			ID:     "ssh",
			Name:   "OpenSSH client (local)",
			Status: "pass",
			Detail: resolved,
		})
	} else if info, statErr := os.Stat(sshBin); statErr == nil && !info.IsDir() {
		add(sandbox.CheckResult{
			ID:     "ssh",
			Name:   "OpenSSH client (local)",
			Status: "pass",
			Detail: sshBin,
		})
	} else {
		add(sandbox.CheckResult{
			ID:          "ssh",
			Name:        "OpenSSH client (local)",
			Status:      "fail",
			Detail:      fmt.Sprintf("%q not found in PATH", sshBin),
			Remediation: "Install openssh-client so overstand can reach the remote KVM host.",
		})
		return report
	}

	if _, err := EnsureLocalClientSSH(mgr, ""); err == nil {
		add(sandbox.CheckResult{
			ID:     "ssh-config",
			Name:   "SSH routing (local Host overstand)",
			Status: "pass",
			Detail: mgr.SSHConfigPath,
		})
	} else {
		add(sandbox.CheckResult{
			ID:          "ssh-config",
			Name:        "SSH routing (local Host overstand)",
			Status:      "warn",
			Detail:      err.Error(),
			Remediation: fmt.Sprintf("Check permissions on %s.", mgr.SSHConfigPath),
		})
	}

	rsyncBin := RsyncBinary()
	if resolved, err := exec.LookPath(rsyncBin); err == nil {
		add(sandbox.CheckResult{
			ID:     "rsync",
			Name:   "rsync (local workspace sync)",
			Status: "pass",
			Detail: resolved,
		})
	} else {
		add(sandbox.CheckResult{
			ID:          "rsync",
			Name:        "rsync (local workspace sync)",
			Status:      "warn",
			Detail:      fmt.Sprintf("%q not found in PATH (--work-dir none still works)", rsyncBin),
			Remediation: "Install rsync locally to enable one-way workspace snapshot sync to the remote server.",
		})
	}

	docArgs := []string{"doctor", "--json"}
	if strings.TrimSpace(template) != "" {
		docArgs = append(docArgs, "--template", strings.TrimSpace(template))
	}
	stdout, stderr, err := RunCommandCapture(ctx, ExecOptions{
		Target: target,
		Args:   docArgs,
		Batch:  true,
	})

	var remoteReport sandbox.DoctorReport
	parseErr := json.Unmarshal(bytes.TrimSpace(stdout), &remoteReport)
	if parseErr != nil {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" && err != nil {
			detail = err.Error()
		}
		if detail == "" {
			detail = parseErr.Error()
		}
		add(sandbox.CheckResult{
			ID:          "remote-host",
			Name:        fmt.Sprintf("Remote host (%s)", target.Host),
			Status:      "fail",
			Detail:      detail,
			Remediation: DiagnoseRemoteDoctorError(ctx, target, string(stderr), err),
		})
		return report
	}

	add(sandbox.CheckResult{
		ID:     "remote-host",
		Name:   fmt.Sprintf("Remote host (%s)", target.Host),
		Status: "pass",
		Detail: fmt.Sprintf("reachable (%s)", target.RemoteBin),
	})
	for _, c := range remoteReport.Checks {
		c.ID = "remote-" + c.ID
		c.Name = "[remote] " + c.Name
		add(c)
	}
	report.Templates = remoteReport.Templates
	return report
}

// FormatRemoteDoctorReport renders a remote DoctorReport with accurate remote
// next-step and re-run commands based on whether target is the default host.
func FormatRemoteDoctorReport(r *sandbox.DoctorReport, target Target, isDefaultHost bool) string {
	var b strings.Builder
	for _, c := range r.Checks {
		tag := "PASS"
		switch c.Status {
		case "warn":
			tag = "WARN"
		case "fail":
			tag = "FAIL"
		}
		fmt.Fprintf(&b, "[%s] %-32s %s\n", tag, c.Name, c.Detail)
		if c.Remediation != "" {
			fmt.Fprintf(&b, "       Fix: %s\n", c.Remediation)
		}
	}
	sel := strings.TrimSpace(target.Alias)
	if sel == "" {
		sel = strings.TrimSpace(target.Host)
	}
	if r.OK {
		if isDefaultHost {
			b.WriteString("\nAll prerequisites satisfied. Run `overstand up` to start a sandbox, then `ssh overstand`.\n")
		} else {
			fmt.Fprintf(&b, "\nAll prerequisites satisfied. Run `overstand up -R %s` (or `overstand remote use %s` then `overstand up`) to start a sandbox, then `ssh overstand`.\n", sel, sel)
		}
	} else {
		if isDefaultHost {
			b.WriteString("\nSome prerequisites are missing. Resolve the [FAIL] items above, then re-run `overstand doctor`.\n")
		} else {
			fmt.Fprintf(&b, "\nSome prerequisites are missing. Resolve the [FAIL] items above, then re-run `overstand remote doctor -H %s`.\n", sel)
		}
	}
	return b.String()
}
