package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bettermultiply/overstand/internal/dialrelay"
)

const (
	// RelayGoneExitCode is returned by remote `overstand dial --relay <id> --attach`
	// when the relay Unix socket no longer exists (expired or already closed).
	RelayGoneExitCode = 42
)

// DialRelayEnabled reports whether transparent resumable stream relay is enabled for
// remote `overstand dial` connections (enabled by default; disable with OVERSTAND_DIAL_RELAY=0).
func DialRelayEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("OVERSTAND_DIAL_RELAY")))
	switch v {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// DialRelayTTL returns the disconnect grace window for remote resumable dial relays.
// Defaults to dialrelay.DefaultDisconnectTTL (10m) and can be overridden with a valid
// positive Go duration via OVERSTAND_RELAY_TTL (e.g. "5m", "15m", "30m").
func DialRelayTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv("OVERSTAND_RELAY_TTL"))
	if raw == "" {
		return dialrelay.DefaultDisconnectTTL
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return dialrelay.DefaultDisconnectTTL
	}
	return d
}

func withGracefulHUPCancel(ctx context.Context) (context.Context, context.CancelFunc) {
	if signal.Ignored(syscall.SIGHUP) {
		return ctx, func() {}
	}
	return signal.NotifyContext(ctx, syscall.SIGHUP)
}

// DialBridgeResumable connects local stdin/stdout to `overstand dial` on the remote KVM host
// through a transparent resumable stream relay (`internal/dialrelay`), preserving the remote
// `host -> guest vsock` connection across outer SSH / VPN drops.
//
// When OVERSTAND_DIAL_RELAY=0 is set, or when the remote overstand binary is an older version
// that does not recognize `--relay`, DialBridgeResumable falls back cleanly to legacy DialBridge.
func DialBridgeResumable(ctx context.Context, target Target, env map[string]string, dialArgs []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if !DialRelayEnabled() {
		return DialBridge(ctx, target, env, dialArgs, stdin, stdout, stderr)
	}

	relayCtx, cancelHUP := withGracefulHUPCancel(ctx)
	defer cancelHUP()

	relayID, token, err := dialrelay.GenerateSessionCredentials()
	if err != nil {
		return DialBridge(ctx, target, env, dialArgs, stdin, stdout, stderr)
	}
	ttl := DialRelayTTL()

	client, err := dialrelay.NewClient(dialrelay.ClientConfig{
		Token:    token,
		RetryTTL: ttl,
		Connect: func(cctx context.Context, attempt int, resumed bool) (io.ReadWriteCloser, error) {
			var remoteArgs []string
			if !resumed {
				remoteArgs = append([]string{"dial", "--relay", relayID, "--relay-ttl", ttl.String()}, dialArgs...)
			} else {
				ClearSSHMuxSocket(target)
				remoteArgs = []string{"dial", "--relay", relayID, "--attach"}
			}
			return startRelaySSHTransport(cctx, target, env, remoteArgs, resumed, stderr)
		},
		OnStatus: func(msg string) {
			if stderr != nil {
				_, _ = io.WriteString(stderr, msg+"\n")
			}
		},
	})
	if err != nil {
		return err
	}

	err = client.Run(relayCtx, stdin, stdout)
	if errors.Is(err, dialrelay.ErrRelayUnsupported) {
		return DialBridge(ctx, target, env, dialArgs, stdin, stdout, stderr)
	}
	return err
}

func isUnsupportedRelayFlag(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "flag provided but not defined: -relay") ||
		strings.Contains(low, "unknown flag: --relay") ||
		strings.Contains(low, "unknown flag: -relay")
}

func isRelayGoneStderr(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "relay session") && strings.Contains(low, "not found")
}

// deferredStderr captures remote stderr while the initial relay handshake is pending.
// Once Flush() is called (after handshake succeeds or on a non-fallback error), all
// captured bytes are written to dst and subsequent writes stream directly to dst.
type deferredStderr struct {
	mu      sync.Mutex
	dst     io.Writer
	buf     *limitedBuffer
	flushed bool
}

func (d *deferredStderr) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.buf != nil {
		_, _ = d.buf.Write(p)
	}
	if d.flushed && d.dst != nil {
		_, _ = d.dst.Write(p)
	}
	return len(p), nil
}

func (d *deferredStderr) Flush() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.flushed {
		return
	}
	d.flushed = true
	if d.dst != nil && d.buf != nil {
		if s := d.buf.String(); s != "" {
			_, _ = io.WriteString(d.dst, s)
		}
	}
}

func (d *deferredStderr) String() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.buf == nil {
		return ""
	}
	return d.buf.String()
}

type sshPipeTransport struct {
	target     Target
	resumed    bool
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	stdout     io.ReadCloser
	stderrPipe io.ReadCloser
	stderrDone chan struct{}
	stderrDst  io.Writer
	stderrCap  *deferredStderr

	flushOnce sync.Once
	closeOnce sync.Once
	waitErr   error
}

func startRelaySSHTransport(ctx context.Context, target Target, env map[string]string, remoteArgs []string, resumed bool, stderr io.Writer) (*sshPipeTransport, error) {
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("remote host must not be empty")
	}

	remoteCmd := BuildRemoteCommand(target.RemoteBin, env, remoteArgs)
	sshArgs := []string{"-T"}
	sshArgs = append(sshArgs, SSHTargetArgs(target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	if resumed {
		// Reconnects bypass ControlMaster so a stale VPN-drop mux socket never blocks recovery.
		sshArgs = append(sshArgs, "-o", "ControlMaster=no", "-o", "ControlPath=none")
	} else {
		sshArgs = append(sshArgs, SSHMuxArgsForTarget(target)...)
	}
	sshArgs = append(sshArgs, target.Host, remoteCmd)

	// Do not bind cmd to exec.CommandContext(ctx): on SIGINT/SIGTERM/SIGHUP, dialrelay.Client
	// first writes a TypeClose frame and then calls Close(), allowing outer ssh to flush
	// TypeClose so the remote dial-relay releases its flock lease immediately instead of
	// waiting for DisconnectTTL.
	cmd := exec.Command(SSHBinary(), sshArgs...)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create ssh stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return nil, fmt.Errorf("create ssh stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		return nil, fmt.Errorf("create ssh stderr pipe: %w", err)
	}

	capDst := stderr
	if resumed {
		// Suppress repetitive reconnect stderr noise while still capturing it for classification.
		capDst = nil
	}
	stderrCap := &deferredStderr{
		dst: capDst,
		buf: &limitedBuffer{max: maxDiagnosticStderrCap},
	}

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		return nil, err
	}

	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(stderrCap, stderrPipe)
	}()

	return &sshPipeTransport{
		target:     target,
		resumed:    resumed,
		cmd:        cmd,
		stdin:      stdinPipe,
		stdout:     stdoutPipe,
		stderrPipe: stderrPipe,
		stderrDone: stderrDone,
		stderrDst:  stderr,
		stderrCap:  stderrCap,
	}, nil
}

func (t *sshPipeTransport) Read(p []byte) (int, error) {
	n, err := t.stdout.Read(p)
	if n > 0 && !t.resumed {
		// Remote produced relay bytes -> handshake is live; flush any wake notices on stderr.
		t.flushOnce.Do(func() {
			t.stderrCap.Flush()
		})
	}
	return n, err
}

func (t *sshPipeTransport) Write(p []byte) (int, error) {
	return t.stdin.Write(p)
}

func (t *sshPipeTransport) Close() error {
	t.closeOnce.Do(func() {
		_ = t.stdin.Close()
		_ = t.stdout.Close()

		// Wait briefly for stderr copier so normal exit captures full diagnostics,
		// without ever blocking forever if a ControlPersist grandchild inherited stderr.
		select {
		case <-t.stderrDone:
		case <-time.After(300 * time.Millisecond):
			_ = t.stderrPipe.Close()
		}

		done := make(chan error, 1)
		go func() {
			done <- t.cmd.Wait()
		}()

		select {
		case err := <-done:
			t.waitErr = err
		case <-time.After(1 * time.Second):
			if t.cmd.Process != nil {
				_ = t.cmd.Process.Kill()
			}
			t.waitErr = <-done
		}
		_ = t.stderrPipe.Close()
		select {
		case <-t.stderrDone:
		case <-time.After(200 * time.Millisecond):
		}
	})
	return nil
}

// ClassifyCloseError maps a failed handshake/connection error using the exited outer SSH
// process status and captured stderr.
func (t *sshPipeTransport) ClassifyCloseError(err error) error {
	snippet := ""
	if t.stderrCap != nil {
		snippet = t.stderrCap.String()
	}

	if !t.resumed && isUnsupportedRelayFlag(snippet) {
		return dialrelay.ErrRelayUnsupported
	}

	var exitErr *exec.ExitError
	hasExit := errors.As(t.waitErr, &exitErr)
	if t.resumed && (isRelayGoneStderr(snippet) || (hasExit && exitErr.ExitCode() == RelayGoneExitCode)) {
		return dialrelay.ErrRelayGone
	}

	if !t.resumed {
		// Real initial error (e.g. sandbox not found or SSH auth failure): flush captured stderr.
		t.flushOnce.Do(func() {
			t.stderrCap.Flush()
		})
		if t.waitErr != nil {
			if t.stderrDst != nil && shouldDiagnoseSSHFailure(t.waitErr, snippet) {
				_, _ = io.WriteString(t.stderrDst, formatSSHFailureHint(t.target, snippet, t.waitErr))
			}
			return t.waitErr
		}
	}
	return err
}
