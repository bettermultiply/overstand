package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bettermultiply/overstand/internal/dialrelay"
	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
	"github.com/bettermultiply/overstand/internal/vsock"
)

var validRelayIDRe = regexp.MustCompile(`^[a-fA-F0-9]{12,64}$`)

func validateRelayID(id string) error {
	if !validRelayIDRe.MatchString(strings.TrimSpace(id)) {
		return fmt.Errorf("invalid relay session id %q", id)
	}
	return nil
}

func relaySocketPath(mgr *sandbox.Manager, relayID string) (string, error) {
	if err := validateRelayID(relayID); err != nil {
		return "", err
	}
	baseDir := filepath.Join(mgr.SocketRoot, "relays")
	cand := filepath.Join(baseDir, relayID+".sock")
	// Keep Unix domain socket path comfortably below Linux UNIX_PATH_MAX (108 bytes).
	if len(cand) >= 96 {
		baseDir = filepath.Join("/tmp", fmt.Sprintf("overstand-%d", os.Getuid()), "relays")
		cand = filepath.Join(baseDir, relayID+".sock")
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return "", fmt.Errorf("create relay socket dir %s: %w", baseDir, err)
	}
	return cand, nil
}

// attachDialRelay connects stdio of a reconnecting outer SSH invocation directly to an
// existing detached `overstand dial-relay` Unix socket.
func attachDialRelay(ctx context.Context, mgr *sandbox.Manager, relayID string) error {
	sockPath, err := relaySocketPath(mgr, relayID)
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", sockPath)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay session %q not found (%v)\n", relayID, err)
		os.Exit(remote.RelayGoneExitCode)
	}
	defer conn.Close()
	return bridgeRelayStdio(os.Stdin, os.Stdout, conn)
}

// bridgeRelayStdio pumps framed OSR1 bytes between outer SSH stdio and a local dial-relay
// Unix socket. Unlike raw vsock.ProxyStdio, inner SSH half-close is carried inside framed
// TypeEOF packets, so EOF on outer stdin always means the outer SSH hop dropped: close the
// local Unix socket immediately so the attach helper exits without lingering.
func bridgeRelayStdio(stdin *os.File, stdout *os.File, conn net.Conn) error {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(conn, stdin)
		_ = conn.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(stdout, conn)
		_ = conn.Close()
		done <- struct{}{}
	}()
	<-done
	return nil
}

// startAndBridgeDialRelay spawns a detached `overstand dial-relay` process holding the
// live guest vsock connection and flock session lease, verifies startup over a status pipe,
// and bridges the initial outer SSH stdio across an inherited Unix socketpair.
func startAndBridgeDialRelay(ctx context.Context, mgr *sandbox.Manager, st *sandbox.InstanceState, port uint32, ttl time.Duration, noLease bool, relayID string) error {
	if err := validateRelayID(relayID); err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = dialrelay.DefaultDisconnectTTL
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve overstand executable: %w", err)
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return fmt.Errorf("create relay socketpair: %w", err)
	}
	parentSockFile := os.NewFile(uintptr(fds[0]), "relay-parent")
	childSockFile := os.NewFile(uintptr(fds[1]), "relay-child")
	defer parentSockFile.Close()

	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = childSockFile.Close()
		return fmt.Errorf("create relay status pipe: %w", err)
	}
	defer readyR.Close()

	relayArgs := []string{
		"dial-relay",
		"--id", relayID,
		"--instance", st.Name,
		"--port", strconv.FormatUint(uint64(port), 10),
		"--ttl", ttl.String(),
	}
	if noLease {
		relayArgs = append(relayArgs, "--no-lease")
	}

	cmd := exec.Command(exe, relayArgs...)
	// Never inherit outer SSH's stdio pipes into the detached relay process.
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.ExtraFiles = []*os.File{childSockFile, readyW}
	cmd.Env = append(
		os.Environ(),
		"OVERSTAND_HOME="+mgr.StateRoot,
		"OVERSTAND_RUNTIME_DIR="+mgr.SocketRoot,
		"OVERSTAND_SSH_CONFIG="+mgr.SSHConfigPath,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	startErr := cmd.Start()
	// Close parent copies of child-only FDs immediately so EOF propagates cleanly.
	_ = childSockFile.Close()
	_ = readyW.Close()
	if startErr != nil {
		return fmt.Errorf("start dial-relay helper: %w", startErr)
	}
	_ = cmd.Process.Release()

	// Wait for the detached relay to acquire its lease, dial vsock, and bind its Unix socket.
	statusCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		r := bufio.NewReader(readyR)
		line, rErr := r.ReadString('\n')
		if rErr != nil && line == "" {
			errCh <- rErr
			return
		}
		statusCh <- strings.TrimSpace(line)
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case rErr := <-errCh:
		return fmt.Errorf("dial-relay exited before becoming ready: %w", rErr)
	case status := <-statusCh:
		if status != "OK" {
			msg := strings.TrimPrefix(status, "ERR: ")
			if msg == "" {
				msg = status
			}
			return errors.New(msg)
		}
	case <-time.After(15 * time.Second):
		return errors.New("timed out waiting for dial-relay startup")
	}

	parentConn, err := net.FileConn(parentSockFile)
	if err != nil {
		return fmt.Errorf("wrap relay socketpair: %w", err)
	}
	defer parentConn.Close()

	return bridgeRelayStdio(os.Stdin, os.Stdout, parentConn)
}

// runDialRelay is an internal detached helper spawned by `overstand dial --relay <id>`.
// It holds the sandbox's local `ch.vsock` connection and flock session lease across outer
// SSH disconnections, serving reconnection attachments on a private 0600 Unix socket.
func runDialRelay(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dial-relay", flag.ContinueOnError)
	relayID := fs.String("id", "", "Relay session ID")
	instance := fs.String("instance", "", "Sandbox instance name")
	port := fs.Uint("port", uint(vsock.DefaultSSHVsockPort), "Target guest AF_VSOCK port")
	ttl := fs.Duration("ttl", dialrelay.DefaultDisconnectTTL, "Disconnect grace TTL before exiting")
	noLease := fs.Bool("no-lease", false, "Do not hold sandbox flock session lease")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"--no-lease": true, "-no-lease": true})); err != nil {
		return err
	}

	// ExtraFiles[0] -> FD 3 (initial socketpair), ExtraFiles[1] -> FD 4 (startup status pipe).
	initialFile := os.NewFile(3, "relay-init")
	readyFile := os.NewFile(4, "relay-ready")
	reportReady := func(err error) {
		if readyFile == nil {
			return
		}
		if err != nil {
			_, _ = fmt.Fprintf(readyFile, "ERR: %s\n", strings.ReplaceAll(err.Error(), "\n", " "))
		} else {
			_, _ = fmt.Fprintln(readyFile, "OK")
		}
		_ = readyFile.Close()
		readyFile = nil
	}

	if err := validateRelayID(*relayID); err != nil {
		reportReady(err)
		return err
	}
	if strings.TrimSpace(*instance) == "" {
		err := errors.New("dial-relay requires --instance")
		reportReady(err)
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		reportReady(err)
		return err
	}
	st, err := mgr.LoadState(*instance)
	if err != nil {
		reportReady(err)
		return err
	}

	var releaseLease func()
	if !*noLease {
		if rel, lErr := mgr.AcquireSessionLease(st.Name); lErr == nil {
			releaseLease = rel
			defer releaseLease()
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	vsockConn, err := vsock.DialCloudHypervisor(dialCtx, st.VsockSocket, uint32(*port))
	cancel()
	if err != nil {
		reportReady(err)
		return err
	}
	defer vsockConn.Close()

	sockPath, err := relaySocketPath(mgr, *relayID)
	if err != nil {
		reportReady(err)
		return err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		reportReady(fmt.Errorf("listen relay socket %s: %w", sockPath, err))
		return err
	}
	_ = os.Chmod(sockPath, 0o600)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	var initialConn net.Conn
	if initialFile != nil {
		c, cErr := net.FileConn(initialFile)
		_ = initialFile.Close()
		if cErr != nil {
			reportReady(fmt.Errorf("attach initial relay socketpair: %w", cErr))
			return cErr
		}
		initialConn = c
	}

	reportReady(nil)

	srv := dialrelay.NewServer(vsockConn, dialrelay.ServerConfig{
		DisconnectTTL: *ttl,
	})
	return srv.Serve(ctx, initialConn, ln)
}
