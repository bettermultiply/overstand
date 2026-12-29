package vsock

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSSHVsockPort is the guest AF_VSOCK port where standd bridges to 127.0.0.1:22.
	DefaultSSHVsockPort uint32 = 2222
	// DefaultNetVsockPort is the guest AF_VSOCK port carrying length-prefixed IPv4 packets for eth0.
	DefaultNetVsockPort uint32 = 2223
	// DefaultFwdVsockPort is the guest AF_VSOCK port handling host-to-guest TCP port forwarding.
	DefaultFwdVsockPort uint32 = 2224
	// DefaultCtrlVsockPort is the guest AF_VSOCK port handling standd lifecycle control (graceful poweroff).
	DefaultCtrlVsockPort uint32 = 2225
	// DefaultSyncVsockPort is the guest AF_VSOCK port handling live workspace hot-sync into OverlayFS upperdir.
	DefaultSyncVsockPort uint32 = 2226
	// DefaultExportVsockPort is the guest AF_VSOCK port handling read-only pull export of guest paths.
	DefaultExportVsockPort uint32 = 2227
)

type closeWriter interface {
	CloseWrite() error
}

// DialCloudHypervisor connects to a guest AF_VSOCK port through Cloud Hypervisor's
// host-side Unix domain socket multiplexer (CONNECT <port>\n -> OK <host_port>\n).
func DialCloudHypervisor(ctx context.Context, udsPath string, port uint32) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", udsPath)
	if err != nil {
		return nil, fmt.Errorf("connect vsock mux %s: %w", udsPath, err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(10 * time.Second)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set handshake deadline: %w", err)
	}

	cmd := fmt.Sprintf("CONNECT %d\n", port)
	if _, err := io.WriteString(conn, cmd); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send vsock CONNECT %d: %w", port, err)
	}

	// Read byte-by-byte up to '\n' so we never consume any subsequent payload bytes
	// (such as the immediate "SSH-2.0-..." banner sent by sshd).
	var respBuf [64]byte
	n := 0
	foundNewline := false
	for n < len(respBuf) {
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read vsock handshake response for port %d: %w", port, err)
		}
		if b[0] == '\n' {
			foundNewline = true
			break
		}
		respBuf[n] = b[0]
		n++
	}
	if !foundNewline {
		_ = conn.Close()
		return nil, fmt.Errorf("vsock handshake response exceeded 64 bytes without newline")
	}

	line := strings.TrimRight(string(respBuf[:n]), "\r")
	if !strings.HasPrefix(line, "OK ") {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected vsock handshake reply: %q", line)
	}

	// Clear handshake deadline for full-duplex streaming.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear vsock deadline: %w", err)
	}
	return conn, nil
}

// RequestGuestPoweroff asks standd's lifecycle control vsock listener to flush filesystems
// and execute a clean guest OS poweroff.
func RequestGuestPoweroff(ctx context.Context, udsPath string, ctrlPort uint32) error {
	if ctrlPort == 0 {
		ctrlPort = DefaultCtrlVsockPort
	}
	conn, err := DialCloudHypervisor(ctx, udsPath, ctrlPort)
	if err != nil {
		return err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(2 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	if _, err := io.WriteString(conn, "poweroff\n"); err != nil {
		return fmt.Errorf("send poweroff command: %w", err)
	}
	var buf [32]byte
	n, err := conn.Read(buf[:])
	if err != nil && err != io.EOF {
		return fmt.Errorf("read poweroff ack: %w", err)
	}
	reply := strings.TrimSpace(string(buf[:n]))
	if !strings.HasPrefix(reply, "OK") {
		return fmt.Errorf("unexpected control reply %q", reply)
	}
	return nil
}

// ProbeSSHReady dials the guest SSH vsock port and verifies that an "SSH-" banner is readable.
func ProbeSSHReady(ctx context.Context, udsPath string, port uint32) error {
	conn, err := DialCloudHypervisor(ctx, udsPath, port)
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	var banner [4]byte
	if _, err := io.ReadFull(conn, banner[:]); err != nil {
		return fmt.Errorf("waiting for sshd banner over vsock: %w", err)
	}
	if string(banner[:]) != "SSH-" {
		return fmt.Errorf("unexpected banner prefix %q", string(banner[:]))
	}
	return nil
}

// ProxyStdio pipes stdin/stdout bidirectionally across remoteConn (used by `overstand dial`).
// When stdin reaches EOF, it half-closes remoteConn's write side while continuing to drain
// remote output. Once remoteConn reaches EOF (session finished), ProxyStdio returns immediately
// without waiting for an interactive stdin Read to unblock.
func ProxyStdio(stdin io.Reader, stdout io.Writer, remoteConn net.Conn) error {
	go func() {
		_, _ = io.Copy(remoteConn, stdin)
		if cw, ok := remoteConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()

	_, err := io.Copy(stdout, remoteConn)
	_ = remoteConn.Close()
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}

// ProxyConns bridges two network connections bidirectionally with half-close semantics.
func ProxyConns(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = b.Close()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = a.Close()
		}
	}()

	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
