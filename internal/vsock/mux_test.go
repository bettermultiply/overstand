package vsock

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDialCloudHypervisorPreservesImmediatePayload(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "ch.vsock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	// Simulate Cloud Hypervisor mux sending "OK 1024\n" coalesced in the exact same write
	// with the guest sshd's "SSH-2.0-OpenSSH_9.6\r\n" banner.
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		rd := bufio.NewReader(c)
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		if line != "CONNECT 2222\n" {
			_, _ = io.WriteString(c, "ERR invalid command\n")
			return
		}
		_, _ = io.WriteString(c, "OK 1024\nSSH-2.0-OpenSSH_9.6\r\n")
		rest, _ := io.ReadAll(rd)
		_, _ = c.Write(bytes.ToUpper(rest))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := DialCloudHypervisor(ctx, sockPath, 2222)
	if err != nil {
		t.Fatalf("DialCloudHypervisor: %v", err)
	}
	defer conn.Close()

	var stdin bytes.Buffer
	stdin.WriteString("hello stand")
	var stdout bytes.Buffer

	if err := ProxyStdio(&stdin, &stdout, conn); err != nil {
		t.Fatalf("ProxyStdio: %v", err)
	}

	got := stdout.String()
	want := "SSH-2.0-OpenSSH_9.6\r\nHELLO STAND"
	if got != want {
		t.Fatalf("expected exact payload %q, got %q", want, got)
	}
}

func TestDialCloudHypervisorRejectsBadHandshake(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "bad.vsock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf [32]byte
		_, _ = c.Read(buf[:])
		_, _ = io.WriteString(c, "FAIL\n")
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = DialCloudHypervisor(ctx, sockPath, 2222)
	if err == nil || !strings.Contains(err.Error(), "unexpected vsock handshake reply") {
		t.Fatalf("expected handshake error, got %v", err)
	}
}
