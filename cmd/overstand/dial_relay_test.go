package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
	"github.com/bettermultiply/overstand/internal/vsock"
)

func TestDialRelayEndToEndProcessReconnectAndLeasePreservation(t *testing.T) {
	// Build the real overstand binary so `overstand dial --relay` spawns a real detached
	// `overstand dial-relay` child process across a simulated VPN drop.
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "overstand")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build overstand: %v\n%s", err, string(out))
	}

	// Keep runtime dir short so Unix socket paths stay well below 108 bytes.
	rtDir, err := os.MkdirTemp("/tmp", "ost-rt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rtDir)

	stateRoot := filepath.Join(tmp, "state")
	instName := "vpn-sb"
	instDir := filepath.Join(stateRoot, "instances", instName)
	instRunDir := filepath.Join(rtDir, instName)
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(instRunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Mock Cloud Hypervisor vsock socket: speaks `CONNECT 2222\n -> OK 10000\n`, then
	// reads two chunks from client and writes a response before closing.
	vsockPath := filepath.Join(instRunDir, "vsock.sock")
	ln, err := net.Listen("unix", vsockPath)
	if err != nil {
		t.Fatalf("listen mock vsock: %v", err)
	}
	defer ln.Close()

	var vsockAccepts atomic.Int32
	guestDone := make(chan string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			vsockAccepts.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(line) != fmt.Sprintf("CONNECT %d", vsock.DefaultSSHVsockPort) {
					return
				}
				_, _ = io.WriteString(conn, "OK 10000\n")

				// ProbeSSHReady only checks for "SSH-" banner; real session sends client data.
				_, _ = io.WriteString(conn, "SSH-2.0-MockGuest\n")

				// Wait for client's first message, then pause so the mock outer SSH kills
				// attempt 0 mid-session, then receive client's second message and finish.
				part1 := make([]byte, len("PART1:"))
				if _, err := io.ReadFull(br, part1); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "ACK1:")

				part2 := make([]byte, len("PART2"))
				if _, err := io.ReadFull(br, part2); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "ACK2-END")
				guestDone <- string(part1) + string(part2)
			}(c)
		}
	}()

	// Persist a running InstanceState pointing at our mock vsock socket (CHPID = current PID).
	now := time.Now().UTC()
	st := &sandbox.InstanceState{
		Name:         instName,
		SSHAlias:     sandbox.CanonicalSSHHost,
		WorkDir:      tmp,
		InstanceDir:  instDir,
		RuntimeDir:   instRunDir,
		VsockSocket:  vsockPath,
		SSHVsockPort: vsock.DefaultSSHVsockPort,
		CHPID:        os.Getpid(),
		CreatedAt:    now,
		LastActiveAt: &now,
	}
	rawState, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instDir, "state.json"), rawState, 0o600); err != nil {
		t.Fatal(err)
	}

	// Mock outer `ssh` script:
	// - Attempt 0 (initial `--relay` without `--attach`): runs the real `overstand dial --relay ...`
	//   for a brief moment, then forcibly kills ONLY the outer attach process after passing the
	//   initial handshake + first frame (simulating an abrupt VPN drop!).
	// - Attempt 1 (`--relay ... --attach`): runs the real `overstand dial --relay ... --attach`
	//   to completion, verifying stale mux socket was cleared and ControlMaster=no was passed!
	sshLog := filepath.Join(tmp, "ssh-invocations.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	pyScript := fmt.Sprintf(`#!/usr/bin/env python3
import os, select, signal, subprocess, sys, time

args = sys.argv[1:]
remote_cmd = args[-1]
with open(%q, "a") as f:
    f.write("ARGS=" + " ".join(args) + "\n")

is_attach = "--attach" in remote_cmd
env = os.environ.copy()
env["OVERSTAND_HOME"] = %q
env["OVERSTAND_RUNTIME_DIR"] = %q
env["OVERSTAND_CONFIG"] = %q

proc = subprocess.Popen(
    ["sh", "-c", remote_cmd],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=sys.stderr,
    env=env,
)

if not is_attach:
    # Forward bytes until we have seen the server reply ACK1 (proving handshake + first
    # message succeeded), then abruptly kill the outer hop (simulating VPN disconnect).
    in_fd = sys.stdin.fileno()
    out_fd = proc.stdout.fileno()
    seen_out = b""
    deadline = time.time() + 5.0
    while time.time() < deadline:
        rlist, _, _ = select.select([in_fd, out_fd], [], [], 0.2)
        if in_fd in rlist:
            chunk = os.read(in_fd, 4096)
            if not chunk:
                break
            proc.stdin.write(chunk)
            proc.stdin.flush()
        if out_fd in rlist:
            chunk = os.read(out_fd, 4096)
            if not chunk:
                break
            seen_out += chunk
            os.write(sys.stdout.fileno(), chunk)
            if b"ACK1:" in seen_out:
                # Abruptly sever outer hop!
                proc.kill()
                proc.wait()
                sys.exit(255)
    proc.kill()
    proc.wait()
    sys.exit(255)
else:
    # Second attempt: pipe cleanly to completion.
    in_fd = sys.stdin.fileno()
    out_fd = proc.stdout.fileno()
    stdin_open = True
    while True:
        watch = [out_fd] + ([in_fd] if stdin_open else [])
        rlist, _, _ = select.select(watch, [], [], 0.5)
        if in_fd in rlist:
            chunk = os.read(in_fd, 4096)
            if not chunk:
                stdin_open = False
                proc.stdin.close()
            else:
                proc.stdin.write(chunk)
                proc.stdin.flush()
        if out_fd in rlist:
            chunk = os.read(out_fd, 4096)
            if not chunk:
                break
            os.write(sys.stdout.fileno(), chunk)
    sys.exit(proc.wait())
`, sshLog, stateRoot, rtDir, filepath.Join(tmp, "nonexistent-config.json"))
	if err := os.WriteFile(mockSSH, []byte(pyScript), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_DIAL_RELAY", "1")
	t.Setenv("OVERSTAND_RELAY_TTL", "10s")
	t.Setenv("OVERSTAND_RUNTIME_DIR", rtDir)
	t.Setenv("OVERSTAND_SSH_MUX", "1")

	// Pre-create a stale mux socket to verify reconnect removes it.
	tgt := remote.Target{Host: "dev@vpn-kvm", RemoteBin: binPath}
	muxArgs := remote.SSHMuxArgsForTarget(tgt)
	var muxSock string
	for _, a := range muxArgs {
		if strings.HasPrefix(a, "ControlPath=") {
			muxSock = strings.TrimPrefix(a, "ControlPath=")
		}
	}
	if muxSock != "" {
		_ = os.WriteFile(muxSock, []byte("zombie"), 0o600)
	}

	// Pipe client stdin so PART2 is sent AFTER ACK1 arrives (after the simulated VPN drop).
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var stderrBuf bytes.Buffer
	bridgeErrCh := make(chan error, 1)
	go func() {
		bridgeErrCh <- remote.DialBridgeResumable(
			ctx,
			tgt,
			map[string]string{"OVERSTAND_INSTANCE": instName},
			[]string{instName, "--port", "2222", "--no-wake"},
			stdinR,
			stdoutW,
			&stderrBuf,
		)
		_ = stdoutW.Close()
	}()

	// Write PART1, read banner + ACK1, then write PART2 across the simulated drop and read ACK2-END.
	if _, err := io.WriteString(stdinW, "PART1:"); err != nil {
		t.Fatal(err)
	}
	var gotOut bytes.Buffer
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		sentPart2 := false
		for {
			n, err := stdoutR.Read(buf)
			if n > 0 {
				gotOut.Write(buf[:n])
				if !sentPart2 && strings.Contains(gotOut.String(), "ACK1:") {
					sentPart2 = true
					// Send PART2 right as outer hop drops -> buffered & replayed on reconnect!
					_, _ = io.WriteString(stdinW, "PART2")
					_ = stdinW.Close()
				}
			}
			if err != nil {
				if err == io.EOF {
					readDone <- nil
				} else {
					readDone <- err
				}
				return
			}
		}
	}()

	if err := <-bridgeErrCh; err != nil {
		sshLogRaw, _ := os.ReadFile(sshLog)
		relays, _ := os.ReadDir(filepath.Join(rtDir, "relays"))
		t.Fatalf("DialBridgeResumable failed: %v\nvsockAccepts=%d\nrelays=%v\nsshLog:\n%s\nstderr:\n%s",
			err, vsockAccepts.Load(), relays, string(sshLogRaw), stderrBuf.String())
	}
	if err := <-readDone; err != nil {
		t.Fatalf("stdout read error: %v", err)
	}

	wantOut := "SSH-2.0-MockGuest\nACK1:ACK2-END"
	if gotOut.String() != wantOut {
		t.Fatalf("client stdout = %q, want %q\nstderr:\n%s", gotOut.String(), wantOut, stderrBuf.String())
	}
	select {
	case guestReceived := <-guestDone:
		if guestReceived != "PART1:PART2" {
			t.Fatalf("guest received %q, want PART1:PART2", guestReceived)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guest did not finish receiving PART1:PART2")
	}

	// CRITICAL INVARIANT: The mock vsock listener was dialed ONLY ONCE despite the VPN drop!
	if got := vsockAccepts.Load(); got != 1 {
		t.Fatalf("expected mock vsock to be dialed exactly 1 time (preserved across VPN drop), got %d", got)
	}

	// Verify stale mux socket was cleared and reconnect bypassed ControlMaster.
	if muxSock != "" {
		if _, err := os.Stat(muxSock); !os.IsNotExist(err) {
			t.Fatalf("expected stale mux socket %s to be cleared on reconnect", muxSock)
		}
	}
	rawSSHLog, _ := os.ReadFile(sshLog)
	if !strings.Contains(string(rawSSHLog), "--attach") || !strings.Contains(string(rawSSHLog), "ControlMaster=no") {
		t.Fatalf("expected reconnect invocation with --attach and ControlMaster=no, got:\n%s", string(rawSSHLog))
	}
	if !strings.Contains(stderrBuf.String(), "remote connection interrupted; reconnecting") ||
		!strings.Contains(stderrBuf.String(), "remote connection restored") {
		t.Fatalf("expected disconnect & restore notices on stderr, got:\n%s", stderrBuf.String())
	}

	// Verify detached dial-relay cleaned up its relay socket after exiting.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(filepath.Join(rtDir, "relays"))
		if len(entries) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if entries, _ := os.ReadDir(filepath.Join(rtDir, "relays")); len(entries) != 0 {
		t.Fatalf("expected relay socket directory cleaned up after exit, leftover: %v", entries)
	}
}

func TestDialRelaySIGHUPClosesRemoteImmediately(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "overstand")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build overstand: %v\n%s", err, string(out))
	}

	rtDir, err := os.MkdirTemp("/tmp", "ost-hup-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rtDir)

	stateRoot := filepath.Join(tmp, "state")
	instName := "hup-sb"
	instDir := filepath.Join(stateRoot, "instances", instName)
	instRunDir := filepath.Join(rtDir, instName)
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(instRunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	vsockPath := filepath.Join(instRunDir, "vsock.sock")
	ln, err := net.Listen("unix", vsockPath)
	if err != nil {
		t.Fatalf("listen mock vsock: %v", err)
	}
	defer ln.Close()

	vsockClosed := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != fmt.Sprintf("CONNECT %d", vsock.DefaultSSHVsockPort) {
			return
		}
		_, _ = io.WriteString(c, "OK 10000\nSSH-2.0-MockGuest\n")
		// Stay open until remote dial-relay closes vsock on TypeClose.
		_, _ = io.Copy(io.Discard, br)
		select {
		case vsockClosed <- struct{}{}:
		default:
		}
	}()

	now := time.Now().UTC()
	st := &sandbox.InstanceState{
		Name:         instName,
		SSHAlias:     sandbox.CanonicalSSHHost,
		WorkDir:      tmp,
		InstanceDir:  instDir,
		RuntimeDir:   instRunDir,
		VsockSocket:  vsockPath,
		SSHVsockPort: vsock.DefaultSSHVsockPort,
		CHPID:        os.Getpid(),
		CreatedAt:    now,
		LastActiveAt: &now,
	}
	rawState, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instDir, "state.json"), rawState, 0o600); err != nil {
		t.Fatal(err)
	}

	// Simple pass-through mock ssh running the real remote overstand binary.
	mockSSH := filepath.Join(tmp, "mock-ssh.sh")
	script := fmt.Sprintf(`#!/bin/sh
cmd=""
for a in "$@"; do cmd="$a"; done
export OVERSTAND_HOME=%q
export OVERSTAND_RUNTIME_DIR=%q
export OVERSTAND_CONFIG=%q
exec sh -c "$cmd"
`, stateRoot, rtDir, filepath.Join(tmp, "nonexistent-config.json"))
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// Write a minimal remote config + session route so the real `overstand dial` binary
	// routes via DialBridgeResumable to our mock SSH -> real remote `overstand dial --relay`.
	cfgPath := filepath.Join(tmp, "remote-config.json")
	cfg := &remote.Config{ClientID: "cid-hup"}
	if err := cfg.AddOrUpdateHost("hup", "dev@hup-kvm", binPath, true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	clientState := filepath.Join(tmp, "client-state")
	if err := remote.UpsertSessionRoute(clientState, remote.SessionRoute{
		HostAlias:      "hup",
		Host:           "dev@hup-kvm",
		RemoteBin:      binPath,
		ClientID:       "cid-hup",
		RemoteInstance: instName,
		LocalWorkDir:   tmp,
	}); err != nil {
		t.Fatal(err)
	}

	// Spawn the real `overstand dial` client with SIGHUP reset to SIG_DFL (even if `go test`
	// itself inherited SIG_IGN from a non-interactive harness/nohup).
	dialCmd := exec.Command("python3", "-c",
		"import os, signal, sys; signal.signal(signal.SIGHUP, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])",
		binPath, "dial", instName, "--port", "2222", "--no-wake",
	)
	dialCmd.Dir = tmp
	dialCmd.Env = append(
		os.Environ(),
		"OVERSTAND_CONFIG="+cfgPath,
		"OVERSTAND_HOME="+clientState,
		"OVERSTAND_RUNTIME_DIR="+rtDir,
		"OVERSTAND_SSH_BIN="+mockSSH,
		"OVERSTAND_DIAL_RELAY=1",
		"OVERSTAND_RELAY_TTL=10m",
		"OVERSTAND_SSH_MUX=0",
		"OVERSTAND_INSTANCE="+instName,
	)
	stdinPipe, err := dialCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdinPipe.Close()
	stdoutPipe, err := dialCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var dialStderr bytes.Buffer
	dialCmd.Stderr = &dialStderr
	if err := dialCmd.Start(); err != nil {
		t.Fatalf("start overstand dial: %v", err)
	}
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- dialCmd.Wait()
	}()
	defer func() {
		if dialCmd.Process != nil {
			_ = dialCmd.Process.Kill()
		}
	}()

	// Wait until banner arrives (proving detached dial-relay is up and holding vsock + lease).
	banner := make([]byte, len("SSH-2.0-MockGuest\n"))
	if _, err := io.ReadFull(stdoutPipe, banner); err != nil {
		t.Fatalf("read guest banner: %v\nstderr:\n%s", err, dialStderr.String())
	}

	// Send SIGHUP (simulating closing local terminal window) -> must send TypeClose
	// and tear down the remote dial-relay immediately despite the 10m DisconnectTTL!
	if err := dialCmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}

	select {
	case <-dialDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("overstand dial did not exit promptly after SIGHUP\nstderr:\n%s", dialStderr.String())
	}

	select {
	case <-vsockClosed:
	case <-time.After(3 * time.Second):
		t.Fatalf("remote dial-relay did not close vsock immediately after SIGHUP (stuck waiting for 10m TTL)\nstderr:\n%s", dialStderr.String())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(filepath.Join(rtDir, "relays"))
		if len(entries) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if entries, _ := os.ReadDir(filepath.Join(rtDir, "relays")); len(entries) != 0 {
		t.Fatalf("expected relay socket cleaned up after SIGHUP, leftover: %v", entries)
	}
}
