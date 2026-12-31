package remote

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/dialrelay"
)

func TestDialRelayEnvAndTTL(t *testing.T) {
	t.Setenv("OVERSTAND_DIAL_RELAY", "")
	if !DialRelayEnabled() {
		t.Fatal("expected DialRelayEnabled() default true")
	}
	for _, off := range []string{"0", "false", "FALSE", "off", "no"} {
		t.Setenv("OVERSTAND_DIAL_RELAY", off)
		if DialRelayEnabled() {
			t.Fatalf("expected DialRelayEnabled()=false for %q", off)
		}
	}
	t.Setenv("OVERSTAND_DIAL_RELAY", "1")
	if !DialRelayEnabled() {
		t.Fatal("expected DialRelayEnabled()=true for 1")
	}

	t.Setenv("OVERSTAND_RELAY_TTL", "")
	if got := DialRelayTTL(); got != dialrelay.DefaultDisconnectTTL {
		t.Fatalf("default DialRelayTTL = %s, want %s", got, dialrelay.DefaultDisconnectTTL)
	}
	t.Setenv("OVERSTAND_RELAY_TTL", "15m")
	if got := DialRelayTTL(); got != 15*time.Minute {
		t.Fatalf("DialRelayTTL(15m) = %s, want 15m", got)
	}
	for _, bad := range []string{"0", "-5m", "bogus"} {
		t.Setenv("OVERSTAND_RELAY_TTL", bad)
		if got := DialRelayTTL(); got != dialrelay.DefaultDisconnectTTL {
			t.Fatalf("DialRelayTTL(%q) = %s, want default %s", bad, got, dialrelay.DefaultDisconnectTTL)
		}
	}
}

func TestDialBridgeResumableLegacyFallback(t *testing.T) {
	t.Setenv("OVERSTAND_DIAL_RELAY", "1")
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	dir := t.TempDir()
	callsLog := filepath.Join(dir, "calls.log")
	mockSSH := filepath.Join(dir, "mock-ssh.sh")
	script := fmt.Sprintf(`#!/bin/sh
cmd=""
for a in "$@"; do cmd="$a"; done
printf '%%s\n' "$cmd" >> %q
case "$cmd" in
  *--relay*)
    echo "flag provided but not defined: -relay" >&2
    echo "Usage of dial:" >&2
    exit 1
    ;;
  *)
    cat
    printf 'LEGACY_OK'
    ;;
esac
`, callsLog)
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	var stdout, stderr bytes.Buffer
	err := DialBridgeResumable(
		context.Background(),
		Target{Host: "dev@legacy-box", RemoteBin: "overstand"},
		nil,
		[]string{"overstand", "--port", "2222"},
		strings.NewReader("CLIENT_BYTES:"),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("DialBridgeResumable legacy fallback failed: %v\nstderr:\n%s", err, stderr.String())
	}
	if stdout.String() != "CLIENT_BYTES:LEGACY_OK" {
		t.Fatalf("stdout = %q, want %q", stdout.String(), "CLIENT_BYTES:LEGACY_OK")
	}
	// Transient `--relay` unsupported error must NOT leak to stderr.
	if strings.Contains(stderr.String(), "flag provided but not defined") || strings.Contains(stderr.String(), "Usage of dial") {
		t.Fatalf("expected legacy flag error suppressed on stderr, got:\n%s", stderr.String())
	}
	rawCalls, _ := os.ReadFile(callsLog)
	lines := strings.Split(strings.TrimSpace(string(rawCalls)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 ssh calls (relay probe + legacy fallback), got %d:\n%s", len(lines), string(rawCalls))
	}
}

func TestDialBridgeResumableOptOut(t *testing.T) {
	t.Setenv("OVERSTAND_DIAL_RELAY", "0")
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args.log")
	mockSSH := filepath.Join(dir, "mock-ssh.sh")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %q
printf 'DIRECT_OK'
`, argsLog)
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	var stdout, stderr bytes.Buffer
	err := DialBridgeResumable(
		context.Background(),
		Target{Host: "dev@box", RemoteBin: "overstand"},
		nil,
		[]string{"overstand"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("DialBridgeResumable(disabled): %v", err)
	}
	if stdout.String() != "DIRECT_OK" {
		t.Fatalf("stdout = %q, want DIRECT_OK", stdout.String())
	}
	raw, _ := os.ReadFile(argsLog)
	if strings.Contains(string(raw), "--relay") {
		t.Fatalf("expected no --relay when OVERSTAND_DIAL_RELAY=0, got:\n%s", string(raw))
	}
}

func TestClearSSHMuxSocket(t *testing.T) {
	rtDir := t.TempDir()
	t.Setenv("OVERSTAND_RUNTIME_DIR", rtDir)
	t.Setenv("OVERSTAND_SSH_MUX", "1")

	tgt := Target{Host: "dev@vpn-box", Port: 2222}
	sockPath, err := sshMuxSocketPath(sshMuxHostKey(tgt))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	ClearSSHMuxSocket(tgt)
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected mux socket %s to be removed, stat err=%v", sockPath, err)
	}
}
