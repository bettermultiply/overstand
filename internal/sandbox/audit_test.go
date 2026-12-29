package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditEventRecordTruncateAndLookup(t *testing.T) {
	mgr := &Manager{
		StateRoot:     t.TempDir(),
		SocketRoot:    t.TempDir(),
		SSHConfigPath: filepath.Join(t.TempDir(), "ssh_config"),
	}

	for i := 0; i < 205; i++ {
		mgr.RecordAuditEvent(AuditEvent{
			Instance: fmt.Sprintf("sb-%d", i),
			ClientID: "cid-1",
			Event:    "destroyed",
			Source:   "down",
			Detail:   fmt.Sprintf("seq-%d", i),
		})
	}

	raw, err := os.ReadFile(mgr.auditFile())
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var lines []string
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	if len(lines) != maxAuditEvents {
		t.Fatalf("expected %d truncated events, got %d", maxAuditEvents, len(lines))
	}

	oldEv, err := mgr.LastInstanceEvent("sb-0")
	if err != nil || oldEv != nil {
		t.Fatalf("expected truncated sb-0 to be absent, got %+v, err=%v", oldEv, err)
	}
	lastEv, err := mgr.LastInstanceEvent("sb-204")
	if err != nil || lastEv == nil || lastEv.Event != "destroyed" || lastEv.Detail != "seq-204" {
		t.Fatalf("unexpected LastInstanceEvent(sb-204): %+v, err=%v", lastEv, err)
	}
}

func TestDownRecordsAuditAndEnrichesNotFoundError(t *testing.T) {
	root := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(root, "state"),
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}
	instDir := filepath.Join(mgr.StateRoot, "instances", "demo-sb")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	st := InstanceState{
		Name:        "demo-sb",
		ClientID:    "cid-alpha",
		InstanceDir: instDir,
		RuntimeDir:  filepath.Join(mgr.SocketRoot, "demo-sb"),
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(filepath.Join(instDir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := mgr.Down(context.Background(), "demo-sb"); err != nil {
		t.Fatalf("Down: %v", err)
	}

	_, err := mgr.ResolveInstance(context.Background(), ResolveOptions{
		ExplicitTarget: "demo-sb",
	})
	if err == nil {
		t.Fatal("expected not-found error after Down")
	}
	msg := err.Error()
	if !strings.Contains(msg, "destroyed at ") || !strings.Contains(msg, "via down") {
		t.Fatalf("expected audit context in error message, got %q", msg)
	}
}

func TestListAtDetectsCrashedSandboxOnce(t *testing.T) {
	root := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(root, "state"),
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}
	instDir := filepath.Join(mgr.StateRoot, "instances", "crash-sb")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Use a PID that is guaranteed not to exist in normal environments.
	st := InstanceState{
		Name:        "crash-sb",
		ClientID:    "cid-c",
		InstanceDir: instDir,
		RuntimeDir:  filepath.Join(mgr.SocketRoot, "crash-sb"),
		CHPID:       999999,
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(filepath.Join(instDir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.List(context.Background()); err != nil {
		t.Fatalf("first List: %v", err)
	}
	if _, err := mgr.List(context.Background()); err != nil {
		t.Fatalf("second List: %v", err)
	}

	evRaw, err := os.ReadFile(mgr.auditFile())
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var lines []string
	for _, ln := range strings.Split(string(evRaw), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 crashed event without duplicates, got %d: %s", len(lines), string(evRaw))
	}
	var ev AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if ev.Event != "crashed" || ev.Source != "process-exit" || ev.Instance != "crash-sb" {
		t.Fatalf("unexpected crashed event: %+v", ev)
	}
}

func TestResolveInstanceScopesByClientID(t *testing.T) {
	root := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(root, "state"),
		SocketRoot:    filepath.Join(root, "run"),
		SSHConfigPath: filepath.Join(root, "ssh_config"),
	}
	instDir := filepath.Join(mgr.StateRoot, "instances", "server-local-sb")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(root, "repo")
	otherDir := filepath.Join(root, "other")
	for _, d := range []string{repoDir, otherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	st := InstanceState{
		Name:        "server-local-sb",
		WorkDir:     repoDir,
		InstanceDir: instDir,
		RuntimeDir:  filepath.Join(mgr.SocketRoot, "server-local-sb"),
		StoppedAt:   &now,
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(filepath.Join(instDir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Without OVERSTAND_CLIENT_ID, matching cwd finds server-local-sb, while unrelated cwd fails closed.
	t.Setenv("OVERSTAND_CLIENT_ID", "")
	got, err := mgr.ResolveInstance(context.Background(), ResolveOptions{Cwd: repoDir})
	if err != nil || got.Name != "server-local-sb" {
		t.Fatalf("expected cwd match to find server-local-sb, got %+v, err=%v", got, err)
	}
	if _, err := mgr.ResolveInstance(context.Background(), ResolveOptions{Cwd: otherDir}); err == nil {
		t.Fatal("expected unrelated cwd to fail closed without single-instance fallback")
	}

	// With OVERSTAND_CLIENT_ID set, implicit lookup must never bleed into another client's or host-local sandbox.
	t.Setenv("OVERSTAND_CLIENT_ID", "clienta12345")
	if _, err := mgr.ResolveInstance(context.Background(), ResolveOptions{Cwd: repoDir}); err == nil {
		t.Fatal("expected ResolveInstance with OVERSTAND_CLIENT_ID to refuse matching server-local sandbox")
	}
}
