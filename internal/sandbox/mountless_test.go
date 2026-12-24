package sandbox

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMountlessUpWakeAndMultiKeyAuth(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVfsd, mgr := setupMockHarness(t)
	_ = mockVfsd

	clientKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRemoteClientPubKey client@laptop"
	sessA := &SessionContext{
		SessionKey:    "OVERSTAND_SESSION=client-sess-a",
		SessionSource: "OVERSTAND_SESSION",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Boot with WorkDir="none" and a deliberately missing virtiofsd binary to verify
	// mountless mode neither requires nor spawns virtiofsd.
	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:             WorkDirNone,
		Session:             sessA,
		ExtraAuthorizedKeys: []string{clientKey, clientKey},
		KernelPath:          kernel,
		BaseRootfsPath:      rootfs,
		CloudHypervisor:     mockCH,
		Virtiofsd:           filepath.Join(tmp, "missing-virtiofsd"),
		WaitSSH:             true,
		WaitTimeout:         5 * time.Second,
		DisableNetDaemon:    true,
	})
	if err != nil {
		t.Fatalf("mountless Up failed: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), st.Name) }()

	if st.WorkDir != "" {
		t.Fatalf("expected empty WorkDir for mountless sandbox, got %q", st.WorkDir)
	}
	if st.VirtiofsdPID != 0 {
		t.Fatalf("expected VirtiofsdPID=0, got %d", st.VirtiofsdPID)
	}

	assertCmdlineHasMountlessAndClientKey := func(stage string) {
		t.Helper()
		rawLog, err := os.ReadFile(st.CHLog)
		if err != nil {
			t.Fatalf("%s: read ch log: %v", stage, err)
		}
		logStr := string(rawLog)
		if !strings.Contains(logStr, "overstand.workspace_tag=none") {
			t.Fatalf("%s: expected overstand.workspace_tag=none in cmdline, got:\n%s", stage, logStr)
		}
		var pubB64 string
		for _, tok := range strings.Fields(logStr) {
			if strings.HasPrefix(tok, "overstand.pubkey=") {
				pubB64 = strings.TrimPrefix(tok, "overstand.pubkey=")
			}
		}
		if pubB64 == "" {
			t.Fatalf("%s: missing overstand.pubkey token in log:\n%s", stage, logStr)
		}
		decoded, err := base64.RawURLEncoding.DecodeString(pubB64)
		if err != nil {
			t.Fatalf("%s: decode pubkey: %v", stage, err)
		}
		lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s: expected 2 authorized keys (host + client), got %d: %v", stage, len(lines), lines)
		}
		if lines[1] != clientKey {
			t.Fatalf("%s: expected second key %q, got %q", stage, clientKey, lines[1])
		}
	}

	assertCmdlineHasMountlessAndClientKey("initial boot")

	// Archive and wake — verify mountless mode and ExtraAuthorizedKeys persist across archive/restore.
	if _, err := mgr.Archive(ctx, st.Name, ArchiveOptions{StopIfRunning: true, GraceTimeout: 3 * time.Second}); err != nil {
		t.Fatalf("Archive mountless sandbox: %v", err)
	}
	woken, err := mgr.EnsureRunning(ctx, st.Name, WakeOptions{
		CloudHypervisor:  mockCH,
		Virtiofsd:        filepath.Join(tmp, "missing-virtiofsd"),
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("EnsureRunning wake mountless sandbox: %v", err)
	}
	if woken.RestartedFrom != "archived" {
		t.Fatalf("expected RestartedFrom=archived, got %q", woken.RestartedFrom)
	}
	if woken.VirtiofsdPID != 0 {
		t.Fatalf("expected VirtiofsdPID=0 after wake, got %d", woken.VirtiofsdPID)
	}
	assertCmdlineHasMountlessAndClientKey("wake from archived")

	// Verify routing: mountless sandbox must NOT hijack an unrelated cwd when another sandbox exists,
	// and must resolve cleanly by SessionKey from any directory.
	otherDir := filepath.Join(tmp, "other-repo")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sessB := &SessionContext{
		SessionKey:    "OVERSTAND_SESSION=client-sess-b",
		SessionSource: "OVERSTAND_SESSION",
	}
	stB, err := mgr.Up(ctx, UpOptions{
		WorkDir:          otherDir,
		Session:          sessB,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up stB: %v", err)
	}
	defer func() { _ = mgr.Down(context.Background(), stB.Name) }()

	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	resolvedA, err := mgr.ResolveInstance(ctx, ResolveOptions{
		Cwd:     outsideDir,
		Session: sessA,
	})
	if err != nil {
		t.Fatalf("ResolveInstance for sessA mountless sandbox: %v", err)
	}
	if resolvedA.Name != st.Name {
		t.Fatalf("expected %q, got %q", st.Name, resolvedA.Name)
	}
}
