package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/netstack"
)

func TestParallelSandboxesSameDirectoryAndWildcardRouting(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repo := filepath.Join(tmp, "shared-repo")
	repoSub := filepath.Join(repo, "cmd", "app")
	if err := os.MkdirAll(repoSub, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Start two named parallel sandboxes against the EXACT SAME project directory.
	st1, err := mgr.Up(ctx, UpOptions{
		Name:             "issue-101",
		WorkDir:          repo,
		NetMode:          "user",
		Ports:            []netstack.PortMapping{{HostIP: "127.0.0.1", HostPort: 8081, GuestPort: 8080}},
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("mgr.Up issue-101: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st1.Name) }()

	st2, err := mgr.Up(ctx, UpOptions{
		Name:             "issue-102",
		WorkDir:          repo,
		NetMode:          "none",
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("mgr.Up issue-102: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st2.Name) }()

	// 2. Also start a third parallel sandbox using --new (auto-generated non-colliding name).
	st3, err := mgr.Up(ctx, UpOptions{
		NewInstance:      true,
		WorkDir:          repo,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("mgr.Up --new: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st3.Name) }()

	if st1.NetMode != "user" || len(st1.Ports) != 1 || st1.Ports[0].HostPort != 8081 {
		t.Fatalf("unexpected st1 net/ports: %+v", st1)
	}
	if st2.NetMode != "none" {
		t.Fatalf("expected st2 net=none, got %q", st2.NetMode)
	}
	if st3.Name == st1.Name || st3.Name == st2.Name {
		t.Fatalf("expected distinct --new name, got %q", st3.Name)
	}

	// 3. Verify ~/.ssh/config uses wildcard Host overstand *.overstand.
	sshCfgRaw, err := os.ReadFile(mgr.SSHConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sshCfgRaw), "Host overstand *.overstand") {
		t.Fatalf("expected wildcard Host overstand *.overstand in ssh config:\n%s", string(sshCfgRaw))
	}

	// 4. Verify direct wildcard SSH routing (`ssh issue-101.overstand` & `ssh issue-102.overstand`).
	got1, err := mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "issue-101.overstand", Cwd: repoSub, RunningOnly: true})
	if err != nil || got1.Name != "issue-101" {
		t.Fatalf("expected issue-101 via wildcard alias, got %+v (err=%v)", got1, err)
	}
	got2, err := mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "issue-102.overstand", Cwd: repoSub, RunningOnly: true})
	if err != nil || got2.Name != "issue-102" {
		t.Fatalf("expected issue-102 via wildcard alias, got %+v (err=%v)", got2, err)
	}

	// 5. Verify OVERSTAND_INSTANCE env binding resolves `ssh overstand` unambiguously.
	gotEnv, err := mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "overstand", Cwd: repoSub, EnvInstance: "issue-102", RunningOnly: true})
	if err != nil || gotEnv.Name != "issue-102" {
		t.Fatalf("expected issue-102 via OVERSTAND_INSTANCE, got %+v (err=%v)", gotEnv, err)
	}

	// 6. Verify bare `ssh overstand` in the same repo with multiple sandboxes returns a clear disambiguation error.
	_, err = mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "overstand", Cwd: repoSub, RunningOnly: true})
	if err == nil {
		t.Fatal("expected disambiguation error when multiple sandboxes share the same WorkDir")
	}
	if !strings.Contains(err.Error(), "issue-101.overstand") || !strings.Contains(err.Error(), "issue-102.overstand") {
		t.Fatalf("expected error to list direct *.overstand aliases, got:\n%v", err)
	}
}
