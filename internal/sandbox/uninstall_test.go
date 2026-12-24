package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUninstallDefaultAndDryRun(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	stateRoot := filepath.Join(root, "overstand-home")
	runtimeDir := filepath.Join(root, "runtime")
	sshCfg := filepath.Join(root, "ssh_config")
	plugin := filepath.Join(root, "opencode", "overstand-session.ts")

	for _, d := range []string{binDir, filepath.Join(stateRoot, "images"), runtimeDir, filepath.Dir(plugin)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	binPath := filepath.Join(binDir, "overstand")
	chPath := filepath.Join(binDir, "cloud-hypervisor")
	if err := os.WriteFile(binPath, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chPath, []byte("ch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plugin, []byte("plugin"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateRoot, "images", "rootfs.raw"), []byte("img"), 0o644); err != nil {
		t.Fatal(err)
	}
	sshContent := "Host github.com\n    User git\n\n# BEGIN OVERSTAND MANAGED: overstand\nHost overstand *.overstand\n    User root\n# END OVERSTAND MANAGED: overstand\n"
	if err := os.WriteFile(sshCfg, []byte(sshContent), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := &Manager{
		StateRoot:     stateRoot,
		SocketRoot:    runtimeDir,
		SSHConfigPath: sshCfg,
	}

	// 1. Dry-run should not remove anything.
	var dryBuf bytes.Buffer
	if err := mgr.Uninstall(context.Background(), UninstallOptions{
		DryRun:         true,
		BinaryPath:     binPath,
		InstallDir:     binDir,
		OpenCodePlugin: plugin,
		TargetHome:     root,
		Out:            &dryBuf,
	}); err != nil {
		t.Fatalf("dry-run uninstall: %v", err)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("dry-run removed binary: %v", err)
	}
	if _, err := os.Stat(stateRoot); err != nil {
		t.Fatalf("dry-run removed stateRoot: %v", err)
	}

	// 2. KeepData + PurgeDeps should keep stateRoot and remove binary, runtime, SSH block, CH, plugin.
	var keepBuf bytes.Buffer
	if err := mgr.Uninstall(context.Background(), UninstallOptions{
		KeepData:       true,
		PurgeDeps:      true,
		BinaryPath:     binPath,
		InstallDir:     binDir,
		OpenCodePlugin: plugin,
		TargetHome:     root,
		Out:            &keepBuf,
	}); err != nil {
		t.Fatalf("keep-data uninstall: %v", err)
	}
	if _, err := os.Stat(stateRoot); err != nil {
		t.Fatalf("keep-data should preserve stateRoot: %v", err)
	}
	for _, removed := range []string{binPath, chPath, plugin, runtimeDir} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, err=%v", removed, err)
		}
	}
	gotSSH, err := os.ReadFile(sshCfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotSSH), "OVERSTAND MANAGED") {
		t.Fatalf("expected managed SSH block removed, got:\n%s", string(gotSSH))
	}
	if !strings.Contains(string(gotSSH), "Host github.com") {
		t.Fatalf("expected unrelated SSH host preserved, got:\n%s", string(gotSSH))
	}

	// 3. Unsafe path guard refuses removing TargetHome.
	badMgr := &Manager{StateRoot: root, SocketRoot: runtimeDir, SSHConfigPath: sshCfg}
	if err := badMgr.Uninstall(context.Background(), UninstallOptions{TargetHome: root, Out: &bytes.Buffer{}}); err == nil {
		t.Fatal("expected unsafe path error when StateRoot == TargetHome")
	}
}
