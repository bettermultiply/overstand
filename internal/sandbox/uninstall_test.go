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
	configDir := filepath.Join(root, ".config", "overstand")
	cacheDir := filepath.Join(root, ".cache", "overstand")
	skillFile := filepath.Join(root, ".pi", "agent", "skills", "overstand", "SKILL.md")
	runtimeDir := filepath.Join(root, "runtime")
	sshCfg := filepath.Join(root, "ssh_config")
	plugin := filepath.Join(root, "opencode", "overstand-session.ts")

	for _, d := range []string{
		binDir,
		filepath.Join(stateRoot, "images"),
		filepath.Join(configDir, "credentials", "pi"),
		cacheDir,
		filepath.Dir(skillFile),
		runtimeDir,
		filepath.Dir(plugin),
	} {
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
	if err := os.WriteFile(filepath.Join(configDir, "config.json"), []byte(`{"remote_host":"dev@box"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "credentials", "pi", "auth.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "cloud-hypervisor.tmp"), []byte("dl"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillFile, []byte("# skill"), 0o644); err != nil {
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
		ConfigDir:      configDir,
		CacheDir:       cacheDir,
		OpenCodePlugin: plugin,
		TargetHome:     root,
		Out:            &dryBuf,
	}); err != nil {
		t.Fatalf("dry-run uninstall: %v", err)
	}
	for _, kept := range []string{binPath, stateRoot, configDir, cacheDir, skillFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("dry-run removed %s: %v", kept, err)
		}
	}

	// 2. KeepData + PurgeDeps should keep stateRoot and configDir, remove cacheDir/binary/runtime/SSH block/CH/plugin,
	//    and leave installed agent skills untouched.
	var keepBuf bytes.Buffer
	if err := mgr.Uninstall(context.Background(), UninstallOptions{
		KeepData:       true,
		PurgeDeps:      true,
		BinaryPath:     binPath,
		InstallDir:     binDir,
		ConfigDir:      configDir,
		CacheDir:       cacheDir,
		OpenCodePlugin: plugin,
		TargetHome:     root,
		Out:            &keepBuf,
	}); err != nil {
		t.Fatalf("keep-data uninstall: %v", err)
	}
	for _, kept := range []string{stateRoot, configDir, skillFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("keep-data should preserve %s: %v", kept, err)
		}
	}
	for _, removed := range []string{binPath, chPath, plugin, runtimeDir, cacheDir} {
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

	// 3. Full uninstall (KeepData=false) removes stateRoot and configDir while still leaving agent skills untouched.
	if err := mgr.Uninstall(context.Background(), UninstallOptions{
		BinaryPath: binPath,
		InstallDir: binDir,
		ConfigDir:  configDir,
		CacheDir:   cacheDir,
		TargetHome: root,
		Out:        &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("full uninstall: %v", err)
	}
	for _, removed := range []string{stateRoot, configDir} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed on full uninstall, err=%v", removed, err)
		}
	}
	if _, err := os.Stat(skillFile); err != nil {
		t.Fatalf("installed agent skill should never be removed by uninstall: %v", err)
	}

	// 4. Unsafe path guards refuse removing TargetHome, ~/.config, ~/.cache, ~/.local/share.
	badMgr := &Manager{StateRoot: root, SocketRoot: runtimeDir, SSHConfigPath: sshCfg}
	if err := badMgr.Uninstall(context.Background(), UninstallOptions{TargetHome: root, Out: &bytes.Buffer{}}); err == nil {
		t.Fatal("expected unsafe path error when StateRoot == TargetHome")
	}
	safeMgr := &Manager{StateRoot: filepath.Join(root, "state"), SocketRoot: runtimeDir, SSHConfigPath: sshCfg}
	if err := safeMgr.Uninstall(context.Background(), UninstallOptions{
		ConfigDir:  filepath.Join(root, ".config"),
		TargetHome: root,
		Out:        &bytes.Buffer{},
	}); err == nil {
		t.Fatal("expected unsafe path error when ConfigDir == ~/.config")
	}
	if err := safeMgr.Uninstall(context.Background(), UninstallOptions{
		CacheDir:   filepath.Join(root, ".cache"),
		TargetHome: root,
		Out:        &bytes.Buffer{},
	}); err == nil {
		t.Fatal("expected unsafe path error when CacheDir == ~/.cache")
	}
}
