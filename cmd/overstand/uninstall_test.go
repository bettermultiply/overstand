package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func uninstallScriptPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "scripts", "uninstall.sh")
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatalf("resolve uninstall.sh path: %v", err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("uninstall.sh missing at %s: %v", abs, err)
	}
	return abs
}

func runUninstall(t *testing.T, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	cmdArgs := append([]string{uninstallScriptPath(t)}, args...)
	cmd := exec.Command("bash", cmdArgs...)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func setupFakeHost(t *testing.T) (env []string, paths map[string]string) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	homeDir := filepath.Join(root, "overstand-home")
	runtimeDir := filepath.Join(root, "runtime")
	sshDir := filepath.Join(root, ".ssh")
	pluginDir := filepath.Join(root, "opencode", "plugins")

	for _, d := range []string{binDir, homeDir, runtimeDir, sshDir, pluginDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	logFile := filepath.Join(root, "overstand.log")
	overstandBin := filepath.Join(binDir, "overstand")
	script := "#!/usr/bin/env bash\necho \"$*\" >> \"" + logFile + "\"\n"
	if err := os.WriteFile(overstandBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake overstand: %v", err)
	}

	chBin := filepath.Join(binDir, "cloud-hypervisor")
	if err := os.WriteFile(chBin, []byte("#!/usr/bin/env bash\n"), 0o755); err != nil {
		t.Fatalf("write fake cloud-hypervisor: %v", err)
	}

	pluginFile := filepath.Join(pluginDir, "overstand-session.ts")
	if err := os.WriteFile(pluginFile, []byte("export default {};\n"), 0o644); err != nil {
		t.Fatalf("write fake plugin: %v", err)
	}

	if err := os.WriteFile(filepath.Join(homeDir, "state.json"), []byte("{}"), 0o644); err != nil {
		t.Fatalf("write fake state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "vm.sock"), []byte(""), 0o600); err != nil {
		t.Fatalf("write fake sock: %v", err)
	}

	sshConfig := filepath.Join(sshDir, "config")
	sshContent := strings.Join([]string{
		"Host my-server",
		"  HostName 10.0.0.1",
		"  User alice",
		"",
		"# BEGIN OVERSTAND MANAGED: overstand-demo",
		"Host overstand-demo",
		"  HostName 127.0.0.1",
		"# END OVERSTAND MANAGED: overstand-demo",
		"",
		"Host another-box",
		"  HostName 10.0.0.2",
		"",
	}, "\n")
	if err := os.WriteFile(sshConfig, []byte(sshContent), 0o600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}

	env = []string{
		"HOME=" + root,
		"INSTALL_DIR=" + binDir,
		"OVERSTAND_HOME=" + homeDir,
		"OVERSTAND_RUNTIME_DIR=" + runtimeDir,
		"OVERSTAND_SSH_CONFIG=" + sshConfig,
		"OPENCODE_PLUGIN=" + pluginFile,
	}
	paths = map[string]string{
		"bin":     overstandBin,
		"ch":      chBin,
		"home":    homeDir,
		"runtime": runtimeDir,
		"ssh":     sshConfig,
		"plugin":  pluginFile,
		"log":     logFile,
	}
	return env, paths
}

func TestUninstallHelp(t *testing.T) {
	out, err := runUninstall(t, nil, "--help")
	if err != nil {
		t.Fatalf("--help failed: %v\n%s", err, out)
	}
	for _, flag := range []string{"--dry-run", "--keep-data", "--purge-deps"} {
		if !strings.Contains(out, flag) {
			t.Errorf("help output missing %s:\n%s", flag, out)
		}
	}
}

func TestUninstallDryRunMakesNoChanges(t *testing.T) {
	env, p := setupFakeHost(t)
	out, err := runUninstall(t, env, "--dry-run", "--purge-deps")
	if err != nil {
		t.Fatalf("--dry-run failed: %v\n%s", err, out)
	}
	for _, k := range []string{"bin", "ch", "home", "runtime", "ssh", "plugin"} {
		if _, err := os.Stat(p[k]); err != nil {
			t.Errorf("dry-run should not remove %s (%s): %v", k, p[k], err)
		}
	}
	if _, err := os.Stat(p["log"]); !os.IsNotExist(err) {
		t.Errorf("dry-run should not invoke overstand binary")
	}
	sshBytes, _ := os.ReadFile(p["ssh"])
	if !strings.Contains(string(sshBytes), "BEGIN OVERSTAND MANAGED") {
		t.Errorf("dry-run should not modify ssh config")
	}
}

func TestUninstallDefaultCleanAndPreserveDeps(t *testing.T) {
	env, p := setupFakeHost(t)
	out, err := runUninstall(t, env)
	if err != nil {
		t.Fatalf("default uninstall failed: %v\n%s", err, out)
	}

	logBytes, err := os.ReadFile(p["log"])
	if err != nil {
		t.Fatalf("expected fake overstand to be invoked: %v", err)
	}
	if !strings.Contains(string(logBytes), "down --all --clean-ssh") {
		t.Errorf("unexpected overstand args: %q", string(logBytes))
	}

	for _, k := range []string{"bin", "home", "runtime"} {
		if _, err := os.Stat(p[k]); !os.IsNotExist(err) {
			t.Errorf("expected %s (%s) to be removed", k, p[k])
		}
	}
	for _, k := range []string{"ch", "plugin"} {
		if _, err := os.Stat(p[k]); err != nil {
			t.Errorf("expected %s (%s) to be preserved without --purge-deps", k, p[k])
		}
	}

	info, err := os.Stat(p["ssh"])
	if err != nil {
		t.Fatalf("ssh config should remain: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("ssh config permissions = %o, want 0600", info.Mode().Perm())
	}
	sshBytes, _ := os.ReadFile(p["ssh"])
	sshText := string(sshBytes)
	if strings.Contains(sshText, "OVERSTAND MANAGED") || strings.Contains(sshText, "overstand-demo") {
		t.Errorf("managed block not stripped:\n%s", sshText)
	}
	if !strings.Contains(sshText, "Host my-server") || !strings.Contains(sshText, "Host another-box") {
		t.Errorf("user SSH entries were corrupted:\n%s", sshText)
	}
}

func TestUninstallKeepDataAndPurgeDeps(t *testing.T) {
	env, p := setupFakeHost(t)
	out, err := runUninstall(t, env, "--keep-data", "--purge-deps")
	if err != nil {
		t.Fatalf("uninstall --keep-data --purge-deps failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(p["home"]); err != nil {
		t.Errorf("expected OVERSTAND_HOME to be kept: %v", err)
	}
	for _, k := range []string{"bin", "ch", "plugin", "runtime"} {
		if _, err := os.Stat(p[k]); !os.IsNotExist(err) {
			t.Errorf("expected %s (%s) to be removed", k, p[k])
		}
	}
}

func TestUninstallRefusesUnsafeOverstandHome(t *testing.T) {
	env, _ := setupFakeHost(t)
	env = append(env, "OVERSTAND_HOME=/tmp")
	out, err := runUninstall(t, env)
	if err == nil {
		t.Fatalf("expected failure for unsafe OVERSTAND_HOME=/tmp, got success:\n%s", out)
	}
	if !strings.Contains(out, "Refusing to remove unsafe") {
		t.Errorf("unexpected error message:\n%s", out)
	}
}
