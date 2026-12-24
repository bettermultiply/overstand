package sandbox

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// UninstallOptions controls `overstand uninstall` behavior.
type UninstallOptions struct {
	DryRun         bool
	KeepData       bool
	PurgeDeps      bool
	BinaryPath     string    // path to overstand binary to remove (defaults to current executable)
	InstallDir     string    // directory containing installed binaries (defaults to dir of BinaryPath)
	ConfigDir      string    // optional config/credentials directory (~/.config/overstand) to remove unless KeepData
	CacheDir       string    // optional cache directory (~/.cache/overstand) to remove
	OpenCodePlugin string    // optional OpenCode plugin path to remove when PurgeDeps is true
	ExtraRuntime   []string  // optional extra runtime directories to clean
	TargetHome     string    // user home directory used for unsafe-path validation
	Out            io.Writer // log output (defaults to os.Stdout)
}

// Uninstall removes overstand from the host: stops sandboxes, cleans managed
// SSH config blocks, deletes runtime sockets and cache, removes data/config
// (unless KeepData), optionally removes dependencies (PurgeDeps), and deletes
// the overstand binary. Installed agent skills are intentionally left untouched.
func (m *Manager) Uninstall(ctx context.Context, opts UninstallOptions) error {
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	logf := func(format string, args ...any) {
		prefix := "[uninstall] "
		if opts.DryRun {
			prefix = "[dry-run] "
		}
		fmt.Fprintf(out, prefix+format+"\n", args...)
	}

	targetHome := strings.TrimSpace(opts.TargetHome)
	if targetHome == "" {
		if h, err := os.UserHomeDir(); err == nil {
			targetHome = h
		}
	}

	if !opts.KeepData && isUnsafeUninstallPath(m.StateRoot, targetHome) {
		return fmt.Errorf("refusing to remove unsafe OVERSTAND_HOME path: %s", m.StateRoot)
	}
	configDir := strings.TrimSpace(opts.ConfigDir)
	if !opts.KeepData && configDir != "" && isUnsafeUninstallPath(configDir, targetHome) {
		return fmt.Errorf("refusing to remove unsafe OVERSTAND_CONFIG_DIR path: %s", configDir)
	}
	cacheDir := strings.TrimSpace(opts.CacheDir)
	if cacheDir != "" && isUnsafeUninstallPath(cacheDir, targetHome) {
		return fmt.Errorf("refusing to remove unsafe OVERSTAND_CACHE_DIR path: %s", cacheDir)
	}

	// 1. Stop all running sandboxes and any background idle watchdog.
	logf("Stopping all sandboxes")
	if !opts.DryRun {
		m.stopIdleWatchdog()
		if _, err := m.DownAll(ctx); err != nil {
			logf("Warning: stopping sandboxes: %v", err)
		}
	}

	// 2. Strip all OVERSTAND MANAGED blocks from SSH config.
	if m.SSHConfigPath != "" {
		hasBlocks, err := hasManagedSSHBlocks(m.SSHConfigPath)
		if err == nil && hasBlocks {
			logf("Stripping OVERSTAND MANAGED blocks from %s", m.SSHConfigPath)
			if !opts.DryRun {
				if err := stripAllManagedSSHBlocks(m.SSHConfigPath); err != nil {
					return fmt.Errorf("clean ssh config %s: %w", m.SSHConfigPath, err)
				}
			}
		}
	}

	// 3. Remove runtime socket directories.
	seenRuntime := map[string]bool{}
	rtDirs := append([]string{m.SocketRoot}, opts.ExtraRuntime...)
	for _, dir := range rtDirs {
		dir = filepath.Clean(strings.TrimSpace(dir))
		if dir == "" || dir == "." || seenRuntime[dir] {
			continue
		}
		seenRuntime[dir] = true
		if err := safeRemoveDir(dir, "runtime directory", targetHome, opts.DryRun, logf); err != nil {
			return err
		}
	}

	// 4. Remove cache directory (~/.cache/overstand).
	if cacheDir != "" {
		if err := safeRemoveDir(cacheDir, "OVERSTAND_CACHE_DIR", targetHome, opts.DryRun, logf); err != nil {
			return err
		}
	}

	// 5. Remove OVERSTAND_HOME and OVERSTAND_CONFIG_DIR unless --keep-data.
	if opts.KeepData {
		logf("Keeping OVERSTAND_HOME: %s", m.StateRoot)
		if configDir != "" {
			logf("Keeping OVERSTAND_CONFIG_DIR: %s", configDir)
		}
	} else {
		if err := safeRemoveDir(m.StateRoot, "OVERSTAND_HOME", targetHome, opts.DryRun, logf); err != nil {
			return err
		}
		if configDir != "" {
			if err := safeRemoveDir(configDir, "OVERSTAND_CONFIG_DIR", targetHome, opts.DryRun, logf); err != nil {
				return err
			}
		}
	}

	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		if exe, err := os.Executable(); err == nil {
			if resolved, err := filepath.EvalSymlinks(exe); err == nil {
				exe = resolved
			}
			binPath = exe
		}
	}
	installDir := strings.TrimSpace(opts.InstallDir)
	if installDir == "" && binPath != "" {
		installDir = filepath.Dir(binPath)
	}

	// 6. Optional dependency cleanup.
	if opts.PurgeDeps {
		if installDir != "" {
			chPath := filepath.Join(installDir, "cloud-hypervisor")
			if err := removeFileMaybeSudo(chPath, "cloud-hypervisor binary", opts.DryRun, logf); err != nil {
				return err
			}
		}
		if opts.OpenCodePlugin != "" {
			if err := removeFileMaybeSudo(opts.OpenCodePlugin, "OpenCode plugin", opts.DryRun, logf); err != nil {
				return err
			}
		}
		logf("Note: system packages (virtiofsd, debootstrap, e2fsprogs) are package-managed; remove them manually with your package manager if no longer needed.")
	}

	// 7. Remove overstand binary last (Linux allows unlinking a running binary).
	if binPath != "" {
		if err := removeFileMaybeSudo(binPath, "overstand binary", opts.DryRun, logf); err != nil {
			return err
		}
	}

	logf("Uninstall complete.")
	return nil
}

func isUnsafeUninstallPath(dir, targetHome string) bool {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." {
		return true
	}
	unsafe := map[string]bool{
		"/":          true,
		"/tmp":       true,
		"/usr":       true,
		"/usr/local": true,
		"/etc":       true,
		"/var":       true,
		"/home":      true,
		"/root":      true,
	}
	if unsafe[clean] {
		return true
	}
	checkHome := func(home string) bool {
		h := filepath.Clean(strings.TrimSpace(home))
		if h == "" || h == "." {
			return false
		}
		for _, protected := range []string{
			h,
			filepath.Join(h, ".config"),
			filepath.Join(h, ".cache"),
			filepath.Join(h, ".local"),
			filepath.Join(h, ".local", "share"),
			filepath.Join(h, ".ssh"),
		} {
			if clean == protected {
				return true
			}
		}
		return false
	}
	if checkHome(targetHome) {
		return true
	}
	if curHome, err := os.UserHomeDir(); err == nil && checkHome(curHome) {
		return true
	}
	return false
}

func safeRemoveDir(dir, label, targetHome string, dryRun bool, logf func(string, ...any)) error {
	if isUnsafeUninstallPath(dir, targetHome) {
		return fmt.Errorf("refusing to remove unsafe %s path: %s", label, dir)
	}
	if _, err := os.Lstat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	logf("Removing %s: %s", label, dir)
	if dryRun {
		return nil
	}
	return os.RemoveAll(dir)
}

func removeFileMaybeSudo(path, label string, dryRun bool, logf func(string, ...any)) error {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	logf("Removing %s: %s", label, path)
	if dryRun {
		return nil
	}
	err := os.Remove(path)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	if os.IsPermission(err) {
		if sudoBin, lookErr := exec.LookPath("sudo"); lookErr == nil {
			cmd := exec.Command(sudoBin, "rm", "-f", "--", path)
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if runErr := cmd.Run(); runErr != nil {
				return fmt.Errorf("remove %s with sudo: %w", path, runErr)
			}
			return nil
		}
		return fmt.Errorf("permission denied removing %s (re-run with sudo)", path)
	}
	return fmt.Errorf("remove %s: %w", path, err)
}

func hasManagedSSHBlocks(cfgPath string) (bool, error) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "# BEGIN OVERSTAND MANAGED:") {
			return true, nil
		}
	}
	return false, nil
}

func stripAllManagedSSHBlocks(cfgPath string) error {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lines := strings.Split(string(raw), "\n")
	var kept []string
	skip := false
	for _, line := range lines {
		if strings.HasPrefix(line, "# BEGIN OVERSTAND MANAGED:") {
			skip = true
			continue
		}
		if skip {
			if strings.HasPrefix(line, "# END OVERSTAND MANAGED:") {
				skip = false
			}
			continue
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	out := ""
	if len(kept) > 0 {
		out = strings.Join(kept, "\n") + "\n"
	}
	return os.WriteFile(cfgPath, []byte(out), 0o600)
}
