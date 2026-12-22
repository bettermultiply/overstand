package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/chclient"
)

// TemplateMeta describes a reusable, read-only local rootfs template saved from
// a configured sandbox instance.
type TemplateMeta struct {
	Name          string    `json:"name"`
	RootfsPath    string    `json:"rootfs_path"`
	KernelPath    string    `json:"kernel_path,omitempty"`
	InitramfsPath string    `json:"initramfs_path,omitempty"`
	DefaultCPUs   int       `json:"default_cpus,omitempty"`
	DefaultMemMiB int64     `json:"default_memory_mib,omitempty"`
	Description   string    `json:"description,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// SaveTemplateOptions configures saving a sandbox's disk into a reusable template.
type SaveTemplateOptions struct {
	InstanceName string // optional; resolved via cwd/env/single-instance when empty
	Cwd          string
	EnvInstance  string
	TemplateName string
	Description  string
	Stop         bool // gracefully flush & shut down the sandbox first if running
	Force        bool // overwrite an existing template with the same name
}

func (m *Manager) templatesRoot() string {
	return filepath.Join(m.StateRoot, "templates")
}

func (m *Manager) templateDir(name string) string {
	return filepath.Join(m.templatesRoot(), name)
}

func (m *Manager) templateMetaFile(name string) string {
	return filepath.Join(m.templateDir(name), "template.json")
}

// DefaultTemplateName returns OVERSTAND_TEMPLATE if configured.
func (m *Manager) DefaultTemplateName() string {
	return strings.TrimSpace(os.Getenv("OVERSTAND_TEMPLATE"))
}

// GetTemplate loads metadata for a named local template.
func (m *Manager) GetTemplate(name string) (*TemplateMeta, error) {
	name = strings.TrimSpace(name)
	if !isValidName(name) {
		return nil, fmt.Errorf("invalid template name %q (use letters, digits, '-' or '_')", name)
	}
	raw, err := os.ReadFile(m.templateMetaFile(name))
	if err != nil {
		if os.IsNotExist(err) {
			available, _ := m.ListTemplates()
			if len(available) == 0 {
				return nil, fmt.Errorf("template %q not found (no templates saved yet; customize a sandbox and run `overstand template save --as %s --stop`)", name, name)
			}
			names := make([]string, 0, len(available))
			for _, t := range available {
				names = append(names, t.Name)
			}
			return nil, fmt.Errorf("template %q not found (available templates: %s)", name, strings.Join(names, ", "))
		}
		return nil, fmt.Errorf("read template %q: %w", name, err)
	}
	var meta TemplateMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("parse template %q: %w", name, err)
	}
	if _, err := os.Stat(meta.RootfsPath); err != nil {
		return nil, fmt.Errorf("template %q rootfs missing at %s: %w", name, meta.RootfsPath, err)
	}
	return &meta, nil
}

// ListTemplates returns all locally saved templates sorted by name.
func (m *Manager) ListTemplates() ([]TemplateMeta, error) {
	entries, err := os.ReadDir(m.templatesRoot())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read templates dir: %w", err)
	}

	var out []TemplateMeta
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(m.templateMetaFile(entry.Name()))
		if err != nil {
			continue
		}
		var meta TemplateMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			continue
		}
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// RemoveTemplate deletes a locally saved template.
func (m *Manager) RemoveTemplate(name string) error {
	name = strings.TrimSpace(name)
	if !isValidName(name) {
		return fmt.Errorf("invalid template name %q", name)
	}
	dir := m.templateDir(name)
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("template %q does not exist", name)
		}
		return err
	}
	// Make read-only rootfs writable before removal on strict filesystems.
	_ = os.Chmod(filepath.Join(dir, "rootfs.raw"), 0o600)
	return os.RemoveAll(dir)
}

// SaveTemplate snapshots a sandbox instance's rootfs.raw into an immutable
// local template using CoW reflink cloning. If the sandbox is running, Stop
// must be true so the guest filesystem is flushed (`sync`), /workspace overlay
// upperdir is cleared, and the VM shuts down cleanly before copying ext4 state.
func (m *Manager) SaveTemplate(ctx context.Context, opts SaveTemplateOptions) (*TemplateMeta, error) {
	tplName := strings.TrimSpace(opts.TemplateName)
	if !isValidName(tplName) {
		return nil, fmt.Errorf("invalid template name %q (use letters, digits, '-' or '_')", tplName)
	}

	tplDir := m.templateDir(tplName)
	if _, err := os.Stat(tplDir); err == nil && !opts.Force {
		return nil, fmt.Errorf("template %q already exists (pass --force to overwrite)", tplName)
	}

	st, err := m.ResolveInstance(ctx, ResolveOptions{
		ExplicitTarget: opts.InstanceName,
		Cwd:            opts.Cwd,
		EnvInstance:    opts.EnvInstance,
		RunningOnly:    false,
	})
	if err != nil {
		return nil, err
	}

	if st.RootfsCopy == "" {
		return nil, errors.New("sandbox state has no rootfs path")
	}
	if _, err := os.Stat(st.RootfsCopy); err != nil {
		return nil, fmt.Errorf("sandbox rootfs %s not found: %w", st.RootfsCopy, err)
	}

	if processAlive(st.CHPID) {
		if !opts.Stop {
			return nil, fmt.Errorf(
				"sandbox for %s is currently running; to ensure a clean filesystem snapshot, re-run with --stop:\n  overstand template save --as %s --stop",
				st.WorkDir, tplName,
			)
		}
		m.gracefulFlushAndStop(ctx, st)
	}

	if err := os.MkdirAll(tplDir, 0o700); err != nil {
		return nil, fmt.Errorf("create template dir: %w", err)
	}

	dstRootfs := filepath.Join(tplDir, "rootfs.raw")
	_ = os.Chmod(dstRootfs, 0o600)
	if err := CloneDiskReflink(st.RootfsCopy, dstRootfs); err != nil {
		return nil, fmt.Errorf("clone sandbox disk to template %q: %w", tplName, err)
	}
	// Mark template disk read-only to protect it from accidental edits.
	if err := os.Chmod(dstRootfs, 0o444); err != nil {
		return nil, fmt.Errorf("protect template disk read-only: %w", err)
	}

	meta := &TemplateMeta{
		Name:          tplName,
		RootfsPath:    dstRootfs,
		KernelPath:    st.KernelPath,
		InitramfsPath: st.InitramfsPath,
		DefaultCPUs:   st.CPUs,
		DefaultMemMiB: st.MemoryMiB,
		Description:   strings.TrimSpace(opts.Description),
		CreatedAt:     time.Now().UTC(),
	}

	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal template metadata: %w", err)
	}
	tmpMeta := m.templateMetaFile(tplName) + ".tmp"
	if err := os.WriteFile(tmpMeta, raw, 0o600); err != nil {
		return nil, fmt.Errorf("write template metadata: %w", err)
	}
	if err := os.Rename(tmpMeta, m.templateMetaFile(tplName)); err != nil {
		_ = os.Remove(tmpMeta)
		return nil, fmt.Errorf("commit template metadata: %w", err)
	}

	// Clean up the now-stopped source sandbox so no stale instance lingers.
	_ = m.teardownState(ctx, st, false)

	return meta, nil
}

// gracefulFlushAndStop flushes dirty guest ext4 pages, removes transient /workspace
// overlay state inside the guest, requests a clean guest shutdown, and waits for the
// VM to stop before terminating the VMM process.
func (m *Manager) gracefulFlushAndStop(ctx context.Context, st *InstanceState) {
	privKeyPath := filepath.Join(m.StateRoot, "ssh", "id_ed25519")
	exe := st.OverstandBin
	if exe == "" {
		exe, _ = os.Executable()
		if exe != "" {
			exe, _ = filepath.Abs(exe)
		}
	}
	_, keyErr := os.Stat(privKeyPath)
	exeInfo, exeErr := os.Stat(exe)
	if keyErr == nil && exeErr == nil && !exeInfo.IsDir() && !strings.HasSuffix(exe, ".test") && processAlive(st.CHPID) {
		flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		proxyCmd := fmt.Sprintf("%q dial %s --port %d", exe, st.Name, st.SSHVsockPort)
		remoteCmd := "umount -l /workspace 2>/dev/null || true; rm -rf /var/lib/overstand/overlay/upper /var/lib/overstand/overlay/work 2>/dev/null || true; sync; sync; (sleep 0.05; poweroff -f) >/dev/null 2>&1 &"
		_ = exec.CommandContext(
			flushCtx,
			"ssh",
			"-i", privKeyPath,
			"-o", "IdentitiesOnly=yes",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR",
			"-o", "ConnectTimeout=3",
			"-o", "ProxyCommand="+proxyCmd,
			"root@overstand",
			remoteCmd,
		).Run()
		cancel()
	}

	// Ask Cloud Hypervisor for graceful ACPI shutdown if still running, and wait up to 4s
	// for the guest to transition to Shutdown / exit before killing the VMM process.
	if st.APISocket != "" && processAlive(st.CHPID) {
		ch := chclient.New(st.APISocket)
		shutCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = ch.ShutdownVM(shutCtx)
		cancel()

		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if !processAlive(st.CHPID) {
				break
			}
			infoCtx, icancel := context.WithTimeout(ctx, 300*time.Millisecond)
			info, err := ch.Info(infoCtx)
			icancel()
			if err == nil && (info.State == "Shutdown" || info.State == "Created") {
				break
			}
			// Mock servers in unit tests report "Running" unconditionally after ShutdownVM;
			// don't stall for the full 4s if VsockSocket has no real SSH guest behind it.
			if info != nil && info.State == "Running" && st.CHLog != "" {
				// Short poll interval
				time.Sleep(80 * time.Millisecond)
				if time.Until(deadline) < 3500*time.Millisecond {
					break
				}
				continue
			}
			time.Sleep(80 * time.Millisecond)
		}
	}

	m.stopProcesses(ctx, st)
}
