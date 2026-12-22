package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/bettermultiply/overstand/internal/chclient"
	"github.com/bettermultiply/overstand/internal/sshconfig"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const (
	DefaultInstanceName = "default"
	DefaultWorkspaceTag = "hostworkspace"
)

// InstanceState is persisted as state.json per sandbox instance (daemon-optional design).
type InstanceState struct {
	Name           string    `json:"name"`
	SSHAlias       string    `json:"ssh_alias"`
	WorkDir        string    `json:"work_dir"`
	Template       string    `json:"template,omitempty"`
	OverstandBin   string    `json:"overstand_bin,omitempty"`
	CPUs           int       `json:"cpus"`
	MemoryMiB      int64     `json:"memory_mib"`
	CID            int64     `json:"cid"`
	SSHVsockPort   uint32    `json:"ssh_vsock_port"`
	InstanceDir    string    `json:"instance_dir"`
	RuntimeDir     string    `json:"runtime_dir"`
	RootfsCopy     string    `json:"rootfs_copy"`
	KernelPath     string    `json:"kernel_path"`
	InitramfsPath  string    `json:"initramfs_path,omitempty"`
	APISocket      string    `json:"api_socket"`
	VsockSocket    string    `json:"vsock_socket"`
	VirtiofsSock   string    `json:"virtiofs_socket"`
	ConsoleLog     string    `json:"console_log"`
	VirtiofsdLog   string    `json:"virtiofsd_log"`
	CHLog          string    `json:"ch_log"`
	VirtiofsdPID   int       `json:"virtiofsd_pid"`
	CHPID          int       `json:"ch_pid"`
	CreatedAt      time.Time `json:"created_at"`
	ReusedExisting bool      `json:"-"`
}

// InstanceStatus enriches InstanceState with live runtime status.
type InstanceStatus struct {
	InstanceState
	Status  string `json:"status"` // "running" or "stopped"
	VMState string `json:"vm_state,omitempty"`
}

// UpOptions configures a new sandbox instance.
type UpOptions struct {
	Name             string
	WorkDir          string
	Template         string
	Recreate         bool
	CPUs             int
	MemoryMiB        int64
	KernelPath       string
	InitramfsPath    string
	BaseRootfsPath   string
	NetTap           string
	CloudHypervisor  string
	Virtiofsd        string
	VirtiofsdSandbox string
	OverstandBin     string
	WaitSSH          bool
	WaitTimeout      time.Duration
}

// Manager coordinates daemon-less sandbox instances on the host.
type Manager struct {
	StateRoot     string // e.g., ~/.local/share/overstand
	SocketRoot    string // short path under /tmp/overstand-<uid> to stay well within UNIX_PATH_MAX (108B)
	SSHConfigPath string // e.g., ~/.ssh/config
}

// NewDefaultManager constructs a Manager using standard XDG/home locations and environment overrides.
func NewDefaultManager() (*Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve user home dir: %w", err)
	}

	stateRoot := os.Getenv("OVERSTAND_HOME")
	if stateRoot == "" {
		if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
			stateRoot = filepath.Join(xdg, "overstand")
		} else {
			stateRoot = filepath.Join(home, ".local", "share", "overstand")
		}
	}

	sockRoot := os.Getenv("OVERSTAND_RUNTIME_DIR")
	if sockRoot == "" {
		sockRoot = filepath.Join(os.TempDir(), fmt.Sprintf("overstand-%d", os.Getuid()))
	}

	sshCfg := os.Getenv("OVERSTAND_SSH_CONFIG")
	if sshCfg == "" {
		sshCfg = filepath.Join(home, ".ssh", "config")
	}

	return &Manager{
		StateRoot:     stateRoot,
		SocketRoot:    sockRoot,
		SSHConfigPath: sshCfg,
	}, nil
}

// SSHAliasForName always returns the canonical "overstand" SSH host alias so
// agents never need to track or distinguish sandbox instance names.
func SSHAliasForName(_ string) string {
	return CanonicalSSHHost
}

// InstanceNameFromTarget resolves either an instance name ("default", "dev") or a legacy SSH host alias
// ("overstand", "overstand-dev") back to its canonical instance name.
func InstanceNameFromTarget(target string) string {
	target = strings.TrimSpace(target)
	if target == "" || target == CanonicalSSHHost {
		return DefaultInstanceName
	}
	if strings.HasPrefix(target, "overstand-") {
		return strings.TrimPrefix(target, "overstand-")
	}
	return target
}

func (m *Manager) instanceDir(name string) string {
	return filepath.Join(m.StateRoot, "instances", name)
}

func (m *Manager) runtimeDir(name string) string {
	return filepath.Join(m.SocketRoot, name)
}

func (m *Manager) stateFile(name string) string {
	return filepath.Join(m.instanceDir(name), "state.json")
}

// DefaultKernelPath returns the default guest kernel path under StateRoot.
func (m *Manager) DefaultKernelPath() string {
	if env := os.Getenv("OVERSTAND_KERNEL"); env != "" {
		return env
	}
	return filepath.Join(m.StateRoot, "images", "vmlinux")
}

// DefaultInitramfsPath returns the default guest initramfs path if present on disk.
func (m *Manager) DefaultInitramfsPath() string {
	if env := os.Getenv("OVERSTAND_INITRAMFS"); env != "" {
		return env
	}
	candidate := filepath.Join(m.StateRoot, "images", "initramfs.img")
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return ""
}

// DefaultRootfsPath returns the default guest rootfs base path under StateRoot.
func (m *Manager) DefaultRootfsPath() string {
	if env := os.Getenv("OVERSTAND_ROOTFS"); env != "" {
		return env
	}
	return filepath.Join(m.StateRoot, "images", "rootfs.raw")
}

// EnsureSSHConfig ensures the Ed25519 keypair exists and `Host overstand` is
// registered in ~/.ssh/config. Keeping `Host overstand` persistent means
// running `ssh overstand` when no sandbox is active immediately invokes
// `overstand dial` and prints an actionable hint (`run 'overstand up' first`)
// instead of falling through to a slow DNS resolution failure.
func (m *Manager) EnsureSSHConfig(overstandBin string) error {
	if overstandBin == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate current overstand binary: %w", err)
		}
		overstandBin, _ = filepath.Abs(exe)
	}
	privKeyPath, _, err := sshconfig.EnsureKeypair(filepath.Join(m.StateRoot, "ssh"))
	if err != nil {
		return fmt.Errorf("prepare ssh keypair: %w", err)
	}
	return sshconfig.UpsertHost(m.SSHConfigPath, sshconfig.HostEntry{
		Alias:        CanonicalSSHHost,
		User:         "root",
		IdentityFile: privKeyPath,
		OverstandBin: overstandBin,
		VsockPort:    vsock.DefaultSSHVsockPort,
	})
}

// RemoveSSHConfig removes the managed `Host overstand` block from ~/.ssh/config.
func (m *Manager) RemoveSSHConfig() error {
	return sshconfig.RemoveHost(m.SSHConfigPath, CanonicalSSHHost)
}

// LoadState reads state.json for a named sandbox instance.
func (m *Manager) LoadState(nameOrHost string) (*InstanceState, error) {
	name := InstanceNameFromTarget(nameOrHost)
	raw, err := os.ReadFile(m.stateFile(name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("sandbox %q does not exist (run `overstand up <work-dir>` first)", name)
		}
		return nil, fmt.Errorf("read sandbox state %s: %w", name, err)
	}
	var st InstanceState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse sandbox state %s: %w", name, err)
	}
	return &st, nil
}

// Up launches virtiofsd + Cloud Hypervisor, injects SSH access, and waits until ready.
// If a healthy sandbox is already running for the target WorkDir and opts.Recreate is false,
// Up is idempotent and returns the existing instance immediately.
func (m *Manager) Up(ctx context.Context, opts UpOptions) (*InstanceState, error) {
	if opts.WorkDir == "" {
		opts.WorkDir = "."
	}
	absWorkDir, err := CanonicalDir(opts.WorkDir)
	if err != nil {
		return nil, fmt.Errorf("resolve work-dir %q: %w", opts.WorkDir, err)
	}
	info, err := os.Stat(absWorkDir)
	if err != nil {
		return nil, fmt.Errorf("work-dir %q not accessible: %w", absWorkDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("work-dir %q is not a directory", absWorkDir)
	}
	if filepath.Clean(absWorkDir) == "/" {
		return nil, errors.New("refusing to mount host root '/' as work-dir")
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = DeriveInstanceName(absWorkDir)
	} else {
		name = InstanceNameFromTarget(name)
	}
	if !isValidName(name) {
		return nil, fmt.Errorf("invalid sandbox name %q (use letters, digits, '-' or '_')", name)
	}

	if opts.OverstandBin == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate current overstand binary: %w", err)
		}
		opts.OverstandBin, _ = filepath.Abs(exe)
	}
	if opts.WaitTimeout <= 0 {
		opts.WaitTimeout = 30 * time.Second
	}

	// Idempotent reuse when the sandbox for this workspace is already running.
	if existing, err := m.LoadState(name); err == nil {
		if processAlive(existing.CHPID) && !opts.Recreate && existing.WorkDir == absWorkDir {
			_ = m.EnsureSSHConfig(opts.OverstandBin)
			if opts.WaitSSH {
				probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				err := vsock.ProbeSSHReady(probeCtx, existing.VsockSocket, existing.SSHVsockPort)
				cancel()
				if err == nil {
					existing.ReusedExisting = true
					return existing, nil
				}
			} else {
				existing.ReusedExisting = true
				return existing, nil
			}
		}
		_ = m.Down(ctx, name)
	}

	// Resolve optional local template when no explicit --rootfs path was provided.
	usedTemplate := ""
	if opts.BaseRootfsPath == "" {
		tplName := strings.TrimSpace(opts.Template)
		if tplName == "" {
			tplName = m.DefaultTemplateName()
		}
		if tplName != "" {
			tpl, err := m.GetTemplate(tplName)
			if err != nil {
				return nil, err
			}
			usedTemplate = tpl.Name
			opts.BaseRootfsPath = tpl.RootfsPath
			if opts.KernelPath == "" && tpl.KernelPath != "" {
				opts.KernelPath = tpl.KernelPath
			}
			if opts.InitramfsPath == "" && tpl.InitramfsPath != "" {
				opts.InitramfsPath = tpl.InitramfsPath
			}
			if opts.CPUs <= 0 && tpl.DefaultCPUs > 0 {
				opts.CPUs = tpl.DefaultCPUs
			}
			if opts.MemoryMiB <= 0 && tpl.DefaultMemMiB > 0 {
				opts.MemoryMiB = tpl.DefaultMemMiB
			}
		}
	}

	if opts.CPUs <= 0 {
		opts.CPUs = 2
	}
	if opts.MemoryMiB <= 0 {
		opts.MemoryMiB = 2048
	}
	if opts.KernelPath == "" {
		opts.KernelPath = m.DefaultKernelPath()
	}
	if opts.InitramfsPath == "" {
		opts.InitramfsPath = m.DefaultInitramfsPath()
	}
	if opts.BaseRootfsPath == "" {
		opts.BaseRootfsPath = m.DefaultRootfsPath()
	}
	if opts.CloudHypervisor == "" {
		opts.CloudHypervisor = resolveBinary("OVERSTAND_CH_BIN", "cloud-hypervisor")
	}
	if opts.Virtiofsd == "" {
		opts.Virtiofsd = resolveVirtiofsdBinary()
	}

	// Ensure `Host overstand` is registered early so even if boot fails, subsequent
	// `ssh overstand` calls go through `overstand dial` with clear feedback.
	_ = m.EnsureSSHConfig(opts.OverstandBin)

	if err := m.preflightUpError(opts); err != nil {
		return nil, err
	}

	instDir := m.instanceDir(name)
	runDir := m.runtimeDir(name)
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		return nil, fmt.Errorf("create instance dir: %w", err)
	}
	_ = os.RemoveAll(runDir)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime socket dir: %w", err)
	}

	privKeyPath, pubKeyLine, err := sshconfig.EnsureKeypair(filepath.Join(m.StateRoot, "ssh"))
	if err != nil {
		return nil, fmt.Errorf("prepare ssh keypair: %w", err)
	}

	rootfsCopy := filepath.Join(instDir, "rootfs.raw")
	if err := CloneDiskReflink(opts.BaseRootfsPath, rootfsCopy); err != nil {
		return nil, fmt.Errorf("clone rootfs %s -> %s: %w", opts.BaseRootfsPath, rootfsCopy, err)
	}

	cid, err := m.allocateCID(name)
	if err != nil {
		return nil, err
	}

	st := &InstanceState{
		Name:          name,
		SSHAlias:      CanonicalSSHHost,
		WorkDir:       absWorkDir,
		Template:      usedTemplate,
		OverstandBin:  opts.OverstandBin,
		CPUs:          opts.CPUs,
		MemoryMiB:     opts.MemoryMiB,
		CID:           cid,
		SSHVsockPort:  vsock.DefaultSSHVsockPort,
		InstanceDir:   instDir,
		RuntimeDir:    runDir,
		RootfsCopy:    rootfsCopy,
		KernelPath:    opts.KernelPath,
		InitramfsPath: opts.InitramfsPath,
		APISocket:     filepath.Join(runDir, "ch-api.sock"),
		VsockSocket:   filepath.Join(runDir, "ch.vsock"),
		VirtiofsSock:  filepath.Join(runDir, "virtiofs.sock"),
		ConsoleLog:    filepath.Join(instDir, "console.log"),
		VirtiofsdLog:  filepath.Join(instDir, "virtiofsd.log"),
		CHLog:         filepath.Join(instDir, "ch.log"),
		CreatedAt:     time.Now().UTC(),
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = m.teardownState(context.Background(), st, false)
		}
	}()

	// 1. Launch virtiofsd (auto-detecting modern Rust virtiofsd vs legacy QEMU C virtiofsd).
	vfsdArgs := buildVirtiofsdArgs(opts.Virtiofsd, st.VirtiofsSock, st.WorkDir, opts.VirtiofsdSandbox)
	vfsdPID, err := spawnDetached(opts.Virtiofsd, vfsdArgs, st.VirtiofsdLog)
	if err != nil {
		return nil, fmt.Errorf("start virtiofsd (%s): %w", opts.Virtiofsd, err)
	}
	st.VirtiofsdPID = vfsdPID

	if err := waitForFile(ctx, st.VirtiofsSock, st.VirtiofsdPID, 5*time.Second); err != nil {
		logTail := readLogTail(st.VirtiofsdLog, 1024)
		return nil, fmt.Errorf("virtiofsd failed to create socket %s: %w\n%s", st.VirtiofsSock, err, logTail)
	}

	// 2. Launch cloud-hypervisor API server process.
	chPID, err := spawnDetached(opts.CloudHypervisor, []string{"--api-socket", st.APISocket}, st.CHLog)
	if err != nil {
		return nil, fmt.Errorf("start cloud-hypervisor (%s): %w", opts.CloudHypervisor, err)
	}
	st.CHPID = chPID

	waitCtx, cancel := context.WithTimeout(ctx, opts.WaitTimeout)
	defer cancel()

	ch := chclient.New(st.APISocket)
	if err := ch.WaitReady(waitCtx); err != nil {
		logTail := readLogTail(st.CHLog, 1024)
		return nil, fmt.Errorf("cloud-hypervisor API not ready: %w\n%s", err, logTail)
	}

	// 3. Configure and boot VM over REST API.
	pubB64 := base64.RawURLEncoding.EncodeToString([]byte(pubKeyLine))
	cmdline := fmt.Sprintf(
		"console=ttyS0 root=/dev/vda rw quiet overstand.workspace_tag=%s overstand.ssh_port=%d overstand.pubkey=%s",
		DefaultWorkspaceTag,
		st.SSHVsockPort,
		pubB64,
	)

	vmCfg := chclient.VmConfig{
		Cpus: &chclient.CpusConfig{
			BootVcpus: st.CPUs,
			MaxVcpus:  st.CPUs,
		},
		Memory: &chclient.MemoryConfig{
			Size:   st.MemoryMiB * 1024 * 1024,
			Shared: true,
		},
		Payload: chclient.PayloadConfig{
			Kernel:    st.KernelPath,
			Initramfs: st.InitramfsPath,
			Cmdline:   cmdline,
		},
		Disks: []chclient.DiskConfig{
			{
				Path:      st.RootfsCopy,
				Readonly:  false,
				ImageType: "Raw",
			},
		},
		Fs: []chclient.FsConfig{
			{
				Tag:       DefaultWorkspaceTag,
				Socket:    st.VirtiofsSock,
				NumQueues: 1,
				QueueSize: 1024,
			},
		},
		Vsock: &chclient.VsockConfig{
			CID:    st.CID,
			Socket: st.VsockSocket,
		},
		Rng:     &chclient.RngConfig{Src: "/dev/urandom"},
		Serial:  &chclient.ConsoleConfig{Mode: "File", File: st.ConsoleLog},
		Console: &chclient.ConsoleConfig{Mode: "Off"},
	}
	if opts.NetTap != "" {
		vmCfg.Net = []chclient.NetConfig{{Tap: opts.NetTap}}
	}

	if err := ch.CreateVM(waitCtx, vmCfg); err != nil {
		return nil, fmt.Errorf("cloud-hypervisor vm.create: %w", err)
	}
	if err := ch.BootVM(waitCtx); err != nil {
		return nil, fmt.Errorf("cloud-hypervisor vm.boot: %w", err)
	}

	// 4. Persist state.json and ensure canonical `Host overstand` in ~/.ssh/config.
	if err := m.saveState(st); err != nil {
		return nil, err
	}
	if err := sshconfig.UpsertHost(m.SSHConfigPath, sshconfig.HostEntry{
		Alias:        CanonicalSSHHost,
		User:         "root",
		IdentityFile: privKeyPath,
		OverstandBin: opts.OverstandBin,
		VsockPort:    st.SSHVsockPort,
	}); err != nil {
		return nil, fmt.Errorf("configure %s: %w", m.SSHConfigPath, err)
	}

	// 5. Optionally poll vsock until guest standd + sshd respond with SSH banner.
	if opts.WaitSSH {
		if err := waitForSSHOverVsock(waitCtx, st); err != nil {
			consoleTail := readLogTail(st.ConsoleLog, 1500)
			return nil, fmt.Errorf("guest booted but SSH over vsock did not become ready in time: %w\nconsole tail:\n%s", err, consoleTail)
		}
	}

	cleanupOnErr = false
	return st, nil
}

// buildVirtiofsdArgs adapts CLI arguments across modern Rust virtiofsd (`--shared-dir`, optional `--readonly`)
// and legacy QEMU C virtiofsd (`-o source=<dir> -o sandbox=chroot`, e.g. Debian 12 / Ubuntu 22.04).
func buildVirtiofsdArgs(binPath, sockPath, sharedDir, sandboxMode string) []string {
	helpOut, _ := exec.Command(binPath, "--help").CombinedOutput()
	helpText := string(helpOut)

	isLegacyC := strings.Contains(helpText, "-o source=")
	if helpText == "" || strings.Contains(helpText, "setgroups() failed") {
		if resolved, err := exec.LookPath(binPath); err == nil {
			if raw, rerr := os.ReadFile(resolved); rerr == nil && bytes.Contains(raw, []byte("source=%s")) && !bytes.Contains(raw, []byte("shared-dir")) {
				isLegacyC = true
			}
		}
	}

	if isLegacyC {
		sb := sandboxMode
		if sb == "" || sb == "none" {
			sb = "chroot"
		}
		return []string{
			"--socket-path=" + sockPath,
			"-o", "source=" + sharedDir,
			"-o", "sandbox=" + sb,
		}
	}

	sb := sandboxMode
	if sb == "" {
		if os.Geteuid() == 0 {
			sb = "namespace"
		} else {
			sb = "none"
		}
	}
	args := []string{
		"--socket-path", sockPath,
		"--shared-dir", sharedDir,
		"--sandbox", sb,
	}
	if helpText == "" || strings.Contains(helpText, "--readonly") {
		args = append(args, "--readonly")
	}
	return args
}

// Down stops and removes the named sandbox instance. It intentionally keeps
// the single `Host overstand` stanza in ~/.ssh/config so `ssh overstand`
// always returns a clear `overstand` message instead of a DNS error.
func (m *Manager) Down(ctx context.Context, nameOrHost string) error {
	name := InstanceNameFromTarget(nameOrHost)
	st, err := m.LoadState(name)
	if err != nil {
		_ = os.RemoveAll(m.runtimeDir(name))
		_ = os.RemoveAll(m.instanceDir(name))
		return err
	}
	return m.teardownState(ctx, st, false)
}

// DownAll destroys every recorded sandbox instance.
func (m *Manager) DownAll(ctx context.Context) (int, error) {
	items, err := m.List(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, item := range items {
		if err := m.Down(ctx, item.Name); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func (m *Manager) stopProcesses(ctx context.Context, st *InstanceState) {
	if st == nil {
		return
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if st.APISocket != "" && processAlive(st.CHPID) {
		ch := chclient.New(st.APISocket)
		_ = ch.ShutdownVM(shutdownCtx)
		_ = ch.ShutdownVMM(shutdownCtx)
	}

	terminatePID(st.CHPID, 2*time.Second)
	terminatePID(st.VirtiofsdPID, 1*time.Second)
}

func (m *Manager) teardownState(ctx context.Context, st *InstanceState, cleanSSH bool) error {
	if st == nil {
		return nil
	}
	m.stopProcesses(ctx, st)

	if st.RuntimeDir != "" {
		_ = os.RemoveAll(st.RuntimeDir)
	}
	if st.InstanceDir != "" {
		_ = os.RemoveAll(st.InstanceDir)
	}

	// Remove any legacy non-canonical per-instance SSH alias immediately; only
	// remove `Host overstand` when explicitly requested (cleanSSH=true).
	if st.SSHAlias != "" && st.SSHAlias != CanonicalSSHHost {
		_ = sshconfig.RemoveHost(m.SSHConfigPath, st.SSHAlias)
	}
	if cleanSSH {
		_ = m.RemoveSSHConfig()
	}
	return nil
}

// List returns all recorded sandboxes sorted by creation time.
func (m *Manager) List(ctx context.Context) ([]InstanceStatus, error) {
	instancesRoot := filepath.Join(m.StateRoot, "instances")
	entries, err := os.ReadDir(instancesRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read instances dir: %w", err)
	}

	var out []InstanceStatus
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		st, err := m.LoadState(entry.Name())
		if err != nil {
			continue
		}
		status := InstanceStatus{
			InstanceState: *st,
			Status:        "stopped",
		}
		if processAlive(st.CHPID) {
			status.Status = "running"
			infoCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			if info, err := chclient.New(st.APISocket).Info(infoCtx); err == nil {
				status.VMState = info.State
			}
			cancel()
		}
		out = append(out, status)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *Manager) saveState(st *InstanceState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	path := m.stateFile(st.Name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write state file: %w", err)
	}
	return os.Rename(tmp, path)
}

func (m *Manager) allocateCID(name string) (int64, error) {
	used := map[int64]bool{}
	items, _ := m.List(context.Background())
	for _, item := range items {
		used[item.CID] = true
	}

	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	candidate := int64(3 + (h.Sum32() % 60000))
	if name == DefaultInstanceName {
		candidate = 3
	}
	for i := 0; i < 1000; i++ {
		if !used[candidate] {
			return candidate, nil
		}
		candidate++
	}
	return 0, errors.New("unable to allocate free vsock CID")
}

// CloneDiskReflink creates a writable copy of src at dst, using `cp --reflink=auto --sparse=always`
// for instant CoW cloning on Btrfs/XFS and falling back to Go file copy if `cp` flags aren't supported.
func CloneDiskReflink(src, dst string) error {
	_ = os.Remove(dst)
	cmd := exec.Command("cp", "--reflink=auto", "--sparse=always", src, dst)
	if err := cmd.Run(); err == nil {
		return os.Chmod(dst, 0o600)
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

func spawnDetached(bin string, args []string, logPath string) (int, error) {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, fmt.Errorf("open log %s: %w", logPath, err)
	}
	defer logFile.Close()

	cmd := exec.Command(bin, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

func waitForFile(ctx context.Context, path string, pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()

	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if pid > 0 && !processAlive(pid) {
			return fmt.Errorf("process %d exited prematurely", pid)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func waitForSSHOverVsock(ctx context.Context, st *InstanceState) error {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		if !processAlive(st.CHPID) {
			return fmt.Errorf("cloud-hypervisor process %d exited during boot", st.CHPID)
		}
		probeCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		err := vsock.ProbeSSHReady(probeCtx, st.VsockSocket, st.SSHVsockPort)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err

		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last probe error: %v)", ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil || errors.Is(err, syscall.EPERM) {
		statPath := fmt.Sprintf("/proc/%d/stat", pid)
		if raw, rerr := os.ReadFile(statPath); rerr == nil {
			s := string(raw)
			if idx := strings.LastIndex(s, ") "); idx != -1 && len(s) > idx+2 {
				if s[idx+2] == 'Z' {
					return false
				}
			}
		}
		return true
	}
	return false
}

func terminatePID(pid int, grace time.Duration) {
	if !processAlive(pid) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func resolveBinary(envKey, fallback string) string {
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return fallback
}

func resolveVirtiofsdBinary() string {
	if v := os.Getenv("OVERSTAND_VIRTIOFSD_BIN"); v != "" {
		return v
	}
	if p, err := exec.LookPath("virtiofsd"); err == nil {
		return p
	}
	for _, candidate := range []string{
		"/usr/libexec/virtiofsd",
		"/usr/lib/virtiofsd",
		"/usr/lib/qemu/virtiofsd",
	} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return "virtiofsd"
}

func isValidName(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func readLogTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return ""
	}
	offset := info.Size() - maxBytes
	if offset < 0 {
		offset = 0
	}
	_, _ = f.Seek(offset, io.SeekStart)
	raw, _ := io.ReadAll(f)
	return strings.TrimSpace(string(raw))
}
