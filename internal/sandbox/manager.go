package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bettermultiply/overstand/internal/chclient"
	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/sshconfig"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const (
	DefaultInstanceName = "default"
	DefaultWorkspaceTag = "hostworkspace"
)

// InstanceState is persisted as state.json per sandbox instance (daemon-optional design).
type InstanceState struct {
	Name           string                 `json:"name"`
	SSHAlias       string                 `json:"ssh_alias"`
	WorkDir        string                 `json:"work_dir"`
	Template       string                 `json:"template,omitempty"`
	SessionKey     string                 `json:"session_key,omitempty"`
	SessionSource  string                 `json:"session_source,omitempty"`
	OwnerAncestors []ProcessAnchor        `json:"owner_ancestors,omitempty"`
	OverstandBin   string                 `json:"overstand_bin,omitempty"`
	CPUs           int                    `json:"cpus"`
	MemoryMiB      int64                  `json:"memory_mib"`
	CID            int64                  `json:"cid"`
	SSHVsockPort   uint32                 `json:"ssh_vsock_port"`
	NetVsockPort   uint32                 `json:"net_vsock_port,omitempty"`
	FwdVsockPort   uint32                 `json:"fwd_vsock_port,omitempty"`
	NetMode        string                 `json:"net_mode,omitempty"`
	Ports          []netstack.PortMapping `json:"ports,omitempty"`
	InstanceDir    string                 `json:"instance_dir"`
	RuntimeDir     string                 `json:"runtime_dir"`
	RootfsCopy     string                 `json:"rootfs_copy"`
	KernelPath     string                 `json:"kernel_path"`
	InitramfsPath  string                 `json:"initramfs_path,omitempty"`
	APISocket      string                 `json:"api_socket"`
	VsockSocket    string                 `json:"vsock_socket"`
	VirtiofsSock   string                 `json:"virtiofs_socket"`
	ConsoleLog     string                 `json:"console_log"`
	VirtiofsdLog   string                 `json:"virtiofsd_log"`
	CHLog          string                 `json:"ch_log"`
	NetLog         string                 `json:"net_log,omitempty"`
	VirtiofsdPID   int                    `json:"virtiofsd_pid"`
	CHPID          int                    `json:"ch_pid"`
	NetPID         int                    `json:"net_pid,omitempty"`
	CreatedAt      time.Time              `json:"created_at"`
	ReusedExisting bool                   `json:"-"`
}

// InstanceStatus enriches InstanceState with live runtime status.
type InstanceStatus struct {
	InstanceState
	Status  string `json:"status"` // running | stopped
	VMState string `json:"vm_state,omitempty"`
}

// UpOptions configures launching a new sandbox instance.
type UpOptions struct {
	Name             string
	NewInstance      bool
	WorkDir          string
	Image            string // unified selector: local rootfs file path or saved template name
	Template         string
	Session          *SessionContext // optional override (defaults to CurrentSessionContext())
	Recreate         bool
	CPUs             int
	MemoryMiB        int64
	NetMode          string // "user" (default) or "none"
	Ports            []netstack.PortMapping
	KernelPath       string
	InitramfsPath    string
	BaseRootfsPath   string
	CloudHypervisor  string
	Virtiofsd        string
	OverstandBin     string
	WaitSSH          bool
	WaitTimeout      time.Duration
	DisableNetDaemon bool // for unit tests with mock binaries
}

// Manager orchestrates daemon-optional Cloud Hypervisor sandboxes on the local host.
type Manager struct {
	StateRoot     string // e.g. ~/.local/share/overstand
	SocketRoot    string // short path for Unix sockets (e.g. $XDG_RUNTIME_DIR/overstand or /tmp/overstand-<uid>)
	SSHConfigPath string // e.g. ~/.ssh/config
}

// NewDefaultManager constructs a Manager using standard XDG / user home locations.
func NewDefaultManager() (*Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve user home dir: %w", err)
	}

	stateRoot := os.Getenv("OVERSTAND_HOME")
	if stateRoot == "" {
		stateRoot = filepath.Join(home, ".local", "share", "overstand")
	}

	socketRoot := os.Getenv("OVERSTAND_RUNTIME_DIR")
	if socketRoot == "" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			socketRoot = filepath.Join(xdg, "overstand")
		} else {
			socketRoot = filepath.Join("/tmp", fmt.Sprintf("overstand-%d", os.Getuid()))
		}
	}

	sshConfig := os.Getenv("OVERSTAND_SSH_CONFIG")
	if sshConfig == "" {
		sshConfig = filepath.Join(home, ".ssh", "config")
	}

	return &Manager{
		StateRoot:     stateRoot,
		SocketRoot:    socketRoot,
		SSHConfigPath: sshConfig,
	}, nil
}

// SSHAliasForName returns the canonical "overstand" SSH host alias.
func SSHAliasForName(_ string) string {
	return CanonicalSSHHost
}

// InstanceNameFromTarget resolves an instance name ("default", "issue-101"),
// wildcard SSH alias ("issue-101.overstand"), or legacy alias ("overstand-dev")
// back to its canonical instance name.
func InstanceNameFromTarget(target string) string {
	target = strings.TrimSpace(target)
	if target == "" || target == CanonicalSSHHost {
		return DefaultInstanceName
	}
	suffix := "." + CanonicalSSHHost
	if strings.HasSuffix(target, suffix) {
		trimmed := strings.TrimSuffix(target, suffix)
		if trimmed != "" {
			return trimmed
		}
		return DefaultInstanceName
	}
	if strings.HasPrefix(target, "overstand-") {
		trimmed := strings.TrimPrefix(target, "overstand-")
		if trimmed != "" {
			return trimmed
		}
	}
	return target
}

func (m *Manager) instancesRoot() string {
	return filepath.Join(m.StateRoot, "instances")
}

func (m *Manager) instanceDir(name string) string {
	return filepath.Join(m.instancesRoot(), name)
}

func (m *Manager) stateFile(name string) string {
	return filepath.Join(m.instanceDir(name), "state.json")
}

func (m *Manager) runtimeDir(name string) string {
	return filepath.Join(m.SocketRoot, name)
}

// DefaultKernelPath returns the default guest kernel path under StateRoot.
func (m *Manager) DefaultKernelPath() string {
	if env := os.Getenv("OVERSTAND_KERNEL"); env != "" {
		return env
	}
	return filepath.Join(m.StateRoot, "images", "vmlinux")
}

// DefaultInitramfsPath returns the default guest initramfs path if configured or present.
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

// EnsureSSHConfig ensures the Ed25519 keypair exists and `Host overstand *.overstand`
// is registered in ~/.ssh/config.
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
		HostPattern:  "overstand *.overstand",
		User:         "root",
		IdentityFile: privKeyPath,
		OverstandBin: overstandBin,
		VsockPort:    vsock.DefaultSSHVsockPort,
	})
}

// RemoveSSHConfig removes the managed `Host overstand *.overstand` block from ~/.ssh/config.
func (m *Manager) RemoveSSHConfig() error {
	return sshconfig.RemoveHost(m.SSHConfigPath, CanonicalSSHHost)
}

func (m *Manager) loadStateByName(name string) (*InstanceState, error) {
	raw, err := os.ReadFile(m.stateFile(name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("sandbox %q not found (run `overstand up` first)", name)
		}
		return nil, fmt.Errorf("read state for %q: %w", name, err)
	}
	var st InstanceState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse state for %q: %w", name, err)
	}
	return &st, nil
}

// LoadState reads state.json for a named sandbox instance or SSH alias.
// Exact instance names (including derived names like "overstand-<hash>" when
// the workspace directory is named "overstand") take precedence over legacy
// "overstand-<alias>" prefix stripping.
func (m *Manager) LoadState(nameOrHost string) (*InstanceState, error) {
	rawTarget := strings.TrimSpace(nameOrHost)
	exact := rawTarget
	suffix := "." + CanonicalSSHHost
	if strings.HasSuffix(exact, suffix) {
		exact = strings.TrimSuffix(exact, suffix)
	}
	if exact != "" && exact != CanonicalSSHHost {
		if st, err := m.loadStateByName(exact); err == nil {
			return st, nil
		}
	}
	mapped := InstanceNameFromTarget(rawTarget)
	if mapped != exact {
		if st, err := m.loadStateByName(mapped); err == nil {
			return st, nil
		}
	}
	if exact != "" && exact != CanonicalSSHHost {
		return m.loadStateByName(exact)
	}
	return m.loadStateByName(mapped)
}

// Up launches virtiofsd + Cloud Hypervisor (+ optional user-space net-daemon),
// injects SSH access, and waits until ready.
// If a healthy sandbox with the resolved name is already running for WorkDir and
// opts.Recreate is false, Up is idempotent and returns the existing instance.
// Pass opts.Name or opts.NewInstance=true to run multiple parallel sandboxes for the same WorkDir.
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
		return nil, fmt.Errorf("stat work-dir %q: %w", absWorkDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("work-dir %q is not a directory", absWorkDir)
	}
	if absWorkDir == "/" {
		return nil, errors.New("refusing to mount host root '/' as work-dir")
	}

	netMode := strings.ToLower(strings.TrimSpace(opts.NetMode))
	if netMode == "" {
		netMode = "user"
	}
	if netMode != "user" && netMode != "none" {
		return nil, fmt.Errorf("invalid --net mode %q (supported: user, none)", opts.NetMode)
	}

	callerSession := CurrentSessionContext()
	if opts.Session != nil {
		callerSession = *opts.Session
	}

	if err := resolveImageOption(&opts); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		if opts.NewInstance {
			name = GenerateUniqueInstanceName(absWorkDir, func(cand string) bool {
				_, err := os.Stat(m.stateFile(cand))
				return err == nil
			})
		} else {
			name = m.resolveUpInstanceName(ctx, absWorkDir, callerSession)
		}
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

	// Idempotent reuse when this named sandbox is already running for the same workspace.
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

	// Ensure `Host overstand *.overstand` is registered early for deterministic SSH feedback.
	_ = m.EnsureSSHConfig(opts.OverstandBin)

	if err := m.preflightUpError(opts); err != nil {
		return nil, err
	}

	instDir := m.instanceDir(name)
	runDir := m.runtimeDir(name)
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		return nil, fmt.Errorf("create instance dir: %w", err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime dir: %w", err)
	}

	privKeyPath, pubKeyLine, err := sshconfig.EnsureKeypair(filepath.Join(m.StateRoot, "ssh"))
	if err != nil {
		return nil, fmt.Errorf("prepare ssh keypair: %w", err)
	}

	rootfsCopy := filepath.Join(instDir, "rootfs.raw")
	if err := CloneDiskReflink(opts.BaseRootfsPath, rootfsCopy); err != nil {
		return nil, fmt.Errorf("clone rootfs %s -> %s: %w", opts.BaseRootfsPath, rootfsCopy, err)
	}
	_ = os.Chmod(rootfsCopy, 0o600)

	cid := deriveCID(name)
	apiSock := filepath.Join(runDir, "ch.sock")
	vsockSock := filepath.Join(runDir, "vsock.sock")
	vfsSock := filepath.Join(runDir, "vfs.sock")
	for _, s := range []string{apiSock, vsockSock, vfsSock} {
		_ = os.Remove(s)
	}

	st := &InstanceState{
		Name:           name,
		SSHAlias:       CanonicalSSHHost,
		WorkDir:        absWorkDir,
		Template:       usedTemplate,
		SessionKey:     callerSession.SessionKey,
		SessionSource:  callerSession.SessionSource,
		OwnerAncestors: callerSession.Ancestors,
		OverstandBin:   opts.OverstandBin,
		CPUs:           opts.CPUs,
		MemoryMiB:      opts.MemoryMiB,
		CID:            cid,
		SSHVsockPort:   vsock.DefaultSSHVsockPort,
		NetVsockPort:   vsock.DefaultNetVsockPort,
		FwdVsockPort:   vsock.DefaultFwdVsockPort,
		NetMode:        netMode,
		Ports:          opts.Ports,
		InstanceDir:    instDir,
		RuntimeDir:     runDir,
		RootfsCopy:     rootfsCopy,
		KernelPath:     opts.KernelPath,
		InitramfsPath:  opts.InitramfsPath,
		APISocket:      apiSock,
		VsockSocket:    vsockSock,
		VirtiofsSock:   vfsSock,
		ConsoleLog:     filepath.Join(instDir, "console.log"),
		VirtiofsdLog:   filepath.Join(instDir, "virtiofsd.log"),
		CHLog:          filepath.Join(instDir, "cloud-hypervisor.log"),
		NetLog:         filepath.Join(instDir, "net-daemon.log"),
		CreatedAt:      time.Now().UTC(),
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = m.teardownState(context.Background(), st, false)
		}
	}()

	// 1. Launch virtiofsd strictly with --readonly so the guest can never mutate host files.
	sandboxMode := detectVirtiofsdSandboxMode()
	vfsArgs := buildVirtiofsdArgs(opts.Virtiofsd, vfsSock, absWorkDir, sandboxMode)
	vfsPID, err := startDetachedProcess(opts.Virtiofsd, vfsArgs, st.VirtiofsdLog)
	if err != nil {
		return nil, fmt.Errorf("start virtiofsd (%s): %w", opts.Virtiofsd, err)
	}
	st.VirtiofsdPID = vfsPID

	sockCtx, cancelSock := context.WithTimeout(ctx, 5*time.Second)
	err = waitForFile(sockCtx, vfsSock)
	cancelSock()
	if err != nil {
		return nil, fmt.Errorf("virtiofsd socket did not appear: %w%s", err, formatLogTail("virtiofsd.log", st.VirtiofsdLog, 15))
	}

	// 2. Launch Cloud Hypervisor listening on apiSock.
	chPID, err := startDetachedProcess(opts.CloudHypervisor, []string{"--api-socket", apiSock}, st.CHLog)
	if err != nil {
		return nil, fmt.Errorf("start cloud-hypervisor (%s): %w", opts.CloudHypervisor, err)
	}
	st.CHPID = chPID

	ch := chclient.New(apiSock)
	apiCtx, cancelAPI := context.WithTimeout(ctx, 5*time.Second)
	err = ch.WaitReady(apiCtx)
	cancelAPI()
	if err != nil {
		return nil, fmt.Errorf("cloud-hypervisor API not ready: %w%s", err, formatLogTail("cloud-hypervisor.log", st.CHLog, 15))
	}

	// 3. Configure and boot VM with direct kernel boot, virtio-fs (ro), vsock, and network params.
	pubB64 := base64.RawURLEncoding.EncodeToString([]byte(pubKeyLine))
	cmdline := fmt.Sprintf(
		"console=ttyS0 root=/dev/vda rw quiet overstand.workspace_tag=%s overstand.ssh_port=%d overstand.net=%s overstand.net_port=%d overstand.fwd_port=%d overstand.time=%d overstand.pubkey=%s",
		DefaultWorkspaceTag, st.SSHVsockPort, st.NetMode, st.NetVsockPort, st.FwdVsockPort, time.Now().Unix(), pubB64,
	)

	vmCfg := chclient.VmConfig{
		Cpus: &chclient.CpusConfig{
			BootVcpus: st.CPUs,
			MaxVcpus:  st.CPUs,
		},
		Memory: &chclient.MemoryConfig{
			Size:   st.MemoryMiB * 1024 * 1024,
			Shared: true, // required for vhost-user virtio-fs
		},
		Payload: chclient.PayloadConfig{
			Kernel:    st.KernelPath,
			Initramfs: st.InitramfsPath,
			Cmdline:   cmdline,
		},
		Disks: []chclient.DiskConfig{
			{Path: st.RootfsCopy, ImageType: "Raw"},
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
		Serial: &chclient.ConsoleConfig{
			Mode: "File",
			File: st.ConsoleLog,
		},
		Console: &chclient.ConsoleConfig{
			Mode: "Off",
		},
		Rng: &chclient.RngConfig{
			Src: "/dev/urandom",
		},
	}

	if err := ch.CreateVM(ctx, vmCfg); err != nil {
		return nil, fmt.Errorf("cloud-hypervisor vm.create: %w%s%s", err, formatLogTail("cloud-hypervisor.log", st.CHLog, 15), formatLogTail("virtiofsd.log", st.VirtiofsdLog, 15))
	}
	if err := ch.BootVM(ctx); err != nil {
		return nil, fmt.Errorf("cloud-hypervisor vm.boot: %w%s%s", err, formatLogTail("cloud-hypervisor.log", st.CHLog, 15), formatLogTail("virtiofsd.log", st.VirtiofsdLog, 15))
	}

	// 4. Persist state.json and ensure canonical `Host overstand *.overstand` in ~/.ssh/config.
	if err := m.saveState(st); err != nil {
		return nil, err
	}
	if err := sshconfig.UpsertHost(m.SSHConfigPath, sshconfig.HostEntry{
		Alias:        CanonicalSSHHost,
		HostPattern:  "overstand *.overstand",
		User:         "root",
		IdentityFile: privKeyPath,
		OverstandBin: opts.OverstandBin,
		VsockPort:    st.SSHVsockPort,
	}); err != nil {
		return nil, fmt.Errorf("update ssh config %s: %w", m.SSHConfigPath, err)
	}

	// 5. Start detached user-space net-daemon when networking or port forwarding is enabled.
	if !opts.DisableNetDaemon && (st.NetMode == "user" || len(st.Ports) > 0) && canSpawnNetDaemon(opts.OverstandBin) {
		netPID, err := startDetachedProcess(opts.OverstandBin, []string{"net-daemon", st.Name}, st.NetLog)
		if err != nil {
			return nil, fmt.Errorf("start user-space net-daemon: %w", err)
		}
		st.NetPID = netPID
		if err := m.saveState(st); err != nil {
			return nil, err
		}
	}

	// 6. Wait until guest standd + sshd answer over AF_VSOCK.
	if opts.WaitSSH {
		waitCtx, cancelWait := context.WithTimeout(ctx, opts.WaitTimeout)
		err = waitForSSHReady(waitCtx, st.VsockSocket, st.SSHVsockPort)
		cancelWait()
		if err != nil {
			return nil, fmt.Errorf("sandbox booted but SSH over vsock did not become ready: %w%s", err, formatLogTail("console.log", st.ConsoleLog, 25))
		}
	}

	cleanupOnErr = false
	return st, nil
}

func canSpawnNetDaemon(binPath string) bool {
	if binPath == "" || strings.HasSuffix(binPath, ".test") {
		return false
	}
	info, err := os.Stat(binPath)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// RunNetDaemon runs the rootless user-space IPv4 network stack and host-to-guest
// TCP port forwarders for a running sandbox instance until the VM exits or ctx cancels.
func (m *Manager) RunNetDaemon(ctx context.Context, nameOrHost string) error {
	st, err := m.LoadState(nameOrHost)
	if err != nil {
		return err
	}

	// 1. Start host-to-guest port forwarders if configured.
	_, stopFwds, err := netstack.StartPortForwarders(ctx, st.Ports, func(dctx context.Context) (net.Conn, error) {
		return vsock.DialCloudHypervisor(dctx, st.VsockSocket, st.FwdVsockPort)
	})
	if err != nil {
		return err
	}
	defer stopFwds()

	// If --net none was requested (only port forwarding active), wait until VM exits.
	if st.NetMode == "none" {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				if !processAlive(st.CHPID) {
					return nil
				}
			}
		}
	}

	// 2. Start pure-Go gVisor user-space IPv4 stack and bridge over guest vsock port 2223.
	ns, err := netstack.New(netstack.Config{})
	if err != nil {
		return fmt.Errorf("init user-space netstack: %w", err)
	}
	defer ns.Close()

	for {
		if ctx.Err() != nil {
			return nil
		}
		if !processAlive(st.CHPID) {
			return nil
		}

		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := vsock.DialCloudHypervisor(dialCtx, st.VsockSocket, st.NetVsockPort)
		cancel()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(250 * time.Millisecond):
				continue
			}
		}

		_ = ns.Bridge(ctx, conn)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func buildVirtiofsdArgs(binPath, sockPath, sharedDir, sandboxMode string) []string {
	out, _ := exec.Command(binPath, "--help").CombinedOutput()
	helpText := string(out)
	if strings.Contains(helpText, "--shared-dir") {
		return []string{
			"--socket-path", sockPath,
			"--shared-dir", sharedDir,
			"--readonly",
			"--cache", "auto",
			"--sandbox", sandboxMode,
		}
	}
	opts := fmt.Sprintf("source=%s,cache=auto", sharedDir)
	if sandboxMode == "none" || sandboxMode == "chroot" {
		opts += ",sandbox=chroot"
	} else {
		opts += ",sandbox=namespace"
	}
	args := []string{
		"--socket-path=" + sockPath,
		"-o", opts,
	}
	if strings.Contains(helpText, "--readonly") {
		args = append(args, "--readonly")
	}
	return args
}

// Down stops and removes the named sandbox instance. It intentionally keeps
// the `Host overstand *.overstand` stanza in ~/.ssh/config so `ssh overstand`
// always returns a clear `overstand` message instead of a DNS error.
func (m *Manager) Down(ctx context.Context, nameOrHost string) error {
	st, err := m.LoadState(nameOrHost)
	if err != nil {
		name := InstanceNameFromTarget(nameOrHost)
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
	for _, it := range items {
		if err := m.teardownState(ctx, &it.InstanceState, false); err != nil {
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

	terminatePID(st.NetPID, 1*time.Second)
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

	if st.SSHAlias != "" && st.SSHAlias != CanonicalSSHHost {
		_ = sshconfig.RemoveHost(m.SSHConfigPath, st.SSHAlias)
	}
	if cleanSSH {
		_ = m.RemoveSSHConfig()
	}
	return nil
}

// List enumerates all sandbox instances recorded on disk along with live process & VM state.
func (m *Manager) List(ctx context.Context) ([]InstanceStatus, error) {
	entries, err := os.ReadDir(m.instancesRoot())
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
		st, err := m.loadStateByName(entry.Name())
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
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *Manager) saveState(st *InstanceState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.stateFile(st.Name) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.stateFile(st.Name))
}

// CloneDiskReflink copies src to dst using CoW reflink when supported (Btrfs/XFS/APFS)
// and transparently falls back to a standard sparse-friendly file copy.
func CloneDiskReflink(src, dst string) error {
	_ = os.Remove(dst)
	if cpBin, err := exec.LookPath("cp"); err == nil {
		cmd := exec.Command(cpBin, "--reflink=auto", "--sparse=always", src, dst)
		if err := cmd.Run(); err == nil {
			return nil
		}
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
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func startDetachedProcess(bin string, args []string, logPath string) (int, error) {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("open log file %s: %w", logPath, err)
	}

	cmd := exec.Command(bin, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	_ = logFile.Close()
	return pid, nil
}

func waitForFile(ctx context.Context, path string) error {
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func waitForSSHReady(ctx context.Context, vsockSock string, port uint32) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := vsock.ProbeSSHReady(probeCtx, vsockSock, port)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("%w (last probe error: %v)", ctx.Err(), lastErr)
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func processAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && err != syscall.EPERM {
		return false
	}
	if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		s := string(raw)
		if idx := strings.LastIndex(s, ")"); idx > 0 && idx+2 < len(s) {
			if s[idx+2] == 'Z' {
				return false
			}
		}
	}
	return true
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

func deriveCID(name string) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return int64(3 + (h.Sum32() % 100000))
}

func isValidName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func resolveBinary(envVar, fallback string) string {
	if v := os.Getenv(envVar); v != "" {
		return v
	}
	return fallback
}

func resolveVirtiofsdBinary() string {
	if v := os.Getenv("OVERSTAND_VIRTIOFSD_BIN"); v != "" {
		return v
	}
	for _, candidate := range []string{
		"/usr/libexec/virtiofsd",
		"/usr/lib/virtiofsd",
		"/usr/lib/qemu/virtiofsd",
		"/usr/local/bin/virtiofsd",
	} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "virtiofsd"
}

func formatLogTail(label, path string, maxLines int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return fmt.Sprintf("\n--- %s (tail) ---\n%s", label, strings.Join(lines, "\n"))
}

// detectVirtiofsdSandboxMode picks the safest virtiofsd sandbox mode supported
// by the current host environment:
//   - non-root: "none" (unprivileged user namespaces often blocked on distros)
//   - root on initramfs/rootfs (where pivot_root(., .) returns EINVAL): "chroot"
//   - root on a normal mount root: "namespace"
func detectVirtiofsdSandboxMode() string {
	if os.Geteuid() != 0 {
		return "none"
	}
	if raw, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		rootMounts := 0
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 5 && fields[4] == "/" {
				rootMounts++
			}
		}
		// Only a single "/" mount (initramfs rootfs) cannot pivot_root.
		if rootMounts <= 1 {
			return "chroot"
		}
	}
	return "namespace"
}

// resolveImageOption maps the unified --image / OVERSTAND_IMAGE selector into
// either opts.BaseRootfsPath (for local files/paths) or opts.Template (for saved templates).
func resolveImageOption(opts *UpOptions) error {
	img := strings.TrimSpace(opts.Image)
	if img == "" && strings.TrimSpace(opts.Template) == "" && strings.TrimSpace(opts.BaseRootfsPath) == "" {
		img = strings.TrimSpace(os.Getenv("OVERSTAND_IMAGE"))
	}
	if img == "" {
		return nil
	}
	if strings.TrimSpace(opts.Template) != "" || strings.TrimSpace(opts.BaseRootfsPath) != "" {
		return fmt.Errorf("--image cannot be combined with --template or --rootfs")
	}
	if looksLikeImagePath(img) {
		opts.BaseRootfsPath = img
	} else {
		opts.Template = img
	}
	return nil
}

func looksLikeImagePath(s string) bool {
	if strings.ContainsRune(s, '/') || strings.ContainsRune(s, filepath.Separator) {
		return true
	}
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") {
		return true
	}
	lower := strings.ToLower(s)
	for _, ext := range []string{".raw", ".img", ".ext4", ".qcow2", ".bin"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	if fi, err := os.Stat(s); err == nil && !fi.IsDir() {
		return true
	}
	return false
}

// resolveUpInstanceName picks the sandbox name for an unnamed `overstand up`:
//  1. If a running sandbox for absWorkDir already belongs to callerSession, reuse its name.
//  2. If the default directory name is idle or owned by the same session, use it.
//  3. If the default directory name is actively owned by another live session,
//     allocate a fresh non-colliding name so parallel agent sessions stay isolated automatically.
func (m *Manager) resolveUpInstanceName(ctx context.Context, absWorkDir string, callerSession SessionContext) string {
	if items, err := m.List(ctx); err == nil {
		for _, it := range items {
			if it.Status != "running" {
				continue
			}
			wd := it.WorkDir
			if canonWD, err := CanonicalDir(wd); err == nil {
				wd = canonWD
			}
			if wd != absWorkDir {
				continue
			}
			if isSameLiveSession(callerSession, &it.InstanceState) {
				return it.Name
			}
		}
	}

	defName := DeriveInstanceName(absWorkDir)
	if existing, err := m.LoadState(defName); err == nil && processAlive(existing.CHPID) && existing.WorkDir == absWorkDir {
		if !isSameLiveSession(callerSession, existing) {
			return GenerateUniqueInstanceName(absWorkDir, func(cand string) bool {
				_, err := os.Stat(m.stateFile(cand))
				return err == nil
			})
		}
	}
	return defName
}
