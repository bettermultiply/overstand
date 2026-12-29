package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/chclient"
	"github.com/bettermultiply/overstand/internal/guest"
	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/sshconfig"
	"github.com/bettermultiply/overstand/internal/syncproto"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const (
	DefaultStopTimeout = 10 * time.Second
	DefaultZstdLevel   = 3
)

// StopOptions configures gracefully stopping a running sandbox while preserving its disk.
type StopOptions struct {
	GraceTimeout time.Duration
	SkipIfActive bool   // re-verify zero active SSH sessions inside lock before stopping (used by GC)
	ClientID     string // restrict bulk stop (StopAll) to sandboxes owned by this client ID
}

// StopResult describes the outcome of stopping a sandbox instance.
type StopResult struct {
	Instance       *InstanceState
	AlreadyStopped bool
	SkippedActive  bool
}

// ArchiveOptions configures compressing a sandbox's disk into sparse zstd storage.
type ArchiveOptions struct {
	GraceTimeout  time.Duration
	StopIfRunning bool   // gracefully stop first if currently running
	ZstdLevel     int    // zstd compression level (default: 3)
	ClientID      string // restrict bulk archive (ArchiveAll) to sandboxes owned by this client ID
}

// ArchiveResult describes the outcome of archiving a sandbox instance.
type ArchiveResult struct {
	Instance        *InstanceState
	AlreadyArchived bool
	WasRunning      bool
	Stats           SparseArchiveStats
}

// WakeOptions configures restarting a stopped or archived sandbox instance from its preserved disk.
type WakeOptions struct {
	WorkDir             string
	WorkspaceSlot       string
	MirrorDir           string
	ForceSync           bool
	NoSync              bool
	ClientID            string
	Session             *SessionContext
	UpdateSession       bool
	ExtraAuthorizedKeys []string
	CPUs             int
	MemoryMiB        int64
	NetMode          string
	NetModeExplicit  bool
	Ports            []netstack.PortMapping
	IdleStop         string
	IdleArchive      string
	CloudHypervisor  string
	Virtiofsd        string
	OverstandBin     string
	WaitSSH          bool
	WaitTimeout      time.Duration
	DisableNetDaemon bool
}

func (m *Manager) lockFile(name string) string {
	return filepath.Join(m.StateRoot, "locks", name+".lock")
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isArchivedState(st *InstanceState) bool {
	return st != nil &&
		!processAlive(st.CHPID) &&
		st.ArchivedAt != nil &&
		st.RootfsArchive != "" &&
		fileExists(st.RootfsArchive)
}

// bootInstance spawns virtiofsd + cloud-hypervisor (+ optional net-daemon & idle watchdog)
// for an initialized InstanceState whose RootfsCopy already exists on disk.
func (m *Manager) bootInstance(
	ctx context.Context,
	st *InstanceState,
	preserveOverlay bool,
	waitSSH bool,
	waitTimeout time.Duration,
	disableNetDaemon bool,
) error {
	if waitTimeout <= 0 {
		waitTimeout = 30 * time.Second
	}
	if st.CtrlVsockPort == 0 {
		st.CtrlVsockPort = vsock.DefaultCtrlVsockPort
	}
	if st.SyncVsockPort == 0 {
		st.SyncVsockPort = vsock.DefaultSyncVsockPort
	}
	if st.ExportVsockPort == 0 {
		st.ExportVsockPort = vsock.DefaultExportVsockPort
	}
	if st.SSHVsockPort == 0 {
		st.SSHVsockPort = vsock.DefaultSSHVsockPort
	}
	if st.NetVsockPort == 0 {
		st.NetVsockPort = vsock.DefaultNetVsockPort
	}
	if st.FwdVsockPort == 0 {
		st.FwdVsockPort = vsock.DefaultFwdVsockPort
	}
	if st.CID == 0 {
		st.CID = deriveCID(st.Name)
	}
	if st.NetMode == "" {
		st.NetMode = "user"
	}

	chBin := st.CloudHypervisorBin
	if chBin == "" {
		chBin = resolveBinary("OVERSTAND_CH_BIN", "cloud-hypervisor")
		st.CloudHypervisorBin = chBin
	}
	vfsdBin := st.VirtiofsdBin
	if vfsdBin == "" {
		vfsdBin = resolveVirtiofsdBinary()
		st.VirtiofsdBin = vfsdBin
	}
	if st.OverstandBin == "" {
		if exe, err := os.Executable(); err == nil {
			st.OverstandBin, _ = filepath.Abs(exe)
		}
	}

	if err := m.ValidatePersistedReadOnlyMounts(st); err != nil {
		return err
	}

	runDir := m.runtimeDir(st.Name)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}
	st.RuntimeDir = runDir
	st.APISocket = filepath.Join(runDir, "ch.sock")
	st.VsockSocket = filepath.Join(runDir, "vsock.sock")
	st.VirtiofsSock = filepath.Join(runDir, "vfs.sock")
	for _, s := range []string{st.APISocket, st.VsockSocket, st.VirtiofsSock} {
		_ = os.Remove(s)
	}
	for i := range st.ReadOnlyMounts {
		st.ReadOnlyMounts[i].Tag = fmt.Sprintf("%s%d", ReadOnlyMountTagPrefix, i)
		st.ReadOnlyMounts[i].Socket = filepath.Join(runDir, fmt.Sprintf("virtiofs-m%d.sock", i))
		st.ReadOnlyMounts[i].Log = filepath.Join(st.InstanceDir, fmt.Sprintf("virtiofs-m%d.log", i))
		st.ReadOnlyMounts[i].PID = 0
		_ = os.Remove(st.ReadOnlyMounts[i].Socket)
	}

	privKeyPath, pubKeyLine, err := sshconfig.EnsureKeypair(filepath.Join(m.StateRoot, "ssh"))
	if err != nil {
		return fmt.Errorf("prepare ssh keypair: %w", err)
	}

	cleanupBoot := true
	defer func() {
		if cleanupBoot {
			m.stopProcessesHard(ctx, st)
			_ = os.RemoveAll(st.RuntimeDir)
			st.CHPID = 0
			st.VirtiofsdPID = 0
			st.NetPID = 0
			clearReadOnlyMountPIDs(st)
		}
	}()

	sandboxMode := detectVirtiofsdSandboxMode()
	mountless := strings.TrimSpace(st.WorkDir) == "" || IsWorkDirNone(st.WorkDir)
	if mountless {
		st.WorkDir = ""
		st.VirtiofsdPID = 0
		st.VirtiofsSock = ""
	} else {
		// 1. Launch virtiofsd strictly with --readonly so the guest can never mutate host files.
		// Immutable confined workspace clones safely enable --cache always.
		vfsArgs := buildVirtiofsdArgs(vfsdBin, st.VirtiofsSock, st.WorkDir, sandboxMode, isConfinedWorkspacePath(st.WorkDir))
		vfsPID, err := startDetachedProcess(vfsdBin, vfsArgs, st.VirtiofsdLog)
		if err != nil {
			return fmt.Errorf("start virtiofsd (%s): %w", vfsdBin, err)
		}
		st.VirtiofsdPID = vfsPID

		sockCtx, cancelSock := context.WithTimeout(ctx, 5*time.Second)
		err = waitForFile(sockCtx, st.VirtiofsSock)
		cancelSock()
		if err != nil {
			return fmt.Errorf("virtiofsd socket did not appear: %w%s", err, formatLogTail("virtiofsd.log", st.VirtiofsdLog, 15))
		}
	}

	// 1b. Launch an independent read-only virtiofsd process for each extra --mount directory.
	for i := range st.ReadOnlyMounts {
		rm := &st.ReadOnlyMounts[i]
		vfsArgs := buildVirtiofsdArgs(vfsdBin, rm.Socket, rm.HostPath, sandboxMode, false)
		vfsPID, err := startDetachedProcess(vfsdBin, vfsArgs, rm.Log)
		if err != nil {
			return fmt.Errorf("start virtiofsd for mount %s (%s): %w", rm.Target, vfsdBin, err)
		}
		rm.PID = vfsPID

		sockCtx, cancelSock := context.WithTimeout(ctx, 5*time.Second)
		err = waitForFile(sockCtx, rm.Socket)
		cancelSock()
		if err != nil {
			return fmt.Errorf("virtiofsd socket for mount %s did not appear: %w%s", rm.Target, err, formatLogTail(filepath.Base(rm.Log), rm.Log, 15))
		}
	}

	// 2. Launch Cloud Hypervisor listening on st.APISocket.
	chPID, err := startDetachedProcess(chBin, []string{"--api-socket", st.APISocket}, st.CHLog)
	if err != nil {
		return fmt.Errorf("start cloud-hypervisor (%s): %w", chBin, err)
	}
	st.CHPID = chPID

	ch := chclient.New(st.APISocket)
	apiCtx, cancelAPI := context.WithTimeout(ctx, 5*time.Second)
	err = ch.WaitReady(apiCtx)
	cancelAPI()
	if err != nil {
		return fmt.Errorf("cloud-hypervisor API not ready: %w%s", err, formatLogTail("cloud-hypervisor.log", st.CHLog, 15))
	}

	// 3. Configure and boot VM.
	preserveFlag := 0
	if preserveOverlay {
		preserveFlag = 1
	}
	wsTag := DefaultWorkspaceTag
	var fsCfgs []chclient.FsConfig
	if mountless {
		wsTag = WorkDirNone
	} else {
		fsCfgs = append(fsCfgs, chclient.FsConfig{
			Tag:       DefaultWorkspaceTag,
			Socket:    st.VirtiofsSock,
			NumQueues: 1,
			QueueSize: 1024,
		})
	}
	var roMountSpecs []guest.ReadOnlyMountSpec
	for _, rm := range st.ReadOnlyMounts {
		fsCfgs = append(fsCfgs, chclient.FsConfig{
			Tag:       rm.Tag,
			Socket:    rm.Socket,
			NumQueues: 1,
			QueueSize: 1024,
		})
		roMountSpecs = append(roMountSpecs, guest.ReadOnlyMountSpec{
			Tag:    rm.Tag,
			Target: rm.Target,
		})
	}
	allKeys := NormalizeAuthorizedKeys(append([]string{pubKeyLine}, st.ExtraAuthorizedKeys...)...)
	pubB64 := base64.RawURLEncoding.EncodeToString([]byte(strings.Join(allKeys, "\n")))
	cmdline := fmt.Sprintf(
		"console=ttyS0 root=/dev/vda rw quiet overstand.workspace_tag=%s overstand.ssh_port=%d overstand.net=%s overstand.net_port=%d overstand.fwd_port=%d overstand.ctrl_port=%d overstand.sync_port=%d overstand.export_port=%d overstand.preserve_overlay=%d overstand.time=%d overstand.pubkey=%s",
		wsTag, st.SSHVsockPort, st.NetMode, st.NetVsockPort, st.FwdVsockPort, st.CtrlVsockPort, st.SyncVsockPort, st.ExportVsockPort, preserveFlag, time.Now().Unix(), pubB64,
	)
	if len(roMountSpecs) > 0 {
		roJSON, err := json.Marshal(roMountSpecs)
		if err != nil {
			return fmt.Errorf("encode read-only mounts for kernel cmdline: %w", err)
		}
		cmdline += " overstand.ro_mounts=" + base64.RawURLEncoding.EncodeToString(roJSON)
	}

	vmCfg := chclient.VmConfig{
		Cpus: &chclient.CpusConfig{
			BootVcpus: st.CPUs,
			MaxVcpus:  st.CPUs,
		},
		Memory: &chclient.MemoryConfig{
			Size:   st.MemoryMiB * 1024 * 1024,
			Shared: !mountless || len(st.ReadOnlyMounts) > 0, // required for vhost-user virtio-fs
		},
		Payload: chclient.PayloadConfig{
			Kernel:    st.KernelPath,
			Initramfs: st.InitramfsPath,
			Cmdline:   cmdline,
		},
		Disks: []chclient.DiskConfig{
			{Path: st.RootfsCopy, ImageType: "Raw"},
		},
		Fs: fsCfgs,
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
		return fmt.Errorf("cloud-hypervisor vm.create: %w%s%s", err, formatLogTail("cloud-hypervisor.log", st.CHLog, 15), formatLogTail("virtiofsd.log", st.VirtiofsdLog, 15))
	}
	if err := ch.BootVM(ctx); err != nil {
		return fmt.Errorf("cloud-hypervisor vm.boot: %w%s%s", err, formatLogTail("cloud-hypervisor.log", st.CHLog, 15), formatLogTail("virtiofsd.log", st.VirtiofsdLog, 15))
	}

	now := time.Now().UTC()
	st.LastActiveAt = &now
	st.StoppedAt = nil
	st.ArchivedAt = nil
	st.NetPID = 0

	// 4. Persist state.json, touch activity stamp, and ensure `Host overstand *.overstand`.
	if err := m.saveState(st); err != nil {
		return err
	}
	m.TouchActivity(st.Name)
	if err := sshconfig.UpsertHost(m.SSHConfigPath, sshconfig.HostEntry{
		Alias:        CanonicalSSHHost,
		HostPattern:  "overstand *.overstand",
		User:         "root",
		IdentityFile: privKeyPath,
		OverstandBin: st.OverstandBin,
		VsockPort:    st.SSHVsockPort,
	}); err != nil {
		return fmt.Errorf("update ssh config %s: %w", m.SSHConfigPath, err)
	}

	// 5. Start detached user-space net-daemon when networking or port forwarding is enabled.
	if !disableNetDaemon && (st.NetMode == "user" || len(st.Ports) > 0) && canSpawnNetDaemon(st.OverstandBin) {
		netPID, err := startDetachedProcess(st.OverstandBin, []string{"net-daemon", st.Name}, st.NetLog)
		if err != nil {
			return fmt.Errorf("start user-space net-daemon: %w", err)
		}
		st.NetPID = netPID
		if err := m.saveState(st); err != nil {
			return err
		}
	}

	// 6. Wait until guest standd + sshd answer over AF_VSOCK.
	if waitSSH {
		waitCtx, cancelWait := context.WithTimeout(ctx, waitTimeout)
		err = waitForSSHReady(waitCtx, st.VsockSocket, st.SSHVsockPort)
		cancelWait()
		if err != nil {
			return fmt.Errorf("sandbox booted but SSH over vsock did not become ready: %w%s", err, formatLogTail("console.log", st.ConsoleLog, 25))
		}
	}

	// 7. Ensure single-instance self-terminating idle watchdog is running when enabled.
	m.ensureIdleWatchdog(st, disableNetDaemon)

	cleanupBoot = false
	return nil
}

// HotSyncInstance streams changed files from mirrorDir into a running sandbox's /workspace
// (OverlayFS upperdir) over local AF_VSOCK without restarting the VM or clearing build artifacts.
func (m *Manager) HotSyncInstance(ctx context.Context, st *InstanceState, mirrorDir string, force bool) (*syncproto.ResultResponse, error) {
	if st == nil {
		return nil, fmt.Errorf("hot-sync requires a valid instance state")
	}
	if strings.TrimSpace(mirrorDir) == "" {
		return nil, fmt.Errorf("hot-sync requires a non-empty mirror directory")
	}
	syncPort := st.SyncVsockPort
	if syncPort == 0 {
		syncPort = vsock.DefaultSyncVsockPort
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := vsock.DialCloudHypervisor(dialCtx, st.VsockSocket, syncPort)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("connect to guest workspace hot-sync vsock port %d: %w (guest standd may be outdated; rebuild the guest image or pass --recreate)", syncPort, err)
	}
	return syncproto.SyncToConn(conn, mirrorDir, force)
}

// EnsureRunning guarantees that the named sandbox instance is booted and SSH-ready.
//   - If the sandbox was archived, EnsureRunning sparsely decompresses RootfsArchive -> RootfsCopy,
//     boots with `overstand.preserve_overlay=1`, and sets `st.RestartedFrom = "archived"`.
//   - If the sandbox was stopped, EnsureRunning boots RootfsCopy with `overstand.preserve_overlay=1`
//     and sets `st.RestartedFrom = "stopped"`.
func (m *Manager) EnsureRunning(ctx context.Context, nameOrHost string, opts WakeOptions) (*InstanceState, error) {
	initial, err := m.LoadState(nameOrHost)
	if err != nil {
		return nil, err
	}
	name := initial.Name

	extraKeys := NormalizeAuthorizedKeys(opts.ExtraAuthorizedKeys...)
	hasNewKey := false
	if len(extraKeys) > 0 {
		existingSet := make(map[string]bool, len(initial.ExtraAuthorizedKeys))
		for _, k := range initial.ExtraAuthorizedKeys {
			existingSet[strings.TrimSpace(k)] = true
		}
		for _, k := range extraKeys {
			if !existingSet[k] {
				hasNewKey = true
				break
			}
		}
	}
	newWorkDir := strings.TrimSpace(opts.WorkDir)
	mirrorDir := strings.TrimSpace(opts.MirrorDir)
	wantsHotSync := mirrorDir != "" && !opts.NoSync
	wantsWorkspaceRefresh := mirrorDir == "" && newWorkDir != "" &&
		filepath.Clean(newWorkDir) != filepath.Clean(initial.WorkDir) &&
		!WorkspaceSnapshotsEqual(initial.WorkDir, newWorkDir)
	newClientID := strings.TrimSpace(opts.ClientID) != "" && initial.ClientID == ""
	hasOverrides := wantsHotSync || wantsWorkspaceRefresh || newClientID || opts.UpdateSession || hasNewKey || opts.CPUs > 0 || opts.MemoryMiB > 0 || opts.NetModeExplicit || len(opts.Ports) > 0 || opts.IdleStop != "" || opts.IdleArchive != ""

	// Fast unlocked check when already running and healthy.
	if processAlive(initial.CHPID) && !hasOverrides {
		if opts.WaitSSH {
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			probeErr := vsock.ProbeSSHReady(probeCtx, initial.VsockSocket, initial.SSHVsockPort)
			cancel()
			if probeErr == nil {
				m.TouchActivity(name)
				m.ensureIdleWatchdog(initial, opts.DisableNetDaemon)
				initial.ReusedExisting = true
				return initial, nil
			}
		} else {
			m.TouchActivity(name)
			m.ensureIdleWatchdog(initial, opts.DisableNetDaemon)
			initial.ReusedExisting = true
			return initial, nil
		}
	}

	var result *InstanceState
	err = withInstanceLock(m.lockFile(name), func() error {
		st, err := m.loadStateByName(name)
		if err != nil {
			return err
		}

		if cid := strings.TrimSpace(opts.ClientID); cid != "" && st.ClientID == "" {
			st.ClientID = cid
		}
		if opts.IdleStop != "" {
			st.IdleStop = opts.IdleStop
		}
		if opts.IdleArchive != "" {
			st.IdleArchive = opts.IdleArchive
		}

		if len(extraKeys) > 0 {
			st.ExtraAuthorizedKeys = NormalizeAuthorizedKeys(append(st.ExtraAuthorizedKeys, extraKeys...)...)
		}

		needsWorkspaceRefresh := mirrorDir == "" && newWorkDir != "" &&
			filepath.Clean(newWorkDir) != filepath.Clean(st.WorkDir) &&
			!WorkspaceSnapshotsEqual(st.WorkDir, newWorkDir)

		wakeSource := "stopped"
		// Re-check inside lock in case a concurrent caller already woke this sandbox.
		if processAlive(st.CHPID) {
			if needsWorkspaceRefresh {
				// Smoothly restart the running VM onto the updated legacy snapshot while
				// preserving the guest disk and caches (resetting only the OverlayFS upper layer).
				m.gracefulShutdownProcesses(ctx, st, DefaultStopTimeout)
				wakeSource = "workspace-refresh"
			} else {
				if newClientID || opts.IdleStop != "" || opts.IdleArchive != "" || hasNewKey {
					_ = m.saveState(st)
				}
				m.ensureIdleWatchdog(st, opts.DisableNetDaemon)
				ready := true
				if opts.WaitSSH {
					probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					probeErr := vsock.ProbeSSHReady(probeCtx, st.VsockSocket, st.SSHVsockPort)
					cancel()
					ready = (probeErr == nil)
				}
				if ready {
					if wantsHotSync {
						res, syncErr := m.HotSyncInstance(ctx, st, mirrorDir, opts.ForceSync)
						if syncErr != nil {
							return syncErr
						}
						st.HotSynced = (res.Updated > 0 || res.Deleted > 0)
						st.HotSyncUpdated = res.Updated
						st.HotSyncDeleted = res.Deleted
					}
					m.TouchActivity(name)
					st.ReusedExisting = true
					result = st
					return nil
				}
				// CHPID is alive, but SSH probe failed; shut down hung processes before rebooting disk.
				m.gracefulShutdownProcesses(ctx, st, 2*time.Second)
			}
		}

		// Clean up any leftover helper daemons from an unexpected VM crash.
		terminatePID(st.NetPID, 500*time.Millisecond)
		terminatePID(st.VirtiofsdPID, 500*time.Millisecond)
		terminateReadOnlyMountDaemons(st, 500*time.Millisecond)

		if needsWorkspaceRefresh {
			st.WorkDir = newWorkDir
		}
		if isArchivedState(st) || (st.RootfsArchive != "" && fileExists(st.RootfsArchive) && !fileExists(st.RootfsCopy)) {
			wakeSource = "archived"
			if st.RootfsCopy == "" {
				st.RootfsCopy = filepath.Join(st.InstanceDir, "rootfs.raw")
			}
			archivePath := st.RootfsArchive
			if _, err := RestoreSparseZstd(ctx, archivePath, st.RootfsCopy); err != nil {
				return fmt.Errorf("restore archived disk for sandbox %q: %w", st.Name, err)
			}
			// Commit decompressed stopped state before unlinking archive or booting VM, so any
			// transient boot error (e.g. busy host port) leaves a valid stopped disk on disk.
			st.ArchivedAt = nil
			st.ArchiveBytes = 0
			st.RootfsArchive = ""
			if err := m.saveState(st); err != nil {
				return err
			}
			if archivePath != st.RootfsCopy {
				_ = os.Remove(archivePath)
			}
		}

		if opts.UpdateSession && opts.Session != nil {
			st.SessionKey = opts.Session.SessionKey
			st.SessionSource = opts.Session.SessionSource
			st.OwnerAncestors = opts.Session.Ancestors
		}
		if opts.CPUs > 0 {
			st.CPUs = opts.CPUs
		}
		if opts.MemoryMiB > 0 {
			st.MemoryMiB = opts.MemoryMiB
		}
		if opts.NetModeExplicit && opts.NetMode != "" {
			st.NetMode = opts.NetMode
		}
		if len(opts.Ports) > 0 {
			st.Ports = opts.Ports
		}
		if opts.CloudHypervisor != "" {
			st.CloudHypervisorBin = opts.CloudHypervisor
		}
		if opts.Virtiofsd != "" {
			st.VirtiofsdBin = opts.Virtiofsd
		}
		if opts.OverstandBin != "" {
			st.OverstandBin = opts.OverstandBin
		}

		chBin := st.CloudHypervisorBin
		if chBin == "" {
			chBin = resolveBinary("OVERSTAND_CH_BIN", "cloud-hypervisor")
		}
		vfsdBin := st.VirtiofsdBin
		if vfsdBin == "" {
			vfsdBin = resolveVirtiofsdBinary()
		}
		preflightWD := st.WorkDir
		if strings.TrimSpace(preflightWD) == "" {
			preflightWD = WorkDirNone
		}
		if err := m.preflightUpError(UpOptions{
			WorkDir:          preflightWD,
			RequireVirtiofsd: len(st.ReadOnlyMounts) > 0,
			CloudHypervisor:  chBin,
			Virtiofsd:        vfsdBin,
			KernelPath:       st.KernelPath,
			BaseRootfsPath:   st.RootfsCopy,
		}); err != nil {
			return err
		}

		preserveOverlay := !needsWorkspaceRefresh
		if err := m.bootInstance(ctx, st, preserveOverlay, opts.WaitSSH, opts.WaitTimeout, opts.DisableNetDaemon); err != nil {
			return err
		}
		if wantsHotSync {
			res, syncErr := m.HotSyncInstance(ctx, st, mirrorDir, opts.ForceSync)
			if syncErr != nil {
				return syncErr
			}
			st.HotSynced = (res.Updated > 0 || res.Deleted > 0)
			st.HotSyncUpdated = res.Updated
			st.HotSyncDeleted = res.Deleted
		}
		st.RestartedFrom = wakeSource
		st.WorkspaceRefreshed = needsWorkspaceRefresh
		result = st
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Stop gracefully shuts down the guest OS of a running sandbox, stops its host VMM/helper
// processes in safe order (VM first, then net-daemon and virtiofsd), removes transient
// runtime sockets, and preserves `rootfs.raw` + `state.json` so the sandbox can be restarted.
func (m *Manager) Stop(ctx context.Context, nameOrHost string, opts StopOptions) (*StopResult, error) {
	initial, err := m.LoadState(nameOrHost)
	if err != nil {
		return nil, err
	}
	name := initial.Name
	grace := opts.GraceTimeout
	if grace <= 0 {
		grace = DefaultStopTimeout
	}

	var res *StopResult
	err = withInstanceLock(m.lockFile(name), func() error {
		st, err := m.loadStateByName(name)
		if err != nil {
			return err
		}

		// Preserve archived state if already archived.
		if isArchivedState(st) {
			if st.RuntimeDir != "" {
				_ = os.RemoveAll(st.RuntimeDir)
			}
			res = &StopResult{
				Instance:       st,
				AlreadyStopped: true,
			}
			return nil
		}

		now := time.Now().UTC()
		activeSessions, lastActive, _ := m.inspectInstanceActivity(st, now)
		if opts.SkipIfActive && activeSessions > 0 {
			res = &StopResult{
				Instance:      st,
				SkippedActive: true,
			}
			return nil
		}

		wasRunning := processAlive(st.CHPID)
		if wasRunning {
			m.gracefulShutdownProcesses(ctx, st, grace)
		} else {
			terminatePID(st.NetPID, 500*time.Millisecond)
			terminatePID(st.VirtiofsdPID, 500*time.Millisecond)
			terminateReadOnlyMountDaemons(st, 500*time.Millisecond)
		}

		if st.RuntimeDir != "" {
			_ = os.RemoveAll(st.RuntimeDir)
		}
		st.CHPID = 0
		st.VirtiofsdPID = 0
		st.NetPID = 0
		clearReadOnlyMountPIDs(st)
		if !lastActive.IsZero() {
			st.LastActiveAt = &lastActive
		}
		if st.StoppedAt == nil || wasRunning {
			stoppedNow := time.Now().UTC()
			st.StoppedAt = &stoppedNow
		}
		if err := m.saveState(st); err != nil {
			return err
		}
		res = &StopResult{
			Instance:       st,
			AlreadyStopped: !wasRunning,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// StopAll gracefully stops all currently running sandboxes while preserving their disks.
// When opts.ClientID is non-empty, only sandboxes owned by that client ID are stopped.
func (m *Manager) StopAll(ctx context.Context, opts StopOptions) (int, error) {
	var (
		items []InstanceStatus
		err   error
	)
	if cid := strings.TrimSpace(opts.ClientID); cid != "" {
		items, err = m.ListClientSandboxes(ctx, cid)
	} else {
		items, err = m.List(ctx)
	}
	if err != nil {
		return 0, err
	}
	stoppedCount := 0
	for _, it := range items {
		if it.Status != "running" {
			continue
		}
		res, err := m.Stop(ctx, it.Name, opts)
		if err != nil {
			return stoppedCount, err
		}
		if !res.AlreadyStopped && !res.SkippedActive {
			stoppedCount++
		}
	}
	return stoppedCount, nil
}

// Archive compresses a sandbox's raw ext4 disk into a sparse-preserving zstd archive
// (`rootfs.raw.ost.zst`) and removes the uncompressed `rootfs.raw`.
// If the sandbox is running and opts.StopIfRunning is true, Archive gracefully shuts it down first.
func (m *Manager) Archive(ctx context.Context, nameOrHost string, opts ArchiveOptions) (*ArchiveResult, error) {
	initial, err := m.LoadState(nameOrHost)
	if err != nil {
		return nil, err
	}
	name := initial.Name
	grace := opts.GraceTimeout
	if grace <= 0 {
		grace = DefaultStopTimeout
	}
	level := opts.ZstdLevel
	if level <= 0 {
		level = DefaultZstdLevel
	}

	var res *ArchiveResult
	err = withInstanceLock(m.lockFile(name), func() error {
		st, err := m.loadStateByName(name)
		if err != nil {
			return err
		}

		if isArchivedState(st) {
			if st.RootfsCopy != "" && st.RootfsCopy != st.RootfsArchive {
				_ = os.Remove(st.RootfsCopy)
			}
			res = &ArchiveResult{
				Instance:        st,
				AlreadyArchived: true,
				Stats: SparseArchiveStats{
					LogicalBytes: st.LogicalDiskBytes,
					ArchiveBytes: st.ArchiveBytes,
				},
			}
			return nil
		}

		_, lastActive, _ := m.inspectInstanceActivity(st, time.Now().UTC())
		wasRunning := processAlive(st.CHPID)
		if wasRunning {
			if !opts.StopIfRunning {
				return fmt.Errorf("sandbox %q (%s) is currently running; stop it first (`overstand stop`) or pass `--stop`", st.Name, st.WorkDir)
			}
			m.gracefulShutdownProcesses(ctx, st, grace)
			if st.RuntimeDir != "" {
				_ = os.RemoveAll(st.RuntimeDir)
			}
			st.CHPID = 0
			st.VirtiofsdPID = 0
			st.NetPID = 0
			clearReadOnlyMountPIDs(st)
			now := time.Now().UTC()
			st.StoppedAt = &now
			if !lastActive.IsZero() {
				st.LastActiveAt = &lastActive
			}
			if err := m.saveState(st); err != nil {
				return err
			}
		} else {
			terminatePID(st.NetPID, 500*time.Millisecond)
			terminatePID(st.VirtiofsdPID, 500*time.Millisecond)
			terminateReadOnlyMountDaemons(st, 500*time.Millisecond)
			if st.RuntimeDir != "" {
				_ = os.RemoveAll(st.RuntimeDir)
			}
			st.CHPID = 0
			st.VirtiofsdPID = 0
			st.NetPID = 0
			clearReadOnlyMountPIDs(st)
		}

		if st.RootfsCopy == "" || !fileExists(st.RootfsCopy) {
			return fmt.Errorf("sandbox %q disk %s not found", st.Name, st.RootfsCopy)
		}

		archivePath := st.RootfsCopy + ".ost.zst"
		stats, err := ArchiveSparseZstd(ctx, st.RootfsCopy, archivePath, level)
		if err != nil {
			return fmt.Errorf("archive sandbox %q disk: %w", st.Name, err)
		}

		now := time.Now().UTC()
		if !lastActive.IsZero() {
			st.LastActiveAt = &lastActive
		}
		if st.StoppedAt == nil {
			st.StoppedAt = &now
		}
		st.RootfsArchive = archivePath
		st.ArchivedAt = &now
		st.ArchiveBytes = stats.ArchiveBytes
		st.LogicalDiskBytes = stats.LogicalBytes
		if err := m.saveState(st); err != nil {
			_ = os.Remove(archivePath)
			return err
		}

		_ = os.Remove(st.RootfsCopy)
		res = &ArchiveResult{
			Instance:   st,
			WasRunning: wasRunning,
			Stats:      *stats,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ArchiveAll compresses all stopped sandboxes (and running sandboxes when opts.StopIfRunning is true).
// When opts.ClientID is non-empty, only sandboxes owned by that client ID are archived.
func (m *Manager) ArchiveAll(ctx context.Context, opts ArchiveOptions) ([]*ArchiveResult, error) {
	var (
		items []InstanceStatus
		err   error
	)
	if cid := strings.TrimSpace(opts.ClientID); cid != "" {
		items, err = m.ListClientSandboxes(ctx, cid)
	} else {
		items, err = m.List(ctx)
	}
	if err != nil {
		return nil, err
	}
	var results []*ArchiveResult
	for _, it := range items {
		if it.Status == "archived" {
			continue
		}
		if it.Status == "running" && !opts.StopIfRunning {
			continue
		}
		r, err := m.Archive(ctx, it.Name, opts)
		if err != nil {
			return results, err
		}
		if !r.AlreadyArchived {
			results = append(results, r)
		}
	}
	return results, nil
}

// gracefulShutdownProcesses triggers a clean guest OS poweroff while keeping virtiofsd
// and net-daemon alive until the guest VM finishes flushing and unmounting filesystems.
// Only if graceTimeout expires does it fall back to hard VMM termination.
func (m *Manager) gracefulShutdownProcesses(ctx context.Context, st *InstanceState, graceTimeout time.Duration) {
	if st == nil {
		return
	}
	if graceTimeout <= 0 {
		graceTimeout = DefaultStopTimeout
	}

	if processAlive(st.CHPID) {
		ctrlSent := false
		if st.VsockSocket != "" {
			ctrlPort := st.CtrlVsockPort
			if ctrlPort == 0 {
				ctrlPort = vsock.DefaultCtrlVsockPort
			}
			ctrlCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
			if err := vsock.RequestGuestPoweroff(ctrlCtx, st.VsockSocket, ctrlPort); err == nil {
				ctrlSent = true
			}
			cancel()
		}

		// Fallback for older guest images without standd control vsock port:
		// request clean guest shutdown over SSH and press ACPI power button.
		if !ctrlSent {
			m.trySSHGuestPoweroff(ctx, st)
			if st.APISocket != "" {
				pwrCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				_ = chclient.New(st.APISocket).PowerButton(pwrCtx)
				cancel()
			}
		}

		// Wait for the guest OS to complete clean shutdown while virtiofsd remains alive.
		var ch *chclient.Client
		if st.APISocket != "" {
			ch = chclient.New(st.APISocket)
		}
		deadline := time.Now().Add(graceTimeout)
		for time.Now().Before(deadline) {
			if !processAlive(st.CHPID) {
				break
			}
			if ch != nil {
				infoCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
				info, err := ch.Info(infoCtx)
				cancel()
				if err == nil && (info.State == "Shutdown" || info.State == "Created") {
					vmmCtx, vcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					_ = ch.ShutdownVMM(vmmCtx)
					vcancel()
					waitProcessExit(st.CHPID, 1*time.Second)
					break
				}
			}
			select {
			case <-ctx.Done():
				deadline = time.Now()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}

	// Escalate if the VM did not exit within graceTimeout, then stop host helpers in order.
	m.stopProcessesHard(ctx, st)
}

func (m *Manager) trySSHGuestPoweroff(ctx context.Context, st *InstanceState) {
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
	if keyErr != nil || exeErr != nil || exeInfo.IsDir() || strings.HasSuffix(exe, ".test") || !processAlive(st.CHPID) {
		return
	}
	sshCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	proxyCmd := fmt.Sprintf("%q dial %s --port %d --no-wake", exe, st.Name, st.SSHVsockPort)
	remoteCmd := "fstrim / 2>/dev/null || true; sync; (sleep 0.05; systemctl poweroff --no-wall 2>/dev/null || poweroff 2>/dev/null || poweroff -f) >/dev/null 2>&1 &"
	_ = exec.CommandContext(
		sshCtx,
		"ssh",
		"-i", privKeyPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=2",
		"-o", "ProxyCommand="+proxyCmd,
		"root@overstand",
		remoteCmd,
	).Run()
}

func waitProcessExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(40 * time.Millisecond)
	}
	return !processAlive(pid)
}

// RestartNoticeText returns a clear, human- and agent-readable explanation when a stopped
// or archived sandbox has been cold-booted from its preserved disk.
func RestartNoticeText(name, fromState string) string {
	if fromState == "" {
		fromState = "stopped"
	}
	return fmt.Sprintf(
		"sandbox %q restarted from %s state; disk and /workspace changes were preserved, but previous running processes and /tmp state are gone.",
		name, fromState,
	)
}
