package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/bettermultiply/overstand/internal/dialrelay"
	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const version = "v0.3.1"

// multiStringFlag allows repeating a flag like `-p 8080:80 -p 3000:3000`.
type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage(os.Stdout)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	if handled, remErr := maybeForwardRemote(ctx, cmd, args); handled {
		if remErr != nil {
			if errors.Is(remErr, flag.ErrHelp) {
				os.Exit(0)
			}
			fmt.Fprintf(os.Stderr, "error: %v\n", remErr)
			os.Exit(1)
		}
		return
	}
	args = os.Args[2:]
	switch cmd {
	case "remote":
		err = runRemote(ctx, args)
	case "auth":
		err = runAuth(args)
	case "agent":
		err = runAgent(ctx, args)
	case "exec":
		err = runExec(ctx, args)
	case "up":
		err = runUp(ctx, args)
	case "stop":
		err = runStop(ctx, args)
	case "archive":
		err = runArchive(ctx, args)
	case "gc":
		err = runGC(ctx, args)
	case "down":
		err = runDown(ctx, args)
	case "list", "ls":
		err = runList(ctx, args)
	case "logs":
		err = runLogs(ctx, args)
	case "env":
		err = runEnv(ctx, args)
	case "template", "tpl":
		err = runTemplate(ctx, args)
	case "skill":
		err = runSkill(args)
	case "doctor", "check":
		err = runDoctor(args)
	case "uninstall":
		err = runUninstallCmd(ctx, args)
	case "workspace", "ws":
		err = runWorkspace(ctx, args)
	case "mount":
		err = runMount(args)
	case "export":
		err = runExport(ctx, args)
	case "dial":
		err = runDial(ctx, args)
	case "dial-relay":
		err = runDialRelay(ctx, args)
	case "net-daemon":
		err = runNetDaemon(ctx, args)
	case "version", "--version", "-v":
		fmt.Printf("overstand %s\n", version)
	case "help", "-h", "--help":
		printUsage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printUsage(os.Stderr)
		os.Exit(1)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `overstand %s — Lightweight Cloud Hypervisor microVM sandbox manager for AI agents & developers

Usage:
  overstand <command> [arguments] [flags]

Commands (Local by default — use 'overstand remote ...' or 'up --remote' for remote servers):
  doctor    Verify local KVM, cloud-hypervisor, virtiofsd, SSH routing, and guest images
  up        Start, wake, or reuse a sandbox (local by default, or '--remote [alias]')
  stop      Gracefully power off the current session's sandbox while preserving its disk
  archive   Compress the current session's sandbox disk with sparse-preserving zstd
  gc        Sweep local idle sandboxes (running -> stopped -> archived) or run --watch
  list      List local sandboxes (running / stopped / archived), idle status, ports, and images
  logs      Show guest serial console log for the current session's sandbox
  down      Destroy the current session's sandbox and its disk (or '--all' locally)
  env       Print 'export OVERSTAND_INSTANCE=<name>' for manual shell binding
  template  Manage LOCAL image templates (build|save|list|rm)
  workspace Manage local confined workspace snapshots (list|rm|prune)
  mount     Manage host-local read-only data mount allowlist (allow|list|rm)
  export    Pull sanitized guest files/dirs into whitelisted host export roots (allow|list|rm)
  remote    Manage remote Linux KVM hosts, remote sandboxes, remote templates, & workspace snapshots
  auth      Manage isolated local credential profiles for guest tmpfs injection (set|put|login|status|clear)
  exec      Run a command inside a sandbox with optional ephemeral tmpfs credential injection
  agent     Run concurrent in-sandbox pi sub-agents with ephemeral tmpfs auth (run [--remote])
  skill     Install, list, or uninstall the overstand agent skill (pi|claude|codex|opencode|gemini|antigravity|agents)
  uninstall Stop all local sandboxes and remove overstand from THIS machine
  version   Show overstand version

Common Examples:
  overstand doctor                              Check prerequisites and image paths
  overstand up                                  Start/wake/reuse sandbox for current dir & session
  overstand up --image go                       Start using saved template "go"
  overstand up --idle-stop 15m --idle-archive 1h
  overstand up --idle-stop off                  Disable automatic idle stop for long background jobs
  ssh overstand "make test"                     Run commands inside your session's sandbox (auto-wakes if stopped/archived)
  overstand exec --auth codex:CODEX_HOME -- codex exec "Run tests"
                                                Run a guest command with ephemeral tmpfs credentials (zero host persistence)
  overstand stop                                Gracefully stop VM and free RAM while preserving disk
  overstand archive                             Gracefully stop (if running) and compress disk with sparse zstd
  overstand gc --dry-run                        Preview automatic idle lifecycle transitions
  overstand down                                Destroy your session's sandbox and delete its disk

Session Auto-Routing (strict directory-first, Fail-Closed — never cross-routes repos):
  1. Explicit name (<name>.overstand, --name, OVERSTAND_INSTANCE): exact match only
  2. Current working directory (cwd) longest-prefix match against existing bound dirs;
     when multiple sandboxes share the same dir, disambiguates via session env vars
     (OVERSTAND_SESSION, T3CODE_THREAD_ID, ANTIGRAVITY_CONVERSATION_ID, PI_SESSION_ID,
     CODEX_THREAD_ID, CODEX_SESSION_ID, CLAUDE_CODE_SESSION_ID, OPENCODE_SESSION_ID,
     GEMINI_SESSION_ID, TMUX_PANE, TERM_SESSION_ID, WT_SESSION) or Linux process ancestry
  3. Outside bound dirs: matches only the current session's --work-dir none sandbox;
     otherwise fails closed instead of falling back to another directory's sandbox

Key Environment Variables:
  OVERSTAND_IMAGE         Default image (saved template name or local rootfs file path)
  OVERSTAND_TEMPLATE      Default saved template name
  OVERSTAND_ROOTFS        Default base rootfs.raw path
  OVERSTAND_KERNEL        Default guest vmlinux/bzImage path
  OVERSTAND_INITRAMFS     Optional default guest initramfs path
  OVERSTAND_SESSION       Explicit session ID for automatic multi-agent isolation
  OVERSTAND_INSTANCE      Force routing to a specific sandbox instance name
  OVERSTAND_IDLE_STOP     Idle duration before running -> stopped (default: 30m, or "off")
  OVERSTAND_IDLE_ARCHIVE  Stopped duration before stopped -> archived (default: 2h, or "off")
  OVERSTAND_HOST          Remote Linux KVM host over SSH (e.g. "dev@kvm-box", or "local" to disable)
  OVERSTAND_REMOTE_BIN    Remote overstand binary path (default: "overstand")
  OVERSTAND_DIAL_RELAY    Enable transparent resumable remote dial relay (default: 1; set 0 to disable)
  OVERSTAND_RELAY_TTL     Disconnect grace window for remote dial relay (default: 10m)
  OVERSTAND_AGENT_IMAGE   Default sandbox template for 'overstand agent run' (default: "pi")
  OVERSTAND_AGENT_AUTH_DIR Dedicated local pi credentials directory (default: ~/.config/overstand/credentials/pi)

Run 'overstand <command> --help' for detailed flags and examples.
`, version)
}

func runUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		image       = fs.String("image", "", "Image to boot: saved template name (e.g. 'go') OR local rootfs file path (e.g. './rootfs.raw')")
		imageS      = fs.String("i", "", "Shorthand for --image")
		template    = fs.String("template", "", "Saved local template name (or set OVERSTAND_TEMPLATE)")
		rootfs      = fs.String("rootfs", "", "Path to base raw ext4 rootfs image (or set OVERSTAND_ROOTFS)")
		kernel      = fs.String("kernel", "", "Path to guest vmlinux/bzImage (or set OVERSTAND_KERNEL)")
		initramfs   = fs.String("initramfs", "", "Optional path to guest initramfs (or set OVERSTAND_INITRAMFS)")
		cpus        = fs.Int("cpus", 0, "Number of virtual CPUs (default: 2 or template default)")
		memoryMiB   = fs.Int64("memory", 0, "Guest RAM in MiB (default: 2048 or template default)")
		netMode     = fs.String("net", "user", "Network mode: 'user' (rootless full outbound internet) or 'none' (offline)")
		idleStop    = fs.String("idle-stop", "", "Auto-stop after inactivity (e.g. '30m', or 'off'; env: OVERSTAND_IDLE_STOP)")
		idleArchive = fs.String("idle-archive", "", "Auto-archive stopped disk with sparse zstd after duration (e.g. '2h', or 'off'; env: OVERSTAND_IDLE_ARCHIVE)")
		workDir     = fs.String("work-dir", "", "Host directory to mount read-only under OverlayFS /workspace (default: '.', or 'none' for standalone disk)")
		wsSlot      = fs.String("workspace-slot", "", "Internal: mount confined snapshot under $OVERSTAND_HOME/workspaces/<slot>")
		wsRev       = fs.String("workspace-rev", "", "Internal: immutable revision ID under --workspace-slot")
		name        = fs.String("name", "", "Optional explicit sandbox name (usually unnecessary; session routing is automatic)")
		newInst     = fs.Bool("new", false, "Force creating a fresh parallel sandbox with an auto-generated name")
		recreate    = fs.Bool("recreate", false, "Destroy and recreate the sandbox if already running, stopped, or archived")
		noWait      = fs.Bool("no-wait", false, "Return immediately after vm.boot without waiting for SSH readiness")
		noSync      = fs.Bool("no-sync", false, "Remote mode: skip rsync and live vsock hot-sync; reuse existing sandbox/baseline as-is")
		forceSync   = fs.Bool("force", false, "Remote mode: overwrite conflicting sandbox /workspace source files during live hot-sync")
		_           = fs.Bool("sync-all", false, "Remote mode: include gitignored files during workspace baseline sync")
		asJSON      = fs.Bool("json", false, "Output structured JSON result to stdout (mutually exclusive with -q/--quiet)")
		quiet       = fs.Bool("quiet", false, "Suppress routine success summary on stdout (errors and critical notices still go to stderr)")
		quietS      = fs.Bool("q", false, "Shorthand for --quiet")
		timeout     = fs.Duration("timeout", defaultBootTimeout(25*time.Second), "Boot & SSH readiness timeout (env: OVERSTAND_BOOT_TIMEOUT)")
		pubFlags     multiStringFlag
		authKeys     multiStringFlag
		excludeFlags multiStringFlag
		mountFlags   multiStringFlag
	)
	fs.Var(&pubFlags, "p", "Publish guest port to host: [hostIP:]hostPort:guestPort (repeatable)")
	fs.Var(&pubFlags, "publish", "Publish guest port to host: [hostIP:]hostPort:guestPort (repeatable)")
	fs.Var(&authKeys, "authorized-key", "Additional SSH public key line authorized in guest /root/.ssh/authorized_keys (repeatable)")
	fs.Var(&excludeFlags, "x", "Remote mode: extra rsync --exclude pattern (repeatable)")
	fs.Var(&excludeFlags, "exclude", "Remote mode: extra rsync --exclude pattern (repeatable)")
	fs.Var(&mountFlags, "mount", "Mount read-only data directory under /data/...: <src>[:/data/<dst>] (repeatable or comma-separated)")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand up [work-dir] [flags]

Start, wake, or reuse an isolated microVM sandbox bound to [work-dir] (default: current directory)
and automatically associated with the calling agent/terminal session.

Image & Kernel Flags:
  -i, --image <name|path>     Saved template name (e.g. "go") or local rootfs file path (e.g. "./rootfs.raw")
      --template <name>       Saved local template name (env: OVERSTAND_TEMPLATE)
      --rootfs <path>         Path to base raw ext4 rootfs image (env: OVERSTAND_ROOTFS)
      --kernel <path>         Path to guest vmlinux/bzImage (env: OVERSTAND_KERNEL)
      --initramfs <path>      Optional path to guest initramfs (env: OVERSTAND_INITRAMFS)

Resources & Networking Flags:
      --cpus <n>              Virtual CPUs (default: 2 or template default)
      --memory <MiB>          Guest RAM in MiB (default: 2048 or template default)
      --net <mode>            Network mode: "user" (default, rootless internet) or "none" (offline)
  -p, --publish <spec>        Forward port [hostIP:]hostPort:guestPort (repeatable)

Target Host & Workspace Sync Flags:
  -R, --remote [<alias>]      Start/wake on a configured remote Linux KVM host (binds this session to remote)
      --local                 Force local execution even when a --default remote host is configured
  -x, --exclude <pattern>     Remote mode: exclude matching files/dirs from rsync sync (repeatable; also respects .overstandignore)
      --no-sync               Remote mode: skip baseline rsync and live vsock hot-sync; reuse sandbox as-is
      --force                 Remote mode: overwrite conflicting sandbox source files during live hot-sync (keeps build artifacts)
      --sync-all              Remote mode: include .gitignore/.overstandignore-filtered files during baseline sync

Lifecycle & Naming Flags:
      --idle-stop <dur|off>   Gracefully stop after inactivity (default: 30m, env: OVERSTAND_IDLE_STOP)
      --idle-archive <dur|off> Sparse-zstd archive after stopped duration (default: 2h, env: OVERSTAND_IDLE_ARCHIVE)
      --work-dir <dir|none>   Host directory to mount read-only under /workspace (or "none" for standalone disk)
      --mount <spec>          Read-only data mount under /data/...: <src>[:/data/<dst>] (repeatable or comma-separated)
      --authorized-key <key>  Extra SSH public key authorized inside the guest (repeatable)
      --recreate              Destroy and recreate the current session's sandbox from a clean image
      --name <name>           Optional explicit sandbox name (connect via: ssh <name>.overstand)
      --new                   Force a brand-new parallel sandbox with an auto-generated name
      --no-wait               Return immediately after vm.boot without waiting for SSH
      --timeout <dur>         Boot & SSH readiness timeout (default: 25s)

Output Flags:
      --json                  Output structured JSON result to stdout (mutually exclusive with -q/--quiet)
  -q, --quiet                 Suppress routine success summary on stdout (errors & restart notices still go to stderr)

Examples:
  overstand up
  overstand up --json
  overstand up -q
  overstand up --image go -p 8080:8080
  overstand up --mount corpus,logs
  overstand up --mount /local/datasets/corpus:/data/corpus --mount /local/logs:/data/logs
  overstand up --remote -x data/weights.bin -x .git
  overstand up --idle-stop 15m --idle-archive 1h
  overstand up --idle-stop off
`)
	}

	boolFlags := map[string]bool{
		"--no-wait": true, "-no-wait": true,
		"--recreate": true, "-recreate": true,
		"--new": true, "-new": true,
		"--no-sync": true, "-no-sync": true,
		"--force": true, "-force": true,
		"--sync-all": true, "-sync-all": true,
		"--json": true, "-json": true,
		"--quiet": true, "-quiet": true,
		"-q": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	isQuiet := *quiet || *quietS
	if *asJSON && isQuiet {
		return fmt.Errorf("cannot specify both --json and -q/--quiet")
	}

	netExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "net" {
			netExplicit = true
		}
	})

	selectedImage := strings.TrimSpace(*image)
	if s := strings.TrimSpace(*imageS); s != "" {
		if selectedImage != "" && selectedImage != s {
			return fmt.Errorf("cannot specify both -i %q and --image %q", s, selectedImage)
		}
		selectedImage = s
	}

	var ports []netstack.PortMapping
	for _, raw := range pubFlags {
		pm, err := netstack.ParsePortMapping(raw)
		if err != nil {
			return err
		}
		ports = append(ports, pm)
	}

	targetDir := *workDir
	if targetDir == "" && fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}
	if targetDir == "" && strings.TrimSpace(*wsSlot) == "" {
		targetDir = "."
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	st, err := mgr.Up(ctx, sandbox.UpOptions{
		Name:                *name,
		NewInstance:         *newInst,
		WorkDir:             targetDir,
		WorkspaceSlot:       *wsSlot,
		WorkspaceRev:        *wsRev,
		ForceSync:           *forceSync,
		NoSync:              *noSync,
		ExtraAuthorizedKeys: authKeys,
		Mounts:              mountFlags,
		Image:               selectedImage,
		Template:        *template,
		Recreate:        *recreate,
		CPUs:            *cpus,
		MemoryMiB:       *memoryMiB,
		NetMode:         *netMode,
		NetModeExplicit: netExplicit,
		Ports:           ports,
		IdleStop:        *idleStop,
		IdleArchive:     *idleArchive,
		KernelPath:      *kernel,
		InitramfsPath:   *initramfs,
		BaseRootfsPath:  *rootfs,
		WaitSSH:         !*noWait,
		WaitTimeout:     *timeout,
	})
	if err != nil {
		return err
	}

	var availableTemplates []string
	if templates, _ := mgr.ListTemplates(); len(templates) > 0 {
		availableTemplates = make([]string, 0, len(templates))
		for _, t := range templates {
			if name := strings.TrimSpace(t.Name); name != "" {
				availableTemplates = append(availableTemplates, name)
			}
		}
	}
	res := buildUpResult(st, selectedImage, availableTemplates)
	return emitUpOutput(os.Stdout, os.Stderr, res, *asJSON, isQuiet)
}

// UpResult and UpMount alias the shared structured `overstand up` result types.
type UpResult = remote.UpResult
type UpMount = remote.UpMount

func buildUpResult(st *sandbox.InstanceState, selectedImage string, availableTemplates []string) UpResult {
	sourceLabel := "base image"
	if st.Template != "" {
		sourceLabel = fmt.Sprintf("template %q", st.Template)
	} else if st.RootfsCopy != "" && selectedImage != "" {
		sourceLabel = fmt.Sprintf("image %q", selectedImage)
	}

	var mounts []UpMount
	if len(st.ReadOnlyMounts) > 0 {
		mounts = make([]UpMount, 0, len(st.ReadOnlyMounts))
		for _, rm := range st.ReadOnlyMounts {
			mounts = append(mounts, UpMount{
				Source:   rm.Source,
				HostPath: rm.HostPath,
				Target:   rm.Target,
			})
		}
	}

	var ports []netstack.PortMapping
	if len(st.Ports) > 0 {
		ports = append([]netstack.PortMapping(nil), st.Ports...)
	}

	sshAlias := strings.TrimSpace(st.SSHAlias)
	if sshAlias == "" {
		sshAlias = sandbox.CanonicalSSHHost
	}

	return UpResult{
		Name:               st.Name,
		SSHAlias:           sshAlias,
		DirectSSHAlias:     sandbox.DirectSSHAlias(st.Name),
		WorkDir:            st.WorkDir,
		Mounts:             mounts,
		SessionSource:      st.SessionSource,
		SourceLabel:        sourceLabel,
		CPUs:               st.CPUs,
		MemoryMiB:          st.MemoryMiB,
		NetMode:            st.NetMode,
		Ports:              ports,
		Reused:             st.ReusedExisting,
		RestartedFrom:      st.RestartedFrom,
		WorkspaceRefreshed: st.WorkspaceRefreshed,
		HotSynced:          st.HotSynced,
		HotSyncUpdated:     st.HotSyncUpdated,
		HotSyncDeleted:     st.HotSyncDeleted,
		HasTemplates:       len(availableTemplates) > 0,
		AvailableTemplates: availableTemplates,
	}
}

func formatUpRestartNotice(res UpResult) string {
	switch {
	case res.RestartedFrom == "workspace-refresh":
		return fmt.Sprintf(
			"sandbox %q refreshed workspace snapshot and restarted; guest disk and caches were preserved, but previous running processes and /tmp state are gone.",
			res.Name,
		)
	case res.WorkspaceRefreshed:
		return fmt.Sprintf(
			"sandbox %q restarted from %s state with refreshed workspace snapshot; guest disk and caches were preserved, but previous running processes and /tmp state are gone.",
			res.Name, res.RestartedFrom,
		)
	case res.HotSynced:
		return fmt.Sprintf(
			"sandbox %q restarted from %s state and hot-synced /workspace (%d updated, %d deleted); guest disk, build artifacts, and /workspace edits were preserved, then updated from host; previous running processes and /tmp state are gone.",
			res.Name, res.RestartedFrom, res.HotSyncUpdated, res.HotSyncDeleted,
		)
	default:
		return sandbox.RestartNoticeText(res.Name, res.RestartedFrom)
	}
}

func emitUpOutput(outW, errW io.Writer, res UpResult, asJSON, quiet bool) error {
	if asJSON {
		enc := json.NewEncoder(outW)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	if quiet {
		if res.RestartedFrom != "" {
			fmt.Fprintf(errW, "[overstand] notice: %s\n", formatUpRestartNotice(res))
		}
		return nil
	}
	renderUpHuman(outW, res)
	return nil
}

func renderUpHuman(w io.Writer, res UpResult) {
	sshAlias := strings.TrimSpace(res.SSHAlias)
	if sshAlias == "" {
		sshAlias = sandbox.CanonicalSSHHost
	}
	directAlias := strings.TrimSpace(res.DirectSSHAlias)
	if directAlias == "" && strings.TrimSpace(res.Name) != "" {
		directAlias = sandbox.DirectSSHAlias(res.Name)
	}
	wsDisplay := res.WorkDir
	if strings.TrimSpace(wsDisplay) == "" {
		wsDisplay = "(standalone disk)"
	}
	if res.Reused {
		if res.HotSynced {
			fmt.Fprintf(w, "Sandbox %q hot-synced /workspace without restart (%d updated, %d deleted; connect via: ssh %s or ssh %s).\n",
				res.Name, res.HotSyncUpdated, res.HotSyncDeleted, sshAlias, directAlias)
		} else {
			fmt.Fprintf(w, "Sandbox %q already running for %s (connect via: ssh %s or ssh %s; pass --recreate to reset).\n",
				res.Name, wsDisplay, sshAlias, directAlias)
		}
		return
	}

	sourceLabel := strings.TrimSpace(res.SourceLabel)
	if sourceLabel == "" {
		sourceLabel = "base image"
	}

	if res.RestartedFrom == "workspace-refresh" {
		fmt.Fprintf(w, "Sandbox %q refreshed workspace snapshot and restarted!\n", res.Name)
		fmt.Fprintf(w, "  Notice   : Guest disk and caches were preserved; /workspace now reflects the latest snapshot (previous running processes and /tmp state are gone).\n")
	} else if res.RestartedFrom != "" {
		if res.WorkspaceRefreshed {
			fmt.Fprintf(w, "Sandbox %q restarted from %s state with refreshed workspace snapshot!\n", res.Name, res.RestartedFrom)
			fmt.Fprintf(w, "  Notice   : Guest disk and caches were preserved; /workspace now reflects the latest snapshot (previous running processes and /tmp state are gone).\n")
		} else if res.HotSynced {
			fmt.Fprintf(w, "Sandbox %q restarted from %s state and hot-synced /workspace (%d updated, %d deleted)!\n", res.Name, res.RestartedFrom, res.HotSyncUpdated, res.HotSyncDeleted)
			fmt.Fprintf(w, "  Notice   : Guest disk, build artifacts, and /workspace edits were preserved, then updated from host; previous running processes and /tmp state are gone.\n")
		} else {
			fmt.Fprintf(w, "Sandbox %q restarted from %s state!\n", res.Name, res.RestartedFrom)
			fmt.Fprintf(w, "  Notice   : Disk and /workspace changes were preserved, but previous running processes and /tmp state are gone.\n")
		}
	} else {
		fmt.Fprintf(w, "Sandbox %q is ready!\n", res.Name)
	}
	fmt.Fprintf(w, "  Connect  : ssh %s   (direct: ssh %s)\n", sshAlias, directAlias)
	if strings.TrimSpace(res.Host) != "" {
		hostLabel := res.Host
		if strings.TrimSpace(res.HostAlias) != "" {
			hostLabel = fmt.Sprintf("%s (%s)", res.HostAlias, res.Host)
		}
		fmt.Fprintf(w, "  Host     : %s\n", hostLabel)
	}
	if strings.TrimSpace(res.SessionSource) != "" {
		fmt.Fprintf(w, "  Session  : auto-bound via %s\n", res.SessionSource)
	} else {
		fmt.Fprintf(w, "  Session  : auto-bound via process ancestry + workspace dir\n")
	}
	if strings.TrimSpace(res.WorkDir) == "" {
		fmt.Fprintf(w, "  Workspace: /workspace (standalone disk, no host virtio-fs mount)\n")
	} else {
		fmt.Fprintf(w, "  Workspace: %s -> /workspace (virtio-fs ro + guest OverlayFS)\n", res.WorkDir)
	}
	for _, rm := range res.Mounts {
		fmt.Fprintf(w, "  Mount    : %s -> %s (virtio-fs ro)\n", rm.HostPath, rm.Target)
	}
	fmt.Fprintf(w, "  Runtime  : %s (%d vCPU, %d MiB RAM, net=%s)\n", sourceLabel, res.CPUs, res.MemoryMiB, res.NetMode)
	if len(res.Ports) > 0 {
		ps := make([]string, 0, len(res.Ports))
		for _, p := range res.Ports {
			ps = append(ps, p.String())
		}
		fmt.Fprintf(w, "  Ports    : %s\n", strings.Join(ps, ", "))
	}

	if res.RestartedFrom == "" {
		if !res.HasTemplates {
			fmt.Fprintf(w, "  Tip      : Build reusable images with `overstand template build -f templates/go.Overstandfile --as go`, then run `overstand up --image go`.\n")
		} else if sourceLabel == "base image" && len(res.AvailableTemplates) > 0 {
			fmt.Fprintf(w, "  Tip      : Running minimal base image; available templates: %s (use `overstand up --image <name>` or `overstand up --recreate --image <name>`).\n", strings.Join(res.AvailableTemplates, ", "))
		}
	}
}

func runStop(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		name     = fs.String("name", "", "Optional explicit sandbox name (defaults to current session/directory)")
		all      = fs.Bool("all", false, "Gracefully stop all running sandboxes")
		clientID = fs.String("client-id", "", "With --all, restrict stopping to sandboxes owned by this client ID")
		timeout  = fs.Duration("timeout", sandbox.DefaultStopTimeout, "Graceful guest shutdown timeout before forceful termination")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand stop [name] [flags]

Gracefully power off the sandbox bound to the current session/directory (or --all),
freeing guest RAM while preserving its disk and /workspace OverlayFS edits.
The next 'ssh overstand' or 'overstand up' will automatically restart it.

Flags:
      --name <name>     Explicit sandbox name to stop
      --all             Gracefully stop all running sandboxes
      --client-id <id>  With --all, restrict stopping to sandboxes owned by this client ID
      --timeout <dur>   Graceful guest shutdown timeout (default: 10s)

Examples:
  overstand stop
  overstand stop --all
  overstand stop issue-101
`)
	}
	boolFlags := map[string]bool{
		"--all": true, "-all": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	if *all {
		cid := strings.TrimSpace(*clientID)
		n, err := mgr.StopAll(ctx, sandbox.StopOptions{
			GraceTimeout: *timeout,
			ClientID:     cid,
		})
		if err != nil {
			return err
		}
		if cid != "" {
			fmt.Printf("Stopped %d running sandbox(es) for client %s (disks preserved).\n", n, cid)
		} else {
			fmt.Printf("Stopped %d running sandbox(es) (disks preserved).\n", n)
		}
		return nil
	}

	target := *name
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	st, err := mgr.ResolveInstance(ctx, sandbox.ResolveOptions{
		ExplicitTarget: target,
		EnvInstance:    os.Getenv("OVERSTAND_INSTANCE"),
		RunningOnly:    false,
	})
	if err != nil {
		return err
	}

	res, err := mgr.Stop(ctx, st.Name, sandbox.StopOptions{GraceTimeout: *timeout})
	if err != nil {
		return err
	}
	if res.AlreadyStopped {
		fmt.Printf("Sandbox %q (%s) is already stopped (disk preserved).\n", res.Instance.Name, res.Instance.WorkDir)
		return nil
	}
	fmt.Printf("Sandbox %q (%s) stopped (disk preserved; next `ssh overstand` or `overstand up` will restart it).\n",
		res.Instance.Name, res.Instance.WorkDir)
	return nil
}

func runArchive(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("archive", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		name     = fs.String("name", "", "Optional explicit sandbox name (defaults to current session/directory)")
		all      = fs.Bool("all", false, "Archive all stopped sandboxes (pass --stop to also stop and archive running ones)")
		clientID = fs.String("client-id", "", "With --all, restrict archiving to sandboxes owned by this client ID")
		stopRun  = fs.Bool("stop", false, "With --all, also gracefully stop and archive running sandboxes")
		level    = fs.Int("level", sandbox.DefaultZstdLevel, "Zstd compression level (1=fastest, 3=default, 9=best)")
		timeout  = fs.Duration("timeout", sandbox.DefaultStopTimeout, "Graceful guest shutdown timeout if running")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand archive [name] [flags]

Compress a sandbox's disk using sparse-preserving zstd (skipping filesystem holes and
zeroed 4 KiB blocks on compression, and restoring unallocated holes on decompression).
If the target sandbox is running, it is gracefully stopped first.
The next 'ssh overstand' or 'overstand up' transparently decompresses and restarts it.

Flags:
      --name <name>     Explicit sandbox name to archive
      --all             Archive all stopped sandboxes
      --client-id <id>  With --all, restrict archiving to sandboxes owned by this client ID
      --stop            With --all, also gracefully stop and archive running sandboxes
      --level <n>       Zstd compression level (default: 3)
      --timeout <dur>   Graceful guest shutdown timeout when stopping (default: 10s)

Examples:
  overstand archive
  overstand archive --all
  overstand archive --all --stop
`)
	}
	boolFlags := map[string]bool{
		"--all": true, "-all": true,
		"--stop": true, "-stop": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	if *all {
		cid := strings.TrimSpace(*clientID)
		results, err := mgr.ArchiveAll(ctx, sandbox.ArchiveOptions{
			GraceTimeout:  *timeout,
			StopIfRunning: *stopRun,
			ZstdLevel:     *level,
			ClientID:      cid,
		})
		if err != nil {
			return err
		}
		var totalArchive int64
		for _, r := range results {
			totalArchive += r.Stats.ArchiveBytes
		}
		if cid != "" {
			fmt.Printf("Archived %d sandbox(es) for client %s (%s total compressed).\n", len(results), cid, formatBytes(totalArchive))
		} else {
			fmt.Printf("Archived %d sandbox(es) (%s total compressed).\n", len(results), formatBytes(totalArchive))
		}
		return nil
	}

	target := *name
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	st, err := mgr.ResolveInstance(ctx, sandbox.ResolveOptions{
		ExplicitTarget: target,
		EnvInstance:    os.Getenv("OVERSTAND_INSTANCE"),
		RunningOnly:    false,
	})
	if err != nil {
		return err
	}

	res, err := mgr.Archive(ctx, st.Name, sandbox.ArchiveOptions{
		GraceTimeout:  *timeout,
		StopIfRunning: true,
		ZstdLevel:     *level,
	})
	if err != nil {
		return err
	}
	if res.AlreadyArchived {
		fmt.Printf("Sandbox %q (%s) is already archived (%s).\n",
			res.Instance.Name, res.Instance.WorkDir, formatBytes(res.Stats.ArchiveBytes))
		return nil
	}
	fmt.Printf("Sandbox %q (%s) archived (%s logical, %s allocated -> %s sparse zstd; next `ssh overstand` or `overstand up` will decompress & restart it).\n",
		res.Instance.Name,
		res.Instance.WorkDir,
		formatBytes(res.Stats.LogicalBytes),
		formatBytes(res.Stats.AllocatedBytes),
		formatBytes(res.Stats.ArchiveBytes),
	)
	return nil
}

func runGC(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		idleStop    = fs.String("idle-stop", "", "Override idle threshold for running -> stopped (e.g. '30m', 'off')")
		idleArchive = fs.String("idle-archive", "", "Override stopped duration for stopped -> archived (e.g. '2h', 'off')")
		dryRun      = fs.Bool("dry-run", false, "Preview idle transitions without stopping or archiving")
		watch       = fs.Bool("watch", false, "Run self-terminating background loop until all sandboxes are archived/destroyed")
		interval    = fs.Duration("interval", sandbox.DefaultWatchInterval, "Check interval when --watch is set")
		level       = fs.Int("level", sandbox.DefaultZstdLevel, "Zstd compression level for archival")
		timeout     = fs.Duration("timeout", sandbox.DefaultStopTimeout, "Graceful guest shutdown timeout")
		asJSON      = fs.Bool("json", false, "Output structured JSON")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand gc [flags]

Sweep idle sandboxes through the automatic lifecycle:
  - running (0 active SSH sessions, idle >= --idle-stop) -> gracefully stopped (RAM freed)
  - stopped (stopped duration >= --idle-archive)         -> sparse-zstd archived

note: 'overstand up' automatically ensures a single self-terminating 'overstand gc --watch'
process is active whenever idle thresholds are enabled.

Flags:
      --idle-stop <dur|off>     Override running -> stopped threshold (default: 30m or per-instance)
      --idle-archive <dur|off>  Override stopped -> archived threshold (default: 2h or per-instance)
      --dry-run                 Preview actions without modifying sandboxes
      --watch                   Run continuous loop until no running/stopped sandboxes remain
      --interval <dur>          Maximum poll cap for --watch (default: 2s)
      --level <n>               Zstd compression level (default: 3)
      --timeout <dur>           Graceful shutdown timeout (default: 10s)
      --json                    Output structured JSON

Examples:
  overstand gc --dry-run
  overstand gc --idle-stop 10m --idle-archive 1h
`)
	}
	boolFlags := map[string]bool{
		"--dry-run": true, "-dry-run": true,
		"--watch": true, "-watch": true,
		"--json": true, "-json": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	if *watch {
		return mgr.RunGCWatch(ctx, *interval)
	}

	actions, err := mgr.GC(ctx, sandbox.GCOptions{
		IdleStopOverride: *idleStop,
		IdleArchOverride: *idleArchive,
		GraceTimeout:     *timeout,
		ZstdLevel:        *level,
		DryRun:           *dryRun,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(actions)
	}

	if len(actions) == 0 {
		fmt.Println("No idle sandboxes eligible for transition.")
		return nil
	}

	prefix := ""
	if *dryRun {
		prefix = "[dry-run] "
	}
	for _, a := range actions {
		idleDur := (time.Duration(a.IdleSeconds) * time.Second).Round(time.Second)
		if a.Archive != nil {
			fmt.Printf("%s%s (%s): %s -> %s (idle %s, %s -> %s sparse zstd)\n",
				prefix, a.Name, a.WorkDir, a.FromStatus, a.ToStatus, idleDur,
				formatBytes(a.Archive.AllocatedBytes), formatBytes(a.Archive.ArchiveBytes))
		} else {
			fmt.Printf("%s%s (%s): %s -> %s (idle %s)\n",
				prefix, a.Name, a.WorkDir, a.FromStatus, a.ToStatus, idleDur)
		}
	}
	return nil
}

func formatBytes(b int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func runDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		name     = fs.String("name", "", "Optional explicit sandbox name (defaults to current session/directory)")
		all      = fs.Bool("all", false, "Destroy all sandboxes")
		clientID = fs.String("client-id", "", "With --all, restrict destruction to sandboxes owned by this client ID")
		cleanSSH = fs.Bool("clean-ssh", false, "Also remove the managed 'Host overstand *.overstand' block from ~/.ssh/config")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand down [name] [flags]

Destroy the sandbox bound to the current session/directory, a named sandbox, or all sandboxes.

Flags:
      --name <name>   Explicit sandbox name to destroy
      --all           Destroy all sandboxes
      --clean-ssh     Also remove the managed 'Host overstand *.overstand' block from ~/.ssh/config

Examples:
  overstand down
  overstand down --all
  overstand down issue-101
`)
	}
	boolFlags := map[string]bool{
		"--all": true, "-all": true,
		"--clean-ssh": true, "-clean-ssh": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	if *all {
		if cid := strings.TrimSpace(*clientID); cid != "" {
			destroyed, err := mgr.DownClientSandboxes(ctx, cid)
			if err != nil {
				return err
			}
			fmt.Printf("Destroyed %d sandbox(es) for client %s.\n", len(destroyed), cid)
			return nil
		}
		n, err := mgr.DownAll(ctx)
		if err != nil {
			return err
		}
		if *cleanSSH {
			_ = mgr.RemoveSSHConfig()
		}
		fmt.Printf("Destroyed %d sandbox(es).\n", n)
		return nil
	}

	target := *name
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	st, err := mgr.ResolveInstance(ctx, sandbox.ResolveOptions{
		ExplicitTarget: target,
		EnvInstance:    os.Getenv("OVERSTAND_INSTANCE"),
		RunningOnly:    false,
	})
	if err != nil {
		if *cleanSSH {
			_ = mgr.RemoveSSHConfig()
			fmt.Println("Removed managed 'Host overstand *.overstand' block from SSH config.")
			return nil
		}
		return err
	}

	if err := mgr.Down(ctx, st.Name); err != nil {
		return err
	}
	if *cleanSSH {
		_ = mgr.RemoveSSHConfig()
	}
	if st.WorkDir == "" {
		fmt.Printf("Sandbox %q destroyed.\n", st.Name)
	} else {
		fmt.Printf("Sandbox %q (%s) destroyed.\n", st.Name, st.WorkDir)
	}
	return nil
}

func runList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	asJSON := fs.Bool("json", false, "Output JSON")
	clientID := fs.String("client-id", "", "Filter sandboxes by remote client ID")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand list [flags]

List local running, stopped, and archived sandboxes along with their SSH hosts, idle time, network mode, ports, and images.
(To list sandboxes on a remote KVM server, use 'overstand remote list'.)

Flags:
      --json   Output structured JSON
`)
	}
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	var items []sandbox.InstanceStatus
	if cid := strings.TrimSpace(*clientID); cid != "" {
		items, err = mgr.ListClientSandboxes(ctx, cid)
	} else {
		items, err = mgr.List(ctx)
	}
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}

	if len(items) == 0 {
		fmt.Println("No active local sandboxes.")
		if routes, _ := remote.ListRoutes(mgr.StateRoot); len(routes) > 0 {
			fmt.Printf("Note: %d remote session route(s) active — run `overstand remote list` to inspect remote sandboxes.\n", len(routes))
		}
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSSH HOST\tSTATUS\tIDLE\tNET\tPORTS\tIMAGE\tWORK DIR\tAGE")
	now := time.Now()
	for _, it := range items {
		age := now.Sub(it.CreatedAt).Round(time.Second)
		idleStr := (time.Duration(it.IdleSeconds) * time.Second).String()
		if it.ActiveSessions > 0 {
			idleStr = fmt.Sprintf("active(%d)", it.ActiveSessions)
		} else if it.Status == "archived" && it.ArchiveBytes > 0 {
			idleStr = fmt.Sprintf("%s (%s)", idleStr, formatBytes(it.ArchiveBytes))
		}
		tpl := it.Template
		if tpl == "" {
			tpl = "base"
		}
		netMode := it.NetMode
		if netMode == "" {
			netMode = "user"
		}
		portsStr := "-"
		if len(it.Ports) > 0 {
			ps := make([]string, 0, len(it.Ports))
			for _, p := range it.Ports {
				ps = append(ps, p.String())
			}
			portsStr = strings.Join(ps, ",")
		}
		wd := mgr.DescribeWorkDir(it.WorkDir)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Name, sandbox.DirectSSHAlias(it.Name), it.Status, idleStr, netMode, portsStr, tpl, wd, age)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if routes, _ := remote.ListRoutes(mgr.StateRoot); len(routes) > 0 {
		fmt.Printf("\nNote: %d remote session route(s) active — run `overstand remote list` to inspect remote sandboxes.\n", len(routes))
	}
	return nil
}

func runEnv(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	unset := fs.Bool("unset", false, "Print 'unset OVERSTAND_INSTANCE'")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  eval "$(overstand env [name])"
  eval "$(overstand env --unset)"

Print shell export statement to manually pin OVERSTAND_INSTANCE to a specific sandbox.

Flags:
      --unset   Print 'unset OVERSTAND_INSTANCE'
`)
	}
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"--unset": true, "-unset": true, "-h": true, "--help": true})); err != nil {
		return err
	}
	if *unset {
		fmt.Println("unset OVERSTAND_INSTANCE")
		return nil
	}
	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	st, err := mgr.ResolveInstance(ctx, sandbox.ResolveOptions{
		ExplicitTarget: target,
		EnvInstance:    os.Getenv("OVERSTAND_INSTANCE"),
		RunningOnly:    false,
	})
	if err != nil {
		return err
	}
	fmt.Printf("export OVERSTAND_INSTANCE=%s\n", st.Name)
	return nil
}

func runLogs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	name := fs.String("name", "", "Optional explicit sandbox name")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand logs [name] [flags]

Print the guest serial console log (console.log) for the current session's or named sandbox.

Flags:
      --name <name>   Explicit sandbox name
`)
	}
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"-h": true, "--help": true})); err != nil {
		return err
	}

	target := *name
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	st, err := mgr.ResolveInstance(ctx, sandbox.ResolveOptions{
		ExplicitTarget: target,
		EnvInstance:    os.Getenv("OVERSTAND_INSTANCE"),
		RunningOnly:    false,
	})
	if err != nil {
		return err
	}

	f, err := os.Open(st.ConsoleLog)
	if err != nil {
		return fmt.Errorf("open console log %s: %w", st.ConsoleLog, err)
	}
	defer f.Close()
	_, err = io.Copy(os.Stdout, f)
	return err
}

func runTemplate(ctx context.Context, args []string) error {
	if len(args) == 0 {
		printTemplateUsage(os.Stdout)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "build":
		return runTemplateBuild(ctx, rest)
	case "save":
		return runTemplateSave(ctx, rest)
	case "list", "ls":
		return runTemplateList(rest)
	case "rm", "delete", "remove":
		return runTemplateRemove(rest)
	case "help", "-h", "--help":
		printTemplateUsage(os.Stdout)
		return nil
	default:
		printTemplateUsage(os.Stderr)
		return fmt.Errorf("unknown template subcommand %q", sub)
	}
}

func printTemplateUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand template build -f <Overstandfile> --as <name> [--force] [--net user|none] [--desc "..."]
  overstand template save [instance] --as <name> [--stop] [--force] [--desc "..."]
  overstand template list [--json]
  overstand template rm <name>

Examples:
  # Declarative build (Dockerfile-style, recommended)
  overstand template build -f templates/go.Overstandfile --as go
  overstand up --image go

  # Interactive snapshot
  overstand up
  ssh overstand              # install toolchains / dotfiles inside the VM
  overstand template save --as dev --stop
  export OVERSTAND_IMAGE=dev
`)
}

func runTemplateBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("template build", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		filePath  = fs.String("f", "Overstandfile", "Path to Overstandfile")
		fileLong  = fs.String("file", "", "Path to Overstandfile")
		asName    = fs.String("as", "", "Template name to save as (required)")
		desc      = fs.String("desc", "", "Optional short description (overrides DESC)")
		force     = fs.Bool("force", false, "Overwrite existing template with the same name")
		netMode   = fs.String("net", "user", "Network mode during build (user | none)")
		cpus      = fs.Int("cpus", 0, "Override build/default vCPUs")
		memoryMiB = fs.Int64("memory", 0, "Override build/default RAM in MiB")
		timeout   = fs.Duration("timeout", 45*time.Second, "Boot & SSH readiness timeout")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand template build -f <Overstandfile> --as <name> [flags]

Build a reusable local image template from an Overstandfile.

Flags:
  -f, --file <path>     Path to Overstandfile (default: "Overstandfile")
      --as <name>       Template name to save as (required)
      --desc <text>     Optional description (overrides DESC in Overstandfile)
      --force           Overwrite existing template with the same name
      --net <mode>      Network mode during build: "user" (default) or "none"
      --cpus <n>        Override build/default vCPUs
      --memory <MiB>    Override build/default RAM in MiB
      --timeout <dur>   Boot & SSH readiness timeout (default: 45s)

Example:
  overstand template build -f templates/ebpf.Overstandfile --as ebpf
`)
	}
	boolFlags := map[string]bool{
		"--force": true, "-force": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	recipePath := *filePath
	if *fileLong != "" {
		recipePath = *fileLong
	}
	if *asName == "" {
		return fmt.Errorf("missing required flag --as <template-name> (e.g. `overstand template build -f templates/ebpf.Overstandfile --as ebpf`)")
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	meta, err := mgr.BuildTemplate(ctx, sandbox.BuildTemplateOptions{
		RecipePath:   recipePath,
		TemplateName: *asName,
		Description:  *desc,
		Force:        *force,
		NetMode:      *netMode,
		CPUs:         *cpus,
		MemoryMiB:    *memoryMiB,
		WaitTimeout:  *timeout,
		Output:       os.Stdout,
	})
	if err != nil {
		return err
	}

	fmt.Printf("Built template %q (%s)\n", meta.Name, meta.RootfsPath)
	fmt.Printf("  Use it once : overstand up --image %s\n", meta.Name)
	fmt.Printf("  Make default: export OVERSTAND_IMAGE=%s\n", meta.Name)
	return nil
}

func runTemplateSave(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("template save", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		asName = fs.String("as", "", "Template name to save as (required)")
		desc   = fs.String("desc", "", "Optional short description")
		stop   = fs.Bool("stop", false, "Gracefully flush & stop the running sandbox before saving its disk")
		force  = fs.Bool("force", false, "Overwrite existing template with the same name")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand template save [instance] --as <name> [flags]

Snapshot a sandbox's rootfs disk into a reusable local template.
The source sandbox is stopped and removed after saving (no separate 'overstand down' needed).

Flags:
      --as <name>     Template name to save as (required)
      --desc <text>   Optional short description
      --stop          Gracefully flush & stop the running sandbox before saving
      --force         Overwrite existing template with the same name
`)
	}
	boolFlags := map[string]bool{
		"--stop": true, "-stop": true,
		"--force": true, "-force": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	tplName := *asName
	instanceTarget := ""
	if fs.NArg() > 0 {
		instanceTarget = fs.Arg(0)
	}
	if tplName == "" {
		return fmt.Errorf("missing required flag --as <template-name> (e.g. `overstand template save --as dev --stop`)")
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	meta, err := mgr.SaveTemplate(ctx, sandbox.SaveTemplateOptions{
		InstanceName: instanceTarget,
		EnvInstance:  os.Getenv("OVERSTAND_INSTANCE"),
		TemplateName: tplName,
		Description:  *desc,
		Stop:         *stop,
		Force:        *force,
	})
	if err != nil {
		return err
	}

	fmt.Printf("Saved template %q (%s)\n", meta.Name, meta.RootfsPath)
	if meta.SourceInstance != "" {
		fmt.Printf("  Source      : sandbox %q stopped and removed (no `overstand down` needed)\n", meta.SourceInstance)
	}
	fmt.Printf("  Use it once : overstand up --image %s\n", meta.Name)
	fmt.Printf("  Make default: export OVERSTAND_IMAGE=%s\n", meta.Name)
	return nil
}

func runTemplateList(args []string) error {
	fs := flag.NewFlagSet("template list", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	asJSON := fs.Bool("json", false, "Output JSON")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand template list [flags]

List all saved local image templates.

Flags:
      --json   Output structured JSON
`)
	}
	boolFlags := map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	templates, err := mgr.ListTemplates()
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(templates)
	}

	if len(templates) == 0 {
		fmt.Println("No saved templates yet.")
		fmt.Println("Build one declaratively (`overstand template build -f templates/ebpf.Overstandfile --as ebpf`) or snapshot a sandbox (`overstand template save --as dev --stop`).")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSIZE\tCPUS\tMEM(MiB)\tCREATED\tDESCRIPTION")
	for _, t := range templates {
		desc := t.Description
		if desc == "" {
			desc = "-"
		}
		sizeStr := "-"
		if t.AllocatedBytes > 0 {
			sizeStr = formatBytes(t.AllocatedBytes)
		} else if t.LogicalBytes > 0 {
			sizeStr = formatBytes(t.LogicalBytes)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\n",
			t.Name, sizeStr, t.DefaultCPUs, t.DefaultMemMiB, t.CreatedAt.Format("2006-01-02 15:04"), desc)
	}
	return tw.Flush()
}

func runTemplateRemove(args []string) error {
	fs := flag.NewFlagSet("template rm", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand template rm <name>

Delete a saved local template by name.
`)
	}
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"-h": true, "--help": true})); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: overstand template rm <name>")
	}
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	name := fs.Arg(0)
	if err := mgr.RemoveTemplate(name); err != nil {
		return err
	}
	fmt.Printf("Template %q removed.\n", name)
	return nil
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	asJSON := fs.Bool("json", false, "Output structured JSON report (useful for AI agents)")
	template := fs.String("template", "", "Validate a specific template name")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand doctor [flags]

Check host prerequisites (/dev/kvm, cloud-hypervisor, virtiofsd, ssh, ~/.ssh/config,
and guest kernel/rootfs images) and print exact remediation commands for any issues.

Flags:
      --json              Output structured JSON report
      --template <name>   Validate a specific saved template
`)
	}
	boolFlags := map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	report := mgr.Doctor(sandbox.DoctorOptions{
		Template: *template,
	})

	var remoteAliases []string
	if cfgPath, err := remote.DefaultConfigPath(); err == nil {
		if cfg, err := remote.LoadConfig(cfgPath); err == nil && len(cfg.Hosts) > 0 {
			remoteAliases = cfg.Aliases()
		}
	}
	if len(remoteAliases) > 0 {
		example := remoteAliases[0]
		for i := range report.Checks {
			if report.Checks[i].ID == "kvm" && report.Checks[i].Status == "fail" {
				report.Checks[i].Remediation += fmt.Sprintf(
					" Configured remote host(s) detected (%s): run `overstand up -R %s` or `overstand remote use %s`.",
					strings.Join(remoteAliases, ", "), example, example,
				)
			}
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Print(sandbox.FormatDoctorReport(report))
	}
	if !report.OK {
		if !*asJSON && len(remoteAliases) > 0 {
			fmt.Printf("Tip: remote KVM host(s) are configured (%s) — run `overstand remote doctor -H %s` to verify remote readiness.\n",
				strings.Join(remoteAliases, ", "), remoteAliases[0])
		}
		os.Exit(1)
	}
	return nil
}

// runDial is a plumbing subcommand used by OpenSSH ProxyCommand (`overstand dial %h --port 2222`).
// It supports both `ssh overstand` (session/cwd auto-routed) and `ssh <name>.overstand` (direct routing).
// If the resolved sandbox is stopped or archived (unless --no-wake is set), runDial automatically
// restores/restarts it, emits an explicit notice to stderr, and holds a kernel-backed session lease
// so automatic idle GC never stops a sandbox mid-command.
func runDial(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	port := fs.Uint("port", uint(vsock.DefaultSSHVsockPort), "Target guest AF_VSOCK port")
	noWake := fs.Bool("no-wake", false, "Do not auto-wake a stopped or archived sandbox")
	relayID := fs.String("relay", "", "Internal: serve or attach a resumable stream relay session ID")
	attach := fs.Bool("attach", false, "Internal: attach to an existing --relay session socket")
	relayTTL := fs.Duration("relay-ttl", dialrelay.DefaultDisconnectTTL, "Internal: disconnect grace TTL for --relay")
	boolFlags := map[string]bool{
		"--no-wake": true, "-no-wake": true,
		"--attach": true, "-attach": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	if *attach {
		if strings.TrimSpace(*relayID) == "" {
			return fmt.Errorf("--attach requires --relay <id>")
		}
		return attachDialRelay(ctx, mgr, *relayID)
	}

	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	st, err := mgr.ResolveInstance(ctx, sandbox.ResolveOptions{
		ExplicitTarget: target,
		EnvInstance:    os.Getenv("OVERSTAND_INSTANCE"),
		RunningOnly:    *noWake,
	})
	if err != nil {
		return err
	}

	if !*noWake {
		st, err = mgr.EnsureRunning(ctx, st.Name, sandbox.WakeOptions{
			WaitSSH:     true,
			WaitTimeout: 45 * time.Second,
		})
		if err != nil {
			return err
		}
		if st.RestartedFrom != "" {
			fmt.Fprintf(os.Stderr, "[overstand] notice: %s\n", sandbox.RestartNoticeText(st.Name, st.RestartedFrom))
		}
	}

	if strings.TrimSpace(*relayID) != "" {
		return startAndBridgeDialRelay(ctx, mgr, st, uint32(*port), *relayTTL, *noWake, *relayID)
	}

	if !*noWake {
		releaseLease, leaseErr := mgr.AcquireSessionLease(st.Name)
		if leaseErr == nil {
			defer releaseLease()
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := vsock.DialCloudHypervisor(dialCtx, st.VsockSocket, uint32(*port))
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close()

	return vsock.ProxyStdio(os.Stdin, os.Stdout, conn)
}

// runNetDaemon is an internal detached helper spawned by `overstand up` to provide
// rootless user-space IPv4 networking (gVisor netstack) and host-to-guest port forwarding.
func runNetDaemon(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: overstand net-daemon <instance-name>")
	}
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	return mgr.RunNetDaemon(ctx, args[0])
}

// reorderFlagsFirst allows positional args (like `overstand up ./myrepo --cpus 4`) to work
// seamlessly with Go's standard library flag.FlagSet.
func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

func runUninstallCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		dryRun      = fs.Bool("dry-run", false, "Print actions without deleting or modifying anything")
		keepData    = fs.Bool("keep-data", false, "Keep ~/.local/share/overstand and ~/.config/overstand (images, templates, SSH keys, remote config, credentials)")
		purgeDeps   = fs.Bool("purge-deps", false, "Also remove cloud-hypervisor binary in install dir and OpenCode plugin")
		cleanRemote = fs.Bool("clean-remote", false, "Also clean this client's sandboxes and synced workspace snapshots on the configured remote host (never touches remote binaries/images/templates)")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage:
  overstand uninstall [flags]

Stop all local sandboxes, clean managed SSH config blocks, remove runtime sockets and
~/.cache/overstand, delete ~/.local/share/overstand and ~/.config/overstand (unless --keep-data),
and remove the overstand binary on THIS machine. Installed AI agent skills and any remote
server installation are never uninstalled from here.

Flags:
      --dry-run        Preview actions without deleting or modifying anything
      --keep-data      Keep images, templates, SSH keys, remote config, and credentials
      --purge-deps     Also remove installed cloud-hypervisor binary and OpenCode plugin
      --clean-remote   Also remove ONLY this client's sandboxes and synced workspace slots on the configured remote host

Examples:
  overstand uninstall --dry-run
  overstand uninstall --clean-remote
  overstand uninstall --keep-data
  overstand uninstall --purge-deps
`)
	}
	boolFlags := map[string]bool{
		"--dry-run": true, "-dry-run": true,
		"--keep-data": true, "-keep-data": true,
		"--purge-deps": true, "-purge-deps": true,
		"--clean-remote": true, "-clean-remote": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	var configuredHosts []remote.NamedHost
	var clientID string
	if cfgPath, err := remote.DefaultConfigPath(); err == nil {
		if cfg, err := remote.LoadConfig(cfgPath); err == nil {
			configuredHosts = cfg.ListHosts()
			clientID = strings.TrimSpace(cfg.ClientID)
		}
	}
	if *cleanRemote && len(configuredHosts) > 0 && clientID != "" {
		for _, h := range configuredHosts {
			tgt := remote.Target{
				Alias:     h.Alias,
				Host:      h.Host,
				RemoteBin: h.RemoteBin,
				ClientID:  clientID,
			}
			report, err := remote.CleanClientState(ctx, tgt, *dryRun)
			if err != nil {
				return err
			}
			printRemoteCleanSummary(os.Stdout, tgt.Host, report)
		}
	}

	targetHome, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	targetUID := fmt.Sprintf("%d", os.Getuid())
	viaSudo := false
	if os.Geteuid() == 0 {
		if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
			if u, lookupErr := user.Lookup(sudoUser); lookupErr == nil {
				viaSudo = true
				if u.HomeDir != "" {
					targetHome = u.HomeDir
				}
				if u.Uid != "" {
					targetUID = u.Uid
				}
			}
		}
	}

	stateRoot := strings.TrimSpace(os.Getenv("OVERSTAND_HOME"))
	if stateRoot == "" {
		stateRoot = filepath.Join(targetHome, ".local", "share", "overstand")
	}
	configDir := strings.TrimSpace(os.Getenv("OVERSTAND_CONFIG_DIR"))
	if configDir == "" {
		if !viaSudo {
			if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
				configDir = filepath.Join(xdg, "overstand")
			}
		}
		if configDir == "" {
			configDir = filepath.Join(targetHome, ".config", "overstand")
		}
	}
	cacheDir := strings.TrimSpace(os.Getenv("OVERSTAND_CACHE_DIR"))
	if cacheDir == "" {
		if !viaSudo {
			if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
				cacheDir = filepath.Join(xdg, "overstand")
			}
		}
		if cacheDir == "" {
			cacheDir = filepath.Join(targetHome, ".cache", "overstand")
		}
	}
	sshCfg := strings.TrimSpace(os.Getenv("OVERSTAND_SSH_CONFIG"))
	if sshCfg == "" {
		sshCfg = filepath.Join(targetHome, ".ssh", "config")
	}
	socketRoot := strings.TrimSpace(os.Getenv("OVERSTAND_RUNTIME_DIR"))
	var extraRuntime []string
	if socketRoot == "" {
		if !viaSudo {
			if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
				socketRoot = filepath.Join(xdg, "overstand")
			}
		}
		if socketRoot == "" {
			socketRoot = filepath.Join("/run/user", targetUID, "overstand")
		}
		extraRuntime = []string{
			filepath.Join("/run/user", targetUID, "overstand"),
			filepath.Join("/tmp", "overstand-"+targetUID),
		}
	}

	mgr := &sandbox.Manager{
		StateRoot:     stateRoot,
		SocketRoot:    socketRoot,
		SSHConfigPath: sshCfg,
	}

	pluginPath := strings.TrimSpace(os.Getenv("OPENCODE_PLUGIN"))
	if pluginPath == "" {
		pluginPath = filepath.Join(targetHome, ".config", "opencode", "plugins", "overstand-session.ts")
	}

	err = mgr.Uninstall(ctx, sandbox.UninstallOptions{
		DryRun:         *dryRun,
		KeepData:       *keepData,
		PurgeDeps:      *purgeDeps,
		ConfigDir:      configDir,
		CacheDir:       cacheDir,
		OpenCodePlugin: pluginPath,
		ExtraRuntime:   extraRuntime,
		TargetHome:     targetHome,
		Out:            os.Stdout,
	})
	if err != nil {
		return err
	}
	if len(configuredHosts) > 0 && !*cleanRemote {
		prefix := "[uninstall]"
		if *dryRun {
			prefix = "[dry-run]"
		}
		var labels []string
		for _, h := range configuredHosts {
			labels = append(labels, fmt.Sprintf("%s (%s)", h.Alias, h.Host))
		}
		fmt.Printf("%s Note: remote host(s) [%s] were left untouched (use `overstand remote purge` before uninstalling to remove this client's remote sandboxes/snapshots; uninstall a remote server directly on that host if desired).\n", prefix, strings.Join(labels, ", "))
	}
	return nil
}

func runSkill(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printSkillUsage(os.Stdout)
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}

	switch sub {
	case "install":
		fs := flag.NewFlagSet("skill install", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		all := fs.Bool("all", false, "Install for all detected agents on this machine")
		project := fs.Bool("project", false, "Install into the current project directory instead of user home")
		fs.Usage = func() { printSkillUsage(fs.Output()) }
		boolFlags := map[string]bool{"--all": true, "-all": true, "--project": true, "-project": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(subArgs, boolFlags)); err != nil {
			return err
		}

		projectDir := ""
		if *project {
			cwd, err := os.Getwd()
			if err != nil {
				return err
			}
			projectDir = cwd
		}

		var targets []sandbox.SkillTarget
		if *all {
			if *project {
				return fmt.Errorf("--all cannot be combined with --project; specify target name(s) like `overstand skill install pi --project`")
			}
			targets = sandbox.DetectInstalledAgents(homeDir)
			if len(targets) == 0 {
				return fmt.Errorf("no supported agents detected; specify a target explicitly (e.g. `overstand skill install pi`)")
			}
		} else {
			if fs.NArg() == 0 {
				return fmt.Errorf("specify at least one agent target (pi, claude, codex, opencode, gemini, antigravity, agents) or pass --all")
			}
			for _, name := range fs.Args() {
				t, err := sandbox.ResolveSkillTarget(name, homeDir, projectDir)
				if err != nil {
					return err
				}
				targets = append(targets, t)
			}
		}

		for _, t := range targets {
			written, err := sandbox.InstallSkill(t)
			if err != nil {
				return err
			}
			for _, p := range written {
				fmt.Printf("Installed [%s]: %s\n", t.Name, p)
			}
		}
		return nil

	case "uninstall", "rm", "remove":
		fs := flag.NewFlagSet("skill uninstall", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		all := fs.Bool("all", false, "Uninstall from all supported agent locations")
		project := fs.Bool("project", false, "Uninstall from the current project directory")
		fs.Usage = func() { printSkillUsage(fs.Output()) }
		boolFlags := map[string]bool{"--all": true, "-all": true, "--project": true, "-project": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(subArgs, boolFlags)); err != nil {
			return err
		}

		projectDir := ""
		if *project {
			cwd, err := os.Getwd()
			if err != nil {
				return err
			}
			projectDir = cwd
		}

		var targets []sandbox.SkillTarget
		if *all {
			targets = sandbox.SupportedSkillTargets(homeDir, projectDir)
		} else {
			if fs.NArg() == 0 {
				return fmt.Errorf("specify at least one agent target or pass --all")
			}
			for _, name := range fs.Args() {
				t, err := sandbox.ResolveSkillTarget(name, homeDir, projectDir)
				if err != nil {
					return err
				}
				targets = append(targets, t)
			}
		}

		removedCount := 0
		for _, t := range targets {
			removed, err := sandbox.UninstallSkill(t)
			if err != nil {
				return err
			}
			for _, p := range removed {
				fmt.Printf("Removed [%s]: %s\n", t.Name, p)
				removedCount++
			}
		}
		if removedCount == 0 {
			fmt.Println("No installed overstand skills found for the specified target(s).")
		}
		return nil

	case "list", "ls", "status":
		fs := flag.NewFlagSet("skill list", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		project := fs.Bool("project", false, "Check current project directory instead of user home")
		fs.Usage = func() { printSkillUsage(fs.Output()) }
		boolFlags := map[string]bool{"--project": true, "-project": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(subArgs, boolFlags)); err != nil {
			return err
		}

		projectDir := ""
		if *project {
			cwd, err := os.Getwd()
			if err != nil {
				return err
			}
			projectDir = cwd
		}

		statuses := sandbox.ListSkillStatuses(homeDir, projectDir)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "TARGET\tSTATUS\tPATH")
		for _, st := range statuses {
			state := "not installed"
			if st.SkillInstalled {
				state = "installed"
				if st.Target.PluginPath != "" && st.PluginInstalled {
					state = "installed (+plugin)"
				}
			} else if st.AgentDetected {
				state = "not installed (detected)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", st.Target.Name, state, st.Target.SkillPath)
		}
		_ = tw.Flush()
		return nil

	default:
		return fmt.Errorf("unknown skill subcommand %q (expected: install, uninstall, list)", sub)
	}
}

func printSkillUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand skill <install|uninstall|list> [targets...] [flags]

Manage the embedded overstand SKILL.md for AI coding agents without cloning the repo.

Targets:
  pi        ~/.pi/agent/skills/overstand/SKILL.md
  agents    ~/.agents/skills/overstand/SKILL.md
  claude    ~/.claude/skills/overstand/SKILL.md
  codex     ~/.codex/skills/overstand/SKILL.md
  opencode     ~/.config/opencode/skills/overstand/SKILL.md (+ session plugin)
  gemini       ~/.gemini/skills/overstand/SKILL.md
  antigravity  ~/.gemini/config/skills/overstand/SKILL.md (alias: agy)

Flags:
      --all       Target all detected agents (install) or all targets (uninstall)
      --project   Install/uninstall/list in the current repository instead of $HOME

Examples:
  overstand skill install pi
  overstand skill install --all
  overstand skill install pi --project
  overstand skill list
  overstand skill uninstall pi
`)
}

func defaultBootTimeout(fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv("OVERSTAND_BOOT_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}
