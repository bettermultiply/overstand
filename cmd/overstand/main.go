package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/sandbox"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const version = "v0.3.0"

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
	switch cmd {
	case "up":
		err = runUp(ctx, args)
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
	case "doctor", "check":
		err = runDoctor(args)
	case "dial":
		err = runDial(ctx, args)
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
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `overstand %s — Lightweight full-featured Cloud Hypervisor sandbox manager for AI agents

Usage:
  overstand doctor [--json]                    Verify KVM, VMM binaries, SSH routing, and guest images
  overstand up [work-dir] [flags]              Start or reuse an isolated sandbox (supports --name, --new, --net, -p)
  overstand list [--json]                      List active sandboxes and their direct SSH aliases
  overstand env [name]                         Print 'export OVERSTAND_INSTANCE=<name>' for shell/agent binding
  overstand down [name] [--all]                Destroy the sandbox for the current directory (or --all)
  overstand logs [name]                        Show guest serial console log
  overstand template <build|save|list|rm> ...  Build (Overstandfile) or save reusable local templates

Quickstart:
  1. overstand doctor                          Check prerequisites
  2. overstand up                              Start a networked sandbox bound to the current directory
  3. ssh overstand                             Connect directly into /workspace via standard SSH
  4. overstand up --name issue-42              Run a parallel sandbox in the same repo (connect via: ssh issue-42.overstand)
  5. overstand template build -f templates/ebpf.Overstandfile --as ebpf   Build a reusable toolchain template
`, version)
}

func runUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	var (
		name      = fs.String("name", "", "Explicit sandbox name (enables parallel sandboxes in the same directory)")
		newInst   = fs.Bool("new", false, "Create a new parallel sandbox for work-dir with an auto-generated name")
		workDir   = fs.String("work-dir", "", "Host directory to mount read-only under OverlayFS /workspace")
		template  = fs.String("template", "", "Saved local template name (or set OVERSTAND_TEMPLATE)")
		recreate  = fs.Bool("recreate", false, "Destroy and recreate the sandbox if already running")
		cpus      = fs.Int("cpus", 0, "Number of virtual CPUs (default: 2 or template default)")
		memoryMiB = fs.Int64("memory", 0, "Guest RAM in MiB (default: 2048 or template default)")
		netMode   = fs.String("net", "user", "Network mode: 'user' (rootless full outbound internet) or 'none' (offline)")
		kernel    = fs.String("kernel", "", "Path to guest vmlinux/bzImage")
		initramfs = fs.String("initramfs", "", "Optional path to guest initramfs")
		rootfs    = fs.String("rootfs", "", "Path to base raw rootfs image")
		noWait    = fs.Bool("no-wait", false, "Return immediately after vm.boot without waiting for SSH readiness")
		timeout   = fs.Duration("timeout", 25*time.Second, "Boot & SSH readiness timeout")
		pubFlags  multiStringFlag
	)
	fs.Var(&pubFlags, "p", "Publish guest port to host: [hostIP:]hostPort:guestPort (repeatable)")
	fs.Var(&pubFlags, "publish", "Publish guest port to host: [hostIP:]hostPort:guestPort (repeatable)")

	boolFlags := map[string]bool{
		"--no-wait": true, "-no-wait": true,
		"--recreate": true, "-recreate": true,
		"--new": true, "-new": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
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
	if targetDir == "" {
		targetDir = "."
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	st, err := mgr.Up(ctx, sandbox.UpOptions{
		Name:           *name,
		NewInstance:    *newInst,
		WorkDir:        targetDir,
		Template:       *template,
		Recreate:       *recreate,
		CPUs:           *cpus,
		MemoryMiB:      *memoryMiB,
		NetMode:        *netMode,
		Ports:          ports,
		KernelPath:     *kernel,
		InitramfsPath:  *initramfs,
		BaseRootfsPath: *rootfs,
		WaitSSH:        !*noWait,
		WaitTimeout:    *timeout,
	})
	if err != nil {
		return err
	}

	directAlias := sandbox.DirectSSHAlias(st.Name)
	if st.ReusedExisting {
		fmt.Printf("Sandbox %q already running for %s (connect via: ssh %s or ssh %s; pass --recreate to reset or --new for a parallel sandbox).\n",
			st.Name, st.WorkDir, st.SSHAlias, directAlias)
		return nil
	}

	sourceLabel := "base image"
	if st.Template != "" {
		sourceLabel = fmt.Sprintf("template %q", st.Template)
	}

	fmt.Printf("Sandbox %q is ready!\n", st.Name)
	fmt.Printf("  Connect  : ssh %s   (direct: ssh %s)\n", st.SSHAlias, directAlias)
	fmt.Printf("  Bind env : export OVERSTAND_INSTANCE=%s\n", st.Name)
	fmt.Printf("  Workspace: %s -> /workspace (virtio-fs ro + guest OverlayFS)\n", st.WorkDir)
	fmt.Printf("  Runtime  : %s (%d vCPU, %d MiB RAM, net=%s)\n", sourceLabel, st.CPUs, st.MemoryMiB, st.NetMode)
	if len(st.Ports) > 0 {
		var ps []string
		for _, p := range st.Ports {
			ps = append(ps, p.String())
		}
		fmt.Printf("  Ports    : %s\n", strings.Join(ps, ", "))
	}

	if templates, _ := mgr.ListTemplates(); len(templates) == 0 {
		fmt.Printf("  Tip      : Build reusable toolchains with `overstand template build -f templates/ebpf.Overstandfile --as ebpf` or save this VM via `overstand template save --as dev --stop`.\n")
	}
	return nil
}

func runDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	var (
		name     = fs.String("name", "", "Optional explicit sandbox name (defaults to current directory's sandbox)")
		all      = fs.Bool("all", false, "Destroy all sandboxes")
		cleanSSH = fs.Bool("clean-ssh", false, "Also remove the managed 'Host overstand *.overstand' block from ~/.ssh/config")
	)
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
	fmt.Printf("Sandbox %q (%s) destroyed.\n", st.Name, st.WorkDir)
	return nil
}

func runList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	items, err := mgr.List(ctx)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}

	if len(items) == 0 {
		fmt.Println("No active sandboxes.")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSSH HOST\tSTATUS\tNET\tPORTS\tTEMPLATE\tWORK DIR\tAGE")
	now := time.Now()
	for _, it := range items {
		age := now.Sub(it.CreatedAt).Round(time.Second)
		tpl := it.Template
		if tpl == "" {
			tpl = "-"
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Name, sandbox.DirectSSHAlias(it.Name), it.Status, netMode, portsStr, tpl, it.WorkDir, age)
	}
	return tw.Flush()
}

func runEnv(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	unset := fs.Bool("unset", false, "Print 'unset OVERSTAND_INSTANCE'")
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
		RunningOnly:    true,
	})
	if err != nil {
		return err
	}
	fmt.Printf("export OVERSTAND_INSTANCE=%s\n", st.Name)
	return nil
}

func runLogs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	name := fs.String("name", "", "Optional explicit sandbox name")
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
  overstand template build -f templates/ebpf.Overstandfile --as ebpf

  # Interactive snapshot
  overstand up
  ssh overstand              # install toolchains / dotfiles inside the VM
  overstand template save --as dev --stop
  export OVERSTAND_TEMPLATE=dev
`)
}

func runTemplateBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("template build", flag.ContinueOnError)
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
	fmt.Printf("  Use it once : overstand up --template %s\n", meta.Name)
	fmt.Printf("  Make default: export OVERSTAND_TEMPLATE=%s\n", meta.Name)
	return nil
}

func runTemplateSave(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("template save", flag.ContinueOnError)
	var (
		asName = fs.String("as", "", "Template name to save as (required)")
		desc   = fs.String("desc", "", "Optional short description")
		stop   = fs.Bool("stop", false, "Gracefully flush & stop the running sandbox before saving its disk")
		force  = fs.Bool("force", false, "Overwrite existing template with the same name")
	)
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
	fmt.Printf("  Use it once : overstand up --template %s\n", meta.Name)
	fmt.Printf("  Make default: export OVERSTAND_TEMPLATE=%s\n", meta.Name)
	return nil
}

func runTemplateList(args []string) error {
	fs := flag.NewFlagSet("template list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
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
	fmt.Fprintln(tw, "NAME\tCPUS\tMEM(MiB)\tCREATED\tDESCRIPTION")
	for _, t := range templates {
		desc := t.Description
		if desc == "" {
			desc = "-"
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\n",
			t.Name, t.DefaultCPUs, t.DefaultMemMiB, t.CreatedAt.Format("2006-01-02 15:04"), desc)
	}
	return tw.Flush()
}

func runTemplateRemove(args []string) error {
	fs := flag.NewFlagSet("template rm", flag.ContinueOnError)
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
	asJSON := fs.Bool("json", false, "Output structured JSON report (useful for AI agents)")
	template := fs.String("template", "", "Validate a specific template name")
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

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Print(sandbox.FormatDoctorReport(report))
	}
	if !report.OK {
		os.Exit(1)
	}
	return nil
}

// runDial is a plumbing subcommand used by OpenSSH ProxyCommand (`overstand dial %h --port 2222`).
// It supports both `ssh overstand` (context-routed) and `ssh <name>.overstand` (direct routing).
func runDial(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	port := fs.Uint("port", uint(vsock.DefaultSSHVsockPort), "Target guest AF_VSOCK port")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"-h": true, "--help": true})); err != nil {
		return err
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
		RunningOnly:    true,
	})
	if err != nil {
		return err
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
