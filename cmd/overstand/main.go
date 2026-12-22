package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/bettermultiply/overstand/internal/sandbox"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const version = "v0.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage(os.Stdout)
		os.Exit(0)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "up":
		err = runUp(ctx, args)
	case "down", "rm", "stop":
		err = runDown(ctx, args)
	case "list", "ls", "ps":
		err = runList(ctx, args)
	case "logs":
		err = runLogs(ctx, args)
	case "template", "tpl":
		err = runTemplate(ctx, args)
	case "doctor", "check":
		err = runDoctor(args)
	case "dial":
		err = runDial(ctx, args)
	case "version", "--version", "-v":
		fmt.Printf("overstand %s\n", version)
		return
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage(os.Stderr)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `overstand %s — Lightweight Cloud Hypervisor sandbox manager for AI agents

Usage:
  overstand doctor [--json]               Verify KVM, VMM binaries, SSH routing, and guest images
  overstand up [work-dir] [flags]         Ensure an isolated sandbox is running for work-dir (idempotent)
  overstand list [--json]                 List active sandboxes
  overstand down [name] [--all]           Destroy the sandbox for the current directory (or --all)
  overstand logs [name]                   Show guest serial console log
  overstand template <save|list|rm> ...   Save and reuse customized local sandbox templates

Quickstart:
  1. overstand doctor                     Check prerequisites (run 'sudo ./scripts/build-guest-image.sh' if base image is missing)
  2. overstand up                         Start a sandbox bound to the current directory
  3. ssh overstand                        Connect directly into /workspace via standard SSH
  4. overstand template save --as dev --stop   (Optional) Save your configured environment as a reusable template
`, version)
}

func runUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	var (
		name      = fs.String("name", "", "Optional explicit sandbox name (defaults to an ID derived from work-dir)")
		workDir   = fs.String("work-dir", "", "Host directory to mount read-only under OverlayFS /workspace")
		template  = fs.String("template", "", "Saved local template name (or set OVERSTAND_TEMPLATE)")
		recreate  = fs.Bool("recreate", false, "Destroy and recreate the sandbox if already running")
		cpus      = fs.Int("cpus", 0, "Number of virtual CPUs (default: 2 or template default)")
		memoryMiB = fs.Int64("memory", 0, "Guest RAM in MiB (default: 2048 or template default)")
		kernel    = fs.String("kernel", "", "Path to guest vmlinux/bzImage")
		initramfs = fs.String("initramfs", "", "Optional path to guest initramfs")
		rootfs    = fs.String("rootfs", "", "Path to base raw rootfs image")
		netTap    = fs.String("net-tap", "", "Optional host TAP interface name for guest network access")
		noWait    = fs.Bool("no-wait", false, "Do not wait for guest SSH over vsock readiness")
		timeout   = fs.Duration("timeout", 25*time.Second, "Boot & SSH readiness timeout")
	)

	boolFlags := map[string]bool{
		"--no-wait": true, "-no-wait": true,
		"--recreate": true, "-recreate": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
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
		WorkDir:        targetDir,
		Template:       *template,
		Recreate:       *recreate,
		CPUs:           *cpus,
		MemoryMiB:      *memoryMiB,
		KernelPath:     *kernel,
		InitramfsPath:  *initramfs,
		BaseRootfsPath: *rootfs,
		NetTap:         *netTap,
		WaitSSH:        !*noWait,
		WaitTimeout:    *timeout,
	})
	if err != nil {
		return err
	}

	if st.ReusedExisting {
		fmt.Printf("Sandbox already running for %s (connect via: ssh %s; pass --recreate to reset).\n", st.WorkDir, st.SSHAlias)
		return nil
	}

	sourceLabel := "base image"
	if st.Template != "" {
		sourceLabel = fmt.Sprintf("template %q", st.Template)
	}

	fmt.Printf("Sandbox is ready!\n")
	fmt.Printf("  Connect  : ssh %s  (starts directly in /workspace)\n", st.SSHAlias)
	fmt.Printf("  Workspace: %s -> /workspace (virtio-fs ro + guest OverlayFS)\n", st.WorkDir)
	fmt.Printf("  Image    : %s (%d vCPU, %d MiB RAM)\n", sourceLabel, st.CPUs, st.MemoryMiB)

	if templates, _ := mgr.ListTemplates(); len(templates) == 0 {
		fmt.Printf("  Tip      : Customize inside `ssh overstand`, then run `overstand template save --as dev --stop` to reuse it.\n")
	}
	return nil
}

func runDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	var (
		name     = fs.String("name", "", "Optional explicit sandbox name (defaults to current directory's sandbox)")
		all      = fs.Bool("all", false, "Destroy all sandboxes")
		cleanSSH = fs.Bool("clean-ssh", false, "Also remove the managed 'Host overstand' block from ~/.ssh/config")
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
			fmt.Println("Removed managed 'Host overstand' block from SSH config.")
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
	fmt.Printf("Sandbox for %s destroyed.\n", st.WorkDir)
	return nil
}

func runList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	boolFlags := map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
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
	fmt.Fprintln(tw, "NAME\tSTATUS\tTEMPLATE\tCPUS\tMEM(MiB)\tWORK DIR\tAGE")
	now := time.Now()
	for _, it := range items {
		age := now.Sub(it.CreatedAt).Round(time.Second)
		tpl := it.Template
		if tpl == "" {
			tpl = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n",
			it.Name, it.Status, tpl, it.CPUs, it.MemoryMiB, it.WorkDir, age)
	}
	return tw.Flush()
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
  overstand template save [instance] --as <name> [--stop] [--force] [--desc "..."]
  overstand template list [--json]
  overstand template rm <name>

Workflow for creating your first template:
  1. overstand up
  2. ssh overstand              # install toolchains / dotfiles inside the VM
  3. overstand template save --as dev --stop
  4. export OVERSTAND_TEMPLATE=dev   # or pass --template dev on 'overstand up'
`)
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
		fmt.Println("Create one by running `overstand up`, customizing via `ssh overstand`, then `overstand template save --as dev --stop`.")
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
// It transparently resolves the target sandbox using OVERSTAND_INSTANCE -> cwd prefix -> single running instance.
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
	return vsock.ProxyStdio(os.Stdin, os.Stdout, conn)
}

// reorderFlagsFirst allows positional arguments and flags in any order
// (e.g., `overstand up ./repo --cpus 4` as well as `overstand up --cpus 4 ./repo`).
func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			// If flag doesn't contain '=' and isn't boolean, consume its value token too.
			if !boolFlags[a] && !containsByte(a, '=') && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func containsByte(s string, b byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return true
		}
	}
	return false
}
