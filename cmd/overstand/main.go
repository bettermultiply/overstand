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

const version = "v0.1.0"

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
  overstand up [work-dir] [flags]   Boot an isolated sandbox with read-only host mount + OverlayFS /workspace
  overstand list [--json]           List active sandboxes
  overstand down [name] [--all]     Destroy sandbox and clean up temporary state & SSH config
  overstand logs [name]             Show guest serial console log

Once up, connect directly with standard SSH (zero custom commands needed):
  ssh overstand "cd /workspace && uname -a"
`, version)
}

func runUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	var (
		name      = fs.String("name", sandbox.DefaultInstanceName, "Sandbox name (default maps to SSH host 'overstand')")
		workDir   = fs.String("work-dir", "", "Host directory to mount read-only under OverlayFS /workspace")
		cpus      = fs.Int("cpus", 2, "Number of virtual CPUs")
		memoryMiB = fs.Int64("memory", 2048, "Guest RAM in MiB")
		kernel    = fs.String("kernel", "", "Path to guest vmlinux/bzImage")
		initramfs = fs.String("initramfs", "", "Optional path to guest initramfs")
		rootfs    = fs.String("rootfs", "", "Path to base raw rootfs image")
		netTap    = fs.String("net-tap", "", "Optional host TAP interface name for guest network access")
		noWait    = fs.Bool("no-wait", false, "Do not wait for guest SSH over vsock readiness")
		timeout   = fs.Duration("timeout", 25*time.Second, "Boot & SSH readiness timeout")
	)

	boolFlags := map[string]bool{"--no-wait": true, "-no-wait": true, "-h": true, "--help": true}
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

	fmt.Printf("Sandbox %q is ready!\n", st.Name)
	fmt.Printf("  SSH Host : %s  (connect via: ssh %s)\n", st.SSHAlias, st.SSHAlias)
	fmt.Printf("  Workspace: %s -> /workspace (virtio-fs ro + guest OverlayFS)\n", st.WorkDir)
	fmt.Printf("  Resources: %d vCPU, %d MiB RAM, CID %d\n", st.CPUs, st.MemoryMiB, st.CID)
	return nil
}

func runDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	var (
		name = fs.String("name", "", "Sandbox name or SSH alias (default: 'default')")
		all  = fs.Bool("all", false, "Destroy all sandboxes")
	)
	boolFlags := map[string]bool{"--all": true, "-all": true, "-h": true, "--help": true}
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
		fmt.Printf("Destroyed %d sandbox(es).\n", n)
		return nil
	}

	target := *name
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		target = sandbox.DefaultInstanceName
	}

	if err := mgr.Down(ctx, target); err != nil {
		return err
	}
	fmt.Printf("Sandbox %q destroyed.\n", sandbox.InstanceNameFromTarget(target))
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
	fmt.Fprintln(tw, "NAME\tSSH HOST\tSTATUS\tPID\tCPUS\tMEM(MiB)\tWORK DIR\tAGE")
	now := time.Now()
	for _, it := range items {
		age := now.Sub(it.CreatedAt).Round(time.Second)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\n",
			it.Name, it.SSHAlias, it.Status, it.CHPID, it.CPUs, it.MemoryMiB, it.WorkDir, age)
	}
	return tw.Flush()
}

func runLogs(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	name := fs.String("name", "", "Sandbox name")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"-h": true, "--help": true})); err != nil {
		return err
	}

	target := *name
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		target = sandbox.DefaultInstanceName
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	st, err := mgr.LoadState(target)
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

// runDial is a plumbing subcommand used by OpenSSH ProxyCommand (`overstand dial %h --port 2222`).
func runDial(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	port := fs.Uint("port", uint(vsock.DefaultSSHVsockPort), "Target guest AF_VSOCK port")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"-h": true, "--help": true})); err != nil {
		return err
	}

	target := sandbox.DefaultInstanceName
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	st, err := mgr.LoadState(target)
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
