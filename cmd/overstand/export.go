package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

// runExport implements restricted host export and host-local export allowlist management:
//   - overstand export allow <alias> <host-dir> [--max-size <size>] [--max-files <n>] [--max-total-size <size>]
//   - overstand export list [--json]
//   - overstand export rm <alias>
//   - overstand export [--name <inst>] <guest-path> <alias>[/<subpath>] [--json]
//
// Security boundary: allow/list/rm are strictly host-local operations and are never forwarded
// by `--default`. `allow` and `rm` reject `--remote`/`-R`/`-H` and `OVERSTAND_CLIENT_ID`.
func runExport(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printExportUsage(os.Stdout)
		return nil
	}

	if sub, rest, ok := extractExportAdminSubcommand(args); ok {
		return runExportAdmin(sub, rest)
	}
	return runExportPull(ctx, args)
}

func isExportAdminVerb(s string) bool {
	switch s {
	case "allow", "add", "set", "list", "ls", "rm", "remove", "delete", "help":
		return true
	default:
		return false
	}
}

func isExportAdminInvocation(args []string) bool {
	_, _, ok := extractExportAdminSubcommand(args)
	return ok
}

// extractExportAdminSubcommand detects whether args invokes an export allowlist admin subcommand
// (allow|list|rm|help), even if remote/host flags were placed before the subcommand verb.
func extractExportAdminSubcommand(args []string) (sub string, rest []string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) && isExportAdminVerb(args[i+1]) {
				sub = args[i+1]
				rest = append(append([]string{}, args[:i]...), args[i+2:]...)
				return sub, rest, true
			}
			return "", nil, false
		}
		switch {
		case a == "--remote" || a == "-remote" || a == "-R" || a == "--host" || a == "-host" || a == "-H":
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !strings.HasPrefix(args[i+1], "/") && !isExportAdminVerb(args[i+1]) {
				i++
			}
		case a == "--local" || a == "-local" || a == "--json" || a == "-json" || a == "-h" || a == "--help":
			continue
		case strings.HasPrefix(a, "-"):
			if !strings.Contains(a, "=") && i+1 < len(args) && !isExportAdminVerb(args[i+1]) {
				i++
			}
		default:
			if isExportAdminVerb(a) {
				rest = append(append([]string{}, args[:i]...), args[i+1:]...)
				return a, rest, true
			}
			return "", nil, false
		}
	}
	return "", nil, false
}

func rejectRemoteFlagsForExportAdmin(sub string, args []string) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--remote" || a == "-remote" || a == "-R" ||
			strings.HasPrefix(a, "--remote=") || strings.HasPrefix(a, "-remote=") || strings.HasPrefix(a, "-R=") ||
			a == "--host" || a == "-host" || a == "-H" ||
			strings.HasPrefix(a, "--host=") || strings.HasPrefix(a, "-host=") || strings.HasPrefix(a, "-H=") {
			if sub == "list" || sub == "ls" {
				return fmt.Errorf("use `overstand remote export list [-H <alias>] [--json]` to inspect a remote host's allowed export directories")
			}
			return fmt.Errorf("modifying a remote host's export allowlist via %q is intentionally disabled for security; run `overstand export %s ...` directly on the KVM host as an administrator", a, sub)
		}
	}
	return nil
}

func runExportAdmin(sub string, rest []string) error {
	if sub == "help" {
		printExportUsage(os.Stdout)
		return nil
	}
	if err := rejectRemoteFlagsForExportAdmin(sub, rest); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	switch sub {
	case "allow":
		if strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")) != "" {
			return fmt.Errorf("refusing to modify export allowlist from a remote client session (OVERSTAND_CLIENT_ID is set); run `overstand export allow <alias> <host-dir>` directly on the KVM host")
		}
		fs := flag.NewFlagSet("export allow", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		maxSizeStr := fs.String("max-size", "", "Maximum bytes per single export (default: 2GiB, e.g. 512MiB, 2G)")
		maxFiles := fs.Int64("max-files", 0, "Maximum file/directory entries per single export (default: 50000)")
		maxTotalStr := fs.String("max-total-size", "", "Maximum cumulative bytes under this export root (default: 20GiB)")
		fs.Usage = func() { printExportUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return fmt.Errorf("usage: overstand export allow <alias> <host-dir> [--max-size <size>] [--max-files <n>] [--max-total-size <size>]")
		}

		var (
			maxSizeSet  bool
			maxFilesSet bool
			maxTotalSet bool
		)
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "max-size":
				maxSizeSet = true
			case "max-files":
				maxFilesSet = true
			case "max-total-size":
				maxTotalSet = true
			}
		})

		var opts sandbox.AllowExportOptions
		if maxSizeSet {
			sz, err := sandbox.ParseByteSize(*maxSizeStr)
			if err != nil {
				return fmt.Errorf("--max-size: %w", err)
			}
			opts.MaxSizeBytes = sz
		}
		if maxFilesSet {
			if *maxFiles <= 0 {
				return fmt.Errorf("--max-files must be > 0 (got %d)", *maxFiles)
			}
			opts.MaxFiles = *maxFiles
		}
		if maxTotalSet {
			tot, err := sandbox.ParseByteSize(*maxTotalStr)
			if err != nil {
				return fmt.Errorf("--max-total-size: %w", err)
			}
			opts.MaxTotalBytes = tot
		}

		saved, updated, err := mgr.AllowExport(fs.Arg(0), fs.Arg(1), opts)
		if err != nil {
			return err
		}
		if updated {
			fmt.Printf("Updated allowed host export %q -> %s\n", saved.Alias, saved.HostPath)
		} else {
			fmt.Printf("Allowed host export %q -> %s\n", saved.Alias, saved.HostPath)
		}
		fmt.Printf("  Quotas: max-size=%s, max-files=%d, max-total-size=%s\n",
			formatBytes(saved.MaxSizeBytes), saved.MaxFiles, formatBytes(saved.MaxTotalBytes))
		fmt.Printf("  Usage : overstand export <guest-path> %s[/<subpath>]\n", saved.Alias)
		return nil

	case "list", "ls":
		fs := flag.NewFlagSet("export list", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		asJSON := fs.Bool("json", false, "Output structured JSON")
		fs.Usage = func() { printExportUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		exports, err := mgr.ListAllowedExports()
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(exports)
		}
		if len(exports) == 0 {
			if strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")) != "" {
				fmt.Println("No allowed host export directories configured on this remote host.")
				fmt.Println("Ask an administrator on the KVM host to run: overstand export allow <alias> <host-dir>")
			} else {
				fmt.Println("No allowed host export directories configured.")
				fmt.Println("Allow a host export directory with: overstand export allow <alias> <host-dir>")
			}
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ALIAS\tHOST PATH\tMAX SIZE\tMAX FILES\tMAX TOTAL")
		for _, e := range exports {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n",
				e.Alias, e.HostPath, formatBytes(e.MaxSizeBytes), e.MaxFiles, formatBytes(e.MaxTotalBytes))
		}
		return tw.Flush()

	case "rm", "remove", "delete":
		if strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")) != "" {
			return fmt.Errorf("refusing to modify export allowlist from a remote client session (OVERSTAND_CLIENT_ID is set); run `overstand export rm <alias>` directly on the KVM host")
		}
		fs := flag.NewFlagSet("export rm", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printExportUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: overstand export rm <alias>")
		}
		removed, err := mgr.RemoveAllowedExport(fs.Arg(0))
		if err != nil {
			return err
		}
		fmt.Printf("Removed allowed host export %q (%s).\n", removed.Alias, removed.HostPath)
		return nil

	default:
		printExportUsage(os.Stderr)
		return fmt.Errorf("unknown export subcommand %q (expected: allow, list, rm, or `<guest-path> <alias>[/<subpath>]`)", sub)
	}
}

func runExportPull(ctx context.Context, args []string) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--host" || a == "-host" || a == "-H" ||
			strings.HasPrefix(a, "--host=") || strings.HasPrefix(a, "-host=") || strings.HasPrefix(a, "-H=") {
			return fmt.Errorf("use `overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]` to export on a remote KVM host")
		}
	}

	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	name := fs.String("name", "", "Optional explicit sandbox name (defaults to current session/directory)")
	asJSON := fs.Bool("json", false, "Output structured JSON summary")
	fs.Usage = func() { printExportUsage(fs.Output()) }
	boolFlags := map[string]bool{
		"--json": true, "-json": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: overstand export [--name <inst>] <guest-path> <alias>[/<subpath>] [--json]")
	}

	guestPath := fs.Arg(0)
	destSpec := fs.Arg(1)

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	res, err := mgr.Export(ctx, sandbox.ExportOptions{
		InstanceName: *name,
		EnvInstance:  os.Getenv("OVERSTAND_INSTANCE"),
		GuestPath:    guestPath,
		Destination:  destSpec,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	fmt.Printf("Exported %s from sandbox %q -> %s\n", res.GuestPath, res.Instance, res.DestinationPath)
	fmt.Printf("  Alias : %s (%s)\n", res.Alias, res.HostRoot)
	fmt.Printf("  Stats : %d file(s), %d dir(s), %s (root usage: %s / %s)\n",
		res.Files, res.Directories, formatBytes(res.Bytes),
		formatBytes(res.RootTotalBytes), formatBytes(res.MaxTotalBytes))
	return nil
}

func printExportUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  # Pull a guest file or directory into a whitelisted host export directory (one-way pull, never overwrites)
  overstand export [--name <inst>] <guest-path> <alias>[/<subpath>] [--json]

  # Host-local administrator commands ($OVERSTAND_HOME/exports.json, separate from mounts.json)
  overstand export allow <alias> <host-dir> [--max-size <size>] [--max-files <n>] [--max-total-size <size>]
  overstand export list [--json]
  overstand export rm <alias>

Pull sanitized artifacts out of a running sandbox over local AF_VSOCK (port 2227) into an
administrator-approved host directory without ever exposing a writable virtio-fs mount to the guest.

Security & Quotas:
  - No writable virtio-fs mount: the guest cannot see or write to host export directories.
  - Append-only / no-overwrite: if <alias>/<subpath> already exists, export fails closed.
    Omitting <subpath> auto-generates a unique directory (<instance>-<timestamp>-<rand>).
  - Content sanitization: only regular files and directories are allowed; symlinks, hardlinks,
    devices, FIFOs, sockets, '..' traversals, and setuid/setgid/sticky bits are rejected/stripped.
  - Default quotas: --max-size 2GiB, --max-files 50000, --max-total-size 20GiB.
  - 'allow' and 'rm' are strictly host-local administrator commands and cannot be invoked remotely.
  - For remote KVM hosts, use:
      overstand remote export list [-H <alias>] [--json]
      overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]

Examples:
  overstand export allow results /mnt/xfs/exports/results --max-size 1GiB --max-total-size 10GiB
  overstand export list
  overstand export /workspace/dist/report.json results/run-01.json
  overstand export /workspace/out results
  overstand export rm results
`)
}
