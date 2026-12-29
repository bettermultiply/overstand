package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

// runMount manages the host-local read-only data mount allowlist ($OVERSTAND_HOME/mounts.json):
//   - overstand mount allow <alias> <host-dir>
//   - overstand mount list [--json]
//   - overstand mount rm <alias>
//
// Security boundary: allow/rm are strictly host-local administrator operations and are
// intentionally forbidden from remote client sessions (`--remote` / `OVERSTAND_CLIENT_ID`).
func runMount(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printMountUsage(os.Stdout)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	for _, a := range rest {
		if a == "--" {
			break
		}
		if a == "--remote" || a == "-remote" || a == "-R" ||
			strings.HasPrefix(a, "--remote=") || strings.HasPrefix(a, "-remote=") || strings.HasPrefix(a, "-R=") ||
			a == "--host" || a == "-host" || a == "-H" ||
			strings.HasPrefix(a, "--host=") || strings.HasPrefix(a, "-host=") || strings.HasPrefix(a, "-H=") {
			if sub == "list" || sub == "ls" {
				return fmt.Errorf("use `overstand remote mount list [-H <alias>] [--json]` to inspect a remote host's allowed read-only mounts")
			}
			return fmt.Errorf("modifying a remote host's mount allowlist via %q is intentionally disabled for security; run `overstand mount %s ...` directly on the KVM host as an administrator", a, sub)
		}
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	switch sub {
	case "allow":
		if strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")) != "" {
			return fmt.Errorf("refusing to modify mount allowlist from a remote client session (OVERSTAND_CLIENT_ID is set); run `overstand mount allow <alias> <host-dir>` directly on the KVM host")
		}
		fs := flag.NewFlagSet("mount allow", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printMountUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return fmt.Errorf("usage: overstand mount allow <alias> <host-dir>")
		}
		saved, updated, err := mgr.AllowMount(fs.Arg(0), fs.Arg(1))
		if err != nil {
			return err
		}
		if updated {
			fmt.Printf("Updated allowed read-only mount %q -> %s\n", saved.Alias, saved.HostPath)
		} else {
			fmt.Printf("Allowed read-only mount %q -> %s\n", saved.Alias, saved.HostPath)
		}
		fmt.Printf("  Use in sandboxes: overstand up --mount %s (mounts read-only at /data/%s)\n", saved.Alias, saved.Alias)
		return nil

	case "list", "ls":
		fs := flag.NewFlagSet("mount list", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		asJSON := fs.Bool("json", false, "Output structured JSON")
		fs.Usage = func() { printMountUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		mounts, err := mgr.ListAllowedMounts()
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(mounts)
		}
		if len(mounts) == 0 {
			if strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")) != "" {
				fmt.Println("No allowed read-only mounts configured on this remote host.")
				fmt.Println("Ask an administrator on the KVM host to run: overstand mount allow <alias> <host-dir>")
			} else {
				fmt.Println("No allowed read-only mounts configured.")
				fmt.Println("Allow a host directory with: overstand mount allow <alias> <host-dir>")
			}
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ALIAS\tHOST PATH\tDEFAULT TARGET")
		for _, m := range mounts {
			fmt.Fprintf(tw, "%s\t%s\t/data/%s\n", m.Alias, m.HostPath, m.Alias)
		}
		return tw.Flush()

	case "rm", "remove", "delete":
		if strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID")) != "" {
			return fmt.Errorf("refusing to modify mount allowlist from a remote client session (OVERSTAND_CLIENT_ID is set); run `overstand mount rm <alias>` directly on the KVM host")
		}
		fs := flag.NewFlagSet("mount rm", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printMountUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: overstand mount rm <alias>")
		}
		removed, err := mgr.RemoveAllowedMount(fs.Arg(0))
		if err != nil {
			return err
		}
		fmt.Printf("Removed allowed read-only mount %q (%s).\n", removed.Alias, removed.HostPath)
		return nil

	default:
		printMountUsage(os.Stderr)
		return fmt.Errorf("unknown mount subcommand %q (expected: allow, list, rm)", sub)
	}
}

func printMountUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand mount allow <alias> <host-dir>   Allow a host directory for read-only --mount access
  overstand mount list [--json]              List allowed host read-only mounts ($OVERSTAND_HOME/mounts.json)
  overstand mount rm <alias>                 Revoke an allowed host read-only mount alias

Manage the host-local read-only data mount allowlist enforced for remote client '--mount' requests
(and optionally referenced by alias in local mode).

Security:
  - 'allow' and 'rm' are strictly host-local administrator commands and cannot be invoked remotely.
  - From a client machine, use 'overstand remote mount list [-H <alias>] [--json]' to inspect
    the remote KVM host's allowed read-only mount aliases.

Examples:
  overstand mount allow corpus /mnt/xfs/datasets/corpus
  overstand mount allow logs /var/log/bench
  overstand mount list
  overstand up --mount corpus,logs
  overstand up --mount corpus:/data/corpus --mount logs:/data/logs
  overstand mount rm logs
`)
}
