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

// runWorkspace implements workspace snapshot management:
//   - overstand workspace list [--client-id <id>] [--all] [--json]
//   - overstand workspace rm <slot> [--client-id <id>] [--force] [--all]
//   - overstand workspace prune [--dry-run]
//   - overstand workspace prepare --slot <id> [--json]
//   - overstand workspace commit --slot <id> --rev <rev-id>
//   - overstand workspace current --slot <id>
//   - overstand workspace clean-client --client-id <id> [--dry-run] [--json]
func runWorkspace(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printWorkspaceUsage(os.Stdout)
		return nil
	}
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("workspace list", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		clientID := fs.String("client-id", "", "Filter workspace slots by client ID")
		all := fs.Bool("all", false, "List workspace slots from all clients")
		asJSON := fs.Bool("json", false, "Output structured JSON")
		fs.Usage = func() { printWorkspaceUsage(fs.Output()) }
		boolFlags := map[string]bool{"--all": true, "-all": true, "--json": true, "-json": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		filterCID := strings.TrimSpace(*clientID)
		if *all {
			filterCID = ""
		}
		slots, err := mgr.ListWorkspaceSlots(ctx, filterCID)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(slots)
		}
		if len(slots) == 0 {
			fmt.Println("No workspace snapshot slots found.")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SLOT\tSOURCE DIR\tREVS\tSIZE\tSANDBOXES\tCLIENT\tUPDATED")
		for _, s := range slots {
			src := s.SourceDir
			if src == "" {
				src = "-"
			}
			sbs := "-"
			if len(s.Sandboxes) > 0 {
				sbs = strings.Join(s.Sandboxes, ",")
			}
			cid := s.ClientID
			if cid == "" {
				cid = "-"
			}
			upd := "-"
			if !s.UpdatedAt.IsZero() {
				upd = s.UpdatedAt.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n",
				s.Slot, src, s.RevisionCount, formatBytes(s.AllocatedBytes), sbs, cid, upd)
		}
		return tw.Flush()

	case "rm", "remove", "delete":
		fs := flag.NewFlagSet("workspace rm", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		clientID := fs.String("client-id", "", "Restrict removal to slots owned by this client ID")
		force := fs.Bool("force", false, "Also destroy any sandbox currently mounting the slot")
		all := fs.Bool("all", false, "Remove all matching workspace snapshot slots")
		fs.Usage = func() { printWorkspaceUsage(fs.Output()) }
		boolFlags := map[string]bool{"--force": true, "-force": true, "--all": true, "-all": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		filterCID := strings.TrimSpace(*clientID)
		if *all {
			slots, err := mgr.ListWorkspaceSlots(ctx, filterCID)
			if err != nil {
				return err
			}
			if len(slots) == 0 {
				fmt.Println("No matching workspace snapshot slots to remove.")
				return nil
			}
			for _, s := range slots {
				res, err := mgr.RemoveWorkspaceSlot(ctx, s.Slot, filterCID, *force)
				if err != nil {
					return err
				}
				for _, sb := range res.DestroyedSandboxes {
					fmt.Printf("Destroyed referencing sandbox %q\n", sb)
				}
				fmt.Printf("Removed workspace snapshot slot %q\n", res.Slot)
			}
			return nil
		}
		if fs.NArg() == 0 {
			return fmt.Errorf("specify at least one workspace slot name (see `workspace list`) or pass --all")
		}
		for _, slotName := range fs.Args() {
			res, err := mgr.RemoveWorkspaceSlot(ctx, slotName, filterCID, *force)
			if err != nil {
				return err
			}
			for _, sb := range res.DestroyedSandboxes {
				fmt.Printf("Destroyed referencing sandbox %q\n", sb)
			}
			fmt.Printf("Removed workspace snapshot slot %q\n", res.Slot)
		}
		return nil

	case "prepare-mirror":
		fs := flag.NewFlagSet("workspace prepare-mirror", flag.ContinueOnError)
		slot := fs.String("slot", "", "Confined workspace slot ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		m, err := mgr.PrepareWorkspaceMirror(strings.TrimSpace(*slot))
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(m)
		}
		fmt.Println(m.MirrorPath)
		return nil

	case "commit-mirror":
		fs := flag.NewFlagSet("workspace commit-mirror", flag.ContinueOnError)
		slot := fs.String("slot", "", "Confined workspace slot ID")
		fingerprint := fs.String("fingerprint", "", "Optional client workspace fingerprint")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		mirrorPath, err := mgr.CommitWorkspaceMirror(strings.TrimSpace(*slot), strings.TrimSpace(*fingerprint))
		if err != nil {
			return err
		}
		fmt.Println(mirrorPath)
		return nil

	case "mirror-path":
		fs := flag.NewFlagSet("workspace mirror-path", flag.ContinueOnError)
		slot := fs.String("slot", "", "Confined workspace slot ID")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		s := strings.TrimSpace(*slot)
		p, err := mgr.MirrorWorkspacePath(s)
		if err != nil {
			p, err = mgr.CurrentWorkspaceSnapshot(s)
			if err != nil {
				return err
			}
		}
		fmt.Println(p)
		return nil

	case "prepare":
		fs := flag.NewFlagSet("workspace prepare", flag.ContinueOnError)
		slot := fs.String("slot", "", "Confined workspace slot ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		st, err := mgr.PrepareWorkspaceStaging(strings.TrimSpace(*slot))
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(st)
		}
		fmt.Printf("%s %s\n", st.RevID, st.StagingPath)
		return nil

	case "commit":
		fs := flag.NewFlagSet("workspace commit", flag.ContinueOnError)
		slot := fs.String("slot", "", "Confined workspace slot ID")
		rev := fs.String("rev", "", "Revision ID returned by workspace prepare")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		finalPath, err := mgr.CommitWorkspaceStaging(strings.TrimSpace(*slot), strings.TrimSpace(*rev))
		if err != nil {
			return err
		}
		fmt.Println(finalPath)
		return nil

	case "current":
		fs := flag.NewFlagSet("workspace current", flag.ContinueOnError)
		slot := fs.String("slot", "", "Confined workspace slot ID")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		cur, err := mgr.CurrentWorkspaceSnapshot(strings.TrimSpace(*slot))
		if err != nil {
			return err
		}
		fmt.Println(cur)
		return nil

	case "prune":
		fs := flag.NewFlagSet("workspace prune", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		dryRun := fs.Bool("dry-run", false, "Preview snapshots that would be removed")
		fs.Usage = func() { printWorkspaceUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--dry-run": true, "-dry-run": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		pruned, err := mgr.PruneUnusedWorkspaceSnapshots(ctx, *dryRun)
		if err != nil {
			return err
		}
		if len(pruned) == 0 {
			fmt.Println("No unused workspace snapshot revisions to prune.")
			return nil
		}
		for _, p := range pruned {
			if *dryRun {
				fmt.Printf("[dry-run] prune %s\n", p)
			} else {
				fmt.Printf("pruned %s\n", p)
			}
		}
		return nil

	case "clean-client":
		fs := flag.NewFlagSet("workspace clean-client", flag.ContinueOnError)
		clientID := fs.String("client-id", "", "Client ID whose sandboxes and workspace slots should be removed")
		dryRun := fs.Bool("dry-run", false, "Preview sandboxes and workspace slots without deleting")
		asJSON := fs.Bool("json", false, "Output JSON")
		boolFlags := map[string]bool{"--dry-run": true, "-dry-run": true, "--json": true, "-json": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		cid := strings.TrimSpace(*clientID)
		if cid == "" {
			cid = strings.TrimSpace(os.Getenv("OVERSTAND_CLIENT_ID"))
		}
		report, err := mgr.CleanClientResources(ctx, cid, *dryRun)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(report)
		}
		prefix := ""
		if *dryRun {
			prefix = "[dry-run] "
		}
		for _, sb := range report.Sandboxes {
			fmt.Printf("%sdestroyed sandbox %s\n", prefix, sb)
		}
		for _, slot := range report.WorkspaceSlots {
			fmt.Printf("%sremoved workspace slot %s\n", prefix, slot)
		}
		return nil

	default:
		printWorkspaceUsage(os.Stderr)
		return fmt.Errorf("unknown workspace subcommand %q (expected: list, rm, prune)", sub)
	}
}

func printWorkspaceUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand workspace list [--all] [--json]
  overstand workspace rm <slot...> [--force]
  overstand workspace rm --all [--force]
  overstand workspace prune [--dry-run]

Inspect and clean up confined workspace snapshot slots under $OVERSTAND_HOME/workspaces.
(To manage snapshots on a remote KVM server from your client machine, use
'overstand remote workspace <list|rm|prune>'.)
`)
}
