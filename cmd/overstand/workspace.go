package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

// runWorkspace implements internal server-side plumbing for confined remote workspace snapshots:
//   - overstand workspace prepare --slot <id> [--json]
//   - overstand workspace commit --slot <id> --rev <rev-id>
//   - overstand workspace current --slot <id>
//   - overstand workspace prune [--dry-run]
func runWorkspace(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println("Usage: overstand workspace <prepare|commit|current|prune> [flags]")
		return nil
	}
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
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
		dryRun := fs.Bool("dry-run", false, "Preview snapshots that would be removed")
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--dry-run": true, "-dry-run": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		pruned, err := mgr.PruneUnusedWorkspaceSnapshots(ctx, *dryRun)
		if err != nil {
			return err
		}
		for _, p := range pruned {
			if *dryRun {
				fmt.Printf("[dry-run] prune %s\n", p)
			} else {
				fmt.Printf("pruned %s\n", p)
			}
		}
		return nil

	default:
		return fmt.Errorf("unknown workspace subcommand %q (expected: prepare, commit, current, prune)", sub)
	}
}
