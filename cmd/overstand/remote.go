package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
)

func runRemote(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRemoteUsage(os.Stdout)
		return nil
	}
	cfgPath, err := remote.DefaultConfigPath()
	if err != nil {
		return err
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "set":
		fs := flag.NewFlagSet("remote set", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		remoteBin := fs.String("bin", "", "Path to overstand binary on the remote host (default: 'overstand')")
		fs.Usage = func() { printRemoteUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return fmt.Errorf("usage: overstand remote set <user@host> [--bin <remote-overstand-bin>]")
		}
		host := strings.TrimSpace(fs.Arg(0))
		if strings.HasPrefix(strings.ToLower(host), "ssh://") {
			host = strings.TrimSpace(host[len("ssh://"):])
		}
		if host == "" {
			return fmt.Errorf("remote host must not be empty")
		}
		cfg, err := remote.LoadConfig(cfgPath)
		if err != nil {
			return err
		}
		cfg.RemoteHost = host
		if strings.TrimSpace(*remoteBin) != "" {
			cfg.RemoteBin = strings.TrimSpace(*remoteBin)
		}
		if err := remote.SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
		mgr, err := sandbox.NewDefaultManager()
		if err == nil {
			_, _ = remote.EnsureLocalClientSSH(mgr, "")
		}
		fmt.Printf("Remote host configured: %s (bin: %s)\n", cfg.RemoteHost, remote.ResolveRemoteBin(cfg))
		fmt.Printf("Run `overstand doctor` to verify SSH connectivity and remote KVM readiness.\n")
		return nil

	case "show", "status":
		cfg, err := remote.LoadConfig(cfgPath)
		if err != nil {
			return err
		}
		effectiveHost := remote.ResolveHost(cfg)
		if effectiveHost == "" {
			fmt.Println("Mode: local (no remote host configured)")
			if cfg.RemoteHost != "" {
				fmt.Printf("  Saved config: %s (overridden by OVERSTAND_HOST=%s)\n", cfg.RemoteHost, os.Getenv("OVERSTAND_HOST"))
			}
			return nil
		}
		source := cfgPath
		if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" {
			source = "OVERSTAND_HOST"
		}
		fmt.Printf("Mode: remote\n")
		fmt.Printf("  Host      : %s (from %s)\n", effectiveHost, source)
		fmt.Printf("  Remote bin: %s\n", remote.ResolveRemoteBin(cfg))
		return nil

	case "clear", "unset", "rm":
		cfg, err := remote.LoadConfig(cfgPath)
		if err != nil {
			return err
		}
		cfg.RemoteHost = ""
		cfg.RemoteBin = ""
		if err := remote.SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Println("Cleared remote host configuration (reverted to local mode).")
		return nil

	default:
		printRemoteUsage(os.Stderr)
		return fmt.Errorf("unknown remote subcommand %q (expected: set, show, clear)", sub)
	}
}

func printRemoteUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand remote set <user@host> [--bin <remote-overstand-bin>]
  overstand remote show
  overstand remote clear

Configure a daemonless remote Linux KVM host accessed over standard OpenSSH.
You can also override the target per command with OVERSTAND_HOST=<user@host>
(or OVERSTAND_HOST=local to force local execution).

Examples:
  overstand remote set dev@kvm-server
  overstand remote set dev@kvm-server --bin /usr/local/bin/overstand
  overstand remote show
  overstand remote clear
`)
}

func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" || a == "help" {
			return true
		}
	}
	return false
}

// maybeForwardRemote checks if a remote SSH host is active for cmd and executes it remotely.
// Returns (handled, err).
func maybeForwardRemote(ctx context.Context, cmd string, args []string) (bool, error) {
	if wantsHelp(args) {
		return false, nil
	}
	target, err := remote.ActiveTarget()
	if err != nil {
		return true, err
	}
	if target == nil {
		return false, nil
	}

	switch cmd {
	case "dial":
		env := remote.ForwardEnv(target.ClientID)
		return true, propagateExitErr(remote.DialBridge(ctx, *target, env, args, os.Stdin, os.Stdout, os.Stderr))

	case "doctor", "check":
		return true, runRemoteDoctor(ctx, *target, args)

	case "up":
		return true, runRemoteUp(ctx, *target, args)

	case "template", "tpl":
		if len(args) > 0 && args[0] == "build" {
			env := remote.ForwardEnv(target.ClientID)
			recipePath, passThrough := parseRemoteTemplateBuildArgs(args[1:])
			return true, propagateExitErr(remote.RunRemoteTemplateBuild(ctx, *target, env, recipePath, passThrough, os.Stdout, os.Stderr))
		}
		env := remote.ForwardEnv(target.ClientID)
		fwdArgs := append([]string{cmd}, args...)
		return true, propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
			Target: *target,
			Env:    env,
			Args:   fwdArgs,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		}))

	case "stop", "archive", "gc", "down", "list", "ls", "logs", "env", "workspace":
		env := remote.ForwardEnv(target.ClientID)
		fwdArgs := append([]string{cmd}, args...)
		return true, propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
			Target: *target,
			Env:    env,
			Args:   fwdArgs,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		}))

	default:
		return false, nil
	}
}

func runRemoteDoctor(ctx context.Context, target remote.Target, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	template := fs.String("template", "", "Validate a specific template name")
	boolFlags := map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	report := remote.DoctorRemote(ctx, mgr, target, *template)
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

type parsedRemoteUpArgs struct {
	localWorkDir string
	noSync       bool
	syncAll      bool
	passThrough  []string
}

func parseRemoteUpArgs(args []string) parsedRemoteUpArgs {
	boolFlags := map[string]bool{
		"--no-wait": true, "-no-wait": true,
		"--recreate": true, "-recreate": true,
		"--new": true, "-new": true,
		"--no-sync": true, "-no-sync": true,
		"--sync-all": true, "-sync-all": true,
		"-h": true, "--help": true,
	}
	var out parsedRemoteUpArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-sync" || a == "-no-sync":
			out.noSync = true
		case a == "--sync-all" || a == "-sync-all":
			out.syncAll = true
		case a == "--work-dir" || a == "-work-dir":
			if i+1 < len(args) {
				i++
				out.localWorkDir = args[i]
			}
		case strings.HasPrefix(a, "--work-dir="):
			out.localWorkDir = strings.TrimPrefix(a, "--work-dir=")
		case strings.HasPrefix(a, "-work-dir="):
			out.localWorkDir = strings.TrimPrefix(a, "-work-dir=")
		case strings.HasPrefix(a, "-") && a != "-":
			out.passThrough = append(out.passThrough, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
				out.passThrough = append(out.passThrough, args[i])
			}
		default:
			if out.localWorkDir == "" {
				out.localWorkDir = a
			} else {
				out.passThrough = append(out.passThrough, a)
			}
		}
	}
	return out
}

func runRemoteUp(ctx context.Context, target remote.Target, args []string) error {
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return err
	}
	localPubKey, err := remote.EnsureLocalClientSSH(mgr, "")
	if err != nil {
		return fmt.Errorf("prepare local client SSH config/key: %w", err)
	}

	parsed := parseRemoteUpArgs(args)
	fwdArgs := append([]string{"up"}, parsed.passThrough...)

	if sandbox.IsWorkDirNone(parsed.localWorkDir) {
		fwdArgs = append(fwdArgs, "--work-dir", sandbox.WorkDirNone)
	} else {
		localDir := parsed.localWorkDir
		if localDir == "" {
			localDir = "."
		}
		slot, revID, err := remote.SyncWorkspace(ctx, target, localDir, remote.SyncOptions{
			NoSync:  parsed.noSync,
			SyncAll: parsed.syncAll,
		})
		if err != nil {
			return err
		}
		fwdArgs = append(fwdArgs, "--workspace-slot", slot)
		if revID != "" {
			fwdArgs = append(fwdArgs, "--workspace-rev", revID)
		}
	}

	if localPubKey != "" {
		fwdArgs = append(fwdArgs, "--authorized-key", localPubKey)
	}

	env := remote.ForwardEnv(target.ClientID)
	return propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
		Target: target,
		Env:    env,
		Args:   fwdArgs,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}

func propagateExitErr(err error) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() != 0 {
		os.Exit(exitErr.ExitCode())
	}
	return err
}

func parseRemoteTemplateBuildArgs(args []string) (recipePath string, passThrough []string) {
	recipePath = "Overstandfile"
	boolFlags := map[string]bool{
		"--force": true, "-force": true,
		"-h": true, "--help": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--file" || a == "-file":
			if i+1 < len(args) {
				i++
				recipePath = args[i]
			}
		case strings.HasPrefix(a, "-f="):
			recipePath = strings.TrimPrefix(a, "-f=")
		case strings.HasPrefix(a, "--file="):
			recipePath = strings.TrimPrefix(a, "--file=")
		case strings.HasPrefix(a, "-file="):
			recipePath = strings.TrimPrefix(a, "-file=")
		case strings.HasPrefix(a, "-") && a != "-":
			passThrough = append(passThrough, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
				passThrough = append(passThrough, args[i])
			}
		default:
			passThrough = append(passThrough, a)
		}
	}
	return recipePath, passThrough
}
