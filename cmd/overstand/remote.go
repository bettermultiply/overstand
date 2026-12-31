package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
)

func runRemote(ctx context.Context, args []string) error {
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
	case "add":
		return runRemoteAddOrSet(ctx, cfgPath, rest, true)

	case "set":
		return runRemoteAddOrSet(ctx, cfgPath, rest, false)

	case "use":
		return runRemoteUse(cfgPath, rest)

	case "show", "status", "hosts":
		return runRemoteShow(cfgPath, rest)

	case "rm", "remove", "unset", "clear":
		return runRemoteRemoveHost(ctx, cfgPath, rest)

	case "doctor", "check":
		hostSel, subArgs, err := extractRemoteHostFlag(rest)
		if err != nil {
			return err
		}
		if wantsHelp(subArgs) {
			printRemoteUsage(os.Stdout)
			return nil
		}
		target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
		if err != nil {
			return err
		}
		return runRemoteDoctor(ctx, *target, subArgs)

	case "list", "ls":
		return runRemoteList(ctx, cfgPath, rest)

	case "stop", "archive", "logs", "gc":
		hostSel, subArgs, err := extractRemoteHostFlag(rest)
		if err != nil {
			return err
		}
		if wantsHelp(subArgs) {
			printRemoteUsage(os.Stdout)
			return nil
		}
		mgr, _ := sandbox.NewDefaultManager()
		var target *remote.Target
		var explicitInst string
		if sub == "gc" {
			target, err = remote.ResolveExplicitTarget(cfgPath, hostSel)
		} else {
			target, explicitInst, err = resolveRemoteLifecycleTarget(ctx, cfgPath, mgr, sub, hostSel, subArgs)
		}
		if err != nil {
			return err
		}
		env := forwardLifecycleEnv(*target, explicitInst, hasAllFlag(subArgs))
		fwdArgs := appendClientIDForAll(sub, subArgs, target.ClientID)
		var stderrBuf bytes.Buffer
		err = remote.RunCommand(ctx, remote.ExecOptions{
			Target: *target,
			Env:    env,
			Args:   fwdArgs,
			Stdout: os.Stdout,
			Stderr: io.MultiWriter(os.Stderr, &stderrBuf),
		})
		if err != nil && sub != "gc" && !hasAllFlag(subArgs) {
			evictStaleRouteIfNotFound(mgr, *target, explicitInst, err, stderrBuf.String())
		}
		return propagateExitErr(err)

	case "down":
		return runRemoteDown(ctx, cfgPath, rest)

	case "template", "tpl":
		return runRemoteTemplate(ctx, cfgPath, rest)

	case "workspace", "ws":
		return runRemoteWorkspace(ctx, cfgPath, rest)

	case "mount":
		return runRemoteMount(ctx, cfgPath, rest)

	case "export":
		return runRemoteExport(ctx, cfgPath, rest)

	case "purge", "clean":
		return runRemotePurge(ctx, cfgPath, rest)

	case "upgrade", "update":
		return runRemoteUpgrade(ctx, cfgPath, rest)

	default:
		printRemoteUsage(os.Stderr)
		return fmt.Errorf("unknown remote subcommand %q", sub)
	}
}

func isInteractiveStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func runRemoteAddOrSet(ctx context.Context, cfgPath string, args []string, requireAlias bool) error {
	fs := flag.NewFlagSet("remote set", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	remoteBin := fs.String("bin", "", "Optional custom path to overstand on the remote host (auto-detects PATH, ~/.local/bin, /usr/local/bin)")
	identityShort := fs.String("i", "", "One-time private key path used ONLY during this add/set to bootstrap overstand's passwordless key (never stored)")
	identityLong := fs.String("identity", "", "Alias for -i (never stored in config.json)")
	portShort := fs.Int("p", 0, "Remote SSH port (1..65535)")
	portLong := fs.Int("port", 0, "Alias for -p")
	noBootstrap := fs.Bool("no-bootstrap", false, "Skip connecting to the remote host to install overstand's managed public key")
	makeDefault := fs.Bool("default", false, "Make this remote host the default target for bare `overstand up` (useful on macOS / non-KVM laptops)")
	fs.Usage = func() { printRemoteUsage(fs.Output()) }
	boolFlags := map[string]bool{
		"--default": true, "-default": true,
		"--no-bootstrap": true, "-no-bootstrap": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	bootstrapKey := strings.TrimSpace(*identityShort)
	if idL := strings.TrimSpace(*identityLong); idL != "" {
		if bootstrapKey != "" && bootstrapKey != idL {
			return fmt.Errorf("cannot specify conflicting -i %q and --identity %q", bootstrapKey, idL)
		}
		bootstrapKey = idL
	}
	port := *portShort
	if *portLong != 0 {
		if port != 0 && port != *portLong {
			return fmt.Errorf("cannot specify conflicting -p %d and --port %d", port, *portLong)
		}
		port = *portLong
	}
	portExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "p" || f.Name == "port" {
			portExplicit = true
		}
	})
	if portExplicit {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid SSH port %d (must be between 1 and 65535)", port)
		}
	}

	if bootstrapKey != "" {
		expanded := remote.ExpandTildePath(bootstrapKey)
		if info, err := os.Stat(expanded); err != nil || info.IsDir() {
			return fmt.Errorf("bootstrap identity file %q not found or not a regular file", bootstrapKey)
		}
		bootstrapKey = expanded
	}

	var alias, host string
	switch fs.NArg() {
	case 1:
		if requireAlias {
			return fmt.Errorf("usage: overstand remote add <alias> <user@host> [-i <key>] [-p <port>] [--bin <path>] [--default] [--no-bootstrap]")
		}
		alias = "default"
		host = fs.Arg(0)
	case 2:
		alias = fs.Arg(0)
		host = fs.Arg(1)
	default:
		if requireAlias {
			return fmt.Errorf("usage: overstand remote add <alias> <user@host> [-i <key>] [-p <port>] [--bin <path>] [--default] [--no-bootstrap]")
		}
		return fmt.Errorf("usage: overstand remote set [<alias>] <user@host> [-i <key>] [-p <port>] [--bin <path>] [--default] [--no-bootstrap]")
	}

	cfg, err := remote.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	// Preserve existing port if caller runs `remote set` without specifying -p.
	if !portExplicit {
		if existing, ok := cfg.Hosts[alias]; ok && existing.Port > 0 {
			port = existing.Port
		}
	}
	if err := cfg.AddOrUpdateHostWithPort(alias, host, *remoteBin, port, *makeDefault); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		if id, idErr := remote.EnsureClientID(cfgPath); idErr == nil && id != "" {
			cfg.ClientID = id
		}
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		if id, idErr := remote.EnsureClientID(cfgPath); idErr == nil && id != "" {
			cfg.ClientID = id
		}
	}
	if mgr, err := sandbox.NewDefaultManager(); err == nil {
		_, _ = remote.EnsureLocalClientSSH(mgr, "")
	}

	hc := cfg.Hosts[alias]
	tgt := remote.Target{
		Alias:     alias,
		Host:      hc.Host,
		Port:      hc.Port,
		RemoteBin: remote.ResolveHostBin(hc.Bin),
		ClientID:  cfg.ClientID,
	}

	bootstrapped := false
	if !*noBootstrap {
		if bootstrapKey != "" {
			_, pubLine, keyErr := remote.EnsureManagedKeypair(cfgPath, cfg.ClientID)
			if keyErr != nil {
				return fmt.Errorf("prepare managed remote SSH keypair: %w", keyErr)
			}
			fmt.Printf("Bootstrapping overstand's dedicated passwordless SSH key on %s...\n", hc.Host)
			if err := remote.BootstrapManagedKey(ctx, tgt, bootstrapKey, pubLine); err != nil {
				return err
			}
			bootstrapped = true
		} else if isInteractiveStdin() {
			_, pubLine, keyErr := remote.EnsureManagedKeypair(cfgPath, cfg.ClientID)
			if keyErr == nil {
				if ok, probeErr := remote.ProbeSSHAuth(ctx, tgt); !ok && strings.Contains(strings.ToLower(probeErr), "permission denied") {
					fmt.Printf("Passwordless SSH probe failed for %s; bootstrapping overstand's dedicated SSH key...\n", hc.Host)
					if err := remote.BootstrapManagedKey(ctx, tgt, "", pubLine); err != nil {
						return err
					}
					bootstrapped = true
				}
			}
		}
	}

	modeNote := "top-level commands remain local by default; use `overstand up --remote` or `overstand remote ...`"
	if cfg.DefaultHost == alias {
		modeNote = "marked as default host for `overstand up/list/doctor/template` (use `--local` or `overstand remote use local` for local execution)"
	}
	portNote := ""
	if hc.Port > 0 {
		portNote = fmt.Sprintf(", port: %d", hc.Port)
	}
	fmt.Printf("Configured remote host [%s]: %s (bin: %s%s)\n", alias, hc.Host, remote.ResolveHostBin(hc.Bin), portNote)
	if bootstrapped {
		fmt.Printf("  Auth : dedicated passwordless key installed on %s (managed at %s)\n", hc.Host, remote.ManagedPrivateKeyPath(cfgPath))
	}
	fmt.Printf("  Mode : %s\n", modeNote)
	fmt.Printf("  Check: overstand remote doctor -H %s\n", alias)
	return nil
}

func runRemoteUse(cfgPath string, args []string) error {
	if len(args) == 0 || wantsHelp(args) {
		fmt.Println("Usage: overstand remote use <alias | local>")
		return nil
	}
	choice := strings.TrimSpace(args[0])
	cfg, err := remote.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	if remote.IsLocalKeyword(choice) {
		cfg.DefaultHost = ""
		if err := remote.SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Println("Default `overstand up` target set to: local (use `overstand up --remote [alias]` for remote sandboxes).")
		return nil
	}
	if _, ok := cfg.Hosts[choice]; !ok {
		return fmt.Errorf("remote host alias %q not found (configured: %s)", choice, strings.Join(cfg.Aliases(), ", "))
	}
	cfg.DefaultHost = choice
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Default target set to remote [%s] (%s).\n", choice, cfg.Hosts[choice].Host)
	fmt.Println("Note: `overstand up`, `list`, `doctor`, and `template` now target this remote host by default (pass `--local` to operate locally; `overstand uninstall` always stays local).")
	return nil
}

func runRemoteShow(cfgPath string, args []string) error {
	fs := flag.NewFlagSet("remote show", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	asJSON := fs.Bool("json", false, "Output structured JSON")
	fs.Usage = func() { printRemoteUsage(fs.Output()) }
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
		return err
	}
	cfg, err := remote.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	hosts := cfg.ListHosts()
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" && len(hosts) > 0 {
		clientID, _ = remote.EnsureClientID(cfgPath)
	}
	var routes []remote.SessionRoute
	if mgr, mgrErr := sandbox.NewDefaultManager(); mgrErr == nil {
		routes, _ = remote.ListRoutes(mgr.StateRoot)
	}

	if *asJSON {
		out := map[string]any{
			"default_up_mode": func() string {
				if cfg.DefaultHost != "" {
					return "remote:" + cfg.DefaultHost
				}
				return "local"
			}(),
			"default_host": cfg.DefaultHost,
			"client_id":    clientID,
			"hosts":        hosts,
		}
		if len(routes) > 0 {
			out["routes"] = remote.AnnotateRouteStatuses(routes)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	if len(hosts) == 0 {
		fmt.Println("No remote KVM hosts configured (default `overstand up` mode: local).")
		if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" {
			fmt.Printf("  OVERSTAND_HOST override: %s\n", env)
		}
		fmt.Println("  Add one with: overstand remote add <alias> <user@host>")
		printActiveRoutesSummary(os.Stdout, routes)
		return nil
	}

	defMode := "local (use `overstand up --remote [alias]` for remote sandboxes)"
	if cfg.DefaultHost != "" {
		defMode = fmt.Sprintf("remote [%s] (%s)", cfg.DefaultHost, cfg.Hosts[cfg.DefaultHost].Host)
	}
	fmt.Printf("Default `up` target: %s\n", defMode)
	if clientID != "" {
		fmt.Printf("Client ID          : %s\n", clientID)
	}
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" {
		fmt.Printf("OVERSTAND_HOST env : %s\n", env)
	}
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ALIAS\tSSH HOST\tREMOTE BIN\tROLE")
	for _, h := range hosts {
		roleStr := "-"
		if h.IsDefault {
			roleStr = "default-up"
		}
		hostDisplay := h.Host
		if h.Port > 0 {
			hostDisplay = fmt.Sprintf("%s:%d", h.Host, h.Port)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", h.Alias, hostDisplay, h.RemoteBin, roleStr)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	printActiveRoutesSummary(os.Stdout, routes)
	return nil
}

func printActiveRoutesSummary(w io.Writer, routes []remote.SessionRoute) {
	if len(routes) == 0 {
		return
	}
	fmt.Fprintf(w, "\nActive session routes (%d):\n", len(routes))
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tINSTANCE\tSESSION\tWORK DIR")
	staleCount := 0
	for _, r := range routes {
		hostLabel := r.Host
		if r.HostAlias != "" {
			hostLabel = fmt.Sprintf("%s (%s)", r.HostAlias, r.Host)
		}
		inst := r.RemoteInstance
		if inst == "" {
			inst = "-"
		}
		sess := r.NormSessionKey
		if sess == "" {
			sess = "-"
		}
		wd := r.LocalWorkDir
		if wd == "" {
			wd = "-"
		} else if r.IsLocalWorkDirMissing() {
			wd += " [stale: missing workdir]"
			staleCount++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", hostLabel, inst, sess, wd)
	}
	_ = tw.Flush()
	if staleCount > 0 {
		fmt.Fprintf(w, "\nNote: %d stale route(s) point to missing local directories and are excluded from implicit routing.\n", staleCount)
		fmt.Fprintf(w, "Explicit `ssh <name>.overstand` or `overstand down --name <name>` still works (and auto-removes routes confirmed gone on the remote host).\n")
	}
}

func runRemoteRemoveHost(ctx context.Context, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("remote rm", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	purgeRemote := fs.Bool("purge", false, "First remove this client's sandboxes and synced workspace slots on that remote host")
	cleanAlias := fs.Bool("clean", false, "Alias for --purge")
	dryRun := fs.Bool("dry-run", false, "Preview actions without modifying remote or local state")
	all := fs.Bool("all", false, "Remove all configured remote host aliases")
	fs.Usage = func() { printRemoteUsage(fs.Output()) }
	boolFlags := map[string]bool{
		"--purge": true, "-purge": true,
		"--clean": true, "-clean": true,
		"--dry-run": true, "-dry-run": true,
		"--all": true, "-all": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}
	doPurge := *purgeRemote || *cleanAlias

	cfg, err := remote.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	if len(cfg.Hosts) == 0 {
		fmt.Println("No remote host configured.")
		return nil
	}

	var aliases []string
	if *all {
		aliases = cfg.Aliases()
	} else if fs.NArg() > 0 {
		aliases = fs.Args()
	} else {
		// Only auto-select when exactly one host is configured; otherwise fail closed.
		if len(cfg.Hosts) == 1 {
			aliases = cfg.Aliases()
		} else {
			return fmt.Errorf("multiple remote hosts configured (%s); specify `<alias>` or `--all`", strings.Join(cfg.Aliases(), ", "))
		}
	}

	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		clientID, _ = remote.EnsureClientID(cfgPath)
	}
	mgr, _ := sandbox.NewDefaultManager()

	for _, a := range aliases {
		hc, ok := cfg.Hosts[a]
		if !ok {
			return fmt.Errorf("remote host alias %q not found", a)
		}
		if doPurge {
			tgt := remote.Target{
				Alias:     a,
				Host:      hc.Host,
				Port:      hc.Port,
				RemoteBin: remote.ResolveHostBin(hc.Bin),
				ClientID:  clientID,
			}
			rep, err := remote.CleanClientState(ctx, tgt, *dryRun)
			if err != nil {
				return err
			}
			printRemoteCleanSummary(os.Stdout, tgt.Host, rep)
			if !*dryRun {
				if keyErr := remote.RemoveManagedKeyFromRemote(ctx, cfgPath, tgt); keyErr != nil {
					fmt.Fprintf(os.Stderr, "warning: %v\n", keyErr)
				} else {
					fmt.Printf("Removed managed overstand public key (client %s) from %s:~/.ssh/authorized_keys (if present).\n", clientID, tgt.Host)
				}
			}
		}
		if *dryRun {
			fmt.Printf("[dry-run] Would remove remote host [%s] (%s) from local configuration.\n", a, hc.Host)
			continue
		}
		_, _, err := cfg.RemoveHost(a)
		if err != nil {
			return err
		}
		if mgr != nil {
			_ = remote.RemoveRoutes(mgr.StateRoot, func(r remote.SessionRoute) bool {
				return r.HostAlias == a || r.Host == hc.Host
			})
		}
		fmt.Printf("Removed remote host [%s] (%s) from local configuration.\n", a, hc.Host)
	}
	if !*dryRun {
		if err := remote.SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
	}
	return nil
}

func runRemoteList(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
	if err != nil {
		return err
	}
	return runRemoteListForTarget(ctx, *target, rest)
}

func runRemoteListForTarget(ctx context.Context, target remote.Target, rest []string) error {
	fs := flag.NewFlagSet("remote list", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	allClients := fs.Bool("all", false, "List sandboxes from all clients on the remote server (default: only this client)")
	asJSON := fs.Bool("json", false, "Output structured JSON")
	fs.Usage = func() { printRemoteUsage(fs.Output()) }
	boolFlags := map[string]bool{"--all": true, "-all": true, "--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
		return err
	}

	filterCID := ""
	fwdArgs := []string{"list"}
	if !*allClients && target.ClientID != "" {
		filterCID = target.ClientID
		fwdArgs = append(fwdArgs, "--client-id", target.ClientID)
	}
	var capture bytes.Buffer
	stdout := io.Writer(os.Stdout)
	if *asJSON {
		fwdArgs = append(fwdArgs, "--json")
		stdout = io.MultiWriter(os.Stdout, &capture)
	} else {
		label := target.Host
		if target.Alias != "" {
			label = fmt.Sprintf("%s (%s)", target.Alias, target.Host)
		}
		scope := fmt.Sprintf("client %s", target.ClientID)
		if *allClients {
			scope = "all clients"
		}
		fmt.Printf("Remote host: %s [%s]\n", label, scope)
	}
	err := remote.RunCommand(ctx, remote.ExecOptions{
		Target: target,
		Env:    remote.ForwardEnv(target.ClientID),
		Args:   fwdArgs,
		Stdout: stdout,
		Stderr: os.Stderr,
	})
	if err != nil {
		return propagateExitErr(err)
	}
	// Layer 1 self-healing: reconcile stale local routes after a successful remote list.
	if mgr, mgrErr := sandbox.NewDefaultManager(); mgrErr == nil {
		if *asJSON {
			var items []sandbox.InstanceStatus
			if jsonErr := json.Unmarshal(bytes.TrimSpace(capture.Bytes()), &items); jsonErr == nil {
				names := make([]string, 0, len(items))
				for _, it := range items {
					names = append(names, it.Name)
				}
				_, _ = remote.ReconcileHostRoutes(mgr.StateRoot, target.Host, filterCID, names)
			}
		} else if existing, listErr := remote.ListRoutes(mgr.StateRoot); listErr == nil {
			hasRouteForHost := false
			for _, r := range existing {
				if r.Host == target.Host && r.RemoteInstance != "" {
					hasRouteForHost = true
					break
				}
			}
			if hasRouteForHost {
				probeTarget := target
				probeTarget.ClientID = filterCID
				if names, ok := remote.ProbeRemoteInstances(ctx, probeTarget); ok {
					_, _ = remote.ReconcileHostRoutes(mgr.StateRoot, target.Host, filterCID, names)
				}
			}
		}
	}
	return nil
}

func runRemoteDown(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	if wantsHelp(rest) {
		printRemoteUsage(os.Stdout)
		return nil
	}
	mgr, _ := sandbox.NewDefaultManager()
	hasAll := hasAllFlag(rest)
	target, explicitName, err := resolveRemoteLifecycleTarget(ctx, cfgPath, mgr, "down", hostSel, rest)
	if err != nil {
		return err
	}

	fwdArgs := append([]string{"down"}, rest...)
	if hasAll && target.ClientID != "" {
		fwdArgs = append(fwdArgs, "--client-id", target.ClientID)
	}
	var stderrBuf bytes.Buffer
	err = remote.RunCommand(ctx, remote.ExecOptions{
		Target: *target,
		Env:    forwardLifecycleEnv(*target, explicitName, hasAll),
		Args:   fwdArgs,
		Stdout: os.Stdout,
		Stderr: io.MultiWriter(os.Stderr, &stderrBuf),
	})
	if err != nil {
		if !hasAll {
			evictStaleRouteIfNotFound(mgr, *target, explicitName, err, stderrBuf.String())
		}
		return propagateExitErr(err)
	}

	if mgr != nil {
		if hasAll {
			_ = remote.RemoveRoutes(mgr.StateRoot, func(r remote.SessionRoute) bool {
				return r.Host == target.Host
			})
		} else if explicitName != "" {
			clean := strings.TrimSuffix(explicitName, "."+sandbox.CanonicalSSHHost)
			_ = remote.RemoveRoutes(mgr.StateRoot, func(r remote.SessionRoute) bool {
				return r.Host == target.Host && (r.RemoteInstance == clean || r.RemoteInstance == sandbox.InstanceNameFromTarget(clean))
			})
		}
	}
	return nil
}

func runRemoteTemplate(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		fmt.Fprintf(os.Stdout, `Usage:
  overstand remote template list [-H <alias>] [--json]
  overstand remote template build [-H <alias>] -f <local-Overstandfile> --as <name> [--force]
  overstand remote template save [-H <alias>] [instance] --as <name> [--stop] [--force]
  overstand remote template rm [-H <alias>] <name>

Manage image templates on a remote Linux KVM host (top-level 'overstand template ...' also
routes here automatically when a --default remote host is configured; pass --local for local templates).
`)
		return nil
	}
	target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
	if err != nil {
		return err
	}
	return runRemoteTemplateForTarget(ctx, *target, rest)
}

var savedTemplateSourceRe = regexp.MustCompile(`(?m)^\s*Source\s*:\s*sandbox "([^"]+)" stopped and removed\b`)

// parseSavedTemplateSourceInstance determines which remote sandbox was stopped and removed
// by `template save` so the client can immediately prune its local route. It prefers the
// explicit `Source: sandbox "<name>" stopped and removed` line from remote stdout, and
// falls back to an explicit positional instance argument for older remote binaries.
func parseSavedTemplateSourceInstance(stdout string, saveArgs []string) string {
	if m := savedTemplateSourceRe.FindStringSubmatch(stdout); len(m) >= 2 {
		if name := strings.TrimSpace(m[1]); name != "" {
			return name
		}
	}
	for i := 0; i < len(saveArgs); i++ {
		arg := saveArgs[i]
		switch {
		case arg == "--as" || arg == "-as" || arg == "--desc" || arg == "-desc":
			i++
		case strings.HasPrefix(arg, "--as=") || strings.HasPrefix(arg, "-as=") ||
			strings.HasPrefix(arg, "--desc=") || strings.HasPrefix(arg, "-desc="):
			continue
		case arg == "--stop" || arg == "-stop" || arg == "--force" || arg == "-force" ||
			arg == "-h" || arg == "--help":
			continue
		case strings.HasPrefix(arg, "-"):
			continue
		default:
			return strings.TrimSuffix(strings.TrimSpace(arg), "."+sandbox.CanonicalSSHHost)
		}
	}
	return ""
}

func runRemoteTemplateForTarget(ctx context.Context, target remote.Target, rest []string) error {
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		return runTemplate(ctx, rest)
	}
	env := remote.ForwardEnv(target.ClientID)
	if rest[0] == "build" {
		if wantsHelp(rest[1:]) {
			return runTemplate(ctx, rest)
		}
		recipePath, passThrough := parseRemoteTemplateBuildArgs(rest[1:])
		return propagateExitErr(remote.RunRemoteTemplateBuild(ctx, target, env, recipePath, passThrough, os.Stdout, os.Stderr))
	}
	fwdArgs := append([]string{"template"}, rest...)
	if rest[0] == "save" && !wantsHelp(rest[1:]) {
		saveArgs := append([]string(nil), rest[1:]...)
		explicitInst := parseSavedTemplateSourceInstance("", saveArgs)
		if explicitInst == "" {
			explicitInst = strings.TrimSuffix(strings.TrimSpace(os.Getenv("OVERSTAND_INSTANCE")), "."+sandbox.CanonicalSSHHost)
		}
		if explicitInst == "" {
			mgr, mgrErr := sandbox.NewDefaultManager()
			if mgrErr != nil {
				return mgrErr
			}
			resolvedInst, routeErr := remote.ResolveInstanceOnHost(mgr, target, "", nil)
			if routeErr != nil {
				return routeErr
			}
			saveArgs = append([]string{resolvedInst}, saveArgs...)
		}
		saveFwdArgs := append([]string{"template", "save"}, saveArgs...)
		var stdoutBuf bytes.Buffer
		err := remote.RunCommand(ctx, remote.ExecOptions{
			Target: target,
			Env:    env,
			Args:   saveFwdArgs,
			Stdout: io.MultiWriter(os.Stdout, &stdoutBuf),
			Stderr: os.Stderr,
		})
		if err == nil {
			if srcName := parseSavedTemplateSourceInstance(stdoutBuf.String(), saveArgs); srcName != "" {
				if mgr, mgrErr := sandbox.NewDefaultManager(); mgrErr == nil {
					_ = remote.RemoveRoutes(mgr.StateRoot, func(r remote.SessionRoute) bool {
						return r.Host == target.Host && r.RemoteInstance == srcName
					})
				}
			}
		}
		return propagateExitErr(err)
	}
	return propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
		Target: target,
		Env:    env,
		Args:   fwdArgs,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}

func runRemoteWorkspace(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		fmt.Fprintf(os.Stdout, `Usage:
  overstand remote workspace list [-H <alias>] [--all] [--json]
  overstand remote workspace rm [-H <alias>] <slot...> [--force]
  overstand remote workspace rm [-H <alias>] --all [--force]
  overstand remote workspace prune [-H <alias>] [--dry-run]

Inspect and delete confined workspace snapshot environments synced to a remote Linux KVM host.
By default, 'list' and 'rm' operate on slots created by this client (client_id).
`)
		return nil
	}
	target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
	if err != nil {
		return err
	}
	sub := rest[0]
	subRest := rest[1:]
	fwdArgs := []string{"workspace", sub}

	// Scope `list` and `rm` to this client_id by default unless caller explicitly passed `--all` on `list` or `--client-id`.
	hasClientID := false
	hasAll := false
	for _, a := range subRest {
		if a == "--client-id" || strings.HasPrefix(a, "--client-id=") {
			hasClientID = true
		}
		if a == "--all" || a == "-all" {
			hasAll = true
		}
	}
	fwdArgs = append(fwdArgs, subRest...)
	if !hasClientID && target.ClientID != "" {
		switch sub {
		case "list", "ls":
			if !hasAll {
				fwdArgs = append(fwdArgs, "--client-id", target.ClientID)
			}
		case "rm", "remove", "delete":
			fwdArgs = append(fwdArgs, "--client-id", target.ClientID)
		}
	}

	return propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
		Target: *target,
		Env:    remote.ForwardEnv(target.ClientID),
		Args:   fwdArgs,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}

func runRemoteMount(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		fmt.Fprintf(os.Stdout, `Usage:
  overstand remote mount list [-H <alias>] [--json]

Inspect read-only host data directories allowed for '--mount' on a remote Linux KVM host.

Security:
  - Modifying the remote mount allowlist ('allow' / 'rm') is intentionally NOT supported from
    client machines; an administrator must run 'overstand mount allow <alias> <host-dir>' or
    'overstand mount rm <alias>' directly on the remote KVM host.
`)
		return nil
	}

	sub := rest[0]
	subRest := rest[1:]
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("remote mount list", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		asJSON := fs.Bool("json", false, "Output structured JSON")
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "Usage: overstand remote mount list [-H <alias>] [--json]")
		}
		if err := fs.Parse(reorderFlagsFirst(subRest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
		if err != nil {
			return err
		}
		fwdArgs := []string{"mount", "list"}
		if *asJSON {
			fwdArgs = append(fwdArgs, "--json")
		}
		return propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
			Target: *target,
			Env:    remote.ForwardEnv(target.ClientID),
			Args:   fwdArgs,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		}))

	case "allow", "add", "set", "rm", "remove", "delete":
		return fmt.Errorf("remote mount %q is intentionally disabled for security: clients and agents cannot modify the remote host's mount allowlist; an administrator must run `overstand mount %s ...` directly on the remote KVM host", sub, sub)

	default:
		return fmt.Errorf("unknown remote mount subcommand %q (only read-only 'list' is supported remotely; 'allow' and 'rm' must be run directly on the KVM host)", sub)
	}
}

func runRemoteExport(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		fmt.Fprintf(os.Stdout, `Usage:
  overstand remote export list [-H <alias>] [--json]
  overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]

Pull sanitized files or directories from a remote sandbox directly into a whitelisted export
directory on the remote KVM host (data streams directly over remote-host <-> guest local vsock;
zero exported file data transits this client).

Security:
  - Modifying the remote export allowlist ('allow' / 'rm') is intentionally NOT supported from
    client machines; an administrator must run 'overstand export allow <alias> <host-dir>' or
    'overstand export rm <alias>' directly on the remote KVM host.
`)
		return nil
	}

	if sub, subRest, ok := extractExportAdminSubcommand(rest); ok {
		switch sub {
		case "help":
			return runRemoteExport(ctx, cfgPath, []string{"--help"})
		case "list", "ls":
			fs := flag.NewFlagSet("remote export list", flag.ContinueOnError)
			fs.SetOutput(os.Stdout)
			asJSON := fs.Bool("json", false, "Output structured JSON")
			fs.Usage = func() {
				fmt.Fprintln(fs.Output(), "Usage: overstand remote export list [-H <alias>] [--json]")
			}
			if err := fs.Parse(reorderFlagsFirst(subRest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
				return err
			}
			target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
			if err != nil {
				return err
			}
			fwdArgs := []string{"export", "list"}
			if *asJSON {
				fwdArgs = append(fwdArgs, "--json")
			}
			return propagateExitErr(remote.RunCommand(ctx, remote.ExecOptions{
				Target: *target,
				Env:    remote.ForwardEnv(target.ClientID),
				Args:   fwdArgs,
				Stdout: os.Stdout,
				Stderr: os.Stderr,
			}))

		case "allow", "add", "set", "rm", "remove", "delete":
			return fmt.Errorf("remote export %q is intentionally disabled for security: clients and agents cannot modify the remote host's export allowlist; an administrator must run `overstand export %s ...` directly on the remote KVM host", sub, sub)
		}
	}

	fs := flag.NewFlagSet("remote export", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	name := fs.String("name", "", "Optional explicit remote sandbox name")
	asJSON := fs.Bool("json", false, "Output structured JSON summary")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]")
	}
	boolFlags := map[string]bool{
		"--json": true, "-json": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]")
	}
	guestPath := fs.Arg(0)
	destSpec := fs.Arg(1)
	if err := sandbox.PreValidateExportArgs(guestPath, destSpec); err != nil {
		return err
	}

	mgr, _ := sandbox.NewDefaultManager()
	target, explicitInst, err := resolveRemoteLifecycleTarget(ctx, cfgPath, mgr, "export", hostSel, rest)
	if err != nil {
		return err
	}
	if *name != "" {
		explicitInst = *name
	}

	fwdArgs := []string{"export"}
	if *name != "" {
		fwdArgs = append(fwdArgs, "--name", *name)
	}
	if *asJSON {
		fwdArgs = append(fwdArgs, "--json")
	}
	fwdArgs = append(fwdArgs, guestPath, destSpec)

	var stderrBuf bytes.Buffer
	err = remote.RunCommand(ctx, remote.ExecOptions{
		Target: *target,
		Env:    forwardLifecycleEnv(*target, explicitInst, false),
		Args:   fwdArgs,
		Stdout: os.Stdout,
		Stderr: io.MultiWriter(os.Stderr, &stderrBuf),
	})
	if err != nil {
		evictStaleRouteIfNotFound(mgr, *target, explicitInst, err, stderrBuf.String())
	}
	return propagateExitErr(err)
}

func runRemotePurge(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("remote purge", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	dryRun := fs.Bool("dry-run", false, "Preview client-owned remote sandboxes and workspace slots without deleting")
	asJSON := fs.Bool("json", false, "Output structured JSON")
	fs.Usage = func() { printRemoteUsage(fs.Output()) }
	boolFlags := map[string]bool{"--dry-run": true, "-dry-run": true, "--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
		return err
	}
	target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
	if err != nil {
		return err
	}
	report, err := remote.CleanClientState(ctx, *target, *dryRun)
	if err != nil {
		return err
	}
	if !*dryRun {
		if mgr, mgrErr := sandbox.NewDefaultManager(); mgrErr == nil {
			_ = remote.RemoveRoutes(mgr.StateRoot, func(r remote.SessionRoute) bool {
				return r.Host == target.Host
			})
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	printRemoteCleanSummary(os.Stdout, target.Host, report)
	return nil
}

func runRemoteUpgrade(ctx context.Context, cfgPath string, args []string) error {
	hostSel, rest, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("remote upgrade", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	fs.Usage = func() { printRemoteUsage(fs.Output()) }
	boolFlags := map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true}
	if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
		return err
	}
	target, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
	if err != nil {
		return err
	}
	rep, err := remote.UpgradeRemote(ctx, *target, "", "", "")
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	before := rep.BeforeVersion
	if before == "" {
		before = "(not installed / unknown)"
	}
	after := rep.AfterVersion
	if after == "" {
		after = "(unknown)"
	}
	fmt.Printf("Upgraded remote overstand on %s (%s) [%s/%s]:\n", rep.Host, rep.RemotePath, rep.OS, rep.Arch)
	fmt.Printf("  Before: %s\n", before)
	fmt.Printf("  After : %s\n", after)
	return nil
}

// extractRemoteHostFlag strips `-H <host>` / `--host <host>` anywhere in args so subcommands
// accept `-H` either before or after subcommand arguments.
func extractRemoteHostFlag(args []string) (host string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case a == "-H" || a == "--host" || a == "-host":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("flag %s requires a host alias or user@host value", a)
			}
			i++
			host = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "-H="):
			host = strings.TrimSpace(strings.TrimPrefix(a, "-H="))
		case strings.HasPrefix(a, "--host="):
			host = strings.TrimSpace(strings.TrimPrefix(a, "--host="))
		case strings.HasPrefix(a, "-host="):
			host = strings.TrimSpace(strings.TrimPrefix(a, "-host="))
		default:
			rest = append(rest, a)
		}
	}
	return host, rest, nil
}

func printRemoteCleanSummary(w io.Writer, host string, report *sandbox.ClientCleanReport) {
	prefix := ""
	if report.DryRun {
		prefix = "[dry-run] "
	}
	if len(report.Sandboxes) == 0 && len(report.WorkspaceSlots) == 0 {
		fmt.Fprintf(w, "%sNo sandboxes or workspace snapshots owned by client %s on %s.\n", prefix, report.ClientID, host)
		return
	}
	for _, sb := range report.Sandboxes {
		fmt.Fprintf(w, "%sDestroyed remote sandbox %q on %s (client %s)\n", prefix, sb, host, report.ClientID)
	}
	for _, slot := range report.WorkspaceSlots {
		fmt.Fprintf(w, "%sRemoved remote workspace snapshot slot %q on %s (client %s)\n", prefix, slot, host, report.ClientID)
	}
	fmt.Fprintf(w, "%sRemote server installation, base images, templates, and other clients' sandboxes on %s were left untouched.\n", prefix, host)
}

func printRemoteUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  # 1. Manage remote Linux KVM host connections (supports multiple named hosts)
  overstand remote add <alias> <user@host> [-i <key>] [-p <port>] [--bin <path>] [--default] [--no-bootstrap]
  overstand remote set [<alias>] <user@host> [-i <key>] [-p <port>] [--bin <path>] [--default] [--no-bootstrap]
  overstand remote use <alias | local>
  overstand remote show [--json]
  overstand remote rm [<alias>] [--purge] [--dry-run]
  overstand remote doctor [-H <alias>] [--json] [--template <name>]
  overstand remote upgrade [-H <alias>] [--json]

  # 2. Manage remote sandboxes (pass -H <alias> when multiple hosts are configured)
  overstand up --remote [<alias>] [flags]
  overstand remote list [-H <alias>] [--all] [--json]
  overstand remote stop [-H <alias>] [<name> | --all]
  overstand remote archive [-H <alias>] [<name> | --all] [--stop]
  overstand remote logs [-H <alias>] [<name>]
  overstand remote down [-H <alias>] [<name> | --all]

  # 3. Manage remote templates, workspace snapshots, read-only mounts & restricted host exports
  overstand remote template <list|build|save|rm> [-H <alias>] ...
  overstand remote workspace <list|rm|prune> [-H <alias>] ...
  overstand remote mount list [-H <alias>] [--json]
  overstand remote export list [-H <alias>] [--json]
  overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]

  # 4. One-shot purge of this client's remote sandboxes & workspace snapshots
  overstand remote purge [-H <alias>] [--dry-run] [--json]

Notes:
  - Passing '-i <private-key>' to 'remote add/set' uses that key ONCE in your terminal
    to install overstand's dedicated passwordless Ed25519 key (~/.config/overstand/ssh/id_ed25519).
    Your personal key path and passphrase are never stored or exposed to AI agents.
  - 'overstand remote upgrade' atomically replaces the remote overstand binary (no ETXTBSY).

Local vs. Remote Separation:
  - Top-level 'overstand template', 'overstand list', 'overstand doctor', and 'overstand uninstall'
    ALWAYS operate on your local machine unless a '--default' remote host is configured.
  - 'overstand up' runs locally by default unless '--remote [alias]' ('-R') is passed (or a host
    was explicitly marked '--default' for non-KVM clients like macOS).
  - Once a terminal/agent session starts a remote sandbox with 'overstand up --remote', subsequent
    'ssh overstand', 'overstand stop', 'overstand archive', 'overstand logs', and 'overstand down'
    in THAT session automatically route to its remote sandbox while other sessions stay local.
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

type scopeFlags struct {
	explicitLocal  bool
	explicitRemote bool
	remoteSelector string
	cleanedArgs    []string
}

func extractScopeFlags(cfg *remote.Config, cmd string, args []string) (scopeFlags, error) {
	var sf scopeFlags
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			sf.cleanedArgs = append(sf.cleanedArgs, args[i:]...)
			break
		}
		switch {
		case a == "--local" || a == "-local":
			sf.explicitLocal = true
		case a == "--remote" || a == "-remote" || a == "-R":
			sf.explicitRemote = true
			if i+1 < len(args) && looksLikeRemoteSelector(cfg, cmd, args[i+1]) {
				i++
				sf.remoteSelector = strings.TrimSpace(args[i])
			}
		case strings.HasPrefix(a, "--remote="):
			sf.explicitRemote = true
			sf.remoteSelector = strings.TrimSpace(strings.TrimPrefix(a, "--remote="))
		case strings.HasPrefix(a, "-remote="):
			sf.explicitRemote = true
			sf.remoteSelector = strings.TrimSpace(strings.TrimPrefix(a, "-remote="))
		case strings.HasPrefix(a, "-R="):
			sf.explicitRemote = true
			sf.remoteSelector = strings.TrimSpace(strings.TrimPrefix(a, "-R="))
		default:
			sf.cleanedArgs = append(sf.cleanedArgs, a)
		}
	}
	if sf.explicitLocal && sf.explicitRemote {
		return sf, fmt.Errorf("cannot specify both --local and --remote")
	}
	return sf, nil
}

// looksLikeRemoteSelector determines whether the token immediately following `--remote` / `-R`
// is an optional host alias / `user@host` rather than a local directory (`up`) or prompt (`agent run`).
func looksLikeRemoteSelector(cfg *remote.Config, cmd, tok string) bool {
	t := strings.TrimSpace(tok)
	if t == "" || strings.HasPrefix(t, "-") {
		return false
	}
	if strings.ContainsAny(t, " \t\n") {
		return false
	}
	if cfg != nil && cfg.Hosts != nil {
		if _, ok := cfg.Hosts[t]; ok {
			return true
		}
	}
	if strings.Contains(t, "@") || strings.HasPrefix(strings.ToLower(t), "ssh://") {
		return true
	}
	if strings.HasPrefix(t, ".") || strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~") {
		return false
	}
	if cmd == "up" {
		if info, err := os.Stat(t); err == nil && info.IsDir() {
			return false
		}
		return true
	}
	return false
}

// maybeForwardRemote checks if a command targets a remote host:
//   - Session lifecycle commands (`up`, `dial`, `stop`, `archive`, `down`, `logs`, `env`) route
//     via explicit `--remote [alias]`, active per-session remote routes, `OVERSTAND_HOST`, or
//     an explicit `--default` remote host.
//   - Inspection & template commands (`doctor`, `list`, `template`) remain local by default when
//     no `--default` remote host is configured, and follow `--default` / `OVERSTAND_HOST` / `--remote`
//     seamlessly for remote-first clients (pass `--local` to force local execution).
//   - `workspace` and `uninstall` always remain strictly local.
func maybeForwardRemote(ctx context.Context, cmd string, args []string) (bool, error) {
	isDefaultFollowCmd := false
	switch cmd {
	case "up", "dial", "stop", "archive", "down", "logs", "env":
		if cmd == "dial" && (hasFlag(args, "--attach", "-attach", "--relay", "-relay") || hasFlagPrefix(args, "--relay=", "-relay=")) {
			return false, nil
		}
	case "export":
		// Host-local export allowlist admin commands (allow/list/rm) are strictly locked
		// to the local machine and NEVER forwarded by --default / OVERSTAND_HOST.
		if isExportAdminInvocation(args) {
			return false, nil
		}
	case "doctor", "check", "list", "ls", "template", "tpl":
		isDefaultFollowCmd = true
	default:
		return false, nil
	}
	if wantsHelp(args) {
		return false, nil
	}

	cfgPath, err := remote.DefaultConfigPath()
	if err != nil {
		return false, nil
	}
	cfg, err := remote.LoadConfig(cfgPath)
	if err != nil {
		return true, err
	}

	sf, err := extractScopeFlags(cfg, cmd, args)
	if err != nil {
		return true, err
	}
	if sf.explicitLocal {
		// Strip `--local` before handing off to the local command parser.
		os.Args = append([]string{os.Args[0], cmd}, sf.cleanedArgs...)
		return false, nil
	}

	if isDefaultFollowCmd {
		var target *remote.Target
		if sf.explicitRemote {
			target, err = remote.ResolveExplicitTarget(cfgPath, sf.remoteSelector)
		} else {
			target, err = remote.ResolveEnvOrDefaultTarget(cfgPath, true)
		}
		if err != nil {
			return true, err
		}
		if target == nil {
			return false, nil
		}
		switch cmd {
		case "doctor", "check":
			return true, runRemoteDoctor(ctx, *target, sf.cleanedArgs)
		case "list", "ls":
			return true, runRemoteListForTarget(ctx, *target, sf.cleanedArgs)
		case "template", "tpl":
			return true, runRemoteTemplateForTarget(ctx, *target, sf.cleanedArgs)
		}
	}

	// `overstand env --unset` only prints `unset OVERSTAND_INSTANCE` locally.
	if cmd == "env" && !sf.explicitRemote && hasFlag(sf.cleanedArgs, "--unset", "-unset") {
		return false, nil
	}

	// Top-level `overstand down --all` (without `--remote`) is strictly local so a user never
	// wipes remote sandboxes by accident; `overstand remote down --all` handles remote bulk down.
	if cmd == "down" && !sf.explicitRemote && hasAllFlag(sf.cleanedArgs) && strings.TrimSpace(os.Getenv("OVERSTAND_HOST")) == "" && cfg.DefaultHost == "" {
		return false, nil
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		return true, err
	}

	var explicitInst string
	var targetCwd string
	if cmd == "up" {
		parsed := parseRemoteUpArgs(sf.cleanedArgs)
		targetCwd = parsed.localWorkDir
		if targetCwd == "" {
			targetCwd = "."
		}
	} else {
		explicitInst = extractExplicitInstanceArg(cmd, sf.cleanedArgs)
	}

	target, err := remote.ResolveExecutionTarget(ctx, mgr, cfgPath, remote.RouteResolveOptions{
		ExplicitLocal:    sf.explicitLocal,
		ExplicitRemote:   sf.explicitRemote,
		RemoteSelector:   sf.remoteSelector,
		ExplicitInstance: explicitInst,
		EnvInstance:      os.Getenv("OVERSTAND_INSTANCE"),
		Cwd:              targetCwd,
		ForUp:            cmd == "up",
		ForAll:           (cmd == "down" || cmd == "stop" || cmd == "archive") && hasAllFlag(sf.cleanedArgs),
	})
	if err != nil {
		if cmd == "down" && !sf.explicitRemote && hasFlag(sf.cleanedArgs, "--clean-ssh", "-clean-ssh") {
			return false, nil
		}
		return true, err
	}
	if target == nil {
		return false, nil
	}

	switch cmd {
	case "dial":
		env := forwardLifecycleEnv(*target, explicitInst, false)
		var stderrBuf bytes.Buffer
		err = remote.DialBridgeResumable(ctx, *target, env, sf.cleanedArgs, os.Stdin, os.Stdout, io.MultiWriter(os.Stderr, &stderrBuf))
		if err != nil && !sf.explicitRemote {
			evictStaleRouteIfNotFound(mgr, *target, explicitInst, err, stderrBuf.String())
		}
		return true, propagateExitErr(err)

	case "up":
		return true, runRemoteUp(ctx, mgr, *target, sf.cleanedArgs)

	case "down":
		return true, runSessionRemoteDown(ctx, mgr, *target, explicitInst, sf.cleanedArgs)

	case "export":
		for _, a := range sf.cleanedArgs {
			if a == "--" {
				break
			}
			if a == "--host" || a == "-host" || a == "-H" ||
				strings.HasPrefix(a, "--host=") || strings.HasPrefix(a, "-host=") || strings.HasPrefix(a, "-H=") {
				return true, fmt.Errorf("use `overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]` to export on a remote KVM host")
			}
		}
		// Pre-validate pull-export args before forwarding over SSH so malformed paths fail fast.
		fsCheck := flag.NewFlagSet("export", flag.ContinueOnError)
		fsCheck.SetOutput(io.Discard)
		_ = fsCheck.String("name", "", "")
		_ = fsCheck.Bool("json", false, "")
		if err := fsCheck.Parse(reorderFlagsFirst(sf.cleanedArgs, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return true, err
		}
		if fsCheck.NArg() != 2 {
			return true, fmt.Errorf("usage: overstand export [--name <inst>] <guest-path> <alias>[/<subpath>] [--json]")
		}
		if err := sandbox.PreValidateExportArgs(fsCheck.Arg(0), fsCheck.Arg(1)); err != nil {
			return true, err
		}
		env := forwardLifecycleEnv(*target, explicitInst, false)
		fwdArgs := append([]string{"export"}, sf.cleanedArgs...)
		var stderrBuf bytes.Buffer
		err = remote.RunCommand(ctx, remote.ExecOptions{
			Target: *target,
			Env:    env,
			Args:   fwdArgs,
			Stdout: os.Stdout,
			Stderr: io.MultiWriter(os.Stderr, &stderrBuf),
		})
		if err != nil && !sf.explicitRemote {
			evictStaleRouteIfNotFound(mgr, *target, explicitInst, err, stderrBuf.String())
		}
		return true, propagateExitErr(err)

	case "stop", "archive", "logs", "env":
		env := forwardLifecycleEnv(*target, explicitInst, hasAllFlag(sf.cleanedArgs))
		fwdArgs := appendClientIDForAll(cmd, sf.cleanedArgs, target.ClientID)
		var stderrBuf bytes.Buffer
		err = remote.RunCommand(ctx, remote.ExecOptions{
			Target: *target,
			Env:    env,
			Args:   fwdArgs,
			Stdout: os.Stdout,
			Stderr: io.MultiWriter(os.Stderr, &stderrBuf),
		})
		if err != nil && cmd != "env" && !sf.explicitRemote && !hasAllFlag(sf.cleanedArgs) {
			evictStaleRouteIfNotFound(mgr, *target, explicitInst, err, stderrBuf.String())
		}
		return true, propagateExitErr(err)
	}
	return false, nil
}

func hasFlag(args []string, names ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		for _, n := range names {
			if a == n {
				return true
			}
		}
	}
	return false
}

func hasFlagPrefix(args []string, prefixes ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		for _, p := range prefixes {
			if strings.HasPrefix(a, p) {
				return true
			}
		}
	}
	return false
}

func hasAllFlag(args []string) bool {
	return hasFlag(args, "--all", "-all")
}

func hasClientIDFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--client-id" || a == "-client-id" || strings.HasPrefix(a, "--client-id=") || strings.HasPrefix(a, "-client-id=") {
			return true
		}
	}
	return false
}

func appendClientIDForAll(cmd string, args []string, clientID string) []string {
	fwdArgs := append([]string{cmd}, args...)
	if (cmd == "stop" || cmd == "archive" || cmd == "down") && hasAllFlag(args) && !hasClientIDFlag(args) && clientID != "" {
		fwdArgs = append(fwdArgs, "--client-id", clientID)
	}
	return fwdArgs
}

func extractExplicitInstanceArg(cmd string, args []string) string {
	boolFlags := map[string]bool{
		"--all": true, "-all": true,
		"--stop": true, "-stop": true,
		"--clean-ssh": true, "-clean-ssh": true,
		"--no-wake": true, "-no-wake": true,
		"--unset": true, "-unset": true,
		"--json": true, "-json": true,
		"-h": true, "--help": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		switch {
		case (a == "--name" || a == "-name") && i+1 < len(args):
			return args[i+1]
		case strings.HasPrefix(a, "--name="):
			return strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "-name="):
			return strings.TrimPrefix(a, "-name=")
		case strings.HasPrefix(a, "-"):
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
			}
		default:
			if cmd == "dial" || cmd == "stop" || cmd == "archive" || cmd == "down" || cmd == "logs" || cmd == "env" {
				return a
			}
		}
	}
	return ""
}

func runRemoteDoctor(ctx context.Context, target remote.Target, args []string) error {
	fs := flag.NewFlagSet("remote doctor", flag.ContinueOnError)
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
		isDefault := false
		if cfgPath, cfgErr := remote.DefaultConfigPath(); cfgErr == nil {
			if cfg, loadErr := remote.LoadConfig(cfgPath); loadErr == nil && target.Alias != "" && cfg.DefaultHost == target.Alias {
				isDefault = true
			}
		}
		fmt.Print(remote.FormatRemoteDoctorReport(report, target, isDefault))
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
	asJSON       bool
	quiet        bool
	parseErr     error
	excludes     []string
	mounts       []string
	passThrough  []string
}

func parseRemoteUpArgs(args []string) parsedRemoteUpArgs {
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
	var out parsedRemoteUpArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-sync" || a == "-no-sync":
			out.noSync = true
		case a == "--sync-all" || a == "-sync-all":
			out.syncAll = true
		case a == "--json" || a == "-json":
			out.asJSON = true
		case strings.HasPrefix(a, "--json=") || strings.HasPrefix(a, "-json="):
			v := a[strings.IndexByte(a, '=')+1:]
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil && out.parseErr == nil {
				out.parseErr = fmt.Errorf("invalid boolean value %q for --json", v)
			} else {
				out.asJSON = b
			}
		case a == "-q" || a == "--quiet" || a == "-quiet":
			out.quiet = true
		case strings.HasPrefix(a, "-q=") || strings.HasPrefix(a, "--quiet=") || strings.HasPrefix(a, "-quiet="):
			v := a[strings.IndexByte(a, '=')+1:]
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil && out.parseErr == nil {
				out.parseErr = fmt.Errorf("invalid boolean value %q for %s", v, a[:strings.IndexByte(a, '=')])
			} else {
				out.quiet = b
			}
		case a == "-x" || a == "--exclude" || a == "-exclude":
			if i+1 < len(args) {
				i++
				if v := strings.TrimSpace(args[i]); v != "" {
					out.excludes = append(out.excludes, v)
				}
			}
		case strings.HasPrefix(a, "-x="):
			if v := strings.TrimSpace(strings.TrimPrefix(a, "-x=")); v != "" {
				out.excludes = append(out.excludes, v)
			}
		case strings.HasPrefix(a, "--exclude="):
			if v := strings.TrimSpace(strings.TrimPrefix(a, "--exclude=")); v != "" {
				out.excludes = append(out.excludes, v)
			}
		case strings.HasPrefix(a, "-exclude="):
			if v := strings.TrimSpace(strings.TrimPrefix(a, "-exclude=")); v != "" {
				out.excludes = append(out.excludes, v)
			}
		case a == "--mount" || a == "-mount":
			out.passThrough = append(out.passThrough, a)
			if i+1 < len(args) {
				i++
				out.mounts = append(out.mounts, args[i])
				out.passThrough = append(out.passThrough, args[i])
			} else {
				out.mounts = append(out.mounts, "")
			}
		case strings.HasPrefix(a, "--mount="):
			v := strings.TrimPrefix(a, "--mount=")
			out.mounts = append(out.mounts, v)
			out.passThrough = append(out.passThrough, a)
		case strings.HasPrefix(a, "-mount="):
			v := strings.TrimPrefix(a, "-mount=")
			out.mounts = append(out.mounts, v)
			out.passThrough = append(out.passThrough, a)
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

func isUnsupportedUpJSONFlag(stdout, stderr string) bool {
	combined := strings.ToLower(stdout + "\n" + stderr)
	return strings.Contains(combined, "flag provided but not defined: -json") ||
		strings.Contains(combined, "unknown flag: --json")
}

// filteringLineWriter streams complete lines in real time to dst while recording
// all bytes in buf and suppressing lines matching omitLine (used to avoid leaking
// a transient legacy `flag provided but not defined: -json` error before fallback).
type filteringLineWriter struct {
	dst      io.Writer
	buf      *bytes.Buffer
	pending  bytes.Buffer
	omitLine func(line string) bool
}

func (w *filteringLineWriter) Write(p []byte) (int, error) {
	if w.buf != nil {
		_, _ = w.buf.Write(p)
	}
	for _, b := range p {
		w.pending.WriteByte(b)
		if b == '\n' {
			w.flushPending()
		}
	}
	return len(p), nil
}

func (w *filteringLineWriter) flushPending() {
	if w.pending.Len() == 0 {
		return
	}
	line := w.pending.String()
	w.pending.Reset()
	if w.omitLine != nil && w.omitLine(line) {
		return
	}
	if w.dst != nil {
		_, _ = io.WriteString(w.dst, line)
	}
}

func (w *filteringLineWriter) Flush() {
	w.flushPending()
}

func extractLegacyRestartNotice(rawOut, instName string) string {
	for _, line := range strings.Split(rawOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Notice") {
			if idx := strings.Index(trimmed, ":"); idx >= 0 {
				msg := strings.TrimSpace(trimmed[idx+1:])
				if msg != "" {
					if instName != "" {
						return fmt.Sprintf("sandbox %q: %s", instName, msg)
					}
					return msg
				}
			}
		}
	}
	return ""
}

func runRemoteUp(ctx context.Context, mgr *sandbox.Manager, target remote.Target, args []string) error {
	parsed := parseRemoteUpArgs(args)
	if parsed.parseErr != nil {
		return parsed.parseErr
	}
	if parsed.asJSON && parsed.quiet {
		return fmt.Errorf("cannot specify both --json and -q/--quiet")
	}
	if len(parsed.mounts) > 0 {
		if err := sandbox.PreValidateMountFlags(parsed.mounts, true); err != nil {
			return err
		}
	}

	localPubKey, err := remote.EnsureLocalClientSSH(mgr, "")
	if err != nil {
		return fmt.Errorf("prepare local client SSH config/key: %w", err)
	}

	baseFwdArgs := append([]string{"up"}, parsed.passThrough...)

	canonLocalDir := ""
	if sandbox.IsWorkDirNone(parsed.localWorkDir) {
		baseFwdArgs = append(baseFwdArgs, "--work-dir", sandbox.WorkDirNone)
	} else {
		localDir := parsed.localWorkDir
		if localDir == "" {
			localDir = "."
		}
		if c, err := sandbox.CanonicalDir(localDir); err == nil {
			canonLocalDir = c
		}
		slot, _, err := remote.SyncWorkspace(ctx, target, localDir, remote.SyncOptions{
			NoSync:   parsed.noSync,
			SyncAll:  parsed.syncAll,
			Excludes: parsed.excludes,
		})
		if err != nil {
			return err
		}
		baseFwdArgs = append(baseFwdArgs, "--workspace-slot", slot)
		if parsed.noSync {
			baseFwdArgs = append(baseFwdArgs, "--no-sync")
		}
	}

	if localPubKey != "" {
		baseFwdArgs = append(baseFwdArgs, "--authorized-key", localPubKey)
	}

	// Always request structured JSON from the remote host (never forward -q/--quiet)
	// so the client parses UpResult cleanly, persists routes.json accurately, and renders
	// stdout/stderr according to local CLI flags.
	fwdArgs := append(append([]string(nil), baseFwdArgs...), "--json")

	caller := sandbox.CurrentSessionContext()
	env := remote.ForwardEnv(target.ClientID)

	var capture bytes.Buffer
	var stderrBuf bytes.Buffer
	stderrStream := &filteringLineWriter{
		dst: os.Stderr,
		buf: &stderrBuf,
		omitLine: func(line string) bool {
			return isUnsupportedUpJSONFlag("", line)
		},
	}
	err = remote.RunCommand(ctx, remote.ExecOptions{
		Target: target,
		Env:    env,
		Args:   fwdArgs,
		Stdout: &capture,
		Stderr: stderrStream,
	})
	stderrStream.Flush()
	if err != nil {
		// Backward compatibility: older remote binaries that reject `up --json`.
		if isUnsupportedUpJSONFlag(capture.String(), stderrBuf.String()) {
			if parsed.asJSON {
				return fmt.Errorf("remote overstand on %s does not support `up --json`; upgrade it with `overstand remote upgrade`", target.Host)
			}
			capture.Reset()
			err = remote.RunCommand(ctx, remote.ExecOptions{
				Target: target,
				Env:    env,
				Args:   baseFwdArgs,
				Stdout: &capture,
				Stderr: os.Stderr,
			})
			if err != nil {
				return propagateExitErr(err)
			}
		} else {
			return propagateExitErr(err)
		}
	}

	if res, ok := remote.ParseUpResult(capture.Bytes()); ok {
		res.Host = target.Host
		res.HostAlias = target.Alias
		if strings.TrimSpace(res.SSHAlias) == "" {
			res.SSHAlias = sandbox.CanonicalSSHHost
		}
		if strings.TrimSpace(res.DirectSSHAlias) == "" {
			res.DirectSSHAlias = sandbox.DirectSSHAlias(res.Name)
		}

		_ = remote.UpsertSessionRoute(mgr.StateRoot, remote.SessionRoute{
			HostAlias:      target.Alias,
			Host:           target.Host,
			Port:           target.Port,
			RemoteBin:      target.RemoteBin,
			ClientID:       target.ClientID,
			RemoteInstance: res.Name,
			LocalWorkDir:   canonLocalDir,
			RawSessionKey:  caller.SessionKey,
			NormSessionKey: remote.NormalizeClientSession(caller, target.ClientID),
			OwnerAncestors: caller.Ancestors,
		})

		return emitUpOutput(os.Stdout, os.Stderr, res, parsed.asJSON, parsed.quiet)
	}

	// Backward-compatible fallback when an older remote binary returns plain text.
	rawOut := capture.String()
	remoteInst := remote.ParseUpSandboxName(rawOut)
	_ = remote.UpsertSessionRoute(mgr.StateRoot, remote.SessionRoute{
		HostAlias:      target.Alias,
		Host:           target.Host,
		Port:           target.Port,
		RemoteBin:      target.RemoteBin,
		ClientID:       target.ClientID,
		RemoteInstance: remoteInst,
		LocalWorkDir:   canonLocalDir,
		RawSessionKey:  caller.SessionKey,
		NormSessionKey: remote.NormalizeClientSession(caller, target.ClientID),
		OwnerAncestors: caller.Ancestors,
	})

	if parsed.asJSON {
		return fmt.Errorf("remote overstand on %s returned non-JSON output for `up --json`; upgrade it with `overstand remote upgrade`", target.Host)
	}
	if parsed.quiet {
		if notice := extractLegacyRestartNotice(rawOut, remoteInst); notice != "" {
			fmt.Fprintf(os.Stderr, "[overstand] notice: %s\n", notice)
		}
		return nil
	}
	_, err = io.WriteString(os.Stdout, rawOut)
	return err
}

func runSessionRemoteDown(ctx context.Context, mgr *sandbox.Manager, target remote.Target, explicitInst string, cleanedArgs []string) error {
	fwdArgs := append([]string{"down"}, cleanedArgs...)
	if hasAllFlag(cleanedArgs) && target.ClientID != "" {
		fwdArgs = append(fwdArgs, "--client-id", target.ClientID)
	}
	var capture bytes.Buffer
	var stderrBuf bytes.Buffer
	err := remote.RunCommand(ctx, remote.ExecOptions{
		Target: target,
		Env:    forwardLifecycleEnv(target, explicitInst, hasAllFlag(cleanedArgs)),
		Args:   fwdArgs,
		Stdout: io.MultiWriter(os.Stdout, &capture),
		Stderr: io.MultiWriter(os.Stderr, &stderrBuf),
	})
	if err != nil {
		if !hasAllFlag(cleanedArgs) {
			evictStaleRouteIfNotFound(mgr, target, explicitInst, err, stderrBuf.String())
		}
		return propagateExitErr(err)
	}

	destroyedInst := remote.ParseUpSandboxName(capture.String())
	if destroyedInst == "" && explicitInst != "" {
		destroyedInst = strings.TrimSuffix(explicitInst, "."+sandbox.CanonicalSSHHost)
	}
	caller := sandbox.CurrentSessionContext()
	normSess := remote.NormalizeClientSession(caller, target.ClientID)
	cwd, _ := os.Getwd()
	if cwd != "" {
		if c, err := sandbox.CanonicalDir(cwd); err == nil {
			cwd = c
		}
	}

	_ = remote.RemoveRoutes(mgr.StateRoot, func(r remote.SessionRoute) bool {
		if r.Host != target.Host {
			return false
		}
		if hasAllFlag(cleanedArgs) {
			return true
		}
		if destroyedInst != "" && r.RemoteInstance == destroyedInst {
			return true
		}
		if normSess != "" && r.NormSessionKey == normSess && (r.LocalWorkDir == cwd || r.LocalWorkDir == "") {
			return true
		}
		return false
	})
	return nil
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

func resolveRemoteLifecycleTarget(ctx context.Context, cfgPath string, mgr *sandbox.Manager, cmd, hostSel string, subArgs []string) (*remote.Target, string, error) {
	explicitInst := extractExplicitInstanceArg(cmd, subArgs)
	if strings.TrimSpace(hostSel) == "" && !hasAllFlag(subArgs) && strings.TrimSpace(os.Getenv("OVERSTAND_HOST")) == "" {
		tgt, err := remote.ResolveRemoteHostFromRoutes(ctx, mgr, cfgPath, remote.RouteResolveOptions{
			ExplicitInstance: explicitInst,
			EnvInstance:      os.Getenv("OVERSTAND_INSTANCE"),
		})
		if err != nil {
			return nil, explicitInst, err
		}
		if tgt != nil {
			return tgt, explicitInst, nil
		}
	}
	tgt, err := remote.ResolveExplicitTarget(cfgPath, hostSel)
	return tgt, explicitInst, err
}

func evictStaleRouteIfNotFound(mgr *sandbox.Manager, target remote.Target, explicitInst string, cmdErr error, stderr string) {
	if mgr == nil || !remote.IsRemoteInstanceNotFoundError(cmdErr, stderr) {
		return
	}
	caller := sandbox.CurrentSessionContext()
	normSess := remote.NormalizeClientSession(caller, target.ClientID)
	cwd, _ := os.Getwd()
	if cwd != "" {
		if c, err := sandbox.CanonicalDir(cwd); err == nil {
			cwd = c
		}
	}
	removed, err := remote.EvictStaleRoute(mgr.StateRoot, target, explicitInst, normSess, cwd)
	if err == nil && removed > 0 {
		label := strings.TrimSpace(explicitInst)
		if label == "" || label == sandbox.CanonicalSSHHost {
			label = strings.TrimSpace(target.RemoteInstance)
		}
		if label == "" {
			label = normSess
		}
		if label == "" {
			label = "current session"
		}
		fmt.Fprintf(os.Stderr, "Removed stale local route for %s on %s.\n", label, target.Host)
	}
}

func forwardLifecycleEnv(target remote.Target, explicitInst string, hasAll bool) map[string]string {
	env := remote.ForwardEnv(target.ClientID)
	cleanExplicit := strings.TrimSpace(explicitInst)
	if !hasAll && (cleanExplicit == "" || cleanExplicit == sandbox.CanonicalSSHHost) && env["OVERSTAND_INSTANCE"] == "" && strings.TrimSpace(target.RemoteInstance) != "" {
		env["OVERSTAND_INSTANCE"] = strings.TrimSpace(target.RemoteInstance)
	}
	return env
}
