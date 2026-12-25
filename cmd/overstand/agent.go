package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/bettermultiply/overstand/internal/agentauth"
	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
)

func runAgent(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printAgentUsage(os.Stdout)
		return nil
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "run":
		return runAgentExec(ctx, rest)
	default:
		printAgentUsage(os.Stderr)
		return fmt.Errorf("unknown agent subcommand %q (expected: run)", sub)
	}
}

func printAgentUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand agent run [flags] "<prompt>"

Run a pi sub-agent inside an isolated microVM sandbox (local by default, or on a
remote Linux KVM host via --remote / -R) with ephemeral tmpfs credential injection
and per-task concurrent session routing. Sub-agents return their conclusions via
stdout without writing diffs back to the host.

Flags:
      --task <name>           Task slot name for parallel isolation & --continue wake (auto-generated if omitted)
  -c, --continue              Resume the previous pi session in the --task sandbox (auto-wakes if stopped/archived)
  -R, --remote [<alias>]      Run the sub-agent sandbox on a configured remote KVM host (or user@host)
  -H, --host <alias>          Explicit remote host alias or user@host (implies --remote)
      --local                 Force running locally even when a --default remote host is configured
  -i, --image <name>          Sandbox template/image (default: OVERSTAND_AGENT_IMAGE or "pi")
      --model <provider/id>   Optional model override passed to guest pi --model
      --work-dir <dir|none>   Local workspace directory to snapshot read-only into /workspace, or "none"
      --no-sync               Reuse the latest remote workspace snapshot without running rsync
      --sync-all              Include .gitignore/.overstandignore-filtered files during remote workspace snapshot sync
  -x, --exclude <pattern>     Remote mode: exclude matching files/dirs from rsync sync (repeatable; also respects .overstandignore)
      --git-depth <n>         Remote mode: sync shallow .git history of depth n (0 = full; env: OVERSTAND_GIT_DEPTH)
      --no-auth               Skip injecting dedicated local credentials from ~/.config/overstand/credentials/pi
      --cpus <n>              Override sandbox vCPUs
      --memory <MiB>          Override sandbox RAM in MiB
      --idle-stop <dur|off>   Override sandbox idle-stop duration
      --idle-archive <dur|off> Override sandbox idle-archive duration
      --recreate              Recreate the task sandbox cleanly before running
      --down                  Destroy the task sandbox automatically when the sub-agent finishes

Examples:
  overstand agent run --task tests "Run go test -race ./... and report any failures."
  overstand agent run --remote --task bench --work-dir none "Benchmark Redis vs Valkey in /tmp and summarize."
  overstand agent run -R lab --task gpu-check "Inspect kernel modules and summarize."
  overstand agent run --task tests --continue "Re-check only the failing package with -v."
`)
}

func runAgentExec(ctx context.Context, args []string) error {
	if wantsHelp(args) {
		printAgentUsage(os.Stdout)
		return nil
	}

	cfgPath, _ := remote.DefaultConfigPath()
	var cfg *remote.Config
	if cfgPath != "" {
		cfg, _ = remote.LoadConfig(cfgPath)
	}

	hostFlag, restAfterHost, err := extractRemoteHostFlag(args)
	if err != nil {
		return err
	}
	sf, err := extractScopeFlags(cfg, "agent", restAfterHost)
	if err != nil {
		return err
	}
	if hostFlag != "" {
		if sf.explicitLocal {
			return fmt.Errorf("cannot specify both --local and --host")
		}
		sf.explicitRemote = true
		sf.remoteSelector = hostFlag
	}

	fs := flag.NewFlagSet("agent run", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	var (
		taskName     = fs.String("task", "", "Task slot name for concurrent isolation & --continue")
		cont         = fs.Bool("continue", false, "Continue existing pi session in this task sandbox")
		contShort    = fs.Bool("c", false, "Shorthand for --continue")
		image        = fs.String("image", "", "Sandbox template/image (default: OVERSTAND_AGENT_IMAGE or 'pi')")
		imageShort   = fs.String("i", "", "Shorthand for --image")
		model        = fs.String("model", "", "Optional model override passed to guest pi --model")
		workDir      = fs.String("work-dir", "", "Local workspace directory or 'none'")
		noSync       = fs.Bool("no-sync", false, "Reuse latest remote workspace snapshot without rsync")
		syncAll      = fs.Bool("sync-all", false, "Include ignored files during remote snapshot sync")
		gitDepth     = fs.Int("git-depth", 0, "Remote mode: sync shallow .git history of depth N (0 = full; env: OVERSTAND_GIT_DEPTH)")
		noAuth       = fs.Bool("no-auth", false, "Skip injecting local overstand pi credentials")
		cpus         = fs.Int("cpus", 0, "Virtual CPUs")
		memoryMiB    = fs.Int64("memory", 0, "Guest RAM in MiB")
		idleStop     = fs.String("idle-stop", "", "Idle stop duration or 'off'")
		netMode      = fs.String("net", "", "Network mode override ('user' or 'none')")
		idleArchive  = fs.String("idle-archive", "", "Idle archive duration or 'off'")
		timeout      = fs.Duration("timeout", 0, "Boot & SSH readiness timeout override (env: OVERSTAND_BOOT_TIMEOUT)")
		recreate     = fs.Bool("recreate", false, "Destroy and recreate the task sandbox before running")
		downAfter    = fs.Bool("down", false, "Destroy the task sandbox after pi exits")
		excludeFlags multiStringFlag
	)
	fs.Var(&excludeFlags, "x", "Remote mode: extra rsync --exclude pattern (repeatable)")
	fs.Var(&excludeFlags, "exclude", "Remote mode: extra rsync --exclude pattern (repeatable)")
	fs.Usage = func() { printAgentUsage(fs.Output()) }

	boolFlags := map[string]bool{
		"--continue": true, "-continue": true, "-c": true,
		"--no-sync": true, "-no-sync": true,
		"--sync-all": true, "-sync-all": true,
		"--no-auth": true, "-no-auth": true,
		"--recreate": true, "-recreate": true,
		"--down": true, "-down": true,
		"-h": true, "--help": true,
	}
	if err := fs.Parse(reorderFlagsFirst(sf.cleanedArgs, boolFlags)); err != nil {
		return err
	}

	gitDepthSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "git-depth" {
			gitDepthSet = true
		}
	})
	effectiveGitDepth := *gitDepth
	if !gitDepthSet {
		effectiveGitDepth, err = defaultGitDepthFromEnv()
		if err != nil {
			return err
		}
	}
	if effectiveGitDepth < 0 {
		return fmt.Errorf("invalid --git-depth %d: must be >= 0 (0 disables shallow sync)", effectiveGitDepth)
	}

	doContinue := *cont || *contShort
	if doContinue && strings.TrimSpace(*taskName) == "" {
		return fmt.Errorf("--continue requires --task <name> so overstand can wake the same task sandbox")
	}

	prompt := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if prompt == "" {
		return fmt.Errorf("prompt is required (usage: overstand agent run [flags] \"<prompt>\")")
	}

	// Validate explicit remote target early before packing credentials or booting.
	var resolvedRemote *remote.Target
	if sf.explicitRemote {
		resolvedRemote, err = remote.ResolveExplicitTarget(cfgPath, sf.remoteSelector)
		if err != nil {
			return err
		}
	}

	img := strings.TrimSpace(*image)
	if img == "" {
		img = strings.TrimSpace(*imageShort)
	}
	if img == "" {
		img = strings.TrimSpace(os.Getenv("OVERSTAND_AGENT_IMAGE"))
	}
	if img == "" {
		img = "pi"
	}

	// Resolve parent session ID consistently across local and remote modes.
	clientID := "local"
	if cfg != nil && cfg.ClientID != "" {
		clientID = cfg.ClientID
	} else if resolvedRemote != nil && resolvedRemote.ClientID != "" {
		clientID = resolvedRemote.ClientID
	}
	parentSession := remote.NormalizeClientSession(sandbox.CurrentSessionContext(), clientID)
	taskID, childSession, err := agentauth.BuildTaskSessionKey(parentSession, *taskName)
	if err != nil {
		return err
	}

	// Pack credentials in memory before booting the VM so missing auth fails fast.
	var credTar []byte
	injectAuth := !*noAuth
	if injectAuth {
		authDir, err := agentauth.DefaultAuthDir()
		if err != nil {
			return err
		}
		credTar, err = agentauth.PackTarInMemory(authDir)
		if err != nil {
			return err
		}
	}

	selfBin, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve overstand executable: %w", err)
	}
	taskEnv := withEnvOverride(os.Environ(), "OVERSTAND_SESSION", childSession)
	if sf.explicitLocal {
		taskEnv = withEnvOverride(taskEnv, "OVERSTAND_HOST", "local")
	}

	upArgs := []string{"up", "--image", img}
	if sf.explicitLocal {
		upArgs = append(upArgs, "--local")
	} else if resolvedRemote != nil {
		sel := resolvedRemote.Alias
		if sel == "" {
			sel = resolvedRemote.Host
		}
		upArgs = append(upArgs, "--remote="+sel)
	}
	if wd := strings.TrimSpace(*workDir); wd != "" {
		upArgs = append(upArgs, "--work-dir", wd)
	}
	if *noSync || (doContinue && !*recreate && !*syncAll) {
		upArgs = append(upArgs, "--no-sync")
	}
	if *syncAll {
		upArgs = append(upArgs, "--sync-all")
	}
	if effectiveGitDepth > 0 {
		upArgs = append(upArgs, "--git-depth", strconv.Itoa(effectiveGitDepth))
	}
	for _, pat := range excludeFlags {
		if trimmed := strings.TrimSpace(pat); trimmed != "" {
			upArgs = append(upArgs, "--exclude", trimmed)
		}
	}
	if *cpus > 0 {
		upArgs = append(upArgs, "--cpus", strconv.Itoa(*cpus))
	}
	if *memoryMiB > 0 {
		upArgs = append(upArgs, "--memory", strconv.FormatInt(*memoryMiB, 10))
	}
	if v := strings.TrimSpace(*idleStop); v != "" {
		upArgs = append(upArgs, "--idle-stop", v)
	}
	if v := strings.TrimSpace(*idleArchive); v != "" {
		upArgs = append(upArgs, "--idle-archive", v)
	}
	if v := strings.TrimSpace(*netMode); v != "" {
		upArgs = append(upArgs, "--net", v)
	}
	if *timeout > 0 {
		upArgs = append(upArgs, "--timeout", timeout.String())
	}
	if *recreate {
		upArgs = append(upArgs, "--recreate")
	}

	whereLabel := "local"
	if resolvedRemote != nil {
		if resolvedRemote.Alias != "" {
			whereLabel = fmt.Sprintf("remote:%s (%s)", resolvedRemote.Alias, resolvedRemote.Host)
		} else {
			whereLabel = fmt.Sprintf("remote:%s", resolvedRemote.Host)
		}
	}
	fmt.Fprintf(os.Stderr, "[overstand agent] task=%s image=%s target=%s\n", taskID, img, whereLabel)

	upCmd := exec.CommandContext(ctx, selfBin, upArgs...)
	upCmd.Env = taskEnv
	upCmd.Stdout = os.Stderr // keep agent stdout clean for pi's final output
	upCmd.Stderr = os.Stderr
	if err := upCmd.Run(); err != nil {
		return fmt.Errorf("start/wake task sandbox %q: %w", taskID, err)
	}

	if *downAfter {
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			downCmd := exec.CommandContext(cleanCtx, selfBin, "down")
			downCmd.Env = taskEnv
			downCmd.Stdout = os.Stderr
			downCmd.Stderr = os.Stderr
			_ = downCmd.Run()
		}()
	}

	guestScript := agentauth.BuildGuestPiScript(agentauth.GuestPiOptions{
		Prompt:     prompt,
		Model:      *model,
		Continue:   doContinue,
		InjectAuth: injectAuth,
	})

	// Run guest pi over end-to-end encrypted inner SSH (`ssh -T overstand`).
	// ProxyCommand inherits OVERSTAND_SESSION=<childSession> and dials the exact task sandbox
	// (either locally or via the recorded SessionRoute on the remote KVM host).
	sshCmd := exec.CommandContext(ctx, remote.SSHBinary(), "-T", "overstand", guestScript)
	sshCmd.Env = taskEnv
	if injectAuth {
		sshCmd.Stdin = bytes.NewReader(credTar)
	}
	sshCmd.Stdout = os.Stdout
	sshCmd.Stderr = os.Stderr
	return propagateExitErr(sshCmd.Run())
}

// withEnvOverride returns a copy of baseEnv with key=val set (replacing any existing key).
func withEnvOverride(baseEnv []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(baseEnv)+1)
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+val)
}
