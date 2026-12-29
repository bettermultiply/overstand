package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/bettermultiply/overstand/internal/agentauth"
	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
)

var validExecInstanceNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

type execOptions struct {
	name            string
	explicitLocal   bool
	explicitRemote  bool
	remoteSelector  string
	authRaw         string
	workDir         string
	workDirExplicit bool
	command         []string
}

func runExec(ctx context.Context, args []string) error {
	return propagateExitErr(runExecWithIO(ctx, args, os.Stdin, os.Stdout, os.Stderr))
}

func runExecWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cfgPath, _ := remote.DefaultConfigPath()
	var cfg *remote.Config
	if cfgPath != "" {
		cfg, _ = remote.LoadConfig(cfgPath)
	}

	opts, helpRequested, err := parseExecArgs(cfg, args)
	if err != nil {
		return err
	}
	if helpRequested {
		printExecUsage(stdout)
		return flag.ErrHelp
	}

	// Validate explicit instance name if provided.
	cleanName := ""
	if opts.name != "" {
		cleanName = strings.TrimSuffix(strings.TrimSpace(opts.name), "."+sandbox.CanonicalSSHHost)
		if err := validateExecInstanceName(cleanName); err != nil {
			return err
		}
	}

	// Parse & validate --auth <profile>[:<ENV_VAR>] early.
	var (
		injectAuth bool
		authSpec   agentauth.AuthSpec
		credTar    []byte
	)
	if opts.authRaw != "" {
		authSpec, err = agentauth.ParseAuthSpec(opts.authRaw)
		if err != nil {
			return err
		}
		injectAuth = true
	}

	// Resolve explicit remote host selector (-R / -H, or OVERSTAND_HOST env) early before packing credentials.
	var resolvedRemote *remote.Target
	if opts.explicitRemote {
		resolvedRemote, err = remote.ResolveExplicitTarget(cfgPath, opts.remoteSelector)
		if err != nil {
			return err
		}
	} else if !opts.explicitLocal {
		if envHost := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); envHost != "" && !remote.IsLocalKeyword(envHost) {
			resolvedRemote, err = remote.ResolveExplicitTarget(cfgPath, envHost)
			if err != nil {
				return err
			}
		}
	}

	// Compute SSH destination and routing env overrides while preserving strict directory-first Fail-Closed routing.
	sshHost := sandbox.CanonicalSSHHost
	sshEnv := os.Environ()
	effectiveInst := cleanName
	if effectiveInst == "" {
		if envInst := strings.TrimSpace(os.Getenv("OVERSTAND_INSTANCE")); envInst != "" {
			effectiveInst = strings.TrimSuffix(envInst, "."+sandbox.CanonicalSSHHost)
		}
	}

	if opts.explicitLocal {
		sshEnv = withEnvOverride(sshEnv, "OVERSTAND_HOST", "local")
	} else if resolvedRemote != nil {
		hostSel := resolvedRemote.Alias
		if hostSel == "" {
			hostSel = resolvedRemote.Host
		}
		sshEnv = withEnvOverride(sshEnv, "OVERSTAND_HOST", hostSel)
		if effectiveInst == "" {
			mgr, mgrErr := sandbox.NewDefaultManager()
			if mgrErr != nil {
				return mgrErr
			}
			instName, routeErr := remote.ResolveInstanceOnHost(mgr, *resolvedRemote, "", nil)
			if routeErr != nil {
				return routeErr
			}
			effectiveInst = instName
		}
	}

	if effectiveInst != "" {
		if err := validateExecInstanceName(effectiveInst); err != nil {
			return err
		}
		sshHost = sandbox.DirectSSHAlias(effectiveInst)
		sshEnv = withEnvOverride(sshEnv, "OVERSTAND_INSTANCE", effectiveInst)
	}

	// Pack credentials strictly from the local managed profile directory into memory
	// (zero local temp files, zero remote host disk persistence).
	if injectAuth {
		authDir, err := agentauth.ProfileAuthDir(authSpec.Profile)
		if err != nil {
			return err
		}
		credTar, err = agentauth.PackProfileTarInMemory(authSpec.Profile, authDir)
		if err != nil {
			return err
		}
	}

	guestScript, err := agentauth.BuildGuestExecScript(agentauth.GuestExecOptions{
		Command:         opts.command,
		Profile:         authSpec.Profile,
		EnvVar:          authSpec.EnvVar,
		InjectAuth:      injectAuth,
		WorkDir:         opts.workDir,
		WorkDirExplicit: opts.workDirExplicit,
	})
	if err != nil {
		return err
	}

	sshCmd := exec.CommandContext(ctx, remote.SSHBinary(), "-T", sshHost, guestScript)
	sshCmd.Env = sshEnv
	if injectAuth {
		sshCmd.Stdin = bytes.NewReader(credTar)
	} else {
		sshCmd.Stdin = stdin
	}
	sshCmd.Stdout = stdout
	sshCmd.Stderr = stderr
	return sshCmd.Run()
}

func validateExecInstanceName(name string) error {
	if !validExecInstanceNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid sandbox instance name %q", name)
	}
	return nil
}

// parseExecArgs parses `overstand exec` flags strictly left-to-right until `--` or the
// first non-flag command token so flags belonging to `<command...>` are never swallowed.
func parseExecArgs(cfg *remote.Config, args []string) (*execOptions, bool, error) {
	opts := &execOptions{}
	var hostSel string
	var remoteSel string
	var sawRemote bool
	var sawHost bool

	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			opts.command = append(opts.command, args[i+1:]...)
			i = len(args)
			break
		}
		if a == "-h" || a == "--help" || a == "help" {
			return nil, true, nil
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			opts.command = append(opts.command, args[i:]...)
			i = len(args)
			break
		}

		switch {
		case a == "--name" || a == "-name":
			if i+1 >= len(args) {
				return nil, false, fmt.Errorf("flag %s requires a sandbox instance name", a)
			}
			i++
			opts.name = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--name="):
			opts.name = strings.TrimSpace(strings.TrimPrefix(a, "--name="))
		case strings.HasPrefix(a, "-name="):
			opts.name = strings.TrimSpace(strings.TrimPrefix(a, "-name="))

		case a == "--local" || a == "-local":
			opts.explicitLocal = true

		case a == "--remote" || a == "-remote" || a == "-R":
			sawRemote = true
			if i+1 < len(args) && looksLikeExecRemoteSelector(cfg, args[i+1]) {
				i++
				remoteSel = strings.TrimSpace(args[i])
			}
		case strings.HasPrefix(a, "--remote="):
			sawRemote = true
			remoteSel = strings.TrimSpace(strings.TrimPrefix(a, "--remote="))
		case strings.HasPrefix(a, "-remote="):
			sawRemote = true
			remoteSel = strings.TrimSpace(strings.TrimPrefix(a, "-remote="))
		case strings.HasPrefix(a, "-R="):
			sawRemote = true
			remoteSel = strings.TrimSpace(strings.TrimPrefix(a, "-R="))

		case a == "-H" || a == "--host" || a == "-host":
			if i+1 >= len(args) {
				return nil, false, fmt.Errorf("flag %s requires a host alias or user@host value", a)
			}
			i++
			sawHost = true
			hostSel = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "-H="):
			sawHost = true
			hostSel = strings.TrimSpace(strings.TrimPrefix(a, "-H="))
		case strings.HasPrefix(a, "--host="):
			sawHost = true
			hostSel = strings.TrimSpace(strings.TrimPrefix(a, "--host="))
		case strings.HasPrefix(a, "-host="):
			sawHost = true
			hostSel = strings.TrimSpace(strings.TrimPrefix(a, "-host="))

		case a == "--auth" || a == "-auth":
			if i+1 >= len(args) {
				return nil, false, fmt.Errorf("flag %s requires <profile>[:<ENV_VAR>]", a)
			}
			i++
			val := strings.TrimSpace(args[i])
			if val == "" {
				return nil, false, fmt.Errorf("flag %s requires a non-empty <profile>[:<ENV_VAR>]", a)
			}
			opts.authRaw = val
		case strings.HasPrefix(a, "--auth="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--auth="))
			if val == "" {
				return nil, false, fmt.Errorf("flag --auth requires a non-empty <profile>[:<ENV_VAR>]")
			}
			opts.authRaw = val
		case strings.HasPrefix(a, "-auth="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-auth="))
			if val == "" {
				return nil, false, fmt.Errorf("flag -auth requires a non-empty <profile>[:<ENV_VAR>]")
			}
			opts.authRaw = val

		case a == "--work-dir" || a == "-work-dir":
			if i+1 >= len(args) {
				return nil, false, fmt.Errorf("flag %s requires a guest directory path", a)
			}
			i++
			val := strings.TrimSpace(args[i])
			if val == "" {
				return nil, false, fmt.Errorf("flag %s requires a non-empty guest directory path", a)
			}
			opts.workDir = val
			opts.workDirExplicit = true
		case strings.HasPrefix(a, "--work-dir="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--work-dir="))
			if val == "" {
				return nil, false, fmt.Errorf("flag --work-dir requires a non-empty guest directory path")
			}
			opts.workDir = val
			opts.workDirExplicit = true
		case strings.HasPrefix(a, "-work-dir="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-work-dir="))
			if val == "" {
				return nil, false, fmt.Errorf("flag -work-dir requires a non-empty guest directory path")
			}
			opts.workDir = val
			opts.workDirExplicit = true

		default:
			return nil, false, fmt.Errorf("unknown flag %q for `overstand exec` (put '--' before the guest command)", a)
		}
		i++
	}

	if opts.explicitLocal && (sawRemote || sawHost) {
		return nil, false, fmt.Errorf("cannot specify both --local and --remote/--host")
	}
	if sawRemote && sawHost && remoteSel != "" && hostSel != "" && remoteSel != hostSel {
		return nil, false, fmt.Errorf("cannot specify conflicting --remote %q and --host %q", remoteSel, hostSel)
	}
	if sawRemote || sawHost {
		opts.explicitRemote = true
		if hostSel != "" {
			opts.remoteSelector = hostSel
		} else {
			opts.remoteSelector = remoteSel
		}
	}

	if len(opts.command) == 0 {
		return nil, false, fmt.Errorf("command is required (usage: overstand exec [flags] -- <command...>)")
	}
	return opts, false, nil
}

// looksLikeExecRemoteSelector only consumes the token after `-R`/`--remote` when it is an
// explicitly configured remote alias or `user@host` / `ssh://...`, so a bare command name
// like `overstand exec -R uname -a` is not mistakenly treated as a remote host selector.
func looksLikeExecRemoteSelector(cfg *remote.Config, tok string) bool {
	t := strings.TrimSpace(tok)
	if t == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, " \t\n") {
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
	return false
}

func printExecUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand exec [--name <inst>] [-R|--remote [<alias>]] [-H <alias>] [--local] \
    [--auth <profile>[:<ENV_VAR>]] [--work-dir <guest-dir>] -- <command...>

Execute a command inside a sandbox over end-to-end encrypted inner SSH, optionally
injecting a local managed credential profile into guest /run (tmpfs) on the fly.

Credential Security Model:
  - Credentials are read ONLY from ~/.config/overstand/credentials/<profile> on THIS
    machine, archived in memory as a tar stream (zero local temp files, zero remote
    host disk writes), and streamed directly into the guest over encrypted SSH stdin.
  - Inside the guest, /run is verified to be tmpfs/ramfs (fail-closed otherwise),
    extracted into a private 0700 directory (/run/overstand/auth-<profile>-$$),
    and wiped immediately on exit via trap (EXIT INT TERM HUP).
  - Default exported environment variable:
      * profile "pi": exports PI_CODING_AGENT_DIR and OVERSTAND_AUTH_DIR
      * other profiles: exports OVERSTAND_AUTH_DIR
      * explicit "<profile>:<ENV_VAR>": exports <ENV_VAR>
  - When --auth is set, SSH stdin carries the tar stream and the guest command receives
    </dev/null on stdin; without --auth, local stdin is passed through normally.

Flags:
      --name <inst>                Target a specific sandbox instance name
  -R, --remote [<alias>]           Target a configured remote KVM host (or user@host)
  -H, --host <alias>               Explicit remote host alias or user@host
      --local                      Force targeting a local sandbox
      --auth <profile>[:<ENV_VAR>] Inject managed local credential profile into guest tmpfs
      --work-dir <guest-dir>       Guest working directory (default: /workspace if present)

Examples:
  overstand exec -- uname -a
  overstand exec --auth pi -- pi -p "Summarize git status"
  overstand exec --auth codex:CODEX_HOME -- codex exec "Run unit tests"
  overstand exec -H lab --name dev-sb --auth myapi --work-dir /workspace/api -- ./smoke.sh
`)
}
