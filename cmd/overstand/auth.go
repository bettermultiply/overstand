package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/bettermultiply/overstand/internal/agentauth"
)

func runAuth(args []string) error {
	return runAuthWithIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runAuthWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printAuthUsage(stdout)
		return nil
	}

	// Allow `--profile <name>` either before or after the subcommand.
	profileFlag, cleaned, err := extractAuthProfileFlag(args)
	if err != nil {
		return err
	}
	if len(cleaned) == 0 || cleaned[0] == "-h" || cleaned[0] == "--help" || cleaned[0] == "help" {
		printAuthUsage(stdout)
		return nil
	}

	sub := cleaned[0]
	rest := cleaned[1:]

	resolveProfileDir := func(flagVal string) (string, string, error) {
		p := strings.TrimSpace(flagVal)
		if p == "" {
			p = strings.TrimSpace(profileFlag)
		}
		if p == "" {
			p = agentauth.DefaultProfile
		}
		dir, err := agentauth.ProfileAuthDir(p)
		if err != nil {
			return "", "", err
		}
		return p, dir, nil
	}

	switch sub {
	case "set":
		fs := flag.NewFlagSet("auth set", flag.ContinueOnError)
		fs.SetOutput(stdout)
		profile := fs.String("profile", profileFlag, "Credential profile name (default: pi)")
		apiKey := fs.String("key", "", "API key value (prefer --key-stdin or stdin pipe to avoid shell history)")
		keyStdin := fs.Bool("key-stdin", false, "Read API key from stdin")
		fs.Usage = func() { printAuthUsage(fs.Output()) }
		boolFlags := map[string]bool{"--key-stdin": true, "-key-stdin": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return fmt.Errorf("usage: overstand auth set [--profile <name>] <provider> [--key <api-key> | --key-stdin]")
		}
		profName, authDir, err := resolveProfileDir(*profile)
		if err != nil {
			return err
		}
		provider := strings.TrimSpace(fs.Arg(0))
		keyVal := strings.TrimSpace(*apiKey)
		if *keyStdin || keyVal == "" {
			if f, ok := stdin.(*os.File); ok {
				if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
					fmt.Fprintf(stderr, "Enter API key for %s (profile %s): ", provider, profName)
				}
			}
			r := bufio.NewReader(stdin)
			line, readErr := r.ReadString('\n')
			if readErr != nil && readErr != io.EOF {
				return fmt.Errorf("read API key from stdin: %w", readErr)
			}
			keyVal = strings.TrimSpace(line)
		}
		if err := agentauth.SetProviderAPIKey(authDir, provider, keyVal); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Saved API key for provider %q in profile %q (%s, 0600).\n", provider, profName, authDir)
		return nil

	case "put":
		fs := flag.NewFlagSet("auth put", flag.ContinueOnError)
		fs.SetOutput(stdout)
		profile := fs.String("profile", profileFlag, "Credential profile name (default: pi)")
		destAs := fs.String("as", "", "Destination relative filename inside the profile directory (defaults to source basename)")
		fs.Usage = func() { printAuthUsage(fs.Output()) }
		boolFlags := map[string]bool{"-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: overstand auth put [--profile <name>] <file-path | -> [--as <dest-name>]")
		}
		profName, authDir, err := resolveProfileDir(*profile)
		if err != nil {
			return err
		}
		srcPath := strings.TrimSpace(fs.Arg(0))
		var savedRel string
		if srcPath == "-" {
			if strings.TrimSpace(*destAs) == "" {
				return fmt.Errorf("--as <dest-name> is required when reading credential content from stdin ('-')")
			}
			data, readErr := io.ReadAll(stdin)
			if readErr != nil {
				return fmt.Errorf("read credential from stdin: %w", readErr)
			}
			savedRel, err = agentauth.PutBytes(authDir, *destAs, data)
		} else {
			savedRel, err = agentauth.PutFile(authDir, srcPath, *destAs)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Stored credential file %q in profile %q (%s, 0600).\n", savedRel, profName, authDir)
		return nil

	case "login":
		if wantsHelp(rest) {
			printAuthUsage(stdout)
			return nil
		}
		profName, authDir, err := resolveProfileDir(profileFlag)
		if err != nil {
			return err
		}
		if err := agentauth.EnsureAuthDir(authDir); err != nil {
			return err
		}
		piBin, err := exec.LookPath("pi")
		if err != nil {
			return fmt.Errorf("local `pi` binary not found in PATH (install @earendil-works/pi-coding-agent or use `overstand auth set <provider>`): %w", err)
		}
		fmt.Fprintf(stderr, "Launching interactive `pi` for profile %q with isolated PI_CODING_AGENT_DIR=%s\n", profName, authDir)
		fmt.Fprintf(stderr, "Run `/login` inside pi and exit when finished (your primary ~/.pi/agent is untouched).\n")
		cmd := exec.Command(piBin, rest...)
		cmd.Env = withEnvOverride(os.Environ(), "PI_CODING_AGENT_DIR", authDir)
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		return propagateExitErr(cmd.Run())

	case "status", "show":
		fs := flag.NewFlagSet("auth status", flag.ContinueOnError)
		fs.SetOutput(stdout)
		profile := fs.String("profile", profileFlag, "Credential profile name (default: pi)")
		asJSON := fs.Bool("json", false, "Output JSON")
		fs.Usage = func() { printAuthUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		profName, authDir, err := resolveProfileDir(*profile)
		if err != nil {
			return err
		}
		st, err := agentauth.StatusForProfile(profName, authDir)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Fprintf(stdout, "Overstand Auth Profile %q: %s\n", st.Profile, st.Dir)
		if !st.Exists || len(st.Files) == 0 {
			fmt.Fprintln(stdout, "  Status: not configured")
			if st.Profile == agentauth.DefaultProfile {
				fmt.Fprintln(stdout, "  Run `overstand auth set <provider>`, `overstand auth put <file>`, or `overstand auth login` to configure isolated credentials.")
			} else {
				fmt.Fprintf(stdout, "  Run `overstand auth put --profile %s <file>` or `overstand auth set --profile %s <provider>` to configure this profile.\n", st.Profile, st.Profile)
			}
			for _, w := range st.Warnings {
				fmt.Fprintf(stdout, "  Warning    : %s\n", w)
			}
			return nil
		}
		fmt.Fprintf(stdout, "  Permissions: %s\n", st.Permissions)
		fmt.Fprintf(stdout, "  Files      : %s\n", strings.Join(st.Files, ", "))
		if len(st.Providers) > 0 {
			var parts []string
			for _, p := range st.Providers {
				parts = append(parts, fmt.Sprintf("%s (%s)", p.Name, p.Type))
			}
			fmt.Fprintf(stdout, "  Providers  : %s\n", strings.Join(parts, ", "))
		}
		for _, w := range st.Warnings {
			fmt.Fprintf(stdout, "  Warning    : %s\n", w)
		}
		return nil

	case "clear", "rm", "unset":
		fs := flag.NewFlagSet("auth clear", flag.ContinueOnError)
		fs.SetOutput(stdout)
		profile := fs.String("profile", profileFlag, "Credential profile name (default: pi)")
		fs.Usage = func() { printAuthUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"-h": true, "--help": true})); err != nil {
			return err
		}
		profName, authDir, err := resolveProfileDir(*profile)
		if err != nil {
			return err
		}
		if err := agentauth.ClearProfile(profName, authDir); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Cleared credentials for profile %q in %s.\n", profName, authDir)
		return nil

	default:
		printAuthUsage(stderr)
		return fmt.Errorf("unknown auth subcommand %q (expected: set, put, login, status, clear)", sub)
	}
}

// extractAuthProfileFlag extracts `--profile <name>` / `--profile=<name>` before `--`.
func extractAuthProfileFlag(args []string) (profile string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case a == "--profile" || a == "-profile":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("flag %s requires a profile name", a)
			}
			i++
			profile = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--profile="):
			profile = strings.TrimSpace(strings.TrimPrefix(a, "--profile="))
		case strings.HasPrefix(a, "-profile="):
			profile = strings.TrimSpace(strings.TrimPrefix(a, "-profile="))
		default:
			rest = append(rest, a)
		}
	}
	return profile, rest, nil
}

func printAuthUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand auth set [--profile <name>] <provider> [--key <api-key> | --key-stdin]
  overstand auth put [--profile <name>] <file-path | -> [--as <dest-name>]
  overstand auth login [--profile <name>]
  overstand auth status [--profile <name>] [--json]
  overstand auth clear [--profile <name>]

Manage isolated local credential profiles for ephemeral guest tmpfs injection
(used by 'overstand exec --auth <profile>[:<ENV_VAR>]' and 'overstand agent run').

Profiles are stored locally at ~/.config/overstand/credentials/<profile> (0700/0600),
defaulting to "pi" (overrideable for "pi" via OVERSTAND_AGENT_AUTH_DIR).
Credentials are packed in memory (never written to host temp files or remote host disks)
and streamed directly into guest /run (tmpfs) over end-to-end encrypted SSH.

Examples:
  echo "$ANTHROPIC_API_KEY" | overstand auth set anthropic --key-stdin
  overstand auth put --profile codex ./auth.json
  overstand auth put --profile myapi ./secret.env --as .env
  overstand auth login --profile pi
  overstand auth status --profile codex
  overstand auth clear --profile codex
`)
}
