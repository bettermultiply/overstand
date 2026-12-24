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
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printAuthUsage(os.Stdout)
		return nil
	}

	authDir, err := agentauth.DefaultAuthDir()
	if err != nil {
		return err
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "set":
		fs := flag.NewFlagSet("auth set", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		apiKey := fs.String("key", "", "API key value (prefer --key-stdin or stdin pipe to avoid shell history)")
		keyStdin := fs.Bool("key-stdin", false, "Read API key from stdin")
		fs.Usage = func() { printAuthUsage(fs.Output()) }
		boolFlags := map[string]bool{"--key-stdin": true, "-key-stdin": true, "-h": true, "--help": true}
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return fmt.Errorf("usage: overstand auth set <provider> [--key <api-key> | --key-stdin]")
		}
		provider := strings.TrimSpace(fs.Arg(0))
		keyVal := strings.TrimSpace(*apiKey)
		if *keyStdin || keyVal == "" {
			if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
				fmt.Fprintf(os.Stderr, "Enter API key for %s: ", provider)
			}
			r := bufio.NewReader(os.Stdin)
			line, readErr := r.ReadString('\n')
			if readErr != nil && readErr != io.EOF {
				return fmt.Errorf("read API key from stdin: %w", readErr)
			}
			keyVal = strings.TrimSpace(line)
		}
		if err := agentauth.SetProviderAPIKey(authDir, provider, keyVal); err != nil {
			return err
		}
		fmt.Printf("Saved dedicated overstand API key for provider %q in %s (0600).\n", provider, authDir)
		return nil

	case "login":
		if err := agentauth.EnsureAuthDir(authDir); err != nil {
			return err
		}
		piBin, err := exec.LookPath("pi")
		if err != nil {
			return fmt.Errorf("local `pi` binary not found in PATH (install @earendil-works/pi-coding-agent or use `overstand auth set <provider>`): %w", err)
		}
		fmt.Fprintf(os.Stderr, "Launching interactive `pi` with isolated PI_CODING_AGENT_DIR=%s\n", authDir)
		fmt.Fprintf(os.Stderr, "Run `/login` inside pi and exit when finished (your primary ~/.pi/agent is untouched).\n")
		cmd := exec.Command(piBin, rest...)
		cmd.Env = withEnvOverride(os.Environ(), "PI_CODING_AGENT_DIR", authDir)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return propagateExitErr(cmd.Run())

	case "status", "show":
		fs := flag.NewFlagSet("auth status", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		asJSON := fs.Bool("json", false, "Output JSON")
		fs.Usage = func() { printAuthUsage(fs.Output()) }
		if err := fs.Parse(reorderFlagsFirst(rest, map[string]bool{"--json": true, "-json": true, "-h": true, "--help": true})); err != nil {
			return err
		}
		st, err := agentauth.Status(authDir)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Printf("Overstand Pi Auth Directory: %s\n", st.Dir)
		if !st.Exists || len(st.Files) == 0 {
			fmt.Println("  Status: not configured")
			fmt.Println("  Run `overstand auth set <provider>` or `overstand auth login` to configure isolated sub-agent credentials.")
			return nil
		}
		fmt.Printf("  Permissions: %s\n", st.Permissions)
		fmt.Printf("  Files      : %s\n", strings.Join(st.Files, ", "))
		if len(st.Providers) > 0 {
			var parts []string
			for _, p := range st.Providers {
				parts = append(parts, fmt.Sprintf("%s (%s)", p.Name, p.Type))
			}
			fmt.Printf("  Providers  : %s\n", strings.Join(parts, ", "))
		}
		for _, w := range st.Warnings {
			fmt.Printf("  Warning    : %s\n", w)
		}
		return nil

	case "clear", "rm", "unset":
		if err := agentauth.Clear(authDir); err != nil {
			return err
		}
		fmt.Printf("Cleared dedicated overstand pi credentials in %s.\n", authDir)
		return nil

	default:
		printAuthUsage(os.Stderr)
		return fmt.Errorf("unknown auth subcommand %q (expected: set, login, status, clear)", sub)
	}
}

func printAuthUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  overstand auth set <provider> [--key <api-key> | --key-stdin]
  overstand auth login
  overstand auth status [--json]
  overstand auth clear

Manage dedicated local model credentials for in-sandbox pi sub-agents.
Credentials are stored locally at ~/.config/overstand/credentials/pi (0700/0600),
completely isolated from your primary ~/.pi/agent directory, and injected ephemerally
into guest /run (tmpfs) over the end-to-end encrypted SSH stream on each run.

Examples:
  echo "$ANTHROPIC_API_KEY" | overstand auth set anthropic --key-stdin
  overstand auth login
  overstand auth status
  overstand auth clear
`)
}
