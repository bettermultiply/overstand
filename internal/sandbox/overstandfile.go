package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// RecipeStepKind classifies one executable step inside an Overstandfile.
type RecipeStepKind string

const (
	StepRun  RecipeStepKind = "RUN"
	StepCopy RecipeStepKind = "COPY"
	StepEnv  RecipeStepKind = "ENV"
)

// RecipeStep is a single ordered build instruction from an Overstandfile.
type RecipeStep struct {
	Kind    RecipeStepKind
	Line    int
	Command string // RUN shell command
	Src     string // COPY host source path (relative to Overstandfile dir)
	Dst     string // COPY guest destination path
	Key     string // ENV variable name
	Value   string // ENV variable value
}

// OverstandRecipe is the parsed representation of a Dockerfile-style Overstandfile.
type OverstandRecipe struct {
	From        string // "base" (default) or an existing template name
	Description string
	CPUs        int
	MemoryMiB   int64
	Steps       []RecipeStep
}

// ParseOverstandfile parses Dockerfile-like build instructions:
//
//	FROM base | <template>
//	DESC <short description>
//	CPUS <int>
//	MEMORY <MiB>
//	ENV KEY=VALUE (or ENV KEY VALUE)
//	COPY <host-src> <guest-dst>
//	RUN <shell command> (supports trailing '\' line continuations)
func ParseOverstandfile(r io.Reader) (*OverstandRecipe, error) {
	recipe := &OverstandRecipe{
		From: "base",
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	var accum strings.Builder
	startLine := 0

	flush := func() error {
		raw := strings.TrimSpace(accum.String())
		accum.Reset()
		if raw == "" {
			return nil
		}
		return parseDirective(recipe, raw, startLine)
	}

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if accum.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNum
		} else if strings.HasPrefix(trimmed, "#") {
			// Skip comment lines inside multi-line continuations.
			continue
		}

		if strings.HasSuffix(trimmed, `\`) {
			part := strings.TrimSuffix(trimmed, `\`)
			accum.WriteString(strings.TrimRight(part, " \t"))
			accum.WriteByte(' ')
			continue
		}

		accum.WriteString(trimmed)
		if err := flush(); err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read Overstandfile: %w", err)
	}
	if accum.Len() > 0 {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	return recipe, nil
}

func parseDirective(recipe *OverstandRecipe, raw string, line int) error {
	idx := strings.IndexAny(raw, " \t")
	if idx < 0 {
		return fmt.Errorf("line %d: directive %q is missing arguments", line, raw)
	}
	keyword := strings.ToUpper(strings.TrimSpace(raw[:idx]))
	rest := strings.TrimSpace(raw[idx+1:])
	if rest == "" {
		return fmt.Errorf("line %d: directive %s requires an argument", line, keyword)
	}

	switch keyword {
	case "FROM":
		if strings.ContainsAny(rest, " \t") {
			return fmt.Errorf("line %d: FROM expects a single base or template name, got %q", line, rest)
		}
		if rest != "base" && !isValidName(rest) {
			return fmt.Errorf("line %d: invalid FROM template name %q", line, rest)
		}
		recipe.From = rest
	case "DESC", "DESCRIPTION":
		recipe.Description = trimOptionalQuotes(rest)
	case "CPUS":
		n, err := strconv.Atoi(rest)
		if err != nil || n < 1 {
			return fmt.Errorf("line %d: invalid CPUS %q", line, rest)
		}
		recipe.CPUs = n
	case "MEMORY":
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil || n < 128 {
			return fmt.Errorf("line %d: invalid MEMORY %q (MiB, >= 128)", line, rest)
		}
		recipe.MemoryMiB = n
	case "RUN":
		recipe.Steps = append(recipe.Steps, RecipeStep{
			Kind:    StepRun,
			Line:    line,
			Command: rest,
		})
	case "COPY":
		parts := splitCopyArgs(rest)
		if len(parts) != 2 {
			return fmt.Errorf("line %d: COPY requires exactly <src> <dst>, got %q", line, rest)
		}
		recipe.Steps = append(recipe.Steps, RecipeStep{
			Kind: StepCopy,
			Line: line,
			Src:  parts[0],
			Dst:  parts[1],
		})
	case "ENV":
		k, v, ok := parseEnvPair(rest)
		if !ok {
			return fmt.Errorf("line %d: ENV requires KEY=VALUE or KEY VALUE, got %q", line, rest)
		}
		recipe.Steps = append(recipe.Steps, RecipeStep{
			Kind:  StepEnv,
			Line:  line,
			Key:   k,
			Value: v,
		})
	default:
		return fmt.Errorf("line %d: unknown directive %q (supported: FROM, RUN, COPY, ENV, CPUS, MEMORY, DESC)", line, keyword)
	}
	return nil
}

func trimOptionalQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseEnvPair(s string) (string, string, bool) {
	if eq := strings.IndexByte(s, '='); eq > 0 {
		key := strings.TrimSpace(s[:eq])
		val := trimOptionalQuotes(s[eq+1:])
		if isValidEnvKey(key) {
			return key, val, true
		}
	}
	if sp := strings.IndexAny(s, " \t"); sp > 0 {
		key := strings.TrimSpace(s[:sp])
		val := trimOptionalQuotes(s[sp+1:])
		if isValidEnvKey(key) {
			return key, val, true
		}
	}
	return "", "", false
}

func isValidEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i, r := range k {
		if i == 0 && r >= '0' && r <= '9' {
			return false
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

func splitCopyArgs(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// BuildTemplateOptions configures declarative template creation from an Overstandfile.
type BuildTemplateOptions struct {
	RecipePath       string // path to Overstandfile
	ContextDir       string // base directory for COPY sources (defaults to dir of RecipePath)
	TemplateName     string // target template name
	Description      string // overrides DESC in recipe if non-empty
	Force            bool   // overwrite existing template
	NetMode          string // "user" (default) or "none"
	CPUs             int    // overrides recipe CPUS if > 0
	MemoryMiB        int64  // overrides recipe MEMORY if > 0
	KernelPath       string
	InitramfsPath    string
	BaseRootfsPath   string
	CloudHypervisor  string
	Virtiofsd        string
	OverstandBin     string
	WaitTimeout      time.Duration
	DisableNetDaemon bool
	Output           io.Writer // streams build progress and RUN command output

	// Optional hooks for unit testing without real SSH/SCP execution.
	ExecFunc func(ctx context.Context, st *InstanceState, cmd string, out io.Writer) error
	CopyFunc func(ctx context.Context, st *InstanceState, hostSrc, guestDst string) error
}

// BuildTemplate executes a Dockerfile-style Overstandfile inside a temporary sandbox
// and snapshots the resulting disk into an immutable read-only template.
func (m *Manager) BuildTemplate(ctx context.Context, opts BuildTemplateOptions) (*TemplateMeta, error) {
	tplName := strings.TrimSpace(opts.TemplateName)
	if !isValidName(tplName) {
		return nil, fmt.Errorf("invalid template name %q (use letters, digits, '-' or '_')", tplName)
	}
	if _, err := os.Stat(m.templateDir(tplName)); err == nil && !opts.Force {
		return nil, fmt.Errorf("template %q already exists (pass --force to overwrite)", tplName)
	}

	f, err := os.Open(opts.RecipePath)
	if err != nil {
		return nil, fmt.Errorf("open recipe %s: %w", opts.RecipePath, err)
	}
	recipe, err := ParseOverstandfile(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", opts.RecipePath, err)
	}

	ctxDir := opts.ContextDir
	if ctxDir == "" {
		ctxDir = filepath.Dir(opts.RecipePath)
	}
	absCtxDir, err := CanonicalDir(ctxDir)
	if err != nil {
		return nil, fmt.Errorf("resolve build context %q: %w", ctxDir, err)
	}

	out := opts.Output
	if out == nil {
		out = io.Discard
	}

	// Validate all COPY source paths before booting the VM.
	for _, step := range recipe.Steps {
		if step.Kind == StepCopy {
			srcPath := step.Src
			if !filepath.IsAbs(srcPath) {
				srcPath = filepath.Join(absCtxDir, srcPath)
			}
			if _, err := os.Stat(srcPath); err != nil {
				return nil, fmt.Errorf("line %d COPY source %q not found: %w", step.Line, step.Src, err)
			}
		}
	}

	fromTpl := ""
	if recipe.From != "" && recipe.From != "base" {
		fromTpl = recipe.From
	}

	cpus := recipe.CPUs
	if opts.CPUs > 0 {
		cpus = opts.CPUs
	}
	mem := recipe.MemoryMiB
	if opts.MemoryMiB > 0 {
		mem = opts.MemoryMiB
	}
	netMode := opts.NetMode
	if netMode == "" {
		netMode = "user"
	}

	buildInstName := fmt.Sprintf("build-%s-%d", tplName, time.Now().Unix()%100000)
	if len(buildInstName) > 60 {
		buildInstName = buildInstName[:60]
	}

	fmt.Fprintf(out, "==> Building template %q from %s...\n", tplName, recipe.From)
	st, err := m.Up(ctx, UpOptions{
		Name:             buildInstName,
		WorkDir:          absCtxDir,
		Template:         fromTpl,
		Recreate:         true,
		CPUs:             cpus,
		MemoryMiB:        mem,
		NetMode:          netMode,
		KernelPath:       opts.KernelPath,
		InitramfsPath:    opts.InitramfsPath,
		BaseRootfsPath:   opts.BaseRootfsPath,
		CloudHypervisor:  opts.CloudHypervisor,
		Virtiofsd:        opts.Virtiofsd,
		OverstandBin:     opts.OverstandBin,
		WaitSSH:          true,
		WaitTimeout:      opts.WaitTimeout,
		DisableNetDaemon: opts.DisableNetDaemon,
	})
	if err != nil {
		return nil, fmt.Errorf("boot build sandbox: %w", err)
	}

	saved := false
	defer func() {
		if !saved {
			_ = m.Down(context.Background(), st.Name)
		}
	}()

	execFn := opts.ExecFunc
	if execFn == nil {
		execFn = m.sshExecStep
	}
	copyFn := opts.CopyFunc
	if copyFn == nil {
		copyFn = m.scpCopyStep
	}

	for i, step := range recipe.Steps {
		switch step.Kind {
		case StepEnv:
			fmt.Fprintf(out, "==> [%d/%d] ENV %s=%s\n", i+1, len(recipe.Steps), step.Key, step.Value)
			envCmd := buildEnvPersistCommand(step.Key, step.Value)
			if err := execFn(ctx, st, envCmd, out); err != nil {
				return nil, fmt.Errorf("step %d (line %d ENV %s) failed: %w", i+1, step.Line, step.Key, err)
			}
		case StepCopy:
			srcPath := step.Src
			if !filepath.IsAbs(srcPath) {
				srcPath = filepath.Join(absCtxDir, srcPath)
			}
			fmt.Fprintf(out, "==> [%d/%d] COPY %s -> %s\n", i+1, len(recipe.Steps), step.Src, step.Dst)
			if err := copyFn(ctx, st, srcPath, step.Dst); err != nil {
				return nil, fmt.Errorf("step %d (line %d COPY) failed: %w", i+1, step.Line, err)
			}
		case StepRun:
			fmt.Fprintf(out, "==> [%d/%d] RUN %s\n", i+1, len(recipe.Steps), step.Command)
			if err := execFn(ctx, st, "set -euo pipefail; "+step.Command, out); err != nil {
				return nil, fmt.Errorf("step %d (line %d RUN) failed: %w", i+1, step.Line, err)
			}
		}
	}

	desc := strings.TrimSpace(opts.Description)
	if desc == "" {
		desc = recipe.Description
	}

	fmt.Fprintf(out, "==> Saving read-only template %q...\n", tplName)
	meta, err := m.SaveTemplate(ctx, SaveTemplateOptions{
		InstanceName: st.Name,
		TemplateName: tplName,
		Description:  desc,
		Stop:         true,
		Force:        opts.Force,
	})
	if err != nil {
		return nil, err
	}
	saved = true
	return meta, nil
}

func buildEnvPersistCommand(key, val string) string {
	escaped := strings.ReplaceAll(val, `'`, `'\''`)
	return fmt.Sprintf(
		"mkdir -p /etc/profile.d && printf 'export %s=%s\\n' '%s' >> /etc/profile.d/overstand-env.sh && printf '%s=%s\\n' >> /etc/environment",
		key, `'%s'`, escaped, key, escaped,
	)
}

func (m *Manager) sshExecStep(ctx context.Context, st *InstanceState, remoteCmd string, out io.Writer) error {
	privKey := filepath.Join(m.StateRoot, "ssh", "id_ed25519")
	proxyCmd := fmt.Sprintf("%q dial %s --port %d", st.OverstandBin, st.Name, st.SSHVsockPort)
	cmd := exec.CommandContext(
		ctx,
		"ssh",
		"-i", privKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ProxyCommand="+proxyCmd,
		"root@overstand",
		remoteCmd,
	)
	cmd.Stdout = out
	cmd.Stderr = out
	return cmd.Run()
}

func (m *Manager) scpCopyStep(ctx context.Context, st *InstanceState, hostSrc, guestDst string) error {
	privKey := filepath.Join(m.StateRoot, "ssh", "id_ed25519")
	proxyCmd := fmt.Sprintf("%q dial %s --port %d", st.OverstandBin, st.Name, st.SSHVsockPort)
	cmd := exec.CommandContext(
		ctx,
		"scp",
		"-r",
		"-i", privKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ProxyCommand="+proxyCmd,
		hostSrc,
		"root@overstand:"+guestDst,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("scp %s -> %s: %w (%s)", hostSrc, guestDst, err, strings.TrimSpace(string(out)))
	}
	return nil
}
