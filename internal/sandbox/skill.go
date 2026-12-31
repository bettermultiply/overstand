package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	overstandassets "github.com/bettermultiply/overstand"
)

// SkillTarget describes an AI agent's skill (and optional plugin) install locations.
type SkillTarget struct {
	Name        string
	DisplayName string
	SkillPath   string
	PluginPath  string // optional (e.g. OpenCode session plugin)
	DetectDir   string // user-level config dir used by --all auto-detection
	DetectBin   string // optional CLI binary name used by --all auto-detection
}

// SkillStatus reports whether the overstand skill is installed for a target.
type SkillStatus struct {
	Target          SkillTarget
	SkillInstalled  bool
	PluginInstalled bool
	AgentDetected   bool
}

// SupportedSkillTargets returns all supported agent targets for the given home/project dir.
// When projectDir is non-empty, project-local skill paths are returned instead of user-global paths.
func SupportedSkillTargets(homeDir, projectDir string) []SkillTarget {
	if projectDir != "" {
		return []SkillTarget{
			{Name: "pi", DisplayName: "Pi", SkillPath: filepath.Join(projectDir, ".pi", "skills", "overstand", "SKILL.md")},
			{Name: "agents", DisplayName: "Shared (.agents)", SkillPath: filepath.Join(projectDir, ".agents", "skills", "overstand", "SKILL.md")},
			{Name: "claude", DisplayName: "Claude Code", SkillPath: filepath.Join(projectDir, ".claude", "skills", "overstand", "SKILL.md")},
			{Name: "codex", DisplayName: "Codex CLI", SkillPath: filepath.Join(projectDir, ".codex", "skills", "overstand", "SKILL.md")},
			{Name: "opencode", DisplayName: "OpenCode", SkillPath: filepath.Join(projectDir, ".opencode", "skills", "overstand", "SKILL.md")},
			{Name: "gemini", DisplayName: "Gemini CLI", SkillPath: filepath.Join(projectDir, ".gemini", "skills", "overstand", "SKILL.md")},
			{Name: "antigravity", DisplayName: "Antigravity", SkillPath: filepath.Join(projectDir, ".agents", "skills", "overstand", "SKILL.md")},
		}
	}
	return []SkillTarget{
		{
			Name:        "pi",
			DisplayName: "Pi",
			SkillPath:   filepath.Join(homeDir, ".pi", "agent", "skills", "overstand", "SKILL.md"),
			DetectDir:   filepath.Join(homeDir, ".pi"),
			DetectBin:   "pi",
		},
		{
			Name:        "agents",
			DisplayName: "Shared (~/.agents)",
			SkillPath:   filepath.Join(homeDir, ".agents", "skills", "overstand", "SKILL.md"),
			DetectDir:   filepath.Join(homeDir, ".agents"),
		},
		{
			Name:        "claude",
			DisplayName: "Claude Code",
			SkillPath:   filepath.Join(homeDir, ".claude", "skills", "overstand", "SKILL.md"),
			DetectDir:   filepath.Join(homeDir, ".claude"),
			DetectBin:   "claude",
		},
		{
			Name:        "codex",
			DisplayName: "Codex CLI",
			SkillPath:   filepath.Join(homeDir, ".codex", "skills", "overstand", "SKILL.md"),
			DetectDir:   filepath.Join(homeDir, ".codex"),
			DetectBin:   "codex",
		},
		{
			Name:        "opencode",
			DisplayName: "OpenCode",
			SkillPath:   filepath.Join(homeDir, ".config", "opencode", "skills", "overstand", "SKILL.md"),
			PluginPath:  filepath.Join(homeDir, ".config", "opencode", "plugins", "overstand-session.ts"),
			DetectDir:   filepath.Join(homeDir, ".config", "opencode"),
			DetectBin:   "opencode",
		},
		{
			Name:        "gemini",
			DisplayName: "Gemini CLI",
			SkillPath:   filepath.Join(homeDir, ".gemini", "skills", "overstand", "SKILL.md"),
			DetectDir:   filepath.Join(homeDir, ".gemini"),
			DetectBin:   "gemini",
		},
		{
			Name:        "antigravity",
			DisplayName: "Antigravity",
			SkillPath:   filepath.Join(homeDir, ".gemini", "config", "skills", "overstand", "SKILL.md"),
			DetectDir:   filepath.Join(homeDir, ".gemini", "config"),
			DetectBin:   "agy",
		},
	}
}

// ResolveSkillTarget looks up a target by name (case-insensitive).
func ResolveSkillTarget(name, homeDir, projectDir string) (SkillTarget, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "claude-code" {
		key = "claude"
	}
	if key == "gemini-cli" {
		key = "gemini"
	}
	if key == "agy" {
		key = "antigravity"
	}
	all := SupportedSkillTargets(homeDir, projectDir)
	for _, t := range all {
		if t.Name == key {
			return t, nil
		}
	}
	names := make([]string, 0, len(all))
	for _, t := range all {
		names = append(names, t.Name)
	}
	return SkillTarget{}, fmt.Errorf("unknown agent target %q (supported: %s)", name, strings.Join(names, ", "))
}

// DetectInstalledAgents returns user-global targets whose config dir or binary exists.
func DetectInstalledAgents(homeDir string) []SkillTarget {
	var found []SkillTarget
	for _, t := range SupportedSkillTargets(homeDir, "") {
		if isAgentDetected(t) {
			found = append(found, t)
		}
	}
	return found
}

func isAgentDetected(t SkillTarget) bool {
	if t.DetectDir != "" {
		if info, err := os.Stat(t.DetectDir); err == nil && info.IsDir() {
			return true
		}
	}
	if t.DetectBin != "" {
		if _, err := exec.LookPath(t.DetectBin); err == nil {
			return true
		}
	}
	return false
}

// ListSkillStatuses returns install and detection status for all targets.
func ListSkillStatuses(homeDir, projectDir string) []SkillStatus {
	targets := SupportedSkillTargets(homeDir, projectDir)
	out := make([]SkillStatus, 0, len(targets))
	for _, t := range targets {
		_, sErr := os.Stat(t.SkillPath)
		pInstalled := false
		if t.PluginPath != "" {
			_, pErr := os.Stat(t.PluginPath)
			pInstalled = pErr == nil
		}
		out = append(out, SkillStatus{
			Target:          t,
			SkillInstalled:  sErr == nil,
			PluginInstalled: pInstalled,
			AgentDetected:   isAgentDetected(t),
		})
	}
	return out
}

// InstallSkill writes the embedded SKILL.md (and optional plugin) for target.
func InstallSkill(t SkillTarget) ([]string, error) {
	if err := os.MkdirAll(filepath.Dir(t.SkillPath), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(t.SkillPath), err)
	}
	if err := os.WriteFile(t.SkillPath, overstandassets.SkillMarkdown, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", t.SkillPath, err)
	}
	written := []string{t.SkillPath}

	if t.PluginPath != "" {
		if err := os.MkdirAll(filepath.Dir(t.PluginPath), 0o755); err != nil {
			return written, fmt.Errorf("mkdir %s: %w", filepath.Dir(t.PluginPath), err)
		}
		if err := os.WriteFile(t.PluginPath, overstandassets.OpenCodePlugin, 0o644); err != nil {
			return written, fmt.Errorf("write %s: %w", t.PluginPath, err)
		}
		written = append(written, t.PluginPath)
	}
	return written, nil
}

// UninstallSkill removes the installed SKILL.md (and optional plugin) for target.
func UninstallSkill(t SkillTarget) ([]string, error) {
	var removed []string
	if _, err := os.Lstat(t.SkillPath); err == nil {
		if err := os.Remove(t.SkillPath); err != nil {
			return removed, fmt.Errorf("remove %s: %w", t.SkillPath, err)
		}
		removed = append(removed, t.SkillPath)
		_ = os.Remove(filepath.Dir(t.SkillPath)) // remove empty skills/overstand dir if empty
	}
	if t.PluginPath != "" {
		if _, err := os.Lstat(t.PluginPath); err == nil {
			if err := os.Remove(t.PluginPath); err != nil {
				return removed, fmt.Errorf("remove %s: %w", t.PluginPath, err)
			}
			removed = append(removed, t.PluginPath)
		}
	}
	return removed, nil
}
