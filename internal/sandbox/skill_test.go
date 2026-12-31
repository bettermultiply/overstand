package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillInstallListUninstall(t *testing.T) {
	home := t.TempDir()

	// Install for pi (user-global)
	piTarget, err := ResolveSkillTarget("pi", home, "")
	if err != nil {
		t.Fatalf("ResolveSkillTarget(pi): %v", err)
	}
	written, err := InstallSkill(piTarget)
	if err != nil {
		t.Fatalf("InstallSkill(pi): %v", err)
	}
	if len(written) != 1 || written[0] != piTarget.SkillPath {
		t.Fatalf("unexpected written paths: %v", written)
	}
	raw, err := os.ReadFile(piTarget.SkillPath)
	if err != nil {
		t.Fatalf("read installed SKILL.md: %v", err)
	}
	if !strings.Contains(string(raw), "name: overstand") {
		t.Fatalf("installed SKILL.md missing frontmatter: %q", string(raw)[:min(80, len(raw))])
	}

	// Install for opencode (skill + session plugin)
	ocTarget, err := ResolveSkillTarget("opencode", home, "")
	if err != nil {
		t.Fatalf("ResolveSkillTarget(opencode): %v", err)
	}
	ocWritten, err := InstallSkill(ocTarget)
	if err != nil {
		t.Fatalf("InstallSkill(opencode): %v", err)
	}
	if len(ocWritten) != 2 {
		t.Fatalf("expected skill + plugin for opencode, got %v", ocWritten)
	}

	// Verify list detects both installed
	statuses := ListSkillStatuses(home, "")
	var piOK, ocOK bool
	for _, st := range statuses {
		if st.Target.Name == "pi" && st.SkillInstalled {
			piOK = true
		}
		if st.Target.Name == "opencode" && st.SkillInstalled && st.PluginInstalled {
			ocOK = true
		}
	}
	if !piOK || !ocOK {
		t.Fatalf("expected pi and opencode installed in statuses: %+v", statuses)
	}

	// Uninstall pi and verify file & empty parent dir removed
	removed, err := UninstallSkill(piTarget)
	if err != nil {
		t.Fatalf("UninstallSkill(pi): %v", err)
	}
	if len(removed) != 1 {
		t.Fatalf("expected 1 removed path, got %v", removed)
	}
	if _, err := os.Stat(filepath.Dir(piTarget.SkillPath)); !os.IsNotExist(err) {
		t.Fatalf("expected empty overstand skill dir removed, err=%v", err)
	}

	// Project-local install
	proj := t.TempDir()
	projPi, err := ResolveSkillTarget("pi", home, proj)
	if err != nil {
		t.Fatalf("ResolveSkillTarget(pi, project): %v", err)
	}
	if !strings.HasPrefix(projPi.SkillPath, filepath.Join(proj, ".pi", "skills")) {
		t.Fatalf("unexpected project path: %s", projPi.SkillPath)
	}
	if _, err := InstallSkill(projPi); err != nil {
		t.Fatalf("InstallSkill(project pi): %v", err)
	}

	// Antigravity (and `agy` alias) user-global + auto-detect + project-local
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	agyTarget, err := ResolveSkillTarget("agy", home, "")
	if err != nil {
		t.Fatalf("ResolveSkillTarget(agy): %v", err)
	}
	wantAgyPath := filepath.Join(home, ".gemini", "config", "skills", "overstand", "SKILL.md")
	if agyTarget.Name != "antigravity" || agyTarget.SkillPath != wantAgyPath {
		t.Fatalf("unexpected antigravity target: %+v (want path %s)", agyTarget, wantAgyPath)
	}
	if _, err := InstallSkill(agyTarget); err != nil {
		t.Fatalf("InstallSkill(antigravity): %v", err)
	}
	var agyOK bool
	for _, st := range ListSkillStatuses(home, "") {
		if st.Target.Name == "antigravity" && st.SkillInstalled && st.AgentDetected {
			agyOK = true
		}
	}
	if !agyOK {
		t.Fatalf("expected antigravity to be detected and installed")
	}
	projAgy, err := ResolveSkillTarget("antigravity", home, proj)
	if err != nil {
		t.Fatalf("ResolveSkillTarget(antigravity, project): %v", err)
	}
	if projAgy.SkillPath != filepath.Join(proj, ".agents", "skills", "overstand", "SKILL.md") {
		t.Fatalf("unexpected project antigravity path: %s", projAgy.SkillPath)
	}
}
