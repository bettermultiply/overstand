package overstand

import _ "embed"

// SkillMarkdown is the embedded canonical SKILL.md for AI agents.
//
//go:embed skills/overstand/SKILL.md
var SkillMarkdown []byte

// OpenCodePlugin is the embedded OpenCode shell.env session injection plugin.
//
//go:embed plugins/opencode/overstand-session.ts
var OpenCodePlugin []byte
