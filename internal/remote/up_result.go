package remote

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/bettermultiply/overstand/internal/netstack"
)

// UpMount describes a read-only host data directory mounted inside the guest under /data/...
type UpMount struct {
	Source   string `json:"source,omitempty"`
	HostPath string `json:"host_path"`
	Target   string `json:"target"`
}

// UpResult is the canonical structured output of `overstand up`.
// Both local and remote `overstand up` construct UpResult first, then either emit
// it as JSON (`--json`), suppress routine stdout (`-q`/`--quiet`), or render
// human-readable output from it.
type UpResult struct {
	Name               string                 `json:"name"`
	SSHAlias           string                 `json:"ssh_alias"`
	DirectSSHAlias     string                 `json:"direct_ssh_alias"`
	WorkDir            string                 `json:"work_dir"`
	Mounts             []UpMount              `json:"mounts,omitempty"`
	SessionSource      string                 `json:"session_source,omitempty"`
	SourceLabel        string                 `json:"source_label,omitempty"`
	CPUs               int                    `json:"cpus"`
	MemoryMiB          int64                  `json:"memory_mib"`
	NetMode            string                 `json:"net_mode"`
	Ports              []netstack.PortMapping `json:"ports,omitempty"`
	Reused             bool                   `json:"reused"`
	RestartedFrom      string                 `json:"restarted_from,omitempty"`
	WorkspaceRefreshed bool                   `json:"workspace_refreshed,omitempty"`
	HotSynced          bool                   `json:"hot_synced,omitempty"`
	HotSyncUpdated     int                    `json:"hot_sync_updated,omitempty"`
	HotSyncDeleted     int                    `json:"hot_sync_deleted,omitempty"`
	Host               string                 `json:"host,omitempty"`
	HostAlias          string                 `json:"host_alias,omitempty"`
	HasTemplates       bool                   `json:"has_templates"`
	AvailableTemplates []string               `json:"available_templates,omitempty"`
}

// ParseUpResult attempts to unmarshal structured `overstand up --json` output into an UpResult.
// It returns (res, true) only when output is a valid JSON object with a non-empty `name`.
func ParseUpResult(output []byte) (UpResult, bool) {
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return UpResult{}, false
	}
	var res UpResult
	if err := json.Unmarshal(trimmed, &res); err != nil {
		return UpResult{}, false
	}
	res.Name = strings.TrimSpace(res.Name)
	if res.Name == "" {
		return UpResult{}, false
	}
	return res, true
}
