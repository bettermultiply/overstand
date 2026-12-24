package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxAuditEvents = 200

// AuditEvent records a lightweight single-line lifecycle event in $OVERSTAND_HOME/events.jsonl.
type AuditEvent struct {
	TS       string `json:"ts"`
	Instance string `json:"instance"`
	ClientID string `json:"client_id,omitempty"`
	Event    string `json:"event"`  // e.g. "destroyed", "crashed"
	Source   string `json:"source"` // e.g. "down", "down-all", "clean-client", "process-exit"
	Detail   string `json:"detail,omitempty"`
}

func (m *Manager) auditFile() string {
	return filepath.Join(m.StateRoot, "events.jsonl")
}

func (m *Manager) auditLockFile() string {
	return filepath.Join(m.StateRoot, "locks", "events.lock")
}

// RecordAuditEvent appends a single JSONL audit event to $OVERSTAND_HOME/events.jsonl
// under a file lock, automatically truncating to the most recent 200 entries.
// Audit logging is best-effort and never fails lifecycle operations.
func (m *Manager) RecordAuditEvent(ev AuditEvent) {
	if m == nil || strings.TrimSpace(m.StateRoot) == "" {
		return
	}
	ev.Instance = strings.TrimSpace(ev.Instance)
	ev.Event = strings.TrimSpace(ev.Event)
	if ev.Instance == "" || ev.Event == "" {
		return
	}
	if strings.TrimSpace(ev.TS) == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339)
	}
	ev.ClientID = strings.TrimSpace(ev.ClientID)
	ev.Source = strings.TrimSpace(ev.Source)
	ev.Detail = strings.TrimSpace(ev.Detail)

	lineBytes, err := json.Marshal(ev)
	if err != nil {
		return
	}
	newLine := string(lineBytes)

	_ = WithFileLock(m.auditLockFile(), func() error {
		p := m.auditFile()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		var lines []string
		if raw, err := os.ReadFile(p); err == nil {
			for _, ln := range strings.Split(string(raw), "\n") {
				t := strings.TrimSpace(ln)
				if t != "" {
					lines = append(lines, t)
				}
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		lines = append(lines, newLine)
		if len(lines) > maxAuditEvents {
			lines = lines[len(lines)-maxAuditEvents:]
		}
		content := strings.Join(lines, "\n") + "\n"
		tmp := fmt.Sprintf("%s.tmp.%d.%d", p, os.Getpid(), time.Now().UnixNano())
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	})
}

// LastInstanceEvent returns the most recent audit event recorded for instanceName,
// or (nil, nil) if none exists.
func (m *Manager) LastInstanceEvent(instanceName string) (*AuditEvent, error) {
	if m == nil || strings.TrimSpace(m.StateRoot) == "" {
		return nil, nil
	}
	name := strings.TrimSpace(instanceName)
	if name == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(m.auditFile())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(t), &ev); err != nil {
			continue
		}
		if ev.Instance == name {
			return &ev, nil
		}
	}
	return nil, nil
}

func (m *Manager) formatNotFoundWithAudit(name string) string {
	ev, err := m.LastInstanceEvent(name)
	if err == nil && ev != nil && ev.Event == "destroyed" {
		reason := fmt.Sprintf("destroyed at %s", ev.TS)
		if ev.Source != "" {
			reason += " via " + ev.Source
		}
		if ev.Detail != "" {
			reason += ": " + ev.Detail
		}
		return fmt.Sprintf("sandbox %q not found (%s)", name, reason)
	}
	return fmt.Sprintf("sandbox %q not found (run `overstand up` first)", name)
}
