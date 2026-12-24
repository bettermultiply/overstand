package remote

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config stores persistent client-side remote host settings in ~/.config/overstand/config.json.
type Config struct {
	RemoteHost string `json:"remote_host,omitempty"`
	RemoteBin  string `json:"remote_bin,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
}

// Target describes the resolved remote execution endpoint.
type Target struct {
	Host      string
	RemoteBin string
	ClientID  string
}

// DefaultConfigPath returns ~/.config/overstand/config.json (or $OVERSTAND_CONFIG / $XDG_CONFIG_HOME).
func DefaultConfigPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_CONFIG")); env != "" {
		return env, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "overstand", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".config", "overstand", "config.json"), nil
}

// LoadConfig reads Config from path. Missing files return an empty Config without error.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("read remote config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse remote config %s: %w", path, err)
	}
	return &cfg, nil
}

// SaveConfig atomically writes Config to path with 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	if cfg == nil {
		cfg = &Config{}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write temp config %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config %s: %w", path, err)
	}
	return nil
}

// EnsureClientID returns a stable per-client identifier, generating and persisting one if absent.
func EnsureClientID(configPath string) (string, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(cfg.ClientID) != "" {
		return strings.TrimSpace(cfg.ClientID), nil
	}
	id := generateClientID()
	cfg.ClientID = id
	if err := SaveConfig(configPath, cfg); err != nil {
		return id, nil // best-effort persist
	}
	return id, nil
}

func generateClientID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("pid-%d", os.Getpid())
}

// ResolveHost determines the effective remote SSH host.
// OVERSTAND_HOST takes precedence over config.json; setting OVERSTAND_HOST=local or off
// explicitly forces local execution even when config.json specifies a remote_host.
func ResolveHost(cfg *Config) string {
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" {
		switch strings.ToLower(env) {
		case "local", "off", "none", "false":
			return ""
		}
		return stripSSHScheme(env)
	}
	if cfg == nil {
		return ""
	}
	return stripSSHScheme(strings.TrimSpace(cfg.RemoteHost))
}

// ResolveRemoteBin determines the overstand executable path on the remote host.
func ResolveRemoteBin(cfg *Config) string {
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_REMOTE_BIN")); env != "" {
		return env
	}
	if cfg != nil && strings.TrimSpace(cfg.RemoteBin) != "" {
		return strings.TrimSpace(cfg.RemoteBin)
	}
	return "overstand"
}

// ActiveTarget loads the default client config and returns the active remote Target,
// or nil when running in local mode.
func ActiveTarget() (*Target, error) {
	cfgPath, err := DefaultConfigPath()
	if err != nil {
		return nil, err
	}
	return ResolveTarget(cfgPath)
}

// ResolveTarget resolves the active remote Target from configPath and environment overrides.
func ResolveTarget(configPath string) (*Target, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	host := ResolveHost(cfg)
	if host == "" {
		return nil, nil
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		clientID, _ = EnsureClientID(configPath)
	}
	return &Target{
		Host:      host,
		RemoteBin: ResolveRemoteBin(cfg),
		ClientID:  clientID,
	}, nil
}

func stripSSHScheme(s string) string {
	if strings.HasPrefix(strings.ToLower(s), "ssh://") {
		return strings.TrimSpace(s[len("ssh://"):])
	}
	return strings.TrimSpace(s)
}
