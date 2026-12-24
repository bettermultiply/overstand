package remote

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var aliasRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)

// HostConfig describes one named remote KVM host entry.
type HostConfig struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	Bin  string `json:"bin,omitempty"`
}

// Config stores persistent client-side remote host settings in ~/.config/overstand/config.json.
// Top-level CLI commands remain local by default unless DefaultHost is explicitly configured
// (e.g. via `--default` on a non-KVM client such as macOS) or OVERSTAND_HOST is set.
type Config struct {
	Hosts        map[string]HostConfig `json:"hosts,omitempty"`
	PrimaryAlias string                `json:"primary_alias,omitempty"`
	DefaultHost  string                `json:"default_host,omitempty"`
	ClientID     string                `json:"client_id,omitempty"`

	// Legacy single-host fields (automatically migrated into Hosts["default"] on load).
	RemoteHost string `json:"remote_host,omitempty"`
	RemoteBin  string `json:"remote_bin,omitempty"`
}

// Target describes a resolved remote execution endpoint.
type Target struct {
	Alias          string `json:"alias,omitempty"`
	Host           string `json:"host"`
	Port           int    `json:"port,omitempty"`
	RemoteBin      string `json:"remote_bin"`
	ClientID       string `json:"client_id"`
	RemoteInstance string `json:"remote_instance,omitempty"`
}

// NamedHost pairs an alias with its HostConfig and role flags for display/JSON output.
type NamedHost struct {
	Alias     string `json:"alias"`
	Host      string `json:"host"`
	Port      int    `json:"port,omitempty"`
	RemoteBin string `json:"remote_bin"`
	IsPrimary bool   `json:"is_primary,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
}

// ValidatePort checks that port is either 0 (default SSH port) or within 1..65535.
func ValidatePort(port int) error {
	if port < 0 || port > 65535 {
		return fmt.Errorf("invalid SSH port %d (must be between 1 and 65535)", port)
	}
	return nil
}

// ValidateAlias checks that alias is a valid remote host alias and not a reserved keyword.
func ValidateAlias(alias string) error {
	a := strings.TrimSpace(alias)
	if !aliasRe.MatchString(a) {
		return fmt.Errorf("invalid remote alias %q (use letters, digits, '-' or '_')", alias)
	}
	if IsLocalKeyword(a) {
		return fmt.Errorf("remote alias %q is reserved for local execution", alias)
	}
	return nil
}

// IsLocalKeyword reports whether s explicitly selects local execution.
func IsLocalKeyword(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "local", "off", "none", "false":
		return true
	default:
		return false
	}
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

func normalizeConfig(cfg *Config) {
	if cfg == nil {
		return
	}
	if cfg.Hosts == nil {
		cfg.Hosts = make(map[string]HostConfig)
	}
	if legacy := stripSSHScheme(cfg.RemoteHost); legacy != "" {
		if _, exists := cfg.Hosts["default"]; !exists {
			cfg.Hosts["default"] = HostConfig{
				Host: legacy,
				Bin:  strings.TrimSpace(cfg.RemoteBin),
			}
		}
		cfg.RemoteHost = ""
		cfg.RemoteBin = ""
	}
	for alias, hc := range cfg.Hosts {
		cleanHost := stripSSHScheme(hc.Host)
		if cleanHost == "" {
			delete(cfg.Hosts, alias)
			continue
		}
		port := hc.Port
		if port < 0 || port > 65535 {
			port = 0
		}
		cfg.Hosts[alias] = HostConfig{
			Host: cleanHost,
			Port: port,
			Bin:  strings.TrimSpace(hc.Bin),
		}
	}
	if cfg.DefaultHost != "" {
		if _, ok := cfg.Hosts[cfg.DefaultHost]; !ok {
			cfg.DefaultHost = ""
		}
	}
	if cfg.PrimaryAlias != "" {
		if _, ok := cfg.Hosts[cfg.PrimaryAlias]; !ok {
			cfg.PrimaryAlias = ""
		}
	}
}

// LoadConfig reads Config from path. Missing files return an empty Config without error.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{Hosts: make(map[string]HostConfig)}, nil
		}
		return nil, fmt.Errorf("read remote config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse remote config %s: %w", path, err)
	}
	normalizeConfig(&cfg)
	return &cfg, nil
}

// SaveConfig atomically writes Config to path with 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	if cfg == nil {
		cfg = &Config{}
	}
	normalizeConfig(cfg)
	if len(cfg.Hosts) == 0 {
		cfg.Hosts = nil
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

// AddOrUpdateHost registers or updates a named remote host in cfg.
func (cfg *Config) AddOrUpdateHost(alias, sshHost, remoteBin string, makeDefault bool) error {
	return cfg.AddOrUpdateHostWithPort(alias, sshHost, remoteBin, 0, makeDefault)
}

// AddOrUpdateHostWithPort registers or updates a named remote host with an optional SSH port in cfg.
func (cfg *Config) AddOrUpdateHostWithPort(alias, sshHost, remoteBin string, port int, makeDefault bool) error {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		alias = "default"
	}
	if err := ValidateAlias(alias); err != nil {
		return err
	}
	if err := ValidatePort(port); err != nil {
		return err
	}
	host := stripSSHScheme(sshHost)
	if host == "" {
		return fmt.Errorf("remote SSH host must not be empty")
	}
	if cfg.Hosts == nil {
		cfg.Hosts = make(map[string]HostConfig)
	}
	cfg.Hosts[alias] = HostConfig{
		Host: host,
		Port: port,
		Bin:  strings.TrimSpace(remoteBin),
	}
	if makeDefault {
		cfg.DefaultHost = alias
	}
	normalizeConfig(cfg)
	return nil
}

// RemoveHost deletes an alias (or the sole configured alias when alias is empty) from cfg,
// returning the removed alias and HostConfig. When multiple hosts are configured and alias is
// empty, RemoveHost fails closed instead of implicitly deleting a primary host.
func (cfg *Config) RemoveHost(alias string) (string, HostConfig, error) {
	normalizeConfig(cfg)
	targetAlias := strings.TrimSpace(alias)
	if targetAlias == "" {
		if len(cfg.Hosts) == 0 {
			return "", HostConfig{}, nil
		}
		if len(cfg.Hosts) == 1 {
			for a := range cfg.Hosts {
				targetAlias = a
			}
		} else {
			return "", HostConfig{}, fmt.Errorf("multiple remote hosts configured (%s); specify which alias to remove", strings.Join(cfg.Aliases(), ", "))
		}
	}
	hc, ok := cfg.Hosts[targetAlias]
	if !ok {
		return "", HostConfig{}, fmt.Errorf("remote host alias %q not found", targetAlias)
	}
	delete(cfg.Hosts, targetAlias)
	if cfg.DefaultHost == targetAlias {
		cfg.DefaultHost = ""
	}
	if cfg.PrimaryAlias == targetAlias {
		cfg.PrimaryAlias = ""
	}
	normalizeConfig(cfg)
	return targetAlias, hc, nil
}

// Aliases returns sorted host aliases configured in cfg.
func (cfg *Config) Aliases() []string {
	if cfg == nil || len(cfg.Hosts) == 0 {
		return nil
	}
	out := make([]string, 0, len(cfg.Hosts))
	for a := range cfg.Hosts {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// ListHosts returns sorted NamedHost entries for display.
func (cfg *Config) ListHosts() []NamedHost {
	if cfg == nil {
		return nil
	}
	normalizeConfig(cfg)
	aliases := cfg.Aliases()
	out := make([]NamedHost, 0, len(aliases))
	for _, a := range aliases {
		hc := cfg.Hosts[a]
		out = append(out, NamedHost{
			Alias:     a,
			Host:      hc.Host,
			Port:      hc.Port,
			RemoteBin: ResolveHostBin(hc.Bin),
			IsDefault: cfg.DefaultHost == a,
		})
	}
	return out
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

// ResolveHostBin determines the overstand executable path on a remote host.
func ResolveHostBin(configuredBin string) string {
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_REMOTE_BIN")); env != "" {
		return env
	}
	if b := strings.TrimSpace(configuredBin); b != "" {
		return b
	}
	return "overstand"
}

// ResolveExplicitTarget resolves a target for explicit remote operations
// (`overstand remote <cmd> [-H <selector>]` or `overstand up --remote [selector]`).
func ResolveExplicitTarget(configPath, selector string) (*Target, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		clientID, _ = EnsureClientID(configPath)
	}

	sel := strings.TrimSpace(selector)
	if sel == "" {
		if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" && !IsLocalKeyword(env) {
			sel = env
		}
	}

	if sel != "" {
		if IsLocalKeyword(sel) {
			return nil, fmt.Errorf("%q selects local mode, not a remote host", sel)
		}
		if hc, ok := cfg.Hosts[sel]; ok {
			return &Target{
				Alias:     sel,
				Host:      hc.Host,
				Port:      hc.Port,
				RemoteBin: ResolveHostBin(hc.Bin),
				ClientID:  clientID,
			}, nil
		}
		return &Target{
			Host:      stripSSHScheme(sel),
			RemoteBin: ResolveHostBin(""),
			ClientID:  clientID,
		}, nil
	}

	// Pick explicit default host or sole configured host; otherwise fail closed.
	pick := ""
	if cfg.DefaultHost != "" {
		pick = cfg.DefaultHost
	} else if len(cfg.Hosts) == 1 {
		for a := range cfg.Hosts {
			pick = a
		}
	}
	if pick != "" {
		if hc, ok := cfg.Hosts[pick]; ok {
			return &Target{
				Alias:     pick,
				Host:      hc.Host,
				Port:      hc.Port,
				RemoteBin: ResolveHostBin(hc.Bin),
				ClientID:  clientID,
			}, nil
		}
	}

	if len(cfg.Hosts) == 0 {
		return nil, fmt.Errorf("no remote host configured (run `overstand remote add <alias> <user@host>` or `overstand remote set <user@host>`)")
	}
	return nil, fmt.Errorf("multiple remote hosts configured (%s); pass `-H <alias>` or run `overstand remote use <alias>`", strings.Join(cfg.Aliases(), ", "))
}

// ResolveEnvOrDefaultTarget returns a remote Target ONLY when:
//  1. OVERSTAND_HOST is explicitly set to a non-local value in the environment, OR
//  2. allowConfigDefault is true AND the user explicitly marked a host with `--default`.
//
// Otherwise it returns (nil, nil), keeping top-level CLI commands local by default.
func ResolveEnvOrDefaultTarget(configPath string, allowConfigDefault bool) (*Target, error) {
	if env := strings.TrimSpace(os.Getenv("OVERSTAND_HOST")); env != "" {
		if IsLocalKeyword(env) {
			return nil, nil
		}
		return ResolveExplicitTarget(configPath, env)
	}
	if !allowConfigDefault {
		return nil, nil
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	if cfg.DefaultHost == "" {
		return nil, nil
	}
	return ResolveExplicitTarget(configPath, cfg.DefaultHost)
}

func stripSSHScheme(s string) string {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(t), "ssh://") {
		return strings.TrimSpace(t[len("ssh://"):])
	}
	return t
}
