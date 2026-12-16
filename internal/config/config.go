package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/detector"
	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigPath = "/etc/3x-abuse-guard/config.yaml"
	DefaultStatePath  = "/var/lib/3x-abuse-guard/state.db"
	DefaultLogDir     = "/var/log/3x-abuse-guard"
)

type Config struct {
	Panel     PanelConfig     `yaml:"panel"`
	Xray      XrayConfig      `yaml:"xray"`
	Detectors DetectorsConfig `yaml:"detectors"`
	Firewall  FirewallConfig  `yaml:"firewall"`
	Policy    PolicyConfig    `yaml:"policy"`
	Notify    NotifyConfig    `yaml:"notify"`
	State     StateConfig     `yaml:"state"`
	// Old installer templates included logging.dir. The daemon uses journald.
	LegacyLogging struct {
		Dir string `yaml:"dir"`
	} `yaml:"logging,omitempty"`
}

type PanelConfig struct {
	BaseURL            string `yaml:"base_url"`
	AuthMode           string `yaml:"auth_mode"`
	TokenEnv           string `yaml:"token_env"`
	UsernameEnv        string `yaml:"username_env"`
	PasswordEnv        string `yaml:"password_env"`
	TwoFactorCodeEnv   string `yaml:"two_factor_code_env"`
	TimeoutSeconds     int    `yaml:"timeout_seconds"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	LegacyRestartXray  bool   `yaml:"restart_xray,omitempty"` // Accepted for upgrades only. Guard never restarts Xray.
}

type XrayConfig struct {
	PanelAccessLog string `yaml:"panel_access_log,omitempty"`
	AccessLog      string `yaml:"access_log"`
	TorrentTag     string `yaml:"torrent_tag"`
	BlockedTag     string `yaml:"blocked_tag"`
}

type DetectorsConfig = detector.Config

type FirewallConfig struct {
	TrustedInbounds []string `yaml:"trusted_inbounds"`
	Backend         string   `yaml:"backend"`
	Chain           string   `yaml:"chain"`
	BlockMinutes    int      `yaml:"block_minutes"`
	BypassIPs       []string `yaml:"bypass_ips"`
}

type PolicyConfig struct {
	Mode                      string                         `yaml:"mode"`
	WindowMinutes             int                            `yaml:"window_minutes"`
	TorrentIPBlockOnFirstHit  bool                           `yaml:"torrent_ip_block_on_first_hit"`
	TorrentDisableClientAfter *int                           `yaml:"torrent_disable_client_after,omitempty"`
	BlockedDisableClientAfter *int                           `yaml:"blocked_disable_client_after,omitempty"`
	BlockedNotifyAfter        *int                           `yaml:"blocked_notify_after,omitempty"`
	Profiles                  map[string]PolicyProfileConfig `yaml:"profiles,omitempty"`
	Assignments               PolicyAssignmentsConfig        `yaml:"assignments,omitempty"`
}

type PolicyProfileConfig struct {
	NotifyScore        int `yaml:"notify_score"`
	BlockIPScore       int `yaml:"block_ip_score"`
	DisableClientScore int `yaml:"disable_client_score"`
}

type PolicyAssignmentsConfig struct {
	Emails   map[string]string `yaml:"emails,omitempty"`
	Inbounds map[string]string `yaml:"inbounds,omitempty"`
	Traffic  map[string]string `yaml:"traffic,omitempty"`
}

type NotifyConfig struct {
	WebhookURL          string `yaml:"webhook_url"`
	TelegramBotTokenEnv string `yaml:"telegram_bot_token_env"`
	TelegramChatIDEnv   string `yaml:"telegram_chat_id_env"`
}

type StateConfig struct {
	Path               string `yaml:"path"`
	EventRetentionDays int    `yaml:"event_retention_days"`
}

func Default() Config {
	return Config{
		Panel: PanelConfig{
			BaseURL:            "http://127.0.0.1:2053/",
			AuthMode:           "auto",
			TokenEnv:           "THREEX_ABUSE_GUARD_TOKEN",
			UsernameEnv:        "THREEX_ABUSE_GUARD_USERNAME",
			PasswordEnv:        "THREEX_ABUSE_GUARD_PASSWORD",
			TwoFactorCodeEnv:   "THREEX_ABUSE_GUARD_2FA_CODE",
			TimeoutSeconds:     10,
			InsecureSkipVerify: false,
		},
		Xray: XrayConfig{
			AccessLog:  "/var/log/x-ui/access.log",
			TorrentTag: "TORRENT",
			BlockedTag: "blocked",
		},
		Detectors: detector.DefaultConfig(),
		Firewall: FirewallConfig{
			Backend:      "iptables",
			Chain:        "THREEX_ABUSE_GUARD",
			BlockMinutes: 1440,
			BypassIPs:    []string{"127.0.0.1", "::1"},
		},
		Policy: PolicyConfig{
			Mode:                     "balanced",
			WindowMinutes:            60,
			TorrentIPBlockOnFirstHit: true,
			Profiles: map[string]PolicyProfileConfig{
				"default": {
					NotifyScore:        50,
					BlockIPScore:       80,
					DisableClientScore: 200,
				},
				"strict": {
					NotifyScore:        30,
					BlockIPScore:       60,
					DisableClientScore: 100,
				},
				"observe": {
					NotifyScore:        50,
					BlockIPScore:       0,
					DisableClientScore: 0,
				},
				"blocked_watch": {
					NotifyScore:        50,
					BlockIPScore:       0,
					DisableClientScore: 0,
				},
				"heuristic": {
					NotifyScore:        80,
					BlockIPScore:       0,
					DisableClientScore: 0,
				},
			},
			Assignments: PolicyAssignmentsConfig{
				Emails:   map[string]string{},
				Inbounds: map[string]string{},
				Traffic: map[string]string{
					"blocked":         "blocked_watch",
					"port_scan":       "heuristic",
					"connection_rate": "heuristic",
				},
			},
		},
		Notify: NotifyConfig{
			TelegramBotTokenEnv: "THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN",
			TelegramChatIDEnv:   "THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID",
		},
		State: StateConfig{
			Path:               DefaultStatePath,
			EventRetentionDays: 30,
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultConfigPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil && err != io.EOF {
		return cfg, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return cfg, err
		}
		return cfg, errors.New("unexpected second YAML document")
	}
	// Map values are replaced during YAML decoding, so restore only omitted fields
	// of the built-in profiles. A new profile retains zero values for omissions.
	var overrides struct {
		Policy struct {
			Profiles map[string]struct {
				NotifyScore        *int `yaml:"notify_score"`
				BlockIPScore       *int `yaml:"block_ip_score"`
				DisableClientScore *int `yaml:"disable_client_score"`
			} `yaml:"profiles"`
		} `yaml:"policy"`
	}
	if err := yaml.Unmarshal(data, &overrides); err != nil {
		return cfg, err
	}
	defaults := Default().Policy.Profiles
	for name, fields := range overrides.Policy.Profiles {
		profile := cfg.Policy.Profiles[name]
		if base, ok := defaults[name]; ok {
			if fields.NotifyScore == nil {
				profile.NotifyScore = base.NotifyScore
			}
			if fields.BlockIPScore == nil {
				profile.BlockIPScore = base.BlockIPScore
			}
			if fields.DisableClientScore == nil {
				profile.DisableClientScore = base.DisableClientScore
			}
			cfg.Policy.Profiles[name] = profile
		}
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.Policy.Profiles == nil {
		return errors.New("policy.profiles cannot be null")
	}
	if _, ok := c.Policy.Profiles["default"]; !ok {
		return errors.New("policy.profiles.default is required")
	}
	for _, item := range []struct {
		name    string
		value   int
		enabled bool
	}{
		{"torrent.score", c.Detectors.Torrent.Score, c.Detectors.Torrent.Enabled},
		{"blocked.score", c.Detectors.Blocked.Score, c.Detectors.Blocked.Enabled},
		{"port_scan.window_minutes", c.Detectors.PortScan.WindowMinutes, c.Detectors.PortScan.Enabled},
		{"port_scan.distinct_ports", c.Detectors.PortScan.DistinctPorts, c.Detectors.PortScan.Enabled},
		{"port_scan.score", c.Detectors.PortScan.Score, c.Detectors.PortScan.Enabled},
		{"port_scan.cooldown_minutes", c.Detectors.PortScan.CooldownMinutes, c.Detectors.PortScan.Enabled},
		{"connection_rate.window_minutes", c.Detectors.ConnectionRate.WindowMinutes, c.Detectors.ConnectionRate.Enabled},
		{"connection_rate.max_connections", c.Detectors.ConnectionRate.MaxConnections, c.Detectors.ConnectionRate.Enabled},
		{"connection_rate.score", c.Detectors.ConnectionRate.Score, c.Detectors.ConnectionRate.Enabled},
		{"connection_rate.cooldown_minutes", c.Detectors.ConnectionRate.CooldownMinutes, c.Detectors.ConnectionRate.Enabled},
	} {
		if item.value < 0 || (item.enabled && item.value == 0) {
			return fmt.Errorf("detectors.%s must be positive when enabled and never negative", item.name)
		}
	}
	if c.Panel.BaseURL == "" {
		return errors.New("panel.base_url is required")
	}
	panelURL, err := url.ParseRequestURI(c.Panel.BaseURL)
	if err != nil {
		return fmt.Errorf("panel.base_url is invalid: %w", err)
	}
	if (panelURL.Scheme != "http" && panelURL.Scheme != "https") || panelURL.Host == "" {
		return errors.New("panel.base_url must be an http or https URL with a host")
	}
	switch c.Panel.AuthMode {
	case "", "auto", "token", "login":
	default:
		return errors.New("panel.auth_mode must be auto, token, or login")
	}
	if c.Panel.AuthMode != "login" && c.Panel.TokenEnv == "" {
		return errors.New("panel.token_env is required")
	}
	if c.Panel.AuthMode != "token" && c.Panel.UsernameEnv == "" {
		return errors.New("panel.username_env is required")
	}
	if c.Panel.AuthMode != "token" && c.Panel.PasswordEnv == "" {
		return errors.New("panel.password_env is required")
	}
	if c.Panel.TimeoutSeconds <= 0 {
		return errors.New("panel.timeout_seconds must be positive")
	}
	if c.Xray.AccessLog == "" {
		return errors.New("xray.access_log is required")
	}
	if c.Xray.TorrentTag == "" {
		return errors.New("xray.torrent_tag is required")
	}
	if c.Xray.BlockedTag == "" {
		return errors.New("xray.blocked_tag is required")
	}
	if c.Xray.TorrentTag == c.Xray.BlockedTag {
		return errors.New("xray.torrent_tag and xray.blocked_tag must be different")
	}
	switch c.Firewall.Backend {
	case "iptables", "nft", "noop":
	default:
		return fmt.Errorf("firewall.backend must be iptables, nft, or noop")
	}
	if c.Firewall.Chain == "" {
		return errors.New("firewall.chain is required")
	}
	if c.Firewall.BlockMinutes <= 0 {
		return errors.New("firewall.block_minutes must be positive")
	}
	for _, tag := range c.Firewall.TrustedInbounds {
		if tag == "" || tag == "api" {
			return errors.New("firewall.trusted_inbounds requires explicit user inbound tags")
		}
	}
	for _, item := range c.Firewall.BypassIPs {
		if net.ParseIP(item) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(item); err != nil {
			return fmt.Errorf("firewall.bypass_ips contains invalid IP or CIDR %q", item)
		}
	}
	if c.Policy.Mode == "" {
		c.Policy.Mode = "balanced"
	}
	if c.Policy.Mode != "balanced" && c.Policy.Mode != "strict" && c.Policy.Mode != "observe" {
		return errors.New("policy.mode must be balanced, strict, or observe")
	}
	if c.Policy.WindowMinutes <= 0 {
		return errors.New("policy.window_minutes must be positive")
	}
	for name, threshold := range map[string]*int{
		"torrent_disable_client_after": c.Policy.TorrentDisableClientAfter,
		"blocked_disable_client_after": c.Policy.BlockedDisableClientAfter,
		"blocked_notify_after":         c.Policy.BlockedNotifyAfter,
	} {
		if threshold != nil && *threshold < 0 {
			return fmt.Errorf("policy.%s must not be negative", name)
		}
	}
	for name, profile := range c.Policy.Profiles {
		if profile.NotifyScore < 0 || profile.BlockIPScore < 0 || profile.DisableClientScore < 0 {
			return fmt.Errorf("policy.profiles.%s scores must not be negative", name)
		}
	}
	if profile := c.Policy.Profiles["observe"]; profile.BlockIPScore > 0 || profile.DisableClientScore > 0 {
		return errors.New("policy.profiles.observe cannot block IPs or disable clients")
	}
	for assignmentType, assignments := range map[string]map[string]string{
		"emails":   c.Policy.Assignments.Emails,
		"inbounds": c.Policy.Assignments.Inbounds,
		"traffic":  c.Policy.Assignments.Traffic,
	} {
		for key, profile := range assignments {
			if assignmentType == "traffic" {
				switch key {
				case "torrent", "blocked", "port_scan", "connection_rate":
				default:
					return fmt.Errorf("policy.assignments.traffic contains unknown key %q", key)
				}
			}
			if _, ok := c.Policy.Profiles[profile]; !ok {
				return fmt.Errorf("policy.assignments.%s.%s references unknown profile %q", assignmentType, key, profile)
			}
		}
	}
	if c.State.Path == "" {
		return errors.New("state.path is required")
	}
	if c.State.EventRetentionDays < 0 {
		return errors.New("state.event_retention_days must not be negative")
	}
	return nil
}

func (c Config) PanelTimeout() time.Duration {
	return time.Duration(c.Panel.TimeoutSeconds) * time.Second
}

func (c Config) PolicyWindow() time.Duration {
	return time.Duration(c.Policy.WindowMinutes) * time.Minute
}

func (c Config) BlockDuration() time.Duration {
	return time.Duration(c.Firewall.BlockMinutes) * time.Minute
}

func ExampleYAML() []byte {
	cfg := Default()
	out, _ := yaml.Marshal(cfg)
	return out
}
