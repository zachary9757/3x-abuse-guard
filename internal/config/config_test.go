package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, data string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoadExamples(t *testing.T) {
	for _, source := range []struct {
		name string
		data func(*testing.T) string
	}{
		{"generated", func(*testing.T) string { return string(ExampleYAML()) }},
		{"file", func(t *testing.T) string {
			data, err := os.ReadFile("../../config.example.yaml")
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}},
	} {
		t.Run(source.name, func(t *testing.T) {
			if _, err := loadYAML(t, source.data(t)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLoadRejectsInvalidYAML(t *testing.T) {
	for _, tt := range []struct{ name, data, want string }{
		{"typo", "panel:\n  timeout_second: 10\n", "timeout_second"},
		{"second document", "panel: {}\n---\nfirewall: {}\n", "second"},
		{"traffic key", "policy:\n  assignments:\n    traffic:\n      port_scn: default\n", "port_scn"},
		{"negative detector", "detectors:\n  port_scan:\n    cooldown_minutes: -1\n", "cooldown_minutes"},
		{"zero enabled threshold", "detectors:\n  connection_rate:\n    max_connections: 0\n", "max_connections"},
		{"observe block", "policy:\n  profiles:\n    observe:\n      block_ip_score: 1\n", "observe"},
		{"observe disable", "policy:\n  profiles:\n    observe:\n      disable_client_score: 1\n", "observe"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadYAML(t, tt.data)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadProfileInheritance(t *testing.T) {
	cfg, err := loadYAML(t, "policy:\n  profiles:\n    default:\n      notify_score: 0\n    new:\n      notify_score: 7\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Policy.Profiles["default"]; got != (PolicyProfileConfig{0, 80, 200}) {
		t.Fatalf("default = %+v", got)
	}
	if got := cfg.Policy.Profiles["new"]; got != (PolicyProfileConfig{7, 0, 0}) {
		t.Fatalf("new = %+v", got)
	}
}

func TestLoadEmptyKeepsDefaults(t *testing.T) {
	cfg, err := loadYAML(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.Profiles["default"] != Default().Policy.Profiles["default"] {
		t.Fatalf("default profile = %+v", cfg.Policy.Profiles["default"])
	}
}

func TestLoadLegacyInstallerKeys(t *testing.T) {
	cfg, err := loadYAML(t, "panel:\n  restart_xray: false\nlogging:\n  dir: /var/log/3x-abuse-guard\n")
	if err != nil || cfg.Panel.BaseURL != Default().Panel.BaseURL || cfg.Policy.Mode != "balanced" {
		t.Fatalf("legacy installer configuration: %v", err)
	}
	if _, err := loadYAML(t, "logging:\n  dire: /tmp\n"); err == nil {
		t.Fatal("unknown legacy key accepted")
	}
}

func TestLoadLegacyHitCounts(t *testing.T) {
	_, err := loadYAML(t, "policy:\n  torrent_disable_client_after: 0\n  blocked_disable_client_after: 1\n  blocked_notify_after: 2\n")
	if err != nil {
		t.Fatal(err)
	}
}

func TestExampleYAMLIncludesTelegramNotifyEnv(t *testing.T) {
	yaml := string(ExampleYAML())
	for _, want := range []string{
		`telegram_bot_token_env: THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN`,
		`telegram_chat_id_env: THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID`,
		`distinct_ports: 50`,
		`max_connections: 1500`,
		`blocked_watch:`,
		`heuristic:`,
		`notify_score: 80`,
		`block_ip_score: 0`,
		`blocked: blocked_watch`,
		`port_scan: heuristic`,
		`connection_rate: heuristic`,
		`event_retention_days: 30`,
	} {
		if !strings.Contains(yaml, want) {
			t.Fatalf("example yaml missing %q:\n%s", want, yaml)
		}
	}
	for _, legacy := range []string{"torrent_disable_client_after", "blocked_disable_client_after", "blocked_notify_after", "restart_xray", "logging:"} {
		if strings.Contains(yaml, legacy) {
			t.Fatalf("example yaml still contains deprecated field %q:\n%s", legacy, yaml)
		}
	}
}

func TestValidateRejectsUnsafeConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{
			name: "panel url without scheme",
			change: func(cfg *Config) {
				cfg.Panel.BaseURL = "127.0.0.1:2053"
			},
			want: "panel.base_url",
		},
		{
			name: "same outbound tags",
			change: func(cfg *Config) {
				cfg.Xray.BlockedTag = cfg.Xray.TorrentTag
			},
			want: "must be different",
		},
		{
			name: "invalid bypass",
			change: func(cfg *Config) {
				cfg.Firewall.BypassIPs = []string{"not-an-ip"}
			},
			want: "invalid IP or CIDR",
		},
		{
			name: "unknown assigned profile",
			change: func(cfg *Config) {
				cfg.Policy.Assignments.Traffic["torrent"] = "missing"
			},
			want: "unknown profile",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			tt.change(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestValidateAppliesDefaultPolicyMode(t *testing.T) {
	cfg := Default()
	cfg.Policy.Mode = ""

	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.Mode != "balanced" {
		t.Fatalf("policy mode = %q", cfg.Policy.Mode)
	}
}
