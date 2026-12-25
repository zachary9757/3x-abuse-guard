package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstallWritesFiles(t *testing.T) {
	root := t.TempDir()
	if err := Install(root, "/usr/local/bin/3x-abuse-guard"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/etc/3x-abuse-guard/config.yaml",
		"/etc/3x-abuse-guard/env",
		"/etc/systemd/system/3x-abuse-guard.service",
		"/var/lib/3x-abuse-guard",
		"/var/log/3x-abuse-guard",
	} {
		if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(path, "/"))); err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "etc/3x-abuse-guard/config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	configYAML := string(data)
	for _, want := range []string{
		"blocked_watch:",
		"heuristic:",
		"block_ip_score: 0",
		"blocked: blocked_watch",
		"port_scan: heuristic",
		"connection_rate: heuristic",
		"distinct_ports: 50",
		"max_connections: 1500",
	} {
		if !strings.Contains(configYAML, want) {
			t.Fatalf("config missing %q:\n%s", want, configYAML)
		}
	}
	envData, err := os.ReadFile(filepath.Join(root, "etc/3x-abuse-guard/env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN=",
		"THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID=",
	} {
		if !strings.Contains(string(envData), want) {
			t.Fatalf("env missing %q:\n%s", want, envData)
		}
	}
	serviceData, err := os.ReadFile(filepath.Join(root, "etc/systemd/system/3x-abuse-guard.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NoNewPrivileges=true", "PrivateTmp=true", "ProtectHome=true", "UMask=0077", "Environment=TZ=:/etc/localtime", "EnvironmentFile=-/etc/3x-abuse-guard/env"} {
		if !strings.Contains(string(serviceData), want) {
			t.Fatalf("service missing %q:\n%s", want, serviceData)
		}
	}
}

func TestInstallLogTimezone(t *testing.T) {
	t.Setenv("TZ", "UTC")
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, env string
		shift     time.Duration
		wantErr   bool
	}{
		{"UTC writer", "TZ=UTC", 0, false},
		{"Shanghai writer", "TZ='Asia/Shanghai'", 8 * time.Hour, false},
		{"stale UTC override", "TZ=UTC", 8 * time.Hour, true},
		{"UTC writer on Shanghai", "TZ=\"Asia/Shanghai\"", 0, true},
		{"half hour", "TZ=UTC", -30 * time.Minute, true},
		{"empty", "TZ=", 0, true},
		{"invalid", "TZ=Missing/Zone", 0, true},
		{"directory", "TZ=:/usr/share/zoneinfo/", 0, true},
		{"legacy path", "TZ=:/usr/share/zoneinfo/Asia/Shanghai", 8 * time.Hour, false},
		{"export not shared by systemd", "export TZ=UTC", 0, true},
		{"duplicate", "TZ=UTC\nTZ=UTC", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "etc/3x-abuse-guard")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			env := "TOKEN='secret'\n" + tc.env + "\n"
			line := now.Add(tc.shift).Format("2006/01/02 15:04:05.000000") + " from 192.0.2.1:1234 accepted tcp:example.com:443 [in >> direct] email: private\n"
			for name, body := range map[string]string{
				filepath.Join(dir, "env"):         env,
				filepath.Join(dir, "config.yaml"): "xray:\n  access_log: /custom.log\n",
				filepath.Join(root, "custom.log"): line,
			} {
				if err := os.WriteFile(name, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := Install(root, "")
			if (err != nil) != tc.wantErr {
				t.Fatalf("install error = %v, want failure = %t", err, tc.wantErr)
			}
			if err != nil && (!strings.Contains(err.Error(), "TZ") || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "secret")) {
				t.Fatalf("unsafe or unclear error: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(dir, "env")); err != nil || string(data) != env {
				t.Fatal("install changed existing environment")
			}
		})
	}
}
