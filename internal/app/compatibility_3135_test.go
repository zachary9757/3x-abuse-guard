package app

import (
	"strings"
	"testing"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
)

func TestGuardOutboundSwitches(t *testing.T) {
	direct := map[string]any{"tag": "direct", "protocol": "freedom"}
	torrent := map[string]any{"tag": "TORRENT", "protocol": "blackhole"}
	blocked := map[string]any{"tag": "blocked", "protocol": "block"}
	for _, tc := range []struct {
		name, tag string
		outbounds []any
		wantOK    bool
		message   string
	}{
		{"alias", "blocked", []any{direct, torrent, blocked}, true, ""},
		{"pruned", "TORRENT", []any{direct, blocked}, false, "enabled"},
		{"disabled", "blocked", []any{direct, map[string]any{"tag": "blocked", "protocol": "blackhole", "enabled": false}}, false, "enabled"},
		{"promoted torrent", "TORRENT", []any{torrent, blocked}, false, "default"},
		{"promoted blocked", "blocked", []any{map[string]any{"tag": "direct", "protocol": "freedom", "enabled": false}, blocked, torrent}, false, "default"},
		{"wrong protocol", "TORRENT", []any{direct, map[string]any{"tag": "TORRENT", "protocol": "direct"}}, false, "blackhole"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := compatibilityConfig()
			x["outbounds"] = tc.outbounds
			c := findCheck(t, inspectXrayConfig(x, config.Default()), "outbound "+tc.tag)
			if c.OK != tc.wantOK || !strings.Contains(c.Message, tc.message) {
				t.Fatal(c)
			}
		})
	}
}

func TestTorrentTagReservedForBittorrent(t *testing.T) {
	x := compatibilityConfig()
	routing := x["routing"].(map[string]any)
	rules := list(routing["rules"])
	for _, rule := range []any{map[string]any{"port": "80", "outboundTag": "TORRENT"}, map[string]any{"protocol": []any{"http", "bittorrent"}, "outboundTag": "TORRENT"}} {
		for _, ordered := range [][]any{append([]any{rule}, rules...), append(rules, rule)} {
			routing["rules"] = ordered
			if c := findCheck(t, inspectXrayConfig(x, config.Default()), "routing TORRENT"); c.OK {
				t.Errorf("shared tag accepted: %v", ordered)
			}
		}
	}
}

func TestProxyAccountAliases(t *testing.T) {
	users := []any{map[string]any{"user": "alice", "pass": "secret"}}
	for _, tc := range []struct {
		name, protocol, listen string
		accounts, alias        any
		identified             bool
	}{
		{"missing", "mixed", "0.0.0.0", nil, nil, false},
		{"empty overrides users", "mixed", "127.0.0.1", []any{}, users, false},
		{"HTTP empty overrides users", "http", "0.0.0.0", []any{}, users, false},
		{"missing username", "socks", "127.0.0.1", []any{map[string]any{"pass": "secret"}}, nil, false},
		{"missing password", "mixed", "127.0.0.1", []any{map[string]any{"user": "alice"}}, nil, false},
		{"empty password", "socks", "127.0.0.1", nil, []any{map[string]any{"user": "alice", "pass": ""}}, false},
		{"blank password", "http", "0.0.0.0", []any{map[string]any{"user": "alice", "pass": " "}}, nil, false},
		{"users alias", "mixed", "127.0.0.1", nil, users, true},
		{"accounts win", "socks", "127.0.0.1", users, []any{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := compatibilityConfig()
			settings := map[string]any{"accounts": tc.accounts, "users": tc.alias}
			if tc.protocol != "http" {
				settings["auth"] = "password"
			}
			in := map[string]any{"tag": "proxy", "listen": tc.listen, "protocol": tc.protocol, "settings": settings, "sniffing": validSniffing(true)}
			x["inbounds"] = append(list(x["inbounds"]), in)
			if tc.identified && !isUserFacingInbound(in) {
				t.Fatal("authenticated relay ignored")
			}
			rejected := false
			for _, c := range inspectXrayConfig(x, config.Default()) {
				if !c.OK && c.Name == "proxy accounts" && strings.Contains(c.Message, "proxy") {
					rejected = true
				}
				if strings.Contains(c.Message, "secret") || strings.Contains(c.Message, "alice") {
					t.Fatal("credential exposed")
				}
			}
			if rejected == tc.identified {
				t.Fatalf("rejected=%v", rejected)
			}
		})
	}
}

func TestTrustedTransportAliases(t *testing.T) {
	for _, tc := range []struct {
		key     string
		value   any
		allowed bool
	}{
		{"method", "grpc", false}, {"Method", "ws", false}, {"Network", "ws", false}, {"method", "raw", true},
		{"rawSettings", map[string]any{"acceptProxyProtocol": true}, false},
	} {
		in := map[string]any{"protocol": "vless", "streamSettings": map[string]any{"network": "tcp", tc.key: tc.value}}
		if directTCP(in) != tc.allowed {
			t.Errorf("unexpected trust for %v", in)
		}
	}
}

func TestProxyAuthModes(t *testing.T) {
	for _, tc := range []struct {
		protocol, auth string
		reject         bool
	}{
		{"mixed", "PASSWORD", true},
		{"socks", "noauth", false},
		{"http", "", false},
	} {
		x := compatibilityConfig()
		in := map[string]any{"protocol": tc.protocol, "tag": "proxy", "settings": map[string]any{"auth": tc.auth}, "sniffing": validSniffing(true)}
		x["inbounds"] = append(list(x["inbounds"]), in)
		rejected := false
		for _, check := range inspectXrayConfig(x, config.Default()) {
			if check.Name == "proxy accounts" && !check.OK {
				rejected = true
			}
		}
		if rejected != tc.reject {
			t.Errorf("unexpected result for %+v", tc)
		}
	}
}
