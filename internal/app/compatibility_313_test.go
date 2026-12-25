package app

import (
	"strings"
	"testing"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/panel"
)

func TestNativeTUICTrojanRelay(t *testing.T) {
	client := map[string]any{"email": "alice", "password": "relay-secret", "level": 0}
	for _, tc := range []struct {
		name, listen string
		clients      []any
		ok           bool
	}{
		{"local", "127.0.0.1", []any{client}, true},
		{"local IPv6", "[::1]", []any{client}, true},
		{"public", "0.0.0.0", []any{client}, false},
		{"empty", "127.0.0.1", nil, false},
		{"missing email", "127.0.0.1", []any{client, map[string]any{"password": "relay-secret"}}, false},
		{"blank password", "127.0.0.1", []any{map[string]any{"email": "alice", "password": " "}}, false},
		{"invalid email", "127.0.0.1", []any{map[string]any{"email": 1, "password": "relay-secret"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := map[string]any{
				"tag": "native", "protocol": "trojan", "listen": tc.listen,
				"settings": map[string]any{"clients": tc.clients}, "sniffing": validSniffing(true),
				"streamSettings": map[string]any{"network": "tcp"},
			}
			x := map[string]any{"inbounds": []any{relay}}
			check := inspectNativeTUIC([]panel.Inbound{{Enable: true, Protocol: "tuic", Tag: "native"}}, x)
			if check.OK != tc.ok || strings.Contains(check.Message, "relay-secret") || strings.Contains(check.Message, "alice") {
				t.Fatalf("unexpected diagnosis: %+v", check)
			}
			if tc.ok && (!isUserFacingInbound(relay) || directTCP(relay)) {
				t.Fatal("relay needs sniffing but cannot supply a direct source")
			}
		})
	}
}

func TestFinalMaskTrust(t *testing.T) {
	filter := map[string]any{"type": "filter"}
	proxy := map[string]any{"type": "proxy-protocol"}
	for _, tc := range []struct {
		name, key string
		mask      any
		eligible  bool
	}{
		{"filter", "finalmask", map[string]any{"tcp": []any{filter}}, true},
		{"UDP only", "finalmask", map[string]any{"udp": []any{map[string]any{"type": "turn"}}}, true},
		{"default", "finalmask", map[string]any{"tcp": []any{filter, proxy}}, false},
		{"v1", "finalmask", map[string]any{"tcp": []any{map[string]any{"type": "proxy-protocol", "settings": map[string]any{"version": 1}}}}, false},
		{"v2", "finalMask", map[string]any{"TCP": []any{map[string]any{"type": "PROXY-PROTOCOL", "settings": map[string]any{"version": 2}}}}, false},
		{"unknown", "finalmask", map[string]any{"tcp": []any{map[string]any{"type": "unknown"}}}, false},
		{"conflicting types", "finalmask", map[string]any{"tcp": []any{map[string]any{"type": "filter", "Type": "proxy-protocol"}}}, false},
		{"bad mask", "finalmask", true, false},
		{"bad array", "finalmask", map[string]any{"tcp": proxy}, false},
		{"bad type", "finalmask", map[string]any{"tcp": []any{map[string]any{}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Firewall.TrustedInbounds = []string{"one"}
			x := compatibilityConfig()
			x["inbounds"] = []any{map[string]any{"tag": "one", "protocol": "vless", "streamSettings": map[string]any{"network": "raw", tc.key: tc.mask}}}
			if directSources(cfg, x)["one"] != tc.eligible || sourceChecks(cfg, x)[0].OK != tc.eligible {
				t.Fatalf("wrong IP eligibility for %s", tc.name)
			}
		})
	}
}

func TestMergedRoutingPriority(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		earlier, block       map[string]any
		torrentOK, blockedOK bool
	}{
		{"shared bypass", map[string]any{"ip": []any{"geoip:cn", "geoip:private"}, "outboundTag": "direct"}, map[string]any{"ip": []any{"geoip:private"}}, true, false},
		{"shared domain alias", map[string]any{"domains": []any{"domain:example.org"}, "balancerTag": "pool"}, map[string]any{"domain": []any{"domain:example.org"}}, true, false},
		{"shared port", map[string]any{"port": "25, 445", "outboundTag": "direct"}, map[string]any{"port": "445,3389", "network": "tcp"}, true, false},
		{"shared catch-all", map[string]any{"network": "tcp,udp", "balancerTag": "pool"}, map[string]any{"ip": []any{"geoip:private"}}, false, false},
		{"network list", map[string]any{"network": []any{"udp", "tcp"}, "outboundTag": "direct"}, map[string]any{"port": "25"}, false, false},
		{"mixed protocols", map[string]any{"protocol": "http,bittorrent", "outboundTag": "direct"}, map[string]any{"port": "25"}, false, true},
		{"OS-limited BT", map[string]any{"protocol": []any{"bittorrent"}, "localOS": []any{"darwin"}, "outboundTag": "TORRENT"}, map[string]any{"port": "25"}, false, true},
		{"OS-limited fallback", map[string]any{"localOS": []any{"darwin"}, "port": "1-65535", "outboundTag": "direct"}, map[string]any{"port": "25"}, true, true},
		{"local only", map[string]any{"localPort": "80", "port": "1-65535", "outboundTag": "direct"}, map[string]any{"domains": []any{"domain:example.org"}}, true, true},
		{"unrelated", map[string]any{"ip": []any{"geoip:cn"}, "outboundTag": "direct"}, map[string]any{"ip": []any{"geoip:private"}}, true, true},
		{"already blocked", map[string]any{"ip": []any{"geoip:private"}, "outboundTag": "blocked"}, map[string]any{"ip": []any{"geoip:private"}}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := compatibilityConfig()
			routing := x["routing"].(map[string]any)
			rules := list(routing["rules"])
			tc.block["outboundTag"] = "blocked"
			routing["rules"] = []any{rules[0], tc.earlier, rules[1], tc.block}
			checks := inspectXrayConfig(x, config.Default())
			for name, ok := range map[string]bool{"routing TORRENT": tc.torrentOK, "routing blocked": tc.blockedOK} {
				if c := findCheck(t, checks, name); c.OK != ok {
					t.Errorf("%s: %+v", tc.name, c)
				}
			}
		})
	}
}

func TestConstrainedTorrentRouting(t *testing.T) {
	for _, key := range []string{"domains", "localIP", "localPort", "sourceIP", "vlessRoute", "process"} {
		x := compatibilityConfig()
		rules := list(x["routing"].(map[string]any)["rules"])
		rules[1].(map[string]any)[key] = "1"
		if ok, _ := hasFirstProtocolRoutingOutbound(x, "TORRENT", "bittorrent"); ok {
			t.Errorf("%s constraint ignored", key)
		}
	}
}

func TestMissingLocalInboundAfterMove(t *testing.T) {
	node := 3
	inbounds := []panel.Inbound{{Enable: true, Protocol: "vless", Tag: "moved", NodeID: &node}}
	check := func() Check { return inspectRecentAccessLog(config.Default(), inbounds, compatibilityConfig()) }
	if c := check(); !c.OK {
		t.Fatal(c)
	}
	inbounds[0].NodeID, inbounds[0].Enable = nil, false
	if c := check(); !c.OK {
		t.Fatal(c)
	}
	inbounds[0].Enable = true
	if c := check(); c.OK || !strings.Contains(c.Message, "moved") {
		t.Fatal(c)
	}
}

func TestMergedRoutingAfterFirstBlock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before map[string]any
		port   string
		ok     bool
	}{
		{"first target wins", map[string]any{"port": "25", "outboundTag": "direct"}, "25", true},
		{"later port shadowed", map[string]any{"port": "445", "outboundTag": "direct"}, "445", false},
		{"later catch-all", map[string]any{"port": "1-65535", "balancerTag": "pool"}, "445", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := []any{map[string]any{"port": "25", "outboundTag": "blocked"}, tc.before, map[string]any{"port": tc.port, "outboundTag": "blocked"}}
			x := map[string]any{"routing": map[string]any{"rules": rules}}
			if ok, reason := hasHighRiskRoutingOutbound(x, "blocked"); ok != tc.ok {
				t.Fatal(reason)
			}
		})
	}
}
