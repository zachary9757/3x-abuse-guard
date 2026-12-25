package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/panel"
)

func TestSourceRequiresDirectTrustedInbound(t *testing.T) {
	for _, tt := range []struct {
		protocol, network, ss string
		proxy, eligible       bool
	}{
		{"vless", "tcp", "", false, true}, {"vmess", "raw", "", false, true}, {"trojan", "tcp", "", false, true},
		{"vless", "kcp", "", false, false}, {"vless", "tcp", "", true, false}, {"vless", "ws", "", false, false},
		{"shadowsocks", "tcp", "tcp,udp", false, false}, {"shadowsocks", "tcp", "tcp", false, true},
		{"socks", "tcp", "", false, false}, {"wireguard", "tcp", "", false, false}, {"masque", "tcp", "", false, false},
	} {
		c := config.Default()
		x := compatibilityConfig()
		in := map[string]any{"tag": "one", "protocol": tt.protocol, "settings": map[string]any{"network": tt.ss}, "streamSettings": map[string]any{"network": tt.network, "sockopt": map[string]any{"acceptProxyProtocol": tt.proxy}}}
		x["inbounds"] = []any{in}
		if directSources(c, x)["one"] {
			t.Fatal("unconfirmed topology")
		}
		c.Firewall.TrustedInbounds = []string{"one"}
		a := App{sources: directSources(c, x)}
		ev := logwatch.Event{Inbound: "one", Network: "udp", SourceNetwork: "tcp"}
		a.markSource(&ev)
		if ev.UntrustedSource == tt.eligible {
			t.Errorf("%+v", tt)
		}
		ev.Network, ev.SourceNetwork = "tcp", "udp"
		a.markSource(&ev)
		if !ev.UntrustedSource {
			t.Error("UDP source trusted")
		}
		in["listen"] = "127.0.0.1"
		if directSources(c, x)["one"] {
			t.Error("trusted loopback")
		}
	}
}

func TestRefreshFailsClosedAndUsesMountedPath(t *testing.T) {
	c := config.Default()
	c.State.Path = filepath.Join(t.TempDir(), "events.db")
	c.Firewall.TrustedInbounds = []string{"direct"}
	c.Xray.PanelAccessLog = "/container/access.log"
	t.Setenv(c.Panel.TokenEnv, "fixture")
	var heldBack atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel/api/server/getConfigJson":
			w.Write([]byte(`{"success":true,"obj":{"log":{"access":"/container/access.log"},"inbounds":[{"tag":"direct","protocol":"vless","streamSettings":{"network":"tcp"}}]}}`))
		case "/panel/api/server/status":
			if heldBack.Load() {
				w.Write([]byte(`{"success":true,"obj":{"xray":{"state":"running","errorMsg":"config refused"}}}`))
				return
			}
			w.Write([]byte(`{"success":true,"obj":{"xray":{"state":"running"}}}`))
		default:
			t.Errorf("unexpected API %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c.Panel.BaseURL = srv.URL
	a, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if !a.loadSources(context.Background())["direct"] {
		t.Fatal("missing direct inbound")
	}
	heldBack.Store(true)
	if a.loadSources(context.Background())["direct"] {
		t.Fatal("trusted generated inbound while Xray retained its previous config")
	}
	srv.Close()
	if a.loadSources(context.Background())["direct"] {
		t.Fatal("stale trust")
	}
}

func TestRecentIdentityPerInbound(t *testing.T) {
	c := config.Default()
	c.Xray.AccessLog = filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(c.Xray.AccessLog, []byte(time.Now().Format("2006/01/02 15:04:05")+" from 198.51.100.1:2 accepted tcp:example.com:443 [direct >> direct] email: user\n"), 0600); err != nil {
		t.Fatal(err)
	}
	x := compatibilityConfig()
	x["inbounds"] = append(list(x["inbounds"]), map[string]any{"tag": "direct", "protocol": "vless"})
	check := inspectRecentAccessLog(c, []panel.Inbound{{Tag: "direct", Enable: true}, {Tag: "inbound-1", Enable: true}}, x)
	if check.OK || !strings.Contains(check.Message, "inbound-1 latest=unknown") {
		t.Fatal(check)
	}
}
