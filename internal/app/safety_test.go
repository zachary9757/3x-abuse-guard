package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/firewall"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"github.com/zachary9757/3x-abuse-guard/internal/policy"
	"github.com/zachary9757/3x-abuse-guard/internal/state"
)

type panelRecorder struct{ calls int }

func (p *panelRecorder) DisableClient(context.Context, string) error { p.calls++; return nil }
func TestTestEventCannotEnforce(t *testing.T) {
	c := config.Default()
	c.State.Path = filepath.Join(t.TempDir(), "absent.db")
	alerts := make(chan notify.Event, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n notify.Event
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Error(err)
		}
		alerts <- n
	}))
	defer srv.Close()
	c.Notify.WebhookURL = srv.URL
	t.Setenv(c.Notify.TelegramBotTokenEnv, "")
	for i := 0; i < 2; i++ {
		if err := TestEvent(context.Background(), c, "demo", "198.51.100.1", "TORRENT"); err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || (<-alerts).Action != "test_event" {
			t.Fatal("missing test label")
		}
	}
	if _, err := os.Stat(c.State.Path); !os.IsNotExist(err) {
		t.Fatal("test created state")
	}
}
func TestObservationAndFirstHitSafety(t *testing.T) {
	for _, mode := range []string{"observe", "local", "zero", "policy-off", "detector-off", "masked", "relay", "udp", "loopback", "noop", "normal"} {
		t.Run(mode, func(t *testing.T) {
			s, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			c := config.Default()
			f := &firewall.Noop{}
			p := &panelRecorder{}
			ev := logwatch.Event{Email: "demo", SourceIP: "198.51.100.21", Kind: logwatch.KindTorrent, Time: time.Now()}
			switch mode {
			case "observe":
				c.Policy.Mode = "observe"
			case "local":
				c.Policy.Assignments.Emails[ev.Email] = "observe"
			case "zero":
				v := c.Policy.Profiles["default"]
				v.BlockIPScore = 0
				c.Policy.Profiles["default"] = v
			case "policy-off":
				c.Policy.TorrentIPBlockOnFirstHit = false
			case "detector-off":
				c.Detectors.Torrent.BlockIPOnHit = false
			case "relay":
				ev.UntrustedSource = true
			case "udp":
				ev.SourceNetwork = "udp"
			case "masked":
				ev.SourceIP = ""
			case "loopback":
				c.Firewall.BypassIPs = nil
				ev.SourceIP = "127.0.0.2"
			case "noop":
				c.Firewall.Backend = "noop"
			}
			engine := func() *policy.Engine { return policy.NewEngine(buildPolicyConfig(c), s, f, p, nil, nil) }
			e := engine()
			if err := e.Handle(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
			if (len(f.Blocked) > 0) != (mode == "normal") {
				t.Fatalf("first block calls=%v", f.Blocked)
			}
			observed := mode == "observe" || mode == "local"
			if observed {
				c.Policy.Mode = "balanced"
				delete(c.Policy.Assignments.Emails, ev.Email)
				e = engine()
			}
			if err := e.Handle(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
			if (p.calls > 0) == observed {
				t.Fatalf("disable calls=%d", p.calls)
			}
			bans, _ := s.ListBans(time.Now())
			if (len(bans) > 0) != (observed || mode == "normal" || mode == "policy-off" || mode == "detector-off") {
				t.Fatalf("bans=%v", bans)
			}
		})
	}
}
func TestRestoreRespectsNewExemptions(t *testing.T) {
	c := config.Default()
	c.State.Path = filepath.Join(t.TempDir(), "state.db")
	c.Policy.Mode = "observe"
	a, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &firewall.Noop{}
	a.fw = f
	ip := "198.51.100.3"
	a.sources = map[string]bool{"one": true}
	if err := a.store.UpsertBan(state.BanRecord{IP: ip, Inbound: "one", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"observe", "balanced"} {
		a.Config.Policy.Mode = mode
		if mode == "balanced" {
			a.Config.Firewall.BypassIPs = []string{ip}
		}
		if err := a.restoreBans(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(f.Blocked) != 0 {
			t.Fatal("restored exempt ban")
		}
	}
}

func TestLowConfidenceOverride(t *testing.T) {
	c := config.Default()
	c.Policy.Assignments.Emails["demo"] = "default"
	s, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	f := &firewall.Noop{}
	p := &panelRecorder{}
	e := policy.NewEngine(buildPolicyConfig(c), s, f, p, nil, nil)
	ev := logwatch.Event{Email: "demo", SourceIP: "198.51.100.3", Kind: logwatch.KindBlocked}
	for i := 0; i < 20; i++ {
		if err := e.Handle(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	ev.Kind = logwatch.KindTorrent
	if err := e.Handle(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if len(f.Blocked) != 1 || p.calls != 0 {
		t.Fatalf("mixed low confidence scores: %v / %d", f.Blocked, p.calls)
	}
}

func TestOnlyTelegramCollectsDailyActivity(t *testing.T) {
	c := config.Default()
	c.Policy.Mode = "observe"
	c.State.Path = filepath.Join(t.TempDir(), "db")
	c.Notify.WebhookURL = "https://example.invalid"
	for _, enabled := range []bool{false, true} {
		t.Setenv(c.Notify.TelegramBotTokenEnv, "fixture")
		t.Setenv(c.Notify.TelegramChatIDEnv, "")
		if enabled {
			t.Setenv(c.Notify.TelegramChatIDEnv, "123")
		}
		a, err := New(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (a.activity != nil) != enabled {
			t.Fatal("unexpected collection", enabled)
		}
		a.Close()
	}
}
