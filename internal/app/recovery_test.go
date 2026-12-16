package app

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/firewall"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"github.com/zachary9757/3x-abuse-guard/internal/policy"
	"github.com/zachary9757/3x-abuse-guard/internal/state"
)

type faultFirewall struct {
	firewall.Noop
	failIP  string
	removed []string
}

func (f *faultFirewall) Block(ctx context.Context, ip string) error {
	if ip == f.failIP {
		return errors.New("permission denied")
	}
	return f.Noop.Block(ctx, ip)
}
func (f *faultFirewall) Unblock(_ context.Context, ip string) error {
	if ip == f.failIP {
		return errors.New("permission denied")
	}
	f.removed = append(f.removed, ip)
	return nil
}
func recoveryFixture(t *testing.T) (*App, *faultFirewall) {
	t.Helper()
	cfg := config.Default()
	cfg.State.Path = filepath.Join(t.TempDir(), "state.db")
	cfg.Policy.Mode = "strict"
	cfg.Firewall.TrustedInbounds = []string{"direct"}
	t.Setenv(cfg.Panel.TokenEnv, "test")
	a, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &faultFirewall{failIP: "198.51.100.11"}
	a.fw = f
	a.sources = map[string]bool{"direct": true}
	pc := buildPolicyConfig(cfg)
	pc.DisableQueue = a.disables
	a.engine = policy.NewEngine(pc, a.store, f, nil, nil, nil)
	return a, f
}

func TestFailureDoesNotLoseEitherIntent(t *testing.T) {
	a, f := recoveryFixture(t)
	ev := logwatch.Event{Email: "alice", Inbound: "direct", SourceIP: f.failIP, Kind: logwatch.KindTorrent}
	if err := a.engine.Handle(context.Background(), ev); err == nil {
		t.Fatal("firewall error lost")
	}
	jobs, err := a.DisableStatus()
	if err != nil || len(jobs) != 1 || jobs[0].Status != "pending" || jobs[0].Event.Email != "alice" {
		t.Fatalf("disable: %+v %v", jobs, err)
	}
	bans, err := a.store.AllBans()
	if err != nil || len(bans) != 1 || !bans[0].Pending || bans[0].Backend != "iptables" || bans[0].Inbound != "direct" {
		t.Fatalf("ban: %+v %v", bans, err)
	}
	f.failIP = ""
	if err := a.restoreBans(context.Background()); err != nil {
		t.Fatal(err)
	}
	bans, err = a.store.AllBans()
	if err != nil || len(bans) != 1 || bans[0].Pending || len(f.Blocked) != 1 {
		t.Fatalf("restored: %+v %v", bans, err)
	}
}
func TestExpiryAndOwnerChecks(t *testing.T) {
	a, f := recoveryFixture(t)
	ctx := context.Background()
	for _, ip := range []string{f.failIP, "198.51.100.12"} {
		if err := a.store.UpsertBan(state.BanRecord{IP: ip, Backend: "iptables", Chain: a.Config.Firewall.Chain, ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.cleanupExpiredBans(ctx); err == nil {
		t.Fatal("unblock error lost")
	}
	bans, err := a.store.AllBans()
	if err != nil || len(bans) != 1 || bans[0].IP != f.failIP || len(f.removed) != 1 {
		t.Fatalf("remaining=%v err=%v", bans, err)
	}
	ip := f.failIP
	f.failIP = ""
	for _, backend := range []string{"nft", "noop", "iptables"} {
		a.Config.Firewall.Backend = backend
		if backend == "iptables" {
			a.Config.Firewall.Chain = "NEW_CHAIN"
		}
		if a.checkOwners() == nil || a.Unblock(ctx, ip, true) == nil {
			t.Fatal("allowed owner change", backend)
		}
	}
	if err := a.store.UpsertBan(state.BanRecord{IP: ip}); err != nil {
		t.Fatal(err)
	}
	if a.Unblock(ctx, ip, false) == nil {
		t.Fatal("legacy ban accepted without explicit owner confirmation")
	}
	if err := a.Unblock(ctx, ip, true); err != nil {
		t.Fatal(err)
	}
}

func TestDisableQueueScopeProtectsPanelChanges(t *testing.T) {
	a, _ := recoveryFixture(t)
	if err := a.disables.Enqueue(notify.Event{Email: "alice", Profile: "strict", Kind: "torrent"}); err != nil {
		t.Fatal(err)
	}
	c := a.Config
	c.Panel.BaseURL = "http://127.0.0.1:1/new/"
	b, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.disables.Run(ctx, nil) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		jobs, err := b.DisableStatus()
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) == 1 && jobs[0].Status == "stopped" && jobs[0].Attempts == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("pending disable was not stopped")
}

type pausedFirewall struct {
	firewall.Noop
	started, resume chan struct{}
	active          atomic.Bool
}

func (f *pausedFirewall) Block(context.Context, string) error {
	close(f.started)
	<-f.resume
	f.active.Store(true)
	return nil
}

func (f *pausedFirewall) Unblock(context.Context, string) error {
	f.active.Store(false)
	return nil
}

func TestConcurrentManualUnblockAndRestore(t *testing.T) {
	a, _ := recoveryFixture(t)
	ip := "198.51.100.12"
	if err := a.store.UpsertBan(state.BanRecord{IP: ip, Backend: "iptables", Chain: a.Config.Firewall.Chain, Inbound: "direct", Kind: "torrent", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Config
	cfg.Policy.Mode = "observe"
	cli, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &pausedFirewall{started: make(chan struct{}), resume: make(chan struct{})}
	a.fw, cli.fw = f, f
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	restored, removed := make(chan error, 1), make(chan error, 1)
	go func() { restored <- a.restoreBans(ctx) }()
	select {
	case <-f.started:
	case err := <-restored:
		t.Fatalf("did not restore: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() { removed <- cli.Unblock(ctx, ip, false) }()
	select {
	case err := <-removed:
		close(f.resume)
		<-restored
		t.Fatalf("unblock raced with restore: %v, active=%t", err, f.active.Load())
	case <-time.After(100 * time.Millisecond):
		close(f.resume)
	}
	if err := <-restored; err != nil {
		t.Fatal(err)
	}
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	bans, err := a.store.AllBans()
	if err != nil || len(bans) != 0 || f.active.Load() {
		t.Fatalf("bans=%v active=%t err=%v", bans, f.active.Load(), err)
	}
}

func TestObserveRunStopsPendingDisableButStatusDoesNot(t *testing.T) {
	a, _ := recoveryFixture(t)
	if err := a.disables.Enqueue(notify.Event{Email: "alice", Kind: "torrent"}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Config
	cfg.Policy.Mode = "observe"
	cfg.Xray.AccessLog = filepath.Join(t.TempDir(), "access.log")
	b, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(status, failure string) {
		t.Helper()
		jobs, err := b.DisableStatus()
		if err != nil || len(jobs) != 1 || jobs[0].Status != status || jobs[0].Failure != failure || jobs[0].Attempts != 0 {
			t.Fatalf("%s: %+v %v", status, jobs, err)
		}
	}
	check("pending", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	check("stopped", "policy_changed")
}
