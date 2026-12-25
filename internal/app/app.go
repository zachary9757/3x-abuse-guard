package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/firewall"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"github.com/zachary9757/3x-abuse-guard/internal/panel"
	"github.com/zachary9757/3x-abuse-guard/internal/policy"
	"github.com/zachary9757/3x-abuse-guard/internal/state"
)

type App struct {
	disables            *policy.DisableQueue
	panel               *panel.Client
	sources             map[string]bool
	firewallUnavailable bool
	Config              config.Config
	Logger              *log.Logger
	store               *state.Store
	fw                  firewall.Firewall
	engine              *policy.Engine
	notifier            notify.Notifier
	activity            *activityStats
	lastEventPrune      time.Time
}

func New(cfg config.Config, logger *log.Logger) (*App, error) {
	if logger == nil {
		logger = log.New(os.Stdout, "", log.LstdFlags)
	}
	store, err := state.Open(cfg.State.Path)
	if err != nil {
		return nil, err
	}
	fw, err := firewall.New(cfg.Firewall.Backend, cfg.Firewall.Chain)
	if err != nil {
		store.Close()
		return nil, err
	}

	policyCfg := buildPolicyConfig(cfg)

	var disables *policy.DisableQueue
	var client *panel.Client
	if needsPanel(policyCfg) || (!policyCfg.ObserveOnly && !policyCfg.NoopFirewall && len(cfg.Firewall.TrustedInbounds) > 0) {
		p, _, err := newPanelClient(cfg)
		if err != nil {
			store.Close()
			return nil, err
		}
		if needsPanel(policyCfg) {
			disables = policy.NewDisableQueue(store, p, policyCfg.Window, logger)
			// Pending requests must never move to another panel or a different policy.
			identity, _ := json.Marshal([]any{cfg.Panel.BaseURL, cfg.Policy, cfg.Detectors, cfg.Xray})
			disables.Scope = fmt.Sprintf("%x", sha256.Sum256(identity))
			policyCfg.DisableQueue = disables
		}
		client = p
	}

	notifier := newNotifier(cfg)
	engine := policy.NewEngine(policyCfg, store, fw, nil, notifier, logger)

	var activity *activityStats
	if envValue(cfg.Notify.TelegramBotTokenEnv) != "" && envValue(cfg.Notify.TelegramChatIDEnv) != "" {
		activity = newActivityStats(cfg.Xray.TorrentTag, cfg.Xray.BlockedTag)
	}
	return &App{Config: cfg, disables: disables, panel: client, Logger: logger, store: store, fw: fw, engine: engine, notifier: notifier, activity: activity}, nil
}

func buildPolicyConfig(cfg config.Config) policy.Config {
	policyCfg := policy.Config{
		Window:                 cfg.PolicyWindow(),
		BlockDuration:          cfg.BlockDuration(),
		TorrentBlockOnFirstHit: cfg.Policy.TorrentIPBlockOnFirstHit && cfg.Detectors.Torrent.BlockIPOnHit,
		NoopFirewall:           cfg.Firewall.Backend == "noop",
		Backend:                cfg.Firewall.Backend,
		Chain:                  cfg.Firewall.Chain,
		BypassIPs:              cfg.Firewall.BypassIPs,
		Detectors:              cfg.Detectors,
		Profiles:               policyProfiles(cfg),
		Assignments:            policyAssignments(cfg),
	}
	applyLegacyPolicyThresholds(&policyCfg, cfg)
	switch cfg.Policy.Mode {
	case "observe":
		policyCfg.ObserveOnly = true
		policyCfg.TorrentBlockOnFirstHit = false
		policyCfg.TorrentDisableAfter = 0
		policyCfg.BlockedDisableAfter = 0
	case "strict":
		strictProfile := policyCfg.Profiles["strict"]
		if strictProfile.Name == "" {
			strictProfile = policyCfg.Profiles["default"]
			strictProfile.Name = "strict"
		}
		torrentScore := cfg.Detectors.Torrent.Score
		if torrentScore <= 0 {
			torrentScore = 100
		}
		if strictProfile.DisableClientScore > 0 {
			strictProfile.DisableClientScore = torrentScore
		}
		if policyCfg.Profiles == nil {
			policyCfg.Profiles = make(map[string]policy.Profile)
		}
		policyCfg.Profiles["strict"] = strictProfile
		if policyCfg.Assignments.Traffic == nil {
			policyCfg.Assignments.Traffic = make(map[string]string)
		}
		if policyCfg.Assignments.Traffic["torrent"] == "" {
			policyCfg.Assignments.Traffic["torrent"] = "strict"
			if strictProfile.DisableClientScore > 0 {
				policyCfg.TorrentDisableAfter = 1
			}
		}
	}
	return policyCfg
}

// applyLegacyPolicyThresholds preserves old configurations that used hit counts.
// New configurations should use profiles as the single policy source of truth.
func applyLegacyPolicyThresholds(policyCfg *policy.Config, cfg config.Config) {
	if policyCfg == nil {
		return
	}
	if value := cfg.Policy.TorrentDisableClientAfter; value != nil && policyCfg.Assignments.Traffic["torrent"] != "observe" {
		policyCfg.TorrentDisableAfter = *value
		profileName := isolateLegacyProfile(policyCfg, "torrent", "default", "legacy_torrent")
		profile := policyCfg.Profiles[profileName]
		profile.DisableClientScore = cfg.Detectors.Torrent.Score * *value
		policyCfg.Profiles[profileName] = profile
	}
	if value := cfg.Policy.BlockedDisableClientAfter; value != nil && policyCfg.Assignments.Traffic["blocked"] != "observe" {
		policyCfg.BlockedDisableAfter = *value
		profileName := isolateLegacyProfile(policyCfg, "blocked", "blocked_watch", "legacy_blocked")
		profile := policyCfg.Profiles[profileName]
		profile.DisableClientScore = cfg.Detectors.Blocked.Score * *value
		policyCfg.Profiles[profileName] = profile
	}
	if value := cfg.Policy.BlockedNotifyAfter; value != nil && policyCfg.Assignments.Traffic["blocked"] != "observe" {
		policyCfg.BlockedNotifyAfter = *value
		profileName := isolateLegacyProfile(policyCfg, "blocked", "blocked_watch", "legacy_blocked")
		profile := policyCfg.Profiles[profileName]
		profile.NotifyScore = cfg.Detectors.Blocked.Score * *value
		policyCfg.Profiles[profileName] = profile
	}
}

func isolateLegacyProfile(policyCfg *policy.Config, traffic, fallback, legacyName string) string {
	if policyCfg.Assignments.Traffic == nil {
		policyCfg.Assignments.Traffic = make(map[string]string)
	}
	if policyCfg.Assignments.Traffic[traffic] == legacyName {
		return legacyName
	}
	sourceName := policyCfg.Assignments.Traffic[traffic]
	if sourceName == "" {
		sourceName = fallback
	}
	profile := policyCfg.Profiles[sourceName]
	profile.Name = legacyName
	policyCfg.Profiles[legacyName] = profile
	policyCfg.Assignments.Traffic[traffic] = legacyName
	if policyCfg.ScoreProfileAliases == nil {
		policyCfg.ScoreProfileAliases = make(map[string]string)
	}
	policyCfg.ScoreProfileAliases[legacyName] = sourceName
	return legacyName
}

func newNotifier(cfg config.Config) notify.Notifier {
	return notify.New(notify.Config{
		WebhookURL:       cfg.Notify.WebhookURL,
		TelegramBotToken: envValue(cfg.Notify.TelegramBotTokenEnv),
		TelegramChatID:   envValue(cfg.Notify.TelegramChatIDEnv),
	})
}

func policyProfiles(cfg config.Config) map[string]policy.Profile {
	if len(cfg.Policy.Profiles) == 0 {
		return nil
	}
	profiles := make(map[string]policy.Profile, len(cfg.Policy.Profiles))
	for name, profile := range cfg.Policy.Profiles {
		profiles[name] = policy.Profile{
			Name:               name,
			NotifyScore:        profile.NotifyScore,
			BlockIPScore:       profile.BlockIPScore,
			DisableClientScore: profile.DisableClientScore,
		}
	}
	return profiles
}

func policyAssignments(cfg config.Config) policy.Assignments {
	return policy.Assignments{
		Emails:   cloneAssignments(cfg.Policy.Assignments.Emails),
		Inbounds: cloneAssignments(cfg.Policy.Assignments.Inbounds),
		Traffic:  cloneAssignments(cfg.Policy.Assignments.Traffic),
	}
}

func cloneAssignments(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	cloned := make(map[string]string, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func needsPanel(cfg policy.Config) bool {
	if cfg.ObserveOnly {
		return false
	}
	if cfg.TorrentDisableAfter > 0 || cfg.BlockedDisableAfter > 0 {
		return true
	}
	reachable := map[string]struct{}{}
	for _, assignments := range []map[string]string{cfg.Assignments.Emails, cfg.Assignments.Inbounds, cfg.Assignments.Traffic} {
		for _, profileName := range assignments {
			reachable[profileName] = struct{}{}
		}
	}
	for _, kind := range []string{"torrent", "blocked", "port_scan", "connection_rate"} {
		if cfg.Assignments.Traffic[kind] == "" {
			reachable["default"] = struct{}{}
		}
	}
	for profileName := range reachable {
		if cfg.Profiles[profileName].DisableClientScore > 0 {
			return true
		}
	}
	return false
}

func (a *App) Close() error {
	if a == nil || a.store == nil {
		return nil
	}
	return a.store.Close()
}

func (a *App) Run(ctx context.Context) error {
	// Only the daemon invalidates pending actions. Read-only CLI commands
	// construct an observe-mode App even for an enforcing installation.
	scope := ""
	if a.disables != nil {
		scope = a.disables.Scope
	}
	if err := a.store.StopObsoleteDisables(scope); err != nil {
		return err
	}
	if a.enforceFirewall() {
		if err := a.checkOwners(); err != nil {
			return err
		}
		a.sources = a.loadSources(ctx)
		if err := a.reconcile(ctx); err != nil {
			a.Logger.Printf("firewall reconciliation incomplete: %v", err)
		}
	}
	if err := a.pruneExpiredEvents(time.Now()); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	var unparsed, unattributed int
	var warnedLogTime bool
	defer func() {
		cancel()
		workers.Wait()
	}()

	lines := make(chan string, 100)
	tailer := logwatch.Tailer{
		Path:       a.Config.Xray.AccessLog,
		PollEvery:  time.Second,
		StartAtEnd: true,
	}
	errCh := make(chan error, 1)
	queue := notify.NewQueue(a.notifier, 256)
	if a.disables != nil {
		workers.Add(1)
		go func() { defer workers.Done(); a.disables.Run(ctx, queue.Deliver) }()
	}
	workers.Add(3)
	go func() {
		defer workers.Done()
		errCh <- tailer.Follow(ctx, lines)
	}()
	go func() {
		defer workers.Done()
		queue.Run(ctx)
	}()
	go func() {
		defer workers.Done()
		a.runAccessReports(ctx)
	}()

	updates := make(chan map[string]bool)
	if a.enforceFirewall() && len(a.Config.Firewall.TrustedInbounds) > 0 {
		workers.Add(1)
		go func() { defer workers.Done(); a.refreshSources(ctx, updates) }()
	}
	cleanup := time.NewTicker(time.Minute)
	defer cleanup.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			if err == context.Canceled {
				return nil
			}
			return err
		case a.sources = <-updates:
		case line := <-lines:
			ev, ok := logwatch.ParseLine(line, a.Config.Xray.TorrentTag, a.Config.Xray.BlockedTag)
			if !ok {
				unparsed++
				continue
			}
			if ev.Email == "" && policy.IsBypassed(ev.SourceIP, a.Config.Firewall.BypassIPs) {
				unattributed++
			}
			a.markSource(&ev)
			now := time.Now()
			future := ev.Time.After(now.Add(time.Minute))
			if !warnedLogTime && (future || ev.Time.Before(now.Add(-a.Config.PolicyWindow()))) {
				a.Logger.Printf("access log timestamp outside policy window (offset %s), check Xray and Guard TZ, clock and log delivery", ev.Time.Sub(now).Round(time.Second))
				warnedLogTime = true
			}
			if !future {
				a.activity.Record(ev)
			}
			if err := a.engine.HandleWithDelivery(ctx, ev, queue.Deliver); err != nil {
				a.Logger.Printf("handle event failed: %v", err)
			}
		case <-cleanup.C:
			warnedLogTime = false
			if unparsed > 0 || unattributed > 0 {
				a.Logger.Printf("log records in last interval: unparsed=%d skipped_without_identity=%d backlog=%d", unparsed, unattributed, len(lines))
				unparsed, unattributed = 0, 0
			}
			a.engine.Cleanup(time.Now())
			if err := a.reconcile(ctx); err != nil {
				a.Logger.Printf("cleanup failed: %v", err)
			}
			if err := a.pruneExpiredEvents(time.Now()); err != nil {
				a.Logger.Printf("event retention cleanup failed: %v", err)
			}
		}
	}
}

func (a *App) pruneExpiredEvents(now time.Time) error {
	days := a.Config.State.EventRetentionDays
	if !a.lastEventPrune.IsZero() && now.Sub(a.lastEventPrune) < time.Hour {
		return nil
	}
	if a.disables == nil {
		if err := a.store.PruneDisables(now); err != nil {
			return err
		}
	}
	if days > 0 {
		if _, err := a.store.DeleteEventsBefore(now.AddDate(0, 0, -days)); err != nil {
			return err
		}
	}
	a.lastEventPrune = now
	return nil
}

// TestEvent never opens the production store or constructs an enforcement client.
func TestEvent(ctx context.Context, cfg config.Config, email, ip, tag string) error {
	addr := net.ParseIP(ip)
	if addr == nil {
		return fmt.Errorf("invalid test IP")
	}
	var kind logwatch.EventKind
	switch tag {
	case cfg.Xray.TorrentTag:
		kind = logwatch.KindTorrent
	case cfg.Xray.BlockedTag:
		kind = logwatch.KindBlocked
	default:
		return fmt.Errorf("unknown test tag %q", tag)
	}
	return newNotifier(cfg).Notify(ctx, notify.Event{Action: "test_event", Kind: string(kind), Email: email, IP: addr.String(), Outbound: tag, Timestamp: time.Now(), Reason: "通知测试，未计分或执行处罚"})
}

func (a *App) enforceFirewall() bool {
	return a.Config.Policy.Mode != "observe" && a.Config.Firewall.Backend != "noop"
}

func (a *App) Status(now time.Time) ([]state.BanRecord, []state.EventRecord, error) {
	bans, err := a.store.AllBans()
	if err != nil {
		return nil, nil, err
	}
	events, err := a.store.RecentEvents(20)
	if err != nil {
		return nil, nil, err
	}
	return bans, events, nil
}

func (a *App) DisableStatus() ([]state.DisableRecord, error) { return a.store.ListDisables() }

func (a *App) ownerError(ban state.BanRecord) error {
	if ban.Backend == "" || ban.Chain == "" {
		return fmt.Errorf("legacy ban %s has no owner; verify the original backend and chain, then use unblock --legacy", ban.IP)
	}
	if ban.Backend != a.Config.Firewall.Backend || ban.Chain != a.Config.Firewall.Chain {
		return fmt.Errorf("ban %s belongs to %s/%s; unblock on that backend before switching", ban.IP, ban.Backend, ban.Chain)
	}
	return nil
}

func (a *App) checkOwners() error {
	bans, err := a.store.AllBans()
	if err != nil {
		return err
	}
	for _, ban := range bans {
		if err := a.ownerError(ban); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) Unblock(ctx context.Context, ip string, legacy bool) error {
	addr := net.ParseIP(ip)
	if addr == nil {
		return fmt.Errorf("invalid IP %q", ip)
	}
	if a.Config.Firewall.Backend == "noop" {
		return errors.New("noop cannot confirm removal of a firewall rule")
	}
	unlock, err := a.store.LockBans(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	bans, err := a.store.AllBans()
	if err != nil {
		return err
	}
	for _, ban := range bans {
		if !addr.Equal(net.ParseIP(ban.IP)) {
			continue
		}
		if err := a.ownerError(ban); err != nil && !(legacy && ban.Backend == "" && ban.Chain == "") {
			return err
		}
		return a.removeBan(ctx, ban)
	}
	return fmt.Errorf("no recorded ban for %s", addr)
}

func (a *App) removeBan(ctx context.Context, ban state.BanRecord) error {
	if err := a.fw.Unblock(ctx, ban.IP); err != nil {
		return err
	}
	return a.store.RemoveBan(ban.IP)
}

func (a *App) reconcile(ctx context.Context) error {
	if !a.enforceFirewall() {
		return nil
	}
	bans, err := a.store.AllBans()
	if err != nil {
		return err
	}
	if len(bans) == 0 && len(a.Config.Firewall.TrustedInbounds) == 0 {
		return nil
	}
	if err := a.fw.Setup(ctx); err != nil {
		a.firewallUnavailable = true
		return err
	}
	a.firewallUnavailable = false
	return errors.Join(a.cleanupExpiredBans(ctx), a.restoreBans(ctx))
}

func (a *App) restoreBans(ctx context.Context) error {
	if !a.enforceFirewall() {
		return nil
	}
	unlock, err := a.store.LockBans(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	bans, err := a.store.ListBans(time.Now())
	if err != nil {
		return err
	}
	var failures []error
	for _, ban := range bans {
		if !a.sources[ban.Inbound] || !a.engine.CanRestore(ban) || policy.IsBypassed(ban.IP, a.Config.Firewall.BypassIPs) {
			continue
		}
		if err := a.ownerError(ban); err != nil {
			failures = append(failures, err)
			continue
		}
		if err := a.fw.Block(ctx, ban.IP); err != nil {
			if !ban.Pending {
				ban.Pending = true
				failures = append(failures, a.store.UpsertBan(ban))
			}
			failures = append(failures, fmt.Errorf("restore %s: %w", ban.IP, err))
			continue
		}
		if ban.Pending {
			ban.Pending = false
			failures = append(failures, a.store.UpsertBan(ban))
			a.Logger.Printf("pending IP block applied ip=%s", ban.IP)
		}
	}
	return errors.Join(failures...)
}

func (a *App) cleanupExpiredBans(ctx context.Context) error {
	if !a.enforceFirewall() {
		return nil
	}
	unlock, err := a.store.LockBans(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	expired, err := a.store.ExpiredBans(time.Now())
	if err != nil {
		return err
	}
	var failures []error
	for _, ban := range expired {
		if err := a.ownerError(ban); err != nil {
			failures = append(failures, err)
			continue
		}
		if err := a.removeBan(ctx, ban); err != nil {
			failures = append(failures, fmt.Errorf("unblock %s: %w", ban.IP, err))
			continue
		}
		a.Logger.Printf("unblocked expired ip=%s", ban.IP)
	}
	return errors.Join(failures...)
}
