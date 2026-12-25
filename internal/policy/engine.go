package policy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/detector"
	"github.com/zachary9757/3x-abuse-guard/internal/firewall"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/notify"
	"github.com/zachary9757/3x-abuse-guard/internal/state"
)

type Panel interface {
	DisableClient(ctx context.Context, email string) error
}

type Store interface {
	RecordEvent(rec state.EventRecord) (state.EventRecord, error)
	SumScores(state.ScoreQuery) (int, error)
	LockBans(context.Context) (func(), error)
	UpsertBan(rec state.BanRecord) error
}

type Config struct {
	Window                 time.Duration
	BlockDuration          time.Duration
	TorrentBlockOnFirstHit bool
	TorrentDisableAfter    int
	BlockedDisableAfter    int
	BlockedNotifyAfter     int
	BypassIPs              []string
	ObserveOnly            bool
	NoopFirewall           bool
	Backend, Chain         string
	DisableQueue           *DisableQueue
	Detectors              detector.Config
	Profiles               map[string]Profile
	Assignments            Assignments
	ScoreProfileAliases    map[string]string
}

type Profile struct {
	Name               string
	NotifyScore        int
	BlockIPScore       int
	DisableClientScore int
}

type Assignments struct {
	Emails   map[string]string
	Inbounds map[string]string
	Traffic  map[string]string
}

type Engine struct {
	cfg      Config
	store    Store
	fw       firewall.Firewall
	panel    Panel
	notifier notify.Notifier
	logger   *log.Logger
	pipeline *detector.Pipeline
	profiles map[string]Profile

	mu       sync.Mutex
	disabled map[string]time.Time
	notified map[string]time.Time
}

func NewEngine(cfg Config, store Store, fw firewall.Firewall, panel Panel, notifier notify.Notifier, logger *log.Logger) *Engine {
	if cfg.Window <= 0 {
		cfg.Window = time.Hour
	}
	if cfg.BlockDuration <= 0 {
		cfg.BlockDuration = 24 * time.Hour
	}
	if notifier == nil {
		notifier = notify.Noop{}
	}
	if logger == nil {
		logger = log.Default()
	}
	if cfg.Detectors == (detector.Config{}) {
		cfg.Detectors = detector.DefaultConfig()
	}
	cfg.Detectors.Torrent.BlockIPOnHit = cfg.TorrentBlockOnFirstHit
	pipeline := detector.NewPipeline(cfg.Detectors)
	cfg.Detectors = pipeline.Config()
	profiles := normalizeProfiles(cfg)
	cfg.Assignments = normalizeAssignments(cfg.Assignments)
	return &Engine{
		cfg:      cfg,
		store:    store,
		fw:       fw,
		panel:    panel,
		notifier: notifier,
		logger:   logger,
		pipeline: pipeline,
		profiles: profiles,
		disabled: make(map[string]time.Time),
		notified: make(map[string]time.Time),
	}
}

func (e *Engine) Handle(ctx context.Context, ev logwatch.Event) error {
	var pending []func()
	err := e.HandleWithDelivery(ctx, ev, func(event notify.Event, onFailure func(error)) {
		pending = append(pending, func() {
			if err := e.notifier.Notify(ctx, event); err != nil {
				onFailure(err)
			}
		})
	})
	for _, send := range pending {
		send()
	}
	return err
}

func (e *Engine) HandleWithDelivery(ctx context.Context, ev logwatch.Event, deliver notify.Delivery) error {
	bypassIPBlock := IsBypassed(ev.SourceIP, e.cfg.BypassIPs)
	if bypassIPBlock && ev.Email == "" {
		return nil
	}

	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	now := time.Now()
	if ev.Time.Before(now.Add(-e.cfg.Window)) || ev.Time.After(now.Add(time.Minute)) {
		return nil
	}
	findings := e.pipeline.Detect(ev, ev.Time)
	if len(findings) == 0 {
		return nil
	}
	var failures []error
	for _, finding := range findings {
		if err := e.applyFinding(ctx, ev, finding, bypassIPBlock || ev.UntrustedSource || ev.SourceNetwork == "udp", deliver); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (e *Engine) CanRestore(ban state.BanRecord) bool {
	p := e.profileFor(logwatch.Event{Email: ban.Email, Inbound: ban.Inbound}, ban.Kind)
	return !e.cfg.ObserveOnly && !e.cfg.NoopFirewall && p.Name != "observe" && p.BlockIPScore > 0 && !IsBypassed(ban.IP, e.cfg.BypassIPs)
}

func (e *Engine) Cleanup(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	e.pipeline.Cleanup(now)
	cutoff := now.Add(-e.cfg.Window)
	e.mu.Lock()
	defer e.mu.Unlock()
	pruneActionTimes(e.disabled, cutoff)
	pruneActionTimes(e.notified, cutoff)
}

func pruneActionTimes(values map[string]time.Time, cutoff time.Time) {
	for key, value := range values {
		if value.Before(cutoff) {
			delete(values, key)
		}
	}
}

func (e *Engine) applyFinding(ctx context.Context, ev logwatch.Event, finding detector.Finding, bypassIPBlock bool, deliver notify.Delivery) error {
	profile := e.profileFor(ev, finding.Kind)
	observed := e.cfg.ObserveOnly || profile.Name == "observe" || (ev.Email == "" && bypassIPBlock)
	if _, err := e.store.RecordEvent(state.EventRecord{
		Kind:      finding.Kind,
		Score:     finding.Score,
		Profile:   profile.Name,
		Reason:    finding.Reason,
		Email:     ev.Email,
		SourceIP:  ev.SourceIP,
		Target:    ev.Target,
		Inbound:   ev.Inbound,
		Outbound:  ev.Outbound,
		CreatedAt: finding.CreatedAt,
		Raw:       ev.Raw,
		Observed:  observed,
	}); err != nil {
		return err
	}
	query := state.ScoreQuery{Email: ev.Email, SourceIP: ev.SourceIP, Profile: profile.Name, Since: finding.CreatedAt.Add(-e.cfg.Window), Through: finding.CreatedAt, Observed: observed}
	total, err := e.store.SumScores(query)
	if err != nil {
		return err
	}
	if previousProfile := e.cfg.ScoreProfileAliases[profile.Name]; previousProfile != "" && previousProfile != profile.Name {
		query.Profile, query.Kind = previousProfile, finding.Kind
		previousTotal, err := e.store.SumScores(query)
		if err != nil {
			return err
		}
		total += previousTotal
	}

	if profile.NotifyScore > 0 && total >= profile.NotifyScore {
		e.notifyOnce(ev, finding, profile, total, profile.NotifyScore, fmt.Sprintf("%s score threshold reached: %d", profile.Name, total), finding.CreatedAt, deliver)
	}
	if observed {
		return nil
	}
	// A disabled first-hit shortcut must also suppress a single high-scoring hit.
	reached := total >= profile.BlockIPScore && (finding.Kind != "torrent" || total > finding.Score)
	var disableErr, blockErr error
	if ev.Email != "" && profile.DisableClientScore > 0 && total >= profile.DisableClientScore {
		reason := fmt.Sprintf("%s score threshold reached: %d", finding.Kind, total)
		if q := e.cfg.DisableQueue; q != nil {
			disableErr = q.Enqueue(notificationEvent("disable_requested", ev, finding, profile, total, profile.DisableClientScore, reason, finding.CreatedAt))
		} else if e.panel != nil {
			disableErr = e.disableClientOnce(ctx, ev, finding, profile, total, profile.DisableClientScore, reason, deliver)
		}
	}
	if !e.cfg.NoopFirewall && !bypassIPBlock && profile.BlockIPScore > 0 && (finding.BlockIP || reached) {
		blockErr = e.blockIP(ctx, ev, finding, profile, total, profile.BlockIPScore, deliver)
	}
	return errors.Join(disableErr, blockErr)
}

func (e *Engine) blockIP(ctx context.Context, ev logwatch.Event, finding detector.Finding, profile Profile, score int, threshold int, deliver notify.Delivery) error {
	unlock, err := e.store.LockBans(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	now := time.Now()
	ban := state.BanRecord{IP: ev.SourceIP, Inbound: ev.Inbound, Kind: finding.Kind, Email: ev.Email, Reason: finding.Reason, CreatedAt: now, ExpiresAt: now.Add(e.cfg.BlockDuration), Backend: e.cfg.Backend, Chain: e.cfg.Chain, Pending: true}
	// Commit the intent before touching the kernel. A crash at any later step
	// leaves enough information to retry or expire the rule.
	if err := e.store.UpsertBan(ban); err != nil {
		return fmt.Errorf("record IP block intent: %w", err)
	}
	if err := e.fw.Block(ctx, ev.SourceIP); err != nil {
		return fmt.Errorf("IP block pending: %w", err)
	}
	ban.Pending = false
	if err := e.store.UpsertBan(ban); err != nil {
		return fmt.Errorf("confirm IP block: %w", err)
	}
	if err := e.fw.DropConnections(ctx, ev.SourceIP); err != nil {
		e.logger.Printf("drop existing connections failed for ip=%s: %v", ev.SourceIP, err)
	}
	deliver(notificationEvent("ip_blocked", ev, finding, profile, score, threshold, finding.Reason, time.Now()), func(err error) { e.logger.Printf("notify ip block failed: %v", err) })
	e.logger.Printf("blocked ip=%s email=%s reason=%s until=%s", ev.SourceIP, ev.Email, finding.Reason, ban.ExpiresAt.Format(time.RFC3339))
	return nil
}

func (e *Engine) notifyOnce(ev logwatch.Event, finding detector.Finding, profile Profile, score int, threshold int, reason string, now time.Time, deliver notify.Delivery) {
	key := actorKey(ev) + ":" + profile.Name + ":" + finding.Kind + ":notify"
	e.mu.Lock()
	last, ok := e.notified[key]
	if ok && now.Sub(last) < e.cfg.Window {
		e.mu.Unlock()
		return
	}
	e.notified[key] = now
	e.mu.Unlock()

	deliver(notificationEvent("score_threshold", ev, finding, profile, score, threshold, reason, now), func(err error) {
		e.mu.Lock()
		if e.notified[key].Equal(now) {
			delete(e.notified, key)
		}
		e.mu.Unlock()
		e.logger.Printf("notify score threshold failed: %v", err)
	})
}

func (e *Engine) disableClientOnce(ctx context.Context, ev logwatch.Event, finding detector.Finding, profile Profile, score int, threshold int, reason string, deliver notify.Delivery) error {
	now := time.Now()
	e.mu.Lock()
	last, ok := e.disabled[ev.Email]
	if ok && now.Sub(last) < e.cfg.Window {
		e.mu.Unlock()
		return nil
	}
	e.disabled[ev.Email] = now
	e.mu.Unlock()

	err := e.panel.DisableClient(ctx, ev.Email)
	if warning := nodeApplyWarning(err); warning != "" {
		reason = nodeApplyReason(warning, reason)
	} else if err != nil {
		e.mu.Lock()
		if e.disabled[ev.Email].Equal(now) {
			delete(e.disabled, ev.Email)
		}
		e.mu.Unlock()
		return err
	}
	deliver(notificationEvent("client_disabled", ev, finding, profile, score, threshold, reason, time.Now()), func(err error) {
		e.logger.Printf("notify client disable failed: %v", err)
	})
	e.logger.Printf("disabled client email=%s reason=%s", ev.Email, reason)
	return nil
}

func notificationEvent(action string, ev logwatch.Event, finding detector.Finding, profile Profile, score int, threshold int, reason string, timestamp time.Time) notify.Event {
	port, _ := detector.TargetPort(ev.Target)
	return notify.Event{
		Action:     action,
		Kind:       finding.Kind,
		Email:      ev.Email,
		IP:         ev.SourceIP,
		Reason:     reason,
		Profile:    profile.Name,
		Score:      score,
		Threshold:  threshold,
		Target:     ev.Target,
		TargetPort: port,
		Network:    ev.Network,
		Inbound:    ev.Inbound,
		Outbound:   ev.Outbound,
		Timestamp:  timestamp,
	}
}

func IsBypassed(ip string, bypass []string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil || !parsed.IsGlobalUnicast() || parsed.IsPrivate() {
		return true
	}
	if v4 := parsed.To4(); v4 != nil && v4[0] == 100 && v4[1]&192 == 64 {
		return true
	}
	for _, item := range bypass {
		if item == "" {
			continue
		}
		if candidate := net.ParseIP(item); candidate != nil && candidate.Equal(parsed) {
			return true
		}
		if _, cidr, err := net.ParseCIDR(item); err == nil && cidr.Contains(parsed) {
			return true
		}
	}
	return false
}

func (e *Engine) profileFor(ev logwatch.Event, kind string) Profile {
	a := e.cfg.Assignments
	if a.Emails[ev.Email] == "observe" || a.Inbounds[ev.Inbound] == "observe" || a.Traffic[kind] == "observe" {
		return e.profileByName("observe")
	}
	name := a.Emails[ev.Email]
	if name == "" {
		name = a.Inbounds[ev.Inbound]
	}
	traffic := a.Traffic[kind]
	// An account override must not promote notify-only traffic to enforcement.
	if name != "" && kind != "torrent" && traffic != "" {
		base := e.profileByName(traffic)
		if base.BlockIPScore == 0 && base.DisableClientScore == 0 {
			return base
		}
	}
	if name == "" {
		name = traffic
	}
	return e.profileByName(name)
}

func (e *Engine) profileByName(name string) Profile {
	if profile, ok := e.profiles[name]; ok {
		return profile
	}
	return e.profiles["default"]
}

func normalizeProfiles(cfg Config) map[string]Profile {
	profiles := map[string]Profile{}
	for name, profile := range cfg.Profiles {
		if profile.Name == "" {
			profile.Name = name
		}
		profiles[name] = profile
	}
	if _, ok := profiles["default"]; !ok {
		profiles["default"] = defaultProfile(cfg)
	}
	if _, ok := profiles["observe"]; !ok {
		profiles["observe"] = Profile{Name: "observe", NotifyScore: 50}
	}
	if _, ok := profiles["blocked_watch"]; !ok {
		profiles["blocked_watch"] = blockedWatchProfile()
	}
	if _, ok := profiles["heuristic"]; !ok {
		profiles["heuristic"] = heuristicProfile()
	}
	if cfg.ObserveOnly {
		for name, profile := range profiles {
			profile.BlockIPScore = 0
			profile.DisableClientScore = 0
			profiles[name] = profile
		}
	}
	return profiles
}

func normalizeAssignments(assignments Assignments) Assignments {
	if assignments.Traffic == nil {
		assignments.Traffic = map[string]string{}
	}
	if assignments.Traffic["blocked"] == "" {
		assignments.Traffic["blocked"] = "blocked_watch"
	}
	if assignments.Traffic["port_scan"] == "" {
		assignments.Traffic["port_scan"] = "heuristic"
	}
	if assignments.Traffic["connection_rate"] == "" {
		assignments.Traffic["connection_rate"] = "heuristic"
	}
	return assignments
}

func defaultProfile(cfg Config) Profile {
	torrentScore := cfg.Detectors.Torrent.Score
	if torrentScore <= 0 {
		torrentScore = 100
	}
	blockedScore := cfg.Detectors.Blocked.Score
	if blockedScore <= 0 {
		blockedScore = 10
	}
	disableScore := 0
	if cfg.TorrentDisableAfter > 0 {
		disableScore = torrentScore * cfg.TorrentDisableAfter
	}
	if cfg.BlockedDisableAfter > 0 {
		score := blockedScore * cfg.BlockedDisableAfter
		if disableScore == 0 || score < disableScore {
			disableScore = score
		}
	}
	notifyScore := 0
	if cfg.BlockedNotifyAfter > 0 {
		notifyScore = blockedScore * cfg.BlockedNotifyAfter
	}
	return Profile{
		Name:               "default",
		NotifyScore:        notifyScore,
		BlockIPScore:       80,
		DisableClientScore: disableScore,
	}
}

func blockedWatchProfile() Profile {
	return Profile{
		Name:               "blocked_watch",
		NotifyScore:        50,
		BlockIPScore:       0,
		DisableClientScore: 0,
	}
}

func heuristicProfile() Profile {
	return Profile{
		Name:               "heuristic",
		NotifyScore:        80,
		BlockIPScore:       0,
		DisableClientScore: 0,
	}
}

func actorKey(ev logwatch.Event) string {
	if ev.Email != "" {
		return "email:" + ev.Email
	}
	return "ip:" + ev.SourceIP
}
