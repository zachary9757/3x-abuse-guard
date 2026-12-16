package detector

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
)

type Config struct {
	Torrent        BasicConfig          `yaml:"torrent"`
	Blocked        BasicConfig          `yaml:"blocked"`
	PortScan       PortScanConfig       `yaml:"port_scan"`
	ConnectionRate ConnectionRateConfig `yaml:"connection_rate"`
}

type BasicConfig struct {
	Enabled      bool `yaml:"enabled"`
	Score        int  `yaml:"score"`
	BlockIPOnHit bool `yaml:"block_ip_on_hit"`
}

type PortScanConfig struct {
	Enabled         bool `yaml:"enabled"`
	WindowMinutes   int  `yaml:"window_minutes"`
	DistinctPorts   int  `yaml:"distinct_ports"`
	Score           int  `yaml:"score"`
	CooldownMinutes int  `yaml:"cooldown_minutes"`
}

type ConnectionRateConfig struct {
	Enabled         bool `yaml:"enabled"`
	WindowMinutes   int  `yaml:"window_minutes"`
	MaxConnections  int  `yaml:"max_connections"`
	Score           int  `yaml:"score"`
	CooldownMinutes int  `yaml:"cooldown_minutes"`
}

type Finding struct {
	Kind      string
	Score     int
	Reason    string
	BlockIP   bool
	CreatedAt time.Time
}

type observation struct {
	at   time.Time
	port int
}

type windowHistory struct {
	entries []observation
	head    int
	latest  time.Time
	ports   map[int]int
}

type Pipeline struct {
	cfg Config

	portScanHistory map[string]*windowHistory
	portScanLast    map[string]time.Time
	rateHistory     map[string]*windowHistory
	rateLast        map[string]time.Time
}

func DefaultConfig() Config {
	return Config{
		Torrent: BasicConfig{
			Enabled:      true,
			Score:        100,
			BlockIPOnHit: true,
		},
		Blocked: BasicConfig{
			Enabled: true,
			Score:   10,
		},
		PortScan: PortScanConfig{
			Enabled:         true,
			WindowMinutes:   5,
			DistinctPorts:   50,
			Score:           80,
			CooldownMinutes: 5,
		},
		ConnectionRate: ConnectionRateConfig{
			Enabled:         true,
			WindowMinutes:   5,
			MaxConnections:  1500,
			Score:           60,
			CooldownMinutes: 5,
		},
	}
}

func NewPipeline(cfg Config) *Pipeline {
	cfg = withDefaults(cfg)
	return &Pipeline{
		cfg:             cfg,
		portScanHistory: make(map[string]*windowHistory),
		portScanLast:    make(map[string]time.Time),
		rateHistory:     make(map[string]*windowHistory),
		rateLast:        make(map[string]time.Time),
	}
}

func (p *Pipeline) Config() Config {
	return p.cfg
}

func (p *Pipeline) Detect(ev logwatch.Event, now time.Time) []Finding {
	if now.IsZero() {
		now = time.Now()
	}
	findings := []Finding{}

	if p.cfg.Torrent.Enabled && ev.Kind == logwatch.KindTorrent {
		findings = append(findings, Finding{
			Kind:      "torrent",
			Score:     p.cfg.Torrent.Score,
			Reason:    "torrent outbound hit",
			BlockIP:   p.cfg.Torrent.BlockIPOnHit,
			CreatedAt: now,
		})
	}
	if p.cfg.Blocked.Enabled && ev.Kind == logwatch.KindBlocked {
		findings = append(findings, Finding{
			Kind:      "blocked",
			Score:     p.cfg.Blocked.Score,
			Reason:    "blocked outbound hit",
			CreatedAt: now,
		})
	}
	if p.cfg.PortScan.Enabled {
		if finding, ok := p.detectPortScan(ev, now); ok {
			findings = append(findings, finding)
		}
	}
	if p.cfg.ConnectionRate.Enabled {
		if finding, ok := p.detectConnectionRate(ev, now); ok {
			findings = append(findings, finding)
		}
	}
	return findings
}

func (p *Pipeline) Cleanup(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	pruneHistory(p.portScanHistory, now, minutes(p.cfg.PortScan.WindowMinutes, 5))
	pruneHistory(p.rateHistory, now, minutes(p.cfg.ConnectionRate.WindowMinutes, 5))
	pruneTimes(p.portScanLast, now.Add(-minutes(p.cfg.PortScan.CooldownMinutes, 5)))
	pruneTimes(p.rateLast, now.Add(-minutes(p.cfg.ConnectionRate.CooldownMinutes, 5)))
}

func pruneHistory(history map[string]*windowHistory, now time.Time, window time.Duration) {
	for key, state := range history {
		state.advance(now, window)
		if state.head == len(state.entries) {
			delete(history, key)
		}
	}
}

func pruneTimes(values map[string]time.Time, cutoff time.Time) {
	for key, value := range values {
		if value.Before(cutoff) {
			delete(values, key)
		}
	}
}

func (p *Pipeline) detectPortScan(ev logwatch.Event, now time.Time) (Finding, bool) {
	port, ok := TargetPort(ev.Target)
	if !ok {
		return Finding{}, false
	}
	key := actorKey(ev)
	window := minutes(p.cfg.PortScan.WindowMinutes, 5)
	state := p.portScanHistory[key]
	if state == nil {
		state = &windowHistory{ports: make(map[int]int)}
		p.portScanHistory[key] = state
	}
	_, distinct := state.add(now, window, port)
	if distinct < defaultInt(p.cfg.PortScan.DistinctPorts, 8) {
		return Finding{}, false
	}
	if !cooldownReady(p.portScanLast[key], now, minutes(p.cfg.PortScan.CooldownMinutes, 5)) {
		return Finding{}, false
	}
	p.portScanLast[key] = now
	return Finding{
		Kind:      "port_scan",
		Score:     p.cfg.PortScan.Score,
		Reason:    fmt.Sprintf("distinct destination ports in window: %d", distinct),
		CreatedAt: now,
	}, true
}

func (p *Pipeline) detectConnectionRate(ev logwatch.Event, now time.Time) (Finding, bool) {
	key := actorKey(ev)
	window := minutes(p.cfg.ConnectionRate.WindowMinutes, 5)
	state := p.rateHistory[key]
	if state == nil {
		state = &windowHistory{}
		p.rateHistory[key] = state
	}
	count, _ := state.add(now, window, 0)

	threshold := defaultInt(p.cfg.ConnectionRate.MaxConnections, 300)
	if count < threshold {
		return Finding{}, false
	}
	if !cooldownReady(p.rateLast[key], now, minutes(p.cfg.ConnectionRate.CooldownMinutes, 5)) {
		return Finding{}, false
	}
	p.rateLast[key] = now
	return Finding{
		Kind:      "connection_rate",
		Score:     p.cfg.ConnectionRate.Score,
		Reason:    fmt.Sprintf("connections in window: %d", count),
		CreatedAt: now,
	}, true
}

func TargetPort(target string) (int, bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		return 0, false
	}
	if _, port, err := net.SplitHostPort(target); err == nil {
		return parsePort(port)
	}
	idx := strings.LastIndex(target, ":")
	if idx < 0 || idx == len(target)-1 {
		return 0, false
	}
	return parsePort(target[idx+1:])
}

func parsePort(port string) (int, bool) {
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

func withDefaults(cfg Config) Config {
	def := DefaultConfig()
	if cfg.Torrent.Score <= 0 {
		cfg.Torrent.Score = def.Torrent.Score
	}
	if cfg.Blocked.Score <= 0 {
		cfg.Blocked.Score = def.Blocked.Score
	}
	if cfg.PortScan.Score <= 0 {
		cfg.PortScan.Score = def.PortScan.Score
	}
	if cfg.ConnectionRate.Score <= 0 {
		cfg.ConnectionRate.Score = def.ConnectionRate.Score
	}
	return cfg
}

func (h *windowHistory) advance(now time.Time, window time.Duration) {
	if now.Before(h.latest) {
		return
	}
	h.latest = now
	cutoff := now.Add(-window)
	for h.head < len(h.entries) && h.entries[h.head].at.Before(cutoff) {
		if h.ports != nil {
			port := h.entries[h.head].port
			h.ports[port]--
			if h.ports[port] == 0 {
				delete(h.ports, port)
			}
		}
		h.head++
	}
	if h.head == len(h.entries) {
		h.entries = nil
		h.head = 0
	} else if h.head >= 64 && h.head >= len(h.entries)/2 {
		copy(h.entries, h.entries[h.head:])
		h.entries = h.entries[:len(h.entries)-h.head]
		h.head = 0
	}
}

func (h *windowHistory) add(now time.Time, window time.Duration, port int) (int, int) {
	if !now.Before(h.latest) {
		h.advance(now, window)
		h.entries = append(h.entries, observation{at: now, port: port})
		if h.ports != nil {
			h.ports[port]++
			return len(h.entries) - h.head, len(h.ports)
		}
		return len(h.entries) - h.head, 0
	}

	// A late event is evaluated at its own time. Future observations stay stored
	// for later events, but must not contribute to this event's window.
	start := h.head + sort.Search(len(h.entries)-h.head, func(i int) bool {
		return !h.entries[h.head+i].at.Before(now.Add(-window))
	})
	end := h.head + sort.Search(len(h.entries)-h.head, func(i int) bool {
		return h.entries[h.head+i].at.After(now)
	})
	count := end - start + 1
	if h.ports == nil {
		if !now.Before(h.latest.Add(-window)) {
			h.insert(end, observation{at: now})
		}
		return count, 0
	}
	ports := map[int]struct{}{port: {}}
	for _, obs := range h.entries[start:end] {
		ports[obs.port] = struct{}{}
	}
	if !now.Before(h.latest.Add(-window)) {
		h.insert(end, observation{at: now, port: port})
		h.ports[port]++
	}
	return count, len(ports)
}

func (h *windowHistory) insert(index int, obs observation) {
	h.entries = append(h.entries, observation{})
	copy(h.entries[index+1:], h.entries[index:])
	h.entries[index] = obs
}

func cooldownReady(last time.Time, now time.Time, cooldown time.Duration) bool {
	return last.IsZero() || !last.Add(cooldown).After(now)
}

func minutes(value int, fallback int) time.Duration {
	return time.Duration(defaultInt(value, fallback)) * time.Minute
}

func defaultInt(value int, fallback int) int {
	if value > 0 {
		return value
	}
	return fallback
}

func actorKey(ev logwatch.Event) string {
	if ev.Email != "" {
		return "email:" + ev.Email
	}
	return "ip:" + ev.SourceIP
}
