package detector

import (
	"fmt"
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
)

func TestTargetPort(t *testing.T) {
	for _, target := range []string{"example.com:443", "198.51.100.10:22", "[2001:db8::1]:8443"} {
		if _, ok := TargetPort(target); !ok {
			t.Fatalf("expected port for %s", target)
		}
	}
	if _, ok := TargetPort("example.com"); ok {
		t.Fatal("unexpected port")
	}
}

func TestConnectionRateFinding(t *testing.T) {
	pipeline := NewPipeline(Config{
		Torrent: BasicConfig{
			Enabled: false,
			Score:   100,
		},
		Blocked: BasicConfig{
			Enabled: false,
			Score:   10,
		},
		ConnectionRate: ConnectionRateConfig{
			Enabled:        true,
			WindowMinutes:  5,
			MaxConnections: 3,
			Score:          60,
		},
	})
	now := time.Now()
	var findings []Finding
	for i := 0; i < 3; i++ {
		findings = pipeline.Detect(logwatch.Event{
			Time:     now.Add(time.Duration(i) * time.Second),
			SourceIP: "198.51.100.10",
			Target:   "example.com:443",
			Email:    "alice",
		}, now.Add(time.Duration(i)*time.Second))
	}
	if len(findings) != 1 || findings[0].Kind != "connection_rate" {
		t.Fatalf("findings = %#v", findings)
	}
}

func TestPortScanSeparatesClientsSharingSourceIP(t *testing.T) {
	pipeline := NewPipeline(Config{
		Torrent: BasicConfig{Enabled: false, Score: 100},
		Blocked: BasicConfig{Enabled: false, Score: 10},
		PortScan: PortScanConfig{
			Enabled:       true,
			WindowMinutes: 5,
			DistinctPorts: 3,
			Score:         80,
		},
		ConnectionRate: ConnectionRateConfig{Enabled: false, Score: 60},
	})
	now := time.Now()
	for i, event := range []logwatch.Event{
		{SourceIP: "127.0.0.1", Email: "alice", Target: "example.com:22"},
		{SourceIP: "127.0.0.1", Email: "bob", Target: "example.com:23"},
		{SourceIP: "127.0.0.1", Email: "alice", Target: "example.com:445"},
	} {
		if findings := pipeline.Detect(event, now.Add(time.Duration(i)*time.Second)); len(findings) != 0 {
			t.Fatalf("unexpected cross-client findings = %#v", findings)
		}
	}
	findings := pipeline.Detect(logwatch.Event{
		SourceIP: "127.0.0.1",
		Email:    "alice",
		Target:   "example.com:3389",
	}, now.Add(3*time.Second))
	if len(findings) != 1 || findings[0].Kind != "port_scan" {
		t.Fatalf("findings = %#v", findings)
	}
}

func TestCleanupRemovesInactiveActors(t *testing.T) {
	pipeline := NewPipeline(DefaultConfig())
	now := time.Now()
	event := logwatch.Event{SourceIP: "198.51.100.10", Target: "example.com:443"}
	pipeline.Detect(event, now.Add(-time.Hour))
	pipeline.Cleanup(now)

	if len(pipeline.portScanHistory) != 0 || len(pipeline.rateHistory) != 0 || len(pipeline.portScanLast) != 0 || len(pipeline.rateLast) != 0 {
		t.Fatalf("inactive state was not removed: port=%v rate=%v", pipeline.portScanHistory, pipeline.rateHistory)
	}
}

func TestLateEventExcludesFutureAndPreservesIt(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PortScan.DistinctPorts = 3
	cfg.ConnectionRate.MaxConnections = 3
	p := NewPipeline(cfg)
	base := time.Unix(1000, 0)
	event := func(port int) logwatch.Event {
		return logwatch.Event{Email: "alice", SourceIP: "198.51.100.10", Target: fmt.Sprintf("host:%d", port)}
	}
	for _, step := range []struct {
		at       time.Duration
		port     int
		expected int
	}{
		{0, 80, 0},
		{2 * time.Minute, 81, 0},
		{time.Minute, 82, 0},     // Future port 81 cannot satisfy the late event's threshold.
		{3 * time.Minute, 83, 2}, // The future port is still present.
	} {
		findings := p.Detect(event(step.port), base.Add(step.at))
		if len(findings) != step.expected {
			t.Fatalf("at %s: findings = %#v, want %d", step.at, findings, step.expected)
		}
	}
}

func TestWindowBoundaryDuplicatesAndCooldown(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PortScan.DistinctPorts = 2
	cfg.ConnectionRate.MaxConnections = 2
	p := NewPipeline(cfg)
	base := time.Unix(1000, 0)
	event := logwatch.Event{Email: "alice", Target: "one:80"}
	if got := p.Detect(event, base); len(got) != 0 {
		t.Fatal(got)
	}
	if got := p.Detect(event, base); len(got) != 1 || got[0].Kind != "connection_rate" {
		t.Fatalf("same-second duplicate = %#v", got)
	}
	event.Target = "two:81"
	if got := p.Detect(event, base.Add(5*time.Minute)); len(got) != 2 || got[0].Kind != "port_scan" || got[1].Kind != "connection_rate" {
		t.Fatalf("inclusive boundary and cooldown = %#v", got)
	}
	if got := p.Detect(event, base.Add(5*time.Minute+time.Nanosecond)); len(got) != 0 {
		t.Fatalf("cooldown = %#v", got)
	}
	p.Cleanup(base.Add(11 * time.Minute))
	if len(p.portScanHistory) != 0 || len(p.rateHistory) != 0 {
		t.Fatalf("cleanup retained history: port=%v rate=%v", p.portScanHistory, p.rateHistory)
	}
}

func TestDisabledAndAnonymousActors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PortScan.Enabled = false
	cfg.ConnectionRate.MaxConnections = 2
	p := NewPipeline(cfg)
	base := time.Unix(1000, 0)
	for _, ev := range []logwatch.Event{
		{Email: "alice", SourceIP: "same", Target: "host:80"},
		{SourceIP: "same", Target: "host:81"},
	} {
		if got := p.Detect(ev, base); len(got) != 0 {
			t.Fatalf("actors combined: %#v", got)
		}
	}
	if got := p.Detect(logwatch.Event{SourceIP: "same", Target: "host:82"}, base); len(got) != 1 || got[0].Kind != "connection_rate" {
		t.Fatalf("anonymous rate = %#v", got)
	}
	if len(p.portScanHistory) != 0 {
		t.Fatalf("disabled detector retained history: %v", p.portScanHistory)
	}
}

func BenchmarkDefaultSingleAccountSamePort(b *testing.B) {
	for _, rows := range []int{1000, 5000, 10000, 20000} {
		b.Run(fmt.Sprintf("rows_%d", rows), func(b *testing.B) {
			ev := logwatch.Event{Email: "alice", SourceIP: "198.51.100.10", Target: "host:443"}
			base := time.Unix(1000, 0)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				p := NewPipeline(DefaultConfig())
				for row := 0; row < rows; row++ {
					p.Detect(ev, base.Add(time.Duration(row)*time.Millisecond))
				}
			}
		})
	}
}
