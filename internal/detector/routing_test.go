package detector

import (
	"testing"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
)

func TestOnlyRuleDetoursScoreByTag(t *testing.T) {
	for _, arrow := range []string{"->", ">>", "==>"} {
		for tag, kind := range map[string]string{"bt-only": "torrent", "deny": "blocked"} {
			line := "2026/12/30 12:00:00 from 192.0.2.1:9876 accepted tcp:example.org:443 [in " + arrow + " " + tag + "] email: alice"
			ev, ok := logwatch.ParseLine(line, "bt-only", "deny")
			if !ok || ev.Outbound != tag || ev.Email != "alice" {
				t.Fatal(ev)
			}
			cfg := DefaultConfig()
			cfg.ConnectionRate.MaxConnections = 1
			cfg.PortScan.DistinctPorts = 1
			hits := NewPipeline(cfg).Detect(ev, time.Now())
			if arrow == "->" {
				if len(hits) != 3 || hits[0].Kind != kind {
					t.Fatalf("%s: %+v", line, hits)
				}
				hits = hits[1:]
			}
			if len(hits) != 2 || hits[0].Kind != "port_scan" || hits[1].Kind != "connection_rate" {
				t.Errorf("%s: %+v", line, hits)
			}
		}
	}
}
