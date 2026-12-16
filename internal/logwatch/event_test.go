package logwatch

import "testing"

func TestParseLineTorrentIPv4(t *testing.T) {
	line := "2026/06/10 09:00:58.762908 from 183.208.48.85:6148 accepted tcp:example.com:443 [inbound-57579 >> TORRENT] email: alice"
	ev, ok := ParseLine(line, "TORRENT", "blocked")
	if !ok {
		t.Fatal("expected parse")
	}
	if ev.Time.Nanosecond() != 762908000 || ev.SourceIP != "183.208.48.85" || ev.Email != "alice" || ev.Kind != KindTorrent {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestParseLineBlockedIPv6(t *testing.T) {
	line := "2026/06/10 09:00:58 from [2001:db8::1]:6148 accepted tcp:1.1.1.1:25 [inbound-1 >> blocked]"
	ev, ok := ParseLine(line, "TORRENT", "blocked")
	if !ok {
		t.Fatal("expected parse")
	}
	if ev.SourceIP != "2001:db8::1" || ev.Email != "" || ev.Kind != KindBlocked {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestParseLineBlockedSingleArrow(t *testing.T) {
	line := "2026/06/10 09:00:58 from 183.208.48.85:6148 accepted tcp:1.1.1.1:25 [inbound-57570 -> blocked] email: alice"
	ev, ok := ParseLine(line, "TORRENT", "blocked")
	if !ok {
		t.Fatal("expected parse")
	}
	if ev.Inbound != "inbound-57570" || ev.Outbound != "blocked" || ev.Kind != KindBlocked {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestParseLineBlockedDetourArrow(t *testing.T) {
	line := "2026/06/10 09:00:58 from 183.208.48.85:6148 accepted tcp:1.1.1.1:25 [inbound-57570 ==> blocked] email: alice"
	ev, ok := ParseLine(line, "TORRENT", "blocked")
	if !ok {
		t.Fatal("expected parse")
	}
	if ev.Inbound != "inbound-57570" || ev.Outbound != "blocked" || ev.Kind != KindBlocked {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestParseLineNormal(t *testing.T) {
	line := "2026/06/10 09:00:58 from 183.208.48.85:6148 accepted tcp:example.com:443 [inbound-1 >> direct] email: bob"
	ev, ok := ParseLine(line, "TORRENT", "blocked")
	if !ok {
		t.Fatal("expected parse")
	}
	if ev.Kind != KindNormal {
		t.Fatalf("unexpected kind: %s", ev.Kind)
	}
}

func TestParseLineRejectsInvalidTime(t *testing.T) {
	line := "2026/02/30 09:00:58 from 183.208.48.85:6148 accepted tcp:example.com:443 [inbound-1 >> direct] email: alice"
	if _, ok := ParseLine(line, "TORRENT", "blocked"); ok {
		t.Fatal("invalid timestamp accepted")
	}
}

func TestParseLineSourceValidationAndNetwork(t *testing.T) {
	tests := []struct {
		name, source, email, ip, network string
		ok                               bool
	}{
		{"tcp IPv6", "tcp:[2001:0db8::1]:6148", "alice", "2001:db8::1", "tcp", true},
		{"udp mapped IPv4", "udp:[::ffff:192.0.2.1]:6148", "alice", "192.0.2.1", "udp", true},
		{"domain with email", "tcp:example.com:6148", "alice", "", "tcp", true},
		{"domain without email", "tcp:example.com:6148", "", "", "tcp", false},
		{"masked with email", "tcp:***:6148", "alice", "", "tcp", true},
		{"masked without email", "tcp:***:6148", "", "", "tcp", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := "2026/06/10 09:00:58 from " + tt.source + " accepted udp:example.com:443 [inbound-1 >> direct]"
			if tt.email != "" {
				line += " email: " + tt.email
			}
			ev, ok := ParseLine(line, "TORRENT", "blocked")
			if ok != tt.ok {
				t.Fatalf("parse ok = %v, want %v", ok, tt.ok)
			}
			if ok && (ev.SourceIP != tt.ip || ev.SourceNetwork != tt.network || ev.Network != "udp" || ev.Email != tt.email || ev.Inbound != "inbound-1") {
				t.Fatalf("unexpected event: %+v", ev)
			}
		})
	}
}
