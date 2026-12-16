package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type recordingRunner struct {
	calls []string
	failC bool
	fail  string
}

func (r *recordingRunner) Run(_ context.Context, name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, call)
	if r.failC && strings.Contains(call, " -C ") {
		return &commandError{errors.New("exit status 1"), "Bad rule (does a matching rule exist in that chain?)", 1}
	}
	if r.fail != "" && strings.Contains(call, r.fail) {
		return errors.New("forced failure")
	}
	return nil
}

func TestIPTablesSetupReturnsIPv6Failure(t *testing.T) {
	runner := &recordingRunner{fail: "ip6tables"}
	firewall := &IPTables{Chain: "TEST", Runner: runner}
	if err := firewall.Setup(context.Background()); err == nil {
		t.Fatal("expected IPv6 setup failure")
	}
}

func TestIPTablesBlock(t *testing.T) {
	r := &recordingRunner{failC: true}
	f := &IPTables{Chain: "TEST", Runner: r}
	if err := f.Block(context.Background(), "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.calls, "\n")
	if !strings.Contains(got, "iptables -w 5 -t raw -A TEST -s 198.51.100.10 -j DROP") {
		t.Fatalf("unexpected calls:\n%s", got)
	}
}

func TestIPTablesUnknownLookupDoesNotMutate(t *testing.T) {
	r := &recordingRunner{fail: " -C "}
	f := &IPTables{Chain: "TEST", Runner: r}
	if err := f.Block(context.Background(), "198.51.100.10"); err == nil {
		t.Fatal("block accepted unknown lookup failure")
	}
	if len(r.calls) != 1 {
		t.Fatalf("unexpected mutation: %v", r.calls)
	}
	r.calls = nil
	if err := f.Unblock(context.Background(), "198.51.100.10"); err == nil {
		t.Fatal("unblock accepted unknown lookup failure")
	}
	if len(r.calls) != 1 {
		t.Fatalf("unexpected mutation: %v", r.calls)
	}
}

func TestIPTablesConntrackReportsBothDirections(t *testing.T) {
	r := &recordingRunner{fail: "conntrack"}
	f := &IPTables{Chain: "TEST", Runner: r}
	if err := f.DropConnections(context.Background(), "2001:db8::10"); err == nil {
		t.Fatal("ignored conntrack errors")
	}
	if len(r.calls) != 2 || !strings.Contains(r.calls[0], "-f ipv6") || !strings.Contains(r.calls[1], "-f ipv6") {
		t.Fatalf("calls: %v", r.calls)
	}
}

type zeroConntrackRunner struct{ calls int }

func (r *zeroConntrackRunner) Run(context.Context, string, ...string) error {
	r.calls++
	return &commandError{errors.New("exit status 1"), "0 flow entries have been deleted.", 1}
}

func TestIPTablesConntrackZeroMatches(t *testing.T) {
	r := &zeroConntrackRunner{}
	f := &IPTables{Chain: "TEST", Runner: r}
	if err := f.DropConnections(context.Background(), "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	if r.calls != 2 {
		t.Fatalf("want both directions, got %d", r.calls)
	}
}

func TestNewRejectsUnsafeChain(t *testing.T) {
	for _, chain := range []string{"INPUT", "PREROUTING", "bad;name", "-bad"} {
		if _, err := New("iptables", chain); err == nil {
			t.Fatalf("accepted %q", chain)
		}
	}
}
