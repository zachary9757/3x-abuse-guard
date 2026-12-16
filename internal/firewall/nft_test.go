package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type nftRunner struct {
	elementExists bool
	calls         []string
	fail          string
	rules         map[string]bool
}

func (r *nftRunner) Run(_ context.Context, name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, call)
	if strings.Contains(call, " get element ") && !r.elementExists {
		return &commandError{errors.New("exit status 1"), "No such file or directory", 1}
	}
	if r.fail != "" && strings.Contains(call, r.fail) {
		return errors.New("forced failure")
	}
	if strings.Contains(call, " add rule ") {
		if r.rules == nil {
			r.rules = make(map[string]bool)
		}
		r.rules[strings.Join(args[len(args)-4:], " ")] = true
	}
	return nil
}

func (r *nftRunner) Output(ctx context.Context, name string, args ...string) (string, error) {
	if err := r.Run(ctx, name, args...); err != nil {
		return "", err
	}
	if strings.Contains(strings.Join(args, " "), "list chain") {
		lines := []string{"table inet TEST {", "chain TEST {", "type filter hook prerouting priority raw; policy accept;"}
		for rule := range r.rules {
			lines = append(lines, rule)
		}
		lines = append(lines, "}", "}")
		return strings.Join(lines, "\n"), nil
	}
	return "", nil
}

func TestNFTablesSetupReturnsInspectFailure(t *testing.T) {
	runner := &nftRunner{fail: "list table inet TEST"}
	firewall := &NFTables{Table: "TEST", Chain: "TEST", Runner: runner}
	if err := firewall.Setup(context.Background()); err == nil {
		t.Fatal("expected inspect failure")
	}
}

func TestNFTablesUnblockReturnsDeleteFailure(t *testing.T) {
	runner := &nftRunner{elementExists: true, fail: "delete element"}
	firewall := &NFTables{Table: "TEST", Chain: "TEST", Runner: runner}
	if err := firewall.Unblock(context.Background(), "198.51.100.10"); err == nil {
		t.Fatal("expected delete failure")
	}
}

func TestNFTablesBlockAddsMissingElement(t *testing.T) {
	runner := &nftRunner{}
	fw := &NFTables{Table: "TEST", Chain: "TEST", Runner: runner}

	if err := fw.Block(context.Background(), "198.51.100.10"); err != nil {
		t.Fatal(err)
	}

	got := strings.Join(runner.calls, "\n")
	if !strings.Contains(got, "nft get element inet TEST blocked4 { 198.51.100.10 }") {
		t.Fatalf("missing element lookup:\n%s", got)
	}
	if !strings.Contains(got, "nft add element inet TEST blocked4 { 198.51.100.10 }") {
		t.Fatalf("missing element add:\n%s", got)
	}
}

func TestNFTablesBlockSkipsExistingElement(t *testing.T) {
	runner := &nftRunner{elementExists: true}
	fw := &NFTables{Table: "TEST", Chain: "TEST", Runner: runner}

	if err := fw.Block(context.Background(), "2001:db8::10"); err != nil {
		t.Fatal(err)
	}

	if len(runner.calls) != 1 || !strings.Contains(runner.calls[0], "blocked6") {
		t.Fatalf("calls = %v", runner.calls)
	}
}

func TestNFTablesUnknownElementLookupDoesNotMutate(t *testing.T) {
	r := &nftRunner{elementExists: true, fail: "get element"}
	f := &NFTables{Table: "TEST", Chain: "TEST", Runner: r}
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

func TestNFTablesSetupNeverFlushes(t *testing.T) {
	r := &nftRunner{}
	f := &NFTables{Table: "TEST", Chain: "TEST", Runner: r}
	for range 2 {
		if err := f.Setup(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for _, call := range r.calls {
		if strings.Contains(call, "flush") || strings.Contains(call, "delete") {
			t.Fatalf("destructive setup: %s", call)
		}
	}
	adds := 0
	for _, call := range r.calls {
		if strings.Contains(call, " add rule ") {
			adds++
		}
	}
	if adds != 2 {
		t.Fatalf("expected one rule per family, got %d: %v", adds, r.calls)
	}
}

func TestOwnedNFTChainRejectsForeignRule(t *testing.T) {
	out := "table inet TEST {\nchain TEST {\ntype filter hook prerouting priority raw; policy accept;\n tcp dport 22 accept\n}\n}"
	if ownedNFTChain(out, "TEST") {
		t.Fatal("accepted foreign chain rule")
	}
}
