package firewall

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run only inside a freshly created, private network namespace with firewall tools installed.
func TestRealBackendsInPrivateNetNS(t *testing.T) {
	if os.Getenv("ABUSE_GUARD_FIREWALL_INTEGRATION") != "1" {
		t.Skip("set ABUSE_GUARD_FIREWALL_INTEGRATION=1")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if self == init {
		t.Fatal("refusing to run in the initial network namespace")
	}
	for _, backend := range []string{"iptables", "nft"} {
		t.Run(backend, func(t *testing.T) {
			const chain = "THREEX_GUARD_TEST"
			fw, err := New(backend, chain)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := fw.Setup(ctx); err != nil {
				t.Fatal(err)
			}
			if err := fw.Block(ctx, "198.51.100.10"); err != nil {
				t.Fatal(err)
			}
			if err := fw.Block(ctx, "2001:db8::10"); err != nil {
				t.Fatal(err)
			}
			for _, ip := range []string{"198.51.100.10", "2001:db8::10"} {
				if err := fw.DropConnections(ctx, ip); err != nil {
					t.Errorf("conntrack %s: %v", ip, err)
				}
			}
			restarted, _ := New(backend, chain)
			if err := restarted.Setup(ctx); err != nil {
				t.Fatal(err)
			}
			if backend == "nft" {
				for set, address := range map[string]string{"blocked4": "198.51.100.10", "blocked6": "2001:db8::10"} {
					out, err := exec.Command("nft", "list", "set", "inet", chain, set).CombinedOutput()
					if err != nil || !strings.Contains(string(out), address) {
						t.Fatalf("set %s lost element: %s: %v", set, out, err)
					}
				}
			}
			for i := 0; i < 2; i++ {
				if err := restarted.Unblock(ctx, "198.51.100.10"); err != nil {
					t.Fatal(err)
				}
				if err := restarted.Unblock(ctx, "2001:db8::10"); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
