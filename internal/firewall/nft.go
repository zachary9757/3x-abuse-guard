package firewall

import (
	"context"
	"fmt"
	"strings"
)

type NFTables struct {
	Table  string
	Chain  string
	Runner Runner
}

const (
	nftSet4 = "blocked4"
	nftSet6 = "blocked6"
)

func (f *NFTables) Setup(ctx context.Context) error {
	if err := f.validate(); err != nil {
		return err
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	if err := f.ensureTable(ctx); err != nil {
		return err
	}
	if err := f.ensureSet(ctx, nftSet4, "ipv4_addr"); err != nil {
		return err
	}
	if err := f.ensureSet(ctx, nftSet6, "ipv6_addr"); err != nil {
		return err
	}
	if err := f.ensureChain(ctx); err != nil {
		return err
	}
	reader, ok := f.Runner.(interface {
		Output(context.Context, string, ...string) (string, error)
	})
	if !ok {
		return fmt.Errorf("nft runner cannot inspect chain rules")
	}
	out, err := reader.Output(ctx, "nft", "list", "chain", "inet", f.Table, f.Chain)
	if err != nil {
		return fmt.Errorf("nft inspect chain rules: %w", err)
	}
	if !ownedNFTChain(out, f.Chain) {
		return fmt.Errorf("nft chain %s contains foreign or unexpected rules", f.Chain)
	}
	for _, rule := range []struct{ family, set string }{{"ip", nftSet4}, {"ip6", nftSet6}} {
		needle := rule.family + " saddr @" + rule.set + " drop"
		if !hasNFTRule(out, needle) {
			if err := f.Runner.Run(ctx, "nft", "add", "rule", "inet", f.Table, f.Chain, rule.family, "saddr", "@"+rule.set, "drop"); err != nil {
				return fmt.Errorf("nft add %s rule: %w", rule.family, err)
			}
		}
	}
	return nil
}

func ownedNFTChain(output, chain string) bool {
	if !strings.Contains(output, "chain "+chain+" {") || !strings.Contains(output, "type filter hook prerouting priority raw; policy accept;") {
		return false
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "}" || line == "table inet "+chain+" {" || line == "chain "+chain+" {" || line == "type filter hook prerouting priority raw; policy accept;" || strings.HasPrefix(line, "ip saddr @"+nftSet4+" drop") || strings.HasPrefix(line, "ip6 saddr @"+nftSet6+" drop") {
			continue
		}
		return false
	}
	return true
}

func hasNFTRule(output, needle string) bool {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == needle || strings.HasPrefix(line, needle+" ") {
			return true
		}
	}
	return false
}

func (f *NFTables) validate() error {
	if err := validateChain(f.Table); err != nil {
		return err
	}
	if err := validateChain(f.Chain); err != nil {
		return err
	}
	if f.Table != f.Chain {
		return fmt.Errorf("nft table and chain must match")
	}
	return nil
}

func (f *NFTables) ensureTable(ctx context.Context) error {
	if err := f.Runner.Run(ctx, "nft", "list", "table", "inet", f.Table); err == nil {
		return nil
	} else if !missing(err, "no such file or directory") {
		return fmt.Errorf("nft inspect table: %w", err)
	}
	if err := f.Runner.Run(ctx, "nft", "add", "table", "inet", f.Table); err != nil {
		return fmt.Errorf("nft create table failed: %w", err)
	}
	return nil
}

func (f *NFTables) ensureSet(ctx context.Context, name, addressType string) error {
	if err := f.Runner.Run(ctx, "nft", "list", "set", "inet", f.Table, name); err == nil {
		return nil
	} else if !missing(err, "no such file or directory") {
		return fmt.Errorf("nft inspect set %s: %w", name, err)
	}
	if err := f.Runner.Run(ctx, "nft", "add", "set", "inet", f.Table, name, "{", "type", addressType, ";", "}"); err != nil {
		return fmt.Errorf("nft create set %s failed: %w", name, err)
	}
	return nil
}

func (f *NFTables) ensureChain(ctx context.Context) error {
	if err := f.Runner.Run(ctx, "nft", "list", "chain", "inet", f.Table, f.Chain); err == nil {
		return nil
	} else if !missing(err, "no such file or directory") {
		return fmt.Errorf("nft inspect chain: %w", err)
	}
	if err := f.Runner.Run(ctx, "nft", "add", "chain", "inet", f.Table, f.Chain, "{", "type", "filter", "hook", "prerouting", "priority", "raw", ";", "policy", "accept", ";", "}"); err != nil {
		return fmt.Errorf("nft create chain failed: %w", err)
	}
	return nil
}

func (f *NFTables) Block(ctx context.Context, ip string) error {
	if err := f.validate(); err != nil {
		return err
	}
	if err := validateIP(ip); err != nil {
		return err
	}
	set := nftSet4
	if isIPv6(ip) {
		set = nftSet6
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	if err := f.Runner.Run(ctx, "nft", "get", "element", "inet", f.Table, set, "{", ip, "}"); err == nil {
		return nil
	} else if !missing(err, "no such file or directory") {
		return fmt.Errorf("nft inspect element: %w", err)
	}
	if err := f.Runner.Run(ctx, "nft", "list", "set", "inet", f.Table, set); err != nil {
		return fmt.Errorf("nft inspect parent set: %w", err)
	}
	if err := f.Runner.Run(ctx, "nft", "add", "element", "inet", f.Table, set, "{", ip, "}"); err != nil {
		return fmt.Errorf("nft block failed: %w", err)
	}
	return nil
}

func (f *NFTables) Unblock(ctx context.Context, ip string) error {
	if err := f.validate(); err != nil {
		return err
	}
	if err := validateIP(ip); err != nil {
		return err
	}
	set := nftSet4
	if isIPv6(ip) {
		set = nftSet6
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	if err := f.Runner.Run(ctx, "nft", "get", "element", "inet", f.Table, set, "{", ip, "}"); err != nil {
		if !missing(err, "no such file or directory") {
			return fmt.Errorf("nft inspect unblock: %w", err)
		}
		if err := f.Runner.Run(ctx, "nft", "list", "set", "inet", f.Table, set); err != nil {
			return fmt.Errorf("nft inspect parent set: %w", err)
		}
		return nil
	}
	if err := f.Runner.Run(ctx, "nft", "delete", "element", "inet", f.Table, set, "{", ip, "}"); err != nil {
		return fmt.Errorf("nft unblock failed: %w", err)
	}
	return nil
}

func (f *NFTables) DropConnections(ctx context.Context, ip string) error {
	if err := validateIP(ip); err != nil {
		return err
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	return dropConnections(ctx, f.Runner, ip)
}
