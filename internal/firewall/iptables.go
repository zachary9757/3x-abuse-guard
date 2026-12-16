package firewall

import (
	"context"
	"fmt"
)

func (f *IPTables) run(ctx context.Context, bin string, args ...string) error {
	return f.Runner.Run(ctx, bin, append([]string{"-w", "5", "-t", "raw"}, args...)...)
}

type IPTables struct {
	Chain  string
	Runner Runner
}

func (f *IPTables) Setup(ctx context.Context) error {
	if err := validateChain(f.Chain); err != nil {
		return err
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	if err := f.setupBin(ctx, "iptables"); err != nil {
		return err
	}
	if err := f.setupBin(ctx, "ip6tables"); err != nil {
		return err
	}
	return nil
}

func (f *IPTables) setupBin(ctx context.Context, bin string) error {
	if err := f.run(ctx, bin, "-n", "-L", f.Chain); err != nil {
		if !missing(err, "no chain/target/match", "does not exist") {
			return fmt.Errorf("%s inspect chain: %w", bin, err)
		}
		if err := f.run(ctx, bin, "-N", f.Chain); err != nil {
			return fmt.Errorf("%s create chain failed: %w", bin, err)
		}
	}
	if err := f.run(ctx, bin, "-C", "PREROUTING", "-j", f.Chain); err != nil {
		if !missing(err, "bad rule", "does a matching rule exist") {
			return fmt.Errorf("%s inspect jump: %w", bin, err)
		}
		if err := f.run(ctx, bin, "-A", "PREROUTING", "-j", f.Chain); err != nil {
			return fmt.Errorf("%s setup failed: %w", bin, err)
		}
	}
	return nil
}

func (f *IPTables) Block(ctx context.Context, ip string) error {
	if err := validateChain(f.Chain); err != nil {
		return err
	}
	if err := validateIP(ip); err != nil {
		return err
	}
	bin := "iptables"
	if isIPv6(ip) {
		bin = "ip6tables"
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	if err := f.run(ctx, bin, "-C", f.Chain, "-s", ip, "-j", "DROP"); err == nil {
		return nil
	} else if !missing(err, "bad rule", "does a matching rule exist") {
		return fmt.Errorf("%s inspect block: %w", bin, err)
	}
	return f.run(ctx, bin, "-A", f.Chain, "-s", ip, "-j", "DROP")
}

func (f *IPTables) Unblock(ctx context.Context, ip string) error {
	if err := validateChain(f.Chain); err != nil {
		return err
	}
	if err := validateIP(ip); err != nil {
		return err
	}
	bin := "iptables"
	if isIPv6(ip) {
		bin = "ip6tables"
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	for {
		if err := f.run(ctx, bin, "-C", f.Chain, "-s", ip, "-j", "DROP"); err != nil {
			if missing(err, "bad rule", "does a matching rule exist") {
				return nil
			}
			return fmt.Errorf("%s inspect unblock: %w", bin, err)
		}
		if err := f.run(ctx, bin, "-D", f.Chain, "-s", ip, "-j", "DROP"); err != nil {
			return fmt.Errorf("%s unblock failed: %w", bin, err)
		}
	}
}

func (f *IPTables) DropConnections(ctx context.Context, ip string) error {
	if err := validateIP(ip); err != nil {
		return err
	}
	if f.Runner == nil {
		f.Runner = ExecRunner{}
	}
	return dropConnections(ctx, f.Runner, ip)
}
