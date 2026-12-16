package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type Firewall interface {
	Setup(ctx context.Context) error
	Block(ctx context.Context, ip string) error
	Unblock(ctx context.Context, ip string) error
	DropConnections(ctx context.Context, ip string) error
}

type Runner interface {
	Run(ctx context.Context, name string, args ...string) error
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) error {
	_, err := (ExecRunner{}).Output(ctx, name, args...)
	return err
}

type commandError struct {
	err    error
	detail string
	code   int
}

func (e *commandError) Error() string { return e.err.Error() + ": " + e.detail }
func (e *commandError) Unwrap() error { return e.err }

func (ExecRunner) Output(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		detail := strings.TrimSpace(string(out))
		if len(detail) > 512 {
			detail = detail[:512]
		}
		code := -1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
		return "", &commandError{err, detail, code}
	}
	if len(out) > 1<<20 {
		return "", errors.New("firewall command output too large")
	}
	return string(out), nil
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,27}$`)

func validateChain(chain string) error {
	if !identifier.MatchString(chain) {
		return fmt.Errorf("invalid firewall chain: %q", chain)
	}
	switch strings.ToUpper(chain) {
	case "INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING":
		return fmt.Errorf("reserved firewall chain: %q", chain)
	}
	return nil
}

func missing(err error, markers ...string) bool {
	if err == nil {
		return false
	}
	var ce *commandError
	if !errors.As(err, &ce) {
		return false
	}
	if ce.code != 1 {
		return false
	}
	for _, marker := range markers {
		if strings.Contains(strings.ToLower(ce.detail), marker) {
			return true
		}
	}
	return false
}

func dropConnections(ctx context.Context, runner Runner, ip string) error {
	var errs []error
	for _, direction := range []string{"-s", "-d"} {
		args := []string{"-D", direction, ip}
		if isIPv6(ip) {
			args = append([]string{"-f", "ipv6"}, args...)
		}
		if err := runner.Run(ctx, "conntrack", args...); err != nil && !missing(err, "0 flow entries", "0 entries") {
			errs = append(errs, fmt.Errorf("conntrack %s: %w", direction, err))
		}
	}
	return errors.Join(errs...)
}

func New(backend string, chain string) (Firewall, error) {
	if err := validateChain(chain); err != nil {
		return nil, err
	}
	switch backend {
	case "iptables":
		return &IPTables{Chain: chain, Runner: ExecRunner{}}, nil
	case "nft":
		return &NFTables{Table: chain, Chain: chain, Runner: ExecRunner{}}, nil
	case "noop":
		return &Noop{}, nil
	default:
		return nil, fmt.Errorf("unsupported firewall backend: %s", backend)
	}
}

func isIPv6(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() == nil
}

func validateIP(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid ip: %s", ip)
	}
	return nil
}
