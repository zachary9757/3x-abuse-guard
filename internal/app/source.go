package app

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
)

// An operator must confirm the topology. Xray cannot tell us that a TCP
// peer belongs to a shared NAT, load balancer or transparent relay.
func directSources(cfg config.Config, generated map[string]any) map[string]bool {
	allowed := make(map[string]bool)
	if ok, _ := hasExpectedAccessLog(generated, expectedLog(cfg.Xray)); !ok {
		return allowed
	}
	for _, raw := range list(generated["inbounds"]) {
		in, ok := raw.(map[string]any)
		tag := stringValue(in["tag"])
		if !ok || tag == "" || !slices.Contains(cfg.Firewall.TrustedInbounds, tag) {
			continue
		}
		if _, duplicate := allowed[tag]; duplicate {
			allowed[tag] = false
			continue
		}
		allowed[tag] = directTCP(in)
	}
	return allowed
}

func directTCP(in map[string]any) bool {
	listen := strings.Trim(stringValue(in["listen"]), "[]")
	if listen != "" {
		ip := net.ParseIP(listen)
		if ip == nil || ip.IsLoopback() {
			return false
		}
	}
	switch strings.ToLower(stringValue(in["protocol"])) {
	case "vless", "vmess", "trojan":
	case "shadowsocks":
		settings, _ := in["settings"].(map[string]any)
		if !strings.EqualFold(stringValue(settings["network"]), "tcp") {
			return false
		}
	default:
		return false
	}
	stream, ok := in["streamSettings"].(map[string]any)
	if !ok {
		return false
	}
	if stream["network"] == nil {
		return false
	}
	for key, value := range stream {
		if value == nil {
			continue
		}
		switch strings.ToLower(key) {
		case "network", "method":
			// Xray's method overrides network. Require every spelling to agree on TCP.
			transport, _ := value.(string)
			if !strings.EqualFold(transport, "tcp") && !strings.EqualFold(transport, "raw") {
				return false
			}
		case "tcpsettings", "rawsettings", "sockopt":
			settings, ok := value.(map[string]any)
			if !ok {
				return false
			}
			for name, v := range settings {
				if strings.EqualFold(name, "acceptProxyProtocol") && v != nil && v != false {
					return false
				}
			}
		case "finalmask":
			if !directTCPMasks(value) {
				return false
			}
		}
	}
	return true
}

// Xray can replace the peer address from a PROXY header at any TCP mask
// layer, independently of the legacy acceptProxyProtocol settings.
func directTCPMasks(value any) bool {
	mask, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for key, raw := range mask {
		if !strings.EqualFold(key, "tcp") || raw == nil {
			continue
		}
		layers, ok := raw.([]any)
		if !ok {
			return false
		}
		for _, layer := range layers {
			m, _ := layer.(map[string]any)
			kind, _ := m["type"].(string)
			for name := range m {
				if name != "type" && strings.EqualFold(name, "type") {
					return false // Ambiguous or noncanonical type field.
				}
			}
			switch strings.ToLower(kind) {
			case "filter", "header-custom", "fragment", "sudoku", "xmc":
			default:
				// Includes proxy-protocol and unrecognized masks.
				return false
			}
		}
	}
	return true
}

func expectedLog(c config.XrayConfig) string {
	if c.PanelAccessLog != "" {
		return c.PanelAccessLog
	}
	return c.AccessLog
}

func (a *App) loadSources(ctx context.Context) map[string]bool {
	if a.panel == nil || !a.enforceFirewall() || len(a.Config.Firewall.TrustedInbounds) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, a.Config.PanelTimeout())
	defer cancel()
	generated, err := a.panel.GetConfigJSON(ctx)
	if err != nil {
		a.Logger.Printf("IP blocking suspended, cannot inspect panel: %v", err)
		return nil
	}
	status, err := a.panel.GetServerStatus(ctx)
	if err != nil || status.Xray == nil || status.Xray.State != "running" || status.Xray.ErrorMsg != "" {
		a.Logger.Printf("IP blocking suspended, Xray runtime not confirmed healthy")
		return nil
	}
	result := directSources(a.Config, generated)
	for _, tag := range a.Config.Firewall.TrustedInbounds {
		if !result[tag] {
			a.Logger.Printf("IP blocking unavailable for inbound %q, check doctor", tag)
		}
	}
	return result
}

func (a *App) refreshSources(ctx context.Context, updates chan<- map[string]bool) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next := a.loadSources(ctx)
			select {
			case updates <- next:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (a *App) markSource(ev *logwatch.Event) {
	ev.UntrustedSource = a.firewallUnavailable || !a.sources[ev.Inbound] || ev.SourceNetwork == "udp"
}

func sourceChecks(cfg config.Config, generated map[string]any) []Check {
	allowed := directSources(cfg, generated)
	var checks []Check
	for _, tag := range cfg.Firewall.TrustedInbounds {
		checks = append(checks, Check{"source IP " + tag, allowed[tag], fmt.Sprintf("eligible direct TCP=%t; check PROXY protocol (including finalmask.tcp), shared NAT and bypass_ips before host-wide blocking", allowed[tag])})
	}
	if len(checks) == 0 {
		checks = append(checks, Check{"source IP", true, "no firewall.trusted_inbounds configured; no new IP blocks"})
	}
	return checks
}
