package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
	"github.com/zachary9757/3x-abuse-guard/internal/logwatch"
	"github.com/zachary9757/3x-abuse-guard/internal/panel"
)

type Check struct {
	Name    string
	OK      bool
	Message string
}

func openLog(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("access log must be a readable regular file")
	}
	return os.Open(path)
}

// Only the final complete record can be compared with the file's write time.
// Old files, partial writes and arbitrary delays cannot establish a time zone.
func inspectLogClock(file *os.File, cfg config.XrayConfig, loc *time.Location) (string, error) {
	zone := fmt.Sprintf("TZ=%s (%s)", loc, time.Now().In(loc).Format("-07:00"))
	unknown := "warning: " + zone + " unverified, run doctor after fresh Xray traffic"
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("access log must be a readable regular file")
	}
	if info.Size() == 0 || time.Since(info.ModTime()).Abs() > 5*time.Minute {
		return unknown, nil
	}
	size := min(info.Size(), 64<<10)
	buf := make([]byte, size)
	if _, err := file.ReadAt(buf, info.Size()-size); err != nil || buf[len(buf)-1] != '\n' {
		return unknown, nil
	}
	buf = buf[:len(buf)-1]
	start := bytes.LastIndexByte(buf, '\n') + 1
	if start == 0 && size < info.Size() {
		return unknown, nil
	}
	event, ok := logwatch.ParseLineInLocation(string(buf[start:]), cfg.TorrentTag, cfg.BlockedTag, loc)
	if !ok {
		return unknown, nil
	}
	delta := event.Time.Sub(info.ModTime())
	if delta.Abs() <= time.Minute {
		return zone + " matches latest access log write", nil
	}
	// A whole quarter-hour offset is consistent with a different civil time zone.
	offset := delta.Round(15 * time.Minute)
	if offset.Abs() <= 26*time.Hour && (delta-offset).Abs() <= time.Minute {
		return "", fmt.Errorf("%s: latest access log timestamp differs from file mtime by about %s. Check Xray TZ, clock and log delivery. Set TZ in the Guard env file or use --log-timezone", zone, offset)
	}
	return unknown, nil
}

func Doctor(ctx context.Context, cfg config.Config) []Check {
	effective := buildPolicyConfig(cfg)
	checks := []Check{{"policy", true, fmt.Sprintf("mode=%s backend=%s; email > inbound > traffic > default; notify-only low confidence traffic stays protected; profiles=%+v traffic=%v", cfg.Policy.Mode, cfg.Firewall.Backend, effective.Profiles, effective.Assignments.Traffic)}}

	logFile, err := openLog(cfg.Xray.AccessLog)
	if err != nil {
		checks = append(checks, Check{"access log", false, err.Error()})
	} else {
		message, clockErr := inspectLogClock(logFile, cfg.Xray, time.Local)
		if clockErr != nil {
			checks = append(checks, Check{"access log", false, clockErr.Error()})
		} else {
			checks = append(checks, Check{"access log", true, cfg.Xray.AccessLog + " " + message})
		}
		_ = logFile.Close()
	}

	client, authMode, err := newPanelClient(cfg)
	if err != nil {
		checks = append(checks, Check{"panel auth", false, err.Error()})
		return checks
	}
	checks = append(checks, Check{"panel auth", true, authMode})

	xrayConfig, err := client.GetConfigJSON(ctx)
	if err != nil {
		checks = append(checks, Check{"panel api", false, panelAPIErrorMessage(err)})
		return checks
	}
	checks = append(checks, Check{"panel api", true, cfg.Panel.BaseURL})
	checks = append(checks, sourceChecks(cfg, xrayConfig)...)
	inbounds, err := client.GetInbounds(ctx)
	if err != nil {
		checks = append(checks, Check{"native TUIC attribution", false, "cannot inspect panel inbounds: " + panelAPIErrorMessage(err)})
		checks = append(checks, Check{"kernel AmneziaWG protection", false, "cannot inspect panel inbounds: " + panelAPIErrorMessage(err)})
	} else {
		checks = append(checks, inspectNativeTUIC(inbounds, xrayConfig))
		checks = append(checks, inspectKernelAmneziaWG(inbounds))
		checks = append(checks, inspectRecentAccessLog(cfg, inbounds, xrayConfig))
	}
	status, err := client.GetServerStatus(ctx)
	switch {
	case err != nil:
		checks = append(checks, Check{"xray runtime", false, panelAPIErrorMessage(err)})
	case status.Xray == nil || strings.TrimSpace(status.Xray.State) == "":
		checks = append(checks, Check{"xray runtime", false, "panel status has no Xray state; cannot verify runtime health"})
	case strings.TrimSpace(status.Xray.ErrorMsg) != "":
		checks = append(checks, Check{"xray runtime", false, status.Xray.ErrorMsg})
	case status.Xray.State != "running":
		checks = append(checks, Check{"xray runtime", false, "Xray is " + status.Xray.State})
	default:
		message := "Xray is running"
		if version := strings.TrimSpace(status.Xray.Version); version != "" {
			message += " (" + version + ")"
		}
		checks = append(checks, Check{"xray runtime", true, message + "; panel reports no config error"})
	}

	checks = append(checks, inspectXrayConfig(xrayConfig, cfg)...)
	return checks
}

func panelAPIErrorMessage(err error) string {
	status, ok := panel.StatusCode(err)
	if !ok {
		return err.Error()
	}
	switch status {
	case 401:
		return err.Error() + "; token or login credentials are invalid, expired, or rotated"
	case 403:
		return err.Error() + "; 3x-ui API token requires admin scope; for login auth verify cookie and CSRF refresh"
	default:
		return err.Error()
	}
}

func inspectNativeTUIC(inbounds []panel.Inbound, xrayConfig map[string]any) Check {
	generated := map[string]map[string]any{}
	for _, raw := range list(xrayConfig["inbounds"]) {
		inbound, ok := raw.(map[string]any)
		if ok {
			generated[stringValue(inbound["tag"])] = inbound
		}
	}

	var unsupported []string
	var missing []string
	for _, inbound := range inbounds {
		if !inbound.Enable || inbound.NodeID != nil || !strings.EqualFold(inbound.Protocol, "tuic") {
			continue
		}
		relay, ok := generated[inbound.Tag]
		if !ok {
			missing = append(missing, inbound.Tag)
			continue
		}
		settings, _ := relay["settings"].(map[string]any)
		listen := strings.Trim(stringValue(relay["listen"]), "[]")
		identified := false
		switch strings.ToLower(stringValue(relay["protocol"])) {
		case "trojan":
			identified = relayAccountsValid(list(settings["clients"]), "email", "password")
		case "socks":
			identified = settings["auth"] == "password" && relayAccountsValid(proxyAccounts(settings), "user", "pass")
		}
		if (listen != "127.0.0.1" && listen != "::1") || !identified {
			unsupported = append(unsupported, inbound.Tag)
		}
	}
	if len(missing) > 0 {
		return Check{"native TUIC attribution", false, fmt.Sprintf("enabled local TUIC inbounds %v have no matching generated Xray relay", missing)}
	}
	if len(unsupported) > 0 {
		return Check{"native TUIC attribution", false, fmt.Sprintf("enabled local TUIC inbounds %v require a loopback Trojan relay with email and password for each client or a SOCKS relay with username and password for each account; Xray access logs cannot reliably attribute abuse to a client", unsupported)}
	}
	return Check{"native TUIC attribution", true, "local native TUIC relay structure is compatible; client email in access logs requires a recent sample"}
}

func relayAccountsValid(accounts []any, fields ...string) bool {
	for _, raw := range accounts {
		account, _ := raw.(map[string]any)
		for _, field := range fields {
			value, _ := account[field].(string)
			if strings.TrimSpace(value) == "" {
				return false
			}
		}
	}
	return len(accounts) > 0
}

func amneziaWGKernelMode(inbound panel.Inbound) (kernel, valid bool) {
	var settings struct {
		Server *struct {
			KernelMode bool `json:"kernelMode"`
		} `json:"server"`
	}
	raw := inbound.Settings
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err == nil {
		raw = []byte(encoded)
	}
	if err := json.Unmarshal(raw, &settings); err != nil || settings.Server == nil {
		return false, false
	}
	return settings.Server.KernelMode, true
}

func inspectKernelAmneziaWG(inbounds []panel.Inbound) Check {
	var unsupported, invalid []string
	for _, inbound := range inbounds {
		if !inbound.Enable || inbound.NodeID != nil || !strings.EqualFold(inbound.Protocol, "amneziawg") {
			continue
		}
		kernel, valid := amneziaWGKernelMode(inbound)
		if !valid {
			invalid = append(invalid, inbound.Tag)
			continue
		}
		if kernel {
			unsupported = append(unsupported, inbound.Tag)
		}
	}
	if len(unsupported) > 0 || len(invalid) > 0 {
		return Check{"kernel AmneziaWG protection", false, fmt.Sprintf("kernel-mode local AmneziaWG inbounds %v bypass Xray access logs and abuse rules; disable kernel mode for guard protection; cannot inspect settings for %v", unsupported, invalid)}
	}
	return Check{"kernel AmneziaWG protection", true, "no enabled local kernel-mode AmneziaWG inbound found; remote inbounds require doctor on their node"}
}

// inspectRecentAccessLog reads only the end of the host-visible file. Relay
// configuration alone does not prove that the running core emits identities.
func inspectRecentAccessLog(cfg config.Config, inbounds []panel.Inbound, generated map[string]any) Check {
	enabled := make(map[string]bool)
	type sample struct {
		latest         string
		count, missing int
	}
	local := map[string]*sample{}
	for _, inbound := range inbounds {
		if inbound.Enable && inbound.NodeID == nil {
			if strings.EqualFold(inbound.Protocol, "amneziawg") {
				if kernel, _ := amneziaWGKernelMode(inbound); kernel {
					continue // Diagnosed separately, no Xray relay expected.
				}
			}
			enabled[inbound.Tag] = true
		}
	}
	for _, raw := range list(generated["inbounds"]) {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		tag := stringValue(m["tag"])
		if !enabled[tag] {
			continue
		}
		delete(enabled, tag)
		if isUserFacingInbound(m) {
			local[tag] = &sample{}
		}
	}
	if len(enabled) > 0 {
		var missing []string
		for tag := range enabled {
			missing = append(missing, tag)
		}
		sort.Strings(missing)
		return Check{"recent access log", false, fmt.Sprintf("enabled local inbounds %v missing from generated Xray configuration; verify node placement and relay settings", missing)}
	}
	if len(local) == 0 {
		return Check{"recent access log", true, "no local enabled user inbounds to sample"}
	}
	file, err := openLog(cfg.Xray.AccessLog)
	if err != nil {
		return Check{"recent access log", false, "recent access log unavailable: " + err.Error()}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return Check{"recent access log", false, "recent access log must be a readable regular file"}
	}
	const maxSampleBytes int64 = 64 << 10
	start := info.Size() - maxSampleBytes
	if start < 0 {
		start = 0
	}
	buffer := make([]byte, info.Size()-start)
	count, err := file.ReadAt(buffer, start)
	if err != nil && count == 0 {
		return Check{"recent access log", false, "cannot read recent access log: " + err.Error()}
	}
	buffer = buffer[:count]
	if start > 0 {
		if firstEnd := bytes.IndexByte(buffer, '\n'); firstEnd >= 0 {
			buffer = buffer[firstEnd+1:]
		} else {
			buffer = nil
		}
	}
	if len(buffer) > 0 && buffer[len(buffer)-1] != '\n' {
		if lastEnd := bytes.LastIndexByte(buffer, '\n'); lastEnd >= 0 {
			buffer = buffer[:lastEnd+1]
		} else {
			buffer = nil
		}
	}
	now := time.Now()
	window := min(cfg.PolicyWindow(), 24*time.Hour)
	unparsed, outsideWindow := 0, 0
	for _, line := range bytes.Split(buffer, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		event, ok := logwatch.ParseLine(string(line), cfg.Xray.TorrentTag, cfg.Xray.BlockedTag)
		if !ok {
			unparsed++
			continue
		}
		entry := local[event.Inbound]
		if entry == nil {
			continue
		}
		if event.Time.Before(now.Add(-window)) || event.Time.After(now.Add(time.Minute)) {
			outsideWindow++
			continue
		}
		entry.count++
		if latest := event.Time.Format("2006-01-02 15:04:05"); latest > entry.latest {
			entry.latest = latest
		}
		if event.Email == "" {
			entry.missing++
		}
	}
	var messages []string
	ok := unparsed == 0
	for tag, entry := range local {
		if entry.count == 0 {
			entry.latest = "unknown"
		}
		if entry.count == 0 || entry.missing > 0 {
			ok = false
		}
		messages = append(messages, fmt.Sprintf("%s latest=%s, samples=%d, missing email=%d", tag, entry.latest, entry.count, entry.missing))
	}
	sort.Strings(messages)
	return Check{"recent access log", ok, fmt.Sprintf("unparsed=%d; outside %s window=%d; %s", unparsed, window, outsideWindow, strings.Join(messages, "; "))}
}

func inspectXrayConfig(xrayConfig map[string]any, cfg config.Config) []Check {
	checks := []Check{}
	accessOK, accessMessage := hasExpectedAccessLog(xrayConfig, expectedLog(cfg.Xray))
	checks = append(checks, Check{"xray access log", accessOK, accessMessage})
	checks = append(checks, inspectOutbound(xrayConfig, cfg.Xray.TorrentTag), inspectOutbound(xrayConfig, cfg.Xray.BlockedTag))
	for _, raw := range list(xrayConfig["inbounds"]) {
		in, _ := raw.(map[string]any)
		settings, _ := in["settings"].(map[string]any)
		accounts := proxyAccounts(settings)
		switch strings.ToLower(stringValue(in["protocol"])) {
		case "mixed", "socks":
			if !strings.EqualFold(stringValue(settings["auth"]), "password") {
				continue
			}
			if settings["auth"] != "password" {
				checks = append(checks, Check{"proxy accounts", false, fmt.Sprintf("inbound %q requires the exact auth value password", in["tag"])})
				continue
			}
		case "http":
			// An explicit empty accounts list can silently disable users authentication.
			if len(accounts) == 0 && len(list(settings["users"])) == 0 {
				continue // No HTTP accounts configured.
			}
		default:
			continue
		}
		if !relayAccountsValid(accounts, "user", "pass") {
			checks = append(checks, Check{"proxy accounts", false, fmt.Sprintf("inbound %q needs a nonempty user and pass for every account; an empty list leaves HTTP unauthenticated", in["tag"])})
		}
	}
	routing, _ := xrayConfig["routing"].(map[string]any)
	routingScript, _ := routing["script"].(string)
	if routingScript != "" {
		message := "routing.script is active; incompatible with 3x-ui static rules and unverifiable on older/custom cores"
		checks = append(checks, Check{"routing " + cfg.Xray.TorrentTag, false, message})
		checks = append(checks, Check{"routing " + cfg.Xray.BlockedTag, false, message})
		checks = append(checks, Check{"routing AmneziaWG", false, message})
		sniffingOK, sniffingMessage := hasSniffingOnUserInbounds(xrayConfig)
		checks = append(checks, Check{"sniffing", sniffingOK, sniffingMessage})
		return checks
	}
	torrentOK, torrentMessage := hasFirstProtocolRoutingOutbound(xrayConfig, cfg.Xray.TorrentTag, "bittorrent")
	checks = append(checks, Check{"routing " + cfg.Xray.TorrentTag, torrentOK, torrentMessage})
	blockedOK, blockedMessage := hasHighRiskRoutingOutbound(xrayConfig, cfg.Xray.BlockedTag)
	checks = append(checks, Check{"routing " + cfg.Xray.BlockedTag, blockedOK, blockedMessage})
	relayOK, relayMessage := hasNoAmneziaWGRouteBypass(xrayConfig, cfg.Xray.TorrentTag, cfg.Xray.BlockedTag)
	checks = append(checks, Check{"routing AmneziaWG", relayOK, relayMessage})
	sniffingOK, sniffingMessage := hasSniffingOnUserInbounds(xrayConfig)
	checks = append(checks, Check{"sniffing", sniffingOK, sniffingMessage})
	return checks
}

func hasExpectedAccessLog(cfg map[string]any, expected string) (bool, string) {
	logConfig, _ := cfg["log"].(map[string]any)
	access := stringValue(logConfig["access"])
	if access == "" || strings.EqualFold(access, "none") {
		return false, "Xray access logging is disabled"
	}
	if filepath.IsAbs(access) && filepath.IsAbs(expected) && filepath.Clean(access) != filepath.Clean(expected) {
		return false, fmt.Sprintf("Xray writes %s but xray.access_log is %s", access, expected)
	}
	if filepath.Base(access) != filepath.Base(expected) {
		return false, fmt.Sprintf("Xray writes %s but xray.access_log is %s", access, expected)
	}
	if stringValue(logConfig["maskAddress"]) != "" {
		return false, "Xray access log maskAddress must be empty to preserve source IP"
	}
	return true, access
}

func inspectOutbound(cfg map[string]any, tag string) Check {
	name := "outbound " + tag
	first := true
	for _, outbound := range list(cfg["outbounds"]) {
		m, ok := outbound.(map[string]any)
		if !ok || m["enabled"] == false {
			continue
		}
		if m["tag"] != tag {
			first = false
			continue
		}
		if first {
			return Check{name, false, "first enabled outbound is Xray's default; place the normal egress before abuse tags"}
		}
		switch strings.ToLower(stringValue(m["protocol"])) {
		case "blackhole", "block":
			return Check{name, true, "enabled blackhole outbound"}
		default:
			return Check{name, false, "requires a blackhole outbound"}
		}
	}
	return Check{name, false, "missing from enabled outbounds; check the 3x-ui outbound switch and its dependencies"}
}

func hasFirstProtocolRoutingOutbound(cfg map[string]any, tag string, protocol string) (bool, string) {
	routing, _ := cfg["routing"].(map[string]any)
	found := false
	for i, rule := range list(routing["rules"]) {
		m, ok := rule.(map[string]any)
		if !ok {
			continue
		}
		if m["outboundTag"] == tag && !containsOnly(m["protocol"], protocol) {
			return false, fmt.Sprintf("rule %d also routes other traffic to %s; reserve this tag for %s", i+1, tag, protocol)
		}
		if found {
			continue
		}
		if isFullCoverageRoutingRule(m) {
			return false, fmt.Sprintf("full-coverage route precedes %s rule", protocol)
		}
		if !contains(routeValues(m["protocol"]), protocol) {
			continue
		}
		for _, key := range routingMatchers(m) {
			if key != "protocol" {
				return false, fmt.Sprintf("first %s rule is constrained by %s; it cannot protect all clients", protocol, key)
			}
		}
		if !containsOnly(m["protocol"], protocol) {
			return false, fmt.Sprintf("first %s rule mixes protocols; use a dedicated rule", protocol)
		}
		actual := stringValue(m["outboundTag"])
		if actual == tag {
			found = true
			continue
		}
		if actual == "" {
			actual = "an unsupported target"
		}
		return false, fmt.Sprintf("first %s rule routes to %s; move %s before it", protocol, actual, tag)
	}
	if found {
		return true, fmt.Sprintf("first %s rule routes to %s", protocol, tag)
	}
	return false, fmt.Sprintf("requires protocol %s rule routed to %s", protocol, tag)
}

// The generated rules include master policies ahead of local ones. Only
// compare exact destinations from earlier single-matcher rules. We cannot
// infer overlaps between CIDRs, geodata sets or regular expressions.
func hasHighRiskRoutingOutbound(cfg map[string]any, tag string) (bool, string) {
	routing, _ := cfg["routing"].(map[string]any)
	type destination struct{ key, value string }
	type match struct {
		number  int
		blocked bool
	}
	first := make(map[destination]match)
	rules := list(routing["rules"])
	found := false
	catchAll := 0
	for index, rule := range rules {
		m, ok := rule.(map[string]any)
		if !ok || (stringValue(m["outboundTag"]) == "" && stringValue(m["balancerTag"]) == "") {
			continue
		}
		blocked := m["outboundTag"] == tag
		if isFullCoverageRoutingRule(m) {
			if !found {
				return false, fmt.Sprintf("catch-all route at rule %d precedes %s abuse rules", index+1, tag)
			}
			if !blocked && catchAll == 0 {
				catchAll = index + 1
			}
			continue
		}
		keys := routingMatchers(m)
		for _, key := range keys {
			if key != "ip" && key != "port" && key != "domain" && key != "domains" {
				continue
			}
			for _, raw := range routeValues(m[key]) {
				d := destination{key, stringValue(raw)}
				if d.value == "" {
					continue
				}
				if key == "domains" {
					d.key = "domain"
				}
				prior := first[d]
				if blocked {
					if prior.number != 0 && !prior.blocked {
						return false, fmt.Sprintf("rule %d shadows a %s match in %s rule %d; check master and local routing order", prior.number, d.key, tag, index+1)
					}
					if prior.number == 0 && catchAll != 0 {
						return false, fmt.Sprintf("catch-all route at rule %d precedes %s rule %d", catchAll, tag, index+1)
					}
					found = true
				}
				if prior.number == 0 && len(keys) == 1 {
					first[d] = match{index + 1, blocked}
				}
			}
		}
	}
	if !found {
		return false, "requires an ip, port, or domain block rule"
	}
	return true, "found abuse routes without obvious earlier overrides"
}

func routingMatchers(rule map[string]any) []string {
	var keys []string
	for _, key := range []string{"inboundTag", "user", "protocol", "domain", "domains", "ip", "port", "network", "source", "sourceIP", "sourcePort", "localIP", "localPort", "localOS", "vlessRoute", "attrs", "process"} {
		if key == "domain" && rule["domains"] != nil {
			continue // Xray gives the plural field precedence.
		}
		if hasValues(rule[key]) {
			keys = append(keys, key)
		}
	}
	return keys
}

// Xray splits scalar lists on commas, but preserves array elements.
func routeValues(value any) []any {
	if parts, ok := value.([]any); ok {
		return parts
	}
	var values []any
	for _, v := range strings.Split(stringValue(value), ",") {
		values = append(values, strings.TrimSpace(v))
	}
	return values
}

func containsOnly(value any, expected string) bool {
	if values := list(value); len(values) > 0 {
		for _, v := range values {
			if !strings.EqualFold(stringValue(v), expected) {
				return false
			}
		}
		return true
	}
	return strings.EqualFold(stringValue(value), expected)
}

func isFullCoverageRoutingRule(rule map[string]any) bool {
	if stringValue(rule["outboundTag"]) == "" && stringValue(rule["balancerTag"]) == "" {
		return false
	}
	for _, key := range routingMatchers(rule) {
		switch key {
		case "port":
			ports := routeValues(rule[key])
			if !contains(ports, "0-65535") && !contains(ports, "1-65535") {
				return false
			}
		case "network":
			networks := routeValues(rule[key])
			if !contains(networks, "tcp") || !contains(networks, "udp") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func hasSniffingOnUserInbounds(cfg map[string]any) (bool, string) {
	total := 0
	enabledCount := 0
	for _, inbound := range list(cfg["inbounds"]) {
		m, ok := inbound.(map[string]any)
		if !ok {
			continue
		}
		if !isUserFacingInbound(m) {
			continue
		}
		total++
		sniffing, ok := m["sniffing"].(map[string]any)
		if !ok {
			continue
		}
		if hasRequiredSniffing(sniffing) {
			enabledCount++
		}
	}
	if total == 0 {
		return false, "no user inbounds found"
	}
	return enabledCount == total, fmt.Sprintf("%d/%d user inbounds have required sniffing (enabled, http/tls/quic, routeOnly)", enabledCount, total)
}

func hasRequiredSniffing(sniffing map[string]any) bool {
	enabled, _ := sniffing["enabled"].(bool)
	routeOnly, _ := sniffing["routeOnly"].(bool)
	metadataOnly, _ := sniffing["metadataOnly"].(bool)
	return enabled && routeOnly && !metadataOnly && contains(sniffing["destOverride"], "http") && contains(sniffing["destOverride"], "tls") && contains(sniffing["destOverride"], "quic")
}

// 3x-ui prepends these per-peer IPv6 egress rules to the saved routing rules.
// Checking only protocol rules misses the earlier inboundTag+user match.
func hasNoAmneziaWGRouteBypass(cfg map[string]any, torrentTag, blockedTag string) (bool, string) {
	routing, _ := cfg["routing"].(map[string]any)
	rules := list(routing["rules"])
	for i, rule := range rules {
		m, ok := rule.(map[string]any)
		if !ok {
			continue
		}
		tag := stringValue(m["outboundTag"])
		if !strings.HasPrefix(tag, "amneziawg-v6-") || !hasValues(m["inboundTag"]) || !hasValues(m["user"]) {
			continue
		}
		for _, later := range rules[i+1:] {
			next, ok := later.(map[string]any)
			if !ok {
				continue
			}
			target := stringValue(next["outboundTag"])
			if target == torrentTag || target == blockedTag {
				return false, fmt.Sprintf("rule %d (%s, inbounds=%v, users=%v) can bypass later %s rules; disable per-client AmneziaWG IPv6 egress or fix the generated routing order in 3x-ui", i+1, tag, m["inboundTag"], m["user"], target)
			}
		}
	}
	return true, "no generated AmneziaWG IPv6 egress rule precedes abuse rules"
}

// Xray prefers a non-null accounts list over users, even when it is empty.
func proxyAccounts(settings map[string]any) []any {
	if settings["accounts"] != nil {
		return list(settings["accounts"])
	}
	return list(settings["users"])
}

func isUserFacingInbound(inbound map[string]any) bool {
	if strings.EqualFold(stringValue(inbound["tag"]), "api") {
		return false
	}
	protocol := stringValue(inbound["protocol"])
	listen := strings.Trim(stringValue(inbound["listen"]), "[]")
	if (!strings.EqualFold(protocol, "socks") && !strings.EqualFold(protocol, "mixed")) || (listen != "127.0.0.1" && listen != "::1") {
		return true
	}
	// Authenticated relays require sniffing even when access logs omit email.
	// Anonymous internal proxies such as panel-egress remain excluded.
	settings, _ := inbound["settings"].(map[string]any)
	if !strings.EqualFold(stringValue(settings["auth"]), "password") {
		return false
	}
	for _, account := range proxyAccounts(settings) {
		m, ok := account.(map[string]any)
		if ok && stringValue(m["user"]) != "" {
			return true
		}
	}
	return false
}

func contains(value any, expected string) bool {
	if strings.EqualFold(stringValue(value), expected) {
		return true
	}
	for _, item := range list(value) {
		if strings.EqualFold(stringValue(item), expected) {
			return true
		}
	}
	return false
}

func hasValues(value any) bool {
	if a, ok := value.([]any); ok {
		return len(a) > 0
	}
	return stringValue(value) != ""
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func list(v any) []any {
	if v == nil {
		return nil
	}
	if out, ok := v.([]any); ok {
		return out
	}
	return nil
}
