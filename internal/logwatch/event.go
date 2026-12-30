package logwatch

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type EventKind string

const (
	KindUnknown EventKind = "unknown"
	KindTorrent EventKind = "torrent"
	KindBlocked EventKind = "blocked"
	KindNormal  EventKind = "normal"
)

type Event struct {
	Time            time.Time
	SourceIP        string
	SourceNetwork   string
	UntrustedSource bool
	Target          string
	Network         string
	Inbound         string
	Outbound        string
	Email           string
	Raw             string
	Kind            EventKind
}

var accessLogPattern = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) from (.+?) accepted (\S+) \[(.+?)\s+(>>|->|==>)\s+(.+?)\](?: email: (.*))?$`)

func ParseLine(line string, torrentTag string, blockedTag string) (Event, bool) {
	return ParseLineInLocation(line, torrentTag, blockedTag, time.Local)
}

// ParseLineInLocation lets the installer check the service zone independently of its shell.
func ParseLineInLocation(line, torrentTag, blockedTag string, loc *time.Location) (Event, bool) {
	line = strings.TrimSpace(line)
	m := accessLogPattern.FindStringSubmatch(line)
	if len(m) == 0 {
		return Event{}, false
	}

	ts, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], loc)
	if err != nil {
		return Event{}, false
	}
	source := strings.TrimSpace(m[2])
	sourceNetwork := ""
	if strings.HasPrefix(source, "tcp:") || strings.HasPrefix(source, "udp:") {
		sourceNetwork, source, _ = strings.Cut(source, ":")
	}
	src, err := sourceIP(source)
	email := strings.TrimSpace(m[7])
	if err != nil && email == "" {
		return Event{}, false
	}

	network, target, _ := strings.Cut(m[3], ":")
	// HTTP and Mixed proxies log request.URL, including //host:port for CONNECT.
	// Keep paths, credentials and query strings out of reports and stored events.
	if strings.HasPrefix(m[3], "//") || strings.HasPrefix(target, "//") {
		u, err := url.Parse(m[3])
		if err != nil || u.Hostname() == "" {
			return Event{}, false
		}
		port := u.Port()
		if port == "" {
			port = "80"
			if u.Scheme == "https" {
				port = "443"
			}
		}
		network, target = "tcp", net.JoinHostPort(u.Hostname(), port)
		line = strings.Replace(line, " accepted "+m[3]+" ", " accepted tcp:"+target+" ", 1)
	}
	if network == "" || target == "" {
		return Event{}, false
	}

	outbound := strings.TrimSpace(m[6])
	kind := KindNormal
	// Only -> is a routing match. >> uses the default and ==> a forced outbound.
	if m[5] == "->" {
		switch outbound {
		case torrentTag:
			kind = KindTorrent
		case blockedTag:
			kind = KindBlocked
		}
	}

	return Event{
		Time:          ts,
		SourceIP:      src,
		SourceNetwork: sourceNetwork,
		Target:        target,
		Network:       network,
		Inbound:       strings.TrimSpace(m[4]),
		Outbound:      outbound,
		Email:         email,
		Raw:           line,
		Kind:          kind,
	}, true
}

func sourceIP(value string) (string, error) {
	var host string
	if host, _, err := net.SplitHostPort(value); err == nil {
		return canonicalIP(host)
	}
	lastColon := strings.LastIndex(value, ":")
	if lastColon <= 0 {
		return "", fmt.Errorf("missing source port")
	}
	host = strings.Trim(value[:lastColon], "[]")
	return canonicalIP(host)
}

func canonicalIP(host string) (string, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("invalid source ip: %s", host)
	}
	return addr.Unmap().String(), nil
}
