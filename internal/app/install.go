package app

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zachary9757/3x-abuse-guard/internal/config"
)

func Install(prefix string, binaryPath string) error {
	if prefix == "" {
		prefix = "/"
	}
	cfgPath := underPrefix(prefix, config.DefaultConfigPath)
	envPath := underPrefix(prefix, "/etc/3x-abuse-guard/env")
	stateDir := underPrefix(prefix, "/var/lib/3x-abuse-guard")
	logDir := underPrefix(prefix, config.DefaultLogDir)
	servicePath := underPrefix(prefix, "/etc/systemd/system/3x-abuse-guard.service")

	for _, dir := range []string{filepath.Dir(cfgPath), filepath.Dir(envPath), stateDir, logDir, filepath.Dir(servicePath)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if err := os.WriteFile(cfgPath, config.ExampleYAML(), 0o600); err != nil {
			return err
		}
	}
	if _, err := os.Stat(envPath); os.IsNotExist(err) {
		env := `THREEX_ABUSE_GUARD_TOKEN=
THREEX_ABUSE_GUARD_USERNAME=
THREEX_ABUSE_GUARD_PASSWORD=
THREEX_ABUSE_GUARD_2FA_CODE=
THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN=
THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID=
`
		if err := os.WriteFile(envPath, []byte(env), 0o600); err != nil {
			return err
		}
	}
	if binaryPath == "" {
		binaryPath = "/usr/local/bin/3x-abuse-guard"
	}
	if err := checkInstallLogTime(prefix, cfgPath, envPath); err != nil {
		return err
	}
	service := fmt.Sprintf(`[Unit]
Description=3x-ui Xray abuse guard
After=network-online.target x-ui.service
Wants=network-online.target

[Service]
Type=simple
Environment=TZ=:/etc/localtime
EnvironmentFile=-/etc/3x-abuse-guard/env
ExecStart=%s run --config /etc/3x-abuse-guard/config.yaml
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
`, binaryPath)
	return os.WriteFile(servicePath, []byte(service), 0o644)
}

func checkInstallLogTime(prefix, cfgPath, envPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(envPath)
	if err != nil {
		return err
	}
	loc, err := installLocation(string(data))
	if err != nil {
		return err
	}
	file, err := openLog(underPrefix(prefix, cfg.Xray.AccessLog))
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: access log unavailable, TZ unverified (%s). Run doctor after normal traffic.\n", loc)
		return nil
	}
	defer file.Close()
	message, err := inspectLogClock(file, cfg.Xray, loc)
	if err != nil {
		return err
	}
	fmt.Println(message)
	return nil
}

// Read only a literal TZ shared by systemd and the shell wrapper. Never source
// the credentials file or use the installing process's time.Local.
func installLocation(env string) (*time.Location, error) {
	key := regexp.MustCompile(`^(export[ \t]+)?TZ[ \t]*=`)
	var zone string
	for _, line := range strings.Split(env, "\n") {
		line = strings.TrimSpace(line)
		if !key.MatchString(line) {
			continue
		}
		if zone != "" || !strings.HasPrefix(line, "TZ=") {
			return nil, fmt.Errorf("use a single TZ=Area/City assignment in the Guard env file")
		}
		zone = strings.TrimPrefix(line, "TZ=")
		if n := len(zone); n >= 2 && (zone[0] == '\'' || zone[0] == '"') && zone[n-1] == zone[0] {
			zone = zone[1 : n-1]
		}
		if zone == "" || zone == ":" {
			return nil, fmt.Errorf("empty TZ means UTC, remove the TZ line to follow the host")
		}
	}
	zone = strings.TrimPrefix(zone, ":")
	if zone == "UTC" {
		return time.UTC, nil
	}
	// Do not depend on the installer's ZONEINFO or temporary Go toolchain.
	path := "/etc/localtime"
	if zone == "" || zone == path {
		zone = path
	} else {
		zone = strings.TrimPrefix(zone, "/usr/share/zoneinfo/")
		if !regexp.MustCompile(`^[a-zA-Z0-9_+-]+(/[a-zA-Z0-9_+-]+)*$`).MatchString(zone) {
			return nil, fmt.Errorf("invalid TZ in Guard env file, use UTC or an IANA name such as Asia/Shanghai")
		}
		path = filepath.Join("/usr/share/zoneinfo", zone)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && path == "/etc/localtime" {
			return time.UTC, nil // Same fallback as Go's time.Local.
		}
		return nil, fmt.Errorf("cannot read Guard TZ data, check the time zone and tzdata")
	}
	loc, err := time.LoadLocationFromTZData(zone, data)
	if err != nil {
		return nil, fmt.Errorf("invalid TZ in Guard env file, check tzdata and use UTC or an IANA name such as Asia/Shanghai")
	}
	return loc, nil
}

func underPrefix(prefix string, absolutePath string) string {
	if prefix == "/" {
		return absolutePath
	}
	return filepath.Join(prefix, strings.TrimPrefix(absolutePath, "/"))
}
