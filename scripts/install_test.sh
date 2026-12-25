#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
export TMPDIR="$ROOT"

export THREEX_ABUSE_GUARD_INSTALL_SOURCE_ONLY=1
# shellcheck source=install.sh
. "$(dirname "$0")/install.sh"

CONFIG_DIR="$ROOT/etc/3x-abuse-guard"
STATE_DIR="$ROOT/var/lib/3x-abuse-guard"
LOG_DIR="$ROOT/var/log/3x-abuse-guard"
printf 'release-payload' >"$ROOT/release.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  release_sha="$(sha256sum "$ROOT/release.tar.gz" | awk '{print $1}')"
else
  release_sha="$(shasum -a 256 "$ROOT/release.tar.gz" | awk '{print $1}')"
fi
verify_sha256 "$ROOT/release.tar.gz" "$release_sha"
if (verify_sha256 "$ROOT/release.tar.gz" "0000000000000000000000000000000000000000000000000000000000000000") >/dev/null 2>&1; then
  printf 'mismatched release checksum was accepted\n' >&2
  exit 1
fi
TOKEN="first-token"
export TZ=UTC
write_config
if grep -q '^TZ=' "$CONFIG_DIR/env"; then
  printf 'installer copied the caller time zone\n' >&2
  exit 1
fi

config_before="$(cksum "$CONFIG_DIR/config.yaml")"
env_before="$(cksum "$CONFIG_DIR/env")"
TOKEN="second-token"
PANEL_URL="http://example.invalid/"
write_config

[ "$(cksum "$CONFIG_DIR/config.yaml")" = "$config_before" ]
[ "$(cksum "$CONFIG_DIR/env")" = "$env_before" ]
grep -q "first-token" "$CONFIG_DIR/env"
TOKEN=""
if ! has_stored_panel_auth; then
  printf 'stored credentials were not detected\n' >&2
  exit 1
fi

sed -i.bak 's/token_env: "THREEX_ABUSE_GUARD_TOKEN"/token_env: "CUSTOM_PANEL_TOKEN"/' "$CONFIG_DIR/config.yaml"
sed -i.bak "s/^THREEX_ABUSE_GUARD_TOKEN=.*/CUSTOM_PANEL_TOKEN='custom-token'/" "$CONFIG_DIR/env"
if ! has_stored_panel_auth; then
  printf 'custom stored credential variable was not detected\n' >&2
  exit 1
fi
rm -f "$CONFIG_DIR/config.yaml.bak" "$CONFIG_DIR/env.bak"

(
  INSTALL_DIR="$ROOT/tz-bin"
  mkdir -p "$INSTALL_DIR"
  cat >"$INSTALL_DIR/3x-abuse-guard" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${TZ-unset}"
EOF
  chmod 755 "$INSTALL_DIR/3x-abuse-guard"
  install_cli_wrapper
  [ "$("$INSTALL_DIR/3x-abuse-guardctl" doctor)" = unset ]
  printf "TZ='Asia/Shanghai'\n" >>"$CONFIG_DIR/env"
  before="$(cksum "$CONFIG_DIR/env")"
  yaml_before="$(cksum "$CONFIG_DIR/config.yaml")"
  write_config
  [ "$(cksum "$CONFIG_DIR/env")" = "$before" ]
  [ "$("$INSTALL_DIR/3x-abuse-guardctl" doctor)" = Asia/Shanghai ]
  parse_args --log-timezone UTC
  write_config
  [ "$(cksum "$CONFIG_DIR/config.yaml")" = "$yaml_before" ]
  grep -q "^CUSTOM_PANEL_TOKEN='custom-token'" "$CONFIG_DIR/env"
  [ "$(grep -c '^TZ=' "$CONFIG_DIR/env")" -eq 1 ]
  [ "$(TZ=Asia/Shanghai "$INSTALL_DIR/3x-abuse-guardctl" doctor)" = UTC ]
  systemctl() { echo "$*" >>"$ROOT/systemctl-tz"; }
  SERVICE_WAS_ACTIVE=1
  CONFIG_CREATED=0 ENV_CREATED=0 WRAPPER_CREATED=0
  if (false; rollback_install) >"$ROOT/rollback-tz" 2>&1; then exit 1; fi
  [ "$(cksum "$CONFIG_DIR/env")" = "$before" ]
  [ ! -e "$ROOT/systemctl-tz" ]
  parse_args --log-timezone system
  write_config
  [ "$("$INSTALL_DIR/3x-abuse-guardctl" doctor)" = unset ]
  parse_args --log-timezone Asia/Shanghai
  write_config
  [ "$("$INSTALL_DIR/3x-abuse-guardctl" doctor)" = Asia/Shanghai ]
  SERVICE_TOUCHED=1
  if (false; rollback_install) >"$ROOT/rollback-after-restart" 2>&1; then exit 1; fi
  grep -qx 'restart 3x-abuse-guard' "$ROOT/systemctl-tz"
  write_config
)
for valid in UTC Asia/Shanghai system; do
  (CONFIG_DIR=/etc/3x-abuse-guard; parse_args --log-timezone "$valid"; validate_args)
done
for bad in '' ../UTC /etc/passwd Unknown/Zone $'UTC\nBAD=1' '$(id)' zone.tab; do
  if (CONFIG_DIR=/etc/3x-abuse-guard; parse_args --log-timezone "$bad"; validate_args) >"$ROOT/tz-error" 2>&1; then
    printf 'invalid time zone accepted\n' >&2
    exit 1
  fi
  grep -q 'log-timezone' "$ROOT/tz-error"
done

REPLACE_CONFIG=1
TOKEN="second-token"
write_config
grep -q '^TZ=Asia/Shanghai$' "$CONFIG_DIR/env"
grep -q "second-token" "$CONFIG_DIR/env"
grep -q "http://example.invalid/" "$CONFIG_DIR/config.yaml"
grep -q "event_retention_days: 30" "$CONFIG_DIR/config.yaml"
grep -q '^  trusted_inbounds: \[\]$' "$CONFIG_DIR/config.yaml"

if (validate_args) >"$ROOT/config-dir-error" 2>&1; then
  printf 'nondefault CONFIG_DIR was accepted\n' >&2
  exit 1
fi
grep -q 'CONFIG_DIR 必须为 /etc/3x-abuse-guard' "$ROOT/config-dir-error"

INSTALL_DIR="$ROOT/bin"
mkdir -p "$INSTALL_DIR"
wrapper="$INSTALL_DIR/3x-abuse-guardctl"
printf 'old wrapper\n' >"$wrapper"
systemctl() { :; }
install_cli_wrapper
[ -n "$WRAPPER_BACKUP" ]
if (false; rollback_install) >"$ROOT/rollback-existing" 2>&1; then
  printf 'rollback unexpectedly succeeded\n' >&2
  exit 1
fi
grep -q '^old wrapper$' "$wrapper"
cmp -s "$wrapper" "$WRAPPER_BACKUP"
rm -f "$WRAPPER_BACKUP" "$wrapper"
WRAPPER_BACKUP=""
WRAPPER_CREATED=0
install_cli_wrapper
[ "$WRAPPER_CREATED" -eq 1 ]
if (false; rollback_install) >"$ROOT/rollback-new" 2>&1; then
  printf 'rollback unexpectedly succeeded\n' >&2
  exit 1
fi
[ ! -e "$wrapper" ]

# A running Linux executable cannot be overwritten in place. Preserve the
# old inode for existing readers when publishing a restored file.
printf 'previous\n' >"$ROOT/previous"
printf 'running\n' >"$ROOT/current"
ln "$ROOT/current" "$ROOT/open-executable"
restore_file "$ROOT/previous" "$ROOT/current"
grep -q '^previous$' "$ROOT/current"
grep -q '^running$' "$ROOT/open-executable"

service_pid=101
service_restarts=0
systemctl() {
  case "$1" in
    is-active) return 0 ;;
    show)
      case "$3" in
        MainPID) printf '%s\n' "$service_pid" ;;
        NRestarts) printf '%s\n' "$service_restarts" ;;
      esac
      ;;
  esac
}
sleep() { :; }
verify_service_stable
sleep() { service_pid=102; service_restarts=1; }
if (verify_service_stable) >"$ROOT/restart-error" 2>&1; then
  printf 'service restart was not detected\n' >&2
  exit 1
fi
grep -q '进程或重启计数发生变化' "$ROOT/restart-error"

cat >"$ROOT/go-checksum-fault.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
export THREEX_ABUSE_GUARD_INSTALL_SOURCE_ONLY=1
. "$1"
go_temp_path="$2"
mktemp() {
  local result
  result="$(command mktemp "$@")"
  if [ "${1:-}" = "-d" ]; then
    printf '%s\n' "$result" >"$go_temp_path"
  fi
  printf '%s\n' "$result"
}
go() { return 1; }
git() { return 1; }
curl() {
  if [ "$2" = 'https://go.dev/dl/?mode=json&include=all' ]; then
    printf '  "filename": "go1.22.12.linux-amd64.tar.gz",\n  "sha256": "0000000000000000000000000000000000000000000000000000000000000000"\n' >"$4"
  else
    printf 'bad archive' >"$4"
  fi
}
detect_arch() { printf 'amd64\n'; }
build_from_source
EOF
if bash "$ROOT/go-checksum-fault.sh" "$(dirname "$0")/install.sh" "$ROOT/go-temp-path" >"$ROOT/go-fault-output" 2>&1; then
  printf 'bad Go checksum was accepted\n' >&2
  exit 1
fi
grep -q 'SHA256 校验失败' "$ROOT/go-fault-output"
[ ! -e "$(cat "$ROOT/go-temp-path")" ]
finish_install


# Exercise both normal return and an incomplete archive in conditional context.
(
  temp_root="$ROOT/downloads"
  mkdir -p "$temp_root" "$ROOT/release"
  export TMPDIR="$temp_root"
  printf '#!/bin/sh\nexit 0\n' >"$ROOT/release/3x-abuse-guard"
  chmod 0755 "$ROOT/release/3x-abuse-guard"
  tar -czf "$ROOT/test.tar.gz" -C "$ROOT/release" 3x-abuse-guard
  ASSET_URL="https://example.invalid/test.tar.gz"
  if has_cmd sha256sum; then
    ASSET_SHA256="$(sha256sum "$ROOT/test.tar.gz" | awk '{print $1}')"
  else
    ASSET_SHA256="$(shasum -a 256 "$ROOT/test.tar.gz" | awk '{print $1}')"
  fi
  curl() { cp "$ROOT/test.tar.gz" "$4"; }
  download_release_binary
  [ -x "$INSTALL_DIR/3x-abuse-guard" ]
  [ -z "$(ls -A "$temp_root")" ]
  tar() { return 1; }
  if download_release_binary; then exit 1; else [ "$?" = 2 ]; fi
  [ -z "$(ls -A "$temp_root")" ]
)

printf 'install configuration, rollback and checksum tests passed\n'
