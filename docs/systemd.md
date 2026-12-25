# systemd Deployment

Install:

```bash
go build -o 3x-abuse-guard ./cmd/3x-abuse-guard
sudo install -m 0755 3x-abuse-guard /usr/local/bin/3x-abuse-guard
sudo 3x-abuse-guard install
```

Edit the panel auth environment file. On 3x-ui 3.7.0 and later, use an `admin`-scoped
API token; `monitor`, `node-admin` and `node-sync` scopes do not grant the required endpoints:

```bash
sudo nano /etc/3x-abuse-guard/env
```

```text
THREEX_ABUSE_GUARD_TOKEN=your-3x-ui-api-token
THREEX_ABUSE_GUARD_USERNAME=
THREEX_ABUSE_GUARD_PASSWORD=
THREEX_ABUSE_GUARD_2FA_CODE=
THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN=
THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID=
```

The token plaintext is shown only once. If it has an expiry, rotate the value
in this file before it expires. Running `x-ui setting -getApiToken` again
rotates the `cli-fallback` token and immediately invalidates its previous value.

Or use login auth when your panel has no API Token menu:

```text
THREEX_ABUSE_GUARD_TOKEN=
THREEX_ABUSE_GUARD_USERNAME=your-panel-username
THREEX_ABUSE_GUARD_PASSWORD=your-panel-password
THREEX_ABUSE_GUARD_2FA_CODE=
THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN=
THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID=
```

The installer and service use `/etc/3x-abuse-guard`. The installer rejects a
different `CONFIG_DIR` before making changes. Keep the log on a readable
mount outside the service's private temporary directory. When paths differ,
set `xray.panel_access_log` to the Xray container path and `xray.access_log`
to the host path. Confirm that both names refer to the same file.

Start in `policy.mode: observe` with an isolated state file. Run `doctor` after
normal client traffic and review each inbound's log samples. The new default
`firewall.trusted_inbounds: []` disables new IP blocks. The `noop` backend on
its own still allows panel actions.

### Match the Xray log clock

Xray timestamps have no offset. The unit uses `/etc/localtime` unless the
Guard environment file sets `TZ`. Set a single literal assignment such as
`TZ=Asia/Shanghai` or `TZ=UTC` only if that is the writer's actual zone.
Check the container separately. Remove the line for host time. An empty
`TZ=` selects UTC in Go and is rejected during installation.

The shell installer accepts `--log-timezone Asia/Shanghai`, `--log-timezone UTC`
or another installed zone name. Use `--log-timezone system` to remove the
override. These options work on an existing installation without replacing
credentials. Omitting the option preserves an existing TZ even with
`--replace-config`.

For a manual install, rerun the binary's `install` after editing the file to
check the configured zone against a fresh access log before starting.

```bash
sudo 3x-abuse-guard install
sudo systemctl daemon-reload
sudo systemctl enable --now 3x-abuse-guard
```

If already running, use `sudo systemctl restart 3x-abuse-guard` to apply changes.
Only the shell installer creates `3x-abuse-guardctl`. With a manual install,
run the binary in the same environment as the unit. For example, use this
command with a trusted root-owned, shell-compatible environment file.

```bash
sudo bash -c 'unset TZ; set -a; . /etc/3x-abuse-guard/env; exec /usr/local/bin/3x-abuse-guard doctor'
```

When upgrading with `scripts/install.sh`, existing configuration and credentials are preserved by default. The script restarts an already-running service so the new binary actually becomes active. Use `--replace-config` only when intentionally replacing the existing files; the script restores the previous files if installation or startup fails.

### Upgrade and rollback

Before stopping Guard, check the timestamp on a fresh access log record
against the service time zone. An [unverified clock](troubleshooting.md#doctor-reports-incomplete-log-evidence)
needs a follow-up check after traffic resumes. The retired installer keys `panel.restart_xray`
and `logging.dir` are accepted without effect. Other unknown keys stop the
upgrade.

1. Stop the service for a consistent backup. Keep restricted copies of the binary,
   wrapper, service unit, YAML, environment file and bbolt database. Record
   current client states and this project's firewall rules. Resume with the
   original configuration if the maintenance window has not started.
2. Use the original backend and chain to remove or expire existing bans before
   switching backends. A record predating ownership metadata requires explicit
   `unblock --legacy <ip>` after verifying its origin. Check the rules even
   when using an empty allowlist. Observation and noop leave rules untouched.
3. Opening an existing database builds a score index in a single transaction.
   Allow extra free space and startup time. Avoid mixing old and new processes.
   Old observation and test events lack an observation flag. Keep the backup
   and start with a separate database if those records may still count.
4. The script verifies downloaded archives and uses a temporary Go toolchain
   if needed. It checks activity, PID and restart count again after three
   seconds. A startup failure rolls back the binary, wrapper, configuration,
   credentials and unit. Check the journal for later failures.
5. Rolling back binaries does not restore kernel rules, panel accounts or
   the state file. Stop the service, reconcile changes since the backup,
   restore the original files and reload systemd. Review newly accepted
   disables and pending actions individually before restarting. Do not
   re-enable previously disabled accounts in bulk.

### Inspect

```bash
sudo journalctl -u 3x-abuse-guard -f --no-pager
sudo 3x-abuse-guardctl status
```

The generated unit applies a restrictive umask and basic systemd hardening (`NoNewPrivileges`, private temporary files, protected home directories, kernel tunables, and control groups) while retaining the root privileges required by iptables/nftables.
