# Troubleshooting

## `doctor` says panel auth is missing

If you installed with `scripts/install.sh`, use the helper command. It loads `/etc/3x-abuse-guard/env` before running the binary:

```bash
sudo 3x-abuse-guardctl doctor
```

Use API token auth when your panel supports it. 3x-ui 3.7.0 and later require an
`admin`-scoped token for this project:

```bash
export THREEX_ABUSE_GUARD_TOKEN=your-token
```

Use login auth when your panel has no API Token menu:

```bash
export THREEX_ABUSE_GUARD_USERNAME=your-panel-username
export THREEX_ABUSE_GUARD_PASSWORD=your-panel-password
```

For systemd, put it in:

```text
/etc/3x-abuse-guard/env
```

## `doctor` returns 401 or 403 after upgrading 3x-ui

Check that the configured token:

- has the required `admin` scope (the `monitor`, `node-admin` and `node-sync` scopes are insufficient);
- is enabled and has not expired;
- is still current if `x-ui setting -getApiToken` was run again, because that
  command rotates the `cli-fallback` token and invalidates its previous value.

Update `/etc/3x-abuse-guard/env`, then restart and verify:

```bash
sudo systemctl restart 3x-abuse-guard
sudo 3x-abuse-guardctl doctor
```

`panel.auth_mode: auto` only falls back to login when the Token variable is
empty. It does not retry login when a configured Token is invalid or forbidden.

In 3x-ui 3.13.5, login replaces the session. Guard fetches a fresh CSRF
token using the authenticated cookie. Keep the panel path and cookies intact
through proxies. A read-only doctor check cannot establish write permissions.
Use an isolated test account to verify a disable. `test-event` only delivers
a labelled test message to configured receivers.

## `doctor` reports incomplete log evidence

Check the last 64 KiB of the host log. Only complete lines within the policy
window (up to 24 hours) qualify, allowing one minute of forward clock skew.
The local `access log` check runs before panel authentication. It shows the
process time zone and compares the final complete record with the file's
modification time. If a write within five minutes differs by a nonzero multiple
of 15 minutes up to 26 hours (within one minute), both the current binary's
`install` and `doctor` report a possible clock mismatch. Check delayed or
copied logs and system clocks before changing TZ. A missing, old, partial or
unparseable sample cannot establish the zone. Send fresh traffic and retry
when installation says `unverified`.

For example, reading Shanghai timestamps as UTC makes events appear eight
hours ahead. The opposite mismatch can put them outside the scoring window.
Check the Xray process or container, then [match the log clock](systemd.md#match-the-xray-log-clock).
Restart Guard after manual edits. Check the journal for `outside policy window`
warnings. A restart does not replay missed events.

Use `3x-abuse-guardctl doctor` to clear the caller's TZ and load the Guard
environment file. Generate ordinary traffic on each
enabled local inbound. Confirm an actual email in the matching record.
Missing samples are unknown. For masked sources, the account can still be
scored when an email is present. IP blocking requires an unmasked source,
explicit direct inbound approval, and a healthy panel runtime check. Set
`sniffing.metadataOnly` to false. Put the dedicated BT rule and risk rules
above full-range port or TCP/UDP fallback routes.

After moving an inbound, verify that it was enabled at the destination
and appears in that node's generated configuration with the expected tag.
Recheck policy assignments and trusted sources on both hosts. Send a fresh
request before sampling. The master cannot validate logs on a remote node.

## A trusted tag fails the source IP check

Check `streamSettings.network` and any overriding `method` for TCP/raw.
Inspect `acceptProxyProtocol` and every layer of `streamSettings.finalmask.tcp`.
A `proxy-protocol` mask can change the apparent source. Unknown and malformed
TCP masks also prevent IP actions. Keep proxied tags out of the trusted list.
If the runtime reports an error while still running, resolve that first.

## `doctor` reports a routing override

Check the rule numbers in the node's generated routing order. Shared rules
from the master run before local rules. For example, a shared rule sending
`geoip:private` to `direct` can prevent a later `blocked` hit. Check that each
shared rule has a matching outbound or balancer on the node. Fix the policy
at its origin and verify actual log tags after it synchronizes.

## `doctor` reports `xray runtime` failure

Check the Xray state and error shown by 3x-ui. In 3.13.5, `config refused` can
mean the new configuration has conflicting ports while the old core remains
running. Resolve the reported conflict and reapply the configuration before
rerunning `doctor`. A healthy generated config does not prove it was applied.
If `/panel/api/server/status` is inaccessible or returns no Xray state, the
runtime check fails rather than assuming success.

## `doctor` reports `native TUIC attribution` failure

For 3.13.5, check the same-tag Trojan listener on loopback and confirm
that every relay client has both an email and a password. Do not paste
the relay credentials into a support ticket. On older panels, check for
a password-authenticated SOCKS relay with a username and password per account. Verify
email in a fresh log sample separately. Keep `127.0.0.1` and `::1` bypassed.

## `doctor` reports `kernel AmneziaWG protection` failure

An enabled local AmneziaWG inbound uses `settings.server.kernelMode=true`, or
its settings cannot be inspected. Kernel mode bypasses Xray access logs and
abuse routing, so this guard cannot protect it. Disable kernel mode for guard
protection or repair malformed settings, reapply and rerun `doctor`. A passing
master check does not cover remote inbounds: run the check on their actual node.

## `doctor` reports `routing.script is active`

3x-ui 3.13.5 removed the routing script field and cleans up legacy scripts. Older/custom deployments
may still expose scripts that bypass static rules. The guard cannot prove that
arbitrary Lua preserves abuse protections, so the check remains fail-closed.

Clear the routing script and express the abuse policy with static rules before
rerunning `doctor`. Do not treat the presence of unused static rules as proof
that production traffic reaches the expected blackhole outbounds.

## `doctor` reports `routing AmneziaWG` failure

A generated `amneziawg-v6-*` per-client egress rule precedes the abuse rules.
Disable per-client IPv6 egress for the affected AmneziaWG inbound, or resolve
the generated rule order upstream. Reordering only the saved routing template
does not override rules that 3x-ui prepends. See [Xray setup](3x-ui-xray.md#native-amneziawg).

Authenticated loopback SOCKS/mixed relays count as user inbounds for sniffing.
If a pure AmneziaWG deployment reports `no user inbounds found`, verify the
guard is updated and the panel generates a relay with enabled peers and
non-empty client identities.

## `doctor` reports `x509: cannot validate certificate for 127.0.0.1`

This means the panel is being accessed over HTTPS, but its certificate does not contain `127.0.0.1` in the IP SAN list.

Best option: set `panel.base_url` to the domain name covered by the certificate.

For localhost-only access with a self-signed or mismatched certificate, explicitly enable:

```yaml
panel:
  base_url: "https://127.0.0.1:2053/"
  insecure_skip_verify: true
```

If you use the installer, pass:

```bash
--panel-insecure-skip-verify
```

## A risk tag is missing or has become the default

Re-enable the required outbound and its dependencies. In 3.13.5 a disabled
outbound can also hide rules from the generated configuration. Restore the
normal egress to the first enabled position. Confirm ordinary traffic works.
Check that only BitTorrent rules select `TORRENT`, including indirect routes.
A line with `>> TORRENT` or `==> TORRENT` counts as activity without a torrent
score. Review existing bans, pending actions and recent scores separately.
The upgrade preserves the state database.

## `doctor` reports proxy accounts

For password-authenticated Mixed/SOCKS proxies, add at least one account.
Check for empty usernames or passwords on those proxies and HTTP listeners.
An explicit empty `accounts` list overrides `users`. Older configurations with
no accounts can allow anonymous HTTP even with `auth: password`. Verify logged
usernames against panel clients before allowing automatic disables.

## Torrent events are not detected

Check:

- Xray access log is enabled.
- User-facing inbounds have sniffing enabled.
- Routing has `protocol: ["bittorrent"] -> TORRENT`.
- The `TORRENT` outbound is enabled, uses `blackhole` or `block` and appears after the default egress.

For embedded AmneziaWG and Native TUIC, Xray logs the internal loopback relay as the source IP.
Loopback is always exempt. Relay authentication alone cannot establish identity.
Check each inbound for samples with email. Without it these records cannot
trigger account actions. Only explicitly trusted direct TCP tags can trigger
host-wide IP blocks.

If systemd repeatedly reports `stat tail path` or `failed 5 consecutive times`, the configured access log is missing, unreadable, or no longer mounted. The daemon now exits instead of remaining falsely healthy. Fix the path or permissions, run `3x-abuse-guardctl doctor`, then restart the service.

## IP is blocked but client is not disabled

Check:

- Access log line includes `email: <client-email>`.
- The selected policy profile has `disable_client_score` greater than 0.
- 3x-ui API token is valid and has `admin` scope, or login auth username/password is valid.
- Client exists in 3x-ui with the same email.

For 3x-ui 3.13.5, upgrade the master first, then each node.
After testing with a non-production client, verify its enabled state on the
master and affected node, plus its effective flow and any WireGuard/AmneziaWG
peer fields when the same client belongs to several inbounds. The guard reports
`bulkDisable` success only after the target is absent from `skipped` and the
panel reports `changed == 1`. The count can also include an already disabled
account. Check the node and existing sessions separately. A readback showing
`enable=false` avoids a duplicate write after a timeout.

When the master accepts a disable, `3x-abuse-guardctl status` can show
`status=succeeded` with `failure=node_apply_pending` or `failure=node_apply_failed`.
Check the master-to-node connection, the affected client on each node and
both new and existing sessions. A failure takes priority over pending results.
The warning describes the original response and will not refresh automatically.
Guard does not store raw node reasons or resubmit a confirmed master write.

## Port scan or connection-rate detector is too sensitive

Tune the detector thresholds:

```yaml
detectors:
  port_scan:
    distinct_ports: 12
    window_minutes: 5
  connection_rate:
    max_connections: 600
    window_minutes: 5
```

Or assign a softer profile for trusted users:

```yaml
policy:
  assignments:
    emails:
      trusted-user: observe
```

## Unblock an IP

```bash
sudo 3x-abuse-guardctl unblock 198.51.100.10
```

Use `status` to distinguish a pending block from an expired record awaiting
removal. The daemon and CLI share a lock next to the database. Do not delete
its `.firewall.lock` file. Fix command access, locks or permissions and let the next minute's
reconciliation retry. Retain the matching backend and chain until the
record is removed. See [upgrade and rollback](systemd.md#upgrade-and-rollback).

## Isolated dry runs

```yaml
policy:
  mode: observe
firewall:
  backend: "noop"
state:
  path: "/var/lib/3x-abuse-guard/isolated.db"
```

Disable real notification destinations or use a test receiver. The observed
score is separate from enforcement. `noop` alone still permits real panel
disables. Existing kernel rules remain in place until explicitly removed
with the original backend.

## Delivery failures

Webhook and Telegram errors omit URLs and response bodies. Check receiver
logs using the time and status code. Telegram reports are collected only
with both credentials configured. A failed day retries in 15 minutes,
independently of later days. Up to seven failed dates survive normal
statistics cleanup. Exceeding this cap logs and drops the oldest date. Confirmed parts are skipped on retry. A lost
response can still cause a duplicate. Statistics and retry progress are
held in memory and are lost on restart.
