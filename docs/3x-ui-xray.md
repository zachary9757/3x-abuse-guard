# 3x-ui 3.13.0 / Xray Setup

This guide is checked against the source of 3x-ui `v3.13.0`, which bundles
Xray-core `v26.12.22`. Validate your deployed configuration with `doctor` and real access logs.

`3x-abuse-guard` depends on the Xray access log and two outbound tags:

- `TORRENT`: torrent traffic, used for IP blocking and repeat-offender disablement.
- `blocked`: high-risk IP or port traffic, used for visibility and optional notifications.

## Source identity and blocking

Guard uses the per-request email for account decisions. A SOCKS username is
insufficient evidence. The WireGuard and MASQUE source can be an inner
address, and an anonymous MTProto bridge cannot establish a client identity.
A WireGuard parent account can represent multiple devices. A disable by email
affects the account across associated inbounds.

For host-wide IP blocking, explicitly list confirmed direct inbound tags
in `firewall.trusted_inbounds`. The default is empty. Every minute Guard
checks the generated config and Xray health. Only VLESS, VMess, Trojan and
explicitly TCP-only Shadowsocks on TCP/raw may qualify. Keep shared NAT,
proxies and CDNs out. Exempt known shared or administrative addresses using
`firewall.bypass_ips`. A UDP source is never eligible. A UDP destination alone
does not establish the source transport. Inspect a local panel on each node.
A remote master cannot validate the topology of every node.

The legacy `acceptProxyProtocol` option and any `proxy-protocol` layer in
`streamSettings.finalmask.tcp` disqualify the source, even on a trusted tag.
Xray can read the peer address from the header. Unknown or malformed TCP
masks also suspend new IP blocks for that inbound. UDP-only masks do not
affect TCP eligibility. Account actions still use the logged email.

## Important 3.13.0 Defaults

The following relevant 3x-ui defaults remain present in 3.13.0:

- Xray access logging set to `none`.
- A `blocked` blackhole outbound.
- A `bittorrent -> blocked` routing rule.
- A `geoip:private` block in the `direct` outbound's `finalRules`.

The default bittorrent rule is not sufficient for this project. A hit routed to
`blocked` is intentionally treated as a low-confidence event, while a hit routed
to `TORRENT` triggers the torrent policy.

Keep the `direct.settings.finalRules` private-range block. It is
useful defense in depth, but it does not replace the explicit `ip -> blocked`
routing rule: traffic rejected inside `direct` does not carry the `blocked`
outbound tag that this project uses for risk accounting.

For an existing `direct` outbound whose `finalRules` only contains `allow`, add
the private-range block before it:

```json
"settings": {
  "domainStrategy": "AsIs",
  "finalRules": [
    {
      "action": "block",
      "ip": ["geoip:private"]
    },
    {
      "action": "allow"
    }
  ]
}
```

## Log Settings

Enable the Xray access log:

```json
"log": {
  "access": "/var/log/x-ui/access.log",
  "dnsLog": false,
  "error": "/var/log/x-ui/error.log",
  "loglevel": "warning",
  "maskAddress": ""
}
```

3x-ui stores configured Xray log filenames in its log directory. The default is
`/var/log/x-ui`; `XUI_LOG_FOLDER` can override it. If 3x-ui runs in a container,
`xray.access_log` in `3x-abuse-guard` must use the host-visible mounted path.
3x-ui 3.13.0 also sandboxes the x-ui systemd service. If `XUI_LOG_FOLDER` is
customized, verify that the generated x-ui drop-in includes that directory in
`ReadWritePaths` and that the guard can read the host-visible log.
Confirm the real path before starting the daemon:

```bash
sudo ls -l /var/log/x-ui/access.log
sudo tail -n 5 /var/log/x-ui/access.log
```

## Outbounds

Keep the existing `blocked` outbound. Add `TORRENT` if it is absent:

```json
{
  "tag": "TORRENT",
  "protocol": "blackhole",
  "settings": {}
}
```

The resulting configuration must contain both blackhole outbounds:

```json
{
  "tag": "TORRENT",
  "protocol": "blackhole",
  "settings": {}
},
{
  "tag": "blocked",
  "protocol": "blackhole",
  "settings": {}
}
```

## Routing Rules

Leave `routing.script` empty. 3x-ui 3.13.0 refuses a script beside its mandatory
API rule and drops incompatible legacy scripts from generated config. `doctor`
retains the nonempty-script failure for older or custom deployments; it does
not parse or execute arbitrary Lua.

In 3.13.0 a node inserts shared rules from the master after the internal API
rule and before its local rules. A missing outbound or balancer on that node
can cause a shared rule to be skipped. Check the merged configuration on every
node. A token with `node-admin` scope can deliver shared policies but does not
grant Guard access to the generated configuration.

`doctor` checks earlier catch-all routes including balancers and detects
exact IP, domain or port entries taken by an earlier single-condition rule.
It recognizes the `domains` alias and rejects BT rules restricted by local
addresses, source addresses, ports, processes, operating systems or VLESS routes. Verify actual
log tags for overlapping ranges, geodata, regexes and combined conditions.

Keep 3x-ui's internal `api -> api` rule first. Replace the existing
`bittorrent -> blocked` rule with the following rule, or insert this rule before
the existing one:

```json
{
  "type": "field",
  "protocol": ["bittorrent"],
  "outboundTag": "TORRENT"
}
```

Do not leave an earlier `bittorrent -> blocked` rule above it, because Xray uses
the first matching routing rule.

Place the high-risk rules after the dedicated BT rule and before ordinary
direct/proxy rules:

```json
{
  "type": "field",
  "ip": ["geoip:private", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"],
  "outboundTag": "blocked"
},
{
  "type": "field",
  "port": "25,465,587,2525",
  "outboundTag": "blocked"
},
{
  "type": "field",
  "port": "22,23,135,137-139,445,1433,1521,2049,2375,2376,3306,3389,5432,5900,6379,9200,9300,11211,27017",
  "outboundTag": "blocked"
}
```

## Sniffing

Enable sniffing on every user-facing inbound:

```json
"sniffing": {
  "enabled": true,
  "destOverride": ["http", "tls", "quic"],
  "metadataOnly": false,
  "routeOnly": true
}
```

This sniffing schema remains valid with Xray-core `v26.12.22`. Xray recognizes
bittorrent separately from `destOverride`, so `bittorrent` does not need to be
added to that list.

MASQUE remains a user-facing protocol in 3x-ui 3.13.0 and is included in the same
sniffing check. Before relying on enforcement for MASQUE, verify a real,
redacted access-log sample contains the expected source, inbound, outbound and
client email.

Encrypted or obfuscated torrent traffic can still evade protocol detection.
Combine this project with 3x-ui traffic quotas and IP limits.

## Native AmneziaWG

3x-ui 3.13.0 relays embedded AmneziaWG traffic through an internal loopback
SOCKS5 inbound. Routing and sniffing can work while the access log omits
email. This occurred with v26.11.9 for both embedded AmneziaWG and Native
TUIC. The relay is exempt even without a configured bypass. Without email,
the guard cannot attribute a loopback record or disable a client.

Authenticated loopback SOCKS/mixed relays are included in `doctor`'s sniffing
check; anonymous internal proxies are excluded. An AmneziaWG-only deployment
therefore does not need a separate VLESS/VMess inbound to pass this check.

The 3.13.0 private-address finalRules on generated IPv6 exits do not
produce a risk tag. Per-client IPv6 egress can still bypass abuse routing.
With IPv6 enabled, a valid
external interface and a peer IPv6 AllowedIPs entry, 3x-ui prepends an
`amneziawg-v6-*` rule matching the inbound and user before the saved rules.
`doctor` fails when such a rule precedes `TORRENT` or `blocked` rules. Disable
per-client IPv6 egress in the panel or resolve the generated rule order upstream,
then reapply and verify. Reordering saved rules alone does not override injected
rules. The guard diagnoses this limitation; it does not rewrite panel routing.

The optional Kernel AmneziaWG mode (`settings.server.kernelMode=true`) is
NAT-only and bypasses Xray entirely. Its traffic never reaches this guard's
access-log detectors or Xray abuse rules. `doctor` fails `kernel AmneziaWG
protection` for enabled local kernel-mode inbounds and unreadable AmneziaWG
settings. Disable kernel mode to use guard protection. Disabled inbounds are
ignored; remote inbounds must be checked by running `doctor` on their actual node.

## Native TUIC

3x-ui 3.13.0 forwards native TUIC traffic to a Trojan inbound with the
same tag on loopback. Each entry in `settings.clients` needs a nonempty
email and password. Guard also accepts the 3.12.0 SOCKS5 relay with
`auth: password` and a username on every account. Both checks require
a loopback listener and at least one account. Anonymous relays fail.

Verify a recent access-log sample with the expected email for each local
inbound. The generated config can contain credentials. Never publish it
unredacted. Keep both loopback addresses in `firewall.bypass_ips`.

## 3.13.0 Client And Node Changes

Upgrade the master and all nodes together. An inbound moved to a new node stays
disabled until enabled there. Check the destination's access-log path, inbound
tag, policy assignments and trusted sources. Run `doctor` after sending controlled
traffic. It skips disabled and remote inbounds and flags enabled local inbounds
missing from the generated config. Kernel AmneziaWG has a separate check.

After login, Guard refreshes CSRF with the authenticated cookie. A successful
`bulkDisable` requires one change and no skip for the target. Check the master
and each affected node separately. `status=succeeded` refers to the master.
A `failure` of `node_apply_pending` or `node_apply_failed` records a warning
from that write. A failed node takes priority. Guard does not repeat the
write to poll for convergence. Missing reports and a readback after timeout
provide no downstream evidence. Check existing sessions and new connections.
For multi-inbound clients, verify WireGuard and AmneziaWG peer fields on the
owning inbound. Core crash reports cannot replace the Xray access log.

XDRIVE and `xmc` require compatible upgrades on both ends. Clients consuming
Trojan or Shadowsocks JSON subscriptions need Xray-core 25.10.15 or later.
See the [upstream release notes](https://github.com/MHSanaei/3x-ui/releases/tag/v3.13.0)
and [Guard verification](verification-v3.13.0.md).

## Apply And Verify

Save the Xray configuration and restart Xray from 3x-ui. Then run:

```bash
sudo 3x-abuse-guardctl doctor
```

On 3x-ui 3.13.0, the configured API token must have the `admin` scope. A
`monitor`, `node-admin` or `node-sync` token cannot read the assembled Xray config used by
this check.

The check must pass for:

- the host access-log file and Xray access-log setting;
- a running Xray core with no panel-reported config error;
- valid local TUIC relay structure and separate log evidence of email;
- no enabled local Kernel AmneziaWG inbound; run the same check on every node;
- no active `routing.script` that bypasses the static abuse rules;
- `TORRENT` and `blocked` blackhole outbounds;
- `bittorrent -> TORRENT`;
- no earlier `bittorrent` rule targeting `blocked` or another outbound;
- no generated AmneziaWG IPv6 egress rule preceding abuse rules;
- at least one IP, port or domain rule routed to `blocked` and no detected override by an earlier rule.
- sniffing on every user-facing inbound.

The panel can refuse a conflicting new config while keeping the old core running.
`getConfigJson` returns the generated config, not a live snapshot; `doctor` also
reads `/panel/api/server/status` and fails for a non-running core, a reported
`xray.errorMsg`, or an unavailable/missing status. A passing check is not proof
of every rule's effective runtime behavior: verify actual access logs too.

Xray-core v26.12.22 terminates live connections when it removes the client
or inbound. A panel response alone cannot confirm removal by every core.
Older cores can leave sessions alive. Check **Restart Xray After Client
Disable** in 3x-ui and test with a disposable client, as a full core restart
can also interrupt other users. Guard leaves this setting unchanged.
