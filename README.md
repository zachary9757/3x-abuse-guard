# 3x-abuse-guard

`3x-abuse-guard` 是一个用于 3x-ui + Xray 节点的防滥用守护进程。它持续读取 Xray access log，识别 BT、高风险目标、端口扫描和异常连接速率，并按策略执行通知、封禁来源 IP 或禁用 3x-ui 客户端。

核心流程：

```text
Xray access log
  -> 识别 TORRENT / blocked / 端口扫描 / 连接速率
  -> 按 email、inbound 或流量类型选择策略
  -> 通知、封 IP、禁用客户端
```

## 适用版本与边界

已按 [3x-ui `v3.13.5`](https://github.com/MHSanaei/3x-ui/releases/tag/v3.13.5) 和内置 Xray-core `v26.12.22` 核对。升级 Guard 沿用现有配置和状态库。请在每台实际承载流量的节点执行健康检查。

- 支持 Bearer Token 和面板账号密码登录。登录成功后在同一 Cookie 会话刷新 CSRF，旧版预取端点返回 404 时兼容无令牌登录。
- 3x-ui 3.7.0 起的 Token 必须使用 `admin` scope。`monitor`、`node-sync` 和 `node-admin` 权限不足。
- 禁用客户端优先使用 `/panel/api/clients/bulkDisable`，只有 HTTP 404 时回退旧接口。
- 只有 `->` 表示路由命中。默认出口 `>>` 和强制出站 `==>` 保留出站统计，仍参与端口扫描和连接速率检测，不按 `TORRENT` 或 `blocked` 标签计分。
- Embedded AmneziaWG 经本机 SOCKS5 relay 进入 Xray：带 email 的事件仍可计分和禁用客户端，但不会封禁回环来源 IP。Kernel AmneziaWG 绕过 Xray 日志和路由，不受本项目保护；`doctor` 会明确报错。
- Native TUIC 改用带客户端 email 的本机 Trojan 中继。Guard 仍兼容旧版认证 SOCKS5 中继。两种方式都要检查近期日志中的 email。
- `doctor` 会检查 Xray 运行状态和面板报告的配置错误，将带客户端认证的回环 relay 纳入 sniffing 检查，并识别 AmneziaWG 每客户端 IPv6 出口对后续防滥用规则的遮挡。
- 3x-ui 3.13.5 已移除路由脚本编辑项并清理旧脚本。旧版或自定义面板仍返回非空 `routing.script` 时，`doctor` 会报错。

本项目不会直接修改 `/etc/x-ui/x-ui.db`，也不会自动改写全局 Xray 配置。升级 3x-ui 或 Xray 后，应重新执行 `doctor` 并检查路由。详见 [Xray 设置](docs/3x-ui-xray.md)、[v3.13.5 核对与验证](docs/verification-v3.13.5.md)、[v3.13.0 核对记录](docs/verification-v3.13.0.md)和[此前四批验证记录](docs/verification-v3.12.0.md)。

### 升级前先检查封禁范围

**新旧配置均须显式声明 `firewall.trusted_inbounds` 才允许新增主机级 IP 封禁。** 默认为空，账号检测、通知和面板禁用按各自阈值继续。确认公网来源直连且能接受同源地址访问全机服务均受影响后，再填入真实的入站 tag，例如 `trusted_inbounds: ["inbound-443"]`。共享 NAT、反代和 CDN 不要加入，已知共享出口和管理地址加入 `bypass_ips`。无法确认时先用 `observe`。

启动时及每分钟从面板核对生成配置和 Xray 状态。仅接受 TCP/raw 的 VLESS、VMess、Trojan 或显式仅 TCP 的 Shadowsocks。`streamSettings.network` 必须显式配置，若还有 `method`，两者必须均为 TCP/raw。HTTP 和 Mixed 即使启用 TLS 也不参与主机级 IP 封禁。未知入站、UDP 来源、KCP、PROXY 协议、回环、私网、掩码和隧道地址均不新增封禁。读取失败或运行状态异常时暂停新增封禁。目标网络字段不代表来源。容器目录不同时将 `xray.panel_access_log` 设为容器内路径，`xray.access_log` 指向宿主机同一份文件。

Xray v26.12.22 的 `streamSettings.finalmask.tcp` 中，任意一层 `proxy-protocol` 都可改变日志来源。即使已配置可信 tag，Guard 也会拒绝对该入站新增 IP 封禁。未知或结构异常的 TCP 掩码同样处理。仅有 UDP 掩码不影响直连 TCP 的判断。账号计分和禁用仍按日志中的 email 执行。

`doctor` 检查文件末尾 64 KiB 内的完整日志，只采信当前策略窗口内的记录，最长回溯 24 小时，容许时钟快 1 分钟。按本机入站显示最新时间和缺失 email 数，另列超出时间范围和无法解析的条数。缺样本显示 unknown，先产生正常测试流量再复查。检查会拒绝日志掩码、仅元数据嗅探、受限 BT 规则和明显的前置全覆盖路由。复杂规则仍需实测。WireGuard 多设备共享父账号，MASQUE 的内层来源、MTProto 的匿名中继和 WireGuard 隧道地址均不能作为公网封禁依据。AmneziaWG 的 IPv6 私网 finalRules 不会替代前置的风险路由。

## 功能概览

- 将路由命中 `-> TORRENT` 视为 BT/种子滥用。
- 将路由命中 `-> blocked` 视为高风险访问，但不等同于 BT。
- 在已核实的直连入站，首次 BT 命中可封禁来源 IP 24 小时。
- 默认同一 email 在 60 分钟内第二次 BT 命中后禁用该客户端。
- 支持 `iptables`、`nftables` 和只记录不封禁的 `noop` 后端。
- 支持 `torrent`、`blocked`、`port_scan`、`connection_rate` 检测器。
- 支持按 email、inbound、流量类型分配策略。
- 使用 bbolt 保存事件和封禁状态，服务重启后根据当前策略和入站可信度恢复符合条件的未过期封禁。
- 支持 Webhook、Telegram 风险通知和每日访问统计。
- 提供 `doctor`、`status`、`unblock`、`test-event` 等运维命令。

## 一键安装

### 使用 API Token

3x-ui 3.13.5 请创建 `admin` scope Token。Token 明文只在创建时显示一次；再次运行 `x-ui setting -getApiToken` 会轮换 `cli-fallback` Token，并立即使旧值失效。

```bash
curl -fsSL https://raw.githubusercontent.com/zachary9757/3x-abuse-guard/main/scripts/install.sh | sudo bash -s -- \
  --token "你的3x-ui API Token" \
  --panel-url "https://你的域名:端口/面板路径/" \
  --access-log "/var/log/x-ui/access.log" \
  --backend iptables
```

### 使用面板账号密码

没有 API Token 时可以使用登录模式：

```bash
curl -fsSL https://raw.githubusercontent.com/zachary9757/3x-abuse-guard/main/scripts/install.sh | sudo bash -s -- \
  --auth-mode login \
  --username "你的3x-ui面板用户名" \
  --password "你的3x-ui面板密码" \
  --panel-url "https://你的域名:端口/面板路径/" \
  --access-log "/var/log/x-ui/access.log" \
  --backend iptables
```

如果面板使用自签证书或证书域名与访问地址不一致，优先改用证书对应的域名。只有无法解决时才添加：

```text
--panel-insecure-skip-verify
```

### 只安装、不启动

```bash
curl -fsSL https://raw.githubusercontent.com/zachary9757/3x-abuse-guard/main/scripts/install.sh | sudo bash -s -- --no-start
```

安装脚本会创建：

| 路径 | 作用 |
| --- | --- |
| `/usr/local/bin/3x-abuse-guard` | 主程序 |
| `/usr/local/bin/3x-abuse-guardctl` | 自动加载环境变量的辅助命令 |
| `/etc/3x-abuse-guard/config.yaml` | 守护进程配置 |
| `/etc/3x-abuse-guard/env` | Token、密码、通知密钥和可选的日志时区 `TZ` |
| `/var/lib/3x-abuse-guard/state.db` | 事件和封禁状态 |
| `/etc/systemd/system/3x-abuse-guard.service` | systemd 服务 |

重复运行安装脚本时，默认保留已有的 `config.yaml` 和 `env`，升级后重启已运行的服务。只改日志时区可单独传 `--log-timezone`。只有确认要替换现有策略和凭据时才使用 `--replace-config`。替换或启动失败时脚本会恢复安装前文件。

安装器固定使用 `/etc/3x-abuse-guard`，会提前拒绝非默认 `CONFIG_DIR`。源码构建缺少合适的 Go 时，在临时目录下载并按官方 SHA-256 校验，保留系统 Go。启动后间隔 3 秒核对服务状态、PID 和重启计数，失败时连同辅助命令一起回滚。状态库、已生效规则和面板账号需单独核对。升级前先备份，见[升级与恢复](docs/systemd.md#upgrade-and-rollback)。

Release 二进制必须通过发布页的 `checksums.txt` 校验；缺少校验文件时脚本会回退到源码构建。使用自定义 `--asset-url` 时必须同时提供 `--asset-sha256`。

查看全部安装参数：

```bash
curl -fsSL https://raw.githubusercontent.com/zachary9757/3x-abuse-guard/main/scripts/install.sh | bash -s -- --help
```

### 安装和升级时核对日志时区

Xray access log 的时间戳不含时区。**以实际写日志的 Xray 进程为准**，尤其要核对容器和宿主机是否使用同一时区。Xray 写北京时间而 Guard 按 UTC 解析时，记录会被视为超前 8 小时，服务即使在运行也不会为这些记录计分。反过来，日志会显得过旧。Telegram 日报仍按北京时间汇总。

| 场景 | 安装参数及效果 |
| --- | --- |
| 新安装，Xray 与宿主机时区相同 | 省略参数，跟随主机 `/etc/localtime`。安装终端的 `TZ` 不会写入配置 |
| 普通升级或 `--replace-config` | 省略参数会保留已有 `TZ`，包括有意设置的 `UTC` |
| Xray 单独使用某个时区 | 指定 `--log-timezone Asia/Shanghai`、`--log-timezone UTC` 或本机 tzdata 中的实际时区名 |
| 旧 `TZ` 已失效，希望重新跟随主机 | 指定 `--log-timezone system` 删除覆盖值。不要写空的 `TZ=` |

例如，确认 Xray 和主机时区一致后，用下面的命令升级并清除旧的时区覆盖。无需重新输入 Token，也无需 `--replace-config`。

```bash
curl -fsSL https://raw.githubusercontent.com/zachary9757/3x-abuse-guard/main/scripts/install.sh | sudo bash -s -- --log-timezone system
sudo 3x-abuse-guardctl doctor
```

只需手动调整现有部署时，在 `/etc/3x-abuse-guard/env` 中保留一行如 `TZ=Asia/Shanghai`，或删除整行以跟随主机。不要使用 `export`、重复定义或将注释放在值后面。执行 `sudo systemctl restart 3x-abuse-guard`，产生正常访问后再运行 `sudo 3x-abuse-guardctl doctor`。无需重启 3x-ui 或 Xray。

新版主程序的 `install` 和 `doctor` 会对照最近 5 分钟内写入的日志末行和文件修改时间。若相差约 15 分钟的非零整数倍（允许 1 分钟偏差，最多 26 小时），安装会停止。请核对时区、系统时钟和日志投递延迟，不会自动猜测或改写时区。一键脚本会回滚文件，预检失败不会重启原服务。固定安装旧版二进制时没有这项预检。

缺日志、文件过旧、末行不完整或证据不足时，安装提示 `unverified`。产生新流量后检查 `doctor` 的 `access log` 时区和 `recent access log` 逐入站样本。运行中遇到超出计分窗口的记录，Guard 每个维护周期最多记录一次 `outside policy window` 提示。修正时区后不会补处理旧日志。

## 配置 3x-ui/Xray

这是项目正常工作的必要步骤。修改前请备份现有 Xray 配置，并保留 3x-ui 已有的内部 API、`direct` 出站和其他业务出站。

### 1. 启用 access log

```json
"log": {
  "access": "/var/log/x-ui/access.log",
  "dnsLog": false,
  "error": "/var/log/x-ui/error.log",
  "loglevel": "warning",
  "maskAddress": ""
}
```

`maskAddress` 必须为空，否则守护进程无法取得真实来源 IP。容器部署时，`xray.access_log` 应填写宿主机实际可见的挂载路径。

### 2. 配置黑洞出站

**先确认第一个启用的出站是预期的正常出口**，例如保留原有的 `direct` 及其私网防护。将以下三项放在正常出口后面，已有的标签无需重复添加。启用 `TORRENT` 和 `blocked`，并将 `TORRENT` 专用于 BT 规则。

3x-ui v3.13.5 关闭出站时会在生成配置中跳过依赖它的规则、链式出站或负载均衡器。关闭原默认出口还可能让黑洞排到第一位，导致普通连接被丢弃。每次切换后都要在节点上运行 `3x-abuse-guardctl doctor`。检查会报告缺失的风险出站、被用作默认出口的风险标签和直接复用 BT 标签的非 BT 规则。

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
},
{
  "tag": "CN_BLOCKED",
  "protocol": "blackhole",
  "settings": {}
}
```

三个标签的用途不同：

| 标签 | 用途 |
| --- | --- |
| `TORRENT` | BT 命中；进入项目的 BT 封禁和客户端禁用策略 |
| `blocked` | 私网、高风险端口和 UDP 风险流量；进入低置信风险计分 |
| `CN_BLOCKED` | 阻断中国大陆域名和 IP；不作为 `blocked` 事件计分 |

配置标签时必须写成 `CN_BLOCKED`，不能写成 `CN\_BLOCKED`。

### 3. 配置路由

将以下规则合并到现有 `routing`。顺序不能随意改变：Xray 从上到下匹配，命中第一条规则后停止。

```json
"routing": {
  "rules": [
    {
      "type": "field",
      "inboundTag": [
        "api"
      ],
      "outboundTag": "api"
    },
    {
      "type": "field",
      "protocol": [
        "bittorrent"
      ],
      "outboundTag": "TORRENT"
    },
    {
      "type": "field",
      "domain": [
        "geosite:private"
      ],
      "outboundTag": "blocked"
    },
    {
      "type": "field",
      "ip": [
        "geoip:private",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "fe80::/10"
      ],
      "outboundTag": "blocked"
    },
    {
      "type": "field",
      "port": "22,23,25,135,137-139,445,465,587,1433,1521,2049,2181,2375,2376,2379,2380,2525,3306,3389,5432,5672,5900,5984,5985,5986,6379,6443,8086,9092,9200,9300,10250,10256,10257,10259,11211,15672,27017",
      "outboundTag": "blocked"
    },
    {
      "type": "field",
      "network": "udp",
      "port": "17,19,69,111,123,137,161,389,520,1900,3702,5353,5683,11211",
      "outboundTag": "blocked"
    },
    {
      "type": "field",
      "domain": [
        "geosite:cn"
      ],
      "outboundTag": "CN_BLOCKED"
    },
    {
      "type": "field",
      "ip": [
        "geoip:cn"
      ],
      "outboundTag": "CN_BLOCKED"
    }
  ],
  "domainStrategy": "IPOnDemand"
}
```

这组规则的实际顺序是：

```text
内部 API
  -> BT
  -> 内网域名
  -> 私网、CGNAT 和链路本地 IP
  -> 通用高风险端口
  -> UDP 风险端口
  -> 中国大陆域名
  -> 中国大陆 IP
  -> 未命中时使用现有默认出站
```

注意：

- 保持 `routing.script` 为空。3x-ui 会拒绝或移除与内部 API 规则冲突的脚本，`doctor` 对仍出现的非空脚本报错。
- 3.13.5 的主面板共享路由排在内部 API 规则之后、本地规则之前。缺少对应出站或负载均衡器的节点会跳过该共享规则。在每个节点核对合并结果，确保共享规则没有提前分流 BT、私网和风险端口。
- `doctor` 检查首条 BT 规则、全覆盖路由及前置单条件规则对相同 IP、域名或端口条目的遮挡。它不推演网段包含、端口区间交集、正则、Geo 数据或任意组合条件。请用实际日志验证复杂规则。
- 保留 3x-ui `direct.settings.finalRules` 中的 `geoip:private` 阻断；它是额外保护，不能替代显式的 `blocked` 路由。
- UDP 规则会阻断 NTP `123`、SNMP `161`、CLDAP `389`、mDNS `5353` 等服务。如果用户确实需要这些协议，应删除对应端口。
- 不要直接屏蔽 UDP/TCP `53`，否则可能影响普通 DNS。
- 不要屏蔽 UDP `443`，否则会影响 QUIC/HTTP3。
- `geosite:cn`、`geoip:cn`、`geosite:private` 和 `geoip:private` 依赖 Xray 的 geodata 文件；更新 Xray 后应检查数据文件是否存在。

### 4. 为用户入站启用 sniffing

每个 VLESS、VMess、Trojan 等用户入站都应配置：

```json
"sniffing": {
  "enabled": true,
  "destOverride": [
    "http",
    "tls",
    "quic"
  ],
  "metadataOnly": false,
  "routeOnly": true
}
```

不要给内部 `api` 入站添加 sniffing。每个客户端还应设置唯一且非空的 email，否则项目只能按来源 IP 归属事件，无法可靠禁用具体客户端。

### 5. 保存并验证

从 3x-ui 保存配置并重启 Xray，然后执行：

```bash
sudo 3x-abuse-guardctl doctor
sudo tail -n 100 /var/log/x-ui/error.log
sudo tail -f /var/log/x-ui/access.log
```

预期 access log 中可以看到：

```text
BT                         -> TORRENT
私网、危险端口、UDP 风险流量 -> blocked
中国大陆域名或 IP            -> CN_BLOCKED
其他流量                    -> direct（或现有默认出站）
```

`doctor` 会检查 access log、面板 API、Xray 运行状态和版本、Native TUIC 中继结构和逐入站日志身份、`TORRENT`/`blocked`、BT 路由顺序、AmneziaWG IPv6 出口遮挡，以及用户入站（含带认证客户端的回环 SOCKS/mixed relay）的 sniffing。状态接口不可用或缺少 Xray 状态时也会报错，不会假定运行正常。

3x-ui 可能拒绝新配置并保留或恢复旧核心。`getConfigJson` 返回生成配置，无法证明当前运行的规则。即使状态为 `running`，只要 `xray.errorMsg` 报错，Guard 也会暂停新增 IP 封禁。先解决错误并重新应用，再检查实际节点的 access/error log。避免分享完整生成配置，其中可能含中继凭据。

### 3x-ui 3.13.5 升级边界

如果过去曾把风险标签作为默认或强制出站，先核对策略窗口内的旧事件、待执行任务和已生效的处置。升级不会清空历史分数、撤销封禁或重新启用客户端。修复只影响新解析的日志，仍须确保显式路由指向正确的出站。

- 自动化客户端变更必须使用 `/panel/api/clients/*`；`/panel/api/inbounds/update` 不再修改客户端成员、启用状态、到期时间、流量额度或续订。本项目已经使用客户端专用接口。
- 先升级 master，再逐台升级节点到 3x-ui 3.13.5。迁移后的入站在目标节点保持禁用。启用后核对节点、tag、可信来源和策略映射，产生测试流量后再执行 `doctor`。本机启用的入站缺失于生成配置时会报错，远端和停用的入站不参与本机采样。
- 主面板共享路由可以使用 `node-admin` 推送。Guard 读取生成配置仍需要 `admin`。上游短时流量告警和可选的订阅共享告警不进入 Guard 计分。面板的流量重置时间也不决定日志时区，`--log-timezone` 仍须与 Xray 写入的时间一致。
- Native TUIC 客户端增删支持热应用；不能由此假定所有协议的每次 `bulkDisable` 都不会重启 Xray，仍需验证面板重启设置与既有连接行为。
- 核心进程 stdout/stderr 的完整崩溃报告不替代本项目依赖的 Xray access log。
- XDRIVE 或 `xmc` 的两端须同步升级到兼容 v26.12.22 的核心。使用 Trojan 或 Shadowsocks JSON 订阅的客户端至少需要 Xray-core v25.10.15。使用 XDNS 或 port hopping 的客户端仍建议至少使用 v26.11.9。
- 出站 TLS 使用私有 CA 时，可在面板中指定受信任的 CA 证书。依赖系统信任库时，确认系统已信任该 CA 且启用 **Use system CA**。
- systemd 安装现在会沙箱化 x-ui。使用自定义 `XUI_LOG_FOLDER` 时，应确认生成的 `ReadWritePaths` 包含日志目录，且 `3x-abuse-guard` 能读取宿主机上的 access log。
- 不要启用 `routing.script`；本项目不解释 Lua 路由，启用后 `doctor` 会将静态路由检查标记为失败。
- 本项目安装器只升级 `3x-abuse-guard`，不会修改 3x-ui、Xray 或节点版本。

### HTTP 和 Mixed 代理

新版支持 TLS。Guard 将 `CONNECT` 的 `//主机:端口` 和 HTTP(S) URL 解析为 TCP 目标。Guard 对这类新事件只保留目标主机和端口，不在目标或事件原文中保存 URL 凭据、路径和查询参数。Xray 自身的 access log 仍可能包含完整 URL，请限制读取权限。

`doctor` 会报告声明密码认证却缺少账号的 Mixed/SOCKS 入站，并检查这些入站和配置了账号的 HTTP 入站是否每个账号都具备非空的 `user`、`pass`。旧配置中账号列表为空时，HTTP 代理可能无需认证即可访问。修复后重新应用配置并检查带身份的日志。HTTP 代理日志里的 `email` 可以是代理用户名，请核对与面板客户端的对应关系，尤其要避免与无关账号同名。无法确认时先使用 `observe`。

### Native TUIC 的客户端归属

3x-ui 3.13.5 将 Native TUIC 流量转给同 tag 的回环 Trojan 入站。`doctor` 要求每个 `settings.clients[]` 都有非空的 `email` 和 `password`。旧版认证 SOCKS5 中继仍须使用 `auth: password` 且每个账户都有非空的用户名和密码。两种中继都必须监听 `127.0.0.1` 或 `::1`。缺少中继、账户或身份信息时检查失败。

此前 v3.13.0 隔离实测中，v26.12.22 的 Trojan 中继记录包含了预期 email。旧版 v26.11.9 的 TUIC 和嵌入式 AmneziaWG 曾出现无 email 的回环记录。部署后仍须逐入站核验近期样本。缺失 email 时无法按账号处置，回环来源始终豁免 IP 封禁，保留在 `firewall.bypass_ips`。

### Kernel AmneziaWG 的保护边界

3.13.5 的 `settings.server.kernelMode=true` 使用 NAT-only 内核路径，不经过 Xray，无法使用本项目的 access log 检测、计分和防滥用路由。`doctor` 的 `kernel AmneziaWG protection` 会对启用的本机 kernel 入站报错，无法解析 AmneziaWG 设置时也报错；禁用 kernel mode、改用 embedded 路径后重新检查。远端入站需要在实际承载节点执行 `doctor`，master 的结果不能证明节点受保护。

### Native AmneziaWG 的每客户端 IPv6 出口

启用每客户端 IPv6 出口、配置有效外部接口且客户端具有 IPv6 AllowedIPs 时，3x-ui 会把 `amneziawg-v6-*` 直连规则插到保存的路由规则之前。该规则按入站和 email 直接匹配，可能绕过后面的 `TORRENT`、`blocked` 以及 `CN_BLOCKED`。

此时 `doctor` 的 `routing AmneziaWG` 会报错并列出相关入站、用户及出站。需要关闭面板中该 AmneziaWG 入站的每客户端 IPv6 出口功能，或在上游解决生成路由的优先级，使防滥用规则先匹配，再重新应用并验证。仅在面板路由编辑器中移动保存的规则不能保证覆盖自动前置规则。本项目只诊断此限制，不自动改写面板配置，也不提供完整的 Xray 路由模拟。

### 禁用客户端与 Xray 重启

内置 Xray-core v26.12.22 在确认移除客户端或入站时会结束对应的存量连接。主面板接受请求后，仍需确认变更已到达各节点并被核心执行。旧核心可能只移除凭据，现有会话仍可继续。面板的 **Restart Xray After Client Disable** 设置及运行时回退可能导致整核重启，影响其他客户端。Guard 不改此设置。

是否开启应在 3x-ui 的 Xray 设置中明确选择；本项目不覆盖面板的重启设置。

## 默认策略

| 事件 | 默认行为 |
| --- | --- |
| 第一次 `TORRENT` 命中 | 仅对已确认的直连来源封禁 IP 24 小时 |
| 同一 email 60 分钟内第二次 `TORRENT` 命中 | 禁用对应 3x-ui 客户端 |
| `blocked` 命中 | 每次计 10 分，累计 5 次通知；不自动封 IP、不自动禁用客户端 |
| `port_scan` | 默认 5 分钟内访问 50 个不同端口后通知 |
| `connection_rate` | 5 分钟内 1500 条记录计 60 分，冷却 5 分钟。heuristic 累计 80 分才通知 |
| `CN_BLOCKED` | 不触发 `blocked` 检测，但仍进入每日访问统计和通用启发式检测 |

`blocked`、`port_scan` 和 `connection_rate` 都是低置信信号，默认只通知。不要在没有观察实际流量前直接改成自动封禁，否则手机全局代理、共享 NAT 或正常高并发应用可能被误判。

## 守护进程配置

默认配置文件是 `/etc/3x-abuse-guard/config.yaml`，完整示例见 [config.example.yaml](config.example.yaml)。常用配置如下：

```yaml
panel:
  base_url: "http://127.0.0.1:2053/"
  auth_mode: "auto"
  token_env: "THREEX_ABUSE_GUARD_TOKEN"
  username_env: "THREEX_ABUSE_GUARD_USERNAME"
  password_env: "THREEX_ABUSE_GUARD_PASSWORD"
  timeout_seconds: 10
  insecure_skip_verify: false

xray:
  access_log: "/var/log/x-ui/access.log"
  torrent_tag: "TORRENT"
  blocked_tag: "blocked"

firewall:
  backend: "iptables"
  chain: "THREEX_ABUSE_GUARD"
  trusted_inbounds: []
  block_minutes: 1440
  bypass_ips:
    - "127.0.0.1"
    - "::1"

policy:
  mode: "balanced"
  window_minutes: 60
  torrent_ip_block_on_first_hit: true
  profiles:
    default:
      notify_score: 50
      block_ip_score: 80
      disable_client_score: 200
    blocked_watch:
      notify_score: 50
      block_ip_score: 0
      disable_client_score: 0

state:
  path: "/var/lib/3x-abuse-guard/state.db"
  event_retention_days: 30
```

重要配置：

| 参数 | 说明 |
| --- | --- |
| `panel.base_url` | 3x-ui API 地址，优先使用本机回环地址 |
| `panel.auth_mode` | `auto`、`token` 或 `login` |
| `panel.insecure_skip_verify` | 跳过面板 TLS 校验，仅用于无法修复的本机证书不匹配场景 |
| `xray.access_log` | 必须与 Xray 实际 access log 路径一致 |
| `xray.torrent_tag` | 必须与路由中的 `TORRENT` 标签一致 |
| `xray.blocked_tag` | 必须与路由中的 `blocked` 标签一致；不要改成 `CN_BLOCKED` |
| `firewall.backend` | `iptables`、`nft` 或 `noop` |
| `firewall.bypass_ips` | 永不执行防火墙封禁的来源 IP/CIDR，建议保留回环地址 |
| `policy.mode` | `balanced`、`strict` 或 `observe` |
| `policy.profiles` | 正式处置阈值；`0` 表示关闭对应动作 |
| `policy.assignments` | 按 email、inbound 或风险类型选择 profile |
| `state.event_retention_days` | 事件保留天数；`0` 表示不自动清理 |

配置仅接受一份 YAML 文档。旧安装器生成的 `panel.restart_xray` 与 `logging.dir` 仅为升级兼容而读取，均不生效。其他未知字段会报错。内置策略组逐字段继承默认值，自定义组未填写的阈值为零。升级前请检查旧配置中仅填写部分阈值的组，显式写出所有需要关闭的动作。

- 按日志条数计分，同秒多条记录也分别计分。窗口以当前事件时间为终点，超过策略窗口的旧事件或超前主机时间一分钟以上的记录不参与处置。启动时跳过历史内容和末尾残行。
- `observe` 全局模式和同名局部组只记录、告警。观察分数与正式分数分开。全局观察或 `noop` 不初始化、恢复或清理防火墙，旧规则需要先在原后端核对。单独使用 `noop` 仍允许账号禁用，不产生新的 IP 封禁记录。
- 关闭任一首次封禁开关（`policy.torrent_ip_block_on_first_hit` 或 `detectors.torrent.block_ip_on_hit`），单次 BT 计分不封 IP，后续累计达标仍可封禁。`block_ip_score: 0` 完全关闭该组 IP 封禁。
- 任一匹配项指定 `observe` 时优先观察。其他情况依次按 email、入站、风险类型、default 选组。低置信流量分配给仅通知的组时，普通账号或入站覆盖不能升级为处罚。要提高处置强度，需明确修改相应 `traffic` 分配或其组阈值。

旧配置中的 `torrent_disable_client_after`、`blocked_disable_client_after` 和 `blocked_notify_after` 仍兼容，并会明确覆盖对应 traffic profile 的分数阈值。新配置不应再混用这两套表达方式；请直接修改 profiles。

敏感信息放在 `/etc/3x-abuse-guard/env`，不要写进 `config.yaml`：

```text
THREEX_ABUSE_GUARD_TOKEN=
THREEX_ABUSE_GUARD_USERNAME=
THREEX_ABUSE_GUARD_PASSWORD=
THREEX_ABUSE_GUARD_2FA_CODE=
THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN=
THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID=
```

## 通知

Webhook 地址写入 `config.yaml`：

```yaml
notify:
  webhook_url: "https://example.com/your-webhook"
  telegram_bot_token_env: "THREEX_ABUSE_GUARD_TELEGRAM_BOT_TOKEN"
  telegram_chat_id_env: "THREEX_ABUSE_GUARD_TELEGRAM_CHAT_ID"
```

Telegram token 和 chat id 写入 `/etc/3x-abuse-guard/env`。配置后可以用模拟事件验证通知链路：

```bash
sudo systemctl restart 3x-abuse-guard
sudo 3x-abuse-guardctl test-event --email test --ip 198.51.100.10 --tag TORRENT
```

这条命令只发送 `test_event`，不打开状态库，不计分，也不调用面板或防火墙。未配置接收端时不会发出消息。

守护进程通过容量为 256 条的内存队列异步发送实时告警，队列满时将发送失败记录到服务日志。风险告警包含请求目标和可解析的目标协议／端口。Webhook 和 Telegram 失败日志省略请求 URL 与响应正文。

仅在 Telegram 的 Token 和 Chat ID 均配置后收集日报。日报包含账号、来源及访问目标，请限制接收范围。每天北京时间 00:00 发送前一天的代理请求统计，按 client email 分组，缺少 email 时按来源 IP 分组。日报汇总 `TORRENT`、`blocked`、`CN_BLOCKED`、`shared-direct`、`direct` 和其他出站的命中数，并展示各客户端的活跃时间、来源 IP、请求目标、入站、协议和事件类型。请求数按已解析的 Xray access log 计算，表示路由记录，无法确认出站是否成功建立连接，也无法单独统计 Freedom `finalRules` 拦截。日报不包含流量字节数。

日常统计按最新日志日期保留当天及之前 3 天。发送失败的日报单独保留，最多 7 个日期。超限会丢弃最早的失败日期并打印告警。每日最多单列 512 个主体，每个主体的每类统计最多单列 128 个值，超出的内容合并为“其他”，总请求数保留。发送失败后 15 分钟内重试，不阻塞后续日期，已确认的分片不会重发。响应丢失时仍可能重复。日报和重试进度仅存在内存，重启会丢失。守护进程也从 access log 文件末尾开始跟踪，不补处理停机期间的历史日志。请在[安装和升级时核对日志时区](#安装和升级时核对日志时区)。

## 处置失败与状态恢复

- 封 IP 前先保存意图、后端、链名、入站和到期时间。写库失败时不新增规则。新增、恢复、过期清理和手动解封共用状态库旁的 `.firewall.lock` 文件，等待锁最多 30 秒。运行期间请勿删除锁文件。启动及每分钟核对项目记录，新增失败保留 `pending`，解封失败保留过期记录并继续处理其他 IP。旧规则不会因切到观察、改名单或新增豁免就自动撤销。nft 重启保留集合，连接跟踪清理错误另行记录。
- `status` 展示本地记录，不会读取内核规则。仍有记录时切换后端或链名会阻止真实防火墙启动，需用原配置逐条 `unblock`。旧版记录缺少归属，先核对实际规则及原后端，再通过 `3x-abuse-guardctl unblock --legacy <ip>` 明确确认。不要把本次升级前的测试或观察库直接用作正式库，历史事件没有观察标记。
- 账号动作先落库，再由独立任务按 email 串行执行。写前读取 enable，已停用则不重复写。失败按 1、2、4、8 秒退避，最多 5 次，超过策略窗口停止。重启后面板地址、检测器、策略或日志设置变化会停止旧任务。切到观察模式或关闭禁用也会停止排队任务。成功操作在策略窗口内去重。失败达到上限后，只有时间更新且达到阈值的事件才会重新入队。终态保留最多 7 天。达到 1024 个账号时优先回收最老的可清理终态，保留待处理任务和去重窗口内的成功记录。检查 `status` 中的 pending、failed、stopped 和 expired，确认失败后按账号人工复核。
- 仅 HTTP 404 使用旧接口。面板接受或确认停用后发送 `client_disabled`，无法确认时发 `client_disable_failed`。对离线节点分别验证同步、新连接与存量会话。一个实例只有一个 `panel.base_url`，指向主面板时生成配置和健康检查只代表该面板，不能借此确认异地节点的入口。跨节点账号统一处置，避免每台机器重复改变同一账号。

### 核对多节点禁用结果

`status=succeeded` 表示面板已接受禁用或已读回停用状态。v3.13.5 批量禁用返回节点回执时，Guard 在通知中提示异常，并在 `status` 的 `failure` 字段保留固定分类。

| 回执 | 处理 |
| --- | --- |
| `nodePending=true`、节点为 `pending` 或状态未知 | `node_apply_pending`，等待确认并核对同步 |
| 任一节点为 `failed` | `node_apply_failed`，优先于待确认，检查失败节点 |
| 全部为 `applied` 或未提供回执 | 不附加警告。旧面板和超时后的读回无法证明节点状态 |

节点警告记录的是写入时的结果，不会自动刷新。Guard 不为刷新回执重复禁用，不记录节点返回的原始原因。请在受影响节点核对停用状态、新连接和存量会话。

## 常用命令

一键脚本安装的 `3x-abuse-guardctl` 会清除调用终端的 `TZ`，再加载 `/etc/3x-abuse-guard/env`，日常运维优先使用它。

| 命令 | 作用 |
| --- | --- |
| `sudo 3x-abuse-guardctl doctor` | 检查 access log、面板 API、Xray 出站、路由和 sniffing |
| `sudo 3x-abuse-guardctl status` | 查看当前封禁和近期事件，不修改配置 |
| `sudo 3x-abuse-guardctl unblock <ip>` | 解除指定 IP 封禁并删除本地 ban 记录 |
| `sudo 3x-abuse-guardctl test-event --email <email> --ip <ip> --tag <tag>` | 向已配置的接收端发送带测试标记的通知 |
| `3x-abuse-guard print-xray-policy` | 输出项目内置的核心 Xray 配置基线 |

常用排查命令：

```bash
sudo systemctl status 3x-abuse-guard --no-pager
sudo journalctl -u 3x-abuse-guard -n 50 --no-pager
sudo journalctl -u 3x-abuse-guard -f --no-pager
sudo tail -n 30 /var/log/x-ui/access.log
sudo iptables -t raw -S | grep THREEX_ABUSE_GUARD
sudo iptables -t raw -L THREEX_ABUSE_GUARD -n -v
```

`print-xray-policy` 当前输出项目运行所需的 `TORRENT`、`blocked` 和 sniffing 基线；本 README 中的 `CN_BLOCKED`、中国大陆阻断和 UDP 风险规则属于推荐扩展配置，应以本页配置为准。

## 完全卸载

以下操作会删除配置、状态数据库和项目维护的防火墙规则，执行前请确认不再需要这些数据：

```bash
sudo systemctl stop 3x-abuse-guard 2>/dev/null || true
sudo systemctl disable 3x-abuse-guard 2>/dev/null || true

sudo iptables -t raw -D PREROUTING -j THREEX_ABUSE_GUARD 2>/dev/null || true
sudo iptables -t raw -F THREEX_ABUSE_GUARD 2>/dev/null || true
sudo iptables -t raw -X THREEX_ABUSE_GUARD 2>/dev/null || true

sudo ip6tables -t raw -D PREROUTING -j THREEX_ABUSE_GUARD 2>/dev/null || true
sudo ip6tables -t raw -F THREEX_ABUSE_GUARD 2>/dev/null || true
sudo ip6tables -t raw -X THREEX_ABUSE_GUARD 2>/dev/null || true

sudo nft delete table inet THREEX_ABUSE_GUARD 2>/dev/null || true

sudo rm -f /etc/systemd/system/3x-abuse-guard.service
sudo rm -f /usr/local/bin/3x-abuse-guard
sudo rm -f /usr/local/bin/3x-abuse-guardctl
sudo rm -rf /etc/3x-abuse-guard
sudo rm -rf /var/lib/3x-abuse-guard
sudo rm -rf /var/log/3x-abuse-guard
sudo systemctl daemon-reload
```

## 从源码安装

需要 Go 1.22 或更高版本：

```bash
git clone https://github.com/zachary9757/3x-abuse-guard.git
cd 3x-abuse-guard
go build -o 3x-abuse-guard ./cmd/3x-abuse-guard
sudo install -m 0755 3x-abuse-guard /usr/local/bin/3x-abuse-guard
sudo 3x-abuse-guard install
sudo nano /etc/3x-abuse-guard/env
sudo 3x-abuse-guard install
sudo systemctl daemon-reload
sudo systemctl enable --now 3x-abuse-guard
```

首次执行 `install` 创建文件，编辑凭据及可选 `TZ` 后再次执行可复核最终配置。如果首次检查报告时差，请先修正 `env` 再重试。手动升级已运行的服务时，在 `daemon-reload` 后执行 `sudo systemctl restart 3x-abuse-guard`。手动安装不生成 `3x-abuse-guardctl`，见 [systemd 部署说明](docs/systemd.md)。

## 开发

```bash
go mod tidy
go test ./...
go build ./cmd/3x-abuse-guard
```

首次打开旧库会在事务内建立按主体、策略组、观察状态、时间和事件 ID 查询的索引。迁移需要额外磁盘空间，完成前不要同时运行新旧进程。性能测试可以独立运行。

```bash
go test ./internal/state -run '^$' -bench BenchmarkSumScoresHistory -benchtime=100x
go test ./internal/detector -run '^$' -bench BenchmarkDefaultSingleAccountSamePort -benchtime=10x
```

GitHub Actions 会在干净环境执行 `go test ./...`。依赖变化后应运行 `go mod tidy`，并同时提交 `go.mod` 和 `go.sum`。

CI 同时执行竞态检测、`go vet ./...`、安装脚本与回滚测试、临时 systemd 服务的时区覆盖测试、专用 Linux 网络命名空间中的防火墙集成测试，以及 `git diff --check`。

## 许可证

MIT。
