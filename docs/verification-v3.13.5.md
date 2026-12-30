# 3x-ui v3.13.5 兼容性核对

对照 [v3.13.5 发布说明](https://github.com/MHSanaei/3x-ui/releases/tag/v3.13.5)、[v3.13.0 到 v3.13.5 的源码变更](https://github.com/MHSanaei/3x-ui/compare/v3.13.0...v3.13.5) 和 [面板源码 8557685](https://github.com/MHSanaei/3x-ui/tree/8557685aa14feee51c69e1668890678bd0292380)。面板仍使用 [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/cb0b20ee851d7fd68a903756b0c6ae3cd6486349)。Guard 保留 Go 1.22、配置格式、状态库结构和原有防火墙信任名单。

## 出站开关与计分

3x-ui 会从[生成配置](https://github.com/MHSanaei/3x-ui/blob/v3.13.5/internal/web/service/xray_disabled_outbounds.go)中移除停用的出站及失去目标的依赖项。Xray 把[首个出站](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/proxyman/outbound/outbound.go#L108-L110)作为默认出口。[调度日志](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dispatcher/default.go#L428-L487)用不同符号记录选择依据。旧版 Guard 只根据标签计分，当默认出口变成 `TORRENT` 时，即使正常请求也可能累积到禁用阈值。

| 日志 | 当前行为 |
| --- | --- |
| `[in -> TORRENT]`、`[in -> blocked]` | 按对应的标签检测器和策略处理 |
| `[in >> TORRENT]` | 默认出口，保留出站统计，不产生 BT 分数 |
| `[in ==> blocked]` | 强制出站，保留出站统计，不产生 blocked 分数 |

三类记录都参与端口扫描、连接速率检测。自定义标签采用相同逻辑。日志无法证明具体匹配了哪一条规则，因此必须将 BT 标签专用于 BT。`doctor` 检查直接引用该标签的规则、首个启用的出站、缺失目标及黑洞协议（含 `block` 别名）。间接选择、复杂条件和实际运行中的配置仍需逐节点验证。

## 代理和来源

- HTTP 和 Mixed 可使用 TLS。Xray 的 [HTTP 入站](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/proxy/http/server.go#L120-L153)会把请求 URL 写入日志。Guard 解析 CONNECT 和绝对 URL 中的主机与端口，去除新事件中的 URL 凭据、路径和查询参数。原始 Xray 文件不变。
- 复核发现只检查用户名会漏过空密码。密码模式的 Mixed/SOCKS、旧 TUIC 的 SOCKS 中继和配置账号的 HTTP 入站现在必须有非空的 `user` 与 `pass`。缺失、空字符串和纯空白密码的回归用例均先复现失败，修复后通过。
- 复审发现 HTTP 的 `accounts: []` 会覆盖非空 `users`。该用例在修复前被误判为正常，修复后报告 `proxy accounts`。没有配置任何账号的匿名 HTTP 和内部 `noauth` 代理保持原有行为。诊断只输出入站标签与提示，不打印账号和密码。
- Xray 的 [method 会覆盖 network](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/infra/conf/transport_internet.go#L82-L91)。可信直连必须显式声明 TCP/raw，且其他同义字段不能指向不同传输。HTTP、Mixed、PROXY 协议或代理掩码不会获得主机级 IP 封禁资格。

## API 与节点

浏览器会话过期时登录页可返回 HTTP 200。Guard 使用 `X-Requested-With: XMLHttpRequest`，继续按 API 认证失败处理，重新登录后刷新 CSRF。批量禁用仍使用 `emails`，按 `changed` 和 `skipped` 确认主面板结果，保留节点待处理及失败警告。即使显示已安装的版本号，Xray 停止或配置被拒绝时也不能判定运行正常。面板的共享订阅告警、流量补计和重置不改变 Guard 的计分与日志时区。

## 验证结果

- 在 macOS arm64 上使用 Go 1.27.5。升级前项目 10 个包通过。升级后 `go test -count=1 ./...` 的 177 项顶层测试和 187 项子测试通过，无跳过。竞态检测、`go vet`、模块校验、格式检查、安装脚本语法与回归测试通过。Linux amd64、arm64 静态构建成功。
- 在 v3.13.5 的服务、控制器和出站兼容包运行 26 项上游测试，覆盖出站开关、共享规则、代理、账号同步、权限、CSRF 与 TUIC。使用本地编译的核心运行 `TestManagedXrayTuicRelayReconcileKeepsAuthorizationAndTraffic`。
- 在临时数据库按 `direct`、`TORRENT`、`blocked` 排列出站，分别保持全部开启和逐个关闭。通过 `ServerService.GetConfigJson` 导出四份配置，交给 Guard 的出站与路由检查。全开通过，关闭 `direct` 报告 BT 成为默认出口，关闭任一黑洞报告对应出站和路由缺失。
- 使用回环监听、临时证书和黑洞出站产生 11 条真实访问日志，覆盖 HTTP、HTTP over TLS 和 Mixed over TLS。用端口规则控制选路，验证 Guard 对 `>>` 与 `->` 的分类、得分、目标和认证身份。此实验验证标签处理，未发送真实 BT 流量。`==>` 由核心源码和合成日志回归覆盖。
- 可在仓库运行 `go test -count=1 ./internal/app ./internal/logwatch ./internal/detector ./internal/panel` 重跑相关回归。上游源码、测试数据库、生成配置与临时凭据均不随仓库提交。

## 部署验收

先升级主面板，再升级节点。核实每台节点的正常默认出口、专用 BT 规则和风险出站。产生受控流量后运行 `3x-abuse-guardctl doctor` 和 `3x-abuse-guardctl status`，确认日志时区、逐入站身份、运行状态与节点同步。若旧配置曾误用风险标签，核对历史事件、封禁及待执行任务。升级保留既有状态，不自动撤销历史处置。

本次为本地隔离验证，未连接生产面板、修改真实账号或执行生产升级。部署细节见 [Xray 配置](3x-ui-xray.md) 和 [故障排查](troubleshooting.md)。
