# 3x-ui v3.13.0 兼容性核对

本次对照 [3x-ui v3.13.0 发布说明](https://github.com/MHSanaei/3x-ui/releases/tag/v3.13.0)、[面板源码 522ad1e](https://github.com/MHSanaei/3x-ui/tree/522ad1e4b1da642e3acb3c22af0e920b585ca5ce) 和 [Xray-core v26.12.22 源码 cb0b20e](https://github.com/XTLS/Xray-core/tree/cb0b20ee851d7fd68a903756b0c6ae3cd6486349)。Guard 沿用 Go 1.22、配置格式和状态库结构，未引入上游代码依赖。

## 复现与回归

| 旧行为 | 本次处理 | 主要回归测试 |
| --- | --- | --- |
| 新版 TUIC 的合法 Trojan 中继被当成缺少 SOCKS 认证 | 按同 tag、回环地址和逐客户端身份检查。保留认证 SOCKS5 支持，日志中的 email 独立核验 | `TestNativeTUICTrojanRelay`、`TestNativeTUICAuthenticatedRelay` |
| 已信任的 TCP 入站启用 PROXY 掩码后仍可能被用于主机级封禁 | 检查整条 TCP 掩码链，拒绝 PROXY、未知和异常掩码。运行中保留旧配置且报告错误时暂停新封禁 | `TestFinalMaskTrust`、`TestRefreshFailsClosedAndUsesMountedPath` |
| 共享路由先分流相同目标、负载均衡器全覆盖或 BT 仅针对部分客户端时可能误报通过 | 按合并顺序检查显式匹配和前置全覆盖规则。复杂条件需实测 | `TestMergedRoutingPriority`、`TestMergedRoutingAfterFirstBlock`、`TestConstrainedTorrentRouting` |
| 本机启用的入站未出现在生成配置时可能被跳过 | 报告缺少的 tag，区分停用、远端与独立检查的 Kernel AmneziaWG | `TestMissingLocalInboundAfterMove`、`TestDoctorRejectsKernelAmneziaWGWithHealthyXray` |
| 主面板确认写入后丢失节点同步异常 | 保留固定告警类别和通知提示。重开状态库后仍按策略窗口去重，跳过或未确认写入仍按原逻辑重试 | `TestDisableQueueNodeApplyReport`、`TestSynchronousNodeApplyWarningDoesNotRepeatWrite` |

## 独立复核与本地验证

复核发现 `doctor` 遗漏 Xray 的 `localOS` 匹配条件。修复前，限定操作系统的 BT 路由被判定为全局有效，带相同限定的全端口规则则被判定为全覆盖。已将 `localOS` 补入匹配字段列表。`TestMergedRoutingPriority` 的 `OS-limited BT` 和 `OS-limited fallback` 两个用例均在修改前复现、修改后通过。上游 Xray 的 `TestLocalOSRule` 通过。

在 macOS arm64 使用 Go 1.27.5 运行 `go test -count=1 ./...`，10 个包的 167 项顶层测试和 150 项子测试通过。`go test -race`、`go vet`、模块校验、格式检查、安装脚本语法与配置、回滚和校验和测试均通过。Linux amd64 和 arm64 静态构建成功。Linux 防火墙实测由仓库 CI 的独立网络命名空间步骤执行。

## 上游与隔离验证

- 在 3x-ui 固定版本上运行 9 项服务测试，覆盖 TUIC 中继生成、身份、真实核心更新、共享路由顺序与目标消失、批量禁用和会话处理。真实核心测试通过 `XRAY_E2E_BINARY` 指向本地编译的 v26.12.22。
- 运行 Xray 的 `TestClientHeader`，覆盖 PROXY 默认版本、v1、v2 和 IPv4、IPv6 来源等 9 个子用例。
- 在临时目录用 Go 测试 overlay 从上游 `TestInjectTuicRelay` 导出测试入站，仅替换监听端口。两个本机 Xray 进程通过这一 Trojan 中继发送测试请求，目标由黑洞出站接收。日志记录匹配入站 tag、`blocked` 与预期 email。Guard 通过模拟面板读取该配置和真实日志，`doctor` 通过，未输出中继口令。
- 节点禁用回执使用本地 HTTP 测试服务与临时状态库验证。未连接生产面板、禁用真实账号或模拟公网 TUIC 接入。隔离结果不能证明所有节点已同步，也不能替代逐节点检查。

## 部署验收

1. 备份 Guard 配置、凭据文件和状态库，记录当前版本与防火墙后端。按 [升级与回滚说明](systemd.md#upgrade-and-rollback) 部署。
2. 在实际节点检查合并后的路由和启用的入站。核对 `firewall.trusted_inbounds`，排除 PROXY、共享出口和内部中继。
3. 使用测试账号产生正常访问记录，执行 `sudo 3x-abuse-guardctl doctor`。检查逐入站样本和 email、核心错误、路由与 sniffing。
4. 在隔离环境用专用账号验证处置。检查 `sudo 3x-abuse-guardctl status` 中的面板结果与节点警告，再到节点核对新连接和已有会话。
