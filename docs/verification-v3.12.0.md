# 3x-ui v3.12.0 适配与四批回归记录

2026-12-16。Guard 的改动基于 `bedeca1`。面板联测固定使用 [3x-ui v3.12.0 代码](https://github.com/MHSanaei/3x-ui/tree/0ed4e0355cf1fe94a396d60cb637745a2ded28ec)，对应 Xray-core v26.11.9。以下记录为发布前的本地验证。

## 各批验收

每批完成后都执行了 Go 全量测试、竞态检测、静态检查、安装脚本测试、Linux amd64 构建和差异检查。最终在 macOS arm64、Go 1.22.12 下，10 个包的 154 个顶层测试及 107 个子测试通过。Linux 专用测试另在隔离环境运行。

| 批次 | 重点回归 | 结果 |
| --- | --- | --- |
| 1 | 连续两次测试通知、全局和局部观察、零阈值、低置信流量、启动残行、截断轮转、配置拼写与继承 | 通过。测试通知不创建正式库。观察分数和正式分数独立，未改变同一秒内按日志条数计分的规则 |
| 2 | 登录轮换、旧版无 CSRF 端点、Bearer 拒绝、掩码、嗅探、规则遮挡、缺失身份和来源限制 | 通过。登录后刷新令牌可用，受限凭据不降级。不同入站的日志样本分别判断 |
| 3 | 封禁意图、失败重试、权限错误、过期记录、后端归属、面板读回与策略变化 | 通过。单个解封失败保留记录，其余条目继续处理。面板地址变化时旧任务停止 |
| 4 | 老库索引迁移、旧程序再次写入或删除、乱序窗口、日报容量与分片重试、通知脱敏、安装故障回滚 | 通过。旧库首次打开需额外时间与磁盘空间。已确认的消息分片不随失败分片重发 |

## 发布前独立复核

以下问题均已先复现再修复。修复后的账号、封禁及日志处理分别经过独立复审。macOS arm64 使用 Go 1.27.5 重新执行全量测试，10 个包、158 个顶层测试和 111 个子测试通过。竞态检测、静态检查、脚本测试和 Linux amd64、arm64 交叉构建均通过。

| 问题 | 修复与验收证据 |
| --- | --- |
| 手动解封与恢复并发时内核规则可能失去记录 | 状态库旁的文件锁覆盖四条修改路径。`TestConcurrentManualUnblockAndRestore` 用两个独立实例核实最终规则与记录都已移除 |
| 切换到观察或关闭禁用后，旧任务可能在下次恢复执行 | 守护进程启动时校验任务范围。`TestObserveRunStopsPendingDisableButStatusDoesNot` 确认查询不会停止任务，切换后零尝试终止 |
| 面板恢复后新命中被先前失败抑制 | `TestDisableQueueFinalFailureIsRetained` 确认旧事件不会重复触发，新事件可重新读回并禁用 |
| 历史终态占满队列 | `TestDisableQueueCapacity` 验证待处理任务不被挤出，过了去重期的终态可回收 |
| 日报在普通统计轮转时丢失 | `TestFailedReportSurvivesRawRetention` 模拟首片及中途失败，五天后重试无遗漏和重复。`TestFailedReportBacklogIsBounded` 验证七个失败日期上限 |
| 过期及未来日志被当作近期身份凭据 | `TestRecentAccessLogIdentitySample` 验证超时样本显示 unknown，当前样本按入站计数 |
| 安装失败后原地覆盖运行中的程序可能失败 | `scripts/install_test.sh` 用硬链接检查同目录替换后原文件内容保持不变，恢复路径指向备份内容 |

## 升级预检补充

补充修复后再次通过全量验证，159 个顶层测试和 112 个子测试通过，无跳过。另使用 `5829c6c` 之前的示例配置和独立状态路径运行 `status` 成功。

- `TestLoadLegacyInstallerKeys` 复现老安装器生成的 `panel.restart_xray` 和 `logging.dir` 被严格校验拒绝的问题。保留这两个历史字段的读取兼容，其他未知字段仍报错。
- `TestRecentAccessLogIdentitySample` 补充 8 小时时差场景。只使用策略窗口内、最长 24 小时的样本判断身份，避免实时请求已被计分器丢弃时诊断仍然通过。

## 额外隔离联测

- 使用上游实际 Web 路由、登录会话、CSRF 中间件、客户端控制器和临时 SQLite。无令牌及旧令牌均返回 403。修复后的 Guard 守护进程读取模拟 access log，跳过历史记录和未完成尾行，首条新 BT 日志后账号保持启用，第二条触发禁用。通过 API 读回以及 SQLite 的账号和入站两处记录确认 `enable=false`。使用 `noop` 时无封禁记录。
- 使用无网卡的 Alpine 3.22 arm64 虚拟机和私有网络命名空间。真实 iptables、ip6tables 和 nft 完成 IPv4、IPv6 添加、重复初始化、重复解封及零匹配 conntrack 检查。nft 重启保留集合元素。权限错误及后端切换使用故障模拟测试。
- 在同一隔离 Linux 环境安装交叉编译的 Guard，模拟升级过程中 PID 变化。回滚后重新计算 SHA-256，二进制、辅助命令、YAML、环境文件及服务单元均与升级前一致。测试替代了下载源和 systemctl，未启动真实 systemd 服务。

## 性能复测

| 局部测量 | 复核时的基线 | 本次结果 |
| --- | ---: | ---: |
| 5 万条无关历史下单次计分查询 | 130.57 ms | 约 0.059 ms |
| 默认检测器处理同一账号同一端口 2 万行 | 2.73 s | 约 3.76 ms |

基线来自修复前复核。本次分别取 100 次查询和 10 批检测的基准平均值，数据构造和采样方法与基线有差异。计分仍需处理命中窗口内同主体同组的有效记录，乱序检测需要额外处理。结果仅说明局部开销，不用于推算整机吞吐。

## 可重复检查

```bash
go mod verify
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
bash -n scripts/install.sh
bash -n scripts/install_test.sh
bash scripts/install_test.sh
go test ./internal/state -run '^$' -bench BenchmarkSumScoresHistory -benchtime=100x
go test ./internal/detector -run '^$' -bench BenchmarkDefaultSingleAccountSamePort -benchtime=10x
git diff --check
```

Linux 专用测试见 [integration_linux_test.go](../internal/firewall/integration_linux_test.go) 和 [CI 工作流](../.github/workflows/test.yml)。只在一次性 Linux 环境中运行，测试会拒绝初始网络命名空间。真实上游控制器与虚拟机联测使用临时夹具，常规 Go 测试使用本机模拟服务。

## 上线前

请先阅读[升级及回滚步骤](systemd.md#upgrade-and-rollback)。新旧配置缺省均不新增主机级 IP 封禁。保持观察模式，逐个确认实际入站日志、来源拓扑和历史封禁归属。未核实的来源保持在可信名单之外。

上述隔离测试未连接生产、未发送真实 Telegram 或外部 Webhook，也未验证真实多节点同步、现有用户会话终止或托管 CI 运行结果。无 email 的回环中继无法按人处罚。面板写入成功后，仍需在承载节点检查实际效果。
