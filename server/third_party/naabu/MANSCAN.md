# ManScan 使用的 naabu SDK

基于 `github.com/projectdiscovery/naabu/v2 v2.8.0`，保留构建所需的 `pkg/`、嵌入资源、模块依赖文件和上游许可证。未复制上游命令、示例和测试数据。根目录 `go.mod` 使用本地 `replace`，因此在干净环境构建也会包含计数能力，不依赖修改开发机的模块缓存。

本地补丁：

- `pkg/runner/options.go`、`runner.go` 和 `pkg/scan/option.go`：增加并传递 `OnProbe(verification bool)` 回调；被动 HTTP 查询通过重试回调计数。
- `pkg/scan/probe_observer.go`、`scan_common.go`：按 runner 保存回调与待发送队列计数；不同任务的回调不使用全局变量。
- `pkg/scan/scan.go`、`connect.go`：TCP 连接尝试、UDP 写入尝试、TCP 复验发起时通知；失败和无响应同样计数。
- `pkg/scan/scan_raw.go`：ICMP、ARP、TCP/UDP 队列开始执行探测时通知，单纯入队不计数。结束前等待本 runner 的队列工作完成，避免回调落到下一阶段。
- `pkg/runner/fastsend.go`：快速 SYN 路径按首次发送尝试的逻辑探测计数（批次尚未发送时不计数），涵盖普通、智能与多发送 worker 路径。批发送中的一个探测计一次，不按批次计数；系统重传与底层发送重试不重复计数。
- `pkg/scan/probe_observer_test.go`：用虚构目标和模拟 ARP 发送函数验证队列统计与排空，不发送原始报文。
- `pkg/runner/runner.go` 的 `handleHostPort`：启用复验且显式设置 SDK `OnReceive` 时，也立即通知新发现的 TCP 候选，与原始 SYN 接收路径一致；未设置自定义回调时仍等待复验后输出。最终通过复验的集合继续由 `OnResult` 返回。ManScan 适配层将待复验发现仅用于日志，最终结果才进入后续扫描；普通 TCP/UDP 和被动结果通过 `OnReceive` 实时推送并与最终回调去重。
- `pkg/scan/option.go`、`scan.go`、`scan_common.go` 和 `pkg/runner/runner.go`：主机发现要求 `RequireRaw`，原始环境初始化失败不得静默降级为 Connect；执行入口再次检查发现能力，防止 SDK 绕过 CLI 校验后从发现阶段落入全端口扫描。保留不启用主机发现的上游扫描回退行为。
- `pkg/scan/scan_raw.go`：原始环境初始化返回具体错误；所有抓包接口不可用时保留逐接口失败原因，便于排查 Linux/systemd 权限、抓包和套接字限制，而不是只在被丢弃的 SDK 标准错误中打印。

`OnProbe` 可能并发调用，处理器必须线程安全、快速返回。没有回调的原 SDK 调用保持原行为。此统计代表发起的逻辑网络探测尝试，不是抓包得到的成功发送报文数。

后端通过 `portscan.RequestProgress` 汇总，每 10 秒输出有变化的统计，阶段切换与退出时立即输出剩余计数；`scanruntime` 合并实际请求和逻辑完成量，独立处理端口阶段百分比及整体预估总数的公开时机。`progress.port_scan_total_requests` 在端口识别阶段提供配置预估量（按参与 IP、过滤后的端口和重试轮次计算），整体 `total_requests` 仍等待主扫描确认后公开。

升级上游依赖时应重新应用上述补丁，并运行当前仓库中的定向验证：

```bash
go test ./server/internal/pkg/portscan ./server/internal/pkg/scanruntime
go test ./server/internal/service -run 'TestPortScan|TestPortStats'
go test github.com/projectdiscovery/naabu/v2/pkg/scan -run TestProbeObserverRawQueueAndDrain
go test -race ./server/internal/pkg/portscan -run 'TestDiscovery|TestPortScanDiscovery'
go test -race github.com/projectdiscovery/naabu/v2/pkg/scan github.com/projectdiscovery/naabu/v2/pkg/runner -run 'TestDiscovery|TestExplicitICMP'
```

主机发现初始化失败时不会发出端口扫描请求。回归测试模拟抓包、套接字、路由和权限故障，不依赖特权或真实资产；现场根因仍应以服务进程的权限、systemd 限制和返回的初始化错误为准。

前端当前会直接显示 `progress.percent`，无需修改即可显示阶段百分比；若需把卡片标题显示为“端口阶段完成度”，应由前端按 `progress_stage` 选择标题。新增“端口阶段预估请求数”展示项需读取 `progress.port_scan_total_requests`，只在 `progress_stage=port_scan` 时显示；字段为 `null` 时隐藏或显示 `--`，数值 `0` 必须显示为 `0`。本仓库未修改前端项目。
