# P0-05：只读 watch 与快照差异

状态：首轮 watch CLI、通知队列唤醒、事件合并、快照差异和 JSONL 输出已实现；Windows runner 已通过 2 秒有界 watch 启停 smoke test。真实 route/interface 变化事件尚未被主动制造或单独验收。

## 1. 工作流

1. 注册 NotifyRouteChange2 与 NotifyIpInterfaceChange（不请求初始通知）。
2. 完成 baseline 快照。
3. 将 callback 复制出的事件写入线程安全队列，并通过 AutoResetEvent 唤醒 watch loop。
4. watch loop 在 callback 之外排空队列，最多合并 250ms 内的突发通知。
5. 重新采集快照，通过 NetworkSnapshotDiffer 生成 before/after 差异。
6. 输出 JSONL：首条为 baseline，后续为 diff。
7. Ctrl+C 或 --watch-for-seconds 到期后，先取消两项通知，再排空最终事件并执行一次最终快照核对；最后释放 callback context。

命令示例：

```powershell
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --watch --output .\network-watch.jsonl
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --watch --watch-for-seconds 30 --output .\network-watch.jsonl
```

watch 模式下 --output 以 JSONL 追加写入；普通快照模式仍以 JSON 覆盖写入。

## 2. 差异范围

NetworkSnapshotDiffer 当前比较：
- adapters：以 adapter Id 为 key；地址、网关和 DNS 列表排序后比较，避免顺序变化造成误报。
- routes：按地址族、目的前缀、下一跳、接口 LUID/Index、协议和来源识别；metric、下一跳、接口等配置字段变化作为 changed。AgeSeconds、ValidLifetimeSeconds、PreferredLifetimeSeconds 是随时间变化的计时元数据，保留在完整快照中，但不作为状态差异比较字段。
- interface metrics：按地址族、LUID 和 Index 识别。
- best-route queries、coverage、collection errors。
- schemaVersion 变化。

差异按 kind/key/changeType 稳定排序。通知信号与状态差异分开保留：收到通知但快照无变化时，Signals 仍保留，HasChanges 为 false。

## 3. 回调与关闭边界

- callback 入口通过 ResolveContext 原子取得一个活动 lease；回调只复制必要字段、入队并发出唤醒信号，不重采集、不比较快照、不调用系统写 API。
- Route 和 interface callback 都在 finally 中释放且只释放一次 lease；多个 callback 可并发，使用 ConcurrentQueue 和 AutoResetEvent。
- watch loop 在 callback 外执行 debounce、snapshot collection 和 diff。
- Stop 取消期间仍允许 callback 入队；两项 native cancel 成功后才关闭新 lease admission，并等待已进入 callback 的 lease 全部退出。
- Stop 等待 callback drain 完成后才释放事件对象；watch 随后排空最终队列并采集最终快照，避免关闭竞态丢失已接受的 callback。
- callback 异常在 native 边界内捕获并计数；Stop/drain 和最终快照完成后，watch 输出 callback error count，若非零则以非零退出码报告结果不完整，不把异常回调的审计输出冒充成功。
- 不因收到通知就假定系统状态一定变化；最终以实际前后快照为准。

## 4. 测试证据

- NetworkChangeMonitorTests：验证 Windows 原生注册、AF_UNSPEC 初始回调、队列唤醒、取消和重复 Start 防护。
- NetworkSnapshotDifferTests：验证路由/接口 metric 变化、adapter 地址排序稳定、通知信号保留、adapter 增删，以及 route age/lifetime 计时变化不产生配置差异。
- Run 49068753888：Windows Test 18 passed / 1 skipped；Linux Test 17 passed / 2 skipped；Windows 2 秒 watch 启动和停止成功，JSONL 有效，记录数 2（baseline + diff）。
- Run 49068926544：日志显示 diff signal count=0、state difference count=26，26 项均为 route changed。调查发现差异比较包含随时间变化的 route age/lifetime 计时元数据，造成无通知的假变化。
- 修复后 Run 49069139464：排除 AgeSeconds、ValidLifetimeSeconds、PreferredLifetimeSeconds 的状态比较（完整快照仍保留这些值），增加回归测试；Windows Test 19 passed / 1 skipped，Linux Test 18 passed / 2 skipped；2 秒 watch JSONL 只有 1 条 baseline，没有信号和状态差异。snapshot SHA-256：900151ABB535C7046A9D4F45E12C7870DE4C85D1559B4BABCB6D2081766E0AE9。
- Run 49069395125：增加 default-route GetBestRoute2 验证后再次运行 2 秒 watch；Windows Test 19 passed / 1 skipped，Linux Test 18 passed / 2 skipped；watch JSONL 仍只有 1 条 baseline，无信号/状态差异；snapshot SHA-256：16DB4B2231CD01682B66C8EC9F015D95DCD2BF09B03B6D67D7A30398BC68E6D1。
- CI：
  - https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49068753888
  - https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069139464
  - https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069395125

- Run 49073550766（提交 e1bcb3a）：Windows Build/Test/Smoke 全部成功；Windows Test 22 passed / 1 skipped / 0 failed，新增 10 轮 GC 压力下的并发 Stop 生命周期测试通过；ABI Probe 编译运行并上传 artifact；只读采集检查 26 条 route/interface metric 关联、2 次 GetBestRoute2 成功（loopback 目标）、IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅输出 1 条 baseline（无真实变化事件）。Linux Build/Test 成功。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49073550766。


- Run #116（提交 35f2e2d）：新增非事实状态转换回归测试，覆盖 coverage 从 collected 转为 stale、missing、error、unsupported、not-implemented、empty、partial，以及 best-route-query 从 collected 转为 unsupported；明确断言这些状态变化只形成 coverage/query 差异，不凭空生成 route added。Windows Build 0 warnings/0 errors；Windows Test 25 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/5 skipped/0 failed（Windows 原生通知测试在 Linux 跳过）。Windows 只读 smoke：26 条 route/interface metric 关联，2 次 GetBestRoute2 成功，default-route interface index 14 查询 8.8.8.8 成功；10 秒 watch 只有 1 条 baseline，未观察到真实变化事件。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076205065。

- Run #116（提交 35f2e2d）：增加非事实 coverage 状态（stale/missing/error/unsupported/not-implemented/empty/partial）与 best-route-query collected→unsupported 的回归测试，验证不会凭空生成 route added。Windows 25 passed/1 skipped；Linux 21 passed/5 skipped；Build 均为 0 warnings/0 errors。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076205065。
- 后续差异载荷审计发现：同一 identity 存在多条记录时，旧实现把多个 JSON 文档以换行拼接到单个 BeforeJson/AfterJson 字段，形成不可由单个 JSON parser 解析的内容。提交 fc1493c 将重复 identity 的 payload 表示为 JSON array（单条仍保持原对象形式），提交 8095baf 增加 JsonDocument 回归断言，检查前后载荷均可解析且保留两条记录。
- Run #120（提交 8095baf）：Windows Build 0 warnings/0 errors，Test 25 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/5 skipped/0 failed（Windows 原生通知测试在 Linux 跳过）。Windows smoke 实际检查 26 条 route/interface metric 关联、2 次 GetBestRoute2 成功、IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 只输出 baseline（1 条 JSONL），没有真实变化事件。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076512200。

- Run 49078262432（workflow watch-soak，提交 67cb2f6）：新增 Windows scheduled/manual 120 秒只读 watch soak。Windows Build 0 warnings/0 errors；watch 运行完整 120 秒，JSONL 1 条 baseline、0 条 diff、0 个通知信号；所有记录均成功解析，未修改系统网络配置。该结果验证了 2 分钟无变化窗口的稳定性，不代表真实网络变化事件已验证。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49078262432。

- Run 49078940811（提交 e3f5605）：watch 在最终 Stop/drain/snapshot 后输出 `Network callback errors: 0`；若 callback error count 非零则返回失败状态。Windows Build 0 warnings/0 errors，Test 26 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/6 skipped/0 failed。Windows 只读 smoke：26 条 route/interface metric 关联、2 次 GetBestRoute2 成功、default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅 baseline，callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49078940811。

- Run 49079233917（提交 3f89c59）：修正 soak workflow 的 callback-error 输出断言，完整 120 秒运行通过；检查到 Network callback errors: 0，JSONL 1 条 baseline、0 条 diff、0 个通知信号，记录解析成功，未修改系统网络配置。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49079233917。
- Run 49088133379（提交 4d796a0）：将 120 秒只读 watch soak 扩展为监控核心运行时代码变更时自动触发，并上传 JSONL 与完整 watch log artifact。Windows soak 完整运行 120 秒，JSONL 1 条 baseline、0 条 diff、0 个通知信号、callback errors=0；未修改系统网络配置。已下载并检查 artifact：baseline snapshot 含 18 adapters、26 routes、6 interfaceMetrics、9 coverage 项、0 errors、0 bestRouteQueries；JSONL 与 log 两个文件均存在。Artifact `windows-watch-soak-49088133379`（ID 16665735516，SHA-256 `e07b051e2cb502d909493816a56c51e7a92c1e1d22d45c03985284d03bedbf6f`，保留至 2026-12-27）。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088133379。
- Run 49089460973（提交 577d402）：扩展 watch-soak 触发路径，覆盖 IP Helper native ABI、snapshot model、collector/differ 和项目文件变更；soak 现在验证 schemaVersion=1、baseline 必需数组完整且 collector errors=0，并输出采集规模。Windows 120 秒只读 soak 通过：18 adapters、26 routes、6 interfaceMetrics、9 coverage、0 bestRouteQueries、0 collector errors；JSONL 1 条 baseline、0 条 diff、0 个通知信号、callback errors=0；未修改系统网络配置。Artifact ID 16665518810，SHA-256 `ef47624a33a617d3ada093eaed472728e7a90ccec68b4ce9ba9edf6a13e49849`。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49089460973。
- workflow 断言调试记录：Run 49078890328 因第一次脚本编辑生成无效 workflow 内容而在 job 创建前失败；Run 49078941674 的严格整行匹配未考虑 PowerShell 合并 stderr 时的 ANSI 颜色控制码而失败。修正为对合并输出做子串匹配后，Run 49079233917 通过。前两次失败不计为 soak 验证。

当前 CI 证明有界 watch 启停、baseline JSONL、无变化窗口零误报和差异器回归；没有证明真实 route/interface 变化事件已被正确触发和处理。未人为修改系统网络状态来制造事件。

## 5. 未完成

- 在自然发生的真实网络变化、第三方 VPN/TUN 启停场景中验证 route/interface callback 行数据与差异准确性。
- 验证持续高频事件、重复通知、丢失/合并行为和长时间运行资源稳定性。
- Windows 10/11 桌面实机验收。
- 当前 diff 尚未定义复杂路由多路径冲突的语义判定；只报告事实差异，不自动采取系统操作。
