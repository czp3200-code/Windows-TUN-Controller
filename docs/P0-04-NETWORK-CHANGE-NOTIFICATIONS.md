# P0-04：网络变化通知与生命周期设计

状态：只读注册、初始回调、取消生命周期和 watch 集成已在 GitHub Actions Windows Server 2025 x64 runner 验证；真实路由/接口变化事件和 Windows 10/11 桌面验证仍未完成。

## 1. API 契约

- NotifyRouteChange2：https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyroutechange2
- NotifyIpInterfaceChange：https://learn.microsoft.com/en-us/windows/desktop/api/netioapi/nf-netioapi-notifyipinterfacechange
- CancelMibChangeNotify2：https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-cancelmibchangenotify2
- MIB_NOTIFICATION_TYPE：https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ne-netioapi-mib_notification_type

两项注册均使用 AF_UNSPEC，覆盖 IPv4 与 IPv6。InitialNotification 为 TRUE 时，注册完成后会收到 MibInitialNotification（枚举值 3）；该回调是注册确认，不代表网络状态发生变化。回调 Row 指针由操作系统管理，调用方不得释放。

CancelMibChangeNotify2 不得从同一 NotificationHandle 当前正在执行的回调线程中调用，否则可能死锁；取消操作必须由回调之外的线程执行。取消线程也不能持有回调线程需要的资源。

## 2. 当前实现约束

- Route 和 interface callback delegate 由静态字段强引用，避免委托被 GC 回收。
- CallerContext 由 GCHandle 提供不透明标识和根引用；静态 ConcurrentDictionary 将 CallerContext 映射到 CallbackContext。
- ResolveContext 在注册表锁内查找上下文并获取且只获取一个 active-callback lease；Route 和 interface callback 都在 finally 中恰好释放一次 lease。
- callback 只复制必要字段并写入 ConcurrentQueue；不获取生命周期锁、不调用用户代码、不执行取消或其他 native API。注册表锁和 callback gate 只用于短暂的上下文解析/租约计数，不在回调中等待 native 操作。
- route callback 在回调期间复制路由行的地址族、接口身份、目的前缀和下一跳；不释放 OS-owned Row。
- interface callback 只读取 Family、InterfaceLuid、InterfaceIndex。该回调 Row 可能需要 GetIpInterfaceEntry 才能获取完整信息，本项目当前只需要稳定身份字段，因此不读取其余字段。
- Stop 不在取消开始前关闭 callback admission；这样取消过程中的通知仍可入队，避免提前丢弃待排空事件。
- Stop 从回调之外调用两项 CancelMibChangeNotify2。若任一取消失败，保留未取消句柄、注册表项和 CallbackContext，允许重试。
- 两项取消均成功后，在注册表锁内移除 CallerContext 并关闭 callback admission；随后释放注册表锁，在锁外等待已取得的 callback leases 全部退出；最后才释放 GCHandle 和等待事件对象。
- 注册表移除与 callback lease 获取在同一注册表锁下串行化：迟到回调无法取得已移除的上下文；已取得 lease 的回调则必须先退出，Stop 才能释放其使用的同步对象。
- 注册第二项通知失败时，尝试取消第一项已成功注册的通知；清理失败会作为 AggregateException 暴露。
- 回调异常被捕获并计数，不允许异常穿越 native callback 边界；watch 在完成最终 drain/snapshot 后检查计数，非零时以失败退出，避免将不完整审计结果报告为成功。

## 3. AF_UNSPEC 初始通知行为

Windows Server 2025 x64 runner 的真实测试发现：AF_UNSPEC 对 IPv4 和 IPv6 都注册，因此 route 注册收到 2 次初始确认，interface 注册收到 2 次初始确认，总计 4 次。初始 Row 为空，NotificationType 为 MibInitialNotification。

代码按 4 次确认等待；测试要求 route/interface 各 2 次，而不是错误地假设总共只有 2 次。

## 4. 真实验证

Run 49067944732：
- Windows Build 成功；Windows Test 14 passed / 1 skipped / 0 failed。
- Linux Test 13 passed / 2 skipped / 0 failed；Windows 专用测试按平台条件跳过。
- 两项注册均成功，4 次初始确认回调全部收到。
- route 和 interface 各 2 次初始确认；NotificationType=3。
- CallbackErrorCount=0。
- CancelMibChangeNotify2(route)=0，CancelMibChangeNotify2(interface)=0。
- 同一轮只读网络快照与 GetBestRoute2 smoke test 也成功。
- snapshot SHA-256：905CF43340460BF0A3DAE9596A3B5DD3343A9089B0DD6D42C68F4A7BB294E9A2。
- CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49067944732

首轮失败历史：
- Run 49067700720：Windows 测试失败，实际收到 4 次初始通知，而旧断言只期待 2 次。没有忽略多余回调；按 AF_UNSPEC 的 IPv4/IPv6 行为修正计数和断言，后续 Run 49067944732 通过。

### callback lease 与关闭竞态加固（提交 60c9fba、8b858eb、9ff8d49、82fc18f、8f868cd、26e3828）

- 先前只依赖 GCHandle 在取消成功后释放，无法显式表示已经进入 callback 的执行期；新增 CallbackContexts 注册表和 active-callback lease。
- 初次实现发现 OnInterfaceChange 在 ResolveContext 已取得 lease 后又重复 TryEnterCallback，导致每个接口通知多留一个 lease，Stop 永远等待不到零。提交 26e3828 删除重复获取；两个 callback 入口现在都由 ResolveContext 获取一次，并在 finally 中释放一次。
- Stop 在取消期间继续允许 callback 入队；两项取消成功后移除注册表映射、停止新 lease，再在注册表锁外等待活动 lease 清零，然后释放 GCHandle 和同步对象。这样既不丢弃取消窗口内收到的信号，也不会在 callback 仍使用上下文时释放其资源。
- 测试 Callback_context_drains_active_leases_and_ignores_late_callbacks 直接调用 route/interface callback trampoline（row pointer 为 null），确认各自各入队一条事件；随后验证活动 lease 阻止 drain 提前完成、lease 释放后 drain 完成，Stop 后两个迟到 callback 都被忽略。此为明确标注的 callback 生命周期注入测试，不是实际网络变化事件。
- Run #49077969761（提交 9feaa1c）：Windows Build 0 warnings/0 errors，Test 26 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/6 skipped/0 failed（Windows 原生通知测试在 Linux 跳过）。Windows ABI probe 成功；只读 smoke 验证 26 条 route/interface metric 关联、2 次 GetBestRoute2 成功、IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 只有 baseline，未观察到真实变化事件。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49077969761。
- 新增 Route_callback_projects_native_row_fields_into_event 与 Interface_callback_projects_native_identity_fields_into_event：在 Windows runner 上向 callback trampoline 注入明确构造的 unmanaged row memory，验证 IPv4 family、LUID、Index、destination prefix 和 next hop 的字段解析。它们验证的是 callback row projection，不是 OS 实际通知或真实网络变化。
- Run #49079870952（提交 df84ff1）：Windows Build 0 warnings/0 errors，Test 28 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/8 skipped/0 failed（新增两项 Windows-only callback row 注入测试在 Linux 跳过）。Windows ABI probe 成功；只读 smoke 18 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49079870952。
- 新增 IPv6 对应的 route/interface callback row 注入测试，覆盖 IPv4/IPv6 两种 family 的 route prefix、next hop、LUID 和 interface index 解析。仍然是 callback parser 合同测试，不是实际 OS 变化事件。
- Run #49080102048（提交 fe24cd2）：Windows Build 0 warnings/0 errors，Test 30 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/10 skipped/0 failed（新增 Windows-only callback row 测试在 Linux 跳过）。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49080102048。
- 新增 Invalid_route_row_is_counted_and_unknown_interface_family_is_preserved：非法 route sockaddr family 触发并计数 callback error；未知 interface family 则明确记录为 unknown:0，同时保留 LUID/Index，不伪装为 ipv4/ipv6。
- Run #49080510635（提交 be2f42f）：Windows Build 0 warnings/0 errors，Test 31 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/11 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49080510635。
- 新增 Concurrent_route_and_interface_callback_burst_races_safely_with_stop：先确认 route/interface callback 入口各自可入队，再并发注入 128 个 callback trampoline 调用，并与 4 个并发 Stop 竞争；断言 Stop 全部成功、native cancel 恰好执行一次、无 callback error，接受的事件类型保持有效。此为合成 callback 并发压力测试，不冒充真实 OS 事件风暴。
- Run #49080768934（提交 707cee6）：Windows Build 0 warnings/0 errors，Test 32 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/12 skipped/0 failed。Windows ABI probe 成功；只读 smoke 18 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49080768934。
- 新增 Null_row_callbacks_preserve_initial_signals_without_inventing_network_facts：route/interface callback 收到 null row 且 notification type=3 时保留初始通知信号，但地址族、LUID、Index、prefix、next hop 全部保持 null；不从缺失 row 推断网络事实。
- Run #49084200062（提交 79a2bfb）：Windows Build 0 warnings/0 errors，Test 33 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/13 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49084200062。
- 新增 Route_callback_rejects_invalid_prefix_length_and_mismatched_next_hop_family：IPv4 前缀长度 33、IPv6 目标配 IPv4 next-hop 两种畸形 row 均被 callback 边界捕获并计为错误，不进入事件队列。共享 ValidatePrefixLength 同时用于快照 route projection，避免 callback 与 snapshot 对前缀合法性的判定分歧。
- Run #49084630869（提交 00e921f）：Windows Build 0 warnings/0 errors，Test 34 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/14 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49084630869。
- Run #49084835085（提交 afe83cf）：Windows Build 0 warnings/0 errors，Test 34 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/14 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49084835085。
- 新增 Unknown_notification_types_are_counted_and_not_enqueued：route/interface callback 对负值与超出 MIB_NOTIFICATION_TYPE 定义范围的通知类型记录 callback error，不把未知类型伪装成状态变化信号。
- Run #49085278373（提交 4a7f601）：Windows Build 0 warnings/0 errors，Test 35 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/15 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49085278373。
- 复核 Microsoft IP Helper 文档确认：MibInitialNotification 的 Row 参数为 NULL，因此不能从初始回调 row 读取地址族。修复初始通知 barrier：route 与 interface 注册分别累计初始确认，不再使用一个全局计数器；route 回调重复到达不能替代 interface 注册确认。新增纯托管 barrier 回归测试，并在 Windows 集成测试中断言初始事件不含伪造的 family/LUID/Index/prefix/next-hop。
- Run #49085712861（提交 32b652d）：Windows Build 0 warnings/0 errors，Test 36 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/15 skipped/0 failed。Windows 实测两项注册各收到两个 AF_UNSPEC 初始确认；ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49085712861。
- 新增 Callback_burst_preserves_all_events_behind_a_coalesced_wakeup：顺序注入 128 个 route/interface callback，验证 AutoResetEvent 合并唤醒时 ConcurrentQueue 仍完整保留 64 条 route + 64 条 interface 事件。
- Run #49086306257（提交 3b5561e）：Windows Build 0 warnings/0 errors，Test 37 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49086306257。
- 新增 IPv6 link-local scope ID round-trip 测试，确认 `fe80::1%42` 转换为 SOCKADDR_INET 后 ScopeId=42，并可无损投影回来，避免丢失链路本地地址的接口作用域。
- Run #49086882913（提交 3ae8b3d）：Windows Build 0 warnings/0 errors，Test 38 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 23 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49086882913。
- 新增 IPv6 scope ID 边界测试：ScopeId=uint.MaxValue 可无损进入/离开 SOCKADDR_INET；超出 uint 范围的 scope ID 在构造 IPAddress 时由 .NET 拒绝，避免把不可构造的输入误归因于 native 转换器。
- Run #49087291553 首次失败：Linux 测试在构造 `IPAddress(..., uint.MaxValue + 1)` 时即抛出 ArgumentOutOfRangeException，未进入 ToSockaddrInet。按真实失败位置修正断言后，Run #49087414343（提交 f4a5fba）Windows Build 0 warnings/0 errors，Test 39 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 24 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 18 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49087414343。
- 将 IPv6 route callback projection 测试的 link-local next hop 改为 `fe80::1%43`，断言事件保留 `%43` scope ID；与 NativeSockaddrInet scope 往返测试共同覆盖转换器及 callback 两条路径。
- Run #49087842409（提交 af3300b）：Windows Build 0 warnings/0 errors，Test 39 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 24 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49087842409。
- 新增 Route_prefix_length_validation_uses_family_specific_bounds：验证 IPv4 0/32、IPv6 0/128 合法；IPv4 33、IPv6 129 与未知 family 均拒绝。
- Run #49088811230（提交 6066ef7）：Windows Build 0 warnings/0 errors，Test 40 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 25 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088811230。
- 新增 Route_prefix_length_validation_uses_family_specific_bounds：验证 IPv4 0/32、IPv6 0/128 合法；IPv4 33、IPv6 129 与未知 family 均拒绝。
- Run #49088811230（提交 6066ef7）：Windows Build 0 warnings/0 errors，Test 40 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 25 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088811230。
- 新增 Route_prefix_length_validation_uses_family_specific_bounds：验证 IPv4 0/32、IPv6 0/128 合法；IPv4 33、IPv6 129 与未知 family 均拒绝。
- Run #49088811230（提交 6066ef7）：Windows Build 0 warnings/0 errors，Test 40 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 24 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088811230。
- 新增 Callback_burst_preserves_all_events_behind_a_coalesced_wakeup：顺序注入 128 个 route/interface callback，验证 AutoResetEvent 只需一次唤醒，但 ConcurrentQueue 完整保留 64 route + 64 interface 事件，且第二次 WaitForChange 不会凭空产生额外唤醒。
- Run #49086306257（提交 3b5561e）：Windows Build 0 warnings/0 errors，Test 37 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49086306257。
- Run #49085924206（提交 87e0380，文档同步）：Windows Build 0 warnings/0 errors，Test 36 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/15 skipped/0 failed。Windows 两项注册分别收到两个初始确认；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49085924206。
- Run 49080288790 曾因测试错误地期待 route 与 interface 两种非法 family 都增加 error count=2 而失败；源码复核确认 interface callback 的设计是保留 unknown:0 与身份字段，故修正测试期望为 route error=1、interface unknown event=1。修正后 Run 49080510635 通过。
- 历史 CI 诊断：提交 9ff8d49 至 5883819 期间的 runs 49077234776、49077247977、49077521827、49077544763、49077592404、49077716289 均停留在 Test/in_progress，未计为通过。源码复审确认接口 callback 在 ResolveContext 已取得 lease 后又重复获取一次，造成 Stop 无法排空；修复提交 26e3828 后 Run 49077928816 成功，包含显式 route/interface callback lease 平衡测试的 Run 49077969761 也成功。

## 5. 后续加固与验证

- Run 49069682471 增加 repeated registration/cancellation（3 轮）和 concurrent Stop（4 个并发调用）集成测试；Windows Test 21 passed / 1 skipped，Linux Test 18 passed / 4 skipped，Build 和 Windows read-only smoke 均成功。
- 测试在重复注册周期中执行 GC.Collect/WaitForPendingFinalizers，随后仍成功收到初始回调并取消两项注册；并发 Stop 结果均 IsStopped，只有一个调用实际执行两项 native cancellation。
- CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069682471
- 尚未在测试中人为制造路由变化或接口变化；当前真实 Windows 测试证明注册确认回调、队列唤醒、重复注册/取消、并发 Stop 和上下文生命周期，不证明真实变化事件行已被处理。
- 需要在自然发生的真实网络变化、第三方 VPN/TUN 启停场景下观察实际事件行数据。
- 需要验证 Windows 10/11 桌面环境。
- NetworkChangeMonitor 已接入 --watch、事件合并、快照重采集和前后差异流水线；细节见 docs/P0-05-WATCH-AND-SNAPSHOT-DIFF.md。
- 不得把初始通知当成网络变化，不得在回调中执行系统写操作或取消本句柄。
