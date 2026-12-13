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
- CallerContext 仍由 GCHandle 提供不透明标识和根引用；回调不再直接调用 GCHandle.FromIntPtr，而是通过静态 ConcurrentDictionary 将 CallerContext 解析为 CallbackContext。
- 两项通知均成功取消后，先从回调注册表移除 CallerContext，再释放 GCHandle 和等待事件对象。取消失败时保留注册表项、句柄和上下文，允许重试。
- 该注册表使取消完成后才进入的迟到回调查找失败并直接返回；已经解析到上下文的回调则持有强引用，不会因注册表移除而丢失对象。回调与 Dispose 并发时，CallbackContext 内部已释放等待句柄可能导致的异常仍被 native callback 边界捕获。
- 回调不调用用户代码、不执行取消、不等待锁；只复制必要字段并写入 ConcurrentQueue。
- route callback 在回调期间复制路由行的地址族、接口身份、目的前缀和下一跳；不释放 Row。
- interface callback 只读取 Family、InterfaceLuid、InterfaceIndex。该回调 Row 可能需要 GetIpInterfaceEntry 才能获取完整信息，本项目当前只需要稳定身份字段，因此不读取其余字段。
- Route 和 interface 回调可并发，使用 ConcurrentQueue 收集事件。
- Stop 先设置 stopping 标志，再从外部线程调用 CancelMibChangeNotify2。
- 两项取消均成功后，先移除回调注册表项，再释放 GCHandle 和等待事件对象。
- 任一取消失败时保留未取消句柄、注册表项和 CallbackContext，允许重试；不提前释放仍可能被回调使用的上下文。
- 注册第二项通知失败时，尝试取消第一项已成功注册的通知；清理失败会作为 AggregateException 暴露。
- 回调异常被捕获并计数，不允许异常穿越 native callback 边界。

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

### 迟到回调边界（提交 60c9fba / 66c2100）

Microsoft 对 CancelMibChangeNotify2 的说明明确其职责是 deregister 通知，并禁止在同一回调线程中调用；文档没有明确承诺成功返回时所有已进入或排队的 callback 都已完全退出。因此实现不再把 GCHandle.FromIntPtr 的调用与 GCHandle.Free 的时序安全寄托在该假设上：callback 通过并发注册表查找上下文，成功取消后移除条目，迟到 callback 无法再取得已释放上下文。测试 Late_callbacks_after_stop_cannot_resolve_a_released_context 在 Windows runner 上通过反射捕获 CallerContext，Stop 后验证 ResolveContext 返回 null，并直接调用 callback trampoline 验证其被忽略。此测试验证的是迟到回调入口的安全边界，不是实际网络变化事件。

- Run 49076902608（提交 9014d88）：Windows Build 0 warnings/0 errors，Test 26 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/6 skipped/0 failed（Windows 原生通知测试在 Linux 跳过）。新增测试在真实 Windows runner 上验证 Stop 后 route/interface callback 均无法再解析已释放的 CallerContext，直接调用两个 callback trampoline 均被安全忽略；Windows ABI probe 成功，26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅 baseline。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076902608。

## 5. 后续加固与验证

- Run 49069682471 增加 repeated registration/cancellation（3 轮）和 concurrent Stop（4 个并发调用）集成测试；Windows Test 21 passed / 1 skipped，Linux Test 18 passed / 4 skipped，Build 和 Windows read-only smoke 均成功。
- 测试在重复注册周期中执行 GC.Collect/WaitForPendingFinalizers，随后仍成功收到初始回调并取消两项注册；并发 Stop 结果均 IsStopped，只有一个调用实际执行两项 native cancellation。
- CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069682471
- 尚未在测试中人为制造路由变化或接口变化；当前真实 Windows 测试证明注册确认回调、队列唤醒、重复注册/取消、并发 Stop 和上下文生命周期，不证明真实变化事件行已被处理。
- 需要在自然发生的真实网络变化、第三方 VPN/TUN 启停场景下观察实际事件行数据。
- 需要验证 Windows 10/11 桌面环境。
- NetworkChangeMonitor 已接入 --watch、事件合并、快照重采集和前后差异流水线；细节见 docs/P0-05-WATCH-AND-SNAPSHOT-DIFF.md。
- 不得把初始通知当成网络变化，不得在回调中执行系统写操作或取消本句柄。
