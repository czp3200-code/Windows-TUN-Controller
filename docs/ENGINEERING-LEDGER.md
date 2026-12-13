# 工程进度账本

最后核对时间：2026-12-13 UTC
仓库：czp3200-code/Windows-TUN-Controller
分支：main
本次账本更新前 HEAD：393e6f9bc669c11acfab36a81c53a4ced37bed49（账本提交后以 main 最新 HEAD 为准）

## 1. 产品边界（不可越过）

本项目是 Windows TUN 治理控制器，不提供 VPN 服务、节点、代理出口、加密或隧道数据传输。第三方 VPN/代理负责隧道和数据通道；本项目负责观察、识别和治理 TUN 对 Windows 系统网络的影响。

当前阶段只读：
- 不修改系统路由、DNS、接口配置。
- 不安装自有 TUN/WFP 驱动，不接管第三方数据流量。
- 不盲目删除第三方路由，不用旧快照覆盖后续合法变化。
- 不把检测能力伪装成控制能力。
- 后续任何主动保护都必须先确认资源归属和授权，并具备事务日志、回滚及回滚后验证。
- 不能承诺所有第三方驱动/WFP 过滤器/厂商私有改路由行为都能被本控制器绝对阻止。

## 2. 当前真实实现

项目为 .NET 10 只读审计 CLI。

已采集：
- 网卡 ID、名称、描述、类型、状态、速率。
- IPv4/IPv6 接口索引、MTU、IPv4 DHCP 状态。
- 单播地址/前缀、网关、DNS 配置。
- IPv4/IPv6 路由表（GetIpForwardTable2）。
- IPv4/IPv6 接口 metric（分别调用 GetIpInterfaceTable）。
- 按地址族、InterfaceLuid、InterfaceIndex 关联路由与接口 metric。
- 可选 GetBestRoute2 查询：显式目标地址、按接口 LUID/Index 约束；支持 --interface-index 过滤。默认不发起此查询。
- 路由 metric offset、接口 metric、combined metric；未使用的 route metric offset 或缺失接口 metric 时，combined metric 保持 null。

原生资源生命周期：
- 使用 SafeMibTableHandle 管理 IP Helper API 分配的表。
- 由 FreeMibTable 在 SafeHandle 生命周期中释放。
- 当前仅启用经过 Windows SDK ABI 探针验证的 x64 布局；非 x64 明确报告 unsupported。

JSON 快照带 schemaVersion、采集时间、覆盖能力状态、逐接口错误、路由、接口 metric。能力状态区分 collected、empty、partial、error、unsupported、not-implemented。

当前仍未实现：
- WFP 只读清单。
- 长期审计历史的持久化索引、查询与保留策略；当前 watch 仅支持 JSONL 追加输出，不等于完整审计存储系统。
- 路由冲突语义判定及任何系统网络写入/主动保护；当前阶段继续保持只读。

## 3. ABI 与 C# 布局验证证据

Windows SDK x64 实测值（GitHub Actions Windows Server 2025 x64 runner，不是 Windows 10/11 桌面实机）：
- NET_LUID：8 bytes / alignment 8。
- SOCKADDR_INET：28 / 4；IP_ADDRESS_PREFIX：32 / 4。
- MIB_IPFORWARD_ROW2：104 / 8；MIB_IPFORWARD_TABLE2：112 / 8。
- MIB_IPINTERFACE_ROW：168 / 8；MIB_IPINTERFACE_TABLE：176 / 8。
- 两种动态表首元素偏移均为 8；路由行步长 104，接口行步长 168。
- MIB_IPINTERFACE_ROW.ZoneIndices 长度 16 个 ULONG；NL_INTERFACE_OFFLOAD_ROD 为 1 byte；相关枚举均为 4 bytes。
- 全字段偏移记录在 docs/P0-01-NATIVE-API-RESEARCH.md。

证据：
- Run #12（49064953040）：修正探针输出换行后，ABI probe 编译、运行、artifact 上传成功。Artifact 16654469698，SHA-256 c233acc04f9c406ba5ea949d7989e78a2985b54f7f719f60f62c4af872c91225。
- Run #15（49065093982）：路由行和接口行全字段偏移探针成功。Artifact 16655905805，SHA-256 4e5d3d0682159b434b93698a79be02e1a5caf3afa48a4aace5d50eb59ec464a8。
- Run #16（49065160025）：枚举、offload 和 ZoneIndices 数量探针成功。Artifact 16655113149，SHA-256 e9db53e97e547eeba25e199fcbbdaf2ba5b813ceaeb77533ad8bc8dc813d948d。
- Run #17（49065205985）：C# Marshal 布局合同测试通过。Windows 4 passed/1 skipped；Linux 5 passed。Artifact 16655876237，SHA-256 65af709d179f12c553a3f954d865ee7d62f47c42490e9742418a77c57fdaf16f。

保留失败历史：
- Run #1（49064158874）：Linux CA1416，Windows-only API 缺少平台边界注解。
- Run #2：补注解时遗漏 System.Runtime.Versioning 命名空间，CS0246；后续提交 7d2f59c 修复。
- Run #8（49064434376）：ABI probe 无法识别 Windows SDK 类型；后续通过设置 _WIN32_WINNT 并包含 Winsock 头文件修复。
- Run #11（49064640608）：ABI probe 本身成功，但 artifact 输出换行错误（字面量 \\n）；不将该 artifact 作为最终可读证据。提交 bde789178dc0e1be0f36bc3b04d906abc5e4eb41 修复输出格式，Run #12 重新验证成功。

## 4. 原生路由采集与真实 Windows runner 验证

实现提交链包括：
- 3ab1fa580984285221ab5eefc278f735a599e110：引入与实测 ABI 对齐的原生结构。
- 654abd833ced74433ec7210b7e3b6651dcfdf906：IP Helper 只读 P/Invoke 和 SafeMibTableHandle。
- 1dc02775676bbe8e4a01ebc483eb00ffaef0c0b3：原生路由与接口 metric 采集器。
- 23c9b002721fa4fe7aa48676bf194dd693f25381：修复采集器命名空间引用；此后 Windows 原生采集 smoke test 首次通过。
- 6b3106d5e7f5b5c89d130d3fc0d82b6a5346caca、e7d0f6b6c34c8b784b3ef7f87787a51c4a7887c2：增加地址解析和 metric 语义测试。
- 723ad80affb3a027851937a354730074f348bc2a：强化 Windows smoke test，逐条检查地址、前缀、metric 关联和 combined metric。

真实 CI 证据：
- Run #28（49065627815）：Windows/Linux Build/Test 成功；Windows 原生 route/interface metric smoke test 成功；snapshot SHA-256 56BD6F4D597AA218C4A5C75C10009DBFCBD0D36B0EF7B86FA29EF1ECD3E21EFF。
- Run #29（49065765606）：Windows runner 实际采集 IPv4 路由 18 条、IPv6 路由 8 条；IPv4 metric 3 条、IPv6 metric 3 条；相关 coverage 全部 collected；snapshot SHA-256 262047FCEACFE2A453025ECB846038FBE2BD3963277DD7BBE6659FA16D625760。
- Run #30（49065922242）：Windows Build 0 warnings/0 errors；Windows Test 9 passed/1 skipped；Linux Test 10 passed/0 failed；Windows smoke test 验证 26 条路由地址/前缀/metric 关联和 combined metric，26/26 全部通过。采集数量仍为 IPv4 routes 18、IPv6 routes 8、IPv4 metrics 3、IPv6 metrics 3；snapshot SHA-256 06AE991138E94CD05F07B1F91D15B7CD5D6D6AD8AE3307D9A1826036FFA1FF85。

Run 链接：
- Run #28：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065627815
- Run #29：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065765606
- Run #30：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065922242

为避免公开 GitHub Actions artifact 暴露 runner 的完整网络地址和路由信息，目前只在 CI 日志保存采集数量、覆盖状态和 SHA-256，不上传完整网络快照 JSON。


## 5. P0-03 GetBestRoute2 接入与参数调查

- Microsoft Learn 契约：https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2
- API 需要有效 DestinationAddress、BestRoute、BestSourceAddress，并至少提供 InterfaceLuid 或 InterfaceIndex；SourceAddress 可为 NULL。当前实现传入接口表中的 LUID 和 Index，结果明确标记 selectionScope=interface-luid+index。
- CLI 支持重复 --best-route <IP>；可选 --interface-index <index> 限制查询到指定接口。默认不查询。
- 查询按接口约束，不是全系统唯一 winner；不把路由表候选项与 GetBestRoute2 返回值混为一谈。
- Run 49066406901、49066711197、49066873218、49067054923：对多个接口查询 loopback 目标时，loopback interface index 1 成功，但 interface index 10/14 返回 ERROR_INVALID_PARAMETER (87)。已记录 LUID、Index、status 和 errorCode；不能擅自解释成 no-route。
- Run 49067258508：使用 --interface-index 1 后，127.0.0.1 和 ::1 两个 GetBestRoute2 查询均成功；best-route-query coverage=collected。Windows Build/Test/Smoke Test 成功，Linux Build/Test 成功；snapshot SHA-256 1DD5FB43365340D67D3460048094779C0E8C90BA4EEABB3B624EC4C45CCA261A。
- Run 49069395125：从真实 IPv4 default route 识别接口 index 14，并查询 8.8.8.8，GetBestRoute2 status=collected、errorCode 为空；Windows Test 19 passed/1 skipped，Linux Test 18 passed/2 skipped。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069395125。
- Run 49069912893：再次验证 IPv4 default-route interface index 14 + 8.8.8.8 成功；runner 无 IPv6 default route，因此 IPv6 非 loopback 查询条件跳过；Windows/Linux Build/Test/Smoke 成功；snapshot SHA-256 A663ABABFAEC127A5558E3BF11A5A276C12187C05BE9EB102AB2FEFDCA877C1C。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069912893。
- Run #58：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49067258508
- loopback 目标在非 loopback 接口上返回 ERROR_INVALID_PARAMETER (87)；外部目标 8.8.8.8 在真实 default-route interface index 14 上成功。错误与目标/接口组合有关，未擅自归类为 no-route。


## 6. P0-04 网络变化通知注册与取消生命周期

- Microsoft API：NotifyRouteChange2、NotifyIpInterfaceChange、CancelMibChangeNotify2。
- 新增 NetworkChangeMonitor：静态强引用 callback delegates；GCHandle 提供 CallerContext 不透明标识，静态 ConcurrentDictionary 管理 callback context 映射；route/interface callback 只复制必要字段并写入 ConcurrentQueue；不释放 OS-owned Row。
- interface callback 只读取 Family、InterfaceLuid、InterfaceIndex，避免假定回调 Row 的其余字段完整。
- Stop 不在取消开始前关闭 callback admission；取消期间仍允许通知入队。两项取消成功后，在注册表锁内移除 CallerContext 并停止新 lease，再在锁外等待所有活动 callback lease 退出，最后释放 GCHandle 和等待事件对象；取消失败保留句柄、注册表项与上下文以便重试。
- Callback lease 加固（提交 60c9fba 至 26e3828）：ResolveContext 在注册表锁内原子查找上下文并取得一个活动 lease；route/interface callback 在 finally 中各释放一次。Stop 取消期间继续接收回调，成功取消后移除映射、关闭新 lease，再在锁外等待活动 lease 归零后释放资源。迟到回调无法取得已释放上下文。
- 修复 interface callback 曾重复取得 lease、但只释放一次的问题；这会使 Stop 永久等待。新增 callback trampoline 测试覆盖 route/interface 两类入口、lease 平衡、活动 lease drain 和 Stop 后迟到回调忽略；测试注入不冒充真实网络变化。
- Run #49077969761（提交 9feaa1c）：Windows Build 0 warnings/0 errors，Test 26 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/6 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 成功、IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅 baseline。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49077969761。
- 新增 route/interface callback row projection 注入测试：通过 unmanaged NativeMibIpForwardRow2 与 interface-row memory 调用 callback trampoline，验证 family、LUID、Index、destination prefix、next hop 的解析。仅为 callback parser 合同测试，不冒充真实 OS 通知。
- Run #49079870952（提交 df84ff1）：Windows Build 0 warnings/0 errors，Test 28 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/8 skipped/0 failed。Windows ABI probe 成功；只读 smoke 18 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49079870952。
- 新增 IPv6 route/interface callback row projection 注入测试，覆盖 IPv4/IPv6 两种地址族的 route prefix、next hop、LUID 与 interface index；明确属于 parser 合同测试，不冒充真实 OS 网络变化。
- Run #49080102048（提交 fe24cd2）：Windows Build 0 warnings/0 errors，Test 30 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/10 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49080102048。
- 新增非法 callback row 分类测试：route 非法 sockaddr family 计为 callback error；interface 未知 family 明确记录为 unknown:0 并保留 LUID/Index，不伪装为受支持 family。
- Run #49080510635（提交 be2f42f）：Windows Build 0 warnings/0 errors，Test 31 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/11 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49080510635。
- 新增 route/interface callback burst 并发关闭压力测试：128 个注入 callback 与 4 个并发 Stop 竞争，验证所有 Stop 成功、native cancellation 恰好一次、callback errors=0；明确为合成回调并发测试，不代表真实网络事件风暴。
- Run #49080768934（提交 707cee6）：Windows Build 0 warnings/0 errors，Test 32 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/12 skipped/0 failed。Windows ABI probe 成功；只读 smoke 18 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49080768934。
- 新增 null-row callback 初始通知合同测试：route/interface 两类 callback 在 row pointer 为 null、notification type=3 时仍保留初始通知信号，但 family/LUID/Index/prefix/next-hop 均保持 null，防止从缺失 row 推断事实。
- Run #49084200062（提交 79a2bfb）：Windows Build 0 warnings/0 errors，Test 33 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/13 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49084200062。
- 新增畸形 route callback row 防护：IPv4 prefix length 超过 32、destination 与 next-hop 地址族不一致时记录 callback error 并丢弃事件；共享前缀长度校验也应用于 snapshot route projection，防止两条路径的合法性规则漂移。
- Run #49084630869（提交 00e921f）：Windows Build 0 warnings/0 errors，Test 34 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/14 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49084630869。
- Run #49084835085（提交 afe83cf）：Windows Build 0 warnings/0 errors，Test 34 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/14 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49084835085。
- 新增原生通知类型边界验证：MIB notification type 负值或大于 MibInitialNotification(3) 被拒绝并计数，不进入事件队列。
- Run #49085278373（提交 4a7f601）：Windows Build 0 warnings/0 errors，Test 35 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/15 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49085278373。
- Microsoft 文档确认 MibInitialNotification 的 Row 为 NULL；初始确认无法按地址族识别。将单一全局初始通知计数器改为 route/interface 两个独立计数器，并添加重复 route callback 不得满足 interface 注册的回归测试。Windows 集成测试还断言初始通知不产生虚构网络事实。
- Run #49085712861（提交 32b652d）：Windows Build 0 warnings/0 errors，Test 36 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/15 skipped/0 failed。Windows 两项注册各收到两个 AF_UNSPEC 初始确认；ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49085712861。
- 新增 callback 队列合并唤醒回归测试：128 个 callback 只要求一次 AutoResetEvent wakeup，但必须完整排空 128 条队列事件（route/interface 各 64），证明唤醒合并不会丢事件。
- 新增 IPv6 link-local scope ID 往返测试：`fe80::1%42` 的 SOCKADDR_INET ScopeId=42，投影后仍保留 42。
- 新增 scope ID 边界测试：`uint.MaxValue` 可往返保留；首次超范围测试失败于 .NET `IPAddress` 构造阶段，修正后断言在输入边界准确失败。Run #49087291553 的失败不计为通过；修正后的 Run #49087414343 Windows Test 39 passed/1 skipped、Linux Test 24 passed/16 skipped，Build 0 warnings/0 errors，ABI probe 成功，smoke 18 条 route/interface metric 关联、2 次 GetBestRoute2 成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49087414343。
- 新增 IPv6 route callback link-local next-hop scope 端到端断言：`fe80::1%43` 经过 NativeSockaddrInet 并进入事件后仍保留 `%43`。Run #49087842409 Windows Test 39 passed/1 skipped、Linux Test 24 passed/16 skipped，Build 0 warnings/0 errors，ABI probe 成功，smoke 26 条 metric 关联、2 次 GetBestRoute2 成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49087842409。
- 新增 Route_prefix_length_validation_uses_family_specific_bounds：验证 IPv4 0/32、IPv6 0/128 合法；IPv4 33、IPv6 129 与未知 family 均拒绝。
- Run #49088811230（提交 6066ef7）：Windows Build 0 warnings/0 errors，Test 40 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 25 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088811230。
- 新增 Route_prefix_length_validation_uses_family_specific_bounds：验证 IPv4 0/32、IPv6 0/128 合法；IPv4 33、IPv6 129 与未知 family 均拒绝。
- Run #49088811230（提交 6066ef7）：Windows Build 0 warnings/0 errors，Test 40 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 25 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088811230。
- 新增 Route_prefix_length_validation_uses_family_specific_bounds：验证 IPv4 0/32、IPv6 0/128 合法；IPv4 33、IPv6 129 与未知 family 均拒绝。
- Run #49088811230（提交 6066ef7）：Windows Build 0 warnings/0 errors，Test 40 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 24 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088811230。
- Run #49086882913（提交 3ae8b3d）：Windows Build 0 warnings/0 errors，Test 38 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 23 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49086882913。
- Run #49086306257（提交 3b5561e）：Windows Build 0 warnings/0 errors，Test 37 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49086306257。
- Run #49086306257（提交 3b5561e）：Windows Build 0 warnings/0 errors，Test 37 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/16 skipped/0 failed。Windows ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49086306257。
- Run #49085924206（文档同步）：Windows Build 0 warnings/0 errors，Test 36 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 22 passed/15 skipped/0 failed。Windows 两项注册各收到两个初始确认；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 查询成功、callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49085924206。
- Run 49080288790 的初次测试错误期待 interface 未知 family 也计为 callback error；复核确认实现有意保留 unknown:0 事件并继续记录身份字段，修正测试期望后 Run 49080510635 通过。
- 历史 CI 诊断：提交 9ff8d49 至 5883819 期间的 runs 49077234776、49077247977、49077521827、49077544763、49077592404、49077716289 均停留在 Test/in_progress，未计为通过。源码复审确认 interface callback 在 ResolveContext 已取得 lease 后重复 TryEnterCallback，造成 Stop 永久等待；提交 26e3828 修复，Run 49077928816 和含 route/interface callback lease 平衡回归测试的 Run 49077969761 均成功。
- Run 49076902608（提交 9014d88）：Windows Build 0 warnings/0 errors，Test 26 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/6 skipped/0 failed。新增迟到 route/interface callback 测试通过；ABI probe 成功；只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 成功、IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 只有 baseline。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076902608。
- AF_UNSPEC 初始通知真实行为：route 注册收到 IPv4/IPv6 各一次，interface 注册也各一次，总计 4 次 MibInitialNotification（值 3）；初始回调不代表网络发生变化。
- Run 49067700720 首轮测试失败：实际 4 次初始回调，旧断言错误期待 2 次。按真实 API 行为修正计数和断言，没有忽略回调。
- Run 49067944732：Windows Build 成功；Windows Test 14 passed/1 skipped/0 failed；Linux Test 13 passed/2 skipped/0 failed；4 次初始确认全部收到（route 2、interface 2）；CallbackErrorCount=0；CancelMibChangeNotify2(route)=0、CancelMibChangeNotify2(interface)=0；同轮只读采集/GetBestRoute2 smoke test 成功。snapshot SHA-256 905CF43340460BF0A3DAE9596A3B5DD3343A9089B0DD6D42C68F4A7BB294E9A2。
- CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49067944732
- Run 49069682471：新增 3 轮 repeated registration/cancellation（含 GC 强制回收）和 4 路 concurrent Stop 测试；Windows Test 21 passed/1 skipped，Linux Test 18 passed/4 skipped；Build 与 Windows smoke 成功。并发 Stop 均 IsStopped，只有一个调用执行 native cancel。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069682471。
- 详细设计和证据：docs/P0-04-NETWORK-CHANGE-NOTIFICATIONS.md


## 7. P0-05 只读 watch 与快照差异

- 新增 NetworkSnapshotDiffer：比较 adapters、routes、interface metrics、best-route queries、coverage、collection errors 和 schemaVersion；adapter 地址/DNS/gateway 列表排序，差异稳定排序。
- 新增 watch CLI：--watch；--watch-for-seconds 可执行有界监听；--output 追加 JSONL。注册通知后先采集 baseline，回调只入队；watch loop 合并 250ms 内突发事件，在 callback 外重新采集和 diff。
- 停止时先取消两项通知，再排空最终事件并采集最终快照，避免停止竞态下遗漏最后状态差异。
- Run 49068535645：Windows Build/Test/Smoke 成功，Windows Test 18 passed/1 skipped；Linux Test 17 passed/2 skipped。覆盖 NetworkSnapshotDiffer 单测和 callback 队列唤醒。
- Run 49068753888：Windows Build/Test/Smoke 成功，Windows Test 18 passed/1 skipped；Linux Test 17 passed/2 skipped；2 秒有界 watch 成功启动、停止，JSONL 解析有效，共 2 条记录（baseline + diff）；snapshot SHA-256 F280129641D86BAE2BC9C5145362E1CCA8CAE50246D3154D7EE9629031BED2EA。
- 追查 Run 49068926544 的 diff：signal count=0、route changed=26。原因是 route age/lifetime 计时字段随时间变化，被错误计入配置差异。
- 修复：NetworkSnapshotDiffer 比较 route 时排除 AgeSeconds、ValidLifetimeSeconds、PreferredLifetimeSeconds；完整快照仍保留这些字段。新增计时字段变化不应触发状态差异的回归测试。
- Run 49069139464：Windows Test 19 passed/1 skipped，Linux Test 18 passed/2 skipped；2 秒 watch 只输出 baseline（1 条 JSONL），没有通知信号和状态差异，说明无变化窗口不再产生 26 条路由误报；Windows smoke 成功。snapshot SHA-256 900151ABB535C7046A9D4F45E12C7870DE4C85D1559B4BABCB6D2081766E0AE9。
- Run 49069395125：在 default-route interface index 14 上查询 8.8.8.8 成功；同轮 2 秒 watch 只输出 baseline（1 条 JSONL），无通知信号、无状态差异；Windows Test 19 passed/1 skipped，Linux Test 18 passed/2 skipped；snapshot SHA-256 16DB4B2231CD01682B66C8EC9F015D95DCD2BF09B03B6D67D7A30398BC68E6D1。
- Run 49069912893：IPv4 default-route interface 查询成功；runner 无 IPv6 default route（条件跳过）；2 秒 watch JSONL 仍只有 baseline；Windows Test 21 passed/1 skipped，Linux Test 18 passed/4 skipped；snapshot SHA-256 A663ABABFAEC127A5558E3BF11A5A276C12187C05BE9EB102AB2FEFDCA877C1C。
- Run：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49069139464
- Run 49068926544 的第二条 diff 已确认 signal count=0、state difference=26，均为 route 项；结合计时字段回归测试和 Run 49069139464 无变化窗口零差异结果，判定原差异器存在计时元数据误报。仍未捕获或验证真实 route/interface change event。
- CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49068753888
- Run #116（提交 35f2e2d00b2fd4955610bcd49623e73dc17b1716）：新增 coverage 非事实状态转换与 best-route-query collected→unsupported 回归测试，断言 stale/missing/error/unsupported/not-implemented/empty/partial 状态变化不会被伪造成 route added。Windows Build 0 warnings/0 errors，Test 25 passed/1 skipped/0 failed；Linux Build 0 warnings/0 errors，Test 21 passed/5 skipped/0 failed（Windows 原生通知集成测试在 Linux 跳过）。Windows 只读 smoke：26 条 route/interface metric 关联，2 次 GetBestRoute2 成功，default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅 baseline，未观察到真实变化事件。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076205065。
- Run #120（提交 8095baf88baca5a1ad8333a085ca29a29a63bd20）：修复重复 identity 差异载荷的 JSON 表示；重复项 BeforeJson/AfterJson 现在为可解析 JSON array，新增测试验证前后 payload 可由 JsonDocument 解析并保留多重项。Windows Build 0 warnings/0 errors，Test 25 passed/1 skipped；Linux Build 0 warnings/0 errors，Test 21 passed/5 skipped。Windows 只读 smoke：26 条 route/interface metric 关联，2 次 GetBestRoute2 成功，IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅 baseline，未观察到真实变化事件。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49076512200。
- Run 49078262432（workflow watch-soak，提交 67cb2f6）：新增 Windows scheduled/manual 120 秒只读 watch soak。Windows Build 0 warnings/0 errors；完整运行 120 秒，JSONL 1 条 baseline、0 条 diff、0 个通知信号；记录解析成功，未修改系统网络配置。该结果证明 2 分钟无变化窗口稳定，不证明真实变化事件处理。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49078262432。
- Run 49078940811（提交 e3f5605）：watch 在最终 Stop/drain/snapshot 后输出 callback error count，非零则以失败退出，避免把不完整审计结果报告为成功。Windows Build 0 warnings/0 errors，Test 26 passed/1 skipped；Linux Build 0 warnings/0 errors，Test 21 passed/6 skipped；Windows 只读 smoke 26 条 route/interface metric 关联、2 次 GetBestRoute2 成功、default-route interface index 14 上 8.8.8.8 查询成功，10 秒 watch callback errors=0。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49078940811。
- Run 49079233917（提交 3f89c59）：120 秒 read-only watch soak 完整通过；callback error count=0，JSONL 1 条 baseline、0 条 diff、0 个通知信号；未修改系统网络配置。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49079233917。
- Run 49088133379（提交 4d796a0）：watch-soak 对监控核心运行时代码变更自动触发；120 秒只读 soak 完整通过，JSONL 1 条 baseline、0 条 diff、0 个通知信号、callback errors=0，未修改系统网络配置。已下载检查 artifact：18 adapters、26 routes、6 interfaceMetrics、9 coverage、0 errors、0 bestRouteQueries；JSONL 与 log 文件均存在。Artifact ID 16665735516，SHA-256 `e07b051e2cb502d909493816a56c51e7a92c1e1d22d45c03985284d03bedbf6f`。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49088133379。
- Run 49089460973（提交 577d402）：扩展 watch-soak 触发路径，覆盖 IP Helper native ABI、snapshot model、collector/differ 和项目文件变更；soak 现在验证 schemaVersion=1、baseline 必需数组完整且 collector errors=0，并输出采集规模。Windows 120 秒只读 soak 通过：18 adapters、26 routes、6 interfaceMetrics、9 coverage、0 bestRouteQueries、0 collector errors；JSONL 1 条 baseline、0 条 diff、0 个通知信号、callback errors=0；未修改系统网络配置。Artifact ID 16665518810，SHA-256 `ef47624a33a617d3ada093eaed472728e7a90ccec68b4ce9ba9edf6a13e49849`。CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49089460973。
- Soak assertion 调试历史：Run 49078890328 因首次脚本编辑生成无效 workflow 内容而在 job 创建前失败；Run 49078941674 的严格整行匹配未处理 PowerShell 合并 stderr 时的 ANSI 颜色控制码而失败；修正为合并输出子串匹配后 Run 49079233917 通过。前两次失败未计入 soak 通过项。
- 详细设计：docs/P0-05-WATCH-AND-SNAPSHOT-DIFF.md

### P0-06 通知生命周期压力测试（已通过 Windows CI）
- 提交 e1bcb3aea529bfe406f2f5669d824c6d2bd4fa22：新增 `Repeated_concurrent_cancellation_survives_gc_pressure` Windows 集成测试。
- 测试执行 10 轮真实 IP Helper route/interface 通知注册；每轮强制 GC，等待 AF_UNSPEC 的 4 个初始通知，检查 callback error count，再由 4 个并发 Stop 调用竞争取消；断言所有调用最终 IsStopped，且只有一个调用实际完成两项 native cancellation。
- 该测试不修改路由、DNS、接口或隧道状态；初始通知仅作为注册/回调生命周期证据，不冒充真实网络变化事件。
- Run #111（49073550766）：Windows Build/Test/Smoke 全部成功；Windows Test 22 passed / 1 skipped / 0 failed；Linux Build/Test 成功。新增 10 轮 GC 压力下的并发 Stop 测试实际通过；ABI Probe 编译运行并上传 artifact；只读 smoke 检查 26 条 route/interface metric 关联，IPv4 default-route interface index 14 上 8.8.8.8 查询成功；10 秒 watch 仅产生 baseline，未观察到真实变化事件。
- 代码提交：https://github.com/czp3200-code/Windows-TUN-Controller/commit/e1bcb3aea529bfe406f2f5669d824c6d2bd4fa22
- CI：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49073550766
- 测试结论仅覆盖注册、初始回调、GC 压力、并发取消和只读采集；不能证明真实 route/interface 变化事件处理正确，也不构成 Windows 10/11 桌面验收。

## 8. 当前未完成项

- GetBestRoute2 已有按接口约束实现；查询结果不是全系统唯一选路。loopback 目标在非 loopback 接口上返回 ERROR_INVALID_PARAMETER (87)，但外部目标 8.8.8.8 在真实 default-route interface index 14 上成功；不能把 87 直接解释为 no-route，仍需覆盖更多目标/接口组合。
- NetworkChangeMonitor 已接入 watch 模式和快照差异；有界 watch、重复注册/取消、并发 Stop 和 GC 生命周期已通过 Windows runner。route 计时字段误报已修复；真实 route/interface change event 尚未在自然网络变化或第三方 VPN/TUN 启停中验证。
- WFP 只读枚举。
- 更长时间 watch 稳定性与真实网络事件证据；合成 callback burst、并发 Stop 和队列唤醒合并已有覆盖，但不能替代真实 OS 通知风暴。当前 diff 只报告事实差异，不做冲突语义判断。
- Windows 10/11 桌面实机测试；GitHub runner 是 Windows Server 2025，不能冒充桌面验收。
- 更广的真实测试矩阵：无 VPN、单/双 VPN、强制退出、服务崩溃、虚拟网卡消失、网络切换、DHCP、休眠恢复、IPv4/IPv6、DNS 变化、第三方升级/卸载。
- P0 全部验收前不进入 P1 冲突检测，更不进入主动保护写操作。

## 9. 下一项唯一接续任务

P0-06：优先验证真实 route/interface change event 的处理准确性。已通过 Windows 120 秒只读 watch soak（仅 baseline，无变化信号）；callback lease 平衡、Stop drain 竞态、IPv4/IPv6 callback row projection、畸形 row 与通知类型拒绝、unknown interface family 分类、初始确认按 route/interface 独立计数，以及 128 个注入 callback 与 4 个并发 Stop 的压力测试均已覆盖。以上注入测试不等于真实 OS 通知风暴；仍未证明自然网络变化或第三方 VPN/TUN 启停会产生正确信号和差异。后续重点转向真实事件证据与更长 soak；不得主动修改系统网络状态来制造测试事件，不得把初始通知当成实际变化，也不得宣称 Windows 10/11 桌面验收完成。

## 10. 协作规则

证据优先；计划不算交付；不虚报测试、CI 或 Windows 实机验收；不修改无关模块；发现问题如实登记；先观察后干预；不确认所有权与授权不得写系统状态。每轮争取完成 1～2 项真实工程任务，未完成事项必须保留并由下一轮接续。
