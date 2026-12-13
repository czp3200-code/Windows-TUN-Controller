# 工程进度账本

最后核对时间：2026-12-13 UTC
仓库：`czp3200-code/Windows-TUN-Controller`
当前分支：`main`
当前 HEAD（本次账本更新前）：`280c57d58ff94ddb27cde134a4149ed24b10f142`；本次账本提交后以 main 最新 HEAD 为准。

## 产品边界（不可越过）

本项目是 Windows TUN 治理控制器，不提供 VPN 服务、节点、代理出口或隧道数据传输。第三方 VPN/代理负责隧道和数据通道；本项目负责只读观察、风险识别、授权协调，以及后续对明确归属本项目的资源实施可验证保护。

当前阶段严禁修改系统路由、DNS、接口配置；不安装自有 TUN/WFP 驱动；不接管第三方数据流量。

## 已有真实交付

- 产品 README 与 V1.0 架构基线已提交。
- 建立 `.NET 10` 的只读审计 CLI 原型。
- 当前采集：接口 ID/名称/描述/类型/状态/速率、可用 IPv4/IPv6 索引、MTU、IPv4 DHCP 状态、单播地址/前缀、网关、接口 DNS 配置。
- JSON 快照带 schemaVersion、采集时间、覆盖能力状态和逐接口错误记录。
- 明确将路由、接口 metric、变化通知、WFP 清单标记为未实现，不以空结果冒充已检查。
- 添加 MSTest 合约测试与 GitHub Actions Windows/Linux CI。
- 加入 Windows-only 平台注解，修复跨平台分析器报错。

## 真实验证记录

### GitHub Actions

- Run #1，HEAD `bf86e13`：失败。Linux 构建报告 CA1416，原因是调用 Windows-only 的 `IPv4InterfaceProperties.IsDhcpEnabled` 未声明平台边界。
- Run #2，HEAD `ff3b09d`：仍失败。修复注解时漏加 `System.Runtime.Versioning` 命名空间，构建报告 CS0246。
- 当前修复提交：`7d2f59c`，已补上 `System.Runtime.Versioning` 命名空间。
- Run #3，HEAD `7d2f59c`：Windows job 和 Linux job 均成功。
  - Windows runner：GitHub Actions `windows-2025`（Windows Server 2025 镜像），不是 Windows 10/11 桌面系统。
  - Windows Build：成功，0 warnings、0 errors。
  - Windows Test：Passed 1、Failed 0、Skipped 1（非 Windows 专用 guard 测试按预期跳过）。
  - Windows 只读采集 smoke test：成功生成 JSON，验证 schemaVersion=1 且 network-adapters 能力状态为 collected。
  - 快照 SHA-256：`DF46FC8634024F4F4D8F4E79C0437969AAB97119EDF1F2FA5EFB577368863C34`。快照保存在 GitHub runner 临时目录，没有作为仓库 artifact 保存。
  - Linux Build/Test：成功；Windows smoke test 按条件跳过。
- Run #1、#2 的失败原因已由后续提交修复；保留失败记录以体现真实修复过程。

CI 地址（Run #3）：
https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49064158874

当前执行环境没有安装 .NET SDK（`dotnet: command not found`），因此本地未执行 dotnet build/test。不得把 GitHub Linux 通过写成 Windows 通过。


### GitHub Actions：ABI 探针验证

- Run #8，HEAD `deab0036631e5d69318ad8bbeb86d4916e54874d`：Windows ABI 探针编译失败，Windows SDK 类型未被声明。
- 修复提交 `f6249f3a9ff650bc5b739e35b5311774e03c50f7`：设置最低 Windows 目标版本并补充 Winsock 头文件；Run #11（`49064640608`）Windows/Linux jobs 均成功，ABI 探针编译、运行和 artifact 上传成功。
- 首份 Run #11 artifact 的输出格式存在缺陷：C++ 格式字符串将换行写成字面量 `\\n`，导致输出文件只有一行。该文件只保留为原始缺陷证据，不作为最终可读审计输出。
- 修复提交 `bde789178dc0e1be0f36bc3b04d906abc5e4eb41`：修正 C++ 换行转义。
- Run #12（`49064953040`）：Windows SDK ABI probe 编译和运行成功，artifact 上传成功；Linux Build/Test 成功。**截至本账本更新时，Windows job 后续 Restore/Build/Test/Smoke Test 尚未全部结束，Run #12 总体结论仍待确认。**
- Run #12 artifact：`windows-sdk-abi-probe`，artifact ID `16654469698`，SHA-256 `c233acc04f9c406ba5ea949d7989e78a2985b54f7f719f60f62c4af872c91225`。已实际下载并检查文本内容，换行正确。
- x64 Windows SDK 实测布局：`NET_LUID` size/alignment 8/8；`SOCKADDR_INET` 28/4；`IP_ADDRESS_PREFIX` 32/4（Prefix offset 0，PrefixLength offset 28）；`MIB_IPFORWARD_ROW2` 104/8（InterfaceLuid 0、InterfaceIndex 8、DestinationPrefix 12、NextHop 44、SitePrefixLength 72、Metric 84、Protocol 88、Origin 100）；`MIB_IPFORWARD_TABLE2` 112/8（NumEntries 0、Table 8）；`MIB_IPINTERFACE_ROW` 168/8（Family 0、InterfaceLuid 8、InterfaceIndex 16、Metric 148、NlMtu 152）；`MIB_IPINTERFACE_TABLE` 176/8（NumEntries 0、Table 8）。这些值只代表本次 x64 Windows runner SDK 环境，尚未构成 Windows 10/11 桌面实机验收。
- 当前探针只输出了关键字段偏移，尚未输出所有结构字段偏移；在 C# 原生布局实现前，仍需扩展全字段偏移检查，并验证数组首元素步长及 Marshal 对照测试。


### 后续 ABI 与 Marshal 验证（Run #12、#15、#16、#17）

- Run #11（`49064640608`）Windows/Linux CI 均成功；最初 ABI artifact 可编译运行，但输出把换行写成字面量 `\\n`，该文件只保留为缺陷证据。
- 修复提交 `bde789178dc0e1be0f36bc3b04d906abc5e4eb41` 修正输出换行。Run #12（`49064953040`）最终 Windows/Linux CI 均成功；修复后的 artifact ID `16654469698`，SHA-256 `c233acc04f9c406ba5ea949d7989e78a2985b54f7f719f60f62c4af872c91225`，已实际下载并核对多行输出。
- Run #15（`49065093982`）完整输出 MIB_IPFORWARD_ROW2 与 MIB_IPINTERFACE_ROW 全字段偏移，SDK ABI probe 成功；Windows Build 0 warnings/0 errors，现有测试 1 passed/1 skipped，Windows 只读 snapshot smoke test 成功，SHA-256 `871AE0C10AD9B12EF3B93A311E6CCF1B3910DA6D638C1EA11C29149868DD06B0`。Artifact ID `16655905805`，SHA-256 `4e5d3d0682159b434b93698a79be02e1a5caf3afa48a4aace5d50eb59ec464a8`。
- Run #16（`49065160025`）追加枚举 size、NL_INTERFACE_OFFLOAD_ROD size、ZoneIndices 数量；Windows/Linux CI 均成功。Artifact ID `16655113149`，SHA-256 `e9db53e97e547eeba25e199fcbbdaf2ba5b813ceaeb77533ad8bc8dc813d948d`。
- 新增 `tests/WindowsTunController.Audit.Tests/NativeAbiLayoutTests.cs`，覆盖 x64 ABI 关键结构尺寸、全字段偏移、动态表头首元素位置。
- Run #17（`49065205985`）Windows/Linux CI 均成功：Windows Build 0 warnings/0 errors，4 passed/1 skipped（非 Windows 主机 guard 在 Windows runner 按预期跳过），只读 snapshot smoke test 成功，SHA-256 `B6ED1374243FE13A22F42375D4C71D2D7C7F3A50F0B8EB92D32994DF16E3D7B0`；Linux 5 passed/0 failed。Artifact ID `16655876237`，SHA-256 `65af709d179f12c553a3f954d865ee7d62f47c42490e9742418a77c57fdaf16f`。
- ABI 基线仅代表本次 x64 Windows Server 2025 runner 的 SDK/ABI；不能写成 Windows 10/11 桌面实机验收。
- 完整实测值与字段偏移已写入 `docs/P0-01-NATIVE-API-RESEARCH.md`。当前 ABI Probe 与 C# Marshal layout contract 首轮通过；原生路由采集仍未实现。
- Run #11/#12/#15/#16/#17：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49064640608 、https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49064953040 、https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065093982 、https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065160025 、https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065205985

## 当前未完成项

- Run #12 Windows job 最终结果与 Windows-only smoke test。
- Windows 10/11 真实机器验收及原始 JSON/SHA-256 证据。
- IPv4/IPv6 路由采集（ABI 与 C# layout contract 已首轮验证；尚未实现 `GetIpForwardTable2` / `FreeMibTable` wrapper）。
- 接口 metric 与实际选路（`GetIpInterfaceTable`、`GetBestRoute2`）。
- 网络变化通知及取消/生命周期管理。
- 前后快照差异与长期审计记录。
- P0 全部完成后才进入 P1 冲突检测。

## 下一轮唯一接续任务

P0-01 下一步：扩展 ABI 探针输出 MIB_IPFORWARD_ROW2 与 MIB_IPINTERFACE_ROW 全字段偏移，确认动态数组首元素布局/步长；随后增加 C# Marshal 布局对照测试。未完成这些校验前，不实现原生路由表解析。

## 协作规则

证据优先；计划不算交付；不虚报测试或 Windows 验收；不修改无关模块；发现问题如实登记；先观察后干预；不确认所有权与授权不得写系统状态。
