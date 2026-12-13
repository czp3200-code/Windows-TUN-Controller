# 工程进度账本

最后核对时间：2026-12-13 UTC
仓库：`czp3200-code/Windows-TUN-Controller`
当前分支：`main`
当前 HEAD：`e5752c046648bc584d510769e049db970f479659`（账本更新提交前；后续以 main 实际 HEAD 为准）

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

## 当前未完成项

- Windows job 最终结果与 Windows-only smoke test。
- Windows 10/11 真实机器验收及原始 JSON/SHA-256 证据。
- IPv4/IPv6 路由采集（优先研究并正确实现 `GetIpForwardTable2` / `FreeMibTable`）。
- 接口 metric 与实际选路（`GetIpInterfaceTable`、`GetBestRoute2`）。
- 网络变化通知及取消/生命周期管理。
- 前后快照差异与长期审计记录。
- P0 全部完成后才进入 P1 冲突检测。

## 下一轮唯一接续任务

P0-01 下一步：Windows 10/11 桌面实机验收；扩展审计快照以采集 IPv4/IPv6 路由、接口 metric 和真实选路。进入原生路由 API 前，必须基于 Windows SDK 头文件验证结构布局、对齐、行步长和 FreeMibTable 生命周期。

## 协作规则

证据优先；计划不算交付；不虚报测试或 Windows 验收；不修改无关模块；发现问题如实登记；先观察后干预；不确认所有权与授权不得写系统状态。
