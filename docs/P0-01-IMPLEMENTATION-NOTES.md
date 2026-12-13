# P0-01 实施说明：只读网络状态审计器

**状态：** 原型已建立；尚未完成 P0；尚未在 Windows 上编译或运行验收。  
**目标框架：** .NET 10 LTS。  
**安全边界：** 当前实现只读取网络信息，不创建、修改或删除任何路由、地址、DNS、接口或 WFP 对象。

## 1. 技术版本决策

采用 .NET 10 LTS，而不是 .NET 8。根据 Microsoft 官方支持策略，.NET 8 于 2026-11-10 结束支持；.NET 10 LTS 当前仍在支持期内，计划支持至 2028-11-14。

## 2. 当前原型已实现

项目路径：`src/WindowsTunController.Audit/`

- 通过 `NetworkInterface.GetAllNetworkInterfaces()` 枚举网络接口。
- 采集接口 ID、名称、描述、类型、运行状态和链路速率。
- 采集可用的 IPv4/IPv6 接口索引。
- 采集可用 MTU 和 IPv4 DHCP 状态。
- 采集单播地址及前缀长度。
- 采集网关地址。
- 采集每个接口暴露的 DNS 服务器地址。
- 输出带 schemaVersion 的 JSON 快照。
- 对单个接口采集失败进行隔离记录，不因此丢弃其他接口。
- 在非 Windows 平台明确拒绝运行。

这些字段表示 Windows API 当前暴露的配置状态，不代表 DNS 查询实际走向，也不代表某个虚拟接口一定是 TUN。

## 3. 尚未实现的关键采集能力

### 3.1 IPv4/IPv6 路由表

首选 Windows IP Helper API：

- `GetIpForwardTable2(AF_UNSPEC, ...)`
- `FreeMibTable(...)`

官方契约说明返回的 `MIB_IPFORWARD_TABLE2` 和 `MIB_IPFORWARD_ROW2` 可能存在对齐填充。因此 C# P/Invoke 不能仅凭手写字段相加就假定数组偏移和步长正确。

实现要求：

1. 明确支持的进程架构；初始版本优先 x64。
2. 对所有原生结构使用经 Windows SDK 头文件核对的布局。
3. 验证 `Marshal.SizeOf`、字段偏移、表首项偏移和行步长。
4. 使用安全句柄或严格的 try/finally 确保 `FreeMibTable` 恰好执行一次。
5. 分别覆盖 IPv4、IPv6、空表、多条路由和多接口。
6. 将 API 返回码和失败阶段保留在审计结果中。

不能用 `Get-NetRoute` 的文本输出冒充原生 API 实现，也不能在未验证结构布局时提交“可用”的 P/Invoke 代码。

### 3.2 接口 metric 与真实选路

需要补充：

- `GetIpInterfaceTable` / `GetIpInterfaceEntry`：获取接口 metric。
- `GetBestRoute2`：对指定目的地址查询 Windows 实际选择的最佳路由。
- `NotifyRouteChange2`：监听路由变化。
- `NotifyIpInterfaceChange`：监听接口变化。
- `NotifyUnicastIpAddressChange`：监听单播地址变化。
- `CancelMibChangeNotify2`：注销通知。

路由条目的 `MIB_IPFORWARD_ROW2.Metric` 只是路由 metric offset。用于路由偏好的完整 metric 还需加上对应 `MIB_IPINTERFACE_ROW.Metric`。诊断必须结合实际选路查询，不能只比较路由表里的单一 metric。

### 3.3 DNS 语义边界

当前采集的是接口级 DNS 配置。后续需要进一步区分：

- 接口配置的 DNS 服务器。
- Windows DNS Client 的实际解析行为。
- NRPT 等名称解析策略。
- 应用自带解析器。
- DoH/DoT 等独立解析路径。

不能把某个 DNS IP 简单标记为“系统唯一正在使用的解析器”，也不能默认将所有 DNS 服务器地址加入强制直连排除项。

### 3.4 WFP 清单

WFP 枚举不属于当前首个采集原型。后续只读阶段再评估 Provider、Sublayer、Filter、Callout 的元数据采集；枚举结果不能被解释为完整内核行为或可靠的第三方资源所有权证明。

## 4. 输出数据和隐私

JSON 快照可能包含私有 IP 地址、网关和 DNS 服务器信息。默认输出到标准输出；用户指定文件路径时才写文件。日志不应采集密码、VPN 凭据、流量载荷或不必要的个人标识。

所有未实现能力必须明确标记为 `not-implemented`，不能用空数组伪装成“已检查且没有条目”。

## 5. 验证计划

### 自动化测试

- 快照 schema 和 JSON 字段命名。
- 非 Windows 平台拒绝执行。
- 采集错误结构和能力状态的序列化。
- 后续原生结构布局测试（仅在 Windows x64 CI/测试机运行）。

### 真实 Windows 验收

至少在 Windows 10 和 Windows 11 各一台测试机运行：

1. 有线网络。
2. Wi-Fi 网络。
3. IPv4 + IPv6。
4. 多个物理/虚拟接口。
5. 第三方 VPN/TUN 关闭与开启前后快照。
6. 网络切换和接口启停。
7. DNS 服务器变化。

每次测试保存原始 JSON、程序版本、Windows 版本、执行时间和 SHA-256。当前没有真实 Windows 测试结果，因此不能宣布通过。

## 6. 当前限制

当前原型尚未采集路由表、接口 metric、网络变化通知或 WFP 清单；也没有实现 TUN 自动识别、冲突判定、保护或恢复。当前没有系统网络写入代码。
