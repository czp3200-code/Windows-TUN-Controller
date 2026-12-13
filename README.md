# Windows TUN Controller

独立的 Windows TUN 治理与保护控制器。

本项目不提供 VPN、代理节点或网络出口服务。它用于观察、分析和治理第三方 VPN/代理软件启用 TUN 或虚拟网络接口时对 Windows 网络环境造成的影响。

## 当前状态

P0-01 正在实施：已建立只读网络适配器、地址、网关和 DNS 配置采集的 .NET 10 原型。IPv4/IPv6 路由表、接口 metric、变化通知和 WFP 清单尚未实现；当前没有任何系统网络修改能力，也没有真实 Windows 验收结论。

## 技术栈

- C# / .NET 10 LTS
- Windows 原生 IP Helper API（后续路由、metric 和变化通知）
- 第一阶段只读，不安装自有驱动

选择 .NET 10 LTS 是为了使用仍在支持期内的版本；.NET 8 已于 2026-11-10 结束支持。

## 文档

- [产品边界与技术架构规范 V1.0](docs/PRODUCT-ARCHITECTURE-V1.0.md)
- [P0-01 实施说明](docs/P0-01-IMPLEMENTATION-NOTES.md)

## 构建与运行

需要安装 .NET 10 SDK，并在 Windows 10/11 上运行采集程序。

```powershell
dotnet build src/WindowsTunController.Audit/WindowsTunController.Audit.csproj
dotnet test tests/WindowsTunController.Audit.Tests/WindowsTunController.Audit.Tests.csproj
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --help
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --output .\artifacts\snapshot.json
```

快照包含本机接口地址、网关和 DNS 配置，可能属于敏感网络信息。保存文件应留在可信位置，分享前先检查并脱敏。

## 工程原则

- 先观察，后干预。
- 先确认资源所有权，再修改系统状态。
- 不把检测能力冒充控制能力。
- 不以历史全局快照覆盖外部合法变化。
- 所有主动操作必须有授权、审计和验证/回滚机制。
- 真实 Windows 测试证据优先于设计推断。
