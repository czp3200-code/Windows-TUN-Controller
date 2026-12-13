# P0-01 原生路由 API 研究记录

**状态：** 官方 API 契约已核对；尚未实现路由采集；尚未验证本机 ABI 布局。  
**范围：** 只读枚举 IPv4/IPv6 路由和接口 metric，不调用任何系统网络写入 API。

## 1. 已核实的 API 契约

### 1.1 GetIpForwardTable2

- API：\`GetIpForwardTable2(AF_UNSPEC, &table)\`
- \`AF_UNSPEC\` 返回 IPv4 和 IPv6 路由；也可分别传 \`AF_INET\`、\`AF_INET6\`。
- 成功时返回 \`NO_ERROR\`。
- 输出为 \`MIB_IPFORWARD_TABLE2\`，包含 \`NumEntries\` 和 \`MIB_IPFORWARD_ROW2\` 数组。
- 使用完毕必须调用 \`FreeMibTable(table)\` 释放 API 分配的缓冲区。
- DLL：\`Iphlpapi.dll\`；头文件通过 \`Iphlpapi.h\`（其中包含 Netioapi 定义）。

官方文档：
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_table2

### 1.2 MIB_IPFORWARD_TABLE2 / MIB_IPFORWARD_ROW2 的 ABI 风险

微软明确说明：
- \`NumEntries\` 与第一条路由之间可能有对齐填充。
- 路由记录之间也可能有对齐填充。
- 不能把“4 字节计数器紧跟数组”或“数组步长等于手工相加字段长度”当成契约。

因此禁止直接采用未经 SDK 核验的硬编码偏移、手工结构大小或 x64 单一假设。实现前必须用 Windows SDK 头文件编译本机 ABI 探针，至少输出：
- \`sizeof(MIB_IPFORWARD_TABLE2)\`
- \`offsetof(MIB_IPFORWARD_TABLE2, Table)\`
- \`sizeof(MIB_IPFORWARD_ROW2)\`
- \`alignof(MIB_IPFORWARD_ROW2)\`
- 关键字段 \`offsetof\`（InterfaceLuid、InterfaceIndex、DestinationPrefix、NextHop、Metric、Protocol、Origin）

随后由 C# 测试将这些真实 SDK 编译值与 \`Marshal.SizeOf\` / \`Marshal.OffsetOf\` 对照。若任一布局不一致，不启用原生解析器。

官方结构定义：
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_table2

### 1.3 路由 metric 的语义

\`MIB_IPFORWARD_ROW2.Metric\` 是路由 metric offset，不是完整 metric。完整 metric 由：
- 路由条目的 Metric；
- 关联 IP 接口 \`MIB_IPINTERFACE_ROW.Metric\`;

两者相加构成。

因此审计结果应分别保留 routeMetricOffset、interfaceMetric 和计算出的 combinedMetric；不得将单一 Route Metric 当作 Windows 最终路由偏好。实际流量选路仍需结合 \`GetBestRoute2\` 的查询结果。

官方文档：
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2
- https://learn.microsoft.com/en-us/windows/desktop/api/netioapi/ns-netioapi-mib_ipinterface_row
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardentry2

### 1.4 GetIpInterfaceTable

- 分别以 \`AF_INET\` 和 \`AF_INET6\` 获取接口条目。
- 返回 \`MIB_IPINTERFACE_TABLE\`，同样必须调用 \`FreeMibTable\`。
- 表头到首条记录、记录之间也可能存在对齐填充。
- 不应将一个接口的 IPv4 metric 误用于 IPv6，二者必须按地址族和接口 LUID/Index 关联。

官方文档：
- https://learn.microsoft.com/en-us/desktop/api/netioapi/nf-netioapi-getipinterfacetable
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/mib-ipinterface-row

## 2. 建议的实现策略

采用两阶段实现，避免在 ABI 未证实前解析原生内存：

1. **ABI Probe（下一项任务）**：在 Windows CI 使用 MSVC + Windows SDK 编译小型 C++ 程序，打印结构 size、alignment、offset；保存输出作为 CI artifact 或日志。
2. **Managed Layout Contract**：在 C# 中定义带明确布局的结构；Windows 测试读取 ABI probe 输出并与 \`Marshal\` 结果比对。
3. **Read-only Native Wrapper**：封装 \`GetIpForwardTable2\`；成功后在 \`try/finally\` 中确保 \`FreeMibTable\` 恰好调用一次；返回码、阶段、错误码进入 snapshot。
4. **Route projection**：将目的前缀、下一跳、接口 LUID/Index、地址族、路由 metric offset、协议、origin、lifetime 等映射到稳定 JSON 模型。
5. **Interface metric join**：通过 \`GetIpInterfaceTable\` 获取每个地址族的接口 metric，并用 LUID/Index 关联。
6. **Best-route probe**：后续为指定目的地址调用 \`GetBestRoute2\`，将“表中候选路由”和“系统实际选路查询”分开呈现。

## 3. 资源释放与错误语义

- 若 API 返回非 \`NO_ERROR\`，不得解引用输出指针。
- 若成功但指针为空，按异常/无效响应记录，不伪装为空路由表。
- 对成功返回的非空指针，无论后续解析成功或抛出异常，都必须释放一次。
- 释放函数本身没有可供业务层推断“释放失败后可重试”的契约；不得重复释放。
- 区分 \`empty\`、\`unsupported\`、\`error\`、\`not-implemented\`，不能全部折叠为空数组。
- 所有数据采集仍为只读；不得调用 Create/Set/Delete IP Forward Entry 系列 API。

## 4. 当前结论

API 语义可进入 ABI 探针阶段，但**当前还没有足够证据安全地编写 C# 原生结构解析**。下一步先实现并运行 SDK ABI Probe，而不是猜测结构大小或偏移。
