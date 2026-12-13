# P0-01 原生路由 API 研究记录

**状态：** 官方 API 契约已核对；x64 Windows SDK ABI 已实测；C# Marshal 布局合同测试已在 Windows/Linux CI 通过；尚未实现路由采集。  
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

## 4. x64 Windows SDK ABI 实测基线

本节记录真实 MSVC/Windows SDK 编译结果，不是手工推算值。测试环境是 GitHub Actions Windows runner 的 x64 Windows Server 2025 镜像；这些数据不能冒充 Windows 10/11 桌面实机验收。

### 4.1 结构尺寸与对齐

| 类型 | Size | Alignment |
|---|---:|---:|
| NET_LUID | 8 | 8 |
| SOCKADDR_INET | 28 | 4 |
| IP_ADDRESS_PREFIX | 32 | 4 |
| MIB_IPFORWARD_ROW2 | 104 | 8 |
| MIB_IPFORWARD_TABLE2 | 112 | 8 |
| MIB_IPINTERFACE_ROW | 168 | 8 |
| MIB_IPINTERFACE_TABLE | 176 | 8 |
| NL_INTERFACE_OFFLOAD_ROD | 1 | 1 |
| NL_ROUTE_PROTOCOL / NL_ROUTE_ORIGIN | 4 | 4 |
| NL_ROUTER_DISCOVERY_BEHAVIOR / NL_LINK_LOCAL_ADDRESS_BEHAVIOR | 4 | 4 |

MIB_IPINTERFACE_ROW.ZoneIndices 实测长度为 16 个 ULONG（64 字节）。

### 4.2 MIB_IPFORWARD_ROW2 字段偏移

| Field | Offset |
|---|---:|
| InterfaceLuid | 0 |
| InterfaceIndex | 8 |
| DestinationPrefix | 12 |
| NextHop | 44 |
| SitePrefixLength | 72 |
| ValidLifetime | 76 |
| PreferredLifetime | 80 |
| Metric | 84 |
| Protocol | 88 |
| Loopback | 92 |
| AutoconfigureAddress | 93 |
| Publish | 94 |
| Immortal | 95 |
| Age | 96 |
| Origin | 100 |

### 4.3 MIB_IPINTERFACE_ROW 字段偏移

| Field | Offset | Field | Offset |
|---|---:|---|---:|
| Family | 0 | InterfaceLuid | 8 |
| InterfaceIndex | 16 | MaxReassemblySize | 20 |
| InterfaceIdentifier | 24 | MinRouterAdvertisementInterval | 32 |
| MaxRouterAdvertisementInterval | 36 | AdvertisingEnabled | 40 |
| ForwardingEnabled | 41 | WeakHostSend | 42 |
| WeakHostReceive | 43 | UseAutomaticMetric | 44 |
| UseNeighborUnreachabilityDetection | 45 | ManagedAddressConfigurationSupported | 46 |
| OtherStatefulConfigurationSupported | 47 | AdvertiseDefaultRoute | 48 |
| RouterDiscoveryBehavior | 52 | DadTransmits | 56 |
| BaseReachableTime | 60 | RetransmitTime | 64 |
| PathMtuDiscoveryTimeout | 68 | LinkLocalAddressBehavior | 72 |
| LinkLocalAddressTimeout | 76 | ZoneIndices | 80 |
| SitePrefixLength | 144 | Metric | 148 |
| NlMtu | 152 | Connected | 156 |
| SupportsWakeUpPatterns | 157 | SupportsNeighborDiscovery | 158 |
| SupportsRouterDiscovery | 159 | ReachableTime | 160 |
| TransmitOffload | 164 | ReceiveOffload | 165 |
| DisableDefaultRoutes | 166 | | |

### 4.4 动态表布局

- 两个表的 NumEntries 偏移均为 0。
- 两个表的首元素 Table 偏移均为 8。
- MIB_IPFORWARD_ROW2 数组步长为 104 字节。
- MIB_IPINTERFACE_ROW 数组步长为 168 字节。
- SDK 编译探针同时以 static_assert 验证 offsetof(Table) + sizeof(Row) == sizeof(Table)。

### 4.5 证据与验证

- Run #15：ABI 全字段探针编译/运行成功；artifact ID 16655905805；SHA-256 4e5d3d0682159b434b93698a79be02e1a5caf3afa48a4aace5d50eb59ec464a8。
- Run #16：枚举尺寸、offload 尺寸和 ZoneIndices 数量探针成功；artifact ID 16655113149；SHA-256 e9db53e97e547eeba25e199fcbbdaf2ba5b813ceaeb77533ad8bc8dc813d948d。
- Run #17：C# 布局合同测试成功；Windows Build 0 warnings/0 errors，Test 4 passed/1 skipped（非 Windows 主机专用 guard 在 Windows 上按预期跳过），只读快照 smoke test 成功，SHA-256 B6ED1374243FE13A22F42375D4C71D2D7C7F3A50F0B8EB92D32994DF16E3D7B0；Linux Test 5 passed/0 failed。
- Run #17 artifact ID 16655876237，SHA-256 65af709d179f12c553a3f954d865ee7d62f47c42490e9742418a77c57fdaf16f。
- Run #17：https://github.com/czp3200-code/Windows-TUN-Controller/actions/runs/49065205985

### 4.6 当前结论

ABI Probe 和 C# Marshal 布局合同测试的首轮验证已通过，可以进入只读原生 API wrapper 阶段。仍需遵守：API 返回成功且指针非空才解析；每个成功分配的表缓冲区必须在 try/finally 或 SafeHandle 生命周期中恰好释放一次；错误、空表、未实现、平台不支持分别表达；不调用任何路由/DNS/接口写入 API。当前尚未实现 GetIpForwardTable2 / GetIpInterfaceTable 路由采集，也没有 Windows 10/11 桌面实机证据。
