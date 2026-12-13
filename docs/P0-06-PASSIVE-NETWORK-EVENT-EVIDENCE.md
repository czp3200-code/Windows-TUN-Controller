# P0-06：真实网络变化事件的被动证据采集

状态：验证规程；尚无真实 route/interface 变化事件的合格证据。本文件本身不构成事件验收。

## 1. 目的与边界

验证 Windows IP Helper 原生通知是否能在自然发生的网络变化中，产生可追溯的 callback 信号，并由只读快照准确反映状态变化。

本规程禁止为测试而执行或建议执行以下操作：新增/删除/修改路由，修改 DNS、接口 metric、IP 地址或网卡状态，启动/停止/重置 VPN/TUN，禁用/启用适配器，或运行会改变网络配置的脚本。不得为了制造事件而中断用户网络。

只观察用户日常操作或系统自然发生的变化。若测试环境没有自然事件，本轮结果应记录为“未观察到事件”，不得推断通知链路已通过。

## 2. 证据采集前提

每个观察窗口必须记录：

- 仓库提交 SHA、workflow run URL、watch 命令行和二进制构建标识。
- Windows 产品名称、版本/build、运行环境类型（桌面 Windows 10/11 或 CI Server）；CI Server 结果不得标记为桌面验收。
- UTC 开始/结束时间、观察窗口时长、进程退出码。
- watch 启动前的只读快照及 SHA-256；watch JSONL、完整 stdout/stderr 日志及各自 SHA-256。
- callback error count、采集 errors、coverage 状态、JSONL 记录解析结果。
- 观察期间是否发生用户可确认的自然网络事件，以及事件的独立时间依据。没有独立依据时标为“时间相关性未知”。

网络快照可能包含本机地址、DNS、网卡标识、路由和 VPN 信息。原始证据默认保存在受控本机环境；未经审查和明确授权，不上传公开仓库、公开 issue 或公开 CI artifact。对外报告只使用经过审查的脱敏副本，原始文件保持哈希和访问记录。

## 3. 每个事件的关联规则

对每条非初始 callback，至少检查：

1. source 必须是 route 或 interface；notification type 必须属于受支持的 MIB 类型。
2. 回调行字段应与其原生结构对应：route 事件核对地址族、前缀、下一跳、LUID、接口索引；interface 事件核对地址族、LUID、接口索引。
3. 事件时间必须早于或等于其后用于比较的快照时间；不能用之后的快照冒充事件发生时的状态。
4. JSONL 中 signals 与 differences 分开判断。信号存在但快照无差异，记录为“通知无状态差异”；快照有差异但无信号，记录为“状态变化无对应通知”；二者都有时核对变化对象与事件字段是否一致。
5. 对同一对象的重复通知不得直接计为多个独立状态变化。保留原始事件数，并另行统计去重后的对象/时间窗口。
6. callback error、collector error、缺失 coverage、无法解析的 JSONL 或缺失日志，均使该观察窗口不具备完整验收资格。

初始通知（MibInitialNotification）只用于注册/初始化语义，不得计为网络变化事件。AF_UNSPEC 下的 NULL row 不提供地址族、接口或路由事实。

## 4. 结果分类

| 观察结果 | 允许结论 | 不允许结论 |
|---|---|---|
| 没有自然事件 | 本窗口未观察到事件 | 通知链路通过 |
| callback signal + 匹配 snapshot diff | 本事件在该环境/该版本下得到端到端观察 | 所有网络变化均可靠 |
| callback signal + 无 snapshot diff | 收到通知但未观察到状态差异 | 发生了路由/接口变化 |
| snapshot diff + 无 callback signal | 发现状态变化但未关联到通知 | callback 一定丢失（需排除采集时序、其他变化来源） |
| callback/collector error 或证据不完整 | 本窗口无效或结果不完整 | 测试通过 |

## 5. 分阶段验收门槛

- A：至少一个自然 route 变化事件，原始 callback 行字段与前后快照一致，证据完整。
- B：至少一个自然 interface 变化事件，原始 callback 行字段与前后快照一致，证据完整。
- C：覆盖自然发生的 VPN/TUN 生命周期事件；记录产品/版本与适配器身份，但不得为了测试而启停。
- D：在不同 Windows 10/11 桌面实机分别复现；CI Windows Server 结果单独列示。
- E：较长观察窗口中统计通知数、去重事件数、匹配差异数、无差异信号数、无信号差异数、callback errors、collector errors 和资源占用。

每一阶段都要求至少一份可复核的原始日志、JSONL、快照和 SHA-256。单个事件样本只能支持该样本结论，不能推出全面可靠性。

## 6. 当前已知边界

截至本规程编写时，已有 Windows CI 的 120 秒只读 soak 证明无变化窗口可稳定运行：baseline 完整、callback errors=0、JSONL 只有 baseline、没有 diff 或通知信号。它没有证明真实 route/interface 变化通知已被触发或正确处理。

已有 callback 注入、队列合并、生命周期、并发 Stop、异常输入和差异器回归测试属于合成/边界验证；不得改称真实 OS 网络变化事件验证。

WFP inventory 仍为 not-implemented，与本任务的 IP Helper route/interface 通知证据分开跟踪。

## 7. 下一步执行

保持只读 watch，在有明确授权且自然发生网络变化的 Windows 桌面环境收集一轮证据。若观察窗口内没有自然事件，只保存无变化窗口证据并等待下一次自然事件；不通过改动网络状态补齐样本。
