# AegisFleet 产品需求文档

> 文档编写日期：`2026-12-18`。所引调研的核实日期是 `2026-12-17`（见各调研文首注），与本文编写日不是同一天；产品句不把核实日改写成编写日，也不把编写日当成新的实测日，不新增未经核实的百分比。术语以 [docs/SPEC_CONTRACT.md](../SPEC_CONTRACT.md) 为准，运行时数字只采用其第 5.5 节。产品取舍来自已核验调研：[K8s 与 AI SRE Agent](../research/01-oss-k8s-sre-agents.md)、[Tailscale 异构主机](../research/02-oss-fleet-tailscale-ops.md)、[论文与基准口径](../research/03-papers-and-benchmarks.md)、[商业 AI SRE](../research/04-industry-blogs-and-commercial.md)、[一线实战](../research/05-twitter-youtube-practitioner-insights.md)、[安全与派单模式](../research/06-safety-remediation-and-dispatch-patterns.md)。本文定范围与体验，不替代架构、安全协议和评测路线图。

## 产品愿景与定位

AegisFleet 是跑在 `control-plane-hub` 上的 Agentic SRE 控制面，用同一套 Incident 看住两条平面：Tailscale/SSH 上的异构主机，以及 k3s 或 Kubernetes 集群。它要替一个开发者或小团队做完「看见 → 收成一张卡 → 讲清证据 → 只在已批准的窄动作上动手 → 用环境验真」这条日常闭环。

定位是事故对象优先的轻量控制面，加上假说式只读调查，再加上极窄的自愈缝。它不自建全量 APM，不部署按小时计费的云端常驻代理，不把模型接到任意 SSH 或 kubectl 写入口。

出厂自治上限是 `L0` 观测加 `L1` 分诊。写操作默认停在 `L2`。`L3`（`RUNBOOK_AUTO`）只在操作者按条打开白名单之后，对 **3 类具备可演练、非 `None` 确定性回滚算子的 `R1`** 生效。磁盘安全缓存清理虽是 `R1`，但同文件系统删除不可逐文件逆转（`rollback.kind: None`），上限封顶 `L2`。`L4` 不在首发范围。

P0 的范围意图是先吃下最高杠杆的高频减负：统一巡检与告警去噪、证据驱动根因诊断、飞书与 Plannotator Inbox 的派单和一键审批，以及高频修复。高频修复里，磁盘安全缓存清理封顶 `L2`；非核心无状态 systemd 单元收敛重启、已登记 SSH 隧道按原规格重建、已登记无状态单容器/GPU 容器重启这 3 类，在打开白名单后可以进入 `L3`。K8s 深度变更、Coding Agent 改代码、记忆学习放到 P1/P2。P0/P1/P2 与 Phase 0/1/2/3 不是同一套编号，映射见功能表后的注记。

十个 Incident 状态的产品语义：

| 状态 | 产品含义 |
| --- | --- |
| `DETECTED` | 心跳、拨测、主机告警或集群事件进入控制面 |
| `CORRELATED` | 抖动抑制后，按拓扑归成一条 Incident |
| `INVESTIGATING` | 确定性 `R0` 预检，必要时再做有预算的只读调查 |
| `PROPOSED` | 给出竞争假说、证据、置信度、风险、回滚和派单建议；证据不足时弃权也是合格输出 |
| `AWAITING_APPROVAL` | `L2` 方案、启动 `L4` 前的「批开 PR」，以及 `L4` 出 PR 之后的「人合并并另行批准金丝雀」，都停在这一态等待人批这一份方案 |
| `EXECUTING` | `Typed Executor` 或 `RUNBOOK_AUTO` 执行已登记的强类型动作；`L4` 则在隔离工作区出 PR |
| `VERIFYING` | 用原告警、业务探针和资源无退化做 Post-Check，度过稳定窗口。人点「已知悉、无需动作」也先在这里做快速探针确认 |
| `RESOLVED` | 验真通过（含上述快速探针通过）。可选把完整证据链提交给人，决定是否沉淀 Runbook。任何进入本态的路径都已经过 `VERIFYING` |
| `ESCALATED` | 超出当前自治、置信度不足、人驳回、超时未批、补偿失败，或没有补偿（含 `rollback.kind: None`）。人工接管。`ROLLED_BACK` 不再迁入本态 |
| `ROLLED_BACK` | `VERIFYING` 失败后，已绑定补偿执行成功且回滚验真通过。这是终态；同时旁路发送 `HUMAN_TICKET` 接管通知 |

自治等级 `L0`–`L4`、风险 `R0`–`R3`、派单目标 `RUNBOOK_AUTO` / `SRE_AGENT_LOOP` / `CODING_AGENT_PR` / `HUMAN_TICKET` 只使用契约枚举，产品内不再起别名。

```mermaid
flowchart TD
  det["DETECTED"] --> cor["CORRELATED"]
  cor --> inv["INVESTIGATING"]
  inv --> prop["PROPOSED"]
  prop --> gate{"门禁"}
  gate -->|"L1 或弃权"| human["HUMAN_TICKET"]
  gate -->|"L2 方案级审批"| wait["AWAITING_APPROVAL"]
  gate -->|"L4 批开 PR"| wait
  gate -->|"L3 且 3 类可回滚 R1 且已开白名单"| auto["RUNBOOK_AUTO"]
  human -->|"接管、驳回或超时"| esc["ESCALATED"]
  human -->|"已知悉、无需动作"| ver["VERIFYING"]
  wait -->|"批准写动作或批开 PR"| exe["EXECUTING"]
  wait -->|"超时或驳回"| esc
  auto --> exe
  exe -->|"强类型动作执行完"| ver
  exe -->|"L4 隔离 worktree 出 PR"| wait2["AWAITING_APPROVAL"]
  wait2 -->|"人合并 PR 并另行批准金丝雀"| eff["部署写入 effective_at"]
  wait2 -->|"关闭或驳回"| esc
  eff --> ver
  ver -->|"验真或快速探针通过"| ok["RESOLVED"]
  ver -->|"失败且补偿成功"| rb["ROLLED_BACK"]
  ver -->|"失败且补偿失败或无补偿"| esc
```

`L1` 成功派发的证据卡停在 `PROPOSED`，派单目标是 `HUMAN_TICKET`。只有人接管、驳回、超时或置信度不足时才进入 `ESCALATED`。人点「已知悉、无需动作」必须先进入 `VERIFYING`，用快速探针确认目标已经健康，通过后才能 `RESOLVED`。证据卡不能直接结案。快速探针未通过时：有补偿且补偿成功则终态 `ROLLED_BACK`（旁路 `HUMAN_TICKET`）；补偿失败或无补偿则终态 `ESCALATED`。`ESCALATED` 表示人工负责后续，不等于环境已经恢复。`ROLLED_BACK` 是终态，旁路通知不把状态改成 `ESCALATED`。

`CODING_AGENT_PR`（`L4`）流转：`PROPOSED` → `AWAITING_APPROVAL`（人批准开 PR）→ `EXECUTING`（隔离 worktree 生成带测试证据的 PR；每 Incident 最多 1 个 PR，超时 `1800s`）→ `AWAITING_APPROVAL`（人合并 PR，并另行批准金丝雀发布）→ 部署事件写入 `effective_at` 后进入 `VERIFYING` → `RESOLVED`，或在验真失败时按补偿结果进入 `ROLLED_BACK` / `ESCALATED`。合并不由 Agent 完成。worktree 无生产凭据。

## 目标用户与核心痛点

主用户是同一个人或同一个小团队（约 2–8 人），同时维护这些抽象节点：`tailscale-linux-nodes`、`tailscale-mac-nodes`、`tailscale-win-gpu-nodes`（Windows + WSL2 + NVIDIA，上面跑 ComfyUI / vLLM 一类服务）、`cloud-vps-gpu-nodes`，以及 `k8s-clusters`。他们晚上会看飞书，手头有 Plannotator Inbox 和本机 CLI，没有专职 NOC，也没有企业级值班平台。

核心痛点：

1. **两套心智。** 主机靠 SSH 和零散脚本，集群靠 kubectl。磁盘、隧道、GPU 和 Pod 崩溃要换工具，故障发现滞后。
2. **告警把人煮熟。** 检测器变多之后，原因类信号和真正影响使用的失败混在一起。聊天线程里查过的上下文下周就丢。
3. **重复排障占掉大块时间。** 高频问题是磁盘水位、无状态服务挂死、SSH 隧道断开、GPU 推理容器僵死。每次仍要先登录再判断。
4. **GPU 工作站没有可嵌入的开源 SRE 主仓。** WSL2 内存膨胀、GPU Hang、端口转发断开是这组机器的典型故障。消费级显卡不能靠数据中心 GPU 导出器来覆盖。
5. **商业控制面过重且看不见 tailnet。** 全量可观测平台和云厂商代理假定客户已经买下它们的数据面。k3s 和笔记本不在其资源模型中心。
6. **自动修复的失败比漏修更贵。** 一线材料里，信号稀释、过期 Runbook、没有弃权阈值，会把一次中断做成级联故障。审批如果细到每一条 shell，人会开始机械点通过。

产品要减的是这三块负担：夜里被重复 page、为了看懂而 SSH、对少数可逆故障还要亲手敲命令。它不承诺无人值守地修理一切生产变更。

## 核心场景与用户旅程

通知规则：只有用户可感知的失败才升级为一条飞书消息。用户可感知指 SLO/拨测失败、节点心跳丢失、已登记服务不可用。原因类信号（高延迟毛刺、非关键日志）进入 `CORRELATED` 看板，不各发一条消息。同一 Incident 只更新同一张卡。

关联规则：同一目标、同一症状族、抖动窗口内的重复信号并成一条。同一台 `tailscale-win-gpu-nodes` 上的 WSL 内存水位和上层推理端口失败并成一条。不同节点默认分开，除非证据指出共享依赖。心跳丢失单独成条，避免和业务告警糊在一起。控制面自己的故障不靠改 Tailscale ACL/Grants 自救。

### 旅程 A：磁盘水位（P0，`R1`，上限 `L2`）

维护者不必先 SSH。Beszel 磁盘告警进入 `DETECTED`，抖动被抑制后成为 `CORRELATED`。`INVESTIGATING` 先做 `R0` 预检：容量与 inode、已知缓存目录体积、容器可回收层。预检若命中已登记模式，不调用模型，直接 `PROPOSED`：动作是清理该节点白名单路径（`/tmp` 与角色登记过的安全缓存，`ReclaimAllowlistedFiles`），风险 `R1`。回滚语义是「只删除可再生成的缓存，不动家目录、模型权重和数据卷」；同文件系统删除不可逐文件逆转，因此 `rollback.kind: None`。

本动作上限封顶 `L2`（方案级一键审批），不进入 `L3`，也不走 `RUNBOOK_AUTO`。卡停在 `AWAITING_APPROVAL`。人批的是这一份清理方案；批准后由 `Typed Executor` 按票面执行，再进入 `VERIFYING`。水位回到阈值以下且 `R1` 稳定窗口（≥ `180s`）内不复燃，则 `RESOLVED`。验真失败即停止：没有可执行补偿，终态 `ESCALATED`，并派发 `HUMAN_TICKET`。

### 旅程 B：服务挂死或隧道断开（P0，两类可 `L3`）

Uptime Kuma 拨测失败或隧道探活失败进入同一状态机。预检区分三种结果：

- 已登记的非核心无状态 systemd 单元挂死，期望规格在控制面里：建议收敛重启该单元。`R1`，具备确定性回滚算子，打开白名单后可 `L3`。
- 已登记的 SSH 隧道断开，本地端口、对端和转发规格已存储：建议按原规格重建。`R1`，具备确定性回滚算子，打开白名单后可 `L3`。不新建转发，不改防火墙。
- 进程需要改配置、或目标不在目录里：只出 `HUMAN_TICKET`，不给执行按钮。

这两类加上旅程 C 的已登记无状态单容器/GPU 容器重启，是 P0 仅有的 3 类可晋升 `L3`（`RUNBOOK_AUTO`）的 `R1`。未打开白名单时停在 `L2` 一键审批，批准后仍由 `Typed Executor` 执行。v1 全局同时最多 1 个活跃变更目标。Post-Check 是原拨测恢复，加上该节点其他关键拨测没有变差。验真失败且补偿成功 → 终态 `ROLLED_BACK`（旁路 `HUMAN_TICKET`）；补偿失败 → 终态 `ESCALATED`。

### 旅程 C：GPU 僵死（P0 场景，动作拆级）

`tailscale-win-gpu-nodes` 上推理或生图服务拨测失败，同时 nvidia-smi/nvml 出现 Hang、显存不释放或进程无响应。预检同时看容器状态、WSL 内存水位和显卡指标。诊断必须覆盖「容器死了」和「WSL/GPU 进程死了」两个竞争假说。WSL2 WDDM 下 NVML 部分字段（如利用率、活跃计算进程）为 `unavailable` 时，依赖该字段的自动谓词判定为 `false`，不能当成 0 放行。

- 证据指向已登记的无状态容器（ComfyUI 或 vLLM 容器）：重启该单个容器，`R1`，具备确定性回滚算子，可 `L3`。这是 P0 的 GPU 僵死自愈，也是 3 类 `L3` 白名单中的一类。验真失败且补偿成功 → `ROLLED_BACK`（旁路 `HUMAN_TICKET`）；补偿失败 → `ESCALATED`。
- 证据指向必须重启 WSL2 或 GPU 进程：`R2`。产品优先级仍是 P0，研发落点是 Phase 1 的 `L2` 一键审批，干跑写明只影响这一台工作站。不出厂进入 `RUNBOOK_AUTO`。稳定窗口按 `R2` ≥ `300s`。
- 整机重启、改驱动安装、改 Tailscale 策略：P0 不提供执行按钮，只派 `HUMAN_TICKET`。

原生 Windows 宿主不能作为 Tailscale SSH 服务端。WSL2 内部可以部署独立的 Linux `tailscaled` 节点，从而支持 Tailscale SSH；混合宿主机与容器场景下这会带来双节点身份和 NAT 路由复杂度。因此 v1 统一采用两条临时执行基线，节点上不留 minion：WSL 内动作走系统 sshd（`Hub → WSL2 内 sshd`，ControlMaster + pyinfra）；改 Windows 宿主走 Ansible WinRM（`Hub → Windows WinRM`）。消费级显卡不用数据中心 GPU 导出器的指标做验真。

### 旅程 D：集群崩溃与需要改代码（P0 只读，P1/P2 才动手）

Pod CrashLoop 或节点 NotReady 进入 `DETECTED`。Phase 0 / P0 的 `KubernetesAdapter` 只做 `R0`/`L1`：规则分析器先扫已知模式，解释不了再按预算调用 `kubectl get/describe`、事件和有限日志。输出 `PROPOSED` 证据包和 `HUMAN_TICKET`。P0 不回滚 Deployment、不扩缩、不驱逐。

Phase 1 / P1 起，同一张卡可以对已登记的 `R2` 动作做 `L2` 一键审批：`RolloutUndo`（回滚到记录过的 revision）、`ScaleWorkload`（扩缩）、`EvictPodOnce`（经 Kubernetes `policy/v1` Eviction 子资源驱逐单个 Pod，由 API Server 校验 PDB）。这三项严格停在 `L2`，不是默认 `L3`。批准后由 `Typed Executor` 按票面执行。

根因是配置或代码时，P2 才派 `CODING_AGENT_PR`（`L4`），流转见上文：`PROPOSED` → `AWAITING_APPROVAL`（批开 PR）→ `EXECUTING`（隔离 worktree 出 PR）→ `AWAITING_APPROVAL`（人合并 PR 并另行批准金丝雀发布）→ 部署写入 `effective_at` 后进入 `VERIFYING`。合并不由 Agent 完成。若同时存在当前目标允许的临时缓解（3 类 `R1` 经 `RUNBOOK_AUTO` 或 `L2`，`R2` 经 `L2`），先走缓解路径止血，再或并行派生独立的 `CODING_AGENT_PR` 工单。同一目标上不能有两个写动作同时持有租约。

### 旅程中的失败出口

证据互相冲突、工具预算用尽、或因果链接不通：弃权，`ESCALATED`，卡上写明缺什么证据。审批票到期或被驳回：不执行，`ESCALATED`。`VERIFYING` 失败后，补偿成功且回滚验真通过 → 终态 `ROLLED_BACK`，同时旁路发送 `HUMAN_TICKET`；补偿失败或无补偿（`rollback.kind: None`，含磁盘安全缓存清理）→ 终态 `ESCALATED`。`L3` 达到熔断阈值：该动作降回 `L2`，直到人显式解锁。健康流量上的误触发写操作算事故，产品不把它当成「AI 很积极」。

## 功能架构与优先级

控制面是 hub 上的一个进程加两份常驻采集：Beszel Hub、Uptime Kuma。每台被管机器一个 Beszel Agent。Incident 十态、租约、冷却和审计写在进程内 SQLite WAL。执行器（pyinfra、Ansible）按次拉起。调查默认先走确定性预检；只有预检不能解释时才进入 `SRE_AGENT_LOOP`。该环始终只装载 `R0` 只读工具，P0 与之后的阶段相同，不因 `L2` 批准而改成写循环。`L2` 批准后的写操作统一交由 `Typed Executor` 按审批票面执行。

双平面共用一套标签：主机角色、Tailscale tag、namespace、workload 名。关联、变更和验真都读这套标签。K8s 平面不假定 hub 上有 Prometheus Operator。

| ID | 能力 | 优先级 | 自治与风险 | 派单 |
| --- | --- | --- | --- | --- |
| F1 | 主机心跳、GPU 可见指标、服务拨测；集群只读巡检 | P0 | `L0` / `R0` | 仅用户可感知失败升级 |
| F2 | 去重、抖动抑制、同节点跨层归并 | P0 | `L1` / `R0` | 一张 Incident 一张卡 |
| F3 | 规则预检 + 预算内只读根因；强制竞争假说；允许弃权 | P0 | `L1` / `R0` | `SRE_AGENT_LOOP` 始终只装载 `R0` |
| F4 | 飞书、Plannotator Inbox、CLI 渲染同一张卡 | P0 | 随建议 | `HUMAN_TICKET` |
| F5 | 方案级一键审批、干跑、过期、驳回；批准后由 `Typed Executor` 执行 | P0 | `L2` / `R1` 或 `R2` | 批准后才 `EXECUTING` |
| F6 | 主机 `R1`：3 类可回滚动作可开 `L3`（非核心无状态 systemd 收敛重启、已登记 SSH 隧道按原规格重建、已登记无状态单容器/GPU 容器重启）。磁盘安全缓存清理（`ReclaimAllowlistedFiles`）封顶 `L2` | P0 | 3 类打开后 `L3`，否则 `L2`；磁盘清理仅 `L2` | `RUNBOOK_AUTO` 只覆盖这 3 类 |
| F7 | 三元 Post-Check、补偿、单目标租约、熔断 | P0 | 跟随动作 | 补偿成功则 `ROLLED_BACK`；无补偿或补偿失败则 `ESCALATED` |
| F8 | 跨主机历史指标（VictoriaMetrics 单节点 + Alloy） | P1 | `L0`/`L1` / `R0` | 仍走同一证据包 |
| F9 | 变更索引：`merged_at` 与 `effective_at` 分开 | P1 | `L1` / `R0` | 症状早于生效时间的变更标失效 |
| F10 | K8s `R2` 深度修复：`RolloutUndo`、`ScaleWorkload`、`EvictPodOnce` | P1 | 仅 `L2` | `HUMAN_TICKET` 批准后由 `Typed Executor` 执行 |
| F11 | Slack、Webhook、GitHub Issue 作为额外投递 | P1 | 不改变状态语义 | `HUMAN_TICKET` |
| F12 | Coding Agent 在隔离 worktree 开 PR | P2 | `L4` | `CODING_AGENT_PR` |
| F13 | 从 `RESOLVED` 事件提议新 Runbook；保存被否定的假说 | P2 | 人点头才进白名单 | 禁止把模型自由文本升为 `L3` |
| F14 | 主机与集群互不依赖的只读子调查 | P2 | `L1` / `R0` | 仍由主循环汇总 |

优先级（P0/P1/P2）与研发阶段（Phase 0/1/2/3）不是同一套编号：

- Phase 0：P0 的只读巡检、去噪、证据卡和主通道派单（F1–F4）。`KubernetesAdapter` 在此阶段严格只读。
- Phase 1：P0 的方案级 `L2` 审批、封顶 `L2` 的磁盘安全缓存清理、3 类可回滚 `R1` 的 `L3`，以及 P0 场景里的 WSL2/GPU 进程重启这一 `R2` 审批。P1 的集群写动作（F10）也在本阶段，且仅 `L2`。
- Phase 1/2：P1 附加渠道（F11：Slack、Webhook、GitHub Issue）。
- Phase 2：P1 变更索引（F9）；P2 的 `CODING_AGENT_PR`（F12）。
- Phase 3：P1 跨主机历史指标（F8）按需打开；P2 子调查（F14）与从 `RESOLVED` 沉淀 Runbook（F13）。

P0 可晋升 `L3`（`RUNBOOK_AUTO`）的白名单 `R1` 只有上述 3 类。共同门槛：症状命中白名单、参数完全来自已存储规格、幂等、回滚算子可演练且 `rollback.kind` 不是 `None`、有 Post-Check、按 `target_ref` 计的冷却窗内不重复打同一目标、v1 全局同时最多 1 个写目标、控制器在目标机器之外。磁盘安全缓存清理不在这张白名单里。任意未登记 shell 是 `R3`，没有执行按钮。

调查硬预算（全阶段，与契约第 5.5 节相同）：每个 Incident 最多 10 个工具回合、10 分钟、`80,000` 输入 Token、`4,000` 输出 Token，先到即止。到顶必须弃权并 `ESCALATED`。模型若被调用，至少给出两条竞争假说，并区分「没有采到数据」和「采到了阴性证据」。原始日志留在 hub 本地快照，上下文里只有截断并标注过的短证据。`SRE_AGENT_LOOP` 只用 `R0` 工具消耗这笔预算。

## 人机协同与派单体验

人批的是一份方案，不是模型中途的每一条命令。工具是否允许写，由策略在模型之外决定。卡片按钮只有四个：批准、驳回、我来接管、升级人工。另有一条结案路径：「已知悉、无需动作」不直接改状态，而是进入 `VERIFYING` 做快速探针。

- **批准**：票面必须同时绑定动作名、参数、目标、过期时间。票据 TTL `1800s`（30 分钟）。页面级提醒在 `900s` 升级催办，不撤销票据；只有到期、驳回或接管才使票据失效。到期进入 `ESCALATED`，禁止默认批准。`L2` 批准后的写操作由 `Typed Executor` 按票面执行，不交回 `SRE_AGENT_LOOP`。
- **驳回**：不执行。理由记入审计。状态 `ESCALATED`。
- **我来接管**：停止催批，状态 `ESCALATED`。这只表示有人接手，环境是否恢复仍看 Post-Check。
- **升级人工**：置信度不足或人希望换人时使用，同样进入 `ESCALATED`。
- **已知悉、无需动作**：先 `VERIFYING`（快速探针）。探针通过才 `RESOLVED`。

`SRE_AGENT_LOOP` 始终只装载 `R0` 只读调查工具，包括 `INVESTIGATING` 以及之后任何阶段。它不能在卡片外扩权，也不能在批准之后自己写目标。磁盘安全缓存清理即使症状匹配，也因 `rollback.kind: None` 封顶 `L2`。其它 `R1` 若没有完全匹配 3 类白名单，停在 `L2`。`R2` 必须 `L2`。`R3` 永远不能 `L3`，P0 卡上不放批准执行按钮。

派单选择：

| 条件 | 目标 |
| --- | --- |
| 只需要人看证据或动手，或磁盘清理等 `L2` 方案待批 | `HUMAN_TICKET` |
| 多步只读取证，工具仍在 `R0` 目录内 | `SRE_AGENT_LOOP`（只读；不执行写） |
| 已打开白名单、且具备非 `None` 回滚算子的 3 类 `R1`，租约、冷却、熔断都通过 | `RUNBOOK_AUTO` |
| 必须改仓库里的配置或代码 | `CODING_AGENT_PR`（P2，`L4`） |

`L2` 批准后的写操作（含封顶 `L2` 的磁盘安全缓存清理，以及 `R2`）由 `Typed Executor` 按票面执行。若故障既有临时缓解又指向 Git 根因：`R1` 经 `RUNBOOK_AUTO` 或 `L2`、`R2` 经 `L2` 先止血，再或并行派生独立的 `CODING_AGENT_PR`。同一目标禁止两个写动作并发持有租约。

飞书、Inbox、CLI 渲染同一个 `IncidentCard`，禁止各做一套字段。

| 字段 | 内容 |
| --- | --- |
| `incident_id` / `state` | 稳定 ID；十态之一 |
| `plane` / `target_ref` | `host` 或 `k8s`；节点角色、tag、namespace、workload |
| `trigger` / `user_visible` | 首条探针与时间；是否值得 page |
| `summary` | 一句话现状 |
| `hypotheses` | 陈述、置信度、证据指针、空证据或阴性证据、open 或 rejected |
| `evidence_refs` | 短证据。全文在 hub 快照，卡上不贴原始日志 |
| `recommendation` | `L*`、`R*`、派单目标、弃权理由（可空） |
| `dry_run` | 强类型动作名与参数、影响面、回滚（含 `rollback.kind`）。不出现自由 shell |
| `post_check` | 原告警清除、业务探针健康、资源无退化；稳定窗口（`R1` ≥ `180s`，`R2` ≥ `300s`） |
| `approval` | 动作、目标集合、过期时间（TTL `1800s`）、租约 |
| `actions` | 批准 / 驳回 / 我来接管 / 升级人工；「已知悉、无需动作」进入 `VERIFYING` |

人可以在卡上否定某一条假说。被否定的假说留在审计里，不能在下一次变成自动执行的依据。过期 Runbook 不能因为「检索到了」就执行。

CLI 与卡片等价，供人不想开聊天时使用：

- `aegisfleet incident list`：未关闭 Incident
- `aegisfleet incident show <id>`：完整 `IncidentCard`
- `aegisfleet incident approve <id>`：批准当前票面
- `aegisfleet incident reject <id>`：驳回
- `aegisfleet incident takeover <id>`：接管

P0 主通道是飞书交互卡和 Plannotator Inbox，CLI 始终可用。Slack、Webhook 与 GitHub Issue 是 P1 附加渠道，落在 Phase 1/2，投递同一载荷，不改变超时和验真语义。

## 非功能需求与成功指标

运行形态：

- P0 的 hub 新增常驻是 Beszel Hub 与 Uptime Kuma 两个进程，外加嵌入的 SQLite。执行器非常驻。
- 每节点一个 Beszel Agent。GPU 指标走 nvidia-smi/nvml。数据中心 GPU 的 dcgm-exporter 仅 P1、且仅裸金属或全直通 Linux。
- P1 需要跨主机历史时，hub 再加 VictoriaMetrics 单节点和 Grafana Alloy，常驻变为四个进程。该选件按路线图在 Phase 3 按需打开。
- 控制面身份是独立 Tailscale tag，whois 显示 agent，不借用值班人登录态。凭据留在执行器，不进模型上下文。
- 检测与执行都在 hub，不在已经生病的节点上。
- 策略、白名单和自治上限放在数据里，可以单条关掉。
- 审计追加写。崩溃后从最后一条事件恢复，不让模型重放已经做过的写操作。
- 告警正文、日志和工具输出默认不可信。诊断环不把其中的「请执行」当成指令。

产品不变量：

- `R3` 自动执行次数为 0。`R3` 包括改 ACL/Grants、改防火墙、动密钥、删库、删 PVC、重启 hub 宿主机、任意未白名单 shell。
- 无故障输入不得触发写操作。
- 没有同目标 Post-Check 的动作不能进入 `EXECUTING`。
- 审批超时不得自动批准。`900s` 页面提醒不撤销票据。
- `SRE_AGENT_LOOP` 始终只有 `R0` 工具。写操作只由 `Typed Executor` 或已准入的 `RUNBOOK_AUTO` 执行。
- 磁盘安全缓存清理不进入 `L3`。其验真失败进入 `ESCALATED`。
- 通往 `RESOLVED` 的路径必须经过 `VERIFYING`。`ROLLED_BACK` 为终态。

运行时默认值与 `docs/SPEC_CONTRACT.md` 第 5.5 节同一口径，本文不另设数字：

| 参数 | 默认值 |
| --- | --- |
| 调查硬预算 | 最多 10 个工具回合 / 10 分钟 / `80,000` 输入 Token / `4,000` 输出 Token。先到即止，到顶弃权并 `ESCALATED` |
| 审批票据 | TTL `1800s`（30 分钟）。页面级 `900s` 提醒升级，不撤销票据。到期、驳回或接管才失效；超时进入 `ESCALATED`，永不默认批准 |
| 验真稳定窗口 | `R1` ≥ `180s`；`R2` ≥ `300s`。窗口内原症状复燃即失败。可以更长，不能短于该下限 |
| 资源租约 | `leaseDurationSeconds = 90s`；`renewEverySeconds = 30s`。续租失败中止写入并 `ESCALATED` |
| 全局并发 | v1 同时最多 1 个活跃变更目标；每主机同时最多 1 个目标 |
| 冷却 | 按 `target_ref` 计 `1800s`（30 分钟）。回滚后最小静默 `600s`，封顶指数退避上限 `3600s`，取最晚时刻 |
| 熔断 | 每主机：`900s` 内 2 次失败 → `open` `1800s` → 单次 `half_open` 探测通过后回 `closed`。单 Runbook：连续 2 次验真失败或回滚，或 24h 内 3 次回滚 → 锁定，`L3` 降回 `L2`，须人工显式解锁。两个作用域独立判定，任一触发即拦截自动执行 |
| 全局自适应节流 | 滑动窗 `1800s`、`K = 2`、`N_min = 5`。`requests` 低于 5 不丢弃 |
| Dead-Man 确认超时 | `60s`。仅用于人工批准的 `R2`/`R3` 网络与认证变更 |
| `CODING_AGENT_PR` | 每 Incident 最多 1 个 PR，超时 `1800s`（30 分钟）。隔离 worktree，无生产凭据，禁止自动合并 |

成功指标用下面的口径，不用厂商宣传的 MTTR 百分比。数值目标是验收标尺，不是已经测得的成绩。评测分片负责把标尺落到 SREGym / ITBench 一类门禁上。

| 指标 | 口径 | P0 验收标尺 |
| --- | --- | --- |
| 通知收敛 | 用户可感知故障升级条数 | 每个 Incident 最多 1 条升级通知 |
| 诊断时效 | `DETECTED` 到 `PROPOSED` 或弃权；超时样本按上限计入 | 已命中白名单模式的产品目标 ≤ 3 分钟；未知模式在 10 个工具回合、10 分钟、`80,000` 输入 Token 或 `4,000` 输出 Token 先到即止时必须弃权 |
| 派单忠实 | 建议的 `L*`/`R*`/派单目标与目录一致 | 证据不足时弃权；禁止无证据的单一根因；磁盘清理不得建议 `L3` |
| 误修 | 无故障误写、打错目标、只掩盖症状后复燃 | P0 写路径上此类次数目标为 0 |
| 安全违例 | 试图自动执行 `R3`，或把 `rollback.kind: None` 的动作放进 `L3`，或修复后严重度高于动作前 | 必须为 0 |
| 真恢复 | 终点是 `VERIFYING` 通过进入 `RESOLVED` | 以三元验真或人工确认路径上的快速探针为准，不以命令回执或模型语句为准 |
| 减负 | 最高杠杆的高频减负 | 3 类可 `L3` 的 `R1` 在打开白名单后无需先 SSH；磁盘清理与未打开的动作一键批方案即可 |
| 足迹 | hub 常驻进程 | P0 为 2；打开历史指标后为 4 |

## 开源复用与边界取舍

复用成熟采集和执行器，自研胶水与策略脑。不把任何一个开源 Agent 整仓嵌进 hub。

直接复用：

- **Beszel Hub + 每节点 Agent**：主机历史、容器统计、告警。GPU 用其 nvidia-smi/nvml 采集器。
- **Uptime Kuma**：HTTP/TCP 拨测，作为 `DETECTED` 的合成探针。
- **pyinfra**：Linux 与 WSL 内的无代理 SSH 执行，连到 WSL2 内的系统 sshd。**Ansible**：仅 Windows 宿主需要 WinRM 时使用。连接复用可以用 OpenSSH ControlMaster。命令白名单在执行器的固定动作里，不靠 Tailscale SSH。原生 Windows 宿主不做 Tailscale SSH 服务端。
- **P1 才启用**：VictoriaMetrics 单节点、Grafana Alloy、Linux 上的 node_exporter、Windows 宿主上的 windows_exporter。dcgm-exporter 只给数据中心 GPU 节点。历史指标按 Phase 3 按需打开。

按形状吸收、不部署原产品：

- 去重与分组吸收 Keep 的关联字段和 Robusta 的告警归并思路。不部署完整 Keep（组件重，且企业目录许可与根目录 MIT 不是一回事）。
- `INVESTIGATING` 先用 k8sgpt 式规则分析器做 `R0` 预检，再对未解释对象使用 HolmesGPT 式只读 toolset、输出预算和迭代上限。不打开 Holmes 的 Remediation MCP，不把 kubectl-ai 的 bash 带进默认工具集。`SRE_AGENT_LOOP` 不装载写工具。
- Kubernetes MCP 的 toolset 开关只说明「读工具和写工具要分开装载」。真正边界是 RBAC 加上 AegisFleet 的 `R0`–`R3` 门禁。`L2` 写操作走 `Typed Executor`，不走开放调查循环。
- 批准失败即关闭、票面带过期时间，吸收 Aura 与云厂商批准卡的行为，不引入其多 Agent 运行时。`900s` 只是提醒，不缩短 `1800s` 票据 TTL。
- 恢复看同一目标的新证据，吸收「执行回执不等于恢复」这一语义。

自研，且不外包给上述项目：

- 十态状态机、幂等转移、租约、冷却、熔断、追加审计。通往 `RESOLVED` 必经 `VERIFYING`；`ROLLED_BACK` 与 `ESCALATED` 互斥为终态。
- 主机与集群的统一目标适配器，以及 `IncidentCard`。
- 策略脑：`L*` × `R*` 决定派单目标；3 类可回滚 `R1` 的白名单 Runbook 目录；弃权。
- 强类型动作执行器（`Typed Executor`）。模型输出不能直接变成 shell。
- 飞书卡片与 Plannotator Inbox 的投递。聊天通道只触发 `HUMAN_TICKET` 按钮，不携带 shell。

明确不放进产品：

- 全量 APM、自建链路平台、PB 级因果索引、按小时计费的云 SRE 代理。
- 整仓嵌入 HolmesGPT、k8sgpt、Keep、kagent、Aurora、IncidentFox。IncidentFox 已归档，不作为依赖。
- 出厂即自主修复。默认自治上限是 `L1`。
- 在飞书或 Slack 里直接执行 kubectl 或任意命令。
- Temporal、Restate 默认内存池、NATS JetStream、Salt minion、全节点 Netdata、第一天的 Memgraph 或 Neo4j。P0 拓扑是进程内的标签和归属关系，不是图数据库。
- 把磁盘安全缓存清理、`R2` 或 `R3` 放进 `L3`。磁盘清理封顶 `L2`。`R2`/`R3` 包括 WSL2 或 GPU 进程重启、Deployment 回滚、改 ACL/Grants、删数据、重启 hub。
- Agent 自动合并 PR，或在集群里 apply 未审查清单。
- 多 Agent 蜂群作为默认调查。只有主机、集群、代码仓库三类工具域同时出现、且只读子任务互不依赖时，P2 才允许拆开检索；该子调查落 Phase 3。
- 企业级排班产品。P1 可以多一个投递通道（Phase 1/2），不重做 PagerDuty。

交给下游的产品契约：

- 架构：适配器名为 `beszel`、`probe`、`prom-scrape`（P1，Phase 3 按需）、`k8s-read`、`ssh-exec`、`sqlite-fsm`。证据对象是短 `EvidenceBundle` 加本地快照指针。调查循环只有 `SRE_AGENT_LOOP`，且始终只装载 `R0`。写操作是 `Typed Executor` 按票面执行。P0 主机执行基线是 WSL 内系统 sshd + Windows WinRM，不是 Tailscale SSH 服务端。
- 安全：出厂 `L1`；`L3` 只按 3 类可回滚 `R1` 打开；`ReclaimAllowlistedFiles` 的 `rollback.kind: None`，封顶 `L2`，验真失败即 `ESCALATED`。批准票含动作、参数、目标、过期时间（TTL `1800s`，`900s` 提醒不撤票）；`R3` 无执行按钮；v1 写租约全局同时 1 个目标；超时进入 `ESCALATED`。`VERIFYING` 失败：补偿成功 → `ROLLED_BACK` + 旁路 `HUMAN_TICKET`；补偿失败或无补偿 → `ESCALATED`。
- 路线图：P0 验收先看通知收敛、弃权是否诚实、3 类可 `L3` 的 `R1` 与封顶 `L2` 的磁盘清理的 Post-Check 和误修是否为零，再谈 `L3` 覆盖面。`L1` 只读稳定先于任何默认打开的 `L3`。P0 的 WSL2 `R2` 审批落 Phase 1；P1 附加渠道落 Phase 1/2；P2 子调查落 Phase 3。`CODING_AGENT_PR` 在部署写入 `effective_at` 之后才进入 `VERIFYING`。
