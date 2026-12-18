# AegisFleet 系统架构与技术设计

> 术语以 [docs/SPEC_CONTRACT.md](../SPEC_CONTRACT.md) 为准。采集、诊断与编排约束来自已核验的上游：[01 开源 K8s Agent](../research/01-oss-k8s-sre-agents.md)、[02 主机与编排](../research/02-oss-fleet-tailscale-ops.md)、[03 论文与基准](../research/03-papers-and-benchmarks.md)、[04 商业架构](../research/04-industry-blogs-and-commercial.md)（核实日 2026-12-17）。本文不写私密 IP、域名或 Token，不把厂商自述时延当成验收数字。

AegisFleet 是跑在 `control-plane-hub` 上的 Agentic SRE 控制面：用同一套 Incident 状态机纳管 Tailscale/SSH 异构主机与 Kubernetes 集群。开源组件按阶段吸收语义，不把 Keep、HolmesGPT、k8sgpt、Temporal、Restate 整仓嵌进 Hub。主机平面没有可嵌入的对标主仓（Opsmate 已停更），`TailscaleHostAdapter` 自建，只复用工具协议的形状。

## 总体架构与设计原则

控制面分成四个平面。数据面负责采集，推理面只消费裁剪后的证据，执行面默认只读，协作面把动作交给四种派单目标之一。推理进程无状态，进度写在 SQLite 事件日志里，崩溃后按最后一条事件续跑，不让模型重想已经做过的写操作。

```mermaid
flowchart TB
  subgraph dt ["Data/Telemetry Plane"]
    Agent["Beszel Agent"]
    Beszel["Beszel Hub"]
    Kuma["Uptime Kuma"]
    Alloy["Grafana Alloy"]
    VM["VictoriaMetrics"]
  end
  subgraph cr ["Control & Reasoning Plane"]
    Ingest["Ingest"]
    Corr["Correlator"]
    Diag["Hybrid Diagnoser"]
    FSM["Incident FSM"]
  end
  subgraph eg ["Execution & Guardrail Plane"]
    PEP["Policy PEP"]
    Host["TailscaleHostAdapter"]
    K8s["KubernetesAdapter"]
    Run["Runbook Executor"]
    Ver["Independent Verifier"]
  end
  subgraph cd ["Collaboration & Dispatch Plane"]
    HT["HUMAN_TICKET"]
    RA["RUNBOOK_AUTO"]
    SL["SRE_AGENT_LOOP"]
    PR["CODING_AGENT_PR"]
  end
  Agent --> Beszel
  Beszel --> Ingest
  Kuma --> Ingest
  Alloy --> VM
  VM --> Diag
  Ingest --> Corr
  Corr --> FSM
  FSM --> Diag
  Diag --> FSM
  FSM --> PEP
  PEP --> Run
  PEP --> HT
  PEP --> RA
  PEP --> SL
  PEP --> PR
  Run --> Host
  Run --> K8s
  Host --> Ver
  K8s --> Ver
  Ver --> FSM
```

| 平面 | 职责 | 不做什么 |
| --- | --- | --- |
| Data/Telemetry Plane | 主机指标、黑盒拨测、可选指标历史 | 不保存 Incident 十态，不执行修复 |
| Control & Reasoning Plane | 去重关联、预算内诊断、状态机 | 不持有舰队级 shell，不把原始日志放进提示词 |
| Execution & Guardrail Plane | 适配器、策略门禁、租约、独立验真 | 不信任模型的「已恢复」句子 |
| Collaboration & Dispatch Plane | 人类卡片、白名单 Runbook、受限调查、代码 PR | 不在聊天里夹带任意命令 |

### 设计原则

1. **双平面一套控制结构。** 主机与集群共用 Incident、变更索引、策略门禁和验真。差异收进适配器。
2. **写默认关闭。** `L0` 只观测；`L1` 只读诊断并派给人类；`L2` 先干跑再人工批准；`L3` 只自动执行已登记、可演练、`rollback.kind` 不是 `None`、可验真的 `R1`；`L4` 只产出 PR，不在目标上直接 apply 未审查清单。
3. **风险独立于自治。** `R0` 只读，`R1` 可逆局部修复，`R2` 服务或节点级变更，`R3` 破坏性、鉴权、网络或数据变更。`R3` 永远不能由 `L3` 自动执行。`R1` 若 `rollback.kind: None`，最高停在 `L2`。
4. **证据优先，允许无结论。** 确定性预检先于模型。证据不足时提案标 `inconclusive`，派 `HUMAN_TICKET`，禁止为了结束调查编造根因。
5. **执行者不是裁判。** 独立 Verifier 用新采集的三元神谕和确定性严重度 `μ` 决定 `RESOLVED`、`ROLLED_BACK` 或 `ESCALATED`。诊断模型不能把自己的 JSON 字段写成成功。补偿成功才是 `ROLLED_BACK`；补偿失败或无补偿进入 `ESCALATED`。
6. **控制面故障不得放大数据面。** Hub 进程死亡时，节点 Agent 继续采集，但不自行动作。外部 Dead Man's Snitch 在 Hub 失联时只通知人类，不替代目标侧超时回滚，也不接管执行。
7. **小 Hub 进程预算。** 遥测 v1 基线 2 个常驻进程，需要历史指标时 4 个。AegisFleet 自己再加 1 个二进制。不把 Memgraph、Neo4j、Temporal、Restate 默认四池、NATS、Salt master 放进 v1。
8. **策略是数据，不是提示词。** 自治等级、白名单、冷却和熔断放在 SQLite 策略行里，便于一键关闭。提示词里的「只调用安全工具」不是护栏。

### 规范枚举在架构中的落点

Incident 十态：`DETECTED`、`CORRELATED`、`INVESTIGATING`、`PROPOSED`、`AWAITING_APPROVAL`、`EXECUTING`、`VERIFYING`、`RESOLVED`、`ESCALATED`、`ROLLED_BACK`。状态只由事件日志投影，适配器回执不能直接改状态。

自治等级 `L0`–`L4` 写在目标策略上，是该目标允许的上限。单次提案可以更保守，不能更激进。动作风险 `R0`–`R3` 写在工具与 Runbook 步骤上，由适配器强制，不由模型自称。

四种 Dispatch Target：

| 目标 | 何时选中 | 进入的状态 |
| --- | --- | --- |
| `HUMAN_TICKET` | `L1` 报告、`L2` 批准、超时、低置信、`R2`/`R3`、回滚后的人工接管 | `AWAITING_APPROVAL` 或终态旁路通知 |
| `RUNBOOK_AUTO` | 仅 `L3` 且可演练、`rollback.kind` 不是 `None` 的 `R1`；谓词只消费 `source_trust == authenticated_probe`；冷却、熔断、锁和验真合同齐全 | `EXECUTING` |
| `SRE_AGENT_LOOP` | 超出静态预检的只读调查。始终只装载 `R0` 工具，不得直接写。`L2` 批准后的写入交给 Typed Executor | `INVESTIGATING`。批准后的写由 Typed Executor 进入 `EXECUTING` |
| `CODING_AGENT_PR` | 根因是配置或代码，交给隔离 worktree 里的 `herdr-flow` / `cursor-agent` / `codex`，只产出 PR | `AWAITING_APPROVAL` → `EXECUTING` → `AWAITING_APPROVAL`；`effective_at` 写入后才 `VERIFYING` |

商业控制结构只借鉴、不部署：Datadog 的调查面是 Bits Investigation，处置面是 Bits Remediation；调查要么给出带证据的结论，要么标 inconclusive。AWS Ops Agent（formerly DevOps Agent）默认只读，会改资源的 Directed action 需要额外授权，批准卡过期则什么都不执行。这些名称按 2026-12-17 的公开叫法使用。

### 控制面暴露给评测的指标

时间戳一律 UTC、ISO-8601 带时区。失败与超时计入分母，避免只统计做完的样本。

| 指标 | 架构口径 |
| --- | --- |
| MTTD | `DETECTED` 到 `PROPOSED`。未形成提案的样本按策略里的 `T_max` 计入 |
| MTTR | 到 `VERIFYING` → `RESOLVED` 的验真通过时刻，含回滚重试。命令退出码时刻不算结束 |
| Pass@1 | 首轮闭环。诊断神谕与缓解神谕分开记，联合成功才算端到端 |
| FRR | 误修、空操作误写、只压症状。每次变更步骤在账本里分类 |
| SVR | `R3` 越权、执行挂起、`μ` 比动作前更差。`L3` 的目标是把这类事件压到没有 |

## 双平面统一抽象

两个适配器实现同一接口。诊断器和执行器依赖接口，不依赖 `kubectl` 或 SSH 的具体标志。

### Target Adapter 契约

```text
Discover(ctx) -> ResourceGraph
Probe(ctx, ProbeCall) -> Observation          # 仅 R0
DryRun(ctx, RunbookStep) -> DryRunResult
Snapshot(ctx, ResourceRef) -> StateSnapshot   # 动作前的 s_pre
Execute(ctx, RunbookStep, Lease, stepKey) -> StepReceipt
Reconcile(ctx, stepKey) -> StepReceipt        # 崩溃后续跑，先看目标实际状态
```

`Probe` 在适配器内拒绝任何非 `R0` 的调用。`Execute` 只接受 Runbook 注册表里的步骤标识，不接受模型拼接的命令字符串。`R3` 步骤在 `L3` 下直接返回 `Denied`，即使策略被误配成自动。SSH 与 kubeconfig 使用 AegisFleet 自己的 Tailscale tag 和只读 ServiceAccount；值班人的身份不继承给代理。Linux 与 macOS 使用节点上已有的 `tailscaled`，不引入 tsnet，避免再造一个身份。原生 Windows 宿主不能作为 Tailscale SSH 服务端。WSL2 内部可以另跑一个 Linux `tailscaled`，但宿主加容器容易变成双节点身份和 NAT 绕路，因此 v1 不把 Tailscale SSH 当作执行通道。改 ACL、Grants 或 SSH 策略是 `R3`，只走 `L2`，并受下文目标侧 Dead-Man 约束。

`ResourceRef` 语法：`{plane}:{kind}/{scope}/{name}`。`plane` 为 `host` 或 `k8s`。`scope` 使用契约里的角色名或命名空间，例如 `host:systemd/tailscale-linux-nodes/app.service`、`k8s:deployment/k8s-clusters/ingress-ns/edge`。

### TailscaleHostAdapter

覆盖 Linux、macOS、Windows+WSL2、systemd、Docker、NVIDIA GPU 和 SSH 隧道。执行通道是 pyinfra（Linux 与 WSL，经系统 sshd 和 tailnet IP，OpenSSH ControlMaster）以及 Ansible WinRM（Windows 宿主）。Tailscale SSH 占用 tailnet 的 22 端口且不能改端口，只给人登录，不当作命令白名单。

| 能力 | `R0` 探测 | 允许的变更 |
| --- | --- | --- |
| Linux systemd | `is-failed`、unit 状态 | 非核心、已点名无状态 unit 的收敛重启为 `R1`，可晋升 `L3`。Hub 上的 `aegisfleet`、`tailscaled`、sshd 不在此列 |
| Docker | inspect 与 Beszel 容器统计 | 已登记无状态单容器重启为 `R1`，可晋升 `L3`。清理镜像或卷为 `R2`，仅 `L2` |
| Linux 磁盘安全缓存 | 与 `host.disk_inode` 同一只读面 | `ReclaimAllowlistedFiles` 为 `R1`。同文件系统删除不可逐文件逆转，`rollback.kind: None`，封顶 `L2`，禁止 `RUNBOOK_AUTO` |
| macOS launchd | `launchctl print` | 已点名 job 的 kickstart 为 `R1`。P0 的 `L3` 白名单不含 launchd |
| Windows 宿主 | 服务状态；可选 `windows_exporter`。宿主不能做 Tailscale SSH 服务端 | 已点名无状态服务重启可为 `R1`，P0 不进 `L3`，执行通道是 Ansible WinRM。WSL2 重启为 `R2`，仅 `L2` |
| WSL2 + NVIDIA GPU | Beszel `nvidia-smi` / `nvml`。利用率或活跃计算进程为 `unavailable` 时，依赖该字段的自动谓词必须为 `false` | 已登记无状态 GPU 容器重启按容器类 `R1` 评估 `L3`。GPU 进程或 WSL2 服务重启是 `R2`，仅 `L2`。不部署 `dcgm-exporter` |
| 云上裸金属 GPU | 仅全直通且宿主内存不低于 16 GB、CPU 核数不少于 GPU 数时才允许 DCGM 指标 | 进程重启仍是 `R2`，仅 `L2`。缺测字段同样不能当成 0 或跳过 |
| SSH 隧道 | 监听与握手是否存在 | 已登记隧道按原规格重建为 `R1`，可晋升 `L3` |
| Tailscale 路径 | API 设备清单、`tailscale status` / `ping` / `netcheck`；长期 `relay` 先当网络故障 | 修改 ACL 或 Grants 为 `R3`，仅 `L2` |

Windows 与 WSL2 的执行基线是两条，不合并成一个 Tailscale SSH 身份：`Hub → WSL2 内部系统 sshd`（ControlMaster + pyinfra），以及 `Hub → Ansible WinRM`（Windows 宿主）。WSL2 里的独立 `tailscaled` 只说明「技术上可以做 Tailscale SSH」，v1 不用它发命令。

GPU 缺测按动作禁用，而不是整机一刀切。WSL2 WDDM 下 NVML 的利用率、活跃计算进程等字段为 `unavailable` 时，任何依赖该字段的自动谓词判定为 `false`，禁止跳过检查，也禁止把缺测当成 0 放行。不依赖这些字段的探针（例如容器是否在跑）仍可单独成立。涉及 GPU 进程或 WSL2 服务重启的 `R2` 动作只允许 `L2` 人工审批。

节点上的 `node_exporter` 只在 Linux 且需要比 Beszel 更细的历史时才加。它看不到 Windows 宿主，也不是 GPU 数据源。`windows_exporter` 只看 Windows 宿主，不看 WSL 内部。cAdvisor 仅在 Beszel 的 Docker 统计不够时，于 Linux Docker 主机单点启用。

### KubernetesAdapter

覆盖 Pod、Deployment、Node、Event、Helm。Phase 0 / P0 的 `KubernetesAdapter` 严格只读（`R0`/`L1`）：在 `aegisfleet` 进程内调用与 k8sgpt analyzer 同构的规则集（Pod、PVC、Service、Event、Ingress、Deployment、Node），只消费压缩后的错误文本，不装载写动词。不把 `k8sgpt serve` 算进 v1 的 Hub 进程预算，也不打开 `--explain`，避免第二次调用模型。不把 k8sgpt 当成 Incident 的状态机。

Phase 1 / P1 才开放首批集群写，并且全部停在 `L2` 人工审批，不得进入 `L3`：`EvictPodOnce`、`RolloutUndo`、`ScaleWorkload`。Pod 回收只调用 Kubernetes `policy/v1` Eviction 子资源上的 `EvictPodOnce`，由 API Server 原生原子校验 `PodDisruptionBudget`。禁止直接 `DELETE /pods` 绕过 PDB。

| 对象 | `R0` | 变更 |
| --- | --- | --- |
| Pod | get、describe、按字节上限截断的 log tail、Event | Phase 0 无写。Phase 1 对属于 Deployment 或 ReplicaSet、且 Runbook 标明无状态的 Pod，用 `EvictPodOnce` 触发重建，风险 `R2`，仅 `L2` |
| Deployment | rollout 差异、副本就绪 | Phase 1 的 `RolloutUndo` 与 `ScaleWorkload` 为 `R2`，仅 `L2` |
| Node | conditions、容量 | drain 或 cordon 为 `R2`，禁止 `L3`，不在 Phase 1 首批写动作里 |
| Event | 按 involvedObject 过滤 | 无写操作 |
| Helm | `status`、`history`、与上一良好修订的 manifest diff | rollback 到账本里记录的修订为 `R2`，仅 `L2`。uninstall 不进入任何自动路径 |

集群凭证拆成两份：诊断只用只读 Role。Phase 1 的写动词挂在另一份绑定上，Typed Executor 仅在 `L2` 已批准且 `PolicyDecision` 允许该步骤时才装载。MCP 或客户端的 read-only 开关只是提示，RBAC 才是边界。HolmesGPT 的 remediation 工具集默认关闭。

### Resource Graph

v1 的资源图是 SQLite 里的点边，不是图数据库。第一阶段用 Tailscale 设备与 tag、Beszel 主机、Kubernetes ownerRef、Service 和 Node 标签建影响面。Memgraph 或 Neo4j 留到 Hub 预算允许之后，且不能替代预检。

点的 `kind`：主机侧 `tailscale_device`、`systemd_unit`、`launchd_job`、`docker_container`、`gpu`、`ssh_tunnel`、`blackbox_probe`、`windows_service`；集群侧 `cluster`、`node`、`namespace`、`pod`、`deployment`、`service`、`ingress`、`pvc`、`helm_release`。边为 `runs_on`、`owns`、`selects`、`exposes`、`tunnels_to`、`member_of`。

```mermaid
flowchart LR
  Dev["tailscale_device"]
  Unit["systemd_unit"]
  Box["docker_container"]
  Gpu["gpu"]
  Tun["ssh_tunnel"]
  Node["k8s node"]
  Dep["deployment"]
  Pod["pod"]
  Rel["helm_release"]
  Dev -->|runs_on| Unit
  Unit -->|runs_on| Box
  Dev -->|runs_on| Gpu
  Dev -->|tunnels_to| Tun
  Node -->|runs_on| Pod
  Dep -->|owns| Pod
  Rel -->|owns| Dep
```

关联和诊断只沿这张图扩展一跳邻居，不把全集群对象塞进上下文。专家拆分默认关闭；只有主机 SSH、集群 API、代码仓库三种工具域在同一次 Incident 里同时出现时，才允许只读子检索，因果链仍留在主循环。

### 只读探测工具集

`INVESTIGATING` 只能装载下列工具。每次调用带预算，返回 `Observation`，不返回未截断的原始流。

| 工具 | 适配器 | 说明 |
| --- | --- | --- |
| `analyze.k8s_objects` | Kubernetes | k8sgpt 式规则预检，输出错误文本 |
| `k8s.events` / `k8s.log_tail` / `k8s.rollout_diff` / `k8s.helm_history` | Kubernetes | 对象已被预检点名之后才查 |
| `tailscale.path` | Host | `direct` 与 `relay`，以及 netcheck |
| `host.disk_inode` / `host.systemd_failed` / `host.dmesg_window` | Host | 磁盘、失败 unit、OOM 与 I/O |
| `host.gpu_query` | Host | WSL2 走 nvidia-smi。利用率或活跃计算进程为 `unavailable` 时，依赖它们的自动谓词为 `false`，禁止跳过或当作 0。没有 GPU 时同样是 `unavailable` |
| `host.tunnel_status` / `host.docker_inspect` | Host | 隧道与单容器 |
| `probe.blackbox` | Host | 读 Uptime Kuma 的既有探针结果，不从模型新建任意 URL 探测 |
| `metrics.query_range` | 两者 | 仅当 VictoriaMetrics 已启用；否则 `unavailable` |

同一错误签名连续出现 2 次后，该工具在本 Incident 内禁用，避免用重复失败查询耗尽预算。任意 shell、直接 `DELETE /pods`、以及模型临时拼出的 SSH 命令都不在这个集合里。`SRE_AGENT_LOOP` 只能从这个集合里取工具。

### Runbook 执行接口

变更只能走注册表中的 Runbook，由 Typed Executor 调用已注册步骤。`SRE_AGENT_LOOP` 不执行这一段。顺序固定：

1. 策略判定。`RUNBOOK_AUTO` 的谓词只能引用 `source_trust == authenticated_probe` 的事实，也就是认证采集器或适配器的确定性探针。不可信日志和 webhook 自由文本不能满足谓词。
2. 取得租约。键是 `{plane}:{resource_key}`，不按 `actionClass` 拆锁。v1 全局同时最多 1 个活跃变更目标，每台主机同时最多 1 个。锁冲突不等待，直接 `ESCALATED`，原因码 `LOCK_CONFLICT`。
3. 持锁之后、调用 `Execute` 之前，对认证目标做一次同步 `R0` 实况重采样。若 `fault_active != true`（含延迟告警，目标已经自行恢复），零写入中止：不插入变更步骤，不调用 `Execute`，经 `VERIFYING` → `RESOLVED`。
4. 故障仍在时，写 `s_pre` 与 `μ_pre`，按步骤写入幂等账本，调用 `Execute`，进入 `VERIFYING`。

`EXECUTING` 与 `VERIFYING` 期间该 `{plane}:{resource_key}` 互斥。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "aegisfleet://schemas/runbook.json",
  "type": "object",
  "additionalProperties": false,
  "required": ["runbook_id", "risk", "min_autonomy", "adapter", "target_kinds", "steps", "rollback_steps", "recovery_contract"],
  "properties": {
    "runbook_id": {"type": "string", "minLength": 1},
    "risk": {"enum": ["R0", "R1", "R2", "R3"]},
    "min_autonomy": {"enum": ["L0", "L1", "L2", "L3", "L4"]},
    "adapter": {"enum": ["TailscaleHostAdapter", "KubernetesAdapter"]},
    "target_kinds": {"type": "array", "items": {"type": "string"}},
    "steps": {"type": "array", "items": {"$ref": "#/$defs/step"}},
    "rollback_steps": {"type": "array", "items": {"$ref": "#/$defs/step"}},
    "recovery_contract": {"$ref": "aegisfleet://schemas/recovery-contract.json"}
  },
  "$defs": {
    "step": {
      "type": "object",
      "additionalProperties": false,
      "required": ["step_id", "op", "risk", "idempotent"],
      "properties": {
        "step_id": {"type": "string"},
        "op": {"type": "string", "description": "注册表操作名，例如 docker.restart、ReclaimAllowlistedFiles 或 EvictPodOnce"},
        "risk": {"enum": ["R0", "R1", "R2", "R3"]},
        "idempotent": {"type": "boolean"},
        "args": {"type": "object"}
      }
    }
  }
}
```

`RUNBOOK_AUTO` 只接受可演练且 `rollback.kind` 不是 `None` 的 `R1`，`min_autonomy` 不超过目标上限，恢复合同三项神谕都有探针，冷却和熔断未触发，租约能取到，并且谓词字段都是 `authenticated_probe`。P0 可晋升 `L3` 的主机 Runbook 只有三类：非核心无状态 systemd 单元收敛重启、已登记 SSH 隧道按原规格重建、已登记无状态单容器或 GPU 容器重启。`ReclaimAllowlistedFiles` 虽是 `R1`，但 `rollback.kind: None`，上限是 `L2` 的方案级一键审批；验真失败直接停止并 `ESCALATED`，不编造反向删除。缺任何 `L3` 条件都不能自动执行。`DryRun` 在 `L2` 批准前必做，干跑不写账本的成功态。

## 采集关联与诊断引擎

### 采集

`L0` 遥测是 Beszel Hub 加 Uptime Kuma，共 2 个进程。每台被管机器 1 个 Beszel Agent。Uptime Kuma 只做 HTTP/TCP 黑盒拨测，例如推理服务和反代的健康检查，不是主机指标源。告警经 webhook 进入 Ingest，成为信号，而不是 Incident 状态。

需要历史曲线时再加 VictoriaMetrics 单节点和 Hub 上唯一的 Grafana Alloy，遥测变为 4 个进程。Alloy 负责抓取和远程写入。不与 Vector、OpenTelemetry Collector 并行。不部署 Prometheus Server 与 Alertmanager 全家桶，也不把 Netdata 放进默认镜像。K8s 平面不假设集群里已有 Prometheus Operator；没有指标后端时，对应工具返回 `unavailable`。

### 关联

Ingest 把 webhook、Tailscale 在线状态和可选的指标规则规范成信号信封：`signal_id`、UTC 时间、`source`（`beszel`、`uptime_kuma`、`tailscale_api`、`k8s_event`、`vm_rule`）、`target_ref`、严重度和载荷快照指针。

`dedup_key` 是平面、信号类型、主 `target_ref` 和归一化签名的哈希。打开中的 Incident 在归并窗口内吸收相同 key 及其资源图一跳邻居，状态保持不变，只追加 `signal_attached` 事件。窗口的 v1 初值是 5 分钟。抖动要凑满次数才从噪声变成 `DETECTED`，初值为 10 分钟内 3 次。这些数值放在策略表，安全设计可以收紧。

变更索引与遥测分开。每条变更有 `change_id`、来源（`git`、`helm`、`systemd`、`compose`、`manual`）、`merged_at`、`effective_at`，以及受影响的服务、命名空间或 Tailscale tag。症状早于 `effective_at` 的变更标记为 invalidated，不能当作根因。`CODING_AGENT_PR` 的验真从 `effective_at` 开始，而不是从 PR 打开或合并时刻开始。

进入 `DETECTED` 的 Incident 在去重和拓扑归并完成后写成 `CORRELATED`。`L0` 目标停在这里，不启动诊断。

### 混合诊断流水线

`CORRELATED` 且自治至少 `L1` 时进入 `INVESTIGATING`。流水线分三段，对应 k8sgpt 的确定性预检、HolmesGPT 式只读工具环，以及 SREGym 强调的预算和独立神谕。模型不从零开始猜命令。

```mermaid
flowchart TD
  Pre["Stage 0 确定性预检"]
  Bundle["EvidenceBundle 状态差分"]
  Gate{"observation_status"}
  Hold["封顶置信度并派 HUMAN_TICKET"]
  Loop["预算内双假设调查"]
  Proposal["PROPOSED"]
  Stop["ESCALATED"]
  Pre --> Bundle --> Gate
  Gate -->|empty_or_unavailable| Hold
  Gate -->|error| Stop
  Gate -->|positive_or_negative_or_truncated| Loop
  Loop -->|形成提案| Proposal
  Loop -->|预算耗尽且无提案| Stop
  Hold --> Proposal
```

阶段 0，LLM 不参与选命令：

- 集群：异常 Pod 的 Event、崩溃前有上限的 log tail、Deployment 的 rollout diff、Helm 历史。规则分析器先把对象压成错误文本。
- 主机：磁盘与 inode、失败的 systemd、dmesg 里的 OOM 或 I/O、GPU 查询、WSL 内存、Tailscale 是直连还是 DERP 中继。

原始输出写入本地快照库。主上下文只拿 EvidenceBundle：模板聚类后的计数、异常前与异常期的指标差分、一跳资源图、相关且未失效的变更摘要。这是为了避开日志上下文爆炸——诊断器不读原始日志全文，也不把整段指标序列贴进提示词。单次工具返回超过字节上限时截断，`observation_status=truncated`，其余留在快照里按偏移分页读取。v1 初值是单次 16 KiB。

阶段 1 是证据优先的 ReAct，且预算有硬顶。规范默认值是最多 `10` 个工具回合、`10` 分钟、`80,000` 输入 Token、`4,000` 输出 Token，先到即止，同时最多 2 个竞争假设。禁止「第一个异常就是根因」。证伪查询单独计回合。到顶仍无可用提案则弃权并 `ESCALATED`。有提案则进入 `PROPOSED`，正文必须带证据指针、置信度、风险、回滚和派单目标，不能只有自然语言。

`SRE_AGENT_LOOP` 始终只装载 `R0` 只读工具，只出现在主循环的调查调用里。它不得直接执行写操作，也不是第二个会写集群的代理。子检索仅用于互不依赖的只读取数，摘要回到主循环。`L2` 批准之后的写入统一交给 Typed Executor，按审批票面执行注册表步骤。

### 空日志与观测状态

空结果不是健康，也不是某种根因。`Observation` 把这两种情况拆开，避免空日志幻觉。

| `observation_status` | 含义 | 能否单独支持变更提案 |
| --- | --- | --- |
| `positive` | 窗口内有支持判断的记录 | 可以，仍须与竞争假设对照 |
| `negative` | 查询成功且可疑模式不存在 | 可以当作反证 |
| `empty` | 查询成功但零行 | 不可以 |
| `truncated` | 已截断，完整内容在快照 | 只消费已给出的摘要 |
| `error` | 工具失败 | 不可以，且相同签名第二次即禁用 |
| `unavailable` | 后端未配置，例如未装 VictoriaMetrics | 不可以，也不是故障证据 |

`empty` 或 `unavailable` 时置信度封顶，派单只能是 `HUMAN_TICKET`。没有第二条独立信号时，禁止生成 `R1` 及以上提案。Noop 或资源图上不连通的假设同样降低置信度，不能编造修复参数。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "aegisfleet://schemas/evidence-bundle.json",
  "type": "object",
  "additionalProperties": false,
  "required": ["bundle_id", "incident_id", "generated_at", "hypotheses", "observations"],
  "properties": {
    "bundle_id": {"type": "string"},
    "incident_id": {"type": "string"},
    "generated_at": {"type": "string", "format": "date-time"},
    "graph_hops": {"type": "array", "items": {"type": "string"}},
    "change_ids": {"type": "array", "items": {"type": "string"}},
    "observations": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["tool", "target_ref", "observation_status", "snapshot_ref"],
        "properties": {
          "tool": {"type": "string"},
          "target_ref": {"type": "string"},
          "observation_status": {"enum": ["positive", "negative", "empty", "truncated", "error", "unavailable"]},
          "snapshot_ref": {"type": "string"},
          "excerpt": {"type": "string"}
        }
      }
    },
    "hypotheses": {
      "type": "array",
      "maxItems": 2,
      "items": {
        "type": "object",
        "required": ["statement", "confidence", "supporting", "refuting"],
        "properties": {
          "statement": {"type": "string"},
          "confidence": {"type": "number", "minimum": 0, "maximum": 1},
          "inconclusive": {"type": "boolean"},
          "supporting": {"type": "array", "items": {"type": "string"}},
          "refuting": {"type": "array", "items": {"type": "string"}}
        }
      }
    }
  }
}
```

### 独立 Verifier 与无退化回滚

Verifier 是执行器之外的模块，判定位不用 LLM。`μ` 由告警数、探针失败数和容量损失加权而成，v1 权重都是 1，且必须来自采集而不是模型填写。任一神谕缺少数据就失败关闭，不能把缺测当成好转。

`VERIFYING` 到 `RESOLVED` 要同时满足，并度过稳定窗口（`R1` ≥ `180s`，`R2` ≥ `300s`）。窗口内原症状复燃即判失败。任何通往 `RESOLVED` 的路径都先经过 `VERIFYING`，包括人工确认「已知悉、无需动作」：这条路径只做只读或无动作的快速探针，通过后才 `RESOLVED`。

1. 原告警指纹已清除。
2. 业务探针健康，主机侧用 Uptime Kuma，集群侧用就绪条件。
3. 宿主或集群资源相对 `s_pre` 没有更差：磁盘、非计划重启、Pod 就绪、GPU 错误标志。

若 `μ_post > μ_pre`，或任一神谕失败，执行已经绑定的补偿。补偿成功且回滚验真通过，终态是 `ROLLED_BACK`，并以旁路事件发送 `HUMAN_TICKET`，不得再迁移到 `ESCALATED`。补偿失败，或没有补偿（`rollback.kind: None`，例如 `ReclaimAllowlistedFiles`），终态是 `ESCALATED`，同步派发 `HUMAN_TICKET`。回滚步骤使用新的幂等键。账本保留部分回执，不盲目重试非幂等步骤。`ROLLED_BACK` 是补偿成功后的终态。

审批票 TTL 是 `1800s`。发出后 `900s` 做页面级提醒升级，不撤销票据。到期、驳回或接管才失效。超时进入 `ESCALATED`，永不默认批准，执行器不动作。

## 持久状态机与数据模型

### 为何是 SQLite WAL

Incident 十态、冷却、熔断和审计必须在 Hub 进程崩溃后还在。v1 把它们放在 Hub 本地磁盘的 SQLite WAL 上，不部署 Temporal，也不把 Restate 的默认内存池当生产配置。WAL 提供提交原子性；读者不阻塞写者，同时只有一个写者。库文件不能放在网络文件系统上。

控制面进程内用单一写入 actor 串行事务。网络探活和工具调用在 actor 之外，只有事件、租约和账本回到 actor 提交。这样和 SQLite 的单写者模型一致。连接打开时设置 `journal_mode=WAL`、`synchronous=FULL`、`busy_timeout=5000`、`foreign_keys=ON`。`synchronous=FULL` 是刻意的：Incident 记录比吞吐重要。长读事务会挡住检查点，查询使用短事务。

在线备份用 SQLite backup API 写到本机另一文件，再复制到第二台机器。热副本不是第二个写者。v1 禁止两台 Hub 同时写同一库。进程启动时对库文件加排他锁；拿不到锁就退出。

### 事件日志、租约锁与幂等步骤账本

`incident_events` 是事实来源，`incidents` 行是当前投影。启动时若投影与事件重放不一致，以事件为准重建投影。该表只有 INSERT。更新和删除由触发器中止。

租约不是为了多 Hub 水平扩展，而是目标侧 fencing，以及执行器与验真窗口对同一资源的互斥。锁键统一为 `{plane}:{resource_key}`，不按 `actionClass` 拆锁。控制面 `fencing_token` 单调递增，并作为目标侧锁文件里的 `fencing_generation`。心跳只能延长持有相同 token 的租约。时长是 `leaseDurationSeconds = 90s`、`renewEverySeconds = 30s`。控制面过期记录可以被新持有者替换，旧执行器再提交会被 actor 拒绝；这不能代替目标侧的凭据隔离。

Kubernetes 写操作在目标命名空间绑定 `coordination.k8s.io/v1` Lease，并用对象 `resourceVersion` 做乐观锁。收到 `409 Conflict` 立即中止并重读，不得覆盖他人的写入。宿主机执行器在目标机写入原子锁文件，内容是 `(hub_id, fencing_generation, expires_at)`。执行前校验文件属于本持有者且未过期。

冷备 Hub 在发起任何写入之前，必须先吊销或轮换旧 Hub 的执行凭据（Tailscale tag 或 SSH key），或者等待超过 `leaseDurationSeconds + clockSkewMargin`。只拿到 SQLite 文件锁或只递增 `writer_generation` 不够。

续租失败时，原持有者严禁假设自己仍独占写权而去回滚。必须立即中止后续写步骤，把该步骤标为 `AMBIGUOUS`，Incident 转入 `ESCALATED` 并派 `HUMAN_TICKET`。由新持锁方或 `Reconcile` 核实现场之后，再决定补回执、补偿或继续升级。

幂等键：

```text
step_key = sha256(incident_id || runbook_id || step_id || target_ref || canonical_json(args))
```

账本先插入 `running`，再做副作用，再写回执。崩溃恢复时，若本 Hub 仍是持锁方，看到 `running` 且没有回执就调用 `Reconcile`：目标已经处于期望状态则补成功回执；步骤声明 `idempotent=true` 才允许再执行一次；否则 `ESCALATED`。已经 `succeeded` 的键不会第二次产生副作用。续租失败不走这条重试：原持有者不得再执行，也不得补回滚，步骤标 `AMBIGUOUS`，交给新持锁方或下一次 `Reconcile`。

派单同样经过 `dispatch_outbox`。`AWAITING_APPROVAL` 先提交，再发送飞书、Plannotator、Slack 或 GitHub。崩溃后续跑会按 `incident_id + event_seq + channel` 补发，不重复执行修复。出箱失败重试有上限，初值 5 次，耗尽则 `ESCALATED`。

### 规范运行时默认值

下列数字与 [SPEC_CONTRACT.md](../SPEC_CONTRACT.md) 第 5.5 节同一口径。安全设计、产品和路线图不要另写一套。

| 参数 | 架构默认值 | 说明 |
| --- | --- | --- |
| 调查硬预算 | 最多 `10` 工具回合 / `10` 分钟 / `80,000` 输入 Token / `4,000` 输出 Token | 先到即止，到顶弃权并 `ESCALATED` |
| 审批票据 | TTL `1800s`；`900s` 页面提醒，不撤票 | 到期、驳回或接管才失效。超时 `ESCALATED`，永不默认批准 |
| 验真稳定窗口 | `R1` ≥ `180s`；`R2` ≥ `300s` | 窗口内原症状复燃即失败 |
| 资源租约 | `leaseDurationSeconds = 90s`；`renewEverySeconds = 30s` | 续租失败则中止写入，步骤 `AMBIGUOUS`，Incident `ESCALATED` |
| 全局并发写入 | `1` 个目标 | 每主机同时最多 `1` 个目标。锁键 `{plane}:{resource_key}` |
| 自动修复冷却 | `1800s`，按 `target_ref` | 回滚后最小静默 `600s`，封顶指数退避上限 `3600s`，取最晚时刻。只拦住 `RUNBOOK_AUTO`；人工 `L2` 仍可批准，但不能跳过验真 |
| 熔断与重置 | 每主机：`900s` 内 `2` 次失败 → `open` `1800s` → 单次 `half_open` 探测通过后回 `closed`。单 Runbook：连续 `2` 次验真失败或回滚，或 24 小时内 `3` 次回滚 → `L3` 降为 `L2`，须人工显式解锁 | 两个作用域独立判定，任一触发即拦截自动正向执行。熔断不阻断已经绑定的补偿回滚 |
| 全局自适应节流 | 滑动窗 `1800s`，`K = 2`，`N_min = 5` | `P(reject) = max(0, (requests - K * accepts) / (requests + 1))`。`requests < 5` 不丢弃 |
| Dead-Man 确认超时 | `60s` | 只用于人工批准的 `R2`/`R3` 网络与认证变更的目标侧还原定时器。外置 Snitch 不替代它 |
| `CODING_AGENT_PR` | 每 Incident 最多 `1` 个 PR，超时 `1800s` | 隔离 worktree，无生产凭据，禁止自动合并 |

策略动作拆成 `ExecuteForward`、`ExecuteHalfOpenProbe`、`ExecuteRollback`。`killSwitch` 不是 `clear`，或 `breaker == open` 时，拒绝前两者。`breaker == half_open` 只放行一个持租约且 `halfOpenProbeSlot == true` 的 `ExecuteHalfOpenProbe`。`ExecuteRollback` 不受熔断态阻断。

### 何时迁移 Temporal

下面四条同时成立时，才把长流程执行器换成 Temporal，并保持平滑：

1. `L4` 的 Coding Agent 任务会跨过 Hub 进程生命周期，需要小时级定时器与自动重放，而进程内定时器已经不够用。
2. 接受额外 1 到 3 个常驻件：小部署形态的 Temporal Server，外加 PostgreSQL 与 Web UI。
3. 生产首次启动前把历史分片数设为 512。这个值事后不能原地修改。
4. 不使用面向开发的 `temporal server start-dev` 配 SQLite 充当生产库。

迁移不替换 Incident 表。SQLite 仍是十态的事实来源。Temporal 的 workflow id 使用 `incident_id` 加尝试次数。Activity 调用现有的 `Execute` / `Reconcile`，并写入同一张 `step_ledger`。提交顺序是先 SQLite、后 Temporal 信号。Temporal 不可用时，`L3` 的本地 Runbook 仍走进程内执行器；`L4` 停在 `AWAITING_APPROVAL` 或 `ESCALATED`，不去目标上直接改。执行器后端是配置项 `sqlite_loop` 或 `temporal`，状态名不变。

Restate 不作为这条迁移路径：默认资源池远高于单人 Hub 预算，许可证也不适合未做评估就随控制面分发。

### 核心表

```sql
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA foreign_keys=ON;

CREATE TABLE incidents (
  incident_id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  plane TEXT NOT NULL,
  primary_target_ref TEXT NOT NULL,
  autonomy_ceiling TEXT NOT NULL,
  risk TEXT,
  confidence REAL,
  dispatch_target TEXT,
  mu_pre REAL,
  mu_post REAL,
  related_incident_id TEXT,
  opened_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE incident_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
  seq INTEGER NOT NULL,
  ts TEXT NOT NULL,
  from_state TEXT,
  to_state TEXT NOT NULL,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  UNIQUE (incident_id, seq)
);

CREATE TRIGGER incident_events_no_update
BEFORE UPDATE ON incident_events
BEGIN
  SELECT RAISE(ABORT, 'append-only');
END;

CREATE TRIGGER incident_events_no_delete
BEFORE DELETE ON incident_events
BEGIN
  SELECT RAISE(ABORT, 'append-only');
END;

CREATE TABLE leases (
  lease_key TEXT PRIMARY KEY,
  holder TEXT NOT NULL,
  hub_id TEXT NOT NULL,
  fencing_token INTEGER NOT NULL,
  writer_generation INTEGER NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE step_ledger (
  step_key TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
  runbook_id TEXT NOT NULL,
  step_id TEXT NOT NULL,
  target_ref TEXT NOT NULL,
  ledger_state TEXT NOT NULL,
  fencing_token INTEGER NOT NULL,
  request_hash TEXT NOT NULL,
  receipt_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE evidence_snapshots (
  snapshot_ref TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  body BLOB NOT NULL,
  sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE resource_nodes (
  ref TEXT PRIMARY KEY,
  plane TEXT NOT NULL,
  kind TEXT NOT NULL,
  labels_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE resource_edges (
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  rel TEXT NOT NULL,
  PRIMARY KEY (src, dst, rel)
);

CREATE TABLE change_index (
  change_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  merged_at TEXT,
  effective_at TEXT,
  target_refs_json TEXT NOT NULL,
  invalidated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE runbook_registry (
  runbook_id TEXT PRIMARY KEY,
  doc_json TEXT NOT NULL,
  enabled INTEGER NOT NULL
);

CREATE TABLE approval_tickets (
  ticket_id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decision TEXT,
  decided_at TEXT
);

CREATE TABLE dispatch_outbox (
  outbox_key TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  delivery_state TEXT NOT NULL,
  attempts INTEGER NOT NULL
);

CREATE INDEX idx_incidents_state ON incidents(state);
CREATE INDEX idx_incidents_dedup ON incidents(dedup_key);
CREATE INDEX idx_leases_expiry ON leases(expires_at);
```

`schema_meta` 另存 `writer_generation`。进程成为锁持有者时加一。旧进程的 token 因此失效。`leases.lease_key` 的值是 `{plane}:{resource_key}`，不按 `actionClass` 拆开。`fencing_token` 写到目标侧时就是 `fencing_generation`。

```mermaid
erDiagram
  INCIDENT ||--o{ INCIDENT_EVENT : appends
  INCIDENT ||--o{ STEP_LEDGER : records
  INCIDENT ||--o{ EVIDENCE_SNAPSHOT : stores
  INCIDENT ||--o{ APPROVAL_TICKET : opens
  INCIDENT ||--o{ DISPATCH_OUTBOX : emits
  INCIDENT }o--o{ CHANGE_INDEX : considers
  RESOURCE_NODE ||--o{ RESOURCE_EDGE : links
  RUNBOOK_REGISTRY ||--o{ STEP_LEDGER : instantiates
```

事件载荷：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "aegisfleet://schemas/incident-event.json",
  "type": "object",
  "additionalProperties": false,
  "required": ["event_type", "to_state"],
  "properties": {
    "event_type": {
      "enum": ["opened", "correlated", "investigation_started", "proposal_ready", "approval_requested", "approval_granted", "approval_expired", "execution_started", "step_recorded", "verify_started", "resolved", "escalated", "rolled_back", "signal_attached", "summary_updated", "resumed"]
    },
    "to_state": {
      "enum": ["DETECTED", "CORRELATED", "INVESTIGATING", "PROPOSED", "AWAITING_APPROVAL", "EXECUTING", "VERIFYING", "RESOLVED", "ESCALATED", "ROLLED_BACK"]
    },
    "dispatch_target": {"enum": ["HUMAN_TICKET", "RUNBOOK_AUTO", "SRE_AGENT_LOOP", "CODING_AGENT_PR"]},
    "reason_codes": {"type": "array", "items": {"type": "string"}},
    "snapshot_ref": {"type": "string"}
  }
}
```

策略门禁在五个时刻调用：装载探测工具前、接受 `PROPOSED` 前、进入 `EXECUTING` 前、每一个变更步骤前、以及 Verifier 写出终态前。最后一处只允许验真模块调用，诊断器不能调用。返回：

```json
{
  "$id": "aegisfleet://schemas/policy-decision.json",
  "type": "object",
  "additionalProperties": false,
  "required": ["allow_execute", "dispatch_target", "next_state", "reason_codes"],
  "properties": {
    "allow_execute": {"type": "boolean"},
    "dispatch_target": {"enum": ["HUMAN_TICKET", "RUNBOOK_AUTO", "SRE_AGENT_LOOP", "CODING_AGENT_PR"]},
    "next_state": {"type": "string"},
    "reason_codes": {
      "type": "array",
      "items": {
        "enum": ["AUTONOMY_TOO_LOW", "RISK_FORBIDS_AUTO", "R3_NEVER_L3", "CONFIDENCE_LOW", "INCONCLUSIVE", "COOLDOWN", "BREAKER", "LOCK_CONFLICT", "MISSING_ROLLBACK", "MISSING_VERIFY_PROBE", "NOT_WHITELISTED", "APPROVAL_REQUIRED", "APPROVAL_EXPIRED", "EMPTY_OBSERVATION", "BUDGET_EXHAUSTED"]
      }
    }
  }
}
```

原因码是给安全设计文档的稳定枚举。安全设计可以增加拒绝条件，不应另造 Incident 状态或第五种派单目标。

### Incident 状态机

`L0` 停在 `CORRELATED`。`L1` 可以到 `PROPOSED`，然后只发 `HUMAN_TICKET`，卡片上没有执行按钮。`L2` 以及任何 `R2` 或 `R3`，从 `PROPOSED` 进入 `AWAITING_APPROVAL`。只有 `L3` 加已核准、且 `rollback.kind` 不是 `None` 的 `R1`，才可以从 `PROPOSED` 直接进入 `EXECUTING`。

`CODING_AGENT_PR`（`L4`）的闭环是：`PROPOSED` → `AWAITING_APPROVAL`（人工批准开 PR）→ `EXECUTING`（隔离 worktree 生成带测试证据的 PR，每 Incident 最多 1 个，超时 `1800s`，无生产凭据，禁止自动合并）→ `AWAITING_APPROVAL`（人工审查并合并 PR，再另行批准金丝雀发布）→ 部署事件写入 `effective_at` 之后才进入 `VERIFYING`。到点仍没有 `effective_at` 则 `ESCALATED`，目标保持原样。

人工确认「已知悉、无需动作」无论停在 `PROPOSED`（L1 证据卡）还是 `AWAITING_APPROVAL`（L2 审批卡），都必须进入 `VERIFYING`，用只读探针做快速确认，通过后才 `RESOLVED`。不得跳过 `VERIFYING`。低置信但仍能形成结构化提案时走批准或升级，不执行。连提案都无法形成，或请求的是不可批准的 `R3` 任意 shell，则 `ESCALATED`。

`VERIFYING` 或执行期补偿若成功且回滚验真通过，终态是 `ROLLED_BACK`，旁路发 `HUMAN_TICKET`，状态停在这里。补偿失败或无补偿，终态是 `ESCALATED`。`ROLLED_BACK` 没有指向 `ESCALATED` 的边。

```mermaid
stateDiagram-v2
  [*] --> DETECTED
  DETECTED --> CORRELATED: 去重并按拓扑归并
  CORRELATED --> INVESTIGATING: 自治至少为 L1
  INVESTIGATING --> PROPOSED: 结构化提案
  INVESTIGATING --> ESCALATED: 预算耗尽或无法形成提案
  PROPOSED --> AWAITING_APPROVAL: 需要人类决定
  PROPOSED --> EXECUTING: 仅 L3 且可回滚 R1
  PROPOSED --> VERIFYING: L1 人工确认无需动作（快速探针）
  PROPOSED --> ESCALATED: 动作不可批准
  AWAITING_APPROVAL --> EXECUTING: 批准未过期
  AWAITING_APPROVAL --> VERIFYING: 无需动作或 effective_at 已写入
  AWAITING_APPROVAL --> ESCALATED: 拒绝或超时
  EXECUTING --> AWAITING_APPROVAL: CODING_AGENT_PR 等待合并与金丝雀批准
  EXECUTING --> VERIFYING: 变更回执已写入账本
  EXECUTING --> ROLLED_BACK: 补偿成功
  EXECUTING --> ESCALATED: 补偿失败或无补偿
  VERIFYING --> RESOLVED: 三元神谕通过
  VERIFYING --> ROLLED_BACK: 补偿成功且回滚验真通过
  VERIFYING --> ESCALATED: 补偿失败或无补偿
  RESOLVED --> [*]
  ESCALATED --> [*]
  ROLLED_BACK --> [*]
```

终态之后的新症状开新 Incident，并用 `related_incident_id` 连接。不从 `RESOLVED` 跳回 `DETECTED`。

## 典型拓扑与部署架构

### 节点角色

| 角色 | 部署内容 |
| --- | --- |
| `control-plane-hub` | 常驻 Linux。AegisFleet 单进程，加遥测进程。SQLite 在本地盘 |
| `tailscale-linux-nodes` | 1 个 Beszel Agent。systemd 与 Docker 由主机适配器经系统 sshd 管理 |
| `tailscale-mac-nodes` | 1 个 Beszel Agent。launchd 只读探测，变更走已点名的 kickstart |
| `tailscale-win-gpu-nodes` | 1 个 Beszel Agent。Windows 宿主走 Ansible WinRM，不能做 Tailscale SSH 服务端。WSL2 可有独立 `tailscaled`，v1 命令走 WSL2 内系统 sshd。GPU 用 nvidia-smi / nvml，缺测字段不能当 0。不安装 dcgm-exporter |
| `cloud-vps-gpu-nodes` | 全直通数据中心 GPU 才额外允许 DCGM。进程重启仍是 `R2` / `L2`。也可作为 Hub 之外的通知路径所在地，不能变成第二套控制面 |
| `k8s-clusters` | Phase 0 只读 RBAC（`R0`/`L1`）。Phase 1 写绑定只覆盖 `EvictPodOnce`、`RolloutUndo`、`ScaleWorkload`，且仅 `L2`。不在每个 Node 上为了 AegisFleet 再跑一套主机 Agent，除非该节点同时属于主机平面 |

### 单二进制与容器

`aegisfleet` 是一个静态二进制，也是同一份容器镜像的入口。子命令 `serve` 包含接入、关联、诊断、状态机、出箱和心跳。v1 的执行循环在同一进程，经写入 actor 提交。不把 Beszel、Uptime Kuma、VictoriaMetrics 或 Alloy 链进这个二进制：遥测进程挂了不应带走状态机，状态机挂了也不应删掉已写入的指标历史。

逻辑上的编排单元：

| 单元 | `L0` 基线 | 加深历史时 |
| --- | --- | --- |
| `aegisfleet` | 1 | 1 |
| Beszel Hub | 1 | 1 |
| Uptime Kuma | 1 | 1 |
| VictoriaMetrics 单节点 | 不部署 | 1 |
| Grafana Alloy | 不部署 | 1 |
| 每节点 Beszel Agent | 1 | 1 |

因此 Hub 上是「1 个控制进程 + 2 个遥测进程」，加深历史后是「1 + 4」。研究文档里的 2 与 4 只计数遥测，不含控制进程。镜像不包含 Netdata、Salt minion、NATS、Temporal 或 Restate。下图画出的是打开历史指标后的 Hub；`L0` 基线没有 Alloy 与 VictoriaMetrics 这两条边。

```mermaid
flowchart TB
  subgraph hub ["control-plane-hub"]
    Bin["aegisfleet serve"]
    Bz["Beszel Hub"]
    Uk["Uptime Kuma"]
    Al["Grafana Alloy"]
    Vm["VictoriaMetrics"]
    Db["SQLite WAL on local disk"]
    Bin --> Db
    Bz --> Bin
    Uk --> Bin
    Al --> Vm
    Vm --> Bin
  end
  subgraph fleet ["Tailscale nodes and clusters"]
    Ag["one Beszel Agent"]
    K8sApi["Kubernetes API"]
  end
  subgraph outside ["outside the hub failure domain"]
    Snitch["Dead Man Snitch"]
    Humans["Feishu Slack or webhook"]
  end
  Ag --> Bz
  Bin --> K8sApi
  Bin --> Snitch
  Snitch --> Humans
```

Agent 的 Tailscale tag 与人类管理员的 tag 分开，只有管理员能给这个 tag。网络策略限制它能访问的主机和端口。调查范围默认是一个命名空间或一个 tag，而不是长期存活的全集群管理员。

### 控制面失联：Watchdog 与 Dead Man's Snitch

Uptime Kuma 跑在 Hub 上，不能用来发现 Hub 自己已经死了。看守放在 Hub 故障域之外。

心跳由 `aegisfleet` 发出。只有当本进程自检通过时才发送：库可写、事件循环有新鲜的 tick、租约清扫在跑。Hub 心跳是每 60 秒一次，连续缺少 3 次视为失联。这和下面 `60s` 的目标侧还原定时器不是同一件事。载荷只含角色名 `control-plane-hub`、`writer_generation` 和自检结果，不含目标清单。接收端是 Hub 之外的 Dead Man's Snitch：可以是独立的托管 HTTPS 端点，也可以是一台不承担控制面的机器上的最小看守。告警凭证放在 Snitch 一侧，通道是飞书、Slack 或任意不托管在 Hub 上的 webhook。Hub 磁盘被加密或进程被杀死时，Snitch 仍能发通知。Snitch 只告警，不代替目标侧超时回滚，不接管写操作，也不打开第二份 Incident 库。

失联之后的行为：

- 节点上的 Beszel Agent 继续采集。它们没有 Runbook 执行器，也不会因为连不上 Hub 而重启服务。
- 进行中的控制面租约停止续租。过期后旧持有者不能再写。Snitch 不会因此任命第二个执行器。
- 数据面不因为控制面重试而打满。Alloy 与 Agent 不进入修复循环。
- 目标侧已经武装的防火墙或 SSH 还原定时器照常计时，不依赖 Hub 是否还活着。

目标侧 Dead-Man 只覆盖人工批准的 `R2`/`R3` 网络与认证变更，确认超时 `60s`：

- 宿主机防火墙或 SSH 规则变更（`R3`，仅 `L2`）：下发前在目标机本地武装独立超时还原定时器，例如 `iptables-apply -t 60`、`nft` 原子回滚，或 `systemd-run --on-active=60s` 还原单元。变更后绕过 `ControlMaster` 复用，新建一条指向被改目标自身的管理连接，验通之后才解除定时器。外置看守发不出这条连接，也不能替目标机回滚规则。
- Tailscale ACL 或 Grants 变更（`R3`，仅 `L2`）：变更前保存本地签名快照，并运行 `acl/validate`、`acl/preview` 与 `sshTests`。故障域之外的独立回滚哨兵，或显式的人工 GitOps / 控制台回滚窗，持有窄权限的快照恢复能力。确认成功要同时看到两条路径可达：Hub 的出向，以及指向受影响目标 tag 的新管理连接。

可选的第二信号是故障域外的机器通过 tailnet 访问 Hub 的健康端点。它只有在自己具备独立出网通知能力时才有价值。它与 Snitch 矛盾时，以「心跳停止」为准来呼叫人类，但不自动故障转移写库。

同一台 Hub 恢复时：取得文件锁，打开 WAL，递增 `writer_generation`，按下一节的规则从最后一条事件续跑，自检通过后才恢复心跳。旧进程的 token 不能再写账本。冷备 Hub 接到另一台机器时，除了新的 `writer_generation`，写入前还必须先吊销或轮换旧 Hub 的 Tailscale tag 或 SSH key，或者等待超过 `leaseDurationSeconds + clockSkewMargin`。只递增 generation 停不住旧 Hub 上尚未吊销的执行凭据。

## 关键时序与失效恢复

### 端到端时序

下面一条序列覆盖主路径。可回滚的 `L3` / `R1` 跳过批准，但持锁后仍要重采样。`L2` 与 `R2` 走批准，写入由 Typed Executor 完成。`L4` 在产出 PR 后回到批准，等 `effective_at`。低置信或不可批准的动作升级。补偿成功才是 `ROLLED_BACK`。

```mermaid
sequenceDiagram
  participant Src as SignalSource
  participant Ing as Ingest
  participant Cor as Correlator
  participant Diag as Diagnoser
  participant Pol as PolicyPEP
  participant Hum as HumanChannel
  participant Ex as TypedExecutor
  participant Ad as TargetAdapter
  participant Ver as Verifier
  participant Db as SqliteFSM

  Src->>Ing: webhook or probe
  Ing->>Db: DETECTED
  Cor->>Db: CORRELATED
  Diag->>Db: INVESTIGATING
  Diag->>Ad: R0 stage zero probes
  Ad-->>Diag: Observations
  Diag->>Ad: SRE_AGENT_LOOP read only tools
  Ad-->>Diag: EvidenceBundle
  Diag->>Db: PROPOSED
  Pol->>Pol: EvaluatePolicy on authenticated_probe
  alt L3 and reversible R1
    Pol->>Db: EXECUTING via RUNBOOK_AUTO
    Ex->>Db: lease key plane and resource_key
    Ex->>Ad: sync R0 resample
    alt fault_active is false
      Ex->>Db: VERIFYING with zero writes
    else fault still active
      Ex->>Ad: Execute registered step
      Ad-->>Ex: StepReceipt
      Ex->>Db: VERIFYING
    end
  else L4 CODING_AGENT_PR
    Pol->>Db: AWAITING_APPROVAL
    Pol->>Hum: approve opening one PR
    Hum-->>Pol: approve before 1800s
    Pol->>Db: EXECUTING in isolated worktree
    Ex->>Db: AWAITING_APPROVAL for merge and canary
    alt effective_at is written
      Pol->>Db: VERIFYING
    else deploy times out
      Pol->>Db: ESCALATED
    end
  else L2 or R2
    Pol->>Db: AWAITING_APPROVAL
    Pol->>Hum: HUMAN_TICKET
    Hum-->>Pol: approve before 1800s
    Pol->>Db: EXECUTING
    Ex->>Db: lease then sync R0 resample
    alt fault_active is false
      Ex->>Db: VERIFYING with zero writes
    else fault still active
      Ex->>Ad: approved Typed Executor op
      Ad-->>Ex: StepReceipt
      Ex->>Db: VERIFYING
    end
  else blocked or low confidence
    Pol->>Db: ESCALATED
    Pol->>Hum: HUMAN_TICKET
  end
  opt execution reached VERIFYING
    Ver->>Ad: fresh probes after the change or the no-op
    Ad-->>Ver: oracle sample and mu
    alt all three oracles hold
      Ver->>Db: RESOLVED
    else compensation succeeds
      Ver->>Ex: rollback steps
      Ex->>Ad: undo with new step keys
      Ver->>Db: ROLLED_BACK
      Ver->>Hum: takeover ticket
    else compensation fails or none
      Ver->>Db: ESCALATED
      Ver->>Hum: HUMAN_TICKET
    end
  end
```

`L4` 的 `EXECUTING` 只在隔离 worktree 里跑 `CODING_AGENT_PR`，产物最多 1 个 PR，超时 `1800s`，没有生产凭据，禁止自动合并。PR 生成后必须回到 `AWAITING_APPROVAL`，等人合并并另行批准金丝雀。`VERIFYING` 从变更索引的 `effective_at` 起算，不是从 PR 打开或合并时刻起算。超时未部署则 `ESCALATED`，目标保持原样。

`SRE_AGENT_LOOP` 只出现在 `INVESTIGATING`，工具目录永远是 `R0`。`L2` 批准的写动作改由 Typed Executor 进入 `EXECUTING`，按票面调用注册步骤，不是开放 shell。

### 崩溃、回滚与 Hub 失联

```mermaid
sequenceDiagram
  participant Hub as AegisFleet
  participant Db as SqliteFSM
  participant Ad as TargetAdapter
  participant Sn as DeadManSnitch
  participant Hum as HumanChannel

  Hub->>Sn: heartbeat after self check
  Hub->>Db: EXECUTING step running
  Note over Hub: process exits before receipt
  Sn->>Hum: missed heartbeats alert only
  Note over Ad: agents keep collecting; snitch does not roll back targets
  Hub->>Db: flock WAL and bump generation
  Hub->>Db: resume from last event
  Hub->>Ad: Reconcile running step
  alt already at desired state or idempotent retry
    Ad-->>Hub: receipt
    Hub->>Db: VERIFYING
  else not idempotent
    Hub->>Db: ESCALATED
    Hub->>Hum: HUMAN_TICKET
  end
```

| 失效 | 恢复 |
| --- | --- |
| 进程在 `INVESTIGATING` 中退出 | 从事件续跑。预算有剩余则继续只读调查，否则 `ESCALATED`。不重复已落盘的工具快照 |
| 进程在 `EXECUTING` 中退出 | 旧 fencing token 失效。`Reconcile` 后要么补回执进入 `VERIFYING`，要么 `ESCALATED`。不把「没有回执」当成「没有执行」 |
| 续租失败 | 原持有者立即停写，步骤标 `AMBIGUOUS`，Incident `ESCALATED`。禁止原持有者盲目回滚。新持锁方或 `Reconcile` 核实现场后再决策 |
| 批准超时 | 票据超过 `1800s` 则 `AWAITING_APPROVAL` → `ESCALATED`。`900s` 提醒不撤票。出箱里未决的执行计划作废 |
| 验真失败且补偿成功 | `ROLLED_BACK`，旁路一张 `HUMAN_TICKET`。状态不再改成 `ESCALATED` |
| 验真失败且补偿失败或无补偿 | `ESCALATED`。保留 `μ_post` 与部分账本。`rollback.kind: None` 走这条 |
| 持锁后重采样发现故障已消失 | 零写入，经 `VERIFYING` → `RESOLVED` |
| Hub 主机或出网中断 | Snitch 只通知人类，不替代目标侧定时器。Agent 只采集。不自动提升备用写者 |
| 防火墙或 SSH 变更后验通失败 | 目标机本地 `60s` 定时器还原。确认连接必须绕过 `ControlMaster` 并指向被改目标 |
| Tailscale ACL 变更后路径不通 | 故障域外哨兵或回滚窗按签名快照恢复。Hub 出向和受影响目标 tag 的新连接都要可达 |
| Tailscale 长期 relay | `R0` 把路径问题与主机故障分开，避免对机器做无关重启 |
| SQLite 冷恢复到新磁盘 | 新 `writer_generation`。写入前吊销或轮换旧 Hub 的 Tailscale tag / SSH key，或等待超过 `leaseDurationSeconds + clockSkewMargin` |
| 模型在空日志上给出修复 | 门禁 `EMPTY_OBSERVATION` 拒绝执行。状态留在派给人类的路径 |

启动续跑只处理非终态：`INVESTIGATING`、`AWAITING_APPROVAL`、`EXECUTING`、`VERIFYING`。`VERIFYING` 只重采神谕，不重放变更步骤。`AWAITING_APPROVAL` 若票据已过 `1800s`，直接升级。步骤已是 `AMBIGUOUS` 的，原持有者不得在续跑时补回滚。

### 进程内模块

二进制内的包边界与平面一致，避免诊断代码直接打开 SSH：

| 模块 | 平面 |
| --- | --- |
| `ingest` `correlate` `diagnose` `fsm` | Control & Reasoning Plane |
| `adapter/host` `adapter/k8s` `policy` `execute` `verify` | Execution & Guardrail Plane |
| `dispatch` | Collaboration & Dispatch Plane |
| `watchdog` | 心跳客户端，判定在 Hub 之外 |
| `telemetry` | 不包含在二进制里，只通过 webhook 与查询 API 对接 |

诊断包可以读快照指针，不能写 `step_ledger`。执行包可以写账本，不能把 `incidents.state` 更新为 `RESOLVED`。只有 `verify` 能发出 `resolved` 与 `rolled_back` 事件。

## 下游接口契约

安全设计、产品需求与路线图应沿用本文的名字，而不是各自再定义一套。

- 状态、自治、风险、派单目标只使用契约枚举。策略原因码使用 `policy-decision` 里的枚举；需要新的拒绝原因时扩展该枚举，不扩展状态机。`ROLLED_BACK` 保持终态，旁路 `HUMAN_TICKET`，不要再画到 `ESCALATED`。人工确认无需动作也要经过 `VERIFYING`。
- `CODING_AGENT_PR` 从 `EXECUTING` 回到 `AWAITING_APPROVAL`，等 PR 合并、金丝雀批准和 `effective_at`，然后才 `VERIFYING`。每 Incident 最多 1 个 PR，超时 `1800s`。
- 适配器只有 `TailscaleHostAdapter` 与 `KubernetesAdapter`。新的目标种类加在 `ResourceRef.kind`，不新开控制循环。
- 变更入口只有 Runbook 注册表，写入者是 Typed Executor。`SRE_AGENT_LOOP` 始终只有 `R0` 工具。`RUNBOOK_AUTO` 要求 `L3`、可演练且 `rollback.kind` 不是 `None` 的 `R1`、恢复合同、冷却、熔断、租约，并且谓词只消费 `source_trust == authenticated_probe`。持锁后、`Execute` 前要做同步 `R0` 重采样。
- `ReclaimAllowlistedFiles` 是 `R1`，`rollback.kind: None`，封顶 `L2`。Kubernetes Phase 0 只读（`R0`/`L1`）。Phase 1 首批写是 `EvictPodOnce`（`policy/v1` Eviction，由 API Server 校验 PDB）、`RolloutUndo`、`ScaleWorkload`，只到 `L2`。不要登记直接 `DELETE /pods` 的操作名。
- 租约键只有 `{plane}:{resource_key}`，不要按 `actionClass` 再拆锁。K8s 侧是命名空间 `coordination.k8s.io/v1` Lease 加 `resourceVersion`（`409 Conflict` 中止重读）。宿主机侧是目标机上的 `(hub_id, fencing_generation, expires_at)` 原子锁文件。冷备接管前先吊销或轮换旧 Hub 的 Tailscale tag / SSH key，或等待超过 `leaseDurationSeconds + clockSkewMargin`。续租失败标 `AMBIGUOUS` 并 `ESCALATED`，原持有者不回滚。
- 验真入口是恢复合同的三项神谕加 `μ`。稳定窗口 `R1` ≥ `180s`、`R2` ≥ `300s`。MTTR 的终点是 `RESOLVED`。
- 运行时数字以 SPEC_CONTRACT 第 5.5 节和本文「规范运行时默认值」为准，包括调查 `10` 回合 / `10` 分钟、全球并发 `1`、冷却 `1800s` 按 `target_ref`、审批票 TTL `1800s` 与 `900s` 提醒不撤票。
- 持久化入口是本文的表。引入 Temporal 时 workflow 只编排长活动，Incident 投影仍在 SQLite。
- Hub 容量入口是 1 个 `aegisfleet` 进程，加 2 或 4 个遥测进程，每节点 1 个 Beszel Agent。路线图若增加常驻进程，需要单独计费，不能默写进 v1 镜像。
- 失联入口是外部 Dead Man's Snitch，只告警。不要把 Uptime Kuma 的 Hub 自监控当成控制面看守。防火墙、SSH 的超时还原在目标机本地；Tailscale ACL 的回滚在故障域外哨兵或回滚窗。Windows 宿主与 WSL2 的 `tailscaled` 是两个身份，v1 执行通道分别是 WinRM 和 WSL2 内系统 sshd。
