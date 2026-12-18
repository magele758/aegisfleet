# AegisFleet 文档契约与全局术语规范（Wave 0 Contract）

> 本文件由主控在 Wave 0 冻结，作为所有调研分片（`docs/research/*.md`）与产品/架构/安全/路线图设计分片（`docs/product/*.md`、`docs/design/*.md`）的唯一权威契约。所有分片必须严格遵循本文件中的术语、状态机、分级标准与证据规范。

## 1. 项目定位与目标环境画像

- **项目代号**：`AegisFleet`（Agentic SRE Control Plane for Tailscale Fleets & Kubernetes Clusters）
- **核心问题**：个人基础设施重度用户与小型工程团队通常同时维护多台异构机器与集群（例如通过 Tailscale 组网的 Linux 常驻机、macOS 开发机、Windows+WSL2 GPU 工作站、云端 GPU/VPS 节点，以及自建 k3s / 生产 Kubernetes 集群）。传统方案要么过重（全套商业可观测性 + 企业级 PagerDuty），要么过散（零碎 cron/bash 脚本 + 手工 SSH 排障），导致运维心智负担高、故障发现滞后、重复性排障耗时。
- **核心目标**：构建一个**双平面统一**的 Agentic SRE 控制面，以统一的目标适配器同时纳管 **Tailscale/SSH 异构主机群** 与 **Kubernetes 集群**，实现 **7x24 稳定守护 → 信号汇聚去噪 → 证据驱动根因诊断 → 风险分级策略门禁 → 故障派单（给人类或自动派发 Agent/Runbook/Coding Agent 修复）→ 修复后验证与自动回滚 → 复盘知识沉淀** 的全闭环。
- **典型拓扑约束（脱敏抽象，严禁在文档中写入任何真实私密域名、密码、Token 或个人隐私 IP）**：
  - `control-plane-hub`：Tailscale 内常驻 Linux 节点（低开销部署控制面与轻量时序存储）
  - `tailscale-linux-nodes`：Linux 服务器（systemd、Docker、本地裸仓/构建/常驻服务）
  - `tailscale-win-gpu-nodes`：Windows + WSL2 + NVIDIA GPU 节点（含 GPU 推理/生图服务如 ComfyUI/vLLM 等，存在 WSL2 内存膨胀、GPU Hang、端口转发断开等典型故障）
  - `tailscale-mac-nodes`：Apple Silicon macOS 节点（launchd、开发构建服务）
  - `cloud-vps-gpu-nodes`：公网或跳板机后的独立云节点 / GPU 节点
  - `k8s-clusters`：k3s / EKS / GKE / 自建 Kubernetes 集群（Pod/Deployment/Node/Ingress/PVC/Event）
- **协作与通知生态**：支持飞书（Feishu/Lark 交互卡片）、Plannotator Inbox、Slack/Webhook、GitHub Issues/PR，并可调用本地/受控 Coding Agent（如 `herdr-flow` / `cursor-agent` / `codex`）生成配置或代码修复 PR。

## 2. 全局规范术语与状态机（跨文档强一致）

所有产品与设计文档必须统一使用以下枚举值（禁止各写一套别名）：

### 2.1 Incident 状态机（10 个规范态）

1. `DETECTED`：探针/告警/心跳/日志异常触发原始事件
2. `CORRELATED`：去重、抑制抖动并按拓扑关联归并到同一 Incident
3. `INVESTIGATING`：执行确定性预检与受预算约束的证据驱动 RCA 调查
4. `PROPOSED`：形成带置信度、证据链、风险分级与回滚方案的修复/派单建议
5. `AWAITING_APPROVAL`：命中心智/风险门禁，已向人类派发交互审批单等待决策
6. `EXECUTING`：正在执行确定性 Runbook、受限 SRE 修复动作或外部 Coding Agent PR 任务
7. `VERIFYING`：修复后等待稳定窗口并基于实时遥测执行 Post-Check 验真
8. `RESOLVED`：验真通过，状态恢复正常，生成复盘摘要并可选沉淀 Runbook
9. `ESCALATED`：超出自治级别、置信度不足、超时未批或修复失败，已升级为人工工单
10. `ROLLED_BACK`：Post-Check 失败或触发熔断，已执行回滚并转入人工接管

### 2.2 自治等级阶梯（Autonomy Tiers: `L0`–`L4`）

- `L0`（Observe）：纯观测、心跳与聚合看板，不触发自动诊断或写操作
- `L1`（Triage & RCA）：自动去噪归并、只读取证与根因报告，仅派单给人类
- `L2`（Human-Approved Fix）：生成可执行修复方案与干跑预检，人类一键审批后由引擎执行并验真
- `L3`（Bounded Auto-Heal）：针对低风险可逆场景，满足策略条件（置信度、冷却窗、熔断额度、资源锁）后自动执行确定性 Runbook 并验真/回滚
- `L4`（Code/Config PR Fix）：将需要改配置/改代码的根因派发给隔离沙箱中的 Coding Agent（如 `cursor-agent` / `hflow`），生成带测试证据的 Git PR，由人类审查合并

### 2.3 动作风险分级（Risk Tiers: `R0`–`R3`）

- `R0`（Read-Only）：只读采集、指标查询、日志检索、`kubectl get/describe`、`tailscale status`
- `R1`（Reversible Local Heal）：低影响局部自愈，如清理 `/tmp` 与已知安全缓存、重启无状态单容器/单 Pod、重启非核心 systemd 服务、重建已断开的 SSH 隧道
- `R2`（Service/Node Mutating）：服务级或节点级变更，如回滚 Deployment、扩缩容、驱逐 Pod、重启 GPU 进程/WSL2 服务、清理镜像/卷、修改非关键运行参数
- `R3`（Destructive / Auth / Network / Data）：高危不可逆操作，如修改 Tailscale ACL/SSH/防火墙规则、删库/删 PVC/改生产密钥、重启控制面宿主机、执行任意未白名单 Shell 命令（**永远禁止 L3 自动执行，强制人工审批或阻断**）

### 2.4 派单路由目标（Dispatch Targets）

- `RUNBOOK_AUTO`：确定性白名单 Runbook 自动执行（仅限 `L3` + `R1` 核准动作）
- `SRE_AGENT_LOOP`：受限只读调查循环（始终仅装载 `R0` 只读工具），用于超越静态规则预检的多步证据收集；经 `L2` 人工批准后的受控写动作统一交由 `Typed Executor` 执行
- `CODING_AGENT_PR`：派发给 Coding Agent（通过 `herdr-flow` / `cursor-agent` 等）在隔离 worktree 中修复 IaC/Helm/服务代码并提交 PR
- `HUMAN_TICKET`：派单给人类（飞书交互卡片 / Plannotator Inbox / GitHub Issue / PagerDuty），附带完整证据包、假设排序、影响面与一键审批/接管操作

## 3. 调研与证据硬规范

1. **真实检索优先**：所有调研分片必须优先通过可用工具（`gh api`、`gh search repos`、`curl` 请求 arXiv API / HN Algolia API / 官方页面、`agent-reach`、`yt-dlp` 或内置 Web Search）核实真实项目、论文、博客、演讲与社区讨论。
2. **禁止捏造**：严禁编造不存在的 GitHub 仓库、arXiv ID、Star 数或 URL。若某条信息在当前网络下无法实测核验，必须明确标注来源性质，绝不可伪造具体数字或死链。
3. **必备来源格式**：每篇调研文档必须包含真实可点击的 `https://...` 链接（建议不少于 8 条独立外部来源），并标注调研核实日期（`2026-12-17`）。
4. **中文主述 + 关键英文术语**：文档主体使用清晰精炼的中文，保留核心工程与学术英文术语。
5. **零占位符**：严禁残留 `TODO`、`TBD`、`FIXME`、`Lorem ipsum` 或空章节。
6. **Mermaid 语法健康**：涉及流程图/架构图/状态图/时序图时，仅使用 `flowchart TD`/`flowchart LR`/`sequenceDiagram`/`stateDiagram-v2`/`erDiagram`，且含括号等特殊字符的节点标签必须加双引号（如 `A["Node (Info)"]`）。

## 4. 交付物清单与必填章节契约

| 路径 | 职责 | 必填二级标题关键词 |
| --- | --- | --- |
| `docs/research/01-oss-k8s-sre-agents.md` | 开源 K8s & AI SRE Agent 深度调研 | 调研范围、核心开源项目对比、架构模式提炼、对 AegisFleet 的复用与避坑结论、参考来源 |
| `docs/research/02-oss-fleet-tailscale-ops.md` | Tailscale / SSH / 异构主机与持久编排开源调研 | 调研范围、监控与轻量采集方案、网络与远程执行方案、持久状态与编排引擎、对 AegisFleet 的选型建议、参考来源 |
| `docs/research/03-papers-and-benchmarks.md` | 前沿论文与评测基准调研（2024–2026） | 调研范围、核心基准与论文全景、关键失效模式与根因瓶颈、评测指标体系、对 AegisFleet 设计的指导结论、参考来源 |
| `docs/research/04-industry-blogs-and-commercial.md` | 前沿工程博客与商业 AI SRE 架构调研 | 调研范围、商业与云厂商架构分类、代表性方案深度拆解、生产落地核心教训、对 AegisFleet 的差异化启示、参考来源 |
| `docs/research/05-twitter-youtube-practitioner-insights.md` | Twitter/X、YouTube 与一线从业者实战洞察 | 调研范围、视频演讲与社区高频共识、自动化修复的争议与真实边界、告警降噪与人机协同体验、对 AegisFleet 的产品启示、参考来源 |
| `docs/research/06-safety-remediation-and-dispatch-patterns.md` | 安全修复、护栏机制与故障派单模式调研 | 调研范围、权限隔离与防失控护栏、提示注入与恶意日志防御、人机派单与升级路由模式、幂等回滚与审计设计、参考来源 |
| `docs/product/PRD.md` | 产品需求文档（PRD） | 产品愿景与定位、目标用户与核心痛点、核心场景与用户旅程、功能架构与优先级、人机协同与派单体验、非功能需求与成功指标、开源复用与边界取舍 |
| `docs/design/ARCHITECTURE.md` | 系统架构与技术设计文档 | 总体架构与设计原则、双平面统一抽象、采集关联与诊断引擎、持久状态机与数据模型、典型拓扑与部署架构、关键时序与失效恢复 |
| `docs/design/SAFETY_AND_DISPATCH.md` | 安全治理、自愈策略与派单协议设计 | 安全设计原则与信任边界、自治等级与风险矩阵、故障派单路由协议、防失控护栏与防锁死机制、策略与 Runbook 规范示例、提示注入防御与不可变审计 |
| `docs/design/EVAL_AND_ROADMAP.md` | 评测体系、技术栈决策与分阶段落地路线图 | 技术栈选型与权衡、离线与在线评测体系、从 L1 到 L3 的灰度准入门禁、分阶段研发路线图、代码仓库蓝图与成本模型 |

## 5. Wave 3 跨文档统一规范决议（Audit Closure Invariants）

以下决议用于消除多文档并行设计时的边界漂移，所有产品/架构/安全/路线图文档与总览 `README.md` 必须严格对齐，不得各自另写一套数值或语义：

### 5.1 规范状态机终态与转移约束

- **不可跳过 `VERIFYING`**：任何通往 `RESOLVED` 的路径（含人工点击「已知悉、无需动作」）都必须先经过 `VERIFYING`（对人工确认的只读/无动作闭环执行快速探针确认）才能进入 `RESOLVED`。
- **回滚与升级终态互斥**：`VERIFYING` 失败后执行已绑定补偿/回滚算子：
  - 补偿成功且回滚验真通过 → 终态 **`ROLLED_BACK`**（同步以旁路事件发送 `HUMAN_TICKET` 接管通知，**不得**再把状态迁移为 `ESCALATED`）；
  - 补偿失败或无补偿（`rollback.kind: None`）→ 终态 **`ESCALATED`**（同步派发 `HUMAN_TICKET`）。
- **`CODING_AGENT_PR`（`L4`）闭环转移**：`PROPOSED` → `AWAITING_APPROVAL`（人工批准开 PR）→ `EXECUTING`（隔离 worktree 生成带测试证据的 PR）→ `AWAITING_APPROVAL`（人工审查合并 PR 并另行批准金丝雀发布）→ 部署事件写入 `effective_at` 后进入 `VERIFYING` → `RESOLVED` | `ROLLED_BACK` / `ESCALATED`。

### 5.2 动作闭集、L3 准入与双平面边界

- **`L3`（`RUNBOOK_AUTO`）强制可回滚门槛**：只有具备**可演练、非 `None` 确定性回滚算子**的 `R1` Runbook 才允许晋升 `L3`。因此：
  - P0 可晋升 `L3` 的主机 `R1` Runbook 为 **3 类**：非核心无状态 systemd 单元收敛重启、已登记 SSH 隧道按原规格重建、已登记无状态单容器/GPU 容器重启；
  - Linux 磁盘安全缓存清理（`ReclaimAllowlistedFiles`，因同文件系统删除不可逐文件逆转、`rollback.kind: None`）属于 `R1` 但**上限封顶 `L2`（方案级一键审批）**，不得自动晋升 `L3`，验真失败直接停止并进入 `ESCALATED`。
- **Kubernetes PDB 原生强制**：禁止使用绕过 PDB 的 `DeletePodOnce`（直接 `DELETE /pods`）；统一使用调用 Kubernetes **`policy/v1` Eviction 子资源**的 **`EvictPodOnce`**，由 API Server 原生原子校验 `PodDisruptionBudget`。
- **Kubernetes 写操作分期**：Phase 0 / P0 的 `KubernetesAdapter` 严格只读（`R0`/`L1`）；Phase 1 / P1 开放的首批集群写动作（`EvictPodOnce`、`RolloutUndo`、`ScaleWorkload`）严格停在 **`L2` 人工审批**。
- **`SRE_AGENT_LOOP` 严格只读边界**：`SRE_AGENT_LOOP` 始终只装载 `R0` 只读调查工具，不得直接执行写操作；经 `L2` 人工批准后的写动作统一交由 `Typed Executor` 按审批票面执行。
- **路由优先级明确**：若故障既有临时缓解方案（`R1`/`R2`）又指向 Git 根因（`L4`），优先按需走当前目标允许的缓解路径（`R1` 经 `RUNBOOK_AUTO`/`L2`、`R2` 经 `L2` 审批）先止血，再/或并行为根因派生独立的 `CODING_AGENT_PR`（`L4`）工单；同一目标上严禁两个写动作并发持有租约。

### 5.3 租约隔离、冷备接管与防锁死

- **租约键统一**：全局统一按单资源互斥键 `{plane}:{resource_key}` 加锁（不再按 `actionClass` 拆分），其中 `plane` 唯一规范枚举为 `host` 或 `k8s`（严禁混用 `tailscale-host` 等别名），v1 全局同时最多 `1` 个活跃变更目标。
- **目标侧 Fencing 契约**：Kubernetes 写操作绑定命名空间 `coordination.k8s.io/v1` Lease 与对象 `resourceVersion` 乐观锁（`409 Conflict` 立即中止重读）；Tailscale 宿主机执行器在目标机写入带 `(hub_id, fencing_generation, expires_at)` 的原子锁文件校验；冷备 Hub 接管前必须先吊销/轮换旧 Hub 的执行凭据（Tailscale tag / SSH key）或等待超过 `leaseDurationSeconds + clockSkewMargin` 方可发起写入。
- **续租失败禁盲回滚**：持有者续租失败时，严禁假设自己仍独占写权而直接执行回滚；必须立即中止后续步骤、标记步骤为 `AMBIGUOUS` 并转入 `ESCALATED`（`HUMAN_TICKET`），待新持锁方经 `Reconcile` 核实目标现场后再决策。
- **Dead-Man Switch 目标侧自恢复与新连接验真**：
  - 宿主机防火墙 / SSH 规则变更（`R3`，仅 `L2`）：变更前必须在目标机本地武装独立超时回滚定时器（如 `iptables-apply -t 60` / `nft` 原子回滚 / `systemd-run --on-active=60s` 还原单元），变更后必须绕过 `ControlMaster` 复用建立**指向被改目标自身的新管理连接**验通后才解除定时器；
  - Tailscale ACL/Grants 变更（`R3`，仅 `L2`）：变更前保存本地签名快照并运行 `acl/validate` + `acl/preview` + `sshTests`，并由故障域外独立回滚哨兵（或显式人工 GitOps/控制台回滚窗）持有窄权限快照恢复能力，且须同时验证 **Hub 出向与指向受影响目标 tag 的新管理连接** 均可达才算确认成功。

### 5.4 节流公式、Cedar 动作拆分与租约内实况重采样

- **全局自适应节流（防冷启动拒死）**：采用 Google SRE 规范概率公式 $P(\text{reject}) = \max\left(0, \frac{\text{requests} - K \cdot \text{accepts}}{\text{requests} + 1}\right)$，要求最小样本门槛 `requests >= 5`（低于门槛不丢弃），统计滑动窗 `1800s`（覆盖最长验真稳定窗），$K=2$。
- **Cedar 动作显式拆分**：拆分为 `Action::"ExecuteForward"`、`Action::"ExecuteHalfOpenProbe"`、`Action::"ExecuteRollback"` 三类动作：
  - `killSwitch != "clear"` 仅禁止 `ExecuteForward` 与 `ExecuteHalfOpenProbe`，允许已绑定且经策略放行的 `ExecuteRollback` 完成在途安全退回；
  - `breaker == "open"` 禁止 `ExecuteForward` 与 `ExecuteHalfOpenProbe`；`breaker == "half_open"` 仅放行单个持租约且 `halfOpenProbeSlot == true` 的 `ExecuteHalfOpenProbe`；`ExecuteRollback` 不受熔断态阻断。
- **证据认证来源与租约内新鲜度重采样**：`RUNBOOK_AUTO` 谓词只能引用标记为 `source_trust == "authenticated_probe"`（来自认证采集器/适配器的确定性探针）的字段，严禁由不可信日志或 webhook 自由文本直接满足；且在获取资源租约**之后**、调用 `Execute` **之前**，必须对认证目标执行一次同步 `R0` 实况重采样确认故障依然存在（`fault_active == true`），若目标已自行恢复（延迟告警），零写入中止并经 `VERIFYING` → `RESOLVED`。

### 5.5 规范运行时默认值总表（全仓唯一口径）

| 参数 | 规范默认值 | 说明 |
| --- | --- | --- |
| 调查硬预算 | 最多 `10` 工具回合 / `10 分钟` / `80,000` 输入 Token / `4,000` 输出 Token | 先到即止，到顶必须弃权并 `ESCALATED` |
| 审批票据有效期与提醒 | 票据 TTL `1800s`（30 分钟）；页面级 `900s` 提醒升级（不撤销票据，到期或驳回/接管才失效） | 超时自动失效进入 `ESCALATED`，永不默认批准 |
| 验真稳定窗口 | `R1` ≥ `180s`；`R2` ≥ `300s` | 窗口内原症状复燃即判失败 |
| 资源租约与续租 | `leaseDurationSeconds = 90s`；`renewEverySeconds = 30s` | 续租失败中止写入并 `ESCALATED` |
| 全局并发写入上限（v1） | `1` 个目标 | 每主机同时最多 `1` 个目标 |
| 自动修复冷却窗 | `1800s`（30 分钟），按 `target_ref` 计 | 回滚后最小静默 `600s` + 封顶指数退避上限 `3600s`（取最晚时刻） |
| 熔断阈值与重置 | 每主机：`900s` 内 `2` 次失败 → `open` `1800s` → 单次 `half_open` 探测通过后回 `closed`；单 Runbook：连续 `2` 次验真失败或回滚（或 24h 内 `3` 次回滚）→ 锁定 `L3` 降回 `L2`，须人工显式解锁 | 作用域独立判定，任一触发即拦截自动执行 |
| 全局自适应节流 | 滑动窗 `1800s`、`K = 2`、`N_min = 5` | 避免冷启动误拒与窗口短于验真窗 |
| Dead-Man 确认超时 | `60s` | 仅用于人工批准的 `R2`/`R3` 网络与认证变更 |
| `CODING_AGENT_PR` 限额 | 每 Incident 最多 `1` 个 PR，超时 `1800s`（30 分钟） | 隔离 worktree，无生产凭据，禁止自动合并 |

### 5.6 Windows / WSL2 与 GPU 口径澄清

- **原生 Windows 宿主**不能作为 Tailscale SSH 服务端；**WSL2 内部**可部署独立 Linux `tailscaled` 节点以支持 Tailscale SSH，但在混合宿主机+容器场景下易产生双节点身份与 NAT 路由复杂度，因此 AegisFleet v1 统一采用 `Hub → 系统 sshd（WSL2 内部，走 ControlMaster + pyinfra）` 与 `Hub → Ansible WinRM（Windows 宿主）` 作为标准执行基线。
- **GPU 缺测禁用边界**：在 WSL2 WDDM 环境下 NVML 部分字段（如利用率、活跃计算进程）为 `unavailable` 时，任何依赖该字段的自动谓词必须判定为 `false`（禁止跳过或当作 0 放行），涉及 GPU/WSL2 进程重启的 `R2` 动作仅允许 `L2` 人工审批。

