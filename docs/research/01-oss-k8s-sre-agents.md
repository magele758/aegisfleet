# 开源 K8s 与 AI SRE Agent 生态调研

核实日期：2026-12-17。Star、语言、License、`pushed_at`、`archived` 均来自当日 `gh api repos/<owner>/<repo>` 的 `stargazers_count` 等字段；检索范围来自 `gh search repos`。活跃度只看 `pushed_at`。`updated_at` 会因 star 或 issue 变动刷新，不能当作发版活跃。例：`William-Lu-stack/Flawless` 的 search `updatedAt` 为 2026-12-15，API `pushed_at` 为 2026-08-14。

能力描述来自当日拉取的仓库 README，未在集群中安装，也未复现各项目自述的成功率。下文凡效果数字均标明「README 自述」。

## 调研范围

对照 AegisFleet 的双平面目标（Kubernetes 集群，以及 Tailscale/SSH 异构主机），本次只收「会读集群或告警、并做诊断/修复决策」的开源项目，外加直接给这些 Agent 提供工具的 MCP server。通用可观测性平台即使简介出现 AI SRE 字样（如 netdata）也不进入对比。

纳入深度对照的仓库（均在 2026-12-17 用 API 打开过）：

- 任务点名且确认存在：`HolmesGPT/holmesgpt`、`k8sgpt-ai/k8sgpt`、`robusta-dev/robusta`、`keephq/keep`、`kagent-dev/kagent`、`Arvo-AI/aurora`、`gke-labs/kubectl-ai`、`incidentfox/incidentfox`、`opsmate-ai/opsmate`、`Tracer-Cloud/opensre`、`swapnildahiphale/OpenSRE`
- 同日检索到、且 README 与闭环直接相关：`mezmo/aura`、`VersusControl/versus-incident`、`containers/kubernetes-mcp-server`、`William-Lu-stack/Flawless`、`rainyZhou2/SreAgentHarness`、`a2wio/lucas`
- 作为对照或负样本：`k8sgpt-ai/k8sgpt-operator`、`kubeshop/botkube`、`sozercan/kubectl-ai`、`feiskyer/kube-copilot`、`alexei-led/k8s-mcp-server`、`komodorio/komoplane`、`microsoft/sre-agent`、`fuzzylabs/sre-agent`、`Arvo-AI/aurora-lab`

路径迁移（API 实测，不是文档猜测）：

- `gh api repos/robusta-dev/holmesgpt` 返回 `HolmesGPT/holmesgpt`。Robusta Classic README 仍链到旧路径。
- `gh api repos/GoogleCloudPlatform/kubectl-ai` 返回 `gke-labs/kubectl-ai`。README 安装脚本仍写旧 org。
- `Arvo-AI/aurora` 就是任务单中的 Aurora，无需改名。
- 两个 OpenSRE 无隶属关系。`swapnildahiphale/OpenSRE` 的 README 写明与 Tracer 的 opensre.com 不是同一项目。

明确不当作可嵌入主仓的对象：

- Komodor：`komodorio` 组织下没有与 HolmesGPT/k8sgpt 同级的开源 Agent 主仓。`komodorio/komoplane` 在 search 中为 385 stars、TypeScript、`updatedAt` 2026-12-14，描述是 Crossplane 排障工具。Klaudia MCP 示例与 `komodorio/neocloud-sre-benchmark`（API 列出 1 star）都不是可运行的 SRE 控制面。
- `microsoft/sre-agent`：204 stars，MIT，主语言 PowerShell，`pushed_at` 2026-12-15。README 是 Azure SRE Agent 的文档、议题与实验入口，不是可嵌入源码。
- `alexei-led/k8s-mcp-server`：211 stars，MIT，已 archived，`pushed_at` 2026-02-27。描述是把 kubectl/helm/istioctl/argocd 包成 MCP。
- `fuzzylabs/sre-agent`：267 stars，MIT，Python，`pushed_at` 2026-12-07。定位是日志诊断 CLI，向导要求 Anthropic、GitHub、Slack 与 AWS 凭证，不是集群控制面。

## 核心开源项目对比

### 核实快照

| 仓库 | Stars | 语言 | License（API / 正文） | pushed_at (UTC) | 状态 |
| --- | ---: | --- | --- | --- | --- |
| [k8sgpt-ai/k8sgpt](https://github.com/k8sgpt-ai/k8sgpt) | 8396 | Go | Apache-2.0 | 2026-12-17 | 活跃 |
| [gke-labs/kubectl-ai](https://github.com/gke-labs/kubectl-ai) | 7613 | Go | Apache-2.0 | 2026-12-16 | 活跃；自 GoogleCloudPlatform 迁入 |
| [kagent-dev/kagent](https://github.com/kagent-dev/kagent) | 4752 | Go | Apache-2.0 | 2026-12-17 | 活跃；README 自述 CNCF 项目 |
| [HolmesGPT/holmesgpt](https://github.com/HolmesGPT/holmesgpt) | 4158 | Python | Apache-2.0 | 2026-12-17 | 活跃；README 自述 CNCF Sandbox |
| [robusta-dev/robusta](https://github.com/robusta-dev/robusta) | 3147 | Python | MIT | 2026-12-17 | 活跃；Classic 规则引擎 |
| [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server) | 2333 | Go | Apache-2.0 | 2026-12-17 | 活跃；工具面，不是 Agent |
| [kubeshop/botkube](https://github.com/kubeshop/botkube) | 2311 | Go | MIT | 2024-12-11 | ChatOps；代码停更 |
| [keephq/keep](https://github.com/keephq/keep) | 12635 | Python | SPDX `NOASSERTION`；根目录 MIT，`ee/` 为企业订阅许可 | 2026-12-16 | 活跃 |
| [sozercan/kubectl-ai](https://github.com/sozercan/kubectl-ai) | 1192 | Go | MIT | 2025-01-27 | 另一项目：用 LLM 生成 manifest |
| [VersusControl/versus-incident](https://github.com/VersusControl/versus-incident) | 986 | Go | MIT | 2026-12-17 | 活跃 |
| [William-Lu-stack/Flawless](https://github.com/William-Lu-stack/Flawless) | 732 | Python | SPDX `NOASSERTION`（未展开 LICENSE 正文） | 2026-08-14 | README 称 CISRE；代码停在 8 月 |
| [incidentfox/incidentfox](https://github.com/incidentfox/incidentfox) | 652 | Python | SPDX `NOASSERTION`；核心 Apache-2.0，安全层 BSL 1.1 | 2026-03-03 | **archived** |
| [Arvo-AI/aurora](https://github.com/Arvo-AI/aurora) | 490 | Python | Apache-2.0 | 2026-12-17 | 活跃 |
| [mezmo/aura](https://github.com/mezmo/aura) | 418 | Rust | Apache-2.0 | 2026-12-17 | 活跃 |
| [k8sgpt-ai/k8sgpt-operator](https://github.com/k8sgpt-ai/k8sgpt-operator) | 494 | Go | Apache-2.0 | 2026-12-15 | 集群内持续扫描 |
| [a2wio/lucas](https://github.com/a2wio/lucas) | 360 | HTML | MIT | 2026-06-08 | 默认可自动修复 |
| [rainyZhou2/SreAgentHarness](https://github.com/rainyZhou2/SreAgentHarness) | 301 | Go | Apache-2.0 | 2026-12-16 | 只读了 README 开头 |
| [feiskyer/kube-copilot](https://github.com/feiskyer/kube-copilot) | 235 | Go | Apache-2.0 | 2025-11-21 | kubectl 插件 + MCP |
| [swapnildahiphale/OpenSRE](https://github.com/swapnildahiphale/OpenSRE) | 192 | Python | Apache-2.0 | 2026-12-17 | 记忆与图谱 |
| [opsmate-ai/opsmate](https://github.com/opsmate-ai/opsmate) | 122 | Python | MIT | 2025-05-17 | 停更 |
| [Tracer-Cloud/opensre](https://github.com/Tracer-Cloud/opensre) | 18420 | Python | Apache-2.0 | 2026-12-17 | 见下方星标注记 |
| [Arvo-AI/aurora-lab](https://github.com/Arvo-AI/aurora-lab) | 1 | Shell | 未单列 | 2026-12-07 | Aurora 的故障实验场 |

`Tracer-Cloud/opensre` 创建于 2026-01-13，API 同时给出 forks 2328、`subscribers_count` 71、open issues 31。Star 数真实，但不能把它读成「最成熟的 K8s SRE」。README 的第一定位是 CI/CD 可靠性 Agent，Kubernetes 是附加集成。

### 七维对照

维度：定位、探测/采集、诊断推理、MCP/工具、修复与安全、Token/上下文、部署复杂度。推理模式用任务单中的四类：规则分析器、ReAct（工具循环）、图谱、多 Agent。

| 项目 | 定位 | 探测/采集 | 推理模式 | MCP/工具 | 修复与安全边界 | Token/上下文 | 部署 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| k8sgpt | 扫描集群并用英文解释已知故障模式 | 内置分析器扫 Pod、PVC、Service、Event、Ingress、Deployment、Node、Webhook、ConfigMap 等；可选 HPA、日志、Gateway API、OLM、Karpenter | 规则分析器先出结论；`--explain` 才调 LLM | `k8sgpt serve --mcp`。README：12 tools、3 resources、3 prompts。写权限本次未逐工具核对 | 诊断产品。匿名化不覆盖 Event/Pod；API key 明文落在本地 yaml。README 建议生产用本地模型 | 分析器先把对象压成错误文本；可用 S3/Azure/GCS 缓存解释 | 低：CLI。中：operator 做持续扫描 |
| HolmesGPT | 跨可观测性数据找根因；Operator 可后台值守 | 告警来自 Alertmanager、PagerDuty、Opsgenie、Jira；toolset 覆盖 K8s、Prometheus、Loki、Tempo、云 API、数据库等 | 单 Agent 工具循环。README 称为 agentic loop | 大量内置 toolset，部分走 MCP（AWS、Azure、GCP、GitHub、K8s remediation 等） | README 同时写「默认只读、尊重 RBAC」和可选 Kubernetes Remediation MCP（scale、rollback、改资源），GitHub MCP 可开 PR | 服务端过滤、JSON 树裁剪、输出转换、按工具内存上限、大结果落盘、输出预算 | 低到中：CLI 可无 K8s；Operator 跑在集群内 |
| Robusta | Prometheus 告警增强与规则自愈。AI RCA 指向 HolmesGPT | Alertmanager webhook；K8s 原生触发（OOM、失败 Job）；变更跟踪 | 规则分析器 / playbook。AI 是外挂 | 通知 sink 与富化集成，不是 MCP 框架 | 可配置 self-healing。规则动作仍是写操作，不因「非 LLM」而自动安全 | 富化时附带日志与图，避免把调查整段交给模型 | 中：Helm，可捆绑 kube-prometheus-stack |
| Keep | 告警 AIOps：去重、关联、富化、工作流 | 大量 provider 拉告警；含 Kubernetes、AKS、GKE、OpenShift、Argo CD、Flux | 声明式工作流，不是 ReAct。AI 用于关联与摘要 | provider 而不是 MCP 生态；含 Bash、SSH、Python | 动作用 YAML 表达，README 举例包括改工单、通知、重启服务器 | 工作流只把告警字段注入模板，不维持长工具轨迹 | 高：Compose 或 K8s，另有 SaaS |
| kubectl-ai | 自然语言驱动 kubectl 的交互助手 | 使用本机 kubeconfig，不自带采集器 | 工具循环。默认 `maxIterations: 20` | 内置 `kubectl` 与 `bash`；可作 MCP client/server，并聚合外部 MCP | 改资源默认要确认（`skipPermissions: false`）。HTTP MCP 默认无认证，README 写明能跑 kubectl 和 bash | 交互多轮；可持久化并恢复 session；`reset` 清上下文 | 低：单二进制 / krew / 容器 |
| kagent | 在 K8s 上构建和托管 Agent 的框架，不是现成 SRE | 自身不采集业务指标；靠所连 MCP 工具 | 多 Agent：Agent CRD、subagents、A2A | 自带 K8s、Istio、Helm、Argo、Prometheus、Grafana、Cilium 等 MCP；`RemoteMCPServer` 可共享 | 安全取决于工具与 Harness（Go/Python ADK、Codex、Claude 或自定义）。框架不提供 R0–R3 门禁 | Session 存 PostgreSQL，可暂停、恢复、checkpoint、fork | 高：Controller、PostgreSQL、Substrate、UI |
| Aurora | 告警驱动的多 Agent 调查、RCA、复盘，可开修复 PR | PagerDuty、Datadog、Grafana、Opsgenie、incident.io、CloudWatch 等；K8s 可上传 kubeconfig | LangGraph 多 Agent + Memgraph 基础设施图谱 | README 称 30+ 工具，含 kubectl/aws/az/gcloud；并提供 MCP server | 命令在带 NetworkPolicy 的沙箱 Pod 中执行。README：37 条 SigmaHQ 签名、NeMo 输入轨、组织级命令策略。三角色 RBAC | 图谱用于爆炸半径，不是上下文裁剪方案。长调查靠 Artifacts | 高：Flask、Celery、Next.js、Memgraph、Vault、PostgreSQL、Redis |
| Aura | 可配置的多 Agent SRE 运行时，强调审批与追踪 | 由操作者接入的 MCP 与工具，不绑定一种采集器 | 多 Agent；依赖感知的任务执行 | MCP：Streamable HTTP、SSE、STDIO；可接 Qdrant 或 Bedrock Knowledge Base | 敏感工具可要求对话内或 webhook 批准；拒绝、超时、传输失败 fail-closed。凭证若被替换进 prompt 字段会进入模型上下文 | 过大工具结果落盘再按需读取；Agent Skills 按需加载 | 低到中：安装脚本 + 本地 CLI；可嵌 Rust 核心 |
| Versus | 只读发现 K8s 异常，并对日志做「新错误」检测 | 只读列工作负载、变更、Helm/GitOps；webhook 接收 Alertmanager 等 | 规则/统计检测 + 只读问答。不是修复 Agent | DevOps Agent Chat 使用只读工具。README 未把 MCP 作为主接口 | K8s AIOps 节写明不改集群。指标、链路与告警疲劳降噪标为 Enterprise | 证据挂在 issue 时间线上，而不是无限工具日志 | 中：单服务，状态可落本地文件或 PostgreSQL |
| Aurora 之外的闭环样本 | Flawless README 把产品称为 CISRE：取证、审批、执行、同目标回读。SreAgentHarness README 强调批准变更并用恢复目标重放事故 | Flawless：K8s 为完整闭环；VM/主机写成「合同就绪」而非已接入。Harness 开头示例是模拟指标 | 两者都把「执行成功」与「恢复被证明」拆开 | 本次未逐项读工具表 | Flawless 的 SPDX 为 `NOASSERTION`，只吸收语义，不复制代码。Harness 只核实了 README 开头 | 未在 README 开头看到独立的输出预算设计 | Flawless 停更于 2026-08。Harness 可 Helm，存储 SQLite 或 PostgreSQL |
| Tracer OpenSRE | 先是 CI 可靠性 Agent，README 后半声明也能查生产事故 | CI 日志、提交、部署；可接 K8s、Grafana、Alertmanager、Datadog、GitHub 等 | 工具循环。README 称已去掉旧的 graph/chain 层 | 集成表含 MCP 与 GitHub MCP | 可选把修复推到 PR，或执行 remediation。标识符脱敏是可选步骤。遥测默认可关 | REPL 有 `/compact`、`/cost`、`/resume` | 中到高：要账号或 gateway；自托管需自选 MODE 与数据库 |
| swapnildahiphale/OpenSRE | 带情节记忆的自托管调查 Agent | README 称 51 个 skill（Datadog、Grafana、PagerDuty、ES、K8s、AWS 等） | 多 Agent（Claude Agent SDK：主调查者调用专家）+ Neo4j 图谱与情节记忆 | skill 目录，不是本次核实的 MCP 主样本 | `make dev` 的 simple-mode 是明文 HTTP、无限流、无沙箱。README 要求暴露前先看 SECURITY.md | 调查中途 `memory-search` 召回历史打法，避免每次重塞 runbook | 高：Postgres、Neo4j、agent、Web |
| IncidentFox | Slack 里的自动调查与多专家 RCA | 告警、日志、指标、代码库、Slack 历史；K8s 为 direct 或 agent | 多 Agent 路由；README 另有时间/拓扑/语义三层关联，以及 RAPTOR 检索 | skill 与脚本扩展。关联降噪「85–95%」是 README 自述，未复现 | 审批流、多团队 RBAC、SSO 在企业版。gVisor 沙箱与凭证代理属于 BSL 1.1，变更日 2030-02-18。仓库已归档 | Smart log sampling：先统计再抽样 | 高，且不可作为依赖 |
| kubernetes-mcp-server | 给任意 MCP 客户端用的 K8s/OpenShift 工具面 | 直接调 API，README 强调不是 kubectl 包装 | 无推理循环 | toolset 可开关：core、helm、kubevirt、Loki、Prometheus、告警、Korrel8r 等 | `read_only` 与 `denied_resources` 被 README 写成 best-effort；真正边界是该身份的 RBAC | 只开需要的 toolset，以缩小上下文、提高选工具准确度 | 低：npx/uvx/二进制，配在客户端侧 |
| Lucas | 集群内 Slack Agent，可定时扫描 | 扫 namespace 内 Pod 与日志 | 单 Agent。仪表盘记录 token | 环境变量驱动，未见 MCP | **交互模式默认 `SRE_MODE=autonomous`，可以修复**。只读要改成 `watcher`；Cron 只读要改成 `report` | README 提到 token 用量仪表盘，未见输出预算 | 中：集群内 SQLite。`pushed_at` 2026-06-08 |
| Opsmate | 自然语言 SRE copilot，可人机切换 | 本机、Docker、K8s runtime、远程 VM；内置 Prometheus 查询 | 工具循环（`solve` 输出思考过程） | 插件，不是 MCP 样本 | README 写明人类可接管。停更于 2025-05-17，不能当主机平面依赖 | 未见独立上下文预算 | 低：uv/pip/容器。operator 仓仅 2 stars |

Botkube（2311 stars，MIT）是 Slack/Discord 里执行 kubectl 与 helm 的 ChatOps，`pushed_at` 停在 2024-12-11。它说明「聊天窗口里直接给 kubectl」曾经是主流交互，也是 AegisFleet 不应默认打开的入口。

`sozercan/kubectl-ai` 与 `gke-labs/kubectl-ai` 同名不同物。前者 1192 stars，最后 push 2025-01-27，search 描述是用 LLM 生成 manifest。

## 架构模式提炼

开源侧没有项目实现 AegisFleet 的 10 态状态机。它们各自只覆盖其中一段。可复用的是分段方式，不是某个产品的循环本身。

```mermaid
flowchart TD
  detected["DETECTED 探针或告警"] --> correlated["CORRELATED 去重与拓扑归并"]
  correlated --> precheck["R0 规则预检"]
  precheck --> loop["INVESTIGATING 受预算的工具循环"]
  loop --> proposed["PROPOSED 证据、置信度、风险、回滚"]
  proposed --> l2["AWAITING_APPROVAL 即 L2"]
  proposed --> l3["RUNBOOK_AUTO 仅 L3 且 R1"]
  proposed --> l4["CODING_AGENT_PR 即 L4"]
  l2 --> executing["EXECUTING"]
  l3 --> executing
  l4 --> executing
  executing --> verifying["VERIFYING 同一目标的新证据"]
  verifying --> resolved["RESOLVED"]
  verifying --> rolled["ROLLED_BACK"]
```

五种已经出现的模式：

1. **规则分析器先行。** k8sgpt 的 analyzer 与 Robusta 的 playbook 在调用模型之前就选定故障类型和证据。这对应 `INVESTIGATING` 的确定性预检，成本稳定，也便于回归。LLM 只解释预检失败的对象，或在证据不足时才进入工具循环。
2. **单 Agent 工具循环（ReAct 一类）。** HolmesGPT、kubectl-ai、Opsmate、Tracer OpenSRE（README 称已去掉 graph/chain）都是「模型选工具、观察结果、再决定」。没有迭代上限和输出预算时，循环会吃满上下文或执行过多命令。kubectl-ai 把默认迭代写成 20；Holmes 把大结果挡在上下文之外。
3. **图谱。** Aurora 用 Memgraph 画依赖和爆炸半径；swapnildahiphale/OpenSRE 用 Neo4j 存服务拓扑和情节记忆。图谱改善 `CORRELATED` 的影响面，不替代预检。对单节点控制面，图数据库是第二阶段成本，不是第一天组件。
4. **多 Agent。** kagent 的 subagent 与 A2A、Aurora 的 LangGraph、IncidentFox 的专家路由、Aura 的 specialist team、OpenSRE 的主调查者调用子 Agent，都在按证据类型拆人。拆分有用的前提是工具域真的不同（集群 API、主机 SSH、CI、代码仓库）。在单一 K8s 只读工具集上拆多个 Agent，主要增加编排和 token。
5. **告警控制面与诊断器分离。** Keep 的去重关联、Robusta 的 smart grouping、Versus 的只读巡检与 webhook，解决的是 `DETECTED` 到 `CORRELATED`。它们不应该再内嵌一个不受限的 kubectl Agent。Keep 已经带有 Bash/SSH provider，混进诊断循环就会越过这条边界。

修复闭环上，README 说得清楚的只有少数项目，而且都指向同一缺口：执行回执不是恢复。Flawless README 写明 API 成功、模型声称成功、或旧实例仍健康，都不等于故障恢复，必须用同一目标的新证据满足恢复合同。SreAgentHarness 的 README 开头把「批准变更」和「按恢复目标重放」放在一起。Versus 的 K8s 路径则选择不写集群。这三份表述分别对应 `VERIFYING`、`AWAITING_APPROVAL`、以及 `L0`/`L1` 的只读底线。

上下文管理同样分成四档，而不是一个「长上下文模型」：

- 调用前裁剪：k8sgpt 分析器、kubernetes-mcp-server 的 toolset 开关
- 调用后截断或落盘：Holmes 的输出预算与落盘，Aura 把过大工具结果放在磁盘上再检索
- 硬上限：kubectl-ai 的 `maxIterations`，kube-copilot README 中的 `--max-tokens` 默认 2048
- 跨轮记忆：kubectl-ai session、kagent checkpoint、Tracer 的 `/compact`、OpenSRE 的 Neo4j 情节记忆

MCP 已经是工具协议的默认选项（Holmes、k8sgpt、kubectl-ai、kagent、Aurora、Aura、kubernetes-mcp-server），但 MCP 不是权限系统。kubernetes-mcp-server 写明只读开关是 best-effort，RBAC 才是边界。kubectl-ai 的 HTTP MCP 默认不认证。

## 对 AegisFleet 的复用与避坑结论

控制面跑在低开销的 `control-plane-hub` 上，同时管 K8s 与 Tailscale 主机。开源 K8s Agent 没有一个覆盖第二条平面，也没有一个应该整仓嵌进来。

复用时按状态机切层：

- **`DETECTED` → `CORRELATED`：** 吸收 Keep 的去重、过滤、关联字段，以及 Robusta 的 smart grouping 和变更跟踪。Versus 的只读集群巡检适合作为 `L0` 心跳之外的第二信号源，且其 README 写明这条路径不改集群。通知通道上，多数项目是 Slack；Versus 列出了 Lark，可作飞书 `HUMAN_TICKET` 的产品参照，不能当成飞书实现。不要部署完整 Keep：组件重，且 `ee/` 是订阅许可，根目录 MIT 不能自动覆盖企业目录。
- **`INVESTIGATING`：** 先跑 k8sgpt 式规则分析器，只对未解释的对象进入 Holmes 式工具循环。工具集按 R0 白名单装载，默认模仿 Holmes 的「只读 toolset + 输出预算」，而不是默认打开它的 Remediation MCP。迭代次数采用 kubectl-ai 这一类硬上限。主机、GPU、WSL2 没有可嵌入的对标主仓：Opsmate 的远程 VM runtime 概念最近，但 `pushed_at` 停在 2025-05-17。
- **`PROPOSED`：** 输出必须带证据、风险等级和回滚，而不是一段自然语言。Aura 把批准策略放进可审查的 TOML，拒绝、超时和传输失败 fail-closed，适合作为 `AWAITING_APPROVAL` 的行为参考。
- **`EXECUTING`：** `L2` 对应 kubectl-ai 的默认确认（`skipPermissions: false`）和 Aura 的人工批准。`L3` 只执行 Robusta 式确定性 playbook，且仅限 `R1`。`L4` 走 Holmes GitHub MCP / Aurora Actions 那种开 PR，对应 `CODING_AGENT_PR`，不在集群里直接 apply 未审查清单。kagent 适合将来托管多个受控运行时，不适合拿它的 Session 库替换 AegisFleet 自己的事件状态机。
- **`VERIFYING` / `ROLLED_BACK`：** 采用 Flawless README 的恢复合同语义，以及 SreAgentHarness 把重放目标写进运行时的方向。没有同目标验真的 playbook 不得进入 `L3`。

避坑：

1. **「README 写了 read-only」不是安全边界。** Holmes 同一篇 README 既声称只读，又列出可 scale、rollback、改资源的 Remediation MCP。kubernetes-mcp-server 把 `read_only` 写成 best-effort。kubectl-ai 内置 bash。Keep 工作流可以重启服务器并调用 Bash/SSH provider。
2. **默认自治是反模式。** Lucas 交互模式默认 `SRE_MODE=autonomous`。AegisFleet 的默认应是 `L0`/`L1`，写操作显式升级。
3. **不要把 Star 当选型排序。** Tracer OpenSRE 18420 stars、71 subscribers、创建于 2026-01-13，主场景是 CI。Flawless 732 stars 但 2026-08 后无 push，且 License SPDX 为 `NOASSERTION`。IncidentFox 652 stars 但已归档，审批与 gVisor 沙箱不在 Apache 核心里。
4. **同名仓库。** 两个 OpenSRE；两个 kubectl-ai；Holmes 与 kubectl-ai 都已迁仓。依赖和文档必须写 API 返回的 `full_name`。
5. **部分脱敏等于没脱敏。** k8sgpt README 承认 Event 与 Pod 分析器不做匿名化，Event 消息可能带名称；配置文件明文保存模型密钥。不能把这套匿名化当作发给外部模型的合规方案。
6. **ChatOps 直接执行 kubectl。** Botkube 已停更，但这仍是常见预期。聊天卡片只应触发 `HUMAN_TICKET` 审批，不携带 shell。
7. **多 Agent 和图谱默认过重。** Aurora 的 Memgraph、Vault、Celery，以及 kagent 的 Controller 加 PostgreSQL，都不适合放进 hub。第一阶段用 ownerRef、Service 和节点标签做影响面；专家拆分只在 K8s、主机、CI 三种工具域同时出现时启用。
8. **提示注入面已经写在 README 里。** 告警和日志是不可信输入。Aurora 用 NeMo 输入轨；Aura 警告不要把环境变量替换进 prompt 字段。具体护栏交给安全设计分片，诊断循环不能假设工具输出可信。
9. **Komodor 与 Azure SRE Agent 都不能当开源内核。** 前者没有可嵌入主仓，后者的 GitHub 仓是资源站。

给下游设计分片的接口约定：诊断引擎消费「分析器结果 + 预算内 R0 工具输出」，不消费原始日志全文；写工具与读工具分属不同 toolset，由 `R0`–`R3` 门禁装载；`L3` 动作必须登记回滚和验真探针；主机平面适配器自建，只复用 MCP/toolset 这种协议形状。

## 参考来源

以下 URL 均在 2026-12-17 经由 `gh api` 或 `gh search repos` 确认可解析。能力句对应的是这些仓库当日默认分支上的 README，不是二次转载。

- https://github.com/k8sgpt-ai/k8sgpt — 8396 stars，规则分析器与 MCP server
- https://github.com/k8sgpt-ai/k8sgpt-operator — 494 stars，集群内持续分析
- https://github.com/gke-labs/kubectl-ai — 7613 stars；`GoogleCloudPlatform/kubectl-ai` 的 API 归宿
- https://github.com/sozercan/kubectl-ai — 1192 stars，同名的 manifest 生成插件
- https://github.com/HolmesGPT/holmesgpt — 4158 stars；`robusta-dev/holmesgpt` 的 API 归宿
- https://github.com/robusta-dev/robusta — 3147 stars，规则富化与 self-healing
- https://github.com/keephq/keep — 12635 stars；根 LICENSE 为 MIT，`ee/LICENSE` 为企业订阅许可
- https://github.com/kagent-dev/kagent — 4752 stars，K8s 原生 Agent 框架
- https://github.com/Arvo-AI/aurora — 490 stars，LangGraph、Memgraph、沙箱执行
- https://github.com/Arvo-AI/aurora-lab — 1 star，Aurora README 指向的 K8s 故障实验场
- https://github.com/mezmo/aura — 418 stars，审批 fail-closed 与多 Agent 运行时
- https://github.com/VersusControl/versus-incident — 986 stars，只读 K8s AIOps 与 webhook
- https://github.com/containers/kubernetes-mcp-server — 2333 stars，可裁剪 toolset 的 K8s MCP
- https://github.com/Tracer-Cloud/opensre — 18420 stars，CI 可靠性 Agent，兼生产调查
- https://github.com/swapnildahiphale/OpenSRE — 192 stars，Neo4j 记忆；与 Tracer 无隶属
- https://github.com/incidentfox/incidentfox — 652 stars，archived，Apache 与 BSL 双许可
- https://github.com/opsmate-ai/opsmate — 122 stars，含远程 VM runtime，2025-05-17 后无 push
- https://github.com/William-Lu-stack/Flawless — 732 stars，恢复合同语义；License SPDX `NOASSERTION`
- https://github.com/rainyZhou2/SreAgentHarness — 301 stars，README 定位为批准变更并验证恢复
- https://github.com/a2wio/lucas — 360 stars，默认 autonomous 修复
- https://github.com/kubeshop/botkube — 2311 stars，ChatOps kubectl，2024-12-11 后无 push
- https://github.com/feiskyer/kube-copilot — 235 stars，MCP 与默认 max tokens 2048
- https://github.com/alexei-led/k8s-mcp-server — 211 stars，archived 的 kubectl 包装型 MCP
- https://github.com/komodorio/komoplane — search 385 stars，Crossplane 排障，不是 AI SRE Agent
- https://github.com/microsoft/sre-agent — 204 stars，Azure SRE Agent 资源仓，不是 Agent 实现
- https://github.com/fuzzylabs/sre-agent — 267 stars，日志诊断 CLI
