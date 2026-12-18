# 前沿工程博客与商业 AI SRE 架构调研

> 调研核实日期：`2026-12-17`。证据规范遵循 [docs/SPEC_CONTRACT.md](../SPEC_CONTRACT.md)。本文只记录当日用 HTTP 打开过的官方页面，以及页面正文里能对上的设计事实。厂商给出的时延、美元成本和内部质量分一律视为自述，不作为 AegisFleet 的验收数字。

## 调研范围

本文覆盖任务单点名的商业 AI SRE、云厂商运维 Agent，以及 Anthropic、Cloudflare、Tailscale 关于上下文工程、确定性护栏和线上可靠性的公开工程文章。开源 K8s Agent、Tailscale 组网实现、论文基准、社交视频和安全派单细则分别由其它分片负责，这里只抽出能直接约束产品形态的架构事实。

核实方式：对下列官方 URL 发起 GET，记录最终跳转与 HTTP 状态；对决定架构结论的页面再抽取正文。全部核心链接当日返回 200。无法在落地页正文确认的收购日期、套餐额度和 GA 时间，明确标成未核实，不补写。

### 名称漂移（避免下游沿用旧产品名）

| 任务单用名 | 2026-12-17 公开名称 | 本次核实 |
| --- | --- | --- |
| Datadog Bits AI SRE | Bits Investigation；处置面为 Bits Remediation | 博客与 `docs.datadoghq.com` 正文使用 Investigation / Remediation。旧博客 slug `bits-ai-sre` 仍返回 200 |
| AWS DevOps Agent | AWS Ops Agent (formerly DevOps Agent) | 用户指南标题原文即此。变更文档区分 Read-only actions 与 Directed actions |
| Amazon Q Developer 运维调查 | 现行入口是 CloudWatch investigations，并建议改看 Ops Agent | 2024-12-03 的 Q Developer operational investigation 预告页仍在，描述的是调查加建议 runbook |
| PagerDuty Advance | 文档称 PagerDuty AI；其中的 SRE Agent 名为 Paige | `docs.pagerduty.com` 页标题为 Paige (SRE Agent) |
| incident.io AI SRE | 文档产品名 Investigations | 营销页 `/solution/ai-sre` 与文档 How investigations work 均返回 200 |
| NeuBird / Hawkeye | 词汇表品牌为 NeuBird | 本次打开的词汇表正文没有出现 Hawkeye 旧名，不把改名史写成已核实事实 |
| Shoreline | www.shoreline.io 最终落到 NVIDIA 英文主页 | NVIDIA 主页未读到收购声明。`NVIDIA/terraform-provider-shoreline` 已归档，`pushed_at` 为 `2026-08-05T07:31:22Z`。不记载收购日期 |

未纳入深度拆解的对象：Dynatrace Davis、ServiceNow Now Assist 等任务单未点名的产品。它们只在 AWS / Azure 的集成列表里作为遥测来源出现。

## 商业与云厂商架构分类

商业方案可以收成四条流派。差异不在“有没有大模型”，而在数据平面归谁、写权限默认开不开、上下文在事故现场现查还是事先压好。

```mermaid
flowchart LR
    obs["Observability-Native"]
    cloud["Cloud Control-Plane-Native"]
    mcp["Independent MCP Swarm"]
    inc["Incident-Workflow-First"]
```

| 流派 | 代表 | 优势 | 劣势 | 对个人与小团队 |
| --- | --- | --- | --- | --- |
| Observability-Native | Datadog Bits Investigation | 指标、日志、链路、变更、源码在同一数据平面；假说可以对着遥测证伪；证据不足就标 inconclusive | 绑定自家观测栈。没有全量 APM 的 Tailscale 主机用不上这套查询面 | 只借假说循环、因果裁剪和处置分级，不自建商业级观测平台 |
| Cloud Control-Plane-Native | Azure SRE Agent、AWS Ops Agent、Gemini Cloud Assist | 资源图、IAM、活动日志是一等公民；推理与工具执行可以拆到不同计算边界；批准票能过期 | 云锁定。常驻代理按小时计费。k3s 与笔记本不在其资源模型中心 | 借只读身份、短时批准票和“做不到就改口头步骤”，不借订阅级写角色 |
| Independent MCP Swarm | Resolve、Traversal、Cleric、NeuBird | 不替换客户已有观测；工具用 MCP；调查与本机 shell 分开；修复可以停在建议或 PR | SaaS 信任边界。MCP 注解会缺、会矛盾。世界模型预计算对小规模过重。营销准确率不能当基准 | 借读写三档和“注解缺失不当成只读”。不做 PB 级因果索引 |
| Incident-Workflow-First | incident.io Investigations、PagerDuty Paige | 事故是对象，人在频道里纠偏；合并时间与生效时间分开；修复默认不合并、不发布 | 自己不存遥测，调查质量取决于接进来的后端。主机平面不是产品中心 | 最接近 AegisFleet 的交互壳：一个 Incident、一条证据、一次批准 |

Shoreline 不属于上面任何一条生成式流派。它留下的可核实事实是：官网已跳到 NVIDIA，执行面残留在已归档的 Terraform provider 里。它代表上一代“用平台托管 Agent 跑命令”的确定性操作产品。AegisFleet 要保留确定性 Runbook，同时禁止模型直接握住舰队级 shell。

## 代表性方案深度拆解

### Datadog Bits Investigation（Observability-Native）

调查文档写明：先形成根因假说，再查询遥测；结束时要么给出有证据的结论，要么在数据不够时标成 inconclusive。数据源包括 Metrics、APM traces、Logs、Dashboards、Events、Change Tracking、仅限 GitHub 的源码，以及 Watchdog、RUM、Error Tracking、Network Path、Database Monitoring、Continuous Profiler。变更跟踪和源码是调查输入，不是事后附件。

2026-01-12 工程文说明早期失败模式：工具调用变多以后，把全部工具结果塞进一次总结，输入 token 线性上涨，噪声盖住已经命中的那一次查询。现行做法按假说与告警之间的因果关系取数，复杂假说拆成子假说，没有证据就换支，而不是把日志、链路、指标一次灌进窗口。

2026-12 成本博文（厂商自述，非独立复测）写：ReAct 一代把平均调查成本降到约 6.50 美元；截至 2026 年 12 月，平均成本约 2.50 美元（较此前低 90%），平均时长约 2 分钟（短 82%），内部质量分相对 2026 年 3 月高 44%。同一时期的手段是模型路由，加上通过 Datadog MCP 写代码做查询、关联和摘要，让中间数据留在代码侧。后训练模型 Scout 1.0 被写成方向，不把“已全面替换前沿模型”写成事实。

Bits Remediation 把调查和执行拆开，基础设施动作三档：

1. Manual recommendations：从 Next Steps 复制命令（文档举例 `kubectl patch`），人在自己的 CLI 执行。
2. One-click actions：人点 Approve 后由 Bits 执行。Kubernetes 可用，AWS 为 Preview。没有覆盖该动作和目标资源的 guardrail，就不能执行。
3. Autonomous remediation（Preview）：Allow guardrail 覆盖时可以不等人批，发 Slack 通知，并写入 Action History。

代码修复默认生成建议，由人创建 PR 再审查合并；auto-push 是可选项。执行后用 Verify Resolution 看监控是否回到 OK，刚执行完可能仍显示 Not resolved yet，需要等窗口过去再查。这是“环境终态验真”，不是模型宣布恢复。

### Azure SRE Agent（Cloud Control-Plane-Native）

概览页把产品定义成连接 Azure 资源、观测、事故平台和代码仓库的调查与受控自动化，而不是另一套监控后端。扩展点包括 Skills、Custom agents、Python tools、MCP servers 和 Agent hooks。每个工具可设 allow / ask / deny。身份走托管身份和 Azure RBAC。

安全页把推理和执行拆开：推理在主运行时；文件、bash、代码分析和 MCP 工具在每代理独立的 micro VM；身份 sidecar 管凭据；网络代理管出站。工具进程按次拉起，凭据不进入推理上下文，原始日志也不另存一份。推理页写每个回合的循环最多 10 次，然后必须问人是否继续。

对 AegisFleet 有用的是这四层隔离（推理、沙箱、身份、出口），以及“回合有硬上限”。不应照搬的是订阅级常驻代理，以及任何把事件钩子默认成可自动写资源的配置。本次没有把 Azure 各页里的 Review、Autonomous、Reader 三种说法收成一台状态机，下游以安全页的隔离结构和推理页的 10 次上限为准。

### AWS Ops Agent 与 CloudWatch investigations

2025-12-02 以 AWS DevOps Agent preview 公开。2026-12-02 的演进博文把产品称为 AWS Ops Agent。当日打开的用户指南标题是 “AWS Ops Agent (formerly DevOps Agent)”。本次所读段落没有宣布 GA，因此不写 GA 日期。

Directed actions 文档把操作分成两类：Read-only actions 默认可用；会创建或修改资源的 Directed actions 要额外打开，并注册 elevated role。没有这些前提时，代理仍然只读调查，并给出手工步骤。Mitigation plan 按 stage 批准；批准卡 30 分钟内不答就过期，什么都不执行。检查步骤保持只读。不可回滚的动作会在批准卡上标出。

生产运维文档写：用自动发现的拓扑把指标、日志、链路、代码变更和发布历史串起来；遥测可以来自 CloudWatch，也可以经只读集成来自 Datadog、Grafana、New Relic、Splunk 等。集成文档建议这些第三方凭据只给读权限。

Amazon Q Developer 在 2024-12-03 的预告里，已经会扫 CloudWatch、CloudTrail、部署、配置变更和 AWS Health，给出假说，并建议 Systems Manager Automation runbook。那是“建议人去跑”，不是第二套写身份。AegisFleet 的 `RUNBOOK_AUTO` 只应对齐后来的 Ops Agent：默认手工，批准票短时有效，且只覆盖被点名的 stage。

### Gemini Cloud Assist investigations

调查是控制台里的一次 RCA，范围是单个项目或单个 App Hub 应用，不是常驻、自带独立云身份的值班代理。公开文档写：观察来自日志、配置、指标、程序性 runbook 和告警，并带源数据链接；不确定时给出多条假说；人可以改时间窗后重跑。创建调查使用调用者自己的权限，调查看得到的不超过这个人已经有的权限。

2026-04-10 起，创建、运行和编辑调查仅限 Premium Support，或经客户团队申请。此前的结果仍可查看。动态重跑结果可能不同。文档强调时间窗要准，否则跨事件关联会偏。

对小团队的降维是：调查身份等于人的只读权限，修复计划先生成、再由人显式执行；范围收成一个 namespace 或一个 Tailscale tag。不要做长生命周期的机器人管理员。

### incident.io Investigations（Incident-Workflow-First）

How investigations work 写明：调查不是单次提示，而是收集证据、形成假说、再拿代码和遥测检验，并随新证据修正。每条 finding 带 confidence。早期看起来成立的假说可以在后文被改掉。

代码文档把两件时间分开：合并的 PR 只说明变更存在；deploy change event 说明它何时真正上线。需要读代码时才 clone 相关仓库，放进用完即删、无入站网络的沙箱。连接为只读时，调查可以读和分析，不能写仓库。写权限用于起草修复，而不是在调查循环里直接发布。

这套“先索引、后 clone、合并时间不等于生效时间”可以直接搬到同时拥有 Git 提交、Helm 发布和 systemd unit 变更的小团队，而不必先上完整 APM。

### PagerDuty Paige（Incident-Workflow-First）

文档页标题是 Paige (SRE Agent)。在 Operations Console 使用 Paige 需要 AIOps 和 PagerDuty AI；在 Slack 或事故详情页使用只需要 PagerDuty AI。AIOps 负责告警分组、可能根因和变更关联，Paige 负责在这个事件对象上读 runbook 与上下文并给出处置建议。计费单位是 AI Actions，具体套餐额度本次不引用。

可借鉴的是分层：先用确定性规则把多条告警收成一个 Incident，再让模型读这一件事。没有事件层裁剪，模型会把抖动告警当成多次独立故障。Paige 博文里的 Deep Investigation 和自主解决，本次不把 preview 或 coming soon 写成 GA。

### Resolve、Traversal、Cleric、NeuBird（Independent MCP Swarm）

四家都把“调查”放在客户已有遥测之上，并用策略而不是提示词来限制写操作。公开架构并不都是对等 Agent 群，调用 MCP 的方式也不同。

**Resolve。** 工具权限三档：Blocked、Needs approval、Always allow，并记录 Action History。自建 MCP 必须标 `readOnlyHint` 和 `destructiveHint`。文档表格写明：只读注解为真且破坏性注解未设置或为假，当作读工具；两个注解都为真时由 Resolve 自行判定；`readOnlyHint` 为假则当作写工具。注解缺失不能默认成只读。GitHub 等需要审批的动作以审批人自己的身份执行，而不是悄悄退回共享凭证。

**Traversal。** 架构文写：通过现有系统的只读 API 采集，主机上不装 sidecar。Causal Indexer 在推理之前从 MELT 抽出依赖，避免事故现场把原始遥测整库交给模型。文中“一次评估超过 1000 条假说、10 跳以上”是厂商自述。MCP 文档写明另一条边界：agent-to-agent 模式下 Traversal 不在用户机器上执行命令，只返回下一步（例如某文件某一行，或一条 `kubectl logs`）；本地 Agent 用自己的权限决定是否执行。默认深度是 lightning，可用 `mode="default"` 加深，并用 `follow_up_session_id` 接着查。

**Cleric。** How Cleric Works 写：通过只读集成查询现有观测栈，结果发到 Slack。流程是触发、回忆、计划、取数、关联。保存的是调查轨迹，不落日志、指标和源码。技术页写：变更在 Slack 或 Teams 宣布后，最多跟踪 14 天，检查新告警、下游失败、指标回退和人工改回；验证结果写回 Decision Model。本次打开的技术页没有把“自动合并 PR”写成能力。

**NeuBird。** 词汇表把 Suggest / Recommend / Act 定义成任何调用方都要遵守的策略谱，而不是模型心情。Suggest：只调查并用文字描述修复。Recommend：给出具体命令或 diff，由点名的人批准，批准记入审计。Act：只执行事先约定的类别，爆炸半径有界，每条动作连同证据进入审计。页面同时写：任何级别的执行都要有审计能出示的批准，可以是逐次批准，也可以是事先按类别批准。模型不能自己从 Suggest 升到 Act。

### Shoreline 残留

www.shoreline.io 在 2026-12-17 跳到 NVIDIA 英文主页。主页正文没有被本次摘成收购声明。可引用的工程残留是 GitHub API：`NVIDIA/terraform-provider-shoreline` 的 `archived` 为 true。Op 语言细节存在于本次没打开的文档站，因此不写入已核实设计。对 AegisFleet 的含义只剩一句：检测条件和动作应该是可审计对象；执行器转发白名单命令。不要把 LLM 接上可以管道到整个机群的 shell。

### 工程博客：上下文、护栏、可靠性

**Anthropic 上下文工程（2025-09-29）。** 上下文是每次采样带上的全部 token。上下文工程是每一轮重新挑选，不是写一次系统提示。token 变多会 context rot，召回变差。长任务用压缩、窗口外的结构化笔记，以及子 agent：子 agent 可以大量检索，只把压缩结果交回主 agent。最容易膨胀的是历史工具结果。

**Anthropic Managed Agents（2026-04-08）。** 把 agent 拆成三块可替换部件：append-only 的 session（发生过的事件日志）、无状态 harness（调模型并把工具调用路由出去）、sandbox（跑代码和改文件）。容器崩溃后 `wake(sessionId)`，用事件日志从最后一条接着做。这是推理与执行解耦的直接蓝图。文中同时提醒：写进 harness 的“模型做不到所以要补丁”会过期，模型变强以后旧补丁会变成负担。

**Cloudflare Code Mode（2025-09-26）。** 让模型写代码调用 MCP，而不是把每次工具的中间结果都读进上下文。中间数据留在执行环境，模型只看最终需要的结果。同月的 Cloudflare 故障复盘（2025-11-18）提供了确定性护栏的反例：权限变更让 Bot Management 的 feature file 体积大约翻倍，超过路由软件的大小上限后进程 panic，并扩散到网内机器。恢复动作是把该配置回滚到 last-known-good。2025-12-19 的 Code Orange: Fail Small 把事故之后的目标定义为缩小单次失败的影响面。控制面配置要有硬上限，坏版本应被拒绝，而不是打满全网。

**Tailscale 与 Agent 身份（2026-12-14）。** 文章记录：用用户自己的身份连上内网时，`tsnet` 的 whois 看到的是这个人，不是 agent。agent 需要单独身份。示例用 `tag:muse` 与 `tag:connector` 把 agent 节点和 MCP 连接器分开，且只有管理员能给这些 tag。网络策略能限制 agent 碰到哪台机器的哪个端口；提示词里的“请只调用安全工具”不是护栏。

## 生产落地核心教训

1. **全量总结会毁掉已经找到的根因。** Datadog 早期把多次工具结果一次性交给总结提示，token 随调用线性增长，正确的那一次查询被旁边的噪声盖住。调查循环必须按当前假说取数。
2. **证据不足要允许无结论。** Bits 会把调查标成 inconclusive。incident.io 的 finding 带置信度，并且允许后文推翻前文。禁止模型在超时前硬给一个根因。
3. **合并时间不是生效时间。** incident.io 用 deploy 事件把“已合并”和“已上线”分开。只搜最近 commit 会把还没发布的变更，或已经跑了很久的变更，错当成根因。
4. **写操作是另一层系统。** Datadog 没有 guardrail 就不能做基础设施动作，自主执行仍是 Preview。AWS 没有 elevated role 就只给手工步骤，批准卡 30 分钟过期。NeuBird 的 Act 只能做事先约定的类别。Resolve 在注解矛盾时不把工具当成只读。
5. **验真看环境，不看模型的句子。** Datadog 的 Verify Resolution 看监控是否回到 OK，并承认刚执行完可能仍未恢复。Cleric 在变更宣布后最多看 14 天的告警、下游和人工改回。Anthropic 的 session 日志让“做了什么”可以重放，但恢复与否仍要外部信号。
6. **回合数和 token 必须有硬顶。** Azure 每回合最多 10 次工具循环，然后问人。Cloudflare 与 Datadog 都把中间结果留在代码侧，避免上下文随端点或日志体积上涨。Anthropic 用压缩和子 agent 交回摘要来对抗 context rot。多 agent 只适合互不依赖的检索，不适合强耦合的根因链。
7. **身份不能继承值班人。** Tailscale 的 whois 实验说明：借用人类登录态，审计就记在人名下，权限也等于这个人的全部权限。Azure 把凭据放在 sidecar，不放进推理上下文。Traversal 不在用户机器上执行命令。
8. **控制面故障不能打满数据面。** Cloudflare 的 feature file 没有大小拒绝，坏配置被传播到全网。小团队的控制面（策略、Runbook、队列）同样需要 last-known-good 和爆炸半径上限。一次错误的自动修复不应重启所有节点。
9. **Harness 里的补丁会过期。** Managed Agents 文指出，针对某一模型弱点写的流程，在下一代模型上可能变成负担。自治等级和白名单动作要放在数据里，便于关掉，而不是焊死在提示词里。
10. **营销数字不能当门禁。** Datadog 的 2.50 美元、Traversal 的千条假说、各家的 MTTR 百分比都是厂商自述。AegisFleet 的准入看 Post-Check 是否通过、误处置次数和 token 是否触顶。

## 对 AegisFleet 的差异化启示

AegisFleet 的用户是同时维护 Tailscale 异构主机和小型 Kubernetes 的个人或小团队，不是 Datadog 或 Azure 的平台租户。商业方案里该降维继承的是控制结构，不是数据平面。

默认形态对齐 Incident-Workflow-First 的事故对象，加上 Observability-Native 的假说循环，再加上云厂商的身份隔离。不自建全量 APM，不部署按小时计费的常驻云代理，不让模型握住任意 SSH。

### 代码变更关联

变更索引是独立于遥测查询的一层，字段至少包括：

- `change_id`、来源（git、Helm、systemd unit、Compose、人工变更单）
- `merged_at` 与 `effective_at`（发布、配置下发或服务重启完成的时间）
- 影响对象：服务名、namespace、Tailscale tag 或主机角色
- 短摘要、触及路径、是否已回滚

调查先查索引。摘要和路径对得上症状，才读取 diff 或 unit 文件。症状早于 `effective_at` 的变更应被标成 invalidated，而不是因为“最近有发布”就当成根因。Tailscale 节点和 K8s workload 使用同一套标签，否则变更对不上告警。

### 分层上下文裁剪

每一层只在上一层不够时才打开，对应 Anthropic 的“最小高信号 token 集合”和 Datadog 的因果取数：

1. 事件信封：告警名、时间窗、受影响 tag、已去重的相关告警。这是 PagerDuty 先分组、再调查的降维版。
2. 变更索引命中，默认只带摘要，不带完整 diff。
3. 当前假说需要的指标点、日志行或 `kubectl` 事件。执行器先聚合，再把短结果送回模型。
4. 按需片段：单个文件 diff、单次 journal、单条 trace。用完不保留在下一轮上下文里。
5. 窗口外笔记：上次 Incident 的结论、Runbook 名、已被否定的假说。否定项留在审计轨迹，不进最终报告正文。

子 agent 只用于互不依赖的只读检索，例如同时看一个 namespace 和一台 GPU 节点。强耦合的因果链留在主循环，避免把 token 乘上去却对不齐证据。

### 推理与执行解耦

对齐契约里的状态机，而不是对齐某一家的 Autonomous 开关：

| 阶段 | 允许做什么 | 对齐的商业做法 |
| --- | --- | --- |
| `INVESTIGATING` | 仅 `R0`：查询、日志、`kubectl get/describe`、`tailscale status` | AWS 默认只读；Gemini 使用调用者权限；Cleric 默认只读查询 |
| `PROPOSED` | 假说、证据、置信度、风险等级、回滚方案、建议命令 | Datadog Next Steps；NeuBird Recommend |
| `AWAITING_APPROVAL` | 人批一条命令、一批对象、一个过期时间 | AWS 批准卡 30 分钟过期；Datadog One-click |
| `EXECUTING` | `L3` + `R1` 走 `RUNBOOK_AUTO`；`L2` 走人批后的同一执行器；`L4` 走 `CODING_AGENT_PR` | NeuBird Act 只覆盖事先约定的类别；incident.io 写权限停在 PR |
| `VERIFYING` | 用原告警、探针或监控是否恢复做 Post-Check | Datadog Verify Resolution |
| `ROLLED_BACK` / `ESCALATED` | Post-Check 失败或超时未批 | Cloudflare 回滚到 last-known-good；Azure 10 次循环后问人 |

`R3`（ACL、密钥、删数据、任意未白名单 shell、重启控制面宿主机）永远不能进入 `L3`。Agent 使用独立 Tailscale tag，whois 必须显示 agent 身份，而不是值班人。凭据留在执行器，不进模型上下文。执行器无状态，进度写在 append-only 的 Incident 事件日志里，进程崩溃后从最后一条事件恢复，而不是让模型重想一遍已经做过的写操作。

```mermaid
flowchart TD
    det["DETECTED"] --> cor["CORRELATED"]
    cor --> inv["INVESTIGATING 只读"]
    inv --> prop["PROPOSED 证据包"]
    prop --> gate{"风险与自治等级"}
    gate -->|"L1 或置信度不足"| human["HUMAN_TICKET"]
    gate -->|"L2"| wait["AWAITING_APPROVAL"]
    gate -->|"L3 且 R1"| auto["RUNBOOK_AUTO"]
    gate -->|"L4"| pr["CODING_AGENT_PR"]
    wait --> exe["EXECUTING"]
    auto --> exe
    pr --> exe
    exe --> ver["VERIFYING"]
    ver -->|"探针恢复"| ok["RESOLVED"]
    ver -->|"Post-Check 失败"| rb["ROLLED_BACK"]
    human --> esc["ESCALATED"]
```

### Token 成本封顶

小团队没有 Datadog 那种“单次调查 2.50 美元”的平台内优化，只能把预算写成策略：

- 每个 Incident 的调查回合上限对齐 Azure 的 10 次。到顶后进入 `AWAITING_APPROVAL` 或 `ESCALATED`，不允许模型自己续费式循环。
- 单次工具返回有字节上限。超限由执行器截断并注明被截断，不把原始日志推回上下文。
- 工具定义保持少而边界清晰。新增一个与旧工具重叠的查询入口之前，先删掉旧的。这是 Anthropic 工具文和上下文工程文的同一结论：工具集过大，模型无法决定该用哪个。
- 能用确定性查询回答的问题（磁盘、重启次数、Pod 状态）不调用模型。模型只在假说排序和 Runbook 选择时出现。
- 证伪查询单独计数。为了把置信度从低抬到高而无限补查，是小团队最容易打光预算的路径。

### 下游衔接

- 架构设计：变更索引字段、五层上下文、session 日志与无状态执行器。双平面共用 tag，而不是为 K8s 和 Tailscale 各做一套调查循环。
- 安全与派单：工具三档对应 allow / ask / deny；`R3` 固定 deny 自动执行；批准票含命令、对象、过期时间；审计记录发起者身份。
- 产品：一个 Incident 一条会更新的证据摘要，人可以否定某条假说。默认把命令交给人复制，而不是默认 Autonomous。
- 评测与路线图：门禁用 Post-Check 通过率和误处置，不用厂商 MTTR。`L1` 只读上线先于任何 `L3`。

## 参考来源

以下 URL 均于 2026-12-17 经 GET 确认最终状态为 HTTP 200。标注“正文已抽取”的条目，结论来自当日读到的页面文字；其余条目只证明页面存在，不额外引申。

1. Datadog Bits Remediation（正文已抽取，三档处置与 guardrail）：https://docs.datadoghq.com/bits_ai/bits_remediation/
2. Datadog Investigate Issues（正文已抽取，假说、inconclusive、Change Tracking、GitHub 源码）：https://docs.datadoghq.com/bits_ai/bits_investigation/investigate_issues/
3. How we built an AI SRE agent that investigates like a team of engineers（正文已抽取因果取数与 token 线性增长，2026-01-12）：https://www.datadoghq.com/blog/building-bits-ai-sre/
4. Bits investigations are faster, more accurate, and cost less（正文已抽取 6.50 / 2.50 美元与约 2 分钟，厂商自述）：https://www.datadoghq.com/blog/bits-investigations-cost-speed-accuracy/
5. Introducing Bits Investigation（页面存在，2025-06-10 发布文）：https://www.datadoghq.com/blog/bits-ai-sre/
6. Deeper reasoning, twice as fast（页面存在，2026-03-05）：https://www.datadoghq.com/blog/bits-ai-sre-deeper-reasoning/
7. Find and fix production issues autonomously with Bits AI（页面存在，2026-11-30）：https://www.datadoghq.com/blog/bits-ai-autonomous-ops/
8. Azure SRE Agent overview（页面存在；扩展点与工具策略见该文档族）：https://learn.microsoft.com/en-us/azure/sre-agent/overview
9. Azure SRE Agent security overview（正文已抽取 micro VM、identity sidecar、凭据不进推理上下文）：https://learn.microsoft.com/en-us/azure/sre-agent/security-overview
10. Agent Reasoning in Azure SRE Agent（正文已抽取每回合最多 10 次）：https://learn.microsoft.com/en-us/azure/sre-agent/agent-reasoning
11. Working with directed actions（正文已抽取只读默认、Directed actions、无 elevated role 时只给手工步骤）：https://docs.aws.amazon.com/devopsagent/latest/userguide/working-with-devops-agent-working-with-directed-actions.html
12. Running a mitigation plan（正文已抽取 stage 批准与 30 分钟过期）：https://docs.aws.amazon.com/devopsagent/latest/userguide/mitigation-plans-running-a-mitigation-plan.html
13. AWS Ops Agent evolution blog（页面存在，2026-12-02）：https://aws.amazon.com/blogs/mt/aws-ops-agent-evolution-of-aws-devops-agent/
14. About AWS Ops Agent（页面存在，标题含 formerly DevOps Agent）：https://docs.aws.amazon.com/devopsagent/latest/userguide/about-aws-devops-agent.html
15. CloudWatch investigations：https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Investigations.html
16. Amazon Q Developer operational investigation preview（2024-12-03，页面存在）：https://aws.amazon.com/about-aws/whats-new/2024/12/amazon-q-developer-operational-investigation-preview/
17. Gemini Cloud Assist investigations：https://docs.cloud.google.com/cloud-assist/investigations
18. Gemini Cloud Assist overview：https://docs.cloud.google.com/cloud-assist/overview
19. Create a Gemini Cloud Assist investigation（2026-04-10 支持合同限制与调用者权限见该文档族公开页）：https://docs.cloud.google.com/cloud-assist/create-investigation
20. incident.io How investigations work（正文已抽取假说、证据、confidence）：https://docs.incident.io/investigations/how-investigations-work
21. incident.io Code（正文已抽取合并与部署时间、沙箱 clone、只读不能写仓库）：https://docs.incident.io/nexus/code/overview
22. incident.io AI SRE 营销页（页面存在）：https://incident.io/solution/ai-sre
23. PagerDuty Paige (SRE Agent)（正文已抽取 AIOps 与 PagerDuty AI 的入口差异）：https://docs.pagerduty.com/ai-automation/advance/sre-agent
24. Meet Paige（页面存在，2026-11-03）：https://www.pagerduty.com/blog/ai/meet-paige-sre-agent/
25. Resolve tool permissions（正文已抽取三档权限与 MCP 注解）：https://docs.resolve.ai/tool-permissions
26. Resolve agent harness 博文（页面存在）：https://resolve.ai/blog/6-pillars-of-agentic-harness-needed-for-investigations
27. Inside Traversal's Architecture（正文已抽取只读 API、无 sidecar、Causal Indexer；规模数字为厂商自述）：https://www.traversal.com/blog/inside-traversals-architecture-what-it-takes-to-find-root-cause-at-scale
28. Traversal MCP（正文已抽取不在用户机器执行、lightning 默认深度）：https://docs.traversal.com/using-traversal/mcp
29. Cleric technology（正文已抽取最多 14 天验证与 Decision Model）：https://cleric.ai/technology
30. How Cleric Works（正文已抽取只读查询、不落观测数据、Slack 流程）：https://docs.cleric.ai/meet-cleric/how-cleric-works
31. NeuBird Suggest / Recommend / Act（正文已抽取三档与有界爆炸半径）：https://neubird.ai/glossary/suggest-recommend-act
32. NeuBird 概念概览（页面存在）：https://docs.neubird.ai/concepts/overview/
33. Shoreline 官网跳转终点（NVIDIA 主页，未核实收购声明）：https://www.nvidia.com/en-us/
34. NVIDIA/terraform-provider-shoreline（GitHub API：archived true）：https://github.com/NVIDIA/terraform-provider-shoreline
35. Effective context engineering for AI agents（正文已抽取 context rot、压缩、子 agent，2025-09-29）：https://www.anthropic.com/research/effective-context-engineering-for-ai-agents
36. Scaling Managed Agents（正文已抽取 session、harness、sandbox 与 wake，2026-04-08）：https://www.anthropic.com/research/managed-agents
37. Building effective AI agents（页面存在，2024-12-19）：https://www.anthropic.com/research/building-effective-agents
38. Writing effective tools for agents（页面存在，2025-09-11）：https://www.anthropic.com/research/writing-tools-for-agents
39. Code execution with MCP（页面存在，2025-11-04）：https://www.anthropic.com/research/code-execution-with-mcp
40. Cloudflare Code Mode（正文已抽取中间结果不进模型，2025-09-26）：https://blog.cloudflare.com/code-mode/
41. Cloudflare Code Mode MCP 后续文（页面存在，2026-02-20）：https://blog.cloudflare.com/code-mode-mcp/
42. Cloudflare 2025-11-18 故障复盘（正文已抽取 feature file 体积、panic、回滚 last-known-good）：https://blog.cloudflare.com/18-november-2025-outage/
43. Code Orange: Fail Small（页面存在，文内日期 2025-12-19）：https://blog.cloudflare.com/fail-small-resilience-plan/
44. How to secure AI agent access to your Tailscale network（正文已抽取 whois 显示人类身份、tag 隔离，2026-12-14）：https://tailscale.com/blog/ai-agents-tailscale-identity-tags-policy
45. Tailscale 与 Aperture lethal trifecta（页面存在）：https://tailscale.com/blog/aperture-lethal-trifecta
46. Tailscale SSH（页面存在）：https://tailscale.com/blog/tailscale-ssh
