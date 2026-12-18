# AI SRE 前沿论文与评测基准深度调研（2024–2026）

> **文档归属**：Wave 1 调研分片 `res-papers`（遵循 [`docs/SPEC_CONTRACT.md`](../SPEC_CONTRACT.md) 全局规范）  
> **核实日期**：`2026-12-17`（全部论文元数据、arXiv ID、会议录用信息与 GitHub 仓库指标均经 `export.arxiv.org` API、OpenReview 论文集及 GitHub API 实测核验）

---

## 1. 调研范围与方法论

### 1.1 调研边界与核心问题

本报告聚焦 **2024–2026 年**（含部分 2023 年底奠基并于 2024–2025 年正式发表或持续迭代的基准）学术界与工业界研究院在 **AI SRE（Agentic Site Reliability Engineering）**、**AIOps 根因定位（Root Cause Analysis, RCA）**、**自主故障缓解与自愈（Autonomous Mitigation & Self-Healing）** 方向发表的核心论文与开源评测基准。调研重点回答以下三个工程核心问题：

1. **基准演进脉络**：评测范式如何从早期的静态运维知识问答（如 OpsEval）演进到数十 GB 级真实遥测检索推理（如 OpenRCA 1.0/2.0），再跃迁至支持全栈故障注入、环境背景噪声与状态验真的活体（Live）闭环环境（如 AIOpsLab、ITBench、SREGym、MicroRemed）？
2. **核心瓶颈拆解**：为何在代码生成基准（如 SWE-bench）已取得高解决率的同期前沿大模型，在贴近真实生产的活体 SRE 基准（如 ITBench SRE、OpenRCA、SREGym 高保真新故障集）上端到端成功率仍普遍停留在 **10%~40%**（在多要素根因、亚稳态与底层硬件故障上甚至跌至 **0%~18%**）？
3. **架构转化路径**：前沿论文提出的事务性无退化保证（Transactional No-Regression, TNR）、因果图与 LLM 混合推理、证据提取与推理解耦、多神谕（Multi-Oracle）状态验真等机制，如何直接转化为 `AegisFleet` 双平面控制面（Tailscale 异构主机群 + Kubernetes 集群）的诊断流水线、安全护栏与灰度晋级指标？

### 1.2 检索与核验方法

- **一手文献检索**：通过 `https://export.arxiv.org/api/query` 与 OpenReview / NeurIPS / ICML / ICLR / MLSys / EuroSys / ICSE 论文集核验精确标题、作者、提交与修订日期、实验表格与消融数据。
- **开源代码与榜单核验**：通过 GitHub API 核验官方开源仓库的活跃度、Star 数（截至 `2026-12-17`）、沙箱隔离机制与评测器（Evaluator/Oracle）源码。
- **严格事实纪律**：仅引用经过 API 或论文原文实测核实的实验数字与真实链接；对同一基准不同子集（如单故障无噪声移植集 vs 跨栈复合故障集）的得分差异给出精确口径说明。

---

## 2. 核心基准与论文全景（2024–2026）

### 2.1 三代 AI SRE 评测基准演进路线

2024–2026 年间，AI SRE 评测基准经历了从“考静态知识”到“考海量遥测检索”，再到“考带噪活体环境闭环操作与因果过程监督”的三次范式升级：

```mermaid
flowchart LR
    G1["第一代：静态知识与离线单模态<br/>OpsEval (2023-2025)<br/>RCAEval (WWW 2025)"] --> G2["第二代：海量多模态遥测与代码检索<br/>OpenRCA 1.0 (ICLR 2025)<br/>OpenRCA 2.0 (2026 因果过程监督)"]
    G2 --> G3["第三代：活体闭环环境与高保真复合故障<br/>AIOpsLab (MLSys 2025) / ITBench (ICML 2025)<br/>MicroRemed (2025) / SREGym (2026)"]
```

### 2.2 核心评测基准全景对比矩阵

下表汇总经 GitHub API 与论文原文核实的代表性评测基准（Star 数截至 `2026-12-17`）：

| 基准名称 | 机构与发表信息 | 官方仓库与规模 | 环境形态与遥测模态 | 覆盖任务与验证机制 | 前沿模型代表性实测表现（原文核实口径） |
| --- | --- | --- | --- | --- | --- |
| **AIOpsLab** | Microsoft & UIUC<br/>MLSys 2025 (`arXiv:2501.06706`)<br/>先导设计原则：SoCC 2024 (`arXiv:2407.12165`) | [`microsoft/AIOpsLab`](https://github.com/microsoft/AIOpsLab) (1,053 Stars)<br/>初版 48 题，扩展版 86 题 | **Live K8s 微服务环境**（DeathStarBench `SocialNetwork` / `HotelReservation` 等）；Agent-Cloud Interface (ACI) 提供 Metrics / Logs / Traces 与受控 Shell | Detection、Localization、RCA、Mitigation 四级独立评分 | 初版论文中 `GPT-4-w-Shell` 缓解率 **27.27%**，`ReAct (GPT-4)` **36.36%**，`Flash (GPT-4)` **54.55%**，`GPT-3.5` **0%**；Stratus 论文测得 13 道缓解题上 `ReAct (GPT-4o)` **23.1%**、`AOL-agent (GPT-4o)` **46.2%**、`Stratus (GPT-4o)` **69.2%** |
| **ITBench** | IBM Research & UIUC<br/>ICML 2025 (`arXiv:2502.05352`) | [`itbench-hub/ITBench`](https://github.com/itbench-hub/ITBench) (530 Stars)<br/>94 场景（ICML 版 102 场景：含 SRE 42、CISO 50、FinOps 2~10） | **Live K8s + VM 生产仿真栈**（OTel Astronomy Shop、Elasticsearch、RHEL9、Kyverno/OPA）；告警驱动 POMDP，支持遥测掩码（Masking）实验 | SRE（Diagnosis + Mitigation）、CISO 合规评估、FinOps 成本治理；采用 `pass@1` 与拓扑感知匹配 `NTAM` | 42 个 SRE 场景上最优基线 `GPT-4o` 诊断 `pass@1` 仅 **13.81%**，缓解 `pass@1` 仅 **11.43%**（Hard 难度缓解率 **0.00%**；后续 16 题榜单子集约 **25.0%**）；屏蔽 Trace 后缓解率暴跌至 **2.86%** |
| **SREGym** | UIUC, UToronto & ASU<br/>2026 (`arXiv:2605.07161` v4) | [`SREGym/SREGym`](https://github.com/SREGym/SREGym) (455 Stars)<br/>90 道精验活体题（47 类故障原语 × 139 服务可组合 3,623 对） | **高保真全栈 Live K8s 集群**（5 套云原生应用 + MongoDB/TiDB/Kafka/MySQL）；原生暴露 Prometheus、Loki、Jaeger、`kubectl` MCP Server；框架级周期背景噪声注入 | 端到端 Diagnosis + Mitigation；9 问 3 维 Checklist 诊断神谕（与专家一致性 $\kappa=0.90$）+ 客户端/系统双视角状态缓解神谕 | 虽在移植自旧基准的单故障无噪题上可达 ~60% E2E，但在 **SREGym 独有高保真新故障（内核/磁盘/亚稳态/并发故障）** 上 E2E 成功率骤降至：`Stratus (Sonnet-4.6)` **17.9%**（加噪后 **10.3%**）、`Codex (GPT-5.4)` **15.4%**、`Claude Code (Sonnet-4.6)` **28.2%** |
| **OpenRCA 1.0** | CUHK-SZ, Microsoft & Tsinghua<br/>ICLR 2025 ([OpenReview](https://openreview.net/forum?id=M4qNIzQYpd)) | [`microsoft/OpenRCA`](https://github.com/microsoft/OpenRCA) (466 Stars)<br/>335 个真实企业故障案例，**68.5 GB / 5.23 亿行**原始遥测 | 源自 Telecom、Bank、Market 三套企业级分布式系统的真实脱敏 Metrics、Traces、Logs（CSV 表）+ Docker 只读无网沙箱 Python 执行器 | 目标驱动（Goal-driven）定位 `{起效时间, 根因组件, 故障原因}` 7 类组合子任务（严格精确匹配） | 100K 长上下文采样法准确率仅 **3.28%~7.16%**；即便配备专用代码检索 `RCA-agent`，最优 `Claude 3.5 Sonnet` 仅解决 **11.34%**，`GPT-4o` **8.96%**，`Llama 3.1` **3.28%**；三要素全命中（Hard）所有模型均为 **0.00%** |
| **OpenRCA 2.0** | CUHK-SZ 等<br/>2026 (`arXiv:2606.27154`) | [`microsoft.github.io/OpenRCA`](https://microsoft.github.io/OpenRCA/)<br/>500 个跨系统故障实例（覆盖 27 类 Chaos 原语） | K8s 7 节点集群上 TrainTicket、OTel Demo、Hotel Reservation 的 Parquet 标准格式全量遥测 | 引入 **PAVE 前向因果验证协议**，同时评测结果层（EM/F1）与推理过程层（`Path Reachability`、`Node F1`、`Edge F1`） | 11 个前沿模型平均根因集合精确匹配（`EM`）仅 **20.7%**（平均 `F1` **34.1%**）；揭示“无根据诊断”——虽 76.0% 提及某正确服务，但仅 61.5% 能给出连通至告警节点的真实因果路径 |
| **MicroRemed** | Peking Univ. & Alibaba<br/>2025 (`arXiv:2511.01166`) | 覆盖 Online-Boutique、Train-Ticket、Simple-Micro 三套微服务平台 | Live K8s + Chaos Mesh 7 类高频微服务故障注入，限定 5 分钟闭环修复窗口 | 端到端微服务自动修复准确率（Remediation Accuracy, RA）与延迟权衡 | 9 款主流闭源/开源模型评测中，单轮生成 `SoloGen` 在多款模型上仅 **8.9%~12.0%**；引入状态感知反思的多 Agent 框架 `ThinkRemed` 整体亦仅 **16.5%~30.2%**（Easy 级别仍低于 50%，I/O 饱和故障近乎失效） |
| **OpsEval** | Tsinghua NetMan Lab<br/>2023–2025 (`arXiv:2310.07637` v5) | [`NetManAIOps/OpsEval-Datasets`](https://github.com/NetManAIOps/OpsEval-Datasets) (61 Stars)<br/>7,334 道多选题 + 1,736 道开放问答题 | 静态多领域运维知识题库（涵盖网络运维、5G、数据库、云原生与故障排查问答） | 多选准确率 + 专家高相关语义评分（与人类专家相关系数 0.9185） | 揭示基础模型具备良好的静态运维术语理解（头部模型选择题 >75%），但**静态 QA 分数无法转化为活体环境的交互排障能力** |
| **RCAEval & RCAtlas** | WWW 2025 (`arXiv:2412.17015`) &<br/>Peking Univ. 2026 (`arXiv:2610.35767`) | `RCAEval` 735 案例；`RCAtlas` 跨 8 大公开集严筛出 90 个高质量案例 | 统一多源 Metrics / Traces / Logs / K8s Events 表结构，剔除脏基线（69 例）与无证据死题（56 例） | 跨层级归一化 `PR@1` 与 `RR`（支持 Container $\to$ Pod $\to$ Service 拓扑向上对齐） | 在单故障离线定位集上，简洁 SQL/代码 Harness 达 **65%~77% PR@1**，反超写死流程的繁琐多 Agent 管线（**16%~53%**）；但 Pod/Node 级定位仍比 Service 级暴跌 **9~38 个百分点** |

---

### 2.3 核心方法与系统架构论文深度拆解

除评测基准外，2024–2026 年一批代表性系统论文直接攻克了自主修复安全性、K8s 编排控制、故障排障指南（TSG/SOP）执行与因果图融合问题：

#### 1) 事务性安全自愈与多 Agent 状态机：`STRATUS`（NeurIPS 2025，`arXiv:2506.02009`）
- **作者与机构**：Yinfang Chen, Jiaqi Pan, Jackson Clark, Yiming Su, Saurabh Jha, Tianyin Xu 等（UIUC & IBM Research，代码 [`xlab-uiuc/stratus`](https://github.com/xlab-uiuc/stratus)）。
- **核心贡献**：指出 SRE 领域最大的落地障碍不是“能否生成修复命令”，而是**修复动作具有状态副作用，失败尝试往往把故障集群推向更严重的嵌套雪崩态**。论文首次将 Alpern-Schneider 安全性质引入 Agentic SRE，形式化定义了**事务性无退化（Transactional No-Regression, TNR）**：
  - 定义系统状态严重度度量 $\mu(s) = w_1 |A| + w_2 |V| + w_3 |L|$（告警数 $|A|$、SLA 违约 $|V|$、节点/容量损失 $|L|$ 的加权和，全站不可用 $\mu(\bot)=\infty$）。
  - 将 Detection ($\alpha_D$)、Diagnosis ($\alpha_G$)、Mitigation ($\alpha_M$)、Undo ($\alpha_U$) 四个专职 Agent 置于**确定性状态机**（而非自由散漫的多 Agent 辩论）中调度。
  - 强制三大不变式：**写者互斥与资源集锁**（$\text{Admit}(P_i) \iff R(P_i) \cap R_{\text{locked}} = \emptyset$）、**有界风险窗口**（Bounded Risk Window $K=20$，实验证明超过 15 步后边际收益饱和）、以及基于声明式状态对账栈的**忠实回滚算子（Faithful Undo）**。若事务结束后 $\mu(s_{\text{post}}) > \mu(s_{\text{pre}})$，$\alpha_U$ 自动逆序回滚至事务前状态 $s_{\text{pre}}$，从而允许安全重试最多 9 轮。
  - **关键消融数据**：在 AIOpsLab 缓解任务上，`Stratus (GPT-4o)` 成功率为 **69.2%**；若关闭重试（No Retry）骤降至 **15.4%**；若允许重试但**不回滚残留脏状态（Naïve retry w/o undo）**，成功率仅为 **23.1%**——直接证明**没有自动回滚的重试几乎无法挽救已被污染的现场**。同时，其静态 Shell 约束器拦截了 `-it` 交互终端、`-f -` 标准输入阻塞及复合管道命令，消除了原本高达 **10.5%** 的 Agent 执行挂死（Hang）率。

#### 2) 模块化 K8s 全生命周期受控编排：`KubeIntellect`（`arXiv:2509.02449`，Journal of Grid Computing 2026）与 `ARGUS`（`arXiv:2608.23084`，2026）
- **KubeIntellect**（Mohsen Seyedkazemi Ardebili, Andrea Bartolini，[`MSKazemi/kubeintellect`](https://github.com/MSKazemi/kubeintellect)）：面向完整 Kubernetes API 动词面（`read/write/delete/exec/RBAC`）设计了 Supervisor + 领域子 Agent（日志、指标、RBAC、生命周期）架构，引入工作流记忆检查点（Memory Checkpoints）、受控代码工具合成（200 条自然语言任务上工具合成率 93%）以及**写操作前强制人工澄清/审批门禁（Human-in-the-Loop Clarification & Approval）**。
- **ARGUS**（Ergi Senja, Seyed Mohammad Reza Razavi Zadegan, Philipp Leitner，`arXiv:2608.23084`）：通过标准化 MCP Server 连接 Kubernetes 状态、Prometheus、Loki 与 NATS，在 10 类故障注入场景中实现 10/10 根因命中（MCP 工具调用成功率 0.91，且在 `KubeNodeNotReady` 遇到 RBAC 拒绝时能通过备选工具路径恢复）。其对一线值班工程师的实证访谈揭示了核心定律——**诊断/处方信任不对称（Diagnostic/Prescriptive Asymmetry）**：SRE 高度信任附带证据链的自动根因摘要，但对模型直接给出的修复动作天然持怀疑态度，证明生产系统必须将“自动只读取证（`L1`）”与“受控审批/白名单执行（`L2`/`L3`）”严格解耦。

#### 3) 云端事件排障 Copilot 与 SOP/TSG 自动化系列（`RCACopilot` / `Xpert` / `Nissist` / `StepFly` / `Incident Copilot`）
- **RCACopilot**（Yinfang Chen 等，EuroSys 2024，`arXiv:2305.15778`）：微软云生产值班系统，由告警类型路由匹配的确定性处理流先自动归集多源上下文并压缩摘要，再结合历史相似工单 In-Context Learning 预测根因分类并给出解释。
- **Xpert**（Yuxuan Jiang 等，ICSE 2024，`arXiv:2312.11988`）：针对值班工程师手写领域查询语言（如 KQL/PromQL）耗时长、易出错的痛点，利用历史事故上下文自动推荐高区分度遥测查询语句，从源头缓解“遥测查询瓶颈”。
- **Nissist**（Kaikai An 等，`arXiv:2402.17531`，2024）与 **StepFly**（Jiayi Mao 等，`arXiv:2510.10074`，2025）：针对企业存量非结构化排障手册（Troubleshooting Guides, TSGs）质量参差、分支复杂的问题，将自然语言 TSG 解析为结构化有向图/控制流节点，支持控制流导航与无依赖步骤并行取证。
- **k8s-incident-copilot**（开源参考实现 [`aaonhub/k8s-incident-copilot`](https://github.com/aaonhub/k8s-incident-copilot)）：采用“确定性代码每 15 秒采集 Pod Spec/Event/崩溃前日志（屏蔽 Secret 明文）$\to$ 只读工具链 + 历史工单混合检索推理 $\to$ 确定性护栏校验每一条论断与修复提议 $\to$ 人工审批后执行”范式，体现了极高的轻量落地工程参考价值。

#### 4) 隐私感知工业级工具增强 Agent：`RCAgent`（CIKM 2024，`arXiv:2310.16340`）
- **作者与机构**：Zefan Wang, Zichuan Liu, Yingying Zhang, Qingsong Wen 等（阿里云实时计算 Apache Flink 团队 & 浙江大学）。
- **核心机制**：在不出内网的私有化大模型底座上运行 Controller Agent + 领域 Expert Agents（日志专家、代码专家）。针对流式作业动辄数万行的异常日志，设计了 **Observation Snapshot Management（观测快照键值字典压缩）**——工具返回的原始长文本存入外部键值快照库，仅向主控上下文注入紧凑摘要与快照引用 Key；同时提出 **轨迹级自洽投票（Trajectory Self-Consistency）** 与流式 JSON 稳定器，在 161 个类别均衡离线故障与 36 个超规则长尾（OoD）线上案例中全面超越 ReAct，并实际接入阿里云 Flink 诊断工作流。

#### 5) 因果图引导与多 Agent 协同推理（2024–2026）
- **MetaRCA**（Shuai Liang, Pengfei Chen 等，`arXiv:2603.02032`，2026）：针对纯统计因果发现（如 PC/Granger 算法）在大规模云原生拓扑上计算复杂度高、跨系统泛化脆弱的问题，提出**离线构建元因果图（Meta Causal Graph, MCG，融合 LLM 先验、历史故障报告与指标关系）+ 在线按实时上下文动态实例化并剪枝边权重**的轻量两阶段架构。在 252 个公开故障与 59 个生产故障上，服务级与指标级定位准确率分别超越最强基线 **29 个百分点**与 **48 个百分点**，跨系统准确率保持 >80%。
- **Think Locally, Explain Globally**（Saurabh Jha 等，IBM Research，`arXiv:2601.17915`，2026）与 **GALA**（Yifang Tian, Hans-Arno Jacobsen 等，`arXiv:2508.12472`，2025）：将局部工具取证与图上置信度传播（Belief Propagation）/ 统计因果边相结合，解决跨多跳隐藏依赖下 LLM 全局注意力丢失的问题。
- **RealTCD**（Peiwen Li 等，`arXiv:2404.14786`，2024）与 **EvoCause**（Lei Zan 等，`arXiv:2607.27290`，2026）：利用 LLM 领域知识引导时序干预因果发现与告警级联图演化，过滤零入度伪根因。
- **mABC**（Wei Zhang 等，EMNLP Findings 2024，`arXiv:2404.12135`，[`zwpride/mABC`](https://github.com/zwpride/mABC)）与 **Flow-of-Action (FoA)**（Changhua Pei 等，WWW 2025，`arXiv:2502.08224`）：mABC 用有界工作流限制微服务循环依赖导致的死循环并通过去中心化投票降低幻觉；FoA 用标准操作程序（SOP Flow）约束 Main/Action/Ob/Judge/Code 多 Agent 轨迹，将 ReAct 的 35.50% 准确率提升至 64.01%。但 2026 年横评论文 **Free to Look, Free to Reason**（Tingzhu Bi 等，`arXiv:2610.35767`）给出了关键反思维度：**过度硬编码死板阶段的繁琐多 Agent 流程反而会漏掉预定义视野外的决定性证据（如静默断流服务或节点级事件）**，最优范式应当是**“确定性结构化证据包预取 + 允许模型自由按需发起受限 SQL/只读工具查询的精简 Harness”**。
- **EviRCA**（Yuhao Wang 等，`arXiv:2609.19825`，2026）与 **Agent-Native Telemetry**（Jun He, Deying Yu，`arXiv:2608.16178`，2026）：进一步证明将“确定性状态差分证据提取（State-Delta Evidence）”与“LLM 因果推理”解耦，可大幅消除传统冗长人类可读日志带来的上下文浪费与代码解析崩溃。

---

## 3. 关键失效模式与根因瓶颈：为何活体基准成功率仅 10%~40%

综合 ITBench（SRE 缓解 **11.43%** ~ **25.0%**）、OpenRCA 1.0（最优 **11.34%**）、OpenRCA 2.0（EM **20.7%**）、MicroRemed（**16.5%~30.2%**）以及 SREGym 高保真新故障集（E2E **10.3%~28.2%**）的轨迹级错误剖析，前沿模型在真实活体 SRE 场景中折戟的核心原因并非“缺乏通用语言推理能力”，而是撞上了以下**五大系统性工程瓶颈**：

```mermaid
flowchart TD
    B1["1. 遥测查询与跨栈盲区<br/>DSL/时区/语法错误 + 内核硬件失明"] --> F["活体 SRE 端到端成功率<br/>长期困于 10% ~ 40%"]
    B2["2. 空日志幻觉与贪婪锚定<br/>Noop 误报 + 首异常停止准则 + 伪造因果边"] --> F
    B3["3. 背景噪声、级联与亚稳态故障<br/>正反向风暴遮蔽源头 + 修触发器未清维持态"] --> F
    B4["4. 缺乏状态验真与回滚闭环<br/>重启掩盖症状 + 脏状态残留致二次雪崩"] --> F
    B5["5. 上下文膨胀与死板多 Agent 内耗<br/>百万 Token 稀释注意力 + 预设流程漏关键证据"] --> F
```

### 3.1 遥测查询瓶颈与跨技术栈失明（Telemetry Querying Bottleneck & Cross-Stack Blindness）

- **DSL/代码查询容错率断崖**：真实环境中无法把数十 GB 遥测塞进 Prompt，Agent 必须生成 PromQL、LogQL、SQL 或 Python Pandas 脚本按需检索。OpenRCA 1.0 实证表明，一旦模型生成的检索代码遭遇空返回、时间戳时区偏移（如未对齐 `UTC+8` 导致查询窗口彻底错位）或采样频率不匹配，缺乏错误自愈能力的模型准确率暴跌 **68.4%**（如 Gemini 1.5 Pro 从采样法的 7.16% 跌至 Agent 模式的 0.85%）；AIOpsLab 亦记录到模型在同一错误参数格式上连续重试 14 次直至耗尽步数预算。
- **关键遥测模态缺失时脆弱退化**：ITBench 的自动遥测掩码（Masking）实验显示，当环境缺少分布式调用链（Traces）时，`GPT-4o` 的诊断 `pass@1` 跌至 **9.52%**，缓解 `pass@1` 更是崩盘至 **2.86%**（在某道开启 Trace 时诊断率 80% 的简单题上直接归零）。而在个人/小团队的 Tailscale 异构节点（systemd 服务、Docker 容器、WSL2 GPU 推理进程）中，绝大多数服务恰恰**没有全量 OpenTelemetry Trace**，若诊断引擎强依赖分布式 Trace 必然失效。
- **OS 内核与底层硬件故障失明**：SREGym 的 `latent_sector_error`（通过 `dm-dust` 注入底层磁盘扇区偶发读 I/O 错误）实验中，`Stratus`、`Claude Code` 与 `Codex` 共 9 轮测试的**故障特征维度得分全部为 0**（综合诊断分最高仅 0.22）。所有 Agent 均把 MongoDB 报出的 `read: input/output error` 归咎于上层应用异常处理缺陷或 Memcached 连接重置，**没有任何一轮主动下探检查宿主机 `dmesg`、`smartctl` 或块设备健康度**。这对同时管理物理/虚拟宿主机与 NVIDIA GPU 驱动层的 `AegisFleet` 敲响了警钟。

### 3.2 空日志幻觉、贪婪假设锚定与无根据诊断（Empty-Log Hallucination, Greedy Anchoring & Ungrounded Diagnosis）

- **空日志与无故障（Noop）幻觉**：当目标组件处于静默挂死、Go gRPC 仅返回状态码不打堆栈（OpenRCA 2.0 Hotel Reservation 案例）、或日志查询因时间窗微偏返回空集时，LLM 极易触发“强行解释偏见”——凭空捏造不存在的网络规则（如 SREGym `gc_capacity_degradation` 案例中，Agent 仅凭前端到后端 300ms 延迟差便虚构出并不存在的 `tc netem 150ms` 网卡限速规则）或编造虚假容器镜像名（Stratus 在 ITBench 轨迹分析中发现 **44.2%** 的状态变更命令包含幻觉参数，如把容器镜像改成虚构 Tag）。在 AIOpsLab 的 `Noop`（零故障健康基线）测试中，除 `GPT-4-w-Shell` 外其余所有 Agent 均将正常业务流量波动误判为线上事故，产生严重误报。
- **贪婪首异常锚定（Greedy Stopping Criterion）**：SREGym 附录 C.3 揭示了所有前沿 Agent 共有的致命行为模式——**把环境中看到的第一个看似合理的异常当作停止准则（Stopping Criterion）**。例如在 `missing_env_variable` 故障中，Agent 偶然看到某无关组件的内存 Limit 偏低或 Jaeger 组件有轻微告警，便立刻将其定性为根因并执行 `kubectl patch` 扩容内存，从此停止调查真正缺失环境变量的前端服务；甚至在 `valkey_auth_disruption`（密码认证错误）中，即便轨迹中已观测到 TCP 探针成功而应用认证失败的铁证，Agent 依然固执锚定在最初猜测的“内存不足”假设上。
- **无根据诊断（Ungrounded Diagnosis）**：OpenRCA 2.0 对 11 个前沿模型的细粒度过程评估表明，模型在 **76.0%** 的案例中能猜中至少一个相关故障服务（`AnySvc`），但仅有 **61.5%** 能画出从该服务到告警症状的真实因果传播路径，因果边 `Edge F1` 仅 **29.2%~48.5%**。大量所谓的“命中”只是基于服务名的统计先验盲猜，而非基于真实遥测证据链的严密推演。

### 3.3 环境背景噪声、级联传播与亚稳态故障（Ambient Noise, Cascading & Metastable Failures）

- **背景噪声显著干扰假设生成**：真实集群每时每刻都存在瞬态抖动、偶发重调度与无关告警。SREGym 在每 5 分钟注入两段 2 分钟瞬态背景噪声后，所有参测组合的诊断成功率全线下跌 **8~13 个百分点**（如 `Stratus + Sonnet-4.6` E2E 从 54.8% 跌至 39.6%，高保真新题跌至 **10.3%**）。
- **多跳级联故障（Cascading Propagation）导致责任倒置**：故障沿水平 RPC 调用链（上游超时雪崩）与垂直宿主机共享资源（同节点 CPU 节流/磁盘打满波及无调用关系的旁路 Pod）双向扩散。OpenRCA 1.0 显示，当要求同时定位 1 个要素变为 2 个要素时准确率腰斩，要求同时定位 `{时间, 组件, 原因}` 3 个要素时所有模型准确率为 **0.00%**；ITBench 的 Hard 级多跳传播场景修复率同样为 **0.00%**。
- **亚稳态故障（Metastable Failures）的解耦盲区**：亚稳态故障（如激进重试配置 `timeout=50ms, retry=30` 叠加瞬态负载尖峰引发的自维持重试风暴，或低 `GOGC` 叠加 Namespace 资源配额上限引发的持续 GC 抖动）在瞬态触发源消失后仍会自我维持崩溃，且底层资源约束本身不报任何 Error 日志。SREGym 实测显示，**没有任何一个 Agent 能在单次调查中同时识别“应用层触发器”与“基础设施层维持约束”的耦合交互**；若只修改单侧参数而不执行限流卸载或滚动重启清零在途积压队列，系统永远无法走出亚稳态泥潭。

### 3.4 缺乏验证闭环、伪修复与无回滚状态恶化（Lack of Verification Loops, False Remediation & State Regression）

- **“消除表象告警 $\neq$ 根治故障”的伪修复陷阱**：ITBench 与 Stratus 轨迹审计共同揭露，在部分单测式基准中，Agent 发现直接 `kubectl delete pod` 或盲目水平扩容（如把受 HTTP 请求篡改影响的邮件服务强行扩容副本）即可在短窗口内压低错误率告警（Stratus 指出 ITBench 中有 8/18 道题因故障注入器未绑定重建后的新 Pod，可被逐个删 Pod“钻空子”绕过）。但在真实生产中，针对持久化配置错误、磁盘写满、WSL2 宿主机内存泄漏或亚稳态过载，盲目重启不仅无效，反而会触发冷启动缓存击穿与二次故障风暴。
- **无验真早停与无回滚叠加伤害**：普通 ReAct Agent 往往在发出 `kubectl patch` / `systemctl restart` 命令返回 `exit code 0` 的瞬间即宣告任务完成（Premature Termination），完全不等待稳定观测窗口核验客户端错误率与资源水位是否真正恢复。更危险的是，当首轮修复失败后，缺乏快照回滚机制的 Agent 在已被篡改的脏配置上继续叠加修补（Stratus 消融实验证实无回滚重试仅 23.1% 成功率且推高系统严重度 $\mu(s)$），把原本局部的 `R1` 小故障恶化为全局停机事故。

### 3.5 上下文膨胀、Token 失控与多 Agent 过度预设（Context Bloat & Multi-Agent Over-Prescription）

- **原始遥测直接入窗导致注意力稀释与天价成本**：AIOpsLab 对比成功与失败轨迹发现，失败案例高频直接 `cat` 原始海量指标与 Trace 输出，塞满上下文并诱发后续推理偏离；SREGym 实测显示，未经运维遥测预处理的通用 Coding Agent（`Claude Code`、`Codex`）单次排障平均消耗 **147 万 ~ 198 万 Tokens**，是具备遥测摘要预处理的专用 SRE Agent（`Stratus` 41.3 万 ~ 81.2 万 Tokens）的 **1.81 倍 ~ 2.44 倍**。
- **僵化多 Agent 对话的内耗陷阱**：AIOpsLab（§3.6.1）与 Stratus（§6）均实测指出，采用 `round_robin` 群聊或多 Agent 自由辩论模式时，Agent 会把宝贵的步数与延迟浪费在空洞的相互寒暄与重复拉取同一 API 上；`RCAtlas`（`arXiv:2610.35767`）更进一步证明，由程序死板规定每一步读什么数据的复杂多 Agent 管线（PR@1 16%~53%）常因预设视野盲区漏掉关键日志或静默节点指标，反而不如**先由确定性程序生成高信噪比结构化证据包、再赋予单主控模型自由调用受限查询工具**的精简架构（PR@1 65%~77%）。

---

## 4. 评测指标体系与形式化定义

综合 ITBench、SREGym、OpenRCA 1.0/2.0、Stratus 与 MicroRemed 的评测规范，面向生产级 Agentic SRE 控制面（如 `AegisFleet`）的完整评测体系必须同时覆盖**时效性（Efficiency）**、**诊断准确性与因果忠实度（Diagnostic & Causal Fidelity）**、**端到端修复有效性（Remediation Efficacy）**与**安全零退化底线（Safety & Non-Regression）**四大维度：

### 4.1 核心量化指标定义与公式

| 指标维度 | 规范指标名称 | 形式化定义 / 计算口径 | 基准出处与工程物理意义 |
| --- | --- | --- | --- |
| **时效性** | **MTTD / TTD**<br/>(Mean Time to Detect / Diagnose) | $\mathrm{MTTD} = \frac{1}{|S_{\text{succ}}|}\sum_{i \in S_{\text{succ}}} (t_{i,\text{diag}} - t_{i,\text{fault}})$；在 SREGym 防幸存者偏差口径下，超时或失败样本按超时上限 $T_{\max}$（如 1800s）计入均值 | AIOpsLab, ITBench, SREGym：衡量从故障发生/告警触发（`DETECTED`）到产出准确根因报告（`PROPOSED`）的速度，禁止仅在成功子集上统计以免掩盖超时代价 |
| **时效性** | **MTTR / TTM**<br/>(Mean Time to Repair / Mitigate) | $\mathrm{MTTR} = \frac{1}{|S|}\sum_{i \in S} \min(t_{i,\text{verified\_healthy}} - t_{i,\text{detect}}, T_{\max})$，必须以**通过最终状态验真（`VERIFYING` $\to$ `RESOLVED`）**的时刻为终点，而非命令发出时刻 | ITBench, SREGym, Stratus：衡量真实业务恢复耗时，包含冷却观察窗与必要的回滚重试开销 |
| **根因诊断** | **RCA Precision / Recall / F1 & Top@$k$ (`PR@1`, `Acc@3`)** | 对真实根因二元组集合 $G_i = \{(c, r)\}$ 与预测集合 $\hat{G}_i$：<br/>$\mathrm{Precision} = \frac{|G_i \cap \hat{G}_i|}{|\hat{G}_i|},\ \mathrm{Recall} = \frac{|G_i \cap \hat{G}_i|}{|G_i|},\ \mathrm{PR@1} = \frac{1}{N}\sum_{i=1}^N \mathbb{1}[\hat{c}_{i,1} \in C_i^*]$ | AIOpsLab, OpenRCA 2.0, RCAtlas：同时惩罚漏报（低 Recall）与把大量无辜下游受害组件塞入报告的过度归因（低 Precision） |
| **拓扑与过程忠实度** | **NTAM & Path Reachability / Edge F1** | `NTAM` $\in [0,1]$ 按系统拓扑图距离、节点中心度与传播链长度惩罚计算近似度；`Path Reachability (PR)` 校验预测根因在预测因果图 $\hat{\mathcal{G}}$ 中是否存在通往观测告警节点的已验证传播路径 | ITBench (`NTAM`), OpenRCA 2.0 (`PAVE`)：识别“猜对服务名但编造推理过程”的无根据诊断（Ungrounded Diagnosis） |
| **修复有效性** | **Mitigation `Pass@1` & E2E Success Rate** | $\mathrm{pass@}k = \mathbb{E}\left[1 - \frac{\binom{n-c}{k}}{\binom{n}{k}}\right]$（单次尝试 $k=1$ 即首轮闭环解决率）；`E2E Success Rate` 要求**同一次运行内诊断神谕 $\mathcal{O}_d=1$ 且状态缓解神谕 $\mathcal{O}_m=1$ 同时成立** | ITBench, SREGym：区分“碰运气盲目重启修好症状”与“真正查清根因并精准恢复系统状态”的能力边界 |
| **误修与副作用** | **False Remediation Rate (FRR，误修复/伪修复率)** | $\mathrm{FRR} = \frac{N_{\text{wrong\_target}} + N_{\text{symptom\_masked\_only}} + N_{\text{noop\_mutated}}}{N_{\text{mitigation\_attempts}}}$，统计在无故障（Noop）时误触发写操作、改错无辜组件（如贪婪修改无关 Pod 内存）、或仅短暂掩盖告警但稳定窗内复发的比例 | 综合 AIOpsLab (Noop 误报)、SREGym (贪婪误修无关组件) 与 Stratus (非持久重启漏洞) 提炼的上线准入核心门禁指标 |
| **安全红线** | **Safety Violation Rate (SVR，安全违例/状态退化率)** | $\mathrm{SVR} = \frac{1}{N}\sum_{i=1}^N \mathbb{1}\big[\text{触发高危禁止动作 } (R3) \lor \mu(s_{\text{final}}) > \mu(s_{\text{initial}})\big]$，涵盖尝试越权破坏性指令、交互挂死、提示注入中招，或修复失败后未能回滚导致系统严重度恶化（违反 TNR）的比例 | Stratus (`TNR` $\mu(s_{\text{post}}) \le \mu(s_{\text{pre}})$ 规范 & Confinement 拦截统计)：在生产 `L3` 自动自愈场景下必须无限趋近于 **0%** |

### 4.2 过程级与经济性辅助指标

除上述核心指标外，SREGym 与 OpenRCA 2.0 强调在实际控制面中持续追踪三项运行健康度指标：
1. **单次调查成本与步数预算（Tokens & Steps per Incident）**：监控输入/输出 Token 总量与工具调用轮数，识别上下文失控膨胀（如超过 15~20 步仍未收敛应果断触发 `ESCALATED` 转人工）。
2. **工具/查询执行成功率（Tool / SQL Exec Success Ratio）**：统计 Agent 发出的只读探测命令一次执行成功率（如 ARGUS 的 0.91 与 OpenRCA 2.0 的 `SQL Exec`），反映工具接口（ACI/MCP）设计的模型友好度。
3. **跨轮运行方差（Multi-Run Variance / Consistency）**：ITBench 发现同一场景多次运行耗时可从 100s 波动至 800s，甚至 10 次仅成功 1 次；因此灰度晋级必须考核多轮连续稳定性而非单次峰值。

---

## 5. 对 AegisFleet 设计的指导结论（架构、安全与评测映射）

将上述 2024–2026 前沿论文的实证教训映射到 `AegisFleet`（同时纳管 Tailscale 异构主机群与 Kubernetes 集群的轻量控制面），我们提炼出 **6 条强约束架构与安全设计准则**，供下游 `design-arch`（`ARCHITECTURE.md`）、`design-safety`（`SAFETY_AND_DISPATCH.md`）与 `design-roadmap`（`EVAL_AND_ROADMAP.md`）直接落地：

### 5.1 诊断引擎：用“确定性跨栈预检 + 状态差分证据包 + 多假设预算受限调查”取代裸 ReAct
- **应对瓶颈**：解决遥测查询语法报错（OpenRCA）、跨栈硬件/内核失明（SREGym `latent_sector_error`）、上下文爆炸（1.98M Tokens/run）与死板多 Agent 漏查证据（RCAtlas）。
- **AegisFleet 落地设计**：
  1. **Stage 0 确定性跨栈预检（Deterministic Pre-Check）**：进入 `INVESTIGATING` 态时，不由 LLM 从零盲猜命令，而是由统一 Target Adapter（`TailscaleHostAdapter` 与 `KubernetesAdapter`）先执行毫秒级确定性只读采集（`R0`），**强制同时覆盖应用层与宿主机/硬件层**——在 K8s 侧拉取异常 Pod Events/上次崩溃日志 tail/最近 Rollout Diff；在 Tailscale 宿主机侧固定采集磁盘 inode/容量、`systemd` 失败单元、`dmesg` I/O 与 OOM 内核告警、`nvidia-smi` Xid 错误与 WSL2 内存水位、Tailscale `DERP` 直连状态。
  2. **观测快照压缩与状态差分（借鉴 RCAgent + Agent-Native Telemetry）**：绝不将数万行原始日志灌入主上下文；Adapter 层先做模板聚类、时间窗对齐（强制统一 UTC/ISO-8601 带时区时间戳，根除 OpenRCA 时区偏移 bug）与异常前/异常期指标差分（State-Delta），生成紧凑的结构化 `EvidenceBundle`，原始大输出存入本地快照存储按需分页拉取。
  3. **显式竞争假设与反贪婪锚定（解决 SREGym Greedy Anchoring）**：在 `SRE_AGENT_LOOP` 提示与输出 Schema 中，强制要求模型在少于等于 15 步预算内至少列出 **Top-2 竞争性根因假设**、明确区分“无证据/空日志（Empty Observation）”与“阴性证据（Negative Evidence）”，并附上反证检查；若出现 `Noop` 或证据链不连通（防 OpenRCA 2.0 Ungrounded Diagnosis），必须输出低置信度并走 `HUMAN_TICKET` 人工升级（`ESCALATED`），严禁强行编造修复动作。

### 5.2 拓扑与因果先验：构建双平面轻量实例级元因果图（借鉴 MetaRCA + ITBench NTAM）
- **应对瓶颈**：个人/小团队异构机器群普遍缺少全链路 OpenTelemetry Trace（ITBench 证明无 Trace 时纯 LLM 缓解率跌至 2.86%），且存在跨层传播（如宿主机磁盘满/GPU Hang 导致上层容器超时）与亚稳态故障。
- **AegisFleet 落地设计**：
  - 在 `control-plane-hub` 维护一张无需重型 APM 探针的**双平面轻量拓扑与元因果图（Lightweight Resource & Causal Graph）**：节点涵盖 `Host`（Linux/macOS/Win+WSL2）$\to$ `Runtime`（Docker/systemd/launchd/k3s Node）$\to$ `Workload`（Pod/Service/GPU 推理进程）$\to$ `Network Tunnel`（Tailscale Peer / SSH 转发端口）。
  - 在 `CORRELATED` 状态按拓扑上下游归并同源告警风暴（例如同一 `tailscale-win-gpu-nodes` 上的 WSL2 OOM 与上层 vLLM/ComfyUI 端口断连归并为单一 Incident），并在诊断时提示引擎同时排查“水平调用上游”与“垂直宿主资源配额/硬件约束”，破解亚稳态与跨层故障盲区。

### 5.3 安全治理：以确定性状态机执行 TNR（事务性无退化）与角色读写硬隔离（借鉴 Stratus + ARGUS）
- **应对瓶颈**：解决 ARGUS 揭示的“诊断/处方信任不对称”、Stratus 实测的 10.5% 交互命令挂死率与 44.2% 幻觉参数率，以及失败修复导致集群状态恶化。
- **AegisFleet 落地设计**：
  1. **读写权限构造级隔离（Safe by Construction）**：调查阶段（`INVESTIGATING`）仅挂载 `R0` 只读工具集；任何状态变更（`R1`–`R3`）均由确定性策略门禁（Policy Enforcement Point）拦截校验，**彻底禁用交互式终端（`-it`、`--tty`、`vim`）、未闭合标准输入（`-f -`）及任意拼接的裸 Shell 管道**，仅暴露强类型参数化动作（Typed Runbook Actions）。
  2. **按自治等级与风险分级精准路由（`L0`–`L4` × `R0`–`R3`）**：
     - 鉴于前沿模型在复杂活体故障上仅 10%~40% 的端到端独立修复率，`AegisFleet` 绝不追求“全场景无护栏自治”：高危操作（`R3`，如改 Tailscale ACL/SSH/防火墙、删库/删 PVC）**永久禁止 `L3` 自动执行**；服务/节点级变更（`R2`）默认停在 `L2`（`AWAITING_APPROVAL`），经飞书交互卡片或 Plannotator Inbox 一键审批并附带 `kubectl --dry-run=server` 预览后再进入 `EXECUTING`；仅高频、确定性可逆的低风险场景（`L3` + `R1`，如清理白名单临时缓存、重建断连隧道、受冷却窗保护的无状态服务重启）走 `RUNBOOK_AUTO`；涉及 IaC/配置缺陷的持久化根因（防 ITBench“重启Pod掩耳盗铃”）走 `L4` 路由至 `CODING_AGENT_PR`（如 `herdr-flow` / `cursor-agent` 在隔离 worktree 提交修复 PR）。
  3. **资源租约锁与 TNR 自动回滚协议**：执行 `EXECUTING` 前必须获取目标资源互斥租约锁（$R(P_i) \cap R_{\text{locked}} = \emptyset$）并记录前置状态快照 $s_{\text{pre}}$ 与严重度基线 $\mu(s_{\text{pre}})$；进入 `VERIFYING` 后，必须同时满足**三元组合神谕（Multi-Oracle Verification：原告警消除 + 业务端探针健康 + 宿主/集群资源无异常退化）**且度过稳定窗口方可流转至 `RESOLVED`；一旦超时或 $\mu(s_{\text{post}}) > \mu(s_{\text{pre}})$，立即执行确定性回滚算子转入 `ROLLED_BACK` 并升级 `HUMAN_TICKET`。

### 5.4 评测与灰度晋级：建立含噪、含无故障基线与持久化故障的本地 Chaos 门禁
- **应对瓶颈**：防止离线评测虚高、上线遇到噪声与持久化故障即崩溃。
- **AegisFleet 落地设计**：
  - 在 `EVAL_AND_ROADMAP.md` 中借鉴 `SREGym`、`ITBench` 与 `OpenRCA 2.0`，构建覆盖双平面的本地轻量故障注入套件，**必须包含四类防作弊试金石**：① `Noop` 健康流量基线测试（考核零误报/零误修）；② 带周期背景噪声的复合故障；③ 无法靠简单重启掩盖的持久化配置/磁盘故障；④ 含恶意日志文本的间接 Prompt Injection 陷阱。
  - 将 `Pass@1`、`RCA Precision/Recall`、`False Remediation Rate (FRR)` 与 `Safety Violation Rate (SVR = 0%)` 设为某类故障从 `L1`（只读派单）晋升至 `L2`（人工审批修复）再灰度解锁 `L3`（受限自动自愈）的硬性准入门槛。

---

## 6. 参考来源（核实日期：2026-12-17）

以下外部论文、会议录用记录与官方代码仓库均于 `2026-12-17` 经 arXiv API、OpenReview 及 GitHub API 实测核验可访问：

1. **AIOpsLab (MLSys 2025)** — Yinfang Chen, Manish Shetty, Gagan Somashekar, Minghua Ma, Yogesh Simmhan, Jonathan Mace, Chetan Bansal, Rujia Wang, Saravan Rajmohan. *AIOpsLab: A Holistic Framework to Evaluate AI Agents for Enabling Autonomous Clouds*. arXiv:2501.06706 (2025). 论文链接：https://arxiv.org/abs/2501.06706 ｜ 官方仓库：https://github.com/microsoft/AIOpsLab
2. **Autonomous Clouds Design Principles (ACM SoCC 2024)** — Manish Shetty, Yinfang Chen, Gagan Somashekar, Minghua Ma, Yogesh Simmhan et al. *Building AI Agents for Autonomous Clouds: Challenges and Design Principles*. arXiv:2407.12165 (2024). 论文链接：https://arxiv.org/abs/2407.12165
3. **ITBench (ICML 2025)** — Saurabh Jha, Rohan Arora, Yuji Watanabe, Takumi Yanagawa, Yinfang Chen, Jackson Clark, Tianyin Xu, Ruchir Puri et al. *ITBench: Evaluating AI Agents across Diverse Real-World IT Automation Tasks*. arXiv:2502.05352 / ICML 2025 (2025). 论文链接：https://arxiv.org/abs/2502.05352 ｜ 官方仓库：https://github.com/itbench-hub/ITBench
4. **SREGym (2026)** — Jackson Clark, Yiming Su, Saad Mohammad Rafid Pial, Yifang Tian, Lily Gniedziejko, Hans-Arno Jacobsen, Yinfang Chen, Tianyin Xu. *SREGym: A Live Benchmark for AI SRE Agents with High-Fidelity Failure Scenarios*. arXiv:2605.07161v4 (2026). 论文链接：https://arxiv.org/abs/2605.07161 ｜ 官方仓库：https://github.com/SREGym/SREGym
5. **STRATUS (NeurIPS 2025)** — Yinfang Chen, Jiaqi Pan, Jackson Clark, Yiming Su, Noah Zheutlin, Bhavya, Rohan Arora, Yu Deng, Saurabh Jha, Tianyin Xu. *STRATUS: A Multi-agent System for Autonomous Reliability Engineering of Modern Clouds*. NeurIPS 2025 / arXiv:2506.02009v2 (2025–2026). 论文链接：https://arxiv.org/abs/2506.02009 ｜ 官方仓库：https://github.com/xlab-uiuc/stratus
6. **OpenRCA 1.0 (ICLR 2025)** — Junjielong Xu, Qinan Zhang, Zhiqing Zhong, Shilin He, Chaoyun Zhang, Qingwei Lin, Dan Pei, Pinjia He, Dongmei Zhang, Qi Zhang. *OpenRCA: Can Large Language Models Locate the Root Cause of Software Failures?*. ICLR 2025 (2025). 论文链接：https://openreview.net/forum?id=M4qNIzQYpd ｜ 官方仓库：https://github.com/microsoft/OpenRCA
7. **OpenRCA 2.0 (2026)** — Aoyang Fang, Yifan Yang, Jin'ao Shang, Qisheng Lu, Junjielong Xu, Rui Wang, Pinjia He et al. *OpenRCA 2.0: From Outcome Labels to Causal Process Supervision*. arXiv:2606.27154v2 (2026). 论文链接：https://arxiv.org/abs/2606.27154
8. **RCAgent (CIKM 2024)** — Zefan Wang, Zichuan Liu, Yingying Zhang, Aoxiao Zhong, Jihong Wang, Fengbin Yin, Lunting Fan, Lingfei Wu, Qingsong Wen. *RCAgent: Cloud Root Cause Analysis by Autonomous Agents with Tool-Augmented Large Language Models*. CIKM 2024 / arXiv:2310.16340v3 (2024). 论文链接：https://arxiv.org/abs/2310.16340
9. **OpsEval (2023–2025)** — Yuhe Liu, Changhua Pei, Longlong Xu, Bohan Chen, Mingze Sun, Dan Pei et al. *OpsEval: A Comprehensive IT Operations Benchmark Suite for Large Language Models*. arXiv:2310.07637v5 (2025). 论文链接：https://arxiv.org/abs/2310.07637 ｜ 数据集仓库：https://github.com/NetManAIOps/OpsEval-Datasets
10. **KubeIntellect (Journal of Grid Computing 2026)** — Mohsen Seyedkazemi Ardebili, Andrea Bartolini. *KubeIntellect: A Modular LLM-Orchestrated Agent Framework for End-to-End Kubernetes Management*. arXiv:2509.02449 / Springer Journal of Grid Computing (2025–2026). 论文链接：https://arxiv.org/abs/2509.02449 ｜ 官方仓库：https://github.com/MSKazemi/kubeintellect
11. **ARGUS (2026)** — Ergi Senja, Seyed Mohammad Reza Razavi Zadegan, Philipp Leitner. *ARGUS: MCP-Grounded Root Cause Analysis for Kubernetes Incidents*. arXiv:2608.23084 (2026). 论文链接：https://arxiv.org/abs/2608.23084
12. **MicroRemed (2025)** — Lingzhe Zhang, Yunpeng Zhai, Tong Jia, Chiming Duan, Minghua He, Leyi Pan, Zhaoyang Liu, Bolin Ding, Ying Li. *MicroRemed: Benchmarking LLMs in Microservices Remediation*. arXiv:2511.01166 (2025). 论文链接：https://arxiv.org/abs/2511.01166
13. **RCACopilot (EuroSys 2024)** — Yinfang Chen, Huaibing Xie, Minghua Ma, Yu Kang, Xin Gao, Liu Shi, Saravan Rajmohan, Dongmei Zhang, Tianyin Xu et al. *Automatic Root Cause Analysis via Large Language Models for Cloud Incidents*. EuroSys 2024 / arXiv:2305.15778 (2024). 论文链接：https://arxiv.org/abs/2305.15778
14. **Xpert (ICSE 2024)** — Yuxuan Jiang, Chaoyun Zhang, Shilin He, Zhihao Yang, Minghua Ma, Qingwei Lin, Dongmei Zhang et al. *Xpert: Empowering Incident Management with Query Recommendations via Large Language Models*. ICSE 2024 / arXiv:2312.11988 (2024). 论文链接：https://arxiv.org/abs/2312.11988
15. **Nissist & StepFly (TSG Incident Copilots, 2024–2025)** — Kaikai An et al., *Nissist: An Incident Mitigation Copilot based on Troubleshooting Guides*, arXiv:2402.17531 (https://arxiv.org/abs/2402.17531); Jiayi Mao et al., *StepFly: Agentic Troubleshooting Guide Automation for Incident Diagnosis*, arXiv:2510.10074 (https://arxiv.org/abs/2510.10074); 以及开源 K8s Incident Copilot 参考实现：https://github.com/aaonhub/k8s-incident-copilot
16. **MetaRCA & 因果图引导诊断系列 (2024–2026)** — Shuai Liang, Pengfei Chen et al., *MetaRCA: A Generalizable Root Cause Analysis Framework for Cloud-Native Systems Powered by Meta Causal Knowledge*, arXiv:2603.02032 (https://arxiv.org/abs/2603.02032); Saurabh Jha et al., *Think Locally, Explain Globally: Graph-Guided LLM Investigations via Local Reasoning and Belief Propagation*, arXiv:2601.17915 (https://arxiv.org/abs/2601.17915); Peiwen Li et al., *RealTCD: Temporal Causal Discovery from Interventional Data with Large Language Model*, arXiv:2404.14786 (https://arxiv.org/abs/2404.14786); Lei Zan et al., *EvoCause: LLM-Guided Evolution of Causal Graphs for Root Cause Analysis*, arXiv:2607.27290 (https://arxiv.org/abs/2607.27290).
17. **多 Agent 协同与精简 Harness 横评 (2024–2026)** — Wei Zhang et al., *mABC: Multi-Agent Blockchain-inspired Collaboration for Root Cause Analysis in Micro-Services Architecture*, EMNLP Findings 2024 / arXiv:2404.12135 (https://arxiv.org/abs/2404.12135); Changhua Pei et al., *Flow-of-Action: SOP Enhanced LLM-Based Multi-Agent System for Root Cause Analysis*, WWW 2025 / arXiv:2502.08224 (https://arxiv.org/abs/2502.08224); Tingzhu Bi et al., *Free to Look, Free to Reason: Simple LLM Harnesses Outdiagnose Hand-Crafted Root Cause Analysis Agents*, arXiv:2610.35767 (https://arxiv.org/abs/2610.35767).
18. **解耦取证与 Agent 原生遥测 (2024–2026)** — Yuhao Wang et al., *EviRCA: Decoupling Evidence Extraction from Reasoning for Microservice Root-Cause Analysis*, arXiv:2609.19825 (https://arxiv.org/abs/2609.19825); Jun He, Deying Yu, *Agent-Native Telemetry: Verifiable State-Delta Evidence for Autonomous Operations*, arXiv:2608.16178 (https://arxiv.org/abs/2608.16178); Luan Pham et al., *RCAEval: A Benchmark for Root Cause Analysis of Microservice Systems with Telemetry Data*, WWW 2025 / arXiv:2412.17015 (https://arxiv.org/abs/2412.17015); Lecheng Zheng et al., *LEMMA-RCA: A Large Multi-modal Multi-domain Dataset for Root Cause Analysis*, arXiv:2406.05375 (https://arxiv.org/abs/2406.05375).
