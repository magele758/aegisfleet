# AegisFleet — Agentic SRE Control Plane（Tailscale 异构机器群 + Kubernetes 双平面）

> **定位**：面向个人基础设施重度用户与小型工程团队的轻量 Agentic SRE 控制面，以同一套 10 态 Incident 状态机统一纳管 **Tailscale/SSH 异构主机群（Linux / macOS / Windows+WSL2+GPU / 云 VPS）** 与 **Kubernetes 集群**，实现 **7×24 观测去噪 → 证据优先根因诊断 → 风险分级策略门禁 → 人机派单与有界自愈 → 三元验真与自动回滚**。
>
> **默认安全哲学**：出厂自治天花板为 **`L1`（只读取证 + 根因派单）**，写操作默认停在 **`L2`（方案级一键审批）**。仅具备**可演练确定性回滚算子**的 `R1` Runbook，在通过灰度门禁并由人逐条开启后，才允许晋升 **`L3`（`RUNBOOK_AUTO`）**；磁盘安全缓存清理（`rollback.kind: None`）封顶 **`L2`**。Kubernetes Pod 回收采用 PDB 安全的 **`EvictPodOnce`**。**`R3`（ACL/SSH/防火墙/删数据/改密钥/重启控制面/任意裸 Shell）永久禁止 `L3`**。

## 核心架构一览

```mermaid
flowchart TB
  subgraph dt ["Data / Telemetry Plane（轻量采集）"]
    Agent["Beszel Agent（每节点）"]
    Beszel["Beszel Hub"]
    Kuma["Uptime Kuma 合成拨测"]
    VM["P1 可选：Alloy + VictoriaMetrics"]
  end
  subgraph cr ["Control & Reasoning Plane（单二进制 Go + SQLite WAL）"]
    Ingest["事件归一与去重关联"]
    Diag["规则预检 R0 + 预算内只读 Advisor"]
    FSM["10 态 Incident 状态机与步骤账本"]
  end
  subgraph eg ["Execution & Guardrail Plane（构造级安全隔离）"]
    PEP["Cedar PEP + 租约锁 + 熔断 + Kill-Switch"]
    Host["TailscaleHostAdapter（pyinfra / WinRM）"]
    K8s["KubernetesAdapter（窄 RBAC / Impersonation）"]
    Ver["独立三元 Verifier + 回滚算子"]
  end
  subgraph cd ["Collaboration & Dispatch Plane（四路派单）"]
    HT["HUMAN_TICKET（飞书卡片 / Plannotator Inbox / CLI）"]
    RA["RUNBOOK_AUTO（仅已晋级 L3 + R1）"]
    SL["SRE_AGENT_LOOP（始终只读 R0）"]
    PR["CODING_AGENT_PR（P2 隔离 worktree 开 PR）"]
  end

  Agent --> Beszel --> Ingest
  Kuma --> Ingest
  VM -.-> Diag
  Ingest --> FSM --> Diag --> FSM --> PEP
  PEP --> HT
  PEP --> RA --> Host
  PEP --> SL --> K8s
  PEP --> PR
  Host --> Ver
  K8s --> Ver
  Ver --> FSM
```

## 调研核心结论（截至 2026-12-17 一手核实）

1. **学术基准口径（离线根因定位 ≠ 活体端到端修复）**：两类数字不得混用。
   - **离线根因定位基准 OpenRCA**：1.0 最优 **11.34%**，2.0 平均精确匹配 **20.7%**。这是只读遥测上的根因定位，不是活体修复率。
   - **活体端到端故障缓解基准**：`ITBench` / `MicroRemed` / `SREGym` 的端到端独立修复率在 **10%–40%**；`SREGym` 高保真新故障集低至 **10.3%–28.2%**。OpenRCA 不进入这一口径。
   - 核心瓶颈是遥测查询错误、空日志幻觉、贪婪首异常锚定、缺少三元状态验真与无回滚脏状态叠加（`STRATUS` 消融证实无回滚重试成功率从 69.2% 跌至 23.1%）。
2. **开源生态缺口（无双平面可嵌入主仓）**：K8s 侧已有 `k8sgpt`（规则预检）、`HolmesGPT`（只读 toolset + 输出预算）、`Robusta`/`Keep`（告警去噪）、`Aura`（fail-closed 审批），但无一覆盖 **Tailscale + Windows/WSL2 GPU + macOS + Linux 异构宿主机平面**，且整仓嵌入重组件（Keep/Aurora/kagent/Temporal/Restate 默认 4.75 GiB+ 内存池）会直接击穿单 Hub 轻量预算。
3. **异构主机硬件与网络约束**：
   - **原生 Windows 宿主**不能作为 Tailscale SSH 服务端。**WSL2 内部**虽可部署独立 Linux `tailscaled` 节点以启用 Tailscale SSH（[官方 WSL2 安装文档](https://tailscale.com/docs/install/windows/wsl2)），但在混合宿主机+容器架构下存在双节点身份与 NAT 路由复杂度，因此 AegisFleet v1 统一采用 `Hub → 系统 sshd（WSL2 内部，配合 ControlMaster + pyinfra）` + `Hub → Ansible WinRM（Windows 宿主）` 作为标准执行路径。
   - 消费级 Windows/WSL2 NVIDIA GPU 不满足 `NVIDIA DCGM`（仅限裸金属/全直通 Linux + 宿主 RAM ≥ 16 GB），应通过 `Beszel` 的 `nvidia-smi`/`nvml` 采集可用字段。GPU NVML 字段缺测时，相关自动谓词一律判 `false`（禁止跳过或当作 0 放行）。
4. **一线实战共识（先降噪诊断与精准派单，再开窄自愈）**：SREcon / KubeCon / Hacker News 一手社区复盘的定性结论是，最高杠杆的价值来自**排掉告警洪水、缩短根因取证耗时与方案级一键审批**；盲目全自动修复会把一次局部中断放大为级联事故（如信号稀释、过期 Runbook、无弃权阈值）。
5. **构造级安全与极简成本**：以 **1 个 Go 静态二进制 + 2 个轻量遥测进程（Beszel Hub + Uptime Kuma）+ 进程内 SQLite WAL** 构建 P0 Hub 控制面（P1 按需增配 VictoriaMetrics 单节点 + Alloy 变为 1+4 进程），推理与执行彻底解耦、工具白名单由模型外 Cedar PEP + 窄 RBAC 强制，按 8 台主机 + 2 个小集群估算月度综合运行成本约 **USD 12–35**。

## 文档导航

### 核心产品与架构方案

| 文档 | 内容摘要 |
| --- | --- |
| [docs/SPEC_CONTRACT.md](docs/SPEC_CONTRACT.md) | 全局术语契约：10 态 Incident 状态机、`L0`–`L4` 自治阶梯、`R0`–`R3` 风险分级、4 类 Dispatch Targets |
| [docs/product/PRD.md](docs/product/PRD.md) | 产品愿景、目标用户痛点、4 大核心故障旅程、P0/P1/P2 功能矩阵、飞书/Inbox/CLI 统一 `IncidentCard` 与边界取舍 |
| [docs/design/ARCHITECTURE.md](docs/design/ARCHITECTURE.md) | 四平面系统架构、`TailscaleHostAdapter` + `KubernetesAdapter` 统一抽象、混合诊断流水线、SQLite WAL 状态机与 Hub 失联外部看守 |
| [docs/design/SAFETY_AND_DISPATCH.md](docs/design/SAFETY_AND_DISPATCH.md) | Safe-by-Construction 隔离、Cedar/RBAC/OPA 三层策略、`L×R` 路由矩阵、6 道防失控护栏、防锁死 Dead-Man Switch、Runbook YAML 规范与提示注入防御 |
| [docs/design/EVAL_AND_ROADMAP.md](docs/design/EVAL_AND_ROADMAP.md) | 技术栈选型权衡、13+ 双平面 Chaos 故障夹具、`L1→L2→L3` 灰度量化门禁、4 阶段研发路线图、未来代码目录蓝图与月度成本模型 |

### 一手深度调研报告（均于 2026-12-17 实测核验）

| 调研维度 | 文档链接 |
| --- | --- |
| 开源 K8s & AI SRE Agent 生态（26 仓库实时 API 核验） | [docs/research/01-oss-k8s-sre-agents.md](docs/research/01-oss-k8s-sre-agents.md) |
| Tailscale / SSH 异构主机监控、远程执行与持久编排 | [docs/research/02-oss-fleet-tailscale-ops.md](docs/research/02-oss-fleet-tailscale-ops.md) |
| AI SRE 前沿论文与活体评测基准（2024–2026） | [docs/research/03-papers-and-benchmarks.md](docs/research/03-papers-and-benchmarks.md) |
| 商业 AI SRE、云厂商架构与前沿工程博客 | [docs/research/04-industry-blogs-and-commercial.md](docs/research/04-industry-blogs-and-commercial.md) |
| YouTube 会议演讲、Hacker News 与一线 SRE 实战洞察 | [docs/research/05-twitter-youtube-practitioner-insights.md](docs/research/05-twitter-youtube-practitioner-insights.md) |
| 安全自愈护栏、防提示注入与人机派单模式 | [docs/research/06-safety-remediation-and-dispatch-patterns.md](docs/research/06-safety-remediation-and-dispatch-patterns.md) |

## 使用说明

> **当前版本范围（Phase 0 + Phase 1 主机侧受控自动修复 + 内置 Web 控制台）**：纯 Go 静态二进制（`CGO_ENABLED=0`，无 CGO 依赖，内置 `modernc.org/sqlite` WAL 与官方 `cedar-policy/cedar-go` 策略引擎，无 Python/外部 CDN）。出厂默认 `remediation.enabled: false`，有效自治上限安全钳制在 **`L1`（只读巡检、证据优先诊断与人工派单）**。显式开启 `remediation.enabled: true` 并按 `(target_ref, runbook_id@version)` 逐项配置白名单后，主机侧可执行固定模板、目标侧 Fencing 锁保护的 **`L2`（方案级一键审批）** 与可回滚 `R1` 的 **`L3`（`RUNBOOK_AUTO`）** 受控修复（含 TNR 租约续租、双预言机三元验真、自动回滚、护栏 SQLite 持久化与全局 Kill-Switch）；**Kubernetes 集群平面仍严格保持只读（仅 `get` / `describe` / `logs`，零写操作）**，Coding Agent PR（`L4`）属于 Phase 2（详见 [研发路线图](docs/design/EVAL_AND_ROADMAP.md#分阶段研发路线图)）。

### 1. 环境要求与构建

- **构建环境**：Go `1.26.0+`；文档校验脚本需要 Python 3。
- **运行环境（真实监控模式）**：
  - 纳管 Tailscale/SSH 主机需要本机具备 `ssh` 客户端，目标节点已配置免密登录且主机指纹已提前写入 `known_hosts`（适配器强制 `BatchMode=yes` 与 `StrictHostKeyChecking=yes`）；若启用 Tailscale 在线/路径探测，Hub 本机需安装 `tailscale` CLI。
  - 纳管 Kubernetes 集群需要 Hub 本机具备 `kubectl` 与只读 `kubeconfig`（适配器仅调用 `get`、`describe`、`logs`）。
  - 仅体验本地 Demo 模式时，**无需** SSH、Tailscale、K8s 或外部数据库。

```bash
make check               # 运行 go vet + 文档语义/隐私校验 + go test -race ./...
make build               # 编译本机二进制 bin/aegisfleet
make build-linux-amd64   # 交叉编译 Linux x86_64 静态二进制 bin/aegisfleet-linux-amd64（用于主 Hub）
```

### 2. 一分钟本地体验（零配置 Demo 模式）

```bash
./bin/aegisfleet demo
# 或直接源码运行：go run ./cmd/aegisfleet demo --listen 127.0.0.1:8787
```

浏览器打开终端打印的地址（默认 `http://127.0.0.1:8787/`）。Demo 使用临时目录与合成数据展示 **4 条**不同平面/风险/状态的故障（含 1 条待审批 **`AWAITING_APPROVAL`** 主机修复方案 `inc-demo-approval`）、事件时间线、`IncidentCard`、审批票据倒计时、Outbox 投递记录与模拟 `R0` 探针，**不会访问任何真实机器或外部网络**。Demo 仅允许绑定回环地址（可用 `--listen 127.0.0.1:8788` 换端口），按 `Ctrl+C` 退出时自动清理临时数据。

控制台内置 4 个视图，支持浅色/深色主题与键盘快捷键（`/` 搜索过滤、`r` 立即刷新、`Esc` 清空/关闭抽屉）：

- **Incidents**：主从分栏故障列表，按平面/风险/状态筛选，查看 `IncidentCard`（Top-2 竞争假说、证据哈希、Dry-Run 与 Post-Check 计划）和 10 态 FSM 时间线，支持 **Approve plan / Reject plan（`AWAITING_APPROVAL` 绑定票据与摘要一键审批/驳回）**、**Ack（已知悉）**、**Takeover（人工接管 → `ESCALATED`）**、**Dismiss（执行只读恢复探针后关闭 → `VERIFYING` → `RESOLVED`，未恢复返回 HTTP 409 并升级）**。
- **Fleet & Probes**：展示已配置的主机与 K8s 集群清单，支持手动触发一次全量只读 `R0` 探测（不写入 Incident 库）。
- **Outbox & Dispatch**：查看飞书 / Plannotator 派单投递状态及 `ambiguous_sent` 隔离记录，点击条目可直达对应故障。
- **Guardrails & Runtime**：查看运行态有效自治上限、鉴权状态、Advisor 开关、已启用派单渠道与 Watchdog 心跳配置，并支持 **Emergency Kill-Switch（全局冻结/解冻）** 与 **Runbooks & L3 Locks（查看已加载 Runbook 与解除 L3 锁）**。

### 3. 配置真实纳管目标（`config.yaml` 与密钥）

从模板复制一份本地配置（真实配置与密钥不要提交到 Git 仓库）：

```bash
cp deploy/config.example.yaml ./config.local.yaml
```

核心配置项（与 [internal/domain/config.go](internal/domain/config.go) 一致）：

| 配置项 | 说明 | 默认值 / 建议 |
| --- | --- | --- |
| `hub_id` | 当前控制面 Hub 标识 | `hub-primary` |
| `listen_addr` | HTTP 控制台、Webhook 与健康检查监听地址 | 默认 `127.0.0.1:8787`；生产请绑定 `<hub-tailscale-ip>:8787`，禁止 `0.0.0.0` |
| `db_path` | SQLite WAL 状态机与审计账本路径 | `./aegisfleet.db`（启动后自动持有 `<db_path>.lock` 排他锁） |
| `policy_path` | Cedar 策略文件路径（缺失或语法错误则拒绝启动） | `./policies/baseline.cedar` |
| `autonomy_ceiling` | 自治上限配置 | 默认 `L1`；关闭 `remediation.enabled` 时高于 `L1` 的值自动钳制为 `L1` |
| `console_base_url` | 派单卡片深链基地址（仅允许 `http/https` origin/path，禁止凭据、查询串 `?` 与片段 `#`） | 可选，如 `http://<hub-tailscale-ip>:8787` |
| `remediation` | Phase 1 主机侧受控修复开关、Runbook 目录与目标+固定版本白名单（见下节） | 默认 `enabled: false`（严格只读 `L1`） |
| `poll_interval_sec` | 后台定时只读巡检与 Outbox 冲刷间隔（秒，需 `>= 5`） | `60` |
| `webhook_token` | `/webhooks/*` 与远程控制台写操作的鉴权令牌 | 强烈建议配置高熵随机字符串 |
| `hosts[]` | 纳管主机列表：`name`、`ssh_host`、`role`、`os`（`linux` / `darwin` / `windows-wsl2`）、`has_gpu`、`systemd_units`、`docker_names`、`tunnel_ports`、`launchd_labels`、`disk_warn_percent` | 按实际节点填写；原生 Windows 请经 WSL2 内 `sshd` 配置为 `os: windows-wsl2` |
| `clusters[]` | 只读 K8s 集群列表：`name`、`kubeconfig`、`context`、`namespaces` | 建议使用仅含只读权限的专用 kubeconfig |
| `advisor` | 可选只读 LLM Advisor（见下方说明） | 默认 `enabled: false`（零 Token 确定性规则预检） |
| `dispatch` | 派单渠道：飞书（推荐用 `feishu_webhook_env` 指定环境变量名，默认 `AEGISFLEET_FEISHU_WEBHOOK_URL`）与 Plannotator Inbox（`plannotator_dir`，可选附加 `plannotator_endpoint`） | 按需配置一个或多个渠道 |
| `watchdog` | 故障域外 Dead Man's Snitch 心跳：`snitch_url`、`interval_sec` | 留空则关闭；配置后仅在 SQLite/Cedar 就绪且最近巡检未超时才报活 |

#### 开启 Phase 1 主机侧受控自动修复（可选，默认关闭）

出厂默认 `remediation.enabled: false`，不执行任何写入。若要在明确允许的主机与固定 Runbook 版本上开启 `L2`（方案级一键审批）或 `L3`（仅限可回滚 `R1`）：

```yaml
autonomy_ceiling: L2 # 仅当逐条开启 L3 白名单时设为 L3
console_base_url: "http://<hub-tailscale-ip>:8787"
remediation:
  enabled: true
  runbooks_dir: "./runbooks"
  allowlists:
    - target_ref: "linux-node-a"
      runbook_id: "stateless-systemd-restart"
      runbook_version: "1.0.0"
      max_autonomy: L2 # L1 | L2 | L3（L3 仅限可回滚 R1）
```

内置 5 个主机侧 YAML Runbook（位于 [runbooks/](runbooks/)，均采用固定无拼接 SSH 模板与目标侧 Fencing 锁；K8s 始终只读）：

| Runbook | 风险 / 上限 | 关键约束与回滚 |
| --- | --- | --- |
| `stateless-systemd-restart.yaml` | `R1` / 最高 `L3` | 硬拒绝 `ssh`/`sshd`/`tailscaled`/`docker`/`kubelet`/`containerd`/`aegisfleet`（含 `.socket` 与 `@` 模板实例）；回滚 `StopAllowlistedUnit` |
| `stateless-docker-restart.yaml` | `R1` / 最高 `L3` | 强制校验 `aegisfleet.io/heal=stateless` 标签并绑定容器 ID；回滚 `StopAllowlistedContainer` |
| `linux-disk-safe-reclaim.yaml` | `R1` / **封顶 `L2`** | 无回滚算子（`rollback.kind: None`），防符号链接/硬链接与 `0700` 同盘 Staging 原子回收，单次上限 `5 GiB` |
| `registered-tunnel-reconcile.yaml` | `R1` / 最高 `L3` | 仅操作已注册隧道单元与端口；回滚 `RestoreUnitState` |
| `wsl-gpu-inference-recover.yaml` | `R2` / **封顶 `L2`** | 仅限 `vllm`/`comfyui`，缺失或命中硬件 Xid 一律拒绝，永久禁止 `wsl --shutdown`；回滚 `StopAllowlistedProcess` |

> **安全机制说明**：`L2` 审批票据强绑定 `proposal_id`、`runbook_id@version`、`runbook_digest` 与 `dry_run_digest`（默认 900s 催办不撤票、1800s 过期自动转 `ESCALATED` 永不默认批准）。失租时立即将步骤标为 `ambiguous` 并转 `ESCALATED`，禁止无锁回滚或误入 `ROLLED_BACK`；紧急冻结（Kill-Switch）立即阻断新正向写入，同时放行持有有效租约的在途绑定回滚。

#### 开启可选的只读 AI Advisor（Stage 1 `SRE_AGENT_LOOP`）

默认 `advisor.enabled: false`，仅运行零 Token 确定性规则预检（覆盖 K8s NodeNotReady / Pod CrashLoop & OOM、WSL2/GPU、Linux 磁盘/inode、SSH 隧道、systemd、Docker、Tailscale DERP）。当需要让大模型对未命中规则的复杂故障做有预算的只读根因推理时，可接入任意 OpenAI 兼容 Chat Completions 接口：

```yaml
advisor:
  enabled: true
  endpoint: "https://api.example.com/v1" # 自动补全 /chat/completions
  model: "your-model-name"
  api_key_env: "AEGIS_ADVISOR_API_KEY"
  timeout_sec: 30
```

在启动前导出对应环境变量（如 `export AEGIS_ADVISOR_API_KEY=...`）。Advisor 上下文仅接收白名单校验过的结构化 `authenticated_probe` 事实与快照哈希指针，绝不输入原始日志，且受硬预算（最多 10 步 / 10 分钟 / 80,000 输入 Token / 4,000 输出 Token）与闭集动作校验约束。

### 4. 启动前自检、运行服务与日常操作

#### 第一步：先做一次性只读体检（不写数据库、不发告警）

```bash
./bin/aegisfleet probe --config ./config.local.yaml
# 需要机器可读输出时加 --json：
./bin/aegisfleet probe --config ./config.local.yaml --json
```

#### 第二步：注入密钥并启动控制面

```bash
export AEGIS_FEISHU_WEBHOOK="https://open.feishu.cn/open-apis/bot/v2/hook/<your-token>"
./bin/aegisfleet serve --config ./config.local.yaml
```

启动后访问 `http://<listen_addr>/` 打开 Web 控制台，检查 `/healthz` 与 `/readyz`：

```bash
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:8787/readyz
```

> **控制台写操作鉴权说明**：配置 `webhook_token` 后，在控制台右上角 **Operator Token** 抽屉中填入相同 Token（仅存于当前标签页 `sessionStorage`），即可执行 Ack、Takeover、Dismiss 与手动 R0 探针。未配置 `webhook_token` 时，控制台写接口仅接受回环地址连接。

#### 第三步：接入告警 Webhook（可选，支持本地联调）

`serve` 同时监听以下入站告警接口（配置 `webhook_token` 时需携带 `Authorization: Bearer <token>` 或 `X-Aegis-Token: <token>`）：

- `POST /webhooks/beszel`：Beszel 原生 Generic Webhook JSON
- `POST /webhooks/kuma`：Uptime Kuma 1.x 原生 JSON Webhook
- `POST /webhooks/alert`：通用或 Alertmanager 兼容 JSON 告警

本地验证一条合成告警进入状态机与控制台：

```bash
curl -fsS -X POST http://127.0.0.1:8787/webhooks/alert \
  -H "Authorization: Bearer <your-webhook-token>" \
  -H "Content-Type: application/json" \
  -d '{"plane":"host","target_ref":"linux-node-a","symptom_class":"disk","severity":"page","status":"firing"}'
```

#### 第四步：故障查看、人工处置与在线热备（CLI）

即使 `aegisfleet serve` 正在运行并持有数据库排他锁，同机上的 `incident` 与 `backup` 子命令也会自动经由本地 Unix Control Socket 在线执行，**无需停服**：

```bash
# 查看版本
./bin/aegisfleet version

# 列出全部或仅未结案的故障
./bin/aegisfleet incident list --config ./config.local.yaml --open-only [--json]

# 查看完整 IncidentCard（支持 --id <id> 或直接传位置参数 <id>）
./bin/aegisfleet incident show --config ./config.local.yaml --id <incident-id> [--json]

# 人工确认 / 接管 / 验真后关闭
./bin/aegisfleet incident ack --config ./config.local.yaml --id <incident-id>
./bin/aegisfleet incident takeover --config ./config.local.yaml --id <incident-id>
./bin/aegisfleet incident dismiss --config ./config.local.yaml --id <incident-id>

# L2 审批票据通过或驳回（可带 --ticket <tid> 与驳回 --reason <text>）
./bin/aegisfleet incident approve --config ./config.local.yaml --id <incident-id> [--ticket <tid>] [--json]
./bin/aegisfleet incident reject --config ./config.local.yaml --id <incident-id> [--ticket <tid>] [--reason <text>] [--json]

# 全局 / 平面 / 目标紧急冻结（离线 status 只读直查 SQLite，不触发恢复或发信）
./bin/aegisfleet kill-switch status --config ./config.local.yaml [--json]
./bin/aegisfleet kill-switch set --config ./config.local.yaml [--scope fleet|plane|target] [--target <ref>] [--json]
./bin/aegisfleet kill-switch clear --config ./config.local.yaml [--scope fleet|plane|target] [--target <ref>] [--json]

# Runbook 列表与解除 L3 锁定（离线 list 只读直查，无副作用）
./bin/aegisfleet runbook list --config ./config.local.yaml [--json]
./bin/aegisfleet runbook unlock --config ./config.local.yaml --id <runbook-id> [--json]

# 在线热备 SQLite 数据库（禁止对运行中的 *.db/*.db-wal 直接 cp）
./bin/aegisfleet backup --config ./config.local.yaml --out ./aegisfleet-backup.db
```

### 5. 生产主 Hub 部署与代码结构

- **主 Hub 部署指南**：详见 [deploy/DEPLOY_HUB.md](deploy/DEPLOY_HUB.md)（含交叉编译、Beszel Hub + Uptime Kuma Docker Compose、systemd 安全加固、原生 Webhook 接入、Healthchecks.io Snitch、同网互盯脚本与定时在线备份）。
- **配套部署文件**：[deploy/config.example.yaml](deploy/config.example.yaml)、[deploy/docker-compose.hub.yml](deploy/docker-compose.hub.yml)、[deploy/aegisfleet.service](deploy/aegisfleet.service)、[deploy/watchdog-peer.sh](deploy/watchdog-peer.sh)。
- **代码结构**：`cmd/aegisfleet/`（CLI 与 `demo` 预览）、`internal/webui/`（`go:embed` 零依赖前端）、`internal/{domain,fsm,ingest,correlate,policy,runbook,execute,adapter/host,adapter/k8s,diagnose,dispatch,verify,watchdog,app}/`、[runbooks/](runbooks/)、[policies/baseline.cedar](policies/baseline.cedar)。

## 文档自动化校验

```bash
python3 scripts/validate_docs.py --all
```
