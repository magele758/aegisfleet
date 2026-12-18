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

## Phase 0 实现与快速上手（只读守护 + 诊断派单 + Hub 部署包）

当前仓库已完成 **Phase 0a + Phase 0b** 纯 Go 静态二进制实现（`CGO_ENABLED=0`，无 CGO 依赖，内置纯 Go `modernc.org/sqlite` WAL 与官方 `cedar-policy/cedar-go` 策略引擎）。

### 构建、自检与交叉编译

```bash
make check               # 运行 go vet + docs 语义校验 + go test -race ./...
make build               # 编译本机二进制 bin/aegisfleet
make build-linux-amd64   # 交叉编译 Linux x86_64 静态二进制 bin/aegisfleet-linux-amd64（用于主 Hub）
```

### 内置 Web 控制台

```bash
go run ./cmd/aegisfleet demo
```

打开终端打印的地址，默认是 `http://127.0.0.1:8787/`。Demo 使用临时数据展示 3 条合成故障、事件时间线、IncidentCard 和 Outbox 交付记录，无需配置、外部服务或前端构建工具。Demo 仅监听回环地址，可用 `--listen 127.0.0.1:8788` 更换端口。按 Ctrl+C 退出并清理临时数据。

部署时，`aegisfleet serve` 在同一个 HTTP 监听地址的 `/` 提供控制台，并在启动日志中输出访问地址。可查看故障与证据、主机和集群、派单交付及运行护栏。配置 `webhook_token` 后，在 **Operator Token** 面板填入该 Token，即可进行 Ack、Takeover、Dismiss 或运行只读 R0 探针。未配置 Token 时，这些操作只接受回环连接。部署与 API 说明见 [主 Hub 部署指南](deploy/DEPLOY_HUB.md#内置-web-控制台)。

### CLI 用法

```bash
aegisfleet version
aegisfleet serve --config /etc/aegisfleet/config.yaml
aegisfleet demo [--listen 127.0.0.1:8787]
aegisfleet probe --config /etc/aegisfleet/config.yaml [--json]
aegisfleet incident list --config /etc/aegisfleet/config.yaml [--open-only] [--json]
aegisfleet incident show|ack|dismiss|takeover --config /etc/aegisfleet/config.yaml --id <incident-id> [--json]
aegisfleet backup --config /etc/aegisfleet/config.yaml --out /var/backups/aegisfleet.db
```

- **HTTP 接口**：`/healthz`、`/readyz`、`/webhooks/beszel`、`/webhooks/kuma`、`/webhooks/alert`（支持 Bearer / `X-Aegis-Token` 常量时间鉴权），控制台 API 位于 `/api/v1/`。
- **生产部署包**：主 Hub 部署指南见 [deploy/DEPLOY_HUB.md](deploy/DEPLOY_HUB.md)，配套 [deploy/config.example.yaml](deploy/config.example.yaml)、[deploy/docker-compose.hub.yml](deploy/docker-compose.hub.yml)、[deploy/aegisfleet.service](deploy/aegisfleet.service) 与同网互盯脚本 [deploy/watchdog-peer.sh](deploy/watchdog-peer.sh)。
- **代码结构**：`cmd/aegisfleet/`（CLI）、`internal/webui/`（嵌入式前端）、`internal/{domain,fsm,ingest,correlate,policy,adapter/host,adapter/k8s,diagnose,dispatch,verify,watchdog,app}/`、`policies/baseline.cedar`。

## 文档自动化校验

```bash
python3 scripts/validate_docs.py --all
```
