# Tailscale / SSH 异构主机群：监控、远程执行与持久编排

> 核实日期：`2026-12-17`。方法：`gh api`、`gh search repos`、`curl` 拉取官方文档与仓库 README。Stars / license / `pushed_at` 均来自当日 GitHub API，未在本机复测 RSS。官方没有给出的内存一律写「未公布固定 RSS」，不用社区口口相传的数字填空。术语遵循 [docs/SPEC_CONTRACT.md](../SPEC_CONTRACT.md)。本文不写任何私密 IP、域名或 Token。

## 调研范围

对象是 AegisFleet 的 **Tailscale/SSH 主机平面**（Kubernetes 平面由兄弟分片覆盖，本文只说明交界）。拓扑用契约里的抽象角色，不绑定真实地址：

- `control-plane-hub`：常驻 Linux，预算是低内存、少进程、一个人能备份。
- `tailscale-linux-nodes`：systemd 与 Docker。
- `tailscale-mac-nodes`：Apple Silicon，launchd。
- `tailscale-win-gpu-nodes`：Windows + WSL2 + NVIDIA GPU（ComfyUI / vLLM 一类）。
- `cloud-vps-gpu-nodes`：公网或跳板后的云主机 / GPU 机。

对比三条线：

1. 监控与轻量采集：Beszel、Netdata、VictoriaMetrics、Prometheus / node_exporter / cAdvisor / DCGM Exporter、Uptime Kuma、Vector / OpenTelemetry Collector / Grafana Alloy。Windows 宿主指标的官方配套是 `prometheus-community/windows_exporter`（`gh search repos` 命中），一并列入。
2. 网络与远程执行：Tailscale API、tsnet、Tailscale SSH、ACL 与 Grants、DERP / 直连诊断、OpenSSH ControlMaster、NATS、Salt、Ansible、pyinfra。
3. 持久状态：Temporal、Restate、SQLite WAL，以及是否值得为单 Hub 引入它们。

| 仓库 | Stars | License（API） | pushed_at (UTC) |
| --- | ---: | --- | --- |
| [henrygd/beszel](https://github.com/henrygd/beszel) | 28201 | MIT | 2026-12-17T15:46:31Z |
| [netdata/netdata](https://github.com/netdata/netdata) | 81943 | GPL-3.0 | 2026-12-17T15:49:02Z |
| [VictoriaMetrics/VictoriaMetrics](https://github.com/VictoriaMetrics/VictoriaMetrics) | 18372 | Apache-2.0 | 2026-12-17T15:10:56Z |
| [prometheus/prometheus](https://github.com/prometheus/prometheus) | 68414 | Apache-2.0 | 2026-12-17T15:49:37Z |
| [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | 14053 | Apache-2.0 | 2026-12-10T08:42:58Z |
| [prometheus-community/windows_exporter](https://github.com/prometheus-community/windows_exporter) | 3673 | MIT | 2026-12-17T15:57:17Z |
| [google/cadvisor](https://github.com/google/cadvisor) | 19596 | SPDX `NOASSERTION`（LICENSE 正文为 Apache-2.0） | 2026-12-14T15:50:04Z |
| [NVIDIA/dcgm-exporter](https://github.com/NVIDIA/dcgm-exporter) | 1961 | Apache-2.0 | 2026-12-01T13:11:59Z |
| [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma) | 95664 | MIT | 2026-12-17T00:04:30Z |
| [vectordotdev/vector](https://github.com/vectordotdev/vector) | 23127 | MPL-2.0 | 2026-12-17T15:50:20Z |
| [open-telemetry/opentelemetry-collector](https://github.com/open-telemetry/opentelemetry-collector) | 7883 | Apache-2.0 | 2026-12-17T15:42:06Z |
| [grafana/alloy](https://github.com/grafana/alloy) | 3774 | Apache-2.0 | 2026-12-17T15:10:39Z |
| [tailscale/tailscale](https://github.com/tailscale/tailscale) | 41004 | BSD-3-Clause | 2026-12-17T15:02:37Z |
| [nats-io/nats-server](https://github.com/nats-io/nats-server) | 21375 | Apache-2.0 | 2026-12-17T15:49:56Z |
| [saltstack/salt](https://github.com/saltstack/salt) | 15810 | Apache-2.0 | 2026-12-14T20:19:37Z |
| [ansible/ansible](https://github.com/ansible/ansible) | 71780 | GPL-3.0 | 2026-12-17T15:55:01Z |
| [pyinfra-dev/pyinfra](https://github.com/pyinfra-dev/pyinfra) | 6169 | MIT | 2026-12-17T14:50:32Z |
| [temporalio/temporal](https://github.com/temporalio/temporal) | 25131 | MIT | 2026-12-17T15:57:24Z |
| [restatedev/restate](https://github.com/restatedev/restate) | 4836 | SPDX `NOASSERTION`（根 LICENSE 为 BSL 1.1） | 2026-12-17T11:11:03Z |

`Fizzadar/pyinfra` 已 301 到 `pyinfra-dev/pyinfra`。旧 Tailscale `/kb/<编号>/...` 会 308 到 `/docs`，且编号不再对应原主题，下文只用现行 `/docs` URL。

## 监控与轻量采集方案

### 主机面板：Beszel 与 Netdata

Beszel（文档站当日版本号 0.21.2）是 Hub + 每机 Agent。官方定位是轻量主机监控，带历史、Docker 统计和告警，原文是 “Smaller and less resource-intensive than leading solutions.” **未公布固定 RSS。** 部署件数是 **1 个 Hub + 每台被监控机 1 个 Agent**。GPU 采集器包括 `nvml`、`nvidia-smi`（默认）、`amd_sysfs`、`rocm-smi`、`intel_sysfs`，不依赖 DCGM。文档没有单独的 WSL2 支持矩阵。

Netdata 是节点上自带采集、存储和告警的 Agent。资源页原文：默认约 3000 指标/秒、每条指标开 ML、三层存储、全部内置告警时，“under 5% of one CPU core and about 200 MB of RAM”。同页生产档 CPU 可到单核的 5%–20%，RAM **250–350 MB**；磁盘默认约 **4 GiB**；边缘设备约 **30 MiB**。这是本次唯一给出「每节点常态 RAM」的主机监控。它适合短时深度排障，不适合作为每台开发机和 GPU 工作站的默认定时驻留。

### 时序库：VictoriaMetrics 单节点，而不是 Prometheus Server

VictoriaMetrics README 引用的基准是：相对 InfluxDB 约 **10 倍更少 RAM**，相对 Prometheus / Thanos / Cortex 高基数场景最多约 **7 倍更少 RAM**。这是项目方引用的外部基准，不是本次复测。FAQ 确认可用 `-memory.allowedPercent` / `-memory.allowedBytes` 限制内部缓存，且 “These limits don't account for additional memory that may be needed to process incoming queries.” **没有绝对 RSS 数字。** 单节点是 **1 个进程**；集群模式至少 vminsert + vmselect + vmstorage 三件，小 Hub 不需要。

Prometheus 本身也是 **1 个进程** 加本地 TSDB，**未公布固定 RSS**。存储文档给出的是磁盘估算（平均每 sample 约 1–2 字节），不是内存配额。再叠加 Alertmanager、多类 exporter 之后，Hub 上的进程数和基数管理都比单节点 VictoriaMetrics 更重。AegisFleet 的 PromQL/MetricsQL 需求用 VictoriaMetrics 单节点承接即可。

采集端：

| 组件 | 件数 | 官方 RAM | 平台与 GPU |
| --- | --- | --- | --- |
| node_exporter | 每台类 Unix 主机 1 进程 | 未公布固定 RSS | 面向 \*NIX。README 建议 Windows 改用 windows_exporter。容器内必须看到宿主机 `/proc`，否则采到的是容器自己。WSL2 里读到的是该 Linux 环境，不是 Windows 宿主。不采 NVIDIA GPU |
| windows_exporter | 每台 Windows 宿主 1 进程 | 未公布固定 RSS | Windows 系统与应用指标。不覆盖 WSL2 内部，也不替代 GPU 遥测 |
| cAdvisor | 每台机器 1 进程 | 未公布固定 RSS | 依赖 Linux cgroup 与特权挂载。文档未写 Windows / WSL2 / GPU。Beszel 已有每容器 CPU/内存/网络历史时，不必并行再跑一份 |
| dcgm-exporter | 每个 GPU 节点 1 进程（进程内可嵌 DCGM host engine） | exporter 自身未公布固定 RSS | 见下一节 |

### WSL2 与 NVIDIA GPU

DCGM 入门文档的主机前提是：**Host RAM >= 16 GB**，**CPU 核数 >= GPU 数**，形态为 “Bare metal and virtualized (full passthrough only)”，支持矩阵是列出的 Linux 发行版。该页没有 WSL。CUDA on WSL 用户指南写明：WSL GPU 加速面向 GeForce / RTX 的 WDDM 模式，“not available on … data center GPUs”；并且 “NVML (nvidia-smi) does not support all the queries yet”，GPU utilization 与 active compute process 等查询仍缺失。

因此：

- `tailscale-win-gpu-nodes` 用 Beszel 的 `nvidia-smi` / `nvml` 采集能拿到的温度、显存、功耗；接受 WSL 上 NVML 查询不完整。不部署 dcgm-exporter。GPU NVML 字段缺测（如利用率、活跃计算进程为 `unavailable`）时，依赖该字段的自动谓词一律判 `false`（禁止跳过或当作 0 放行）。
- `cloud-vps-gpu-nodes` 仅在数据中心驱动、裸金属或全直通 Linux 上部署 dcgm-exporter。消费级 WSL2 卡不走这条路径。
- cAdvisor 只放在 Linux Docker 主机。macOS 没有同等 cgroup 语义。

### 黑盒拨测与遥测管道

Uptime Kuma 是 **1 个容器或 1 个 Node 进程**（非 Docker 要求 Node.js >= 20.4，README 建议用 pm2 常驻）。**未公布固定 RSS**，也不做 GPU。README 列出主流 Linux，以及 Windows 10 (x64) / Windows Server 2012 R2 (x64) 及以上；明确不支持 FreeBSD / OpenBSD / NetBSD。适合放在 Hub 上对 ComfyUI、vLLM、反代做 HTTP/TCP 拨测，作为 `DETECTED` 的合成探针，而不是主机指标源。

三条管道不要叠在同一 Hub 上：

- OpenTelemetry Collector：**1 个进程**，**未公布固定 RSS**。`memorylimiter` 在软限制拒绝数据、硬限制再强制 GC；文档建议 `spike_limit` 从硬限制的约 20% 起，并为进程设置 `GOMEMLIMIT`。
- Grafana Alloy：官方称为 “OpenTelemetry Collector distribution with programmable pipelines”，**1 个进程**，安装文档覆盖 Linux、macOS、Windows。`otelcol.processor.memory_limiter` 是上游限制器的封装。文档里的 `50MiB` 是配置示例，不是实测占用。
- Vector：agent 或 aggregator，**1 个进程/角色**，**未公布固定 RSS**，也没有对等的 memory limiter。缓冲按事件条数而不是字节，官方 buffering 模型提醒大事件会把内存顶高；要耐久应改 disk buffer。

小 Hub 只保留 **1 个 Alloy** 作为 scrape 与远程写入入口。Vector 留给以后真正以日志为主的聚合，不和 Alloy 双跑。

### 资源与兼容度对照

「部署件数」按 1 个 Hub、N 台被管机器计。RAM 只写官方原文能支撑的量。

| 方案 | Hub 常驻 | 每节点 | 官方 RAM / 磁盘 | WSL2 | GPU | macOS |
| --- | --- | --- | --- | --- | --- | --- |
| Beszel | 1 Hub | 1 Agent | 未公布固定 RSS | 文档未单列 WSL2。NVIDIA 走 nvidia-smi / nvml，不依赖 DCGM | nvml / nvidia-smi / AMD / Intel | 采集器可用 `GPU_COLLECTOR` 选择；文档未给固定 RSS |
| Netdata | 可选 1 个 Parent | 1 Agent | 约 200 MB；生产 250–350 MB；磁盘约 4 GiB；边缘约 30 MiB | 资源页未单列 WSL2 | Linux 上可看 NVIDIA/AMD/Intel | 官方另有 macOS / Windows 安装文档；RAM 数字来自通用资源页 |
| VictoriaMetrics 单节点 | 1 | 0（抓取交给 Alloy） | 无绝对 MB；高基数下官方基准最多约 7 倍少于 Prometheus | 不在节点上跑 | 不采集 | 可跑在 Hub，与节点 OS 无关 |
| Prometheus Server | 1，另加 Alertmanager 才完整 | 0 | 未公布固定 RSS | 同左 | 不采集 | 可跑在 Hub |
| node_exporter | 0 | Linux/macOS 各 1 | 未公布固定 RSS | 只见 WSL 内核 | 不支持 | 指标少于 Linux |
| windows_exporter | 0 | 每台 Windows 宿主 1 | 未公布固定 RSS | 不看 WSL 内部 | 不支持 | 不适用 |
| cAdvisor | 0 | 每台 Linux Docker 主机 1 | 未公布固定 RSS | 未支持 | 未支持 | 不适用 |
| dcgm-exporter | 0 | 每台合格 GPU 节点 1 | 未公布 exporter RSS；DCGM 要求宿主 RAM >= 16 GB | 不在支持矩阵；CUDA on WSL 排除数据中心 GPU | 数据中心 GPU + 全直通/裸金属 | 不适用 |
| Uptime Kuma | 1 | 0 | 未公布固定 RSS | 可装在 Windows；不探测 GPU | 无 | README 支持清单未列 macOS |
| Alloy | 1 | 0（小规模不在节点再放一份） | 未公布固定 RSS；用 memory limiter 封顶 | 有 Windows 构建 | 只转发别人的指标 | 有安装文档 |
| Vector | 1 | 可选 1 | 未公布固定 RSS；内存缓冲按条数 | 有 MSI | 不采集 | 有 Homebrew |
| OTel Collector | 1 | 可选 1 | 未公布固定 RSS；memorylimiter + GOMEMLIMIT | 与发行版有关 | 不采集 | 与发行版有关 |

推荐基线的 Hub 新增常驻是 **2 或 4 个进程**：Beszel Hub + Uptime Kuma；需要指标历史时再加 VictoriaMetrics 与 Alloy。每节点默认只加 **1 个 Beszel Agent**。对照重路径：每节点一个 Netdata 就是约 200–350 MB，再叠加 dcgm 的 16 GB 宿主前提或整套 Prometheus，已经偏离「低开销 Hub」。

## 网络与远程执行方案

### Tailscale：身份、策略、路径

API 基址是 [https://api.tailscale.com](https://api.tailscale.com)（OAuth token 在 `/api/v2/oauth/token`）。未带凭证访问设备列表返回 401，说明端点在、默认拒绝。细粒度授权用 trust credentials，而不是一把全能 key。Hub 用 API 做设备清单与在线状态，属于 `R0`。

`tsnet` 把 Tailscale 嵌进 Go 进程，使程序以自己的 tailnet 身份拨号，而不必另起一个 `tailscaled`。第一阶段控制面直接使用宿主机上已经在跑的 `tailscaled`，避免双身份。只有当 Hub 进程需要独立节点身份时再引入 tsnet。

Tailscale SSH 把 tailnet 上的 22 端口交给 Tailscale 自带的 SSH 服务，而不是系统 `sshd`。原生服务端存在于 **Linux**，以及 **使用开源 `tailscale` + `tailscaled` CLI 的 macOS**。任意已入网的客户端都能发起连接，包括 Windows。**原生 Windows 宿主**不能作为 Tailscale SSH 服务端。**WSL2 内部**虽可部署独立 Linux `tailscaled` 节点以启用 Tailscale SSH（官方安装说明见 <https://tailscale.com/docs/install/windows/wsl2>），但在混合宿主机+容器架构下存在双节点身份与 NAT 路由复杂度，因此 AegisFleet v1 不把 WSL2 Tailscale SSH 当作执行通道，统一采用 `Hub → 系统 sshd（WSL2 内部，配合 ControlMaster + pyinfra）` + `Hub → Ansible WinRM（Windows 宿主）` 作为标准执行路径。它不改 `/etc/ssh/sshd_config` 与 `authorized_keys`，认证阶段也不再要求客户端出示 SSH 公钥。官方同时说明：需要用 `authorized_keys` 限制远程命令时，应继续用系统 sshd，Tailscale 只做网络层。端口不能改。

访问控制默认拒绝。Grants 同时覆盖网络层（可写到 `tcp:22` 这种端口）和应用能力；ACL 只有网络层，官方不再往 ACL 加功能。新策略只写 Grants。**修改 ACL / Grants / SSH 策略是 `R3`，禁止 `L3` 自动执行。**

数据面默认找最短路径。直连通常延迟更低、吞吐更高；直连失败才经 peer relay，再失败才用 DERP 传数据包。DERP 流量仍是端到端加密，但 QoS 更差，误走中继是常见性能问题。诊断用 `tailscale netcheck`（看 UDP 是否可用、最近 DERP）和 `tailscale status` / `tailscale ping`（区分 `direct` 与 `relay`）。这是 `R0`。文档里的毫秒数是示例输出，不是本次测量。

### SSH 复用与执行器

OpenSSH `ControlMaster` 让多条会话共享一条 TCP；`ControlPersist` 在首个客户端退出后把主连接留在后台。Hub 对 tailnet IP 做只读预检和短 Runbook 时应打开它，避免每次握手。复用的是连接，不是授权：命令白名单仍要靠强制命令、独立账号或执行器里的固定操作，而不是 Tailscale SSH。

| 执行器 | Stars | 节点上的常驻 | 官方定位 | 与异构主机的匹配 |
| --- | ---: | --- | --- | --- |
| pyinfra | 6169 | 无。控制端发起 SSH | “agentless… Only requirement on hosts: a shell and ssh. No daemons.” | 有 systemd 操作与 `@ssh` / `@local` / `@docker`。连接器列表没有 WinRM（对应文档 404）。适合 Linux 与能 SSH 进 WSL 的场景 |
| Ansible | 71780 | 无。官方写明 “no databases or daemons required” | SSH、PowerShell remoting 等 | 控制节点含 macOS 与 WSL；原生 Windows 不能当控制节点。Windows 被管端支持 WinRM，以及 2.18 起的 SSH。有 systemd 模块 |
| Salt | 15810 | 默认要 master + 每机 minion | 官方要求 master 放在专用管理机 | Salt SSH 可以不装 minion，但官方写明明显慢于 ZeroMQ。macOS / Windows 支持矩阵里 Minion 为 Yes，Master 列为空。没有官方 master 内存数字。小 Hub 不部署 |
| NATS Server | 21375 | 1 个 nats-server（若启用） | 核心 NATS 是 at-most-once；JetStream 加持久层，at-least-once，存储可选内存或磁盘 | 有 systemd unit、Homebrew、Windows 二进制。无 WSL 专页 |

NATS 的 JetStream 在不设置上限时，**内存存储默认吃掉系统 RAM 的 75%**（受 `GOMEMLIMIT` 约束；读不到内存时才退回 256 MB），文件存储默认占 `store_dir` 可用磁盘的 75%。把它放上低开销 Hub 而不写死 `max_memory_store`，会直接挤占控制面。个人/小团队的命令通道用 SSH 就够，不把 NATS 放进 v1 常驻。

自动化执行因此是两条标准路径：`Hub → 系统 sshd（WSL2 内部，配合 ControlMaster + pyinfra）`，以及 `Hub → Ansible WinRM（Windows 宿主）`。两种执行器都是临时进程，不在被管机器上留 minion。任意未列入白名单的 Shell 是 `R3`。重启单个无状态容器、重建断开的隧道，才可能落在 `R1` 的 `RUNBOOK_AUTO`；重启 WSL 或 GPU 进程是 `R2`。GPU NVML 字段缺测时，相关自动谓词一律判 `false`。

## 持久状态与编排引擎

Incident 的十个规范态（`DETECTED` 到 `ROLLED_BACK`）需要崩溃后仍在的状态。三个候选的差别是「存储」还是「带重放的工作流运行时」。

### Temporal

`temporalio/temporal` 25131 stars，MIT。官方小团队形态是 **三件常驻**：1 个 Server 进程（Frontend、History、Matching、Worker 在同一进程）、1 个 PostgreSQL（同时存工作流状态和 Visibility）、1 个 Web UI。不要求 Elasticsearch 或 Cassandra。Schema 用一次性的 admin-tools 创建。

`temporal server start-dev` 是无外部依赖的开发服务器，持久化插件为 SQLite（不传数据库文件时在内存里）。官方原文把 SQLite 和 `start-dev`（包括 `--db-filename`）限定为开发和测试。History Shard 数在首次启动时固定，小部署文档要求在第一次启动前设置 `NUM_HISTORY_SHARDS=512`（镜像默认 4，只适合开发），之后不能原地修改。

**官方没有给出 Temporal Server 的内存建议。** 维护成本在于 PostgreSQL 备份、逐个 minor 升级前的 schema、以及 Shard 数一旦定错就要迁集群。这超过单人 Hub 的 v1 预算。

### Restate

`restatedev/restate` 4836 stars。GitHub SPDX 为 `NOASSERTION`；仓库根 LICENSE 是 **Business Source License 1.1**。自用单 Hub 落在常见的附加授权里，但不能把它做成供第三方自行注册服务的公共平台。若 AegisFleet 以后要分发可安装的控制面，许可证要单独法务确认，不能按 Apache/MIT 处理。

单节点是 **1 个二进制 + 1 块本地持久盘**（默认目录 `restate-data`），没有外部数据库。写入在确认前 fsync。官方把单节点用于开发测试，或能接受短暂停机、不需要高吞吐的生产；高可用要多节点再加对象存储快照。

内存是四池，默认值为生产档：

| 池 | 默认 |
| --- | --- |
| RocksDB | 2 GiB |
| Query Engine | 1 GiB |
| Bifrost record cache | 250 MiB |
| Invoker | 1.5 GiB |

官方写明总占用大约是这些池之和，再加运行时和网络缓冲。四池默认相加是 **4.75 GiB 再加开销**（相加结果是推断，官方没写这个总数）。同页有一个标题为 “~1.5 GiB total” 的低配示例，只下调了 RocksDB、Query 和 Bifrost，**没有下调 Invoker**。不能把 1.5 GiB 当成进程上限。低开销 Hub 若要试用，必须显式把四池都压进预算，否则默认配置本身就比「轻量控制面」更大。

### SQLite WAL

WAL 模式（3.7.0 起）保证提交原子，崩溃后下一次打开连接会恢复。读者不阻塞写者，写者不阻塞读者；**同时只有一个写者**。运行中除主库外还有 `-wal` 与 `-shm`，不是单文件，也不能放在网络文件系统上。长事务会挡住检查点，WAL 会涨。

它是存储引擎，不是工作流引擎：没有步骤重试、定时器、执行可见性。这些要控制面自己做。对单进程 Hub，单写者恰好匹配。

同日 `gh search repos` 还能看到 DBOS、Inngest、Hatchet、Windmill。它们的自建形态都把队列放在外部 Postgres 上（Inngest 还要 Redis）。进程数和备份面都不少于「SQLite 嵌进 Hub」，不作为更轻的替代。

| 引擎 | 常驻件数 | 持久化 | 官方内存 | 单 Hub 结论 |
| --- | --- | --- | --- | --- |
| Temporal 小部署 | Server + PostgreSQL + UI = 3 | 外部 SQL | 无 Server 数字 | 官方认可小团队，但要养数据库、schema 和不可变 Shard |
| Temporal dev server | 1 | SQLite，默认可为纯内存 | 无 | 不能当生产状态 |
| Restate 单节点 | 1 | 本地日志 + RocksDB | 默认四池合计约 4.75 GiB + 开销 | 语义最接近 durable execution；默认内存对低开销 Hub 过重；许可证是 BSL |
| SQLite WAL | 0（嵌在控制面进程内） | 主库 + wal + shm | 无独立服务 | v1 状态机的存储层 |

## 对 AegisFleet 的选型建议

v1 主机平面按 `L0` 观测先落地，执行面预留到 `L1`/`L2`，不在 Hub 上同时背 Netdata 全节点、Prometheus 全家桶、Salt minion 和 Temporal。

```mermaid
flowchart LR
  subgraph nodes ["被管节点"]
    Linux["Linux systemd/Docker"]
    Mac["macOS launchd"]
    Win["Windows 宿主 + WSL2 GPU"]
    Vps["云 VPS / 数据中心 GPU"]
  end
  subgraph hub ["control-plane-hub"]
    Beszel["Beszel Hub"]
    Kuma["Uptime Kuma"]
    Alloy["Grafana Alloy"]
    VM["VictoriaMetrics 单节点"]
    SQL["SQLite WAL Incident"]
    Exec["pyinfra 或 Ansible"]
  end
  Linux --> Beszel
  Mac --> Beszel
  Win --> Beszel
  Vps --> Beszel
  Linux --> Alloy
  Vps --> Alloy
  Alloy --> VM
  Beszel --> SQL
  Kuma --> SQL
  VM --> SQL
  Exec --> Linux
  Exec --> Win
```

1. **`L0` 采集。** Hub 上 Beszel Hub 与 Uptime Kuma 两个常驻进程；每台机器一个 Beszel Agent。告警进 `DETECTED`。Uptime Kuma 只做服务拨测。GPU 工作站的显卡指标走 Beszel 的 nvidia-smi/nvml，不走 DCGM。
2. **`L1` 证据。** 需要跨主机历史和 PromQL 类查询时，再加 VictoriaMetrics 单节点和一台 Alloy（Hub 变为 4 个常驻进程）。Linux 用 node_exporter，Windows 宿主用 windows_exporter，数据中心 GPU 节点才加 dcgm-exporter。cAdvisor 仅当 Beszel 的 Docker 统计不够时在 Linux 上单点启用。Netdata 只作为单机临时剖面，不进默认镜像。
3. **远程执行。** 传输是 Tailscale 直连优先；`netcheck` 发现长期 `relay` 时先当网络故障，再当主机故障。**原生 Windows 宿主**不能作为 Tailscale SSH 服务端；**WSL2 内部**虽可另起 Linux `tailscaled` 启用 Tailscale SSH，但 v1 不走这条双节点路径。标准执行是 `Hub → 系统 sshd（WSL2 内部，配合 ControlMaster + pyinfra）` + `Hub → Ansible WinRM（Windows 宿主）`。人类在原生 Linux 与符合条件的 macOS 上仍可用 Tailscale SSH 登录。Grants 把 Hub 限制到节点的 SSH 与采集端口。改 Grants 必须 `HUMAN_TICKET`，风险 `R3`。
4. **状态机。** Incident 十态、幂等转移、冷却窗和审计出箱写在 Hub 进程内的 SQLite WAL。不部署 Temporal，也不按 Restate 默认内存池上生产。若以后 `L4` 的 Coding Agent 长流程需要自动重放，再单独评估「把 Restate 四池压到 Hub 预算之下」或「Temporal 小部署 + PostgreSQL」，并把它算成额外 1～3 个常驻件，而不是替换 SQLite 里的 Incident 表。
5. **交给下游的接口（不在本文实现）。**
   - 架构：主机适配器分 `beszel`、`prom-scrape`（Alloy → VictoriaMetrics）、`probe`（Uptime Kuma）、`ssh-exec`（pyinfra/Ansible）、`sqlite-fsm`。k8s 平面不要假设这里有 Prometheus Operator。
   - 安全：Tailscale SSH 不能当作命令白名单；任意 Shell、改 ACL/Grants、重启 Hub 宿主机都是 `R3`。WSL2 GPU 自愈不得调用 dcgm-exporter 不存在的指标；GPU NVML 字段缺测时，相关自动谓词一律判 `false`。
   - 路线图成本模型：v1 Hub 新增 2（或加深后 4）个常驻进程 + 每节点 1 个 Agent；可引用的硬 RAM 只有 Netdata 约 200–350 MB/节点、Restate 默认约 4.75 GiB+、DCGM 宿主 >= 16 GB、NATS 默认 75% 内存。Beszel、Uptime Kuma、VictoriaMetrics、Alloy、Temporal Server 都没有可加总的官方 RSS。

## 参考来源

核实日期均为 2026-12-17。

- Beszel 项目与说明：<https://github.com/henrygd/beszel> ，<https://beszel.dev/guide/what-is-beszel> ，GPU：<https://beszel.dev/guide/gpu>
- Netdata 资源占用：<https://learn.netdata.cloud/docs/netdata-agent/resource-utilization> ，仓库：<https://github.com/netdata/netdata>
- VictoriaMetrics README 中的 RAM 基准与 FAQ 内存旗标：<https://github.com/VictoriaMetrics/VictoriaMetrics> ，<https://docs.victoriametrics.com/victoriametrics/faq/> ，单节点：<https://docs.victoriametrics.com/victoriametrics/single-server-victoriametrics/>
- Prometheus 存储：<https://prometheus.io/docs/prometheus/latest/storage/> ，node_exporter：<https://github.com/prometheus/node_exporter> ，windows_exporter：<https://github.com/prometheus-community/windows_exporter> ，cAdvisor：<https://github.com/google/cadvisor>
- DCGM 系统要求：<https://docs.nvidia.com/datacenter/dcgm/latest/user-guide/getting-started.html> ，exporter：<https://github.com/NVIDIA/dcgm-exporter> ，CUDA on WSL：<https://docs.nvidia.com/cuda/wsl-user-guide/index.html>
- Uptime Kuma：<https://github.com/louislam/uptime-kuma>
- Alloy：<https://github.com/grafana/alloy> ，<https://grafana.com/docs/alloy/latest/> ；Collector：<https://github.com/open-telemetry/opentelemetry-collector> ；Vector：<https://github.com/vectordotdev/vector> ，<https://vector.dev/docs/architecture/buffering-model/>
- Tailscale API：<https://tailscale.com/docs/reference/tailscale-api> ；tsnet：<https://tailscale.com/docs/features/tsnet> ；Tailscale SSH：<https://tailscale.com/docs/features/tailscale-ssh> ；WSL2 安装：<https://tailscale.com/docs/install/windows/wsl2> ；Grants：<https://tailscale.com/docs/features/access-control/grants> ；DERP：<https://tailscale.com/docs/reference/derp-servers> ；连接类型：<https://tailscale.com/docs/reference/connection-types>
- OpenSSH ControlMaster / ControlPersist：<https://man.openbsd.org/ssh_config>
- NATS 资源默认值：<https://docs.nats.io/learn/deployment/sizing-and-resources> ，仓库：<https://github.com/nats-io/nats-server>
- Ansible 无 agent：<https://docs.ansible.com/projects/ansible/latest/installation_guide/intro_installation.html> ；pyinfra：<https://pyinfra.com/> ，<https://github.com/pyinfra-dev/pyinfra> ；Salt 安装要求：<https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-system-requirements.html>
- Temporal 小部署：<https://docs.temporal.io/self-hosted-guide/small-deployment> ，仓库：<https://github.com/temporalio/temporal>
- Restate 内存池：<https://docs.restate.dev/server/memory> ，仓库：<https://github.com/restatedev/restate>
- SQLite WAL：<https://www.sqlite.org/wal.html> ，原子提交：<https://www.sqlite.org/atomiccommit.html>
