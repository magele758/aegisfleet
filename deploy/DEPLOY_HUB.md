# 主 Hub 部署指南（Phase 0）

主 Hub 是一台常驻 Linux（角色 `control-plane-hub`，示例主机名 `hub-primary`）：1 个 `aegisfleet` 进程 + 2 个遥测进程（Beszel Hub、Uptime Kuma）。SQLite WAL 放在本机磁盘。Uptime Kuma 跑在 Hub 上，发现不了 Hub 自己已经死了。失联告警放在故障域之外：Healthchecks.io Dead Man's Snitch，以及第二台独立机器（示例主机名 `peer-node`）上的 `watchdog-peer.sh`。两者不一致时，以 Snitch 心跳停止为准通知人。不要自动拉起第二个写库进程。

下面所有地址、域名和 Token 都用占位符。真实值只留在目标机的 root/组可读文件里。

## 0. 目标机准备

在主 Hub 上：

```bash
sudo useradd --system --create-home --home-dir /var/lib/aegisfleet --shell /usr/sbin/nologin aegisfleet
sudo install -d -o root -g aegisfleet -m 0750 /etc/aegisfleet
sudo install -d -o aegisfleet -g aegisfleet -m 750 \
  /var/lib/aegisfleet/plannotator \
  /var/lib/aegisfleet/backups \
  /etc/aegisfleet/kube
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 gettext-base curl
```

确认 Docker 可用后，把部署用户加入 `docker` 组（`aegisfleet` 服务用户不要进这个组）。

## 1. 交叉编译并拷贝二进制与策略

在构建机（仓库根目录）：

```bash
make build-linux-amd64
scp bin/aegisfleet-linux-amd64 <ssh-user>@<hub-tailscale-ip>:/tmp/aegisfleet
scp policies/baseline.cedar <ssh-user>@<hub-tailscale-ip>:/tmp/baseline.cedar
scp deploy/config.example.yaml deploy/docker-compose.hub.yml deploy/aegisfleet.service \
  <ssh-user>@<hub-tailscale-ip>:/tmp/
```

在主 Hub 上：

```bash
sudo install -m 0755 /tmp/aegisfleet /usr/local/bin/aegisfleet
sudo install -o root -g aegisfleet -m 0640 /tmp/baseline.cedar /etc/aegisfleet/baseline.cedar
```

只读 kubeconfig（若 Phase 0 要做集群只读）放到 `/etc/aegisfleet/kube/readonly.kubeconfig`，属主 `root:aegisfleet`，模式 `0640`。

## 2. 启动 Beszel Hub 与 Uptime Kuma

遥测和状态机分开。这两个容器挂了不应带走 `aegisfleet`，反之亦然。

```bash
sudo install -d -m 0755 /opt/aegisfleet
sudo install -m 0644 /tmp/docker-compose.hub.yml /opt/aegisfleet/docker-compose.hub.yml
# 让 tailnet 上的 Beszel Agent 能连 Hub。不要写成 0.0.0.0。
export AEGIS_BIND_ADDR='<hub-tailscale-ip>'
sudo -E docker compose -f /opt/aegisfleet/docker-compose.hub.yml up -d
sudo docker compose -f /opt/aegisfleet/docker-compose.hub.yml ps
```

- Beszel Hub：`<hub-tailscale-ip>:8090`，内存上限 256m，数据卷 `beszel_data`
- Uptime Kuma：`<hub-tailscale-ip>:3001`，内存上限 512m，数据卷 `kuma_data`

在 Beszel 里登记各节点 Agent。在 Uptime Kuma 里只添加业务 HTTP/TCP 探针。不要把 Hub 的 `/healthz` 交给这台 Kuma 当作控制面看守。

## 3. 配置与密钥

先在目标机写密钥文件（模式 `0640`，组 `aegisfleet`）。真实值不要提交回仓库：

```bash
umask 077
cat > /tmp/aegisfleet.env <<'EOF'
AEGIS_FEISHU_WEBHOOK=
AEGIS_WEBHOOK_TOKEN=
AEGIS_SNITCH_URL=
EOF
sudo install -o root -g aegisfleet -m 0640 /tmp/aegisfleet.env /etc/aegisfleet/env
rm -f /tmp/aegisfleet.env
```

把空值换成目标机上的真实密钥后再做下一步。`AEGIS_SNITCH_URL` 是 Healthchecks.io 给这个 Hub 的 ping URL。`AEGIS_FEISHU_WEBHOOK` 由进程按配置项 `feishu_webhook_env` 读取，不写进 YAML。

先复制示例并改尖括号占位符（此时还没有密钥）：`listen_addr`、各 `ssh_host`、`clusters[].context`。`listen_addr` 用 `<hub-tailscale-ip>:8787` 这种本机或 tailnet 地址，不要用 `0.0.0.0`。`autonomy_ceiling` 保持 `L1`。`advisor.enabled` 保持 `false`（零 Token 规则预检）。

```bash
cp /tmp/config.example.yaml /tmp/config.yaml
# 编辑 /tmp/config.yaml 中的尖括号占位符后再执行下一节
```

再由 root 读取 `0640` 的 env，只展开 `AEGIS_WEBHOOK_TOKEN` 和 `AEGIS_SNITCH_URL`。渲染文件与待发布文件都在 `/etc/aegisfleet` 中以 `0600` 准备，最后原子替换 `config.yaml`。最终文件由服务用户 `aegisfleet` 读取，目录由 root 管理。

```bash
sudo bash <<'EOF'
set -e
umask 077
rendered=$(mktemp /etc/aegisfleet/.config-rendered.XXXXXX)
staged=
trap 'rm -f -- "$rendered" "$staged"' EXIT
staged=$(mktemp /etc/aegisfleet/.config.yaml.XXXXXX)
set -a
source /etc/aegisfleet/env
set +a
envsubst '${AEGIS_WEBHOOK_TOKEN} ${AEGIS_SNITCH_URL}' \
  < /tmp/config.yaml > "$rendered"
install -m 0600 -o aegisfleet -g aegisfleet "$rendered" "$staged"
mv -fT -- "$staged" /etc/aegisfleet/config.yaml
EOF
rm -f /tmp/config.yaml
```

确认渲染结果里没有未展开的 `${AEGIS_WEBHOOK_TOKEN}` / `${AEGIS_SNITCH_URL}`，也没有尖括号占位符。

## 4. systemd

```bash
sudo install -m 0644 /tmp/aegisfleet.service /etc/systemd/system/aegisfleet.service
sudo systemctl daemon-reload
```

单元以 `aegisfleet` 用户运行 `serve --config /etc/aegisfleet/config.yaml`，从 `/etc/aegisfleet/env` 读密钥，`Restart=always`、`RestartSec=5`，`NoNewPrivileges=true`，`ProtectSystem=strict`，只允许写 `/var/lib/aegisfleet`。家目录也是这个路径，SSH control socket 放在这里，不要放到 `/root`。

## 5. 启动前只读验活

先 probe，再启动。probe 不得写 Incident 库。

```bash
sudo -u aegisfleet /usr/local/bin/aegisfleet probe --config /etc/aegisfleet/config.yaml
sudo systemctl enable --now aegisfleet.service
curl -fsS "http://<hub-tailscale-ip>:8787/healthz"
curl -fsS "http://<hub-tailscale-ip>:8787/readyz"
```

`/healthz` 与 `/readyz` 返回含 `status`、`hub_id`、`uptime_seconds` 的 JSON。`/healthz` 检查进程是否响应。`/readyz` 检查 SQLite 可读写和 Cedar 策略已加载，失败时返回 HTTP 503 和 `status=not_ready`。

### 内置 Web 控制台

从 `journalctl -u aegisfleet.service` 查看 `serve` 启动时记录的控制台 URL，或者直接打开 `http://<hub-tailscale-ip>:8787/`。前端资源由 `aegisfleet` 二进制提供。**Incidents** 显示故障卡片和状态机时间线，**Fleet & Probes** 显示主机、集群及 R0 探针结果，**Outbox & Dispatch** 显示派单交付和 `ambiguous_sent` 隔离记录，**Guardrails & Runtime** 显示自治天花板、Advisor 与 Watchdog 状态。

控制台页面和只读 API 对能访问监听地址的客户端开放。将 `listen_addr` 绑定到回环或 Hub 的 tailnet 地址，并通过 tailnet ACL 限制远程访问。总览只返回运行状态和资源元数据，密钥、Webhook URL、Snitch URL、SSH 连接地址和 kubeconfig 均不包含在响应中。事件时间线和 Outbox 省略原始载荷，Outbox 会对交付错误中的 Webhook URL 脱敏。

远程执行 Ack、Takeover、Dismiss 或 R0 探针前，在 **Operator Token** 面板输入 `AEGIS_WEBHOOK_TOKEN`，浏览器按标签页在会话中保存 Token。未配置 `webhook_token` 时，这些操作仅接受直接来自回环地址的连接。经本机反向代理转发远程请求时也应配置 Token，因为回环检查以 Hub 接收到的 TCP 连接地址为准。

| 方法与路径 | 用途 |
| --- | --- |
| `GET /api/v1/overview` | Hub 就绪状态、最近轮询时间、资源清单及故障和交付计数 |
| `GET /api/v1/incidents?open-only=true` | 故障列表。`open-only=false` 包含已结束的故障 |
| `GET /api/v1/incidents/{id}` | 故障记录 |
| `GET /api/v1/incidents/{id}/card` | IncidentCard 和诊断证据摘要 |
| `GET /api/v1/incidents/{id}/events` | 脱敏状态机时间线 |
| `GET /api/v1/outbox?limit=100` | 最近的脱敏交付记录，最多 500 条。创建时间无法从事件记录恢复时，`created_at` 为 `null` |
| `POST /api/v1/incidents/{id}/ack` | 确认故障，提交 `{"actor":"operator"}` |
| `POST /api/v1/incidents/{id}/takeover` | 接管故障，提交 `{"actor":"operator"}` |
| `POST /api/v1/incidents/{id}/dismiss` | 提交 `{"actor":"operator"}` 关闭故障。未能验证恢复时返回 HTTP 409 |
| `POST /api/v1/probe` | 运行只读 R0 探针，请求体为 `{}` 或留空，结果不写入故障记录 |

直接调用 POST API 时，请使用 `X-Aegis-Console: 1`、`X-Aegis-Token` 或 `Authorization` 请求头，并以 `application/json` 发送 JSON。配置了 Token 的 Hub 要求 `X-Aegis-Token: <token>` 或 `Authorization: Bearer <token>`。表单和纯文本内容类型返回 HTTP 403。

### 原生告警 Webhook

两个遥测容器直接发送原生 JSON 到 Hub。首次告警按通知预算发送飞书卡片。使用测试监控触发一次 DOWN 或阈值告警，用 `sudo -u aegisfleet aegisfleet incident list --config /etc/aegisfleet/config.yaml` 查验 Incident，并确认飞书收到卡片。

- **Uptime Kuma 1.x** 在业务监控中添加 `Webhook` 通知。`Post URL` 填 `http://<hub-tailscale-ip>:8787/webhooks/kuma`，`Request Body` 选 `Preset - application/json`，保留 `heartbeat`、`monitor` 和 `msg`。启用 `Additional Headers` 并填 `{"Authorization":"Bearer <AEGIS_WEBHOOK_TOKEN>"}`。监控名称用便于关联的标识，如 `example-app`。[Kuma 1.23 Webhook 配置](https://github.com/louislam/uptime-kuma/blob/1.23.17/src/components/notifications/Webhook.vue)
- **Beszel** 由 Hub 管理员在 `Settings → Notifications` 添加下方的 Generic Webhook URL，并在系统列表启用告警。系统名称使用 `hosts[].name` 中对应的主机名，便于关联只读探针。`template=json` 会发送原生 `title` 和 `message`。用 `AEGIS_WEBHOOK_TOKEN` 的 URL 编码值替换占位符，Shoutrrr 会将其作为 `X-Aegis-Token` 请求头发送。[Beszel Generic Webhook 配置](https://www.beszel.dev/guide/notifications/generic)

```text
generic://<hub-tailscale-ip>:8787/webhooks/beszel?template=json&disabletls=yes&@X-Aegis-Token=<urlencoded-AEGIS_WEBHOOK_TOKEN>
```

## 6. 故障域外看守

### 6.1 Healthchecks.io（主信号）

在 Healthchecks.io 新建 check，周期设为 60 秒，宽限设为 180 秒。最后一次心跳超过周期与宽限之和后告警。把 ping URL 写入 Hub 的 `AEGIS_SNITCH_URL`。告警通道配在 Healthchecks.io 一侧（飞书或其他不托管在 Hub 上的 webhook）。Snitch 只通知人，不回滚、不接管写操作、不开第二份 Incident 库。[Healthchecks.io 周期与宽限配置](https://healthchecks.io/docs/configuring_checks/)

Hub 每次发送 Snitch 心跳前检查 SQLite 可读写、Cedar 策略已加载，并确认最近一次轮询已在 `2 × poll_interval_sec` 内完成。首次轮询完成后才开始报活。示例配置的 `watchdog.interval_sec` 为 60。

### 6.2 第二台机器（peer-node）上的互盯脚本（第二信号）

把 `deploy/watchdog-peer.sh` 装到第二台机器，不要装回 Hub：

```bash
sudo install -m 0755 watchdog-peer.sh /usr/local/bin/watchdog-peer.sh
sudo install -d -o root -g root -m 0755 /etc/aegisfleet
```

`/etc/aegisfleet/watchdog.env`（模式 `0600`）内容：

```bash
AEGIS_HUB_HEALTH_URL='http://<hub-tailscale-ip>:8787/healthz'
AEGIS_FEISHU_WEBHOOK=''
AEGIS_WATCHDOG_STATE_DIR=/var/lib/aegisfleet-watchdog
```

```bash
sudo install -d -o root -g root -m 0700 /var/lib/aegisfleet-watchdog
```

root 的 crontab（每分钟一次）：

```cron
* * * * * set -a; . /etc/aegisfleet/watchdog.env; set +a; /usr/local/bin/watchdog-peer.sh
```

或 systemd timer：`OnCalendar=*-*-* *:*:00`，`Persistent=true`，服务 `Type=oneshot`，`EnvironmentFile=/etc/aegisfleet/watchdog.env`，`ExecStart=/usr/local/bin/watchdog-peer.sh`。

脚本同时探测 `/healthz` 与 `/readyz`。连续 2 次失败发一条飞书告警，之后不重复刷屏；恢复后发一条恢复通知。状态在 `peer.state`。脚本退出码：探测失败为 1，配置错误为 2。

## 7. 在线冷备

`serve` 持有 `<db_path>.lock` 的排他锁，禁止第二台 Hub 打开同一库。备份由运行中的控制面做在线快照，不要在进程活着时直接 `cp` `*.db` / `*.db-wal` / `*.db-shm`。

每小时（Hub 上，用户 `aegisfleet`）：

```bash
/usr/local/bin/aegisfleet backup \
  --config /etc/aegisfleet/config.yaml \
  --out /var/lib/aegisfleet/backups/aegisfleet.db
```

`--out` 指向备份文件。快照写完后复制到第二台机器，例如：

```bash
scp /var/lib/aegisfleet/backups/aegisfleet.db \
  <ssh-user>@<peer-tailscale-ip>:/var/backups/aegisfleet/aegisfleet.db
```

冷备机拿到文件后不要启动第二个 `serve`。接管前必须先吊销或轮换旧 Hub 的 Tailscale tag / SSH key，或等待超过租约时长加时钟偏差。只拷走 SQLite 文件不够。

## 8. 验收

- `systemctl is-active aegisfleet` 为 `active`
- `curl` Hub 的 `/healthz` 与 `/readyz` 均为 `status=ok`
- 在受信任的 tailnet 客户端打开控制台，确认就绪状态、资源清单和交付记录能加载。用 Operator Token 执行一次只读 R0 探针并查看结果
- `docker compose ps` 中 `beszel-hub`、`uptime-kuma` 为 healthy
- 停掉 Hub 上的 `aegisfleet` 后：Snitch 告警，`peer-node` 在约 2 分钟内发一条飞书且不连发；Beszel Agent 继续采集且不重启业务
- 恢复进程后，互盯脚本发一条恢复通知
- `aegisfleet backup` 生成的文件能离开 Hub 磁盘，且 Hub 进程未被第二写入者替换
