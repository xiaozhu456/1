# 05. Linux 4C8G 部署、可观测性、灾备与安全加固（Step 5）

> **前置依赖**：[00_context.md](./00_context.md) ~ [04_api_cli_and_integration.md](./04_api_cli_and_integration.md)（均已锁定 v1.0）
>
> **目标平台**：单台 Linux（Ubuntu 22.04/24.04 LTS 或 Debian 12），**4 vCPU / 8 GB RAM / 80 GB+ NVMe**。
>
> **状态**：已锁定（v1.0，2026-12-21）

---

## 1. Linux 宿主机基线与目录权限

### 1.1 系统参数与 Swap 保险丝

```bash
# 建议配置 2 GiB Swap，避免瞬时峰值直接触发 OOM Killer 杀死 PostgreSQL
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab

# 内核参数（写入 /etc/sysctl.d/99-asset-graph.conf 后执行 sysctl --system）
cat <<'EOF' | sudo tee /etc/sysctl.d/99-asset-graph.conf
vm.overcommit_memory = 1
vm.swappiness = 10
net.core.somaxconn = 1024
fs.file-max = 262144
EOF
sudo sysctl --system
```

### 1.2 Docker 日志轮转（防打爆 80 GB 磁盘）

写入 `/etc/docker/daemon.json`（修改后执行 `sudo systemctl reload docker`）：

```json
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "20m",
    "max-file": "3"
  }
}
```

### 1.3 运行用户与持久化目录

```bash
sudo useradd -r -m -d /opt/asset-graph -s /usr/sbin/nologin assetgraph
sudo mkdir -p /opt/asset-graph /var/lib/asset-graph/{postgres,redis,raw,exports,backups,rules}
# 固定 UID/GID 10001 与容器内非 root 运行用户对齐
sudo chown -R 10001:10001 /var/lib/asset-graph/{raw,exports,backups,rules}
sudo chmod 750 /var/lib/asset-graph /var/lib/asset-graph/{raw,exports,backups}
```

### 1.4 推荐访问方式（不裸露公网）

- 默认仅绑定 `127.0.0.1:8080`，日常通过以下任一方式访问：
  - SSH 端口转发：`ssh -N -L 8080:127.0.0.1:8080 user@your-linux-host`
  - **Tailscale / WireGuard** 组网后只监听内网隧道 IP（推荐持续使用）
- 若必须公网访问：仅开放 `443/tcp`，由 Caddy 自动申请 TLS 证书并保留强登录限速 + Fail2ban。

---

## 2. 生产级 `docker-compose.yml`（4C8G 调优 + 网络隔离）

> 说明：`postgres` 与 `redis` 仅位于 **`backend_internal`（`internal: true`）**，彻底阻断出网和宿主端口暴露；所有内存上限之和约 `4.7 GiB`，严格对齐 `ADR-010`。

```yaml
services:
  postgres:
    image: postgres:16.4-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: asset_graph
      POSTGRES_USER: asset_graph
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?required}
    command:
      - postgres
      - -c
      - shared_buffers=512MB
      - -c
      - effective_cache_size=1536MB
      - -c
      - work_mem=8MB
      - -c
      - maintenance_work_mem=128MB
      - -c
      - max_connections=50
      - -c
      - wal_buffers=16MB
      - -c
      - random_page_cost=1.1
      - -c
      - log_min_duration_statement=500
    volumes:
      - /var/lib/asset-graph/postgres:/var/lib/postgresql/data
    networks: [backend_internal]
    mem_limit: 1536m
    cpus: "1.0"
    shm_size: 256m
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U asset_graph -d asset_graph"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis:
    image: redis:7.2-alpine
    restart: unless-stopped
    command:
      - redis-server
      - --requirepass
      - ${REDIS_PASSWORD:?required}
      - --maxmemory
      - 256mb
      - --maxmemory-policy
      - noeviction
      - --appendonly
      - "yes"
      - --appendfsync
      - everysec
    volumes:
      - /var/lib/asset-graph/redis:/data
    networks: [backend_internal]
    mem_limit: 384m
    cpus: "0.25"
    healthcheck:
      test: ["CMD-SHELL", "REDISCLI_AUTH=\"$$REDIS_PASSWORD\" redis-cli ping | grep -q PONG"]
      interval: 10s
      timeout: 3s
      retries: 5
    environment:
      REDIS_PASSWORD: ${REDIS_PASSWORD:?required}

  api:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    user: "10001:10001"
    env_file: .env
    command: ["uvicorn", "asset_graph.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--proxy-headers"]
    volumes:
      - /var/lib/asset-graph/raw:/data/raw
      - /var/lib/asset-graph/exports:/data/exports
      - /var/lib/asset-graph/rules:/data/rules
    networks: [backend_internal, app_egress]
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    read_only: true
    tmpfs: ["/tmp:size=128m,noexec,nosuid"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m
    cpus: "0.5"
    healthcheck:
      test: ["CMD", "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/system/health?check=ready', timeout=3)"]
      interval: 15s
      timeout: 5s
      retries: 3

  worker-io:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    user: "10001:10001"
    env_file: .env
    command: ["celery", "-A", "asset_graph.worker:celery_app", "worker", "-Q", "io_probe,passive_api", "-P", "threads", "-c", "16", "--loglevel=info", "--without-gossip", "--without-mingle"]
    volumes:
      - /var/lib/asset-graph/raw:/data/raw
      - /var/lib/asset-graph/rules:/data/rules:ro
    networks: [backend_internal, app_egress]
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    read_only: true
    tmpfs: ["/tmp:size=256m,noexec,nosuid"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 1024m
    cpus: "1.0"
    stop_grace_period: 30s

  worker-cpu:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    user: "10001:10001"
    env_file: .env
    command: ["celery", "-A", "asset_graph.worker:celery_app", "worker", "-Q", "cpu_parse,notify", "-c", "2", "--max-tasks-per-child=200", "--loglevel=info", "--without-gossip", "--without-mingle"]
    volumes:
      - /var/lib/asset-graph/raw:/data/raw
      - /var/lib/asset-graph/exports:/data/exports
      - /var/lib/asset-graph/rules:/data/rules:ro
    networks: [backend_internal, app_egress]
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    read_only: true
    tmpfs: ["/tmp:size=256m,noexec,nosuid"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 1024m
    cpus: "1.0"
    stop_grace_period: 45s

  beat:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    user: "10001:10001"
    env_file: .env
    command: ["celery", "-A", "asset_graph.worker:celery_app", "beat", "--schedule=/tmp/celerybeat-schedule", "--loglevel=info"]
    networks: [backend_internal]
    depends_on:
      redis: { condition: service_healthy }
    read_only: true
    tmpfs: ["/tmp:size=32m,noexec,nosuid"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 192m
    cpus: "0.1"

  caddy:
    image: caddy:2.8-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
    volumes:
      - ./deploy/Caddyfile:/etc/caddy/Caddyfile:ro
      - ./deploy/frontend-dist:/srv:ro
      - caddy_data:/data
    networks: [app_egress]
    depends_on:
      api: { condition: service_healthy }
    cap_drop: ["ALL"]
    cap_add: ["NET_BIND_SERVICE"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    cpus: "0.2"

networks:
  backend_internal:
    internal: true
  app_egress: {}

volumes:
  caddy_data: {}
```

### 2.1 Redis 逻辑库分工（重要避坑）

由于 Redis 开启了 `noeviction`（确保 Celery 任务不被默默丢弃），**所有非 broker 键必须设显式 TTL 并定期检查内存水位**：
- `db 0`：Celery broker / result（仅短 TTL 结果或 `ignore_result=True`）
- `db 1`：Session Cookie、Kill Switch、限流计数、幂等 `Idempotency-Key`（全带 TTL）
- `db 2`：第三方被动 API 响应缓存（CT / PDNS / 测绘 API，按源 `cache_ttl_sec` 过期）

### 2.2 `deploy/Caddyfile`

```caddyfile
:80 {
    encode zstd gzip

    header {
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "no-referrer"
        Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
        -Server
    }

    request_body {
        max_size 50MB
    }

    handle /api/v1/runs/*/events {
        reverse_proxy api:8000 {
            flush_interval -1   # 关键：关闭缓冲保证 SSE 实时推送
        }
    }

    handle /api/* {
        reverse_proxy api:8000
    }

    handle {
        root * /srv
        try_files {path} /index.html
        file_server
    }
}
```

### 2.3 `.env.example`（权限必须 `chmod 600`）

```bash
APP_VERSION=0.1.0
TZ=UTC

# 使用以下命令生成强随机值，切勿使用占位符上线：
#   openssl rand -hex 24
#   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
POSTGRES_PASSWORD=CHANGE_ME
REDIS_PASSWORD=CHANGE_ME
DATABASE_URL=postgresql+psycopg://asset_graph:${POSTGRES_PASSWORD}@postgres:5432/asset_graph
REDIS_BROKER_URL=redis://:${REDIS_PASSWORD}@redis:6379/0
REDIS_CACHE_URL=redis://:${REDIS_PASSWORD}@redis:6379/1
REDIS_PASSIVE_CACHE_URL=redis://:${REDIS_PASSWORD}@redis:6379/2
SESSION_SECRET=CHANGE_ME
FERNET_MASTER_KEY=CHANGE_ME_OFFLINE_BACKUP_REQUIRED

# 初始管理员仅在首启引导脚本读取，创建后建议移除
BOOTSTRAP_ADMIN_PASSWORD=CHANGE_ME_AND_REMOVE
RAW_DATA_DIR=/data/raw
EXPORTS_DIR=/data/exports
RULES_FILE=/data/rules/signatures.yaml
GLOBAL_MAX_QPS=20
COOKIE_SECURE=false   # 若通过 HTTPS 暴露则改 true
```

---

## 3. 可观测性与排障 Runbook（轻量化，不压垮 4C8G）

默认**不部署 Prometheus + Grafana 全家桶**（可省约 1 GB RAM）；后端暴露受鉴权保护的结构化状态接口 `/api/v1/system/status`（可选 `/metrics` 供未来外接），并由 Web 顶栏徽标 + Webhook 日报提供告警。

### 3.1 结构化 JSON 日志字段

每条日志单行 JSON 输出至 stdout，强制经过凭据脱敏过滤器：

`ts`, `level`, `service`, `request_id`, `run_id`, `project`, `queue`, `node_key`, `error_kind`, `duration_ms`, `msg`

### 3.2 关键健康指标与告警阈值

| 指标 | 警示阈值（Warning） | 危险阈值（Critical / 动作） |
|---|---:|---|
| 宿主机可用磁盘（`/var/lib/asset-graph`） | `> 75%` | `> 85%`（立即触发 `gc-raw` 并暂停低优任务） |
| PostgreSQL 连接数 | `> 35 / 50` | `> 45 / 50`（查长查询/连接泄漏） |
| Redis 内存占用 | `> 180 MiB / 256 MiB` | `> 220 MiB`（清 `db 2` 过期缓存，保 broker 不拒绝写入） |
| 任一 Worker 容器内存 | `> 75%` | `> 80%`（Beat 自动背压暂停派发低优增量复查） |
| 队列积压深度 | `> 1,000` | `> 2,500` 且 30 分钟不下降 |
| 外部 API 当日配额 | `>= 80%` | `100%`（自动跳过该源，不影响主动探测） |
| 项目授权到期（`expires_at`） | `<= 3 天` | 已到期（自动 `blocked_scope` 停止调度） |

### 3.3 常见故障速查表

| 现象 | 排查命令 / 原因 | 处置 |
|---|---|---|
| 任务卡在 `running` 不推进 | `docker compose logs --tail=100 worker-cpu` | 常见为单 JS 解析卡死或 OOM 重启；确认 `soft_time_limit`，重启 `worker-cpu` 后调 `/runs/{id}/resume` |
| Redis 报 `OOM command not allowed` | `docker compose exec redis redis-cli -n 2 DBSIZE` | 检查 `db 2` 是否写入无 TTL 键；清理缓存 DB 后确认 broker 恢复 |
| SSE 进度不实时、结束才一次性弹出 | 检查 Caddyfile 是否漏 `flush_interval -1` | 补齐后 `docker compose restart caddy` |
| `postgres` 频繁重连或慢查询 | 查 `pg_stat_activity` 与 `500ms` 慢日志 | 确认缺失索引或大批量未走游标分页；检查是否误拉取全表 `observations` |
| 自签名站点拿不到 SAN | 确认镜像内已安装 `cryptography`（或 `openssl`） | 验证 `verify_tls=false` 分支走 `getpeercert(binary_form=True)` |
| 容器频繁退出（Exit Code `137`） | `docker inspect <cid> --format '{{.State.OOMKilled}}'` | 确认 OOMKilled；下调并发或排查超大解压载荷绕过截断 |

---

## 4. 备份、升级与灾备演练

### 4.1 每日自动备份脚本（`/opt/asset-graph/deploy/backup.sh`）

```bash
#!/usr/bin/env bash
set -euo pipefail
umask 077

BACKUP_DIR="/var/lib/asset-graph/backups"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${BACKUP_DIR}/pg_${TS}.dump.zst"

# 1. PostgreSQL 逻辑备份 + zstd 压缩
cd /opt/asset-graph
docker compose exec -T postgres pg_dump -U asset_graph -d asset_graph -Fc \
  | zstd -T2 -3 > "${OUT}.tmp"
test -s "${OUT}.tmp"
mv "${OUT}.tmp" "${OUT}"

# 2. 清理超过 14 天的本地数据库备份
find "${BACKUP_DIR}" -name "pg_*.dump.zst" -mtime +14 -delete
```

- **离线必备份项**：`.env`（特别是 **`FERNET_MASTER_KEY`**！丢失后数据库中加密的第三方 API Key 将无法解密，只能重填）必须单独加密存到密码管理器或离线介质，**切勿和数据库备份放同一目录**。
- **`raw/` 处理策略**：默认热存 30 天可重采，不做全量重备份；仅定期增量备份 `pinned = TRUE` 的证据或 `exports/`。

### 4.2 安全升级流程

1. 触发 `backup.sh` 并记录当前 `APP_VERSION`；
2. 开启临时 `global_pause`（或等当前运行批次收敛）；
3. 拉取新镜像 tag（**固定版本，禁用 `:latest`**）；
4. 执行数据库迁移：`docker compose run --rm api alembic upgrade head`；
5. `docker compose up -d --remove-orphans`；
6. 校验 `/api/v1/system/health?check=ready` 与 `assetctl status --json`；
7. 恢复 `global_pause` 并观察 10 分钟日志无异常。

### 4.3 回滚与恢复演练

- **仅应用层回滚**：改回 `.env` 中旧 `APP_VERSION` → `docker compose up -d`。
- **含 DB 恢复**：先停 `api`/`worker-*`/`beat`，用 `zstd -d -c pg_<ts>.dump.zst | docker compose exec -T postgres pg_restore -U asset_graph -d asset_graph --clean --if-exists` 恢复后再启服务。
- **演练纪律**：每月至少 1 次将最新备份恢复到一个临时容器库，校验 `projects`/`nodes`/`edges` 行数与查询正常。

---

## 5. 系统自身安全加固清单

- [ ] **双保险防访问云元数据**：除应用层 `ScopeGuard` 永禁 `169.254.169.254` 外，若跑在云 VPS 上，建议在宿主机 `DOCKER-USER` 链阻止容器网段访问 `169.254.169.254/32`（`iptables -I DOCKER-USER -d 169.254.169.254/32 -j DROP`）。
- [ ] **最小权限容器**：非 root `10001:10001`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、`/tmp` 挂载 `noexec,nosuid`。
- [ ] **网络最小暴露**：`postgres` / `redis` 在 `internal: true` 网络且无 `ports`；`caddy` 默认仅绑定 `127.0.0.1:8080`。
- [ ] **密钥卫生**：`.env` 权限 `600` 且已进 `.gitignore`；首启完成后移除 `BOOTSTRAP_ADMIN_PASSWORD`；每 90 天轮换外部 API Token。
- [ ] **依赖与镜像维护**：固定镜像小版本 tag；每月执行一次镜像更新与漏洞检查（如 Trivy 或 `pip-audit`）。
- [ ] **不可信输出隔离**：Web 禁 `v-html`、CSV 防公式注入、`raw/` 下载强制 `attachment + nosniff + CSP: sandbox`、可选 LLM 插件强制隔离数据边界。

---

## 6. Step 5 确认记录（已拍板）

- [x] `backend_internal`（禁出网）+ `app_egress` 双网桥隔离，默认 `127.0.0.1:8080` + SSH 隧道/Tailscale 访问
- [x] 省去 Prometheus/Grafana，使用 `/api/v1/system/status` + 结构化 JSON 日志 + 顶栏水位/Webhook 日报
- [x] 每日 `pg_dump | zstd` 留 14 天 + `.env`/`FERNET_MASTER_KEY` 单独离线保管，`raw/` 靠重采不重备份
