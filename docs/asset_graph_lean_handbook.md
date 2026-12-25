# `asset_graph` 开发手册（v2.0-lean · Linux 4C8G 实战版）

> **版本**：v2.0-lean（2026-12-21）
>
> **定位**：单台 Linux（4C8G / 80G+ NVMe）上跑起来的个人 SRC / 众测资产展开与持续巡检工作台。**剥离重型治理/审计/多角色/容器极简权限加固**，把全部工程细节集中在**文章最核心的 14 项资产发现、降噪、反推与关联能力**上。
>
> **参考档案**：完整治理与加固版本保留在 [asset_graph_production_handbook.md](./asset_graph_production_handbook.md)，需要时按需取回。
>
> **保留的最小运行约束（防爬虫跑飞与防炸自己）**：
> - 每个项目保留 `allowed_hosts` / `denied_hosts`（避免顺着 JS / 证书 SAN / 302 递归爬到全网和第三方 CDN）；
> - 保留 `max_qps`、禁自动重定向、单响应解压字节上限（防 Gzip 炸弹与无限跳转）；
> - 默认阻断 `169.254.169.254`（本地靶场通过 `allow_private_ips: true` 正常测试）；
> - 管理端默认仅绑 `127.0.0.1:8080` + 单管理员登录（SSH 隧道 / Tailscale 访问）。

---

## 目录

1. [架构与技术栈](#1-架构与技术栈)
2. [数据模型（PostgreSQL 16 · 13 张表 + 跨项目重叠视图）](#2-数据模型postgresql-16--13-张表--跨项目重叠视图)
3. [14 项核心能力工程规格（可直接照着实现）](#3-14-项核心能力工程规格可直接照着实现)
   - [3.1 种子不是资产，要展开成网](#31-种子不是资产要展开成网)
   - [3.2 降噪：403 / 404 归属](#32-降噪403--404-归属)
   - [3.3 存活不是布尔值](#33-存活不是布尔值)
   - [3.4 指纹去重聚类](#34-指纹去重聚类)
   - [3.5 二级业务目录靠读 JS / 文档 / 路由](#35-二级业务目录靠读-js--文档--路由)
   - [3.6 从前端反推后端](#36-从前端反推后端)
   - [3.7 影子资产：证书 SAN / JS 残留 / 被动 DNS](#37-影子资产证书-san--js-残留--被动-dns)
   - [3.8 边缘资产 / 冷门端口 / 管控台](#38-边缘资产--冷门端口--管控台)
   - [3.9 废弃 / 测试 / 老系统](#39-废弃--测试--老系统)
   - [3.10 反代后面的真实应用](#310-反代后面的真实应用)
   - [3.11 中间件 / 二开 / 供应链](#311-中间件--二开--供应链)
   - [3.12 子系统 / 微应用](#312-子系统--微应用)
   - [3.13 C 端与 B 端串联](#313-c-端与-b-端串联)
   - [3.14 多项目 / 每日巡检 / 变化告警](#314-多项目--每日巡检--变化告警)
4. [统一优先级打分公式](#4-统一优先级打分公式)
5. [规则配置包（分类 / 管控台 / 标准错误形状）](#5-规则配置包分类--管控台--标准错误形状)
6. [REST API、CLI 与 Web 6 视图](#6-rest-apicli-与-web-6-视图)
7. [Linux 4C8G 部署模板（Docker Compose + Caddyfile）](#7-linux-4c8g-部署模板docker-compose--caddyfile)
8. [实现顺序与阶段验收](#8-实现顺序与阶段验收)

---

## 1. 架构与技术栈

- **参考栈**：Python 3.12 + **FastAPI** + SQLAlchemy 2.0 + Alembic + **Celery / Beat + Redis 7 (`noeviction`)** + **PostgreSQL 16** + **Vue 3 (TypeScript + Vite + Element Plus + Cytoscape.js)** + **Caddy 2.8**。
- **原文存储**：本地 `data/raw/<h0:2>/<h2:4>/<sha256>.zst`（内容寻址 `sha256` 去重，`zstd` 压缩，热存 30 天）。
- **四队列隔离**（适配 4C8G，避免慢 API 或大 JS 堵死主探测）：
  - `io_probe`（DNS / TCP Banner / TLS SAN / HTTP / 基线探针，threads `-c 16`）
  - `passive_api`（CT 日志 / 被动 DNS / 测绘 API，独立低并发与配额控制）
  - `cpu_parse`（HTML/JS/Router/SourceMap/OpenAPI 解析、聚类、关联、Diff，prefork `-c 2`）
  - `notify`（Webhook 即时推送 / 每日 Digest / 导出）
- **插件输入**：`file_import`（域名/URL/`httpx.jsonl`/`naabu`/`nmap`/HAR/`client_import`/`wayback_import`）、`ct_crtsh` / `ct_certspotter`、`pdns_generic`、`mapping_fofa` / `mapping_hunter` / `mapping_quake` / `mapping_shodan`；与 `loop_pentest` 保持松耦合（仅保留 `loop_samples` JSON 导出）。

```mermaid
flowchart TD
    S["Seeds: FileImport / PortScan JSONL / CT / PDNS / Mapping API / Client & Archive"] --> D["DNS + 泛解析基线 + 历史 DNS 源站候选"]
    D --> T["TCP Banner (tcp_only) + TLS 证书/SAN/主体"]
    T --> H["HTTP 根路径 + 禁自动重定向 + 3 条随机路径 + 随机 Host 基线"]
    H --> C["存活细分 + 403/404 归属 + 反代画像 + 管控台/二开识别"]
    C --> F["5 维加权指纹聚类 (黑名单防误合并 + 人工拆合)"]
    F --> E["二级目录4通道 + 前端反推 + 微前端/SSO + C↔B 线索 + JS 快照Diff"]
    E -->|"新线索按触发矩阵回流 (受 allowed_hosts + depth 约束)"| D
    E --> R["星型关联 + env_pair + origin_candidate + custom_sig_group + c_b_hint + pivot_queries"]
    R --> N["变更分级 (instant / daily_digest) + 人工 Triage 工作流"]
```

---

## 2. 数据模型（PostgreSQL 16 · 13 张表 + 跨项目重叠视图）

### 2.1 规范化键（`canonical_key`）

| `kind` | 规范化规则 |
|---|---|
| `domain` | 小写、去尾点、IDNA Punycode ASCII、去 `*.` 前缀 |
| `ip` | 标准压缩 IPv4 / IPv6 |
| `service` | `scheme://host:port`（`http:80`/`https:443` 省略；非 HTTP 边缘/UDP 写 `tcp://ip:port` 或 `udp://ip:port`） |
| `cert` | DER 证书 `sha256` 小写 64 位 hex |
| `endpoint` | `<service> <METHOD_OR_ANY> <path_template>?<sorted_param_names>`（数字/UUID/长 Hex 折叠 `{id}`，**丢值留名**） |
| `js_asset` | 归一化 URL（去除 `?t=`/`?_=` 等时间戳参数） |
| `clue` | `<clue_type>:<lowercase_value>` |

### 2.2 PostgreSQL 16 DDL

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 1. 数据源与通知配置
CREATE TABLE source_configs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plugin_key       TEXT NOT NULL UNIQUE, -- file_import | portscan_import | client_import | wayback_import | ct_crtsh | ct_certspotter | pdns_generic | mapping_fofa | mapping_hunter | mapping_quake | mapping_shodan | webhook_generic
    display_name     TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    credentials_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    config_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    daily_quota      INTEGER NOT NULL DEFAULT 100,
    used_today       INTEGER NOT NULL DEFAULT 0,
    quota_reset_date DATE NOT NULL DEFAULT CURRENT_DATE,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. 项目与目标范围
CREATE TABLE projects (
    id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                     TEXT NOT NULL UNIQUE,
    description              TEXT NOT NULL DEFAULT '',
    allowed_hosts            TEXT[] NOT NULL DEFAULT '{}',
    allowed_cidrs            TEXT[] NOT NULL DEFAULT '{}',
    denied_hosts             TEXT[] NOT NULL DEFAULT '{}',
    allowed_ports            INTEGER[] NOT NULL DEFAULT '{80,443,8080,8443,3000,5000,5601,6060,8001,8070,8081,8161,8500,8719,8761,8848,9000,9001,9090,9100,9180,9200,9848,15672}',
    allow_private_ips        BOOLEAN NOT NULL DEFAULT FALSE,
    verify_tls               BOOLEAN NOT NULL DEFAULT TRUE,
    schedule_cron            TEXT,                      -- 如 '0 2 * * *'；NULL=仅手动
    quiet_hours_utc          TEXT,                      -- 如 '16:00-23:00'（仅延迟非 critical 摘要）
    max_qps                  INTEGER NOT NULL DEFAULT 5,
    max_requests_per_service INTEGER NOT NULL DEFAULT 30,
    max_daily_requests       INTEGER NOT NULL DEFAULT 8000,
    max_depth                SMALLINT NOT NULL DEFAULT 2,
    raw_retention_days       INTEGER NOT NULL DEFAULT 30,
    policy_json              JSONB NOT NULL DEFAULT '{}'::jsonb, -- max_js_files, enable_inferred_hints, check_version_coexistence
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. 原始证据去重表（data/raw/<h0:2>/<h2:4>/<sha256>.zst）
CREATE TABLE raw_blobs (
    sha256        CHAR(64) PRIMARY KEY,
    storage_path  TEXT NOT NULL,
    content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
    size_raw      INTEGER NOT NULL,
    size_zst      INTEGER NOT NULL,
    pinned        BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL
);

-- 4. 默认指纹黑名单（防 Nginx/CDN 默认页误合并）
CREATE TABLE fingerprint_blacklist (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  UUID REFERENCES projects(id) ON DELETE CASCADE,
    sig_type    TEXT NOT NULL CHECK (sig_type IN ('favicon_mmh3','favicon_sha256','skeleton_hash','error_page_hash','error_shape','header_sig')),
    sig_value   TEXT NOT NULL,
    label       TEXT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (project_id, sig_type, sig_value)
);

-- 5. 指纹聚类簇（支持合并原因解释与人工拆/合锁定）
CREATE TABLE clusters (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id              UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    sig_type                TEXT NOT NULL,
    sig_value               TEXT NOT NULL,
    is_generic_default      BOOLEAN NOT NULL DEFAULT FALSE,
    manual_locked           BOOLEAN NOT NULL DEFAULT FALSE, -- TRUE 时自动聚类不覆盖人工拆/合结果
    match_reasons           JSONB NOT NULL DEFAULT '[]'::jsonb, -- 如 ["favicon_mmh3","static_assets_jaccard=0.86"]
    representative_node_id  UUID,
    member_count            INTEGER NOT NULL DEFAULT 0,
    summary_json            JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, sig_type, sig_value)
);

-- 6. 资产节点（覆盖展开血缘、分类、端侧、鉴权、影子、人工研判）
CREATE TABLE nodes (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id           UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind                 TEXT NOT NULL CHECK (kind IN ('domain','ip','service','cert','endpoint','js_asset','clue')),
    canonical_key        TEXT NOT NULL,
    display_label        TEXT NOT NULL DEFAULT '',
    protocol             TEXT NOT NULL DEFAULT 'http' CHECK (protocol IN ('http','https','tcp','udp','na')),
    in_scope             BOOLEAN NOT NULL DEFAULT FALSE,
    lifecycle            TEXT NOT NULL DEFAULT 'new' CHECK (lifecycle IN ('new','active','stale','gone','suppressed')),
    triage_status        TEXT NOT NULL DEFAULT 'untriaged' CHECK (triage_status IN ('untriaged','watching','investigating','reported','ignored')),
    liveness_tier        TEXT NOT NULL DEFAULT 'unknown' CHECK (liveness_tier IN ('unknown','unreachable','tcp_only','http_err_or_blank','auth_gated','biz_alive')),
    baseline_mode        TEXT NOT NULL DEFAULT 'unknown' CHECK (baseline_mode IN ('unknown','clean_404','uniform_403','hard_lock_all','soft_404','dynamic_404','probe_error')),
    status_class         TEXT NOT NULL DEFAULT 'unknown' CHECK (status_class IN ('unknown','ok_biz','spa_shell','soft_404','bare_server_404','framework_404','gateway_404','cdn_waf_404','hard_block_403','app_auth_403','proxy_rule_403','redirect','server_error','non_http')),
    scan_decision        TEXT NOT NULL DEFAULT 'pending' CHECK (scan_decision IN ('pending','expand_js','probe_paths_safe','flag_middleware','flag_framework','flag_gateway','flag_auth_surface','flag_console','skip_path_enum','observe_only')),
    asset_category       TEXT NOT NULL DEFAULT 'unknown' CHECK (asset_category IN ('unknown','business_web','api_gateway','ops_console','monitoring_apm','registry_config','mq_console','cicd','debug_metrics','db_ui','unknown_edge')),
    side_tag             TEXT NOT NULL DEFAULT 'unknown' CHECK (side_tag IN ('unknown','c_side','b_side','shared_api','ops_infra')),
    auth_scheme          TEXT NOT NULL DEFAULT 'unknown' CHECK (auth_scheme IN ('unknown','sso_redirect','jwt_bearer','session_cookie','basic_auth','no_obvious_auth')),
    is_shadow_candidate  BOOLEAN NOT NULL DEFAULT FALSE,
    legacy_score         SMALLINT NOT NULL DEFAULT 0,
    confidence           SMALLINT NOT NULL DEFAULT 100 CHECK (confidence BETWEEN 0 AND 100), -- 实测=80~100, 语义推导=20~40
    is_inferred          BOOLEAN NOT NULL DEFAULT FALSE,
    discovered_from_id   UUID,                             -- 父种子/触发节点，用于追踪种子展开倍数
    expansion_depth      SMALLINT NOT NULL DEFAULT 0,
    cluster_id           UUID REFERENCES clusters(id) ON DELETE SET NULL,
    is_representative    BOOLEAN NOT NULL DEFAULT FALSE,
    priority_score       INTEGER NOT NULL DEFAULT 0,
    priority_reasons     JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags                 TEXT[] NOT NULL DEFAULT '{}',
    starred              BOOLEAN NOT NULL DEFAULT FALSE,
    user_note            TEXT NOT NULL DEFAULT '',
    consecutive_failures SMALLINT NOT NULL DEFAULT 0,
    source_set           TEXT[] NOT NULL DEFAULT '{}',
    props                JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_probed_at       TIMESTAMPTZ,
    next_probe_at        TIMESTAMPTZ,
    UNIQUE (project_id, kind, canonical_key)
);

ALTER TABLE clusters
    ADD CONSTRAINT fk_clusters_rep_node
    FOREIGN KEY (representative_node_id) REFERENCES nodes(id) ON DELETE SET NULL;
ALTER TABLE nodes
    ADD CONSTRAINT fk_nodes_discovered_from
    FOREIGN KEY (discovered_from_id) REFERENCES nodes(id) ON DELETE SET NULL;

CREATE INDEX idx_nodes_project_filter ON nodes(project_id, kind, in_scope, lifecycle, triage_status, priority_score DESC);
CREATE INDEX idx_nodes_category ON nodes(project_id, asset_category, side_tag) WHERE kind = 'service';
CREATE INDEX idx_nodes_shadow ON nodes(project_id, is_shadow_candidate) WHERE is_shadow_candidate = TRUE;
CREATE INDEX idx_nodes_key_trgm ON nodes USING gin (canonical_key gin_trgm_ops);
CREATE INDEX idx_nodes_props_gin ON nodes USING gin (props jsonb_path_ops);

-- 7. 关系边（补齐源站候选、同主体证书、SSO、服务边界、语义推导）
CREATE TABLE edges (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    src_id        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    dst_id        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rel           TEXT NOT NULL CHECK (rel IN (
        'resolves_to','resolves_to_hist','cname_to','serves','redirects_to',
        'presents_cert','cert_mentions','cert_owner_match','loads_js','references',
        'exposes_endpoint','same_fingerprint','env_pair','origin_candidate',
        'custom_sig_group','service_boundary','sso_linked','c_b_hint',
        'inferred_pair','discovered_by_clue'
    )),
    source        TEXT NOT NULL,
    confidence    SMALLINT NOT NULL DEFAULT 80 CHECK (confidence BETWEEN 0 AND 100),
    evidence_ref  TEXT NOT NULL,
    meta          JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, src_id, dst_id, rel, source)
);
CREATE INDEX idx_edges_src ON edges(project_id, src_id, rel);
CREATE INDEX idx_edges_dst ON edges(project_id, dst_id, rel);

-- 8. 噪声抑制规则
CREATE TABLE suppression_rules (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id   UUID REFERENCES projects(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    match_json   JSONB NOT NULL,
    action       TEXT NOT NULL CHECK (action IN ('hide_in_default','mute_alerts','skip_probe')),
    hit_count    INTEGER NOT NULL DEFAULT 0,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. 扫描批次（含种子展开倍数统计）
CREATE TABLE scan_runs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    trigger_type     TEXT NOT NULL CHECK (trigger_type IN ('manual','scheduled','import','retry')),
    mode             TEXT NOT NULL CHECK (mode IN ('full','incremental','passive_only','recorrelate','pivot_mapping')),
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','partial_failed','failed','cancelled')),
    stats_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    seed_fanout_json JSONB NOT NULL DEFAULT '{}'::jsonb, -- {seed_key: {discovered_nodes, new_services, new_endpoints}}
    requests_used    INTEGER NOT NULL DEFAULT 0,
    error_summary    TEXT NOT NULL DEFAULT '',
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. BFS 待展开队列
CREATE TABLE frontier_items (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id    UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    target_kind    TEXT NOT NULL CHECK (target_kind IN ('domain','service','js_asset','openapi','sourcemap')),
    target_key     TEXT NOT NULL,
    depth          SMALLINT NOT NULL DEFAULT 0,
    priority       INTEGER NOT NULL DEFAULT 0,
    source_ref     TEXT NOT NULL DEFAULT '',
    trigger_reason TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','queued','running','retry_wait','done','skipped_scope','skipped_budget','failed_permanent')),
    attempts       SMALLINT NOT NULL DEFAULT 0,
    last_error     TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_run_id, target_kind, target_key)
);

-- 11. 观察流水
CREATE TABLE observations (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id       UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    node_id           UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    probe_kind        TEXT NOT NULL CHECK (probe_kind IN ('dns','dns_hist','tcp_banner','tls','http_root','http_baseline','http_host_probe','http_favicon','http_js','http_sourcemap','http_openapi','passive_api','file_import','portscan_import','client_import','wayback_import')),
    method            TEXT NOT NULL DEFAULT '',
    url               TEXT NOT NULL DEFAULT '',
    status            INTEGER,
    error_kind        TEXT NOT NULL DEFAULT 'ok',
    latency_ms        INTEGER,
    headers_redacted  JSONB NOT NULL DEFAULT '{}'::jsonb,
    body_len          INTEGER NOT NULL DEFAULT 0,
    raw_sha256        CHAR(64) REFERENCES raw_blobs(sha256) ON DELETE SET NULL,
    skeleton_hash     TEXT,
    redirect_location TEXT,
    meta              JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_obs_node_time ON observations(node_id, observed_at DESC);

-- 12. JS 结构化快照（支撑每日巡检精确展示“今天新上线了哪 2 个 API 和哪个测试域”）
CREATE TABLE js_snapshots (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    js_node_id        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    content_sha256    CHAR(64) NOT NULL,
    endpoints_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    routes_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    env_hosts_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    b_side_hits_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    sourcemap_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    frontend_intel    JSONB NOT NULL DEFAULT '{}'::jsonb,
    captured_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (js_node_id, content_sha256)
);

-- 13. 变更事件与告警（分 instant 即时推送 / daily_digest 日报两档）
CREATE TABLE change_events (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id   UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    node_id       UUID REFERENCES nodes(id) ON DELETE SET NULL,
    dedup_key     TEXT NOT NULL,
    change_type   TEXT NOT NULL CHECK (change_type IN (
        'node_added','node_removed','node_resurfaced','liveness_changed','status_class_changed',
        'baseline_mode_changed','cert_changed','fingerprint_cluster_changed','js_bundle_changed',
        'endpoint_added','openapi_exposed','sourcemap_declared','env_clue_added',
        'console_exposed','origin_candidate_found','shadow_asset_found','b_side_feature_added','version_coexistence_found'
    )),
    severity      TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical_signal')),
    digest_bucket TEXT NOT NULL DEFAULT 'daily_digest' CHECK (digest_bucket IN ('instant','daily_digest')),
    summary       TEXT NOT NULL,
    diff_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    acknowledged  BOOLEAN NOT NULL DEFAULT FALSE,
    notified_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, dedup_key)
);

-- 跨项目重叠视图（发现集团/子公司共享同一 IP 或同一非通用证书）
CREATE VIEW v_cross_project_overlaps AS
SELECT
    n.kind,
    n.canonical_key,
    COUNT(DISTINCT n.project_id) AS project_count,
    ARRAY_AGG(DISTINCT p.name ORDER BY p.name) AS projects
FROM nodes n
JOIN projects p ON p.id = n.project_id
WHERE n.kind IN ('ip', 'cert')
  AND COALESCE((n.props ->> 'high_fanout_shared_infra')::boolean, FALSE) = FALSE
GROUP BY n.kind, n.canonical_key
HAVING COUNT(DISTINCT n.project_id) >= 2;
```

---

## 3. 14 项核心能力工程规格（可直接照着实现）

### 3.1 种子不是资产，要展开成网

建立显式 **Signal → Next-Hop 展开触发矩阵**，每次入队写入 `frontier_items.trigger_reason` 并回填 `nodes.discovered_from_id` 与 `expansion_depth`：

| 捕获信号 | 自动触发动作（`depth + 1`） | 产生关系边 |
|---|---|---|
| 新 `domain` | DNS 解析 + 泛解析检测；可选触发 `ct_crtsh` / `pdns_generic` | `resolves_to` / `cname_to` / `resolves_to_hist` |
| 新 `ip`（含历史 DNS 非 CDN IP） | 挂入端口导入结果或默认端口集探活，标 `subnet_24` | `serves` / `origin_candidate` |
| TLS `cert` | 解析 `san_list` + `subject_o`/`email` | `presents_cert` / `cert_mentions` / `cert_owner_match` |
| `service` 根响应 | 3 随机路径 + 1 随机 Host 基线 → favicon → HTML/JS/API 文档探针 | `redirects_to` / `loads_js` |
| `js_asset` | 4 通道提取 + `sourceMappingURL` → 异步 chunk / remoteEntry 入队 | `exposes_endpoint` / `references` |
| 独特指纹（非黑名单） | 自动生成 FOFA/Hunter/Quake/Shodan 横向反查 `pivot_queries`（人工点“发起”） | `same_fingerprint` / `custom_sig_group` |
| C 端 `service` 含权限字段/admin 路由 | 校验同域族 `admin/manage/console/ops` 候选，联动语义镜像线索 | `c_b_hint` / `inferred_pair` |

**衡量字段**：每轮结束把每个根种子裂变出的节点数、新服务数、新端点数写入 `scan_runs.seed_fanout_json`。

---

### 3.2 降噪：403 / 404 归属

#### 1）基线探针升级：`3 随机路径 + 1 随机 Host`
- 随机路径：`/__ag_probe_<r10>`、`/__ag_probe_<r10>.html`、`/api/__ag_probe_<r10>`
- 随机 Host：向同一 `ip:port` 发 `Host: __ag_host_<r10>.invalid`（**仅用于判别是否全站硬封锁/泛反代**）
- 骨架比对前先做 **动态噪声剥离**（UUID、ISO 时间戳、10~13 位 Unix 时间戳、`request_id`/`trace_id`/`nonce`、`Set-Cookie` 随机值），把 `soft404_signature` 存入 `service.props`。

#### 2）403 / 404 归属判定矩阵（`props.block_layer`）

| 状态与响应特征 | `block_layer` | `status_class` | `scan_decision` | 下一步建议 |
|---|---|---|---|---|
| 随机路径 + 随机 Host 均字节一致 `403`（且多端口如此） | `waf_cdn` | `hard_block_403` | `skip_path_enum`（`baseline_mode='hard_lock_all'`） | 彻底封锁，转旁路/同源/历史 IP |
| 3 随机路径均 `403` 且命中 WAF/CDN 特征 | `waf_cdn` | `hard_block_403` | `skip_path_enum` | 停止路径枚举 |
| `403` 来自 Nginx/OpenResty/Kong/Envoy 默认错误模板 | `reverse_proxy` | `proxy_rule_403` | `flag_gateway` | 看网关配置面/其他路由/Host |
| 首页可开或仅业务路径返回 `403` JSON（`未登录/无权限/forbidden`） | `app_auth` | `app_auth_403` | `flag_auth_surface` | 标记需鉴权面，找同源免鉴权接口 |
| `404` 命中 Kong/APISIX/Envoy JSON | `reverse_proxy` | `gateway_404` | `flag_gateway` | 网关特征，关注管理面与前缀服务 |
| `404` 命中 Spring Whitelabel / Django / Next.js | `none` | `framework_404` | `flag_framework` | 应用存活，转 JS/文档模式 |
| `404` 命中 Nginx/Tomcat/Apache 裸默认页 | `none` | `bare_server_404` | `flag_middleware` | 裸中间件暴露，查管理面与默认口令提示 |
| 3 随机路径均 `200` 且去噪骨架一致 | `none` | `soft_404` | `expand_js`（若为 SPA） | 禁凭 200 判存在，必须对比 `soft404_signature` |

#### 3）报错与 Allow 回显顺手采
- 若 `404` / `405` 返回中包含合法 sibling 路径列表或 `Allow` 响应头，提取为 `endpoint` / `props.allow_methods` 线索。

---

### 3.3 存活不是布尔值

在 `liveness_tier`（`unreachable` / `tcp_only` / `http_err_or_blank` / `auth_gated` / `biz_alive`）基础上，增加 **`props.http_substate`** 与 **`props.tcp_banner`**：

| `liveness_tier` | `props.http_substate` | 识别依据 |
|---|---|---|
| `tcp_only` | `non_http` / `tls_only` | TCP 握手通但无 HTTP 响应；执行**轻量只读 Banner 读取**（读取首包 ≤ 256 字节，识别 `SSH-`、`+PONG/-ERR`、`mysql`、`RFB`、`AMQP`、`MQTT`、`JMX` 等协议前缀存入 `props.tcp_banner`） |
| `http_err_or_blank` | `upstream_down_502_504` | `502/503/504`（反代活着、后端挂了——极强反代信号！） |
| `http_err_or_blank` | `app_crash_500` | `500`（带堆栈/JSON 错误体尤为高价值） |
| `http_err_or_blank` | `empty_body` | 非 204/3xx 空响应体，或裸服务器默认页 |
| `auth_gated` | `login_redirect` | `301/302` 指向 `/login`、`/signin`、`/sso`、`/cas` |
| `auth_gated` | `basic_auth` | `401` + `WWW-Authenticate` |
| `auth_gated` | `api_all_401_403` | 首页可开但 JS 提取的 API 多数 401/403（“应用起了但业务空”） |
| `biz_alive` | `spa_ready` / `api_json_live` / `static_site` | 有效业务 HTML / SPA 壳 / JSON 响应 |

---

### 3.4 指纹去重聚类

升级为 **5 维加权指纹**（聚类前一律先过 `fingerprint_blacklist` 过滤）：

| 指纹维度 | 计算方式 | 单独合并权 | 说明 |
|---|---|---:|---|
| `favicon_mmh3` | Base64-76 + 有符号 MurmurHash3（同时存 `sha256`） | 强（`100`） | 同一部署模板最稳特征 |
| `error_page_hash` | 服务随机路径 `404/500` 响应去噪骨架 hash | 强（`85`） | 首页不同但报错页同源的同套系统 |
| `skeleton_hash` | HTML 标签/属性/去 hash 静态路径骨架（排除通用默认页） | 中强（`75`） | 抗时间戳/nonce 动态变化 |
| `static_assets_jaccard` | HTML/JS 引用的静态资源路径集合 Jaccard 相似度 | `>= 0.7` 时合并 | 解决无 favicon 内部模板聚类 |
| `header_sig` + `title_meta` | 剥离易变头后的头顺序 + 自定义 `X-*` 头 + `<title>`/`meta[name=generator]` | 中（仅含独特头/meta 时合并） | 区分自研网关与定制框架 |

- **可解释与人工纠偏**：
  - `clusters.match_reasons` 记录 `["favicon_mmh3", "static_assets_jaccard=0.86"]`；
  - Web 端支持一键 **拆簇（Split）** / **强制合簇（Merge）**，操作后自动置 `manual_locked = TRUE`，后续重算聚类不覆盖人工决定。
- **代表节点选举顺序**：`in_scope` > 非 `hard_lock_all`/`uniform_403` > `biz_alive` > 偏好非生产环境（`dev/test/uat/pre/gray`，可配）> 实测端点数最多 > `canonical_key` 字典序。

---

### 3.5 二级业务目录靠读 JS / 文档 / 路由

定义 **4 通道二级目录提取**，严格区分 **`observed`（实测）** 与 **`inferred`（推导，`is_inferred=TRUE, confidence=30`）**：

1. **通道 A · JS API 调用提取（含真实 Method）**
   - 线性分词扫描字符串字面量与注释 URL（防 ReDoS），同时识别附近调用模式：
     - `axios.get/post/put/delete/patch(url)`、`request({url, method})`、`fetch(url, {method})`、`wx.request({url, method})` → 提取真实 HTTP Method（不再全标 `ANY`）；
     - 提取 `baseURL` 变量并与相对路径拼接规范化。
2. **通道 B · 前端路由表解析器**
   - 识别 Vue Router（`path: '/order/export'`, `children: [...]`）、React Router（`<Route path="...">`, `createBrowserRouter([{path:...}])`）、Angular `Routes` → 写入 `props.frontend_routes[]` 与 `endpoint`/`clue`，还原业务功能清单。
3. **通道 C · API 文档与管理平台发现**
   - 授权范围内探测常见只读元数据入口：`/v3/api-docs`、`/v2/api-docs`、`/swagger-resources`、`/swagger/v1/swagger.json`、`/openapi.json`、`/openapi.yaml`、`/api/doc.json`、`/doc.html`（Knife4j）、`/swagger-ui.html`；
   - 指纹识别 **YApi / Apifox / Eolinker / Postman Mock** → 命中发 `change_events(openapi_exposed, critical_signal)`。
4. **通道 D · SourceMap 元数据树解析**
   - 发现 `//# sourceMappingURL=` 后记录 `sourcemap_ref`（`critical_signal`）；
   - 在 `in_scope` 且开启 `policy_json.parse_sourcemap_meta` 时拉取 `.js.map`（限流与字节上限同 JS），**只提取 `sources[]` 原始文件/目录树与 API 封装文件路径**写入 `js_snapshots.sourcemap_sources`，无需全量存储源代码。
5. **补充 · 语义推导（单独隔离）**
   - 看到 `/api/order/create` 时，若开启 `enable_inferred_hints`，可推导候选 `/api/order/{list,detail,update,delete,export,import,cancel}`；仅落 `is_inferred=TRUE, confidence=30`，默认列表折叠不污染实测端点。

---

### 3.6 从前端反推后端

为每个 `service` / `js_asset` 生成结构化 **`frontend_intel` 画像**（存入 `props.frontend_intel` 与 `js_snapshots.frontend_intel`，详情抽屉设独立 Tab）：

```json
{
  "auth_profile": {
    "token_storage": ["localStorage"],
    "token_header": ["Authorization: Bearer", "X-Token"],
    "refresh_endpoints": ["/api/auth/refresh"],
    "whitelist_paths": ["/api/public/config", "/api/auth/login"]
  },
  "env_config_map": {
    "VUE_APP_TEST_API": "https://test-api.example.com",
    "VITE_INTERNAL_GW": "https://gw-internal.example.com"
  },
  "error_code_dict": [
    { "code": "40301", "msg": "仅管理员可执行导出操作" }
  ],
  "sdk_inventory": [
    { "name": "axios", "version": "0.21.1" },
    { "name": "amap-jsapi", "domain": "restapi.amap.com" }
  ],
  "callback_params": ["redirect_uri", "callbackUrl", "notifyUrl"]
}
```

- **白名单高亮**：`whitelist_paths` 自动与实测端点交叉比对并打 `auth_hint='frontend_whitelist'`；
- **错误码反推**：`error_code_dict` 中出现“管理员/超管/后台/内部/调试”字样时，生成 `clue(b_side_keyword)`；
- **脱敏铁律**：配置对象里疑似真实密钥/Token 值一律替换 `[REDACTED]`，只保留键名、环境域名与路径。

---

### 3.7 影子资产：证书 SAN / JS 残留 / 被动 DNS

建立 **4 源交叉机制**（`cert` + `js/code` + `client/archive` + `historical DNS`）：

1. **被动 DNS 源站候选检测**：
   - 拉取 `pdns_generic` 历史 A 记录写 `resolves_to_hist` 边；
   - 若当前解析命中 CDN/WAF（`cname_to` 或 `props.cdn_waf_vendor` 非空），而历史解析存在非 CDN IP → 建 `edge(rel='origin_candidate')` 并触发 `change_events(origin_candidate_found, high)`；在项目 `allowed_cidrs/hosts` 允许下核查是否仍直连存活。
2. **证书主体关联**：
   - CT 日志与主动 TLS 握手同时存 `san_list[]`、`subject_o`、`subject_ou`、`email`；
   - 同一非公共 CA 组织主体/邮箱的多张证书建 `cert_owner_match` 边。
3. **离线客户端 / 归档导入契约**：
   - `client_import`（JSONL）：`{"source":"apk_jadx|miniprogram|desktop","app":"foo.apk","url":"https://gray-api.example.com/v1/debug","snippet":"..."}`
   - `wayback_import`（JSONL）：`{"url":"https://old.example.com/api/v1/export","timestamp":"20230512"}`
4. **影子候选标记（`is_shadow_candidate = TRUE`）**：
   - 凡仅由 `SAN / JS 残留 / 历史 DNS / 客户端 / 归档` 发现、**不在最初种子清单里**且确认存活的资产，自动置 `is_shadow_candidate = TRUE`、`props.shadow_sources[]` 并推送 `shadow_asset_found`。

---

### 3.8 边缘资产 / 冷门端口 / 管控台

1. **扩展默认端口表**：`projects.allowed_ports` 默认已纳入常用管控台/监控/调试端口（`3000/5000/5601/6060/8001/8070/8081/8161/8500/8719/8761/8848/9000/9001/9090/9100/9180/9200/9848/15672`）。
2. **外部全端口（TCP 高位 `8000–65535` + UDP `161/5353`）导入规范（`portscan_import`）**：
   - 兼容 `naabu -json` / `nmap -oX` 转换 / `masscan` JSONL：`{"ip":"203.0.113.10","port":18082,"protocol":"tcp"}`；
   - **不对端口号做臆测**：所有 TCP 端口先走 HTTP 探测 + Banner 读取；UDP 记录 `protocol='udp'`、`asset_category='unknown_edge'`。
3. **`asset_category` 管控台指纹字典**（命中即发 `console_exposed`, `critical_signal`）：

| `asset_category` | 典型目标 / 常见端口与路径特征 |
|---|---|
| `registry_config` | Nacos (`8848/9848`, `/nacos/`), Apollo (`8070`), Consul (`8500`, `/ui/`), Eureka (`8761`), etcd (`2379`) |
| `monitoring_apm` | SkyWalking (`8080/11800`), Sentinel (`8719`), Grafana (`3000`), Kibana (`5601`), Prometheus (`9090`), Spring Boot Admin |
| `mq_console` | RabbitMQ (`15672`), RocketMQ Dashboard, ActiveMQ (`8161`), Kafka UI |
| `cicd` | Jenkins (`8080/50000`, `X-Jenkins`), GitLab, Harbor (`5000`), XXL-Job (`8080`, `/xxl-job-admin`) |
| `debug_metrics` | Spring Actuator (`/actuator`), Druid (`/druid/index.html`), Go pprof (`6060`, `/debug/pprof/`), Metrics Exporter (`9100`, `# HELP`), JMX (`1099`) |
| `db_ui` | Elasticsearch (`9200`), phpMyAdmin, Adminer, MinIO Console (`9001`) |
| `api_gateway` | Kong Admin (`8001`), APISIX Admin (`9180`), Traefik Dashboard |

---

### 3.9 废弃 / 测试 / 老系统

1. **增强 `env_tag` 规则**：除标准标签外，正则匹配前缀/中缀/后缀：`dev\d*`, `test\d*`, `qa\d*`, `sit\d*`, `uat\d*`, `stag(e|ing)\d*`, `pre(prod)?\d*`, `gray\d*`, `canary`, `beta`, `old`, `bak`, `legacy`, `demo`, `temp`, `tmp`, `internal`, `intranet`。
2. **`legacy_score` 与 `props.legacy_hints[]` 启发式规则**（累加）：
   - 版权年份早于当前年份 4 年（如 `© 2016–2021`）：`+20` (`old_copyright`)
   - `Last-Modified` 距今 `> 730` 天：`+20` (`stale_last_modified`)
   - 老技术栈特征（`Tomcat 7/8`, `PHP 5/7.0~7.3`, `Apache 2.2`, `jQuery 1.x`, `.do`/`.action`/`.jsp`/`.aspx`）：`+25` (`legacy_stack`)
   - TLS 证书已过期：`+20` (`expired_cert`)
   - 未被任何入口 HTML/JS 链接引用但直接访问仍存活（“删了入口没下线后端”）：`+20` (`orphan_live_service`)
3. **API 多版本纵向并存检测**：
   - 当实测到 `/api/v3/...`（或 `/v2/`）且开启 `check_version_coexistence` 时，在受控预算内生成低优先级 `GET` 探测对比 `/api/v1/...`、`/api/v2/...`（**仅限只读路径对比，不越权**）；若不同版本返回非 404 且非 `soft_404` → 写 `clue(api_version_set)` 与 `change_events(version_coexistence_found, high)`。

---

### 3.10 反代后面的真实应用

为每个 HTTP `service` 构建 **`props.proxy_profile`**：

```json
{
  "proxy_type": "apisix",
  "is_behind_cdn_waf": false,
  "vary_headers": ["X-Canary", "X-Env"],
  "route_prefixes": ["/user-service", "/order-service", "/pay-service"],
  "upstream_state": "healthy",
  "gateway_admin_candidates": ["http://127.0.0.1:9180"],
  "origin_candidates": []
}
```

- **识别依据**：`Server`、`Via`、`X-Served-By`、`X-Envoy-*`、`X-Kong-*`、`404/405` 响应格式、`OPTIONS` 行为、响应头顺序指纹；
- **A/B 与灰度路由提示**：捕获 `Vary` 中的非标准头（如 `X-Canary`、`X-Env`、`X-Gray`）；
- **后端服务推导**：对经反代暴露的 path 做前 1~2 段聚类生成 `route_prefixes[]` 及 `service_boundary` 线索；
- **上游异常高亮**：`502/503/504` 自动标 `upstream_state='down_or_unreachable'`；
- **直连源站联动**：汇总 `origin_candidate` 边（历史 DNS + 证书 SAN + JS 硬编码 IP + 测绘 API 同指纹 IP）。

---

### 3.11 中间件 / 二开 / 供应链

1. **二开痕迹证据列表（`props.customization_evidence[]`）**：对照内置标准行为基线（Nginx/Tomcat/Jetty/Undertow/Spring Boot/APISIX/Kong/Django/Flask/Express/Gin/Next.js），自动列出具体偏差项：
   - `"custom_error_json_keys: ['code','msg','traceId']"`
   - `"non_standard_x_header: x-gateway-version"`
   - `"custom_server_banner: acme-web"`
   - `"stack_package: com.acme.billing.OrderController"`
   - `"non_standard_404_template"`
2. **技术栈 → 默认功能面核查清单（`props.tech_surface_hints[]`）**（发现提示，仅列常用只读元数据/文档路径）：
   - `spring-boot` → `/actuator`, `/v3/api-docs`, `/druid/index.html`
   - `nginx` → `/nginx_status`, `/stub_status`
   - `golang` → `/debug/pprof/`, `/metrics`
   - `nacos` / `apollo` / `druid` / `grafana` / `kibana` → 对应默认管控入口
3. **供应链横向反查 `pivot_queries` 自动生成器**：
   基于**非黑名单**独特指纹，自动在 `service.props.pivot_queries` 输出可直接复制或一键调起 `Mapping API` 插件的查询语法：
   - FOFA：`icon_hash="<mmh3>"`、`header="<custom_x_header>"`、`cert.subject="<org>"`、`body="<unique_js_or_css_sig>"`
   - Hunter：`web.icon=="<md5_or_mmh3>"`、`header.name=="<custom_x_header>"`
   - Quake：`favicon:"<mmh3>"`、`response:"<custom_x_header>"`
   - Shodan：`http.favicon.hash:<mmh3>`

---

### 3.12 子系统 / 微应用

1. **微前端框架解析**：检测 `qiankun`（`registerMicroApps`、`entry:`）、`micro-app`（`<micro-app url=...>`）、`single-spa`、`wujie`、Webpack `Module Federation`（`remoteEntry.js`）及 chunk manifest JSON → 抽出独立部署的子应用 URL/域名，建 `loads_js` / `references` 边并标 `props.is_microapp_entry = true`。
2. **SSO 门户子系统清单**：解析跳转 URL 与 JS 中的 OAuth2/CAS/OIDC 参数（`client_id`、`redirect_uri`、`service=`、`callback=`），直接收集挂在统一门户背后的所有子系统域名与路径！
3. **双重微服务边界切分（`service_boundary`）**：
   - 第一层：按 URL 前缀聚类（`/api/user/*`、`/api/order/*`）；
   - 第二层：**按错误响应形状与身份头聚类**——当同一网关下 `/api/user/*` 与 `/api/report/*` 返回不同 `error_shape_sig` 或不同 `X-Service-Name` / `X-Upstream` / `X-App-Id` 头时，切分为两个独立后端服务边界！
4. **子系统鉴权一致性对比（`auth_scheme`）**：统一打标 `sso_redirect` / `jwt_bearer` / `session_cookie` / `basic_auth` / `no_obvious_auth`；在集群/门户视图下高亮“主门户走 SSO，某个子系统却为 `no_obvious_auth` 或独立 `session_cookie` 登录”的异常离群点。

---

### 3.13 C 端与 B 端串联

1. **端侧标签（`nodes.side_tag`）**：自动归类 `c_side`（主站/H5/小程序/用户 API）、`b_side`（`admin`/`manage`/`console`/`backend`/`ops`/`boss`/`cms`/`mis`）、`shared_api`、`ops_infra`。
2. **5 通道 C↔B 关联**：
   - ① C 端响应 JSON 或 JS 中出现权限模型字段（`role`、`userType`、`permission`、`isAdmin`、`authorities`、`scopes`）→ 写入 `auth_field_hint`；
   - ② C 端 JS 残留管理端路由与组件清单 → 写入 `b_side_keyword` + `c_b_hint`；
   - ③ 语义实体镜像（仅 `is_inferred=TRUE, confidence=30`）：C 端 `/api/<entity>/create` → 候选 B 端 `/admin/<entity>/{list,manage,export}`（`inferred_pair` 边）；
   - ④ 同域族/SAN/CT 联动核查：`admin.`, `manage.`, `console.`, `backend.`, `ops.`, `boss.`；
   - ⑤ **同源后端实证**：C 端与 B 端共享 JWT `iss`、共享 `X-Service-Name`、同证书或同偏差 `error_shape_sig` → 建 `sso_linked` / `c_b_hint` 高置信边！
3. **B 端高危功能特征标签（`props.b_side_feature_tags[]`，只做分类打标）**：
   - `batch_op`（批量删除/批量导出/batch/bulk）
   - `import_export`（导入/导出/upload/download/excel/csv）
   - `template_script`（富文本/模板/规则引擎/script/expression/freemarker/velocity）
   - `sql_query`（SQL/查询构建器/query/datasource/report-sql）
   - `system_config`（系统配置/密钥/webhook/sms/mail/db-config）
   命中后发 `b_side_feature_added` 事件。

---

### 3.14 多项目 / 每日巡检 / 变化告警

1. **人工研判流（`triage_status`，与自动 `lifecycle` 完全解耦）**：
   - `untriaged` → `watching` → `investigating` → `reported` / `ignored`；重跑巡检绝不覆盖 `triage_status`、`tags`、`starred`、`user_note`。
2. **两档告警分层（防刷屏）**：
   - **`instant`（即时 Webhook）**：`console_exposed`、`origin_candidate_found`、`openapi_exposed`、`sourcemap_declared`、`b_side_feature_added`、`version_coexistence_found`、`shadow_asset_found`、`env_clue_added`、`403/tcp_only → biz_alive`、`cert_changed`（含新 SAN）；
   - **`daily_digest`（每日汇总，遵守 `quiet_hours_utc`）**：普通 `node_added`/`node_removed`/`node_resurfaced`/`endpoint_added`/`fingerprint_cluster_changed`；
   - **爆发合并**：同一项目单轮 `instant` 事件 `> 50` 条自动合并为 1 张汇总卡片（首跑导入不炸群）。
3. **JS 变化精确 Diff**：依托 `js_snapshots` 表，每日复查若 `content_sha256` 变化，直接计算并存入 `change_events.diff_json`：`added_endpoints[]`、`added_env_hosts[]`、`added_routes[]`、`added_b_side_hits[]`、`added_sourcemap_sources[]`。
4. **动态复查间隔（`next_probe_at`）**：星标/高分 `24h`（重点项目可 `12h`）、普通簇代表 `48h`、非代表成员 `72h`、`stale` `12h`、`gone`/`unreachable` `7d`；防抖阈值：连续 `2` 次失败 `stale`、连续 `5` 次失败 `gone`。
5. **跨项目重叠提醒**：首页展示 `v_cross_project_overlaps`（不同 SRC 项目共享同一非高扇出 IP 或同一证书时直接高亮）。
6. **一键静音闭环**：变化流与资产表格支持一键按指纹/路径前缀/状态类别生成 `suppression_rules`，并实时展示 `hit_count`。

---

## 4. 统一优先级打分公式

| 命中信号 | 加减分 | `priority_reasons[]` |
|---|---:|---|
| 管控台/监控/配置中心/调试端点（`asset_category` 非业务常规页） | `+35` | `console_or_edge(<cat>)` |
| `env_pair` 命中（非生产配对生产） | `+30` | `non_prod_paired_with_prod` |
| 历史 DNS / SAN 发现的直连源站候选（`origin_candidate`） | `+25` | `origin_candidate` |
| `tcp_only` 或 `bare_server_404` 或 `upstream_down_502_504` | `+25` | `bare_middleware_or_upstream_down` |
| OpenAPI / Swagger / YApi 文档元数据可访问 | `+25` | `openapi_exposed` |
| `customization_evidence` 非空（二开偏差） | `+20` | `custom_behavior_hint` |
| `is_shadow_candidate == TRUE` | `+20` | `shadow_asset(<sources>)` |
| JS 提取到 `>= 5` 个实测端点 | `+20` | `js_api_surface(n=...)` |
| `b_side_feature_tags` 非空 | `+20` | `b_side_high_value_features` |
| `legacy_score >= 40` | `+15` | `legacy_system` |
| `api_version_set` / `version_coexistence` | `+15` | `multi_version_api(...)` |
| `sourcemap_ref` | `+15` | `sourcemap_declared` |
| `c_b_hint` / `sso_linked` | `+15` | `c_to_b_linked` |
| 异常离群鉴权（门户 SSO 但该子系统 `no_obvious_auth`） | `+15` | `auth_inconsistency_outlier` |
| 非通用簇代表（`member_count >= 2`） | `+15` | `cluster_rep(n=...)` |
| 共享非高扇出 IP / 证书（`<= 50` 节点） | `+10` | `shared_non_cdn_infra` |
| 非代表同源成员（降噪） | `-20` | `non_rep_same_cluster` |

---

## 5. 规则配置包（分类 / 管控台 / 标准错误形状）

`rules/signatures.yaml` 在原有 11 条规则基础上补充管控台与 403/502 归属规则示例：

```yaml
version: "2026.12.2"
rules:
  - id: console_nacos
    priority: 105
    match:
      status_in: [200, 302, 401]
      body_any_contains: ["<title>Nacos</title>", "Nacos Console", "/nacos/v1/"]
    result:
      status_class: ok_biz
      scan_decision: flag_console
      asset_category: registry_config
      tech_tag: nacos

  - id: console_druid
    priority: 104
    match:
      status_in: [200]
      body_any_contains: ["Druid Stat Index", "druid.index"]
    result:
      status_class: ok_biz
      scan_decision: flag_console
      asset_category: debug_metrics
      tech_tag: druid

  - id: gw_apisix_404
    priority: 100
    match:
      status_in: [404]
      body_json_has: { error_msg: "404 Route Not Found" }
    result:
      status_class: gateway_404
      scan_decision: flag_gateway
      asset_category: api_gateway
      tech_tag: apisix

  - id: fw_spring_whitelabel_404
    priority: 90
    match:
      status_in: [404, 500]
      any_of:
        - { body_any_contains: ["Whitelabel Error Page"] }
        - { body_json_keys_superset: ["timestamp", "status", "error", "path"] }
    result:
      status_class: framework_404
      scan_decision: flag_framework
      tech_tag: spring-boot

  - id: proxy_upstream_502_504
    priority: 82
    match:
      status_in: [502, 503, 504]
    result:
      status_class: server_error
      scan_decision: flag_gateway
      tech_tag: reverse-proxy

  - id: proxy_rule_403_nginx
    priority: 72
    match:
      status_in: [403]
      header_regex: { server: "^(?:nginx|openresty)" }
      body_all_contains: ["403 Forbidden", "nginx"]
    result:
      status_class: proxy_rule_403
      scan_decision: flag_gateway
      tech_tag: nginx

  - id: srv_nginx_bare_404
    priority: 50
    match:
      status_in: [404]
      header_regex: { server: "^nginx" }
      body_all_contains: ["404 Not Found", "nginx"]
    result:
      status_class: bare_server_404
      scan_decision: flag_middleware
      tech_tag: nginx

standard_error_shapes:
  spring_boot: ["error", "path", "status", "timestamp"]
  spring_boot_with_msg: ["error", "message", "path", "status", "timestamp"]
  apisix: ["error_msg"]
  kong: ["message"]
```

---

## 6. REST API、CLI 与 Web 6 视图

### REST API 增量（`/api/v1`）

- **资产与多维过滤**：`GET /projects/{pid}/nodes` 增加筛选项：`asset_category`、`side_tag`、`auth_scheme`、`is_shadow_candidate`、`triage_status`、`min_legacy_score`、`include_inferred=false`；`PATCH /nodes/{nid}` 支持改 `triage_status` / `tags` / `starred` / `user_note` / `lifecycle`。
- **集群人工拆合**：`POST /clusters/{cid}/split`、`POST /clusters/merge`（置 `manual_locked=true`）。
- **横向测绘与 JS Diff**：`POST /nodes/{nid}/pivot`（一键按 `pivot_queries` 调 `mapping_*` 插件）、`GET /nodes/{nid}/js-diff`（返回最新两版 `js_snapshots` 差集）、`GET /overlaps`（读取 `v_cross_project_overlaps`）、`GET /runs/{run_id}/seed-fanout`。
- **多源导入**：`POST /projects/{pid}/imports` 支持 `fmt`：`auto | text | httpx_jsonl | portscan_jsonl | client_jsonl | wayback_jsonl | har`。
- **其余端点**（单管理员登录、项目/任务/SSE/`resume`/子图 `limit<=200`/规则热加载/抑制规则/导出 `json|csv|markdown|loop_samples`）保持不变。

### CLI（`assetctl`）

```bash
assetctl status [--json]
assetctl project create --name demo --allow "*.example.com" --cron "0 2 * * *"
assetctl import --project demo --fmt portscan_jsonl --file /data/imports/naabu.jsonl
assetctl import --project demo --fmt client_jsonl --file /data/imports/apk_urls.jsonl
assetctl run --project demo --mode incremental [--wait]
assetctl resume --run <run_id>
assetctl js-diff --node <js_node_id>
assetctl overlaps
assetctl export --project demo --format loop_samples --out /data/exports/demo.json
assetctl rules validate --file /data/rules/signatures.yaml
assetctl gc-raw [--dry-run]
```

### Web 前端（Vue 3 + TypeScript + Element Plus + Cytoscape.js）

1. **概览与今日变化**：漏斗卡 + **种子展开倍数** + **跨项目重叠提醒** + `instant` / `daily_digest` 双Tab 变更流（JS 变更直接展开增删端点 Diff）+ 一键静音。
2. **资产工作台（主表）**：默认勾“仅簇代表 + 隐藏已抑制/推导”；新增快捷胶囊：
   - `影子资产` / `管控台与冷门端口` / `裸中间件·502` / `二开偏差` / `非生产·老系统` / `反代与源站候选` / `C↔B 串联` / `OpenAPI·SourceMap` / `鉴权离群子系统`。
   - **详情抽屉 5 个 Tab**：`概览与打分` | `响应/TLS/反代画像` | `前端反推与二级目录 (含 Router/SourceMap/白名单/错误码)` | `C↔B 与子系统` | `历史时间线 & JS Diff & 1 跳图`。
3. **指纹簇 & `/24` 网段**：展示 `match_reasons`，支持**一键拆簇/合簇**；第二 Tab 看 `/24` 聚合。
4. **局部关系图**：默认 1 跳（最大 2 跳、`limit=200`），按 `edge_rel`（重点开关：`origin_candidate`、`env_pair`、`c_b_hint`、`sso_linked`、`service_boundary`、`cert_mentions`）过滤，节点提供一键发起 `pivot_queries` 横向反查。
5. **任务与队列**：多格式导入（含 `portscan`/`client`/`wayback`）、触发巡检、SSE 实时进度、查看 `seed_fanout`、续跑。
6. **设置中心**：项目范围与端口预设、数据源 Key（CT/PDNS/FOFA/Hunter/Quake/Shodan）、`signatures.yaml` 热加载编辑器、抑制规则与 `hit_count`、黑名单、Webhook 静默时段。

---

## 7. Linux 4C8G 部署模板（Docker Compose + Caddyfile）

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
      - max_connections=50
      - -c
      - random_page_cost=1.1
    volumes:
      - /var/lib/asset-graph/postgres:/var/lib/postgresql/data
    mem_limit: 1536m
    cpus: "1.0"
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
    environment:
      REDIS_PASSWORD: ${REDIS_PASSWORD:?required}
    volumes:
      - /var/lib/asset-graph/redis:/data
    mem_limit: 384m
    cpus: "0.25"
    healthcheck:
      test: ["CMD-SHELL", "REDISCLI_AUTH=\"$$REDIS_PASSWORD\" redis-cli ping | grep -q PONG"]
      interval: 10s
      timeout: 3s
      retries: 5

  api:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    env_file: .env
    command: ["uvicorn", "asset_graph.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
    volumes:
      - /var/lib/asset-graph/raw:/data/raw
      - /var/lib/asset-graph/exports:/data/exports
      - /var/lib/asset-graph/rules:/data/rules
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    mem_limit: 512m
    cpus: "0.5"

  worker-io:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    env_file: .env
    command: ["celery", "-A", "asset_graph.worker:celery_app", "worker", "-Q", "io_probe,passive_api", "-P", "threads", "-c", "16", "--loglevel=info"]
    volumes:
      - /var/lib/asset-graph/raw:/data/raw
      - /var/lib/asset-graph/rules:/data/rules:ro
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    mem_limit: 1024m
    cpus: "1.0"

  worker-cpu:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    env_file: .env
    command: ["celery", "-A", "asset_graph.worker:celery_app", "worker", "-Q", "cpu_parse,notify", "-c", "2", "--max-tasks-per-child=200", "--loglevel=info"]
    volumes:
      - /var/lib/asset-graph/raw:/data/raw
      - /var/lib/asset-graph/exports:/data/exports
      - /var/lib/asset-graph/rules:/data/rules:ro
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
    mem_limit: 1024m
    cpus: "1.0"

  beat:
    image: asset-graph-backend:${APP_VERSION:-0.1.0}
    restart: unless-stopped
    env_file: .env
    command: ["celery", "-A", "asset_graph.worker:celery_app", "beat", "--schedule=/tmp/celerybeat-schedule", "--loglevel=info"]
    depends_on:
      redis: { condition: service_healthy }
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
    depends_on: [api]
    mem_limit: 128m
    cpus: "0.2"
```

```caddyfile
:80 {
    encode zstd gzip
    request_body { max_size 50MB }

    handle /api/v1/runs/*/events {
        reverse_proxy api:8000 {
            flush_interval -1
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

---

## 8. 实现顺序与阶段验收

| 阶段 | 核心增量 | 最小验收 |
|---|---|---|
| **Phase 1（已完成基座）** | `models`/`guardrail`/`raw_store`/`rules`/`ingest`/`probe`/`dedupe`/`extract`/`correlate`/`export`/`runner`/`cli` + `mock_surface_lab` | 12/12 单测与 L3 E2E 通过 |
| **Phase 1.5（补齐本次 14 项内核能力）** | ① `block_layer` + 随机 `Host` 基线 + `http_substate`/`tcp_banner`；② 静态资源 Jaccard + `error_page_hash` + `match_reasons`；③ 真实 HTTP Method + Vue/React 路由表 + SourceMap `sources[]` + 多文档入口 + `frontend_intel`（白名单/错误码/env 对象）；④ 管控台指纹 + `legacy_hints` + `proxy_profile` + `customization_evidence` + `pivot_queries`；⑤ 微前端/SSO/错误形状服务边界/`auth_scheme`；⑥ 5 通道 C↔B + `b_side_feature_tags`；⑦ `js_snapshots` 差集与 `portscan`/`client`/`wayback` 导入器 | 扩充 `mock_surface_lab.py` 逐条验证 14 项产出字段与边全部准确 |
| **Phase 2（PG16 + API + Celery + Compose）** | SQLAlchemy/Alembic 13 表 + 视图、FastAPI `/api/v1`、Celery 四队列 + Beat、`FileImport` + `CT Logs` 插件、Docker Compose 启动 | Linux 4C8G 上一键起栈、跑通多项目定时巡检与 SSE 进度 |
| **Phase 3（Web 6 视图 + 被动源 + 通知）** | Vue 3 + Element Plus 6 视图 + 抽屉 5 Tab + 局部图谱 + 拆/合簇 + 一键横向反查 + `Passive DNS`/`Mapping API` + Webhook `instant`/`daily_digest` | 浏览器完成“看变化 → 研判 `triage_status` → 拆合/静音 → 发起横向反查”闭环 |
