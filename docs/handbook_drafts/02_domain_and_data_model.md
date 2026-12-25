# 02. 领域模型、数据契约与状态机（Step 2）

> **前置依赖**：[00_context.md](./00_context.md)（v1.0）、[01_scope_and_adr.md](./01_scope_and_adr.md)（v1.0）
>
> **文档角色**：全系统的**单一事实来源（Single Source of Truth）**。后续 Step 3~7 中的规则引擎、API、前端字段、运维脚本和测试用例均必须严格引用本章的表名、字段名与枚举值。
>
> **状态**：已锁定（v1.0，2026-12-21）

---

## 1. 全局建模约定

1. **主键策略**：
   - 实体/配置表（低写入、需要对外暴露 ID）：`UUID DEFAULT gen_random_uuid()`（PG 16 原生，无额外扩展）。
   - 高频只增流水表（`observations`、`change_events`、`audit_logs`）：`BIGINT GENERATED ALWAYS AS IDENTITY`（降低索引体积与 B-Tree 碎片）。
2. **时间约定**：全部使用 `TIMESTAMPTZ`（强制 UTC 写入与存储），前端按浏览器本地时区展示。
3. **项目隔离**：除全局表（`settings`、`source_configs`、`api_tokens`、全局 `fingerprint_blacklist`）外，全部业务表携带 `project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE`。
4. **规范化键（`canonical_key`）**：在 `(project_id, kind, canonical_key)` 上建立唯一约束，**入库前必须严格执行归一化**：

| `kind` | `canonical_key` 规范化规则 | 示例 |
|---|---|---|
| `domain` | 转小写、去首尾空白与末尾 `.`、IDN 转 Punycode（ASCII）、去掉泛解析标记前缀 | `api.example.com` |
| `ip` | 标准压缩 IPv4 / IPv6（`ipaddress.ip_address().compressed`） | `203.0.113.10` / `2001:db8::1` |
| `service` | `scheme://host:port`（`scheme` 小写；默认端口 `http:80`/`https:443` 省略；IPv6 加 `[]`） | `https://api.example.com` / `http://203.0.113.10:8080` |
| `cert` | 叶子证书 DER 的 `sha256` 小写 64 位十六进制 | `a3f0...9c21` |
| `endpoint` | `<service_key> <METHOD_OR_ANY> <path_template>?<sorted_param_names>`（纯数字/UUID/MD5/Hex 长路径段折叠为 `{id}`；丢弃参数值） | `https://api.example.com ANY /api/v1/orders/{id}?page&size` |
| `js_asset` | 归一化完整 URL（去 query 中纯版本戳如 `?t=123`/`?_=456` 留 `?v=` 或记录在 `props.content_hash`） | `https://www.example.com/static/app.chunk.js` |
| `clue` | `<clue_type>:<lowercase_normalized_value>` | `env_host:test-api.example.com` / `api_version_set:/api:v1,v3` |

> **关键防脏规则**：路径里的参数**值**永远不进入 `endpoint.canonical_key`；出现用户 Token、Session ID、疑似敏感参数值时只保留参数名，避免把敏感值固化成索引键。

---

## 2. 统一枚举字典（唯一权威定义）

| 枚举名 | 允许值 |
|---|---|
| `scope_status` | `in_scope` \| `out_of_scope_clue` \| `denied` |
| `node_kind` | `domain` \| `ip` \| `service` \| `cert` \| `endpoint` \| `js_asset` \| `clue` |
| `node_lifecycle` | `new` \| `active` \| `stale` \| `gone` \| `suppressed` |
| `liveness_tier` | `unknown` \| `unreachable` \| `tcp_only` \| `http_err_or_blank` \| `auth_gated` \| `biz_alive` |
| `baseline_mode` | `unknown` \| `clean_404` \| `uniform_403` \| `soft_404` \| `dynamic_404` \| `probe_error` |
| `status_class` | `unknown` \| `ok_biz` \| `spa_shell` \| `soft_404` \| `bare_server_404` \| `framework_404` \| `gateway_404` \| `cdn_waf_404` \| `hard_block_403` \| `app_auth_403` \| `proxy_rule_403` \| `redirect` \| `server_error` \| `non_http` |
| `scan_decision` | `pending` \| `expand_js` \| `probe_paths_safe` \| `flag_middleware` \| `flag_framework` \| `flag_gateway` \| `flag_auth_surface` \| `skip_path_enum` \| `observe_only` |
| `edge_rel` | `resolves_to` \| `resolves_to_hist` \| `cname_to` \| `serves` \| `redirects_to` \| `presents_cert` \| `cert_mentions` \| `loads_js` \| `references` \| `exposes_endpoint` \| `same_fingerprint` \| `env_pair` \| `custom_sig_group` \| `c_b_hint` \| `discovered_by_clue` |
| `clue_type` | `env_host` \| `api_prefix` \| `api_version_set` \| `b_side_keyword` \| `error_package` \| `custom_header` \| `third_party_sdk` \| `sourcemap_ref` \| `openapi_ref` \| `auth_field_hint` \| `wildcard_dns` |
| `probe_kind` | `dns` \| `tls` \| `http_root` \| `http_baseline` \| `http_favicon` \| `http_js` \| `http_openapi` \| `passive_api` \| `file_import` |
| `scan_status` | `pending` \| `running` \| `retry_wait` \| `completed` \| `partial_failed` \| `failed` \| `cancelled` \| `blocked_scope` |
| `frontier_status` | `pending` \| `queued` \| `running` \| `retry_wait` \| `done` \| `skipped_scope` \| `skipped_suppressed` \| `skipped_budget` \| `circuit_open` \| `failed_permanent` |
| `suppression_action` | `hide_in_default` \| `mute_alerts` \| `skip_probe` |
| `change_severity` | `info` \| `low` \| `medium` \| `high` \| `critical_signal` |
| `change_type` | `node_added` \| `node_removed` \| `node_resurfaced` \| `liveness_changed` \| `status_class_changed` \| `baseline_mode_changed` \| `cert_changed` \| `fingerprint_cluster_changed` \| `js_bundle_changed` \| `endpoint_added` \| `openapi_exposed` \| `sourcemap_declared` \| `env_clue_added` |

> 说明：`change_severity` 中的 `critical_signal` 仅表示**资产面变化值得优先人工确认**，不代表漏洞定级。

---

## 3. PostgreSQL 16 完整 DDL

```sql
-- 需 PostgreSQL 16；启用 pg_trgm 支持域名/路径子串模糊检索
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ============================================================
-- 1. 全局配置与认证
-- ============================================================
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,              -- 例如: global_pause, default_retention_days
    value_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE api_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    token_prefix    TEXT NOT NULL,             -- 仅前 8 位供展示识别
    token_sha256    CHAR(64) NOT NULL UNIQUE,  -- 不存明文
    role            TEXT NOT NULL DEFAULT 'readonly' CHECK (role IN ('readonly', 'operator')),
    project_ids     UUID[] NOT NULL DEFAULT '{}', -- 空数组表示全部项目
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    last_used_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE source_configs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plugin_key       TEXT NOT NULL UNIQUE,     -- file_import | ct_crtsh | ct_certspotter | pdns_generic | mapping_fofa | mapping_hunter | mapping_quake | mapping_shodan | webhook_generic
    display_name     TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    credentials_enc  BYTEA,                    -- Fernet 加密密文（主密钥来自环境变量）
    config_json      JSONB NOT NULL DEFAULT '{}'::jsonb, -- 非敏感配置：timeout, cache_ttl_sec, max_pages
    daily_quota      INTEGER NOT NULL DEFAULT 100 CHECK (daily_quota >= 0),
    used_today       INTEGER NOT NULL DEFAULT 0 CHECK (used_today >= 0),
    quota_reset_date DATE NOT NULL DEFAULT CURRENT_DATE,
    last_status      TEXT NOT NULL DEFAULT 'never',
    last_error       TEXT NOT NULL DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- 2. 项目与授权 Scope
-- ============================================================
CREATE TABLE projects (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                    TEXT NOT NULL UNIQUE,
    description             TEXT NOT NULL DEFAULT '',
    owner_id                TEXT NOT NULL DEFAULT 'admin',
    allowed_hosts           TEXT[] NOT NULL DEFAULT '{}',   -- 如 {'*.example.com','api.example.net'}
    allowed_cidrs           TEXT[] NOT NULL DEFAULT '{}',   -- CIDR 字符串数组
    denied_hosts            TEXT[] NOT NULL DEFAULT '{}',   -- 最高优先级排除列表
    allowed_ports           INTEGER[] NOT NULL DEFAULT '{80,443,8080,8443}',
    allowed_methods         TEXT[] NOT NULL DEFAULT '{GET,HEAD,OPTIONS}',
    allow_private_ips       BOOLEAN NOT NULL DEFAULT FALSE, -- 仅本地靶场/授权内网开启
    verify_tls              BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at              TIMESTAMPTZ NOT NULL,           -- 必填：授权到期时间
    paused                  BOOLEAN NOT NULL DEFAULT FALSE,
    schedule_cron           TEXT,                           -- 如 '0 2 * * *'（UTC）；NULL=仅手动
    max_qps                 INTEGER NOT NULL DEFAULT 5 CHECK (max_qps > 0 AND max_qps <= 50),
    max_requests_per_service INTEGER NOT NULL DEFAULT 25 CHECK (max_requests_per_service > 0),
    max_daily_requests      INTEGER NOT NULL DEFAULT 5000 CHECK (max_daily_requests > 0),
    max_depth               SMALLINT NOT NULL DEFAULT 2 CHECK (max_depth BETWEEN 0 AND 4),
    max_nodes_budget        INTEGER NOT NULL DEFAULT 50000 CHECK (max_nodes_budget > 0),
    raw_retention_days      INTEGER NOT NULL DEFAULT 30 CHECK (raw_retention_days >= 1),
    policy_json             JSONB NOT NULL DEFAULT '{}'::jsonb, -- js 上限、favicon 开关等扩展项
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- 3. 原始证据内容寻址表（文件位于 data/raw/<h0:2>/<h2:4>/<sha256>.zst）
-- ============================================================
CREATE TABLE raw_blobs (
    sha256        CHAR(64) PRIMARY KEY,
    storage_path  TEXT NOT NULL,               -- 相对 data/raw 的 POSIX 路径
    content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
    size_raw      INTEGER NOT NULL CHECK (size_raw >= 0),
    size_zst      INTEGER NOT NULL CHECK (size_zst >= 0),
    is_redacted   BOOLEAN NOT NULL DEFAULT TRUE,
    pinned        BOOLEAN NOT NULL DEFAULT FALSE, -- TRUE 免受 TTL GC 删除
    state         TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'pending_delete')),
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_raw_blobs_gc ON raw_blobs(expires_at) WHERE pinned = FALSE AND state = 'active';

-- ============================================================
-- 4. 指纹聚类与默认指纹黑名单
-- ============================================================
CREATE TABLE fingerprint_blacklist (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  UUID REFERENCES projects(id) ON DELETE CASCADE, -- NULL=全局黑名单
    sig_type    TEXT NOT NULL CHECK (sig_type IN ('favicon_mmh3', 'favicon_sha256', 'skeleton_hash', 'error_shape', 'header_sig')),
    sig_value   TEXT NOT NULL,
    label       TEXT NOT NULL,                 -- 如 'nginx-default-404' / 'cloudflare-block'
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE NULLS NOT DISTINCT (project_id, sig_type, sig_value)
);

CREATE TABLE clusters (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id              UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    sig_type                TEXT NOT NULL,
    sig_value               TEXT NOT NULL,
    is_generic_default      BOOLEAN NOT NULL DEFAULT FALSE, -- 命中黑名单时仅标噪声分组，不合并业务簇
    representative_node_id  UUID,              -- 在 nodes 建表后补 FK
    member_count            INTEGER NOT NULL DEFAULT 0,
    summary_json            JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, sig_type, sig_value)
);
CREATE INDEX idx_clusters_project ON clusters(project_id, member_count DESC);

-- ============================================================
-- 5. 核心资产图（节点 + 关系边）
-- ============================================================
CREATE TABLE nodes (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id           UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind                 TEXT NOT NULL CHECK (kind IN ('domain','ip','service','cert','endpoint','js_asset','clue')),
    canonical_key        TEXT NOT NULL,
    display_label        TEXT NOT NULL DEFAULT '',
    scope_status         TEXT NOT NULL DEFAULT 'out_of_scope_clue'
                         CHECK (scope_status IN ('in_scope','out_of_scope_clue','denied')),
    lifecycle            TEXT NOT NULL DEFAULT 'new'
                         CHECK (lifecycle IN ('new','active','stale','gone','suppressed')),
    liveness_tier        TEXT NOT NULL DEFAULT 'unknown'
                         CHECK (liveness_tier IN ('unknown','unreachable','tcp_only','http_err_or_blank','auth_gated','biz_alive')),
    baseline_mode        TEXT NOT NULL DEFAULT 'unknown'
                         CHECK (baseline_mode IN ('unknown','clean_404','uniform_403','soft_404','dynamic_404','probe_error')),
    status_class         TEXT NOT NULL DEFAULT 'unknown'
                         CHECK (status_class IN ('unknown','ok_biz','spa_shell','soft_404','bare_server_404','framework_404','gateway_404','cdn_waf_404','hard_block_403','app_auth_403','proxy_rule_403','redirect','server_error','non_http')),
    scan_decision        TEXT NOT NULL DEFAULT 'pending'
                         CHECK (scan_decision IN ('pending','expand_js','probe_paths_safe','flag_middleware','flag_framework','flag_gateway','flag_auth_surface','skip_path_enum','observe_only')),
    cluster_id           UUID REFERENCES clusters(id) ON DELETE SET NULL,
    is_representative    BOOLEAN NOT NULL DEFAULT FALSE,
    priority_score       INTEGER NOT NULL DEFAULT 0,
    priority_reasons     JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags                 TEXT[] NOT NULL DEFAULT '{}',
    starred              BOOLEAN NOT NULL DEFAULT FALSE,
    user_note            TEXT NOT NULL DEFAULT '',
    consecutive_failures SMALLINT NOT NULL DEFAULT 0,
    source_set           TEXT[] NOT NULL DEFAULT '{}',  -- 来源列表，如 {'ct_crtsh','probe_tls','extract_js'}
    props                JSONB NOT NULL DEFAULT '{}'::jsonb, -- 标题/技术栈/ip 段/san/favicon/包名/参数名等
    first_seen           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_probed_at       TIMESTAMPTZ,
    next_probe_at        TIMESTAMPTZ,
    UNIQUE (project_id, kind, canonical_key)
);

ALTER TABLE clusters
    ADD CONSTRAINT fk_clusters_rep_node
    FOREIGN KEY (representative_node_id) REFERENCES nodes(id) ON DELETE SET NULL;

CREATE INDEX idx_nodes_project_filter
    ON nodes(project_id, kind, scope_status, lifecycle, priority_score DESC);
CREATE INDEX idx_nodes_project_next_probe
    ON nodes(project_id, next_probe_at)
    WHERE scope_status = 'in_scope' AND lifecycle <> 'suppressed';
CREATE INDEX idx_nodes_cluster ON nodes(cluster_id) WHERE cluster_id IS NOT NULL;
CREATE INDEX idx_nodes_key_trgm ON nodes USING gin (canonical_key gin_trgm_ops);
CREATE INDEX idx_nodes_props_gin ON nodes USING gin (props jsonb_path_ops);
CREATE INDEX idx_nodes_tags_gin ON nodes USING gin (tags);

CREATE TABLE edges (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    src_id        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    dst_id        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rel           TEXT NOT NULL CHECK (rel IN (
        'resolves_to','resolves_to_hist','cname_to','serves','redirects_to',
        'presents_cert','cert_mentions','loads_js','references','exposes_endpoint',
        'same_fingerprint','env_pair','custom_sig_group','c_b_hint','discovered_by_clue'
    )),
    source        TEXT NOT NULL,               -- ingest | probe_dns | probe_tls | probe_http | extract_js | extract_openapi | correlate | passive_*
    confidence    SMALLINT NOT NULL DEFAULT 80 CHECK (confidence BETWEEN 0 AND 100),
    evidence_ref  TEXT NOT NULL,               -- 如 'obs:10294' 或 'raw:a3/f0/a3f0...zst' 或 'import:seeds.txt:12'
    meta          JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, src_id, dst_id, rel, source)
);
CREATE INDEX idx_edges_src ON edges(project_id, src_id, rel) WHERE is_active = TRUE;
CREATE INDEX idx_edges_dst ON edges(project_id, dst_id, rel) WHERE is_active = TRUE;

-- ============================================================
-- 6. 误报与噪声抑制规则
-- ============================================================
CREATE TABLE suppression_rules (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id   UUID REFERENCES projects(id) ON DELETE CASCADE, -- NULL=全局规则
    name         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    match_json   JSONB NOT NULL,               -- 例: {"kind":"service","status_class":"cdn_waf_404","key_regex":"^https://cdn\\."}
    action       TEXT NOT NULL CHECK (action IN ('hide_in_default','mute_alerts','skip_probe')),
    hit_count    INTEGER NOT NULL DEFAULT 0,
    reason       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- 7. 扫描批次、展开队列与观察流水
-- ============================================================
CREATE TABLE scan_runs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    trigger_type     TEXT NOT NULL CHECK (trigger_type IN ('manual','scheduled','import','retry')),
    mode             TEXT NOT NULL CHECK (mode IN ('full','incremental','passive_only','recorrelate')),
    status           TEXT NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending','running','retry_wait','completed','partial_failed','failed','cancelled','blocked_scope')),
    stats_json       JSONB NOT NULL DEFAULT '{}'::jsonb, -- seeds, probed, new_nodes, clusters, errors, requests_used
    requests_used    INTEGER NOT NULL DEFAULT 0,
    error_summary    TEXT NOT NULL DEFAULT '',
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_scan_runs_project ON scan_runs(project_id, created_at DESC);

CREATE TABLE frontier_items (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id     UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    target_kind     TEXT NOT NULL CHECK (target_kind IN ('domain','service','js_asset','openapi')),
    target_key      TEXT NOT NULL,
    depth           SMALLINT NOT NULL DEFAULT 0,
    priority        INTEGER NOT NULL DEFAULT 0,
    source_ref      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','queued','running','retry_wait','done','skipped_scope','skipped_suppressed','skipped_budget','circuit_open','failed_permanent')),
    attempts        SMALLINT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    last_error      TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_run_id, target_kind, target_key)
);
CREATE INDEX idx_frontier_pick ON frontier_items(scan_run_id, status, priority DESC, depth ASC)
    WHERE status IN ('pending','retry_wait');

CREATE TABLE observations (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id         UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id        UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    node_id            UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    probe_kind         TEXT NOT NULL CHECK (probe_kind IN ('dns','tls','http_root','http_baseline','http_favicon','http_js','http_openapi','passive_api','file_import')),
    method             TEXT NOT NULL DEFAULT '',
    url                TEXT NOT NULL DEFAULT '',
    status             INTEGER,
    error_kind         TEXT NOT NULL DEFAULT 'ok', -- ok | timeout | conn_refused | tls_error | reset | too_large | blocked_scope | rate_limited
    latency_ms         INTEGER,
    headers_redacted   JSONB NOT NULL DEFAULT '{}'::jsonb,
    body_len           INTEGER NOT NULL DEFAULT 0,
    raw_sha256         CHAR(64) REFERENCES raw_blobs(sha256) ON DELETE SET NULL,
    skeleton_hash      TEXT,
    redirect_location  TEXT,
    meta               JSONB NOT NULL DEFAULT '{}'::jsonb, -- dns answers, cert san, baseline diffs 等
    observed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_obs_node_time ON observations(node_id, observed_at DESC);
CREATE INDEX idx_obs_project_time ON observations(project_id, observed_at DESC);

-- ============================================================
-- 8. 变更事件与审计日志
-- ============================================================
CREATE TABLE change_events (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id    UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    node_id        UUID REFERENCES nodes(id) ON DELETE SET NULL,
    dedup_key      TEXT NOT NULL,              -- 幂等键：防同一批次重复告警
    change_type    TEXT NOT NULL CHECK (change_type IN (
        'node_added','node_removed','node_resurfaced','liveness_changed','status_class_changed',
        'baseline_mode_changed','cert_changed','fingerprint_cluster_changed','js_bundle_changed',
        'endpoint_added','openapi_exposed','sourcemap_declared','env_clue_added'
    )),
    severity       TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical_signal')),
    summary        TEXT NOT NULL,
    diff_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    acknowledged   BOOLEAN NOT NULL DEFAULT FALSE,
    notified_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, dedup_key)
);
CREATE INDEX idx_changes_unread ON change_events(project_id, acknowledged, created_at DESC);

CREATE TABLE audit_logs (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor        TEXT NOT NULL,                -- 'admin' | 'token:<prefix>' | 'system'
    action       TEXT NOT NULL,                -- scope.update | kill_switch.on | source_key.update | export.download ...
    project_id   UUID,
    detail_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_ip    TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_time ON audit_logs(created_at DESC);
```

### 3.1 `props JSONB` 约定摘要（按 `node_kind`）

| `kind` | 推荐字段（只存实测，不臆造） |
|---|---|
| `domain` | `is_wildcard`, `apex_domain`, `env_tag` (`dev`/`test`/`uat`/`pre`/`gray`/`prod`/`unknown`) |
| `ip` | `version` (`4`/`6`), `subnet_24`, `is_private`, `asn`, `org`（来自可选测绘/GeoIP） |
| `service` | `scheme`, `host`, `port`, `title`, `server`, `tech[]`, `favicon_mmh3`, `favicon_sha256`, `skeleton_hash`, `header_order_sig`, `custom_headers[]`, `error_shape_sig`, `error_shape_deviation`, `open_api_detected`, `content_type`, `body_len`, `cdn_waf_vendor` |
| `cert` | `subject_cn`, `issuer_cn`, `san_list[]`, `not_before`, `not_after`, `serial`, `self_signed` |
| `endpoint` | `method`, `path_template`, `service_prefix`, `api_version`, `param_names[]`, `auth_hint` |
| `js_asset` | `content_sha256`, `size_bytes`, `is_chunk`, `sourcemap_url`, `extracted_endpoint_count`, `extracted_host_count`, `b_side_hits[]` |
| `clue` | `clue_type`, `value`, `evidence_snippet_redacted` |

### 3.2 迁移与分区演进策略

- **迁移规范**：统一走 **Alembic**，生产升级遵循 `Expand → Migrate → Contract`（先加可空列/新表 → 双写/回填 → 确认稳定后再删旧列），每次迁移前自动 `pg_dump`。
- **升级触发条件**：当 `observations` 表超过 `2,000 万行` 或单表大小 `> 20 GB` 时，切换为按月声明式范围分区（`PARTITION BY RANGE (observed_at)`），并对超过保留期的旧分区直接 `DROP TABLE` 替代慢 `DELETE`。

---

## 4. `data/raw/` 存储布局、脱敏与 GC

### 4.1 落盘布局与原子写入

```text
/var/lib/asset-graph/raw/
└── a3/
    └── f0/
        └── a3f0...9c21.zst    # zstd 压缩后的已脱敏原始载荷
```

写入流程（幂等且崩溃安全）：
1. 采集到响应后，先在内存按 `Content-Type` 截断（默认 HTML `512 KiB`、JS `2 MiB`、favicon `64 KiB`）；
2. 对请求/响应头和疑似凭据正文执行脱敏（`Authorization`、`Cookie`、`Set-Cookie` 值、`X-API-Key`、JWT、常见密钥正则 → `[REDACTED]`）；
3. 计算脱敏后字节的 `sha256`，若 `raw_blobs` 已存在则仅更新 `last_seen` 与 `expires_at`（`GREATEST`）；
4. 否则写入同目录 `.tmp.<uuid>` → `zstd` 压缩 → `flush + fsync` → `os.replace` 原子重命名 → `INSERT ... ON CONFLICT DO NOTHING`。

### 4.2 GC 清理任务（每日低峰运行，安全不误删）

1. 找出 `pinned = FALSE AND state = 'active' AND expires_at < NOW()`，且不被任何**未确认的 `change_events`** 或 **星标节点**引用的行；
2. 事务内将目标行标记 `state = 'pending_delete'`；
3. 删除对应磁盘 `.zst` 文件（文件已不存在视为幂等成功）；
4. 删除 `raw_blobs` 中 `state = 'pending_delete'` 行（`observations.raw_sha256` 自动 `ON DELETE SET NULL`，元数据永不丢失！）。

---

## 5. 核心状态机

### 5.1 巡检任务 `scan_runs.status`

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> running: Worker 领取
    pending --> blocked_scope: 项目过期或暂停
    pending --> cancelled: 手动取消
    running --> retry_wait: 全局背压或临时故障
    retry_wait --> running: 退避到期
    running --> completed: 全部处理完且无失败
    running --> partial_failed: 完成但含失败子项
    running --> failed: 致命错误且重试耗尽
    running --> cancelled: Kill Switch 或手动停止
    running --> blocked_scope: 运行中项目到期
```

### 5.2 资产节点 `nodes.lifecycle`（防网络抖动产生假消失告警）

```mermaid
stateDiagram-v2
    [*] --> new: 首次发现
    new --> active: 首次探测成功或确认存在
    active --> active: 正常存活
    active --> stale: 连续 2 次探测失败
    stale --> active: 恢复正常 (记 node_resurfaced 或恢复)
    stale --> gone: 连续 5 次探测失败 (发出 node_removed)
    gone --> active: 再次出现 (发出 node_resurfaced)
    new --> suppressed: 命中抑制规则或人工忽略
    active --> suppressed: 命中抑制规则或人工忽略
    suppressed --> active: 取消抑制
```

### 5.3 队列项 `frontier_items.status`

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> skipped_scope: 命中 DENIED 或 OUT_OF_SCOPE
    pending --> skipped_suppressed: 命中 skip_probe 抑制规则
    pending --> skipped_budget: 超过项目/批次/深度预算
    pending --> queued: 通过校验投递 Celery
    queued --> running: Worker 执行
    running --> done: 成功
    running --> retry_wait: 超时或 5xx (attempts < 3)
    running --> circuit_open: 单目标连续触发 429/重置/超阈值失败
    circuit_open --> retry_wait: 冷却期结束
    retry_wait --> queued: 到期重投
    running --> failed_permanent: 非法格式或重试耗尽
```

---

## 6. 幂等键与重跑安全性总表

| 写入对象 | 唯一约束 / 幂等策略 | 重跑结果 |
|---|---|---|
| `nodes` | `UNIQUE (project_id, kind, canonical_key)` | 原地 `UPSERT`：合并 `source_set`、刷新 `last_seen`，不覆盖人工 `tags/starred/user_note` |
| `edges` | `UNIQUE (project_id, src_id, dst_id, rel, source)` | 刷新 `last_seen` 和 `is_active = TRUE`，不产生重复边 |
| `clusters` | `UNIQUE (project_id, sig_type, sig_value)` | 重算 `member_count` 与代表节点 |
| `raw_blobs` | `PRIMARY KEY (sha256)` | 内容一致只存一份文件，避免每日巡检磁盘爆炸 |
| `frontier_items` | `UNIQUE (scan_run_id, target_kind, target_key)` | 中断后恢复或同批次重复提取不会重复排队 |
| `change_events` | `UNIQUE (project_id, dedup_key)` | `dedup_key = f"{scan_run_id}:{node_id}:{change_type}:{new_digest}"` 或周期内状态指纹，避免同一变化刷屏通知 |

---

## 7. Step 2 确认记录（已拍板）

- [x] 15 张核心表结构（含 `js_asset`、`fingerprint_blacklist`、`suppression_rules`、`raw_blobs`、`change_events`）
- [x] 节点防抖阈值：连续 `2` 次失败标 `stale`、连续 `5` 次失败标 `gone`
- [x] `raw_blobs` 采用**落盘前脱敏**（敏感头/Token 打码 `[REDACTED]`）
