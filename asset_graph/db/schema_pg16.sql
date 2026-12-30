-- asset_graph v2.0-lean PostgreSQL 16 schema (13 tables + v_cross_project_overlaps view)
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Data source & notification configs
CREATE TABLE source_configs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plugin_key       TEXT NOT NULL UNIQUE,
    display_name     TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    credentials_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    config_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    daily_quota      INTEGER NOT NULL DEFAULT 100,
    used_today       INTEGER NOT NULL DEFAULT 0,
    quota_reset_date DATE NOT NULL DEFAULT CURRENT_DATE,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Projects & scope bounds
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
    schedule_cron            TEXT,
    quiet_hours_utc          TEXT,
    max_qps                  INTEGER NOT NULL DEFAULT 5,
    max_requests_per_service INTEGER NOT NULL DEFAULT 40,
    max_daily_requests       INTEGER NOT NULL DEFAULT 8000,
    max_depth                SMALLINT NOT NULL DEFAULT 2,
    raw_retention_days       INTEGER NOT NULL DEFAULT 30,
    policy_json              JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Content-addressed raw evidence table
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

-- 4. Default fingerprint blacklist (anti-false-merge)
CREATE TABLE fingerprint_blacklist (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  UUID REFERENCES projects(id) ON DELETE CASCADE,
    sig_type    TEXT NOT NULL CHECK (sig_type IN ('favicon_mmh3','favicon_sha256','skeleton_hash','error_page_hash','error_shape','header_sig')),
    sig_value   TEXT NOT NULL,
    label       TEXT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (project_id, sig_type, sig_value)
);

-- 5. Fingerprint clusters
CREATE TABLE clusters (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id              UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    sig_type                TEXT NOT NULL,
    sig_value               TEXT NOT NULL,
    is_generic_default      BOOLEAN NOT NULL DEFAULT FALSE,
    manual_locked           BOOLEAN NOT NULL DEFAULT FALSE,
    match_reasons           JSONB NOT NULL DEFAULT '[]'::jsonb,
    representative_node_id  UUID,
    member_count            INTEGER NOT NULL DEFAULT 0,
    summary_json            JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, sig_type, sig_value)
);

-- 6. Asset graph nodes
CREATE TABLE nodes (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id           UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind                 TEXT NOT NULL CHECK (kind IN ('domain','ip','service','cert','endpoint','js_asset','clue')),
    canonical_key        TEXT NOT NULL,
    display_label        TEXT NOT NULL DEFAULT '',
    protocol             TEXT NOT NULL DEFAULT 'http' CHECK (protocol IN ('http','https','tcp','udp','na')),
    in_scope             BOOLEAN NOT NULL DEFAULT FALSE,
    scope_status         TEXT NOT NULL DEFAULT 'out_of_scope_clue' CHECK (scope_status IN ('in_scope','out_of_scope_clue','denied')),
    lifecycle            TEXT NOT NULL DEFAULT 'new' CHECK (lifecycle IN ('new','active','stale','gone','suppressed')),
    triage_status        TEXT NOT NULL DEFAULT 'untriaged' CHECK (triage_status IN ('untriaged','watching','investigating','reported','ignored')),
    liveness_tier        TEXT NOT NULL DEFAULT 'unknown' CHECK (liveness_tier IN ('unknown','unreachable','tcp_only','http_err_or_blank','auth_gated','biz_alive')),
    baseline_mode        TEXT NOT NULL DEFAULT 'unknown' CHECK (baseline_mode IN ('unknown','clean_404','uniform_403','hard_lock_all','soft_404','dynamic_404','probe_error')),
    status_class         TEXT NOT NULL DEFAULT 'unknown' CHECK (status_class IN ('unknown','ok_biz','spa_shell','soft_404','bare_server_404','framework_404','gateway_404','cdn_waf_404','generic_404','hard_block_403','app_auth_403','proxy_rule_403','redirect','http_4xx','server_error','non_http')),
    scan_decision        TEXT NOT NULL DEFAULT 'pending' CHECK (scan_decision IN ('pending','expand_js','probe_paths_safe','flag_middleware','flag_framework','flag_gateway','flag_auth_surface','flag_console','skip_path_enum','observe_only')),
    asset_category       TEXT NOT NULL DEFAULT 'unknown' CHECK (asset_category IN ('unknown','business_web','api_gateway','ops_console','monitoring_apm','registry_config','mq_console','cicd','debug_metrics','db_ui','unknown_edge')),
    side_tag             TEXT NOT NULL DEFAULT 'unknown' CHECK (side_tag IN ('unknown','c_side','b_side','shared_api','ops_infra')),
    auth_scheme          TEXT NOT NULL DEFAULT 'unknown' CHECK (auth_scheme IN ('unknown','sso_redirect','jwt_bearer','session_cookie','basic_auth','no_obvious_auth')),
    is_shadow_candidate  BOOLEAN NOT NULL DEFAULT FALSE,
    legacy_score         SMALLINT NOT NULL DEFAULT 0,
    confidence           SMALLINT NOT NULL DEFAULT 100 CHECK (confidence BETWEEN 0 AND 100),
    is_inferred          BOOLEAN NOT NULL DEFAULT FALSE,
    discovered_from_id   UUID,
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

-- 7. Relationship edges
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

-- 8. Suppression rules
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

-- 9. Scan runs
CREATE TABLE scan_runs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    trigger_type     TEXT NOT NULL CHECK (trigger_type IN ('manual','scheduled','import','retry')),
    mode             TEXT NOT NULL CHECK (mode IN ('full','incremental','passive_only','recorrelate','pivot_mapping')),
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','partial_failed','failed','cancelled','blocked_scope','retry_wait')),
    stats_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    seed_fanout_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    requests_used    INTEGER NOT NULL DEFAULT 0,
    error_summary    TEXT NOT NULL DEFAULT '',
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. BFS frontier queue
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
    status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','queued','running','retry_wait','done','skipped_scope','skipped_budget','circuit_open','skipped_suppressed','failed_permanent')),
    attempts       SMALLINT NOT NULL DEFAULT 0,
    last_error     TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_run_id, target_kind, target_key)
);

-- 11. Observations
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

-- 12. Structured JS snapshots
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

-- 13. Change events & alerts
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
        'console_exposed','console_inventory_harvested','origin_candidate_found','shadow_asset_found','b_side_feature_added','version_coexistence_found'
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

-- Cross-project overlaps view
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
