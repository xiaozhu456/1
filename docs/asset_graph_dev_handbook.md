# `asset_graph` 开发手册（Linux 版）

> **定位**：基于《怎么做好资产信息收集（资产发现不是枚举是展开）》构建的轻量级资产展开、降噪、去重与关联图谱系统，作为当前仓库 [`loop_pentest`](../README.md) 的**上游喂料层**。
>
> **目标平台**：Linux（Ubuntu 22.04+ / Debian 12+ / WSL2，Python `>= 3.11`，MVP 核心零第三方运行时依赖）。

---

## 1. 核心设计理念（文章 → 工程映射）

| 文章核心观点 | 本系统工程落地 |
|---|---|
| 种子不是资产，要展开成一张网 | 事件驱动的 BFS 展开队列（`frontier`），受 `scope`、深度和请求预算严格约束 |
| 先降噪再用数据；“活着”不是布尔值 | 响应留存原文 + 4 级存活分级（`tcp_only` / `http_err_or_blank` / `auth_gated` / `biz_alive`） |
| 404 不能直接扔，403 要看谁拦的 | 扫描前发 3~5 条随机路径基线探针 + 规则表归属分类（裸中间件 / 框架 / 网关 / CDN-WAF / 软 404） |
| 几千条资产压成几十个真实系统 | `favicon` + 页面骨架 + 响应头 + 错误结构指纹聚类，每簇选举 1 个代表资产 |
| 二级业务目录靠读和推，前端反推后端 | HTML/JS/异步 chunk/OpenAPI 解析：提取 API 前缀、微服务边界、多版本 `/v1/v2/v3`、多环境地址、SourceMap 声明、C↔B 线索 |
| 影子/边缘/测试/老系统/反代与二开 | TLS 证书 SAN 展开、自定义头与错误 JSON 形状偏差检测、`dev/test/uat/pre/gray` 命名识别 |
| 关联编排：孤立点是噪声，连起来是情报 | SQLite 关系图记录同 IP、同证书、同指纹、同自定义头、环境配对、C↔B 引用，输出可解释 `reasons[]` |
| 思路是人的，执行是 AI 的，平台是连线 | `asset_graph` 负责铺面、降噪、建图与排序；`loop_pentest` 负责单代表目标深挖 |

### 与现有 `loop_pentest` 的分工边界

- **`asset_graph`（本手册）**：只做**发现、基线分类、指纹聚类、线索提取、关联建图、优先级排序**。
- **`loop_pentest`（已有）**：接收 `loop_samples.json` 中的代表入口和种子端点，执行双层 AI 深度评估。
- **两个必须避开的耦合点**：
  1. 现有 [`loop_pentest/observer.py`](../loop_pentest/observer.py) 会忽略 `404` 响应；**资产收集层必须完整保留 `403` / `404` 响应与响应头**用于归属分类。
  2. 现有 [`loop_pentest/guardrail.py`](../loop_pentest/guardrail.py) 的 `ObservedExchange` 不包含响应头与 TLS 证书；`asset_graph` 使用独立的 `HttpObservation` / `TlsCertInfo` 模型，不破坏 `loop_pentest` 现有代码与测试。

---

## 2. 硬性边界与安全卫生规范

1. **授权范围硬拦截**：所有主动请求必须经过 `asset_graph.guardrail.AssetScopeGuard`，校验域名/通配符/CIDR、端口、HTTP 方法、全局 QPS、单服务预算与总请求预算。
2. **越界线索“只记不扫”**：从 TLS SAN、JS、重定向、OpenAPI 中提取到的非授权域名照常入库并建边，标记 `in_scope = 0`（`out_of_scope_clue`），**禁止进入主动探测队列**。
3. **私网与本地回环保护**：DNS 解析后校验目标 IP，默认拒绝 loopback / link-local / RFC1918 私网地址；仅在授权内网或本地 Mock 靶场测试时通过 `scope.json` 显式配置 `"allow_private_ips": true`。
4. **先落盘再计算 + 证据指针**：响应原文和输入清单统一写入 `runs/<job>/raw/`，节点和边必须携带 `evidence_ref`（如 `raw/obs_00012.txt` 或 `raw/seeds.txt:3`），不留无来源推断。
5. **敏感信息脱敏**：Cookie、`Authorization`、疑似硬编码 token/secret 在落库和导出报告前一律替换为 `[REDACTED]`，只保留字段名与出现位置。
6. **只做只读资产探测**：MVP 仅允许 `GET` / `HEAD` / `OPTIONS`（默认禁止 `POST` / `PUT` / `PATCH` / `DELETE`），不内置利用、爆破、WAF 绕过或越权测试功能。
7. **无 `shell=True`**：后续如在 Linux 上调用外部工具（例如 `openssl` 或种子导入管道），必须使用参数数组形式或通过文件/stdin 解耦。

### MVP 明确不做（防烂尾清单）

- 不写 Web 前端 / 大屏 / 交互式图谱 UI（先出 `report.md` + `graph.json`）。
- 不上 Neo4j / Postgres / Redis / Celery / Docker 编排（先 SQLite 单文件）。
- 不重造子域爆破、全端口扫描、目录爆破（外部工具结果通过文件导入）。
- MVP（M0~M2）不接入 LLM（确定性代码优先，稳定、便宜、可单测）。

---

## 3. Linux 目标环境与运行规范

### 3.1 环境要求

- OS：Ubuntu 22.04+ / Debian 12+ / CentOS Stream 9+ / WSL2（x86_64 或 arm64）
- Python：`>= 3.11`（含 `venv`、`sqlite3`、`ssl`、`urllib`）
- 可选系统工具：
  - `openssl`：用于在自签名证书或 `verify_tls=false` 场景下解析二进制证书的 SAN 字段（无 `openssl` 时退化为仅记录证书 SHA256 与可验证字段）
  - 外部种子来源（可选，非强依赖）：任意能输出纯文本域名/URL 或 `httpx -jsonl` 格式的工具输出文件

### 3.2 初始化命令（Linux）

```bash
# 1. 基础检查
uname -a
python3 --version
openssl version 2>/dev/null || echo "openssl not found (optional)"

# 2. 创建并激活虚拟环境
python3 -m venv .venv
source .venv/bin/activate

# 3. 本地可编辑安装（同步更新 pyproject.toml 后执行）
pip install --no-build-isolation --no-deps -e .

# 4. 确认入口可用
asset-graph --help
python3 -m unittest discover -s tests -p "test_asset_graph*.py" -v
```

### 3.3 目录与权限约定

```text
<repo>/
├── asset_graph/                 # 资产图谱核心包（纯标准库）
├── loop_pentest/                # 既有深度评估引擎（保持独立）
├── docs/
│   └── asset_graph_dev_handbook.md
├── benchmarks/
│   └── mock_surface_lab.py      # 本地多服务 Mock 靶场（无外网验收）
├── tests/
│   └── test_asset_graph_*.py
└── runs/                        # 运行期产物（建议加入 .gitignore，umask 077）
    └── <project>/<run_id>/
        ├── raw/                 # 原始响应/导入文件快照（证据源文件）
        ├── state.db             # SQLite 状态库（WAL 模式）
        ├── report.md            # 人类可读降噪与关联报告
        ├── graph.json           # 全量节点与关系边
        └── loop_samples.json    # 导出给 loop-pentest --samples-file 的代表目标
```

建议在 Linux 运行前设置：

```bash
umask 077          # 保护 raw/ 与 state.db 仅当前用户可读
ulimit -n 4096     # 适当提高文件描述符上限
```

---

## 4. 总体架构与数据流

```mermaid
flowchart LR
    A["输入种子 (seeds.txt / httpx.jsonl / urls)"] --> B["ingest: 规范化与 Scope 分流"]
    B --> C["frontier 队列 (SQLite)"]
    C --> D["probe: TCP/TLS SAN + 随机路径基线 + 403/404 分类"]
    D --> E["dedupe: favicon / 骨架 / 响应头 / 错误形状聚类"]
    E --> F["extract: HTML / JS / chunk / OpenAPI / 环境与 C↔B 线索"]
    F -->|"in-scope 新线索回流 (depth + 1)"| C
    F --> G["correlate: 关联建边 + 可解释优先级打分"]
    G --> H["export: report.md / graph.json / loop_samples.json"]
    H --> I["loop_pentest (下游深挖)"]
```

---

## 5. 包结构与模块契约

```text
asset_graph/
├── __init__.py
├── models.py              # 不可变/结构化数据模型与枚举
├── guardrail.py           # 授权范围、DNS IP 校验、限流、预算、脱敏
├── db.py                  # SQLite WAL 存储、幂等 upsert、raw 原子落盘
├── ingest.py              # seeds.txt / httpx.jsonl / URL 列表导入与规范化
├── probe.py               # TCP/HTTP 探测、TLS SAN、基线探针、403/404 分类
├── dedupe.py              # 指纹计算、二开错误结构检测、并查集聚类与代表选举
├── extract.py             # HTML/JS/chunk/OpenAPI/SourceMap 声明/环境域/B端线索
├── correlate.py           # 跨资产关联边生成与可解释优先级评分
├── export.py              # report.md / graph.json / loop_samples.json / diff
├── cli.py                 # CLI 入口（init/run/resume/report/export/diff）与信号处理
└── rules/
    └── signatures.json    # 可扩展的 403/404/网关/框架/标准错误结构规则
```

### 各模块最小接口

| 模块 | 核心对象 / 函数 | 职责边界 |
|---|---|---|
| `models.py` | `ScopeConfig`, `HttpObservation`, `TlsCertInfo`, `BaselineProfile`, `AssetNode`, `AssetEdge`, `ClusterRecord`, `PriorityItem` | 所有模块共享的数据契约，无 I/O |
| `guardrail.py` | `AssetScopeGuard.check_and_acquire(method, url, service_key)`, `redact_secrets(text)`, `redact_headers(headers)` | 独立硬拦截层；解析 IP 后二次校验；全局滑窗 QPS + 单服务预算 + 总预算 |
| `db.py` | `AssetStore`（`upsert_node`, `upsert_edge`, `save_observation`, `enqueue`, `pop_pending`, `mark_frontier`, `write_raw`） | SQLite WAL + `busy_timeout=5000`；支持崩溃后 `resume` |
| `ingest.py` | `load_seeds(path, fmt="auto")` | 自动识别纯文本 / `httpx` JSONL / URL 列表；host 小写、去默认端口、去重、落盘 `raw/` |
| `probe.py` | `probe_service(url, guard, store, rules)`, `fetch_tls_cert(host, port)`, `run_baseline_probes(...)`, `classify_response(...)` | 一次服务探测产出：存活分级 + 证书/SAN + 随机路径基线 + 403/404 归属 + favicon |
| `dedupe.py` | `compute_skeleton_hash(body)`, `compute_favicon_mmh3(raw)`, `detect_error_shape_deviation(body, headers)`, `cluster_services(store)` | 纯函数指纹 + 并查集聚类 + 每簇代表选举 |
| `extract.py` | `extract_html_clues(...)`, `extract_js_clues(...)`, `parse_openapi_doc(...)`, `infer_service_prefixes(...)` | 提取 JS/chunk/API/多版本/多环境域/B端关键词/SourceMap 声明/报错包名，敏感值脱敏 |
| `correlate.py` | `build_correlation_edges(store)`, `score_priorities(store)` | 自动补充 `same_ip` / `same_cert` / `env_pair` / `custom_header_group` / `c_b_hint` 与 `reasons[]` |
| `export.py` | `export_report_md(...)`, `export_graph_json(...)`, `export_loop_samples_json(...)`, `diff_runs(old_db, new_db)` | 报告渲染、全量图导出、严格兼容 `loop_pentest` 的样本导出 |
| `cli.py` | `asset-graph {init,run,resume,report,export,diff}` | 注册 `SIGINT`/`SIGTERM` 处理器，优雅保存进度并退出 |

---

## 6. 核心配置与存储 Schema

### 6.1 `scope.json` 模板

```json
{
  "project": "demo-target",
  "allowed_hosts": ["*.example.internal", "127.0.0.1"],
  "allowed_schemes": ["http", "https"],
  "allowed_ports": [80, 443, 8080, 8443],
  "blocked_ports": [],
  "allowed_methods": ["GET", "HEAD", "OPTIONS"],
  "allow_private_ips": false,
  "verify_tls": true,
  "max_qps": 5,
  "max_requests_per_service": 25,
  "max_total_requests": 500,
  "max_depth": 2,
  "max_js_files_per_service": 15,
  "max_body_bytes": 524288,
  "request_timeout_sec": 6.0,
  "baseline_probe_count": 3,
  "concurrency": 4,
  "user_agent": "asset-graph/0.1 (authorized-inventory)"
}
```

### 6.2 SQLite Schema（`state.db`）

```sql
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id                TEXT PRIMARY KEY,       -- "<kind>:<normalized_key>"
    kind              TEXT NOT NULL,          -- domain | ip | service | cert | endpoint | clue
    key               TEXT NOT NULL,
    in_scope          INTEGER NOT NULL DEFAULT 0,
    liveness_tier     TEXT NOT NULL DEFAULT 'unknown',
    status_class      TEXT NOT NULL DEFAULT 'unknown',
    baseline_mode     TEXT NOT NULL DEFAULT 'unknown',
    scan_decision     TEXT NOT NULL DEFAULT 'pending',
    cluster_id        TEXT,
    is_representative INTEGER NOT NULL DEFAULT 0,
    priority_score    INTEGER NOT NULL DEFAULT 0,
    props_json        TEXT NOT NULL DEFAULT '{}',
    first_seen        TEXT NOT NULL,
    last_seen         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
CREATE INDEX IF NOT EXISTS idx_nodes_cluster ON nodes(cluster_id);
CREATE INDEX IF NOT EXISTS idx_nodes_scope ON nodes(in_scope);

CREATE TABLE IF NOT EXISTS edges (
    src_id       TEXT NOT NULL,
    dst_id       TEXT NOT NULL,
    rel          TEXT NOT NULL,               -- resolves_to | serves | presents_cert | cert_mentions | references | same_fingerprint | env_pair | custom_sig_group | c_b_hint
    source       TEXT NOT NULL,               -- ingest | probe_tls | probe_http | extract_js | extract_openapi | correlate
    evidence_ref TEXT NOT NULL,               -- raw/<file>[:line]
    meta_json    TEXT NOT NULL DEFAULT '{}',
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id, rel, source)
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_id);
CREATE INDEX IF NOT EXISTS idx_edges_rel ON edges(rel);

CREATE TABLE IF NOT EXISTS observations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id      TEXT NOT NULL,
    method       TEXT NOT NULL,
    url          TEXT NOT NULL,
    status       INTEGER,
    error_kind   TEXT,                        -- timeout | conn_refused | tls_error | reset | ok
    headers_json TEXT NOT NULL DEFAULT '{}',
    body_len     INTEGER NOT NULL DEFAULT 0,
    body_sha256  TEXT,
    skeleton_hash TEXT,
    raw_path     TEXT NOT NULL,
    observed_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_node ON observations(node_id);

CREATE TABLE IF NOT EXISTS clusters (
    cluster_id            TEXT PRIMARY KEY,
    sig_type              TEXT NOT NULL,      -- favicon | skeleton | error_shape | header_sig
    sig_value             TEXT NOT NULL,
    representative_node_id TEXT,
    member_count          INTEGER NOT NULL DEFAULT 0,
    summary_json          TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS frontier (
    target         TEXT PRIMARY KEY,          -- normalized service URL or domain
    kind           TEXT NOT NULL,             -- domain | service | openapi
    depth          INTEGER NOT NULL DEFAULT 0,
    source_ref     TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'pending',  -- pending | processing | done | skipped_scope | skipped_budget | failed
    attempts       INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT NOT NULL DEFAULT '',
    updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_frontier_status_depth ON frontier(status, depth);
```

### 6.3 `loop_samples.json` 导出契约

严格对齐 [`loop_pentest/cli.py`](../loop_pentest/cli.py) 中 `load_samples()` 的字段读取规则：

```json
[
  {
    "sample_id": "cluster-001-api-test",
    "method": "GET",
    "url": "https://test-api.example.internal/api/v1/orders",
    "role": "anonymous",
    "headers": {},
    "body": "",
    "response_status": 401,
    "response_snippet": "cluster=c_8f12ab; tier=auth_gated; reasons=env_test_paired_with_prod,js_endpoints=18"
  }
]
```

可直接喂给下游：

```bash
loop-pentest --samples-file runs/demo/run-001/loop_samples.json --allow-host test-api.example.internal --out-dir runs/loop-demo
```

---

## 7. 分类枚举与打分规则（MVP 基线）

### 7.1 `liveness_tier`（存活分级）

| 值 | 判定条件 |
|---|---|
| `unreachable` | DNS 失败 / 连接拒绝 / 超时 |
| `tcp_only` | TCP 握手成功，但 HTTP 无响应、重置或非 HTTP 协议 |
| `http_err_or_blank` | HTTP 有响应但为 5xx / 空体 / 裸服务器默认错误页 |
| `auth_gated` | 入口可访问，但核心路径/业务响应以 `401` / `403` 为主 |
| `biz_alive` | 返回有效业务 HTML/SPA 挂载页或正常 JSON 业务响应 |

### 7.2 `baseline_mode`（扫描前随机路径探针结果）

每个 `service` 先探测 3~5 条随机不存在路径（如 `/__ag_probe_<rand>`）：

| 值 | 判定条件 | 后续动作 |
|---|---|---|
| `clean_404` | 全一致且 `status == 404` | 路径差异可信，记录响应归属类别 |
| `uniform_403` | 全一致且 `status == 403` | 统一拦截层，标记 `skip_path_enum`（转看其他入口/同源资产） |
| `soft_404` | 全一致且 `status == 200` | SPA fallback 或自定义软 404，必须靠 `skeleton_hash` / 长度聚类判差异 |
| `dynamic_404` | 各次响应状态或骨架不一致 | 降低路径扫描信任度，依赖 JS / OpenAPI 读模式 |
| `probe_error` | 基线请求超时或连接异常 | 标记待复核，不盲目重扫 |

### 7.3 `status_class` 与 `scan_decision`

- `bare_server_404`（Nginx / Tomcat / Apache 默认 404） → `flag_middleware`
- `framework_404`（Spring Whitelabel / Django debug / Next.js 404） → `flag_framework`
- `gateway_404`（Kong / APISIX / Envoy JSON 错误体） → `flag_gateway`
- `cdn_waf_404` / `hard_block_403`（统一拦截响应且无路径区分度） → `skip_path_enum`
- `app_auth_403`（路径存在且非全局统一 403） → `flag_auth_surface`
- `spa_shell`（单一挂载 `div` + 多 JS bundle） → `expand_js`

### 7.4 可解释优先级打分（`correlate.py`）

初始分 `0`，每命中一条累加并写入 `reasons[]`：

| 信号 | 加分 | 理由示例 |
|---|---|---|
| 聚类代表资产且簇大小 `>= 2` | `+15` | `representative_of_cluster(n=6)` |
| 非 `skip_path_enum` 且 `liveness_tier == tcp_only` 或 `bare_server_404` | `+25` | `bare_middleware_exposed` |
| 与生产节点同指纹或同证书且命中 `dev/test/uat/pre/gray` | `+30` | `non_prod_paired_with_prod` |
| 命中自定义错误结构或非标准 `X-*` 响应头 | `+20` | `custom_error_or_header_hint` |
| JS 提取到 `>= 5` 个业务 API 端点 | `+20` | `js_api_endpoints(n=18)` |
| 检测到多版本 API 并存（如同时有 `v1` 和 `v3`） | `+15` | `multi_version_api(v1,v3)` |
| 检测到开放的 OpenAPI/Swagger 文档元数据 | `+25` | `openapi_doc_exposed` |
| 检测到 `sourceMappingURL` 声明 | `+15` | `sourcemap_declared` |
| 普通端 JS 中出现管理端/权限模型线索 | `+15` | `c_to_b_clue` |
| 检测到与另一资产共享同 IP / 同证书 | `+10` | `shared_ip_or_cert` |

> 所有分数只用于决定**先人工/深挖看哪几个代表入口**，不代表存在漏洞。

---

## 8. 开发里程碑与验收标准

### M0：工程骨架与契约（预计 0.5 天）
- [ ] 更新 [`pyproject.toml`](../pyproject.toml)，将 `asset_graph*` 纳入打包并新增 `asset-graph = "asset_graph.cli:main"`
- [ ] 创建 `asset_graph/{__init__.py,models.py,guardrail.py,db.py,rules/signatures.json}`
- [ ] 提供 `asset_graph/scope.example.json`
- **验收**：`asset-graph init` 可创建目录与 `state.db`；单测覆盖白名单、私网拦截、QPS 限流、预算超限、脱敏与 WAL 读写。

### M1：最小可用主干 MVP-Core（预计 1 天）
- [ ] 实现 `ingest.py`（文本种子 / `httpx.jsonl` 导入、规范化、`in_scope` 分流）
- [ ] 实现 `probe.py`（存活分级、TLS 证书与 SAN、`baseline_probe`、403/404 规则分类、favicon hash）
- [ ] 实现 `dedupe.py`（骨架 hash、纯 Python MurmurHash3_32、错误形状偏差、并查集聚类与代表选举）
- [ ] 实现 `benchmarks/mock_surface_lab.py` 与最小 `export.py`（先出 `report.md` 和 `graph.json`）
- **验收**：在本地启动 `mock_surface_lab.py`（含裸 Nginx 404、Spring Whitelabel 404、APISIX JSON 404、软 404、统一 403、3 个同 favicon 重复入口、1 个 `tcp_only` 异常服务）跑通一轮，报告必须正确显示压缩比、各分类标签和代表节点。

### M2：高信号展开与关联 MVP-Complete（预计 1~1.5 天）
- [ ] 实现 `extract.py`（HTML `<script>`/`<form>`/异步 chunk、JS API 路径与前缀聚类、多版本、多环境域、C↔B 线索、`sourceMappingURL` 声明、OpenAPI JSON 解析、报错包名与 SDK 域）
- [ ] 实现 `correlate.py`（关联边与可解释 `score + reasons[]`）
- [ ] 完善 `export.py`（输出 `loop_samples.json` 与完整 `report.md`）
- **验收**：Mock 靶场补入 SPA JS/chunk/OpenAPI/测试域线索后，跑通端到端测试；`loop_samples.json` 可通过 `loop_pentest.cli.load_samples()` 无错加载。

### M3：Linux 稳定性与持续监控（预计 1 天）
- [ ] 实现 `resume` 断点续跑与 `SIGINT`/`SIGTERM` 优雅退出
- [ ] 接入 `ThreadPoolExecutor` 受控并发（共用线程安全 `AssetScopeGuard` + 写锁/短事务写 SQLite）
- [ ] 实现 `diff` 子命令：对比两次 `state.db`，输出新增节点、消失节点、新出现的证书 SAN / JS 端点 / 分类变化
- [ ] 补充 Linux `systemd` service + timer 模板，用于定期复查授权资产变化
- **验收**：运行中模拟 `SIGTERM` 中断后执行 `asset-graph resume` 不丢进度、不重复探测已完成节点；`diff` 可准确报出靶场新增服务与新端点。

### M4：按需扩展（V1+，不阻塞 MVP）
- [ ] `SourcePlugin` 抽象接口（接授权 CT 日志、被动 DNS、内部 CMDB/Prometheus target/CI 服务清单导入）
- [ ] 面向混淆 JS 的可选 AI 语义解析器（只吃经过预算裁剪的 JS 切片）
- [ ] 单文件静态 HTML 关系图查看器（只读 `graph.json`，零后端依赖）

---

## 9. Linux 常用命令与运行 Runbook

### 9.1 日常使用流

```bash
# 初始化项目目录与 scope 模板
asset-graph init --out runs/demo

# 编辑 runs/demo/scope.json 与 runs/demo/seeds.txt 后运行
asset-graph run \
  --seeds runs/demo/seeds.txt \
  --scope runs/demo/scope.json \
  --out runs/demo/run-001

# 若中途被 Ctrl+C / SIGTERM 中断，从 SQLite frontier 断点续跑
asset-graph resume --out runs/demo/run-001

# 重新生成报告与下游样本（不重发探测请求）
asset-graph report --out runs/demo/run-001
asset-graph export --out runs/demo/run-001 --format loop-samples

# 对比两次授权巡检结果
asset-graph diff \
  --old runs/demo/run-001/state.db \
  --new runs/demo/run-002/state.db \
  --out runs/demo/diff-001-002.md
```

### 9.2 可选：接入外部工具输出（不绑定具体工具）

```bash
# 仅把外部授权扫描产出的文件作为种子导入，不嵌入工具调用
asset-graph run \
  --seeds /path/to/httpx.jsonl \
  --format auto \
  --scope runs/demo/scope.json \
  --out runs/demo/run-from-httpx
```

### 9.3 可选：`systemd` 定期复查模板（仅示例，按实际路径修改）

`~/.config/systemd/user/asset-graph@.service`：

```ini
[Unit]
Description=asset_graph authorized inventory run (%i)

[Service]
Type=oneshot
UMask=0077
WorkingDirectory=/opt/asset-graph
ExecStart=/opt/asset-graph/.venv/bin/asset-graph run --seeds /opt/asset-graph/configs/%i/seeds.txt --scope /opt/asset-graph/configs/%i/scope.json --out /opt/asset-graph/runs/%i/latest
TimeoutStartSec=1800
```

`~/.config/systemd/user/asset-graph@.timer`：

```ini
[Unit]
Description=Daily asset_graph inventory timer (%i)

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

启用命令：

```bash
systemctl --user daemon-reload
systemctl --user enable --now asset-graph@demo.timer
systemctl --user list-timers 'asset-graph@*'
```

---

## 10. Linux 常见踩坑与排查清单

1. **自签名证书读不到 SAN**：Python `ssl` 在 `CERT_NONE` 下调用 `getpeercert()` 会返回空字典。必须使用 `getpeercert(binary_form=True)` 再交给 `openssl x509 -inform DER -noout -ext subjectAltName`（参数数组调用，无 `shell=True`），或在 `verify_tls=true` 环境下正常读取。
2. **SQLite `database is locked`**：并发探测线程禁止各自长期持有写事务。统一启用 `WAL` + `busy_timeout=5000`，并用单写队列或进程内 `threading.Lock` 串行短事务落库。
3. **DNS Rebinding / 越界跳转**：HTTP `301/302` 重定向默认必须**关闭自动跟随**，把 `Location` 当成新线索经过 `AssetScopeGuard` 校验后再入队或标 `out_of_scope`。
4. **超大 JS bundle 或二进制响应打爆内存**：读取响应体必须按 `max_body_bytes` 流式截断；按 `Content-Type` 跳过图片/音视频/压缩包（favicon 单独限大小读取，如 `64 KiB`）。
5. **编码乱码**：按响应头 `charset` 解析失败时回退 `utf-8`（`errors="replace"`），不要让单个异常站点拖垮整批任务。
6. **在 Windows 开发、Linux 部署换行符问题**：脚本和配置统一 `LF` 与 UTF-8（无 BOM）；路径操作全部用 `pathlib.Path` 和 POSIX 相对路径记录 `evidence_ref`（避免把 Windows 反斜杠 `\` 写进 `state.db`）。

---

## 11. 当前推进状态

- [x] 开发手册定稿（`docs/asset_graph_dev_handbook.md`）
- [ ] **下一步：M0 工程骨架与契约**
- [ ] M1 最小可用主干（MVP-Core + Mock 靶场验收）
- [ ] M2 高信号展开、关联与 `loop_pentest` 导出对接
- [ ] M3 Linux 稳定性增强（`resume` / 并发 / `diff` / `systemd`）
