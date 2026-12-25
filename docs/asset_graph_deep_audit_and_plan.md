# `asset_graph` 深度审核报告与优化计划

> **审核对象**：
> - 本地代码库：`e:\ai\gemini`（`v2.2`）
> - 线上运行实例：`http://192.168.8.134:8080/`（前端 `index-OQ6JQ6nC.js`，`Last-Modified: 2026-12-22 08:16:51 GMT`）
> - 审核时间：`2026-12-22 16:26`（只读 `GET` + 本地源码静态审核）

---

## 1. 关键发现总览（按严重度分级）

| 编号 | 级别 | 类别 | 问题摘要 | 证据位置 |
| :--- | :---: | :--- | :--- | :--- |
| **AUD-01** | **P0** | 安全 / SSRF | **IPv4-mapped IPv6 可绕过 SSRF 与私网阻断**（`::ffff:169.254.169.254` / `::ffff:127.0.0.1`） | `asset_graph/guardrail.py:211-250`、`asset_graph/plugins/cli_scanners.py:50-63` |
| **AUD-02** | **P0** | 工程 / 防回退 | **线上与本地代码出现分叉**：线上已有 `llm_triage` 数据源和 UI，本地 `worker.py` 无此数据源读取逻辑 | 线上 `/api/v1/sources` 含 `llm_triage`（已启用）；本地 `asset_graph/worker.py:527-595` 仅读环境变量 |
| **AUD-03** | **P0** | 认证 / 会话 | Token 7 天超长有效且无撤销机制、登录无失败限速、未按 HTTPS 配 `Secure`、缺安全响应头 | `asset_graph/api/auth.py:18,27-56`、`asset_graph/api/main.py:172-178`、线上根响应头 |
| **AUD-04** | **P0** | 数据一致性 | `pg_store` 只有布尔列 `in_scope`，**丢失 `DENIED` 状态**（将 `DENIED` 伪装为 `out_of_scope_clue`） | `asset_graph/db/pg_store.py:101-102` |
| **AUD-05** | **P0** | 数据一致性 | **`is_shadow_candidate` 与 `route_prefixes` 粘性不清理**（线上已复现 `175` vs `46`、残留 `6` 条 `/GET`） | `asset_graph/correlate.py:287-290,424-454`、`pg_store.py:1322-1333` |
| **AUD-06** | **P0** | 数据一致性 | **`apply_suppression_rules` 单向置 `SUPPRESSED` 不恢复**（关掉默认隐藏规则后旧的 48 条裸 404 仍被隐藏） | `asset_graph/db/pg_store.py:519-542` |
| **AUD-07** | **P1** | 稳定性 | **`katana` 超时硬杀丢结果**（线上已有 1 条 `TimeoutExpired` 失败记录，另有 2 条重启回收） | 线上 `connecteam` runs；`asset_graph/plugins/cli_scanners.py:312-325` |
| **AUD-08** | **P1** | 功能接线 | **`jsluice` 已装入 `/opt/tools/` 且已写适配器，但全库零调用**（完全闲置） | `asset_graph/plugins/cli_scanners.py:638`；`runner.py`/`worker.py` 无引用 |
| **AUD-09** | **P1** | 性能 | `correlate.py` 每服务无条件多次 `upsert_node`（**5,000+ DB 往返/轮**）+ `dedupe.py` 两处 **`O(N²)`** 聚类 | `asset_graph/correlate.py:290,454,473`、`asset_graph/dedupe.py:357-386` |
| **AUD-10** | **P1** | 数据新鲜度 | 线上 4 个新工具与 `v2.2` 主动探测未跑过 `connecteam`；`mapping_fofa` 填了 `api_key` 但未开启 | 线上 `connecteam` runs（最新 `req=0`）、`/api/v1/sources` |
| **AUD-11** | **P2** | 参数校验 | `PATCH /projects/{pid}` 收裸 `dict`（虽有字段白名单，但缺 `max_qps`/`max_depth` 数值范围校验） | `asset_graph/api/main.py:215`、`asset_graph/db/pg_store.py:291-307` |
| **AUD-12** | **P2** | UI 完整性 | 线上前端未展示 `sourcemap_comment_hints`、`console_harvest_sources`、`cors_risk_hint`、`version_auth_gap` | 线上 `index-OQ6JQ6nC.js` 字符串核查 |
| **AUD-13** | **P2** | 覆盖度 | `console_harvester.py` 未覆盖 Kibana/RabbitMQ/Wiki/Jira/YApi；无主动 `Host`/SNI 源站直连校验 | `asset_graph/plugins/console_harvester.py` |
| **AUD-14** | **P2** | 测试/维护 | `worker.py`（1,325 行）、`runner.py`（1,400+ 行）、`pg_store.py`（1,522 行）过大；缺 PG/Redis 自动化集成测试 | 仓库结构与本机缺少 `redis` 依赖 |

---

## 2. 关键问题详情与精确修复方案

### AUD-01（P0）：IPv4-mapped IPv6 绕过 SSRF 防护

- **根因**：Python 中 `ipaddress.ip_address("::ffff:169.254.169.254")` 是 `IPv6Address`，判断 `addr in ipaddress.ip_network("169.254.169.254/32")` 直接返回 `False`（不同地址族），因此同时绕过 `_PERMANENT_BLOCK_NETS` 和 `_PRIVATE_OR_SPECIAL_NETS`！
- **同时建议补齐云元数据网段**：阿里云 `100.100.100.200/32`、AWS ECS `169.254.170.2/32`。
- **修复**（抽公共函数 `unwrap_ip(raw_ip)` 放 `models.py` 或 `guardrail.py`，在 `classify_ip`、`is_ip_connect_allowed`、`_is_forbidden_ip` 统一调用）：
  ```python
  def _canonical_ip_obj(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
      ip_norm = normalize_ip(raw_ip)
      if not ip_norm:
          return None
      addr = ipaddress.ip_address(ip_norm)
      if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
          return addr.ipv4_mapped
      return addr
  ```
- **验收测试**：断言 `guard.is_ip_connect_allowed("::ffff:169.254.169.254") is False`、`guard.is_ip_connect_allowed("::ffff:127.0.0.1") is False`、`_is_forbidden_ip("::ffff:169.254.169.254") is True`。

---

### AUD-02（P0）：线上 `llm_triage` 与本地代码分叉（高危防覆盖提醒）

- **实测证据**：线上 `/api/v1/sources` 多出了第 16 个数据源 `llm_triage`（`enabled=True`, `used=0/500`, `cred_keys=['api_key']`, `cfg_keys=['model', 'api_base']`），且线上前端 `index-OQ6JQ6nC.js` 含 `llm_triage`、`AI 研判`、`AI 深挖`；但本地 `e:\ai\gemini` 中无 `llm_triage` 数据源读取代码。
- **风险**：如果直接用本地代码重建镜像部署，会**覆盖掉线上已经跑通的 `llm_triage` 配置与前端 UI**！
- **行动**：先将线上部署对应的源代码分支/差异回拉合并到 `e:\ai\gemini`（Git 对齐），再进行任何下一轮发布。

---

### AUD-03（P0）：认证、会话与响应头加固

- **实测证据**：
  1. 当前 `ag_token` 的 `exp` 为 `2026-12-29T03:01:08+00:00`（7 天 TTL），且已出现在会话文本中；
  2. `asset_graph/api/auth.py` 无 `jti` / Redis 撤销表，`logout` 只删浏览器 Cookie；
  3. `/api/v1/auth/login` 无 IP 失败限速（可无限撞库）；
  4. `response.set_cookie(...)` 未支持环境变量控制 `secure=True`（反代 HTTPS 时必需）；
  5. 线上根响应头缺少 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Content-Security-Policy`（可在 Caddyfile 统一加）。
- **修复计划**：
  1. **立即轮换**线上 `SECRET_KEY`（使泄露的旧 `ag_token` 立即失效）与 `ADMIN_PASSWORD`；
  2. `TOKEN_TTL_SEC` 缩短为 `86400`（24 小时）或通过 env 可配，加入 `jti` 并在 `logout` 时写入 Redis 黑名单；
  3. `/api/v1/auth/login` 加 Redis 计数器（单 IP 每 5 分钟最多 10 次失败，超限返 `429`）；
  4. `Caddyfile` 补齐标准安全头（含 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: same-origin`）。

---

### AUD-04（P0）：PG 模型丢失 `DENIED` 状态

- **根因**：`asset_graph/db/pg_store.py:101-102`：
  ```python
  "scope_status": ScopeStatus.IN_SCOPE.value if n.in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE.value,
  ```
- **影响**：命中 `denied_hosts` 或 `169.254.169.254` 的节点在 PG 版 API、导出 CSV、前端筛选中无法与普通 `out_of_scope_clue` 区分。
- **修复**：在 `nodes` 表增加 `scope_status TEXT NOT NULL DEFAULT 'out_of_scope_clue'` 列（兼容保留 `in_scope` 布尔冗余列），Alembic 迁移回填，`_node_dict` 与 `upsert_node` 如实写入/读取。

---

### AUD-05（P0）：`route_prefixes` 与 `is_shadow_candidate` 粘性脏数据

- **实测证据**：
  - 删完 `/GET` endpoint 后，线上 Top 500 服务仍有 **6 条**保留旧 `props.proxy_profile.route_prefixes: ["/GET"]`（`au.connecteam.com`、`api.connecteam.com`、`trust.connecteam.com` 等）；
  - 最新 `recorrelate` 返回 `shadow_assets: 46`，但 Overview 总数仍为 **`175`**（`book-a-demo.connecteam.com`、`connecteam.com`、`app.connecteam.com` 仍被标 `is_shadow_candidate=True`）。
- **修复**（两处各 3 行）：
  1. `asset_graph/correlate.py:287-290`：无论 `prefixes` 是否为空，只要原 `pp.get("route_prefixes")` 存在且与新 `prefixes[:20]` 不同，就更新（为空时清为 `[]`）。
  2. `asset_graph/correlate.py:424-454`：不满足 `shadow_qualifies` 且原本 `is_shadow_candidate=True` 的节点（排除显式人工/导入标记 `client_import`/`wayback_import`），复位为 `is_shadow_candidate=False, props_patch={"shadow_sources": []}`；或者在 `clear_derived_clusters_and_edges` 中重置非导入来源的派生 `is_shadow_candidate`。

---

### AUD-06（P0）：`apply_suppression_rules` 单向隐藏不恢复

- **根因**：`asset_graph/db/pg_store.py:519-542` 只执行 `if r.action == "hide_in_default": n.lifecycle = SUPPRESSED`，禁用或删除规则后节点永远卡在 `suppressed` 状态！
- **修复**：先计算本轮所有启用 `hide_in_default` 规则命中的节点集合 `suppressed_ids`；随后对当前 `lifecycle == 'suppressed'` 且 **不在** `suppressed_ids` 中的节点恢复为 `NodeLifecycle.ACTIVE.value`。

---

### AUD-07（P1）：`katana` 超时硬杀丢弃全部结果

- **实测证据**：线上 `connecteam` 失败记录 `TimeoutExpired: Command '['/opt/tools/katana', ... '-rl', '20', '-timeout', '10', ...]`。
- **修复**（`asset_graph/plugins/cli_scanners.py:65-78, 312-325`）：
  1. `-ct` 余量从 `10s` 提到 `25s`（`ct_sec = max(15, int(timeout) - 25)`）；
  2. `_run_bounded()` 捕获 `subprocess.TimeoutExpired as exc`，返回 `(-1, partial_stdout, f"timeout after {timeout}s")`，让 `parse_katana_jsonl`（以及 `subfinder`/`naabu`/`gau`/`httpx`/`fingerprintx`）**保留超时前已吐出的全部 JSONL 命中**，任务标 `partial_failed` 而非整批失败作废！

---

### AUD-08（P1）：`jsluice` 已安装但未接入流水线

- **实测证据**：全库搜索确认 `run_jsluice` 仅在 `cli_scanners.py` 定义，`runner.py` / `worker.py` 均未调用。
- **修复**：在 `asset_graph/runner.py:_process_js_asset()` 中，若 `detect_cli_tools().get("jsluice", {}).get("available")`（缓存一次检测结果），对非 vendor 一方 JS（或 `> 200 KB` 的大 bundle）调用 `run_jsluice(js_text, mode="urls", resolve_paths=svc_key)` 与 `mode="secrets"`，把 AST 抽取出的精准端点和脱敏敏感线索并入 `clues.endpoints` / `clues.frontend_intel`（失败或超时自动回退纯正则）。

---

### AUD-09（P1）：`correlate.py` N+1 DB 写与 `dedupe.py` `O(N²)` 聚类

- **实测估算**：`connecteam` 有 `2,689` 个服务；当前 `correlate.py` 对每个服务无论字段是否变化都调用 `upsert_node`（更新 `proxy_profile`、`pivot_queries`、`is_shadow_candidate`、`legacy_score`）+ `update_node_priority`，一轮重算约 **5,000–8,000 次** SQL 往返；`dedupe.py:357-386` 逐对遍历 `static_items` 与大 `sig_buckets`。
- **修复**：
  1. `correlate.py` 增加“脏字段 diff”检查：仅当 `pivot_queries`/`route_prefixes`/`is_shadow_candidate`/`priority_score`/`priority_reasons` 与当前内存对象确实不同时才写库；后续进一步加 `bulk_update_nodes` 批量提交（一个事务搞定）。
  2. `dedupe.py`：
     - 精确桶 `sig_buckets`：不再 `for i in range(len) for j in range(i+1, len)`，按 `(status_class, asset_category, liveness_tier, skel_for_fav)` 预先分亚桶，只做 `O(N)` 相邻 `anchor` 合并！
     - `static_assets` Jaccard：建倒排索引 `asset_path -> [node_ids]`（跳过出现频率 > 200 的公共库文件），仅对共享至少 2 个罕见静态资源的节点对算 Jaccard。

---

### AUD-10（P1）：线上数据重洗与 `mapping_fofa` 排查

- 线上 30 条 runs 中还没跑过 `fingerprintx`、`gau`、`httpx`，且 `connecteam` 最新 `run` 是 `req=0` 的 `recorrelate`；
- **`mapping_fofa` 已存在 `cred_keys=['api_key']` 但 `enabled=False`**——需核实是缺 `email` 还是仅测试后忘开开关；
- 完成 AUD-05 / AUD-06 修复并上线后，按顺序对 `connecteam` 跑一轮：`incremental` 探测 → `httpx` → `fingerprintx` → `gau` → `recorrelate` → `ai-triage`。

---

## 3. 分阶段优化执行计划

### Phase 1 · 止血与对齐（预计 0.5–1 天）
1. **拉回并对齐线上 `llm_triage` 与最新前端代码**（消除 `AUD-02` 分叉风险）。
2. **立即轮换线上 `SECRET_KEY` / `ADMIN_PASSWORD`**，Caddyfile 补安全响应头（`AUD-03`）。
3. **修复 `AUD-01`**（IPv4-mapped IPv6 SSRF 阻断 + 云元数据地址 + 单测）。
4. **修复 `AUD-05` + `AUD-06`**（`route_prefixes` 清空、`is_shadow_candidate` 复位、`apply_suppression_rules` 自动解除不再命中的 `SUPPRESSED`）。

### Phase 2 · 稳定性、接线与性能（预计 1.5–2 天）
5. **修复 `AUD-07`**（`cli_scanners.py` 超时保留 `partial_stdout` 并返回 `partial_failed`）。
6. **接入 `AUD-08`**（`runner._process_js_asset()` 自动联动 `jsluice` AST）。
7. **优化 `AUD-09`**（`correlate.py` diff 写回 + `dedupe.py` 倒排索引/亚桶降到准线性）。
8. **修复 `AUD-04`**（PG `nodes.scope_status` 独立列迁移，区分 `DENIED` 与 `OUT_OF_SCOPE_CLUE`）。
9. **上线并执行 `connecteam` 完整 `v2.2` 复扫**（`AUD-10`：验证 `allow_methods`、`tcp_banner`、`customization_evidence`、`env_tag`、`baseline_mode` 新指标 + 核查 `mapping_fofa`/`otx_pdns`/`webhook_generic`）。

### Phase 3 · 体验、深度与测试收尾（预计 2–3 天）
10. **前端细节补齐**（`AUD-12`）：详情页展示 `sourcemap_comment_hints`、`console_harvest_sources`、`cors_risk_hint`、`version_auth_gap`。
11. **认证与输入加固**（`AUD-03`/`AUD-11`）：`jti` 撤销表 + `/auth/login` 限速 + `ProjectUpdateReq` Pydantic 强校验模型（限 `max_qps`、`max_depth`、`raw_retention_days` 边界）。
12. **能力延伸**（`AUD-13`）：`console_harvester.py` 补充 `kibana` / `rabbitmq` / `yapi`；可选主动 `Host`/SNI 源站直连校验。
13. **架构瘦身与 CI 集成测试**（`AUD-14`）：拆解 `runner.py`/`worker.py`/`pg_store.py`，增加 PG/Redis 集成测试（`docker-compose` test profile）。

---

## 4. 审核后预计验收目标

- `guard.is_ip_connect_allowed("::ffff:169.254.169.254") == False`（SSRF 零绕过）；
- `connecteam` 线上 `route_prefixes` 中 `/GET` 残留 = **`0`**，Overview `shadow_assets` 与最新 `recorrelate` 统计 **`100%` 一致**；
- `bare_server_404` 48 条节点不再停留在 `lifecycle='suppressed'`；
- `katana` 超时不丢已采集 JSONL；
- `recorrelate` 2,689 服务耗时与 SQL 往返下降 **≥ 5×**；
- `connecteam` 复扫后 `allow_methods`、`tcp_banner`、`jsluice` AST 均产生真实非零数据，线上评分可稳定站上 **`92–95 / 100`**。
