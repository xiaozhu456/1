# `asset_graph` v2.1 补全开发手册（基于实测与方法论差距梳理）

> **基线版本**：`asset_graph v2.0-lean`（实测环境 `http://192.168.8.134:8080/`，规则版本 `signatures.yaml` `2026.12.2`）  
> **对齐依据**：《怎么做好资产信息收集》（`Yfansec`，2026-07-25）13 章方法论 + `connecteam` 真实公网项目数据抽检 + 当前仓库源码逐行排查  
> **目标**：把 **理论覆盖率 80%–85% / 公网实战成熟度 60%–70%** 提升至 **缺陷清零 + 实战成熟度 90%+**，并补齐“发现 → 展开 → 二次清单抽取 → AI 深挖”的完整闭环。  
> **安全不变量**：本文所有新增模块继续严格遵守现有约束——`shell=False` 参数数组、`AssetScopeGuard` 范围校验（`DENIED > IN_SCOPE > OUT_OF_SCOPE_CLUE`）、阻断 `169.254.169.254` 与 `198.18.0.0/15`、禁自动重定向、单响应解压字节上限、凭据与敏感值脱敏（`redact_secrets` / `redact_headers`）。

---

## 目录

1. [总体差距矩阵与开发优先级](#1-总体差距矩阵与开发优先级)
2. [P0 · 6 个实测缺陷与精确修复（立即可落地）](#2-p0--6-个实测缺陷与精确修复立即可落地)
3. [P1 · 5 项高 ROI 核心能力补全](#3-p1--5-项高-roi-核心能力补全)
4. [P2 · 主动画像、第六关联维度与 AI 深挖闭环](#4-p2--主动画像第六关联维度与-ai-深挖闭环)
5. [P3 · 迁移脚本、回归测试与验收 KPI](#5-p3--迁移脚本回归测试与验收-kpi)
6. [分阶段开发排期建议](#6-分阶段开发排期建议)

---

## 1. 总体差距矩阵与开发优先级

```mermaid
flowchart LR
    P0["P0 止血修 Bug\n(1–2 天)"] --> P1["P1 核心能力补全\n(4–7 天)"]
    P1 --> P2["P2 主动画像 + AI 闭环\n(5–8 天)"]
    P2 --> P3["P3 回归与上线验收\n(1–2 天)"]
```

| 编号 | 级别 | 问题 / 缺失能力 | 涉及文件 | 实测 / 源码证据 |
| :--- | :---: | :--- | :--- | :--- |
| **P0-1** | P0 | `katana` 入库接口全部变成 `/GET` | `asset_graph/worker.py:748` | `connecteam` Top 5 站点 `route_prefixes` 均含 `"/GET"`；参数 `(h["method"], h["path"])` 传反 |
| **P0-2** | P0 | 默认隐藏 `bare_server_404` 与打分/原文冲突，且兜底分类过宽 | `asset_graph/db/pg_store.py:1504`、`asset_graph/probe.py:950–953` | `connecteam` 命中 `48` 次被隐藏；`correlate.py:488` 却给 `+25` 分 |
| **P0-3** | P0 | SaaS/CDN 标准 `x-*` 头与 `Server` 被误判为“二开特征” | `asset_graph/dedupe.py:228–235`、`asset_graph/probe.py:1029` | HubSpot `x-hs-cache-config`/`x-hs-cfworker-meta` 等命中 `27/200` 服务并加 `+20` 分 |
| **P0-4** | P0 | `demo`→`legacy`、`jquery-1.7` 营销站与 `shadow_asset` 误报过宽 | `asset_graph/models.py:394`、`asset_graph/probe.py:660`、`asset_graph/correlate.py:424` | `book-a-demo.connecteam.com` 被标 `legacy(25)` + `shadow_asset`；`has_env_tag=186/200` |
| **P0-5** | P0 | 第三方外链（Facebook/TikTok/Play）污染 `service` 表 | `asset_graph/runner.py:494–505,1098–1102` | `connecteam` 被迫手动加 5 条 `hide_in_default` 抑制规则 |
| **P0-6** | P0 | `80/443` 传输异常（reset/timeout/tls_error）被标为 `tcp_only` / `non_http` | `asset_graph/probe.py:767–805`、`asset_graph/runner.py:681–692` | `bi-dev:8080`、`splunk:80/443` 等 `tcp_only=58` 且 `tcp_banner` 命中 `0` |
| **P1-1** | P1 | SourceMap 仅存 `sources[]`，未扫 `sourcesContent[]`，未直探 `.js.map`，`_process_sourcemap` 未回写 | `asset_graph/extract.py:570–585`、`asset_graph/runner.py:953–974,1123–1133` | `connecteam` 中 `sourcemap_sources` 混入大量 `node_modules/` 与 `bpm:///HubspotToolsMenu` |
| **P1-2** | P1 | 大 JS 截断 512KB、白名单正则偏窄、`katana` 新发现服务未回流做基线探测 | `asset_graph/extract.py:226,399`、`asset_graph/worker.py:740` | `connecteam` 前 200 服务中 `baseline_mode=unknown` 占 `154`，`whitelist_paths=0` |
| **P1-3** | P1 | 缺少 DevOps 管控台“二次清单抽取器”（只告警不拉清单） | 新增 `asset_graph/plugins/console_harvester.py` + `asset_graph/runner.py` | `signatures.yaml` 已识别 21 类管控台，但发现后停在 `CONSOLE_EXPOSED` |
| **P1-4** | P1 | 多版本并存仅测首个 `/api/v2|v3/`；语义推导仅覆盖 `/create$` 且未轻验证 | `asset_graph/runner.py:1135–1178`、`asset_graph/extract.py:588–607` | `connecteam` `version_coexistence_count=0` |
| **P1-5** | P1 | `read_tcp_banner` 仅被动 `recv`；`naabu` 强制 TCP 且无 UDP（`161`/`5353`） | `asset_graph/probe.py:365–404`、`asset_graph/plugins/cli_scanners.py:250` | `connecteam` 前 200 样本 `tcp_banner` 为 `0` |
| **P2-1** | P2 | `allow_methods` 未主动发 `OPTIONS`；缺少可控 `Host`/SNI 虚拟主机探测 | `asset_graph/probe.py:868–882` | `connecteam` 前 200 服务 `allow_methods` 全部为空 `[]` |
| **P2-2** | P2 | 缺少第六关联维度：人员/组织同源（`OWNER_MATCH`） | `asset_graph/models.py`、`asset_graph/extract.py`、`asset_graph/correlate.py` | 仅实现 5 维关联（代码/网络/证书/同IP/供应链） |
| **P2-3** | P2 | 缺少内置 AI 深挖闭环（`loop_samples` 信息过薄） | `asset_graph/export.py:97–131`、新增 `ai_triage_task` 对接 `loop_pentest/` | 当前导出仅含 URL 与单行摘要，未带 JS/反代/B端/Diff 上下文 |
| **P2-4** | P2 | 未启用测绘/被动源配置与自动 Wayback 拉取适配器 | 新增 `asset_graph/plugins/wayback.py` + `source_configs` | 6/15 数据源当前 `enabled=False`（`fofa`/`hunter`/`quake`/`otx_pdns`/`pdns_generic`/`webhook`） |

---

## 2. P0 · 6 个实测缺陷与精确修复（立即可落地）

### P0-1：修复 `katana` 端点入库参数顺序颠倒（`/GET` 污染）

**根因**：
- `asset_graph/models.py:361` 签名：
  ```python
  def normalize_endpoint_key(service_key: str, path_or_url: str, method: str = "ANY") -> tuple[str, str, list[str]]:
  ```
- `asset_graph/worker.py:748` 错误调用：
  ```python
  ekey, ptmpl, params = normalize_endpoint_key(svc_key, h["method"], h["path"])
  ```
  导致 `h["method"]`（`"GET"`/`"POST"`）被当作 `path_or_url` 处理成 `path_template="/GET"`，而真正的路径被塞进了 `method` 位。

**修复代码**（`asset_graph/worker.py:748–750`）：
```python
raw_path_or_url = h["url"] if h.get("url") else h["path"]
ekey, ptmpl, params = normalize_endpoint_key(svc_key, raw_path_or_url, h["method"])
eid, enew = store.upsert_node(
    project_id,
    NodeKind.ENDPOINT,
    ekey,
    scope_status=ScopeStatus.IN_SCOPE,
    source="katana",
    props_patch={"method": h["method"].upper(), "path_template": ptmpl, "param_names": params},
)
```
> **补充加固**：使用 `h["url"]`（而不是 `h["path"]`）可同时保留查询参数**名**（`normalize_endpoint_key` 会自动丢值留名）。

**顺带修复 `katana` 新发现 `service` 无基线问题**（见 P1-2）：记录 `katana` 新建的 `service` 列表，完成后按需入队轻量基线/JS 探测（受防循环冷却锁约束）。

**验收断言**：单测验证 `parse_katana_jsonl` →入库后，`props["path_template"]` 不得为 `"/GET"`/`"/POST"`/`"/PUT"`/`"/DELETE"`/`"/OPTIONS"`，且 `props["method"]` 必须是合法 HTTP 方法枚举。

---

### P0-2：修复 `bare_server_404` 默认隐藏策略冲突 + 拆分兜底 `generic_404`

**根因**：
1. `asset_graph/db/pg_store.py:1504` 默认抑制规则将 `status_class="bare_server_404"` 设为 `hide_in_default`，但 `asset_graph/correlate.py:488` 给 `bare_server_404` 加 `+25` 分，且与方法论“裸中间件 404 是暴露面，不是死链”直接矛盾。
2. `asset_graph/probe.py:950–953` 把所有未命中已知规则的 `404` 全部兜底成 `StatusClass.BARE_SERVER_404`（`rule_id="fallback_generic_404"`），把真正的 Nginx/Tomcat/Apache 默认页与普通业务/定制 404 混在一起。

**修复方案**：
1. **`asset_graph/models.py:107–121`**：在 `StatusClass` 枚举中确认是否保留兼容，或新增：
   ```python
   GENERIC_404 = "generic_404"   # 未识别出中间件特征的普通/定制 404
   ```
   （同步更新 `web/src/labels.ts` 中文标签 `"普通/未分类 404"`。）
2. **`asset_graph/probe.py:938–954`**：
   - `fallback_bare_plain_404`（极短纯文本 `404`/`not found`）保留为 `BARE_SERVER_404`；
   - `fallback_cdn_404` 保留为 `CDN_WAF_404`；
   - `fallback_generic_404` 改为 `StatusClass.GENERIC_404`（`scan_decision = ScanDecision.PROBE_PATHS_SAFE if baseline_mode == BaselineMode.CLEAN_404 else ScanDecision.OBSERVE_ONLY`）。
3. **`asset_graph/db/pg_store.py:1502–1506`**：
   ```python
   templates = [
       ("默认隐藏-CDN/WAF 404", {"kind": "service", "status_class": "cdn_waf_404"}, "hide_in_default"),
       ("默认静默-泛解析 404 告警", {"kind": "service", "wildcard_dns": True, "http_status": 404}, "mute_alerts"),
       ("默认静默-硬封锁全站 403 告警", {"kind": "service", "status_class": "hard_block_403"}, "mute_alerts"),
   ]
   ```
   - 保留 `bare_server_404` 在默认列表中可见，**仅将真正通用的默认页交给 `skeleton_hash` 黑名单隔离**（不掩盖带定制端口或非常规响应的裸中间件）。
   - 对于已部署库，执行一条迁移更新，把旧的 `默认隐藏-裸中间件 404` 设为 `enabled=false` 或删除。

---

### P0-3：扩充 SaaS/CDN 响应头与 `Server` 白名单（消除二开误报）

**根因**：
- `asset_graph/dedupe.py:228–235` 只排除了 AWS/Azure/Google/Fastly/Vercel/Netlify，导致 HubSpot（`x-hs-*`）、Akamai、Shopify、Cloudflare Worker、Datadog、Sentry、Wix、Zendesk 等标准头全部进入 `custom_headers` → 触发 `+20 custom_behavior_hint`、错误聚类 `custom_sig_group` 并污染 `pivot_queries`。
- `asset_graph/probe.py:1029` `custom_server_banner` 排除列表漏掉了主流 CDN/SaaS/云 LB。

**修复方案**：
1. 在 `asset_graph/dedupe.py` 中将忽略前缀/集合配置化（建议提取到 `signatures.yaml` 新增 `ignored_saas_headers` / `standard_server_banners` 段，支持热更新）：
   ```python
   _STANDARD_VENDOR_X_PREFIXES = (
       "x-amz-", "x-amzn-", "x-azure-", "x-goog-", "x-ms-", "x-gcp-",
       "x-fastly-", "x-vercel-", "x-netlify-", "x-cdn-", "x-timer", "x-varnish",
       "x-hs-", "x-hubspot-", "x-cf-", "x-akamai-", "x-edge-", "x-github-",
       "x-gitlab-", "x-shopify-", "x-shopid", "x-wp-", "x-wix-", "x-zendesk-",
       "x-intercom-", "x-squarespace-", "x-webflow-", "x-sucuri-", "x-litespeed-",
       "x-datadog-", "x-newrelic-", "x-sentry-", "x-b3-", "x-envoy-",
       "x-railway-", "x-render-", "x-fly-", "x-k8s-", "x-ingress-",
       "x-turbo-charged-by", "x-powered-cms",
   )
   _STANDARD_HTTP_HEADERS.update({
       "x-download-options", "x-robots-tag", "x-permitted-cross-domain-policies",
       "x-dns-prefetch-control", "x-runtime", "x-version", "x-cache-hits",
       "x-cache-status", "x-origin-cache", "x-proxy-cache", "x-ratelimit-limit",
       "x-ratelimit-remaining", "x-ratelimit-reset", "x-correlation-id",
       "x-forwarded-for", "x-ua-compatible", "x-aspnet-version", "x-aspnetmvc-version",
   })
   ```
   > **注意**：`x-gateway-version`、`x-service-name`、`x-upstream` 等有架构含义的头**不要**放进排除列表，反而应单独标为 `gateway_hint_headers` 供反代/微服务边界识别使用！
2. 在 `asset_graph/probe.py:1029` 扩充 `standard_server_banners`：
   `hubspot`, `akamai`, `akamaighost`, `cloudfront`, `gws`, `sffe`, `esf`, `vercel`, `netlify`, `fastly`, `microsoft-iis`, `kestrel`, `tengine`, `litespeed`, `awselb`, `varnish`, `istio-envoy`, `github.com`, `deno`, `railway`, `fly`, `webflow`, `squarespace`, `wix`, `shopify`。
3. 评分规则调整（`asset_graph/correlate.py:500–502`）：将 `custom_behavior_hint` 分层：
   - 仅有未知 `x-*` 头 → `+5`（弱信号，`custom_header_hint`）
   - 出现 `error_shape_deviation=True`、`stack_package` 或非标 `Server` → `+20`（强信号，`custom_behavior_strong`）。

---

### P0-4：收紧 `env_tag`、`legacy_score` 与 `is_shadow_candidate` 误判

**根因**：
1. `asset_graph/models.py:394` 把 `demo\d*` 归为 `legacy`，导致营销站 `book-a-demo.connecteam.com` 被标为 `env_tag="legacy"`。
2. `asset_graph/probe.py:52–55` 的 `_LEGACY_STACK_RE` 直接匹配 HTML 里嵌的第三方营销组件 `jquery-1.7`，与业务后端是否老旧无关。
3. `asset_graph/correlate.py:424` 只要 `live` 且来源含 `extract_js`/`ct_crtsh` 且不在 `seed_set` 就判 `is_shadow_candidate=True`，导致从首页正常链接出来的官方站点全成了“影子资产”（`connecteam` 标了 `175` 个）。

**修复方案**：
1. **`asset_graph/models.py:394–399`**：
   - 将 `demo` 从 `legacy` 移出，改为独立判断或仅在 `demo.` 作为**独立子域前缀**且无现代 SaaS/营销特征时标为 `demo`（不加老旧分）；`legacy` 仅保留 `old|bak|legacy|temp|tmp|v1-old|archive`。
   - **重要**：区分 `env_tag="unknown"` 与 `"prod"`——不要对无环境词的域名一律标 `"prod"`（否则 `has_env_tag` 虚高），改为仅有强证据或来自 `prod`/`www`/主域时标 `"prod"`，其余为 `"unclassified"`（在 `correlate.py` 配对时仍按非非生产组处理，或提供 `is_non_prod_env()`）。
2. **`asset_graph/probe.py:657–664`**：将 `_LEGACY_STACK_RE` 拆分为：
   - **后端强老旧栈**（`Server`/`X-Powered-By` 或 URL 后缀 `.do`/`.action`/`.jsp`/`.asp`/Tomcat 5–8/PHP 5.x–7.3/Apache 2.0–2.2）→ `+25`
   - **前端老库提示**（`jquery-1.x`）→ 仅记 `legacy_hints.append("old_frontend_lib(jquery-1.x)")`，加分降为 `+5`（不单独触发高危老系统判定）。
3. **`asset_graph/correlate.py:422–430`**：影子资产改为**多维组合判定**：
   - 满足以下任一才标 `is_shadow_candidate=True`：
     - 仅由被动痕迹发现（`probe_tls` SAN / `pdns_generic` / `client_import` / `wayback_import` / `otx_pdns`）**且**不在主站 `a href` 导航里出现；
     - 属于非生产/内部/冷门边缘类（`env_tag in ("dev","test","uat","pre","gray","internal","legacy")` 或 `asset_category in _NON_BUSINESS_CATS` 或非 `80/443` 端口）；
     - 同时命中 `>=2` 个独立发现源且不在 `seed_set` 中（排除纯 `extract_js` 首页直链营销页）。

---

### P0-5：阻止第三方外链污染 `service` 表

**根因**：`asset_graph/runner.py:494–505`（`_enqueue_clue_service`）与 `runner.py:1098–1102` 会把 JS/302 中出现的每一个外部 URL 都 `upsert_node(NodeKind.SERVICE, ...)`（即便 `scope_status=OUT_OF_SCOPE_CLUE`），导致 `facebook.com`、`tiktok.com`、`play.google.com`、`fb.me` 等全部进入 `service` 表。

**修复方案**：
1. 在 `asset_graph/extract.py` 或 `asset_graph/runner.py` 增加通用第三方域名跳过清单 `_NOISE_THIRD_PARTY_SUFFIXES`（`facebook.com`, `fb.me`, `fbcdn.net`, `tiktok.com`, `instagram.com`, `twitter.com`, `x.com`, `linkedin.com`, `youtube.com`, `youtu.be`, `play.google.com`, `apps.apple.com`, `apple.com`, `google.com`, `googleapis.com`, `gstatic.com`, `googletagmanager.com`, `google-analytics.com`, `doubleclick.net`, `hubspot.com`, `hsforms.com`, `hs-analytics.net`, `intercom.io`, `zendesk.com`, `segment.io`, `sentry.io`, `cloudflare.com`, `w3.org`, `schema.org`）。
2. 在 `_enqueue_clue_service()` 中：若 `scope_st != ScopeStatus.IN_SCOPE`，**默认只记为 `CLUE(clue_type="third_party_sdk")` 节点**（保留线索关系供人工查供应链 SDK），**不写入 `service` 表**（除非配置 `policy_json.store_oos_services=True`）。
3. `AssetsView.vue` / `GET /api/v1/projects/{pid}/nodes` 默认筛选建议增加 `in_scope=true`（并提供切换开关查看越界线索）。

---

### P0-6：修复 `80/443` 传输异常误标 `tcp_only` / `non_http`

**根因**：`asset_graph/probe.py:767–805` 只要 `tcp_open=True` 且 HTTP 请求返回 `reset`/`timeout`/`tls_error`，就一律标记 `LivenessTier.TCP_ONLY`、`StatusClass.NON_HTTP`、`AssetCategory.UNKNOWN_EDGE`；即使端口是 `80/443`（常见于 WAF 丢包、SNI 不匹配、HTTP→HTTPS 强断连）。`correlate.py:463` 只是给打分打了补丁，列表和概览统计依然失真。

**修复方案**：
- 在 `asset_graph/probe.py:767–805` 细分：
  - 若 `tcp_banner_info.get("banner")` 非空，或 `proto` 识别出已知非 HTTP 协议（`ssh`/`redis`/`mysql`/`vnc`/`amqp`/`mqtt`/`ftp`/`smtp`/`jmx`/`postgres`/`mongo`/`kafka`）→ `LivenessTier.TCP_ONLY` + `StatusClass.NON_HTTP` + `AssetCategory.UNKNOWN_EDGE`。
  - 若 `port in (80, 443)` 且无非 HTTP banner：
    - `tls_error` → `http_substate="tls_handshake_failed"`、`asset_category=AssetCategory.UNKNOWN`、`liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK`（建议加一次无 SNI / TLS 1.2 兼容重试！）。
    - `reset`/`timeout` → `http_substate="tcp_open_http_reset"` / `"tcp_open_http_timeout"`、`liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK`、`asset_category=AssetCategory.UNKNOWN`。
  - 移除 `correlate.py:463` 对 `80/443` 误标的依赖补丁，改为数据源头就分类准确。

---

## 3. P1 · 5 项高 ROI 核心能力补全

### P1-1：SourceMap 深度解析引擎（还原 `sourcesContent[]` + 盲探 `.js.map`）

**现状**：
- `asset_graph/extract.py:570` 只提取 `sources[]` 文件名，完全丢弃 `sourcesContent[]`；
- `asset_graph/runner.py:963` 仅在 JS 尾部存在 `sourceMappingURL` 时才请求 `.map`（忽略“注释已删但 `.js.map` 仍暴露”的情况）；
- `asset_graph/runner.py:1123` (`_process_sourcemap`) 抓完 `.map` 只记了 `sources_count`，**未写回节点**；
- `connecteam` 实测 `sourcemap_sources` 被 `node_modules/`、`webpack://webpack/`、`bpm:///HubspotToolsMenu` 淹没。

**开发规格**：
1. **在 `asset_graph/extract.py` 新增 `parse_sourcemap_intel(body_text: str, base_service_url: str) -> dict[str, Any]`**：
   - 分离 `first_party_sources` 与 `vendor_sources`：过滤 `node_modules/`、`webpack://webpack/`、`bpm:///`、`@sentry/`、`/pnpm/`、`__vite` 等前缀。
   - **仅对 `first_party_sources` 对应的 `sourcesContent[i]`**（单文件上限 `128 KB`，总量上限 `2 MB`）执行：
     - 复用 `extract_js_clues()` 提取真实未混淆的 API 路径、路由表、`whitelist_paths`、`env_config_map`、`error_code_dict`、`b_side_feature_tags`；
     - 新增注释敏感线索正则 `_SM_COMMENT_HINT_RE`：匹配 `TODO|FIXME|HACK|临时|调试|上线前删除|内部接口|别外暴露|后门|bypass|skipAuth|test\s*account`，经 `redact_secrets()` 脱敏后保留前 30 条（只留短上下文片段 ≤120 字符，不落盘明文密钥）。
2. **在 `asset_graph/runner.py:953–974` 增强盲探**：
   - 当 `not clues.sourcemap_ref` 且 `self.config.parse_sourcemap_meta` 且非第三方 vendor JS（`_VENDOR_JS_URL_RE` 不命中）时，按 `max_requests_per_service` 预算尝试请求 `{js_url_without_query}.map`（先检查 `Content-Type` 或首字符 `{` + 含 `"mappings"` 和 `"sources"`，防止软 404 误判！）。
   - 若命中盲暴露 `.map`，额外触发 `ChangeType.SOURCEMAP_DECLARED`（`meta={"blind_hit": True}`）。
3. **修复 `runner.py:1123–1133` (`_process_sourcemap`)**：将 `first_party_sources`、`sourcemap_comment_hints`、`sourcemap_endpoints`、`sourcemap_env_hosts` 写回 `js_asset` 及父 `service` 节点并建立边关系。

**新字段（存入 `props`）**：
- `sourcemap_first_party_sources: list[str]`
- `sourcemap_vendor_count: int`
- `sourcemap_comment_hints: list[dict[str, str]]`（`{source, tag, snippet}`，已脱敏）
- `sourcemap_blind_hit: bool`

---

### P1-2：大 JS 滑动窗口、前端反推增强与 `katana` 基线回流

1. **解除 512KB 截断**（`asset_graph/extract.py:226`）：
   - 改为 `max_scan = min(len(js_text), 2_097_152)`（与 `ScopeConfig.max_js_bytes` 对齐），按 `256 KB` 块、`4 KB` 重叠窗口运行线性正则，避免大型 SPA main bundle 后半段的路由表、拦截器白名单和错误码被默默切掉。
2. **扩充 `frontend_intel` 正则**（`asset_graph/extract.py:398–418`）：
   - `whitelist_paths` 补充：`skipAuth`, `permitAll`, `authWhiteList`, `noTokenPaths`, `publicRoutes`, `anonymousPaths`, `openApis`, `bypassAuth`, Vue 路由 `meta:\s*\{\s*(?:requiresAuth|auth|needLogin)\s*:\s*false`, 以及 axios 拦截器模式 `if\s*\(\s*[^)]*\.(?:includes|startsWith|indexOf)\(\s*['"](/[^'"]{2,80})['"]`。
   - `error_code_dict` 收紧：过滤纯年份（`1900–2099`）、CSS/颜色/端口数字噪声，要求键出现在含 `err|error|code|msg|status|ret|提示` 的对象上下文附近，或中文/英文短语长度 ≥3。
3. **`katana` 新发现服务自动入队基线探测**（`asset_graph/worker.py:734–756`）：
   - 记录 `new_svcs_from_katana`；若存在新建的 `IN_SCOPE` 服务且 `auto_enqueue=True`（或 `from_auto_cli=True` 且冷却锁允许），投递增量 `service` 探测任务（带 `trigger_reason="katana_svc_baseline"`，确保 `_should_auto_chain_cli` 不会递归死循环！）。这能直接把 `connecteam` 里 `baseline_mode=unknown`（当前 `154/200`）压下来。

---

### P1-3：DevOps 管控台“二次清单抽取器”（`console_harvester.py`）

**定位**：PDF 第十二章最具价值的一步——“未授权的监控/注册/CI/CD/API 文档工具暴露的是整个企业的服务清单”。当前 `signatures.yaml` 已能识别这批系统，但只停在发一条 `CONSOLE_EXPOSED` 告警。

**新增模块**：`asset_graph/plugins/console_harvester.py`（纯只读 `GET`，复用 `fetch_http_pinned` + `AssetScopeGuard` + `max_requests_per_service` + `redact_secrets`）。

**首批支持 12 类高价值清单接口**（只抽拓扑元数据——服务名/域名/IP/端口/路径/镜像名，**绝不保存口令/Token/密钥明文**）：

| `tech_tag`（来自 `signatures.yaml`） | 只读清单端点 | 抽取内容 | 回灌图谱映射 |
| :--- | :--- | :--- | :--- |
| `nacos` | `/nacos/v1/ns/service/list?pageNo=1&pageSize=100`；`/nacos/v1/ns/catalog/services?pageNo=1&pageSize=100` | 服务名、实例 `ip:port` | `IP`/`SERVICE` + `CLUE(api_prefix)` |
| `eureka` | `/eureka/apps`（`Accept: application/json`） | `app.name`、`instance.ipAddr`/`port`/`homePageUrl` | `SERVICE` + `IP` |
| `consul` | `/v1/catalog/services`、`/v1/catalog/nodes` | 服务名、节点内网 IP | `IP` + `CLUE(service_name)` |
| `prometheus` | `/api/v1/targets` | `discoveredLabels.__address__`、`job`、`scrapeUrl` | `SERVICE`/`IP` + `CLUE(prometheus_job)` |
| `grafana` | `/api/health`、`/api/datasources` | 数据源类型/地址（脱敏密码） | `CLUE(datasource_url)` / `IP` |
| `spring-boot` | `/actuator/mappings`、`/actuator/info`、`/actuator/env`（仅留 key 名） | 全量映射路径、`method`、服务名 | `ENDPOINT` |
| `apisix` | `/apisix/admin/routes`（仅未授权 200 时） | `uris`/`host`/`upstream.nodes` | `DOMAIN`/`IP`/`SERVICE`/`ENDPOINT` |
| `kong` | `/services`、`/routes` | `host`/`port`/`paths`/`hosts` | `DOMAIN`/`SERVICE`/`ENDPOINT` |
| `traefik` | `/api/http/routers`、`/api/http/services` | `rule`（解析 `Host()`/`PathPrefix()`）、backend URL | `DOMAIN`/`SERVICE`/`CLUE` |
| `jenkins` | `/api/json?tree=jobs[name,url]` | Job 列表（反推业务模块与环境名） | `CLUE(cicd_job)` |
| `gitlab` | `/api/v4/projects?visibility=public&per_page=100` | 公开仓库名、`web_url`、`namespace` | `CLUE(repo_url)` |
| `harbor` | `/api/v2.0/projects?page_size=100` | 项目名、镜像仓库计数 | `CLUE(harbor_project)` |
| `druid` | `/druid/weburi.json`、`/druid/datasource.json` | 真实 URI 列表、数据库类型与 host（去账号密码） | `ENDPOINT` + `CLUE(db_host)` |
| `api-doc-platform` | `/swagger-resources`、`/v2/api-docs`、`/v3/api-docs` | 多分组 Swagger 文档 URL → 送入现有 `parse_openapi_doc` | `ENDPOINT` |

**接入点**（`asset_graph/runner.py:817–823`）：
- 当 `cls["asset_category"].value in _CONSOLE_ALERT_CATS` 或 `tech` 命中上述集合，且项目 `policy_json.enable_console_harvest`（默认 `True`）时，调用 `harvest_console_inventory(svc_key, tech, guard=..., resolver=...)`。
- 新发现的域名/IP/服务若 `IN_SCOPE` 则加入图谱并可选择入队探测；越界内网 IP/域名一律记为 `CLUE(clue_type="internal_topology")` 或 `OUT_OF_SCOPE_CLUE`（**绝不越界探测**！）。
- 同时新增 `ChangeType.CONSOLE_INVENTORY_HARVESTED`（`INSTANT` 桶），在详情页展示“已提取服务/接口/Job 清单”。

---

### P1-4：多版本并存增强与业务语义推导轻验证

1. **升级 `_check_version_coexistence`**（`asset_graph/runner.py:1135–1178`）：
   - 原实现缺陷：只检查 `/api/v2/` 或 `/api/v3/`，命中第一条后 `break` 且将 `svc_key` 锁定在 `_version_checked`。
   - 修复：
     - 支持正则 `r"^((?:/api)?)/(v[1-9]\d*)/([A-Za-z0-9_.\-/]+)$"`（覆盖 `/v1/`、`/v2/`、`/v3/`、`/v4/` 以及 `/api/v1/`~`/api/v4/`）；
     - 每个服务最多抽样 `5` 条不同路径尾（按非参数静态路径优先）；
     - 探测版本集合覆盖 `("v1", "v2", "v3", "v4")`；
     - 判定“存活”时不仅看 `200 <= status < 500` 且排除 `404/410` 与 `soft_404`，还需对比**与 `clean_404` 基线骨架 hash 不同**；若返回 `401/403`（区别于 `404`），也算接口存在（标 `auth_gated`），并记录各版本状态码差异（例如 `/v1/` 返回 `200` 而 `/v3/` 返回 `401` → 标 `HIGH` 鉴权落差信号！）。
2. **升级 `infer_sibling_endpoints`**（`asset_graph/extract.py:588–607`）：
   - 从只认 `/create$` 扩充为识别 CRUD 动词集合 `{create, add, save, list, page, detail, get, info, update, edit, delete, remove, export, import, query, search, cancel}`，生成同实体兄弟候选及 C↔B 对称候选（如 `/api/<ent>/*` → `/admin/<ent>/{list,manage,export,delete}`）。
   - 新增开关 `policy_json.verify_inferred_endpoints`（默认 `False`，授权靶场/深度模式按需开启）：以只读 `GET`/`HEAD` 验证，**仅对与基线 404/soft404 明显不同且非 `hard_block_403` 的响应**提升为 `is_inferred=False, confidence=75, source="verified_inferred"`。

---

### P1-5：主动协议识别（`tcp_banner`）与受控 UDP 发现

1. **升级 `read_tcp_banner`**（`asset_graph/probe.py:365–404`）：
   - 在被动 `recv(256)` 为空后，按端口及通用策略发送**无害只读协议探测包**（每次连接 ≤1 包、超时 `0.8s`）：
     - `6379`（Redis）：`b"*1\r\n$4\r\nPING\r\n"` → 匹配 `+PONG` / `-NOAUTH` / `-ERR`
     - `11211`（Memcached）：`b"version\r\n"` → 匹配 `VERSION `
     - `8080/8081/8848/8070/9200/8500/8761/9090/9100/9180/8001/15672/5601/6060/3000/5000` 或未知端口：先试轻量 `b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"`（匹配 `HTTP/1.`/`HTTP/2` → 回标为 `http_on_nonstd_port` 并触发 HTTP 探测！）
     - `1099`（JMX/RMI）：`b"\x4a\x52\x4d\x49\x00\x02\x4b"` → 匹配 `\x4e`（RMI Ack）
     - `50000`（Jenkins agent）：识别 `X-Jenkins-CLI` 或 TLS
     - 通用 TLS 探测：若 TLS 握手成功，同时读取 `getpeercert(binary_form=True)` 解析证书 SAN（补充发现隐藏域名！）与 ALPN 协议（`h2`/`http/1.1`）。
   - 补齐 `_BANNER_PROTOS`：增加 `postgres`, `mongodb`, `kafka`, `rtsp`, `ldap`, `rdp`, `socks5`。
2. **新增受控 UDP 发现**（`asset_graph/plugins/cli_scanners.py`）：
   - 新增 `run_udp_discovery(targets, ports=(161, 5353, 123, 1900), timeout=2.0, allow_private_ips=False)`（纯 Python `socket.SOCK_DGRAM` + 固定无害只读报文，无需 `NET_RAW` 权限，跳过 CDN IP 与 `_is_forbidden_ip`）：
     - `161/udp`（SNMPv2c `public` GetRequest `sysDescr.0` OID `1.3.6.1.2.1.1.1.0`）→ 解析返回值记为 `udp://ip:161` + `sysDescr` 线索（高危信号！）
     - `5353/udp`（mDNS `_services._dns-sd._udp.local` PTR 查询）→ 解析服务发现记录
     - `1900/udp`（SSDP `M-SEARCH`）→ 提取 `SERVER`/`LOCATION`
     - `123/udp`（NTP mode 3 客户端请求）→ 判断存活
   - 在 `cli_tool_task`（`worker.py`）和 Web `RunsView.vue` 的外部工具栏增加「UDP 轻探测（161/5353/123/1900）」选项。

---

## 4. P2 · 主动画像、第六关联维度与 AI 深挖闭环

### P2-1：主动 `OPTIONS` / `Host` / SNI 虚拟主机轻探测

1. **`OPTIONS` 方法枚举**（`asset_graph/probe.py`）：
   - 在 `baseline_mode != HARD_LOCK_ALL` 且 `liveness_tier in (BIZ_ALIVE, AUTH_GATED)` 且当前 `allow_methods` 为空时，追加 1 次 `OPTIONS /` 请求，提取 `Allow` 和 `Access-Control-Allow-Methods`（只读收集，不主动发写方法 `PUT/DELETE/PATCH`！），并记录 CORS 配置摘要（如 `ACAO: *` + `ACAC: true`）。
2. **`Host` / SNI 虚拟主机对比**（可选开关 `policy_json.check_vhost_diff=False`）：
   - 当某公网 IP（非 CDN/非高扇出）托管多个同项目域名，或存在 `origin_candidate` 时，向候选源站 IP 带目标域名 `Host` 头及 SNI 发起 1 次只读 `GET /`；对比响应骨架与直接访问 CDN 的骨架（相似度 ≥0.7 或标题/favicon 一致）→ 标记 `origin_verified=True`（权重提升至 `+40`，高置信告警！）。
3. **响应头微服务边界采集**（`asset_graph/probe.py` + `asset_graph/correlate.py`）：
   - 显式提取 `X-Service-Name`、`X-Upstream`、`X-Upstream-Addr`、`X-Backend-Server`、`X-Envoy-Upstream-Service-Time`、`X-Kong-Upstream-Latency`、`X-APISIX-Upstream-Status`、`X-Gateway-Version`，写入 `proxy_profile.upstream_hints` 并用于 `SERVICE_BOUNDARY` 切分。

---

### P2-2：补齐第六关联维度——人员 / 组织同源 (`OWNER_MATCH`)

1. **`asset_graph/models.py`**：
   - `ClueType` 新增：`OWNER_EMAIL = "owner_email"`、`OWNER_TEAM = "owner_team"`
   - `EdgeRel` 新增：`OWNER_MATCH = "owner_match"`
2. **`asset_graph/extract.py`**：
   - HTML 提取 `<meta name="author">`、`<meta name="copyright">`；
   - JS/SourceMap 提取 `@author`、`@maintainer`、合法企业邮箱域名（过滤 `example.com`/`noreply@github.com`/`sentry.io` 等噪声）；
   - 结合 `cert.subject_o`/`cert.email`、GitLab namespace、Jenkins Job 前缀、Confluence 空间名。
3. **`asset_graph/correlate.py`**：
   - 对共享同一 `owner_email` 或（非公共 CA 的）`owner_team`/`subject_o` 且成员数在 `2..50` 之间的服务/证书建立 `OWNER_MATCH` 边，前端图谱 (`GraphView.vue`) 加对应图例色。

---

### P2-3：内置 AI 深挖闭环（复用仓库现有 `loop_pentest/`）

仓库里已经存在 `loop_pentest/`（含 `captain.py`、`mcp_server.py`、`pi_runtime.py`、`engine.py`），当前和 `asset_graph` 之间只有非常单薄的 `export_loop_samples()`（`asset_graph/export.py:97–131`）。

1. **升级 `export_loop_samples()` 到 Schema v2.0（保持向后兼容字段）**：
   每条样本补充 `context_pack`：
   ```json
   {
     "sample_id": "ag-001",
     "method": "GET",
     "url": "https://admin.example.com",
     "role": "anonymous",
     "headers": {},
     "body": "",
     "response_status": 200,
     "response_snippet": "tier=biz_alive; class=spa_shell; score=115; reasons=...",
     "context_pack": {
       "schema_version": "2.0",
       "liveness_tier": "biz_alive",
       "baseline_mode": "clean_404",
       "block_layer": "none",
       "status_class": "spa_shell",
       "side_tag": "b_side",
       "auth_scheme": "jwt_bearer",
       "priority_score": 115,
       "priority_reasons": ["..."],
       "proxy_profile": {},
       "frontend_intel": {},
       "frontend_routes": [],
       "endpoints_sample": [],
       "sourcemap_comment_hints": [],
       "b_side_feature_tags": [],
       "c_b_linked_peers": [],
       "env_pair_peers": [],
       "origin_candidates": [],
       "recent_js_diff": {}
     }
   }
   ```
2. **新增 `asset_graph/plugins/ai_triage.py` 与 Celery 任务 `ai_triage_task`**（走 `cpu_parse` 或独立 `ai_analyze` 队列）：
   - **触发条件**：手动按钮（`POST /api/v1/projects/{pid}/ai-triage`）或每轮扫描后仅针对 **Top-N 代表簇（默认 10）** + 本轮出现 `JS_BUNDLE_CHANGED` / `CONSOLE_EXPOSED` / `SOURCEMAP_DECLARED` 的节点触发。
   - **Provider 配置**：复用 OpenAI-compatible 环境变量 / `source_configs`（`plugin_key="llm_provider"`，默认关闭），支持接入本地模型或 API。
   - **输出契约（严格 JSON，写入 `node.props.ai_analysis`）**：
     ```json
     {
       "summary": "该站为 B 端微前端后台，与 C 端共用 JWT issuer",
       "auth_assessment": "前端白名单含 /api/open/export，需重点核验后端是否免鉴权",
       "next_checks": [
         "对比 /v1/ 与 /v3/ 用户接口鉴权差异",
         "用 C 端低权账号核验 /admin/user/export 是否存在角色校验"
       ],
       "confidence": 0.78,
       "model": "...",
       "analyzed_at": "..."
     }
     ```
   - 前端 `AssetsView.vue` 的「概览与打分」页签增加「AI 研判建议」卡片 + 一键推送到 `loop_pentest`（通过已有 `loop_samples` JSON 或 MCP tool）。

---

### P2-4：数据源补全与自动化 Wayback 适配器

1. **新增 `asset_graph/plugins/wayback.py`**（免 Key，接入 `free_intel_task`）：
   - 调用 Wayback CDX API：`https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original,statuscode,timestamp&collapse=urlkey&limit=500`
   - 提取历史子域、已下线老路径（如 `/v1/`、`/admin/`、`.jsp`/`.action`/`.bak`/`.map`）、历史接口参数名；
   - 域名记为 `CLUE`/`DOMAIN`（按范围判 `IN_SCOPE`/`OUT_OF_SCOPE_CLUE`），老路径记为 `source="wayback_auto"`、`is_shadow_candidate` 候选。
2. **启用并验证当前 `enabled=False` 的 6 个数据源**：
   - `mapping_fofa`、`mapping_hunter`、`mapping_quake`（补充凭据后跑 `POST /api/v1/projects/{pid}/mapping/expand` 校验语法翻译与去重合并）；
   - `otx_pdns`（免费 Key，注册即得，大幅提升历史源站 IP 发现率）；
   - `pdns_generic`（对接自建或企业授权 PDNS API）；
   - `webhook_generic`（配飞书/钉钉/企业微信机器人，验证即时高危信号与每日摘要推送及静默规则生效）。

---

## 5. P3 · 迁移脚本、回归测试与验收 KPI

### 5.1 存量脏数据一次性清理（部署 P0 后执行）

先备份数据库，再以只读预览确认行数后执行：

```sql
-- 1) 预览并清理因 worker.py:748 参数颠倒产生的 /GET /POST 等脏 endpoint 节点
SELECT count(*) FROM nodes
WHERE kind = 'endpoint'
  AND source = 'katana'
  AND props->>'path_template' IN ('/GET','/POST','/PUT','/PATCH','/DELETE','/OPTIONS','/HEAD');

-- 确认后删除（外键 edges 会级联或先删关联边），随后重新运行 katana + recorrelate
DELETE FROM nodes
WHERE kind = 'endpoint'
  AND source = 'katana'
  AND props->>'path_template' IN ('/GET','/POST','/PUT','/PATCH','/DELETE','/OPTIONS','/HEAD');

-- 2) 停用与打分/方法论冲突的默认隐藏规则
UPDATE suppression_rules
SET enabled = FALSE
WHERE name = '默认隐藏-裸中间件 404';
```
完成后调用 API 重跑聚类与关联：`POST /api/v1/projects/{pid}/runs`（`mode="recorrelate"`）并重新执行一次 `katana` 与 `probe` 增量扫描。

### 5.2 回归测试清单（挂接现有测试套件）

| 测试文件 | 需新增用例 |
| :--- | :--- |
| `tests/test_cli_scanners.py` | `katana` 入库断言 `path_template != "/GET"`；`run_udp_discovery` mock SNMP/mDNS 响应与禁用 IP 拦截 |
| `tests/test_asset_graph_unit.py` | `parse_sourcemap_intel`（过滤 `node_modules`/`bpm:///`、脱敏 `TODO` 注释）；`dedupe` 排除 HubSpot `x-hs-*` 头；`infer_env_tag("book-a-demo.example.com") != "legacy"`；`fallback_generic_404` 不再标 `bare_server_404`；`whitelist_paths` 覆盖 `skipAuth`/Vue `meta.requiresAuth: false`/axios 拦截器 |
| `tests/test_asset_graph_e2e.py` | 模拟 Nacos/Eureka/Prometheus/Spring Actuator/APISIX 未授权控制台，验证 `console_harvester` 只读回灌服务/接口且不越界探测 |
| `tests/test_14_capabilities_matrix.py` | 新增版本并存 `/v1` vs `/v3`（含 `200` vs `401` 差异）、`OPTIONS` 填充 `allow_methods`、`OWNER_MATCH` 边、`export_loop_samples` v2 `context_pack` 断言 |
| `tests/test_m1_m4_hardening.py` | 确认 `console_harvester`、`sourcemap_blind_hit`、Wayback CDX、`ai_triage_task` 全部经过 `ScopeGuard` 且阻断 `169.254.169.254`/`198.18.0.0/15` |

运行命令：
```powershell
pytest tests/test_asset_graph_unit.py tests/test_cli_scanners.py tests/test_asset_graph_e2e.py tests/test_14_capabilities_matrix.py tests/test_m1_m4_hardening.py -q
```

### 5.3 验收 KPI（以 `connecteam` 复扫前后对比）

| 指标 | 修复前基线（实测） | v2.1 验收目标 |
| :--- | :---: | :---: |
| `katana` `route_prefixes` 中出现 `"/GET"`/`"/POST"` | `5/5` Top 站点 | **`0`** |
| `bare_server_404` 被默认抑制隐藏占比 | `100%`（48/48） | **`0%`**（默认可见，仅黑名单默认页隔离） |
| SaaS/CDN 标准头（HubSpot/CF 等）误判二开率 | `~13.5%`（27/200） | **`< 3%`** |
| 首页营销站误标 `legacy`/`shadow_asset` | 存在（`book-a-demo`） | **`0`** |
| 第三方社交/商店域名混入 `service` 表 | 需手动隐藏 `5+` 条 | **`0`**（转入 `clue:third_party_sdk`） |
| 前 200 存活/高分服务 `baseline_mode=unknown` 占比 | `77%`（154/200） | **`< 25%`** |
| 真实非 HTTP 端口 `tcp_banner` / 协议识别率 | `0%`（0/200） | **`> 60%`** |
| `allow_methods` 非空覆盖率（存活站点） | `0%` | **`> 50%`** |
| 管控台未授权后二次清单回灌 | 无 | 支持 12+ 类控制台并有单测/e2e 全绿 |

---

## 6. 分阶段开发排期建议

- **Milestone A · 止血与降噪精度（1–2 天）**：`P0-1` → `P0-6` + 清理 SQL + 单元测试全绿 → 在 `connecteam` 重跑 `recorrelate` 验证 KPI 前 5 项。
- **Milestone B · 发现与反推深度（4–7 天）**：`P1-1`（SourceMap 深度解析）→ `P1-2`（大 JS 窗口 + 白名单 + `katana` 回流基线）→ `P1-3`（`console_harvester.py`）→ `P1-4`（多版本 + 语义轻验证）→ `P1-5`（主动 `tcp_banner` + UDP）。
- **Milestone C · 主动画像与 AI 闭环（5–8 天）**：`P2-1`（`OPTIONS`/vhost/微服务头）→ `P2-2`（`OWNER_MATCH` 第 6 维）→ `P2-4`（Wayback CDX + 配齐测绘 Key）→ `P2-3`（`loop_samples` v2 + `ai_triage_task`）。
- **运维安全附注**：
  - 所有新规则改动优先进 `asset_graph/rules/signatures.yaml` 并附 `test_cases`，通过 `/api/v1/rules/signatures` 热更新；
  - 对外暴露前轮换已出现在日志/对话中的 `ag_token` 或缩短 JWT/Cookie 有效期；
  - 如需将 `console_harvester` 或 `verify_inferred_endpoints` 用于第三方 SRC，务必在项目配置中保持 `max_qps` 温和、且严守目标授权范围。
