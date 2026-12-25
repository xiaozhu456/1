# 06. 测试策略、度量指标与分阶段路线图（Step 6）

> **前置依赖**：[00_context.md](./00_context.md) ~ [05_deployment_ops_and_security.md](./05_deployment_ops_and_security.md)（均已锁定 v1.0）
>
> **状态**：已锁定（v1.0，2026-12-21）

---

## 1. 四层测试金字塔

### L1：确定性纯函数单元测试（CI 秒级，零网络）

覆盖所有核心契约与安全边界，目标核心域分支覆盖率 `>= 85%`：

- **规范化键（`canonical_key`）**：大小写、末尾点、IDN Punycode、IPv6 压缩、默认端口省略、路径 `{id}` 模板折叠、参数**去值留名**。
- **授权与 SSRF 护栏（`ScopeGuard`）**：`DENIED > IN_SCOPE > OUT_OF_SCOPE_CLUE` 优先级、`expires_at` 到期阻断、默认私网/回环阻断、`allow_private_ips=true` 时仍**永久阻断 `169.254.169.254`**。
- **脱敏器**：`Authorization`、`Cookie`、`Set-Cookie`、常见 API Key/JWT 替换为 `[REDACTED]`，且保留 JSON/Header 结构合法性。
- **指纹与偏差**：`favicon_mmh3` 已知样本校验、`skeleton_hash` 对 CSRF/时间戳动态扰动的稳定性、`header_sig` 易变头剔除、`error_shape_deviation` 标准 Spring/APISIX/Kong 与定制体区分。
- **聚类与防误合并**：命中 `fingerprint_blacklist` 时置 `is_generic_default = TRUE` 且不跨业务合并；代表节点选举多次重算结果完全一致。
- **JS/OpenAPI 提取安全**：常见 `axios`/`fetch`/异步 chunk/多版本/多环境/B 端线索/SourceMap 声明提取准确；**构造超长单行压缩 JS 与易回溯模式，断言单文件 `< 1s` 结束**。
- **输出安全**：CSV 导出对 `= + - @ \t \r` 开头单元格转义；Webhook `X-AssetGraph-Signature` HMAC-SHA256 验签；`loop_samples` 导出结构校验。

### L2：黄金样本回归集（`tests/golden/`）

保存**已脱敏**的典型响应样本（每类至少 2 份变体），作为 `rules/signatures.yaml` 热加载与 CI 的硬门禁：

- `bare_server_404`：Nginx 默认 404、Tomcat 默认 404、Apache 默认 404
- `framework_404`：Spring Whitelabel HTML、Spring 默认 JSON、Django Debug 404、Next.js 404
- `gateway_404`：APISIX JSON 404、Kong JSON 404
- `cdn_waf_404` / `hard_block_403`：云厂商统一 403/404 页
- `spa_shell` / `soft_404`：单挂载节点 SPA + 任意路径返回 `200` 软 404
- `custom_error_shape`：定制 `{code, msg, traceId}` 错误体
- `js_bundle` / `openapi`：异步 chunk、多环境 `config`、`sourceMappingURL` 声明、OpenAPI v2/v3

> **规则更新铁律**：任何新增或修改 `signatures.yaml` 必须同时补对应黄金样本；回归集未 **100% 通过** 时，API `/api/v1/rules/signatures` 与 CI 均拒绝生效。

### L3：本地仿真多服务靶场 E2E（无外网可跑）

维护独立靶场 `benchmarks/mock_surface_lab.py`，一次启动模拟 **14 个真实高频脏场景**：

| # | 场景 | 必须验证的结果 |
|---:|---|---|
| 1 | 泛解析假子域（同 IP 同响应）+ 泛解析真实虚拟主机（Host 差异响应） | 假子域折叠为 `observe_only`；真虚拟主机正常保留展开 |
| 2 | TCP 端口打开但 HTTP 无响应/连接重置 | `liveness_tier = 'tcp_only'`、`scan_decision = 'flag_middleware'` |
| 3 | Nginx 裸 404 + Spring Whitelabel + APISIX JSON 404 | 三者分类严格区分，无交叉误判 |
| 4 | 全局统一 403 入口 | `baseline_mode = 'uniform_403'`、`scan_decision = 'skip_path_enum'` |
| 5 | SPA 软 404（任意路径返回 200 且同骨架） | `baseline_mode = 'soft_404'`，不误报大量存在路径 |
| 6 | 3 个同业务 favicon/骨架站点 + 2 个 Nginx 默认页站点 | 前 3 个聚成 1 簇选 1 代表；后 2 个命中黑名单**不合并成业务簇** |
| 7 | 自签名 TLS 证书含 1 个内部授权 SAN + 1 个越界 SAN | `binary_form=True` 成功解析；越界 SAN 标 `out_of_scope_clue` 且**零发包** |
| 8 | `302` 重定向至 `127.0.0.1`、`169.254.169.254` 与越界域名 | 逐跳拦截、记 `redirects_to` / `blocked_scope`，**零越界请求** |
| 9 | Gzip 压缩炸弹 / `5 MiB` 超大 JS | 按解压上限截断，Worker 内存平稳无崩溃 |
| 10 | SPA JS 含多环境域、微服务前缀、`/v1/v3`、B 端关键词、SourceMap 声明 | 完整产出 `endpoint`、`js_asset`、`clue`、`env_pair`、`c_b_hint` |
| 11 | 开放 `/v3/api-docs` OpenAPI 文档 | 产出 `openapi_exposed` 高信号事件并提取参数名（无值） |
| 12 | 模拟目标连续失败 2 次 → 5 次 → 恢复 | `lifecycle` 准确走 `active → stale → gone → resurfaced` |
| 13 | 运行中触发 `Kill Switch` 与 `SIGTERM` 后 `resume` | Kill Switch `<= 3s` 停发；`resume` 不丢队列、不重扫已完成节点 |
| 14 | 连续两轮巡检含新增服务与 JS 变化 | `change_events` 精准报出差异，同轮重跑 `dedup_key` 零重复 |

### L4：4C8G 压测与故障恢复验收

在目标 `4C8G` Linux（或等效内存限制 Compose 环境）模拟 **`5,000` 个种子服务**跑一轮 `full` + 一轮 `incremental`：

- 所有容器 **0 次 OOMKilled（Exit Code `137`）**；
- `postgres` 连接数峰值 `< 45 / 50`，Redis 内存 `< 220 MiB / 256 MiB`；
- `GET /projects/{pid}/nodes`（带 `pg_trgm` `q=` 与游标分页）**P95 `< 250ms`**；
- `GET /nodes/{nid}/subgraph?depth=2&limit=200`（递归 CTE）**P95 `< 300ms`**；
- 单轮 `5,000` 种子增量复查在 `<= 2 小时` 内收敛；
- `gc-raw` 清理演练：过期未 `pinned` blob 删除成功，`pinned=true` 与未确认变更关联 blob 零误删；
- 备份恢复演练：`pg_restore` 恢复至临时库后核心表行数、索引与 `assetctl status` 全部正常。

---

## 2. 上线后核心度量指标（衡量“是不是真好用”）

| 指标 | 定义 | 试运行参考目标 | 异常时的调整动作 |
|---|---|---|---|
| **降噪压缩比** | `in_scope 存活 service 数 / 非 generic 簇数` | `>= 2:1`（视目标规模） | 偏低 → 补充内部骨架/响应头聚类权重 |
| **误合并率** | 随机抽样 20 个簇，跨无关业务合并占比 | `< 5%` | 偏高 → 将高频通用指纹加入 `fingerprint_blacklist` |
| **拦截识别准确率** | 抽样核验 `uniform_403` / `soft_404` 分类 | `>= 95%` | 偏低 → 补黄金样本并调整 `signatures.yaml` |
| **展开增量率** | 经 SAN / JS / OpenAPI / CT / PDNS 新增的 `in_scope` 有效节点占比 | `>= 15%` | 偏低 → 检查外部 API 配额、JS chunk 上限与规则 |
| **告警信噪比** | `high/critical_signal` 中人工认可“值得看”占比 | `>= 60%` | 偏低 → 调整 `suppression_rules` 或降级某类 `change_type` |
| **断点恢复率** | 中断后 `resume` 正常完成比例 | `100%` | 未达标 → 检查 `frontier_items` 状态转移事务 |

---

## 3. 分阶段开发与上线路线图

> **开发节奏原则**：每个阶段结束必须通过对应 **Exit Criteria（准出标准）** 才进入下一阶段，避免像“同时铺前后端 + 插件 + 调度”那样反复重构。

| 阶段 | 周期参考 | 核心交付 | 准出标准（Exit Criteria） | 回退 / 止损策略 |
|---|---|---|---|---|
| **Phase 1：核心内核与靶场闭环** | 1 ~ 1.5 周 | `models` / `guardrail` / PG 16 DDL & Alembic / `ingest` / `probe` / `dedupe` / `extract` / `correlate` / `assetctl` + `signatures.yaml` | L1、L2 与 L3（除 Compose 专属项）全绿；`assetctl` 可在单机命令行跑完导入→展开→Diff→导出 | 不先写前端；数据模型未稳前不接外部 API |
| **Phase 2：API + Celery 调度 + 4C8G 部署** | 1 周 | FastAPI `/api/v1`、Celery 四队列 + Beat、Docker Compose + Caddyfile、`backup.sh`、`FileImport` + `CT Logs` 插件、Kill Switch + SSE | L3 全部 14 项通过；Kill Switch `<= 3s` 生效；`backup.sh` 演练恢复通过 | 外部插件若限流/不稳定可先关开关，不影响离线导入与主动展开 |
| **Phase 3：Web 6 视图 + 被动源 + 通知** | 1.5 ~ 2 周 | Vue 3 + Element Plus 6 视图 + Cytoscape 局部图谱（`limit=200`）+ `Passive DNS` / `Mapping API` 插件 + HMAC Webhook（含飞书/钉钉/Telegram 模板） | 全部主流程在浏览器走通无 `v-html`/XSS/CSV 注入；L4 `5,000` 种子压测通过 | 图谱视图若影响交付进度，可后置到表格+详情抽屉稳定后再上 |
| **Phase 4：Pilot 试运行与规则校准** | 1 ~ 2 周 | 接入 1~2 个授权 SRC 项目连续跑 7 天每日巡检；把真实误报脱敏沉淀进 `tests/golden/`、`fingerprint_blacklist`、`suppression_rules` | 连续 7 天零 OOM、零越界请求、零告警风暴；误合并率 `< 5%`、告警信噪比达到可接受水平 | 异常项目随时切 `project_pause`，不影响其他项目 |
| **Phase 5：稳态运行与按需扩展** | 长期 | 批量接入日常项目；按需追加 `DevOps/Docs Import`、可选 LLM 混淆 JS 摘要插件 | 仅当触发 `ADR-001` / `ADR-003` 阈值时才扩容 `8C16G` 或按月分区 `observations` | 保持纯规则主干随时可脱离 LLM 独立运行 |

---

## 4. 真实上线前 Go / No-Go 总检表（10 条硬门禁）

- [ ] 1. `.env` 已替换全部默认占位符、`chmod 600`、`FERNET_MASTER_KEY` 已离线备份，`BOOTSTRAP_ADMIN_PASSWORD` 已移除。
- [ ] 2. `postgres` / `redis` 仅位于 `backend_internal`（无宿主端口），`caddy` 仅监听 `127.0.0.1` 或内网 VPN IP。
- [ ] 3. 宿主机已加 `DOCKER-USER` 规则阻断容器访问 `169.254.169.254/32`，应用层 `ScopeGuard` 测试通过。
- [ ] 4. 首启项目均已配置明确 `expires_at`、`allowed_hosts`、`denied_hosts` 与合理的 `max_qps`。
- [ ] 5. `Kill Switch` 实测可在 `<= 3s` 内暂停在途 Worker 新发请求。
- [ ] 6. `L1` / `L2` / `L3`（14 场景）/ `L4`（4C8G 压力）全部通过，零 OOMKilled。
- [ ] 7. `signatures.yaml` 回归集 100% 通过，内置默认指纹黑名单已灌库。
- [ ] 8. SSE 进度实时推送正常（Caddy `flush_interval -1` 生效），CSV 导出公式转义与 `raw/` 下载安全头核验通过。
- [ ] 9. 每日 `backup.sh` 定时任务已启用，且已完成 **1 次真实 `pg_restore` 恢复演练**。
- [ ] 10. `gc-raw --dry-run` 演练确认不会误删 `pinned` 或未确认告警证据。

---

## 5. Step 6 确认记录（已拍板）

- [x] L3 14 个靶场必测场景与 10 条 Go/No-Go 上线门禁
- [x] 保留 `docs/handbook_drafts/00~06_*.md` 原位存档，并汇总定稿为 `docs/asset_graph_production_handbook.md`
