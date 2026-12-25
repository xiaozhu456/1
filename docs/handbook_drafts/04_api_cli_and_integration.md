# 04. API、CLI、Web 信息架构与外部集成契约（Step 4）

> **前置依赖**：[00_context.md](./00_context.md)（v1.0）、[01_scope_and_adr.md](./01_scope_and_adr.md)（v1.0）、[02_domain_and_data_model.md](./02_domain_and_data_model.md)（v1.0）、[03_pipeline_and_rules.md](./03_pipeline_and_rules.md)（v1.0）
>
> **约定**：所有请求/响应字段与枚举严格引用 `02_domain_and_data_model.md`。
>
> **状态**：已锁定（v1.0，2026-12-21）

---

## 1. REST API 通用约定

- **Base Path**：`/api/v1`（通过 Caddy 同域反代，前端免 CORS；OpenAPI `/api/v1/openapi.json` 默认仅登录态可读）。
- **认证机制**：
  - Web 端：`Argon2id` 密码校验 + Redis Session Cookie（`HttpOnly; SameSite=Strict`，走 HTTPS 时附 `Secure`）；写操作附 CSRF Token 或同源检查。
  - 脚本 / 自动化：`Authorization: Bearer ag_<token>`（对应 `api_tokens.token_sha256`，区分 `readonly` / `operator` 角色）。
- **幂等性**：`POST /projects/{id}/runs`、`POST /projects/{id}/imports`、`POST /projects/{id}/exports` 支持请求头 `Idempotency-Key`（Redis 暂存 10 分钟，防前端双击重复建任务）。
- **分页规范**：高频列表（`nodes`、`observations`、`change_events`、`audit_logs`）使用 `limit`（默认 `50`，硬上限 `200`）+ 游标 `cursor`（避免深翻页 `OFFSET` 拖慢 PostgreSQL）。
- **统一错误包**：

```json
{
  "error": {
    "code": "SCOPE_EXPIRED",
    "message": "Project scope expired at 2026-12-20T00:00:00Z",
    "request_id": "req_9f2a1c4b",
    "details": {}
  }
}
```

| HTTP 状态 | 典型 `error.code` | 场景 |
|---:|---|---|
| `400` | `VALIDATION_ERROR` / `INVALID_RULE_SCHEMA` | 参数或规则语法不合法 |
| `401` | `UNAUTHORIZED` / `TOKEN_EXPIRED` | 未登录或 Token 失效 |
| `403` | `FORBIDDEN` / `SCOPE_DENIED` | 权限不足或请求违反范围约束 |
| `404` | `NOT_FOUND` | 资源不存在 |
| `409` | `CONFLICT` / `GLOBAL_PAUSED` / `RUN_ACTIVE` | 重名、全局熔断中或任务冲突 |
| `429` | `RATE_LIMITED` | 登录或导出触发本地限速 |
| `503` | `BACKPRESSURE_ACTIVE` | 4C8G 内存/队列触发背压保护 |

---

## 2. 核心 REST API 端点表

### 2.1 系统、认证与全局熔断

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| `POST` | `/auth/login` | 匿名（限速） | 登录并下发 Session Cookie（连续失败 5 次锁定 15 分钟） |
| `POST` | `/auth/logout` | 登录态 | 销毁 Redis Session |
| `GET` | `/auth/me` | 登录态 | 返回当前账号/Token 角色与授权项目 |
| `GET` | `/system/health` | 本机探针 | 区分 `live`（进程存活）与 `?check=ready`（PG + Redis 连通） |
| `GET` | `/system/status` | `readonly` | 返回 `global_pause`、各 Celery 队列深度、容器/宿主内存水位、磁盘可用空间 |
| `POST` | `/system/kill-switch` | `admin` | `{"paused": true/false, "reason": "..."}`，写 Redis + `settings` + `audit_logs`（`<= 3s` 生效） |

### 2.2 项目与授权 Scope

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| `GET` | `/projects` | `readonly` | 项目列表（附活跃节点数、簇数、未读高优变化数、到期状态） |
| `POST` | `/projects` | `operator` | 创建项目（强制校验 `expires_at > NOW()` 与 `allowed_hosts/cidrs` 非空） |
| `GET` | `/projects/{pid}` | `readonly` | 项目详情与当前预算消耗 |
| `PATCH` | `/projects/{pid}` | `admin` | 更新 Scope / 预算 / Cron（写入 `audit_logs`，记录前后 diff） |
| `POST` | `/projects/{pid}/pause` | `operator` | `{"paused": true/false}` 单项目暂停/恢复 |
| `POST` | `/projects/{pid}/scope/promote` | `admin` | 将已选中 `out_of_scope_clue` 节点对应域名加入 `allowed_hosts` 并更新 `scope_status='in_scope'` |
| `DELETE` | `/projects/{pid}` | `admin` | 二次确认删除项目及级联资产（写审计） |

### 2.3 种子导入与巡检任务

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| `POST` | `/projects/{pid}/imports` | `operator` | 上传 txt / `httpx.jsonl` / HAR（支持 `?dry_run=true` 只预演统计三态命中分布不落库） |
| `POST` | `/projects/{pid}/runs` | `operator` | 触发巡检 `{mode: "full|incremental|passive_only|recorrelate", sources?: [...]}` |
| `GET` | `/projects/{pid}/runs` | `readonly` | 历史任务列表（含 `stats_json`、`requests_used`） |
| `GET` | `/runs/{run_id}` | `readonly` | 单任务状态与 `frontier_items` 状态分桶统计 |
| `GET` | `/runs/{run_id}/events` | `readonly` | **SSE（Server-Sent Events）** 实时进度流（比 WebSocket 在单机反代下更稳） |
| `POST` | `/runs/{run_id}/cancel` | `operator` | 取消任务并停止继续领队 |
| `POST` | `/runs/{run_id}/resume` | `operator` | 从 `frontier_items` 中 `pending`/`retry_wait`/`circuit_open(已冷却)` 继续执行 |

### 2.4 资产、簇、关系图与原始证据

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| `GET` | `/projects/{pid}/nodes` | `readonly` | 高密度筛选：`kind`, `scope_status`, `lifecycle`, `liveness_tier`, `status_class`, `baseline_mode`, `scan_decision`, `is_representative`, `hide_suppressed`（默认 `true`）, `min_score`, `starred`, `tag`, `q`（`pg_trgm` 子串）, `sort` |
| `GET` | `/nodes/{nid}` | `readonly` | 完整详情（`props`、`priority_reasons`、来源列表、入边/出边摘要、最新观察） |
| `PATCH` | `/nodes/{nid}` | `operator` | 仅允许修改人工字段：`tags`, `starred`, `user_note`, `lifecycle`（`suppressed`/`active`） |
| `GET` | `/nodes/{nid}/observations` | `readonly` | 历史观察时间线（支持按 `probe_kind` 过滤） |
| `GET` | `/nodes/{nid}/subgraph` | `readonly` | PG 递归 CTE 局部子图：`?depth=1|2&limit=200&rels=...`（**硬上限 `limit <= 200`**，返回 `truncated: true/false`） |
| `GET` | `/projects/{pid}/clusters` | `readonly` | 指纹簇列表（支持 `?include_generic=false` 默认隐藏黑名单默认页簇） |
| `GET` | `/clusters/{cid}` | `readonly` | 簇详情与成员列表 |
| `GET` | `/projects/{pid}/subnets` | `readonly` | 按 `ip.props.subnet_24` 实时聚合网段与关联服务 |
| `GET` | `/raw/{sha256}` | `readonly` | 下载脱敏后原始载荷；强制响应头 `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` + `CSP: sandbox` |

### 2.5 变更、抑制规则、数据源、规则热加载、导出与审计

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| `GET` | `/projects/{pid}/changes` | `readonly` | 变更事件列表（按 `severity`, `change_type`, `acknowledged`, 时间段筛选） |
| `POST` | `/changes/ack` | `operator` | 批量标记已读 `{ids: [...]}` |
| `GET/POST/PATCH/DELETE` | `/suppression-rules` | `operator` | 误报/噪声抑制规则 CRUD（新增时可先 `?preview=true` 看预计命中多少资产） |
| `GET/POST/DELETE` | `/fingerprint-blacklist` | `admin` | 高频默认指纹黑名单管理（修改后可一键触发 `recorrelate`） |
| `GET/PUT` | `/source-configs/{plugin_key}` | `admin` | 插件配置；**永不回显明文 API Key**，仅返回 `has_credentials` 与配额使用率 |
| `POST` | `/source-configs/{plugin_key}/test` | `admin` | 最小配额连通性测试 |
| `GET/PUT` | `/rules/signatures` | `admin` | 查看/提交新 `signatures.yaml`；后端自动跑 Schema 校验与内置 `test_cases`，**任意用例失败即拒绝覆盖** |
| `POST` | `/projects/{pid}/exports` | `readonly` | 生成导出任务：`format` in `json \| csv \| markdown \| loop_samples`（含筛选条件） |
| `GET` | `/exports/{job_id}/download` | `readonly` | 下载导出文件（CSV 强制防公式注入转义） |
| `GET/POST/DELETE` | `/api-tokens` | `admin` | 签发（仅创建时显示一次明文）/吊销 API Token |
| `GET` | `/audit-logs` | `admin` | 只增审计日志检索 |

---

## 3. CLI 规范（`assetctl`）

部署在 `api` 容器内（通过 `docker compose exec api assetctl ...` 调用，后续也可单独安装客户端），复用同一套领域服务与 DB，方便 Linux 自动化、排障和应急操作。

### 3.1 常用子命令

```bash
assetctl status [--json]
assetctl kill-switch on|off --reason "manual check"
assetctl admin reset-password
assetctl token create --name "cli-ro" --role readonly --expires-days 90
assetctl token revoke --prefix ag_ab12cd

assetctl project list [--json]
assetctl project create --name demo --allow "*.example.com" --expires 2027-06-01 --cron "0 2 * * *"
assetctl import --project demo --file /data/imports/httpx.jsonl [--dry-run]
assetctl run --project demo --mode incremental [--wait]
assetctl resume --run <run_id>
assetctl diff --project demo --from-run <r1> --to-run <r2> [--format md|json]
assetctl export --project demo --format loop_samples --min-score 40 --out /data/exports/demo.json

assetctl rules validate --file /app/rules/signatures.yaml
assetctl gc-raw [--dry-run]
```

### 3.2 统一约定与退出码

- 支持 `--json`（stdout 纯 JSON，日志全走 stderr）与 `--quiet`，方便 `jq` 与 Cron 脚本消费。
- 固定退出码：

| 退出码 | 含义 |
|---:|---|
| `0` | 成功 |
| `1` | 未预期内部错误 |
| `2` | 参数、文件格式或规则 Schema 校验错误 |
| `3` | 授权范围拒绝 / 项目过期 / 全局暂停 |
| `4` | 触发预算上限、限流或熔断 |
| `5` | 外部依赖（PG / Redis / 上游 API）不可达 |
| `130` | 收到 `SIGINT`（已保存断点，可用 `resume` 继续） |

---

## 4. Web 前端信息架构（Vue 3 + TypeScript + Element Plus）

针对“个人 SRC 工作台高信息密度”设计，规避花哨大屏和手写简陋样式：

- **全局壳层**：左侧紧凑导航（6 个视图）+ 顶栏（项目切换器、搜索框、队列/内存水位小徽标、**醒目的全局 Kill Switch 开关**）。
- **6 个核心视图**：
  1. **概览与今日变化（默认首页）**：4 张漏斗指标卡（种子总计 → 存活/业务活跃 → 非通用簇数 → 未读高优变更）+ 待处理 `change_events` 队列（一键确认 / 打开目标抽屉）。
  2. **资产工作台（主表视图，高频核心）**：
     - 顶部筛选条：默认开启 **“仅显示簇代表”** 与 **“隐藏已抑制/Denied”**，可一键切全量；快捷胶囊（`裸中间件/TCP-only`、`统一 403`、`SPA/JS 丰富`、`非生产配对生产`、`二开偏差`、`OpenAPI/SourceMap`）。
     - 高密度 `El-Table`（虚拟滚动/分页 `<= 200`）：等宽字体渲染 URL/IP/指纹，统一语义色徽章展示 `liveness_tier`、`status_class`、`baseline_mode`、`priority_score`。
     - 点击行弹出右侧 **Detail Drawer**：打分拆解 `priority_reasons`、脱敏响应头与 TLS SAN、关联 JS 与端点列表、历史观察时间线、**Embedded 1 跳关系迷你图**、快速操作（星标 / 加标签 / 备注 / 抑制规则 / 加入扩权）。
  3. **指纹簇 & `/24` 网段**：按 `member_count` 看业务簇代表与折叠成员（可切换展示 `is_generic_default` 噪声簇）；第二 Tab 为 `/24` 同段汇总。
  4. **局部关系图（Cytoscape.js）**：从某节点“展开图谱”进入，默认 1 跳（最大 2 跳、`limit=200`）；顶部开关按 `edge_rel` 过滤，若 `truncated=true` 明确提示缩窄关系或跳数。
  5. **任务与队列**：发起导入（含 `dry_run` 三态预览弹窗）或巡检、SSE 实时进度与统计、取消/断点续跑、失败分桶查看。
  6. **设置中心**：项目 Scope 编辑、数据源 API Key（只写不回显 + 连通测试 + 当日配额进度条）、`signatures.yaml` 编辑器与在线回归校验、抑制规则 & 默认指纹黑名单、Webhook 配置、API Token、审计日志。
- **前端安全与可读性硬规则**：
  - 严禁 `v-html` 渲染任何目标返回数据（标题、错误页、JS 片段、备注全纯文本插值）。
  - 域名 / IP / URL / SHA256 / JSON 形状统一使用等宽字体 + 一键复制按钮。

---

## 5. 外部通知 Webhook 与导出契约

### 5.1 Webhook 推送契约

- 请求头：`Content-Type: application/json`、`X-AssetGraph-Event`、`X-AssetGraph-Signature: sha256=<HMAC-SHA256>`（密钥加密存于 `source_configs`）。
- Webhook 目标 URL 须由管理员配置并校验（避免自身形成通用 SSRF 出口），默认失败指数退避重试 `3` 次。
- 标准 Payload Envelope（同时内置适配飞书/钉钉/Telegram 文本摘要的轻量模板渲染器）：

```json
{
  "schema_version": "1.0",
  "event_id": "evt_01J...",
  "project": "demo-src",
  "scan_run_id": "7f3c...",
  "mode": "instant",
  "severity": "critical_signal",
  "count": 1,
  "items": [
    {
      "change_type": "openapi_exposed",
      "node_key": "https://test-api.example.com",
      "summary": "Detected OpenAPI v3 metadata at /v3/api-docs (42 paths)",
      "evidence_ref": "obs:10294",
      "occurred_at": "2026-12-21T02:14:08Z"
    }
  ]
}
```

### 5.2 导出格式与版本兼容

- **`json`**：顶层包含 `schema_version: "1.0"`、`exported_at`、`project`、`filters`、`nodes[]`、`edges[]`、`clusters[]`。
- **`csv`**：UTF-8-SIG（兼容 Excel）输出，**所有以 `=`, `+`, `-`, `@`, `\t`, `\r` 开头的字段值强制前置 `'` 转义防公式注入**。
- **`markdown`**：含漏斗统计、Top 高优资产及 `reasons[]`、新增/漂移摘要，方便留档或周报。
- **`loop_samples`**（松耦合可选适配器）：导出标准 JSON 数组，元素固定 `{sample_id, method, url, role, headers, body, response_status, response_snippet}`（不引入任何 `loop_pentest` 代码依赖，任一下游工具均可读取）。
- **向后兼容原则**：`v1` 内只允许新增可选字段，禁止删除或重命名现有字段；破坏性变更必须升级 `/api/v2` 与 `schema_version: "2.0"`。

---

## 6. Step 4 确认记录（已拍板）

- [x] 实时进度流采用 **SSE**，大表采用 **游标分页（硬上限 `200`）**
- [x] 6 个 Web 视图（概览变更 / 资产工作台 / 指纹簇与网段 / 局部图谱 / 任务队列 / 设置中心）
- [x] Webhook 默认提供通用 HMAC JSON，并内置飞书 / 钉钉 / Telegram 轻量文本模板适配
