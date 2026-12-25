# 01. 业务边界、授权治理与架构决策记录（Step 1）

> **前置依赖**：[00_context.md](./00_context.md)（v1.0，已锁定 4C8G 单台 Linux + Docker Compose）
>
> **状态**：已锁定（v1.0，2026-12-21）

---

## 1. 角色模型与核心用户旅程

### 1.1 角色（单人工作台极简模型）

| 角色 | 说明 | 权限范围 |
|---|---|---|
| `admin`（默认唯一账号） | 工作台所有者 | 项目/Scope 管理、API Key 配置、任务触发/熔断、规则维护、导出与审计日志 |
| `api_token`（按需签发） | 供脚本 / Webhook / 外部导出调用 | 绑定只读或指定项目scope + 过期时间，可随时吊销 |

> 预留字段 `owner_id` / `project_id`，确保将来扩成 2~3 人小团队时不重构主表，但当前不开发注册、组织管理、多租户计费或复杂 RBAC。

### 1.2 端到端核心旅程

1. **建项目 & 配 Scope**：录入 SRC/众测项目名、授权域名/CIDR、排除列表（`denied`）、到期日、每日请求预算与巡检 Cron。
2. **首轮喂种**：上传手工清单 / 外部 `httpx.jsonl` / HAR，或勾选已配置 Key 的 `CT Logs` / `Passive DNS` / `Mapping API` 插件拉取种子。
3. **自动展开与降噪**：后台按队列完成 `DNS → TCP/TLS SAN → 基线探针（403/404 归属）→ 存活分级 → 指纹聚类 → 前端 JS/chunk/OpenAPI 提取 → 关联建边 → 优先级打分`。
4. **看变化（日常主视图）**：打开 Web 控制台先看 **“今日新增 / 状态漂移 / 高优先级簇代表”**，而不是翻几万行原始 URL。
5. **人工研判与反馈**：对确认无价值的默认页/第三方云资产一键加 **抑制规则（Suppression）**；对有价值资产加标签、备注、星标；按需点开“局部关系图”（单跳/双跳子图）看同 IP / 同证书 / 同指纹 / 测试↔生产配对。
6. **持续巡检与导出**：每天按增量策略只重查高价值或待刷新目标；发现重大变化（新服务、新 SAN、新开放文档、状态层从 403 变业务响应）通过 Webhook 推送；需要深挖时导出标准 JSON。

---

## 2. 明确的非目标（Non-goals）

1. **不做漏洞利用与入侵工具**：不内置 Payload、越权发包、弱口令爆破、WAF 绕过或自动化 PoC 验证。
2. **不做多租户 SaaS**：无租户计费、工单系统、邮件注册。
3. **不强绑 `loop_pentest`**：仅提供松耦合 JSON 导出格式与 Webhook 事件，任何下游工具均可消费。
4. **不引入重基础设施**：单机 4C8G 上禁止出现 K8s、MongoDB、Neo4j、Elasticsearch、Kafka、MinIO、常驻 Node SSR 进程。
5. **不追求“大而全大屏炫技图”**：Web 首要目标是信息密度高、筛选快、误报好压；关系图仅服务于“查某个资产周围连着什么”。

---

## 3. 授权 Scope 治理与风险模型

### 3.1 三态范围判定（`denied` > `in_scope` > `out_of_scope_clue`）

真实 SRC 工作台最容易出事的不是漏扫，而是**误扫第三方云/CDN/非授权关联域**。因此判定优先级固定如下：

1. **`DENIED`（最高优先级，显式排除）**
   - 项目级黑名单（如 SRC 明确排除的域名、支付域、第三方 SaaS）。
   - 全局内置共享云/第三方噪声后缀提示列表（如通用分析 SDK、公共 CDN 静态域、社交平台域），命中后**禁止主动探测**，且默认在图谱与告警视图中折叠。
2. **`IN_SCOPE`（允许主动只读探测）**
   - 精确域名、通配符域名（`*.example.com`）或授权 CIDR，且目标端口在 `allowed_ports` 内、项目未暂停、未超过 `expires_at`。
   - **DNS 解析二次校验**：解析后得到的 IP 必须再次检查是否落在黑名单 / 私网 / 回环 / 云元数据段（默认阻断 `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`::1`、`fc00::/7`、`fe80::/10`）。仅当项目显式开启 `allow_private_ips = true`（本地靶场/授权内网）时放行私网，且**永久禁止** `169.254.169.254` 云元数据地址。
3. **`OUT_OF_SCOPE_CLUE`（只记不扫）**
   - 来自 CT SAN、被动 DNS、测绘 API、JS、重定向的未授权关联域名。
   - **允许落库并建立来源边**（方便你人工确认是否属于母子公司或可申请扩权），但**绝对禁止进入主动探测队列**；当你在 Web 端确认扩权并更新 Scope 后，才可手动一键转入待探测。

### 3.2 授权生命周期与全局 Kill Switch

- 每个项目必填 `expires_at`（授权到期日）；到期后 Beat 自动跳过调度，已入队任务在发送前二次校验拒绝。
- **三级熔断开关（Redis 键 + DB 同步，目标响应延迟 `<= 3s`）**：
  1. `global_pause`：Web 顶栏一键暂停所有项目的所有主动探测；
  2. `project_pause`：暂停单个项目；
  3. `circuit_open`：单个目标域/IP 连续超时或触发高比例异常/限流（如 `429` 或连接重置）时自动退避冷却。

### 3.3 系统自身威胁与故障域表

| 风险 / 故障场景 | 影响 | 强制防护设计 |
|---|---|---|
| 工作台 Web 控制台被未授权访问 | 泄露全部 SRC 情报与 API Key | Compose 默认绑定 `127.0.0.1`；Argon2id 密码哈希 + 会话 Cookie (`HttpOnly/SameSite=Strict`) + 登录限速；推荐走 SSH 隧道/Tailscale |
| 重定向 / DNS Rebinding 打向内网或 Docker 网桥 | SSRF 探测宿主机、Redis/Postgres 或云元数据 | **关闭 HTTP 自动跟随重定向**，逐跳经 Scope 校验；TCP 建连时绑定已校验 IP（IP pinning）或双查；Docker 内网段永久禁止（除非显式靶场白名单） |
| 畸形超大响应 / Gzip Bomb / JS 压缩炸弹 | 打爆 4C8G 内存或阻塞 Worker | 读取时同时限制**解压后字节上限**（默认 `512 KiB` HTML / `2 MiB` JS）与总耗时超时；跳过音视频/压缩包/大二进制 |
| 恶意正则表达式 ReDoS（压缩 JS） | 单个 Worker CPU 跑满卡死 | JS 提取正则严格审查无回溯嵌套；解析任务放独立 `cpu_parse` 队列并配 `soft_time_limit` 硬超时 |
| 泛解析 / 默认页 / CDN 导致图爆炸与错误合并 | 噪声淹没真实资产、Postgres 膨胀 | 泛解析检测（随机子域解析基线）；高频默认指纹黑名单（禁止仅凭“Nginx 默认页”把不同业务合并成一簇）；单项目节点/边预算告警 |
| 第三方测绘/CT API 限流、欠费或宕机 | 拖垮每日巡检任务 | 独立 `passive_api` 队列 + 响应缓存（TTL 按源配置）+ 配额计数器 + 失败指数退避，不影响已入库资产的主动增量探测 |
| 目标响应携带恶意 HTML/JS/公式 | Web 后台 XSS 或导出 CSV 公式注入 | 前端全部文本默认转义、禁止 `v-html` 渲染目标内容；CSV 导出对 `= + - @ \t \r` 开头单元格加前缀转义；`raw/` 下载强制 `Content-Disposition: attachment` + `nosniff` |
| 第三方 API Key 或目标凭据泄漏 | 账户被盗用 / 敏感数据落盘 | API Key 使用 Fernet（主密钥仅来自 `.env`）加密存储且永不回显明文；响应中 Cookie/Token/疑似 Secret 落盘与展示统一 `[REDACTED]` |

---

## 4. 关键架构决策记录（ADR）

### ADR-001：单台 Linux 4C8G + Docker Compose 部署（不跑 Node 运行时）
- **Context**：目标环境锁定为单台 `4C8G` Linux，需要同时跑 Web、API、调度器、Worker、PostgreSQL、Redis。
- **Decision**：使用 Docker Compose 编排全部服务；前端 Vue 3 在构建阶段编译为纯静态文件，运行时直接由 **Caddy（或 Nginx）** 托管并反向代理 `/api`。
- **Alternatives**：纯 `systemd` 裸机部署（省一点内存但 Postgres/Redis/Python 依赖与回滚管理复杂）；K8s/k3s（单机内存损耗 1~1.5 GB，严重浪费 4C8G）。
- **Consequences**：升级、回滚、备份高度一致；省下常驻 Node 进程约 300~500 MB 内存。
- **升级触发条件**：单机 CPU/RAM 持续 `> 85%` 且优化并发后仍积压超过 6 小时 → 将主动探测 `worker` 拆到第二台廉价 VPS，通过受保护的 Redis/TLS 接入（无需改代码架构）。

### ADR-002：后端采用 FastAPI + SQLAlchemy 2.0 + Alembic
- **Context**：需要清晰强类型的 REST API、自动 OpenAPI 文档、Web/Worker 共用 ORM 模型、可靠的数据库迁移。
- **Decision**：Python 3.12 + FastAPI + SQLAlchemy 2.0 + Alembic + Pydantic v2。
- **Alternatives**：Django（内置后台重，和 Vue 3 前后端分离重叠，参考 reNgine 会多背一层模板负担）；Flask（缺少原生校验/OpenAPI，需拼一堆扩展）。
- **Consequences**：与仓库既有 Python 经验一致，契约清晰，也贴合 ScopeSentry 的控制面路线。

### ADR-003：主数据库采用 PostgreSQL 16（关系表 + `JSONB` + 递归 CTE）
- **Context**：需要同时支持高频精确过滤（项目/Scope/状态/时间/标签）、灵活半结构化指纹与响应头、关系图多跳查询、强事务去重 upsert 与变更 Diff。
- **Decision**：PostgreSQL 16 单库承担全部持久化元数据（`JSONB` + `GIN` 索引处理动态指纹/属性；B-Tree 索引处理筛选；递归 CTE 处理 1~3 跳关联子图查询）。
- **Alternatives**：MongoDB（参考 ARL/ScopeSentry，无外键约束易产生孤儿边和 schema 漂移，关联 JOIN 笨重，内存占用偏高）；SQLite（并发多 Worker 写与持续巡检易锁库）；Neo4j（单机仅 JVM 常驻就吃 1.5~2 GB RAM，在 4C8G 上不可接受）。
- **Consequences**：ACID 稳、备份简单（`pg_dump`）、几万~几十万节点关联查询毫秒~百毫秒级。
- **升级触发条件**：`observations` 表超 `2,000 万行` 或单表体积超 `20 GB` → 对 `observations` 启用按月声明式分区 + 自动冷归档；仅当图查询常驻超过 4 跳且慢于 2s 时才评估专用图索引。

### ADR-004：异步调度采用 Celery + Celery Beat + Redis（四队列隔离 + `noeviction`）
- **Context**：每日持续巡检混合了慢网络 IO、外部 API 限流查询、CPU 密集的 JS 解析与指纹计算、轻量通知。混在一条队列里会导致慢 API 或大 JS 阻塞全部探测。
- **Decision**：使用 Celery + Beat + Redis，拆分 4 条逻辑队列：
  - `io_probe`（DNS / TLS / 基线探针 / HTTP 抓取）
  - `cpu_parse`（HTML/JS/chunk/OpenAPI 提取、指纹聚类、关联打分、Diff 计算）
  - `passive_api`（CT 日志、被动 DNS、测绘 API，独立低并发与配额控制）
  - `notify`（Webhook / 邮件 / 导出任务）
  Redis broker 实例固定 **`maxmemory-policy noeviction`**（防止任务被 LRU 默默丢弃），缓存键使用独立逻辑 DB 并设显式 TTL。
- **Alternatives**：自写 DB 轮询队列（省 1 个 Redis 但失去 Beat、重试退避、实时进度事件、生态监控）；RabbitMQ（功能强但比 Redis 多吃内存与运维成本）。
- **Consequences**：4C8G 下可精细控制每类并发，且不丢任务。

### ADR-005：原始响应采用本地内容寻址目录 `data/raw/`（`sha256` 去重 + `zstd`）
- **Context**：几千站点每日复查会产生大量重复静态 HTML / 404 页 / JS bundle；若全塞 Postgres 会迅速膨胀并拖慢缓存。
- **Decision**：原始响应按 `sha256` 计算内容哈希，落盘到 `data/raw/<hh>/<hh>/<sha256>.zst`（仅存一份副本！），数据库只保存 `raw_sha256`、元数据与引用计数/最后引用时间；定期 GC 清理超过 30 天且未被“星标/基线/关键证据”锁定的对象。
- **Alternatives**：存 Postgres `BYTEA/TEXT`（严重污染 buffer pool）；MinIO（4C8G 单机多一个对象存储服务毫无必要）。
- **Consequences**：重复 404 页与相同 JS 几乎零额外磁盘开销，备份清爽。

### ADR-006：前端采用 Vue 3 + TypeScript + Vite + Element Plus + Cytoscape.js
- **Context**：作者和同类工作台最容易翻车的点是“手写简陋前端”。SRC 工作台 90% 的操作是**高密度筛选表格、抽屉详情、Diff 对比、规则配置**，10% 是局部关系图探索。
- **Decision**：采用 Vue 3 + TypeScript + Vite + Element Plus（成熟表格/分页/表单/抽屉组件）+ Pinia + Cytoscape.js（**硬规则：默认表格视图；关系图仅按需展开选定节点的 1~2 跳子图，单画布默认上限 `200` 节点**）。
- **Alternatives**：React + shadcn/ui（同样优秀；此处选用 Vue 3 + Element Plus 是因为与 ScopeSentry 生态一致且开箱内置完整高密度数据表格组件）。
- **Consequences**：界面克制、信息密度高、开发快，避免渲染全量大图卡死浏览器。

### ADR-007：采集与数据源采用“核心引擎 + 插件 SDK + 标准化 JSONL 适配层”
- **Context**：文章核心价值在于“三件套之后的降噪、提取、关联”，但种子需要持续从外部获取（CT 日志、被动 DNS、测绘 API、手工/工具文件）。
- **Decision**：定义 3 个稳定插件接口：
  - `SourcePlugin`（**第一批**：`FileImport`、`CT Logs`、`Passive DNS`、`Cyberspace Mapping API`；**第二批**：`DevOps/Docs Import`；**第三批预留**：代码仓库/客户端离线线索）
  - `ExtractorPlugin`（默认内置 HTML/JS/chunk/OpenAPI/TLS/报错特征提取器，后续热插拔新规则）
  - `ExporterPlugin`（JSON / CSV / Markdown / Webhook / 兼容下游评估工具的样本格式）
  外部 CLI 工具（如用户自行在镜像/宿主机安装的合法工具）仅通过**文件或无 shell 子进程参数数组 + JSONL stdout**接入，核心代码不硬依赖任何单个第三方二进制。
- **Consequences**：核心资产模型和第三方 API/工具解耦，任一 API 失效或替换不影响主系统。

### ADR-008：确定性规则优先，LLM 严格可选
- **Context**：每天巡检几千个站点，若把 HTTP 响应和 JS 全部喂给 LLM，成本失控、延迟高且不可复现。
- **Decision**：所有基线分类、403/404 归属、存活分级、指纹聚类、常规 JS/OpenAPI 提取、关联建边与优先级打分 **100% 确定性执行**；LLM 仅作为可关闭的可选插件，只处理“高优先级但混淆/难解析的 JS 切片”或“每日高分变更摘要”，强制带每日 token 预算、脱敏与目标响应防注入隔离。
- **Consequences**：零 API 成本即可完整运行工作台，结果可回归测试。

### ADR-009：与 `loop_pentest` 保持松耦合
- **Context**：用户明确要求不强联动，且后续可能把资产清单交给其他工具或纯人工研判。
- **Decision**：本系统不包含任何 `loop_pentest` 代码依赖，仅提供一个内置 `ExporterPlugin` 支持按统一契约导出 JSON 样本文件。
- **Consequences**：独立演化、独立部署、零耦合故障。

### ADR-010：4C8G 内存硬预算与背压策略
- **Context**：单台 `4C8G`（可用内存约 7.7 GB）跑全栈，必须防止 Postgres 被 Linux OOM Killer 误杀。
- **Decision**：Compose 中显式配置各容器 `mem_limit`（详见 Step 5 配置模板）与保守基线：

| 组件 | 内存上限 (`mem_limit`) | CPU 份额/备注 | 4C8G 默认调优 |
|---|---:|---|---|
| OS + Page Cache 预留 | ~1.5 GB（不设容器） | — | — |
| `postgres` (PG 16) | `1536m` | `1.0` | `shared_buffers=512MB`, `work_mem=8MB`, `max_connections=50` |
| `redis` (Redis 7) | `384m` | `0.25` | `maxmemory 256mb`, `noeviction`（broker） |
| `api` (FastAPI/Uvicorn) | `512m` | `0.5` | `--workers 2` |
| `worker-io` (`io_probe` + `passive_api`) | `1024m` | `1.0` | 协程/线程受控并发（如全局 ≤ 32 并发连接，按域名限速） |
| `worker-cpu` (`cpu_parse` + `notify`) | `1024m` | `1.0` | `--concurrency=2 --max-tasks-per-child=200` |
| `beat` (Celery Beat) | `192m` | `0.1` | 单实例 |
| `caddy` (反代 + Vue 静态资源) | `128m` | `0.2` | 无 Node 运行时 |
| **容器上限合计** | **~4.8 GB** | — | **保留 ~2.9 GB 供 OS 缓存与突发峰值/可选单次外部工具进程** |

- **背压策略**：当 `worker-*` 某队列待处理数超阈值或容器内存使用 `> 80%` 时，Beat 暂停派发新一轮低优先级增量复查，优先清空已有 `cpu_parse` 与告警任务；禁止无上限并发启动外部采集子进程（全局同时最多 1~2 个）。
- **升级触发条件**：频繁触发背压暂停或日均巡检耗时超过调度间隔的 `60%` → 先扩 `8C16G` 或拆分独立 `worker-io` 节点。

---

## 5. Step 1 确认记录（已拍板）

- [x] **三态范围设计**：`DENIED > IN_SCOPE > OUT_OF_SCOPE_CLUE`（越界线索默认入库建边但不发包；永久禁止访问 `169.254.169.254` 云元数据）
- [x] **4C8G 容器内存分配 & 双 Worker 拆分**：`worker-io` 与 `worker-cpu` 分开限流，防大 JS 阻塞探测
- [x] **前端规则**：表格优先 + 关系图仅按需展开 1~2 跳局部子图（单次渲染上限 `200` 节点）
