# 00. 项目背景与硬约束锁定（Step 0）

> **文档角色**：全手册（Step 0 ~ Step 7）的唯一前提约束单。后续章节的所有架构选型、数据库设计、部署参数和验收标准均以此文件为准；如需调整，先改本文件再推进后续分册。
>
> **状态**：已锁定（v1.0，2026-12-21）

---

## 1. 业务定位与核心场景

- **产品形态**：**授权 SRC / 众测个人工作台**（单人自用为主，预留极小团队 2~3 人协作能力；**不是**多租户 SaaS）。
- **核心目标**（承接 [《怎么做好资产信息收集》](../../docs/asset_graph_dev_handbook.md) 核心思路）：
  1. 解决“三件套之后”的**降噪、分类（403/404 归属与存活分级）、指纹去重聚类、前端反推、关联成图**；
  2. 支持**多项目并行隔离**（不同 SRC/众测项目独立 Scope、独立调度、独立变更告警与抑制规则）；
  3. 支撑**每天 / 持续增量巡检**，重点推送**真正有信号的新增与漂移**（新子域/SAN、新开放服务、指纹簇变化、新 JS API 端点、新环境线索、403/404 层级变化），而不是每天刷一遍全量噪声。
- **与仓库内 `loop_pentest` 的关系**：**不强联动**。保持独立部署与独立数据模型，仅预留标准化 JSON 导出接口（需要时人工导出代表目标清单或通过 Webhook 推给下游）。

---

## 2. 规模量级与资源假设（单台 Linux 推荐基线）

| 维度 | 初始目标（MVP / 试运行） | 预留上限（单机不重构） |
|---|---|---|
| 并行活跃项目数 | 3 ~ 10 个 SRC / 众测项目 | 30 个项目 |
| 单项目种子规模 | 1,000 ~ 5,000 条（域名 / IP / URL） | 20,000 条 |
| 全库图规模估计 | 1万 ~ 5万节点 / 5万 ~ 20万边 | 50万节点 / 200万边 |
| 观察记录（`observations`） | 日增数千 ~ 数万条 | 千万级（按月分区或冷热归档） |
| 巡检频率 | 每日增量 1 次 + 手动按需触发 | 关键项目每 6~12 小时增量复查 |
| **Linux 推荐配置** | **4 vCPU / 8 GB RAM / 80 GB NVMe**（已锁定基线） | **8 vCPU / 16 GB RAM / 200 GB NVMe**（触发扩容后） |
| 目标 OS | Ubuntu 22.04 / 24.04 LTS 或 Debian 12（x86_64/arm64） | 同左 |

> 估算说明：按每次响应截断上限 `512 KiB` 且经 `zstd` 压缩与 `sha256` 内容去重计算；实际磁盘占用取决于高频变化站点的留存天数（默认计划：原始响应热存 30 天，元数据与变更历史长期保留）。

---

## 3. 参考成熟项目与技术栈收敛结论

参考同类成熟开源资产测绘 / ASM 工作台的真实选型：

| 参考项目 | 典型技术栈 | 值得借鉴的点 | 本项目取舍 |
|---|---|---|---|
| **reNgine** | Django + Celery/Beat + **PostgreSQL** + **Redis** + Docker Compose | 持续监测调度成熟；关系库存资产与关联查询稳；Docker Compose 单机易运维 | 借鉴 `Celery + Beat + Postgres + Redis + Compose` 骨架；API 换更轻量的 FastAPI |
| **ScopeSentry** | **Python (FastAPI)** + Go 扫描节点 + **Vue 3 (Element Plus)** + MongoDB + Redis | 前后端分离清爽、高密度表格 UI 成熟；控制面与高并发探测节点职责分离 | 借鉴 `FastAPI + Vue 3 (Element Plus) + Redis` 及“Python 控制面 + 可插拔外部采集器”思路 |
| **ARL** | Python (Flask) + Celery + MongoDB + RabbitMQ/Redis + Docker Compose | 项目/任务/资产/策略/监控模型贴合国内 SRC 习惯；规则与资产视图直观 | 借鉴其 SRC 项目组织与监控工作流；**不用 MongoDB**，避免无 Schema 膨胀及多维关联查询笨重 |

### 本项目拟定参考栈（将在 Step 1 用 ADR 正式拍板）

- **部署方式**：单台 Linux + **Docker Compose**（`api`、`worker`、`beat`、`postgres`、`redis`、`frontend`、`caddy/nginx` 统一编排；不引入 K8s）。
- **后端控制面与分析核心**：Python 3.12 + **FastAPI** + SQLAlchemy 2.0 + Alembic + Pydantic v2。
- **任务调度与队列**：**Celery + Celery Beat + Redis**（单机并发、重试退避、每日/自定义 Cron 巡检、实时任务进度推送）。
- **主存储**：**PostgreSQL 16**（结构化实体/边 + `JSONB` + `GIN` 索引，单库同时承担资产表、关系图遍历、配置与审计，不额外引入 Neo4j / MongoDB）。
- **原始证据存储**：宿主机持久化卷 `data/raw/`（按 `sha256` 前两位分片 + `zstd` 压缩去重，不引入 MinIO）。
- **Web 管理界面**：**Vue 3 + TypeScript + Vite + Element Plus**（表格/筛选/抽屉/规则配置以成熟后台组件为主，图谱视图采用轻量 Cytoscape.js 或 ECharts，避开自造丑前端）。
- **外部数据源与采集器插件**：
  - 统一抽象 `SourcePlugin`：计划接入 **CT 日志**、**被动 DNS**、**网络空间测绘 API**（如 FOFA / Hunter / Quake / Shodan / CertSpotter / crt.sh 等授权或合法 Key）；
  - 可选外部采集 CLI 适配层（标准化 JSONL 输入/输出，与核心逻辑解耦，绝不 `shell=True`）。

---

## 4. 关键非功能与合规边界

1. **授权 Scope 是硬约束**：每个项目必须配置 `allowed_hosts` / `allowed_cidrs`、端口范围、方法白名单（默认只读探测 `GET/HEAD/OPTIONS`）、QPS/预算上限、**授权有效期 `expires_at`** 与全局 **Kill Switch（一键暂停）**。
2. **越界线索只记不扫**：来自 CT 日志、证书 SAN、被动 DNS、测绘 API、JS 的非授权域名允许记录为 `out_of_scope` 线索供人工复核，禁止进入主动探测队列。
3. **单机暴露面收敛**：个人工作台默认仅监听 `127.0.0.1`（推荐通过 SSH 隧道 / Tailscale / WireGuard 访问），如需公网访问必须经过 Caddy/Nginx HTTPS + 强认证 + 登录限速。
4. **密钥与凭据安全**：第三方 API Key（测绘/PDNS/Webhook）落库前使用主密钥（环境变量注入）对称加密；抓到的 Cookie/Token/疑似硬编码密钥落盘与展示一律 `[REDACTED]`。
5. **非目标（明确排除）**：
   - 不做多租户计费/SaaS 权限体系；
   - 不内置漏洞利用、越权发包、弱口令爆破、WAF 绕过功能；
   - 第一版不强依赖 LLM（后续仅作为可选插件用于混淆 JS 语义摘要与高优先级线索研判）。

---

## 5. Step 0 确认记录（已拍板）

- [x] **技术栈**：`FastAPI + Celery/Beat + Redis + PostgreSQL 16 + Vue 3 (Element Plus) + Docker Compose`（生产由 Caddy/Nginx 托管静态前端，不跑 Node 运行时）
- [x] **硬件与留存**：按 **`4C8G / 80G+ NVMe`** 单机基线精细化分配容器内存上限；`raw/` 原文热存 30 天（元数据与变更历史长期保留）
- [x] **个人访问方式**：默认仅监听 `127.0.0.1`，通过 SSH 隧道 / Tailscale / WireGuard 访问；单管理员登录 + 可选 API Token
- [x] **外部数据源分批**：
  - **第一批（核心插件）**：`FileImport`（离线/httpx JSONL/URL/HAR）、`CT Logs`（crt.sh / CertSpotter）、`Passive DNS`、`Cyberspace Mapping API`（FOFA / Hunter / Quake / Shodan 等合法 API Key）
  - **第二批（预留契约）**：`DevOps/Docs Import`（授权导出的 OpenAPI、网关/监控配置文本等）
  - **第三批（按需扩展）**：代码仓库/客户端离线线索提取插件
- [x] **文档结构**：保留现有 [asset_graph_dev_handbook.md](../asset_graph_dev_handbook.md) 作为早期纯标准库思路参考；新系列落盘 `docs/handbook_drafts/00~06_*.md`，Step 7 汇总为 `docs/asset_graph_production_handbook.md`
