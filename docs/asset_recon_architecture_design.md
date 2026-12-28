# 资产信息收集关系架构与领域设计文档

> **文档版本**：v1.0（对齐 `asset_graph` v3.1 / P4 模块化基线 `d864280`）  
> **方法论来源**：《怎么做好资产信息收集》（kk / Yfansec，13 章完整方法论体系）  
> **适用对象**：资产测绘平台架构师、攻防/SRC 资产情报研发、自动化安全 Agent 编排设计者  
> **文档定位**：采用**双轨结构**——第 1–6 章给出不依赖具体实现的通用关系架构、状态机与图谱契约；第 7–8 章精确映射至当前仓库 `asset_graph`（v3.1 / P4）的真实模块、枚举与 v3.2 差距收敛方案。

---

## 一、背景、问题定义与核心设计哲学

### 1.1 核心命题：资产发现不是枚举，而是展开与编排

传统的子域名枚举、端口扫描、目录爆破（“三件套”）解决的只是**初始入口获取**问题，它们产出的域名、IP、端口本质上只是**种子（Seeds）**而非完整攻击面。

在一个典型种子（例如 `api.target.com`）背后，通常压着一整层隐性拓扑：
- 入口层的网关与反代（Nginx / Kong / APISIX / Spring Gateway / SLB / CDN / WAF）；
- 按路径前缀或子域拆分的微服务集群及其管理端点（`actuator`、`pprof`、`metrics`、`swagger`）；
- 微服务依赖的基础设施中间件（Nacos / Eureka / Consul、Apollo、MQ 管控台、数据库管控台）及企业**二开定制组件**；
- 共享代码、共享鉴权、共享数据库的**多环境集群**（测试、预发、灰度、废弃老系统）；
- 前端框架、组件库、微前端子应用、第三方 SDK 所构成的**供应链资产族**。

因此，现代资产信息收集平台的根本任务不是把“点”越扫越多，而是回答一个持续递归的问题：

> **“这个种子背后，还连着什么我不知道的系统、入口与信任边界？”**

### 1.2 三元协同分工：人 × 平台 × AI

| 角色 | 能力边界 | 职责定位 |
| :--- | :--- | :--- |
| **安全研究员（人）** | 方法论建模、异常直觉、业务语境判断 | 定义展开规则、降噪策略、关联维度与高危突破逻辑 |
| **资产图谱平台（线）** | 规模化调度、状态机降噪、图谱编排、持续增量 | **把种子铺开、把入口找全、把噪声压低、把孤立点连成图**，持续为下游输送去重后的高价值代表节点 |
| **AI Agent（放大镜）** | 单点深度推理（读 JS、推架构、挖接口、析响应） | 在平台喂入高信噪比上下文包后，完成单个目标的深挖、分诊与漏洞假设验证 |

### 1.3 四条工程化第一性原则

1. **响应追问原则**：每次拿到任何 HTTP/TCP/TLS/DNS 响应，都自动提取其隐含结构信息（404/403 归属、Header 顺序、错误栈包名、SAN 域名、静态资源路径、JS 残留），绝不“扫完即弃”。
2. **先降噪后展开原则**：未经基线探针、存活分级与指纹聚类的数据进入深挖层只会引发组合爆炸（例如 `5,000` 条原始条目往往对应不足 `50` 个真实暴露系统）。
3. **孤立点是噪声，连成图才是情报**：单一资产的价值取决于它在图谱中的关系位置（同 IP 邻接核心、同证书关联生产、C 端关联 B 端、同指纹归属资产族）。
4. **安全与可观测护栏**：展开闭环必须内建 Scope 围栏、防重入前缀、冷却锁、硬封锁/Tarpit 熔断与凭据脱敏，确保“铺得开、收得住、可复盘”。

---

## 二、五层闭环总体关系架构

资产收集系统由 **5 个逻辑层** 与 **1 条受控回流闭环** 组成：

```mermaid
flowchart TD
    S["1. 种子输入层: 域名 / IP / 端口 / 初始URL / 客户端包"] --> N1

    subgraph NOISE["2. 降噪与可扫性判定层"]
        N1["10秒基线探针 (随机路径响应一致性判定)"]
        N2["404与403归属分类 (中间件 / 框架 / 网关 / CDN-WAF / 软404 / 应用鉴权)"]
        N3["存活程度分级 (非布尔值: TCP通应用挂 / 鉴权挡 / 业务存活)"]
        N4["硬封锁与Tarpit熔断 + 多维指纹去重聚类"]
        N1 --> N2 --> N3 --> N4
    end

    N4 --> E1
    N4 --> E2
    N4 --> E3
    N4 --> E4

    subgraph EXPAND["3. 八大拓扑展开层"]
        E1["前端与业务线: 二级目录读推 / 前端白盒反推 / 微前端子应用 / C端串B端"]
        E2["隐蔽与边缘线: 影子四源交叉 / 管控台端口 / 8000-65535高位 / UDP协议"]
        E3["周期与反代线: 废弃同权老系统 / 测试跳板 / v1-v3并存 / 网关5步穿透"]
        E4["二开与研运线: 二开偏差特征 / 供应链指纹横向 / 监控与研发协作台账"]
    end

    E1 --> CORR
    E2 --> CORR
    E3 --> CORR
    E4 --> CORR

    subgraph ORCH["4. 六维关联编排层"]
        CORR["图谱关联与置信度引擎"]
        H["横向铺开 (指纹类): 代码同源 / 响应同指纹 / 供应链同指纹"]
        V["纵向深入 (网络与归属): 网络同段 / 证书同源 / 解析同IP / 人员同源"]
        CORR --> H
        CORR --> V
    end

    H --> OUT["5. 攻击路径与消费层: 高优代表节点 / 攻击路径摘要 / AI上下文包 / 变更告警"]
    V --> OUT
    OUT -. "受控增量回流 (Scope校验 + 防重入 + 冷却锁)" .-> N1
```

### 层间数据契约

| 层级 | 输入 | 核心输出 | 关键质量门禁 |
| :--- | :--- | :--- | :--- |
| **L1 种子输入层** | 文本/JSONL/CSV/HAR/APK/小程序/通配域 | 归一化 `SeedRecord` + 作用域分类 | 泛解析识别、Fake-IP/内网 IP 隔离 |
| **L2 降噪判定层** | 原始主机/端口/URL 队列 | 带 `liveness_tier`、`baseline_mode`、`status_class`、`scan_decision`、`cluster_id` 的服务节点 | 10 秒基线探针、Tarpit 熔断、默认页指纹黑名单防误合并 |
| **L3 拓扑展开层** | 聚类代表节点 + 存活服务 + 非 CDN IP | 端点、JS/SourceMap 线索、历史源站、管控台元数据、横向资产族 | 防循环重入前缀、单引擎节流与退避、敏感信息落盘前脱敏 |
| **L4 关联编排层** | 全量节点 + 线索 + 观测记录 | 21 类有向关系边、优先级分数与解释因子 | 区分确定性证据与推导提示（`confidence` 分级） |
| **L5 攻击路径消费层** | 图谱子图 + 变更事件 | 跨节点攻击路径、Schema v3.0 AI 上下文包、即时/摘要告警 | 仅推送代表节点与高置信增量，静音节点自动过滤 |

---

## 三、降噪、存活分级与扫描可信度状态机

### 3.1 扫描前 10 秒基线探针决策流

扫描的本质是**信息探测**：输入不同路径，观察输出是否存在可区分差异。若拦截层将所有输入抹平成字节级一致响应，则路径扫描信息熵为零。因此必须先执行 **5–10 个明显不存在随机路径** 的基线探针，再决定下游动作：

```mermaid
flowchart TD
    P["发送 5-10 个随机不存在路径探针"] --> C1{"全部返回 403 且字节级一致?"}
    C1 -- "是" --> C2{"全端口/全Host均一致 403?"}
    C2 -- "是" --> D_LOCK["标记 hard_lock_all (硬封锁熔断 -> 放弃该入口, 转其他子域/端口/源站)"]
    C2 -- "否" --> D_U403["标记 uniform_403 (WAF/网关统一拦截 -> 禁止目录扫, 转旁路/换IP/查管理面)"]
    C1 -- "否" --> C3{"全部返回 404 且字节级一致?"}
    C3 -- "是" --> D_C404["标记 clean_404 (理想扫描模型 -> 允许安全路径探测与差异判定)"]
    C3 -- "否" --> C4{"返回 200 但内容为错误/统一模板?"}
    C4 -- "是" --> D_S404["标记 soft_404 (强制启用内容长度 + DOM骨架/Hash二次过滤)"]
    C4 -- "否" --> D_D404["标记 dynamic_404 (动态误差页面 -> 仅依赖结构差异与JS白盒读推)"]
```

### 3.2 404 / 403 归属识别与处置矩阵

| 归属类别 | 典型响应特征 | 对应 `StatusClass` | 下游正确处置（`ScanDecision`） |
| :--- | :--- | :--- | :--- |
| **Web 中间件原生 404** | Nginx / Tomcat / IIS 默认 404 页 | `bare_server_404` | `flag_middleware`：裸中间件，优先查默认口令、管理端点、解析特征 |
| **应用框架 404** | Spring Whitelabel、Django Debug、Next.js 404 | `framework_404` | `flag_framework`：应用存活，收集堆栈/路径/包名，转应用与 JS 分析 |
| **网关 404** | Kong message、APISIX `{"error_msg":"404 Route Not Found"}` | `gateway_404` | `flag_gateway`：停扫当前 path，转攻网关管理面与其它路由域名 |
| **CDN / WAF 404** | 云厂商定制错误页、CDN 特征头 | `cdn_waf_404` | `skip_path_enum`：未触达源站，转历史 DNS / 证书 SAN / Host+SNI 找源站 |
| **软 404** | HTTP `200` 但正文为“页面不存在”或 SPA 兜底页 | `soft_404` / `spa_shell` | `expand_js`：禁止仅凭状态码判活，转 DOM 骨架/Hash 过滤并切到读 JS 模式 |
| **WAF/路由统一 403** | 随机路径字节级一致 403、拦截页特征 | `hard_block_403` / `proxy_rule_403` | `skip_path_enum`：禁止目录爆破，转旁路、改 Host/SNI 或打网关配置面 |
| **应用鉴权 403** | 路径真实存在，响应提示未登录/无权限 | `app_auth_403` | `flag_auth_surface`：转找免鉴权同源接口、HTTP 方法切换与路径变异 |

### 3.3 非布尔存活分级与多维指纹聚类

1. **存活程度分级（`LivenessTier`）**：
   - `unreachable`：TCP 不可达 / DNS 无解。
   - `tcp_only`：**端口通但 HTTP 无响应或连接重置**——往往意味着中间件/非 HTTP 服务在运行或应用未部署，恰恰是默认口令与未授权重灾区，需送 `fingerprintx` 协议识别。
   - `http_err_or_blank`：HTTP 返回 5xx 或空白错误页，检查框架/依赖异常线索。
   - `auth_gated`：应用已启动但被登录/鉴权挡住（`401/403` 或 SSO 重定向），高价值方向是免鉴权白名单、SSO 校验缺陷与子系统鉴权差异。
   - `biz_alive`：业务正常响应，进入完整前端、路由、文档与关联深挖。
2. **端口 Tarpit 熔断**：单主机非 `80/443` 开放端口超过阈值（如 `>25`）时，判定为 WAF/Tarpit 伪开放，标记 `tarpit_suspected`、仅抽样保留典型 Web/管控端口且默认降权折叠，防止冲爆主视图与探测队列。
3. **多维指纹去重聚类**：按 IP 或域名去重无效；必须基于 **Favicon Hash（mmh3 / sha256）+ 页面标题与 Meta + 特定静态资源路径 + HTTP 响应头组合与顺序 + 报错页结构指纹** 进行聚类（并排除默认页/云厂商通用指纹黑名单以防误合并）。每簇仅深挖 1 个**代表节点**（优先非生产/低防护代表），其余标记同源，常可将数千条资产压缩至数十个真实系统。

---

## 四、核心实体与关系图谱契约（Entity & Edge Schema）

### 4.1 攻击面知识图谱模型

```mermaid
erDiagram
    DOMAIN ||--o{ IP : "resolves_to / resolves_to_hist"
    DOMAIN ||--o{ DOMAIN : "cname_to / env_pair"
    IP ||--o{ SERVICE : "serves"
    SERVICE ||--o{ CERT : "presents_cert"
    CERT ||--o{ DOMAIN : "cert_mentions"
    CERT ||--o{ CERT : "cert_owner_match"
    SERVICE ||--o{ JS_ASSET : "loads_js"
    SERVICE ||--o{ ENDPOINT : "exposes_endpoint"
    SERVICE ||--o{ SERVICE : "same_fingerprint / custom_sig_group / sso_linked / c_b_hint / env_pair"
    DOMAIN ||--o{ IP : "origin_candidate"
    SERVICE ||--o{ CLUE : "discovered_by_clue / references"
```

### 4.2 抽象实体与 `NodeKind` / `ClueType` 映射

| 方法论实体 | 平台主节点 (`NodeKind`) | 细粒度线索承载 (`ClueType` / `props`) | 核心属性与证据要求 |
| :--- | :--- | :--- | :--- |
| **域名 / 子域** | `domain` | `env_host`、`wildcard_dns` | 归一化域名、环境标签（`dev/test/uat/pre/gray/legacy`）、来源集合 |
| **IP / 网段** | `ip` | `internal_topology` | `/24` 网段、CDN/WAF 厂商标记、ASN、InternetDB 端口/CPE/CVE |
| **服务 / 端口 / 网关** | `service` | `custom_header`、`error_package` | 协议（http/https/tcp/udp）、存活分级、404/403 归属、`AssetCategory`、`SideTag`、`AuthScheme` |
| **TLS 证书** | `cert` | — | SHA-256、SAN 列表、Subject O/OU/CN、申请邮箱（归属聚类） |
| **业务接口 / 端点** | `endpoint` | `api_prefix`、`api_version_set`、`route_path` | HTTP 方法、路径模板、参数名、是否免鉴权白名单、版本并存标记 |
| **前端 / 客户端产物** | `js_asset` | `sourcemap_ref`、`microapp_entry`、`third_party_sdk`、`auth_field_hint`、`b_side_keyword` | 内容哈希、JS 变更 Diff、一方源码清单、脱敏凭据线索、错误码映射 |
| **研运协作 / 杂项线索** | `clue` | `openapi_ref`、`sso_subsystem`、`cicd_job`、`repo_url` | 证据指针（来源 URL/文件偏移/响应摘要）、置信度、推导标记 |

### 4.3 十二类方法论关系与 21 个 `EdgeRel` 精确对照

| 方法论关系维度 | 对应 `EdgeRel` | 方向与含义 | 典型证据与置信度 |
| :--- | :--- | :--- | :--- |
| **解析与历史直连** | `resolves_to`、`resolves_to_hist`、`cname_to` | `Domain → IP / Domain` | DoH 实时解析（`100`）、被动 DNS/URLScan/OTX 历史（`75`） |
| **源站直连校验** | `origin_candidate` | `Domain → 非CDN IP` | `Host + SNI` 直连比对证书/骨架/标题命中（`70–95`） |
| **端口承载与跳转** | `serves`、`redirects_to` | `IP → Service` / `Service → Service` | 端口探测或 HTTP `Location` 重定向链（`90–100`） |
| **证书与归属链** | `presents_cert`、`cert_mentions`、`cert_owner_match`、`owner_match` | `Service → Cert → Domain` / 同主体互联 | TLS 握手、CT 日志 SAN、相同主体/邮箱/ICP 归属（`80–95`） |
| **前端与接口展开** | `loads_js`、`exposes_endpoint`、`references` | `Service → JS / Endpoint / Node` | HTML/Katana/JS AST/`jsluice`/OpenAPI 提取（`85–100`） |
| **指纹与二开资产族** | `same_fingerprint`、`custom_sig_group` | `Service ↔ Service` | 同 Favicon/骨架/自定义 Header/二开错误结构（`80–90`） |
| **环境兄弟配对** | `env_pair` | `Test/Dev/Staging Service ↔ Prod Service` | 同指纹簇/同低扇出证书（`85`）或域名词干配对（`70`） |
| **微服务与 SSO 边界** | `service_boundary`、`sso_linked` | `Service ↔ Service` | API 路径前缀/错误特征聚类、共享同一 SSO 跳转域（`75–85`） |
| **C 端与 B 端串联** | `c_b_hint` | `C_Side Service → B_Side Service` | JS 残留管理路由、角色字段、`www ↔ admin/console` 同源（`75–85`） |
| **线索溯源与推导** | `discovered_by_clue`、`inferred_pair` | `Node → Node` | 明确区分确定性线索发现与启发式推导（`50–70`，可独立过滤） |

---

## 五、八大拓扑展开流水线设计

### 5.1 二级业务目录：从“爆破”切换到“读 + 推”

一级目录（`/admin/`、`/api/`、`/user/`）反映技术结构，字典爆破有效；二级及以下目录（`/api/order/export/detail`、`/admin/system/permission/role/list`）反映企业自定义业务逻辑，字典命中率趋近于零。

- **架构自动判别**：检测到 SPA 挂载页（极简 `<div>` + 多 JS bundle）或 `/api/v1/*` REST 风格时，自动切换至**读取与推导模式**（仅对老旧 PHP/JSP 单体与框架默认路径保留字典探测）。
- **六条获取通道**：
  1. **读 JS 网络调用**：提取 `axios` / `fetch` / `wx.request` / `umi-request` URL 与方法；
  2. **读 Source Map**：检测末尾 `//# sourceMappingURL=` 或直测 `.js.map`，还原一方源码目录、原始函数名与 `TODO`/`DEBUG`/`SKIPAUTH` 敏感注释；
  3. **读接口文档平台**：只读解析 Swagger/OpenAPI（`/swagger-ui.html`、`/v2/api-docs`、`/v3/api-docs`、`/openapi.json`）、Knife4j、YApi、Apifox、Eolinker；
  4. **读前端路由表**：提取 Vue Router / React Router / Angular 路由配置还原完整功能清单；
  5. **读报错回显**：从框架错误响应捕获合法 sibling 路径或路由提示；
  6. **业务语义推导**：围绕已发现实体（如 `/api/order` → `list/detail/create/update/delete/export/import/cancel`）生成低置信 `inferred` 候选路径供核查。

### 5.2 前端白盒反推后端

前后端分离使前端成为开发者亲笔维护的后端白盒说明书，需结构化抽取出 5 类核心事实：

1. **完整 API 契约表**：所有请求路径、HTTP 方法与参数骨架；
2. **鉴权逻辑与免鉴权白名单**：从请求拦截器识别 token 存储位置（`localStorage`/`cookie`/`sessionStorage`）、附加方式（`Authorization`/自定义头）、刷新接口及**免鉴权白名单路径（直接对应后端潜在未授权接口）**；
3. **多环境配置地址**：从 `config`/`env` 常量提取 `prod`/`test`/`dev`/`staging`/`internal` 后端地址；
4. **错误码-文案映射字典**：通过全量错误码反推隐藏业务状态与管理员专属功能分支；
5. **第三方 SDK 与回调面**：解析地图、支付、推送、统计等 SDK 的独立后端 API、回调地址与脱敏密钥线索。

### 5.3 影子资产与边缘资产

- **影子资产（Shadow IT）四源交叉点**：
  1. **CT 证书 SAN 字段**（开发者申请证书时主动暴露 `grafana.internal`、`test-api`、`jenkins-ci`）；
  2. **生产 JS 残留**（构建未清理的测试/灰度/内网域名）；
  3. **客户端硬编码**（APK / AAB / IPA / 未加密 `.wxapkg` 中写死的灰度域、API 基址与调试开关）；
  4. **代码仓库历史与被动 DNS**（Wayback/Git 残留的 `docker-compose`/`nginx.conf`、半年前曾直连内网/源站的 historical IP）。
- **边缘资产三类高价值面**：
  1. **基础设施管控台端口**：Nacos (`8848`)、Apollo (`8070`)、SkyWalking (`8080/11800`)、Sentinel (`8080`)、XXL-Job (`8080`)、Druid、Spring Boot Admin、MQ/数据库管控台；
  2. **调试与监控端口**：JMX (`1099`)、Jenkins Agent (`50000`)、Actuator、pprof (`6060`)、Elasticsearch (`9200`)、各类 metrics exporter；
  3. **全端口高位 HTTP（`8000–65535`）与 UDP 服务**（SNMP `161`、mDNS `5353`、NTP `123`、SSDP `1900`）——辅以协议识别与 Tarpit 熔断。

### 5.4 废弃系统、测试环境与老版本纵向延伸

- **废弃同权老系统**：前端入口下线但域名/IP 仍可达、无人维护却与生产共享数据库或内网权限——通过旧归档 URL（`gau`/Wayback）、低更新频率、老旧框架指纹计算 `legacy_score`。
- **测试跳板发现四法**：命名规律（`dev/test/staging/uat/pre/gray/qa/sit/sandbox`）、证书 SAN、JS/客户端残留、独立测试 IP 段交叉。
- **API 版本纵向并存**：发现 `/api/v3/*` 时自动比对 `/v1/`、`/v2/` 共存信号，捕获未退役的旧鉴权与旧校验接口。

### 5.5 反代与网关 5 步穿透链

反代不是墙，而是**路由漏斗**——它的配置即完整后端清单：
1. **识别反代类型**：综合响应头、错误页、405/OPTIONS 行为与 Header 顺序，区分 Nginx、Kong、APISIX、Spring Gateway、云 SLB、CDN 与 WAF；
2. **优先检视管理面（最高 ROI）**：Kong Admin (`8001`)、APISIX Admin (`9180`)、Spring Gateway Actuator、Nacos (`8848`) 等只读配置暴露检查；
3. **路由规则反推后端**：按 path 前缀聚类服务清单（`/user-service/*`）、基于已知域名做虚拟主机 `Host` 枚举与 A/B Header 特征识别；
4. **寻找后端直连入口**：交叉被动 DNS、历史解析、独立高位端口与 JS 残留，以只读 `Host + SNI` 校验确认绕过 CDN/WAF 的真实源站；
5. **网关跳板边界标注**：若识别到网关存在外部回调/代理面，标记为内网拓扑与云元数据重点核查对象（遵守只读与授权护栏）。

### 5.6 中间件二开识别与供应链横向打通

- **先查“默认开启但本该关闭”的功能面**（Druid 监控、Actuator 全端点、Swagger、Eureka 任意注册），而非仅按版本号机械查 CVE。
- **4 类二开痕迹自动打标**：
  1. 标准组件响应行为偏差（非标准 Tomcat 404、改写过的 Spring 错误 JSON 结构）；
  2. 自定义响应头（`X-Gateway-Version`、特殊 `X-Trace-Id`、定制 `Server` 头）；
  3. 报错栈中的企业内部包名（`com.<company>.*`）；
  4. 非标准框架路由规则。
- **供应链指纹横向打通**：将自研前端指纹（特定 JS/CSS/Meta）、自研网关自定义头、非黑名单 Favicon Hash、特定第三方组件指纹送入多引擎测绘（FOFA / Hunter / Shodan / Quake），将孤立资产扩展为完整**资产族（Asset Family）**。

### 5.7 子系统、微应用与 C 端→B 端串联

- **微前端与微服务边界**：提取首页加载的全部 JS/CSS 与异步 chunk（qiankun / micro-app / 自研），每个独立 chunk 域/路径映射为子应用入口；后端结合 path 前缀、错误响应差异、`X-Service-Name`/`X-Upstream` 响应头与注册中心列表划分服务边界，重点标记**同 SSO 组内的鉴权薄弱离群点（`auth_outlier`）**。
- **C 端到 B 端完整串联链路**：
  1. **权限模型信号**：从 C 端响应/JS 识别 `role`、`userType`、`permission`、`isAdmin` 等字段，确认 B 端与 RBAC 存在；
  2. **JS 残留挖掘**：检索 `admin`、`manage`、`console`、`backend`、`permission`、`role` 及 `user.role === 'admin'` 类前端权限判断；
  3. **命名与同源反推**：`/api/user/profile` → 推导 `/admin/user/list`、`/admin/user/manage`；`www.target.com` → 交叉验证 `admin/manage/console/backend/ops.target.com` 与同证书/同供应链资产；
  4. **攻击面标注**：标注 C/B 共用 SSO/Token 导致的**垂直越权测试面**，以及 B 端特有高危能力（批量操作、文件导入导出、模板/规则引擎、SQL 查询构建器、系统配置管理）。

### 5.8 开发运维视角台账

相比攻击者视角（受限于心中预期），开发运维视角重在**重建系统如何被搭建、监控与协作**。两份比安全团队资产台账更全、更新的真实地图：
- **运维监控与基础设施台账**：Prometheus `targets`、Grafana `datasources`、SkyWalking/APM 接入列表、注册中心、配置中心、MQ/数据库管控台、Kibana、CI/CD（Jenkins / GitLab CI job 列表与部署产物）及运维命名规律（`业务-功能-环境`、`env.service.domain`、按业务划分 IP 段）。
- **研发协作台账与“偷懒面”**：GitLab/Gitea/Gerrit 仓库清单、Jira/Tapd/禅道项目模块、Confluence/Wiki/Notion 架构与排障文档、YApi/Apifox/Postman 接口清单；以及配置复制粘贴（测试≈生产）、密钥复用、默认端口未改、注释泄漏、`revert` 残留历史。

---

## 六、六维关联编排与“读图出路径”推理模型

### 6.1 六维关联职责划分

| 方向 | 关联维度 | 背后隐含的工程事实 | 平台编排作用 |
| :--- | :--- | :--- | :--- |
| **横向铺开（指纹类）** | **代码同源** | 同前端/同网关/同部署模板 → 同开发团队、同安全基线 | 发现一处缺陷可通杀同族系统 |
| **横向铺开（指纹类）** | **响应同指纹** | 同 Favicon / 同骨架 / 同自定义错误结构 | 压缩冗余入口，定位同系最弱代表 |
| **横向铺开（指纹类）** | **供应链同指纹** | 同自研框架/同第三方特定组件版本 | 借测绘引擎拉出散落台账外的全资产族 |
| **纵向深入（网络/归属）** | **网络同段** | 同 `/24` IP 段 → 同机房/同 VPC，内网互通 | 指导边缘突破后的横向价值排序 |
| **纵向深入（网络/归属）** | **证书同源** | 同申请主体/邮箱/SAN → 同一归属方 | 串联跨根域边缘资产与测试环境 |
| **纵向深入（网络/归属）** | **解析同 IP** | 多域名共解析同一 IP → 同机部署 | 串联“无人维护老系统 ↔ 核心业务系统” |
| **隐性补充** | **人员同源** | 同批研发/运维负责多套系统 | 共享配置习惯、命名规律与密码基线 |

### 6.2 四类可计算“读图出路径”范式

```mermaid
flowchart LR
    subgraph P1["路径1: 边缘同机打核心"]
        A1["老旧/边缘服务 A (legacy_score高 / 无维护)"] -- "resolves_to 同IP" --> B1["核心业务服务 B"]
    end
    subgraph P2["路径2: 测试挖洞打生产"]
        A2["测试/预发环境 T (无WAF / 弱鉴权)"] -- "env_pair + 同证书/同指纹" --> B2["生产环境 P"]
    end
    subgraph P3["路径3: 资产族弱点通杀"]
        A3["薄弱子系统 S1 (auth_outlier / 外包)"] -- "same_fingerprint / custom_sig_group" --> B3["同套框架子系统 S2..Sn"]
    end
    subgraph P4["路径4: C端串B端 + 内网拼图"]
        A4["C端入口 (含role字段/JS残留)"] -- "c_b_hint / sso_linked" --> B4["B端高危管理面 (批量/导入/SQL/配置)"]
    end
```

这 4 类路径均可由图谱上的节点属性与边关系**确定性合成**，直接产出带证据链的优先核查队列，供人工或下游 AI Agent 消费。

---

## 七、`asset_graph`（v3.1 / P4）实现映射与能力覆盖矩阵

下表将原文章 13 章全部能力精确映射至当前仓库代码（截至提交 `d864280`），并如实评估覆盖现状：

| 文章章节与能力 | 当前仓库对应模块 / 核心函数 | 覆盖状态 | 现状说明与实测基准 |
| :--- | :--- | :---: | :--- |
| **1–2 章：降噪、404 归属、存活分级、指纹聚类** | [runner.py](file:///e:/ai/gemini/asset_graph/runner.py)（`AssetGraphRunner`）、[dedupe.py](file:///e:/ai/gemini/asset_graph/dedupe.py)（`compute_favicon_hashes`、`compute_skeleton_and_title`、`compute_header_signature`、`cluster_services`）、[models.py](file:///e:/ai/gemini/asset_graph/models.py) | **已完整落地** | 16 类 `StatusClass`、6 级 `LivenessTier`、指纹黑名单防误合并与代表节点优选均上线 |
| **3 章：403/404 扫描判定与熔断** | [runner.py](file:///e:/ai/gemini/asset_graph/runner.py)、[tasks/cli_tools.py](file:///e:/ai/gemini/asset_graph/tasks/cli_tools.py)（`naabu` Tarpit 熔断） | **已完整落地** | 7 类 `BaselineMode` 含 `hard_lock_all`；`naabu` 单主机 `>25` 非常规端口自动打标 `tarpit_suspected` 并降权 |
| **4–5 章：二级目录读推 & 前端白盒反推** | [extract.py](file:///e:/ai/gemini/asset_graph/extract.py)（`extract_js_clues`、`_extract_whitelist_paths`、`_is_meaningful_error_entry`、`parse_openapi_doc`、`parse_sourcemap_intel`、`infer_sibling_endpoints`）、[tasks/deep.py](file:///e:/ai/gemini/asset_graph/tasks/deep.py)（`js_enrich_task`、`sourcemap_harvest_task`） | **已落地（可强化展示）** | 底层提取器与 `jsluice`/SourceMap 自动流水线已跑通；但免鉴权白名单、错误码字典、微前端 chunk 在前端详情与评分中的一等公民展示还可加强 |
| **6 章：影子资产 & 边缘资产** | [plugins/ct_logs.py](file:///e:/ai/gemini/asset_graph/plugins/ct_logs.py)、[plugins/passive_dns.py](file:///e:/ai/gemini/asset_graph/plugins/passive_dns.py)、[plugins/free_intel.py](file:///e:/ai/gemini/asset_graph/plugins/free_intel.py)、[plugins/client_extractor.py](file:///e:/ai/gemini/asset_graph/plugins/client_extractor.py)、[plugins/meta_harvester.py](file:///e:/ai/gemini/asset_graph/plugins/meta_harvester.py)、[tasks/cli_tools.py](file:///e:/ai/gemini/asset_graph/tasks/cli_tools.py)（`naabu`/`fingerprintx`/`udp`/`gau`） | **已完整落地** | CT/PDNS/URLScan/InternetDB/OTX、APK/小程序直传解析、UDP 与 `fingerprintx` 协议识别均在线运行 |
| **7 章：废弃/测试/老系统 & 版本并存** | [models.py](file:///e:/ai/gemini/asset_graph/models.py)（`infer_env_tag`）、[correlate.py](file:///e:/ai/gemini/asset_graph/correlate.py)（`env_pair` 指纹/证书/域名词干配对）、[tasks/cli_tools.py](file:///e:/ai/gemini/asset_graph/tasks/cli_tools.py)（`gau` 历史归档） | **已完整落地** | 支持 `legacy_score`、`env_pair` 词干配对与 `version_coexistence_found` 变更事件 |
| **8 章：反代后真实应用穿透** | [plugins/origin_verifier.py](file:///e:/ai/gemini/asset_graph/plugins/origin_verifier.py)、[tasks/deep.py](file:///e:/ai/gemini/asset_graph/tasks/deep.py)（`origin_verify_task`）、[plugins/console_harvester.py](file:///e:/ai/gemini/asset_graph/plugins/console_harvester.py) | **主体已落地** | `Host+SNI` 源站校验、Kong/APISIX/Traefik/Gateway 管理面只读抽取已落地；虚拟主机 Host 批量枚举与 A/B Header 探针尚未自动化 |
| **9 章：二开识别 & 供应链横向** | [dedupe.py](file:///e:/ai/gemini/asset_graph/dedupe.py)（`detect_error_shape_deviation`）、[plugins/mapping.py](file:///e:/ai/gemini/asset_graph/plugins/mapping.py)、[tasks/pivot.py](file:///e:/ai/gemini/asset_graph/tasks/pivot.py)（`build_pivot_candidates`、`multi_mapping_task`） | **已完整落地** | 二开偏差/自定义头打标、4 引擎并发节流与受控自动 Favicon/Title Pivot 均已上线 |
| **10–11 章：子系统微应用 & C→B 端串联** | [correlate.py](file:///e:/ai/gemini/asset_graph/correlate.py)（`service_boundary`、`sso_linked`、`c_b_hint`、`auth_outlier`）、[extract.py](file:///e:/ai/gemini/asset_graph/extract.py) | **基础实现（可深化）** | 已有 `SideTag`、`c_b_hint` 与 `auth_outlier` 识别；基于 C 端实体路径自动推导 B 端高危管理路由与越权检查清单尚未闭环 |
| **12 章：开发运维视角台账** | [plugins/console_harvester.py](file:///e:/ai/gemini/asset_graph/plugins/console_harvester.py)（覆盖 Nacos/Eureka/Consul/Prometheus/Grafana/Actuator/APISIX/Kong/Traefik/Swagger/YApi/Kibana/RabbitMQ 等） | **部分覆盖** | 管控台只读元数据已覆盖 15 类；Prometheus `targets`、Grafana `datasources`、GitLab/Jenkins/Wiki 公开服务清单反哺成节点与边仍可深化 |
| **13 章：六维关联编排 & 读图出路径** | [correlate.py](file:///e:/ai/gemini/asset_graph/correlate.py)（`build_correlations_and_scores`）、[tasks/ai.py](file:///e:/ai/gemini/asset_graph/tasks/ai.py)、[export.py](file:///e:/ai/gemini/asset_graph/export.py)（Schema v3.0）、[tasks/notify.py](file:///e:/ai/gemini/asset_graph/tasks/notify.py)（含 Cron 唤醒错窗补跑） | **底层完备，缺路径合成层** | 21 类关系边、AI 研判回流加权与多平台通知已完备；尚缺面向用户的**图谱级攻击路径自动合成视图（`attack_paths`）** |

> **工程架构状态（P4 已完成）**：[worker.py](file:///e:/ai/gemini/asset_graph/worker.py) 已拆分为 [tasks/](file:///e:/ai/gemini/asset_graph/tasks/__init__.py) 下 8 个领域模块，[api/main.py](file:///e:/ai/gemini/asset_graph/api/main.py) 已拆分为 [api/routers/](file:///e:/ai/gemini/asset_graph/api/routers/__init__.py) 下 5 个领域路由（66 路由 / 16 任务 100% 对齐，容器门禁 46/46 通过），且 [tasks/notify.py](file:///e:/ai/gemini/asset_graph/tasks/notify.py) 已具备休眠唤醒后的错峰 Cron 补跑能力。

---

## 八、v3.2 差距收敛与演进设计草案

基于第 7 章对照结果，建议后续 v3.2 聚焦 4 个高 ROI 增量模块（纯读图与只读元数据增强，严守现有合规边界）：

### 8.1 图谱级攻击路径自动合成器（`attack_paths`）
- **定位**：在 `correlate.py` 末尾新增 `synthesize_attack_paths(store, project_id)`，不新增数据库表（优先写入项目汇总或导出 `loop_samples` Schema v3.1，并通过 `/api/v1/projects/{pid}/attack-paths` 实时计算返回）。
- **4 类确定性规则**：
  1. `legacy_cohosted_core`：同一 `ip` 节点下同时 `serves` 高 `legacy_score`（或边缘类别）服务与高 `priority_score` 核心服务；
  2. `nonprod_mirrors_prod`：存在 `env_pair` 边，且非生产端无 WAF/更弱 `auth_scheme` 或更低防护；
  3. `family_auth_outlier`：同一 `same_fingerprint` / `custom_sig_group` / `sso_linked` 簇内存在 `auth_outlier`（例如主站 `sso_redirect` 而子系统 `no_obvious_auth`）；
  4. `c_to_b_vertical_bridge`：存在 `c_b_hint` 或 `sso_linked` 边连接 `c_side` 与 `b_side`，且 `c_side` 检出 `auth_field_hint` 或 `b_side_keyword`。
- **输出结构**：每条路径包含 `pattern`、`score`、`entry_node`、`target_node`、`hops[]`（含边类型与 `evidence_ref`）及一句话核查建议。

### 8.2 前端白盒线索一等公民化
- 将 `extract.py` 已经提取的 `whitelist_paths`、`error_codes`、`microapp_entries`、`auth_field_hints`、`third_party_sdks` 在 `runner._merge_frontend_intel()` 聚合后直接透出至：
  - `correlate.py` 打分因子（如存在 `whitelist_paths` 加权 `+10`、存在 `auth_field_hints` + `b_side_keyword` 加权 `+10`）；
  - `export.py` 的 `build_service_context_pack()`（让 AI 放大镜直接读到免鉴权白名单与错误码字典，而非仅读原始端点列表）；
  - 前端 `AssetsView` 节点抽屉独立分区展示。

### 8.3 C 端 → B 端候选推导与核查清单
- 对标记为 `c_side` 且包含业务实体路径（如 `/api/{entity}/{action}`）的服务，在 `correlate.py` 或导出阶段生成只读核查提示（候选管理路径 `/admin/{entity}/list|manage|export`、关联的 `b_side` 同源子域、已知权限字段），明确标记 `is_inferred=True`，绝不自动发起越权写操作。

### 8.4 开发运维台账采集器深化
- 在 [plugins/console_harvester.py](file:///e:/ai/gemini/asset_graph/plugins/console_harvester.py) 中把只读采集到的服务名、内部域名、IP（来自 Prometheus `/api/v1/targets`、Grafana `/api/datasources`、Jenkins `/api/json`、GitLab 公开项目列表、Harbor 公开项目）统一转化为 `clue`（`internal_topology` / `cicd_job` / `repo_url`）并与宿主管控台建立 `discovered_by_clue` 边，真正把“运维监控清单 = 最全内部地图”沉淀入图。

---

## 九、附录：响应信号快速决策速查表

| 你看到的响应/线索信号 | 背后推断的系统真相 | 平台/人员下一步最高 ROI 动作 |
| :--- | :--- | :--- |
| 5–10 个随机路径全 403 且字节级一致 | 前置 WAF 或统一访问控制层拦截 | **立刻停止路径扫描**，转旁路子域、历史 IP、源站校验或网关管理面 |
| Nginx / Tomcat 原生 404 | 裸中间件或未配路由后端 | 核查中间件默认口令、管理端点与解析配置 |
| Spring Whitelabel / Django Debug 404 | 应用活着且可能泄露堆栈/包名 | 提取内部包名与框架信息，切到前端 JS / 接口文档读推模式 |
| Kong / APISIX JSON 404 | API 网关，当前 path 未配置路由 | 查网关管理端口（`8001`/`9180`/`8848`）与其它路由域名 |
| TCP 通但 HTTP 无响应（`tcp_only`） | 非 HTTP 服务或应用未起但中间件在跑 | 跑 `fingerprintx` 协议识别，排查中间件默认口令与未授权 |
| SPA 单页壳 + 大量异步 chunk JS | 微前端 / 前后端分离架构 | 放弃目录爆破；拉全量同源 JS 跑 `jsluice` + 查 `.js.map` + 抽白名单/多环境/路由表 |
| JS 出现 `role`/`isAdmin` + `admin` 路由 | C/B 端共用后端与鉴权模型 | 串联同源 `admin/console` 子域，核查 B 端 API 角色校验与高危功能面 |
| 证书 SAN 含 `dev`/`internal`/`grafana` | 主动暴露的内部或影子拓扑 | 录入影子线索，交叉被动 DNS、高位端口与管控台识别 |
| 非标准错误 JSON + 自定义 `X-*` 头 | 企业自研网关或二开中间件 | 提取唯一响应特征做供应链横向 Pivot，拉出整片同源资产族 |
| 同 IP 下挂着老旧边缘站与核心主站 | 同一宿主机/同网段边界 | 在图谱中标为高优横向路径，优先分析低维护边缘节点 |
