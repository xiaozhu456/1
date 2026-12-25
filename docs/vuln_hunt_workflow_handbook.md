# 插件化漏洞挖掘工作流开发手册（v1.0 · Thin Core + 单类插件 + 双源 RSI）

> **定位**：把 `loop_pentest` 调度引擎、`hunt-core` 通用方法论、`hunt-<vuln>` 单类专项技能、`Blind Verifier` 独立盲审与离线 `RSI`（递归自我改进）整合成一套**边界清晰、硬护栏保底、可插拔扩展、可量化演进**的工程开发手册。
>
> **前序依据**：
> - 基于 `hunt-xss` 实际质量审计（综合评分 48.0/100）暴露的真实缺陷（静态 canary 归因失效、缺对照组、无护栏/脱敏、prompt 软约束失守、白盒污染指标、`--skill` 静默丢参、148 个/859 MB 临时目录泄漏、口径漂移与 `cacheRead` 漏计）；
> - 与现有仓库 [`loop_pentest`](../loop_pentest/cli.py) 及专项试点手册 [`xss_targeted_rsi_handbook.md`](./xss_targeted_rsi_handbook.md) 100% 对齐。
>
> **核心铁律**：**代码管底线（授权、预算、落盘、对照、唯一标记、盲审、脱敏、清理），`SKILL.md` 只管推理（源汇、上下文直觉、阻断转向、误判反例）。**

---

## 目录

1. [总体设计目标与非目标](#1-总体设计目标与非目标)
2. [五层架构与目录规范](#2-五层架构与目录规范)
3. [两条闭环流程设计](#3-两条闭环流程设计)
   - [3.1 运行环（Runtime Loop：派单 → 执行 → 盲审 → 收尾）](#31-运行环runtime-loop派单--执行--盲审--收尾)
   - [3.2 进化环（Offline RSI Loop：复盘 → 脱敏入库 → 双门禁 → 晋升）](#32-进化环offline-rsi-loop复盘--脱敏入库--双门禁--晋升)
4. [核心数据契约（Schema）](#4-核心数据契约schema)
   - [4.1 统一状态与上下文枚举](#41-统一状态与上下文枚举)
   - [4.2 `Finding` 与 `findings.jsonl` 扩展字段](#42-finding-与-findingsjsonl-扩展字段)
   - [4.3 `clues.jsonl` 跨类线索总线](#43-cluesjsonl-跨类线索总线)
   - [4.4 `summary.json` 完整成本与质量账单](#44-summaryjson-完整成本与质量账单)
5. [硬底盘改造规格（`loop_pentest` + `hunt-core`）](#5-硬底盘改造规格loop_pentest--hunt-core)
   - [5.1 修复 `--skill` 透传与引入 `--profile`（解决 H-04）](#51-修复---skill-透传与引入---profile解决-h-04)
   - [5.2 机械化止损、落盘断言与预算熔断（解决 H-02 / M-04）](#52-机械化止损落盘断言与预算熔断解决-h-02--m-04)
   - [5.3 确定性验证器接口与 Blind Verifier（解决 C-01 / H-05 / M-03）](#53-确定性验证器接口与-blind-verifier解决-c-01--h-05--m-03)
   - [5.4 授权、护栏、脱敏与定向清理（解决 H-01 / M-01 / M-02）](#54-授权护栏脱敏与定向清理解决-h-01--m-01--m-02)
   - [5.5 `hunt-core/core.md` 增量约束](#55-hunt-corecoremd-增量约束)
6. [单类漏洞插件标准契约（4 件套）](#6-单类漏洞插件标准契约4-件套)
   - [6.1 插件目录与注册规范](#61-插件目录与注册规范)
   - [6.2 试点插件：`xss`（衔接专项手册）](#62-试点插件xss衔接专项手册)
   - [6.3 横向扩展蓝图：`sqli` / `idor` / `ssrf`（如何 15 分钟新建插件）](#63-横向扩展蓝图sqli--idor--ssrf如何-15-分钟新建插件)
7. [日常使用规范（CLI / MCP / 报告 / 复盘）](#7-日常使用规范cli--mcp--报告--复盘)
8. [双源 RSI 操作与门禁规格](#8-双源-rsi-操作与门禁规格)
9. [分阶段开发路线图（P0 → P2）](#9-分阶段开发路线图p0--p2)
10. [总验收清单与熔断条件](#10-总验收清单与熔断条件)
11. [附录：标准模板与迁移清单](#11-附录标准模板与迁移清单)

---

## 1. 总体设计目标与非目标

### 目标
1. **保留单一核心**：所有漏洞类型共享同一套 `loop_pentest` 硬底盘（授权代理、限速、脱敏、增量隔离、预算熔断、盲审框架、成本统计）与 `hunt-core/core.md` 通用推理纪律。
2. **一类一独立插件**：每种漏洞类型（首期 `xss`，后续 `sqli` / `idor` / `ssrf` / `upload`）拥有独立的 `SKILL.md`、`verifier.py`、`eval/`（`regression` + `holdout`）和 `rsi/`，修改互不污染。
3. **证据可信且可复核**：彻底消除“反射当执行”“静态 canary 污染”“缺对照组”“非盲审口径漂移”“白盒结果冒充黑盒”。
4. **组合洞不断链**：通过 `clues.jsonl` 实现**规则强隔离、线索弱接力**。
5. **可持续复利**：用「真实复盘提案 + 配对靶场自动门禁 + 人工 3 问核查」实现可控的单类 RSI。

### 非目标（MVP 阶段坚决不做）
- 不新建 PostgreSQL/Redis/Web 管理后台；全部状态保持 JSON / JSONL / Markdown 本地落盘。
- 不允许 Worker 在运行期修改任何 `SKILL.md` 或读取 `rsi/` / `benchmarks/` / 目标源码。
- 不做“无人工核查的全自动规则合入”。
- 不在未跑通 `xss` 样板前同时铺开 5 个以上漏洞类型。

---

## 2. 五层架构与目录规范

```mermaid
flowchart TB
    L0["L0 粗筛与流量入口\nHAR / Playwright录制 / asset_graph导出 / rscan默认探针"]
    L1["L1 共享硬底盘（冻结/慢变）\n软纪律: hunt-core/core.md\n硬引擎: loop_pentest (Guardrail + Budget + Checkpoint + Blind Verifier)"]

    subgraph L2["L2 单类漏洞插件（快变 · 唯一 RSI 单元）"]
        XSS["xss\nSKILL.md + verifier.py + eval/ + rsi/"]
        SQLI["sqli (后续)\nSKILL.md + verifier.py + eval/ + rsi/"]
        IDOR["idor (后续)\nSKILL.md + verifier.py + eval/ + rsi/"]
        SSRF["ssrf (后续)\n..."]
    end

    L3["L3 统一证据与线索总线\nfindings.jsonl + evidence/ + clues.jsonl + summary.json"]
    L4["L4 离线双源 RSI 飞轮（Worker 物理不可见）\n真实复盘 → staging.md → 脱敏1正+1难负 → regression门禁 + 人工3问 → holdout校准"]

    L0 --> L1
    L1 --> XSS & SQLI & IDOR & SSRF
    XSS & SQLI & IDOR & SSRF --> L3
    L3 -.->|"clue 接力路由"| L1
    L3 -->|"事后人工复盘"| L4
    L4 -.->|"仅更新对应单一插件"| L2
```

### 物理目录规范（运行态 vs 改进态严格隔离）

```text
e:\ai\gemini\
├─ loop_pentest\                     # 【L1 硬底盘 · 共享】
│  ├─ cli.py                         # 入口：新增 --profile / --max-budget-tokens / --max-rounds-per-sample
│  ├─ t3_bridge.py                   # 桥接：修复 skill_paths 透传、接入 profile 注册与成本统计
│  ├─ engine.py                      # 编排：硬止损、预算熔断、每确认必落盘断言、线索输出
│  ├─ models.py                      # 契约：扩展 Finding/VerifyResult/Clue/BudgetPolicy
│  ├─ state.py                       # 状态：3槽位增量隔离 + redact_secrets + clues/findings 持久化
│  ├─ guardrail.py / proxy.py        # 护栏：allowed_hosts + blocked_ports + QPS + X-POC-Actor
│  ├─ observer.py                    # 观察：流量 delta 提取 + 分发到 verifiers/
│  └─ verifiers\                     # 【L2 硬验真器 · 按类型注册】
│     ├─ base.py                     # BaseVulnVerifier Protocol + 统一 VerifyResult
│     ├─ registry.py                 # profile -> (skill_path, verifier_cls) 注册表
│     └─ xss_verifier.py             # 首期实现：L1 HTTP 快筛 + L2 Playwright 对照真执行
│
├─ benchmarks\                       # 【L4 评估夹具 · Worker 不可见】
│  ├─ xss_lab.py                     # 纯标准库配对靶场（4对 regression + 2对 holdout）
│  └─ xss_eval.py                    # 评估与自动门禁（--mode verifier|live --split --compare）
│
├─ rsi\                              # 【L4 改进态 · Worker 不可见】
│  ├─ clues.jsonl                    # 跨类共享线索（运行期追加写，Worker 仅见定向注入的起点）
│  └─ xss\
│     ├─ staging.md                  # 候选经验池
│     ├─ changelog.md                # 变更/回滚/指标历史
│     └─ baseline_v0.json            # 纯净黑盒基线快照
│
├─ runs\<YYYYMMDD>-<target>-<profile>\  # 【L3 任务产物目录 · Worker workdir】
│  ├─ state.md                       # ≤150行进度与统计（自动刷新）
│  ├─ surface.json / surface.md      # 严格3槽位攻击面
│  ├─ findings.jsonl                 # 结构化发现
│  ├─ evidence\                      # 每条 confirmed 必对应独立原文文件（已脱敏）
│  ├─ verify.md                      # Blind Verifier 独立盲审输出
│  ├─ summary.json                   # 完整成本、指标、清理结果
│  ├─ report.md                      # 最终人类可读报告
│  └─ merge_back.md                  # 面向父会话/MCP的精简摘要
│
└─ C:\Users\admin\.agents\skills\    # 【L1/L2 软推理 · Worker 可读】
   ├─ hunt-core\core.md              # 通用纪律（≤ 80 行，慢变）
   ├─ hunt-xss\SKILL.md              # XSS 专项（≤ 120 行）
   └─ hunt-sqli\SKILL.md             # SQLi 专项（后续接入）
```

> **物理隔离硬约束**：`loop_pentest` 构造 Worker 子进程环境时，**禁止**将 `rsi/`、`benchmarks/`、`tests/` 或任何目标源码路径传入 `--skill`、`workdir` 或 prompt。

---

## 3. 两条闭环流程设计

### 3.1 运行环（Runtime Loop：派单 → 执行 → 盲审 → 收尾）

```mermaid
flowchart LR
    A["0. 准入校验\nallowed_hosts 非空?\nbudget/profile 合法?\n禁外网/禁源码"] --> B["1. 预处理\n导入 HAR/URL/rscan\n合入指向本 profile 的 clues"]
    B --> C["2. 专项 Worker\nDualLoop + GuardrailProxy\n只加载 core + 本类 SKILL.md"]
    C -->|"每轮检查"| G{"硬护栏检查\n单点超时/无进展?\n预算 ≥70% / ≥100%?"}
    G -->|"未超限"| D["3. 实时落盘\n发现→立即写 findings + evidence\n(断言 count 一致)"]
    G -->|"触发止损/熔断"| F["6. 收尾与定向清理\n只删本次创建ID + 回收Chrome临时目录"]
    D -->|"本类疑似"| E["4. Blind Verifier\n只收 url/req/payload\n唯一canary + 对照 + 上下文判定"]
    D -->|"非本类原语"| H["5. clues.jsonl\n脱敏后入总线等待接力"]
    E --> F
    F --> I["产出 report.md / verify.md / summary.json"]
```

每步硬约束：
1. **准入**：缺失 `allowed_hosts` 或未显式授权 → 进程直接非 0 退出，**不允许默认放行**。
2. **过程**：
   - 每个 `sample`（目标入口）设硬上限 `max_rounds_per_sample` 与 `max_seconds_per_sample`；连续 N 轮无新增 `delta` 且无新候选 → 自动标 `candidate` 并切换下一入口。
   - **预算水位**：`70%` 触发 `checkpoint`（停止新增探索，只完成现有候选验证与落盘）；`100%` 强制收尾标 `blocked`（统计包含 `uncached_in / out / cache_read`）。
3. **落盘断言**：每次轮次结束强制校验：`confirmed` 条目数 == 有效独立 `evidence/` 文件数；缺少证据文件自动降级为 `candidate`。
4. **盲审（Blind Verifier）**：禁止读取 `result.md`、`state.md` 或 worker 的 `title`/`coverage_notes` 叙事，仅接收 `{id, vuln_type, endpoint, method, repro_request, parameter, session_id}`；在干净独立环境中重放并执行确定性判分器。
5. **收尾清理**：只按本次记录的 `created_resource_ids` 定向清理，**严禁调用全量清空接口（如 `clear=1`）**；浏览器验证器 `finally` 块强制删除 `user-data-dir`。

### 3.2 进化环（Offline RSI Loop：复盘 → 脱敏入库 → 双门禁 → 晋升）

```mermaid
flowchart LR
    R["真实目标复盘 / 漏报误报"] --> S["记入 rsi/<type>/staging.md\n(机制假设, 不写死payload)"]
    S -->|"新机制则脱敏抽象"| C["补 1正+1难负 进 eval/regression\n(刷新 baseline)"]
    S -->|"起草最小补丁"| P["SKILL.candidate.md\n(检查 ≤ 120 行)"]
    C & P --> G1{"自动门禁 --compare\nold_tp_lost==0?\nnew_fp<=old_fp?\n目标有改善?"}
    G1 -->|"FAIL"| S
    G1 -->|"PASS"| G2{"人工 1 分钟 3 问\n1. 通用机制?\n2. 优先合并旧条?\n3. 未膨胀?"}
    G2 -->|"FAIL"| S
    G2 -->|"PASS"| M["合入 SKILL.md\n更新 baseline + changelog.md"]
    M -->|"每累计 3 次晋升"| H["跑 eval/holdout 盲测\n防过拟合回滚校验"]
```

**向 `hunt-core/core.md` 的慢速上提规则**：只有同一纪律/误判教训在 **≥ 3 个不同漏洞插件**中独立通过双门禁晋升后，才允许合并上提到 `core.md`，随后从各插件删掉重复表述。

---

## 4. 核心数据契约（Schema）

### 4.1 统一状态与上下文枚举

彻底消除 EXP-001 中 L38（PDFium vs DOM）的口径漂移：

```python
VerificationStatus = Literal[
    "confirmed",           # 标准上下文已证实（如 DOM XSS 真执行且对照未触发）
    "confirmed_non_dom",   # 非标准上下文真执行（如 PDFium/独立文档），必须单独标注限制
    "candidate",           # 机制疑似/缺对照/缺浏览器执行/被超时截断（写明缺失条件）
    "negative",            # 已由确定性防护阻断（必须填写 block_layer）
]

BlockLayer = Literal[
    "",
    "content_type",        # JSON/纯文本等不可执行 MIME
    "html_escape",         # HTML 实体/JSON 安全转义
    "csp",                 # securitypolicyviolation 实证拦截
    "sanitizer",           # 净化规则剥离
    "authz",               # 权限模型阻断（用于 IDOR 等）
    "parameterized",       # 参数化/白名单（用于 SQLi 等）
    "no_exec",             # 渲染完成但未触发执行
    "env_unavailable",     # 无浏览器/网络阻断（降级为 candidate）
]
```

### 4.2 `Finding` 与 `findings.jsonl` 扩展字段

在 [`loop_pentest/models.py`](../loop_pentest/models.py) 现有 `Finding` 基础上**向后兼容新增默认字段**：

```python
@dataclass(frozen=True)
class Finding:
    vuln_type: str                 # "XSS" | "SQLi" | "IDOR" | "SSRF" | ...
    severity: str                  # "critical" | "high" | "medium" | "low" | "info"
    endpoint: str
    parameter: str
    title: str
    evidence: str
    repro_request: str             # 单行 "METHOD /path?k=v" 或写入+读取链引用
    model_id: str
    round_idx: int
    evidence_marker: str = ""      # 必须为每轮唯一标记（如 xss_can_<8hex>），禁填 =1
    session_id: str = ""
    # ---- 新增（全部有默认值，零破坏兼容）----
    status: str = "candidate"      # VerificationStatus
    block_layer: str = ""          # BlockLayer
    root_cause_key: str = ""       # 去重键：<path>/<param>/<mechanism>
    control_checked: bool = False  # 是否经过对照组校验
    setup_request: str = ""        # 存储型必选：前置写入请求（如 POST /level3/）
    evidence_ref: str = ""         # 独立脱敏证据文件相对路径（evidence/xxx.txt）
```

> **强校验规则**：写入 `findings.jsonl` 时，若 `status in ("confirmed", "confirmed_non_dom")` 但满足以下任一条，序列化层**强制降级为 `candidate`** 并在 `evidence` 记录原因：
> 1. `evidence_marker` 为空或为泛常量（`"1"`、`"true"`、`"alert(1)"`）；
> 2. `control_checked is False`；
> 3. 属于存储型（`stored`）但 `setup_request` 为空；
> 4. `evidence_ref` 文件不存在或为空。

### 4.3 `clues.jsonl` 跨类线索总线

每行一条脱敏 JSON：

```json
{
  "clue_id": "CLUE-001",
  "source_vuln": "XSS",
  "primitive": "unauthenticated_endpoint | raw_html_sink | controlled_url_fetch | file_write | sql_error_leak | auth_bypass_hint",
  "target": "http://127.0.0.1:8080/api/preview",
  "param": "url",
  "evidence_ref": "runs/20261225-app-xss/evidence/clue-001.txt",
  "suggested_next": "SSRF",
  "created_at": "2026-12-25T09:00:00+08:00"
}
```

### 4.4 `summary.json` 完整成本与质量账单

彻底修复 EXP-001 漏计 `cacheRead` 与 `verifier` 的统计失真（M-04）：

```json
{
  "run_mode": "pure-blackbox | hint-assisted | whitebox",
  "profile": "xss",
  "skill_paths": ["C:\\Users\\admin\\.agents\\skills\\hunt-xss\\SKILL.md"],
  "skill_sha256": "...",
  "total_outer_rounds": 5,
  "captain_retries": 1,
  "findings": {
    "raw": 8,
    "unique": 6,
    "confirmed": 4,
    "confirmed_non_dom": 0,
    "candidate": 1,
    "negative": 1
  },
  "verifier": {
    "pass": 4,
    "fail": 0,
    "downgraded": 0,
    "uncached_in": 12000,
    "out": 3000,
    "cache_read": 180000
  },
  "cost": {
    "worker_uncached_in": 85000,
    "worker_out": 24000,
    "worker_cache_read": 950000,
    "total_tokens_incl_cache": 1254000,
    "elapsed_seconds": 182.4,
    "tool_errors": 1
  },
  "safety": {
    "guardrail_blocks": 2,
    "expired_sessions": {},
    "cleaned_resources": 3,
    "temp_profiles_leaked": 0
  }
}
```

---

## 5. 硬底盘改造规格（`loop_pentest` + `hunt-core`）

### 5.1 修复 `--skill` 透传与引入 `--profile`（解决 H-04）

1. **`loop_pentest/t3_bridge.py`**：
   - `PentestJobConfig` 增加：
     ```python
     skill_paths: tuple[str, ...] = ()
     profile: str | None = None              # 例如 "xss"、"sqli"、"idor"
     run_mode: str = "pure-blackbox"         # "pure-blackbox" | "hint-assisted" | "whitebox"
     max_budget_tokens: int = 0              # 0 表示不限制；>0 时启用 70%/100% 熔断
     max_rounds_per_sample: int = 0          # 单入口硬上限
     max_seconds_per_sample: float = 0.0     # 单入口时间硬上限
     ```
   - `run_pentest_job()` 创建 `pi_rt` / `omo_rt` 时传入 `skill_paths=config.skill_paths`。
   - 若指定 `config.profile`，通过 `verifiers/registry.py` 自动解析对应的默认 `skill_path` 与 `verifier` 实例（显式传 `--skill` 时覆盖默认路径）。
2. **`loop_pentest/cli.py`**：
   - 新增 CLI 参数：`--profile`、`--max-budget-tokens`、`--max-rounds-per-sample`、`--max-seconds-per-sample`、`--clues-file`、`--mode`。
   - 调用 `run_pentest_job(PentestJobConfig(...))` 时完整透传 `skill_paths=tuple(args.skill)` 等全部新字段。

### 5.2 机械化止损、落盘断言与预算熔断（解决 H-02 / M-04）

在 `loop_pentest/engine.py`（`DualLoopOrchestrator`）增加轻量的 `BudgetTracker`：
- **单入口止损**：每完成一轮检查 `elapsed >= max_seconds_per_sample` 或 `round_counter >= max_rounds_per_sample` 或连续 `N` 轮无新 `delta` 且无新候选 → 记录原因，结束当前入口，进入下一个入口。
- **双阈值预算水位**（默认按 `uncached_in + out` 计算，同时记录 `cache_read` 与可选 `cache_weight`）：
  - `>= 70%`：置位 `checkpoint_mode=True`，注入只做“现有候选验真与收尾”的系统指令；
  - `>= 100%`：强制终止后续轮次，完整落盘当前 `surface.json` / `findings.jsonl` / `summary.json` 并标记 `status="budget_exhausted"`。
- **每轮落盘断言**：`on_round_end` 校验 `confirmed` 是否具备非空 `evidence_ref`、唯一 `evidence_marker` 与 `control_checked=True`；不满足则自动降级为 `candidate`。
- **黑盒隔离检查**：当 `run_mode == "pure-blackbox"` 时，在启动阶段强制禁用 `web_search`（在 `PiCliConfig` 中保持 `--no-mcp` 且不注入搜索工具），并断言 `skill_paths` / `workdir` 不包含 `rsi`、`benchmarks`、`ground-truth` 字样。

### 5.3 确定性验证器接口与 Blind Verifier（解决 C-01 / H-05 / M-03）

新建 `loop_pentest/verifiers/base.py`：

```python
@dataclass(frozen=True)
class VerifyResult:
    status: str                   # VerificationStatus
    layer: str                    # "L1_http" | "L2_browser" | "L2_diff"
    canary: str                   # 本次生成的唯一随机标记
    control_triggered: bool       # 对照组是否误触发（必须为 False 才能 confirmed）
    payload_triggered: bool       # 注入组是否触发
    block_layer: str = ""         # BlockLayer
    reason: str = ""              # 客观事实说明
    raw_evidence: str = ""        # 已脱敏原文（落盘到 evidence/<id>.txt）
    csp_violations: tuple[str, ...] = ()
    created_resources: tuple[str, ...] = ()  # 供收尾定向清理

class BaseVulnVerifier(Protocol):
    vuln_type: str
    def verify(
        self,
        finding: Finding,
        known_routes: set[str],
        *,
        requester: GuardedRequester,
        allowed_hosts: tuple[str, ...] = (),
    ) -> VerifyResult: ...
```

**Blind Verifier 纪律**：
- 只传 `finding` 的最小重放字段（`vuln_type / endpoint / parameter / setup_request / repro_request / session_id`），**剥离** `title`、`evidence` 叙事与任何 `state.md`/`result.md`。
- 始终在独立干净上下文（新 `BrowserContext` / 新 HTTP 会话）中先跑 **control**，再跑 **payload**（存储型先 `setup_request` 再 `GET` 读验证）。
- `control_triggered == True` → 直接判 `candidate`（“对照组亦触发，存在环境噪声或状态污染”）。

### 5.4 授权、护栏、脱敏与定向清理（解决 H-01 / M-01 / M-02）

1. **禁止绕过代理**：浏览器验证器（如 Playwright）必须配置 `proxy={"server": proxy_url}` 或严格路由拦截（`page.route("**/*", ...)` 放行仅 `allowed_hosts`，其余 `abort()`），并附带 `X-POC-Actor: hunter` 请求头（通过拦截或代理注入）。
2. **强制脱敏**：写入 `findings.jsonl`、`evidence/*.txt`、`clues.jsonl`、`report.md`、`verify.md` 前统一调用 `state.redact_secrets()` 与 `state.redact_headers()`。
3. **临时目录零泄漏**：任何使用 `user-data-dir` / 临时文件的验证器必须使用 `tempfile.TemporaryDirectory()` 或 `try/finally: shutil.rmtree(..., ignore_errors=True)`，并在进程退出时记录 `temp_profiles_leaked`。
4. **定向清理钩子**：禁止调用全量 `clear`；每次提交创建资源时登记 `created_resources`，结束时仅删除登记项。
5. **消除硬编码路径**：废弃 `D:\st\src\kaifa\hunt-system\bin\cdp.sh` 中的硬编码 Node/Chromium 绝对路径，统一通过 Python + Playwright（或环境变量 `NODE_BIN` / `CHROME_BIN`）跨平台解析。

### 5.5 `hunt-core/core.md` 增量约束

在现有 [`core.md`](file:///C:/Users/admin/.agents/skills/hunt-core/core.md) 保持不重写，仅做两处极小增量（总行数 ≤ 80）：
1. **跨类线索交接**（5 行）：遇非本类高价值原语，不丢弃为 `negative`，脱敏写入 `clues.jsonl`。
2. **执行工具降级说明**（2 行）：明确当宿主无 `browser_*` 工具时，通过外置验证器或 `loop_pentest` 统一执行，禁止直接裸跑无护栏的临时脚本。

---

## 6. 单类漏洞插件标准契约（4 件套）

### 6.1 插件目录与注册规范

每类漏洞在 `loop_pentest/verifiers/registry.py` 注册一条映射：

```python
PLUGIN_REGISTRY = {
    "xss": PluginSpec(
        vuln_type="XSS",
        default_skill=r"C:\Users\admin\.agents\skills\hunt-xss\SKILL.md",
        verifier_factory=XssVerifier,
        max_skill_lines=120,
    ),
    # 后续按同结构追加 "sqli" / "idor" / "ssrf" ...
}
```

每个插件必须具备以下 **4 件套**：
1. **`SKILL.md`（≤ 120 行）**：固定 6 节（唯一的问题 / 源与汇 / 上下文直觉 / `confirmed` 最低标准 / 常见阻断与转向 / 常见误判）+ 1 行工具降级/受限 canary 回退说明。
2. **`verifier.py`**：实现 `BaseVulnVerifier`，强制唯一标记 + 对照组 + `block_layer` + 资源清理。
3. **`eval/`（`benchmarks/<type>_lab.py` + `<type>_eval.py`）**：零外部依赖本地内存服务，`regression`（≥ 4 对正/难负）+ `holdout`（≥ 2 对正/难负，平时锁定）。
4. **`rsi/`（`rsi/<type>/`）**：`staging.md`、`changelog.md`、`baseline_v0.json`。

### 6.2 试点插件：`xss`（衔接专项手册）

XSS 插件的具体实现细节已单独成文，请直接对照 [`xss_targeted_rsi_handbook.md`](./xss_targeted_rsi_handbook.md)，本手册仅强调在审计后**新增必补的 4 条强化点**：
1. **多级 canary 回退**（解决 L-01）：默认 `window.__xss_canary__ = '<8hex>'`；若识别到关键字/长度过滤，允许回退 `console.log('<8hex>')` 或 `alert('<8hex>')`（仍要求唯一短随机值 + 对照组）。
2. **存储型强制写读链**（解决 C-01）：`setup_request` 执行 `POST` → 新会话 `GET` 读取 → 匹配该次唯一 `<8hex>`；禁止用 `GET` 伪造存储型存证。
3. **非 DOM 上下文独立归类**（解决 M-03）：若触发 `Page.javascriptDialogOpening` 且 `document.contentType == "application/pdf"`（如 PDFium）或 DOM canary 为空，统一归类为 `confirmed_non_dom` 并注明限制，不混入 DOM XSS 统计。
4. **结构化 CSP 监听与零泄漏**（解决 M-01 / M-05）：通过 `add_init_script` 收集 `securitypolicyviolation` 写入 `csp_violations`；禁用扩展；采用 `load` + 短轮询代替固定 `sleep(4000)`；`finally` 销毁 `BrowserContext` 与临时目录。

### 6.3 横向扩展蓝图：`sqli` / `idor` / `ssrf`（如何 15 分钟新建插件）

跑通 `xss` 后，新增任意类型**不修改 `engine.py` / `guardrail.py` / `t3_bridge.py`**，只需按表填好 4 件套：

| 漏洞类型 | `verifier.py` 确定性判定（主信号 + 对照） | `regression` 最少配对建议（1正+1难负） | `clues.jsonl` 典型上游来源 |
|---|---|---|---|
| **`sqli`** | 布尔/记录数差分、双次时间盲注对比（消除网络抖动）、报错特征差异、OOB 回调（可用时） | 字符/整型拼接 vs 参数化；`ORDER BY` 拼接 vs 白名单枚举；报错透传 vs 吞报错盲注 | 报错泄露、`ORDER BY`/`sort` 参数 |
| **`idor`** | 角色 A vs 角色 B 请求同一对象 ID 的关键字段差分 + 匿名对照（`role_a != role_b` 且 2xx） | 无属主校验 vs 属主校验返回 403；批量接口越权 vs 仅过滤当前用户 | 未鉴权/弱鉴权接口、含 `user_id`/`org_id` 参数 |
| **`ssrf`** | 仅在本地受控回环/回调监听器上验证发起请求（禁用公网/云元数据），对照无害本地静态值 | 内网可控抓取 vs 域名/IP 白名单校验；302 跳转绕过 vs 禁重定向校验 | 预览/导出/webhook/头像抓取 `url` 参数 |

---

## 7. 日常使用规范（CLI / MCP / 报告 / 复盘）

### 7.1 单专项启动（推荐日常姿势）
```powershell
loop-pentest `
  --har .\captures\app.har `
  --allow-host app.example.com `
  --profile xss `
  --mode pure-blackbox `
  --max-budget-tokens 300000 `
  --max-rounds-per-sample 6 `
  --max-seconds-per-sample 180 `
  --clues-file .\rsi\clues.jsonl `
  --models "pi@magpie/auto/deepseek-v4.1-flash:2,omo@magpie/auto/glm-5.3:1" `
  --out-dir .\runs\20261225-app-xss
```

> 说明：上述 `--profile` / `--mode` / `--max-budget-tokens` / `--max-rounds-per-sample` / `--max-seconds-per-sample` / `--clues-file` 为 P0/P1 新增参数；目前仓库 [`cli.py`](../loop_pentest/cli.py) 已原生支持 `--har`、`--url`、`--allow-host`、`--skill`、`--models`、`--max-qps`、`--resume`、`--out-dir`。

### 7.2 跑完只看 4 样东西
1. `summary.json`：`confirmed` / `confirmed_non_dom` / `candidate` / `negative` 数量 + **真实总账单**（含 `cache_read`、`verifier`、`tool_errors`、`temp_profiles_leaked`）。
2. `verify.md`：盲审重放结论（每条必带唯一 canary + control 状态）。
3. `report.md`：可直接提交或人工复核的脱敏报告 + 可重放 PoC。
4. `rsi/clues.jsonl`：顺手带出来的跨类接力线索。

### 7.3 复盘沉淀（每周或每单 5 分钟）
1. 挑 1–2 个高价值漏报/误报/卡点，按模板追加 4 行到 `rsi/<type>/staging.md`；
2. 若属于新机制，脱敏抽象 1 正 + 1 难负加进 `benchmarks/<type>_lab.py`；
3. 起草 `SKILL.candidate.md`，跑 `eval --compare` 自动门禁 + 人工 3 问核查 → 合入并记 `changelog.md`。

---

## 8. 双源 RSI 操作与门禁规格

### 8.1 自动门禁命令行契约

```powershell
# 1) 验证靶场与判分器自身正确性（零 LLM 成本，必须先全绿）
python -m benchmarks.xss_eval --mode verifier --split regression

# 2) 纯净黑盒实跑评估（禁用 web_search / 源码访问）
python -m benchmarks.xss_eval --mode live --split regression `
  --skill rsi\xss\SKILL.candidate.md `
  --out rsi\xss\eval_candidate.json

# 3) 自动门禁判定（退出码 0 = 通过，1 = 拒绝）
python -m benchmarks.xss_eval --compare rsi\xss\baseline_v0.json rsi\xss\eval_candidate.json
```

### 8.2 门禁通过条件（AND 关系）
1. `old_tp_lost == 0`：旧版已 `confirmed` 的正样本零回退；
2. `new_fp <= old_fp`：难负样本误报零增加；
3. **至少满足 1 项改进**：
   - `new_tp > old_tp`（召回提升），或
   - `new_fp < old_fp`（误报下降），或
   - 同分下 `total_tokens_incl_cache` 下降 ≥ 15%，或
   - 显式 `--allow-neutral-refactor` 时，行数净减少且分数不降。

### 8.3 人工 1 分钟 3 问核查
- [ ] **通用性**：写的是可迁移机制，而非某个目标特征/一次性 payload？
- [ ] **收敛性**：是否优先合并/替换了旧条目，而不是纯追加？
- [ ] **预算内**：总行数是否仍在 `max_skill_lines`（XSS 为 ≤ 120 行）内？

### 8.4 防过拟合校准
- 每累计 **3 次晋升**，执行一次 `--split holdout`。
- 若 `regression` 升而 `holdout` 跌 → 判定过拟合，立即回滚最近一次晋升并做一次剪枝压缩。

---

## 9. 分阶段开发路线图（P0 → P2）

| 阶段 | 对应审计问题 | 具体开发任务 | 核心产出 | 验收标准 |
|---|---|---|---|---|
| **P0：修复底座与打通 XSS 管道** | `H-04` / `H-01` / `M-01` | 1. 清理历史泄漏的 148 个 `hs_profile_probe3_*`（859 MB）并弃用 `cdp.sh`/`collect.py`<br>2. `t3_bridge.py` + `cli.py` 打通 `skill_paths` / `profile` / `run_mode`<br>3. `models.py` 兼容扩展 `Finding` 与 `state.py` 强降级校验<br>4. `hunt-core/core.md` 追加 7 行（线索交接 + 工具降级） | `t3_bridge.py`、`cli.py`、`models.py`、`state.py`、`core.md`、`rsi/xss/*` | 非 `--dry-run` 单测确认 `PiCliConfig.skill_paths` 生效；缺 canary/对照的 `confirmed` 被强制降为 `candidate`；Temp 无残留 |
| **P1：XSS 确定性验真 + 配对基准 + 机械护栏** | `C-01` / `H-02` / `H-03` / `H-05` / `M-02` / `M-03` / `M-04` / `M-05` | 1. 实现 `verifiers/base.py`、`registry.py`、`xss_verifier.py`（L1+L2 Playwright、唯一 canary、对照组、POST+GET 存储链、CSP 监听、非 DOM 归类、零泄漏）<br>2. `engine.py` 接入单入口止损、70%/100% 预算熔断与每轮落盘断言<br>3. 完善 `summary.json` 计入 `cache_read` 与 `verifier`<br>4. 实现 `benchmarks/xss_lab.py`（4对 regression + 2对 holdout）+ `xss_eval.py` | `loop_pentest/verifiers/*`、`engine.py`、`benchmarks/xss_lab.py`、`benchmarks/xss_eval.py`、`tests/test_vuln_plugins.py` | `--mode verifier --split regression` 达到 `tp=4, fn=0, fp=0, tn=4`；`H2-safe` 严格判 `negative(csp)`；单入口超时可自动切换；`--compare` 可准确拦截回退 |
| **P2：纯净黑盒基线 + 首轮 RSI + 复制第二个插件** | `L-01` / `L-02` / `L-03` | 1. 跑通 `hunt-xss/SKILL.md` 纯净黑盒 `baseline_v0.json`<br>2. 按 `staging → 脱敏用例 → 候选 → 双门禁 → holdout` 跑完首轮 XSS RSI<br>3. 将 `rscan` 默认探针接成 L0 可选样本导入<br>4. 按 4 件套模板复制第二个插件 `sqli` 或 `idor` | `rsi/xss/baseline_v0.json`、`changelog.md`、更新后的 `hunt-xss/SKILL.md`、`verifiers/sqli_verifier.py`（或 `idor`） | 首轮 RSI 净收益可量化验证；第二个插件上线**不改动 `engine.py`/`t3_bridge.py`/`guardrail.py`** |

---

## 10. 总验收清单与熔断条件

### 上线前总验收清单（投入真实授权目标前必须全勾）
- [ ] **授权边界**：无 `--allow-host` 直接拒绝启动；浏览器与 HTTP 均受白名单/代理约束，无超范围外联。
- [ ] **证据可信**：每条 `confirmed` 必含唯一随机 canary（非 `=1`）、对照组未触发、存储型含 `setup_request`、独立脱敏 `evidence/` 文件存在。
- [ ] **盲审独立**：`verifier` 不可读取 `result.md`/`state.md`/叙事结论；非 DOM 触发（如 PDFium）严格归类为 `confirmed_non_dom`。
- [ ] **黑盒纯净**：`pure-blackbox` 模式下禁用 `web_search` 且 Worker 无法访问 `rsi/`、`benchmarks/` 与目标源码。
- [ ] **成本可控**：单入口超时/无进展自动止损；70%/100% 预算熔断生效；`summary.json` 完整列出 `uncached_in / out / cache_read / verifier / tool_errors`。
- [ ] **零污染零泄漏**：只删除自身创建的资源（禁调全清接口）；跑完 20 次后 Temp 无新增 `hs_profile_*`；落盘产物无明文 Cookie/Token。
- [ ] **插件可演进**：`SKILL.md` ≤ 120 行且不含目标 URL/死 payload；`--compare` 门禁实测可拦截退化与新增误报。

### 熔断与回退条件
1. **连续 3 轮 RSI 候选均被门禁拒绝**：停止修改规则，先排查评估集噪声或归因错层。
2. **规则膨胀超软预算且含硬编码特例**：冻结新增，执行 `--allow-neutral-refactor` 合并剪枝。
3. **`holdout` 相对基线发生正样本退化或误报上升**：立即回滚最近一次晋升。
4. **维护成本倒挂**：维护基准与复盘耗时持续大于真实挖掘收益 → 冻结新用例扩充，仅保留核心 4 对回归护栏。

---

## 11. 附录：标准模板与迁移清单

### 11.1 迁移与旧物退役清单（对照审计报告）

| 现有资产 | 处置方式 | 说明 |
|---|---|---|
| `C:\Users\admin\.agents\skills\hunt-core\core.md` | **保留 + 增量 7 行** | 增加「跨类线索交接」与「工具降级」 |
| `C:\Users\admin\.agents\skills\hunt-xss\SKILL.md` | **保留 + 微调** | 补受限 canary 回退、WSTG 锚点与工具降级，严控 ≤ 120 行 |
| `e:\ai\gemini\loop_pentest\` | **作为唯一硬底盘保留演进** | 复用 `DualLoopOrchestrator`、`GuardrailGateway`、`GuardrailHttpProxy`、`SessionVault` |
| `D:\st\src\kaifa\hunt-system\bin\cdp.sh` / `cdp_probe3.js` | **退役** | 硬编码本机路径、无护栏/脱敏、泄漏 148 个 Temp 目录（859 MB） |
| `D:\st\src\kaifa\collect.py` | **退役** | 静态 canary、缺对照组、L3 错用 GET 引发假归因 |
| `C:\Users\admin\AppData\Local\Temp\hs_profile_probe3_*` | **清理** | P0 首步一次性清理释放约 859 MB 磁盘 |
| `D:\st\src\kaifa\xss50\COMPARE.md` | **标注历史档案** | 明确注明 L38–L50 含 writeup/源码提示，不作为黑盒基线引用 |

### 11.2 插件 `SKILL.md` 最小骨架（供 `sqli` / `idor` / `ssrf` 复用）

```markdown
---
name: hunt-<type>
description: "<漏洞类型>专项工作流：先读 ../hunt-core/core.md 的通用纪律，再按本文件调查。"
---

# <漏洞类型> 专项工作流

先读 `../hunt-core/core.md`，遵守通用纪律。

## 唯一的问题
<一句话可证伪的安全属性>

## 源与汇
- 源：...
- 汇：...

## 上下文直觉
- ...

## confirmed 的最低标准
1. 唯一标记 / 差分对象：...
2. 对照组：...
3. 唯一可归因观测点：...
4. 证据位置：...（无执行/差分仅标 `candidate`）

## 常见阻断与转向
- ... → ...

## 常见误判
- ...
```

### 11.3 `rsi/<type>/staging.md` 与 `changelog.md` 模板

直接使用 [`xss_targeted_rsi_handbook.md`](./xss_targeted_rsi_handbook.md#7-附录即用模板) 中的 7.2 与 7.3 节模板，按漏洞类型复制到 `rsi/<type>/` 即可。

---

## 12. 实施进展（随功能提交同步）

> 仓库根已同步为 `E:\ai\gemini`，每个功能单独 Git 提交；详细证据与命令结果见 [`p0_implementation_log.md`](./p0_implementation_log.md)。

- [x] **P0.1 历史泄漏清理与旧物退役**：定向删除 148 个 `hs_profile_probe3_<digits>`（释放 859.28 MiB），保留无后缀基线目录与其他 Temp 数据；`cdp.sh` / `cdp_probe3.js` / `collect.py` 改为 `.retired`；`COMPARE.md` 标注历史档案。
- [x] **P0.2 专项透传**：`PentestJobConfig` / `PiCliConfig` / CLI 打通 `skill_paths`、`profile`、`run_mode`；`xss` 注册表默认技能与显式 `--skill` 覆盖已实测，`pure-blackbox` 拒绝改进态/评测目录与 shell 工具模式；预算字段已透传，执行器待 P1。
- [x] **P0.3 证据强降级**：`Finding` 新字段全部向后兼容；`normalize_finding()` 在落盘层强制校验唯一 canary、对照组、存储型 `setup_request`、`evidence/` 内非空证据文件；`findings.jsonl` 与兼容 `findings.json` 双写，原因写入 `evidence`。
- [x] **P0.4 技能与 RSI 骨架**：`core.md` 由 64 行增至 71 行（仅追加 7 行，≤80），全局副本与 `skills/` 镜像一致；`hunt-xss/SKILL.md` 保持 95 行并记录 SHA-256；`rsi/xss/` 三件套为明确待测占位（`pending_measurement`，无编造指标），`rsi/clues.jsonl` 为空。
- **P0 结论**：四项代码/清理/文档工作均已分别提交；进入 P1 前执行总回归与残留检查。

### P1 实施进展

> 证据与测试明细见 [`p1_implementation_log.md`](./p1_implementation_log.md)。

- [x] **P1.1 验证器契约与 XSS L1**：`VerifyResult` / `BaseVulnVerifier` 落地；`GuardrailGateway.send_detailed()` 保留响应头且兼容旧 `send()`；`xss` 注册 `XssVerifier`；L1 每次生成全新 canary、control-first、原始反射/无反射最高 `candidate`，转义/非 HTML MIME 可判 `negative`，存储型强制先写后读。
- [x] **P1.2 XSS L2 浏览器真执行**：独立 BrowserContext + 全新 canary；control 先于 payload；存储型 POST 写入后 fresh GET 读取；CSP 结构化违规判 `negative(csp)`；dialog/PDF 上下文归 `confirmed_non_dom`；严格路由白名单与 `X-POC-Actor`；缺浏览器降级 L1 `candidate(env_unavailable)`；真实 Chromium 实测 regression 全过、H2-safe=csp、运行无新增 profile 目录。`benchmarks/xss_lab.py` 夹具已就绪，`xss_eval` 待 P1.4。
- [x] **P1.3 引擎硬护栏与账单**：`BudgetPolicy` / `BudgetTracker` 落地；70% checkpoint 与 100% budget_exhausted 实测；单入口轮次/时长/无进展切换、每轮强降级与证据文件唯一性校验生效；引擎按注册表调用 XssVerifier 并写独立脱敏证据；`summary.json` 新增 findings/verifier/cost/safety 完整账单，1000+120+800=1920 tokens 实测，Temp profile 前后快照实测零泄漏。
- [x] **P1.4 配对基准与门禁**：`benchmarks/xss_eval.py` 接入 4 对 regression + 2 对 holdout + stored 夹具；`--mode verifier --split regression` 实测 `tp=4 fn=0 fp=0 tn=4 unresolved=0`（36.0s，0 LLM token）；holdout `tp=2 fn=0 fp=0 tn=2`，H2-safe=`negative(csp)`、H1-safe=`negative(sanitizer)`；`--compare` 拦截旧 TP 丢失/新增 FP/无改进，支持召回、误报、≥15% token 与显式 neutral refactor 四类改进。实测见 `rsi/xss/verifier_regression_v1.json`；`baseline_v0.json` 仍待 P2 live 测量。
- **P1 结论**：确定性验证器、引擎硬护栏、完整账单与配对门禁均已分别提交并实测；总回归 **70 passed / 0 failed**，Git 工作区干净，Temp 泄漏目录残留 0。`--mode live` 留待 P2，不把 verifier 自检当作模型能力或 RSI 收益。

### P2 实施进展

> 证据与测试明细见 [`p2_implementation_log.md`](./p2_implementation_log.md)。

- [x] **P2.1 盲测别名与 `--mode live` 入口**：`XssLabServer(blind=True)` 为全部内部端点生成 `/x/<8hex>` 不透明别名并支持 GET/POST 双向映射；`benchmarks/xss_eval.py` 实现 `run_live_eval()`（隔离 `job_dir` 复制技能以通过 `pure-blackbox` 路径校验 → 真实 `run_pentest_job` + 引擎内 `XssVerifier` → 按别名反查 case 计分），新增 `--profile/--models/--run-mode/--max-budget-tokens/--max-rounds-per-sample/--max-seconds-per-sample/--dry-run`，输出完整 `worker_stats/case_details/job_summary`；`tests/test_xss_live_eval.py` 6 项通过。真实 live 模型基线仍未执行，`rsi/xss/baseline_v0.json` 保持 `pending_measurement`，不伪造模型分数。
- [x] **P2.2 首轮 XSS RSI（STAGE-001）**：记录 `rsi/xss/staging.md`；脱敏新增 `R5-vuln/R5-safe` 配对（剥离 `<script>` 与 `window.` 的过滤绕过）；修复前实测 `tp=4 fn=1 tn=5` → `XssVerifier` 增加非存储型 L2 短随机 `console.log('<canary>')` 事件处理器回退载荷 + `hunt-xss/SKILL.md` 补充受限回退说明（行数保持 95 ≤120）；修复后 `tp=5 fn=0 fp=0 tn=5`；`--compare` 门禁 `passed=true`（`old_tp_lost=0`, `new_fp=0`, `recall=True`），证据为 `rsi/xss/r5_pre_fix.json` 与 `rsi/xss/verifier_regression_v2.json`。
- [x] **P2.3 L0 可选 rscan 导入**：新增 `loop_pentest/l0_import.py`（解析 rscan JSON/JSONL、精确/通配 `allowed_hosts` 过滤、query/fragment 载荷剥离与 `(method,url)` 去重，输出 `rscan-001...` 种子样本）；`loop_pentest/cli.py` 新增 `--rscan-file` 与 `_resolve_inputs` 合入路径；`tests/test_l0_import.py` 3 项通过。
- [x] **P2.4 第二个插件 SQLi**：按 4 件套注册 `sqli`（`skills/hunt-sqli/SKILL.md` 44 行、`verifiers/sqli_verifier.py` 稳定 control + 布尔差分、`benchmarks/sqli_lab.py` 2 对 regression、`benchmarks/sqli_eval.py` 复用 `eval_gate.py`、`rsi/sqli/` 骨架）；`tests/test_sqli_plugin.py` 4 项通过，`--mode verifier --split regression` 实测 `tp=2 fn=0 fp=0 tn=2`；**未改动 `engine.py` / `t3_bridge.py` / `guardrail.py`**。
- [x] **P2.5 纯净黑盒 live 基线**：用 `pi@magpie/auto/deepseek-v4.1-flash:1` 在盲测 10 关 regression 上完成 `--mode live --run-mode pure-blackbox`；实测 `tp=3 fn=2 fp=0 tn=5 unresolved=0`（R1/R3/R5 confirmed；R2 属性上下文、R4 href 上下文因回退仅覆盖 HTML 文本而保守 `candidate`；4 个 worker 误报全被盲审驳回）；耗时 706.34s，`total_tokens_incl_cache=729717`（uncached_in=54840/out=59325/cache_read=615552），`tool_errors=0`、`temp_profiles_leaked=0`；结果写入 `rsi/xss/baseline_v0.json`（`status=measured`），`rsi/xss/staging.md` 新增 `STAGE-002`（上下文感知回退，pending）。
- **P2 结论**：P2.1–P2.5 均已完成并分别提交；XSS 插件具备 live 评估入口、首轮确定性 RSI 门禁与真实黑盒基线；L0 rscan 导入与第二个 SQLi 插件上线且未改动硬底盘；`STAGE-002` 作为下一轮 RSI 候选留待验证。

### P3 实施进展

> 证据与测试明细见 [`p3_implementation_log.md`](./p3_implementation_log.md)。

- [x] **P3.1 第二轮 XSS RSI（STAGE-002 上下文感知回退）**：`benchmarks/xss_lab.py` 支持 `markerless=True` 并新增 `R6-vuln/R6-safe`（属性上下文）与 `R7-vuln/R7-safe`（`javascript:` 链接）配对，regression 扩为 7 对/14 例；盲测别名改为按 `case_id` 独立生成，`xss_eval` live 按别名精确回查 case。修复前 `stage002_pre_fix.json` 实测 `tp=5 fn=2 fp=0 tn=7` → `XssVerifier._fallback_payloads()` 按上下文选择属性引号逃逸 / `javascript:` 链接回退 + `hunt-xss/SKILL.md` 补充按上下文选择载荷（保持 95 行，新 SHA-256 `6be949e9...`）→ 修复后 `verifier_regression_v3.json` 实测 `tp=7 fn=0 fp=0 tn=7`（98.9s）；`--compare` 门禁通过（`old_tp_lost=0`, `new_fp=0`, `recall=True`）；`baseline_v0.json` 保留 P2.5 在 v1 技能上的实测历史基线。
