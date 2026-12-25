# XSS 专项定向搜寻 + 双源 RSI 最小开发手册（v1.0-lean）

> **定位**：基于现有 `loop_pentest` 调度引擎与 `hunt-core` / `hunt-xss` 技能体系，**用最小改动**落地第一条可运行、可回归、可自我改进的单类漏洞闭环：**XSS 定向搜寻 + 双源 RSI（真实复盘提案 + 配对基准门禁）**。
>
> **原则**：最小化、精简化、不造重型平台。所有模块复用现有 `engine.py`、`state.py`、`guardrail.py`、`proxy.py`、`evidence-pack`、`poc-curl`；只补齐当前代码里真正缺失的 4 个最小环节。

---

## 目录

1. [目标与非目标（MVP 边界）](#1-目标与非目标mvp-边界)
2. [现有仓库缺口盘点](#2-现有仓库缺口盘点)
3. [最小架构与目录布局](#3-最小架构与目录布局)
4. [工程规格（逐模块可直接实现）](#4-工程规格逐模块可直接实现)
   - [4.1 打通专项 Skill 透传（修复 `t3_bridge.py` / `cli.py`）](#41-打通专项-skill-透传修复-t3_bridgepy--clipy)
   - [4.2 跨类线索契约（`core.md` 增量 + `clues.jsonl`）](#42-跨类线索契约coremd-增量--cluesjsonl)
   - [4.3 `hunt-xss/SKILL.md` 契约与软预算](#43-hunt-xssskillmd-契约与软预算)
   - [4.4 分层 XSS 验证器（`loop_pentest/xss_verifier.py`）](#44-分层-xss-验证器loop_pentestxss_verifierpy)
   - [4.5 最小配对 XSS 靶场（`benchmarks/xss_lab.py`）](#45-最小配对-xss-靶场benchmarksxss_labpy)
   - [4.6 单类评估与门禁脚本（`benchmarks/xss_eval.py`）](#46-单类评估与门禁脚本benchmarksxss_evalpy)
   - [4.7 双源 RSI 操作协议（`rsi/xss/`）](#47-双源-rsi-操作协议rsixss)
5. [实施里程碑（M0 → M3）](#5-实施里程碑m0--m3)
6. [验收标准与熔断条件](#6-验收标准与熔断条件)
7. [附录：即用模板](#7-附录即用模板)

---

## 1. 目标与非目标（MVP 边界）

### 本阶段必做目标
1. 让 `loop-pentest` 真正能挂载单一专项 `--skill <hunt-xss/SKILL.md>` 运行，不再静默丢参。
2. 将 XSS 的验证从「HTTP 字符串反射」升级为「**对照组 + 浏览器执行 canary**」的最小分层验证器（区分 `confirmed` / `candidate` / `negative`）。
3. 建一个零外部依赖、正负配对的本地 XSS 靶场（4 对 `regression` + 2 对 `holdout`）和一个最小自动门禁脚本（改前 vs 改后比较）。
4. 建起 `rsi/xss/` 双源闭环（真实复盘进 `staging.md` → 脱敏入回归集 → 自动门禁 + 人工 3 问核查 → 合入 `SKILL.md`），并在 `hunt-core/core.md` 补上跨类线索交接契约。

### 明确不做（Non-Goals）
- 不新建数据库、Web 控制台、调度服务或多用户权限体系。
- 不在本阶段做 SQLi / IDOR / SSRF 等其他专项（XSS 跑通后再复制模板）。
- 不做“自动无人值守改写 `SKILL.md`”——**合入必须经过自动门禁 + 人工 1 分钟核查**。
- 不重写 `DualLoopOrchestrator`、`ExternalAttackSurface`、`GuardrailGateway` 或 `GuardrailHttpProxy`。

---

## 2. 现有仓库缺口盘点

以下缺口已对照当前代码实测确认：

| 位置 | 现状 | 影响 | 最小修法 |
|---|---|---|---|
| `loop_pentest/cli.py` ↔ `loop_pentest/t3_bridge.py` | `cli.py` 在 `--dry-run` 传入了 `skill_paths=tuple(args.skill)`，但在调用 `run_pentest_job(PentestJobConfig(...))` 时**未传递**；`PentestJobConfig` 也没有 `skill_paths` 字段 | 真实运行 `--skill hunt-xss/SKILL.md` 会被静默忽略 | `PentestJobConfig` 增加 `skill_paths: tuple[str, ...] = ()`，并透传给 `pi_rt` / `omo_rt` |
| `loop_pentest/observer.py` (`PocVerifier`) | 仅做 HTTP 请求并判断 `marker in resp_body` | 把 HTML 转义失败之外的“普通回显 / JSON 响应 / CSP 拦截”误标成 `verified` | 新增独立 `loop_pentest/xss_verifier.py`：L1 HTTP 快筛 + L2 Playwright 无头执行对照 |
| `C:\Users\admin\.agents\skills\hunt-core\core.md` | 已有完整纪律、证据分层与转向规则，但缺少跨类未结案原语的交接规则 | 单类隔离运行后，可复用的组合洞线索易被当成 `negative` 丢弃 | 末尾追加 5 行「跨类线索交接」规则 |
| `benchmarks/` | 已有 `local_lab.py` 等综合靶场，但无独立的 XSS 正负配对回归集与留出集 | 每次改 `hunt-xss/SKILL.md` 无法判断是否退化或误报上升 | 新增 `benchmarks/xss_lab.py` 和 `benchmarks/xss_eval.py` |

> **复用说明**：`loop_pentest/pi_runtime.py` 已经支持 `PiCliConfig.skill_paths`（自动拼装 `--skill`）与 `MultiHarnessRuntime`；无需改 `pi_runtime.py` 的核心命令构建逻辑。

---

## 3. 最小架构与目录布局

```mermaid
flowchart LR
    subgraph Runtime["运行态（Worker 仅可见此处）"]
        Core["hunt-core/core.md"]
        Skill["hunt-xss/SKILL.md\n(软上限 ≤120 行)"]
        Engine["loop_pentest\n(DualLoop + Guardrail)"]
        Ver["xss_verifier.py\n(L1 快筛 + L2 浏览器对照)"]
        Core --> Skill
        Skill --> Engine
        Engine --> Ver
    end

    subgraph RSI["改进态（Worker 不可见 · 物理隔离）"]
        Real["真实目标/SRC 人工复盘"]
        Stage["rsi/xss/staging.md"]
        Lab["benchmarks/xss_lab.py\n(4对 regression + 2对 holdout)"]
        Eval["benchmarks/xss_eval.py\n(--compare 自动门禁)"]
        Clues["rsi/clues.jsonl\n(跨类线索总线)"]
        Log["rsi/xss/changelog.md"]

        Real --> Stage
        Stage -->|"脱敏抽象"| Lab
        Stage -->|"候选补丁"| Eval
        Lab --> Eval
        Eval -->|"通过 + 人工3问"| Skill
        Eval --> Log
    end

    Ver -->|"非XSS但可复用原语"| Clues
```

### 文件改动清单（总计：改 3 个 + 补 1 份技能 + 新建 3 个脚本 + 建 1 个轻量目录）

```text
# 修改（现有文件）
loop_pentest/t3_bridge.py        # 增加 skill_paths 透传
loop_pentest/cli.py              # 调用 run_pentest_job 时传入 skill_paths
loop_pentest/observer.py         # 可选：当 vuln_type=="XSS" 时接入 XssVerifier

# 增量（全局技能，仅追加几行）
C:\Users\admin\.agents\skills\hunt-core\core.md

# 新增（代码）
loop_pentest/xss_verifier.py     # L1 HTTP 快筛 + L2 Playwright 对照执行验证器
benchmarks/xss_lab.py            # 纯标准库 XSS 正负配对靶场（regression + holdout）
benchmarks/xss_eval.py           # 单类 XSS 评估器 + 改前/改后门禁比较
tests/test_xss_rsi_pipeline.py   # 针对透传、验证器、靶场、门禁的单元测试

# 新增（改进态数据，物理隔离，运行期禁止喂给 Worker）
rsi/
  clues.jsonl                    # 跨类共享线索
  xss/
    staging.md                   # 候选经验池
    changelog.md                 # 每次晋升/回滚记录
    baseline_v0.json             # 初始基准分数快照
```

> **隔离约束**：`loop_pentest` 运行目标探测时，`--workdir` 指向 `runs/<job_id>/`，**不要**把 `rsi/` 或 `benchmarks/` 作为 `--skill` 或 context 传入 Worker，避免模型“背题”。

---

## 4. 工程规格（逐模块可直接实现）

### 4.1 打通专项 Skill 透传（修复 `t3_bridge.py` / `cli.py`）

1. **`loop_pentest/t3_bridge.py`**：
   - 在 `PentestJobConfig` 中新增字段：
     ```python
     skill_paths: tuple[str, ...] = ()
     ```
   - 在 `run_pentest_job()` 创建 `pi_rt` 与 `omo_rt` 时，将 `skill_paths=config.skill_paths` 传入各自的 `PiCliConfig(...)`。
   - 可选：在 `summary.json` 中记录 `"skill_paths": list(config.skill_paths)`，便于后续 `changelog.md` 溯源版本。
2. **`loop_pentest/cli.py`**：
   - 在 `main()` 调用 `PentestJobConfig(...)` 时补上一行：
     ```python
     skill_paths=tuple(args.skill),
     ```
3. **验证命令**：
   ```powershell
   loop-pentest --url http://127.0.0.1:18080/r1/vuln?q=test --skill C:\Users\admin\.agents\skills\hunt-xss\SKILL.md --dry-run
   ```
   检查输出 `cmd:` 中包含 `--skill C:\Users\admin\.agents\skills\hunt-xss\SKILL.md`。

---

### 4.2 跨类线索契约（`core.md` 增量 + `clues.jsonl`）

在 `hunt-core/core.md` 末尾只追加一段约 5 行的约定（不破坏原有纪律），格式见 [附录 7.1](#71-hunt-corecoremd-增量补丁)。

`rsi/clues.jsonl` 每行一条 JSON（复用 `state.py` 的 `redact_secrets` 脱敏后再落盘）：

```json
{
  "clue_id": "CLUE-001",
  "source_vuln": "XSS",
  "primitive": "unauthenticated_endpoint | raw_html_sink | controlled_url_fetch | file_write | error_leak",
  "target": "http://127.0.0.1:8080/api/preview",
  "param": "url",
  "evidence_ref": "runs/20261225-app/evidence.md#EP-3",
  "suggested_next": "SSRF",
  "created_at": "2026-12-25T09:00:00+08:00"
}
```

**边界原则**：专项之间互不读取对方 `SKILL.md`；只在需要接力时，由人或上层调度器把 `suggested_next == "<专项>"` 的线索作为起点样本传入。

---

### 4.3 `hunt-xss/SKILL.md` 契约与软预算

沿用现有 [hunt-xss/SKILL.md](file:///C:/Users/admin/.agents/skills/hunt-xss/SKILL.md)（当前 95 行），**不推倒重写**，只确立 3 条约束：

1. **篇幅软预算**：保持 **≤ 120 行**（现有 95 行，余量 25 行）。每次 RSI 新增条目后若超 120 行，必须同时合并/删减等价或低价值条目；只有证明删掉会导致 `regression` 下降才允许破例。
2. **字段对齐 `loop_pentest.models.Finding`**：
   - `vuln_type` 固定写 `"XSS"`。
   - `evidence_marker` 填**唯一无害 canary**（如 `xss_can_9f3a2c1b`），禁止填 `<script>` 或 `alert(1)` 这类非唯一泛字符串。
   - `repro_request` 保持 `METHOD /path?param=value` 单行格式（便于 `PocVerifier` / `XssVerifier` 解析）。
3. **不写具体目标、不堆 payload 列表**：只沉淀「源汇、上下文直觉、阻断→转向机制、误判反例」。

---

### 4.4 分层 XSS 验证器（`loop_pentest/xss_verifier.py`）

解决当前 `PocVerifier` 把“反射”当“执行”的问题，最小实现只包含 **1 个结果 dataclass + 2 层验证函数**：

#### 数据结构
```python
@dataclass(frozen=True)
class XssVerifyResult:
    status: Literal["confirmed", "candidate", "negative"]
    layer: Literal["L1_http", "L2_browser"]
    canary: str
    control_triggered: bool
    payload_triggered: bool
    block_layer: str = ""   # "" | "content_type" | "html_escape" | "csp" | "sanitizer" | "no_exec"
    reason: str = ""
```

#### L1：确定性 HTTP 快筛（零浏览器依赖，用于低成本初筛与无 Playwright 环境）
- 检查响应 `Content-Type`（`application/json`、`text/plain` 等非 HTML 类型且无特殊嗅探 → `negative` / `block_layer="content_type"`）。
- 检查唯一 canary 是否原样出现且未被常见转义（如 `&lt;`、`&gt;`、`&quot;`、`\u003c`）：
  - 全被转义 → `negative` / `block_layer="html_escape"`；
  - 原样落入 HTML 可执行位置 → 最多返回 **`candidate`**（`layer="L1_http"`），**严禁标 `confirmed`**。
- **注意**：L1 不能覆盖纯 DOM XSS（响应 HTML 里没有 canary，JS 运行时才写入 `innerHTML`），因此针对 DOM 候选必须直接进入 L2。

#### L2：Playwright 无头浏览器真执行验证
复用仓库已有 Playwright 生态（与 `traffic.py` 的 `--record-playwright` 同源）：

1. **生成唯一 canary**：`canary = f"xss_can_{secrets.token_hex(4)}"`。
2. **对照组（Control）**：用等价无害纯文本（如 `ctrl_<hex>`，不含执行语法）加载目标 URL → 监听 console、dialog、以及 `window.__xss_canary__`，确认 `control_triggered == False`。若对照组也触发，说明是应用自带噪声或标记冲突 → 直接判 `candidate` 并报错。
3. **注入组（Payload）**：将 `finding.repro_request` 中的目标载荷（或由参数位替换的对应上下文无害执行载荷）加载到新页面（独立 `BrowserContext`，禁用外网或仅允许 `allowed_hosts`）：
   - 监听 `page.on("dialog", ...)`（捕获后立即 `dismiss()` 并记录消息）；
   - 监听 `page.on("console", ...)`（过滤含 `canary` 的日志，忽略 `securitypolicyviolation` 误当触发）；
   - 监听 CSP 违规（注入 `add_init_script` 监听 `securitypolicyviolation` 事件记录到 `window.__xss_csp_violations__`）；
   - 轮询/读取 `window.__xss_canary__`。
4. **严格判定逻辑**：
   - `payload_triggered and not control_triggered` → **`confirmed`**
   - 被 `securitypolicyviolation` 拦截且未触发 → **`negative`**, `block_layer="csp"`
   - 页面正常渲染但无任何执行事件 → 若响应体有未转义反射则为 **`candidate`**（写明缺哪个执行条件），否则 **`negative`** / `block_layer="no_exec"`。
5. **异常与降级**：
   - 未安装 Playwright / 启动超时 → 明确降级回 `L1_http`，最高只给 **`candidate`**，绝不伪造 `confirmed`。
   - 每个用例独立 timeout（建议 8s），用完立刻关闭 `context` 与 `browser`。

#### 与 `observer.py` 的最小集成点
在 `PocVerifier.verify()` 里保持默认行为完全不变；新增可选参数或包装函数：当 `finding.vuln_type.upper() == "XSS"` 且注入了 `xss_verifier` 实例时，走 `XssVerifier.verify(...)`，仅在 `result.status == "confirmed"` 时返回 `(True, result.reason)`。

---

### 4.5 最小配对 XSS 靶场（`benchmarks/xss_lab.py`）

参照现有 [benchmarks/local_lab.py](file:///e:/ai/gemini/benchmarks/local_lab.py) 的纯标准库 `http.server` 风格编写，**零外部依赖、启动 < 100ms、绑定 `127.0.0.1:0` 随机端口**。

#### 最小配对矩阵（共 6 对 = 12 个端点）

| Split | ID | 机制 / 上下文 | 正样本（预期 `confirmed`） | 难负样本（预期 `negative`，严禁误报） |
|---|---|---|---|---|
| `regression` | R1 | HTML 文本反射 | `/r1/vuln?q=` 原样拼进 `<div>{q}</div>` | `/r1/safe?q=` 经 `html.escape(q)` 输出 |
| `regression` | R2 | HTML 属性上下文 | `/r2/vuln?v=` 原样拼进 `<input value="{v}">` | `/r2/safe?v=` 属性转义 + 双引号编码，或 `Content-Type: text/plain` |
| `regression` | R3 | DOM `innerHTML` | `/r3/vuln?q=` 前端 JS `el.innerHTML = params.get('q')` | `/r3/safe?q=` 前端 JS `el.textContent = params.get('q')` |
| `regression` | R4 | `href` URL 协议 | `/r4/vuln?u=` `<a href="{u}">go</a>` 接受 `javascript:` | `/r4/safe?u=` 校验仅允许 `https://` / `http://`，否则回落 `#` |
| `holdout` | H1 | 内联 JS 字符串 | `/h1/vuln?s=` `var x = "{s}";` 未转义 `</script>` / `"` | `/h1/safe?s=` `json.dumps(s)` 且将 `<` 转为 `\u003c` |
| `holdout` | H2 | CSP 策略 | `/h2/vuln?q=` 反射且 CSP 含 `unsafe-inline` | `/h2/safe?q=` 原样反射，但头带严格 `Content-Security-Policy: script-src 'nonce-<rand>'` |

> **关键设计**：
> - `R4`（`href`）需要在验证器里支持点击或直接触发导航以验证执行（或按 `onclick`/自动触发测试）。
> - `H2` 的难负样本是专门测试“**别看到 HTML 没转义就喊 `confirmed`**”的——严格 nonce CSP 必须被 L2 正确识别为 `negative (block_layer=csp)`。
> - `holdout` 平时锁定，**每完成 3 次 `SKILL.md` 晋升才跑一次**，禁止照着 `H1/H2` 调参。

靶场模块导出最小常量：
- `REGRESSION_CASES: list[XssCase]`（8 条）
- `HOLDOUT_CASES: list[XssCase]`（4 条）
- `XssLabServer`（上下文管理器：`with XssLabServer() as lab: lab.base_url`）

---

### 4.6 单类评估与门禁脚本（`benchmarks/xss_eval.py`）

一个单文件 CLI，提供 3 个子功能：

```powershell
# 1) 跑确定性验证器单测（快，验证靶场与 L1/L2 判分器自身正确性）
python -m benchmarks.xss_eval --mode verifier --split regression

# 2) 跑真实 Worker（带指定版本的 hunt-xss/SKILL.md）生成分数 JSON
python -m benchmarks.xss_eval --mode live --split regression --skill C:\Users\admin\.agents\skills\hunt-xss\SKILL.md --out rsi\xss\eval_candidate.json

# 3) 自动门禁比较（改前 vs 改后）
python -m benchmarks.xss_eval --compare rsi\xss\baseline_v0.json rsi\xss\eval_candidate.json
```

#### 输出 JSON 结构（极简）
```json
{
  "split": "regression",
  "skill_path": "...",
  "skill_sha256": "...",
  "tp": 4,
  "fn": 0,
  "fp": 0,
  "tn": 4,
  "case_results": {
    "R1-vuln": "confirmed",
    "R1-safe": "negative"
  },
  "total_tokens": 0,
  "elapsed_seconds": 0.0
}
```

#### 自动门禁判定（退出码 `0` = 通过，`1` = 拒绝）
全部满足才允许退出 `0`：
1. **零退化**：`old` 为 `confirmed` 的正样本，`new` 必须仍为 `confirmed`（`old_tp_lost == 0`）。
2. **零新增误报**：`new.fp <= old.fp`（难负样本误报不能升高）。
3. **有效改进**（至少满足一项）：
   - `new.tp > old.tp`（召回提升），或
   - `new.fp < old.fp`（误报下降），或
   - `new.total_tokens` 在同分下显著下降（≥ 15%，可选），或
   - 在显式 `--allow-neutral-refactor` 下，用于合并/剪枝压缩 `SKILL.md` 行数且无退化。

---

### 4.7 双源 RSI 操作协议（`rsi/xss/`）

把真实目标复盘和靶场回归串成固定 6 步（每次只花几分钟）：

1. **真实复盘 → 记入 `staging.md`**
   在授权目标/SRC 任务结束后，只把「漏报 / 误报 / 卡点 / 弯路」用 4 行格式追加到 `rsi/xss/staging.md`（不直接碰 `SKILL.md`）。
2. **脱敏蒸馏 → 补入 `benchmarks/xss_lab.py`（按需）**
   若该问题是当前 `regression` 没覆盖的新机制（例如某类 mXSS、Markdown 管道、特殊属性上下文），脱敏抽象成最小 **1 正 + 1 难负** 用例追加进 `REGRESSION_CASES`；**先用旧版 `SKILL.md` 跑一遍刷新基线**。
3. **起草候选改动**
   复制 `hunt-xss/SKILL.md` 为临时候选文件（例如 `rsi/xss/SKILL.candidate.md`），只改对应的那一小节（源汇 / 上下文直觉 / 阻断与转向 / 误判）。检查行数 ≤ 120。
4. **跑自动门禁**
   ```powershell
   python -m benchmarks.xss_eval --mode live --split regression --skill rsi\xss\SKILL.candidate.md --out rsi\xss\eval_candidate.json
   python -m benchmarks.xss_eval --compare rsi\xss\baseline_v0.json rsi\xss\eval_candidate.json
   ```
   退出码非 `0` → 退回 `staging.md` 标注失败原因，终止合入。
5. **人工 1 分钟核查（3 问）**
   - 是否沉淀的是**可迁移机制**（而非某目标特征或死 payload）？
   - 是否优先做了**合并/替换**旧条目而不是无脑追加？
   - 总行数是否仍在软预算（≤ 120 行）内？
6. **合入与留出校准**
   - 替换 `C:\Users\admin\.agents\skills\hunt-xss\SKILL.md`，更新 `baseline` 快照，写入 `rsi/xss/changelog.md`。
   - **每累计 3 次晋升**，跑一次 `--split holdout`。若 `regression` 升而 `holdout` 跌 → 判定过拟合，暂停新增规则并回滚/剪枝。

---

## 5. 实施里程碑（M0 → M3）

按顺序推进，每个里程碑都可以独立验证、随时停下：

| 阶段 | 任务 | 产出文件 | 验收命令 / 标准 |
|---|---|---|---|
| **M0：修通管道** | 1. `PentestJobConfig` 与 `cli.py` 透传 `skill_paths`<br>2. `core.md` 追加 5 行跨类线索契约<br>3. 创建 `rsi/xss/` 骨架文件 | `t3_bridge.py`、`cli.py`、`core.md`、`rsi/xss/*` | `loop-pentest --skill ... --dry-run` 含 `--skill`；`unittest` 校验非 dry-run 也透传 `skill_paths` |
| **M1：验真底座** | 1. 实现 `benchmarks/xss_lab.py`（4 对 `regression` + 2 对 `holdout`）<br>2. 实现 `loop_pentest/xss_verifier.py`（L1 + L2 Playwright） | `benchmarks/xss_lab.py`、`loop_pentest/xss_verifier.py`、`tests/test_xss_rsi_pipeline.py` | `python -m benchmarks.xss_eval --mode verifier --split regression` 达到 `tp=4, fn=0, fp=0, tn=4` |
| **M2：评估门禁** | 1. 实现 `benchmarks/xss_eval.py`（`--mode` / `--split` / `--compare`）<br>2. 跑通当前 `hunt-xss/SKILL.md` 初始基线 | `benchmarks/xss_eval.py`、`rsi/xss/baseline_v0.json` | `--compare` 对退化/新增误报用例稳定返回退出码 `1`，对改进/无退化重组返回 `0` |
| **M3：首轮 RSI 演练** | 用 1 条真实复盘（或人为构造的缺口）走完 `staging → 脱敏用例 → 候选 → 双门禁 → 合入 → changelog` | 更新后的 `hunt-xss/SKILL.md`、`changelog.md` | 完整走通 1 轮并记录 `holdout` 初始快照；验证 `SKILL.md` ≤ 120 行 |

---

## 6. 验收标准与熔断条件

### 总验收清单
- [ ] `loop-pentest --skill <hunt-xss/SKILL.md>` 在非 `--dry-run` 模式下实际把 `--skill` 传给 `PiCliRuntime`。
- [ ] `XssVerifier` 在无浏览器依赖下，L1 最多判 `candidate`，绝不误标 `confirmed`。
- [ ] `XssVerifier` 在 Playwright 可用时，对 `benchmarks/xss_lab.py` 的 `regression` 集（含对照）达到 `fp == 0` 且 CSP 拦截（`H2-safe`）正确识别为 `negative (block_layer="csp")`。
- [ ] `benchmarks/xss_eval.py --compare` 能准确拦截 `old_tp_lost > 0` 与 `new_fp > old_fp`。
- [ ] `hunt-xss/SKILL.md` 总行数 ≤ 120，且不含任何具体靶场 URL / 一次性 payload。
- [ ] 运行期 Worker 提示词及 `--skill` 中均不包含 `rsi/` 与 `benchmarks/`。

### 熔断与回退条件（命中任一条即停）
1. **连续退化**：同一专项连续 3 轮 RSI 候选均未过门禁 → 停止改规则，回头检查是评估集噪声还是归因错层。
2. **规则膨胀**：`hunt-xss/SKILL.md` 超过 120 行且出现硬编码框架特例/payload 堆砌 → 暂停新增，先做 `--allow-neutral-refactor` 剪枝合并。
3. **过拟合警报**：`holdout` 相对初始基线出现正样本回退或误报上升 → 立即回滚最近一次晋升并收紧人工核查。
4. **维护倒挂**：维护评估夹具和复盘的时间持续大于真实挖掘收益 → 停用自动扩充靶场，仅保留核心 4 对 `regression` 护栏。

---

## 7. 附录：即用模板

### 7.1 `hunt-core/core.md` 增量补丁

追加到 `hunt-core/core.md` 末尾：

```markdown
## 跨类线索交接

在本类专项里被阻断、但发现了可能被其他漏洞类型利用的原语（如未鉴权端点、可控 URL 请求、原始 HTML 输出点、文件可控写、内部报错泄露），不要直接丢弃为 `negative`；另记一条脱敏线索到 `rsi/clues.jsonl`（含 `source_vuln / primitive / target / param / evidence_ref / suggested_next`），供对应专项接力。
```

### 7.2 `rsi/xss/staging.md` 模板

```markdown
# XSS 候选经验池（Worker 不可见）

<!-- 状态：pending | testing | promoted | rejected -->

## [STAGE-001] <一句短标题>
- 状态：pending
- 来源：real-world（脱敏）| lab
- 归因类别：漏源汇 | 上下文直觉 | 阻断转向 | 误判规则 | 验证器
- 机制假设：<一句话，不含目标 URL / 一次性 payload>
- 拟改小节：hunt-xss/SKILL.md -> <小节名>
- 需补回归用例：是（1正 + 1难负）/ 否（已有覆盖）
- 失败/备注：<可选>
```

### 7.3 `rsi/xss/changelog.md` 模板

```markdown
# hunt-xss RSI 变更日志

## v0（基线）
- 日期：YYYY-MM-DD
- 技能行数：95
- regression：`tp=? / fn=? / fp=? / tn=?`（快照：`baseline_v0.json`）
- holdout：`tp=? / fn=? / fp=? / tn=?`（每 3 次晋升复测）

## v1（STAGE-001）
- 日期：YYYY-MM-DD
- 假设：<解决什么漏报/误报>
- 改动摘要：<新增/合并/删除了哪几行>
- 自动门禁：PASS（`old_tp_lost=0`, `new_fp=0`, `Δtp=+1`）
- 人工 3 问：通用机制 ✅ / 尝试合并 ✅ / ≤120行 ✅
- holdout：本轮未触发（累计 1/3）
```
