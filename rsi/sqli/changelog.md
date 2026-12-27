# hunt-sqli RSI 变更日志

## v0（P2.4 插件上线占位）

- 日期：2026-12-25。
- 状态：插件 4 件套上线（`hunt-sqli/SKILL.md` 44 行 ≤120、`sqli_verifier.py`、`sqli_lab.py`、`sqli_eval.py`、`rsi/sqli/`），历史 SHA-256：`db93a6b0c3124fa287adca19598737924da6934e60d0bb31d4258e4d19daa983`。
- 确定性验证器自检：`tp=2 fn=0 fp=0 tn=2 unresolved=0`（`rsi/sqli/verifier_regression_v0.json`，0 LLM token）。

## v1（`16a5996` / `21f69a7` → `65a6b7c` / `3fcb5f6`：首个真 `sqlite3` 端到端基线）

- 日期：2026-12-26 至 2026-12-27。
- 关键演进（代码修正，未向 `SKILL.md` 塞补丁）：
  - `21f69a7`：`PluginSpec` 通用化 + `SqliVerifier.verify_structured()` + 修正 `SKILL.md` `read_request` 对象示例 + 修正 `record_confirmed` 大小写 bug。
  - `live_v1_regression.json`（旧正则 mock）：`tp=0 fn=2 fp=0 tn=2`，`158.52s`，`305,254` tokens（暴露假靶场过脆）。
  - `live_v2_regression.json`（升级内存只读真 `sqlite3`）：`tp=1 fn=1 fp=0 tn=2`，`77.51s`，`210,035` tokens（暴露 `SqliVerifier` 变异载荷基线恢复 bug）。
  - **`live_v3_regression.json`（已封账入 `baseline_v0.json`）**：`tp=2 fn=0 fp=0 tn=2 unresolved=0`，`67.46s`，`186,672` tokens，SHA-256 `937e49cf60044342d8ba55c57a98be73152753a2425c15789c2a977bc337c55b`（69 行，追加 `review-only` 前）。
- 扩展真 `sqlite3` 分片（`3fcb5f6`，共 9 对 / 18 端点）：
  - `live_v1_extended.json`（5 对）：`tp=5 fn=0 fp=0 tn=5`，`186.51s`，`534,515` tokens。
  - `live_v1_holdout.json`（2 对，未调优）：`tp=2 fn=0 fp=0 tn=2`，`181.12s`，`147,351` tokens（`tool_errors=1`，促成默认 `round_timeout_seconds=90`）。

## 真实容器验收观察（Juice Shop `127.0.0.1:3000`）

- `v1 → v2`（`4c20f98` 修复 `rsi_digest` 误归类、`state.py` 外链路径过滤与 `guardrail` QPS 退避）：
  - `guardrail_blocks`：`5 → 0`；`elapsed`：`131.99s → 98.02s`；`tokens`：`524,857 → 457,615`；`surface.json`：`33 → 10`（清零外链污染）。
  - 已知验证器短板：`sqli_verifier.py` 暂未覆盖括号闭合与报错差分，复杂 ORM 查询存在漏判（记录为待修代码项，不污染 `SKILL.md`）。

## 单一事实源收口（`review-only` 同步入库）

- 日期：2026-12-27。
- 将 `hunt-sqli/SKILL.md` 追加的 `review-only` 段落（77 行）同步入 `E:\ai\gemini\skills/`，并改 `registry.py` 优先读取仓库 `skills/`。

## v2（Fail-closed 验证器健全性修复 + 固定摘要 Juice Shop `k=3` 消融）

- 日期：2026-12-27。
- 目标镜像：`bkimminich/juice-shop@sha256:adaf6a6ca50f772dff7d2fe56972c659e81a61e0dbbe607c2b39fefd436e6153`（严格 `127.0.0.1:3000`，测后已停止清理）。
- **代码修复（零改动 `SKILL.md` / `engine.py` / `proxy.py`）**：
  - `loop_pentest/verifiers/base.py`：`VerifyResult` 新增可选 `unresolved_reason: str = ""`。
  - `loop_pentest/verifiers/sqli_verifier.py`：新增 `_extract_clean_baseline()`（清理 `%` / `))` 残留，识别无法恢复的前导引号/UNION 载荷并改用合成干净基线）、SQL/5xx 报错检测、`string_like` / `string_paren` / `string_or`（含 `alt_true` 结构一致性校验）探测对，以及 fail-closed 规则（错误/未匹配语法 → `candidate/syntax_error_unmatched_context`；不可恢复基线未确认 → `candidate/mutated_baseline_unrecoverable`；严禁误标 `negative (parameterized)`）。
  - `benchmarks/eval_runner.py`：新增 `verifier_sha256`、`unresolved_reason` 透传与 `split_metrics`（拆分 `worker_discovery_rate` / `verifier_confirmation_rate` / `false_negative_as_safe` / `unresolved_vuln` / `unresolved_safe` / `fp`）。
  - `benchmarks/sqli_soundness.py` + `tests/test_sqli_soundness.py`：基于 `sqlite3.set_trace_callback` 与纯标准库 SQL 词法骨架的独立白盒 AST 变异性预言机。
- **实测结果**：
  - SQLite trace 健全性套件（最终真 SQLite 20 例）：`tp 3/10 → 10/11`（另 1 例 `EXOTIC-ERRONLY-unmatched` 真实 SQLite `incomplete input` 正确 fail-closed 为 `candidate/syntax_error_unmatched_context`）、`false_negative_as_safe 7 → 0`、`ast_mutable_stamped_negative 3 → 0`、`fp 0 → 0`、`missing_unresolved_reason 0 → 0`；2 个不可恢复变异安全对照 → `candidate/mutated_baseline_unrecoverable`。
  - `juiceshop-sqli-v2` 原样零混杂重放：`pre_fix tp=0/2, fn_as_safe=2` → `post_fix tp=2/2, fn_as_safe=0`（完整线缆证据见 `rsi/sqli/juiceshop_wire_before_after.json`）。
  - Juice Shop 4 端点 `k=3` 配对消融（`rsi/sqli/juiceshop_ablation_v1.json`，`pi@magpie/auto/deepseek-v4.1-flash:1`）：
    - `specialized_hunt_sqli`（77L）：`worker_discovery=1.0`，`pre_fix replay tp=0.0 [0–0], fn_as_safe=2.0` → `post_fix live tp=2.0 [2–2], fn_as_safe=0.0, fp=0.0`；均值 `251,512` tot tok（`56,355` uncached+out），`146.9s`。
    - `core_only_no_sqli_skill`（仅 `core.md` 106L）：`worker_discovery=1.0`，`pre_fix replay tp=0.33 [0–1], fn_as_safe=1.67` → `post_fix live tp=2.0 [2–2], fn_as_safe=0.0, fp=0.0`；均值 `207,378` tot tok（`39,058` uncached+out），`108.8s`。
    - 结论：基础 `LIKE`/登录 SQLi 已对 `deepseek-v4.1-flash + core.md` 饱和，当前 `hunt-sqli/SKILL.md` 在这组目标上无召回优势且多消耗 `+44.3%` uncached+out tokens / `+35.0%` 耗时；后续专项增益必须在更难 SQLi 场景（`ORDER BY`/`LIMIT`/盲注/二次注入）上验证。
- `rsi/sqli/baseline_v0.json` 已更新对齐当前工作树 `skill_sha256` 与 `verifier_sha256`。

## v3 实验记录（Phase 3：非饱和 `hard` 4 对难例 `k=3` 三路消融）

- 日期：2026-12-27。
- 数据：`rsi/sqli/hard_ablation_v1.json`（真 `sqlite3` `benchmarks/sqli_hard_lab.py`，`ORDER BY` / `LIMIT` / 静默纯布尔盲注 / 二次注入；`pi@magpie/auto/deepseek-v4.1-flash:1`，`concurrency=2`）。
- 三路对比（`k=3`）：
  - `full_with_review_only`（未裁剪）：`disc=0.75 [0.75–0.75]`、`tp=1.333 [1–2]`、`fn_safe=0.667 [0–1]`、`fp=0`、`uo=89,820 [73,454–116,282]`、`tot=560,670`、`elapsed=134.2s`。
  - `core_only`（仅 `core.md`）：`disc=0.667 [0.5–0.75]`、`tp=1.0 [1–1]`、`fn_safe=1.333 [1–2]`、`fp=0`、`uo=100,744 [86,019–111,080]`、`tot=578,419`、`elapsed=148.1s`。
  - `runtime_trimmed`（Phase 1 运行态自动剥离 `review-only`）：`disc=0.667 [0.5–0.75]`、`tp=1.0 [1–1]`、`fn_safe=1.333 [1–2]`、`fp=0`、`uo=76,205 [66,714–88,926]`（较 `full` **`-15.2%`**，较 `core_only` **`-24.4%`**）、`tot=558,117`、`elapsed=135.2s`。
- 逐类诊断（暴露下一轮**验证器代码**待修项，绝不污染 `SKILL.md`）：
  - `HARD-BLIND-vuln`（吞报错纯布尔盲注）：**9/9 `confirmed`**。
  - `HARD-2ND-vuln`（二次注入）：**9/9 `candidate`**（未误杀为 `negative`）。
  - `HARD-ORD-vuln`（`ORDER BY`）：**8/9 误标 `negative`**、`HARD-LIM-vuln`（`LIMIT`）：**2/9 误标 `negative`** — 根因是两者不在 `WHERE` 布尔探针语法内且目标吞掉 `sqlite3.Error` 返回空 `200`。
  - 后续迭代应优先在 `sqli_verifier.py` 补充 `ORDER BY` 序差 / `LIMIT` 计数差 / 二次注入 `setup_request` 支持，并严守五道门禁。

## v4（`sqli_verifier.py` 补充 `ORDER BY CASE` 与 `LIMIT` 算术差分探针）

- 日期：2026-12-27。
- 改动（零修改 `SKILL.md`）：
  - `loop_pentest/verifiers/sqli_verifier.py`：新增 `order_by_case`（`(CASE WHEN 1=1 THEN <col> END) ASC/DESC` + `2=2` 重复验证，严校同元素多重集异序，白名单零误报）、`limit_expr`（`1+(n-1)` / `1+0` / `0+n` 算术差分，穿透前缀数字强转与空 200 吞错）；在 `_extract_clean_baseline()` 中前置识别 `LIMIT` 算术与 `ORDER BY CASE/DESC` 变异种子。
  - `tests/test_sqli_soundness.py`：新增 `test_order_by_and_limit_soundness_and_mutated_seeds`（3 passed, 11 subtests passed）。
- `hard` 分片 `k=3` 复跑对比（`rsi/sqli/hard_v2_order_limit.json`，`runtime_trimmed`，`pi@magpie/auto/deepseek-v4.1-flash:1`）：
  - `tp`：`1.000 [1–1]` → **`2.333 [2–3]`（`+133.3%`，区间无重叠）**
  - `worker_discovery_rate`：`0.667 [0.50–0.75]` → **`0.917 [0.75–1.00]`**
  - `false_negative_as_safe`：`1.333 [1–2]` → **`0.333 [0–1]`（`-75.0%`）**；`fp = 0`；`tool_errors = 0`
  - `tokens_incl_cache`：`558,117 [535,722–587,358]` → **`477,162 [471,131–489,121]`（`-14.5%`，区间无重叠）**
  - `elapsed_seconds`：`135.2s [114.3–153.1s]` → **`116.6s [108.4–132.7s]`（`-13.8%`）**
  - 逐例：`HARD-ORD-vuln` **`0/3 negative → 3/3 confirmed`**（`HARD-ORD-safe` 3/3 `negative`）；`HARD-BLIND-vuln` **3/3 `confirmed`**；`HARD-LIM-vuln` `1 confirmed / 1 candidate / 1 negative`；`HARD-2ND-vuln` 3/3 `candidate`。
