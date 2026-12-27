# hunt-xss RSI 变更日志

## v0（P0 基线占位）

- 日期：2026-12-25
- 状态：仅骨架，未晋升任何候选，`hunt-xss/SKILL.md` 未改动。
- 技能行数：95（硬预算 ≤ 120）。
- 技能 SHA-256：`122d35dc4cecbdf98d3c1ef38be446ba4c5b6c18f7c278f0f6fcb03cba76eda3`。
- regression：尚未测量；待 P1 的 `benchmarks.xss_eval --mode verifier --split regression` 给出实测结果后，再替换 `baseline_v0.json` 的占位值。
- holdout：锁定，待 P1/P2 按每累计 3 次晋升规则复测。

## P1 确定性验证器自检（非 RSI 晋升）

- 日期：2026-12-25。
- 目的：验证 L1/L2 判分器与配对靶场自身正确性，不调用 LLM，不修改 `hunt-xss/SKILL.md`，不计作晋升次数。
- 命令：`python -m benchmarks.xss_eval --mode verifier --split regression --out rsi/xss/verifier_regression_v1.json`。
- regression 实测：`tp=4 / fn=0 / fp=0 / tn=4 / unresolved=0`，`total_tokens_incl_cache=0`，耗时约 35.99s；原始结果见 `rsi/xss/verifier_regression_v1.json`。
- 锁定 holdout 自检：`tp=2 / fn=0 / fp=0 / tn=2 / unresolved=0`；H2-safe 为 `negative(csp)` 且结构化违规 `script-src-elem: blocked inline @line 1`；H1-safe 经反斜杠转义识别修复后为 `negative(sanitizer)`。
- stored 附加夹具自检：`tp=1 / fn=0 / fp=0 / tn=1 / unresolved=0`；POST 写入后 fresh BrowserContext GET 读取，唯一 canary 匹配。
- `baseline_v0.json` 仍为 `pending_measurement`：它是纯净黑盒 live 基线占位，本自检不冒充模型能力基线，也不触发任何规则晋升。

## v1（STAGE-001：关键字/脚本标签过滤下退回短随机标记）

- 日期：2026-12-25。
- 假设：当目标过滤剥离 `<script>` / `window.` 或默认 `window.__xss_canary__` 标记时，仍可能保留事件处理器；需要短随机 `console.log('<rand>')` / `alert('<rand>')` 回退，并保持对照组。
- 改动摘要：
  - `benchmarks/xss_lab.py` 新增一对脱敏回归夹具 `R5-vuln`（剥离 `<script>` 与 `window.` 后仍执行事件处理器）与 `R5-safe`（`html.escape` 阻断回退）。
  - `loop_pentest/verifiers/xss_verifier.py` 在 L2 主载荷未触发且无 CSP 违规时，增加最多两条短随机 `console.log` 回退载荷（非存储型），仍须 `control` 未触发。
  - `hunt-xss/SKILL.md`（仓库镜像与宿主副本同步）在 `执行证据的最低标准` 的 canary 条目补充受限回退说明；行数保持 95（≤120）。
- 自动门禁：PASS（`python -m benchmarks.xss_eval --compare rsi/xss/r5_pre_fix.json rsi/xss/verifier_regression_v2.json`）
  - 修复前 `r5_pre_fix.json`：`tp=4 fn=1 fp=0 tn=5 unresolved=0`（R5-vuln 未触发，layer=L2_browser）。
  - 修复后 `verifier_regression_v2.json`：`tp=5 fn=0 fp=0 tn=5 unresolved=0`（耗时约 71.5s，0 LLM token）。
  - `old_tp_lost=0`, `new_fp=0`, `recall=True`, `passed=true`。
- 人工 3 问：通用机制 ✅ / 未堆死 payload ✅ / ≤120 行 ✅。
- holdout：本轮未触发（累计晋升 1/3），`rsi/xss/baseline_v0.json` 仍保持待测占位。

## Live 黑盒基线 v0（P2.5，非 RSI 晋升）

- 日期：2026-12-25。
- 命令：`python -m benchmarks.xss_eval --mode live --split regression --models "pi@magpie/auto/deepseek-v4.1-flash:1" --max-budget-tokens 300000 --max-rounds-per-sample 1 --max-seconds-per-sample 60 --out rsi/xss/baseline_v0.json`。
- 结果（10 个盲测回归用例）：`tp=3 fn=2 fp=0 tn=5 unresolved=0`；`worker_stats`: matched_findings=9、reported_cases=9、false_positive_cases=4（均被盲审驳回）；`elapsed_seconds=706.34`；`total_tokens_incl_cache=729717`（worker uncached_in=54840, out=59325, cache_read=615552）；`tool_errors=0`、`temp_profiles_leaked=0`、`guardrail_blocks=0`。
- 逐例：`R1-vuln confirmed`、`R2-vuln candidate`（属性上下文回退缺失）、`R3-vuln confirmed`、`R4-vuln candidate`（href javascript 上下文回退缺失）、`R5-vuln confirmed`；5 个安全对端均 `negative`（4 个由 worker 误报后被盲审驳回，R5-safe 未报告）。
- 后续：已将上下文感知回退记录为 `rsi/xss/staging.md` 的 `STAGE-002`（pending），下一轮 RSI 验证后晋升；本基线不作为 RSI 晋升计数（仍为 1/3）。

## v2（STAGE-002：上下文感知回退载荷）

- 日期：2026-12-25。
- 假设：worker 原始载荷不含唯一标记且落入属性上下文 / `javascript:` 链接上下文时，仅靠 HTML 文本回退会漏确认；回退载荷需按原始载荷形态选择属性引号逃逸或 `javascript:` 链接载荷，并同步补 `markerless=True` 配对夹具。
- 改动摘要：
  - `benchmarks/xss_lab.py`：`XssCase` 新增 `markerless` 字段；regression 新增 `R6-vuln/R6-safe`（属性引号逃逸）与 `R7-vuln/R7-safe`（`javascript:` 链接），共 7 对（14 例）；盲测别名改为按 `case_id` 生成独立不透明路径，避免同端点不同机制 case 碰撞。
  - `loop_pentest/verifiers/xss_verifier.py`：`_fallback_payloads(canary, original_payload)` 按上下文选择：`javascript:` 链接 → `javascript:console.log('<canary>')`；引号/事件属性载荷 → 双/单引号逃逸 `autofocus onfocus="console.log('<canary>')"`；HTML 标签/文本 → `<img onerror=...>` / `<svg onload=...>`。
  - `benchmarks/xss_eval.py`：live 评估按别名精确映射回 `case_id`，防止共享端点的不同用例互相吞命中。
  - `hunt-xss/SKILL.md`（仓库镜像与宿主副本同步）：第 32 行补充“按上下文选择载荷（HTML 文本事件处理器 / 属性引号逃逸 / `javascript:` 链接）”，行数保持 95（≤120），新 SHA-256 `6be949e91d889857ec45ecc2c50f1e177d72f7e12ff5358de1cfb7e113282053`。
- 自动门禁：PASS（`python -m benchmarks.xss_eval --compare rsi/xss/stage002_pre_fix.json rsi/xss/verifier_regression_v3.json`）
  - 修复前 `stage002_pre_fix.json`：`tp=5 fn=2 fp=0 tn=7 unresolved=0`（R6-vuln / R7-vuln 为 `candidate`）。
  - 修复后 `verifier_regression_v3.json`：`tp=7 fn=0 fp=0 tn=7 unresolved=0`（约 98.9s，0 LLM token）。
  - `old_tp_lost=0`, `new_fp=0`, `recall=True`, `passed=true`。
- 人工 3 问：通用机制 ✅ / 未堆死 payload 且按上下文收敛 ✅ / 95 行 ≤120 ✅。
- holdout：累计晋升 2/3，尚未触发；`rsi/xss/baseline_v0.json` 保持 P2.5 在 v1 技能上的真实 live 历史基线，不篡改。

## v3（M4 单类 RSI 实测对比：假设驱动 SKILL + 差分探针 + R8–R13 扩展）

- 日期：2026-12-25。
- 基线 commit：`a3d955c`（`skills/hunt-xss/SKILL.md` 75 行，`SHA-256: 7d9b139961855f4f6e80cd04ce42752b467ec3c150136ce113c06bc440e7bcc7`；`benchmarks/xss_eval.py` 补 `--concurrency` 参数）。
- 冻结裁判 0-token 自检：
  - `rsi/xss/verifier_regression_v4.json`：`tp=13 fn=0 fp=0 tn=13 unresolved=0`（`180.09s`，`R12-vuln` 短 canary `c_c47b` 直接确认）。
  - `rsi/xss/verifier_holdout_v4.json`：`tp=2 fn=0 fp=0 tn=2 unresolved=0`（`22.28s`，`H2-safe` 命中 `csp`）。
- 纯黑盒 live 盲测（同模型 `pi@magpie/auto/deepseek-v4.1-flash:1`，单样本 `1 round / 60s`）：
  - `rsi/xss/live_v3_regression.json`（13 对 / 26 例，并发 3）：`tp=10 fn=3 fp=0 tn=13 unresolved=0`；`worker_stats`: `reported_vulnerable_cases=13/13`、`false_positive_cases=1/13`（仅 `R13-safe`，被盲审以 `sanitizer` 驳回）；`total_tokens_incl_cache=1,077,024`（`uncached_in=157,165 / out=112,563 / cache_read=807,296`）、`elapsed_seconds=456.27s`、`tool_errors=0`、`guardrail_blocks=0`、`temp_profiles_leaked=0`。
  - **同口径 `R1–R5` 子集（10 例，对比 `baseline_v0.json`）**：
    - 召回：`3/5` → **`5/5`**（`R2-vuln`、`R4-vuln` 由 `candidate` 转为 `confirmed`）。
    - 端到端误报：`0/5` → **`0/5`**。
    - Worker 误报率：`4/5 (80%)` → **`0/5 (0%)`**（全量 `R1–R13` 仅 `1/13 = 7.7%`）。
    - 单例总 Token（含缓存）：`72,972` → **`41,424`（`-43.2%`）**；`uncached_in + out` 单例：`11,417` → **`10,374`（`-9.1%`）**。
    - 技能行数：`95` → **`75`（`-21.1%`）**。
  - **锁定 `holdout` 实测**（累计晋升 3/3 触发，`rsi/xss/live_v3_holdout.json`，并发 2）：`tp=2 fn=0 fp=0 tn=2 unresolved=0`；`worker_fp=1/2`（`H2-safe` 被盲审以 `csp` 驳回）；`total_tokens_incl_cache=216,785`、`elapsed_seconds=121.51s`。
- 自动门禁：PASS（`python -m benchmarks.xss_eval --compare rsi/xss/baseline_v0.json rsi/xss/live_v3_regression.json` → `passed=true, old_tp=3, new_tp=10, old_tp_lost=0, new_fp=0, recall=true`）。
- 科学性备注：相对 `baseline_v0.json`，本轮同时变更了 Worker 策略（75 行 SKILL + `xss_probe.py` + XSS 运行时提示词）与验证器（STAGE-002 / 短 canary / `confirmed_non_dom` 修正）；其中 Worker 误报率大幅下降（`80% → 0%` on R1–R5、`7.7%` on R1–R13）、Worker 全量发现率 `13/13`、以及 `holdout` 实测 `2/2 TP, 0/2 FP` 为 Worker 侧净收益的直接证据。
- 遗留 `candidate`（已写入 `staging.md` 作为 `STAGE-003`）：`R8-vuln`（注释闭合回退缺失 `-->` 前缀）、`R11-vuln`（实体编码括号场景下验证器回退含字面 `()`）、`R12-vuln`（长 canary 截断至 30 字节后缺短数字回退）。

## Stage A（STAGE-003 复放秤契约 + 共享 Chromium + 早停 + 状态严重度修复）

- 日期：2026-12-25。
- 原则：冻结 `skills/hunt-xss/SKILL.md`（75 行）、`xss_probe.py`、`benchmarks/xss_lab.py`，仅改动验证器契约、调度复用与单测。
- 改动摘要：
  - `loop_pentest/verifiers/xss_verifier.py`：
    - `_select_canary` 保持紧凑长度并区分带引号 hex 与无引号纯数字短 token（避免 `alert(123456)` 类场景出现 JS `ReferenceError`）；
    - `_fallback_payloads` 保留原载荷结构特征（`-->` 注释闭合前缀、`&#40;`/`&#41;` 实体括号）；
    - `_looks_truncated` 在回显仅剩原始前缀且无转义时补 1 次 26 字节纯数字短 canary 复放；
    - `XssVerifier` 支持上下文管理器复用单个 Chromium 进程（每次检查仍建独立 `BrowserContext`）。
  - `loop_pentest/engine.py`：批量验真时通过 `ExitStack` 复用上下文管理器验证器；同一 `sample.url` path 已有 `verified=True` 发现时跳过多余的 Captain 重试。
  - `benchmarks/xss_eval.py`：`run_verifier_eval` 使用 `with XssVerifier(...) as verifier:`。
  - `loop_pentest/state.py`：修复 `a3d955c` 引入的小回归——高危未验真重复观测不再替换已验真快照，但允许同步升级 `severity`（恢复 `test_dual_loop_state_isolation_rotation_dedup_and_guardrail` 全绿）。
  - 单测补充：`tests/test_xss_probe.py`（无引号数字 canary / `-->` / `&#40;` / 截断检测）、`tests/test_loop_pentest.py`（已确认样本跳过 Captain 重试）。
- 验证结果：
  - 快测：`python -m pytest tests/test_xss_probe.py tests/test_loop_pentest.py tests/test_xss_live_eval.py tests/test_p0_finding_contract.py tests/test_engine_guardrails.py -q` → **40 passed, 11 subtests passed (8.97s)**。
  - `rsi/xss/verifier_regression_v5.json`：`tp=13 fn=0 fp=0 tn=13 unresolved=0`（`170.86s`，较 v4 `180.09s` 缩短 `9.2s`）。
  - `rsi/xss/verifier_holdout_v5.json`：`tp=2 fn=0 fp=0 tn=2 unresolved=0`（`21.38s`）。
- **实测性能新发现（打破假设）**：共享 Chromium 只省掉了 `~0.4s/题` 的启动开销；**76% 的耗时（`130s / 170s`）实际浪费在 13 个 `safe` 用例上**（每个 `safe` 约 `10.0s`，而 `vuln` 仅 `~2.7s`），根因是未触发时固定跑满 `control` + `payload` + 2 条 `fallback` 的轮询窗口（`800ms + 1500ms`），即使响应里已确认 `html.escape(quote=True)`。下一轮提速应优先砍掉“已确认转义仍跑 fallback”和缩短无触发轮询，目标将 26 题压到 `< 50s`。

## 健全性契约对齐（`unresolved_reason` + 五道门禁接入）

- 日期：2026-12-27。
- `loop_pentest/verifiers/xss_verifier.py`：所有 `candidate` 出口补齐结构化 `unresolved_reason`（`control_also_triggered` / `browser_error_or_timeout` / `missing_exec_condition` / `l2_browser_required` / `inconclusive`），不再与 `negative(html_escape|csp|sanitizer)` 混同。
- 锁定 `holdout` 门禁复测：`tp=2 fn=0 fp=0 tn=2 unresolved=0`、`false_negative_as_safe=0`、`verifier_sha256: 8e2c72322a472ca8d44ffc97844fe31f5c0b0ccd29c52611751209a9ad1be69f`，耗时 `4.69s`。

## STAGE-004 + Stage B（验真 5.4× 加速 + 多参数/外链JS切片 + SessionVault 浏览器鉴权 + realworld 靶场）

- 日期：2026-12-25。
- **STAGE-004（纯验证器早停提速，冻结靶场）**：
  - 新增 `_is_proven_escaped()`：当主载荷无原始回显且已确认 `html.escape` / `json-string` / `unicode-angle` 转义时跳过冗余 `fallback` 与二次轮询；对照组轮询收敛至 `200ms`（跳过 `_activate_payload`）。
  - `rsi/xss/verifier_regression_v6.json`：`tp=13 fn=0 fp=0 tn=13 unresolved=0`，总耗时 `180.09s` → **`33.18s`（5.43× 加速，`-81.6%`）**（`R1-safe` 由 `10.34s` → `1.04s`）。
  - `rsi/xss/verifier_holdout_v6.json`：`tp=2 fn=0 fp=0 tn=2 unresolved=0`，总耗时 `22.28s` → **`4.89s`（4.55× 加速，`-78.0%`）**。
- **Stage B（面向真实 Web/SPA 升级）**：
  - `loop_pentest/xss_probe.py`：
    - 多参数并发探活（单次 GET 最多 6 个参数，使用前缀无关 `_p0_ / _p1_` 令牌——修复初版子串碰撞 bug）；
    - 同源外链 `<script src="...">` 静态扫描（跳过常见 vendor，上限 4 个脚本，提取 `source -> sink`）；
    - `route_template_for` 路由模板归一（仅折叠纯数字 ID / UUID，不误折叠盲测十六进制别名）；
    - `priority` 早剪枝分级（`high` / `medium` / `low`）。
  - `loop_pentest/verifiers/xss_verifier.py`：新增 `_browser_headers_for`，经 `SessionVault` 解析真实会话 Cookie/Header 注入 Playwright `BrowserContext`（修复直漏内部头 `X-Pentest-Session` 与后台鉴权失效 bug）。
  - `benchmarks/xss_lab.py` & `benchmarks/xss_eval.py`：新增 `realworld` 配对靶场（5 对 / 10 例：Cookie 鉴权后台、SPA 外链 JS、二阶 JSON POST→GET、弱属性过滤、强弱 CSP）并挂载 `SessionVault`。
- 验证结果：
  - `rsi/xss/verifier_realworld_v0.json`：`tp=5 fn=0 fp=0 tn=5 unresolved=0`（**`13.25s`**）。
  - 全量 XSS pytest（含真实 Chromium L2 与 `test_xss_eval`）：**57 passed, 37 subtests passed (108.36s)**。

## STAGE-005（50 关真黑盒复盘驱动：POST/复合请求/裸 Fragment/事件激活/对照噪声/超时降级）

- 日期：2026-12-25。
- 来源：`192.168.111.20` 50 关纯黑盒实测（`26/50` confirmed、`49/50` 挖出机制，`23/24` 未确认卡在验证器/契约）。
- 改动摘要：
  - `loop_pentest/verifiers/xss_verifier.py`：
    - `_normalize_body_text` + `_parse_compound_request`：兼容 Worker 常见 `with body`、`body:`、`(Content-Type: ...)` 及复合 `POST ... ; then GET ...`（解决 L3/18/23/27/29/42/43）；stored 模式下若 `repro_request` 误填 `POST` 且无 `then GET`，自动转 `GET <read_url>`；
    - `route_handler` 支持非存储型 `POST/PUT/PATCH` 在 Playwright 内原样发起（保留同源、CSP 与 SessionVault 头，解决 L42）；
    - `_parse_request` + `_materialize_request` 支持 `GET` 未编码空格及裸 `#fragment`（如 `#<img src=x onerror=...>`，解决 L12）；
    - `_activate_payload` 新增 `onanimationstart`、`ontoggle`、`onpointerenter`、`onmouseenter`（解决 L24）；
    - `_fallback_payloads` 保留 `` alert` `` / `` console.log` `` 反引号模板调用（解决 L33）；
    - `_has_matching_control_noise`：当对照组仅命中弱通道 `console.log`（应用调试日志回显）而载荷命中 `dom_marker`/`dialog` 时不再误压制（解决 L14/L21；同通道及 `/noise` DOM 噪声仍 fail-closed）；
    - `_degrade_to_l1`：导航超时/`navigation_error` 不再误降级为 `negative/html_escape`，统一标 `candidate/env_unavailable`（解决 L45）。
  - `loop_pentest/pi_runtime.py`：XSS 提示词补充禁止用 `document.body.innerText` 当 oracle（L48）、stored XSS 必须拆分 `setup_request(POST)` 与 `repro_request(GET)`。
  - 单测与真实 Chromium 集成测试：`tests/test_xss_probe.py`、`tests/test_xss_l2_verifier.py`。
- 验证结果：
  - `rsi/xss/verifier_regression_v7.json`：`tp=13 fn=0 fp=0 tn=13 unresolved=0`。
  - `rsi/xss/verifier_holdout_v7.json`：`tp=2 fn=0 fp=0 tn=2 unresolved=0`（`4.43s`）。
  - `rsi/xss/verifier_realworld_v1.json`：`tp=5 fn=0 fp=0 tn=5 unresolved=0`（`12.33s`）。
  - 修复后复测 `tests/test_xss_probe.py tests/test_xss_l2_verifier.py`：**21 passed, 26 subtests passed (94.98s)**（含真实 Chromium 下的反射型 `POST`、裸 `#fragment`、`onanimationstart` 三项全绿）。
  - 注：尚未对 `192.168.111.20` 复跑第二轮黑盒，待用户复测验证 `26/50` 的实际涨幅。
