# P2 实施日志（纯净黑盒 live 基线、首轮 XSS RSI、L0 探针导入与第二个插件）

> 仓库根：`E:\ai\gemini`；每个功能单独提交，同步更新 `vuln_hunt_workflow_handbook.md` 与 `README.md`。

## P2.1 盲测别名、`--mode live` 与纯净黑盒基线入口

- 状态：已完成，随本功能提交。
- `benchmarks/xss_lab.py`：`XssLabServer(..., blind=True)` 为全部 regression / holdout / stored 内部端点生成随机不透明别名 `/x/<8hex>`；请求处理层先做 `alias -> internal endpoint` 映射再路由，支持 GET 与 stored POST；`alias_for()` / `resolve_alias()` / `alias_map()` 供评测器做双向匹配。默认 `blind=False` 保持 P1 行为不变。
- `benchmarks/xss_eval.py`：
  - 实现 `run_live_eval()`：启动 blind 靶场 → 每个 case 生成一条不透明 `TrafficSample`（`case-01..08`，不含 `vuln/safe` 字样）→ 将待评 `SKILL.md` 复制到隔离临时 `job_dir/SKILL.md`（避免 `pure-blackbox` 路径检查误伤 `rsi/` 候选文件）→ 调用真实 `run_pentest_job()`（强制 `allowed_hosts=("127.0.0.1",)`、默认 `run_mode=pure-blackbox`、`tool_mode=guarded-extension`）→ 读取引擎已完成盲审验真的 `findings.json` → 按别名反查 case 打分。
  - 计分口径：正样本必须由 worker 报告且盲审验真为 `confirmed/confirmed_non_dom` 才记 TP（未报告记 `not_reported` FN）；难负样本未报告记 TN；难负样本被 worker 误报但盲审 `negative` 驳回时端到端仍记 TN（同时在 `worker_stats.false_positive_cases` 暴露模型误报）；若盲审错误确认难负样本则记 FP，盲审 `candidate` 记 unresolved。
  - 输出包含 `mode=live`、`run_mode`、`skill_path/skill_sha256/skill_lines/skill_within_budget`、`schedule`、`tp/fn/fp/tn/unresolved`、`worker_stats`、`case_results/case_expectations/case_details`、`total_tokens_incl_cache`、`total_tokens`、`elapsed_seconds` 与完整 `job_summary`（含 `findings/verifier/cost/safety` 账单）。
  - CLI 新增 `--profile`、`--models`、`--run-mode`、`--max-budget-tokens`、`--max-rounds-per-sample`、`--max-seconds-per-sample`、`--dry-run`；`--mode live` 不再返回 `live_mode_pending_p2`，成功完成测量返回 0（配置/路径错误返回 2），支持 `--out` 落盘。
  - `--dry-run` 不启动靶场/不调用模型，输出计划评估的 `case_ids`、技能行数与 SHA-256、schedule，确保无成本预检。
- 验证：新增 `tests/test_xss_live_eval.py` 6 项全部通过（2.13s）：blind 别名隐藏 `vuln/safe` 且 GET/POST 行为一致；dry-run 零调用；fake runtime + fake verifier 的 TP=4/FN=0/FP=0/TN=4；worker 误报被盲审驳回时端到端干净且 `worker_stats.false_positive_cases=4`；盲审假确认计入 FP=4；CLI dry-run 与 `compare_evals` 组合。
- 说明：本次未运行真实外部 LLM（避免无预算确认的模型调用与伪造基线）；`rsi/xss/baseline_v0.json` 在真实 live 基线跑完前仍保持 `pending_measurement`。

## P2.2 首轮 XSS RSI（STAGE-001：受限标记回退）

- 状态：已完成，随本功能提交。
- 发现与脱敏：来自审计 L-01（过滤只允许短标记 / 剥离 `<script>`/`window.` 场景），在 `rsi/xss/staging.md` 记录 `STAGE-001`；新增脱敏配对回归夹具 `R5-vuln`（剥离 `<script>` 与 `window.` 后事件处理器仍可执行）与 `R5-safe`（`html.escape` 阻断回退）。
- 修复前测量：`python -m benchmarks.xss_eval --mode verifier --split regression --out rsi/xss/r5_pre_fix.json` → `tp=4 fn=1 fp=0 tn=5 unresolved=0`，`R5-vuln` 为 `negative(no_exec)`，记录真实漏报。
- 改动：
  - `loop_pentest/verifiers/xss_verifier.py` 新增 `_replace_parameter_with_payload` / `_fallback_payloads`：L2 主载荷未触发且 control 未触发、无 CSP 违规、非存储型时，最多尝试两条短随机 `console.log('<canary>')` 的 HTML 事件处理器回退载荷；仍要求唯一随机值 + 对照组，回退成功在 reason 标注 `via fallback payload` 并写入原始证据。
  - `hunt-xss/SKILL.md`（仓库镜像与全局副本同步）在 `执行证据的最低标准` 的 canary 条目补充：若关键字/长度过滤剥离默认标记或 `<script>`/`window.`，退回短随机 `console.log('<rand>')` / `alert('<rand>')` + 事件处理器载荷；总行数保持 95（≤120），新 SHA-256 `0044e68f...`。
  - `rsi/xss/changelog.md` 记录 v1 晋升；`rsi/xss/baseline_v0.json` 更新当前技能哈希/行数并保持 `pending_measurement`（不冒充 live 模型基线）。
- 自动门禁：`python -m benchmarks.xss_eval --compare rsi/xss/r5_pre_fix.json rsi/xss/verifier_regression_v2.json` 退出码 `0`：`old_tp_lost=0`、`new_fp=0`、`new_tp=5>old_tp=4`（`recall=True`）。修复后实测 `tp=5 fn=0 fp=0 tn=5 unresolved=0`，耗时约 71.5s，0 LLM token。
- 人工 3 问：通用机制 ✅ / 保持可合并结构且未堆死 payload ✅ / 95 行 ≤120 ✅。holdout 本轮未触发（累计晋升 1/3）。
- 说明：本次首轮 RSI 的净收益是确定性验证器 + SKILL 机制的配对回归提升，不是 live LLM 分数；真实黑盒 live 基线仍需在有模型配额时执行。

## P2.3 L0 可选 rscan 探针样本导入

- 状态：已完成，随本功能提交。
- 新增 `loop_pentest/l0_import.py`：`load_rscan_import()` / `load_rscan_samples()` 解析 rscan JSON（含顶层 `findings`）或 JSONL，抽取候选注入点并做：
  - 协议/主机白名单过滤（支持精确主机与 `*.example.com` 通配）；越界或无 URL 记录计入 `skipped`。
  - 载荷剥离：query 目标参数统一替换为无害 `1`（其他参数保留），fragment/hash 载荷替换为 `hello`，防止把扫描器 payload 当 ground-truth 喂给 worker；`response_snippet` 仅保留脱敏上下文摘要 `rscan <kind> <context>`。
  - 按 `(method, url)` 去重并稳定编号 `rscan-001...`。
- `loop_pentest/cli.py` 新增 `--rscan-file`（可重复），`_resolve_inputs()` 将其与 `--url/--samples-file/--flows-file/--har` 并列合入 `samples`，并更新缺输入错误提示。
- 验证：新增 `tests/test_l0_import.py` 3 项通过（0.04s）：JSON 导入剥离/去重/范围过滤/编号；JSONL + 通配主机过滤；CLI 接受 `--rscan-file` 且 `--dry-run` 零模型调用输出 `rscan-001/002`。

## P2.4 第二个插件：SQLi（4 件套复制，未改动引擎/护栏）

- 状态：已完成，随本功能提交。
- 依据手册 6.1/6.3 的 4 件套契约复制第二个漏洞插件；**未修改 `loop_pentest/engine.py`、`loop_pentest/t3_bridge.py`、`loop_pentest/guardrail.py`**。
- 4 件套：
  - 技能：`skills/hunt-sqli/SKILL.md`（与全局 `~/.agents/skills/hunt-sqli/SKILL.md` 同步，44 行 ≤120，SHA-256 `db93a6b0...`）。
  - 验证器：`loop_pentest/verifiers/sqli_verifier.py` 实现 `BaseVulnVerifier` 同签名（`verify(finding, known_routes, *, requester, allowed_hosts)`）；先重复 control 校验稳定性，再按参数原值形态生成数字/字符串布尔 true/false 差分（`AND 1=1` vs `AND 1=2` / `' AND '1'='1` vs `' AND '1'='2`），只有 true 匹配稳定 control 且 true≠false 才判 `confirmed`；相同判 `negative(parameterized)`；true≠false 但不匹配 control 判 `candidate`；`layer=L2_diff`、`canary=sqli_probe_<8hex>`、`X-POC-Actor: hunter`、证据脱敏。
  - 配对基准：`benchmarks/sqli_lab.py` 纯标准库本地服务提供 2 对 regression（Q1 数字拼接 vs 强转、Q2 字符串拼接 vs 参数化）；`benchmarks/sqli_eval.py` 复用共享门禁 `benchmarks/eval_gate.py`（`xss_eval` 也改为复用同一门禁）。
  - RSI 骨架：`rsi/sqli/{staging.md,changelog.md,baseline_v0.json}`（`pending_measurement`）。
  - 注册：`loop_pentest/verifiers/registry.py` 注册 `sqli -> SQLi / SqliVerifier / hunt-sqli/SKILL.md`。
- 验证：`tests/test_sqli_plugin.py` 4 项通过（4.08s）：paired regression 全对、registry/profile 可解析、`run_pentest_job(profile="sqli")` 引擎自动分派 `SqliVerifier` 并写独立证据文件、CLI 退出 0；`python -m benchmarks.sqli_eval --mode verifier --split regression` 实测 `tp=2 fn=0 fp=0 tn=2 unresolved=0`（约 1.44s，0 LLM token）。

## P2.5 纯净黑盒 live 基线（`rsi/xss/baseline_v0.json` 实测）

- 状态：已完成，随本功能提交。
- 命令：`python -m benchmarks.xss_eval --mode live --split regression --models "pi@magpie/auto/deepseek-v4.1-flash:1" --max-budget-tokens 300000 --max-rounds-per-sample 1 --max-seconds-per-sample 60 --out rsi/xss/baseline_v0.json`。
- 条件：盲测别名 10 关（5 对 regression）、`run_mode=pure-blackbox`、`tool_mode=guarded-extension`、`allowed_hosts=("127.0.0.1",)`；worker 仅见 `case-01..10` 与 `/x/<8hex>` 路径；`hunt-xss/SKILL.md` 为 P2.2 v1（95 行，SHA-256 `0044e68f...`）。
- 实测结果：`tp=3 fn=2 fp=0 tn=5 unresolved=0`；`worker_stats`：matched_findings=9、reported_cases=9、reported_vulnerable_cases=5、false_positive_cases=4（4 个 worker 误报均被盲审 `negative` 驳回，端到端无 FP）；耗时 `706.34s`；`total_tokens_incl_cache=729717`（worker uncached_in=54840, out=59325, cache_read=615552）；`tool_errors=0`、`temp_profiles_leaked=0`、`guardrail_blocks=0`。
- 逐例：R1-vuln/R3-vuln/R5-vuln `confirmed`；R2-vuln（属性上下文）与 R4-vuln（href javascript 上下文）在 worker 已报告的情况下因回退载荷仅覆盖 HTML 文本上下文而被保守判 `candidate`；R1-safe/R2-safe/R3-safe/R4-safe/R5-safe 全 `negative`。
- 产出与后续：`rsi/xss/baseline_v0.json` 已替换为实测 JSON（`status=measured`，路径脱敏为 `hunt-xss/SKILL.md`）；`rsi/xss/changelog.md` 记录基线；`rsi/xss/staging.md` 新增 `STAGE-002`（上下文感知回退，pending）留待下一轮 RSI；同步更新 `tests/test_p0_skills_and_rsi.py` 的基线一致性断言（校验 `status=measured`、`mode=live`、`run_mode=pure-blackbox` 及实测数值）；未伪造任何分数。
