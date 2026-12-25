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
