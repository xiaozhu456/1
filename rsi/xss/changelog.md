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
