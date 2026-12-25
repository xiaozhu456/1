# hunt-sqli RSI 变更日志

## v0（P2.4 插件上线占位）

- 日期：2026-12-25。
- 状态：插件 4 件套已上线（`hunt-sqli/SKILL.md` 44 行 ≤120、`loop_pentest/verifiers/sqli_verifier.py`、`benchmarks/sqli_lab.py`、`benchmarks/sqli_eval.py`、`rsi/sqli/`）。
- 技能 SHA-256：`db93a6b0c3124fa287adca19598737924da6934e60d0bb31d4258e4d19daa983`。
- baseline：`rsi/sqli/baseline_v0.json` 保持 `pending_measurement`；尚无真实 live 模型基线或 RSI 晋升。

## 确定性验证器自检（非 RSI 晋升）

- 日期：2026-12-25。
- 命令：`python -m benchmarks.sqli_eval --mode verifier --split regression --out rsi/sqli/verifier_regression_v0.json`。
- 结果：`tp=2 fn=0 fp=0 tn=2 unresolved=0`，耗时约 1.44s，0 LLM token；Q1/Q2 数字/字符串漏洞均为 `confirmed`，安全端点均为 `negative(parameterized)`。
