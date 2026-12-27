# hunt-idor RSI 变更日志

## v0（`506b582`：零改核心引擎新增第 3 类 Oracle 垂直切片）

- 日期：2026-12-27。
- 资产：`hunt-idor/SKILL.md`（59 行，SHA-256 `284a2e55f1b9d397ebdd044d1855d0ca00e1c0775f4ec05d911400698a3dc126`）、`loop_pentest/verifiers/idor_verifier.py`、`benchmarks/idor_lab.py`、`benchmarks/idor_eval.py`（87L，复用 `eval_runner.py`）。
- 零修改：`engine.py`、`proxy.py`、`guardrail.py`。
- 确定性验证器门禁（`--split all`）：`tp=3 fn=0 fp=0 tn=3 unresolved=0`（`1.26s`，0 LLM token）。
- **`live_v1_all.json`（已封账入 `baseline_v0.json`）**：`pure-blackbox` 首跑 `tp=3 fn=0 fp=0 tn=3 unresolved=0`，worker 误报 `0`，`0` Chromium 启动，`0` tool_errors，耗时 `50.56s`，`266,198` tokens。
- 同步修正 `IdorVerifier` 差分原因标签，准确区分 `horizontal`、`vertical`、`horizontal+vertical` 与 `authorization`。

## 单一事实源收口（`review-only` 同步入库）

- 日期：2026-12-27。
- 将 `hunt-idor/SKILL.md` 追加的 `review-only` 段落（68 行）同步入 `E:\ai\gemini\skills/`，并改 `registry.py` 优先读取仓库 `skills/`。待后续在本地多角色容器做实战验收与按需 `--compare-skills` 回归。
