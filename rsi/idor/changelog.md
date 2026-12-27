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
- 将 `hunt-idor/SKILL.md` 追加的 `review-only` 段落（68 行）同步入 `E:\ai\gemini\skills/`，并改 `registry.py` 优先读取仓库 `skills/`。

## v1（Fail-closed 声音性修复 + VAmPI 真实容器验证）

- 日期：2026-12-27。
- 目标镜像：`erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`（严格 `127.0.0.1:5000`，测后已停止清理）。
- **代码修复**：
  - `loop_pentest/verifiers/idor_verifier.py`：全 `candidate` 出口补齐结构化 `unresolved_reason`；新增 `missing_actor_session` / `expired_session` / `control_error_response` fail-closed 拦截（防止漏传/过期 token 与 5xx 误标 `negative(authz)`）；支持 2xx 写操作与易变字段（`timestamp`/`iat`/`request_id`）去噪比较；新增 `target == own_object_control` 拦截（修复 VAmPI 实测捕获的自身对象误判）。
  - `benchmarks/idor_soundness.py` + `tests/test_idor_soundness.py`：服务端访问审计日志独立真值预言机（12 例）。
- 实测证据：`rsi/idor/vampi_soundness_v1.json` 与 `rsi/idor/baseline_v0.json` 已更新对齐工作树 `skill_sha256`、`verifier_sha256` 与 `image_digest`。
