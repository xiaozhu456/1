# P3 实施日志（持续单类 RSI 与能力补齐）

> 仓库根：`E:\ai\gemini`；每个功能单独提交，同步更新 `vuln_hunt_workflow_handbook.md` 与 `README.md`。

## P3.1 第二轮 XSS RSI：STAGE-002 上下文感知回退

- 状态：已完成，随本功能提交。
- 触发证据：P2.5 纯净黑盒 live 基线实测 `tp=3 fn=2 fp=0 tn=5`，其中 `R2-vuln`（HTML 属性上下文）与 `R4-vuln`（`href="javascript:..."` 上下文）在 worker 已报告但原始载荷不含唯一标记时被保守判 `candidate`；已登记为 `rsi/xss/staging.md` 的 `STAGE-002`。
- 脱敏回归夹具（`benchmarks/xss_lab.py`）：
  - `XssCase` 新增 `markerless: bool = False`，模拟 worker 仅报告原始载荷（`evidence_marker=""`、无 `CANARY_PLACEHOLDER`）。
  - 新增 `R6-vuln/R6-safe`（`" autofocus onfocus=alert(1) x="` 属性上下文）与 `R7-vuln/R7-safe`（`javascript:alert(1)` 链接上下文），regression 扩为 7 对（14 例）。
  - 盲测别名改为按 `case_id` 生成独立不透明路径（`alias_for_case` / `resolve_case_alias`），解决共享端点的不同机制用例在 live 评估中命中去重/覆盖问题。
- 修复前测量：`python -m benchmarks.xss_eval --mode verifier --split regression --out rsi/xss/stage002_pre_fix.json` → `tp=5 fn=2 fp=0 tn=7 unresolved=0`（112.7s），`R6-vuln` / `R7-vuln` 均为 `candidate("raw payload reflection present but no browser execution observed")`，`R6-safe=negative(html_escape)`，`R7-safe=negative(no_exec)`。
- 改动：
  - `loop_pentest/verifiers/xss_verifier.py`：`_fallback_payloads(canary, original_payload)` 按原始载荷形态选择上下文回退：
    - `javascript:` → `javascript:console.log('<canary>')`；
    - 以双/单引号开头或非 `<` 开头且含事件属性 → `autofocus onfocus="console.log('<canary>')"` 双/单引号逃逸（优先原引号风格）；
    - 其余 HTML 文本/标签 → `<img src=x onerror=console.log('<canary>')>` / `<svg onload=console.log('<canary>')>`。
    - 仍仅在非存储型、`control` 未触发、无 CSP 违规时尝试；回退成功仍记唯一 canary 与原始证据。
  - `benchmarks/xss_eval.py`：live 评估按 alias 精确映射 `case_id`（`resolve_case_alias`），避免同端点 case 互相吞命中。
  - `hunt-xss/SKILL.md`（仓库镜像与宿主 `~/.agents/skills/hunt-xss/SKILL.md` 同步）：`执行证据的最低标准` canary 条目补充“按上下文选择载荷（HTML 文本事件处理器 / 属性引号逃逸 / `javascript:` 链接）”；总行数保持 95（≤120），新 SHA-256 `6be949e91d889857ec45ecc2c50f1e177d72f7e12ff5358de1cfb7e113282053`。
  - 测试：更新 `tests/test_xss_eval.py`（7 对指标 + R6/R7 断言）、`tests/test_xss_live_eval.py`（14 例/7 对计数）、`tests/test_p0_skills_and_rsi.py`（`baseline_v0.json` 为 P2.5 在 v1 技能上的历史实测基线，校验合法哈希/行数而非强绑当前技能哈希）。
- 自动门禁：`python -m benchmarks.xss_eval --compare rsi/xss/stage002_pre_fix.json rsi/xss/verifier_regression_v3.json` 退出码 `0`：`old_tp_lost=0`、`new_fp=0`、`new_tp=7>old_tp=5`（`recall=True`）。修复后实测 `tp=7 fn=0 fp=0 tn=7 unresolved=0`，耗时约 98.9s，0 LLM token。
- 人工 3 问：通用上下文机制 ✅ / 未堆死目标 payload ✅ / 95 行 ≤120 ✅。holdout 累计晋升 2/3（每 3 次晋升触发）。
- 说明：本轮净收益为确定性验证器 + SKILL 机制的配对回归提升；`rsi/xss/baseline_v0.json` 保持 P2.5 在 v1 技能上的真实 live 历史基线，下一次 live 复测可对比本基线。
