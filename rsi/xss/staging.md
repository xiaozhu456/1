# XSS 候选经验池（Worker 不可见）

<!-- 状态：pending | testing | promoted | rejected -->

> 仅记录脱敏后的可迁移机制假设；禁止写入目标 URL、Cookie、Token、源码片段或一次性 payload。
> P0 只建立骨架，尚无候选；任何晋升必须经过 `benchmarks.xss_eval --compare` 与人工 3 问。

## 追加模板

```markdown
## [STAGE-001] <一句短标题>
- 状态：pending
- 来源：real-world（脱敏）| lab
- 归因类别：漏源汇 | 上下文直觉 | 阻断转向 | 误判规则 | 验证器
- 机制假设：<一句话，不含目标 URL / 一次性 payload>
- 拟改小节：hunt-xss/SKILL.md -> <小节名>
- 需补回归用例：是（1 正 + 1 难负）/ 否（已有覆盖）
- 失败/备注：<可选>
```

## [STAGE-001] 关键字/脚本标签过滤下退回短随机 console/alert 标记

- 状态：promoted（P2.2 首轮 RSI，2026-12-25）
- 来源：audit L-01 + 脱敏 lab
- 归因类别：阻断转向 + 验证器
- 机制假设：当目标过滤剥离 `<script>`、`window.` 或默认 `window.__xss_canary__` 标记时，仍可能保留事件处理器；验证器与 SKILL 需要改用短随机 `console.log('<rand>')` / `alert('<rand>')` 回退载荷，同时保持唯一随机值与对照组。
- 拟改小节：`hunt-xss/SKILL.md -> 执行证据的最低标准`；`loop_pentest/verifiers/xss_verifier.py` 增加 L2 回退载荷尝试。
- 需补回归用例：是（`R5-vuln` / `R5-safe` 已加入 `benchmarks/xss_lab.py`）。
- 失败/备注：修复前 `rsi/xss/r5_pre_fix.json` 实测 `tp=4 fn=1 fp=0 tn=5`（R5-vuln 未触发）；修复后 `rsi/xss/verifier_regression_v2.json` 实测 `tp=5 fn=0 fp=0 tn=5`，`--compare` 自动门禁通过（`old_tp_lost=0`, `new_fp=0`, `recall=True`）。

