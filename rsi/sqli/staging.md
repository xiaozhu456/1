# SQLi 候选经验池（Worker 不可见）

<!-- 状态：pending | testing | promoted | rejected -->

> 仅记录脱敏后的可迁移机制假设；禁止写入目标 URL、Cookie、Token、源码片段或一次性 payload。
> 初始骨架（P2.4 第二个插件）；任何晋升必须经过 `benchmarks.sqli_eval --compare` 与人工 3 问。

## 追加模板

```markdown
## [SQLI-STAGE-001] <一句短标题>
- 状态：pending
- 来源：real-world（脱敏）| lab
- 归因类别：漏源汇 | 上下文直觉 | 阻断转向 | 误判规则 | 验证器
- 机制假设：<一句话，不含目标 URL / 一次性 payload>
- 拟改小节：hunt-sqli/SKILL.md -> <小节名>
- 需补回归用例：是（1 正 + 1 难负）/ 否（已有覆盖）
- 失败/备注：<可选>
```
