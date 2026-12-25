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

## [STAGE-002] 上下文感知回退载荷（属性逃逸与 javascript: 链接）

- 状态：promoted（P3.1 第二轮 RSI，2026-12-25）
- 来源：real-world/lab 脱敏（P2.5 盲测 10 关 live 基线）
- 归因类别：上下文直觉 + 验证器
- 机制假设：当 worker 报告的原始载荷落在 HTML 属性上下文（R2/R6）或 `href="javascript:..."` URL 属性上下文（R4/R7）且未携带唯一标记时，需要按上下文生成回退载荷（双/单引号属性逃逸 + `autofocus onfocus="console.log('<canary>')"`；`javascript:console.log('<canary>')` 链接），仍要求对照组未触发与唯一随机值。
- 拟改小节：`hunt-xss/SKILL.md -> 执行证据的最低标准`（补充按上下文选择载荷）；`loop_pentest/verifiers/xss_verifier.py` 的 `_fallback_payloads()` 上下文感知选择；`benchmarks/xss_lab.py` 支持 `markerless=True` 并新增 `R6/R7` 配对（每 case 独立盲测别名）。
- 需补回归用例：是（`R6-vuln/R6-safe` 属性、`R7-vuln/R7-safe` javascript 链接，均为 markerless）。
- 失败/备注：修复前 `rsi/xss/stage002_pre_fix.json` 实测 `tp=5 fn=2 fp=0 tn=7`（R6-vuln / R7-vuln 为 candidate）；修复后 `rsi/xss/verifier_regression_v3.json` 实测 `tp=7 fn=0 fp=0 tn=7 unresolved=0`（约 98.9s）；`--compare` 自动门禁通过（`old_tp_lost=0`, `new_fp=0`, `recall=True`）。

## [STAGE-003] 验证器回退与短 canary 覆盖注释闭合 / 实体括号 / 长度截断

- 状态：promoted（Stage A，2026-12-25；unit + verifier 回归/留出验证通过）
- 来源：M4 live 盲测（`rsi/xss/live_v3_regression.json`，2026-12-25）
- 归因类别：验证器（Worker 已 13/13 全数报告，仅 3 题卡在 `candidate`）
- 机制假设：
  1. **注释逃逸（R8-vuln）**：当原载荷以 `-->` 开头时，回退载荷必须保留 `-->` 前缀，否则仍被困在 HTML 注释内；
  2. **实体编码括号（R11-vuln）**：当括号被剥离而原载荷含 `&#40;`/`&#41;` 时，回退载荷需避免引入会被过滤的字面 `()`；
  3. **长度截断（R12-vuln）**：当回显明显被截断（如仅保留前 30 字节）且常规 canary 超长时，需要无引号纯数字短 canary 回退（避免 `c_xxxx` 在无引号 `alert(...)` 下触发 `ReferenceError`）。
- 拟改小节：`loop_pentest/verifiers/xss_verifier.py`（`_select_canary`、`_fallback_payloads`、`_looks_truncated` + 共享浏览器上下文管理器）
- 需补回归用例：否（`R8`、`R11`、`R12` 已在 `benchmarks/xss_lab.py`）
- 失败/备注：Stage A 已合入并通过 `40 passed` 单测、`verifier_regression_v5.json`（`13/13 TP, 0 FP, 170.86s`）及 `verifier_holdout_v5.json`（`2/2 TP, 0 FP, 21.38s`）。另实测定位到真正耗时大头：`safe` 用例占总耗时 76%（~10s/题 vs `vuln` ~2.7s/题），登记为 `STAGE-004`。

## [STAGE-004] 验证器 `safe` 用例早停提速（砍掉 76% 无效轮询）

- 状态：promoted（2026-12-25）
- 来源：Stage A 实测性能剖析（`verifier_regression_v5.json`，2026-12-25）
- 归因类别：验证器性能
- 机制假设：`safe` 用例耗时 ~10s/题，根因是即使主载荷已确认完整 HTML 转义（`html.escape(quote=True)`）仍执行 `fallback` 与长轮询；对已确认转义且无未转义语法字符的响应跳过 `fallback` 并收敛轮询窗口。
- 拟改小节：`loop_pentest/verifiers/xss_verifier.py`（`_is_proven_escaped` / `_verify_l2` / `_run_browser_case`）
- 需补回归用例：否
- 失败/备注：实测 `verifier_regression_v6.json` `180.09s` → **`33.18s`（5.43× 加速）**、`verifier_holdout_v6.json` `22.28s` → **`4.89s`（4.55× 加速）**，精度保持 `13/13 TP, 0 FP` 与 `2/2 TP, 0 FP`。

## [STAGE-005] 验证器补齐 POST/复合请求/裸 Fragment/事件激活/对照噪声/超时降级

- 状态：promoted（2026-12-25；三套本地基准与真实 Chromium 单测通过，待 `192.168.111.20` 复测确认端到端涨幅）
- 来源：50 关真黑盒复盘（`192.168.111.20`，2026-12-25）
- 归因类别：验证器 + 运行时提示词契约
- 机制假设：50 关未 confirmed 的 24 关里，23 关为验证器/契约问题（8 关 POST/存储解析失败、L12 裸 `#fragment`、L24 `onanimationstart`、L33 反引号模板、L14/L21 控制台回显噪声、L45 超时误标 `html_escape`、L48 `innerText` 假 oracle）。
- 拟改小节：`loop_pentest/verifiers/xss_verifier.py`、`loop_pentest/pi_runtime.py`
- 需补回归用例：是（已补 `tests/test_xss_probe.py` 单测与 `tests/test_xss_l2_verifier.py` 真实 Chromium 反射 `POST` / 裸 `#fragment` / `onanimationstart` 集成测试）
- 失败/备注：待补 `mcp_server.py` 专项参数透传与有状态测试自动清理钩子。

