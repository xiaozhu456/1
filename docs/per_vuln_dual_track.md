# 单漏洞专项 + RSI：单一事实源与双轨分层说明

核心原则：**保留既有挖洞核心工作流，每个漏洞类型维护独立「专项 + 单漏洞 RSI」闭环**，通过单一 Git 事实源兼容两种互补模式，不为强业务语义类别硬写脆弱的合成插件。

## 1. 单一事实源规则

- **唯一主源**：`E:\ai\gemini\skills\`（受 Git 版本控制）。
- **宿主镜像**：`C:\Users\admin\.agents\skills\`（须与仓库逐字节一致，由 `tests/test_p0_skills_and_rsi.py` 强制校验 SHA-256）。
- **加载优先级**：`loop_pentest/verifiers/registry.py` 优先解析仓库 `skills/<name>/SKILL.md`，不存在时才回退家目录镜像，避免分支/worktree 运行时误加载旧副本。
- **纪律**：永远只修改仓库 `skills/`，再同步镜像并跑测试；**禁止**直接在家目录副本上做未入库改动。

## 2. 双轨分工

| 轨道 | 适用类别 | 资产与工具 | 验收门禁 |
| --- | --- | --- | --- |
| **模式 A：运行验证轨** | 具备清晰、稳定、确定性 Oracle 的类别（当前：`xss`、`sqli`、`idor`） | `loop_pentest/verifiers/<vuln>_verifier.py` + `benchmarks/<vuln>_{lab,eval}.py`（复用 `eval_runner.py`）+ `rsi/<vuln>/` | verifier 零 FP/FN/unresolved + `eval_gate.py` / `--compare-skills` + `rsi_digest.py` 分流（代码 bug 修代码，推理缺口进 `staging.md`） |
| **模式 B：离线评审轨（`review-only`）** | 全部 11 类（含 `authn`、`cors`、`csrf`、`disclosure`、`file`、`logic`、`redirect`、`ssrf` 及复用 `xss/sqli/idor`） | `skills/hunt-core/{core,catalog}.md` + `skills/hunt-<vuln>/SKILL.md` + `skills/hunt-rsi/` | `python skills/hunt-rsi/scripts/check_round.py` 校验 `hunt-review-v1` JSON、四项身份、文件摘要、引用根与分级字段 |

## 3. 从 `review-only` 升级为运行时插件的 3 个前提

仅当某类同时满足以下条件时，才新增 `loop_pentest` 运行时插件（零改 `engine.py` / `proxy.py`）：
1. **真实高频复用**：在目标材料中反复出现对应处理路径；
2. **稳定对照组**：能构建低噪声、可重复的 `vuln / safe` 或授权正反对照；
3. **零 LLM 确定性判定**：验证器只经 `GuardedRequester` 交互，不依赖模型主观裁决。

未满足前，保持在轻量的 `review-only` 分册 + `hunt-rsi` 轨道即可。

## 4. 常用命令

```powershell
# 运行态单漏洞验证器与 A/B 门禁
python -m benchmarks.xss_eval --mode verifier --split holdout
python -m benchmarks.sqli_eval --mode verifier --split all
python -m benchmarks.idor_eval --mode verifier --split all
python -m loop_pentest.rsi_digest <run_dir>

# 离线单类评审契约校验
python skills/hunt-rsi/scripts/check_round.py <round.json> --expect-scope <scope> --expect-class <class> --expect-focus <focus> --expect-snapshot <snap> --artifact-root <review-root>
python -m unittest discover -s skills/hunt-rsi/tests -p test_check_round.py
```
