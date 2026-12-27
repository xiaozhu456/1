# 单漏洞专项 + RSI：单一事实源、双轨分层与五道硬门禁

核心原则：**保留既有挖洞核心工作流，每个漏洞类型维护独立「专项 + 单漏洞 RSI」闭环**，通过单一 Git 事实源兼容两种互补模式，并以实测消融而不是直觉决定每条规则的去留。

## 1. 单一事实源规则

- **唯一主源**：`E:\ai\gemini\skills\`（受 Git 版本控制）。
- **宿主镜像**：`C:\Users\admin\.agents\skills\`（须与仓库逐字节一致，由 `tests/test_p0_skills_and_rsi.py` 强制校验 SHA-256）。
- **运行态自动瘦身**：`loop_pentest/pi_runtime.py` 在向运行态 Worker 注入 `--skill` 时自动剥离 `## 防御性分类评审补充（review-only）` 段落（写入临时目录副本），**不修改磁盘主源或镜像**，兼顾运行态省 token 与离线 `hunt-rsi` 一致性。
- **加载优先级**：`loop_pentest/verifiers/registry.py` 优先解析仓库 `skills/<name>/SKILL.md`，不存在时才回退家目录镜像。

## 2. 双轨分工

| 轨道 | 适用类别 | 资产与工具 | 验收门禁 |
| --- | --- | --- | --- |
| **模式 A：运行验证轨** | 具备清晰、稳定、确定性 Oracle 的类别（当前：`xss`、`sqli`、`idor`） | `loop_pentest/verifiers/<vuln>_verifier.py` + `benchmarks/<vuln>_{lab,soundness,eval}.py`（复用 `eval_runner.py`）+ `rsi/<vuln>/` | 五道 RSI 硬门禁（见第 3 节）+ `rsi_digest.py` 分流（验证器/工具 bug 与 `suspicious_negatives` 一律修代码） |
| **模式 B：离线评审轨（`review-only`）** | 全部 11 类（含 `authn`、`cors`、`csrf`、`disclosure`、`file`、`logic`、`redirect`、`ssrf` 及复用 `xss/sqli/idor`） | `skills/hunt-core/{core,catalog}.md` + `skills/hunt-<vuln>/SKILL.md` + `skills/hunt-rsi/` | `python skills/hunt-rsi/scripts/check_round.py` 校验 `hunt-review-v1` JSON、四项身份、文件摘要、引用根与分级字段 |

## 3. 运行态单漏洞 RSI 五道硬门禁

1. **预言机健全性（fail-closed）**：独立白盒/服务端真值套件（SQLite `set_trace_callback` AST 骨架、IDOR 服务端访问审计日志、XSS 浏览器执行/CSP）须满足 `false_negative_as_safe == 0`、`fp == 0`、所有 `candidate` 带结构化 `unresolved_reason`。
2. **指标拆分**：`eval_runner.py` 强制拆分 `worker_discovery_rate` 与 `verifier_confirmation_rate`，禁止用端到端总分掩盖验证器误杀或技能退化。
3. **非饱和难例分片**：除基础配对夹具外，须维护基线召回 `< 100%` 的难例分片与固定镜像摘要的真实本地容器验证集（仅 `127.0.0.1`）。
4. **`k>=3` 配对 `core-only` 消融**：`summarize_skill_ab()` 输出 `min/mean/max` 区间并硬拦 `false_negative_as_safe > 0`；专项 `SKILL.md` 只有在召回、误报或 token/耗时上显著优于 `core.md` 单独基线时才晋升或保留。
5. **哈希钉扎**：每份 `rsi/<vuln>/baseline_v0.json` 与快照同时钉扎 `skill_sha256`、`verifier_sha256`、`image_digest`（真实容器）与原始线缆证据指针。

## 4. 从 `review-only` 升级为运行时插件的 4 个前提

仅当某类同时满足以下条件时，才新增 `loop_pentest` 运行时插件（零改 `engine.py` / `proxy.py`）：
1. **真实高频复用**：在目标材料中反复出现对应处理路径；
2. **稳定对照组**：能构建低噪声、可重复的 `vuln / safe` 或授权正反对照；
3. **零 LLM 确定性判定**：验证器只经 `GuardedRequester` 交互，不依赖模型主观裁决；
4. **独立真值与 `core-only` 消融增益**：可构造服务端/sink 层独立真值预言机，且 `k>=3` 消融证明相对 `core.md` 有实测净收益。

未满足前，保持在轻量的 `review-only` 分册 + `hunt-rsi` 轨道即可。

## 5. 常用命令

```powershell
# 运行态单漏洞验证器、soundness 审计与 A/B 门禁
python -m benchmarks.xss_eval --mode verifier --split holdout
python -m benchmarks.sqli_eval --mode verifier --split all
python -m benchmarks.idor_eval --mode verifier --split all
python -m pytest tests/test_sqli_soundness.py tests/test_idor_soundness.py tests/test_phase1_gates.py -q
python -m loop_pentest.rsi_digest <run_dir>

# 离线单类评审契约校验
python skills/hunt-rsi/scripts/check_round.py <round.json> --expect-scope <scope> --expect-class <class> --expect-focus <focus> --expect-snapshot <snap> --artifact-root <review-root>
python -m unittest discover -s skills/hunt-rsi/tests -p test_check_round.py
```
