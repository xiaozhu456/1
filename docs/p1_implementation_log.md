# P1 实施日志（确定性验真、引擎护栏、配对基准）

> 仓库根：`E:\ai\gemini`；每个功能单独提交，同步更新 `vuln_hunt_workflow_handbook.md` 与 `README.md`。

## P1.1 验证器契约、富响应护栏与 XSS L1 HTTP 快筛

- 状态：已完成，随本功能提交。
- 新增 `loop_pentest/verifiers/base.py`：冻结的 `VerifyResult`（status/layer/canary/control_triggered/payload_triggered/block_layer/reason/raw_evidence/csp_violations/created_resources）与 `BaseVulnVerifier` Protocol，签名与手册 5.3 一致。
- `verifiers/registry.py`：`xss` 条目注册 `verifier_factory=XssVerifier`；新增 `resolve_verifier_spec(vuln_type)`，供后续引擎按漏洞类型分派。
- `guardrail.py` / `transport.py`：`ObservedExchange` 新增 `response_headers`（默认空，向后兼容）；`GuardrailGateway.send_detailed()` 与 `ScopedGuardrailGateway.send_detailed()` 返回完整交换元数据；`UrllibTransport` 新增 `send_detailed()` 保留 HTTP 响应头，原 `send()`/`__call__` 仍返回 `(status, body)`；真实/伪造 transport 均兼容 2 元组与 3 元组。原 QPS、主机白名单、会话注入、审计逻辑不变。
- 新增 `verifiers/xss_verifier.py`（L1）：每次调用生成全新 `xss_can_<8hex>` 与独立 `ctrl_<8hex>`；先 control 后 payload；请求附 `X-POC-Actor: hunter`（会话头仍由网关隔离）；参数定位覆盖 query/fragment/JSON/form，未找到参数时 control 也携带自身 token 以触发噪声降级；存储型强制先 `setup_request` 写入再读取，缺写请求直接 candidate。
- L1 判定：非可执行 `Content-Type` → `negative(content_type)`；原样反射/无反射（可能 DOM）→ 最高 `candidate`，`payload_triggered` 永远 False；HTML/JSON 转义 → `negative(html_escape)`；仅 canary 出现但载荷语法被改写 → `negative(sanitizer)`；证据统一 `redact_secrets`。
- 验证：`tests/test_xss_l1_verifier.py` 8 项通过（原始反射仅 candidate、新随机 canary、转义、非 HTML MIME、DOM 待 L2、存储写读链与 control-first、缺 setup 拒绝、越界主机拒绝、`send_detailed` 兼容）；既有 `test_loop_pentest.py` 6、`test_m1_m4_hardening.py` 5、`test_p0_*.py` 15 项通过。

## P1.2 XSS L2 Playwright 真执行与配对靶场夹具

- 状态：已完成，随本功能提交。
- `verifiers/xss_verifier.py`：启用真实 Chromium（Playwright 1.64.1 / Chromium 156）L2。每次 `verify()` 生成全新 `xss_can_<8hex>` 与 `ctrl_<8hex>`；control 与 payload 各用独立 `BrowserContext`，先 control 后 payload；launch 环境剥离 `HTTP(S)_PROXY/ALL_PROXY/NO_PROXY/NODE_USE_ENV_PROXY`，避免环境代理绕过范围；`context.route("**/*")` 仅放行 `allowed_hosts` 的 http(s)，其余 `abort("blockedbyclient")` 并记录；注入 `X-POC-Actor: hunter`；禁用扩展、service worker、下载。
- 执行观测：`window.__xss_canary__`、dialog 消息、`console.log/info/debug`（忽略 error 类型避免把 CSP 报错文本误判为执行）必须包含本轮唯一 token；`load` 后短轮询，再按需点击 `javascript:` 链接 / 触发带 token 的 `onfocus`、`onclick`、`onmouseover`；`finally` 关闭 context/browser。
- 判定：control 触发即 `candidate`（即使 payload 也触发）；payload 触发且 control 未触发 → `confirmed`；dialog 且 DOM canary 为空或 PDF/非标准上下文 → `confirmed_non_dom`（`classify_xss_execution()` 可单测）；未执行且有结构化 `securitypolicyviolation` → `negative(csp)`；其余按 Content-Type/转义/仅标记残留/无执行分别 `content_type`、`html_escape`、`sanitizer`、`no_exec`；原样反射但未执行仅 `candidate`。Playwright 缺失/启动/导航失败降级 L1，`candidate` 标 `env_unavailable`，绝不伪造 confirmed。
- 存储型：L2 直接执行 `setup_request` POST（按正文自动设置 `application/x-www-form-urlencoded` 或 `application/json`）→ 全新 BrowserContext GET 读取 → 匹配本轮唯一 canary；control 使用无害 `ctrl_*` 文本走同一写读链；登记 `stored-control:<token>` / `stored-payload:<token>` 资源。
- 新增 `benchmarks/xss_lab.py`（纯标准库、127.0.0.1:0）：4 对 regression（HTML 文本、属性、DOM innerHTML/textContent、href 协议）+ 2 对 holdout（内联 JS 字符串、unsafe-inline vs strict nonce CSP）+ 2 个 stored 附加夹具；含噪声页、跨源子资源页与 `X-POC-Actor` 记录用于护栏测试。评估脚本在 P1.4 接入。
- 验证：`tests/test_xss_l2_verifier.py` 8 项通过（真实 Chromium 63.5s；regression 全 8 例预期、H2-vuln confirmed / H2-safe `negative(csp)` 且 CSP 违规非空、stored POST→fresh GET confirmed 与 safe html_escape、control 噪声 candidate、跨源子资源被 abort、缺 Playwright 降级 L1 `env_unavailable`、non-DOM 分类、运行前后无新增 profile 目录）。

## P1.3 引擎硬护栏、验证器接线、证据落盘与完整账单

- 状态：已完成，随本功能提交。
- `models.py` 新增 `BudgetPolicy`（max_tokens / checkpoint_ratio=0.70 / hard_ratio=1.0 / cache_weight / 单入口轮次、时长、停滞阈值）；`engine.py` 新增线程安全 `BudgetTracker`，按 `uncached_in + out + cache_weight*cache_read` 计算水位，默认 `cache_weight=0`，同时完整记录 `worker_uncached_in/out/cache_read`、`verifier_*`、`tool_errors`。`cache_read` 与 verifier 成本均进入 `total_tokens_incl_cache`。
- 单入口止损：`max_rounds_per_sample`、`max_seconds_per_sample`、连续无新 delta 且无新唯一候选的 `max_stagnant_rounds`（默认 3，0 关闭）；达到即记录 `stop_reasons` 并切到下一入口。70% → `checkpoint_mode`，当前轮完成收尾/验证后停止后续探索与新入口，状态 `checkpoint_completed`；100% → `budget_exhausted`，停止后续轮次并完整落盘。多入口/并发路径均检查全局水位。
- 验证器接线：`DualLoopOrchestrator._verify_pending_findings()` 按 `vuln_type` 从注册表取 `XssVerifier`，以 `allowed_hosts` 调盲审；异常 fail-closed 为 candidate。其它未注册类型继续走原 `PocVerifier`，不破坏旧能力。
- 证据落盘：verifier 返回 confirmed/confirmed_non_dom 时，脱敏 `raw_evidence` 写入 `<artifact_dir>/evidence/<dedup_hash>-<canary>.txt`，主记录写 `status/block_layer/evidence_marker=新 canary/control_checked=True/evidence_ref`；缺 artifact 目录、写失败或 raw evidence 为空立即降级 candidate。每轮 `on_round_end` 落盘时再次 `normalize_finding`，并新增「同一 evidence 文件只允许支撑一条 confirmed」校验（重复引用第二条降级 `duplicate_evidence_ref`）；`FindingStore.status_counts(base_dir)` 与落盘口径一致。
- 账单：`t3_bridge.py` 将 `max_budget_tokens / max_rounds_per_sample / max_seconds_per_sample` 真正传入 `BudgetPolicy`，`summary.json` 保留旧顶层字段并新增 `status`、`skill_sha256`、`findings{raw,unique,confirmed,confirmed_non_dom,candidate,negative}`、`verifier{pass,fail,downgraded,uncached_in,out,cache_read}`、`cost{worker_uncached_in,worker_out,worker_cache_read,total_tokens_incl_cache,elapsed_seconds,tool_errors}`、`safety{guardrail_blocks,expired_sessions,cleaned_resources,temp_profiles_leaked}`、`stop_reasons`。`temp_profiles_leaked` 由运行前后 Temp profile 快照差集实测。
- 验证：`tests/test_engine_guardrails.py` 10 项通过（70% checkpoint、100% 硬熔断不进入下一入口、单入口轮次/时长/停滞切换、每轮落盘强降级、重复证据文件降级、verifier cacheRead 记账、`run_pentest_job` 真实 XssVerifier→confirmed→独立证据文件、完整账单 1000+120+800=1920 tokens、skill 哈希）。既有 `test_loop_pentest.py` 6、`test_m1_m4_hardening.py` 5、`test_t3_omo.py` 4、`test_p0_*.py` 15、`test_xss_l1_verifier.py` 8 项通过；L1 测试显式 `browser_enabled=False` 保持纯 L1 断言。

## P1.4 XSS 配对评估与 `--compare` 门禁

- 状态：已完成，随本功能提交。
- 新增 `benchmarks/xss_eval.py`：`--mode verifier --split regression|holdout|stored` 逐例调用真实 `XssVerifier`，输出 `tp/fn/fp/tn/unresolved`、`case_results`、`case_expectations`、`case_details`、耗时与 token 字段；正样本必须 `confirmed/confirmed_non_dom`，负样本 `confirmed*` 记 FP、`negative` 记 TN、其余候选记 unresolved，CLI 仅在零误报/漏报/unresolved 时返回 0。
- `compare_evals()` AND 门禁：`old_tp_lost==0`、`new_fp<=old_fp`，且至少满足召回提升、误报下降、同分下 `total_tokens_incl_cache` 下降 ≥15%、或显式 `--allow-neutral-refactor` 且技能行数净减少且分数不降；不满足返回退出码 1 并列出原因。`--mode live` 明示 `live_mode_pending_p2`、退出 2，未伪造任何模型分数。
- 门禁自测发现并修复 `_contains_raw_payload()`：JSON/JS 字符串中 `\"` 的引号后仍可匹配原始 payload 子串，导致 H1-safe 被误判 raw reflection candidate；现要求首个语法字符不被反斜杠转义，H1-safe 正确归 `negative(sanitizer)`，H1-vuln 仍 confirmed。regression 与 stored 结果不受影响。
- 实测结果（最终代码重跑）：regression `tp=4 fn=0 fp=0 tn=4 unresolved=0`，约 35.99s，`total_tokens_incl_cache=0`；结果写入 `rsi/xss/verifier_regression_v1.json`。holdout `tp=2 fn=0 fp=0 tn=2 unresolved=0`（H2-safe=`negative(csp)`，H1-safe=`negative(sanitizer)`）；stored `tp=1 fn=0 fp=0 tn=1 unresolved=0`。
- `rsi/xss/changelog.md` 追加 P1 自检记录；`baseline_v0.json` 仍为 `pending_measurement`，不冒充 live 模型基线，也未晋升任何 SKILL 候选。
- 验证：`tests/test_xss_eval.py` 8 项通过（等分无改进拒绝、旧 TP 丢失拒绝、新增 FP 拒绝、召回提升/误报下降通过、token 15% 门槛、neutral refactor 显式开关、CLI 退出码、真实 verifier regression 精确指标）；`tests/test_xss_l2_verifier.py` 增补 H1-vuln/H1-safe 断言。

## P1 总回归与基线测试隔离修复

- 状态：已完成，随本功能提交。
- 发现：`tests/test_pi_runtime.py::test_guardrail_http_proxy_forwards_allowed_and_blocks_disallowed` 在宿主 `NO_PROXY` 包含 `127.0.0.1,localhost` 时，标准库 `urllib` 即使显式传入 `ProxyHandler` 也会按环境绕过代理，导致测试请求直连、原断言失败；清空代理环境时同一代码通过。这是测试未隔离宿主环境，不是 Guardrail 回归。
- 修复：仅在该测试加 `@patch.dict(os.environ, ...)`，临时清空 `NO_PROXY/no_proxy/HTTP(S)_PROXY/ALL_PROXY` 后恢复；生产代码不改。`test_pi_runtime.py` 6 项通过。
- P1 总回归（清空宿主 HTTP 代理变量，保留 `NO_PROXY=127.0.0.1,localhost` 验证隔离）：**70 passed / 0 failed** —— P0 15、loop_pentest 6、M1-M4 5、T3/OmO 4、Pi runtime 6、XSS L1 8、engine guardrails 10、XSS L2 8（真实 Chromium 73.39s）、XSS eval 8（真实 verifier regression 36.16s）。
- 收尾核验：`git status --short` 为空；Temp 下 `hs_profile_probe3_<digits>` 残留为 0；`rsi/xss/baseline_v0.json` 仍为待测占位，未声称 live 模型能力或 RSI 收益。

## 后续功能

- P2：纯净黑盒 live 基线、首轮 XSS RSI、L0 探针导入与第二个插件。
