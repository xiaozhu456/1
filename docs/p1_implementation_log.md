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

## 后续功能

- P1.3：引擎验证器接入、证据落盘、单入口止损、预算熔断与完整账单。
- P1.4：`xss_eval` / `--compare` 门禁与门禁回归。
