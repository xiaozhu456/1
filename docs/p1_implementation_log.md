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

## 后续功能

- P1.2：XSS L2 Playwright 真执行、CSP、非 DOM 分类与零泄漏。
- P1.3：引擎验证器接入、证据落盘、单入口止损、预算熔断与完整账单。
- P1.4：配对靶场与 `xss_eval` / `--compare` 门禁。

