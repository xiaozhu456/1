# loop_pentest

基于“双层外置 Loop + 异构模型切换 + 严格结构化增量隔离 + 硬编码出口护栏”的轻量级 AI 安全评估调度引擎，直接封装本地 **Pi** 与 **OmO** CLI，并通过标准化桥接与 stdio MCP Server 融入 **T3Code** / 多 Agent 工作流。

## 核心架构

1. **双层外置 Loop（[`engine.py`](loop_pentest/engine.py) & [`captain.py`](loop_pentest/captain.py)）**
   - **第一层（强制外置循环 + 异构切模型）**：默认采用 5 轮分层配置 `pi@magpie/auto/deepseek-v4.1-flash:2,omo@magpie/auto/glm-5.3:2,pi@magpie/auto/deepseek-v4.1-flash:1`，支持通过 `--min-rounds 5` 强制每入口最低独立轮次。
   - **第二层（覆盖率 + 语义队长打回）**：[`CoverageCaptainReviewer`](loop_pentest/engine.py) 检查探测深度与新增增量端点覆盖度；传入 `--captain-model` 时启用 [`LLMCaptainReviewer`](loop_pentest/captain.py) 审查异常响应并打回补测。
2. **严格 3 槽位增量状态与产物脱敏（[`state.py`](loop_pentest/state.py)）**
   - 跨轮只传递 `1. 路由` / `2. 接口` / `3. 参数`（正则硬校验，物理拒绝自然语言结论偷渡），同时保留累计地图与上一轮净增量，并将静态策略放于 Prompt 前部保住 KV Cache。
   - 持久化落盘时自动对 Cookie / Bearer Token / 常见认证字段执行脱敏（`redact_secrets` / `redact_headers`）。
3. **流量级数据源、传统表单提取与会话监测（[`traffic.py`](loop_pentest/traffic.py)、[`observer.py`](loop_pentest/observer.py) & [`http_probe.mjs`](loop_pentest/pi_extensions/http_probe.mjs)）**
   - 支持 `--record-playwright`（含 `--record-headed` 人工过登录）与 `--har` 导入，生成带 `flow_id` 的 `flows.json` 和多角色 `sessions.json`。
   - [`extract_traffic_delta`](loop_pentest/observer.py) 自动提取 JSON 键、表单提交键以及 HTML `<form action>` / `<input name>` 字段；[`detect_session_expiry`](loop_pentest/observer.py) 在认证会话失效时即时早停并提示外部重录，避免无效空转。
   - Cookie / Authorization 保存在本地 [`SessionVault`](loop_pentest/traffic.py) 中，模型仅见不透明 `session_id`；[`http_probe.mjs`](loop_pentest/pi_extensions/http_probe.mjs) 对大响应体执行预算裁剪与 HTML 摘要提取（`PENTEST_MAX_BODY_CHARS`）。
4. **共享护栏代理与 PoC 验真（[`guardrail.py`](loop_pentest/guardrail.py)、[`proxy.py`](loop_pentest/proxy.py) & [`observer.py`](loop_pentest/observer.py)）**
   - [`t3_bridge.py`](loop_pentest/t3_bridge.py) 按任务复用单个共享 [`GuardrailHttpProxy`](loop_pentest/proxy.py)，通过 `X-Pentest-Scope` 路由到对应并发 Worker 作用域并强制剥离内部控制头。
   - 域名/端口白名单（支持封禁本地 LLM 网关端口）、危险方法/Payload 拦截、全局线程安全 QPS 限流与单轮请求预算；候选结果经 [`PocVerifier`](loop_pentest/observer.py) 重放并校验 `evidence_marker` 后标记 `verified`。
5. **T3Code / 多 Agent 集成（[`t3_bridge.py`](loop_pentest/t3_bridge.py) & [`mcp_server.py`](loop_pentest/mcp_server.py)）**
   - 每个任务目录（`issue_dir`）实时落盘 `surface.md`、`surface.json`、`findings.json`、`rounds.jsonl`、`report.md` 与 `merge_back.md`，支持 `human_hints.txt` 与 `--resume` 断点续跑。

## 专项配置（P0 硬底盘）

- `--profile xss` 从 `loop_pentest/verifiers/registry.py` 解析默认技能（`~/.agents/skills/hunt-xss/SKILL.md`）；显式 `--skill` 原样覆盖默认路径，并在非 `--dry-run` 路径同时传给 Pi 与 OmO 的 `PiCliConfig.skill_paths`。
- `--mode pure-blackbox` 为默认值：拒绝 `rsi/`、`benchmarks/`、`ground-truth/` 路径与 `shell` 工具模式，保留 `--no-mcp` 和受限 `http_probe` 工具；`hint-assisted` / `whitebox` 供离线评估使用。
- `--max-budget-tokens`、`--max-rounds-per-sample`、`--max-seconds-per-sample`、`--clues-file` 已纳入 `PentestJobConfig` 与 `summary.json` 透传；P0 仅完成配置管道，预算/止损执行器在 P1 接入。
- 全局技能在仓库 `skills/` 下有 Git 跟踪镜像；修改后需同步到 `C:\Users\admin\.agents\skills\` 供宿主加载。
- 落盘证据契约：`Finding` 支持 `status / block_layer / root_cause_key / control_checked / setup_request / evidence_ref / stored`；每次落盘同时写 `findings.jsonl`（规范格式）与兼容的 `findings.json`。`confirmed` / `confirmed_non_dom` 缺唯一 canary、未跑对照、存储型缺前置请求或证据文件缺失/为空/越出 `evidence/` 时，序列化层强制降为 `candidate` 并在 `evidence` 记录原因。
- `rsi/xss/` 已建骨架（`staging.md`、`changelog.md`、`baseline_v0.json`、空的 `rsi/clues.jsonl`）；`baseline_v0.json` 已记录 P2.5 真实 live 黑盒基线（`status=measured`）。`hunt-core/core.md` 71 行（≤80），仓库镜像与宿主全局副本一致。
- 验证器底座（P1.1/P1.2）：`loop_pentest.verifiers` 提供 `VerifyResult` 与 `BaseVulnVerifier`；`GuardrailGateway.send_detailed()` 返回状态、正文与响应头；`XssVerifier` 每次生成唯一 canary，先跑无害 control，L1 原始反射最高 `candidate`；L2 用真实 Chromium 的独立 BrowserContext 重放，只有 control 未触发且 payload 的唯一 token 被执行才判 `confirmed` / `confirmed_non_dom`。严格 nonce CSP 判 `negative(csp)`，存储型强制 POST 写入后 fresh GET 读取，浏览器缺失降级 L1 `candidate(env_unavailable)`。`benchmarks/xss_lab.py` 提供 7 对 regression（含 `R5` 过滤绕过、`R6` 属性、`R7` `javascript:` 链接 markerless 回退对）、2 对 holdout 与 stored 夹具；`XssVerifier` 在 L2 主载荷未触发时按上下文选择短随机 `console.log` 回退载荷（HTML 文本 / 属性引号逃逸 / `javascript:` 链接）。
- 引擎硬护栏（P1.3）：`--max-budget-tokens` 到 70% 进入 checkpoint、到 100% 标 `budget_exhausted`；`--max-rounds-per-sample`、`--max-seconds-per-sample` 与连续无进展自动切换到下一入口。`XssVerifier` 结果经 `on_round_end` 强降级校验后写 `findings.jsonl`，confirmed 必须对应 `evidence/<hash>-<canary>.txt` 且证据文件唯一。`summary.json` 输出 `findings`、`verifier`、`cost`（含 worker cacheRead 与 verifier 计费）、`safety`（含 `temp_profiles_leaked` 实测）与 `stop_reasons`。
- 配对评估与门禁（P1.4）：`python -m benchmarks.xss_eval --mode verifier --split regression` 实测 `tp=4 fn=0 fp=0 tn=4 unresolved=0`（约 36s，0 LLM token）；holdout 与 stored 自检全过。`python -m benchmarks.xss_eval --compare OLD.json NEW.json` 对旧 TP 丢失、新增 FP、无改进返回 1；支持 `--allow-neutral-refactor`。`--mode live`（P2.1）已接入盲测别名靶场与真实 `run_pentest_job`，支持 `--dry-run`、`--models`、`--run-mode`、`--max-budget-tokens` 等参数；P2.5 实测黑盒基线写入 `rsi/xss/baseline_v0.json`：`tp=3 fn=2 fp=0 tn=5 unresolved=0`（`total_tokens_incl_cache=729717`，706.34s）。首轮 XSS RSI（P2.2 / STAGE-001）新增 `R5` 配对与 L2 回退载荷：修复前 `tp=4 fn=1`，修复后 `tp=5 fn=0 fp=0 tn=5`，`--compare` 门禁通过；第二轮 XSS RSI（P3.1 / STAGE-002）新增 `R6/R7` markerless 配对与上下文感知回退：`stage002_pre_fix.json` `tp=5 fn=2 tn=7` → `verifier_regression_v3.json` `tp=7 fn=0 fp=0 tn=7`，门禁通过。
- L0 导入（P2.3）：`--rscan-file <rscan.json|jsonl>` 可将 rscan 探针结果脱敏为 `rscan-NNN` 种子样本并入 `samples`，query/fragment 中的 payload 会被剥离，并支持 `--allow-host` 范围过滤。
- 第二个插件（P2.4）：`--profile sqli` 注册 `hunt-sqli/SKILL.md` + `SqliVerifier`（稳定 control + 布尔 true/false 差分，`layer=L2_diff`）；`benchmarks/sqli_lab.py` 2 对 regression、`benchmarks/sqli_eval.py --mode verifier --split regression` 实测 `tp=2 fn=0 fp=0 tn=2`；`rsi/sqli/` 为待测骨架，未改动 `engine.py`/`t3_bridge.py`/`guardrail.py`。

## 安装与验证

### 1. 本地可编辑安装
```powershell
pip install --no-build-isolation --no-deps -e .
```
安装后提供两个命令入口：`loop-pentest` 与 `loop-pentest-mcp`。

### 2. 运行全套测试与对照基准
```powershell
python -m unittest discover -s tests -v
python -m loop_pentest.benchmark
```

### 3. CLI / MCP 挂载接入
- CLI 参数与默认 5 轮配额检查：`loop-pentest --help`
- 作为 stdio MCP Server 挂载给 T3Code / OmO / MCP 宿主：`loop-pentest-mcp`（或 `python -m loop_pentest.mcp_server`，提供 `pentest_run`、`pentest_status`、`pentest_add_hint` 三个工具）。
