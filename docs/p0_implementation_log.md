# P0 实施日志（vuln_hunt_workflow_handbook v1.0）

> 每个功能单独提交；本文件与 `vuln_hunt_workflow_handbook.md` 的「实施进展」同步更新。  
> 仓库根：`E:\ai\gemini`。运行态仍由 `loop_pentest` 承担；`E:\ai\D\vuln-workflow-mvp` 是独立项目，本阶段不改动。

## P0.1 历史 Temp 泄漏清理与旧脚本退役

- 状态：已完成，随本功能提交。
- 日期：2026-12-25。
- 清理范围：仅 `C:\Users\admin\AppData\Local\Temp` 下名称严格匹配 `^hs_profile_probe3_\d+$` 的目录；删除前校验父目录、非重解析点、且无浏览器/Node/Python 进程引用。
- 清理结果：删除 **148** 个目录，释放 **859.28 MiB**；残留后缀匹配目录 **0**。
- 明确保留：无后缀的 `hs_profile_probe3`、`hs_profile_probe4_*`、`hs_profile_l49`、`hs_profile_probe`、`pi-cdp-profile` 以及其他 Playwright/Temp 目录（不在本次授权清理范围）。
- 旧脚本退役（原地保留原始字节并改为 `.retired`，避免误执行）：
  - `D:\st\src\kaifa\hunt-system\bin\cdp.sh` → `cdp.sh.retired`，原 SHA-256 `784E4DB0438AA4BD3068A9769D74FD6CCFCD0B07F230386F99C355D653DC3BE1`
  - `D:\st\src\kaifa\hunt-system\bin\cdp_probe3.js` → `cdp_probe3.js.retired`，原 SHA-256 `7DFBD243E6A5FC0441D5BBF363478F679774B9432C42B49F02645F01864B94FC`
  - `D:\st\src\kaifa\collect.py` → `collect.py.retired`，原 SHA-256 `4C085D50AB1B34E2FD31FE72E8AF18373E62046104A544ED26FA6E280737D301`
- 历史档案标注：`D:\st\src\kaifa\xss50\COMPARE.md` 顶部已加「历史档案」声明，明确 L38–L50 含 writeup/源码提示，不作为纯净黑盒基线。
- 后续约束：浏览器验证器使用受控临时目录并在 `finally` 清理；不再恢复硬编码 Node/Chromium 路径的 CDP 包装脚本。

## P0.2 专项配置透传（`skill_paths` / `profile` / `run_mode`）

- 状态：已完成，随本功能提交。
- 新增 `loop_pentest/verifiers/registry.py`：`PLUGIN_REGISTRY["xss"]` 解析默认技能 `Path.home()/.agents/skills/hunt-xss/SKILL.md`；显式 `--skill` 原样覆盖默认值；未注册 profile 显式报 `ValueError`。
- `PentestJobConfig` 新增并校验：`skill_paths`、`profile`、`run_mode`、`max_budget_tokens`、`max_rounds_per_sample`、`max_seconds_per_sample`、`clues_file`。
- `run_pentest_job()` 非 `runtime_override` 路径把解析后的 `skill_paths` 同时传给 `pi` 与 `omo` 的 `PiCliConfig`，并把 `run_mode/profile/skill_paths` 写入 `summary.json`。
- `pure-blackbox` 启动前硬拒绝 `rsi/`、`benchmarks/`、`ground-truth(_)` 路径以及 `tool_mode="shell"`；`hint-assisted` / `whitebox` 供离线评估显式使用。
- `cli.py` 新增并透传 `--profile`、`--mode`、`--max-budget-tokens`、`--max-rounds-per-sample`、`--max-seconds-per-sample`、`--clues-file`；`--dry-run` 同样显示 profile 解析后的 `--skill`。
- 边界说明：P0.2 只打通配置与隔离门禁；预算/单入口止损由 P1 在引擎中执行，CLI 帮助已明确标注。
- 验证：`tests/test_p0_profile_passthrough.py` 5 项通过（含非 dry-run 构造 Pi/OmO 捕获 `PiCliConfig.skill_paths`、CLI 全字段透传、profile 默认/覆盖、黑盒隔离）；既有 `test_t3_omo.py` 4 项、`test_loop_pentest.py` 6 项通过。

## P0.3 `Finding` 契约扩展与强降级持久化

- 状态：已完成，随本功能提交。
- `models.py`：向后兼容新增 `status`（默认 `candidate`）、`block_layer`、`root_cause_key`、`control_checked`（默认 `False`）、`setup_request`、`evidence_ref`、`stored`；导出 `VERIFICATION_STATUSES` / `BLOCK_LAYERS`。
- `state.py`：新增 `normalize_finding()`；对 `confirmed` / `confirmed_non_dom` 逐项校验唯一标记（拒绝空、`1`、`true`、`alert(1)`、固定 `window.__xss_canary__=1` 等泛常量）、`control_checked=True`、存储型非空 `setup_request`、`evidence_ref` 必须指向输出目录下 `evidence/` 内的非空文件（拒绝绝对路径、`..` 越界、缺失和空白文件）。不满足即降级为 `candidate`，在 `evidence` 追加 `contract_downgrade[原状态]: 原因`。
- 额外 fail-closed：未知状态降为 `candidate`；`negative` 缺 `block_layer` 降为 `candidate`。
- 持久化：`save_state_artifacts()` 现在同时写规范 `findings.jsonl`（每行一条脱敏 JSON）和兼容 `findings.json`；新增字段一并落盘并可被 `FindingStore.load_json()` 从 JSON/JSONL 恢复。Markdown 报告使用降级后的状态徽标。
- `pi_runtime.py`：解析 worker JSON 的新字段，布尔字段对字符串 `"false"` 安全处理，并在固定输出 schema 中声明这些字段（软提示，硬约束仍在序列化层）。
- 验证：`tests/test_p0_finding_contract.py` 7 项通过（有效 confirmed/confirmed_non_dom 保留、缺失/泛 canary、对照未跑、存储型缺写请求、缺失/空白/越界证据文件、未知状态/negative、JSONL 往返与 worker 解析）；既有 `test_loop_pentest.py` 6 项、`test_m1_m4_hardening.py` 5 项、`test_t3_omo.py` 4 项通过。

## P0.4 `core.md` 增量、技能镜像与 `rsi/xss/` 骨架

- 状态：已完成，随本功能提交。
- `C:\Users\admin\.agents\skills\hunt-core\core.md` 仅追加 7 行，原有 64 行纪律不动：5 行「跨类线索交接」（非本类原语不丢为 negative、脱敏由引擎写入 `rsi/clues.jsonl`、字段、弱接力、独立证据与禁放密钥/源码）+ 2 行「工具降级」（无 `browser_*` 时走外置验证器或 `loop_pentest`，保留护栏/canary/对照/清理）。
- 总行数 64 → **71**（≤80）；SHA-256 `1a177e9b0130863971a1d80a84c42be35a0af60b8fa8f2a628b4a78fed1aaa87`；仓库镜像 `skills/hunt-core/core.md` 与全局副本逐字节一致。
- `hunt-xss/SKILL.md` 本阶段不改（95 行 ≤120），仓库镜像与全局副本一致，SHA-256 `122d35dc4cecbdf98d3c1ef38be446ba4c5b6c18f7c278f0f6fcb03cba76eda3`。
- 新增 `rsi/xss/staging.md`（脱敏候选模板）、`rsi/xss/changelog.md`（v0 仅骨架）、`rsi/xss/baseline_v0.json`（`status=pending_measurement`，所有指标为 `null`，未编造分数）与空的 `rsi/clues.jsonl`。
- 验证：`tests/test_p0_skills_and_rsi.py` 3 项通过（71 行与镜像一致、技能哈希与预算、骨架/占位状态/默认技能不含改进态路径）。

## 后续功能

- P0 四个功能已全部提交，待 P0 总回归后进入 P1：确定性验证器、引擎止损/预算熔断、配对基准与门禁。
