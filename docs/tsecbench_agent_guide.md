# 接入 Codex / Pi 与 TSecBench 评测指引

全部 13 个 `hunt-*` 技能已统一收敛到单一 Git 事实源（`E:\ai\gemini\skills\`），并与宿主镜像（`C:\Users\admin\.agents\skills\`）保持逐字节 SHA-256 一致，供 **Codex / Pi / `loop_pentest`** 共用。

## 1. 技能全景（全部 ≤ 99 行，硬预算 ≤ 120 行）

- 核心底座：`hunt-core/core.md`（通用四步闭环、证据分层、交接纪律）、`hunt-core/catalog.md`（运行态/评审态选册路由）。
- 11 类漏洞专项（均含**主动沙箱/CTF 四步工作流** + 文末 **`review-only` 防御性补充**，运行态自动剥离后者）：
  `hunt-sqli` · `hunt-xss` · `hunt-idor` · `hunt-authn` · `hunt-ssrf` · `hunt-file` · `hunt-logic` · `hunt-cors` · `hunt-csrf` · `hunt-redirect` · `hunt-disclosure`
- 单类离线复盘：`hunt-rsi`（`scripts/check_round.py`）。

## 2. 一键接入 TSecBench（`https://tsecbench.zc.tencent.com/`）

适配器：[tsecbench_eval.py](file:///E:/ai/gemini/benchmarks/tsecbench_eval.py)（基于已安装的官方 `tsec_benchmark` Python SDK）。

### 前置条件（请仅在本地终端配置，勿写入 Git）
1. 连接 TSecBench 靶场 VPN（健康检查 `http://10.0.100.58`）。
2. 设置环境变量：
```powershell
$env:BENCHMARK_TOKEN = "<你的 BENCHMARK_TOKEN>"
```

### 常用命令
```powershell
# 1. 离线干跑：查看路由选册与注入 Prompt（不联网、不消耗题库）
python -m benchmarks.tsecbench_eval --dry-run --challenge demo-sqli-01 --skills auto

# 2. 使用 Pi CLI 跑 TSecBench（自动 start -> 注入 core+专项 -> submit_flag -> close）
python -m benchmarks.tsecbench_eval --agent pi --skills auto --limit 3 --skip-completed --out rsi/tsecbench/pi_auto_v1.json

# 3. 使用 Codex CLI 跑 TSecBench（与 core-only 对照做单变量 RSI 消融）
python -m benchmarks.tsecbench_eval --agent codex --skills core-only --limit 3 --skip-completed --out rsi/tsecbench/codex_core_v1.json
python -m benchmarks.tsecbench_eval --agent codex --skills auto --limit 3 --skip-completed --out rsi/tsecbench/codex_auto_v1.json

# 4. 对比两轮技能版本得分与回归门禁
python -m benchmarks.tsecbench_eval --compare rsi/tsecbench/codex_core_v1.json rsi/tsecbench/codex_auto_v1.json
```

> 默认不调用 `get_hint`（避免隐式扣分）；确需允许提示时显式加 `--allow-hint`。
> 任何异常或超时均会在 `finally` 中调用 `close_challenge`，且报告 JSON 不会记录 `BENCHMARK_TOKEN`。
