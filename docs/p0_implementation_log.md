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

## 后续功能

- P0.2：`skill_paths` / `profile` / `run_mode` 透传。
- P0.3：`Finding` 契约扩展与序列化强降级。
- P0.4：`core.md` 增量、技能镜像与 `rsi/xss/` 骨架。

