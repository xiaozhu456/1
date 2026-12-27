---
name: hunt-csrf
description: "CSRF 用户意图专项工作流：假设驱动 + 对照验证，检验自动携带凭据的状态变更是否绑定会话、来源与意图；含 review-only 防御性评审补充。先读 ../hunt-core/core.md。"
---

# CSRF / 状态变更意图专项工作流（信任边界研究版）

先读 `../hunt-core/core.md`，遵守授权范围与通用纪律（仅在获准目标或 CTF/TSecBench 隔离沙箱内使用测试账号验证）。

## 核心信任边界问题

浏览器自动携带认证凭据时，服务端能否区分合法用户意图与跨站伪造的状态变更？读响应权限（CORS）与改状态权限（CSRF）相互独立。

关注 4 类要素（禁止写长篇报告）：
- **Source**：Cookie 自动携带凭据、写操作路由（含 GET/POST/PUT/DELETE）、CSRF Token、`Origin`/`Referer` 头、Content-Type。
- **Dataflow**：Cookie `SameSite` 属性、中间件意图校验顺序、例外清单、状态变更事务提交。
- **Context**：是否自动携带凭据（vs 显式 Bearer 头）、是否同站/同源、是否允许简单表单 Content-Type。
- **Impact**：在缺少有效意图标记/来源校验时，权威状态被实际修改；单看响应码或无 CORS ≠ CSRF。

## 假设驱动四步闭环

1. **建基线**：确认目标动作由浏览器自动携带 Cookie 鉴权，走通 1 次正常请求，记录状态初值、终值与完整请求头。
2. **提最小假设（1 句话）**：*“开发者假设 ___ 绑定了用户意图；但 ___ 写操作在缺失/跨站 ___ 条件下仍提交了状态变更。”*
3. **最小对照实验**：每次仅改 1 项条件（移除/替换 Token、清空/伪造 `Origin`/`Referer`、切换表单 Content-Type 或 GET/POST 方法），回查权威状态是否真的改变。
4. **判影响与交接**：保留“凭据自动携带前提 → 意图检查 → handler → 状态前后对照”；跨源读取交 `hunt-cors`，业务次数/金额规则交 `hunt-logic`。

## 上下文速查（机制，非死 Payload）

| 上下文 | 关键差分方向 | 常见错误假设 |
|---|---|---|
| Cookie vs Bearer | 确认是否真的自动携带凭据；纯 Bearer API 通常无跨站前提 | 所有 POST API 都有 CSRF |
| CSRF Token | 缺失、置空、跨账号 Token、移除参数名分别对照 | 页面有隐藏字段就代表后端校验了 |
| `SameSite` 属性 | 核对 `Lax`/`Strict`/`None` 与实际导航/方法（含 GET 副作用） | `SameSite=Lax` 就可防住 GET 状态变更 |
| `Origin`/`Referer` | 缺失、跨站、前缀相似域对照 | 只要头存在即通过校验 |
| Content-Type / 方法 | JSON 接口是否同时接受 `text/plain` / `x-www-form-urlencoded` | 前端发 JSON 就等于后端拒表单 |
| 登录 / 绑定 CSRF | 回调/登录/解绑接口是否缺少会话绑定 | 登录后才重要，登录入口无风险 |

## 报告与证据契约

- `confirmed`：自动携带凭据前提 + 缺有效意图条件 + 权威状态实际变更（带前后对照）+ 完整链；仅缺 Token 字段未核状态标 `candidate`。
- **降噪**：`findings` 只放 `confirmed`/`candidate`；纯显式 Bearer、只读接口、校验先于副作用拦截均放 `negative_conclusions`。
- `evidence` 一行：`ctx=<动作·凭据条件> | flow=<意图去除→状态前后对照> | assumption=<绑定缺口> | impact=<动作·交互·状态范围>`。

## 常见阻断与误判

- 只读 GET 响应、返回 403/419 但状态未变、无 Cookie 鉴权均不是 CSRF。
- 严格校验 `Origin` + 绑定会话的 Token（或 `SameSite=Strict` 无 GET 副作用）→ 写入 `negative_conclusions`。

## 防御性分类评审补充（review-only）

- 使用 core 的 review-only 模式时，只审源码、配置、既存流量和本地合成状态夹具，不制作攻击页面或跨站触发真实操作。
- 区分静态遗漏（candidate）与本地状态提交对照确证，跨类线索进 `coverage_notes`。
