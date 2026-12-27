---
name: hunt-redirect
description: "浏览器跳转 / Open Redirect 专项工作流：假设驱动 + 对照验证，检验 URL 解析、规范化、白名单策略与最终 Location/导航一致性；含 review-only 防御性评审补充。先读 ../hunt-core/core.md。"
---

# 浏览器重定向专项工作流（信任边界研究版）

先读 `../hunt-core/core.md`，遵守授权范围与通用纪律。

## 核心信任边界问题

最终浏览器导航目标（HTTP `Location` 或前端路由/window.location）是否始终受明确的许可目的地约束，而非仅校验了变换前的原始字符串？

关注 4 类要素（禁止写长篇报告）：
- **Source**：`next` / `redirect` / `return_url` / `callback` / `to` 等参数、Referer、服务端配置映射。
- **Dataflow**：URL/双重解码、相对路径解析、域名拼接、规范化、前端 JS 消费与多段跳转。
- **Context**：允许的 scheme/host/port/path、业务域族、是否紧跟 OAuth/登录凭据传递。
- **Impact**：跳出许可目的地、用户诱导或敏感参数/令牌随跳转外泄；回显字符串 ≠ 已跳转。

## 假设驱动四步闭环

1. **建基线**：用合法站内路径确认正常跳转（记录状态码、最终 `Location` 或前端实际导航目的地）。
2. **提最小假设（1 句话）**：*“开发者假设 ___ 校验限制了跳转目的地；但 ___ 解析/规范化差异使最终导航跳出许可范围。”*
3. **最小对照实验**：每次仅改 1 项（合成外部测试域、协议相对 `//`、反斜杠、`@` userinfo、编码层级、子域前缀/后缀），记录实际 `Location`/导航解析结果而非只看 HTTP 302。
4. **判影响与交接**：保留“输入 → 校验 → 最终解析/导航”证据；登录回调/令牌绑定交 `hunt-authn`，服务端主动代取交 `hunt-ssrf`。

## 上下文速查（机制，非死 Payload）

| 上下文 | 关键差分方向 | 常见错误假设 |
|---|---|---|
| 站内相对路径 | `/` vs `//` vs `/\` 与固定基准解析对照 | 以 `/` 开头就一定是站内路径 |
| 子域 / 白名单校验 | 允许域 vs 前缀/后缀相似合成域（如 `allow.example.invalid`） | 字符串包含允许域名即安全 |
| URL 解析差异 | 校验库 vs 浏览器 WHATWG URL 解析（userinfo `@`、反斜杠、控制字符） | 后端正则通过浏览器就解析相同 |
| 危险 scheme | `javascript:` / `data:` 落入前端导航（主责转 `hunt-xss`） | 只拦截 `http://` 就足够 |
| 多段跳转 / 编码 | 二次解码、中间跳转映射是否重新校验 | 第一跳在白名单内就全链路安全 |
| OAuth / 登录后跳 | 是否把 `code`/`token` 带向跳转目标 | 通用重定向校验可替代 `redirect_uri` 精确匹配 |

## 报告与证据契约

- `confirmed`：明确许可范围 + 稳定对照证明最终 `Location` 或客户端实际导航跳出许可目的地（使用无害合成域如 `example.invalid`）；仅参数回显未跳转标 `candidate`。
- **降噪**：`findings` 只放 `confirmed`/`candidate`；业务许可域族内正常跳转与精确白名单拦截放 `negative_conclusions`。
- `evidence` 一行：`ctx=<导航点·许可策略> | flow=<输入→最终Location/URL解析对照> | assumption=<检查落点错配> | impact=<目的地范围·交互>`。

## 常见阻断与误判

- 仅出现 302 但 `Location` 被固定回首页 ≠ 开放重定向；前端仅把 URL 当文本显示 ≠ 导航。
- 若存在 `javascript:` 执行，转交 `hunt-xss` 按执行边界独立验证。

## 防御性分类评审补充（review-only）

- 使用 core 的 review-only 模式时，只检查代码、既存导航记录和本地解析测试，不导航到报告中的外部地址。
- 仅拼接函数疑点为 candidate，无浏览器语义时诚实注明限制，跨类线索进 `coverage_notes`。
