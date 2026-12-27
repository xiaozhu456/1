---
name: hunt-cors
description: "CORS 跨源读取专项工作流：假设驱动 + 对照验证，检验 Origin 策略、凭据模式、预检/实际响应与缓存隔离；含 review-only 防御性评审补充。先读 ../hunt-core/core.md。"
---

# CORS / 跨源读取专项工作流（信任边界研究版）

先读 `../hunt-core/core.md`，遵守授权范围与通用纪律。

## 核心信任边界问题

浏览器是否只允许被许可的来源，按预期凭据模式读取非公开响应正文？CORS 仅控制跨源读取，不替代认证、授权或 CSRF 防护。

关注 4 类要素（禁止写长篇报告）：
- **Source**：`Origin` 请求头、凭据模式（Cookie / Authorization）、预检 `Access-Control-Request-Method/Headers`。
- **Dataflow**：网关/反代/应用层的 Origin 匹配逻辑、响应头合并、预检 vs 实际响应、`Vary` 与缓存键。
- **Context**：接口是否返回非公开敏感数据、是否允许凭据、实际浏览器是否交付响应正文。
- **Impact**：未许可来源实际可读非公开内容；单看响应头存在 ≠ 可读泄漏。

## 假设驱动四步闭环

1. **建基线**：用无 `Origin`、合法 `Origin` 与随机未知 `Origin`（合成）记录最终合并响应头、状态码与正文敏感性。
2. **提最小假设（1 句话）**：*“开发者假设 ___ 限制了跨源读取；但 ___ 层对未许可 `Origin` 仍返回允许头且满足凭据条件，最小对照应显示浏览器允许读取受保护内容。”*
3. **最小对照实验**：每次仅改 1 项 `Origin` 形态（精确域、前缀/后缀相似域、`null`）并核对最终 GET/POST 响应（而非仅 OPTIONS 预检）及浏览器实际可读性。
4. **判影响与交接**：保留“Origin 输入 → 最终响应头 → 凭据/数据条件 → 浏览器可读性”；状态变更越权交 `hunt-csrf`，资源权限交 `hunt-idor`。

## 上下文速查（机制，非死 Payload）

| 上下文 | 关键差分方向 | 常见错误假设 |
|---|---|---|
| Origin 反射 | 任意未知/合成域 vs 合法域；是否同时返 `Allow-Credentials: true` | 反射 Origin 就等于校验过 |
| 弱字符串匹配 | 前缀/后缀/未转义点号正则匹配边界对照 | `contains`/`startswith` 等于精确源匹配 |
| `null` 来源 | 核对是否允许 `Origin: null` 且同时允许凭据 | `null` 来源一定无风险 |
| 通配符 `*` | 区分公共无凭据 API vs 含敏感数据/凭据接口 | 只要看到 `*` 就是高危 |
| 预检 vs 实际响应 | OPTIONS 与实际 GET/POST 是否执行同一策略 | 预检通过就代表正文可读 |
| 缓存与 `Vary` | 动态 Origin 下是否缺 `Vary: Origin` 造成跨源响应污染 | 应用安全即可忽略 CDN/代理层头合并 |

## 报告与证据契约

- `confirmed`：非公开受保护响应 + 未许可 Origin 在有效凭据条件下实测浏览器可读（或明确符合浏览器 CORS 规范的可读组合与对照）；仅预检头或 `*`+`true` 无效组合标 `candidate`/`negative`。
- **降噪**：`findings` 只放 `confirmed`/`candidate`；公共无凭据 API 与浏览器拒读放 `negative_conclusions`。
- `evidence` 一行：`ctx=<路由·凭据模式> | flow=<Origin对照→最终响应头/可读性> | assumption=<匹配错配> | impact=<内容类别·来源范围>`。

## 常见阻断与误判

- `ACAO: *` 搭配 `ACAC: true` 在规范浏览器下**拒绝携带凭据读取**，不能直接报高危。
- 命令行 `curl` 能读响应正文 ≠ 浏览器跨源可读。

## 防御性分类评审补充（review-only）

- 使用 core 的 review-only 模式时，只审交付配置、既存响应与隔离本地回归，不搭建外部读取页或请求真实用户数据。
- 无浏览器材料时仅判配置候选，公开响应按策略记事实，跨类线索进 `coverage_notes`。
