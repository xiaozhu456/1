---
name: hunt-xss
description: "XSS / 客户端脚本执行专项工作流：检查某个主机、URL、项目或测试环境中的不可信输入是否能在浏览器上下文里执行脚本。运行验证向；纯代码静态审计用 xss-audit。先读 ../hunt-core/core.md 的通用纪律，再按本文件的 XSS 专属事实调查。"
---

# XSS 专项工作流

先读 `../hunt-core/core.md`（相对本文件目录，即 `~/.agents/skills/hunt-core/core.md`），遵守通用纪律。下面是 XSS 专属部分。

## 唯一的问题

不可信输入能否在某个浏览器上下文里被当作脚本执行。

## 源与汇

- 源：URL / 查询 / 片段、表单、HTTP 头、Cookie、PostMessage、Storage、document.referrer、window.name、API / JSONP、上传文件名、第三方内容。
- 汇：innerHTML / outerHTML / insertAdjacentHTML / document.write、模板拼接、事件处理器属性、URL 属性（href / src / action）、`<script>`、eval / Function、setTimeout 字符串、location 赋值、框架的原始 HTML 绑定、Markdown / 富文本渲染。

## 上下文直觉

- 先确定上下文再谈载荷：HTML 文本、属性、URL 属性、JS 字符串、模板、脚本块、CSS、富文本。
- 框架自动转义的例外：dangerouslySetInnerHTML、v-html、[innerHTML]、bypassSecurityTrust、`{{ }}` 等。
- 净化器要看：按什么规则解析、输出后是否被再次解析（mXSS）、允许的标签/属性组合能否拼出执行。
- URL 协议：javascript:、data:、vbscript:，以及解码 / 大小写 / 空白绕过。
- DOM 源到 sink 之间的逻辑（不是只 grep sink）。
- CSP：先看策略强度（nonce / hash / unsafe-inline / unsafe-eval），再谈绕过。

## 执行证据的最低标准

写 confirmed 必须能出示一条可复核的执行链：

1. **canary**：唯一的无害标记（如 `xss_can_<随机>`），只出现在你注入的输入里；若关键字/长度过滤剥离默认标记或 `<script>`/`window.`，退回短随机 `console.log('<rand>')` / `alert('<rand>')` 并按上下文选择载荷（HTML 文本事件处理器 / 属性引号逃逸 / `javascript:` 链接），仍须唯一随机值与对照组。
2. **对照组**：同上下文、同流程，不注入该输入或注入不执行的等价文本，结果不触发。
3. **观测点**（至少一个，且只有该机制能解释）：
   - 浏览器 console 出现可识别的输出
   - 注入的 JS 改了 DOM 标记（`window` 属性、元素属性、文本）
   - 收到由注入 JS 发起的回连（网络可用时）
   - 对话框事件（alert / confirm / prompt）
4. **证据位置**：记下 URL、输入、观测结果原文。

只做到「响应里有载荷」「HTML 被解析」「DOM 里出现该字符串」→ candidate。静态链条完整但没跑过 → candidate，并写明缺哪一步。

## 在 pi 上的验证办法

pi 有 `browser_*` 工具。推荐顺序：

1. `browser_setup`（若尚未连接）
2. `browser_navigate` 打开目标 URL
3. 载入输入（URL 参数 / 表单），`browser_snapshot` 看页面
4. `browser_console` 和 `browser_execute_js` 读观测点：
   - `return window.__xss_canary__ ?? null`
   - `return document.documentElement.outerHTML.includes("xss_can_")`
   - console 可能混入扩展日志（如翻译插件），按 URL/文本过滤；CSP 违规报错是被阻断的证据
5. 用对照输入重复一次并比对
6. 弹窗用 `browser_handle_dialog` 接收
7. 结束后清理测试数据，关闭自己的 tab

没有浏览器工具时：只到 candidate，或在宿主允许时用 headless 浏览器 / 最简复现脚本。

## 常见阻断与转向

- 上下文编码 → 换上下文（属性 → URL 属性 → JS 字符串 → 模板）
- 属性过滤 → 事件处理器 / URL 协议 / 非标准属性
- sanitizer → 二次解析、允许标签组合、配置误差
- CSP → nonce / hash 复用、unsafe-inline 来源、JSONP 等允许来源
- httpOnly → 不依赖 cookie 的 XSS
- 字符数限制 → 最短载荷 / 拆段拼接
- WAF → 编码 / 大小写 / 分块 / 参数污染

## 输出

在 core 的输出块上加随 XSS 的字段：

```text
[ID] 根因：…
状态：confirmed | candidate | negative
入口：…
可控来源：…
上下文 / 机制：…
canary：…
对照：…
证据：…（console / DOM / 对话框 / 证据位置）
影响：…
修复：…
```

## 常见误判

- 只试一种载荷就写 negative（换机制可能可执行，例如 `onerror` 被过滤但 `href="javascript:..."` 仍可点）
- 标签被渲染成 HTML（只是解析，不是执行）
- 响应原样回显载荷
- 出现 innerHTML / eval 字样
- 弹窗或报错来自应用自身脚本
- 同一模板的多个 URL 当作多个漏洞
- 看到 document.write / innerHTML 就以为可控（要看输入是否可达）
