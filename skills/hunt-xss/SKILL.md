---
name: hunt-xss
description: "浏览器信任边界研究 / XSS 专项工作流：假设驱动 + 差分探针，证明可控数据突破边界并在目标浏览器上下文产生非预期执行。运行验证向；静态审计用 xss-audit。先读 ../hunt-core/core.md。"
---

# XSS 专项工作流（信任边界研究版）

先读 `../hunt-core/core.md`，遵守通用纪律。

## 核心认知

XSS 的本质不是背 Payload 绕过过滤，而是证明：**攻击者可控的数据经过处理后，进入浏览器可执行解释环境，突破了应用原本设定的信任边界。**

围绕 6 个问题思考，但**禁止写长篇报告**：
1. **Source**：哪些输入可控（URL / Fragment / 表单 / Header / Cookie / 存储 / `postMessage` / `window.name`）？可控程度多大？
2. **Dataflow**：中间经过什么变换（解码、转义、正则剥离、JSON、模板、净化器、二次解析）？黑盒下靠**差分探针**实测，不靠猜。
3. **Context**：最终落在哪个语法环境（HTML 文本 / 双·单·无引号属性 / URL 协议 / JS 字符串·模板 / `<script>` / SVG·MathML / CSS / DOM）？
4. **Sink**：最终到达哪个处理位置（`innerHTML` / `outerHTML` / `document.write` / `insertAdjacentHTML` / 事件属性 / `href` / `eval`）？**看到危险 sink ≠ 漏洞。**
5. **Execution**：在隔离浏览器里是否产生**可归因的非预期执行**（对照未触发）？
6. **Impact**：目标 Origin、是否需交互、影响范围（Reflected / Stored / DOM）、是否受 CSP / 隔离限制？`alert(1)` ≠ 账户接管。

## 假设驱动四步闭环（禁止字典盲打）

1. **探差分（1 次请求）**
   - 若提示词已附带 `Observed Differential Probe`，直接复用其事实，不重复探测。
   - 否则发 **1 条**无害探针：`xss_can_<8hex>"'<>()/`，一次摸清：是否落地、`Content-Type` / `CSP`、所在上下文、**哪些字符存活 / 被转义 / 被剥离**；页面有 `<script>` 时顺手查 `source -> sink`。
2. **提最小假设（1 句话）**
   - 明确开发者错在哪：*“开发者假设 ___；但实测 ___ 存活且落在 ___ 上下文，最小实验 ___ 应打破边界。”*
3. **最小实验与证伪（通常 1–2 次）**
   - **只在实测存活字符和当前上下文的状态机里**构造最小 PoC，并**必须携带唯一 `xss_can_<8hex>` 标记**（同时填入 `evidence_marker` 与 `repro_request`）。
   - 若 `<script>` / `window.` 被过滤或有长度限制，退回短随机 `console.log('<rand>')` / `alert('<rand>')` + 存活语法原语。
   - 若明确被 HTML/JS 上下文正确转义、不可执行 MIME、净化剥离且无二次解析线索、或强 CSP 无绕过，**立刻停止该点**，写入 `negative_conclusions`，**严禁**塞进 `findings`。
4. **判影响 / 保留完整链路**
   - 反射型 / DOM 型确认是否需要用户交互（如 `href="javascript:..."` 需点击）。
   - 存储型**必须**写清 `setup_request` + `stored: true`，走「写入 → 干净读取」链。

## 上下文突破速查（机制，非死 Payload）

| 实测上下文 | 关键逃逸字符 / 原语 | 常见错误假设 |
|---|---|---|
| HTML 文本 | `<` `>` + 允许标签/事件 | 仅删 `<script>` 或正则过滤 |
| 双/单引号属性 | 同类引号 `"` / `'` 逃逸 + 事件属性 | 只转义 `<` `>` 不转义引号 |
| 无引号属性 | 空白 + 事件属性 | 以为属性必须有引号才能注入 |
| URL 属性 (`href`/`src`/`action`) | `javascript:` / `data:`（含大小写/编码/空白） | 用 HTML 转义防协议注入 |
| JS 字符串 / 模板 | 引号 / `\` / `` `${}` `` / `</script>` | 用 HTML 实体编码保护 JS 字面量 |
| DOM sink (`innerHTML` 等) | 按客户端写入点上下文构造 | 后端已转义，但前端解码后写回 DOM |
| SVG / MathML / 富文本 | 命名空间差异 / mXSS 二次解析 | 净化器解析模型 ≠ 浏览器解析模型 |

## 报告与证据契约

- `confirmed` 最低标准：唯一 `xss_can_<8hex>` + 对照组未触发 + 不可伪造观测（console / DOM 状态 / 弹窗 / 回连）+ 证据位置；缺执行或缺对照一律标 `candidate`。
- **降噪硬纪律**：`findings` 只放真实 `confirmed` 或仍有突破可能的 `candidate`；明确安全的入口只放 `negative_conclusions`。
- `evidence` 用 1 行紧凑事实（不写作文）：
  `ctx=<上下文> | flow=<存活/变换> | assumption=<被打破的假设> | impact=<类型·交互·Origin/CSP>`

## 常见阻断与转向

- 上下文编码完整 → 换其他参数 / DOM sink / 其他上下文；确认全覆盖即停。
- 黑名单剥离 `<script>` / `window.` → 切换事件处理器 / 协议 / 短随机 `console.log`/`alert`。
- 净化器拦截 → 查允许标签属性组合与二次解析（mXSS）。
- CSP 拦截 → 检查 `unsafe-inline` / 弱 `nonce` / 允许域 JSONP / `base-uri` / gadget。
- `httpOnly` Cookie → 评估不依赖 Cookie 的同源操作影响。

## 在 pi 上的工具用法

- 有 `browser_*` 时：导航 → 载入唯一 canary → 读 `browser_console` / `browser_execute_js`（`window.__xss_canary__` 与 DOM）→ 对照输入复测 → 弹窗用 `browser_handle_dialog` → 结束清理自建数据。
- 在 `guarded-extension` 下优先用 **`browser_open`** 实时查看渲染后 DOM/console/CSP，构造好 PoC 后当场调 **`submit_poc`**（结构化 JSON：`read_request` / 可选 `setup_request` / `parameter` / `canary_marker`）拿权威执行或阻断结论；若白名单只允许固定字面量（如 `alert(1)`）则标 `candidate` + `block_layer: policy_literal_only`。**不要**把“响应里出现字符串”写成 `confirmed`。

## 常见误判（严禁）

- 把原样回显或仅解析为标签当作脚本执行。
- 看到 `innerHTML` / `eval` 就报漏洞（未证可控可达与执行）。
- 把已正确转义 / `textContent` / `application/json` / CSP 阻断页塞进 `findings`。
- 只试 `<script>` 被拦就草率写安全（可能事件属性或 `javascript:` 仍活）。
- 同一模板多 URL 重复记为多个漏洞。

## 防御性分类评审补充（review-only）

- 使用 core 的 review-only 模式时，只审交付模板、转换代码、已保存渲染材料和项目已有隔离回归，不启用上文的主动探针、脚本构造或 submit_poc 流程。
- 固定框架/净化配置与渲染版本，先确认合法内容的最终表示；再提一个“当前数据是否仍受消费上下文约束”的最小假设，复核已有本地正反对照及影响范围。
- 不因输入回显、解析成节点、出现 sink 或单个策略头而定性；缺实际执行/阻断对照仍是 candidate，不生成可执行输入补齐证据。
- negative 需最终消费端的适配编码、安全写入或策略阻断证据，限定到已核对的转换链；不能只由过滤器提示判断。
- 本类固定 xss；复审只换来源/转换/消费端视角。沿用一行 evidence，原始证据与控制组另留引用；对未知 Origin、交互与后续影响明确写 missing。
