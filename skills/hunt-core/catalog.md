# 分类安全评审索引（review-only）

供上层选册；执行者只读 `core.md` 与所选分册。本索引面向已交付源码、配置、既存流量和本地回归，不建立主动扫描或攻击调度。优先级依据本次样本中的材料密度、可复用性和验证成本，非漏洞数量或资产平台分数。

## 分类与投入顺序

| 顺序 | class_id / 分册 | 核心安全属性 | 投入理由 / 最小材料 |
|---|---|---|---|
| 1 | idor / [hunt-idor](../hunt-idor/SKILL.md)（已有） | 对象、功能与租户操作受服务端授权约束 | 高复用；权限矩阵、handler、归属/租户条件与本地数据夹具 |
| 2 | authn / [hunt-authn](../hunt-authn/SKILL.md) | 会话身份有可信来源，生命周期与回调绑定正确 | 样本有多层认证、公开发现文档；需实际认证配置与消费路径 |
| 3 | disclosure / [hunt-disclosure](../hunt-disclosure/SKILL.md) | 返回与发布内容不超过被允许的披露范围 | 配置、JSON、错误页样本充足，先消除“公开即泄密”误报 |
| 4 | redirect / [hunt-redirect](../hunt-redirect/SKILL.md) | 浏览器最终跳转目的地符合业务许可 | 样本有静态拼接逻辑，边界小；需许可目的地与最终规范化逻辑 |
| 5 | cors / [hunt-cors](../hunt-cors/SKILL.md) | 浏览器跨源读取仅授予许可来源 | 可从既存响应与代理配置评审；需最终响应和浏览器策略材料 |
| 6 | csrf / [hunt-csrf](../hunt-csrf/SKILL.md) | 凭据自动携带的状态变更绑定用户意图 | 与认证/跨源读取分开，避免把 CORS 当写入保护；需消费端验证和本地状态证据 |
| 7 | ssrf / [hunt-ssrf](../hunt-ssrf/SKILL.md) | 服务端出站目的地和凭据边界在实际连接处被约束 | 高影响但当前报告无对应入口证明；仅有服务端 fetch 路径再进入 |
| 8 | file / [hunt-file](../hunt-file/SKILL.md) | 文件读写、上传和解包受目录、权限与发布边界约束 | 同一持久化边界合册，按各保护落点分根因；需路径解析、存储/发布配置 |
| 9 | sqli / [hunt-sqli](../hunt-sqli/SKILL.md)（已有） | 数据库查询的数据与结构分离 | 复用原册；分类评审按 core 的 review-only 补充，不启用历史主动探测段 |
| 10 | xss / [hunt-xss](../hunt-xss/SKILL.md)（已有） | 浏览器数据与可执行解释上下文分离 | 复用原册；需模板、转换、最终消费位置及既有本地回归材料 |
| 11 | logic / [hunt-logic](../hunt-logic/SKILL.md) | 业务状态、金额、次数与幂等不变量由服务端维持 | 价值取决于业务规则；无规格或状态材料不凭接口名推断 |

队列可因当前材料与缺口重排；不要求每个目标跑全册。`hunt-rsi` 是离线单类复审与规则复盘规程，不是第十二种缺陷。

## 相邻类别的主责判定

| 观察到的边界 | 主责 | 只在出现独立事实时交接 |
|---|---|---|
| 身份建立、登录回调、会话失效 | authn | 已有可信身份但对象/角色限制遗漏 → idor |
| 对象归属、租户筛选、功能权限 | idor | 身份来源本身不可信 → authn |
| 浏览器读取跨源响应 | cors | 凭据自动携带导致业务状态变化 → csrf |
| 用户意图与状态变更 | csrf | 即便用户意图有效仍违反次数/状态约束 → logic |
| 浏览器导航到目的地 | redirect | 服务端代取目的地 → ssrf；认证回调绑定由 authn 主责 |
| 服务端网络连接 | ssrf | 单纯本地文件读写由 file 主责；已有数据返回超范围 → disclosure |
| 路径解析、写入/解包、存储发布 | file | 下游模板/查询解释分别交给 xss/sqli，不假定后续影响 |
| 响应、日志、构建包或配置披露过量 | disclosure | 若是授权/文件保护失败所致，关联其主根因，不重复计数 |
| 类型/状态/金额/幂等规则失效 | logic | 仅因为调用者无权操作 → idor |

命令解释、服务端模板、反序列化、XML 解析等本轮不凑册：当前样本没有足够对应处理路径。出现具体材料时记未分类线索与缺口，之后再按独立安全属性建册，不能硬塞进“其他注入”。

## 调度与交接

1. 从现有材料标识出一个边界和主责 class_id；确认 scope、版本与材料可读性。没有可用基线则记 blocked，保留待补项。
2. 给 Worker 交付 core + 单册 + 单条路径的当前材料；隔离本类上下文与输出目录。接口清单是定位信息，不自动升级成漏洞。
3. 按 [hunt-rsi](../hunt-rsi/SKILL.md) 组织同类复审：固定类别，逐项改变本地夹具条件或审查视角；后段换模型/视角，不因重跑扩类。
4. 跨类线索只进 `coverage_notes`。上层审核范围、去重、限制接力次数；新册重新建基线，不继承来源册判定。不以“拒绝换类”反复打回 Worker。
5. 各类发现与 negative 分库存放；只汇总带原始引用的主根因。整轮完成、某册完成与问题已修复分别记录。

交接最小形态（字段值应是脱敏事实，不是下一步操作指令）：

```text
clue_id / parent_clue_id / scope_id / snapshot_id
source_vuln / primitive / target / param
observed / evidence_ref / missing / suggested_next
```

`evidence_ref` 指向来源轮的受控材料；接收方保留 provenance，并将自己复核的证据另建引用。相同 clue_id 不重复入队；接力环回只保留一项待补条件，不无限派发。

## 历史样本对校准的约束

- `RECON_REPORT.md` 与 `CMP_REPORT.md` 是 2026-12-22 的历史材料；本次仅阅读，未复测任何地址、读取凭据文件或改变历史脚本。
- 公开 OIDC/JWKS、公用客户端标识、前端必须发布的配置，不按名称或“公网可达”判泄漏；先有披露策略与敏感性证据。
- `internal`、shadow_asset、priority、`no_obvious_auth` 是待核对标签；后者与已保存 401 记录冲突时，先核对路径、实例、时间和响应正文，不按平台分数定性。
- 限制在许可域族内的子域跳转，不等于已证明任意外部跳转；需明确许可列表与最终目的地约束。缺少政策或运行观测时保留 candidate/覆盖缺口。
- XML 索引、SPA 壳、通用错误页要按真实内容区分；内容采集缺口不是目标缺陷。历史结论不直接搬成新 confirmed。

## 运行态 / TSecBench 选册速查（Codex / Pi / loop_pentest）

执行获准的 CTF / TSecBench 沙箱任务时，Agent 始终先读 `core.md`（运行态自动忽略各分册末尾 `review-only` 段），再按观察到的目标特征选主责分册（每次聚焦 1–2 个主边界，跨类线索记入 `coverage_notes` 后再切册）：

| 目标特征 / 观察信号 | 优先加载分册 |
|---|---|
| 查询、搜索、登录 SQL 报错、排序 `sort`/分页 `limit`/过滤参数 | `hunt-sqli` |
| 回显参数、富文本、评论/留言、DOM sink、CSP/模板渲染 | `hunt-xss` |
| 多用户/多角色、`id`/`uid`/`order_id` 对象读取或管理接口 | `hunt-idor` |
| 登录/注册/找回密码、JWT、Cookie 会话、OAuth 回调、代理头 | `hunt-authn` |
| URL/webhook/图片代理/导入导出/PDF 渲染等服务端出站拉取 | `hunt-ssrf` |
| 上传、下载、导出路径、归档解包（zip/tar）、模板/日志文件读写 | `hunt-file` |
| 订单/余额/积分/优惠券/多步流程/重试幂等/并发扣减 | `hunt-logic` |
| 跨源 `Origin` / `Access-Control-*` / 预检与凭据读取 | `hunt-cors` |
| Cookie 自动鉴权下的状态变更、缺/弱 CSRF Token | `hunt-csrf` |
| `next`/`redirect`/`return_url` 参数与 30x `Location` / 前端跳转 | `hunt-redirect` |
| 调试/配置/备份/sourcemap/异常堆栈/多余 JSON 字段 | `hunt-disclosure` |
