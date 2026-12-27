---
name: hunt-rsi
description: "防御性单类迭代与离线规则复盘：固定一个缺陷类别和既存处理路径，多轮复审交付材料，分离中性增量、证据分级与分册增补建议。先读 ../hunt-core/core.md。"
---

# 单类迭代（rsi）与离线复盘

先读 `../hunt-core/core.md`。这里的 rsi 是“单类重复审查 → 证据复核 → 离线改进规则”，不自动修改技能，不接入主动探测/攻击循环。执行分册的 Worker 只需 core + 单册；本技能由维护者用于组织复审和收口。

## 固定什么，迭代什么

- 固定 `scope_id / class_id / focus_id / snapshot_id` 及 core/分册哈希；focus 是一条既存请求的参数/处理路径或等粒度的代码路径。类别不能在同一 episode 中变化。
- 迭代本地审查视角和单项夹具条件：来源约束、转换、策略落点、最终消费、副作用/影响。每轮只提一个可证伪假设，不重新枚举资产。
- 默认 N=5 次有效的计划复审：前 3 次追实际链，后 2 次挑战前提、查保护消费与相反解释；阶段不是任务分工，始终复核同一路径。
- 后段使用任务实际可用且已允许的另一模型；不可用时明确记录单模型，并改变视角。不能虚构调用、默改 provider 或按模型次数升级证据。
- 版本/范围/类别改变就另建 episode，旧结果只留 provenance。预算不足、依赖缺失或用户停止时保留断点，不为凑 N 编造有效审查。

## 与重复次数、重跑的关系

| 概念 | rsi 定义 | 计数与出口 |
|---|---|---|
| `attempts_per_focus=N` | 固定类别、路径与快照的计划复审数；默认 5 | 每次有可复核观察、明确视角与证据引用才有效 |
| `kind=scheduled` | 第 k/N 次计划复审 | 有效完成才推进 k；本地夹具的真实阻断可算有效 |
| `kind=rework` | 针对原轮具体缺口补证 | 保留原轮指针，使用同一 k，不替代后续计划轮 |
| `rework_rounds` | 一次打回可补的轮数；默认 1 | 总 rework 上限默认 2；不得递归打回 |
| error / blocked | 工具故障、材料缺失、前提不可用 | 不计有效次数；恢复依赖后再继续，不写 negative |
| 零增量 | 没有新事实/定位信息，可能仍有有效复核 | 不自动补跑；两次无增量先重画本地链，必要时列缺口 |
| 模型切换 | 认知多样性，与类别选择分开 | 不自动激活新模型/工具；不可用如实记录 |
| 预算 / 熔断 | 保留既有时间、token、工具上限的含义 | 预算优先于 N；停止为 blocked/budget_exhausted，不宣称完成 |

`focus-repeat-limit` 不能在本类第 k/N 次中途要求换类；有界复审完成后才由上层选择下一类别。现有通用循环仍保留原行为，本技能不修改其参数含义或执行路径。

## 输入与增量纪律

1. 建立一次 episode 的材料清单、许可证据根目录与四项身份，记录实际 core/分册 SHA-256 和模型信息；基线是每轮固定输入，不属于结论。
2. 首轮无历史结论输入。后续只带“上一有新增轮”的中性事实、路径/参数定位、原始证据指针和待补条件；`delta_from` 标明来源轮。
3. 上一轮 findings/negative 的 verdict 留档，给下一轮时还原为待复核的问题与证据引用。旧档不自动反复注入；需要时有界检索并核对快照。
4. 跨类线索进入 `coverage_notes`，由上层另立类别后重新建基线；不把它算作本类失败或直接继续追另一个类别。

## 单轮输入输出契约（hunt-review-v1）

每轮保存 UTF-8 JSON；只新增轮文件，避免覆盖原始材料。推荐位置：`<review-root>/<scope_id>/<class_id>/<focus_id>/<snapshot_id>/runs/<round_id>.json`。四项身份用稳定的不含路径分隔符的别名，不写凭据。

| 字段 | 类型 / 约束 |
|---|---|
| `schema_version / mode` | 固定 `hunt-review-v1 / review-only` |
| `scope_id / class_id / focus_id / snapshot_id` | 四项隔离身份；class_id 取 core 分类集合 |
| `core_sha256 / skill_sha256` | 本轮实际读取的 core 与当前类别分册摘要；核对器要求与本地版本一致 |
| `round_id / parent_round_id / delta_from` | 当前轮、上一顺序轮、上一有新增轮；首轮后两者为 null；补跑也保留父轮 |
| `attempt / kind` | 正整数计划槽位 k；`scheduled|rework`；故障重试/补跑不推进 k |
| `variant` | `{id, dimension, change}`；当前单项本地审查条件与变化原因 |
| `model` | `{id, reasoning_effort}`；手工审查可用 `manual-review`，未知 effort 写 `unknown` |
| `artifacts` | 以引用 ID 为键：`{path, sha256, locator, snapshot_id, kind}`；kind 为 `source|observation|control|impact|blocker`；路径只在指定证据根内，相对路径基于轮文件目录 |
| `review_refs` | 本轮实际复核的 artifact ID 列表；done 不能是空审查 |
| `run_state / stop_reason` | `done|blocked|error`；后两者必须写原因，不能输出 confirmed/negative |
| `increment` | 六桶都存在；routes/endpoints/params 为定位字符串数组；facts 为 `{id, fact, evidence_refs}`；deadends 为 `{target, observed, evidence_refs}`；findings 见下 |
| `negative_conclusions` | 与 findings 同形态、status=negative，另需 `blocking_mechanism`；不混入 findings |
| `coverage_notes` | core 的完整弱交接字段；evidence_ref 为 artifact ID；来源类别必须为本类，建议类别必须是另一已登记类别 |
| `rule_gaps` | `{id, observation, missing_rule, evidence_refs}` 数组；只记录规则缺口，不含可自动执行的修改 |
| `next_review / notes` | `{dimension, missing}` 与短文本；写缺口/下轮视角，不承载长报告或操作指令 |

每项 finding/negative 必有 `id / root_cause_id / title / status / verification / evidence_level / evidence / evidence_refs / control_refs / impact_ref / impact / fix / missing`。`impact_ref` 可为 null；其余引用为 artifact ID 或数组，missing 为字符串数组。

- confirmed：verification=verified、evidence_level=verified、非空观测与独立对照引用、非空影响引用、missing 为空；仍由维护者判断可归因差异与有界影响是否真的成立。
- candidate：verification=unresolved；必须有证据起点与非空 missing，不能因数轮意见一致而升级。
- negative：verification=rejected、evidence_level=verified；需实际阻断机制、观测与独立正常对照，missing 为空，范围写在 ctx/impact；这只否定本次假设。
- `evidence` 固定单行 `ctx=... | flow=... | assumption=... | impact=...`；报告状态不从该字符串解析，原始引用另存。

## 收口与离线改进

- 维护者台账记录计划 N、有效 scheduled 数、rework 使用数、实际模型/视角、delta_from 和剩余缺口。只有计划复审/有界补跑均收口、引用复核和分级检查完成，episode 才标 complete；complete 表示评审完成，不表示无缺陷或候选已确证。
- Worker 不读 `rsi/`、不写任何 SKILL。复盘时将共性的 rule_gaps 转成 `hunt-core/rsi/<class_id>/proposals/<proposal_id>.md`，只有产生实际提案才创建该目录。
- 每个提案写：具体规则缺口、原轮证据引用、拟增补文本、适用/不适用条件、一个支持例与一个反例、对旧纪律和自包含性的影响。来源结论一律待复核。
- 在独立的文档维护阶段复核正反例；有真实规则增益才增补，保留旧内容，记录版本/摘要。若证据只支持一个实例，保留为受限提示，不提升为普遍规则。
- 只修改当前已授权维护范围；本技能不授予修改其他系统、发布规则或执行外部动作的权限。

## 离线校验工具

`scripts/check_round.py` 仅使用 Python 标准库：读取单轮文件、核对四项身份与技能摘要、约束引用根目录、验证本地文件摘要、检查分级必需字段。无联网、模型调用、子进程或文件写入。输出通过仅表示契约有效，不表示漏洞属实。

```powershell
python C:\Users\admin\.agents\skills\hunt-rsi\scripts\check_round.py <round.json> --expect-scope <scope_id> --expect-class authn --expect-focus <focus_id> --expect-snapshot <snapshot_id> --artifact-root <review-root>
# 第二轮起增加 --previous <上一顺序轮.json>；可重复 --artifact-root 指定精确证据目录。
python -m unittest discover -s C:\Users\admin\.agents\skills\hunt-rsi\tests -p test_check_round.py
```

校验器不证明正文真假、中性语义、实际执行过哪些测试、delta_from 的完整历史、N 次计划覆盖或预算台账；这些是维护者收口检查项。运行核对器不会自动开始下一轮，也不把任何结果回灌主动循环。

## SQL-D1 的证据收口与台账复核（review-only；受限试点）

复核最终消费位置时，维护者在单轮记录之外保存“case_id / 快照 / 主张范围 / source、标签、测试源码或执行观测 / 原件定位 / 支持例 / 相反解释或安全对照 / missing”。明确 test_state=source_only 或有实际执行原件支持的 executed；不得因文件名带 test、kind=observation 或摘要正确就当作已运行。

- 结构门通过后，逐项核对正文是否支持主张的范围。只有静态链与测试源码时，保留 candidate/静态不支持/blocked；有限标签匹配器只能复算已封存断言，不能替代非作者语义复审或证明材料采集真实。
- 台账以预先冻结的计划为基准：顺序轮 ID、scheduled 槽位、rework_of、父轮、上一有新增轮 delta_from、快照/技能摘要、实际复核定位、故障、用量与预算出口分开核对。复制记录、复用槽位、截断历史不满足 N 次；故障不产生阴性。
- 将 contract_valid、review_complete、semantic_supported、effectiveness_proven 分列；作者一次静态自查及合成台账可说明本地判据行为，不能填成五轮、独立复审、盲留出效果或多模型结果。证据不足的规则仅合并为有范围的复核提示，效果主张继续 unverified。

改了什么：为 SQL-D1 增加证据种类/主张范围及全台账收口判据，保持 hunt-review-v1 和原核对器不变。
依据哪条证据：C02/C04 的相同 API 不同最终值、C05/C06 的源码/原测试与运行证据差别、C07 缺件控制；MUT-CONTROL/SLOT/HISTORY/FAILURE/SEMANTIC 的真实合成测试记录见 single-class-depth/runs/mutations/results.json。
失效条件：作者注释和有限真值门不等于独立真值；运行真实性、未见留出、非作者复审与效果增益仍需外部验证。
