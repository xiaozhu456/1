<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import {
  ATTACK_PATH_PATTERN_LABEL,
  CATEGORY_LABEL,
  CHANGE_TYPE_LABEL,
  KIND_LABEL,
  LIVENESS_LABEL,
  SEVERITY_LABEL,
  SEVERITY_TYPE,
  TRIAGE_LABEL,
  TRIAGE_TYPE,
  formatPriorityReason,
  lbl,
  scoreLevel,
} from '../labels'

const props = defineProps<{ projectId: string }>()
const emit = defineEmits<{
  (e: 'navigate', view: 'overview' | 'assets' | 'clusters' | 'graph' | 'runs' | 'settings'): void
  (e: 'open-node', nodeId: string): void
  (e: 'open-graph', nodeId: string): void
}>()

const overview = ref<any>(null)
const topAssets = ref<any[]>([])
const overlaps = ref<any[]>([])
const changeTab = ref<'instant' | 'daily_digest'>('instant')
const changes = ref<any[]>([])
const fanout = ref<Record<string, any>>({})
const scanStatus = ref<any>(null)
const attackPaths = ref<any[]>([])
const attackPathsByPattern = ref<Record<string, number>>({})
const attackPathFilter = ref<string>('all')
const funnel = ref<any>(null)
const handoffLoading = ref(false)
const spaStatus = ref<any>(null)
const spaLoading = ref(false)
const aiChains = ref<any[]>([])
const aiChainLatestRun = ref<any>(null)
const aiChainUrlMap = ref<Record<string, string>>({})
const aiChainLoading = ref(false)

async function refresh() {
  if (!props.projectId) return
  const [ov, top, ovl, ch, st, ap, fn, sp, ac] = await Promise.all([
    api.overview(props.projectId),
    api.listNodes(props.projectId, { kind: 'service', only_rep: false, hide_suppressed: true, limit: 10 }),
    api.overlaps(),
    api.listChanges(props.projectId, { digest_bucket: changeTab.value, limit: 100 }),
    api.getScanStatus(props.projectId).catch(() => null),
    api.listAttackPaths(props.projectId, { limit: 30 }).catch(() => ({ items: [], by_pattern: {} })),
    api.getExpansionFunnel(props.projectId).catch(() => null),
    api.getSpaStatus(props.projectId).catch(() => null),
    api.getAiChainResults(props.projectId, 20).catch(() => ({ items: [], node_url_to_id: {}, latest_run: null })),
  ])
  overview.value = ov
  scanStatus.value = st
  funnel.value = fn
  spaStatus.value = sp
  aiChains.value = ac?.items || []
  aiChainLatestRun.value = ac?.latest_run || null
  aiChainUrlMap.value = ac?.node_url_to_id || {}
  attackPaths.value = ap?.items || []
  attackPathsByPattern.value = ap?.by_pattern || {}
  topAssets.value = (top?.items || []).slice().sort((a: any, b: any) => Number(b.priority_score || 0) - Number(a.priority_score || 0))
  overlaps.value = ovl
  changes.value = ch
  fanout.value = ov?.latest_run?.seed_fanout || {}
}

async function runAiChainAuto() {
  if (!props.projectId) return
  aiChainLoading.value = true
  try {
    const res = await api.runAiChainAnalysis(props.projectId, { mode: 'auto', max_groups: 5 })
    ElMessage.success(`已发起多节点 AI 串联推演（批次 ${String(res.run_id || '').slice(0, 8)}），稍后点击刷新查看`)
    window.setTimeout(refresh, 6000)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起 AI 串联深挖失败')
  } finally {
    aiChainLoading.value = false
  }
}

async function quickChainFeedback(row: any, verdict: 'false_positive' | 'needs_recheck') {
  const nid = row?.entry_node_id
  if (!nid) {
    ElMessage.warning('未找到该链入口节点 ID')
    return
  }
  try {
    await api.submitVerificationFeedback(nid, {
      verdict,
      source: 'overview_ai_chain',
      note: `AI 串联攻击链回标 (${String(row.chain_title || '').slice(0, 60)})`,
    })
    ElMessage.success(verdict === 'false_positive' ? '已标记链入口为误报 (-25)' : '已标记链入口需复核')
    refresh()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '标注失败')
  }
}

const spaCandidateCount = computed(() =>
  Number(spaStatus.value?.spa_shell_count || 0) + Number(spaStatus.value?.alive_zero_ep_count || 0),
)

async function quickPathFeedback(row: any, verdict: 'false_positive' | 'needs_recheck') {
  const nid = row?.entry?.id
  if (!nid) return
  try {
    await api.submitVerificationFeedback(nid, {
      verdict,
      source: 'overview_path_card',
      note: `攻击路径卡片快捷标注 (${row.pattern || ''})`,
    })
    ElMessage.success(verdict === 'false_positive' ? '已标记入口为误报 (-25)' : '已标记入口需复核')
    refresh()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '标注失败')
  }
}

async function triggerSpaRender() {
  if (!props.projectId) return
  spaLoading.value = true
  try {
    const res = await api.triggerSpaRender(props.projectId, { max_services: 10, capture_screenshot: false })
    ElMessage.success(`已入队动态渲染任务（批次 ${String(res.run_id || '').slice(0, 8)}）`)
    refresh()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '启动 SPA 渲染失败')
  } finally {
    spaLoading.value = false
  }
}

async function copyHandoffBundle() {
  if (!props.projectId) return
  handoffLoading.value = true
  try {
    const bundle = await api.getAiHandoffBundle(props.projectId, { limit: 30 })
    const txt = JSON.stringify(bundle, null, 2)
    await navigator.clipboard.writeText(txt)
    ElMessage.success(`已复制 AI 喂料包（${bundle.target_count || 0} 个高信号目标，Schema v${bundle.schema_version}）`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '复制 AI 喂料包失败')
  } finally {
    handoffLoading.value = false
  }
}

async function downloadHandoffBundle() {
  if (!props.projectId) return
  handoffLoading.value = true
  try {
    const bundle = await api.getAiHandoffBundle(props.projectId, { limit: 50 })
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${props.projectId}-ai-handoff-bundle.json`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success(`已下载 AI 喂料包（${bundle.target_count || 0} 个目标）`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '下载 AI 喂料包失败')
  } finally {
    handoffLoading.value = false
  }
}

const filteredAttackPaths = computed(() =>
  attackPathFilter.value === 'all'
    ? attackPaths.value
    : attackPaths.value.filter((x: any) => x.pattern === attackPathFilter.value),
)

watch(() => [props.projectId, changeTab.value], refresh, { immediate: true })

const totalNodes = computed(() => {
  const kinds = overview.value?.kinds || {}
  return Object.values(kinds).reduce((a: number, b: any) => a + Number(b || 0), 0)
})

const fanoutRows = computed(() =>
  Object.entries(fanout.value).map(([seed, stat]: [string, any]) => ({ seed, ...stat })),
)

async function ack(id: number) {
  await api.ackChange(id)
  ElMessage.success('已标记为已读')
  refresh()
}

async function muteRule(row: any) {
  await api.createSuppression({
    project_id: props.projectId,
    name: `静默-${lbl(CHANGE_TYPE_LABEL, row.change_type)}-${row.id}`,
    match_json: { key_regex: row.diff?.from_service || row.summary?.slice(0, 24) || row.change_type },
    action: 'mute_alerts',
  })
  ElMessage.success('已添加静默规则，后续同类信号不再打扰')
  refresh()
}
</script>

<template>
  <div>
    <!-- 核心资产漏斗 KPI -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">实测节点总数</div>
        <div class="kpi-value">{{ totalNodes }}</div>
        <div class="kpi-tip">域名 / 服务 / IP / 接口 / JS</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">在线服务数</div>
        <div class="kpi-value">{{ overview?.kinds?.service || 0 }}</div>
        <div class="kpi-tip">纳入评估的 Web/端口服务</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">业务存活</div>
        <div class="kpi-value" style="color:#0284c7">{{ overview?.liveness?.biz_alive || 0 }}</div>
        <div class="kpi-tip">确认有真实业务页面响应</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">疑似影子资产</div>
        <div class="kpi-value" style="color:#d97706">{{ overview?.shadow_assets || 0 }}</div>
        <div class="kpi-tip">证书/JS/历史线索派生</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">高危未读信号</div>
        <div class="kpi-value" style="color:#dc2626">{{ overview?.instant_unread || 0 }}</div>
        <div class="kpi-tip">需优先确认的新增风险</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">业务指纹簇</div>
        <div class="kpi-value">{{ overview?.biz_clusters || 0 }}</div>
        <div class="kpi-tip">相似服务已归并去重</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">通用默认隔离</div>
        <div class="kpi-value" style="color:#64748b">{{ overview?.generic_clusters || 0 }}</div>
        <div class="kpi-tip">Nginx 默认页等噪点已隔离</div>
      </div>
    </div>

    <!-- 快捷操作入口 -->
    <div class="quick-actions">
      <span style="font-weight:700;color:#0369a1;margin-right:4px">常用操作：</span>
      <el-button type="primary" size="small" @click="emit('navigate', 'runs')">+ 导入资产 / 发起扫描</el-button>
      <el-button size="small" @click="emit('navigate', 'assets')">查看全部资产清单</el-button>
      <el-button size="small" @click="emit('navigate', 'graph')">打开资产关系图谱</el-button>
      <el-button size="small" plain @click="emit('navigate', 'settings')">系统配置（范围 / API / 告警）</el-button>
      <el-tag
        v-if="scanStatus"
        size="small"
        style="cursor:pointer;margin-left:auto"
        :type="scanStatus.state === 'running' ? 'warning' : scanStatus.state === 'queued' ? 'primary' : 'success'"
        @click="emit('navigate', 'runs')"
      >
        {{ scanStatus.state === 'running' ? `扫描进行中（${(scanStatus.runs?.running || 0) + (scanStatus.runs?.pending || 0)} 任务）` : scanStatus.state === 'queued' ? `排队中（${scanStatus.runs?.pending || 0}）` : `全部完成（空闲）· LLM ${scanStatus.ai_coverage?.analyzed_llm || 0}/${scanStatus.ai_coverage?.representative_alive || 0}` }}
      </el-tag>
      <span v-else style="margin-left:auto;font-size:12px;color:#64748b">点击「详情」查看完整证据</span>
    </div>

    <!-- 攻击面展开漏斗 & AI 喂料闭环 -->
    <div v-if="funnel" class="card" style="padding:12px 14px;margin-bottom:14px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:8px">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <strong style="color:#0f172a;font-size:13px">攻击面展开漏斗（喂给 AI 的高信号上下文）</strong>
          <el-tag size="small" type="info">JS 覆盖 {{ funnel.js_probed }}/{{ funnel.js_in_scope_total }} ({{ funnel.js_coverage_pct }}%)</el-tag>
          <el-tag size="small" type="warning">SourceMap {{ funnel.sourcemap_hits }}</el-tag>
          <el-tag size="small" type="success">OpenAPI {{ funnel.openapi_endpoints }}</el-tag>
          <el-tag size="small" type="danger">已核验源站 {{ funnel.verified_origins }}</el-tag>
          <el-tag size="small" type="primary">内网 DNS 泄漏 {{ funnel.dns_leak_clues }}</el-tag>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <el-button
            v-if="spaStatus?.available"
            size="small"
            type="success"
            plain
            :disabled="spaCandidateCount === 0"
            :loading="spaLoading"
            @click="triggerSpaRender"
          >
            一键渲染 SPA ({{ spaCandidateCount }})
          </el-button>
          <el-button
            size="small"
            type="warning"
            plain
            :loading="aiChainLoading"
            @click="runAiChainAuto"
          >
            AI 串联深挖
          </el-button>
          <el-button size="small" type="primary" :loading="handoffLoading" @click="copyHandoffBundle">复制 AI 喂料包 ({{ funnel.ai_ready_targets }})</el-button>
          <el-button size="small" plain :loading="handoffLoading" @click="downloadHandoffBundle">下载 JSON</el-button>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px 18px;font-size:12px;color:#475569">
        <span>去重存活代表 <b>{{ funnel.alive_reps }}</b></span>
        <span>已折叠 Tarpit <b>{{ funnel.tarpit_folded }}</b></span>
        <span>管控台收割 <b>{{ funnel.consoles_harvested }}</b></span>
        <span>鉴权白名单站点 <b>{{ funnel.auth_whitelist_services }}</b></span>
        <span>高信号线索 <b>{{ funnel.high_signal_clues }}</b>（已折噪 {{ funnel.noisy_clues_folded }}）</span>
        <span>合成攻击路径 <b style="color:#dc2626">{{ funnel.attack_paths_total }}</b></span>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px 18px;font-size:11px;color:#64748b;margin-top:6px;padding-top:6px;border-top:1px dashed #e2e8f0">
        <span>信息效率：<b>{{ funnel.paths_per_100_reqs ?? 0 }}</b> 路径/100请求</span>
        <span>综合降噪率：<b>{{ funnel.noise_reduction_pct ?? 0 }}%</b></span>
        <span>AI 省废比：<b>{{ funnel.ai_waste_avoided_pct ?? 0 }}%</b></span>
        <span>SPA 动态渲染：<b>{{ funnel.spa_rendered_count ?? 0 }}</b> 站 / <b>{{ funnel.spa_xhr_endpoints ?? 0 }}</b> 动态接口</span>
        <span>验证回流：<b>{{ funnel.feedback_stats?.confirmed_vuln || 0 }}</b> 确认 / <b>{{ funnel.feedback_stats?.false_positive || 0 }}</b> 误报 / <b>{{ funnel.feedback_stats?.inconclusive || 0 }}</b> 复核（覆盖 {{ funnel.feedback_stats?.feedback_rate_pct ?? 0 }}%）</span>
      </div>
    </div>

    <!-- 14 项能力实时态势条 -->
    <div class="card" style="padding:10px 14px;margin-bottom:14px">
      <div style="display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;font-size:12px;color:#475569">
        <strong style="color:#0f172a">关联态势：</strong>
        <span>需登录/受限 <b>{{ overview?.liveness?.auth_gated || 0 }}</b></span>
        <span>测试↔生产配对 <b>{{ overview?.edge_counts?.env_pair || 0 }}</b></span>
        <span>疑似源站 IP <b>{{ overview?.edge_counts?.origin_candidate || 0 }}</b></span>
        <span>SSO 同源关联 <b>{{ overview?.edge_counts?.sso_linked || 0 }}</b></span>
        <span>前后台串联 <b>{{ overview?.edge_counts?.c_b_hint || 0 }}</b></span>
        <span>二开特征组 <b>{{ overview?.edge_counts?.custom_sig_group || 0 }}</b></span>
        <span>微服务边界 <b>{{ overview?.edge_counts?.service_boundary || 0 }}</b></span>
        <span>403 归属 <b>{{ (overview?.status_classes?.hard_block_403 || 0) + (overview?.status_classes?.proxy_rule_403 || 0) + (overview?.status_classes?.app_auth_403 || 0) }}</b></span>
        <span>404 归属 <b>{{ (overview?.status_classes?.bare_server_404 || 0) + (overview?.status_classes?.framework_404 || 0) + (overview?.status_classes?.gateway_404 || 0) + (overview?.status_classes?.cdn_waf_404 || 0) }}</b></span>
        <span>301/跳转 <b>{{ overview?.status_classes?.redirect || 0 }}</b></span>
        <span>多版本 API <b>{{ overview?.version_coexistence_count || 0 }}</b></span>
        <span>JS 快照 <b>{{ overview?.js_snapshots || 0 }}</b></span>
        <span>黑名单规则 <b>{{ overview?.blacklist_count || 0 }}</b></span>
        <span>降噪规则 <b>{{ overview?.suppression_rules_count || 0 }}</b></span>
        <span>鉴权离群点 <b style="color:#dc2626">{{ overview?.auth_outliers || 0 }}</b></span>
      </div>
    </div>

    <!-- AI 跨节点攻击链推演 -->
    <div v-if="aiChains.length || aiChainLatestRun" class="card">
      <div class="card-head">
        <div>
          <div class="card-title">AI 跨节点攻击链推演（{{ aiChains.length }} 条串联链）</div>
          <div class="card-sub">
            将 SSO 家族、同机部署、测试↔生产镜像与 env_config 跨站引用的多个节点画像一次交给 LLM，推演跨信任边界的串联风险
            <span v-if="aiChainLatestRun"> · 最近批次：{{ aiChainLatestRun.status }} ({{ aiChainLatestRun.mode }})</span>
          </div>
        </div>
        <div style="display:flex;gap:6px">
          <el-button size="small" @click="refresh">刷新</el-button>
          <el-button size="small" type="warning" plain :loading="aiChainLoading" @click="runAiChainAuto">重新串联推演</el-button>
        </div>
      </div>
      <el-empty v-if="!aiChains.length" description="串联推演任务执行中或暂无足够连通节点，稍后点击「刷新」查看" :image-size="48" />
      <el-table v-else :data="aiChains" size="small" stripe max-height="360">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div style="padding:10px 18px;background:#f8fafc;font-size:12px;line-height:1.65">
              <div v-if="row.why_multi_node"><strong>为何需多节点联合发现：</strong>{{ row.why_multi_node }}</div>
              <div v-if="row.shared_state_or_token"><strong>共享状态 / 凭据 / 介质：</strong>{{ row.shared_state_or_token }}</div>
              <div v-if="(row.preconditions || []).length"><strong>前提条件：</strong>{{ row.preconditions.join('；') }}</div>
              <div v-if="(row.verification_steps || []).length" style="margin-top:4px">
                <strong>只读 / 授权核查步骤：</strong>
                <ol style="margin:4px 0 0 18px;padding:0">
                  <li v-for="(step, idx) in row.verification_steps" :key="idx">{{ step }}</li>
                </ol>
              </div>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="等级 / 模式" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="row.severity === 'critical' ? 'danger' : row.severity === 'high' ? 'warning' : 'info'">
              {{ row.severity === 'critical' ? '高危' : row.severity === 'high' ? '中高' : '中危' }}
            </el-tag>
            <div style="font-size:10px;color:#64748b;margin-top:2px">{{ row.mode === 'llm' ? `LLM (${row.model})` : '离线兜底' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="跨站攻击链与信任边界" min-width="340">
          <template #default="{ row }">
            <div style="font-weight:600;color:#0f172a">{{ row.chain_title }}</div>
            <div class="mono" style="font-size:11.5px;margin-top:2px">
              <template v-for="(u, idx) in (row.node_sequence || [])" :key="u + idx">
                <span v-if="idx > 0" style="color:#94a3b8"> → </span>
                <a
                  v-if="aiChainUrlMap[u]"
                  href="javascript:void(0)"
                  style="color:#0284c7;text-decoration:none"
                  @click="emit('open-node', aiChainUrlMap[u])"
                >{{ u.replace(/^https?:\/\//, '') }}</a>
                <span v-else>{{ u.replace(/^https?:\/\//, '') }}</span>
              </template>
            </div>
            <div v-if="row.trust_boundary_crossed" style="font-size:11px;color:#475569;margin-top:2px">
              边界跨越：{{ row.trust_boundary_crossed }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="关联依据" min-width="150">
          <template #default="{ row }">
            <span v-for="rt in (row.reason_tags || []).slice(0, 3)" :key="rt" class="reason-tag">{{ rt }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="150" fixed="right">
          <template #default="{ row }">
            <el-button v-if="row.entry_node_id" size="small" link type="primary" @click="emit('open-graph', row.entry_node_id)">看图</el-button>
            <el-button v-if="row.entry_node_id" size="small" link type="warning" @click="quickChainFeedback(row, 'needs_recheck')">复核</el-button>
            <el-button v-if="row.entry_node_id" size="small" link type="info" @click="quickChainFeedback(row, 'false_positive')">误报</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 图谱级攻击路径自动合成 (v3.2) -->
    <div v-if="attackPaths.length" class="card">
      <div class="card-head">
        <div>
          <div class="card-title">图谱攻击路径自动合成（{{ attackPaths.length }} 条高优路径）</div>
          <div class="card-sub">基于同机部署、测试↔生产镜像、同族鉴权离群与 C→B 端白盒关联自动推理出的跨节点切入路径</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <el-button size="small" :type="attackPathFilter === 'all' ? 'primary' : 'default'" @click="attackPathFilter = 'all'">全部 ({{ attackPaths.length }})</el-button>
          <el-button
            v-for="(cnt, pat) in attackPathsByPattern"
            :key="pat"
            size="small"
            :type="attackPathFilter === pat ? 'primary' : 'default'"
            @click="attackPathFilter = String(pat)"
          >
            {{ ATTACK_PATH_PATTERN_LABEL[pat] || pat }} ({{ cnt }})
          </el-button>
        </div>
      </div>
      <el-table :data="filteredAttackPaths" size="small" stripe max-height="300">
        <el-table-column label="评分" width="84">
          <template #default="{ row }">
            <el-tag size="small" :type="row.severity === 'critical' ? 'danger' : 'warning'">
              {{ row.score }} · {{ row.severity === 'critical' ? '高危' : '中危' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="路径类型" width="130">
          <template #default="{ row }">
            <el-tag size="small" effect="plain">{{ ATTACK_PATH_PATTERN_LABEL[row.pattern] || row.pattern }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="切入入口 → 关联目标" min-width="300">
          <template #default="{ row }">
            <div class="mono" style="font-size:12px">
              <a href="javascript:void(0)" style="color:#0284c7;text-decoration:none" @click="emit('open-node', row.entry.id)">{{ row.entry.url }}</a>
              <span v-if="row.target.id !== row.entry.id" style="color:#64748b"> → </span>
              <a v-if="row.target.id !== row.entry.id" href="javascript:void(0)" style="color:#b91c1c;text-decoration:none" @click="emit('open-node', row.target.id)">{{ row.target.url }}</a>
            </div>
            <div style="font-size:11px;color:#64748b;margin-top:2px">{{ row.next_step }}</div>
          </template>
        </el-table-column>
        <el-table-column label="关键依据" min-width="200">
          <template #default="{ row }">
            <span v-for="sig in (row.signals || []).slice(0, 4)" :key="sig" class="reason-tag">{{ sig }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="150" fixed="right">
          <template #default="{ row }">
            <el-button size="small" link type="primary" @click="emit('open-graph', row.entry.id)">看图</el-button>
            <el-button size="small" link type="warning" @click="quickPathFeedback(row, 'needs_recheck')">复核</el-button>
            <el-button size="small" link type="info" @click="quickPathFeedback(row, 'false_positive')">误报</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 最核心：哪些资产有价值、为什么 -->
    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title">重点高价值资产 Top 10（为什么值得优先看）</div>
          <div class="card-sub">按综合价值分自动排序，直接列出每项资产的加分与降权理由，帮你快速锁定最值得跟进的目标</div>
        </div>
        <div style="display:flex;gap:8px">
          <el-button size="small" @click="refresh">刷新</el-button>
          <el-button size="small" type="primary" plain @click="emit('navigate', 'assets')">全部资产 →</el-button>
        </div>
      </div>
      <el-empty v-if="topAssets.length === 0" description="当前项目还没有服务资产，先去「导入资产与任务」添加目标吧" :image-size="64">
        <el-button type="primary" size="small" @click="emit('navigate', 'runs')">去导入资产</el-button>
      </el-empty>
      <el-table v-else :data="topAssets" size="small" stripe @row-click="(row: any) => emit('open-node', row.id)" style="cursor:pointer">
        <el-table-column label="价值分" width="95" sortable prop="priority_score">
          <template #default="{ row }">
            <span
              class="score-pill"
              :style="{ color: scoreLevel(row.priority_score || 0).color, background: scoreLevel(row.priority_score || 0).bg }"
            >
              {{ row.priority_score || 0 }} · {{ scoreLevel(row.priority_score || 0).label }}
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="canonical_key" label="资产地址" min-width="180" class-name="mono" show-overflow-tooltip />
        <el-table-column label="类别 / 存活" width="120">
          <template #default="{ row }">
            <div style="font-size:12px;color:#334155">{{ lbl(CATEGORY_LABEL, row.asset_category) }}</div>
            <el-tag
              size="small"
              :type="row.liveness_tier === 'biz_alive' ? 'success' : row.liveness_tier === 'auth_gated' ? 'warning' : 'info'"
              style="margin-top:2px"
            >
              {{ lbl(LIVENESS_LABEL, row.liveness_tier) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="为什么有价值（打分理由）" min-width="340">
          <template #default="{ row }">
            <template v-if="row.priority_reasons?.length">
              <span
                v-for="r in row.priority_reasons"
                :key="r"
                class="reason-tag"
                :class="{ neg: !formatPriorityReason(r).positive }"
              >
                {{ formatPriorityReason(r).text }}
              </span>
            </template>
            <span v-else style="color:#94a3b8;font-size:12px">基础发现资产，暂无特殊高危加分项</span>
          </template>
        </el-table-column>
        <el-table-column label="研判" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="TRIAGE_TYPE[row.triage_status] || 'info'">
              {{ lbl(TRIAGE_LABEL, row.triage_status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="115" fixed="right">
          <template #default="{ row }">
            <el-button size="small" link type="primary" @click.stop="emit('open-node', row.id)">详情</el-button>
            <el-button size="small" link type="info" @click.stop="emit('open-graph', row.id)">图谱</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 今日变化 -->
    <div class="card">
      <div class="card-head" style="margin-bottom:6px">
        <div style="flex:1;min-width:260px">
          <el-tabs v-model="changeTab">
            <el-tab-pane :label="`即时高危信号 · 未读 ${overview?.instant_unread || 0}`" name="instant" />
            <el-tab-pane :label="`每日巡检摘要 · 未读 ${overview?.daily_digest_unread || 0}`" name="daily_digest" />
          </el-tabs>
        </div>
        <el-button size="small" @click="refresh">刷新</el-button>
      </div>

      <el-table :data="changes" size="small" stripe max-height="360">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div style="padding:10px 18px;background:#f8fafc">
              <div v-if="row.change_type === 'js_bundle_changed'">
                <div style="font-weight:600;margin-bottom:6px">JS 脚本变更明细</div>
                <div v-if="row.diff?.added_endpoints?.length">
                  新增接口：<span v-for="ep in row.diff.added_endpoints" :key="ep" class="diff-add mono">+ {{ ep }}</span>
                </div>
                <div v-if="row.diff?.removed_endpoints?.length">
                  移除接口：<span v-for="ep in row.diff.removed_endpoints" :key="ep" class="diff-del mono">- {{ ep }}</span>
                </div>
                <div v-if="row.diff?.added_env_hosts?.length">
                  新增环境域：<span v-for="h in row.diff.added_env_hosts" :key="h" class="diff-add mono">+ {{ h }}</span>
                </div>
                <div v-if="row.diff?.added_routes?.length">
                  新增路由：<span v-for="r in row.diff.added_routes" :key="r" class="diff-add mono">+ {{ r }}</span>
                </div>
                <div v-if="row.diff?.added_sourcemap_sources?.length">
                  新增源码映射：<span v-for="s in row.diff.added_sourcemap_sources" :key="s" class="diff-add mono">+ {{ s }}</span>
                </div>
              </div>
              <pre v-else class="mono" style="margin:0;white-space:pre-wrap">{{ JSON.stringify(row.diff, null, 2) }}</pre>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="等级" width="95">
          <template #default="{ row }">
            <el-tag :type="SEVERITY_TYPE[row.severity] || 'info'" size="small">{{ lbl(SEVERITY_LABEL, row.severity) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="变化类型" width="150">
          <template #default="{ row }">{{ lbl(CHANGE_TYPE_LABEL, row.change_type) }}</template>
        </el-table-column>
        <el-table-column prop="summary" label="变更说明" min-width="220" show-overflow-tooltip />
        <el-table-column label="状态" width="75">
          <template #default="{ row }">
            <el-tag v-if="row.acknowledged" size="small" type="success">已读</el-tag>
            <el-tag v-else size="small" type="warning">未读</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="145">
          <template #default="{ row }">
            <el-button v-if="!row.acknowledged" size="small" link type="primary" @click="ack(row.id)">标记已读</el-button>
            <el-button size="small" link type="info" @click="muteRule(row)">静默同类</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 底部紧凑双列：跨项目重叠 + 种子展开统计 -->
    <div class="two-col-grid">
      <div class="card" style="margin-bottom:0">
        <div class="card-head">
          <div>
            <div class="card-title">跨项目共享重叠提醒</div>
            <div class="card-sub">不同项目共用同一非高扇出 IP 或 TLS 证书，提示潜在关联资产</div>
          </div>
        </div>
        <el-empty v-if="overlaps.length === 0" description="暂无跨项目共享 IP / 证书" :image-size="52" />
        <el-table v-else :data="overlaps" size="small" max-height="220">
          <el-table-column label="类型" width="70">
            <template #default="{ row }">{{ lbl(KIND_LABEL, row.kind) }}</template>
          </el-table-column>
          <el-table-column prop="canonical_key" label="共享标识" min-width="130" class-name="mono" />
          <el-table-column prop="project_count" label="涉及项目" width="80" />
          <el-table-column label="项目名称" min-width="150">
            <template #default="{ row }">
              <el-tag
                v-for="p in row.projects"
                :key="p"
                size="small"
                effect="light"
                style="margin:2px 4px 2px 0;color:#0369a1;border-color:#bae6fd;background:#e0f2fe"
              >
                {{ p }}
              </el-tag>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="card" style="margin-bottom:0">
        <div class="card-head">
          <div>
            <div class="card-title">最近一轮种子展开统计</div>
            <div class="card-sub">每个初始种子自动裂变出多少关联节点、新服务和新接口</div>
          </div>
        </div>
        <el-empty v-if="fanoutRows.length === 0" description="执行一次扫描后显示展开效果" :image-size="52" />
        <el-table v-else :data="fanoutRows" size="small" max-height="220">
          <el-table-column prop="seed" label="初始种子" class-name="mono" show-overflow-tooltip />
          <el-table-column prop="discovered_nodes" label="裂变节点" width="85" />
          <el-table-column prop="new_services" label="新服务" width="75" />
          <el-table-column prop="new_endpoints" label="新接口" width="75" />
        </el-table>
      </div>
    </div>
  </div>
</template>
