<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import cytoscape from 'cytoscape'
import { api } from '../api'
import {
  AUTH_LABEL,
  BASELINE_LABEL,
  BLOCK_LAYER_LABEL,
  B_FEATURE_LABEL,
  CATEGORY_LABEL,
  EDGE_REL_LABEL,
  KIND_LABEL,
  LIVENESS_LABEL,
  SIDE_LABEL,
  STATUS_CLASS_LABEL,
  TRIAGE_LABEL,
  formatPriorityReason,
  lbl,
  scoreLevel,
} from '../labels'

const props = defineProps<{ projectId: string; focusNodeId?: string }>()
const emit = defineEmits<{
  (e: 'cleared-focus'): void
  (e: 'open-graph', nodeId: string): void
  (e: 'go-import'): void
}>()

const rows = ref<any[]>([])
const total = ref(0)
const loading = ref(false)
const activeCapsule = ref('')
const q = ref('')
const kind = ref('service')
const onlyRep = ref(true)
const hideSuppressed = ref(true)
const includeInferred = ref(false)
const triageFilter = ref('')
const aiRiskTags = ref<string[]>([])
const aiRiskTagOptions = [
  { value: 'auth_bypass_hint', label: '鉴权绕过线索' },
  { value: 'console_exposed', label: '管控台暴露' },
  { value: 'b_side_exposed', label: 'B 端暴露' },
  { value: 'origin_exposure', label: '源站暴露' },
  { value: 'legacy_api', label: '老旧接口' },
  { value: 'sourcemap_leak', label: 'SourceMap 泄露' },
  { value: 'shadow_asset', label: '影子资产' },
  { value: 'cors_risk', label: 'CORS 风险' },
  { value: 'secret_exposure', label: '凭据线索' },
  { value: 'version_auth_gap', label: '版本鉴权落差' },
]

const drawerOpen = ref(false)
const drawerTab = ref('overview')
const detail = ref<any>(null)
const editTriage = ref('untriaged')
const editTags = ref('')
const editNote = ref('')
const selectedRows = ref<any[]>([])
const pivotPlugin = ref('mapping_fofa')
const miniCyEl = ref<HTMLElement | null>(null)
let miniCy: cytoscape.Core | null = null
let miniRO: ResizeObserver | null = null
let miniLastW = 0

const triageOptions = ['untriaged', 'watching', 'investigating', 'reported', 'ignored']
const kindOptions = ['service', 'domain', 'ip', 'cert', 'endpoint', 'js_asset', 'clue']

const capsules = [
  { key: '', label: '全部' },
  { key: 'shadow', label: '影子资产' },
  { key: 'console', label: '管控台与冷门端口' },
  { key: 'bare_502', label: '裸中间件 · 502' },
  { key: 'custom', label: '二开偏差' },
  { key: 'legacy', label: '非生产 · 老系统' },
  { key: 'proxy', label: '反代与源站候选' },
  { key: 'cb', label: '前后台串联' },
  { key: 'docs', label: '接口文档 · SourceMap' },
  { key: 'auth_outlier', label: '鉴权异常子系统' },
  { key: 'edge_side', label: '同证/旁站边缘' },
  { key: 'vuln_ip', label: '非CDN高危IP' },
  { key: 'ai_high_risk', label: 'AI 高危线索' },
  { key: 'js_secrets', label: 'JS 密钥线索' },
  { key: 'tarpit', label: 'Tarpit 疑似噪音' },
]

async function fetchNodes() {
  if (!props.projectId) return
  loading.value = true
  try {
    const params: Record<string, any> = {
      kind: kind.value || undefined,
      q: q.value || undefined,
      only_rep: kind.value === 'service' && onlyRep.value ? true : undefined,
      hide_suppressed: hideSuppressed.value,
      hide_tarpit: activeCapsule.value !== 'tarpit' && hideSuppressed.value,
      include_inferred: includeInferred.value,
      triage_status: triageFilter.value || undefined,
      limit: 150,
    }
    if (activeCapsule.value === 'shadow') params.is_shadow_candidate = true
    if (activeCapsule.value === 'console') params.asset_category = 'ops_console,monitoring_apm,registry_config,mq_console,cicd,debug_metrics,db_ui,unknown_edge'
    if (activeCapsule.value === 'bare_502') params.status_class = 'bare_server_404'
    if (activeCapsule.value === 'custom') params.has_customization = true
    if (activeCapsule.value === 'legacy') params.min_legacy_score = 20
    if (activeCapsule.value === 'proxy') params.asset_category = 'api_gateway'
    if (activeCapsule.value === 'cb') params.side_tag = 'b_side'
    if (activeCapsule.value === 'docs') params.has_openapi_or_sourcemap = true
    if (activeCapsule.value === 'auth_outlier') params.auth_outlier = true
    if (activeCapsule.value === 'edge_side') {
      params.kind = 'service'
      params.only_rep = undefined
      params.in_scope = false
      params.edge_side_site = true
      params.hide_suppressed = false
    }
    if (activeCapsule.value === 'vuln_ip') {
      params.kind = 'ip'
      params.only_rep = undefined
      params.non_cdn_vuln_ip = true
      params.hide_suppressed = false
    }
    if (activeCapsule.value === 'ai_high_risk') {
      params.kind = 'service'
      params.only_rep = undefined
      params.ai_high_risk = true
      if (aiRiskTags.value.length) params.ai_risk_tag = aiRiskTags.value.join(',')
    }
    if (activeCapsule.value === 'js_secrets') {
      params.kind = 'service'
      params.only_rep = undefined
      params.has_js_secrets = true
    }
    if (activeCapsule.value === 'tarpit') {
      params.kind = 'service'
      params.only_rep = undefined
      params.tarpit_suspected = true
      params.hide_suppressed = false
      params.hide_tarpit = false
    }

    const res = await api.listNodes(props.projectId, params)
    rows.value = res.items
    total.value = res.total
  } finally {
    loading.value = false
  }
}

watch(
  () => [props.projectId, activeCapsule.value, kind.value, onlyRep.value, hideSuppressed.value, includeInferred.value, triageFilter.value, aiRiskTags.value.join(',')],
  fetchNodes,
  { immediate: true },
)

async function openDrawer(row: any) {
  detail.value = await api.getNode(row.id)
  editTriage.value = detail.value.triage_status
  editTags.value = (detail.value.tags || []).join(', ')
  editNote.value = detail.value.user_note || ''
  drawerTab.value = 'overview'
  drawerOpen.value = true
}

watch(
  () => props.focusNodeId,
  async (nid) => {
    if (nid) {
      await openDrawer({ id: nid })
      emit('cleared-focus')
    }
  },
  { immediate: true },
)

async function saveTriage() {
  if (!detail.value) return
  const tags = editTags.value.split(/[,，]+/).map((s) => s.trim()).filter(Boolean)
  await api.patchNode(detail.value.id, { triage_status: editTriage.value, tags, user_note: editNote.value })
  ElMessage.success('研判信息已保存')
  detail.value.triage_status = editTriage.value
  detail.value.tags = tags
  detail.value.user_note = editNote.value
  fetchNodes()
}

async function submitFeedback(verdict: 'confirmed_vuln' | 'false_positive' | 'needs_recheck') {
  if (!detail.value) return
  try {
    const updated = await api.submitVerificationFeedback(detail.value.id, {
      verdict,
      source: 'ui_analyst',
      note: editNote.value || '',
    })
    detail.value = { ...detail.value, ...updated }
    editTriage.value = updated.triage_status || editTriage.value
    ElMessage.success(verdict === 'confirmed_vuln' ? '已回写验证结论：有效漏洞 (+20)' : verdict === 'false_positive' ? '已回写验证结论：误报 (-25)' : '已标记需复测')
    fetchNodes()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '提交验证反馈失败')
  }
}

async function quickTriage(row: any, val: string) {
  await api.patchNode(row.id, { triage_status: val })
  row.triage_status = val
  ElMessage.success(`已改为「${lbl(TRIAGE_LABEL, val)}」`)
}

async function toggleStar(row: any) {
  await api.patchNode(row.id, { starred: !row.starred })
  row.starred = !row.starred
}

async function promoteOne(row: any) {
  try {
    const res = await api.promoteEdgeNodes(props.projectId, [row.id], true)
    ElMessage.success(`已纳入范围并入队探测（${res.promoted_count} 条）`)
    fetchNodes()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '纳入探测失败')
  }
}

async function promoteCurrentPage() {
  const ids = rows.value.filter((r: any) => !r.in_scope && r.kind === 'service').map((r: any) => r.id).slice(0, 50)
  if (!ids.length) {
    ElMessage.info('当前页没有待纳入的域外边缘服务')
    return
  }
  try {
    const res = await api.promoteEdgeNodes(props.projectId, ids, true)
    ElMessage.success(`已批量纳入 ${res.promoted_count} 条边缘服务并入队探测（跳过 ${res.skipped?.length || 0} 条）`)
    fetchNodes()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '批量纳入失败')
  }
}

async function reprobeUnknownNodes() {
  try {
    const res = await api.reprobeUnknown(props.projectId)
    if (!res.queued) ElMessage.info('当前项目没有待重探的 unknown 服务')
    else ElMessage.success(`已入队重探 ${res.queued} 个 unknown 服务（批次 ${res.run_id?.slice(0, 8)}）`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '重探 unknown 失败')
  }
}

function onSelectionChange(sel: any[]) {
  selectedRows.value = (sel || []).filter((r: any) => r.kind === 'service').slice(0, 6)
}

async function triggerAiChainSelected() {
  const ids = selectedRows.value.map((r: any) => r.id).slice(0, 6)
  if (ids.length < 2) {
    ElMessage.info('请先勾选 2–6 个服务节点')
    return
  }
  try {
    const res = await api.runAiChainAnalysis(props.projectId, { mode: 'manual', node_ids: ids })
    ElMessage.success(`已发起 ${ids.length} 个所选节点的 AI 串联推演（批次 ${String(res.run_id || '').slice(0, 8)}），请前往总览页查看结果`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起 AI 串联推演失败')
  }
}

async function muteNode(row: any) {
  await api.createSuppression({
    project_id: props.projectId,
    name: `隐藏-${row.canonical_key.slice(0, 28)}`,
    match_json: { kind: row.kind, key_regex: row.canonical_key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') },
    action: 'hide_in_default',
  })
  ElMessage.success('已加入降噪隐藏规则')
  fetchNodes()
}

async function triggerAiTriage() {
  if (!detail.value) return
  try {
    await api.runAiTriage(props.projectId, 1, detail.value.id)
    ElMessage.success('已提交该节点的 LLM 深挖任务，约 3–5 秒后刷新详情')
    window.setTimeout(async () => {
      if (detail.value) {
        const refreshed = await api.getNode(detail.value.id).catch(() => null)
        if (refreshed) detail.value = refreshed
      }
    }, 3500)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起 AI 深挖失败')
  }
}

async function triggerPivot(query: string) {
  if (!detail.value) return
  try {
    await api.pivotNode(detail.value.id, pivotPlugin.value, query)
    ElMessage.success('已提交测绘横向反查任务')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起反查失败，请先在系统配置中填写 API Key')
  }
}

async function renderMiniGraph() {
  if (!detail.value || !miniCyEl.value) return
  const g = await api.getGraph(props.projectId, { center: detail.value.id, hops: 1, limit: 40 })
  if (miniCy) {
    miniCy.destroy()
    miniCy = null
  }
  const elements = [
    ...g.nodes.map((n: any) => {
      const cleaned = String(n.canonical_key || '').replace(/^https?:\/\//, '')
      return {
        data: { id: n.id, label: cleaned.length > 20 ? cleaned.slice(0, 20) + '…' : cleaned, kind: n.kind },
      }
    }),
    ...g.edges.map((e: any) => ({
      data: { id: e.id, source: e.src_id, target: e.dst_id, label: lbl(EDGE_REL_LABEL, e.rel) },
    })),
  ]
  miniCy = cytoscape({
    container: miniCyEl.value,
    elements,
    layout: {
      name: 'concentric',
      animate: false,
      padding: 42,
      minNodeSpacing: 52,
      avoidOverlap: true,
      concentric: (node: any) => (node.id() === detail.value?.id ? 10 : 1),
      levelWidth: () => 1,
    },
    style: [
      {
        selector: 'node',
        style: {
          label: 'data(label)',
          'background-color': '#38bdf8',
          color: '#f8fafc',
          'font-size': '9px',
          'text-valign': 'bottom',
          'text-margin-y': 5,
          'text-background-color': '#0b1120',
          'text-background-opacity': 0.85,
          'text-background-padding': '2px',
          'text-background-shape': 'roundrectangle',
          width: 18,
          height: 18,
        },
      },
      {
        selector: `node[id = "${detail.value.id}"]`,
        style: { 'background-color': '#f97316', width: 24, height: 24 },
      },
      {
        selector: 'edge:selected, edge.hovered',
        style: { label: 'data(label)' },
      },
      {
        selector: 'edge',
        style: {
          label: '',
          'font-size': '8px',
          color: '#cbd5e1',
          'text-rotation': 'autorotate',
          'text-background-color': '#0b1120',
          'text-background-opacity': 0.85,
          'text-background-padding': '1px',
          'line-color': '#475569',
          'target-arrow-color': '#475569',
          'target-arrow-shape': 'triangle',
          'curve-style': 'bezier',
          width: 1.2,
        },
      },
    ],
  })
  requestAnimationFrame(() => {
    miniCy?.resize()
    miniCy?.fit(undefined, 30)
  })
  if (miniRO) miniRO.disconnect()
  miniLastW = miniCyEl.value.clientWidth
  miniRO = new ResizeObserver(() => {
    const w = miniCyEl.value?.clientWidth || 0
    if (miniCy && w > 0 && Math.abs(w - miniLastW) > 2) {
      miniLastW = w
      requestAnimationFrame(() => {
        miniCy?.resize()
        miniCy?.fit(undefined, 28)
      })
    }
  })
  miniRO.observe(miniCyEl.value)
}

onBeforeUnmount(() => {
  if (miniRO) miniRO.disconnect()
  if (miniCy) miniCy.destroy()
})

watch(drawerTab, async (t) => {
  if (t === 'history') {
    await nextTick()
    setTimeout(renderMiniGraph, 140)
  }
})

watch(drawerOpen, (open) => {
  if (!open && miniCy) {
    if (miniRO) miniRO.disconnect()
    miniCy.destroy()
    miniCy = null
  }
})
</script>

<template>
  <div>
    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title">全部资产清单</div>
          <div class="card-sub">默认按价值分倒序展示，表格直接显示「为什么有价值」；点击任意一行打开 5 页签详细画像</div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <el-button size="small" tag="a" :href="api.exportUrl(props.projectId, 'urls_txt')" target="_blank">导出存活 URL</el-button>
          <el-button size="small" tag="a" :href="api.exportUrl(props.projectId, 'domains_txt')" target="_blank">导出域名</el-button>
          <el-button size="small" tag="a" :href="api.exportUrl(props.projectId, 'csv')" target="_blank">导出 CSV</el-button>
          <el-button type="primary" size="small" @click="emit('go-import')">+ 导入资产</el-button>
        </div>
      </div>

      <div class="pill-bar">
        <div
          v-for="cap in capsules"
          :key="cap.key"
          class="pill"
          :class="{ active: activeCapsule === cap.key }"
          @click="activeCapsule = cap.key"
        >
          {{ cap.label }}
        </div>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px">
        <el-input v-model="q" placeholder="搜索域名、URL 或路径关键字" style="width:230px" clearable @keyup.enter="fetchNodes" />
        <el-select v-model="kind" style="width:120px">
          <el-option v-for="k in kindOptions" :key="k" :label="lbl(KIND_LABEL, k)" :value="k" />
        </el-select>
        <el-select v-model="triageFilter" placeholder="研判状态" clearable style="width:125px">
          <el-option v-for="st in triageOptions" :key="st" :label="lbl(TRIAGE_LABEL, st)" :value="st" />
        </el-select>
        <el-select
          v-if="activeCapsule === 'ai_high_risk'"
          v-model="aiRiskTags"
          multiple
          collapse-tags
          collapse-tags-tooltip
          clearable
          placeholder="按 risk_tags 细筛"
          style="width:210px"
        >
          <el-option v-for="rt in aiRiskTagOptions" :key="rt.value" :label="rt.label" :value="rt.value" />
        </el-select>
        <el-checkbox v-model="onlyRep" :disabled="kind !== 'service'">仅看每簇代表</el-checkbox>
        <el-checkbox v-model="hideSuppressed">隐藏已降噪项</el-checkbox>
        <el-checkbox v-model="includeInferred">包含推导资产</el-checkbox>
        <el-button type="primary" size="small" @click="fetchNodes">查询（共 {{ total }} 条）</el-button>
        <el-button v-if="kind === 'service' && selectedRows.length >= 2" type="warning" size="small" plain @click="triggerAiChainSelected">AI 串联所选 ({{ selectedRows.length }})</el-button>
        <el-button v-if="activeCapsule === 'edge_side' && rows.length" type="warning" size="small" @click="promoteCurrentPage">本页全部纳入探测</el-button>
        <el-button v-if="kind === 'service'" size="small" plain @click="reprobeUnknownNodes">重探 unknown</el-button>
      </div>

      <el-table :data="rows" v-loading="loading" size="small" stripe @selection-change="onSelectionChange" @row-click="openDrawer" style="cursor:pointer">
        <el-table-column v-if="kind === 'service'" type="selection" width="38" />
        <el-table-column width="40">
          <template #default="{ row }">
            <span @click.stop="toggleStar(row)" style="cursor:pointer;font-size:15px;color:#f59e0b">{{ row.starred ? '★' : '☆' }}</span>
          </template>
        </el-table-column>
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
        <el-table-column prop="canonical_key" label="资产标识 / 地址" min-width="220" class-name="mono" show-overflow-tooltip />
        <el-table-column label="存活 / 响应" width="150">
          <template #default="{ row }">
            <el-tag
              size="small"
              :type="row.liveness_tier === 'biz_alive' ? 'success' : row.liveness_tier === 'auth_gated' ? 'warning' : 'info'"
            >
              {{ lbl(LIVENESS_LABEL, row.liveness_tier) }}
            </el-tag>
            <div v-if="row.status_class && row.status_class !== 'unknown'" style="font-size:11px;color:#64748b;margin-top:2px">
              {{ lbl(STATUS_CLASS_LABEL, row.status_class) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="资产类别" width="110">
          <template #default="{ row }">{{ lbl(CATEGORY_LABEL, row.asset_category) }}</template>
        </el-table-column>
        <el-table-column label="为什么有价值（打分理由）" min-width="240">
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
            <span v-else-if="!row.props?.pivot_query && !row.props?.internetdb_vulns?.length && !row.props?.tcp_proto" style="color:#94a3b8;font-size:12px">-</span>
            <div v-if="row.props?.tcp_proto" style="font-size:11px;color:#0369a1;margin-top:2px">
              协议：{{ row.props.tcp_proto }}<span v-if="row.props?.http_status"> · {{ row.props.http_status }}</span><span v-if="row.props?.tcp_banner"> · {{ row.props.tcp_banner }}</span>
            </div>
            <div v-if="row.props?.pivot_query && !row.in_scope" style="font-size:11px;color:#7c3aed;margin-top:2px">
              边缘来源：{{ row.props.pivot_query }}
            </div>
            <div v-if="row.props?.internetdb_ports?.length" style="font-size:11px;color:#475569;margin-top:2px">
              端口：{{ row.props.internetdb_ports.slice(0, 10).join(', ') }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="标记" width="130">
          <template #default="{ row }">
            <el-tag v-if="row.is_shadow_candidate" size="small" type="warning" style="margin:2px">影子</el-tag>
            <el-tag v-if="row.is_inferred" size="small" type="info" style="margin:2px">推导</el-tag>
            <el-tag v-if="row.legacy_score >= 40" size="small" type="danger" style="margin:2px">老旧 {{ row.legacy_score }}</el-tag>
            <el-tag v-if="row.props?.internetdb_vulns?.length && !row.props?.cdn_waf_vendor" size="small" type="danger" style="margin:2px">CVE ×{{ row.props.internetdb_vulns.length }}</el-tag>
            <el-tag v-else-if="row.props?.cdn_waf_vendor && row.kind === 'ip'" size="small" type="info" style="margin:2px">CDN·{{ row.props.cdn_waf_vendor }}</el-tag>
            <el-tag v-if="!row.in_scope && row.kind === 'service'" size="small" type="warning" style="margin:2px">域外边缘</el-tag>
            <el-tag v-if="row.props?.verified_origins?.length" size="small" type="danger" style="margin:2px">已验源站 ×{{ row.props.verified_origins.length }}</el-tag>
            <el-tag v-if="row.props?.meta_clues?.length" size="small" type="success" style="margin:2px">元线索 ×{{ row.props.meta_clues.length }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="研判状态" width="120" @click.stop>
          <template #default="{ row }">
            <el-select :model-value="row.triage_status" size="small" @click.stop @change="(v: string) => quickTriage(row, v)">
              <el-option v-for="st in triageOptions" :key="st" :label="lbl(TRIAGE_LABEL, st)" :value="st" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="165" fixed="right">
          <template #default="{ row }">
            <el-button v-if="!row.in_scope && row.kind === 'service'" size="small" link type="warning" @click.stop="promoteOne(row)">纳入探测</el-button>
            <el-button size="small" link type="primary" @click.stop="emit('open-graph', row.id)">图谱</el-button>
            <el-button size="small" link type="info" @click.stop="muteNode(row)">隐藏</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-drawer v-model="drawerOpen" size="60%" :title="detail ? `${lbl(KIND_LABEL, detail.kind)} · ${detail.canonical_key}` : '资产详情'">
      <el-tabs v-if="detail" v-model="drawerTab">
        <el-tab-pane label="概览与打分" name="overview">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;margin-bottom:14px">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
              <span
                class="score-pill"
                :style="{ color: scoreLevel(detail.priority_score || 0).color, background: scoreLevel(detail.priority_score || 0).bg }"
              >
                价值分 {{ detail.priority_score || 0 }} · {{ scoreLevel(detail.priority_score || 0).label }}
              </span>
              <span style="font-size:12px;color:#64748b">{{ lbl(CATEGORY_LABEL, detail.asset_category) }} / {{ lbl(LIVENESS_LABEL, detail.liveness_tier) }}</span>
            </div>
            <div v-if="detail.priority_reasons?.length">
              <span
                v-for="r in detail.priority_reasons"
                :key="r"
                class="reason-tag"
                :class="{ neg: !formatPriorityReason(r).positive }"
              >
                {{ formatPriorityReason(r).text }}
              </span>
            </div>
            <div v-else style="font-size:12px;color:#64748b">当前资产暂无额外加分理由。</div>
          </div>

          <el-form label-width="95px" size="small">
            <el-form-item label="研判状态">
              <el-select v-model="editTriage">
                <el-option v-for="st in triageOptions" :key="st" :label="lbl(TRIAGE_LABEL, st)" :value="st" />
              </el-select>
            </el-form-item>
            <el-form-item label="自定义标签"><el-input v-model="editTags" placeholder="多个标签用逗号分隔，例如：重点关注, 后台" /></el-form-item>
            <el-form-item label="排查备注"><el-input v-model="editNote" type="textarea" :rows="3" placeholder="记录你的分析结论或下一步计划" /></el-form-item>
            <el-form-item>
              <el-button type="primary" @click="saveTriage">保存研判记录</el-button>
              <el-button v-if="detail.kind === 'service'" type="danger" plain @click="submitFeedback('confirmed_vuln')">验证确认漏洞 (+20)</el-button>
              <el-button v-if="detail.kind === 'service'" type="info" plain @click="submitFeedback('false_positive')">标记误报 (-25)</el-button>
              <el-button v-if="detail.kind === 'service'" type="warning" plain @click="submitFeedback('needs_recheck')">需复核</el-button>
            </el-form-item>
          </el-form>

          <div v-if="(detail.props?.verification_feedback || []).length" style="margin-top:10px;padding:10px 12px;border-radius:8px;background:#f0fdf4;border:1px solid #bbf7d0;font-size:12px">
            <div style="font-weight:600;color:#166534;margin-bottom:4px">验证闭环反馈记录（最新 {{ detail.props.verification_feedback.length }} 条）</div>
            <div v-for="(fb, idx) in detail.props.verification_feedback.slice(-3).reverse()" :key="idx" style="margin-bottom:3px;color:#334155">
              <el-tag size="small" :type="fb.verdict === 'confirmed_vuln' ? 'danger' : fb.verdict === 'false_positive' ? 'info' : 'warning'" style="margin-right:6px">
                {{ fb.verdict === 'confirmed_vuln' ? '确认漏洞' : fb.verdict === 'false_positive' ? '确认误报' : '待复测' }}
              </el-tag>
              <span v-if="fb.vuln_class" class="mono" style="margin-right:6px">{{ fb.vuln_class }}</span>
              <span>{{ fb.note || fb.evidence_ref || fb.source }}</span>
              <span style="color:#94a3b8;margin-left:6px">{{ (fb.recorded_at || '').slice(0, 16) }}</span>
            </div>
          </div>

          <div v-if="(detail.props?.console_harvest_sources || []).length" style="margin-top:14px;padding:10px 12px;border-radius:8px;background:#fef3c7;border:1px solid #fcd34d;font-size:12px">
            <div style="font-weight:600;color:#92400e;margin-bottom:4px">管控台只读二次抽取清单（共 {{ detail.props?.console_harvest_count || 0 }} 条）</div>
            <el-tag v-for="src in detail.props.console_harvest_sources" :key="src" size="small" type="warning" style="margin:2px">{{ src }}</el-tag>
          </div>

          <div v-if="detail.kind === 'service'" style="margin-top:16px;padding-top:14px;border-top:1px solid #e2e8f0">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
              <div style="font-weight:600">LLM 深挖（AI 研判）</div>
              <el-button size="small" type="primary" plain @click="triggerAiTriage">深挖此节点</el-button>
            </div>
            <div v-if="detail.props?.ai_analysis" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px;font-size:12px;line-height:1.6">
              <div style="margin-bottom:4px">
                <el-tag size="small" :type="detail.props.ai_analysis.mode === 'llm' ? 'success' : 'info'" style="margin-right:6px">
                  {{ detail.props.ai_analysis.mode === 'llm' ? `LLM (${detail.props.ai_analysis.model})` : '离线启发式' }}
                </el-tag>
                <span>{{ detail.props.ai_analysis.summary }}</span>
              </div>
              <div style="color:#475569"><strong>鉴权：</strong>{{ detail.props.ai_analysis.auth_assessment }}</div>
              <ul v-if="(detail.props.ai_analysis.next_checks || []).length" style="margin:4px 0 0 18px;padding:0;color:#334155">
                <li v-for="(c, i) in detail.props.ai_analysis.next_checks" :key="i">{{ c }}</li>
              </ul>
            </div>
            <div v-else style="font-size:12px;color:#94a3b8">暂未分析，点击右上角「深挖此节点」生成结构化研判简报。</div>
          </div>

          <div v-if="detail.props?.pivot_queries" style="margin-top:16px;padding-top:14px;border-top:1px solid #e2e8f0">
            <div style="font-weight:600;margin-bottom:8px">一键横向测绘反查</div>
            <div style="font-size:12px;color:#64748b;margin-bottom:8px">根据当前资产的指纹/证书语法，直接调用测绘平台查找同源资产：</div>
            <el-select v-model="pivotPlugin" size="small" style="margin-bottom:8px;width:180px">
              <el-option label="全部已启用（并发合并）" value="__all__" />
              <el-option label="FOFA 空间测绘" value="mapping_fofa" />
              <el-option label="Hunter 鹰图" value="mapping_hunter" />
              <el-option label="Quake 360" value="mapping_quake" />
              <el-option label="Shodan 测绘" value="mapping_shodan" />
            </el-select>
            <div v-for="(qs, eng) in detail.props.pivot_queries" :key="eng" style="margin-bottom:6px">
              <span style="font-size:12px;color:#64748b;margin-right:8px">{{ eng }}：</span>
              <el-tag v-for="qy in qs" :key="qy" size="small" class="mono" style="margin:2px;cursor:pointer" @click="triggerPivot(qy)">
                {{ qy }} · 点击反查
              </el-tag>
            </div>
          </div>
        </el-tab-pane>

        <el-tab-pane label="响应与反代画像" name="proxy">
          <el-alert
            v-if="detail.props?.dns_fake_ip"
            title="检测到代理 Fake-IP (198.18.0.0/15)：该次连接可能受本地 VPN 虚拟网卡劫持影响，已启用 DoH 兜底。"
            type="warning"
            :closable="false"
            show-icon
            style="margin-bottom:10px"
          />
          <el-descriptions :column="2" border size="small">
            <el-descriptions-item label="响应分类">{{ lbl(STATUS_CLASS_LABEL, detail.status_class) }}</el-descriptions-item>
            <el-descriptions-item label="拦截层级">{{ lbl(BLOCK_LAYER_LABEL, detail.props?.block_layer || 'none') }}</el-descriptions-item>
            <el-descriptions-item label="404/403 基线模式">{{ lbl(BASELINE_LABEL, detail.baseline_mode) }}</el-descriptions-item>
            <el-descriptions-item label="连接/子状态">{{ detail.props?.error_reason || detail.props?.http_substate || '-' }}</el-descriptions-item>
            <el-descriptions-item label="页面标题">{{ detail.props?.title || '-' }}</el-descriptions-item>
            <el-descriptions-item label="TCP 协议横幅">{{ detail.props?.tcp_banner || '-' }}</el-descriptions-item>
            <el-descriptions-item label="允许的 HTTP 方法" :span="2">{{ (detail.props?.allow_methods || []).join(', ') || '-' }}</el-descriptions-item>
            <el-descriptions-item label="疑似源站 IP" :span="2">{{ (detail.props?.proxy_profile?.origin_candidates || []).join(', ') || '-' }}</el-descriptions-item>
            <el-descriptions-item label="二开/定制偏差证据" :span="2">{{ (detail.props?.customization_evidence || []).join(' | ') || '-' }}</el-descriptions-item>
            <el-descriptions-item label="老旧系统线索" :span="2">{{ (detail.props?.legacy_hints || []).join(' | ') || '-' }}</el-descriptions-item>
            <el-descriptions-item label="默认核查面建议" :span="2">{{ (detail.props?.tech_surface_hints || []).join(', ') || '-' }}</el-descriptions-item>
          </el-descriptions>
          <div style="margin-top:12px;font-weight:600">反向代理画像</div>
          <pre class="mono" style="background:#f8fafc;padding:10px;border-radius:6px;border:1px solid #e2e8f0">{{ JSON.stringify(detail.props?.proxy_profile || {}, null, 2) }}</pre>
        </el-tab-pane>

        <el-tab-pane label="前端反推与接口目录" name="frontend">
          <div v-if="detail.frontend_whitebox_summary" style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">
            <el-tag size="small" :type="(detail.frontend_whitebox_summary.whitelist_paths || []).length ? 'success' : 'info'">
              白名单路径 {{ (detail.frontend_whitebox_summary.whitelist_paths || []).length }}
            </el-tag>
            <el-tag size="small" :type="detail.frontend_whitebox_summary.env_config_count ? 'warning' : 'info'">
              多环境配置 {{ detail.frontend_whitebox_summary.env_config_count || 0 }}
            </el-tag>
            <el-tag size="small" :type="detail.frontend_whitebox_summary.error_code_count ? 'warning' : 'info'">
              错误码字典 {{ detail.frontend_whitebox_summary.error_code_count || 0 }}
            </el-tag>
            <el-tag size="small" :type="(detail.frontend_whitebox_summary.callback_params || []).length ? 'primary' : 'info'">
              回调参数 {{ (detail.frontend_whitebox_summary.callback_params || []).length }}
            </el-tag>
            <el-tag v-if="detail.frontend_whitebox_summary.is_microapp_entry" size="small" type="danger">微前端入口</el-tag>
            <el-tag v-if="detail.frontend_whitebox_summary.role_cb_hint" size="small" type="danger">前端权限+后台线索</el-tag>
          </div>
          <div v-if="(detail.props?.frontend_intel?.auth_profile?.whitelist_paths || []).length" style="margin-bottom:10px">
            <div style="font-weight:600;margin-bottom:4px">前端鉴权白名单路径（whitelist_paths）</div>
            <el-tag v-for="wp in detail.props.frontend_intel.auth_profile.whitelist_paths" :key="wp" size="small" type="success" class="mono" style="margin:2px">{{ wp }}</el-tag>
          </div>
          <div v-if="(detail.props?.frontend_intel?.error_code_dict || []).length" style="margin-bottom:10px">
            <div style="font-weight:600;margin-bottom:4px">提取到的业务错误码字典</div>
            <el-table :data="detail.props.frontend_intel.error_code_dict" size="small" border max-height="160">
              <el-table-column prop="code" label="错误码" width="110" class-name="mono" />
              <el-table-column prop="msg" label="提示文案" />
            </el-table>
          </div>
          <div style="font-weight:600;margin-bottom:6px">完整前端情报摘要（认证方式 / 环境配置 / 第三方 SDK / 回调参数）</div>
          <pre class="mono" style="background:#f8fafc;padding:10px;border-radius:6px;border:1px solid #e2e8f0;max-height:240px;overflow:auto">{{ JSON.stringify(detail.props?.frontend_intel || {}, null, 2) }}</pre>
          <div style="margin-top:12px;font-weight:600;margin-bottom:4px">提取到的前端路由表</div>
          <div v-if="(detail.props?.frontend_routes || []).length">
            <el-tag v-for="rt in detail.props.frontend_routes" :key="rt" size="small" class="mono" style="margin:2px">{{ rt }}</el-tag>
          </div>
          <div v-else style="color:#94a3b8;font-size:12px">暂无路由记录</div>
          <div v-if="(detail.props?.sourcemap_comment_hints || []).length" style="margin-top:12px">
            <div style="font-weight:600;margin-bottom:4px">SourceMap 敏感注释线索</div>
            <el-table :data="detail.props.sourcemap_comment_hints.slice(0, 30)" size="small" max-height="180" stripe>
              <el-table-column prop="kind" label="类型" width="110" />
              <el-table-column prop="source" label="文件" width="180" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="snippet" label="摘要" class-name="mono" show-overflow-tooltip />
            </el-table>
          </div>
          <div style="margin-top:12px;font-weight:600;margin-bottom:4px">SourceMap 源码目录</div>
          <div v-if="(detail.props?.sourcemap_sources || []).length">
            <el-tag v-for="sm in detail.props.sourcemap_sources" :key="sm" size="small" type="warning" class="mono" style="margin:2px">{{ sm }}</el-tag>
          </div>
          <div v-else style="color:#94a3b8;font-size:12px">未发现暴露的 SourceMap</div>
        </el-tab-pane>

        <el-tab-pane label="前后台与子系统" name="cb">
          <el-descriptions :column="2" border size="small">
            <el-descriptions-item label="前后台定位">{{ lbl(SIDE_LABEL, detail.side_tag) }}</el-descriptions-item>
            <el-descriptions-item label="认证方式">{{ lbl(AUTH_LABEL, detail.auth_scheme) }}</el-descriptions-item>
            <el-descriptions-item label="微前端主入口">{{ detail.props?.is_microapp_entry ? '是' : '否' }}</el-descriptions-item>
            <el-descriptions-item label="鉴权异常离群点">
              <el-tag v-if="detail.props?.auth_inconsistency_outlier" size="small" type="danger">是（重点核查）</el-tag>
              <span v-else>否</span>
            </el-descriptions-item>
            <el-descriptions-item label="后台高危功能特征" :span="2">
              <template v-if="(detail.props?.b_side_feature_tags || []).length">
                <el-tag v-for="f in detail.props.b_side_feature_tags" :key="f" size="small" type="warning" style="margin:2px">
                  {{ lbl(B_FEATURE_LABEL, f) }}
                </el-tag>
              </template>
              <span v-else>-</span>
            </el-descriptions-item>
            <el-descriptions-item label="JWT 签发者 (Issuers)" :span="2">{{ (detail.props?.jwt_issuers || []).join(', ') || '-' }}</el-descriptions-item>
          </el-descriptions>

          <div v-if="detail.c_to_b_checklist && ((detail.c_to_b_checklist.inferred_b_paths || []).length || (detail.c_to_b_checklist.candidate_b_hosts || []).length || (detail.c_to_b_checklist.review_checks || []).length)" style="margin-top:14px;padding:12px 14px;border-radius:8px;background:#fff7ed;border:1px solid #fed7aa">
            <div style="font-weight:600;color:#9a3412;margin-bottom:8px">
              C→B 垂直越权只读推导清单（v3.2）
              <span v-if="(detail.c_to_b_checklist.entities || []).length" style="font-weight:400;font-size:12px;color:#c2410c;margin-left:6px">
                提取实体：{{ detail.c_to_b_checklist.entities.join(', ') }}
              </span>
            </div>
            <div v-if="(detail.c_to_b_checklist.inferred_b_paths || []).length" style="margin-bottom:8px">
              <div style="font-size:12px;color:#7c2d12;margin-bottom:4px">候选 B 端管理路由（仅作人工核查参考）</div>
              <el-tag v-for="p in detail.c_to_b_checklist.inferred_b_paths" :key="p" size="small" type="warning" class="mono" style="margin:2px">{{ p }}</el-tag>
            </div>
            <div v-if="(detail.c_to_b_checklist.candidate_b_hosts || []).length" style="margin-bottom:8px">
              <div style="font-size:12px;color:#7c2d12;margin-bottom:4px">关联/候选后台主机</div>
              <el-tag v-for="h in detail.c_to_b_checklist.candidate_b_hosts" :key="h" size="small" type="danger" class="mono" style="margin:2px">{{ h }}</el-tag>
            </div>
            <div v-if="(detail.c_to_b_checklist.role_fields || []).length || (detail.c_to_b_checklist.js_b_keywords || []).length" style="margin-bottom:8px;font-size:12px;color:#7c2d12">
              <span v-if="(detail.c_to_b_checklist.role_fields || []).length"><strong>角色字段：</strong>{{ detail.c_to_b_checklist.role_fields.join(', ') }}　</span>
              <span v-if="(detail.c_to_b_checklist.js_b_keywords || []).length"><strong>JS 后台关键词：</strong>{{ detail.c_to_b_checklist.js_b_keywords.join(', ') }}</span>
            </div>
            <ul v-if="(detail.c_to_b_checklist.review_checks || []).length" style="margin:4px 0 0 18px;padding:0;font-size:12px;color:#431407;line-height:1.6">
              <li v-for="(chk, i) in detail.c_to_b_checklist.review_checks" :key="i">{{ chk }}</li>
            </ul>
          </div>
        </el-tab-pane>

        <el-tab-pane label="时间线 · JS 差异 · 1跳图" name="history">
          <div style="margin-bottom:14px">
            <div style="font-weight:600;margin-bottom:6px">JS 脚本版本差异</div>
            <template v-if="detail.kind === 'js_asset'">
              <div v-if="detail.js_diff?.diff" style="background:#f8fafc;padding:10px;border-radius:6px;border:1px solid #e2e8f0">
                <div class="mono" style="color:#64748b;margin-bottom:6px">{{ detail.js_diff.diff.prev_sha256?.slice(0, 10) }} → {{ detail.js_diff.diff.curr_sha256?.slice(0, 10) }}</div>
                <div v-if="detail.js_diff.diff.added_endpoints?.length">新增接口：<span v-for="ep in detail.js_diff.diff.added_endpoints" :key="ep" class="diff-add mono">+ {{ ep }}</span></div>
                <div v-if="detail.js_diff.diff.removed_endpoints?.length">移除接口：<span v-for="ep in detail.js_diff.diff.removed_endpoints" :key="ep" class="diff-del mono">- {{ ep }}</span></div>
                <div v-if="detail.js_diff.diff.added_env_hosts?.length">新增环境域：<span v-for="h in detail.js_diff.diff.added_env_hosts" :key="h" class="diff-add mono">+ {{ h }}</span></div>
                <div v-if="detail.js_diff.diff.added_routes?.length">新增路由：<span v-for="r in detail.js_diff.diff.added_routes" :key="r" class="diff-add mono">+ {{ r }}</span></div>
                <div v-if="detail.js_diff.diff.added_sourcemap_sources?.length">新增源码映射：<span v-for="s in detail.js_diff.diff.added_sourcemap_sources" :key="s" class="diff-add mono">+ {{ s }}</span></div>
              </div>
              <el-alert v-else :title="`已采集 ${detail.js_diff?.snapshots || 0} 份快照，暂无版本差异`" type="info" :closable="false" show-icon />
            </template>
            <template v-else-if="detail.linked_js_diffs?.length">
              <div v-for="item in detail.linked_js_diffs" :key="item.js_node_id" style="background:#f8fafc;padding:10px;border-radius:6px;border:1px solid #e2e8f0;margin-bottom:8px">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;gap:8px">
                  <span class="mono" style="font-weight:600;word-break:break-all">{{ item.js_url }}</span>
                  <el-tag size="small" :type="item.diff ? 'warning' : 'info'" style="flex-shrink:0">
                    {{ item.diff ? `有差异（${item.snapshots} 版）` : `无差异（${item.snapshots} 版）` }}
                  </el-tag>
                </div>
                <div v-if="item.diff">
                  <div v-if="item.diff.added_endpoints?.length">新增接口：<span v-for="ep in item.diff.added_endpoints" :key="ep" class="diff-add mono">+ {{ ep }}</span></div>
                  <div v-if="item.diff.removed_endpoints?.length">移除接口：<span v-for="ep in item.diff.removed_endpoints" :key="ep" class="diff-del mono">- {{ ep }}</span></div>
                  <div v-if="item.diff.added_env_hosts?.length">新增环境域：<span v-for="h in item.diff.added_env_hosts" :key="h" class="diff-add mono">+ {{ h }}</span></div>
                  <div v-if="item.diff.added_routes?.length">新增路由：<span v-for="r in item.diff.added_routes" :key="r" class="diff-add mono">+ {{ r }}</span></div>
                  <div v-if="item.diff.added_sourcemap_sources?.length">新增源码映射：<span v-for="s in item.diff.added_sourcemap_sources" :key="s" class="diff-add mono">+ {{ s }}</span></div>
                </div>
                <div v-else style="font-size:12px;color:#64748b">当前仅 {{ item.snapshots }} 份快照，下次巡检发现内容变更后将自动展示增删差异。</div>
              </div>
            </template>
            <el-alert v-else title="暂无关联 JS 快照记录" type="info" :closable="false" show-icon />
          </div>

          <div style="font-weight:600;margin-bottom:6px">1 跳关系迷你图（橙色为当前节点）</div>
          <div ref="miniCyEl" class="mini-cy-container"></div>

          <div style="font-weight:600;margin-bottom:6px">探测历史记录</div>
          <el-table :data="detail.observations || []" size="small" max-height="260">
            <el-table-column prop="probe_kind" label="探针" width="120" />
            <el-table-column prop="status" label="状态码" width="75" />
            <el-table-column prop="error_kind" label="结果" width="90" />
            <el-table-column prop="url" label="请求地址" class-name="mono" show-overflow-tooltip />
            <el-table-column prop="observed_at" label="时间" width="170" />
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </el-drawer>
  </div>
</template>
