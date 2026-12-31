<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import {
  IMPORT_FMT_OPTIONS,
  PLUGIN_LABEL,
  RUN_MODE_LABEL,
  RUN_STATUS_LABEL,
  TRIGGER_LABEL,
  lbl,
} from '../labels'

const props = defineProps<{ projectId: string }>()
const emit = defineEmits<{ (e: 'go-settings'): void }>()

const runs = ref<any[]>([])
const scanStatus = ref<any>(null)
const healthDiag = ref<any>(null)
let statusPollTimer: number | null = null
const importFmt = ref('auto')
const importText = ref('')
const autoRun = ref(true)
const passiveDomain = ref('')
const passivePlugin = ref('ct_crtsh')
const passiveAutoEnqueue = ref(false)

const cliTools = ref<Record<string, { available: boolean; path: string }>>({})
const cliTool = ref<'subfinder' | 'naabu' | 'katana' | 'httpx' | 'fingerprintx' | 'gau' | 'udp'>('subfinder')
const cliTarget = ref('')
const cliPorts = ref('top-100')
const cliDepth = ref(2)
const cliAutoEnqueue = ref(true)

const fiSource = ref<'internetdb' | 'urlscan' | 'otx_pdns'>('urlscan')
const fiTarget = ref('')
const fiAutoEnqueue = ref(false)
const dorkDomain = ref('')
const dorkDomains = ref<string[]>([])
const dorks = ref<Array<{ category: string; engine: string; query: string; url: string; domain: string }>>([])

const mapPlugins = ref<string[]>([])
const mapIntent = ref<'domain' | 'cert' | 'favicon' | 'title' | 'ip' | 'raw'>('domain')
const mapValue = ref('')
const mapAutoEnqueue = ref(false)
const mapEngines = ref<Array<{ plugin_key: string; enabled: boolean; has_key: boolean; daily_quota: number; used_today: number; query: string }>>([])
const pivotCandidates = ref<Array<{ intent_type: string; value: string; source_url: string; reason: string; score: number; queries: Record<string, string> }>>([])

const aiStatus = ref<{ configured: boolean; source: string; api_base: string; model: string }>({ configured: false, source: 'offline', api_base: '', model: '' })
const aiTopN = ref(10)
const aiRunning = ref(false)
const aiResults = ref<any[]>([])
let aiPollTimer: number | null = null

const sseLogs = ref<string[]>([])
const activeRunId = ref('')
let es: EventSource | null = null

const fanoutDialog = ref(false)
const fanoutData = ref<Record<string, any>>({})

const currentFmtTip = computed(
  () => IMPORT_FMT_OPTIONS.find((o) => o.value === importFmt.value)?.tip || '',
)

function stopStatusPoll() {
  if (statusPollTimer) {
    window.clearInterval(statusPollTimer)
    statusPollTimer = null
  }
}

function ensureStatusPoll(active: boolean) {
  if (active && !statusPollTimer) {
    statusPollTimer = window.setInterval(async () => {
      if (!props.projectId) return
      try {
        const [st, rs] = await Promise.all([
          api.getScanStatus(props.projectId),
          api.listRuns(props.projectId),
        ])
        scanStatus.value = st
        runs.value = rs
        if (st?.is_idle) {
          stopStatusPoll()
          api.getAiTriageResults(props.projectId, 30).then((res) => { aiResults.value = res }).catch(() => {})
        }
      } catch {
        // ignore transient poll error
      }
    }, 5000)
  } else if (!active) {
    stopStatusPoll()
  }
}

const RUN_TASK_LABELS: Record<string, string> = {
  subfinder: 'subfinder 子域',
  naabu: 'naabu 端口',
  katana: 'katana 爬虫',
  httpx: 'httpx 指纹',
  fingerprintx: 'fingerprintx 协议',
  gau: 'gau 历史URL',
  udp: 'UDP 探测',
  urlscan: 'URLScan 情报',
  internetdb: 'InternetDB 情报',
  otx_pdns: 'OTX PDNS',
  ai_triage: 'LLM 深挖',
  ai_chain: 'AI 串联深挖',
  spa_render: 'SPA 动态渲染',
  js_enrich: 'JS 深度挖掘',
  sourcemap_harvest: 'SourceMap 还原',
  origin_verify: '源站直连校验',
  console_harvest: '管控台二次抽取',
  multi_mapping: '多引擎测绘',
}

function runTaskLabel(row: any): string {
  const st = row?.stats || {}
  if (st.tool) return RUN_TASK_LABELS[st.tool] || String(st.tool)
  if (st.source) return RUN_TASK_LABELS[st.source] || String(st.source)
  if (st.intent_type) return '多引擎测绘'
  if (st.plugin) return `测绘·${st.plugin}`
  return '主扫描'
}

function runSummary(row: any): string {
  const st = row?.stats || {}
  const parts: string[] = []
  if (st.source === 'origin_verify') {
    if (st.checked !== undefined) parts.push(`校验 ${st.checked}/${st.candidates || 0}`)
    if (st.verified !== undefined) parts.push(`确认 ${st.verified}`)
    if (st.probable) parts.push(`疑似 ${st.probable}`)
  } else if (st.source === 'console_harvest') {
    if (st.harvested !== undefined) parts.push(`抽取 ${st.harvested}/${st.scanned || 0}`)
    if (st.total_items !== undefined) parts.push(`清单 ${st.total_items}`)
    if (st.auth_blocked) parts.push(`鉴权拦截 ${st.auth_blocked}`)
    if (st.error_count) parts.push(`异常 ${st.error_count}`)
  } else if (st.source === 'ai_triage') {
    if (st.analyzed !== undefined) parts.push(`分析 ${st.analyzed} 条`)
    if (st.modes && typeof st.modes === 'object') {
      const ms = Object.entries(st.modes).map(([k, v]) => `${k}:${v}`).join('/')
      if (ms) parts.push(ms)
    }
  } else if (st.source === 'ai_chain') {
    if (st.subgraphs_analyzed !== undefined) parts.push(`子图 ${st.subgraphs_analyzed}`)
    if (st.total_chains !== undefined) parts.push(`串联链 ${st.total_chains}`)
    if (st.modes && typeof st.modes === 'object') {
      const ms = Object.entries(st.modes).map(([k, v]) => `${k}:${v}`).join('/')
      if (ms) parts.push(ms)
    }
  } else if (st.source === 'spa_render') {
    if (st.rendered !== undefined) parts.push(`渲染 ${st.rendered}/${st.selected || 0}`)
    if (st.xhr_ep_added !== undefined) parts.push(`XHR +${st.xhr_ep_added}`)
    if (st.js_added !== undefined) parts.push(`JS +${st.js_added}`)
  } else if (st.source === 'js_enrich') {
    if (st.fetched !== undefined) parts.push(`抓取 ${st.fetched}/${st.candidates || 0}`)
    if (st.ep_added !== undefined) parts.push(`端点 +${st.ep_added}`)
    if (st.intel_merged !== undefined) parts.push(`配置 +${st.intel_merged}`)
    if (st.retried_high_value) parts.push(`高优重试 ${st.retried_high_value}`)
    if (st.bundles_changed) parts.push(`变更 ${st.bundles_changed}`)
  } else if (st.source === 'sourcemap_harvest') {
    if (st.found_maps !== undefined) parts.push(`命中 ${st.found_maps}`)
    if (st.ep_added !== undefined) parts.push(`端点 +${st.ep_added}`)
    if (st.hints_added) parts.push(`线索 +${st.hints_added}`)
  } else if (st.intent_type) {
    if (st.unique_hits !== undefined) parts.push(`命中 ${st.unique_hits}`)
    if (st.added !== undefined) parts.push(`新增 ${st.added}`)
  } else if (st.tool || st.source) {
    if (st.hits !== undefined) parts.push(`命中 ${st.hits}`)
    if (st.enriched_ips !== undefined) parts.push(`丰富 ${st.enriched_ips}/${st.queried_ips || 0} IP`)
    if (st.added !== undefined) parts.push(`新增 ${st.added}`)
    if (st.skipped_storage_hosts) parts.push(`跳过桶 ${st.skipped_storage_hosts}`)
    if (st.skipped_tarpit_targets) parts.push(`跳过Tarpit ${st.skipped_tarpit_targets}`)
    if (st.hist_edges !== undefined) parts.push(`历史边 ${st.hist_edges}`)
  } else {
    if (st.processed_frontier !== undefined) parts.push(`探测 ${st.processed_frontier}`)
    if (st.requests_used !== undefined || row.requests_used) parts.push(`请求 ${st.requests_used ?? row.requests_used}`)
    if (st.clusters !== undefined) parts.push(`簇 ${st.clusters}`)
    if (st.shadow_assets) parts.push(`影子 ${st.shadow_assets}`)
  }
  if (row.error_summary) parts.push(`异常: ${String(row.error_summary).slice(0, 60)}`)
  return parts.join(' · ') || '-'
}

function fmtTime(val: string | null | undefined): string {
  if (!val) return '-'
  const d = new Date(val)
  if (Number.isNaN(d.getTime())) return String(val)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

async function refresh() {
  if (!props.projectId) return
  const [st, hd, r, t, dk] = await Promise.all([
    api.getScanStatus(props.projectId).catch(() => null),
    api.getHealthDiagnostics(props.projectId).catch(() => null),
    api.listRuns(props.projectId),
    api.listTools().catch(() => ({})),
    api.getDorks(props.projectId, dorkDomain.value.trim() || undefined).catch(() => ({ domains: [], items: [] })),
  ])
  scanStatus.value = st
  healthDiag.value = hd
  ensureStatusPoll(Boolean(st && !st.is_idle))
  runs.value = r
  cliTools.value = t
  dorkDomains.value = dk.domains || []
  dorks.value = dk.items || []
  if (!mapValue.value && dorkDomains.value[0]) mapValue.value = dorkDomains.value[0]
  const mq = await api.previewMappingQueries(props.projectId, mapIntent.value, mapValue.value.trim()).catch(() => ({ engines: [] }))
  mapEngines.value = mq.engines || []
  const [ais, air] = await Promise.all([
    api.getAiTriageStatus().catch(() => ({ configured: false, source: 'offline', api_base: '', model: '' })),
    api.getAiTriageResults(props.projectId, 30).catch(() => []),
  ])
  aiStatus.value = ais
  api.listPivotCandidates(props.projectId, 10).then((pc) => { pivotCandidates.value = pc?.items || [] }).catch(() => {})
  aiResults.value = air
}

async function runTool() {
  if (cliTool.value === 'subfinder' && !cliTarget.value.trim()) {
    ElMessage.warning('subfinder 需要输入根域名，例如 connecteam.com')
    return
  }
  const res = await api.runCliTool(props.projectId, {
    tool: cliTool.value,
    target: cliTarget.value.trim(),
    ports: cliPorts.value,
    depth: cliDepth.value,
    auto_enqueue: cliAutoEnqueue.value,
  })
  ElMessage.success(`已派发 ${cliTool.value} 任务（${res.run_id.slice(0, 8)}）`)
  refresh()
  if (res.run_id) connectSSE(res.run_id)
}

async function runFreeIntelJob() {
  const res = await api.runFreeIntel(props.projectId, {
    source: fiSource.value,
    target: fiTarget.value.trim(),
    auto_enqueue: fiAutoEnqueue.value,
  })
  ElMessage.success(`已派发免费情报任务：${fiSource.value}（${res.run_id.slice(0, 8)}）`)
  refresh()
  if (res.run_id) connectSSE(res.run_id)
}

async function loadMappingPreview() {
  const mq = await api.previewMappingQueries(props.projectId, mapIntent.value, mapValue.value.trim())
  mapEngines.value = mq.engines || []
}

async function runOriginVerify() {
  if (!props.projectId) return
  try {
    const res = await api.triggerOriginVerify(props.projectId)
    ElMessage.success(`已发起源站 Host+SNI 直连校验（批次 ${res.run_id?.slice(0, 8)}）`)
    refresh()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起源站校验失败')
  }
}

async function runConsoleHarvest() {
  if (!props.projectId) return
  try {
    const res = await api.triggerConsoleHarvest(props.projectId)
    ElMessage.success(`已发起管控台只读二次抽取（批次 ${res.run_id?.slice(0, 8)}）`)
    refresh()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起管控台抽取失败')
  }
}

async function runSinglePivot(item: { intent_type: string; value: string }) {
  if (!props.projectId) return
  try {
    const res = await api.runPivotCandidates(props.projectId, [{ intent_type: item.intent_type, value: item.value }], mapPlugins.value.length ? mapPlugins.value : undefined)
    ElMessage.success(`已入队二轮横向测绘（${res.queued} 项），结果默认落入「同证/旁站边缘」`)
    refresh()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '二轮横向测绘失败')
  }
}

async function expandMappingMulti() {
  if (!mapValue.value.trim()) {
    ElMessage.warning('请输入根域名、证书主体、Favicon Hash 或 IP')
    return
  }
  const res = await api.expandMapping(props.projectId, {
    plugins: mapPlugins.value,
    intent_type: mapIntent.value,
    value: mapValue.value.trim(),
    auto_enqueue: mapAutoEnqueue.value,
  })
  ElMessage.success(`已派发多引擎测绘扩面任务（${res.run_id.slice(0, 8)}）`)
  refresh()
  if (res.run_id) connectSSE(res.run_id)
}

async function refreshAiResults() {
  const [ais, air] = await Promise.all([
    api.getAiTriageStatus().catch(() => aiStatus.value),
    api.getAiTriageResults(props.projectId, 30).catch(() => []),
  ])
  aiStatus.value = ais
  aiResults.value = air
}

async function runAiTriageJob() {
  aiRunning.value = true
  try {
    await api.runAiTriage(props.projectId, aiTopN.value)
    ElMessage.success(`已派发 LLM 深挖任务（Top ${aiTopN.value} 存活代表节点）`)
    if (aiPollTimer) window.clearInterval(aiPollTimer)
    let ticks = 0
    aiPollTimer = window.setInterval(async () => {
      ticks += 1
      await refreshAiResults()
      if (ticks >= 10) {
        if (aiPollTimer) window.clearInterval(aiPollTimer)
        aiPollTimer = null
        aiRunning.value = false
      }
    }, 3000)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '派发 LLM 深挖失败')
    aiRunning.value = false
  }
}

async function loadDorks() {
  const dk = await api.getDorks(props.projectId, dorkDomain.value.trim() || undefined)
  dorkDomains.value = dk.domains || []
  dorks.value = dk.items || []
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success('已复制语法')
  } catch {
    const ta = document.createElement('textarea')
    ta.value = text
    document.body.appendChild(ta)
    ta.select()
    document.execCommand('copy')
    document.body.removeChild(ta)
    ElMessage.success('已复制语法')
  }
}

watch(() => props.projectId, refresh, { immediate: true })

function connectSSE(runId: string) {
  if (es) es.close()
  activeRunId.value = runId
  sseLogs.value = [`[实时连接] 正在跟踪任务 ${runId.slice(0, 8)} ...`]
  const url = `/api/v1/runs/${runId}/events`
  es = new EventSource(url, { withCredentials: true })
  es.onmessage = (evt) => {
    sseLogs.value.push(evt.data)
    if (sseLogs.value.length > 200) sseLogs.value.shift()
    try {
      const obj = JSON.parse(evt.data)
      if (obj.done || obj.type === 'done' || ['completed', 'partial_failed', 'failed', 'cancelled'].includes(obj.status)) {
        es?.close()
        es = null
        refresh()
      }
    } catch {
      // 忽略心跳帧
    }
  }
  es.onerror = () => {
    sseLogs.value.push('[实时连接] 已结束或断开')
    es?.close()
    es = null
  }
}

async function submitTextImport() {
  if (!importText.value.trim()) {
    ElMessage.warning('请先粘贴要导入的域名、URL、IP 或 JSONL 内容')
    return
  }
  const res = await api.importText(props.projectId, {
    fmt: importFmt.value,
    content: importText.value,
    auto_run: autoRun.value,
  })
  const wcTip = res.wildcard_expanded ? `（含 ${res.wildcard_expanded} 个通配域名，已自动触发 CT 子域发现）` : ''
  ElMessage.success(`已导入 ${res.imported} 条种子${res.run_id ? '，已自动开始扫描' : ''}${wcTip}`)
  importText.value = ''
  refresh()
  if (res.run_id) connectSSE(res.run_id)
}

async function uploadFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const f = input.files?.[0]
  if (!f) return
  const fd = new FormData()
  fd.append('fmt', importFmt.value)
  fd.append('auto_run', String(autoRun.value))
  fd.append('file', f)
  const res = await api.importFile(props.projectId, fd)
  const wcTip = res.wildcard_expanded ? `（含 ${res.wildcard_expanded} 个通配域名，已自动触发 CT 子域发现）` : ''
  ElMessage.success(`文件已导入 ${res.imported} 条种子${res.run_id ? '，已自动开始扫描' : ''}${wcTip}`)
  input.value = ''
  refresh()
  if (res.run_id) connectSSE(res.run_id)
}

const clientPkgResult = ref<any>(null)
const clientPkgUploading = ref(false)

async function uploadClientPkg(ev: Event) {
  const input = ev.target as HTMLInputElement
  const f = input.files?.[0]
  if (!f || !props.projectId) return
  clientPkgUploading.value = true
  try {
    const fd = new FormData()
    fd.append('auto_run', String(autoRun.value))
    fd.append('file', f)
    const res = await api.importClientPackage(props.projectId, fd)
    clientPkgResult.value = res
    ElMessage.success(`客户端包解析完成：提取 ${res.domains?.length || 0} 域名 / ${res.urls?.length || 0} URL / ${res.api_paths?.length || 0} API 路径，已入库 ${res.imported} 条`)
    refresh()
    if (res.run_id) connectSSE(res.run_id)
  } catch (err: any) {
    ElMessage.error(err?.response?.data?.detail || err?.message || '客户端包解析失败')
  } finally {
    clientPkgUploading.value = false
    input.value = ''
  }
}

async function trigger(mode: string) {
  if (mode === 'passive_only') {
    if (!passiveDomain.value.trim()) {
      ElMessage.warning('请输入要查询的根域名，例如 example.com')
      return
    }
    await api.triggerRun(props.projectId, { mode, domain: passiveDomain.value.trim(), plugin_key: passivePlugin.value, auto_enqueue: passiveAutoEnqueue.value })
    ElMessage.success('已派发被动子域展开任务')
    refresh()
    return
  }
  const res = await api.triggerRun(props.projectId, { mode })
  ElMessage.success(`已发起「${lbl(RUN_MODE_LABEL, mode)}」任务`)
  refresh()
  if (res.run_id) connectSSE(res.run_id)
}

async function showFanout(runId: string) {
  const res = await api.seedFanout(runId)
  fanoutData.value = res.seed_fanout || {}
  fanoutDialog.value = true
}

async function resume(runId: string) {
  await api.resumeRun(runId)
  ElMessage.success('已从断点继续执行')
  connectSSE(runId)
}

async function cancel(runId: string) {
  await api.cancelRun(runId)
  ElMessage.warning('已发送取消信号')
}

onBeforeUnmount(() => {
  if (es) es.close()
  if (aiPollTimer) window.clearInterval(aiPollTimer)
  stopStatusPoll()
})
</script>

<template>
  <div>
    <div
      v-if="scanStatus"
      class="card"
      :style="{
        marginBottom: '14px',
        padding: '12px 16px',
        borderLeft: scanStatus.state === 'running' ? '4px solid #d97706' : scanStatus.state === 'queued' ? '4px solid #2563eb' : '4px solid #16a34a',
        background: scanStatus.state === 'running' ? '#fffbeb' : scanStatus.state === 'queued' ? '#eff6ff' : '#f0fdf4',
      }"
    >
      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
        <el-tag :type="scanStatus.state === 'running' ? 'warning' : scanStatus.state === 'queued' ? 'primary' : 'success'" effect="dark" size="small">
          {{ scanStatus.state === 'running' ? '扫描进行中' : scanStatus.state === 'queued' ? '排队等待中' : '全部完成（空闲）' }}
        </el-tag>
        <span style="font-size:12px;color:#334155">
          运行中 <b>{{ scanStatus.runs?.running || 0 }}</b> ·
          待执行 <b>{{ scanStatus.runs?.pending || 0 }}</b> ·
          活跃待探测 <b>{{ (scanStatus.frontier?.pending || 0) + (scanStatus.frontier?.running || 0) }}</b> ·
          LLM 深挖 <b>{{ scanStatus.ai_coverage?.analyzed_llm || 0 }}/{{ scanStatus.ai_coverage?.representative_alive || 0 }}</b>
        </span>
        <span style="font-size:12px;color:#64748b">
          全局队列 io:{{ scanStatus.queues?.io_probe || 0 }} / passive:{{ scanStatus.queues?.passive_api || 0 }} / cpu:{{ scanStatus.queues?.cpu_parse || 0 }}
        </span>
        <span style="font-size:12px;color:#64748b;margin-left:auto">
          最近完成：{{ fmtTime(scanStatus.last_finished_at) }}
          <span v-if="!scanStatus.is_idle" style="color:#b45309;margin-left:6px">（每 5s 自动刷新）</span>
        </span>
        <el-button size="small" @click="refresh">立即刷新</el-button>
      </div>
    </div>

    <div class="two-col-grid">
      <div class="card" style="margin-bottom:0">
        <div class="card-head">
          <div>
            <div class="card-title"><span class="step-badge">1</span>导入资产种子并自动扫描</div>
            <div class="card-sub">支持直接粘贴目标或上传文件，默认自动识别格式并在导入后立即开扫</div>
          </div>
        </div>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px">
          <el-select v-model="importFmt" size="small" style="width:210px">
            <el-option v-for="o in IMPORT_FMT_OPTIONS" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
          <el-checkbox v-model="autoRun" size="small">导入后立即开始扫描</el-checkbox>
          <input type="file" @change="uploadFile" style="font-size:12px" />
        </div>
        <div v-if="currentFmtTip" style="font-size:12px;color:#64748b;margin-bottom:8px">提示：{{ currentFmtTip }}</div>
        <el-input
          v-model="importText"
          type="textarea"
          :rows="5"
          class="mono"
          placeholder="每行一个目标，或用逗号/空格分隔，例如：&#10;*.example.com, *.dev.example.com&#10;https://admin.example.com:8443&#10;或粘贴 httpx / naabu JSONL 输出..."
        />
        <div style="margin-top:10px;display:flex;gap:8px;align-items:center">
          <el-button type="primary" size="small" @click="submitTextImport">提交并执行</el-button>
          <span style="font-size:12px;color:#94a3b8">只处理当前项目「允许范围」内的目标</span>
        </div>
        <div style="margin-top:12px;padding-top:10px;border-top:1px dashed #cbd5e1">
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <span style="font-size:12px;font-weight:600;color:#334155">APK / 小程序包直传解析（内存解析，不落盘）:</span>
            <input type="file" accept=".apk,.aab,.ipa,.zip,.wxapkg" :disabled="clientPkgUploading" @change="uploadClientPkg" style="font-size:12px" />
            <span v-if="clientPkgUploading" style="font-size:12px;color:#2563eb">解析中...</span>
          </div>
          <div style="font-size:11px;color:#64748b;margin-top:4px">支持 .apk / .aab / .ipa / .zip / 未加密 .wxapkg（上限 30 MiB），自动提取 URL、域名、API 路径、云存储桶、WebSocket 及脱敏凭据线索</div>
          <div v-if="clientPkgResult" style="margin-top:8px;padding:8px 10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;font-size:12px">
            <strong>{{ clientPkgResult.filename }}</strong>（{{ clientPkgResult.package_type }}，扫描 {{ clientPkgResult.scanned_entries }} 文件）·
            域名 <strong>{{ clientPkgResult.domains?.length || 0 }}</strong> ·
            URL <strong>{{ clientPkgResult.urls?.length || 0 }}</strong> ·
            API 路径 <strong>{{ clientPkgResult.api_paths?.length || 0 }}</strong> ·
            云桶 <strong>{{ clientPkgResult.cloud_urls?.length || 0 }}</strong> ·
            WS <strong>{{ clientPkgResult.ws_urls?.length || 0 }}</strong> ·
            敏感线索 <strong>{{ clientPkgResult.secret_hints?.length || 0 }}</strong> ·
            入库 <strong>{{ clientPkgResult.imported }}</strong>
          </div>
        </div>
      </div>

      <div class="card" style="margin-bottom:0">
        <div class="card-head">
          <div>
            <div class="card-title"><span class="step-badge">2</span>对当前项目发起巡检 / 被动发现</div>
            <div class="card-sub">已有种子时可随时复扫变化，或调用证书透明度 / 被动 DNS 发现新子域</div>
          </div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
          <el-button size="small" type="primary" @click="trigger('incremental')">增量巡检（推荐）</el-button>
          <el-button size="small" @click="trigger('full')">全量重扫</el-button>
          <el-button size="small" @click="trigger('recorrelate')">仅重算聚类关联</el-button>
        </div>

        <div style="font-size:12px;color:#334155;font-weight:600;margin-bottom:6px">单域名被动发现（证书透明度 / 被动 DNS）：</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:6px">
          <el-input v-model="passiveDomain" size="small" placeholder="输入根域名，如 example.com" style="flex:1;min-width:150px" />
          <el-select v-model="passivePlugin" size="small" style="width:185px">
            <el-option :label="lbl(PLUGIN_LABEL, 'ct_crtsh')" value="ct_crtsh" />
            <el-option :label="lbl(PLUGIN_LABEL, 'ct_certspotter')" value="ct_certspotter" />
            <el-option :label="lbl(PLUGIN_LABEL, 'pdns_generic')" value="pdns_generic" />
          </el-select>
          <el-button size="small" type="warning" @click="trigger('passive_only')">开始展开</el-button>
        </div>
        <div style="margin-bottom:6px">
          <el-checkbox v-model="passiveAutoEnqueue" size="small">发现新子域后自动入队探测（默认仅写入资产库）</el-checkbox>
        </div>
        <div style="font-size:12px;color:#64748b">
          如需使用 CertSpotter、被动 DNS 或 FOFA 等测绘源，请前往
          <el-button link type="primary" size="small" @click="emit('go-settings')">系统配置 → 数据源与告警</el-button>
          填写密钥。
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title"><span class="step-badge">+</span>外部高速工具增强（自动联动 + 手动补跑）</div>
          <div class="card-sub">默认已开启自动联动（通配导入→subfinder；扫描完成→naabu 补端口 + katana 爬 JS）；也可在下方手动触发，严格遵守范围、QPS 与 SSRF 保护</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <el-tag v-for="name in ['subfinder', 'naabu', 'katana', 'httpx', 'fingerprintx', 'gau', 'jsluice']" :key="name" size="small" :type="cliTools[name]?.available ? 'success' : 'info'">
            {{ name }}：{{ cliTools[name]?.available ? '已就绪' : '未安装' }}
          </el-tag>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
        <el-select v-model="cliTool" size="small" style="width:205px">
          <el-option label="subfinder（子域）" value="subfinder" />
          <el-option label="naabu（端口）" value="naabu" />
          <el-option label="katana（爬虫）" value="katana" />
          <el-option label="httpx（指纹/Favicon）" value="httpx" />
          <el-option label="fingerprintx（协议）" value="fingerprintx" />
          <el-option label="gau（历史 URL）" value="gau" />
          <el-option label="udp（SNMP/mDNS）" value="udp" />
        </el-select>
        <el-input
          v-model="cliTarget"
          size="small"
          style="width:260px"
          :placeholder="cliTool === 'subfinder' || cliTool === 'gau' ? '根域名，如 connecteam.com' : cliTool === 'naabu' || cliTool === 'fingerprintx' || cliTool === 'udp' ? '留空自动取项目内域名/IP' : '留空自动取项目存活 URL'"
        />
        <el-select v-if="cliTool === 'naabu'" v-model="cliPorts" size="small" style="width:205px">
          <el-option label="Top 100 端口" value="top-100" />
          <el-option label="Top 1000 端口" value="top-1000" />
          <el-option label="默认 24 管控端口" value="console-24" />
          <el-option label="全端口 1-65535（跳过 CDN）" value="full" />
        </el-select>
        <el-input-number v-if="cliTool === 'katana'" v-model="cliDepth" size="small" :min="1" :max="3" style="width:95px" />
        <el-checkbox v-if="cliTool !== 'katana'" v-model="cliAutoEnqueue" size="small">新发现自动入队</el-checkbox>
        <el-button size="small" type="primary" :disabled="cliTool !== 'udp' && !cliTools[cliTool]?.available" @click="runTool">立即执行</el-button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title"><span class="step-badge">+</span>免费情报源（免 Key）& 搜索黑客语法</div>
          <div class="card-sub">InternetDB 查 IP 开放端口/CPE/漏洞/CDN 标记；URLScan 挖历史快照、新子域与历史源站 IP；黑客语法仅本地生成一键复制/打开链接（不抓搜索引擎）</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <el-tag size="small" type="success">InternetDB：免 Key</el-tag>
          <el-tag size="small" type="success">URLScan.io：免 Key</el-tag>
          <el-tag size="small" type="warning">OTX PDNS：免费 Key</el-tag>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px">
        <el-select v-model="fiSource" size="small" style="width:240px">
          <el-option label="URLScan.io（子域 + 历史 IP）" value="urlscan" />
          <el-option label="Shodan InternetDB（端口/CDN/CVE）" value="internetdb" />
          <el-option label="AlienVault OTX（被动 DNS，需Key）" value="otx_pdns" />
        </el-select>
        <el-input
          v-model="fiTarget"
          size="small"
          style="width:260px"
          :placeholder="fiSource === 'internetdb' ? '留空自动查项目内全部公网 IP' : '留空自动使用项目根域名'"
        />
        <el-checkbox v-model="fiAutoEnqueue" size="small">新发现自动入队探测</el-checkbox>
        <el-button size="small" type="primary" @click="runFreeIntelJob">执行免费情报</el-button>
      </div>
      <div style="border-top:1px solid #e2e8f0;padding-top:10px">
        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px">
          <span style="font-size:12px;font-weight:600;color:#334155">搜索引擎 / 测绘黑客语法：</span>
          <el-input v-model="dorkDomain" size="small" style="width:210px" :placeholder="dorkDomains[0] ? `当前默认：${dorkDomains[0]}` : '输入根域名'" @keyup.enter="loadDorks" />
          <el-button size="small" @click="loadDorks">生成语法</el-button>
        </div>
        <el-table v-if="dorks.length" :data="dorks" size="small" max-height="260" stripe>
          <el-table-column prop="category" label="目的" width="110" />
          <el-table-column prop="engine" label="平台" width="90" />
          <el-table-column label="语法" min-width="320">
            <template #default="{ row }">
              <code class="mono" style="font-size:11px;word-break:break-all">{{ row.query }}</code>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="130">
            <template #default="{ row }">
              <el-button size="small" link type="primary" @click="copyText(row.query)">复制</el-button>
              <a :href="row.url" target="_blank" rel="noopener noreferrer" style="font-size:12px;color:#2563eb;text-decoration:none;margin-left:8px">打开</a>
            </template>
          </el-table-column>
        </el-table>
        <div v-else style="font-size:12px;color:#94a3b8">当前项目暂无根域名，输入域名后点击「生成语法」。</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title"><span class="step-badge">+</span>多引擎测绘并发扩面（FOFA / Hunter / Quake / Shodan）</div>
          <div class="card-sub">支持同时启用多个付费测绘 API，自动按结构翻译为各家原生语法并发查询、去重合并入库并隔离单引擎报错/超配额</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <el-tag v-for="e in mapEngines" :key="e.plugin_key" size="small" :type="e.enabled && e.has_key ? 'success' : e.enabled ? 'warning' : 'info'">
            {{ lbl(PLUGIN_LABEL, e.plugin_key).replace(' 空间测绘', '').replace(' 鹰图', '').replace(' 测绘', '') }}：{{ e.enabled && e.has_key ? '就绪' : e.enabled ? '缺Key' : '未启用' }}
          </el-tag>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px">
        <el-select v-model="mapIntent" size="small" style="width:145px" @change="loadMappingPreview">
          <el-option label="根域名 / 证书" value="domain" />
          <el-option label="证书主体 CN" value="cert" />
          <el-option label="Favicon Hash" value="favicon" />
          <el-option label="页面标题" value="title" />
          <el-option label="独立 IP" value="ip" />
          <el-option label="原始语法" value="raw" />
        </el-select>
        <el-input v-model="mapValue" size="small" style="width:230px" placeholder="如 connecteam.com 或证书 CN" @blur="loadMappingPreview" @keyup.enter="loadMappingPreview" />
        <el-select v-model="mapPlugins" multiple collapse-tags size="small" style="width:240px" placeholder="留空 = 全部已启用引擎并发">
          <el-option label="FOFA" value="mapping_fofa" />
          <el-option label="Hunter 鹰图" value="mapping_hunter" />
          <el-option label="Quake 360" value="mapping_quake" />
          <el-option label="Shodan" value="mapping_shodan" />
        </el-select>
        <el-checkbox v-model="mapAutoEnqueue" size="small">新发现自动入队</el-checkbox>
        <el-button size="small" @click="loadMappingPreview">预览语法</el-button>
        <el-button size="small" type="primary" @click="expandMappingMulti">并发扩面</el-button>
      </div>
      <div v-if="mapEngines.some(e => e.query)" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:6px;font-size:11px">
        <div v-for="e in mapEngines" :key="e.plugin_key" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:6px 8px">
          <strong>{{ e.plugin_key.replace('mapping_', '').toUpperCase() }}</strong>
          <span style="color:#64748b;margin-left:6px">{{ e.used_today }}/{{ e.daily_quota }}</span>
          <div class="mono" style="color:#0f172a;margin-top:2px;word-break:break-all">{{ e.query }}</div>
        </div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <el-button size="small" type="warning" plain @click="runOriginVerify">源站 Host+SNI 直连校验（M2）</el-button>
        <el-button size="small" type="success" plain @click="runConsoleHarvest">管控台只读二次抽取（M4）</el-button>
        <span style="font-size:12px;color:#64748b">下方推荐去噪后的高区分度指纹，点击反查跳出主域名（默认落「同证/旁站边缘」）</span>
      </div>
      <div v-if="pivotCandidates.length" style="margin-top:10px">
        <el-table :data="pivotCandidates" size="small" border max-height="220">
          <el-table-column prop="intent_type" label="维度" width="85" />
          <el-table-column prop="reason" label="高区分度指纹" min-width="200" class-name="mono" show-overflow-tooltip />
          <el-table-column prop="source_url" label="来源服务" min-width="200" class-name="mono" show-overflow-tooltip />
          <el-table-column prop="score" label="推荐分" width="75" />
          <el-table-column label="操作" width="95">
            <template #default="{ row }">
              <el-button size="small" link type="primary" @click="runSinglePivot(row)">横向反查</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title"><span class="step-badge">AI</span>LLM 智能深挖（自动研判简报）</div>
          <div class="card-sub">对高分存活代表节点汇总基线、拦截层、JS 白名单、SourceMap 线索、多版本落差与关联图谱（脱敏后）输出结构化定性与下一步核查建议</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
          <el-tag size="small" :type="aiStatus.configured ? 'success' : 'warning'">
            {{ aiStatus.configured ? `LLM 已就绪：${aiStatus.model}` : '离线启发式模式（免 Key）' }}
          </el-tag>
          <el-button link type="primary" size="small" @click="emit('go-settings')">配置 LLM Key</el-button>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px">
        <span style="font-size:12px;color:#475569">分析高分代表节点 Top</span>
        <el-input-number v-model="aiTopN" size="small" :min="1" :max="30" style="width:95px" />
        <el-button size="small" type="primary" :loading="aiRunning" @click="runAiTriageJob">开始 LLM 深挖</el-button>
        <el-button size="small" @click="refreshAiResults">刷新结果</el-button>
        <span style="font-size:12px;color:#94a3b8">未配 API Key 时自动走离线规则简报；配置 OpenAI/DeepSeek 兼容地址后自动切换真 LLM</span>
      </div>
      <el-table v-if="aiResults.length" :data="aiResults" size="small" max-height="360" stripe>
        <el-table-column type="expand">
          <template #default="{ row }">
            <div style="padding:8px 14px;font-size:12px;line-height:1.6">
              <div><strong>鉴权判断：</strong>{{ row.ai_analysis.auth_assessment }}</div>
              <div v-if="(row.ai_analysis.attack_surface_notes || []).length" style="margin-top:6px">
                <strong>关键观察：</strong>
                <ul style="margin:2px 0 0 18px;padding:0">
                  <li v-for="(n, i) in row.ai_analysis.attack_surface_notes" :key="i">{{ n }}</li>
                </ul>
              </div>
              <div v-if="(row.ai_analysis.next_checks || []).length" style="margin-top:6px">
                <strong>建议下一步：</strong>
                <ul style="margin:2px 0 0 18px;padding:0">
                  <li v-for="(c, i) in row.ai_analysis.next_checks" :key="i">{{ c }}</li>
                </ul>
              </div>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="url" label="资产 URL" min-width="220" class-name="mono" show-overflow-tooltip />
        <el-table-column prop="priority_score" label="分" width="60" />
        <el-table-column label="模式" width="105">
          <template #default="{ row }">
            <el-tag size="small" :type="row.ai_analysis.mode === 'llm' ? 'success' : 'info'">
              {{ row.ai_analysis.mode === 'llm' ? 'LLM' : '启发式' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="一句话定性" min-width="280" show-overflow-tooltip>
          <template #default="{ row }">{{ row.ai_analysis.summary }}</template>
        </el-table-column>
        <el-table-column label="分析时间" width="170">
          <template #default="{ row }">{{ (row.ai_analysis.analyzed_at || '').replace('T', ' ').slice(0, 19) }}</template>
        </el-table-column>
      </el-table>
      <div v-else style="font-size:12px;color:#94a3b8">当前项目暂无 AI 研判结果，点击「开始 LLM 深挖」立即生成。</div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title"><span class="step-badge">3</span>实时扫描进度（SSE）</div>
          <div class="card-sub">{{ activeRunId ? `当前跟踪批次：${activeRunId.slice(0, 12)}` : '发起导入或扫描后，此处实时推送执行进度' }}</div>
        </div>
      </div>
      <pre class="mono" style="background:#0b1120;color:#38bdf8;padding:10px 12px;border-radius:8px;height:130px;overflow:auto;margin:0">{{ sseLogs.join('\n') || '暂无活跃扫描流' }}</pre>
    </div>

    <div class="card">
      <div class="card-head">
        <div class="card-title">扫描批次历史</div>
        <el-button size="small" @click="refresh">刷新</el-button>
      </div>
      <div
        v-if="healthDiag"
        style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;padding:8px 10px;margin-bottom:10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;font-size:12px"
      >
        <strong style="color:#334155">健康与盲点：</strong>
        <el-tag size="small" :type="healthDiag.blindspots?.intel_proxy_configured ? 'success' : 'warning'">
          情报源代理：{{ healthDiag.blindspots?.intel_proxy_configured ? '已配置' : '直连（海外源可能丢包）' }}
        </el-tag>
        <el-tag v-if="healthDiag.blindspots?.js_dns_failed_count" size="small" type="danger">
          JS DNS 失败 {{ healthDiag.blindspots.js_dns_failed_count }}
        </el-tag>
        <el-tag v-if="healthDiag.blindspots?.js_circuit_open_count" size="small" type="warning">
          JS 熔断 {{ healthDiag.blindspots.js_circuit_open_count }}
        </el-tag>
        <el-tag v-if="healthDiag.blindspots?.high_value_js_pending_retry" size="small" type="warning">
          高优 JS 待重抓 {{ healthDiag.blindspots.high_value_js_pending_retry }}
        </el-tag>
        <el-tag v-if="healthDiag.blindspots?.tarpit_suspected_host_count" size="small" type="info">
          Tarpit 折叠宿主 {{ healthDiag.blindspots.tarpit_suspected_host_count }}
        </el-tag>
        <el-tag v-if="healthDiag.blindspots?.stale_running_runs" size="small" type="danger">
          疑卡住任务 {{ healthDiag.blindspots.stale_running_runs }}
        </el-tag>
        <el-tag
          v-for="sh in (healthDiag.source_health || []).filter((x: any) => x.failed > 0)"
          :key="sh.source"
          size="small"
          type="danger"
          effect="plain"
          :title="sh.last_error || ''"
        >
          {{ sh.source }} 失败 {{ sh.failed }}/{{ sh.runs }}
        </el-tag>
      </div>
      <el-table :data="runs" size="small" stripe>
        <el-table-column label="批次编号" width="120" class-name="mono">
          <template #default="{ row }">{{ row.id.slice(0, 12) }}</template>
        </el-table-column>
        <el-table-column label="任务类型" width="135">
          <template #default="{ row }">
            <el-tag size="small" effect="plain" :type="row.stats?.source === 'ai_triage' ? 'success' : row.stats?.tool ? 'primary' : row.stats?.intent_type ? 'warning' : 'info'">
              {{ runTaskLabel(row) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="95">
          <template #default="{ row }">
            <el-tag
              size="small"
              :type="row.status === 'completed' ? 'success' : row.status === 'running' ? 'warning' : row.status === 'failed' ? 'danger' : 'info'"
            >
              {{ lbl(RUN_STATUS_LABEL, row.status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="结果摘要" min-width="200">
          <template #default="{ row }">
            <span style="font-size:12px;color:#334155">{{ runSummary(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="触发/模式" width="145">
          <template #default="{ row }">
            <span style="font-size:12px;color:#64748b">
              {{ lbl(TRIGGER_LABEL, row.trigger_type) }} · {{ ['ai_chain', 'ai_triage'].includes(row.stats?.source) ? 'AI 分析' : row.stats?.source === 'spa_render' ? '浏览器渲染' : lbl(RUN_MODE_LABEL, row.mode) }}
            </span>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="155">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" min-width="200">
          <template #default="{ row }">
            <el-button size="small" link type="primary" @click="connectSSE(row.id)">查看实时日志</el-button>
            <el-button size="small" link @click="showFanout(row.id)">查看展开效果</el-button>
            <el-button v-if="['cancelled','partial_failed','failed'].includes(row.status)" size="small" link type="warning" @click="resume(row.id)">断点续跑</el-button>
            <el-button v-if="['pending','running'].includes(row.status)" size="small" link type="danger" @click="cancel(row.id)">取消任务</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-dialog v-model="fanoutDialog" title="本轮种子展开效果明细" width="560px">
      <pre class="mono" style="background:#f8fafc;padding:12px;border-radius:8px;border:1px solid #e2e8f0">{{ JSON.stringify(fanoutData, null, 2) }}</pre>
    </el-dialog>
  </div>
</template>
