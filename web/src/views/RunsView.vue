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
const importFmt = ref('auto')
const importText = ref('')
const autoRun = ref(true)
const passiveDomain = ref('')
const passivePlugin = ref('ct_crtsh')
const passiveAutoEnqueue = ref(false)

const cliTools = ref<Record<string, { available: boolean; path: string }>>({})
const cliTool = ref<'subfinder' | 'naabu' | 'katana'>('subfinder')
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

const sseLogs = ref<string[]>([])
const activeRunId = ref('')
let es: EventSource | null = null

const fanoutDialog = ref(false)
const fanoutData = ref<Record<string, any>>({})

const currentFmtTip = computed(
  () => IMPORT_FMT_OPTIONS.find((o) => o.value === importFmt.value)?.tip || '',
)

async function refresh() {
  if (!props.projectId) return
  const [r, t, dk] = await Promise.all([
    api.listRuns(props.projectId),
    api.listTools().catch(() => ({})),
    api.getDorks(props.projectId, dorkDomain.value.trim() || undefined).catch(() => ({ domains: [], items: [] })),
  ])
  runs.value = r
  cliTools.value = t
  dorkDomains.value = dk.domains || []
  dorks.value = dk.items || []
  if (!mapValue.value && dorkDomains.value[0]) mapValue.value = dorkDomains.value[0]
  const mq = await api.previewMappingQueries(props.projectId, mapIntent.value, mapValue.value.trim()).catch(() => ({ engines: [] }))
  mapEngines.value = mq.engines || []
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
})
</script>

<template>
  <div>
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
          <el-tag v-for="name in ['subfinder', 'naabu', 'katana']" :key="name" size="small" :type="cliTools[name]?.available ? 'success' : 'info'">
            {{ name }}：{{ cliTools[name]?.available ? '已就绪' : '未安装' }}
          </el-tag>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
        <el-select v-model="cliTool" size="small" style="width:168px">
          <el-option label="subfinder（子域）" value="subfinder" />
          <el-option label="naabu（端口）" value="naabu" />
          <el-option label="katana（爬虫）" value="katana" />
        </el-select>
        <el-input
          v-model="cliTarget"
          size="small"
          style="width:260px"
          :placeholder="cliTool === 'subfinder' ? '根域名，如 connecteam.com' : cliTool === 'naabu' ? '留空自动扫项目内域名/IP（逗号分隔）' : '留空自动爬项目存活 URL（逗号分隔）'"
        />
        <el-select v-if="cliTool === 'naabu'" v-model="cliPorts" size="small" style="width:205px">
          <el-option label="Top 100 端口" value="top-100" />
          <el-option label="Top 1000 端口" value="top-1000" />
          <el-option label="默认 24 管控端口" value="console-24" />
          <el-option label="全端口 1-65535（跳过 CDN）" value="full" />
        </el-select>
        <el-input-number v-if="cliTool === 'katana'" v-model="cliDepth" size="small" :min="1" :max="3" style="width:95px" />
        <el-checkbox v-if="cliTool !== 'katana'" v-model="cliAutoEnqueue" size="small">新发现自动入队</el-checkbox>
        <el-button size="small" type="primary" :disabled="!cliTools[cliTool]?.available" @click="runTool">立即执行</el-button>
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
      <el-table :data="runs" size="small" stripe>
        <el-table-column label="批次编号" width="120" class-name="mono">
          <template #default="{ row }">{{ row.id.slice(0, 12) }}</template>
        </el-table-column>
        <el-table-column label="触发方式" width="110">
          <template #default="{ row }">{{ lbl(TRIGGER_LABEL, row.trigger_type) }}</template>
        </el-table-column>
        <el-table-column label="执行模式" width="125">
          <template #default="{ row }">{{ lbl(RUN_MODE_LABEL, row.mode) }}</template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag
              size="small"
              :type="row.status === 'completed' ? 'success' : row.status === 'running' ? 'warning' : row.status === 'failed' ? 'danger' : 'info'"
            >
              {{ lbl(RUN_STATUS_LABEL, row.status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="requests_used" label="请求数" width="80" />
        <el-table-column prop="created_at" label="创建时间" width="180" />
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
