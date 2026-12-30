<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, setToken } from '../api'
import { PLUGIN_LABEL, SIG_TYPE_LABEL, SUPPRESSION_ACTION_LABEL, lbl } from '../labels'

const props = defineProps<{ projectId: string }>()
const emit = defineEmits<{ (e: 'projects-changed'): void }>()

const tab = ref('project')
const proj = ref<any>(null)
const sources = ref<any[]>([])
const diagnostics = ref<any>(null)
const diagLoading = ref(false)
const rulesText = ref('')
const suppressions = ref<any[]>([])
const blacklist = ref<any[]>([])
const showRawJson = ref<Record<string, boolean>>({})

const newSup = ref({ name: '', kind: 'service', status_class: '', key_regex: '', action: 'hide_in_default' })
const newBl = ref({ sig_type: 'skeleton_hash', sig_value: '', label: '' })
const pwdForm = ref({ current_password: '', new_password: '', confirm_password: '' })
const pwdSaving = ref(false)

const DEFAULT_CONSOLE_PORTS = [80, 443, 8080, 8443, 3000, 5000, 5601, 6060, 8001, 8070, 8081, 8161, 8500, 8719, 8761, 8848, 9000, 9001, 9090, 9100, 9180, 9200, 9848, 15672]
const WEB_BASIC_PORTS = [80, 443, 8080, 8443]
const portsText = ref('')
const userAgentText = ref('')
const dohUrlText = ref('')
const proxyUrlText = ref('')
const autoCliTools = ref(true)
const autoFreeIntel = ref(true)
const autoMultiMapping = ref(true)
const autoAiTriage = ref(true)
const autoMetaHarvest = ref(true)
const autoOriginVerify = ref(true)
const autoPivotExpand = ref(true)

async function loadDiagnostics() {
  diagLoading.value = true
  try {
    diagnostics.value = await api.getSourcesDiagnostics()
  } catch {
    diagnostics.value = null
  } finally {
    diagLoading.value = false
  }
}

async function loadAll() {
  const [srcs, sups, bls, rl] = await Promise.all([
    api.listSources(),
    api.listSuppression(props.projectId || undefined),
    api.listBlacklist(),
    api.getRules(),
  ])
  loadDiagnostics()
  sources.value = (srcs || []).map((s: any) => ({
    ...s,
    credentials_json: s.credentials_json || {},
    config_json: s.config_json || {},
  }))
  suppressions.value = sups
  blacklist.value = bls
  rulesText.value = rl.yaml_text
  if (props.projectId) {
    const list = await api.listProjects()
    proj.value = list.find((p: any) => p.id === props.projectId) || null
    syncPortsText()
    userAgentText.value = proj.value?.policy_json?.user_agent || ''
    dohUrlText.value = proj.value?.policy_json?.doh_url || ''
    proxyUrlText.value = proj.value?.policy_json?.proxy_url || ''
    autoCliTools.value = proj.value?.policy_json?.auto_cli_tools !== false
    autoFreeIntel.value = proj.value?.policy_json?.auto_free_intel !== false
    autoMultiMapping.value = proj.value?.policy_json?.auto_multi_mapping !== false
    autoAiTriage.value = proj.value?.policy_json?.auto_ai_triage !== false
    autoMetaHarvest.value = proj.value?.policy_json?.auto_meta_harvest !== false
    autoOriginVerify.value = proj.value?.policy_json?.auto_origin_verify !== false
    autoPivotExpand.value = proj.value?.policy_json?.auto_pivot_expand !== false
  }
}

watch(() => props.projectId, loadAll, { immediate: true })

function syncPortsText() {
  portsText.value = (proj.value?.allowed_ports || []).join(',')
}

function applyPortPreset(preset: number[]) {
  if (!proj.value) return
  proj.value.allowed_ports = [...preset]
  syncPortsText()
}

const wwwTypoHosts = computed(() =>
  ((proj.value?.allowed_hosts || []) as string[]).filter((s) => /^\*\.www\./i.test(String(s || '').trim())),
)
const webhookDisabled = computed(() => {
  const wh = sources.value.find((s: any) => s.plugin_key === 'webhook_generic')
  return !wh || !wh.enabled
})
function fixWwwTypoHosts() {
  if (!proj.value) return
  proj.value.allowed_hosts = ((proj.value.allowed_hosts || []) as string[]).map((h) => {
    const t = String(h || '').trim()
    return /^\*\.www\./i.test(t) ? `*.${t.slice(6)}` : t
  })
}

function allowAllHosts() {
  if (!proj.value) return
  proj.value.allowed_hosts = ['*']
}

function applyCronPreset(cron: string) {
  if (!proj.value) return
  proj.value.schedule_cron = cron
}

async function saveProject() {
  if (!proj.value) return
  const parsedPorts = portsText.value.trim()
    ? portsText.value
        .split(/[,\s]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
    : []
  proj.value.allowed_ports = Array.from(new Set(parsedPorts)).sort((a, b) => a - b)
  syncPortsText()
  const hosts = (proj.value.allowed_hosts || []).map((s: string) => s.trim()).filter(Boolean)
  proj.value.allowed_hosts = hosts.length ? hosts : ['*']
  const nextPolicy = { ...(proj.value.policy_json || {}) }
  if (userAgentText.value.trim()) nextPolicy.user_agent = userAgentText.value.trim()
  else delete nextPolicy.user_agent
  if (dohUrlText.value.trim()) nextPolicy.doh_url = dohUrlText.value.trim()
  else delete nextPolicy.doh_url
  if (proxyUrlText.value.trim()) nextPolicy.proxy_url = proxyUrlText.value.trim()
  else delete nextPolicy.proxy_url
  nextPolicy.auto_cli_tools = autoCliTools.value
  nextPolicy.auto_free_intel = autoFreeIntel.value
  nextPolicy.auto_multi_mapping = autoMultiMapping.value
  nextPolicy.auto_ai_triage = autoAiTriage.value
  nextPolicy.auto_meta_harvest = autoMetaHarvest.value
  nextPolicy.auto_origin_verify = autoOriginVerify.value
  nextPolicy.auto_pivot_expand = autoPivotExpand.value
  await api.updateProject(proj.value.id, {
    allowed_hosts: proj.value.allowed_hosts,
    denied_hosts: proj.value.denied_hosts,
    allowed_ports: proj.value.allowed_ports,
    allow_private_ips: proj.value.allow_private_ips,
    verify_tls: proj.value.verify_tls,
    schedule_cron: proj.value.schedule_cron || null,
    quiet_hours_utc: proj.value.quiet_hours_utc || null,
    max_qps: proj.value.max_qps,
    max_requests_per_service: proj.value.max_requests_per_service,
    max_depth: proj.value.max_depth,
    policy_json: nextPolicy,
  })
  proj.value.policy_json = nextPolicy
  ElMessage.success('项目配置已保存')
  emit('projects-changed')
}

async function applyDefaultNoiseTemplates() {
  if (!props.projectId) return
  const res = await api.applyDefaultTemplates(props.projectId)
  ElMessage.success(`已导入默认降噪模板：新增黑名单 ${res.blacklist_added} 条、抑制规则 ${res.suppression_added} 条`)
  loadAll()
}

async function runRecorrelateNow() {
  if (!props.projectId) return
  await api.triggerRun(props.projectId, { mode: 'recorrelate' })
  ElMessage.success('已派发重算聚类与关联任务')
}

function getWebhookUrl(s: any): string {
  return s.credentials_json?.webhook_url || s.config_json?.webhook_url || ''
}

function setWebhookUrl(s: any, val: string) {
  if (!s.credentials_json) s.credentials_json = {}
  s.credentials_json.webhook_url = val.trim()
}

function setField(obj: any, key: string, val: string) {
  if (val.trim()) obj[key] = val.trim()
  else delete obj[key]
}

async function saveSource(s: any) {
  await api.updateSource(s.plugin_key, {
    enabled: s.enabled,
    daily_quota: s.daily_quota,
    config_json: s.config_json,
    credentials_json: s.credentials_json,
  })
  ElMessage.success(`已保存「${lbl(PLUGIN_LABEL, s.plugin_key)}」`)
  loadAll()
}

async function testWh() {
  try {
    await api.testWebhook()
    ElMessage.success('Webhook 测试告警发送成功')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '测试失败，请先保存正确的 Webhook 地址')
  }
}

async function saveRules() {
  try {
    const res = await api.saveRules(rulesText.value)
    ElMessage.success(`规则校验通过并已热更新（版本 v${res.version}，共 ${res.rules} 条规则）`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '规则校验失败，请检查 YAML 语法')
  }
}

async function addSup() {
  if (!newSup.value.name.trim()) {
    ElMessage.warning('请填写规则名称')
    return
  }
  const mj: Record<string, any> = {}
  if (newSup.value.kind) mj.kind = newSup.value.kind
  if (newSup.value.status_class) mj.status_class = newSup.value.status_class
  if (newSup.value.key_regex) mj.key_regex = newSup.value.key_regex
  await api.createSuppression({ project_id: props.projectId || null, name: newSup.value.name.trim(), match_json: mj, action: newSup.value.action })
  newSup.value = { name: '', kind: 'service', status_class: '', key_regex: '', action: 'hide_in_default' }
  ElMessage.success('降噪抑制规则已创建')
  loadAll()
}

async function delSup(id: string) {
  await api.deleteSuppression(id)
  ElMessage.success('已删除')
  loadAll()
}

async function addBl() {
  if (!newBl.value.sig_value.trim()) {
    ElMessage.warning('请输入签名值')
    return
  }
  await api.addBlacklist({ project_id: props.projectId || null, ...newBl.value })
  newBl.value = { sig_type: 'skeleton_hash', sig_value: '', label: '' }
  ElMessage.success('已加入通用指纹黑名单')
  loadAll()
}

async function delBl(id: string) {
  await api.deleteBlacklist(id)
  ElMessage.success('已移除')
  loadAll()
}

async function submitChangePassword() {
  const { current_password, new_password, confirm_password } = pwdForm.value
  if (!current_password || !new_password || !confirm_password) {
    ElMessage.warning('请完整填写当前密码与新密码')
    return
  }
  if (new_password.length < 8) {
    ElMessage.warning('新密码长度至少为 8 位')
    return
  }
  if (new_password !== confirm_password) {
    ElMessage.warning('两次输入的新密码不一致')
    return
  }
  if (new_password === current_password) {
    ElMessage.warning('新密码不能与当前密码相同')
    return
  }
  pwdSaving.value = true
  try {
    const res = await api.changePassword(current_password, new_password, confirm_password)
    if (res?.token) setToken(res.token)
    pwdForm.value = { current_password: '', new_password: '', confirm_password: '' }
    ElMessage.success('密码修改成功，其他设备的旧登录态已失效')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '密码修改失败')
  } finally {
    pwdSaving.value = false
  }
}

const llmModels = ref<Array<{ id: string; owned_by: string; context_length: number | null }>>([])
const llmModelsLoading = ref(false)
const llmTesting = ref(false)
const llmModelSearch = ref('')

const filteredLlmModels = computed(() => {
  const kw = llmModelSearch.value.trim().toLowerCase()
  if (!kw) return llmModels.value
  return llmModels.value.filter((m) => m.id.toLowerCase().includes(kw) || (m.owned_by || '').toLowerCase().includes(kw))
})

async function fetchLlmModelsList(s: any) {
  llmModelsLoading.value = true
  try {
    const res = await api.fetchLlmModels({
      api_base: s.config_json?.api_base || s.config_json?.base_url || '',
      api_key: s.credentials_json?.api_key || '',
    })
    llmModels.value = res.models || []
    if (!s.config_json) s.config_json = {}
    if (!s.config_json.model && llmModels.value.length > 0) {
      s.config_json.model = llmModels.value[0].id
    }
    ElMessage.success(`已获取 ${llmModels.value.length} 个可用模型`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '获取模型列表失败，请检查接口地址与 API Key')
  } finally {
    llmModelsLoading.value = false
  }
}

async function testLlmConn(s: any) {
  llmTesting.value = true
  try {
    const res = await api.testLlmConnection({
      api_base: s.config_json?.api_base || s.config_json?.base_url || '',
      api_key: s.credentials_json?.api_key || '',
      model: s.config_json?.model || '',
    })
    ElMessage.success(`连接成功：${res.model}（${res.latency_ms} ms）`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '模型连接检测失败')
  } finally {
    llmTesting.value = false
  }
}

function fmtCtx(n: number | null) {
  if (!n) return ''
  return n >= 1000 ? `${Math.round(n / 1000)}K context` : `${n} context`
}

async function deleteCurrentProject() {
  if (!proj.value || !props.projectId) return
  try {
    await ElMessageBox.confirm(
      `确定永久删除项目「${proj.value.name}」及其全部节点、边、扫描批次、变更事件和规则？此操作不可撤销！`,
      '危险操作：删除项目',
      { type: 'warning', confirmButtonText: '确认删除', cancelButtonText: '取消', confirmButtonClass: 'el-button--danger' },
    )
  } catch {
    return
  }
  await api.deleteProject(props.projectId)
  ElMessage.success(`已删除项目「${proj.value.name}」`)
  proj.value = null
  emit('projects-changed')
}

function usesQuota(key: string) {
  return ['ct_crtsh', 'ct_certspotter', 'pdns_generic', 'mapping_fofa', 'mapping_hunter', 'mapping_quake', 'mapping_shodan'].includes(key)
}

function isKeyPlugin(key: string) {
  return ['mapping_fofa', 'mapping_hunter', 'mapping_quake', 'mapping_shodan', 'ct_certspotter', 'pdns_generic', 'otx_pdns', 'urlscan_free', 'llm_triage'].includes(key)
}
</script>

<template>
  <div class="card">
    <div class="card-head" style="margin-bottom:4px">
      <div>
        <div class="card-title">系统配置</div>
        <div class="card-sub">集中管理扫描范围、端口预设、定时巡检、测绘/被动源密钥、Webhook 告警和降噪规则</div>
      </div>
    </div>

    <el-tabs v-model="tab">
      <el-tab-pane label="项目范围与调度" name="project">
        <el-form v-if="proj" label-width="140px" size="small" style="max-width:680px;margin-top:8px">
          <el-form-item label="允许扫描域名">
            <div style="width:100%">
              <el-select v-model="proj.allowed_hosts" multiple filterable allow-create default-first-option style="width:100%" placeholder="填 * 表示放开全部域名/IP，或输入如 *.example.com 回车" />
              <div v-if="wwwTypoHosts.length" style="margin-top:6px;padding:6px 10px;border-radius:6px;background:#fef3c7;color:#92400e;font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:8px">
                <span>检测到疑似误填：<code class="mono">{{ wwwTypoHosts.join(', ') }}</code>，建议改为根域泛匹配以免漏掉子域名</span>
                <el-button size="small" type="warning" plain @click="fixWwwTypoHosts">一键修正</el-button>
              </div>
              <div style="margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                <el-button size="small" type="primary" plain @click="allowAllHosts">放开全部 (*)</el-button>
                <span style="font-size:12px;color:#64748b">填 <code class="mono">*</code> 表示放开全部，仅受下方「排除域名黑名单」限制</span>
              </div>
            </div>
          </el-form-item>
          <el-form-item label="排除域名黑名单">
            <div style="width:100%">
              <el-select v-model="proj.denied_hosts" multiple filterable allow-create default-first-option style="width:100%" placeholder="例如第三方支付、CDN 等不希望扫到的域名或 IP/网段" />
              <div style="margin-top:4px;font-size:12px;color:#64748b">优先级最高：命中黑名单的域名、IP 或 CIDR 一律拒绝扫描</div>
            </div>
          </el-form-item>
          <el-form-item label="允许探测端口">
            <div style="width:100%">
              <el-input v-model="portsText" type="textarea" :rows="2" class="mono" placeholder="留空表示全端口 (1–65535)，或填写如 80,443,8080,8443" />
              <div style="margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                <el-button size="small" type="success" plain @click="applyPortPreset([])">全端口 (1–65535)</el-button>
                <el-button size="small" @click="applyPortPreset(WEB_BASIC_PORTS)">常用 Web（4 个）</el-button>
                <el-button size="small" type="primary" plain @click="applyPortPreset(DEFAULT_CONSOLE_PORTS)">默认管控台预设（24 个）</el-button>
                <span v-if="!portsText.trim()" style="font-size:12px;color:#15803d;font-weight:600">当前：全端口不限制</span>
              </div>
            </div>
          </el-form-item>
          <el-form-item label="允许扫描私网 IP">
            <el-switch v-model="proj.allow_private_ips" />
            <span style="margin-left:8px;font-size:12px;color:#64748b">仅本地靶场或已授权内网测试时开启</span>
          </el-form-item>
          <el-form-item label="校验 TLS 证书">
            <el-switch v-model="proj.verify_tls" />
            <span style="margin-left:8px;font-size:12px;color:#64748b">遇自签证书靶场可关闭</span>
          </el-form-item>
          <el-form-item label="定时巡检 (Cron)">
            <div style="width:100%">
              <el-input v-model="proj.schedule_cron" placeholder="留空表示仅手动运行，例如 0 2 * * *" />
              <div v-if="proj.schedule_cron && webhookDisabled" style="margin-top:6px;padding:6px 10px;border-radius:6px;background:#eff6ff;color:#1e40af;font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:8px">
                <span>已配置定时巡检，但 <code class="mono">webhook_generic</code> 尚未启用，变更不会推送告警</span>
                <el-button size="small" type="primary" plain @click="tab = 'sources'">去启用</el-button>
              </div>
              <div style="margin-top:6px;display:flex;gap:8px;flex-wrap:wrap">
                <el-button size="small" @click="applyCronPreset('0 2 * * *')">每天凌晨 2 点 (UTC)</el-button>
                <el-button size="small" @click="applyCronPreset('0 */12 * * *')">每 12 小时</el-button>
                <el-button size="small" @click="applyCronPreset('0 */6 * * *')">每 6 小时</el-button>
                <el-button size="small" @click="applyCronPreset('')">仅手动触发</el-button>
              </div>
            </div>
          </el-form-item>
          <el-form-item label="免打扰时段 (UTC)">
            <el-input v-model="proj.quiet_hours_utc" placeholder="例如 16:00-23:00（留空表示全天允许推送摘要）" />
          </el-form-item>
          <el-form-item label="单机限速 (QPS)">
            <el-input-number v-model="proj.max_qps" :min="1" :max="50" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">每秒最大请求数，避免打挂目标</span>
          </el-form-item>
          <el-form-item label="最大展开深度">
            <el-input-number v-model="proj.max_depth" :min="0" :max="4" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">从初始种子继续递归发现线索的层数</span>
          </el-form-item>
          <el-form-item label="自定义 User-Agent">
            <div style="width:100%">
              <el-input v-model="userAgentText" placeholder="留空使用默认 asset-graph/0.2 (authorized-inventory)" />
              <div style="margin-top:6px;display:flex;gap:8px;flex-wrap:wrap">
                <el-button size="small" @click="userAgentText = 'asset-graph/0.2 (bugcrowd)'">填入 Bugcrowd 标识</el-button>
                <el-button size="small" @click="userAgentText = ''">恢复默认</el-button>
              </div>
            </div>
          </el-form-item>
          <el-form-item label="DoH 解析地址（可选）">
            <el-input v-model="dohUrlText" placeholder="默认遇 198.18.* Fake-IP 时自动切 https://dns.alidns.com/resolve" />
          </el-form-item>
          <el-form-item label="HTTP 代理（可选）">
            <div style="width:100%">
              <el-input v-model="proxyUrlText" placeholder="留空直连；海外项目可填如 http://192.168.8.1:7897（自动切远程 DoH）" />
              <div style="margin-top:4px;font-size:12px;color:#64748b">仅影响当前项目的主动探测/JS 抓取/SourceMap 盲探，国内项目留空保持直连</div>
            </div>
          </el-form-item>
          <el-form-item label="自动联动 Go 工具链">
            <el-switch v-model="autoCliTools" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">开启后：导入通配域名自动调 subfinder；扫描完成后自动调 naabu（24 管控端口）+ katana（深度 2）并重算关联（1 小时冷却锁）</span>
          </el-form-item>
          <el-form-item label="自动联动免费情报源">
            <el-switch v-model="autoFreeIntel" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">扫描完成后自动跑 URLScan + InternetDB（2 小时冷却）；otx_pdns 仅在启用且填 Key 后自动跑（6 小时冷却）；搜索引擎语法仅本地生成，不抓搜索页</span>
          </el-form-item>
          <el-form-item label="自动多引擎测绘扩面">
            <el-switch v-model="autoMultiMapping" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">扫描完成后并发调用已启用且有 Key 的测绘引擎（FOFA/Shodan/Hunter/Quake），仅查主根域（24 小时冷却，每引擎每天 1 次配额）</span>
          </el-form-item>
          <el-form-item label="自动 LLM 智能深挖">
            <el-switch v-model="autoAiTriage" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">扫描完成后在 llm_triage 已启用且有 Key 时自动分析 Top 10 未深挖高分服务（6 小时冷却，自动跳过已有 LLM 结果的节点）</span>
          </el-form-item>
          <el-form-item label="自动元文件与头抽取">
            <el-switch v-model="autoMetaHarvest" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">被动提取 CSP/CORS/Link，并对存活站点轻探 robots/sitemap/.well-known（上限 5 请求，24 小时缓存）</span>
          </el-form-item>
          <el-form-item label="自动源站直连校验">
            <el-switch v-model="autoOriginVerify" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">对历史解析与同证非 CDN IP 发起只读 Host+SNI 直连核验（12 小时冷却，命中发高危信号）</span>
          </el-form-item>
          <el-form-item label="自动二轮指纹横向">
            <el-switch v-model="autoPivotExpand" />
            <span style="margin-left:10px;font-size:12px;color:#64748b">默认开启（24h 冷却、每次最多 2 个去重高区分度指纹，结果默认落边缘视图防误报/防烧配额）</span>
          </el-form-item>
          <el-form-item>
            <el-button type="primary" @click="saveProject">保存项目配置</el-button>
            <el-button size="default" style="margin-left:8px" @click="api.testWebhook().then(() => ElMessage.success('Webhook 测试消息已发送')).catch((e: any) => ElMessage.error(e?.response?.data?.detail || 'Webhook 测试失败'))">测试 Webhook 告警</el-button>
            <el-button @click="applyDefaultNoiseTemplates">一键导入默认降噪模板</el-button>
            <el-button plain @click="runRecorrelateNow">立即重算聚类关联</el-button>
          </el-form-item>
          <el-form-item label="危险操作">
            <el-button type="danger" plain @click="deleteCurrentProject">删除当前项目</el-button>
            <span style="margin-left:10px;font-size:12px;color:#94a3b8">级联删除该项目下全部资产节点、关系边、扫描记录与降噪规则（不可恢复）</span>
          </el-form-item>
        </el-form>
        <el-empty v-else description="请先在顶部选择或创建一个项目" :image-size="60" />
      </el-tab-pane>

      <el-tab-pane label="数据源与告警" name="sources">
        <div style="border:1px solid #cbd5e1;border-radius:8px;padding:12px 14px;background:#fff;margin-top:8px;margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            <div style="font-size:13px;font-weight:700;color:#0f172a">数据源与运行环境健康矩阵</div>
            <el-button size="small" :loading="diagLoading" @click="loadDiagnostics">刷新诊断</el-button>
          </div>
          <div v-if="diagnostics" style="display:flex;flex-direction:column;gap:8px">
            <div style="display:flex;gap:8px;flex-wrap:wrap;font-size:12px">
              <el-tag type="success" size="small">就绪 {{ diagnostics.summary.ready_sources }}/{{ diagnostics.summary.total_sources }}</el-tag>
              <el-tag v-if="diagnostics.summary.missing_key_sources" type="warning" size="small">缺 Key {{ diagnostics.summary.missing_key_sources }}</el-tag>
              <el-tag v-if="diagnostics.summary.quota_exhausted_sources" type="danger" size="small">配额满 {{ diagnostics.summary.quota_exhausted_sources }}</el-tag>
              <el-tag type="info" size="small">未启用 {{ diagnostics.summary.disabled_sources }}</el-tag>
              <el-tag :type="diagnostics.summary.tools_ready === diagnostics.summary.tools_total ? 'success' : 'warning'" size="small">
                Go 工具 {{ diagnostics.summary.tools_ready }}/{{ diagnostics.summary.tools_total }}
              </el-tag>
              <el-tag :type="diagnostics.dns.ok ? 'success' : 'danger'" size="small">
                DNS {{ diagnostics.dns.ok ? `${diagnostics.dns.latency_ms}ms` : `异常(${diagnostics.dns.error})` }}
              </el-tag>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <el-tag v-for="t in diagnostics.tools" :key="t.name" size="small" :type="t.available ? 'success' : 'info'" effect="plain">
                {{ t.name }}: {{ t.available ? '✓' : '缺失' }}
              </el-tag>
            </div>
            <el-table :data="diagnostics.sources" size="small" border max-height="240">
              <el-table-column prop="plugin_key" label="数据源" width="165" class-name="mono" />
              <el-table-column label="状态" width="95">
                <template #default="{ row }">
                  <el-tag v-if="row.health === 'ready'" size="small" type="success">就绪</el-tag>
                  <el-tag v-else-if="row.health === 'missing_key'" size="small" type="warning">缺 Key</el-tag>
                  <el-tag v-else-if="row.health === 'quota_exhausted'" size="small" type="danger">配额满</el-tag>
                  <el-tag v-else size="small" type="info">未启用</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="今日配额" width="100">
                <template #default="{ row }">{{ row.used_today }} / {{ row.daily_quota }}</template>
              </el-table-column>
              <el-table-column prop="note" label="说明" min-width="200" show-overflow-tooltip />
            </el-table>
          </div>
          <div v-else style="font-size:12px;color:#94a3b8">加载诊断信息中...</div>
        </div>
        <div style="display:flex;flex-direction:column;gap:10px;margin-top:8px">
          <div
            v-for="s in sources"
            :key="s.plugin_key"
            style="border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;background:#f8fafc"
          >
            <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px">
              <el-switch v-model="s.enabled" />
              <div style="font-weight:700;min-width:165px">{{ lbl(PLUGIN_LABEL, s.plugin_key) }}</div>
              <span class="mono" style="color:#64748b">{{ s.plugin_key }}</span>
              <div style="margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <template v-if="usesQuota(s.plugin_key)">
                  <span style="font-size:12px;color:#64748b">今日配额 {{ s.used_today }} /</span>
                  <el-input-number v-model="s.daily_quota" size="small" :min="0" style="width:95px" />
                </template>
                <el-button size="small" type="primary" @click="saveSource(s)">保存</el-button>
                <el-button v-if="s.plugin_key === 'webhook_generic'" size="small" type="warning" plain @click="testWh">发送测试告警</el-button>
                <el-button size="small" link @click="showRawJson[s.plugin_key] = !showRawJson[s.plugin_key]">
                  {{ showRawJson[s.plugin_key] ? '收起高级 JSON' : '高级 JSON' }}
                </el-button>
              </div>
            </div>

            <!-- 友好表单：Webhook -->
            <div v-if="s.plugin_key === 'webhook_generic'" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
              <span style="font-size:12px;color:#475569;min-width:92px">Webhook 地址</span>
              <el-input
                :model-value="getWebhookUrl(s)"
                size="small"
                placeholder="例如飞书 / 钉钉 / 企业微信机器人 Webhook URL"
                style="flex:1;min-width:260px"
                @update:model-value="(v: string) => setWebhookUrl(s, v)"
              />
            </div>

            <!-- 友好表单：需要密钥的测绘/被动源 -->
            <div v-else-if="isKeyPlugin(s.plugin_key)" style="display:flex;gap:12px;flex-wrap:wrap">
              <div v-if="s.plugin_key === 'mapping_fofa'" style="display:flex;align-items:center;gap:6px;min-width:220px;flex:1">
                <span style="font-size:12px;color:#475569;white-space:nowrap">Email</span>
                <el-input
                  :model-value="s.credentials_json?.email || ''"
                  size="small"
                  placeholder="可选，老版账号需要"
                  @update:model-value="(v: string) => setField(s.credentials_json, 'email', v)"
                />
              </div>
              <div style="display:flex;align-items:center;gap:6px;min-width:220px;flex:1">
                <span style="font-size:12px;color:#475569;white-space:nowrap">API Key</span>
                <el-input
                  :model-value="s.credentials_json?.api_key || ''"
                  size="small"
                  type="password"
                  show-password
                  placeholder="填写对应平台密钥"
                  @update:model-value="(v: string) => setField(s.credentials_json, 'api_key', v)"
                />
              </div>
              <div v-if="s.plugin_key === 'llm_triage'" style="display:flex;align-items:center;gap:6px;min-width:340px;flex:1.5;flex-wrap:wrap">
                <span style="font-size:12px;color:#475569;white-space:nowrap">模型名称</span>
                <el-select
                  :model-value="s.config_json?.model || ''"
                  size="small"
                  filterable
                  allow-create
                  default-first-option
                  placeholder="点击「刷新列表」自动获取，或手动输入"
                  style="flex:1;min-width:210px"
                  @update:model-value="(v: string) => setField(s.config_json, 'model', v)"
                >
                  <el-option v-for="m in llmModels" :key="m.id" :label="m.id" :value="m.id">
                    <div style="display:flex;justify-content:space-between;gap:10px;align-items:center">
                      <span class="mono" style="font-size:12px">{{ m.id }}</span>
                      <span style="font-size:11px;color:#94a3b8">{{ [fmtCtx(m.context_length), m.owned_by].filter(Boolean).join(' · ') }}</span>
                    </div>
                  </el-option>
                </el-select>
                <el-button size="small" :loading="llmModelsLoading" @click="fetchLlmModelsList(s)">刷新列表</el-button>
                <el-button size="small" type="success" plain :loading="llmTesting" @click="testLlmConn(s)">检测</el-button>
              </div>
              <div style="display:flex;align-items:center;gap:6px;min-width:260px;flex:1.4">
                <span style="font-size:12px;color:#475569;white-space:nowrap">接口地址</span>
                <el-input
                  :model-value="s.config_json?.api_base || s.config_json?.base_url || ''"
                  size="small"
                  :placeholder="s.plugin_key === 'llm_triage' ? '如 https://api.openai.com/v1 或 DeepSeek 兼容地址' : '留空则使用官方默认接口'"
                  @update:model-value="(v: string) => setField(s.config_json, s.plugin_key === 'llm_triage' ? 'api_base' : 'base_url', v)"
                />
              </div>
            </div>

            <div v-if="s.plugin_key === 'llm_triage' && llmModels.length" style="margin-top:10px;border:1px solid #e2e8f0;border-radius:8px;padding:10px;background:#f8fafc">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap">
                <el-input v-model="llmModelSearch" size="small" clearable placeholder="搜索模型..." style="max-width:260px" />
                <span style="font-size:12px;color:#64748b">共 {{ filteredLlmModels.length }} / {{ llmModels.length }} 个模型（点击即设为当前模型，记得点「保存」）</span>
              </div>
              <div style="max-height:220px;overflow-y:auto;display:flex;flex-direction:column;gap:4px">
                <div
                  v-for="m in filteredLlmModels"
                  :key="m.id"
                  @click="setField(s.config_json, 'model', m.id)"
                  style="display:flex;justify-content:space-between;align-items:center;padding:6px 10px;border-radius:6px;cursor:pointer;background:#fff;border:1px solid"
                  :style="{ borderColor: s.config_json?.model === m.id ? '#2563eb' : '#e2e8f0' }"
                >
                  <div>
                    <div class="mono" style="font-size:12px;font-weight:600;color:#0f172a">{{ m.id }}</div>
                    <div v-if="m.context_length || m.owned_by" style="font-size:11px;color:#64748b">
                      {{ [fmtCtx(m.context_length), m.owned_by].filter(Boolean).join(' · ') }}
                    </div>
                  </div>
                  <el-tag size="small" :type="s.config_json?.model === m.id ? 'primary' : 'info'">
                    {{ s.config_json?.model === m.id ? '已选中' : '选用' }}
                  </el-tag>
                </div>
              </div>
            </div>

            <div v-if="showRawJson[s.plugin_key]" style="margin-top:10px;display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px">
              <div>
                <div style="font-size:11px;color:#64748b;margin-bottom:4px">凭据 JSON（credentials_json）</div>
                <el-input
                  :model-value="JSON.stringify(s.credentials_json)"
                  size="small"
                  class="mono"
                  @change="(v: string) => { try { s.credentials_json = JSON.parse(v) } catch { ElMessage.warning('JSON 格式无效') } }"
                />
              </div>
              <div>
                <div style="font-size:11px;color:#64748b;margin-bottom:4px">参数 JSON（config_json）</div>
                <el-input
                  :model-value="JSON.stringify(s.config_json)"
                  size="small"
                  class="mono"
                  @change="(v: string) => { try { s.config_json = JSON.parse(v) } catch { ElMessage.warning('JSON 格式无效') } }"
                />
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="识别规则热更新" name="rules">
        <div style="font-size:12px;color:#64748b;margin:4px 0 8px">
          在线编辑 `signatures.yaml` 指纹与分类规则。保存时会自动跑内置自检用例，校验通过后立即热生效，无需重启容器。
        </div>
        <el-input v-model="rulesText" type="textarea" :rows="18" class="mono" />
        <el-button type="primary" size="small" style="margin-top:10px" @click="saveRules">校验并热更新规则</el-button>
      </el-tab-pane>

      <el-tab-pane label="降噪抑制规则" name="suppression">
        <div style="display:flex;gap:8px;margin:6px 0 12px;flex-wrap:wrap">
          <el-input v-model="newSup.name" size="small" placeholder="规则名称" style="width:160px" />
          <el-input v-model="newSup.status_class" size="small" placeholder="响应分类码（可选）" style="width:160px" />
          <el-input v-model="newSup.key_regex" size="small" placeholder="正则匹配资产（可选）" style="width:185px" />
          <el-select v-model="newSup.action" size="small" style="width:145px">
            <el-option v-for="(label, k) in SUPPRESSION_ACTION_LABEL" :key="k" :label="label" :value="k" />
          </el-select>
          <el-button size="small" type="primary" @click="addSup">新增抑制规则</el-button>
        </div>
        <el-table :data="suppressions" size="small" stripe>
          <el-table-column prop="name" label="规则名称" min-width="160" />
          <el-table-column label="执行动作" width="130">
            <template #default="{ row }"><el-tag size="small">{{ lbl(SUPPRESSION_ACTION_LABEL, row.action) }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="hit_count" label="命中次数" width="90" />
          <el-table-column label="匹配条件" min-width="200" class-name="mono">
            <template #default="{ row }">{{ JSON.stringify(row.match_json) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="80">
            <template #default="{ row }"><el-button size="small" link type="danger" @click="delSup(row.id)">删除</el-button></template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="通用指纹黑名单" name="blacklist">
        <div style="display:flex;gap:8px;margin:6px 0 12px;flex-wrap:wrap">
          <el-select v-model="newBl.sig_type" size="small" style="width:160px">
            <el-option v-for="(label, k) in SIG_TYPE_LABEL" :key="k" :label="label" :value="k" />
          </el-select>
          <el-input v-model="newBl.sig_value" size="small" placeholder="输入指纹签名值" style="width:220px" />
          <el-input v-model="newBl.label" size="small" placeholder="说明（如 Nginx 默认 404）" style="width:200px" />
          <el-button size="small" type="primary" @click="addBl">加入黑名单</el-button>
        </div>
        <el-table :data="blacklist" size="small" stripe>
          <el-table-column label="指纹维度" width="140">
            <template #default="{ row }">{{ lbl(SIG_TYPE_LABEL, row.sig_type) }}</template>
          </el-table-column>
          <el-table-column prop="sig_value" label="签名值" class-name="mono" />
          <el-table-column prop="label" label="说明" width="200" />
          <el-table-column label="操作" width="80">
            <template #default="{ row }"><el-button size="small" link type="danger" @click="delBl(row.id)">删除</el-button></template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="账号与密码" name="account">
        <div style="max-width:440px;padding:8px 0">
          <div style="font-size:12px;color:#64748b;margin-bottom:14px">
            修改管理员密码后将使用 scrypt 哈希持久化保存（重启容器不丢失），当前浏览器自动续签，其他设备的旧 Token / Cookie 会立即失效。
          </div>
          <el-form label-width="100px" @submit.prevent="submitChangePassword">
            <el-form-item label="当前密码">
              <el-input v-model="pwdForm.current_password" type="password" show-password autocomplete="current-password" />
            </el-form-item>
            <el-form-item label="新密码">
              <el-input v-model="pwdForm.new_password" type="password" show-password autocomplete="new-password" placeholder="至少 8 位" />
            </el-form-item>
            <el-form-item label="确认新密码">
              <el-input v-model="pwdForm.confirm_password" type="password" show-password autocomplete="new-password" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="pwdSaving" @click="submitChangePassword">保存新密码</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
