<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, getToken, setToken } from './api'
import OverviewView from './views/OverviewView.vue'
import AssetsView from './views/AssetsView.vue'
import ClustersView from './views/ClustersView.vue'
import GraphView from './views/GraphView.vue'
import RunsView from './views/RunsView.vue'
import SettingsView from './views/SettingsView.vue'

const authed = ref(false)
const checking = ref(true)
const username = ref('admin')
const password = ref('')
const loginLoading = ref(false)

const activeView = ref<'overview' | 'assets' | 'clusters' | 'graph' | 'runs' | 'settings'>('overview')
const projects = ref<any[]>([])
const currentProjectId = ref('')
const graphCenterId = ref('')
const focusNodeId = ref('')

const createDialog = ref(false)
const newProj = ref({ name: '', description: '', allowed_hosts: '*', allow_private_ips: false, verify_tls: true })
const newProjWwwTypo = computed(() =>
  newProj.value.allowed_hosts
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter((s) => /^\*\.www\./i.test(s)),
)
function fixNewProjWwwTypo() {
  newProj.value.allowed_hosts = newProj.value.allowed_hosts
    .split(/([,\n]+)/)
    .map((tok) => tok.trim().match(/^\*\.www\.(.+)$/i) ? `*.${tok.trim().slice(6)}` : tok)
    .join('')
}

const pwdDialog = ref(false)
const pwdSaving = ref(false)
const pwdForm = ref({ current_password: '', new_password: '', confirm_password: '' })

const navItems = [
  { key: 'overview', label: '总览与重点资产', icon: 'DataAnalysis' },
  { key: 'assets', label: '全部资产清单', icon: 'Grid' },
  { key: 'clusters', label: '相似指纹与网段', icon: 'Collection' },
  { key: 'graph', label: '资产关系图谱', icon: 'Share' },
  { key: 'runs', label: '导入资产与任务', icon: 'Upload' },
  { key: 'settings', label: '系统配置', icon: 'Setting' },
] as const

async function loadProjects() {
  projects.value = await api.listProjects()
  if (projects.value.length === 0) {
    currentProjectId.value = ''
  } else if (!projects.value.some((p) => p.id === currentProjectId.value)) {
    currentProjectId.value = projects.value[0].id
  }
}

async function handleLogin() {
  loginLoading.value = true
  try {
    const res = await api.login(username.value, password.value)
    setToken(res.token)
    authed.value = true
    password.value = ''
    await loadProjects()
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '登录失败，请检查账号或密码')
  } finally {
    loginLoading.value = false
  }
}

async function handleLogout() {
  try {
    await api.logout()
  } finally {
    setToken('')
    authed.value = false
  }
}

function openPwdDialog() {
  pwdForm.value = { current_password: '', new_password: '', confirm_password: '' }
  pwdDialog.value = true
}

async function handleChangePassword() {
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
    pwdDialog.value = false
    pwdForm.value = { current_password: '', new_password: '', confirm_password: '' }
    ElMessage.success('密码修改成功，其他设备的旧登录态已失效')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '密码修改失败')
  } finally {
    pwdSaving.value = false
  }
}

async function createProject() {
  if (!newProj.value.name.trim()) {
    ElMessage.warning('请输入项目名称')
    return
  }
  const hosts = newProj.value.allowed_hosts.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean)
  try {
    const p = await api.createProject({
      name: newProj.value.name.trim(),
      description: newProj.value.description,
      allowed_hosts: hosts.length ? hosts : ['*'],
      allow_private_ips: newProj.value.allow_private_ips,
      verify_tls: newProj.value.verify_tls,
    })
    createDialog.value = false
    newProj.value = { name: '', description: '', allowed_hosts: '*', allow_private_ips: false, verify_tls: true }
    await loadProjects()
    currentProjectId.value = p.id
    activeView.value = 'runs'
    ElMessage.success('项目创建成功，可以直接导入资产并开始扫描')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '创建失败')
  }
}

function openNodeGraph(nodeId: string) {
  graphCenterId.value = nodeId
  activeView.value = 'graph'
}

function openNodeDetail(nodeId: string) {
  focusNodeId.value = nodeId
  activeView.value = 'assets'
}

function goView(v: 'overview' | 'assets' | 'clusters' | 'graph' | 'runs' | 'settings') {
  activeView.value = v
}

onMounted(async () => {
  window.addEventListener('ag-auth-expired', () => {
    authed.value = false
  })
  if (getToken()) {
    try {
      await api.me()
      authed.value = true
      await loadProjects()
    } catch {
      setToken('')
      authed.value = false
    }
  }
  checking.value = false
})
</script>

<template>
  <div v-if="checking" class="login-shell">
    <div style="color:#cbd5e1">正在验证登录状态...</div>
  </div>

  <div v-else-if="!authed" class="login-shell">
    <div class="login-box">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
        <span class="brand-dot"></span>
        <h2 style="margin:0;font-size:22px">资产图谱工作台</h2>
      </div>
      <p style="margin:0 0 22px;color:#64748b;font-size:13px">SRC / 众测资产展开、降噪与持续巡检（asset_graph v2.0）</p>
      <el-form @submit.prevent="handleLogin">
        <el-form-item label="管理员账号">
          <el-input v-model="username" autocomplete="username" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input v-model="password" type="password" show-password autocomplete="current-password" />
        </el-form-item>
        <el-button type="primary" native-type="submit" :loading="loginLoading" style="width:100%;margin-top:8px">登录工作台</el-button>
      </el-form>
    </div>
  </div>

  <div v-else class="app-shell">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-dot"></span>
        <div>
          <div class="brand-title">资产图谱工作台</div>
          <div style="font-size:11px;color:#64748b">asset_graph · 精简版</div>
        </div>
      </div>
      <div style="padding:10px 0;flex:1">
        <div
          v-for="item in navItems"
          :key="item.key"
          class="nav-item"
          :class="{ active: activeView === item.key }"
          @click="activeView = item.key"
        >
          <el-icon><component :is="item.icon" /></el-icon>
          <span>{{ item.label }}</span>
        </div>
      </div>
      <div style="padding:14px 18px;border-top:1px solid #1e293b;font-size:12px">
        <div style="color:#94a3b8;margin-bottom:8px">当前账号：{{ username }}</div>
        <div style="display:flex;gap:8px">
          <el-button size="small" plain type="primary" style="flex:1" @click="openPwdDialog">修改密码</el-button>
          <el-button size="small" plain type="info" style="flex:1" @click="handleLogout">退出登录</el-button>
        </div>
      </div>
    </aside>

    <main class="main-area">
      <header class="topbar">
        <div class="topbar-left">
          <span class="topbar-label">当前项目：</span>
          <el-select v-model="currentProjectId" placeholder="请选择项目" class="topbar-select">
            <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
          </el-select>
          <el-button size="small" plain style="flex-shrink:0" @click="createDialog = true">+ 新建项目</el-button>
        </div>
        <div class="topbar-right">
          <el-button v-if="currentProjectId" size="small" type="primary" @click="goView('runs')">+ 导入资产 / 扫描</el-button>
          <el-button size="small" plain @click="goView('settings')">系统配置</el-button>
          <el-dropdown v-if="currentProjectId">
            <el-button size="small">导出结果</el-button>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item><a :href="api.exportUrl(currentProjectId, 'markdown')" style="color:inherit;text-decoration:none">Markdown 报告</a></el-dropdown-item>
                <el-dropdown-item><a :href="api.exportUrl(currentProjectId, 'csv')" style="color:inherit;text-decoration:none">Excel/CSV 表格</a></el-dropdown-item>
                <el-dropdown-item><a :href="api.exportUrl(currentProjectId, 'json')" style="color:inherit;text-decoration:none">完整图谱 JSON</a></el-dropdown-item>
                <el-dropdown-item><a :href="api.exportUrl(currentProjectId, 'loop_samples')" style="color:inherit;text-decoration:none">渗透样本 JSON</a></el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>

      <section class="content">
        <div v-if="!currentProjectId && activeView !== 'settings'" class="card" style="text-align:center;padding:56px 24px">
          <h3 style="margin:0 0 8px">还没有项目</h3>
          <p style="color:#64748b;margin:0 0 18px">先创建一个项目并设置允许扫描的域名范围，就可以导入资产并自动展开分析。</p>
          <el-button type="primary" @click="createDialog = true">+ 新建第一个项目</el-button>
        </div>
        <OverviewView v-else-if="activeView === 'overview'" :project-id="currentProjectId" @navigate="goView" @open-node="openNodeDetail" @open-graph="openNodeGraph" />
        <AssetsView v-else-if="activeView === 'assets'" :project-id="currentProjectId" :focus-node-id="focusNodeId" @cleared-focus="focusNodeId = ''" @open-graph="openNodeGraph" @go-import="goView('runs')" />
        <ClustersView v-else-if="activeView === 'clusters'" :project-id="currentProjectId" />
        <GraphView v-else-if="activeView === 'graph'" :project-id="currentProjectId" :initial-center="graphCenterId" />
        <RunsView v-else-if="activeView === 'runs'" :project-id="currentProjectId" @go-settings="goView('settings')" />
        <SettingsView v-else-if="activeView === 'settings'" :project-id="currentProjectId" @projects-changed="loadProjects" />
      </section>
    </main>

    <el-dialog v-model="createDialog" title="新建项目" width="480px">
      <el-form label-width="115px">
        <el-form-item label="项目名称"><el-input v-model="newProj.name" placeholder="例如：某集团-SRC" /></el-form-item>
        <el-form-item label="项目说明"><el-input v-model="newProj.description" placeholder="可选，记录目标背景或重点关注范围" /></el-form-item>
        <el-form-item label="允许范围">
          <el-input v-model="newProj.allowed_hosts" type="textarea" :rows="2" placeholder="* 表示放开全部，或填 *.example.com, api.example.net" />
          <div v-if="newProjWwwTypo.length" style="margin-top:6px;padding:6px 10px;border-radius:6px;background:#fef3c7;color:#92400e;font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:8px">
            <span>检测到疑似误填前缀：<code class="mono">{{ newProjWwwTypo.join(', ') }}</code>（会漏掉主域子域名）</span>
            <el-button size="small" type="warning" plain @click="fixNewProjWwwTypo">一键修正</el-button>
          </div>
          <div style="font-size:11px;color:#64748b;margin-top:4px">默认 `*` 表示放开全部域名/IP、端口默认全端口（1–65535）；创建后可在系统配置里维护排除域名黑名单</div>
        </el-form-item>
        <el-form-item label="允许扫描私网 IP"><el-switch v-model="newProj.allow_private_ips" /> <span style="margin-left:8px;font-size:12px;color:#64748b">仅本地靶场或授权内网开启</span></el-form-item>
        <el-form-item label="校验 TLS 证书"><el-switch v-model="newProj.verify_tls" /> <span style="margin-left:8px;font-size:12px;color:#64748b">自签证书靶场可关闭</span></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createDialog = false">取消</el-button>
        <el-button type="primary" @click="createProject">创建并去导入资产</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="pwdDialog" title="修改管理员密码" width="440px">
      <el-form label-width="100px" @submit.prevent="handleChangePassword">
        <el-form-item label="当前密码">
          <el-input v-model="pwdForm.current_password" type="password" show-password autocomplete="current-password" />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="pwdForm.new_password" type="password" show-password autocomplete="new-password" placeholder="至少 8 位" />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="pwdForm.confirm_password" type="password" show-password autocomplete="new-password" />
        </el-form-item>
        <div style="font-size:12px;color:#64748b;padding-left:100px">
          修改后立即持久化生效（重启容器不丢失），当前浏览器自动续签，其他设备的旧登录态立即失效。
        </div>
      </el-form>
      <template #footer>
        <el-button @click="pwdDialog = false">取消</el-button>
        <el-button type="primary" :loading="pwdSaving" @click="handleChangePassword">确认修改</el-button>
      </template>
    </el-dialog>
  </div>
</template>
