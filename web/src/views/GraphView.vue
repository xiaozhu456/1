<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import cytoscape from 'cytoscape'
import { api } from '../api'
import {
  EDGE_REL_LABEL,
  KIND_LABEL,
  LIVENESS_LABEL,
  formatPriorityReason,
  lbl,
  scoreLevel,
} from '../labels'

const props = defineProps<{ projectId: string; initialCenter?: string }>()

const cyEl = ref<HTMLElement | null>(null)
let cy: cytoscape.Core | null = null
let ro: ResizeObserver | null = null
let lastW = 0

const centerId = ref(props.initialCenter || '')
const hops = ref(1)
const limit = ref(200)
const showIsolated = ref(false)
const nodeCount = ref(0)
const edgeCount = ref(0)

const allRels = [
  'origin_candidate',
  'env_pair',
  'c_b_hint',
  'sso_linked',
  'service_boundary',
  'cert_mentions',
  'cert_owner_match',
  'same_fingerprint',
  'serves',
  'resolves_to',
  'resolves_to_hist',
  'presents_cert',
  'loads_js',
  'references',
  'exposes_endpoint',
]
const selectedRels = ref<string[]>([
  'origin_candidate',
  'env_pair',
  'c_b_hint',
  'sso_linked',
  'service_boundary',
  'cert_mentions',
  'cert_owner_match',
  'same_fingerprint',
  'serves',
  'resolves_to',
  'presents_cert',
  'loads_js',
  'references',
])
const pickedNode = ref<any>(null)
const pivotPlugin = ref('mapping_fofa')

const nodeColors: Record<string, string> = {
  service: '#38bdf8',
  domain: '#a78bfa',
  ip: '#34d399',
  cert: '#fbbf24',
  endpoint: '#f472b6',
  js_asset: '#fb923c',
  clue: '#94a3b8',
}

async function loadGraph() {
  if (!props.projectId) return
  await nextTick()
  if (!cyEl.value) return
  const g = await api.getGraph(props.projectId, {
    center: centerId.value || undefined,
    hops: hops.value,
    rels: selectedRels.value.join(',') || undefined,
    limit: Math.min(200, limit.value),
  })
  if (cy) {
    cy.destroy()
    cy = null
  }

  const connectedIds = new Set<string>()
  for (const e of g.edges || []) {
    connectedIds.add(e.src_id)
    connectedIds.add(e.dst_id)
  }
  const filteredNodes = showIsolated.value
    ? (g.nodes || [])
    : (g.nodes || []).filter((n: any) => connectedIds.has(n.id) || n.id === centerId.value)

  nodeCount.value = filteredNodes.length
  edgeCount.value = (g.edges || []).length

  const elements = [
    ...filteredNodes.map((n: any) => {
      const cleaned = String(n.canonical_key || '').replace(/^https?:\/\//, '')
      return {
        data: {
          id: n.id,
          label: cleaned.length > 26 ? cleaned.slice(0, 26) + '…' : cleaned,
          kind: n.kind,
          color: nodeColors[n.kind] || '#64748b',
          raw: n,
        },
      }
    }),
    ...(g.edges || []).map((e: any) => ({
      data: {
        id: e.id,
        source: e.src_id,
        target: e.dst_id,
        rel: e.rel,
        relLabel: lbl(EDGE_REL_LABEL, e.rel),
      },
    })),
  ]

  cy = cytoscape({
    container: cyEl.value,
    elements,
    layout: {
      name: 'cose',
      animate: false,
      padding: 40,
      nodeRepulsion: () => 24000,
      idealEdgeLength: () => 140,
      nodeOverlap: 24,
    },
    style: [
      {
        selector: 'node',
        style: {
          label: 'data(label)',
          'background-color': 'data(color)',
          color: '#f8fafc',
          'font-size': '10px',
          width: 24,
          height: 24,
          'text-valign': 'bottom',
          'text-margin-y': 6,
          'text-background-color': '#0b1120',
          'text-background-opacity': 0.85,
          'text-background-padding': '2px',
          'text-background-shape': 'roundrectangle',
        },
      },
      {
        selector: 'edge',
        style: {
          label: edgeCount.value > 80 ? '' : 'data(relLabel)',
          'font-size': '8.5px',
          color: '#cbd5e1',
          'text-rotation': 'autorotate',
          'text-background-color': '#0b1120',
          'text-background-opacity': 0.85,
          'text-background-padding': '2px',
          'line-color': '#475569',
          'target-arrow-color': '#475569',
          'target-arrow-shape': 'triangle',
          'curve-style': 'bezier',
          width: 1.5,
        },
      },
      {
        selector: 'edge[rel = "origin_candidate"], edge[rel = "env_pair"], edge[rel = "sso_linked"]',
        style: {
          'line-color': '#f59e0b',
          'target-arrow-color': '#f59e0b',
          width: 2.5,
        },
      },
      {
        selector: 'edge[rel = "c_b_hint"]',
        style: {
          'line-color': '#f43f5e',
          'target-arrow-color': '#f43f5e',
          width: 2.5,
        },
      },
    ],
  })

  cy.on('tap', 'node', (evt) => {
    pickedNode.value = evt.target.data('raw')
  })

  requestAnimationFrame(() => {
    cy?.resize()
    cy?.fit(undefined, 36)
  })
}

async function expandFromPicked() {
  if (!pickedNode.value) return
  centerId.value = pickedNode.value.id
  loadGraph()
}

async function runPivot(query: string) {
  if (!pickedNode.value) return
  try {
    await api.pivotNode(pickedNode.value.id, pivotPlugin.value, query)
    ElMessage.success('已发起测绘横向反查任务')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起失败，请先在系统配置中填写 API Key')
  }
}

async function runAiChainNeighborhood() {
  if (!pickedNode.value || !cy) return
  const ids: string[] = []
  if (pickedNode.value.kind === 'service') ids.push(pickedNode.value.id)
  const el = cy.getElementById(pickedNode.value.id)
  if (el && el.length) {
    el.neighborhood('node').forEach((nb: any) => {
      const raw = nb.data('raw')
      if (raw?.kind === 'service' && !ids.includes(raw.id) && ids.length < 6) {
        ids.push(raw.id)
      }
    })
  }
  if (ids.length < 2) {
    ElMessage.info('当前节点直连的服务节点不足 2 个，可切换到 2 跳或用总览页「AI 串联深挖」')
    return
  }
  try {
    const res = await api.runAiChainAnalysis(props.projectId, { mode: 'manual', node_ids: ids })
    ElMessage.success(`已发起 ${ids.length} 节点 AI 串联推演（批次 ${String(res.run_id || '').slice(0, 8)}），请前往总览页查看结果`)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.detail || '发起 AI 串联推演失败')
  }
}

watch(() => props.initialCenter, (val) => {
  if (val) {
    centerId.value = val
    loadGraph()
  }
})

watch(() => props.projectId, loadGraph)
onMounted(async () => {
  await nextTick()
  if (cyEl.value) {
    lastW = cyEl.value.clientWidth
    ro = new ResizeObserver(() => {
      const w = cyEl.value?.clientWidth || 0
      if (cy && w > 0 && Math.abs(w - lastW) > 2) {
        lastW = w
        requestAnimationFrame(() => {
          cy?.resize()
          cy?.fit(undefined, 32)
        })
      }
    })
    ro.observe(cyEl.value)
  }
  loadGraph()
})
onBeforeUnmount(() => {
  if (ro) ro.disconnect()
  if (cy) cy.destroy()
})
</script>

<template>
  <div class="card">
    <div class="card-head">
      <div>
        <div class="card-title">资产关系图谱</div>
        <div class="card-sub">当前展示 {{ nodeCount }} 个节点、{{ edgeCount }} 条关系边；默认隐藏无连线的孤立节点，点击节点可查看价值原因并中心展开</div>
      </div>
    </div>

    <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px">
      <el-radio-group v-model="hops" size="small" @change="loadGraph">
        <el-radio-button :value="1">1 跳</el-radio-button>
        <el-radio-button :value="2">2 跳</el-radio-button>
      </el-radio-group>
      <span style="font-size:12px;color:#64748b">节点上限</span>
      <el-input-number v-model="limit" :min="10" :max="200" size="small" style="width:110px" />
      <el-checkbox v-model="showIsolated" @change="loadGraph">显示孤立节点</el-checkbox>
      <el-button size="small" @click="centerId = ''; loadGraph()">重置为全局视图</el-button>
      <el-button size="small" type="primary" @click="loadGraph">刷新图谱</el-button>
    </div>

    <div class="legend-bar">
      <span style="font-weight:600;color:#334155">节点图例：</span>
      <span v-for="(color, k) in nodeColors" :key="k">
        <span class="legend-dot" :style="{ background: color }"></span>{{ lbl(KIND_LABEL, k) }}
      </span>
    </div>

    <el-checkbox-group v-model="selectedRels" @change="loadGraph" style="margin-bottom:12px">
      <el-checkbox v-for="r in allRels" :key="r" :label="r" size="small">{{ lbl(EDGE_REL_LABEL, r) }}</el-checkbox>
    </el-checkbox-group>

    <div class="graph-layout">
      <div ref="cyEl" class="cy-container"></div>
      <div style="border:1px solid #e2e8f0;border-radius:10px;padding:12px;background:#f8fafc;overflow:auto;max-height:600px;min-width:0">
        <div v-if="!pickedNode" style="color:#64748b;font-size:13px;line-height:1.6">
          点击左侧图谱中的任意节点，即可在这里查看：
          <ul style="padding-left:18px;margin:8px 0 0">
            <li>资产类型、存活状态与价值分</li>
            <li>为什么有价值的打分理由</li>
            <li>以该节点为中心展开 1/2 跳</li>
            <li>一键向测绘平台横向反查</li>
          </ul>
        </div>
        <div v-else>
          <div style="font-weight:700;margin-bottom:6px;word-break:break-all" class="mono">{{ pickedNode.canonical_key }}</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:10px">
            <el-tag size="small">{{ lbl(KIND_LABEL, pickedNode.kind) }}</el-tag>
            <el-tag size="small" :type="pickedNode.liveness_tier === 'biz_alive' ? 'success' : 'info'">{{ lbl(LIVENESS_LABEL, pickedNode.liveness_tier) }}</el-tag>
            <span
              class="score-pill"
              :style="{ color: scoreLevel(pickedNode.priority_score || 0).color, background: scoreLevel(pickedNode.priority_score || 0).bg }"
            >
              {{ pickedNode.priority_score || 0 }} 分
            </span>
          </div>
          <el-button size="small" type="primary" plain style="margin-bottom:6px;width:100%" @click="expandFromPicked">以此节点为中心展开</el-button>
          <el-button size="small" type="warning" plain style="margin-bottom:12px;width:100%;margin-left:0" @click="runAiChainNeighborhood">AI 串联当前邻域 (1跳)</el-button>

          <div style="margin-bottom:12px">
            <div style="font-size:12px;font-weight:600;margin-bottom:6px">为什么有价值：</div>
            <template v-if="pickedNode.priority_reasons?.length">
              <span
                v-for="r in pickedNode.priority_reasons"
                :key="r"
                class="reason-tag"
                :class="{ neg: !formatPriorityReason(r).positive }"
              >
                {{ formatPriorityReason(r).text }}
              </span>
            </template>
            <div v-else style="font-size:12px;color:#94a3b8">暂无特殊加分理由</div>
          </div>

          <div v-if="pickedNode.props?.pivot_queries" style="padding-top:10px;border-top:1px solid #e2e8f0">
            <div style="font-size:12px;font-weight:600;margin-bottom:6px">一键横向反查</div>
            <el-select v-model="pivotPlugin" size="small" style="width:100%;margin-bottom:8px">
              <el-option label="全部已启用（并发合并）" value="__all__" />
              <el-option label="FOFA 空间测绘" value="mapping_fofa" />
              <el-option label="Hunter 鹰图" value="mapping_hunter" />
              <el-option label="Quake 360" value="mapping_quake" />
              <el-option label="Shodan 测绘" value="mapping_shodan" />
            </el-select>
            <div v-for="(qs, eng) in pickedNode.props.pivot_queries" :key="eng" style="margin-bottom:6px">
              <div style="font-size:11px;color:#64748b">{{ eng }}</div>
              <el-tag
                v-for="qy in qs"
                :key="qy"
                size="small"
                class="mono"
                style="margin:2px;cursor:pointer;word-break:break-all;white-space:normal;height:auto"
                @click="runPivot(qy)"
              >
                {{ qy }}
              </el-tag>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
