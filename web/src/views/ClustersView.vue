<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import { SIG_TYPE_LABEL, lbl } from '../labels'

const props = defineProps<{ projectId: string }>()
const tab = ref('clusters')
const clusters = ref<any[]>([])
const includeGeneric = ref(true)
const subnets = ref<any[]>([])
const selectedIds = ref<string[]>([])
const splitDialog = ref(false)
const splitClusterObj = ref<any>(null)
const splitMembers = ref<any[]>([])
const splitPicked = ref<string[]>([])

const genericCount = computed(() => clusters.value.filter((c) => c.is_generic_default).length)
const visibleClusters = computed(() =>
  includeGeneric.value ? clusters.value : clusters.value.filter((c) => !c.is_generic_default),
)

async function refresh() {
  if (!props.projectId) return
  const [cs, sn] = await Promise.all([api.listClusters(props.projectId), api.listSubnets(props.projectId)])
  clusters.value = cs
  subnets.value = sn
}

watch(() => props.projectId, refresh, { immediate: true })

function onSelectionChange(rows: any[]) {
  selectedIds.value = rows.map((r) => r.id)
}

async function mergeSelected() {
  if (selectedIds.value.length < 2) {
    ElMessage.warning('请至少勾选 2 个相似簇再合并')
    return
  }
  await api.mergeClusters(selectedIds.value)
  ElMessage.success('已合并为同一簇并人工锁定，后续重算不会打散')
  refresh()
}

async function openSplit(c: any) {
  splitClusterObj.value = c
  const res = await api.listNodes(props.projectId, { kind: 'service', limit: 500, hide_suppressed: false })
  splitMembers.value = res.items.filter((n: any) => n.cluster_id === c.id)
  splitPicked.value = []
  splitDialog.value = true
}

async function confirmSplit() {
  if (!splitClusterObj.value || splitPicked.value.length === 0) return
  await api.splitCluster(splitClusterObj.value.id, splitPicked.value)
  splitDialog.value = false
  ElMessage.success('已拆出新簇并人工锁定')
  refresh()
}
</script>

<template>
  <div class="card">
    <div class="card-head" style="margin-bottom:4px">
      <div>
        <div class="card-title">相似指纹归并 & IP 网段聚合</div>
        <div class="card-sub">把长相相同的站点合并去重，每簇只重点看代表节点；误合并可「拆簇」，漏合并可勾选后「合并为同一簇」</div>
      </div>
    </div>

    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
      <el-tabs v-model="tab" style="flex:1;min-width:240px">
        <el-tab-pane label="指纹聚类簇" name="clusters" />
        <el-tab-pane label="IP 网段聚合" name="subnets" />
      </el-tabs>
      <div v-if="tab === 'clusters'" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px">
        <el-checkbox v-model="includeGeneric">显示通用默认簇（{{ genericCount }}）</el-checkbox>
        <el-button size="small" type="primary" :disabled="selectedIds.length < 2" @click="mergeSelected">合并为同一簇（{{ selectedIds.length }}）</el-button>
        <el-button size="small" @click="refresh">刷新</el-button>
      </div>
    </div>

    <el-table v-if="tab === 'clusters'" :data="visibleClusters" size="small" stripe @selection-change="onSelectionChange">
      <el-table-column type="selection" width="45" />
      <el-table-column label="聚类维度" width="130">
        <template #default="{ row }">{{ lbl(SIG_TYPE_LABEL, row.sig_type) }}</template>
      </el-table-column>
      <el-table-column prop="sig_value" label="指纹签名" min-width="190" class-name="mono" show-overflow-tooltip />
      <el-table-column prop="member_count" label="节点数" width="75" />
      <el-table-column label="合并依据" min-width="200">
        <template #default="{ row }">
          <el-tag v-for="r in row.match_reasons" :key="r" size="small" style="margin:2px">{{ r }}</el-tag>
          <span v-if="!row.match_reasons?.length" style="color:#94a3b8;font-size:12px">-</span>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="160">
        <template #default="{ row }">
          <el-tag v-if="row.manual_locked" size="small" type="warning" style="margin-right:4px">人工锁定</el-tag>
          <el-tag v-if="row.is_generic_default" size="small" type="info">通用隔离</el-tag>
          <el-tag v-else-if="row.member_count >= 2 && !row.manual_locked" size="small" type="success">自动业务簇</el-tag>
          <el-tag v-else-if="!row.manual_locked" size="small" type="info">单节点簇</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="操作" width="90">
        <template #default="{ row }">
          <el-button v-if="row.member_count >= 2" size="small" link type="primary" @click="openSplit(row)">拆簇</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-table v-else :data="subnets" size="small" stripe>
      <el-table-column prop="subnet_24" label="网段（IPv4 /24 · IPv6 /64）" width="220" class-name="mono" />
      <el-table-column prop="ip_count" label="IP 数量" width="90" />
      <el-table-column label="包含 IP">
        <template #default="{ row }">
          <el-tag v-for="ip in row.ips" :key="ip" size="small" class="mono" style="margin:2px">{{ ip }}</el-tag>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="splitDialog" title="拆簇：勾选需要移出到新簇的资产" width="520px">
      <el-checkbox-group v-model="splitPicked" style="display:flex;flex-direction:column;gap:8px">
        <el-checkbox v-for="m in splitMembers" :key="m.id" :label="m.id">
          <span class="mono">{{ m.canonical_key }}</span>
        </el-checkbox>
      </el-checkbox-group>
      <template #footer>
        <el-button @click="splitDialog = false">取消</el-button>
        <el-button type="primary" :disabled="splitPicked.length === 0" @click="confirmSplit">确认拆出并锁定</el-button>
      </template>
    </el-dialog>
  </div>
</template>
