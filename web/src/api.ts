import axios from 'axios'

const TOKEN_KEY = 'ag_auth_token'

export const getToken = (): string => localStorage.getItem(TOKEN_KEY) || ''
export const setToken = (tok: string): void => {
  if (tok) localStorage.setItem(TOKEN_KEY, tok)
  else localStorage.removeItem(TOKEN_KEY)
}

export const http = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
})

http.interceptors.request.use((cfg) => {
  const tok = getToken()
  if (tok) cfg.headers.Authorization = `Bearer ${tok}`
  return cfg
})

http.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err?.response?.status === 401 && !err.config?.url?.includes('/auth/login')) {
      setToken('')
      window.dispatchEvent(new Event('ag-auth-expired'))
    }
    return Promise.reject(err)
  },
)

export const api = {
  login: (username: string, password: string) => http.post('/auth/login', { username, password }).then((r) => r.data),
  logout: () => http.post('/auth/logout').then((r) => r.data),
  me: () => http.get('/auth/me').then((r) => r.data),
  changePassword: (current_password: string, new_password: string, confirm_password: string) =>
    http.post('/auth/change-password', { current_password, new_password, confirm_password }).then((r) => r.data),

  listProjects: () => http.get('/projects').then((r) => r.data),
  createProject: (data: any) => http.post('/projects', data).then((r) => r.data),
  updateProject: (pid: string, patch: any) => http.patch(`/projects/${pid}`, patch).then((r) => r.data),
  deleteProject: (pid: string) => http.delete(`/projects/${pid}`).then((r) => r.data),
  overview: (pid: string) => http.get(`/projects/${pid}/overview`).then((r) => r.data),
  getExpansionFunnel: (pid: string) => http.get(`/projects/${pid}/expansion-funnel`).then((r) => r.data),
  getAiHandoffBundle: (pid: string, params?: Record<string, any>) => http.get(`/projects/${pid}/ai-handoff-bundle`, { params }).then((r) => r.data),

  listNodes: (pid: string, params: Record<string, any>) => http.get(`/projects/${pid}/nodes`, { params }).then((r) => r.data),
  getNode: (nid: string) => http.get(`/nodes/${nid}`).then((r) => r.data),
  patchNode: (nid: string, patch: any) => http.patch(`/nodes/${nid}`, patch).then((r) => r.data),
  submitVerificationFeedback: (nid: string, payload: { verdict: 'confirmed_vuln' | 'false_positive' | 'needs_recheck'; vuln_class?: string; evidence_ref?: string; source?: string; note?: string }) =>
    http.post(`/nodes/${nid}/verification-feedback`, payload).then((r) => r.data),
  submitBatchFeedback: (pid: string, items: Array<{ node_id: string; verdict: 'confirmed_vuln' | 'false_positive' | 'needs_recheck'; vuln_class?: string; evidence_ref?: string; source?: string; note?: string }>) =>
    http.post(`/projects/${pid}/verification-feedback/batch`, { items }).then((r) => r.data),
  getSpaStatus: (pid: string) => http.get(`/projects/${pid}/spa-status`).then((r) => r.data),
  triggerSpaRender: (pid: string, params?: { max_services?: number; capture_screenshot?: boolean }) =>
    http.post(`/projects/${pid}/spa-render`, null, { params }).then((r) => r.data),
  promoteEdgeNodes: (pid: string, node_ids: string[], run_scan = true) => http.post(`/projects/${pid}/edge/promote`, { node_ids, run_scan }).then((r) => r.data),
  triggerOriginVerify: (pid: string, domain?: string) => http.post(`/projects/${pid}/origin/verify`, null, { params: domain ? { domain } : undefined }).then((r) => r.data),
  listPivotCandidates: (pid: string, limit = 12) => http.get(`/projects/${pid}/pivot/candidates`, { params: { limit } }).then((r) => r.data),
  runPivotCandidates: (pid: string, candidates: Array<{ intent_type: string; value: string }>, plugins?: string[]) => http.post(`/projects/${pid}/pivot/run`, { candidates, plugins }).then((r) => r.data),
  triggerConsoleHarvest: (pid: string) => http.post(`/projects/${pid}/console/harvest`).then((r) => r.data),
  reprobeUnknown: (pid: string) => http.post(`/projects/${pid}/reprobe-unknown`).then((r) => r.data),
  getJsDiff: (nid: string) => http.get(`/nodes/${nid}/js-diff`).then((r) => r.data),
  pivotNode: (nid: string, plugin_key: string, query: string) => http.post(`/nodes/${nid}/pivot`, { plugin_key, query }).then((r) => r.data),

  listClusters: (pid: string) => http.get(`/projects/${pid}/clusters`).then((r) => r.data),
  splitCluster: (cid: string, node_ids: string[]) => http.post(`/clusters/${cid}/split`, { node_ids }).then((r) => r.data),
  mergeClusters: (cluster_ids: string[], representative_node_id?: string) =>
    http.post('/clusters/merge', { cluster_ids, representative_node_id }).then((r) => r.data),
  listSubnets: (pid: string) => http.get(`/projects/${pid}/subnets`).then((r) => r.data),

  getGraph: (pid: string, params: Record<string, any>) => http.get(`/projects/${pid}/graph`, { params }).then((r) => r.data),
  listAttackPaths: (pid: string, params?: Record<string, any>) => http.get(`/projects/${pid}/attack-paths`, { params }).then((r) => r.data),

  listChanges: (pid: string, params: Record<string, any>) => http.get(`/projects/${pid}/changes`, { params }).then((r) => r.data),
  ackChange: (cid: number) => http.post(`/changes/${cid}/ack`).then((r) => r.data),
  overlaps: () => http.get('/overlaps').then((r) => r.data),

  getScanStatus: (pid: string) => http.get(`/projects/${pid}/scan-status`).then((r) => r.data),
  getHealthDiagnostics: (pid: string) => http.get(`/projects/${pid}/health-diagnostics`).then((r) => r.data),
  listRuns: (pid: string) => http.get(`/projects/${pid}/runs`).then((r) => r.data),
  triggerRun: (pid: string, payload: any) => http.post(`/projects/${pid}/runs`, payload).then((r) => r.data),
  getRun: (rid: string) => http.get(`/runs/${rid}`).then((r) => r.data),
  seedFanout: (rid: string) => http.get(`/runs/${rid}/seed-fanout`).then((r) => r.data),
  resumeRun: (rid: string) => http.post(`/runs/${rid}/resume`).then((r) => r.data),
  cancelRun: (rid: string) => http.post(`/runs/${rid}/cancel`).then((r) => r.data),
  importText: (pid: string, payload: any) => http.post(`/projects/${pid}/imports/text`, payload).then((r) => r.data),
  importFile: (pid: string, form: FormData) => http.post(`/projects/${pid}/imports`, form).then((r) => r.data),
  importClientPackage: (pid: string, form: FormData) => http.post(`/projects/${pid}/import/client-package`, form, { timeout: 60000 }).then((r) => r.data),

  listSources: () => http.get('/sources').then((r) => r.data),
  getSourcesDiagnostics: () => http.get('/sources/diagnostics').then((r) => r.data),
  getSystemMetrics: () => http.get('/system/metrics').then((r) => r.data),
  updateSource: (plugin_key: string, patch: any) => http.put(`/sources/${plugin_key}`, patch).then((r) => r.data),
  testWebhook: () => http.post('/sources/webhook_generic/test').then((r) => r.data),

  listSuppression: (project_id?: string) => http.get('/suppression-rules', { params: { project_id } }).then((r) => r.data),
  createSuppression: (payload: any) => http.post('/suppression-rules', payload).then((r) => r.data),
  deleteSuppression: (rid: string) => http.delete(`/suppression-rules/${rid}`).then((r) => r.data),

  listBlacklist: () => http.get('/blacklist').then((r) => r.data),
  addBlacklist: (payload: any) => http.post('/blacklist', payload).then((r) => r.data),
  deleteBlacklist: (bid: string) => http.delete(`/blacklist/${bid}`).then((r) => r.data),

  getRules: () => http.get('/rules/signatures').then((r) => r.data),
  saveRules: (yaml_text: string) => http.put('/rules/signatures', { yaml_text }).then((r) => r.data),
  applyDefaultTemplates: (pid: string) => http.post(`/projects/${pid}/templates/apply-defaults`).then((r) => r.data),

  listTools: () => http.get('/tools').then((r) => r.data),
  runCliTool: (pid: string, payload: any) => http.post(`/projects/${pid}/tools/run`, payload).then((r) => r.data),

  getDorks: (pid: string, domain?: string) => http.get(`/projects/${pid}/dorks`, { params: domain ? { domain } : {} }).then((r) => r.data),
  runFreeIntel: (pid: string, payload: any) => http.post(`/projects/${pid}/free-intel/run`, payload).then((r) => r.data),
  previewMappingQueries: (pid: string, intent_type: string, value: string) => http.get(`/projects/${pid}/mapping/queries`, { params: { intent_type, value } }).then((r) => r.data),
  expandMapping: (pid: string, payload: any) => http.post(`/projects/${pid}/mapping/expand`, payload).then((r) => r.data),
  getAiTriageStatus: () => http.get('/ai-triage/status').then((r) => r.data),
  fetchLlmModels: (payload: { api_base?: string; api_key?: string }) => http.post('/ai-triage/models', payload).then((r) => r.data),
  testLlmConnection: (payload: { api_base?: string; api_key?: string; model?: string }) => http.post('/ai-triage/test', payload).then((r) => r.data),
  getAiTriageResults: (pid: string, limit = 30) => http.get(`/projects/${pid}/ai-triage/results`, { params: { limit } }).then((r) => r.data),
  runAiTriage: (pid: string, top_n = 10, node_id?: string) => http.post(`/projects/${pid}/ai-triage`, null, { params: node_id ? { top_n, node_id } : { top_n } }).then((r) => r.data),
  runAiChainAnalysis: (pid: string, payload: { mode?: 'auto' | 'manual'; node_ids?: string[]; max_groups?: number }) =>
    http.post(`/projects/${pid}/ai-chain-analysis`, payload).then((r) => r.data),
  getAiChainResults: (pid: string, limit = 20) =>
    http.get(`/projects/${pid}/ai-chain-results`, { params: { limit } }).then((r) => r.data),

  exportUrl: (pid: string, fmt: string) => `/api/v1/projects/${pid}/export?format=${fmt}`,
}
