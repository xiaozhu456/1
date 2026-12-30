/** Centralized Chinese display labels & human-readable explainers for asset_graph UI. */

export const KIND_LABEL: Record<string, string> = {
  service: '服务',
  domain: '域名',
  ip: 'IP',
  cert: '证书',
  endpoint: '接口',
  js_asset: 'JS 脚本',
  clue: '线索',
}

export const LIVENESS_LABEL: Record<string, string> = {
  unknown: '待探测',
  unreachable: '不可达',
  tcp_only: '仅端口开放',
  http_err_or_blank: '异常/空白页',
  auth_gated: '需登录/受限',
  biz_alive: '业务存活',
}

export const STATUS_CLASS_LABEL: Record<string, string> = {
  unknown: '未知',
  ok_biz: '正常业务页',
  spa_shell: 'SPA 单页壳',
  soft_404: '伪 200 (Soft 404)',
  bare_server_404: '裸中间件 404',
  framework_404: '框架报错 404',
  gateway_404: '网关路由 404',
  cdn_waf_404: 'CDN/WAF 404',
  generic_404: '普通/未分类 404',
  hard_block_403: '硬拦截 403',
  app_auth_403: '业务鉴权 403',
  proxy_rule_403: '反代限制 403',
  redirect: '重定向跳转',
  http_4xx: 'HTTP 4xx 异常',
  server_error: '服务端报错/502',
  non_http: '非 HTTP 协议',
}

export const CATEGORY_LABEL: Record<string, string> = {
  unknown: '未分类',
  business_web: '业务 Web',
  api_gateway: 'API 网关',
  ops_console: '运维管控台',
  monitoring_apm: '监控/APM',
  registry_config: '注册/配置中心',
  mq_console: '消息队列控制台',
  cicd: 'CI/CD 平台',
  debug_metrics: '调试/指标端点',
  db_ui: '数据库/存储控制台',
  unknown_edge: '冷门边缘服务',
}

export const SIDE_LABEL: Record<string, string> = {
  unknown: '未标注',
  c_side: 'C 端（用户面）',
  b_side: 'B 端（管理后台）',
  shared_api: '共享 API/网关',
  ops_infra: '运维基础设施',
}

export const AUTH_LABEL: Record<string, string> = {
  unknown: '未知',
  sso_redirect: 'SSO 单点登录跳转',
  jwt_bearer: 'JWT / Bearer 令牌',
  session_cookie: 'Cookie 会话',
  basic_auth: 'HTTP 基础认证',
  no_obvious_auth: '无明显鉴权',
}

export const TRIAGE_LABEL: Record<string, string> = {
  untriaged: '待研判',
  watching: '观察中',
  investigating: '排查中',
  reported: '已提交',
  ignored: '已忽略',
}

export const TRIAGE_TYPE: Record<string, string> = {
  untriaged: 'info',
  watching: 'warning',
  investigating: 'danger',
  reported: 'success',
  ignored: 'info',
}

export const BASELINE_LABEL: Record<string, string> = {
  unknown: '未探测',
  clean_404: '标准 404',
  uniform_403: '统一 403',
  hard_lock_all: '全站硬封锁',
  soft_404: '伪 200 (SPA)',
  dynamic_404: '动态报错页',
  probe_error: '基线异常',
}

export const BLOCK_LAYER_LABEL: Record<string, string> = {
  none: '无拦截',
  waf_cdn: 'WAF / CDN 拦截',
  reverse_proxy: '反向代理规则限制',
  app_auth: '应用自身鉴权',
}

export const SEVERITY_LABEL: Record<string, string> = {
  critical_signal: '高危信号',
  high: '高',
  medium: '中',
  low: '低',
  info: '提示',
}

export const SEVERITY_TYPE: Record<string, string> = {
  critical_signal: 'danger',
  high: 'warning',
  medium: 'primary',
  low: 'info',
  info: 'info',
}

export const CHANGE_TYPE_LABEL: Record<string, string> = {
  node_added: '新增资产',
  node_removed: '资产下线',
  node_resurfaced: '资产复活',
  liveness_changed: '存活状态变化',
  status_class_changed: '响应分类变化',
  baseline_mode_changed: '基线模式变化',
  cert_changed: 'TLS 证书变更',
  fingerprint_cluster_changed: '指纹簇变化',
  js_bundle_changed: 'JS 脚本变更',
  endpoint_added: '新增接口',
  openapi_exposed: '接口文档暴露',
  sourcemap_declared: '暴露 SourceMap',
  env_clue_added: '发现环境域名线索',
  console_exposed: '暴露管控台/调试面',
  console_inventory_harvested: '已抽取管控台清单',
  origin_candidate_found: '发现疑似源站 IP',
  shadow_asset_found: '发现影子资产',
  b_side_feature_added: '后台高危功能特征',
  version_coexistence_found: '多版本接口并存',
}

export const RUN_STATUS_LABEL: Record<string, string> = {
  pending: '等待中',
  running: '扫描中',
  completed: '已完成',
  partial_failed: '部分失败',
  failed: '失败',
  cancelled: '已取消',
}

export const RUN_MODE_LABEL: Record<string, string> = {
  full: '全量扫描',
  incremental: '增量巡检',
  passive_only: '被动源展开',
  recorrelate: '重算聚类关联',
  pivot_mapping: '横向测绘反查',
}

export const TRIGGER_LABEL: Record<string, string> = {
  manual: '手动触发',
  scheduled: '定时巡检',
  import: '导入自动触发',
  retry: '续跑重试',
}

export const EDGE_REL_LABEL: Record<string, string> = {
  origin_candidate: '疑似源站 IP',
  env_pair: '测试↔生产配对',
  c_b_hint: '前后台关联线索',
  sso_linked: 'SSO 同源关联',
  service_boundary: '微服务边界',
  cert_mentions: '证书 SAN 域名',
  cert_owner_match: '证书同主体',
  owner_match: '人员/组织同源',
  same_fingerprint: '同指纹聚类',
  serves: 'IP 托管服务',
  resolves_to: 'DNS 解析',
  resolves_to_hist: '历史 DNS 解析',
  presents_cert: '使用 TLS 证书',
  loads_js: '加载 JS 脚本',
  references: '页面/JS 引用',
  exposes_endpoint: '暴露接口',
}

export const SIG_TYPE_LABEL: Record<string, string> = {
  favicon_mmh3: 'Favicon 哈希',
  favicon_sha256: 'Favicon SHA256',
  skeleton_hash: '页面骨架签名',
  error_page_hash: '报错页骨架',
  error_shape: '报错 JSON 结构',
  header_sig: '响应头签名',
  manual_split: '人工拆分',
}

export const SUPPRESSION_ACTION_LABEL: Record<string, string> = {
  hide_in_default: '默认列表隐藏',
  mute_alerts: '静默告警推送',
  skip_probe: '跳过主动探测',
}

export const B_FEATURE_LABEL: Record<string, string> = {
  batch_op: '批量操作',
  import_export: '导入/导出',
  template_script: '模板/脚本引擎',
  sql_query: 'SQL/查询构建',
  system_config: '系统配置/密钥',
}

export const ATTACK_PATH_PATTERN_LABEL: Record<string, string> = {
  legacy_cohosted_core: '边缘同机打核心',
  nonprod_mirrors_prod: '测试镜像生产',
  family_auth_outlier: '同族鉴权离群',
  c_to_b_vertical_bridge: 'C端串B端越权',
  verified_origin_bypass: '源站直连绕CDN',
  openapi_or_sourcemap_surface: '白盒暴露面',
  api_version_downgrade: '多版本鉴权降级',
  internal_dns_topology_bridge: '内网DNS拓扑桥',
  cors_or_bare_entry: 'CORS/裸露入口',
  nonprod_to_origin_chain: '复合：灰度→源站',
  c_to_b_plus_version_gap: '复合：C→B→旧版API',
  standalone_alive: '高信号代表服务',
}

export const PLUGIN_LABEL: Record<string, string> = {
  file_import: '文本/URL/HAR 导入',
  portscan_import: '端口扫描结果导入',
  client_import: '客户端线索导入',
  wayback_import: '历史归档导入',
  ct_crtsh: '证书透明度 (crt.sh)',
  ct_certspotter: '证书透明度 (CertSpotter)',
  pdns_generic: '被动 DNS 接口',
  shodan_internetdb: 'Shodan InternetDB（免 Key）',
  urlscan_free: 'URLScan.io 历史快照（免 Key）',
  otx_pdns: 'AlienVault OTX 被动 DNS（免费 Key）',
  mapping_fofa: 'FOFA 空间测绘',
  mapping_hunter: 'Hunter 鹰图',
  mapping_quake: 'Quake 360',
  mapping_shodan: 'Shodan 测绘',
  webhook_generic: 'Webhook 消息告警',
  llm_triage: 'LLM 智能深挖（OpenAI 兼容）',
}

export const IMPORT_FMT_OPTIONS = [
  { value: 'auto', label: '自动识别（推荐）', tip: '支持域名、URL、IP、httpx/naabu/APK/Wayback JSONL 或 HAR' },
  { value: 'text', label: '文本清单（域名 / URL / IP）', tip: '每行一个目标，如 api.example.com 或 https://example.com:8443' },
  { value: 'httpx_jsonl', label: 'httpx 探测结果 (JSONL)', tip: '标准 httpx -json 输出行' },
  { value: 'portscan_jsonl', label: '端口扫描结果 (JSONL)', tip: '例如 {"ip":"203.0.113.10","port":8848,"protocol":"tcp"}' },
  { value: 'client_jsonl', label: 'APK / 小程序线索 (JSONL)', tip: '例如 {"source":"apk_jadx","app":"app.apk","url":"https://gray.example.com"}' },
  { value: 'wayback_jsonl', label: '历史归档 URL (JSONL)', tip: '例如 {"url":"https://old.example.com/api/v1/export","timestamp":"20230512"}' },
  { value: 'har', label: '浏览器抓包 HAR 文件', tip: 'Chrome / DevTools 导出的 .har 文件' },
]

export function formatPriorityReason(reason: string): { text: string; positive: boolean } {
  if (!reason) return { text: '', positive: true }
  const m = reason.match(/^([a-z0-9_]+)(?:\((.*)\))?$/)
  if (!m) return { text: reason, positive: true }
  const [, code, arg] = m
  switch (code) {
    case 'console_or_edge':
      return { text: `管控台/边缘(${CATEGORY_LABEL[arg || ''] || arg || '非业务'}) +35`, positive: true }
    case 'non_prod_paired_with_prod':
      return { text: '测试环境配对生产 +30', positive: true }
    case 'origin_candidate':
      return { text: '疑似真实源站 IP +25', positive: true }
    case 'bare_middleware_or_upstream_down':
      return { text: '裸中间件/502 异常 +25', positive: true }
    case 'openapi_exposed':
      return { text: '接口文档可访问 +25', positive: true }
    case 'custom_behavior_hint':
      return { text: '存在二开/定制偏差 +20', positive: true }
    case 'custom_header_hint':
      return { text: '存在未知自定义响应头 +5', positive: true }
    case 'shadow_asset':
      return { text: `影子资产(${arg || '派生'}) +20`, positive: true }
    case 'js_api_surface':
      return { text: `JS 暴露多接口(${(arg || '').replace('n=', '')}个) +20`, positive: true }
    case 'b_side_high_value_features':
      return { text: '含后台高危功能特征 +20', positive: true }
    case 'legacy_system':
      return { text: '疑似老旧/废弃系统 +15', positive: true }
    case 'multi_version_api':
      return { text: `多版本接口并存(${arg || ''}) +15`, positive: true }
    case 'sourcemap_declared':
      return { text: '声明 SourceMap +15', positive: true }
    case 'frontend_auth_whitelist':
      return { text: `前端免鉴权白名单(${(arg || '').replace('n=', '')}个) +12`, positive: true }
    case 'frontend_env_config':
      return { text: `前端暴露多环境地址(${(arg || '').replace('n=', '')}个) +10`, positive: true }
    case 'frontend_error_dict':
      return { text: `前端错误码字典(${(arg || '').replace('n=', '')}条) +8`, positive: true }
    case 'frontend_role_cb_hint':
      return { text: '前端权限字段+后台线索 +10', positive: true }
    case 'microapp_surface':
      return { text: '微前端子应用入口 +8', positive: true }
    case 'frontend_callback_surface':
      return { text: `第三方回调参数面(${(arg || '').replace('n=', '')}个) +6`, positive: true }
    case 'cors_risk':
      return { text: `CORS 凭据反射风险 +15`, positive: true }
    case 'js_secret_hints':
      return { text: `JS 凭据线索(${arg || ''}) +20`, positive: true }
    case 'verified_origin':
      return { text: `已直连确认源站(${arg || ''}) +20`, positive: true }
    case 'ai_triage_boost':
      return { text: `AI 研判调权(${arg || ''})`, positive: !(arg || '').startsWith('-') }
    case 'tarpit_suspected':
      return { text: '疑似 Tarpit 伪开放 -40', positive: false }
    case 'verification_confirmed_vuln':
      return { text: `验证确认有效漏洞${arg ? `(${arg})` : ''} +20`, positive: true }
    case 'verification_false_positive':
      return { text: '验证确认误报 -25', positive: false }
    case 'c_to_b_linked':
      return { text: '存在前后台关联线索 +15', positive: true }
    case 'auth_inconsistency_outlier':
      return { text: '鉴权方式异常离群 +15', positive: true }
    case 'cluster_rep':
      return { text: `指纹簇代表(${(arg || '').replace('n=', '')}个同类) +15`, positive: true }
    case 'shared_non_cdn_infra':
      return { text: '共享非 CDN 设施 +10', positive: true }
    case 'non_rep_same_cluster':
      return { text: '同簇重复成员 -20', positive: false }
    default:
      return { text: reason, positive: true }
  }
}

export function scoreLevel(score: number): { label: string; color: string; bg: string } {
  if (score >= 80) return { label: '极高', color: '#b91c1c', bg: '#fee2e2' }
  if (score >= 50) return { label: '高', color: '#c2410c', bg: '#ffedd5' }
  if (score >= 25) return { label: '中', color: '#0369a1', bg: '#e0f2fe' }
  return { label: '低', color: '#475569', bg: '#f1f5f9' }
}

export function lbl(map: Record<string, string>, key: string | undefined | null): string {
  if (!key) return '-'
  return map[key] || key
}
