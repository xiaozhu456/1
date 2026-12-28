"""Canonical domain models, enums, and normalization helpers for asset_graph.

All enum values align with docs/asset_graph_lean_handbook.md (v2.0-lean).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from urllib.parse import SplitResult, parse_qsl, urlsplit


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ScopeStatus(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE_CLUE = "out_of_scope_clue"
    DENIED = "denied"


class NodeKind(StrEnum):
    DOMAIN = "domain"
    IP = "ip"
    SERVICE = "service"
    CERT = "cert"
    ENDPOINT = "endpoint"
    JS_ASSET = "js_asset"
    CLUE = "clue"


class NodeLifecycle(StrEnum):
    NEW = "new"
    ACTIVE = "active"
    STALE = "stale"
    GONE = "gone"
    SUPPRESSED = "suppressed"


class LivenessTier(StrEnum):
    UNKNOWN = "unknown"
    UNREACHABLE = "unreachable"
    TCP_ONLY = "tcp_only"
    HTTP_ERR_OR_BLANK = "http_err_or_blank"
    AUTH_GATED = "auth_gated"
    BIZ_ALIVE = "biz_alive"


class TriageStatus(StrEnum):
    UNTRIAGED = "untriaged"
    WATCHING = "watching"
    INVESTIGATING = "investigating"
    REPORTED = "reported"
    IGNORED = "ignored"


class AssetCategory(StrEnum):
    UNKNOWN = "unknown"
    BUSINESS_WEB = "business_web"
    API_GATEWAY = "api_gateway"
    OPS_CONSOLE = "ops_console"
    MONITORING_APM = "monitoring_apm"
    REGISTRY_CONFIG = "registry_config"
    MQ_CONSOLE = "mq_console"
    CICD = "cicd"
    DEBUG_METRICS = "debug_metrics"
    DB_UI = "db_ui"
    UNKNOWN_EDGE = "unknown_edge"


class SideTag(StrEnum):
    UNKNOWN = "unknown"
    C_SIDE = "c_side"
    B_SIDE = "b_side"
    SHARED_API = "shared_api"
    OPS_INFRA = "ops_infra"


class AuthScheme(StrEnum):
    UNKNOWN = "unknown"
    SSO_REDIRECT = "sso_redirect"
    JWT_BEARER = "jwt_bearer"
    SESSION_COOKIE = "session_cookie"
    BASIC_AUTH = "basic_auth"
    NO_OBVIOUS_AUTH = "no_obvious_auth"


class DigestBucket(StrEnum):
    INSTANT = "instant"
    DAILY_DIGEST = "daily_digest"


class BaselineMode(StrEnum):
    UNKNOWN = "unknown"
    CLEAN_404 = "clean_404"
    UNIFORM_403 = "uniform_403"
    HARD_LOCK_ALL = "hard_lock_all"
    SOFT_404 = "soft_404"
    DYNAMIC_404 = "dynamic_404"
    PROBE_ERROR = "probe_error"


class StatusClass(StrEnum):
    UNKNOWN = "unknown"
    OK_BIZ = "ok_biz"
    SPA_SHELL = "spa_shell"
    SOFT_404 = "soft_404"
    BARE_SERVER_404 = "bare_server_404"
    FRAMEWORK_404 = "framework_404"
    GATEWAY_404 = "gateway_404"
    CDN_WAF_404 = "cdn_waf_404"
    GENERIC_404 = "generic_404"
    HARD_BLOCK_403 = "hard_block_403"
    APP_AUTH_403 = "app_auth_403"
    PROXY_RULE_403 = "proxy_rule_403"
    REDIRECT = "redirect"
    HTTP_4XX = "http_4xx"
    SERVER_ERROR = "server_error"
    NON_HTTP = "non_http"


class ScanDecision(StrEnum):
    PENDING = "pending"
    EXPAND_JS = "expand_js"
    PROBE_PATHS_SAFE = "probe_paths_safe"
    FLAG_MIDDLEWARE = "flag_middleware"
    FLAG_FRAMEWORK = "flag_framework"
    FLAG_GATEWAY = "flag_gateway"
    FLAG_AUTH_SURFACE = "flag_auth_surface"
    FLAG_CONSOLE = "flag_console"
    SKIP_PATH_ENUM = "skip_path_enum"
    OBSERVE_ONLY = "observe_only"


class EdgeRel(StrEnum):
    RESOLVES_TO = "resolves_to"
    RESOLVES_TO_HIST = "resolves_to_hist"
    CNAME_TO = "cname_to"
    SERVES = "serves"
    REDIRECTS_TO = "redirects_to"
    PRESENTS_CERT = "presents_cert"
    CERT_MENTIONS = "cert_mentions"
    CERT_OWNER_MATCH = "cert_owner_match"
    LOADS_JS = "loads_js"
    REFERENCES = "references"
    EXPOSES_ENDPOINT = "exposes_endpoint"
    SAME_FINGERPRINT = "same_fingerprint"
    ENV_PAIR = "env_pair"
    ORIGIN_CANDIDATE = "origin_candidate"
    CUSTOM_SIG_GROUP = "custom_sig_group"
    SERVICE_BOUNDARY = "service_boundary"
    SSO_LINKED = "sso_linked"
    C_B_HINT = "c_b_hint"
    INFERRED_PAIR = "inferred_pair"
    OWNER_MATCH = "owner_match"
    DISCOVERED_BY_CLUE = "discovered_by_clue"


class ClueType(StrEnum):
    ENV_HOST = "env_host"
    API_PREFIX = "api_prefix"
    API_VERSION_SET = "api_version_set"
    B_SIDE_KEYWORD = "b_side_keyword"
    ERROR_PACKAGE = "error_package"
    CUSTOM_HEADER = "custom_header"
    THIRD_PARTY_SDK = "third_party_sdk"
    SOURCEMAP_REF = "sourcemap_ref"
    OPENAPI_REF = "openapi_ref"
    AUTH_FIELD_HINT = "auth_field_hint"
    WILDCARD_DNS = "wildcard_dns"
    SSO_SUBSYSTEM = "sso_subsystem"
    MICROAPP_ENTRY = "microapp_entry"
    ROUTE_PATH = "route_path"
    INTERNAL_TOPOLOGY = "internal_topology"
    CICD_JOB = "cicd_job"
    REPO_URL = "repo_url"
    OWNER_EMAIL = "owner_email"
    OWNER_TEAM = "owner_team"


class ProbeKind(StrEnum):
    DNS = "dns"
    DNS_HIST = "dns_hist"
    TCP_BANNER = "tcp_banner"
    TLS = "tls"
    HTTP_ROOT = "http_root"
    HTTP_BASELINE = "http_baseline"
    HTTP_HOST_PROBE = "http_host_probe"
    HTTP_FAVICON = "http_favicon"
    HTTP_JS = "http_js"
    HTTP_SOURCEMAP = "http_sourcemap"
    HTTP_OPENAPI = "http_openapi"
    PASSIVE_API = "passive_api"
    FILE_IMPORT = "file_import"
    PORTSCAN_IMPORT = "portscan_import"
    CLIENT_IMPORT = "client_import"
    WAYBACK_IMPORT = "wayback_import"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    COMPLETED = "completed"
    PARTIAL_FAILED = "partial_failed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED_SCOPE = "blocked_scope"


class FrontierStatus(StrEnum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    DONE = "done"
    SKIPPED_SCOPE = "skipped_scope"
    SKIPPED_SUPPRESSED = "skipped_suppressed"
    SKIPPED_BUDGET = "skipped_budget"
    CIRCUIT_OPEN = "circuit_open"
    FAILED_PERMANENT = "failed_permanent"


class ChangeSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL_SIGNAL = "critical_signal"


class ChangeType(StrEnum):
    NODE_ADDED = "node_added"
    NODE_REMOVED = "node_removed"
    NODE_RESURFACED = "node_resurfaced"
    LIVENESS_CHANGED = "liveness_changed"
    STATUS_CLASS_CHANGED = "status_class_changed"
    BASELINE_MODE_CHANGED = "baseline_mode_changed"
    CERT_CHANGED = "cert_changed"
    FINGERPRINT_CLUSTER_CHANGED = "fingerprint_cluster_changed"
    JS_BUNDLE_CHANGED = "js_bundle_changed"
    ENDPOINT_ADDED = "endpoint_added"
    OPENAPI_EXPOSED = "openapi_exposed"
    SOURCEMAP_DECLARED = "sourcemap_declared"
    ENV_CLUE_ADDED = "env_clue_added"
    CONSOLE_EXPOSED = "console_exposed"
    CONSOLE_INVENTORY_HARVESTED = "console_inventory_harvested"
    ORIGIN_CANDIDATE_FOUND = "origin_candidate_found"
    SHADOW_ASSET_FOUND = "shadow_asset_found"
    B_SIDE_FEATURE_ADDED = "b_side_feature_added"
    VERSION_COEXISTENCE_FOUND = "version_coexistence_found"


INSTANT_CHANGE_TYPES = frozenset({
    ChangeType.CONSOLE_EXPOSED.value,
    ChangeType.CONSOLE_INVENTORY_HARVESTED.value,
    ChangeType.ORIGIN_CANDIDATE_FOUND.value,
    ChangeType.OPENAPI_EXPOSED.value,
    ChangeType.SOURCEMAP_DECLARED.value,
    ChangeType.B_SIDE_FEATURE_ADDED.value,
    ChangeType.VERSION_COEXISTENCE_FOUND.value,
    ChangeType.SHADOW_ASSET_FOUND.value,
    ChangeType.ENV_CLUE_ADDED.value,
    ChangeType.CERT_CHANGED.value,
})


def classify_digest_bucket(change_type: ChangeType | str, diff: dict[str, object] | None = None) -> DigestBucket:
    ct = change_type.value if isinstance(change_type, ChangeType) else str(change_type)
    if ct in INSTANT_CHANGE_TYPES:
        return DigestBucket.INSTANT
    if ct == ChangeType.LIVENESS_CHANGED.value and diff:
        frm = str(diff.get("from") or "")
        to = str(diff.get("to") or "")
        if to == LivenessTier.BIZ_ALIVE.value and frm in (LivenessTier.TCP_ONLY.value, LivenessTier.AUTH_GATED.value):
            return DigestBucket.INSTANT
    return DigestBucket.DAILY_DIGEST


_UUID_SEG_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_SEG_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_DIGITS_SEG_RE = re.compile(r"^\d+$")
_CACHEBUST_PARAMS = {"_", "t", "ts", "timestamp", "cb", "cachebust", "rnd"}
_JSESSION_RE = re.compile(r";jsessionid=[^/?#]*", re.IGNORECASE)
_MULTISLASH_RE = re.compile(r"/{2,}")


def normalize_domain(raw: str) -> str:
    """Normalize a hostname: lowercase, strip trailing dot & wildcard prefix, IDNA ASCII."""
    host = raw.strip().lower()
    if host.startswith("*."):
        host = host[2:]
    host = host.rstrip(".")
    if not host:
        return ""
    if any(ord(ch) > 127 for ch in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host


def normalize_ip(raw: str) -> str:
    """Return canonical compressed IPv4/IPv6 string, or empty string if invalid."""
    text = raw.strip().strip("[]")
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return ""


def safe_urlsplit(raw: str) -> SplitResult | None:
    """Safely split a URL string, returning None instead of raising ValueError on malformed IPv6 brackets."""
    try:
        return urlsplit(raw)
    except ValueError:
        return None


def safe_url_port(parts: SplitResult) -> int | None:
    """Safely read port from a SplitResult, returning None on invalid or out-of-range ports."""
    try:
        return parts.port
    except ValueError:
        return None


def normalize_service_url(raw: str, default_scheme: str = "https") -> tuple[str, str, int, str]:
    """Normalize a service URL into `(service_key, host, port, path_and_query)`.

    Omits default HTTP(S) ports (`http:80`, `https:443`), supports `tcp://` and `udp://`,
    and wraps IPv6 hosts in brackets.
    """
    text = raw.strip()
    if not text:
        return "", "", 0, ""
    if "://" not in text:
        text = f"{default_scheme}://{text}"
    parts = safe_urlsplit(text)
    if parts is None:
        return "", "", 0, ""
    scheme = (parts.scheme or default_scheme).lower()
    raw_host = parts.hostname or ""
    ip_norm = normalize_ip(raw_host)
    host = ip_norm if ip_norm else normalize_domain(raw_host)
    if not host:
        return "", "", 0, ""
    parsed_port = safe_url_port(parts)
    if scheme in ("tcp", "udp"):
        port = parsed_port or 0
        if port <= 0:
            return "", "", 0, ""
        host_fmt = f"[{host}]" if ":" in host else host
        return f"{scheme}://{host_fmt}:{port}", host, port, "/"
    port = parsed_port or (443 if scheme == "https" else 80)
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    service_key = f"{scheme}://{host_fmt}" if default_port else f"{scheme}://{host_fmt}:{port}"
    path = _MULTISLASH_RE.sub("/", _JSESSION_RE.sub("", parts.path or "/"))
    if not path.startswith("/"):
        path = "/" + path
    pq = f"{path}?{parts.query}" if parts.query else path
    return service_key, host, port, pq


def normalize_path_template(raw_path: str) -> str:
    """Collapse numeric, UUID, and long hex path segments into `{id}`."""
    path = _JSESSION_RE.sub("", raw_path or "/")
    path = _MULTISLASH_RE.sub("/", path)
    if not path.startswith("/"):
        path = "/" + path
    out_segs: list[str] = []
    for seg in path.split("/"):
        if not seg:
            continue
        if _DIGITS_SEG_RE.match(seg) or _UUID_SEG_RE.match(seg) or _HEX_SEG_RE.match(seg):
            out_segs.append("{id}")
        else:
            out_segs.append(seg)
    return "/" + "/".join(out_segs)


def normalize_endpoint_key(service_key: str, path_or_url: str, method: str = "ANY") -> tuple[str, str, list[str]]:
    """Build canonical endpoint key keeping parameter NAMES only (never values)."""
    parts = safe_urlsplit(path_or_url)
    if parts is None:
        raw_path = path_or_url.split("?", 1)[0]
        path_tmpl = normalize_path_template(raw_path or "/")
        return f"{service_key} {method.upper()} {path_tmpl}", path_tmpl, []
    path_tmpl = normalize_path_template(parts.path or "/")
    param_names = sorted({k.strip() for k, _ in parse_qsl(parts.query, keep_blank_values=True) if k.strip()})
    query_part = ("?" + "&".join(param_names)) if param_names else ""
    canon = f"{service_key} {method.upper()} {path_tmpl}{query_part}"
    return canon, path_tmpl, param_names


def normalize_js_url(raw_url: str) -> str:
    """Normalize JS asset URL while dropping volatile cache-bust query keys."""
    service_key, _, _, pq = normalize_service_url(raw_url)
    if not service_key:
        return ""
    parts = safe_urlsplit(pq)
    if parts is None:
        return f"{service_key}{pq.split('?', 1)[0]}"
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k.lower() not in _CACHEBUST_PARAMS]
    kept.sort()
    query = "&".join(f"{k}={v}" if v else k for k, v in kept)
    return f"{service_key}{parts.path}" + (f"?{query}" if query else "")


def normalize_clue_key(clue_type: ClueType | str, value: str) -> str:
    ct = clue_type.value if isinstance(clue_type, ClueType) else str(clue_type)
    return f"{ct}:{value.strip().lower()}"


_ENV_TAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dev", re.compile(r"^(?:dev(?:elop(?:ment)?)?\d*)$", re.IGNORECASE)),
    ("test", re.compile(r"^(?:test(?:ing)?\d*|qa\d*|sit\d*)$", re.IGNORECASE)),
    ("uat", re.compile(r"^(?:uat\d*|stag(?:e|ing)\d*)$", re.IGNORECASE)),
    ("pre", re.compile(r"^(?:pre(?:prod)?\d*|rc\d*)$", re.IGNORECASE)),
    ("gray", re.compile(r"^(?:gray\d*|canary\d*|beta\d*)$", re.IGNORECASE)),
    ("demo", re.compile(r"^(?:demo\d*)$", re.IGNORECASE)),
    ("legacy", re.compile(r"^(?:old\d*|bak\d*|legacy\d*|temp\d*|tmp\d*|archive\d*)$", re.IGNORECASE)),
    ("internal", re.compile(r"^(?:internal\d*|intranet\d*|intra\d*|corp|local)$", re.IGNORECASE)),
)
_ENV_INFIX_RE = re.compile(
    r"(?:^|[.\-_])(dev\d*|test\d*|qa\d*|sit\d*|uat\d*|stag(?:e|ing)\d*|pre(?:prod)?\d*|gray\d*|canary|beta|demo\d*|old|bak|legacy|temp|tmp|archive|internal|intranet)(?:$|[.\-_])",
    re.IGNORECASE,
)


def infer_env_tag(host: str) -> str:
    """Infer environment tag from hostname labels using prefix/infix/suffix patterns."""
    low = (host or "").strip().lower()
    if not low:
        return "unknown"
    labels = [tok for tok in re.split(r"[.\-_]", low) if tok]
    for tag, pat in _ENV_TAG_PATTERNS:
        if any(pat.match(lbl) for lbl in labels):
            return tag
    m = _ENV_INFIX_RE.search(low)
    if m:
        hit = m.group(1).lower()
        for tag, pat in _ENV_TAG_PATTERNS:
            if pat.match(hit):
                return tag
    return "prod"


def is_b_side_host(host: str) -> bool:
    labels = set(re.split(r"[.\-_]", (host or "").lower()))
    return bool(labels & {"admin", "manage", "manager", "console", "backend", "ops", "boss", "cms", "mis", "workbench", "portal"})


def infer_side_tag(host: str, asset_category: AssetCategory | str = AssetCategory.UNKNOWN, path_hints: list[str] | None = None) -> SideTag:
    cat = asset_category.value if isinstance(asset_category, AssetCategory) else str(asset_category)
    if cat in (
        AssetCategory.OPS_CONSOLE.value,
        AssetCategory.MONITORING_APM.value,
        AssetCategory.REGISTRY_CONFIG.value,
        AssetCategory.MQ_CONSOLE.value,
        AssetCategory.CICD.value,
        AssetCategory.DEBUG_METRICS.value,
        AssetCategory.DB_UI.value,
    ):
        return SideTag.OPS_INFRA
    if cat == AssetCategory.API_GATEWAY.value:
        return SideTag.SHARED_API
    low_host = (host or "").lower()
    labels = set(re.split(r"[.\-_]", low_host))
    if labels & {"admin", "manage", "manager", "console", "backend", "ops", "boss", "cms", "mis"}:
        return SideTag.B_SIDE
    if labels & {"api", "gw", "gateway", "openapi", "bff"}:
        return SideTag.SHARED_API
    if path_hints and any(kw in p.lower() for p in path_hints for kw in ("/admin", "/manage", "/console", "/boss")):
        return SideTag.B_SIDE
    if cat == AssetCategory.BUSINESS_WEB.value:
        return SideTag.C_SIDE
    if labels & {"www", "app", "portal", "shop", "mall", "m", "mobile", "web", "client", "user", "home"}:
        return SideTag.C_SIDE
    return SideTag.UNKNOWN


DEFAULT_ALLOWED_PORTS: tuple[int, ...] = (
    80, 443, 8080, 8443,
    3000, 5000, 5601, 6060,
    8001, 8070, 8081, 8161,
    8500, 8719, 8761, 8848,
    9000, 9001, 9090, 9100,
    9180, 9200, 9848, 15672,
)


def ip_subnet_24(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ""
    if addr.version == 4:
        return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))


@dataclass(frozen=True)
class ScopeConfig:
    project: str
    allowed_hosts: tuple[str, ...]
    allowed_cidrs: tuple[str, ...] = ()
    denied_hosts: tuple[str, ...] = ()
    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_ports: tuple[int, ...] = DEFAULT_ALLOWED_PORTS
    allowed_methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")
    allow_private_ips: bool = False
    verify_tls: bool = True
    expires_at: str = "2099-12-31T23:59:59Z"
    paused: bool = False
    max_qps: int = 10
    global_max_qps: int = 20
    per_host_max_qps: int = 5
    max_requests_per_service: int = 40
    max_total_requests: int = 2000
    max_depth: int = 2
    max_js_files_per_service: int = 15
    max_redirects: int = 5
    baseline_probe_count: int = 3
    request_timeout_sec: float = 5.0
    max_html_bytes: int = 524288      # 512 KiB
    max_js_bytes: int = 2097152       # 2 MiB
    max_favicon_bytes: int = 65536    # 64 KiB
    user_agent: str = "asset-graph/0.2 (authorized-inventory)"
    raw_retention_days: int = 30
    prefer_non_prod_rep: bool = True
    parse_sourcemap_meta: bool = True
    enable_inferred_hints: bool = False
    check_version_coexistence: bool = True
    policy_json: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class TlsCertInfo:
    sha256: str
    subject_cn: str
    issuer_cn: str
    san_list: tuple[str, ...]
    not_before: str
    not_after: str
    serial: str
    self_signed: bool
    subject_o: str = ""
    subject_ou: str = ""
    email: str = ""


@dataclass
class HttpResponseData:
    url: str
    method: str
    pinned_ip: str
    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    header_order: list[str] = field(default_factory=list)
    body: bytes = b""
    content_type: str = ""
    latency_ms: int = 0
    error_kind: str = "ok"
    error_message: str = ""
    redirect_location: str = ""
    truncated: bool = False
    tls_cert: TlsCertInfo | None = None
    raw_sha256: str | None = None
    obs_id: int | None = None


@dataclass
class SeedRecord:
    raw: str
    kind: NodeKind
    value: str
    source: str
    evidence_ref: str
    extra_props: dict[str, object] = field(default_factory=dict)
