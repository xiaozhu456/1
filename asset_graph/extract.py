"""HTML, linear-safe JS 4-channel extractor, Router/SourceMap/OpenAPI, frontend_intel, microapp/SSO, and B-side tags."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

import yaml

from .guardrail import redact_secrets
from .models import infer_env_tag, is_b_side_host, normalize_endpoint_key, normalize_js_url, normalize_service_url, safe_urlsplit

_B_SIDE_KEYWORDS = ("/admin", "/manage", "/console", "/backend", "/ops/", "/boss/")


def _safe_urljoin(base: str, ref: str) -> str:
    try:
        return urljoin(base, ref)
    except ValueError:
        return ""
_AUTH_FIELD_RE = re.compile(r"\b(?:isAdmin|userType|roleName|userRole|permissionList|permissions|role_id|authorities|scopes)\b")
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s\"'<>]{1,200})")
_ERROR_PKG_RE = re.compile(r"\b(?:com|org|cn|net|io)\.[a-z][a-z0-9_]{2,20}\.[a-z][a-z0-9_]{1,24}\.[A-Za-z][A-Za-z0-9_]{2,32}\b")
_COMMON_PKG_SKIP = {"com.sun.", "org.springframework.", "org.apache.", "com.fasterxml.", "org.eclipse.", "com.google.", "org.w3c."}
_VERSION_SEG_RE = re.compile(r"^/(?:api/)?(v[0-9]+)(?:/|$)", re.IGNORECASE)
_ABS_URL_RE = re.compile(r"https?://[A-Za-z0-9.\-:\[\]]+(?:/[A-Za-z0-9_.\-/?=&%]*)?")
_API_PREFIX_SKIP = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map", ".html")

# Channel A: linear method patterns (bounded lengths -> immune to ReDoS)
_AXIOS_METHOD_RE = re.compile(r"\b(?:axios|http|\$http|\$axios|api)\.(get|post|put|delete|patch|head|options)\s*\(\s*['\"`]([^'\"`\s]{1,200})['\"`]", re.IGNORECASE)
_FETCH_METHOD_RE = re.compile(r"\bfetch\s*\(\s*['\"`]([^'\"`\s]{1,200})['\"`](?:\s*,\s*\{[^{}]{0,220}?\bmethod\s*:\s*['\"`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['\"`])?", re.IGNORECASE)
_REQ_OBJ_RE_1 = re.compile(r"\b(?:request|wx\.request|\$request)\s*\(\s*\{[^{}]{0,240}?\burl\s*:\s*['\"`]([^'\"`\s]{1,200})['\"`][^{}]{0,240}?\bmethod\s*:\s*['\"`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['\"`]", re.IGNORECASE)
_REQ_OBJ_RE_2 = re.compile(r"\b(?:request|wx\.request|\$request)\s*\(\s*\{[^{}]{0,240}?\bmethod\s*:\s*['\"`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['\"`][^{}]{0,240}?\burl\s*:\s*['\"`]([^'\"`\s]{1,200})['\"`]", re.IGNORECASE)
_BASE_URL_RE = re.compile(r"\bbaseURL\s*[:=]\s*['\"`]([^'\"`\s]{1,200})['\"`]")

# Channel B: frontend router parsers (Vue Router / React Router / Angular Routes)
_ROUTE_PATH_RE = re.compile(r"""\bpath\s*:\s*['"](/[A-Za-z0-9_.\-/:*]{1,120})['"]""")
_REACT_ROUTE_RE = re.compile(r"""<Route\b[^>]{0,160}\bpath\s*=\s*['"](/[A-Za-z0-9_.\-/:*]{1,120})['"]""")

# frontend_intel patterns
_TOKEN_STORAGE_RE = re.compile(r"\b(localStorage|sessionStorage|document\.cookie|wx\.getStorageSync|uni\.getStorageSync)\b")
_TOKEN_HEADER_RE = re.compile(r"""['"](Authorization|X-Token|X-Access-Token|X-Auth-Token|Token|Satoken)['"]\s*[:=]""", re.IGNORECASE)
_ENV_CONFIG_RE = re.compile(r"""\b((?:VUE_APP|VITE|REACT_APP|NEXT_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]{2,48})\s*[:=]\s*['"]([^'"]{1,200})['"]""")
_WINDOW_ENV_PREFIX_RE = re.compile(
    r"""window\.([A-Za-z0-9_$]{0,36}(?:config|env)[A-Za-z0-9_$]{0,20})\s*=\s*\{""",
    re.IGNORECASE,
)
_KV_ENTRY_RE = re.compile(r"""['"]?([A-Za-z_][A-Za-z0-9_]{1,48})['"]?\s*[:=]\s*['"]([^'"]{1,200})['"]""")


def _extract_balanced_brace_object(text: str, open_idx: int, max_len: int = 16384) -> str:
    """Safely extract a balanced `{...}` object slice starting at `open_idx` (handles quoted strings)."""
    n = min(len(text), open_idx + max_len)
    depth = 0
    in_str = ""
    escaped = False
    for i in range(open_idx, n):
        ch = text[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = ""
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
    return ""


def _flatten_config_dict(obj: dict[str, Any], prefix: str, out: dict[str, str], *, depth: int = 0, limit: int = 50) -> None:
    if depth > 3 or len(out) >= limit:
        return
    for raw_k, raw_v in obj.items():
        if len(out) >= limit:
            break
        k = str(raw_k or "").strip()
        if not k:
            continue
        full_k = f"{prefix}.{k}" if prefix else k
        if isinstance(raw_v, dict):
            _flatten_config_dict(raw_v, full_k, out, depth=depth + 1, limit=limit)
        elif isinstance(raw_v, (str, int, float, bool)):
            if _SECRET_ENV_KEY_RE.search(full_k):
                out[full_k] = "[REDACTED]"
            else:
                out[full_k] = redact_secrets(str(raw_v))[:200]
_ERR_CODE_DICT_RE = re.compile(r"""['"]?(\d{4,6})['"]?\s*:\s*['"]([^'"]{2,120})['"]""")
_ERR_MSG_OBJ_RE = re.compile(r"""\bcode\s*:\s*['"]?(\d{4,6})['"]?\s*,\s*(?:msg|message)\s*:\s*['"]([^'"]{2,120})['"]""")
_CALLBACK_PARAM_RE = re.compile(r"\b(redirect_uri|callbackUrl|callback_url|notifyUrl|notify_url|returnUrl|return_url|next_url|redirectUrl)\b")
_SDK_VER_RE = re.compile(r"""\b(axios|jquery|vue|react|lodash|moment|echarts|element-ui|element-plus|amap-jsapi)\b["']?\s*[:/@]\s*["']?v?(\d+\.\d+(?:\.\d+)?)""", re.IGNORECASE)
_SECRET_ENV_KEY_RE = re.compile(r"(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|AK|SK|PRIVATE|SIGN)", re.IGNORECASE)
_B_ERR_KEYWORDS = ("管理员", "超管", "后台", "内部", "调试", "admin", "internal", "debug", "superuser")

# Micro-frontend & SSO detection
_QIANKUN_ENTRY_RE = re.compile(r"""registerMicroApps[\s\S]{0,1200}?entry\s*:\s*['"]([^'"]{4,200})['"]""")
_MICROAPP_TAG_RE = re.compile(r"""<micro-app\b[^>]{0,240}\burl\s*=\s*['"]([^'"]{4,200})['"]""", re.IGNORECASE)
_REMOTE_ENTRY_RE = re.compile(r"""['"]([^'"]{0,180}remoteEntry\.js(?:\?[^'"]{0,60})?)['"]""")
_DYNAMIC_IMPORT_JS_RE = re.compile(r"""import\s*\(\s*['"]((?:\.{0,2}/)?[A-Za-z0-9_.\-/]{1,180}\.js(?:\?[^'"\s]{0,60})?)['"]\s*\)""")
_BUILD_CHUNK_PATH_RE = re.compile(r"""['"]((?:\.{0,2}/)?(?:_next/static/chunks|static/js|assets/chunks|assets)/[A-Za-z0-9_.\-/]{1,160}\.js(?:\?[^'"\s]{0,60})?)['"]""")
_SSO_PARAM_RE = re.compile(r"""(?:client_id|redirect_uri|service|callback)\s*=\s*([A-Za-z0-9%._\-:/]{3,200})""")
_JWT_ISS_RE = re.compile(r"""\biss(?:uer)?\s*[:=]\s*['"](https?://[^'"]{4,120}|[a-z0-9.\-]{3,80})['"]""", re.IGNORECASE)
_DOC_PLATFORM_MARKERS = (
    ("yapi", ("yapi-高效", "yapi-vendor", "yapi.pro", "/yapi/")),
    ("apifox", ("apifox",)),
    ("eolinker", ("eolinker", "eolink")),
    ("postman_mock", ("postman mock", "pstmn.io")),
    ("knife4j", ("knife4j", "doc.html")),
    ("swagger_ui", ("swagger ui", "swagger-ui-bundle")),
)

_VENDOR_JS_URL_RE = re.compile(
    r"(?:jquery|wp-includes|wp-content/plugins|bootstrap|react-dom|vue(?:\.runtime)?(?:\.min)?\.js|lodash|underscore|axios(?:\.min)?\.js|moment(?:\.min)?\.js|dayjs|echarts|chart(?:\.min)?\.js|antd|element-plus|chunk-vendors|polyfill|googletagmanager|gtag|analytics|fbevents|sentry)",
    re.IGNORECASE,
)

# B-side high-value feature tags (classification only, v2.0-lean section 3.13)
_B_SIDE_FEATURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("batch_op", re.compile(r"(?:批量删除|批量导出|批量更新|批量修改|\bbatch(?:Delete|Update|Export|Remove|Import|Save|Audit|Edit|Operate|Action)\b|/batch(?:/|$|[-_]))", re.IGNORECASE)),
    ("import_export", re.compile(r"(?:导出\s*excel|导入\s*excel|\bexport(?:Excel|Csv|Data|Users?|List|Report)\b|\bimport(?:Excel|Csv|Data|Users?)\b|/(?:export|import|excel)(?:/|$|\?)|/file/upload(?:/|$))", re.IGNORECASE)),
    ("template_script", re.compile(r"(?:freemarker|velocity|thymeleaf|groovy|aviator|规则引擎|脚本引擎|\bscript[-_]?(?:engine|eval|exec|manage)\b|\btemplate[-_]?(?:engine|edit|eval)\b|\bexpr(?:ession)?[-_]?eval\b)", re.IGNORECASE)),
    ("sql_query", re.compile(r"(?:查询构建器|report-sql|\bdatasource[-_/]|sql[-_]?query|\bexecuteSql\b|\brawSql\b|/sql/)", re.IGNORECASE)),
    ("system_config", re.compile(r"(?:系统配置|db-config|\bwebhook\b|\bsms[-_]?config\b|\bmail[-_]?config\b|\bsys[-_]?config\b|/system/config)", re.IGNORECASE)),
)


_OSS_DOC_SKIP_DOMAINS = frozenset({
    "feross.org", "npmjs.org", "npmjs.com", "github.com", "githubusercontent.com", "gitlab.com",
    "mozilla.org", "opensource.org", "mit-license.org", "creativecommons.org",
    "ecma-international.org", "json.org", "lodash.com", "vuejs.org", "reactjs.org",
    "react.dev", "angular.io", "webpack.js.org", "babeljs.io", "typescriptlang.org",
    "tailwindcss.com", "postcss.org", "eslint.org", "prettier.io", "semver.org",
    "w3.org", "schema.org", "ietf.org", "whatwg.org", "ecma262.org",
})


def _is_oss_doc_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(h == d or h.endswith(f".{d}") for d in _OSS_DOC_SKIP_DOMAINS)


_OWNER_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]{1,48}@[A-Za-z0-9.\-]{3,64}\.[A-Za-z]{2,12})\b")
_OWNER_META_SKIP_DOMAINS = ("example.com", "example.org", "example.net", "noreply.github.com", "sentry.io", "w3.org", "localhost", "yourcompany.com", "domain.com")
_JS_AUTHOR_RE = re.compile(r"@(?:author|maintainer)\s+([^\n*]{2,80})", re.IGNORECASE)


def _filter_owner_emails(candidates: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        em = raw.strip().lower()
        if "@" not in em or em in seen:
            continue
        dom = em.split("@", 1)[1]
        if em.startswith(("noreply@", "no-reply@", "donotreply@")):
            continue
        if any(dom == sd or dom.endswith(f".{sd}") for sd in _OWNER_META_SKIP_DOMAINS):
            continue
        if em.endswith((".png", ".jpg", ".svg", ".webp", ".gif")):
            continue
        seen.add(em)
        out.append(em)
        if len(out) >= 15:
            break
    return out


@dataclass
class HtmlClues:
    script_urls: list[str] = field(default_factory=list)
    chunk_urls: list[str] = field(default_factory=list)
    microapp_urls: list[str] = field(default_factory=list)
    forms: list[tuple[str, list[str]]] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    is_spa_shell: bool = False
    is_microapp_entry: bool = False
    owner_hints: list[str] = field(default_factory=list)
    owner_emails: list[str] = field(default_factory=list)


@dataclass
class JsClues:
    endpoints: list[tuple[str, str, list[str]]] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)
    chunk_urls: list[str] = field(default_factory=list)
    microapp_urls: list[str] = field(default_factory=list)
    is_microapp_entry: bool = False
    sso_subsystems: list[str] = field(default_factory=list)
    jwt_issuers: list[str] = field(default_factory=list)
    referenced_urls: list[str] = field(default_factory=list)
    env_hosts: list[str] = field(default_factory=list)
    api_prefixes: list[str] = field(default_factory=list)
    api_version_sets: list[str] = field(default_factory=list)
    b_side_hits: list[str] = field(default_factory=list)
    b_side_feature_tags: list[str] = field(default_factory=list)
    auth_fields: list[str] = field(default_factory=list)
    sourcemap_ref: str = ""
    error_packages: list[str] = field(default_factory=list)
    third_party_hosts: list[str] = field(default_factory=list)
    owner_emails: list[str] = field(default_factory=list)
    owner_hints: list[str] = field(default_factory=list)
    frontend_intel: dict[str, Any] = field(default_factory=dict)


class _AssetHtmlParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.scripts: list[str] = []
        self.chunks: list[str] = []
        self.microapps: list[str] = []
        self.links: list[str] = []
        self.forms: dict[str, set[str]] = {}
        self._current_form: str | None = None
        self.has_spa_root = False
        self.is_microapp_entry = False
        self.owner_hints: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        if tl == "div" and amap.get("id", "").lower() in ("app", "root", "__nuxt"):
            self.has_spa_root = True
        elif tl == "micro-app" and amap.get("url"):
            u = _safe_urljoin(self.base_url, amap["url"])
            if u:
                self.microapps.append(u)
                self.is_microapp_entry = True
        elif tl == "script" and amap.get("src"):
            src = _safe_urljoin(self.base_url, amap["src"])
            if src:
                self.scripts.append(src)
                if "remoteentry.js" in src.lower():
                    self.is_microapp_entry = True
        elif tl == "meta" and amap.get("name", "").lower() in ("author", "copyright", "application-name") and amap.get("content"):
            val = amap["content"].strip()[:80]
            if val and val not in self.owner_hints:
                self.owner_hints.append(val)
        elif tl == "link" and amap.get("href"):
            rel = amap.get("rel", "").lower()
            resolved = _safe_urljoin(self.base_url, amap["href"])
            if resolved and ("modulepreload" in rel or ("preload" in rel and amap.get("as", "").lower() == "script")):
                self.chunks.append(resolved)
        elif tl == "a" and amap.get("href"):
            href = amap["href"]
            if href and not href.startswith(("#", "javascript:", "mailto:")):
                resolved = _safe_urljoin(self.base_url, href)
                if resolved:
                    self.links.append(resolved)
        elif tl == "form":
            action = _safe_urljoin(self.base_url, amap.get("action") or self.base_url) or self.base_url
            self._current_form = action
            self.forms.setdefault(action, set())
        elif tl in ("input", "select", "textarea"):
            name = amap.get("name", "")
            if name and self._current_form:
                self.forms[self._current_form].add(name)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current_form = None


def extract_html_clues(base_url: str, html_text: str) -> HtmlClues:
    parser = _AssetHtmlParser(base_url)
    parser.feed(html_text)
    parser.close()
    scripts = list(dict.fromkeys(normalize_js_url(u) for u in parser.scripts if normalize_js_url(u)))
    chunks = list(dict.fromkeys(normalize_js_url(u) for u in parser.chunks if normalize_js_url(u)))
    microapps = list(dict.fromkeys(parser.microapps))
    for mu in _MICROAPP_TAG_RE.findall(html_text):
        resolved = _safe_urljoin(base_url, mu)
        if resolved and resolved not in microapps:
            microapps.append(resolved)
    forms = [(act, sorted(params)) for act, params in parser.forms.items()]
    html_emails = _filter_owner_emails(_OWNER_EMAIL_RE.findall(html_text[:131072]))
    return HtmlClues(
        script_urls=scripts,
        chunk_urls=chunks,
        microapp_urls=microapps,
        forms=forms,
        links=list(dict.fromkeys(parser.links)),
        is_spa_shell=parser.has_spa_root and (len(scripts) + len(chunks) >= 2),
        is_microapp_entry=parser.is_microapp_entry or bool(microapps),
        owner_hints=parser.owner_hints[:10],
        owner_emails=html_emails,
    )


def _iter_js_string_literals(js_text: str, max_len: int = 300) -> list[str]:
    out: list[str] = []
    n = len(js_text)
    i = 0
    while i < n:
        ch = js_text[i]
        if ch in ("'", '"', "`"):
            quote = ch
            j = i + 1
            buf_start = j
            while j < n:
                cj = js_text[j]
                if cj == "\\":
                    j += 2
                    continue
                if cj == quote:
                    if 1 <= (j - buf_start) <= max_len:
                        out.append(js_text[buf_start:j])
                    break
                if cj == "\n" and quote != "`":
                    break
                j += 1
            i = j + 1
        else:
            i += 1
    return out


def _apply_base_url(path: str, base_url_prefix: str) -> str:
    if not base_url_prefix or path.startswith(("http://", "https://")):
        return path
    b = base_url_prefix.rstrip("/")
    if not b.startswith("/") or path.startswith(b + "/") or path == b:
        return path
    return f"{b}{path if path.startswith('/') else '/' + path}"


_WHITELIST_LIST_RE = re.compile(
    r"(?:white\s*list|ignoreAuth|noAuth|publicPaths|excludePaths|skipAuth|permitAll|authWhiteList|noTokenPaths|publicRoutes|anonymousPaths|openApis|bypassAuth)\s*[:=]\s*\[([^\]]{0,1200})\]",
    re.IGNORECASE,
)
_INTERCEPTOR_PATH_RE = re.compile(
    r"\bif\s*\([^)]{0,140}\.(?:includes|startsWith|indexOf)\(\s*['\"](/[A-Za-z0-9_.\-/]{2,80})['\"]",
)
_ROUTE_NOAUTH_META_RE = re.compile(
    r"""\bpath\s*:\s*['"](/[A-Za-z0-9_.\-/:*]{1,100})['"][^{}]{0,220}?\bmeta\s*:\s*\{[^{}]{0,160}?\b(?:requiresAuth|needLogin|auth)\s*:\s*false""",
    re.IGNORECASE,
)
_PURE_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{3,8}$")
_CRUD_ENTITY_RE = re.compile(
    r"^(/(?:api(?:/v\d+)?|v\d+)/[a-zA-Z0-9_\-]+)/(?:create|add|save|list|page|detail|get|info|update|edit|delete|remove|export|import|query|search|cancel)$",
    re.IGNORECASE,
)


def _iter_js_windows(js_text: str, *, max_total: int = 2_097_152, win_size: int = 262_144, overlap: int = 4_096) -> list[str]:
    """Yield overlapping slices up to `max_total` bytes so large SPA bundles aren't truncated at 512KB."""
    capped = js_text[:max_total]
    if len(capped) <= 524_288:
        return [capped]
    windows: list[str] = []
    step = max(1, win_size - overlap)
    pos = 0
    while pos < len(capped):
        windows.append(capped[pos : pos + win_size])
        if pos + win_size >= len(capped):
            break
        pos += step
    return windows


def _extract_whitelist_paths(js_text: str) -> set[str]:
    paths: set[str] = set()
    for win in _iter_js_windows(js_text):
        for wm in _WHITELIST_LIST_RE.finditer(win):
            for lit in _iter_js_string_literals(wm.group(1)):
                if lit.startswith("/") and len(lit) >= 2:
                    paths.add(lit)
        for p in _INTERCEPTOR_PATH_RE.findall(win):
            if p.startswith("/") and len(p) >= 2 and not p.lower().endswith(_API_PREFIX_SKIP):
                paths.add(p)
        for rp in _ROUTE_NOAUTH_META_RE.findall(win):
            if rp.startswith("/"):
                paths.add(rp)
    return paths


def _is_meaningful_error_entry(code: str, msg: str) -> bool:
    c = code.strip()
    m = msg.strip()
    if not c.isdigit() or len(m) < 2:
        return False
    num = int(c)
    # Skip calendar years (common in marketing/copyright JS objects) and pure numeric/color values.
    if 1900 <= num <= 2099:
        return False
    if m.isdigit() or _PURE_HEX_COLOR_RE.match(m):
        return False
    return True


def extract_js_clues(base_service_url: str, js_text: str, *, js_url: str = "") -> JsClues:
    """4-channel linear-safe JS extractor producing methods, routes, frontend_intel, microapps, SSO & B-side tags."""
    result = JsClues()
    _, base_host, _, _ = normalize_service_url(base_service_url)
    # Keep up to 2 MiB via overlapping windows for large SPA bundles (P1-2)
    scan_windows = _iter_js_windows(js_text)
    scan_slice = js_text[:2_097_152] if len(js_text) <= 524_288 else "\n".join(scan_windows[:4])

    sm = _SOURCEMAP_RE.search(js_text[-4096:] if len(js_text) > 4096 else js_text)
    if sm:
        result.sourcemap_ref = redact_secrets(sm.group(1))[:200]

    for pkg in _ERROR_PKG_RE.findall(scan_slice[:262144]):
        if not any(pkg.startswith(skip) for skip in _COMMON_PKG_SKIP):
            if pkg not in result.error_packages:
                result.error_packages.append(pkg)

    for af in _AUTH_FIELD_RE.findall(scan_slice):
        if af not in result.auth_fields:
            result.auth_fields.append(af)

    # Detect baseURL variable (e.g. baseURL: "/api/v2")
    base_url_prefix = ""
    bm = _BASE_URL_RE.search(scan_slice)
    if bm:
        cand = bm.group(1).strip()
        if cand.startswith("/") and len(cand) <= 64:
            base_url_prefix = cand

    seen_eps: dict[str, tuple[int, str, str, list[str]]] = {}  # tmpl+params -> (idx, method, tmpl, params)
    prefix_counts: dict[str, int] = {}
    versions_by_root: dict[str, set[str]] = {}
    env_hosts: set[str] = set()
    third_party: set[str] = set()
    ref_urls: set[str] = set()
    chunks: set[str] = set()
    b_hits: set[str] = set()

    def _add_ep(svc_key: str, raw_pq: str, method: str) -> None:
        _record_endpoint(
            svc_key,
            raw_pq,
            method,
            seen_eps,
            result.endpoints,
            prefix_counts,
            versions_by_root,
            b_hits,
        )

    # Channel A: explicit HTTP method call patterns
    for m_obj in _AXIOS_METHOD_RE.finditer(scan_slice):
        meth, raw_p = m_obj.group(1).upper(), m_obj.group(2).strip()
        eff_p = _apply_base_url(raw_p, base_url_prefix)
        if eff_p.startswith("/"):
            _add_ep(base_service_url, eff_p, meth)
        elif eff_p.startswith(("http://", "https://")):
            sv, _, _, pq = normalize_service_url(eff_p)
            if sv:
                _add_ep(sv, pq, meth)

    for m_obj in _FETCH_METHOD_RE.finditer(scan_slice):
        raw_p = m_obj.group(1).strip()
        meth = (m_obj.group(2) or "GET").upper()
        eff_p = _apply_base_url(raw_p, base_url_prefix)
        if eff_p.startswith("/"):
            _add_ep(base_service_url, eff_p, meth)
        elif eff_p.startswith(("http://", "https://")):
            sv, _, _, pq = normalize_service_url(eff_p)
            if sv:
                _add_ep(sv, pq, meth)

    for pat in (_REQ_OBJ_RE_1, _REQ_OBJ_RE_2):
        for m_obj in pat.finditer(scan_slice):
            raw_p, meth = (m_obj.group(1), m_obj.group(2)) if pat is _REQ_OBJ_RE_1 else (m_obj.group(2), m_obj.group(1))
            eff_p = _apply_base_url(raw_p.strip(), base_url_prefix)
            if eff_p.startswith("/"):
                _add_ep(base_service_url, eff_p, meth.upper())

    # Channel B: frontend routes (Vue Router / React Router / Angular Routes)
    routes: list[str] = []
    for rp in _ROUTE_PATH_RE.findall(scan_slice) + _REACT_ROUTE_RE.findall(scan_slice):
        if rp not in routes and not rp.startswith("//") and len(rp) >= 2:
            routes.append(rp)
            if any(kw in rp.lower() for kw in _B_SIDE_KEYWORDS):
                b_hits.add(rp)
    result.routes = sorted(routes)

    # Harvest URLs in comments too (skip userinfo like Sentry DSN `https://<key>@host/...` and dotless tokens)
    for m_url in _ABS_URL_RE.finditer(scan_slice):
        end_pos = m_url.end()
        if end_pos < len(scan_slice) and scan_slice[end_pos] == "@":
            continue
        raw_url = m_url.group(0)
        svc_key, host, _port, _pq = normalize_service_url(raw_url)
        if not svc_key or not host or host == base_host:
            continue
        if "." not in host and ":" not in host and host != "localhost":
            continue
        ref_urls.add(svc_key)
        if infer_env_tag(host) in ("dev", "test", "uat", "pre", "gray", "legacy", "internal"):
            env_hosts.add(host)
        elif is_b_side_host(host):
            b_hits.add(host)
        else:
            third_party.add(host)

    # Linear string literal pass
    for lit in _iter_js_string_literals(scan_slice):
        s = lit.strip()
        if not s or " " in s or "\t" in s:
            continue
        if s.startswith(("http://", "https://")):
            svc_key, host, _port, pq = normalize_service_url(s)
            if not svc_key or not host:
                continue
            if host != base_host:
                ref_urls.add(svc_key)
                if infer_env_tag(host) in ("dev", "test", "uat", "pre", "gray", "legacy", "internal"):
                    env_hosts.add(host)
                elif is_b_side_host(host):
                    b_hits.add(host)
                else:
                    third_party.add(host)
            sp_pq = safe_urlsplit(pq)
            path_only = sp_pq.path if sp_pq is not None else pq.split("?", 1)[0]
            if path_only.endswith(".js"):
                chunks.add(normalize_js_url(s))
            elif path_only.startswith(("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/admin/")):
                _add_ep(svc_key, pq, "ANY")
            continue

        if s.startswith(("/", "./")) and s.split("?", 1)[0].endswith(".js"):
            joined = _safe_urljoin(base_service_url + "/", s)
            norm_chunk = normalize_js_url(joined) if joined else ""
            if norm_chunk:
                chunks.add(norm_chunk)
            continue

        if s.startswith("/") and len(s) >= 4 and not s.startswith("//"):
            path_only = s.split("?", 1)[0]
            if path_only.lower().endswith(_API_PREFIX_SKIP):
                continue
            if any(p in path_only.lower() for p in ("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/admin/", "/manage/", "/console/", "/backend/", "/oauth/", "/graphql")):
                _add_ep(base_service_url, s, "ANY")

    # Micro-frontend & SSO discovery
    microapps: set[str] = set()
    is_micro = bool(re.search(r"\b(?:registerMicroApps|single-spa|wujie|__POWERED_BY_QIANKUN__)\b", scan_slice))
    for entry in _QIANKUN_ENTRY_RE.findall(scan_slice):
        joined = _safe_urljoin(base_service_url + "/", entry)
        if joined:
            microapps.add(joined)
            is_micro = True
    for re_url in _REMOTE_ENTRY_RE.findall(scan_slice):
        full = _safe_urljoin(base_service_url + "/", re_url)
        if full:
            microapps.add(full)
            njs = normalize_js_url(full)
            if njs:
                chunks.add(njs)
            is_micro = True
    result.microapp_urls = sorted(microapps)
    result.is_microapp_entry = is_micro

    sso_subs: set[str] = set()
    for val in _SSO_PARAM_RE.findall(scan_slice):
        if "http" in val or val.startswith("/"):
            sso_subs.add(val[:180])
    result.sso_subsystems = sorted(sso_subs)
    result.jwt_issuers = sorted(set(_JWT_ISS_RE.findall(scan_slice)))

    # B-side high-value feature tags
    feat_tags: list[str] = []
    if not (js_url and _VENDOR_JS_URL_RE.search(js_url)):
        combined_ctx = scan_slice + " " + " ".join(result.routes)
        for tag, pat in _B_SIDE_FEATURE_PATTERNS:
            if pat.search(combined_ctx):
                feat_tags.append(tag)
    result.b_side_feature_tags = sorted(feat_tags)

    # frontend_intel builder (v2.0-lean section 3.6, redacted)
    token_storage = sorted(set(_TOKEN_STORAGE_RE.findall(scan_slice)))
    token_header = sorted(set(_TOKEN_HEADER_RE.findall(scan_slice)))
    refresh_eps = sorted({p for _m, p, _ps in result.endpoints if any(k in p.lower() for k in ("refresh", "renew", "reauth"))})
    whitelist_paths = _extract_whitelist_paths(js_text)

    env_config_map: dict[str, str] = {}
    for win in scan_windows:
        for k, v in _ENV_CONFIG_RE.findall(win):
            if _SECRET_ENV_KEY_RE.search(k):
                env_config_map[k] = "[REDACTED]"
            else:
                env_config_map[k] = redact_secrets(v)
        for m_env in _WINDOW_ENV_PREFIX_RE.finditer(win):
            if len(env_config_map) >= 50:
                break
            brace_pos = win.find("{", m_env.start())
            if brace_pos < 0:
                continue
            blk = _extract_balanced_brace_object(win, brace_pos)
            if not blk:
                continue
            parsed_obj: dict[str, Any] | None = None
            try:
                cand_obj = json.loads(blk)
                if isinstance(cand_obj, dict):
                    parsed_obj = cand_obj
            except Exception:
                parsed_obj = None
            if parsed_obj is not None:
                _flatten_config_dict(parsed_obj, "", env_config_map, limit=50)
            else:
                for k, v in _KV_ENTRY_RE.findall(blk):
                    if len(env_config_map) >= 50:
                        break
                    if _SECRET_ENV_KEY_RE.search(k):
                        env_config_map[k] = "[REDACTED]"
                    else:
                        env_config_map[k] = redact_secrets(v)
    for ev_val in env_config_map.values():
        if not ev_val or ev_val == "[REDACTED]" or "://" not in ev_val:
            continue
        sp_ev = safe_urlsplit(ev_val)
        if sp_ev and sp_ev.hostname:
            ev_h = sp_ev.hostname.lower().rstrip(".")
            if "." in ev_h and not ev_h.endswith((".googleapis.com", ".gstatic.com", ".sentry.io", ".w3.org")):
                env_hosts.add(ev_h)

    err_dict_seen: dict[str, str] = {}
    for win in scan_windows:
        for code, msg in _ERR_CODE_DICT_RE.findall(win) + _ERR_MSG_OBJ_RE.findall(win):
            if code in err_dict_seen:
                continue
            clean_msg = redact_secrets(msg)
            if not _is_meaningful_error_entry(code, clean_msg):
                continue
            err_dict_seen[code] = clean_msg
            if any(kw in clean_msg.lower() for kw in _B_ERR_KEYWORDS):
                b_hits.add(f"err_{code}:{clean_msg[:40]}")
    error_code_dict = [{"code": c, "msg": m} for c, m in list(err_dict_seen.items())[:30]]

    sdk_inv: list[dict[str, str]] = []
    seen_sdk: set[str] = set()
    for name, ver in _SDK_VER_RE.findall(scan_slice):
        key = name.lower()
        if key not in seen_sdk:
            seen_sdk.add(key)
            sdk_inv.append({"name": key, "version": ver})
    for tp in sorted(third_party):
        if _is_oss_doc_host(tp):
            continue
        sdk_inv.append({"name": "external_sdk", "domain": tp})
        if len(sdk_inv) >= 15:
            break

    callback_params = sorted(set(_CALLBACK_PARAM_RE.findall(scan_slice)))

    result.frontend_intel = {
        "auth_profile": {
            "token_storage": token_storage,
            "token_header": token_header,
            "refresh_endpoints": refresh_eps,
            "whitelist_paths": sorted(whitelist_paths),
        },
        "env_config_map": env_config_map,
        "error_code_dict": error_code_dict,
        "sdk_inventory": sdk_inv,
        "callback_params": callback_params,
    }

    chunk_base = js_url or base_service_url
    for m_chk in _DYNAMIC_IMPORT_JS_RE.findall(scan_slice) + _BUILD_CHUNK_PATH_RE.findall(scan_slice):
        if m_chk.startswith(("http://", "https://")):
            cand = m_chk
        else:
            cand = _safe_urljoin(chunk_base, m_chk)
        if cand and not _VENDOR_JS_URL_RE.search(cand):
            chunks.add(cand)
        if len(chunks) >= 60:
            break
    result.chunk_urls = sorted(chunks)
    result.referenced_urls = sorted(ref_urls)
    result.env_hosts = sorted(env_hosts)
    result.third_party_hosts = sorted(third_party)
    result.owner_emails = _filter_owner_emails(_OWNER_EMAIL_RE.findall(scan_slice[:262144]))
    result.owner_hints = sorted({h.strip()[:80] for h in _JS_AUTHOR_RE.findall(scan_slice[:262144]) if len(h.strip()) >= 2})[:10]
    result.b_side_hits = sorted(b_hits)
    result.api_prefixes = sorted(prefix_counts.keys())
    for root, vers in sorted(versions_by_root.items()):
        if len(vers) >= 2:
            result.api_version_sets.append(f"{root}:{','.join(sorted(vers))}")
    return result


def _record_endpoint(
    svc_key: str,
    raw_pq: str,
    method: str,
    seen_eps: dict[str, tuple[int, str, str, list[str]]],
    endpoints: list[tuple[str, str, list[str]]],
    prefix_counts: dict[str, int],
    versions_by_root: dict[str, set[str]],
    b_hits: set[str],
) -> None:
    if not re.match(r"^/[A-Za-z0-9_.\-/{}?=&%]+$", raw_pq):
        return
    if "__ag_probe_" in raw_pq:
        return
    if "%5c" in raw_pq.lower() or "\\" in raw_pq:
        return
    eff_method = method.upper()
    _canon, path_tmpl, params = normalize_endpoint_key(svc_key, raw_pq, eff_method)
    if "%5c" in path_tmpl.lower() or "\\" in path_tmpl:
        return
    dedup_key = f"{svc_key} {path_tmpl}?{','.join(params)}"
    if dedup_key in seen_eps:
        idx, old_m, old_tmpl, old_p = seen_eps[dedup_key]
        # Upgrade ANY -> concrete HTTP method if discovered via axios/fetch/request.
        if old_m == "ANY" and eff_method != "ANY":
            seen_eps[dedup_key] = (idx, eff_method, old_tmpl, old_p)
            endpoints[idx] = (eff_method, old_tmpl, old_p)
        return
    idx = len(endpoints)
    seen_eps[dedup_key] = (idx, eff_method, path_tmpl, params)
    endpoints.append((eff_method, path_tmpl, params))

    segs = [seg for seg in path_tmpl.split("/") if seg]
    if len(segs) >= 2:
        prefix = "/" + "/".join(segs[:2])
        prefix_counts[prefix] = prefix_counts.get(prefix, 0) + 1

    vm = _VERSION_SEG_RE.match(path_tmpl)
    if vm:
        ver = vm.group(1).lower()
        root = "/api" if path_tmpl.lower().startswith("/api/") else "/"
        versions_by_root.setdefault(root, set()).add(ver)

    low_path = path_tmpl.lower()
    if any(kw in low_path for kw in _B_SIDE_KEYWORDS):
        b_hits.add(path_tmpl)


def parse_openapi_doc(body_text: str) -> tuple[bool, list[tuple[str, str, list[str]]]]:
    """Parse Swagger 2.0 / OpenAPI 3.x JSON or YAML metadata into `(is_openapi, endpoints)` (names only)."""
    stripped = body_text.strip()
    if not stripped:
        return False, []
    doc: Any = None
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            return False, []
    elif stripped.startswith(("openapi:", "swagger:", "---")):
        try:
            doc = yaml.safe_load(stripped[:524288])
        except yaml.YAMLError:
            return False, []
    else:
        return False, []

    if not isinstance(doc, dict):
        return False, []
    if "openapi" not in doc and "swagger" not in doc:
        return False, []
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return True, []

    endpoints: list[tuple[str, str, list[str]]] = []
    for raw_path, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            m = method.upper()
            if m not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                continue
            param_names: list[str] = []
            if isinstance(op, dict):
                for p in op.get("parameters") or []:
                    if isinstance(p, dict) and p.get("name"):
                        param_names.append(str(p["name"]))
                rb = op.get("requestBody")
                if isinstance(rb, dict):
                    content = rb.get("content") or {}
                    if isinstance(content, dict):
                        jschema = ((content.get("application/json") or {}).get("schema") or {})
                        if isinstance(jschema, dict) and isinstance(jschema.get("properties"), dict):
                            param_names.extend(str(k) for k in jschema["properties"].keys())
            endpoints.append((m, str(raw_path), sorted(set(param_names))))
    return True, endpoints


def detect_api_doc_platform(body_text: str) -> str:
    low = body_text[:65536].lower()
    for name, markers in _DOC_PLATFORM_MARKERS:
        if any(mk in low for mk in markers):
            return name
    return ""


_SM_VENDOR_PREFIXES = (
    "node_modules/", "/node_modules/", "../node_modules/", "../../node_modules/",
    ".pnpm/", "/.pnpm/", "webpack://webpack/", "bpm:///", "virtual:", "data:",
    "@sentry/", "@babel/", "core-js/", "tslib/",
)
_SM_COMMENT_HINT_RE = re.compile(
    r"(?://[^\n]{0,160}|/\*[\s\S]{0,200}?\*/)\b(?:TODO|FIXME|HACK|XXX|skipAuth|bypass|test\s*account)\b[^\n]{0,100}"
    r"|(?://[^\n]{0,160}|/\*[\s\S]{0,200}?\*/)(?:临时|调试|上线前删除|内部接口|别外暴露|后门|测试账号)[^\n]{0,100}",
    re.IGNORECASE,
)


def _is_vendor_sourcemap_path(src_path: str) -> bool:
    low = (src_path or "").strip().lower()
    if not low:
        return True
    if any(tok in low for tok in _SM_VENDOR_PREFIXES):
        return True
    return False


def parse_sourcemap_sources(body_text: str) -> list[str]:
    """Extract ONLY `sources[]` directory/file tree from a `.js.map` JSON payload."""
    stripped = body_text.strip()
    if not stripped.startswith("{"):
        return []
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return []
    if not isinstance(obj, dict) or not isinstance(obj.get("sources"), list):
        return []
    out: list[str] = []
    for src in obj["sources"][:500]:
        if isinstance(src, str) and src.strip():
            out.append(redact_secrets(src.strip())[:200])
    return sorted(set(out))


def parse_sourcemap_intel(body_text: str, base_service_url: str = "") -> dict[str, Any]:
    """Deep-parse a `.js.map` payload: split first-party vs vendor sources and scan first-party `sourcesContent[]`."""
    empty: dict[str, Any] = {
        "is_sourcemap": False,
        "all_sources": [],
        "first_party_sources": [],
        "vendor_count": 0,
        "comment_hints": [],
        "endpoints": [],
        "routes": [],
        "env_hosts": [],
        "b_side_hits": [],
        "b_side_feature_tags": [],
        "frontend_intel": {},
    }
    stripped = body_text.strip()
    if not stripped.startswith("{"):
        return empty
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return empty
    if not isinstance(obj, dict) or not isinstance(obj.get("sources"), list):
        return empty
    if "version" not in obj and "mappings" not in obj:
        return empty

    raw_sources = obj["sources"][:500]
    raw_contents = obj.get("sourcesContent") if isinstance(obj.get("sourcesContent"), list) else []
    all_sources: list[str] = []
    first_party: list[str] = []
    vendor_count = 0
    comment_hints: list[dict[str, str]] = []
    fp_js_blobs: list[str] = []
    total_content_bytes = 0
    max_total_bytes = 2 * 1024 * 1024

    for idx, src in enumerate(raw_sources):
        if not isinstance(src, str) or not src.strip():
            continue
        clean_src = redact_secrets(src.strip())[:200]
        all_sources.append(clean_src)
        if _is_vendor_sourcemap_path(src):
            vendor_count += 1
            continue
        first_party.append(clean_src)
        if idx < len(raw_contents) and isinstance(raw_contents[idx], str) and total_content_bytes < max_total_bytes:
            content = raw_contents[idx][:131072]
            total_content_bytes += len(content)
            fp_js_blobs.append(content)
            for m in _SM_COMMENT_HINT_RE.finditer(content):
                if len(comment_hints) >= 30:
                    break
                raw_snip = re.sub(r"\s+", " ", m.group(0)).strip()
                tag = "security_note"
                low_snip = raw_snip.lower()
                if any(k in low_snip for k in ("skipauth", "bypass", "后门")):
                    tag = "auth_bypass_note"
                elif any(k in low_snip for k in ("内部接口", "别外暴露", "测试账号", "test account")):
                    tag = "internal_note"
                elif any(k in low_snip for k in ("todo", "fixme", "hack", "临时", "调试", "上线前删除")):
                    tag = "todo_debug"
                comment_hints.append({
                    "source": clean_src,
                    "tag": tag,
                    "snippet": redact_secrets(raw_snip)[:140],
                })

    intel = {
        "is_sourcemap": True,
        "all_sources": sorted(set(all_sources)),
        "first_party_sources": sorted(set(first_party)),
        "vendor_count": vendor_count,
        "comment_hints": comment_hints,
        "endpoints": [],
        "routes": [],
        "env_hosts": [],
        "b_side_hits": [],
        "b_side_feature_tags": [],
        "frontend_intel": {},
    }
    if base_service_url and fp_js_blobs:
        merged_blob = "\n".join(fp_js_blobs)
        jc = extract_js_clues(base_service_url, merged_blob)
        intel["endpoints"] = jc.endpoints
        intel["routes"] = jc.routes
        intel["env_hosts"] = jc.env_hosts
        intel["b_side_hits"] = jc.b_side_hits
        intel["b_side_feature_tags"] = jc.b_side_feature_tags
        intel["frontend_intel"] = jc.frontend_intel
    return intel


def infer_sibling_endpoints(endpoints: list[tuple[str, str, list[str]]]) -> list[tuple[str, str, list[str]]]:
    """Infer candidate CRUD/admin mirror endpoints from observed entity endpoints (P1-4)."""
    inferred: list[tuple[str, str, list[str]]] = []
    seen_existing = {tmpl for _m, tmpl, _p in endpoints}
    seen: set[str] = set()
    for _m, tmpl, _p in endpoints:
        m = _CRUD_ENTITY_RE.match(tmpl)
        if not m:
            continue
        base = m.group(1)
        for action in ("list", "detail", "create", "update", "delete", "export", "import", "cancel"):
            cand = f"{base}/{action}"
            if cand not in seen and cand not in seen_existing:
                seen.add(cand)
                inferred.append(("ANY", cand, []))
        ent = base.rsplit("/", 1)[-1]
        for action in ("list", "manage", "export", "delete"):
            cand = f"/admin/{ent}/{action}"
            if cand not in seen and cand not in seen_existing:
                seen.add(cand)
                inferred.append(("ANY", cand, []))
    return inferred
