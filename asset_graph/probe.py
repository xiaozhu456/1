"""IP-pinned HTTP/HTTPS prober, TCP banner grabber, DER TLS parser, 3+1 baseline, and classification."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import random
import re
import socket
import ssl
import string
import time
import zlib
from collections.abc import Callable
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID

from .dedupe import (
    compute_header_signature,
    compute_skeleton_and_title,
    detect_error_shape_deviation,
    extract_static_assets_and_meta,
    strip_dynamic_noise,
)
from .guardrail import AssetScopeGuard, GuardBlockedError, redact_headers
from .models import (
    AssetCategory,
    AuthScheme,
    BaselineMode,
    HttpResponseData,
    LivenessTier,
    ScanDecision,
    ScopeConfig,
    StatusClass,
    TlsCertInfo,
    normalize_domain,
    normalize_ip,
    normalize_service_url,
    safe_urlsplit,
)
from .rules import SignatureRuleEngine

_NON_TEXT_PREFIXES = ("image/", "audio/", "video/", "font/", "application/pdf", "application/zip", "application/octet-stream")
_LOGIN_INPUT_MARKERS = ('type="password"', "type='password'", "type=password")
_LOGIN_LOC_MARKERS = ("/login", "/signin", "/sso", "/cas", "/oauth/authorize", "/auth/")
_COPYRIGHT_RE = re.compile(r"(?:©|&copy;|copyright)\s*(?:\d{4}\s*[-–—]\s*)?(19\d{2}|20\d{2})", re.IGNORECASE)
_LEGACY_STACK_RE = re.compile(
    r"(?:tomcat[/ ]?[5678]\b|php[/ ]?(?:5\.|7\.[0-3]\b)|apache[/ ]?2\.[0-2]\b|\.(?:do|action|jsp|aspx)\b)",
    re.IGNORECASE,
)
_LEGACY_FRONTEND_LIB_RE = re.compile(r"\bjquery[-./ ]1\.\d+\b", re.IGNORECASE)
_STANDARD_SERVER_BANNERS = (
    "nginx", "apache", "openresty", "apisix", "kong", "envoy", "caddy",
    "cloudflare", "cloudfront", "akamai", "akamaighost", "fastly", "hubspot",
    "gws", "sffe", "esf", "vercel", "netlify", "microsoft-iis", "iis",
    "kestrel", "tengine", "litespeed", "awselb", "varnish", "istio-envoy",
    "github.com", "deno", "railway", "fly", "webflow", "squarespace",
    "wix", "shopify", "mock-lab", "tomcat", "jetty", "uvicorn", "gunicorn",
)
_SIBLING_PATH_RE = re.compile(r"(?<=[\s\"'`(,])/(?:api|v\d+|admin|manage|console)/[A-Za-z0-9_.\-/{}]+")
_TECH_SURFACE_HINTS: dict[str, list[str]] = {
    "spring-boot": ["/actuator", "/v3/api-docs", "/druid/index.html"],
    "nginx": ["/nginx_status", "/stub_status"],
    "golang": ["/debug/pprof/", "/metrics"],
    "nacos": ["/nacos/", "/nacos/v1/console/health/readiness"],
    "apollo": ["/signin", "/openapi/v1/apps"],
    "druid": ["/druid/index.html"],
    "grafana": ["/api/health", "/login"],
    "kibana": ["/api/status", "/app/kibana"],
    "apisix": ["/apisix/admin/routes"],
    "kong": ["/status", "/routes"],
}
_PROXY_MARKERS = ("nginx", "openresty", "apisix", "kong", "envoy", "traefik", "haproxy", "cloudflare", "cloudfront", "akamai", "fastly")
_CDN_WAF_MARKERS = ("cloudflare", "cloudfront", "akamai", "fastly", "incapsula", "aliyunwaf", "waf", "qcloud", "cdn")
_STD_VARY = {"accept-encoding", "origin", "accept", "user-agent", "authorization", "cookie", "access-control-request-method", "access-control-request-headers"}
_BANNER_PROTOS = (
    ("ssh", b"SSH-"),
    ("http", b"HTTP/"),
    ("redis", b"+PONG"),
    ("redis", b"-ERR"),
    ("redis", b"-NOAUTH"),
    ("memcached", b"VERSION "),
    ("mysql", b"mysql"),
    ("vnc", b"RFB "),
    ("amqp", b"AMQP"),
    ("mqtt", b"MQTT"),
    ("ftp", b"220 "),
    ("smtp", b"220-"),
    ("rtsp", b"RTSP/"),
    ("jmx", b"JRMI"),
    ("rdp", b"\x03\x00\x00"),
    ("postgres", b"E"),
)
_HTTP_PROBE_PORTS = frozenset({80, 8080, 8081, 8070, 8001, 8443, 8500, 8761, 8848, 9000, 9001, 9090, 9100, 9180, 9200, 15672, 5601, 6060, 3000, 5000})
_ACTIVE_TCP_PROBES: dict[int, bytes] = {
    6379: b"*1\r\n$4\r\nPING\r\n",
    11211: b"version\r\n",
    1099: b"\x4a\x52\x4d\x49\x00\x02\x4b",
}


def _rand_token(length: int = 10) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))


def resolve_host_ips(host: str, *, resolver: Callable[[str], list[str]] | None = None) -> list[str]:
    ip_norm = normalize_ip(host)
    if ip_norm:
        return [ip_norm]
    if resolver is not None:
        return list(dict.fromkeys(ip for ip in (normalize_ip(x) for x in resolver(host)) if ip))
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    for info in infos:
        addr = normalize_ip(str(info[4][0]))
        if addr and addr not in ips:
            ips.append(addr)
    return ips


_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_RESERVED_CLASS_E_NET = ipaddress.ip_network("240.0.0.0/4")
_POISONED_IPS = frozenset({"2001::1"})


def is_fake_ip(ip: str) -> bool:
    """Return True when IP falls in Clash Fake-IP (198.18.0.0/15), Class E reserved (240.0.0.0/4), or known poisoned IPv6."""
    norm = normalize_ip(ip)
    if not norm:
        return False
    if norm in _POISONED_IPS:
        return True
    try:
        addr = ipaddress.ip_address(norm)
        return addr in _FAKE_IP_NET or (addr.version == 4 and addr in _RESERVED_CLASS_E_NET)
    except ValueError:
        return False


def resolve_host_ips_doh(
    host: str,
    doh_url: str = "https://dns.alidns.com/resolve",
    timeout: float = 4.0,
    proxy_url: str | None = None,
) -> list[str]:
    """Resolve IPv4 A records over DNS-over-HTTPS (optionally routed through an HTTP proxy)."""
    import json
    from urllib.parse import urlencode
    from urllib.request import Request, urlopen

    base = normalize_domain(host)
    if not base:
        return []
    sep = "&" if "?" in doh_url else "?"
    url = f"{doh_url}{sep}{urlencode({'name': base, 'type': 'A'})}"
    hdrs = {"Accept": "application/dns-json", "User-Agent": "asset-graph/0.2"}
    try:
        if proxy_url:
            import httpx

            with httpx.Client(proxy=proxy_url, timeout=max(timeout, 6.0)) as client:
                r = client.get(url, headers=hdrs)
                if r.status_code != 200:
                    return []
                data = r.json()
        else:
            req = Request(url, headers=hdrs)
            with urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return []
    if data.get("Status") == 3:  # NXDOMAIN
        return []
    ips: list[str] = []
    for ans in data.get("Answer") or []:
        if int(ans.get("type") or 0) != 1:
            continue
        addr = normalize_ip(str(ans.get("data") or ""))
        if addr and not is_fake_ip(addr) and addr not in ips:
            ips.append(addr)
    return ips


DEFAULT_DOH_URL = "https://dns.alidns.com/resolve"
DEFAULT_PROXY_DOH_URL = "https://1.1.1.1/dns-query"


def make_dns_resolver(
    doh_url: str | None = None,
    *,
    cache_ttl_sec: float = 120.0,
    proxy_url: str | None = None,
) -> Callable[[str], list[str]]:
    """Return a resolver with TTL caching that falls back to DoH on Fake-IP/poisoned DNS, or always uses DoH via proxy_url."""
    import threading
    import time

    px = (proxy_url or "").strip() or None
    raw_doh = (doh_url or "").strip()
    if raw_doh.lower() in ("off", "none", "disabled"):
        eff_doh = ""
    elif px and (not raw_doh or "alidns.com" in raw_doh):
        eff_doh = DEFAULT_PROXY_DOH_URL
    else:
        eff_doh = raw_doh or DEFAULT_DOH_URL
    cache: dict[str, tuple[float, list[str]]] = {}
    lock = threading.Lock()

    def _resolve(host: str) -> list[str]:
        ip_norm = normalize_ip(host)
        if ip_norm:
            return [ip_norm]
        key = host.strip().lower().rstrip(".")
        now = time.monotonic()
        with lock:
            hit = cache.get(key)
            if hit and now < hit[0]:
                return list(hit[1])
        if px and eff_doh:
            res = resolve_host_ips_doh(host, doh_url=eff_doh, timeout=6.0, proxy_url=px)
        else:
            sys_ips = resolve_host_ips(host)
            if sys_ips and any(is_fake_ip(ip) for ip in sys_ips):
                res = resolve_host_ips_doh(host, doh_url=eff_doh) if eff_doh else []
            elif not sys_ips and eff_doh:
                # System DNS failed (e.g. Errno -3 temp failure); fall back to DoH.
                res = resolve_host_ips_doh(host, doh_url=eff_doh, timeout=5.0)
            else:
                res = sys_ips
        ttl = cache_ttl_sec if res else min(cache_ttl_sec, 15.0)
        with lock:
            if len(cache) > 2048:
                cache.clear()
            cache[key] = (now + ttl, list(res))
        return res

    return _resolve


def detect_wildcard_dns(
    apex_domain: str,
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[bool, list[str]]:
    base = normalize_domain(apex_domain)
    if not base or normalize_ip(base):
        return False, []
    hits = 0
    seen_sets: list[set[str]] = []
    for _ in range(3):
        probe_host = f"__ag_wc_{_rand_token(10)}.{base}"
        ips = set(resolve_host_ips(probe_host, resolver=resolver))
        if any(is_fake_ip(ip) for ip in ips):
            return False, []
        if ips:
            hits += 1
            seen_sets.append(ips)
    if hits >= 2:
        overlap = set.intersection(*seen_sets) if seen_sets else set()
        if overlap:
            return True, sorted(overlap)
        return True, sorted(set.union(*seen_sets))
    return False, []


def parse_der_certificate(der_bytes: bytes) -> TlsCertInfo | None:
    """Parse X.509 DER bytes in-process via `cryptography` including `subject_o`/`subject_ou`/`email`."""
    if not der_bytes:
        return None
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
    except Exception:
        return None

    def _attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
        attrs = name.get_attributes_for_oid(oid)
        return str(attrs[0].value) if attrs else ""

    san_list: list[str] = []
    email = _attr(cert.subject, NameOID.EMAIL_ADDRESS)
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for dns in san_ext.value.get_values_for_type(x509.DNSName):
            dom = normalize_domain(dns)
            if dom and dom not in san_list:
                san_list.append(dom)
        if not email:
            emails = san_ext.value.get_values_for_type(x509.RFC822Name)
            if emails:
                email = str(emails[0])
    except x509.ExtensionNotFound:
        pass

    sha = hashlib.sha256(der_bytes).hexdigest()
    nb = cert.not_valid_before_utc.isoformat().replace("+00:00", "Z")
    na = cert.not_valid_after_utc.isoformat().replace("+00:00", "Z")
    return TlsCertInfo(
        sha256=sha,
        subject_cn=_attr(cert.subject, NameOID.COMMON_NAME),
        issuer_cn=_attr(cert.issuer, NameOID.COMMON_NAME),
        san_list=tuple(san_list),
        not_before=nb,
        not_after=na,
        serial=format(cert.serial_number, "x"),
        self_signed=(cert.subject == cert.issuer),
        subject_o=_attr(cert.subject, NameOID.ORGANIZATION_NAME),
        subject_ou=_attr(cert.subject, NameOID.ORGANIZATIONAL_UNIT_NAME),
        email=email,
    )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, sni_host: str, timeout: float, verify_tls: bool) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host
        self._verify_tls = verify_tls
        self.peer_der: bytes | None = None

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        ctx = ssl.create_default_context()
        if not self._verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        wrapped = ctx.wrap_socket(raw_sock, server_hostname=self._sni_host)
        try:
            self.peer_der = wrapped.getpeercert(binary_form=True)
        except Exception:
            self.peer_der = None
        self.sock = wrapped


def _read_bounded_body(
    resp: http.client.HTTPResponse,
    *,
    content_type: str,
    content_encoding: str,
    max_bytes: int,
    skip_binary: bool,
) -> tuple[bytes, bool]:
    ct_low = (content_type or "").lower()
    if skip_binary and any(ct_low.startswith(p) for p in _NON_TEXT_PREFIXES):
        return b"", False

    enc = (content_encoding or "").lower().strip()
    decomp: zlib._Decompress | None = None
    if enc == "gzip":
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif enc == "deflate":
        decomp = zlib.decompressobj()

    chunks: list[bytes] = []
    total = 0
    truncated = False
    raw_read = 0
    raw_cap = max_bytes * 2

    while total < max_bytes and raw_read < raw_cap:
        part = resp.read(16384)
        if not part:
            break
        raw_read += len(part)
        if decomp is not None:
            remaining = max_bytes - total
            try:
                out = decomp.decompress(part, remaining + 1)
            except zlib.error:
                out = b""
                truncated = True
                break
            if len(out) > remaining:
                chunks.append(out[:remaining])
                total += remaining
                truncated = True
                break
            chunks.append(out)
            total += len(out)
            if decomp.unconsumed_tail:
                truncated = True
                break
        else:
            remaining = max_bytes - total
            if len(part) > remaining:
                chunks.append(part[:remaining])
                total += remaining
                truncated = True
                break
            chunks.append(part)
            total += len(part)
    if decomp is not None and not truncated and total < max_bytes:
        tail = decomp.flush(max_bytes - total)
        if tail:
            chunks.append(tail)
    return b"".join(chunks), truncated


def check_tcp_open(ip: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def read_tcp_banner(ip: str, port: int, timeout: float = 1.5, max_bytes: int = 256) -> dict[str, Any]:
    """Read-only lightweight TCP banner grab with single harmless active probe fallback (P1-5)."""
    banner = b""
    tls_only = False
    alpn = ""
    cert_san: list[str] = []
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(min(0.6, timeout))
            try:
                banner = sock.recv(max_bytes)
            except (TimeoutError, OSError):
                banner = b""
            if not banner:
                probe_payload = _ACTIVE_TCP_PROBES.get(port)
                if probe_payload is None and port in _HTTP_PROBE_PORTS:
                    probe_payload = b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"
                if probe_payload is not None:
                    try:
                        sock.sendall(probe_payload)
                        sock.settimeout(min(0.8, timeout))
                        banner = sock.recv(max_bytes)
                    except (TimeoutError, OSError):
                        banner = b""
    except OSError:
        return {"open": False, "proto": "unknown", "banner": "", "http_substate": "unreachable"}

    if not banner:
        try:
            with socket.create_connection((ip, port), timeout=timeout) as raw:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    ctx.set_alpn_protocols(["h2", "http/1.1"])
                except NotImplementedError:
                    pass
                with ctx.wrap_socket(raw, server_hostname=ip) as ws:
                    tls_only = True
                    alpn = str(ws.selected_alpn_protocol() or "")
                    der = ws.getpeercert(binary_form=True)
                    if der:
                        cert = parse_der_certificate(der)
                        if cert:
                            cert_san = list(cert.san_list)
        except Exception:
            tls_only = False

    proto = "tls_only" if tls_only else "non_http"
    if port == 1099 and banner.startswith(b"\x4e"):
        proto = "jmx"
    else:
        low = banner.lower()
        for name, marker in _BANNER_PROTOS:
            if name == "postgres":
                # Require valid Postgres error frame marker ('E' + non-printable length byte)
                if len(banner) >= 5 and banner[:1] == b"E" and banner[1:3] == b"\x00\x00":
                    proto = name
                    break
                continue
            if banner.startswith(marker) or (name == "mysql" and marker in low):
                proto = name
                break
    banner_text = banner.decode("utf-8", errors="replace").replace("\x00", " ").strip()[:256]
    return {
        "open": True,
        "proto": proto,
        "banner": banner_text,
        "alpn": alpn,
        "cert_san": cert_san[:20],
        "http_substate": "tls_only" if tls_only else ("http_nonstd" if proto == "http" else "non_http"),
    }


class _ProxiedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, proxy_host: str, proxy_port: int, sni_host: str, target_port: int, timeout: float, verify_tls: bool) -> None:
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        super().__init__(proxy_host, proxy_port, timeout=timeout, context=ctx)
        self._sni_host = sni_host
        self._target_port = target_port
        self.peer_der: bytes | None = None

    def connect(self) -> None:
        self.set_tunnel(self._sni_host, self._target_port)
        super().connect()
        if self.sock is not None:
            self.peer_der = self.sock.getpeercert(binary_form=True)


def fetch_http_pinned(
    url: str,
    *,
    guard: AssetScopeGuard,
    method: str = "GET",
    max_bytes: int | None = None,
    skip_binary: bool = True,
    host_override: str | None = None,
    extra_headers: dict[str, str] | None = None,
    resolver: Callable[[str], list[str]] | None = None,
    timeout: float | None = None,
) -> HttpResponseData:
    cfg: ScopeConfig = guard.config
    service_key, host, port, pq = normalize_service_url(url)
    parts = safe_urlsplit(url if "://" in url else f"https://{url}")
    if not service_key or parts is None:
        return HttpResponseData(url=url, method=method, pinned_ip="", status=None, error_kind="invalid_url")
    scheme = (parts.scheme or "https").lower()

    raw_proxy = str((cfg.policy_json or {}).get("proxy_url") or "").strip()
    proxy_parts = safe_urlsplit(raw_proxy) if raw_proxy else None
    use_proxy = bool(proxy_parts and proxy_parts.scheme in ("http", "https") and proxy_parts.hostname and proxy_parts.port)
    eff_resolver = resolver
    if use_proxy and eff_resolver is None:
        eff_resolver = make_dns_resolver(proxy_url=raw_proxy)

    ips = resolve_host_ips(host, resolver=eff_resolver)
    if not ips and not use_proxy:
        return HttpResponseData(url=url, method=method, pinned_ip="", status=None, error_kind="dns_failed")

    allowed_ip = ""
    for candidate in ips:
        if not guard.is_ip_connect_allowed(candidate):
            return HttpResponseData(
                url=url,
                method=method,
                pinned_ip=candidate,
                status=None,
                error_kind="blocked_scope",
                error_message=f"resolved IP blocked by SSRF policy: {candidate}",
            )
        if not allowed_ip:
            allowed_ip = candidate

    try:
        guard.check_and_acquire(method, url, service_key=service_key, resolved_ip=(allowed_ip or None))
    except GuardBlockedError as exc:
        return HttpResponseData(
            url=url,
            method=method,
            pinned_ip=allowed_ip,
            status=None,
            error_kind=exc.error_kind,
            error_message=str(exc),
        )

    eff_host_hdr = host_override or host
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    host_header = eff_host_hdr if default_port else f"{eff_host_hdr}:{port}"
    byte_cap = max_bytes if max_bytes is not None else cfg.max_html_bytes

    eff_timeout = float(timeout) if (timeout is not None and timeout > 0) else cfg.request_timeout_sec
    t0 = time.monotonic()
    conn: http.client.HTTPConnection | None = None
    tls_cert: TlsCertInfo | None = None
    req_target = pq
    try:
        if use_proxy and proxy_parts is not None:
            px_host = str(proxy_parts.hostname)
            px_port = int(proxy_parts.port)
            if scheme == "https":
                conn = _ProxiedHTTPSConnection(
                    px_host, px_port, eff_host_hdr, port, timeout=eff_timeout, verify_tls=cfg.verify_tls
                )
            else:
                conn = http.client.HTTPConnection(px_host, px_port, timeout=eff_timeout)
                req_target = f"{service_key}{pq}"
        elif scheme == "https":
            conn = _PinnedHTTPSConnection(
                allowed_ip, port, eff_host_hdr, timeout=eff_timeout, verify_tls=cfg.verify_tls
            )
        else:
            conn = _PinnedHTTPConnection(allowed_ip, port, timeout=eff_timeout)

        req_headers: dict[str, str] = {
            "Host": host_header,
            "User-Agent": cfg.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if extra_headers:
            existing_lower = {k.lower(): k for k in req_headers}
            for raw_k, raw_v in extra_headers.items():
                k = str(raw_k or "").strip()
                v = str(raw_v or "").strip()
                if not k or "\r" in k or "\n" in k or "\r" in v or "\n" in v:
                    continue
                kl = k.lower()
                if kl in ("host", "connection", "content-length", "transfer-encoding"):
                    continue
                if kl in existing_lower:
                    req_headers[existing_lower[kl]] = v
                else:
                    req_headers[k] = v

        conn.request(
            method.upper(),
            req_target,
            headers=req_headers,
        )
        resp = conn.getresponse()
        if isinstance(conn, (_PinnedHTTPSConnection, _ProxiedHTTPSConnection)) and conn.peer_der:
            tls_cert = parse_der_certificate(conn.peer_der)

        raw_headers = resp.getheaders()
        header_order = [k for k, _ in raw_headers]
        headers: dict[str, str] = {}
        for k, v in raw_headers:
            if k in headers:
                headers[k] = f"{headers[k]}, {v}"
            else:
                headers[k] = v
        lower_h = {k.lower(): v for k, v in headers.items()}
        ct = lower_h.get("content-type", "")
        ce = lower_h.get("content-encoding", "")
        loc = lower_h.get("location", "")
        if loc:
            loc = urljoin(f"{service_key}{pq}", loc)

        body = b""
        truncated = False
        if method.upper() != "HEAD":
            body, truncated = _read_bounded_body(
                resp, content_type=ct, content_encoding=ce, max_bytes=byte_cap, skip_binary=skip_binary
            )

        latency = int((time.monotonic() - t0) * 1000)
        guard.record_outcome(service_key, failed_or_429=(resp.status == 429))
        return HttpResponseData(
            url=f"{service_key}{pq}",
            method=method.upper(),
            pinned_ip=allowed_ip,
            status=resp.status,
            headers=headers,
            header_order=header_order,
            body=body,
            content_type=ct,
            latency_ms=latency,
            error_kind="ok",
            redirect_location=loc,
            truncated=truncated,
            tls_cert=tls_cert,
        )
    except TimeoutError:
        guard.record_outcome(service_key, failed_or_429=True)
        return HttpResponseData(url=url, method=method, pinned_ip=allowed_ip, status=None, latency_ms=int((time.monotonic() - t0) * 1000), error_kind="timeout")
    except ConnectionRefusedError:
        guard.record_outcome(service_key, failed_or_429=True)
        return HttpResponseData(url=url, method=method, pinned_ip=allowed_ip, status=None, latency_ms=int((time.monotonic() - t0) * 1000), error_kind="conn_refused")
    except (ConnectionResetError, http.client.BadStatusLine, http.client.RemoteDisconnected):
        guard.record_outcome(service_key, failed_or_429=True)
        return HttpResponseData(url=url, method=method, pinned_ip=allowed_ip, status=None, latency_ms=int((time.monotonic() - t0) * 1000), error_kind="reset")
    except ssl.SSLError as exc:
        guard.record_outcome(service_key, failed_or_429=True)
        return HttpResponseData(url=url, method=method, pinned_ip=allowed_ip, status=None, latency_ms=int((time.monotonic() - t0) * 1000), error_kind="tls_error", error_message=str(exc))
    except OSError as exc:
        guard.record_outcome(service_key, failed_or_429=True)
        return HttpResponseData(url=url, method=method, pinned_ip=allowed_ip, status=None, latency_ms=int((time.monotonic() - t0) * 1000), error_kind="reset", error_message=str(exc))
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def decode_body(data: bytes, content_type: str = "") -> str:
    if not data:
        return ""
    ct = (content_type or "").lower()
    if "charset=" in ct:
        cs = ct.split("charset=", 1)[1].split(";", 1)[0].strip().strip("\"'")
        try:
            return data.decode(cs, errors="replace")
        except LookupError:
            pass
    return data.decode("utf-8", errors="replace")


def run_baseline_probes(
    service_url: str,
    *,
    guard: AssetScopeGuard,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[BaselineMode, list[HttpResponseData], str, HttpResponseData | None]:
    """Send 3 random nonexistent paths + 1 random Host probe; detect hard_lock_all / uniform_403 / soft_404 / clean_404."""
    svc_key, _, _, _ = normalize_service_url(service_url)
    paths = [
        f"/__ag_probe_{_rand_token(10)}",
        f"/__ag_probe_{_rand_token(10)}.html",
        f"/api/__ag_probe_{_rand_token(10)}",
    ][: max(1, guard.config.baseline_probe_count)]

    responses: list[HttpResponseData] = []
    signatures: list[tuple[int | None, str, str]] = []
    for p in paths:
        r = fetch_http_pinned(f"{svc_key}{p}", guard=guard, resolver=resolver)
        responses.append(r)
        if r.error_kind != "ok" or r.status is None:
            signatures.append((None, r.error_kind, ""))
            continue
        text = decode_body(r.body, r.content_type)
        cleaned = strip_dynamic_noise(text)
        skel, _ = compute_skeleton_and_title(cleaned, r.content_type)
        norm_hash = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]
        signatures.append((r.status, skel, norm_hash))

    # +1 random Host header probe to detect total WAF/gateway lock vs route-level 403.
    rand_host = f"__ag_host_{_rand_token(10)}.invalid"
    host_probe = fetch_http_pinned(f"{svc_key}/", guard=guard, host_override=rand_host, resolver=resolver)
    host_sig: tuple[int | None, str, str] = (None, host_probe.error_kind, "")
    if host_probe.error_kind == "ok" and host_probe.status is not None:
        htext = strip_dynamic_noise(decode_body(host_probe.body, host_probe.content_type))
        hskel, _ = compute_skeleton_and_title(htext, host_probe.content_type)
        hhash = hashlib.sha256(htext.encode("utf-8")).hexdigest()[:16]
        host_sig = (host_probe.status, hskel, hhash)

    valid = [(st, sk, nh) for st, sk, nh in signatures if st is not None]
    if not valid or len(valid) < max(1, (len(signatures) + 1) // 2):
        return BaselineMode.PROBE_ERROR, responses, "", host_probe

    unique_statuses = {st for st, _, _ in valid}
    unique_skels = {sk for _, sk, _ in valid}
    if len(unique_statuses) == 1 and len(unique_skels) == 1:
        st = next(iter(unique_statuses))
        sk = next(iter(unique_skels))
        if st == 404:
            return BaselineMode.CLEAN_404, responses, sk, host_probe
        if st == 403:
            if host_sig[0] == 403 and host_sig[1] == sk:
                return BaselineMode.HARD_LOCK_ALL, responses, sk, host_probe
            return BaselineMode.UNIFORM_403, responses, sk, host_probe
        if st == 200:
            return BaselineMode.SOFT_404, responses, sk, host_probe
    return BaselineMode.DYNAMIC_404, responses, "", host_probe


_HTTP_BANNER_RE = re.compile(r"(?i)^HTTP/\d\.\d\s+(\d{3})\b([^\r\n]*)")
_HTTP_SERVER_HDR_RE = re.compile(r"(?im)^server:\s*([^\r\n]+)")


def parse_http_banner(banner: str) -> dict[str, Any] | None:
    """Parse raw HTTP response banner text to prevent HTTP/TLS services from being mislabeled as tcp_only."""
    text = (banner or "").strip()
    if not text:
        return None
    m = _HTTP_BANNER_RE.match(text)
    if not m:
        return None
    code = int(m.group(1))
    reason = m.group(2).strip()
    low = text.lower()
    requires_tls = (
        "requires tls" in low
        or "sent to https port" in low
        or "plain http request was sent to https" in low
    )
    sm = _HTTP_SERVER_HDR_RE.search(text)
    server = sm.group(1).strip()[:80] if sm else ""
    return {
        "is_http": True,
        "status": code,
        "reason": reason,
        "requires_tls": requires_tls,
        "server": server,
    }


def _extract_sso_subsystems(redirect_loc: str) -> list[dict[str, str]]:
    if not redirect_loc:
        return []
    parts = safe_urlsplit(redirect_loc)
    if parts is None:
        return []
    q = dict(parse_qsl(parts.query, keep_blank_values=False))
    found: list[dict[str, str]] = []
    for k in ("redirect_uri", "service", "callback", "return_url", "next"):
        val = q.get(k)
        if val and val.startswith(("http://", "https://", "/")):
            found.append({"param": k, "target": val[:200], "client_id": q.get("client_id", "")[:80]})
    return found


def _compute_legacy_signals(
    root_text: str,
    headers_lower: dict[str, str],
    tls_cert: TlsCertInfo | None,
) -> tuple[int, list[str]]:
    score = 0
    hints: list[str] = []
    now_year = datetime.now(timezone.utc).year

    years = [int(y) for y in _COPYRIGHT_RE.findall(root_text[:65536])]
    if years and max(years) <= now_year - 4:
        score += 20
        hints.append(f"old_copyright({max(years)})")

    lm = headers_lower.get("last-modified", "")
    if lm:
        try:
            dt = parsedate_to_datetime(lm)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - dt).days > 730:
                score += 20
                hints.append(f"stale_last_modified({dt.date().isoformat()})")
        except Exception:
            pass

    server = headers_lower.get("server", "")
    xpb = headers_lower.get("x-powered-by", "")
    stack_sample = f"{server} {xpb} {root_text[:32768]}"
    m = _LEGACY_STACK_RE.search(stack_sample)
    if m:
        score += 25
        hints.append(f"legacy_stack({m.group(0)[:32]})")
    fm = _LEGACY_FRONTEND_LIB_RE.search(root_text[:32768])
    if fm:
        score += 5
        hints.append(f"old_frontend_lib({fm.group(0)[:32]})")

    if tls_cert is not None:
        try:
            na = datetime.fromisoformat(tls_cert.not_after.replace("Z", "+00:00"))
            if na < datetime.now(timezone.utc):
                score += 20
                hints.append(f"expired_cert({tls_cert.not_after[:10]})")
        except Exception:
            pass

    return score, hints


def _detect_proxy_profile(
    headers_lower: dict[str, str],
    status_class: StatusClass,
    http_status: int | None,
    tech: list[str],
    port: int,
) -> dict[str, Any]:
    server = headers_lower.get("server", "").lower()
    via = headers_lower.get("via", "").lower()
    joined = " ".join([server, via, " ".join(k for k in headers_lower if k.startswith(("x-envoy", "x-kong", "x-apisix", "cf-", "x-amz-cf")))])

    proxy_type = ""
    for mk in _PROXY_MARKERS:
        if mk in joined or mk in tech:
            proxy_type = mk
            break

    cdn_waf_vendor = ""
    for mk in _CDN_WAF_MARKERS:
        if mk in joined:
            cdn_waf_vendor = mk
            break

    vary_raw = headers_lower.get("vary", "")
    vary_headers = [v.strip() for v in vary_raw.split(",") if v.strip() and v.strip().lower() not in _STD_VARY]

    upstream_state = "down_or_unreachable" if http_status in (502, 503, 504) else ("healthy" if http_status and http_status < 500 else "error")
    admin_candidates: list[str] = []
    if proxy_type == "apisix":
        admin_candidates.append("port:9180(/apisix/admin)")
    elif proxy_type == "kong":
        admin_candidates.append("port:8001(/routes)")

    return {
        "proxy_type": proxy_type,
        "is_behind_cdn_waf": bool(cdn_waf_vendor) or status_class == StatusClass.CDN_WAF_404,
        "cdn_waf_vendor": cdn_waf_vendor,
        "vary_headers": vary_headers,
        "route_prefixes": [],
        "upstream_state": upstream_state,
        "gateway_admin_candidates": admin_candidates,
        "origin_candidates": [],
    }


def classify_service(
    root_resp: HttpResponseData,
    baseline_mode: BaselineMode,
    baseline_resps: list[HttpResponseData],
    rules: SignatureRuleEngine,
    *,
    tcp_open: bool,
    tcp_banner_info: dict[str, Any] | None = None,
    port: int = 80,
) -> dict[str, Any]:
    """Compute liveness_tier, http_substate, block_layer, status_class, scan_decision, asset_category, auth_scheme, proxy_profile, legacy, and customization."""
    if root_resp.error_kind != "ok" or root_resp.status is None:
        if root_resp.error_kind in ("reset", "timeout", "tls_error") and is_fake_ip(root_resp.pinned_ip):
            return {
                "liveness_tier": LivenessTier.UNREACHABLE,
                "http_substate": "fake_ip_proxy_error",
                "error_reason": f"fake_ip_{root_resp.error_kind}",
                "tcp_banner": "",
                "tcp_proto": "",
                "block_layer": "none",
                "status_class": StatusClass.UNKNOWN,
                "scan_decision": ScanDecision.OBSERVE_ONLY,
                "asset_category": AssetCategory.UNKNOWN,
                "auth_scheme": AuthScheme.UNKNOWN,
                "tech": [],
                "skeleton_hash": "",
                "error_page_hash": "",
                "title": "",
                "meta_generator": "",
                "static_assets": [],
                "header_sig": "",
                "custom_headers": [],
                "allow_methods": [],
                "sibling_paths": [],
                "error_shape_sig": "",
                "error_shape_deviation": False,
                "customization_evidence": [],
                "tech_surface_hints": [],
                "proxy_profile": {"is_behind_cdn_waf": False, "proxy_type": "fake_ip_tun", "origin_hint": False},
                "legacy_score": 0,
                "legacy_hints": [],
                "sso_subsystems": [],
                "rule_id": "dns_fake_ip_detected",
                "dns_fake_ip": True,
            }
        if tcp_open and root_resp.error_kind in ("reset", "timeout", "tls_error"):
            binfo = tcp_banner_info or {}
            banner_raw = str(binfo.get("banner") or "")
            http_b = parse_http_banner(banner_raw) if (str(binfo.get("proto") or "") == "http" or banner_raw.upper().startswith("HTTP/")) else None
            if http_b is not None:
                code = int(http_b["status"])
                srv = str(http_b.get("server") or "")
                tech_list = [srv] if srv else ["http"]
                if http_b["requires_tls"]:
                    return {
                        "liveness_tier": LivenessTier.HTTP_ERR_OR_BLANK,
                        "http_substate": "tls_port_plain_http",
                        "error_reason": "tls_port_plain_http",
                        "http_status": code,
                        "tcp_banner": banner_raw,
                        "tcp_proto": "http",
                        "block_layer": "none",
                        "status_class": StatusClass.NON_HTTP,
                        "scan_decision": ScanDecision.OBSERVE_ONLY,
                        "asset_category": AssetCategory.UNKNOWN,
                        "auth_scheme": AuthScheme.UNKNOWN,
                        "tech": tech_list,
                        "skeleton_hash": "",
                        "error_page_hash": "",
                        "title": "",
                        "meta_generator": "",
                        "static_assets": [],
                        "header_sig": "",
                        "custom_headers": [],
                        "allow_methods": [],
                        "sibling_paths": [],
                        "error_shape_sig": "",
                        "error_shape_deviation": False,
                        "customization_evidence": [],
                        "tech_surface_hints": [],
                        "proxy_profile": {},
                        "legacy_score": 0,
                        "legacy_hints": [],
                        "sso_subsystems": [],
                        "rule_id": "banner_tls_port_plain_http",
                    }
                if 200 <= code < 300:
                    tier, scls, sub, dec = LivenessTier.BIZ_ALIVE, StatusClass.OK_BIZ, "http_banner_ok", ScanDecision.OBSERVE_ONLY
                elif code in (301, 302, 303, 307, 308):
                    tier, scls, sub, dec = LivenessTier.BIZ_ALIVE, StatusClass.REDIRECT, "http_banner_redirect", ScanDecision.OBSERVE_ONLY
                elif code == 403:
                    tier, scls, sub, dec = LivenessTier.AUTH_GATED, StatusClass.APP_AUTH_403, "http_banner_auth", ScanDecision.FLAG_AUTH_SURFACE
                elif code == 401:
                    tier, scls, sub, dec = LivenessTier.AUTH_GATED, StatusClass.HTTP_4XX, "http_banner_auth", ScanDecision.FLAG_AUTH_SURFACE
                elif code >= 500:
                    tier, scls, sub, dec = LivenessTier.HTTP_ERR_OR_BLANK, StatusClass.SERVER_ERROR, "http_banner_5xx", ScanDecision.OBSERVE_ONLY
                else:
                    tier, scls, sub, dec = LivenessTier.HTTP_ERR_OR_BLANK, StatusClass.HTTP_4XX, "http_banner_4xx", ScanDecision.OBSERVE_ONLY
                return {
                    "liveness_tier": tier,
                    "http_substate": sub,
                    "error_reason": "",
                    "http_status": code,
                    "tcp_banner": banner_raw,
                    "tcp_proto": "http",
                    "block_layer": "none",
                    "status_class": scls,
                    "scan_decision": dec,
                    "asset_category": AssetCategory.UNKNOWN,
                    "auth_scheme": AuthScheme.UNKNOWN,
                    "tech": tech_list,
                    "skeleton_hash": "",
                    "error_page_hash": "",
                    "title": "",
                    "meta_generator": "",
                    "static_assets": [],
                    "header_sig": "",
                    "custom_headers": [],
                    "allow_methods": [],
                    "sibling_paths": [],
                    "error_shape_sig": "",
                    "error_shape_deviation": False,
                    "customization_evidence": [],
                    "tech_surface_hints": [],
                    "proxy_profile": {},
                    "legacy_score": 0,
                    "legacy_hints": [],
                    "sso_subsystems": [],
                    "rule_id": f"http_banner_{code}",
                }
            has_non_http_banner = bool(binfo.get("banner")) or str(binfo.get("proto") or "") not in ("", "non_http", "tls_only")
            if port in (80, 443) and not has_non_http_banner:
                sub_map = {
                    "reset": "tcp_open_http_reset",
                    "tls_error": "tls_handshake_failed",
                    "timeout": "tcp_open_http_timeout",
                }
                reason_map = {
                    "reset": "network_reset",
                    "tls_error": "tls_handshake_failed",
                    "timeout": "request_timeout",
                }
                return {
                    "liveness_tier": LivenessTier.HTTP_ERR_OR_BLANK,
                    "http_substate": sub_map.get(root_resp.error_kind, "other_http_err"),
                    "error_reason": reason_map.get(root_resp.error_kind, root_resp.error_kind),
                    "tcp_banner": "",
                    "tcp_proto": str(binfo.get("proto") or ""),
                    "block_layer": "none",
                    "status_class": StatusClass.NON_HTTP,
                    "scan_decision": ScanDecision.OBSERVE_ONLY,
                    "asset_category": AssetCategory.UNKNOWN,
                    "auth_scheme": AuthScheme.UNKNOWN,
                    "tech": [],
                    "skeleton_hash": "",
                    "error_page_hash": "",
                    "title": "",
                    "meta_generator": "",
                    "static_assets": [],
                    "header_sig": "",
                    "custom_headers": [],
                    "allow_methods": [],
                    "sibling_paths": [],
                    "error_shape_sig": "",
                    "error_shape_deviation": False,
                    "customization_evidence": [],
                    "tech_surface_hints": [],
                    "proxy_profile": {},
                    "legacy_score": 0,
                    "legacy_hints": [],
                    "sso_subsystems": [],
                    "rule_id": "",
                }
            reason_map = {
                "reset": "network_reset",
                "tls_error": "tls_handshake_failed",
                "timeout": "request_timeout",
            }
            err_reason = "non_http_banner" if binfo.get("banner") else reason_map.get(root_resp.error_kind, root_resp.error_kind)
            return {
                "liveness_tier": LivenessTier.TCP_ONLY,
                "http_substate": str(binfo.get("http_substate") or "non_http"),
                "error_reason": err_reason,
                "tcp_banner": str(binfo.get("banner") or ""),
                "tcp_proto": str(binfo.get("proto") or "non_http"),
                "block_layer": "none",
                "status_class": StatusClass.NON_HTTP,
                "scan_decision": ScanDecision.FLAG_MIDDLEWARE,
                "asset_category": AssetCategory.UNKNOWN_EDGE,
                "auth_scheme": AuthScheme.UNKNOWN,
                "tech": [str(binfo["proto"])] if binfo.get("proto") not in (None, "", "non_http", "tls_only") else [],
                "skeleton_hash": "",
                "error_page_hash": "",
                "title": "",
                "meta_generator": "",
                "static_assets": [],
                "header_sig": "",
                "custom_headers": [],
                "allow_methods": [],
                "sibling_paths": [],
                "error_shape_sig": "",
                "error_shape_deviation": False,
                "customization_evidence": [],
                "tech_surface_hints": [],
                "proxy_profile": {},
                "legacy_score": 0,
                "legacy_hints": [],
                "sso_subsystems": [],
                "rule_id": "",
            }
        return {
            "liveness_tier": LivenessTier.UNREACHABLE,
            "http_substate": "unreachable",
            "error_reason": str(root_resp.error_kind or "unreachable"),
            "tcp_banner": "",
            "tcp_proto": "",
            "block_layer": "none",
            "status_class": StatusClass.UNKNOWN,
            "scan_decision": ScanDecision.OBSERVE_ONLY,
            "asset_category": AssetCategory.UNKNOWN,
            "auth_scheme": AuthScheme.UNKNOWN,
            "tech": [],
            "skeleton_hash": "",
            "error_page_hash": "",
            "title": "",
            "meta_generator": "",
            "static_assets": [],
            "header_sig": "",
            "custom_headers": [],
            "allow_methods": [],
            "sibling_paths": [],
            "error_shape_sig": "",
            "error_shape_deviation": False,
            "customization_evidence": [],
            "tech_surface_hints": [],
            "proxy_profile": {},
            "legacy_score": 0,
            "legacy_hints": [],
            "sso_subsystems": [],
            "rule_id": "",
        }

    root_text = decode_body(root_resp.body, root_resp.content_type)
    skel, title = compute_skeleton_and_title(root_text, root_resp.content_type)
    static_assets, meta_generator = extract_static_assets_and_meta(root_text)
    header_sig, custom_headers = compute_header_signature(root_resp.headers, root_resp.header_order)
    low_h = {k.lower(): v for k, v in root_resp.headers.items()}

    # Compute error_page_hash from first valid 404/500 baseline response (or root if >=400).
    err_page_hash = ""
    sample_for_err = (root_resp.status, root_text, root_resp.headers)
    matched = rules.classify(root_resp.status, root_resp.headers, root_text)
    for br in baseline_resps:
        if br.error_kind == "ok" and br.status in (403, 404, 500):
            btext = decode_body(br.body, br.content_type)
            if not err_page_hash and br.status in (404, 500):
                err_page_hash, _ = compute_skeleton_and_title(strip_dynamic_noise(btext), br.content_type)
            if matched is None:
                bm = rules.classify(br.status, br.headers, btext)
                if bm is not None:
                    matched = bm
                    sample_for_err = (br.status, btext, br.headers)
    if not err_page_hash and root_resp.status in (404, 500):
        err_page_hash, _ = compute_skeleton_and_title(strip_dynamic_noise(root_text), root_resp.content_type)

    err_sig, err_dev, err_keys = detect_error_shape_deviation(
        sample_for_err[0], sample_for_err[1], sample_for_err[2], rules.standard_error_shapes
    )
    tech = [matched.tech_tag] if matched and matched.tech_tag else []
    asset_category = matched.asset_category if matched else AssetCategory.UNKNOWN

    # Collect Allow header & sibling path echoes from 404/405 responses.
    allow_methods: list[str] = []
    sibling_paths: set[str] = set()
    for resp_item, txt in [(root_resp, root_text)] + [
        (br, decode_body(br.body, br.content_type)) for br in baseline_resps if br.error_kind == "ok"
    ]:
        bh = {k.lower(): v for k, v in resp_item.headers.items()}
        if "allow" in bh:
            for m in bh["allow"].split(","):
                mm = m.strip().upper()
                if mm and mm not in allow_methods:
                    allow_methods.append(mm)
        if resp_item.status in (404, 405) and txt:
            for sp in _SIBLING_PATH_RE.findall(txt[:16384]):
                if "__ag_probe_" not in sp:
                    sibling_paths.add(sp)

    # Classification & block_layer decision matrix (v2.0-lean section 3.2).
    # Prefer explicit matched rules (waf_block_403 / proxy_rule_403 / app_auth_403) over generic hard_lock_all fallback.
    block_layer = "none"
    if matched is not None:
        status_class = matched.status_class
        scan_decision = matched.scan_decision
        rule_id = matched.rule_id
        if status_class in (StatusClass.HARD_BLOCK_403, StatusClass.CDN_WAF_404):
            block_layer = "waf_cdn"
        elif status_class in (StatusClass.PROXY_RULE_403, StatusClass.GATEWAY_404):
            block_layer = "reverse_proxy"
        elif status_class == StatusClass.APP_AUTH_403:
            block_layer = "app_auth"
    elif baseline_mode == BaselineMode.HARD_LOCK_ALL:
        status_class = StatusClass.HARD_BLOCK_403
        scan_decision = ScanDecision.SKIP_PATH_ENUM
        block_layer = "waf_cdn"
        rule_id = "baseline_hard_lock_all"
    elif root_resp.status == 403 and (
        low_h.get("cf-mitigated", "").lower() == "challenge"
        or ("just a moment..." in title.lower() and ("cloudflare" in low_h.get("server", "").lower() or "cf-ray" in low_h))
    ):
        status_class = StatusClass.HARD_BLOCK_403
        scan_decision = ScanDecision.SKIP_PATH_ENUM
        block_layer = "waf_cdn"
        rule_id = "cloudflare_challenge_403"
    elif baseline_mode == BaselineMode.UNIFORM_403 and root_resp.status == 403:
        status_class = StatusClass.HARD_BLOCK_403
        scan_decision = ScanDecision.SKIP_PATH_ENUM
        block_layer = "waf_cdn"
        rule_id = "baseline_uniform_403"
    elif baseline_mode == BaselineMode.SOFT_404 and root_resp.status == 200 and not title:
        status_class = StatusClass.SOFT_404
        scan_decision = ScanDecision.OBSERVE_ONLY
        rule_id = "baseline_soft_404"
    elif 300 <= root_resp.status < 400:
        status_class = StatusClass.REDIRECT
        scan_decision = ScanDecision.OBSERVE_ONLY
        rule_id = ""
    elif root_resp.status == 403:
        status_class = StatusClass.APP_AUTH_403
        scan_decision = ScanDecision.FLAG_AUTH_SURFACE
        block_layer = "app_auth"
        rule_id = ""
    elif root_resp.status >= 500:
        status_class = StatusClass.SERVER_ERROR
        scan_decision = ScanDecision.OBSERVE_ONLY
        rule_id = ""
    elif 200 <= root_resp.status < 300:
        status_class = StatusClass.OK_BIZ
        if asset_category == AssetCategory.UNKNOWN and "html" in root_resp.content_type.lower():
            asset_category = AssetCategory.BUSINESS_WEB
        scan_decision = ScanDecision.PROBE_PATHS_SAFE if baseline_mode == BaselineMode.CLEAN_404 else ScanDecision.OBSERVE_ONLY
        rule_id = ""
    elif root_resp.status == 404:
        rt_low = root_text.strip().lower()
        ct_low = (root_resp.content_type or "").lower()
        if "text/plain" in ct_low and len(root_resp.body) <= 64 and ("not found" in rt_low or "404" in rt_low):
            status_class = StatusClass.BARE_SERVER_404
            scan_decision = ScanDecision.OBSERVE_ONLY
            rule_id = "fallback_bare_plain_404"
        elif "cf-ray" in low_h or "cloudflare" in low_h.get("server", "").lower():
            status_class = StatusClass.CDN_WAF_404
            scan_decision = ScanDecision.OBSERVE_ONLY
            block_layer = "waf_cdn"
            rule_id = "fallback_cdn_404"
        else:
            status_class = StatusClass.GENERIC_404
            scan_decision = ScanDecision.PROBE_PATHS_SAFE if baseline_mode == BaselineMode.CLEAN_404 else ScanDecision.OBSERVE_ONLY
            rule_id = "fallback_generic_404"
    elif root_resp.status == 400 and (
        "plain http request was sent to https" in root_text.lower()
        or "sent to https port" in root_text.lower()
    ):
        status_class = StatusClass.NON_HTTP
        scan_decision = ScanDecision.OBSERVE_ONLY
        rule_id = "fallback_tls_port_plain_http"
    elif 400 <= root_resp.status < 500:
        status_class = StatusClass.HTTP_4XX
        scan_decision = ScanDecision.OBSERVE_ONLY
        rule_id = f"fallback_http_{root_resp.status}"
    else:
        status_class = StatusClass.UNKNOWN
        scan_decision = ScanDecision.OBSERVE_ONLY
        rule_id = ""

    # Liveness tier + http_substate (v2.0-lean section 3.3).
    root_low = root_text.lower()
    loc_low = (root_resp.redirect_location or "").lower()
    is_login_redirect = root_resp.status in (301, 302, 303, 307, 308) and any(mk in loc_low for mk in _LOGIN_LOC_MARKERS)
    is_basic_auth = root_resp.status == 401 and "www-authenticate" in low_h

    if root_resp.status in (502, 503, 504):
        liveness = LivenessTier.HTTP_ERR_OR_BLANK
        http_substate = "upstream_down_502_504"
    elif root_resp.status == 500:
        liveness = LivenessTier.HTTP_ERR_OR_BLANK
        http_substate = "app_crash_500"
    elif status_class == StatusClass.BARE_SERVER_404 or (
        not root_resp.body
        and root_resp.status not in (204, 301, 302, 303, 307, 308)
        and not (root_resp.status == 200 and "application/json" in low_h.get("content-type", "").lower())
    ):
        liveness = LivenessTier.HTTP_ERR_OR_BLANK
        http_substate = "empty_body"
    elif is_login_redirect:
        liveness = LivenessTier.AUTH_GATED
        http_substate = "login_redirect"
    elif is_basic_auth:
        liveness = LivenessTier.AUTH_GATED
        http_substate = "basic_auth"
    elif (
        root_resp.status in (401, 403)
        or status_class in (StatusClass.HARD_BLOCK_403, StatusClass.APP_AUTH_403, StatusClass.PROXY_RULE_403)
        or (
            root_resp.status != 404
            and status_class not in (StatusClass.CDN_WAF_404, StatusClass.SOFT_404, StatusClass.BARE_SERVER_404, StatusClass.FRAMEWORK_404, StatusClass.GATEWAY_404)
            and any(m in root_low for m in _LOGIN_INPUT_MARKERS)
            and (len(root_low) < 25000 or any(k in title.lower() for k in ("login", "sign in", "log in", "sso", "auth", "登录")))
        )
    ):
        liveness = LivenessTier.AUTH_GATED
        http_substate = "basic_auth" if root_resp.status == 401 else "auth_form_or_403"
    elif 200 <= root_resp.status < 300 or status_class in (StatusClass.FRAMEWORK_404, StatusClass.GATEWAY_404):
        liveness = LivenessTier.BIZ_ALIVE
        if status_class == StatusClass.SPA_SHELL:
            http_substate = "spa_ready"
        elif "json" in root_resp.content_type.lower():
            http_substate = "api_json_live"
        else:
            http_substate = "static_site"
    elif status_class == StatusClass.REDIRECT:
        liveness = LivenessTier.BIZ_ALIVE
        if loc_low.startswith("https://") and port in (80, 8080):
            http_substate = "redirect_https"
        else:
            http_substate = "redirect"
    elif status_class == StatusClass.NON_HTTP:
        liveness = LivenessTier.HTTP_ERR_OR_BLANK
        http_substate = "tls_port_plain_http"
    elif status_class == StatusClass.HTTP_4XX:
        liveness = LivenessTier.HTTP_ERR_OR_BLANK
        http_substate = f"http_{root_resp.status}"
    else:
        liveness = LivenessTier.HTTP_ERR_OR_BLANK
        http_substate = "other_http_err"

    # Auth scheme classification (v2.0-lean section 3.12).
    auth_scheme = AuthScheme.UNKNOWN
    if is_login_redirect or any(k in loc_low for k in ("/sso", "/cas", "/oidc", "/oauth")):
        auth_scheme = AuthScheme.SSO_REDIRECT
    elif is_basic_auth:
        auth_scheme = AuthScheme.BASIC_AUTH
    elif "bearer" in low_h.get("www-authenticate", "").lower() or "authorization" in low_h.get("access-control-allow-headers", "").lower():
        auth_scheme = AuthScheme.JWT_BEARER
    elif "set-cookie" in low_h and any(tok in low_h["set-cookie"].lower() for tok in ("session", "jsessionid", "phpsessid", "sid")):
        auth_scheme = AuthScheme.SESSION_COOKIE
    elif liveness == LivenessTier.BIZ_ALIVE and root_resp.status == 200:
        auth_scheme = AuthScheme.NO_OBVIOUS_AUTH

    # Customization evidence (v2.0-lean section 3.11).
    custom_ev: list[str] = []
    if err_dev and err_keys:
        custom_ev.append(f"custom_error_json_keys: {err_keys}")
    for ch in custom_headers:
        custom_ev.append(f"non_standard_x_header: {ch}")
    raw_srv = low_h.get("server", "")
    if raw_srv and not any(std in raw_srv.lower() for std in _STANDARD_SERVER_BANNERS):
        custom_ev.append(f"custom_server_banner: {raw_srv}")

    # Tech surface hints (read-only metadata/doc entry suggestions).
    surface_hints: list[str] = []
    for t in tech:
        for hp in _TECH_SURFACE_HINTS.get(t, ()):
            if hp not in surface_hints:
                surface_hints.append(hp)

    legacy_score, legacy_hints = _compute_legacy_signals(root_text, low_h, root_resp.tls_cert)
    proxy_profile = _detect_proxy_profile(low_h, status_class, root_resp.status, tech, port)
    sso_subsystems = _extract_sso_subsystems(root_resp.redirect_location)

    return {
        "liveness_tier": liveness,
        "http_substate": http_substate,
        "tcp_banner": "",
        "tcp_proto": "",
        "block_layer": block_layer,
        "status_class": status_class,
        "scan_decision": scan_decision,
        "asset_category": asset_category,
        "auth_scheme": auth_scheme,
        "tech": tech,
        "skeleton_hash": skel,
        "error_page_hash": err_page_hash,
        "title": title,
        "meta_generator": meta_generator,
        "static_assets": static_assets,
        "header_sig": header_sig,
        "custom_headers": custom_headers,
        "allow_methods": sorted(allow_methods),
        "sibling_paths": sorted(sibling_paths),
        "error_shape_sig": err_sig,
        "error_shape_deviation": err_dev,
        "customization_evidence": custom_ev,
        "tech_surface_hints": surface_hints,
        "proxy_profile": proxy_profile,
        "legacy_score": legacy_score,
        "legacy_hints": legacy_hints,
        "sso_subsystems": sso_subsystems,
        "rule_id": rule_id,
        "headers_redacted": redact_headers(root_resp.headers),
    }
