"""Free/keyless intel adapters (Shodan InternetDB, URLScan.io, AlienVault OTX PDNS) & local dork builder.

No SERP scraping or CAPTCHA bypass: search dorks are generated locally as copy/open links only.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import quote_plus

import httpx

from ..models import normalize_domain, normalize_ip

# Common Cloudflare IPv4 ranges so active full-port scans never waste packets on CDN anycast edges.
_CLOUDFLARE_V4_NETS = tuple(
    ipaddress.ip_network(c)
    for c in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
    )
)
_CLOUDFLARE_V6_NETS = tuple(
    ipaddress.ip_network(c)
    for c in (
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)
_CDN_MARKERS = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva", "cdn")


def is_known_cdn_ip(ip_str: str) -> bool:
    norm = normalize_ip(ip_str)
    if not norm:
        return False
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if addr.version == 4:
        return any(addr in net for net in _CLOUDFLARE_V4_NETS)
    return any(addr in net for net in _CLOUDFLARE_V6_NETS)


def detect_cdn_from_internetdb(info: dict[str, Any]) -> str:
    blobs = " ".join(
        list(info.get("cpes") or []) + list(info.get("tags") or []) + list(info.get("hostnames") or [])
    ).lower()
    for mk in ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva"):
        if mk in blobs:
            return mk
    if "cdn" in (str(t).lower() for t in (info.get("tags") or [])):
        return "cdn"
    return ""



def _ipv4_client(timeout: float, *, proxy_url: str | None = None) -> httpx.Client:
    """Create an httpx.Client using `proxy_url` when set, otherwise IPv4-bound direct transport."""
    px = (proxy_url or "").strip() or None
    if px:
        return httpx.Client(proxy=px, timeout=timeout, follow_redirects=False)
    transport = httpx.HTTPTransport(local_address="0.0.0.0", retries=1)
    return httpx.Client(transport=transport, timeout=timeout, follow_redirects=False)


def query_shodan_internetdb(
    ip_str: str,
    *,
    timeout: float = 8.0,
    proxy_url: str | None = None,
) -> dict[str, Any] | None:
    ip = normalize_ip(ip_str)
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified or (addr.version == 4 and addr in ipaddress.ip_network('198.18.0.0/15')):
            return None
    except ValueError:
        return None
    client_ctx = _ipv4_client(timeout, proxy_url=proxy_url) if (proxy_url or "").strip() else _ipv4_client(timeout)
    with client_ctx as client:
        resp = client.get(f"https://internetdb.shodan.io/{ip}", headers={"User-Agent": "asset-graph/0.2"})
        if resp.status_code == 404:
            return {"ip": ip, "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": [], "cdn_vendor": "cloudflare" if is_known_cdn_ip(ip) else ""}
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict):
        return None
    vendor = detect_cdn_from_internetdb(data) or ("cloudflare" if is_known_cdn_ip(ip) else "")
    return {
        "ip": ip,
        "ports": [int(p) for p in (data.get("ports") or []) if str(p).isdigit()],
        "hostnames": [normalize_domain(str(h)) for h in (data.get("hostnames") or []) if normalize_domain(str(h))],
        "cpes": [str(c) for c in (data.get("cpes") or [])][:40],
        "tags": [str(t) for t in (data.get("tags") or [])][:20],
        "vulns": [str(v) for v in (data.get("vulns") or [])][:50],
        "cdn_vendor": vendor,
    }


def query_urlscan_search(
    domain: str,
    *,
    api_key: str = "",
    size: int = 100,
    timeout: float = 15.0,
    proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    base = normalize_domain(domain)
    if not base:
        return []
    headers = {"User-Agent": "asset-graph/0.2"}
    if api_key.strip():
        headers["API-Key"] = api_key.strip()
    eff_size = max(1, min(int(size), 100))
    px = (proxy_url or "").strip() or None
    client_ctx = httpx.Client(proxy=px, timeout=timeout, follow_redirects=False) if px else _ipv4_client(timeout)
    with client_ctx as client:
        resp = client.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"page.domain:{base}", "size": str(eff_size)},
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()
    results = data.get("results") or []
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for row in results:
        if not isinstance(row, dict):
            continue
        page = row.get("page") or {}
        dom = normalize_domain(str(page.get("domain") or ""))
        ip = normalize_ip(str(page.get("ip") or ""))
        url = str(page.get("url") or "").strip()
        if not dom:
            continue
        in_family = dom == base or dom.endswith(f".{base}")
        base_label = base.split(".", 1)[0]
        brand_match = len(base_label) >= 5 and base_label in dom
        if not in_family and not brand_match:
            continue
        key = (dom, ip)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "domain": dom,
                "in_family": in_family,
                "ip": ip,
                "url": url,
                "title": str(page.get("title") or "")[:120],
                "status": page.get("status"),
                "asn": str(page.get("asn") or ""),
                "asnname": str(page.get("asnname") or "")[:100],
            }
        )
    return out


def query_otx_passive_dns(
    domain: str,
    *,
    api_key: str,
    timeout: float = 15.0,
    max_results: int = 200,
    proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    base = normalize_domain(domain)
    if not base:
        return []
    if not api_key.strip():
        raise ValueError("OTX passive DNS requires a free X-OTX-API-KEY from otx.alienvault.com")
    client_ctx = _ipv4_client(timeout, proxy_url=proxy_url) if (proxy_url or "").strip() else _ipv4_client(timeout)
    with client_ctx as client:
        resp = client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{base}/passive_dns",
            headers={"X-OTX-API-KEY": api_key.strip(), "User-Agent": "asset-graph/0.2"},
        )
        resp.raise_for_status()
        data = resp.json()
    rows = data.get("passive_dns") or []
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        rtype = str(row.get("record_type") or "").upper()
        if rtype not in ("A", "AAAA"):
            continue
        dom = normalize_domain(str(row.get("hostname") or ""))
        ip = normalize_ip(str(row.get("address") or ""))
        if not dom or not ip or (dom, ip) in seen:
            continue
        seen.add((dom, ip))
        out.append({"domain": dom, "ip": ip, "record_type": rtype, "first": str(row.get("first") or ""), "last": str(row.get("last") or "")})
        if len(out) >= max_results:
            break
    return out


def build_dork_queries(domain: str) -> list[dict[str, str]]:
    """Build clickable Google/Bing/GitHub/URLScan/CT/Mapping search dorks locally (zero scraping)."""
    d = normalize_domain(domain)
    if not d:
        return []
    brand = d.split(".", 1)[0]
    specs = [
        ("边缘子域", "Google", f"site:*.{d} -www", f"https://www.google.com/search?q={quote_plus(f'site:*.{d} -www')}"),
        ("管控台/文档", "Google", f"site:{d} (intitle:admin OR intitle:后台 OR intitle:login OR inurl:swagger OR inurl:api-docs OR inurl:actuator)", f"https://www.google.com/search?q={quote_plus(f'site:{d} (intitle:admin OR intitle:后台 OR intitle:login OR inurl:swagger OR inurl:api-docs OR inurl:actuator)')}"),
        ("非生产环境", "Google", f"site:{d} (inurl:dev OR inurl:test OR inurl:staging OR inurl:uat OR inurl:internal OR inurl:beta)", f"https://www.google.com/search?q={quote_plus(f'site:{d} (inurl:dev OR inurl:test OR inurl:staging OR inurl:uat OR inurl:internal OR inurl:beta)')}"),
        ("敏感文件暴露", "Google", f"site:{d} (ext:env OR ext:yml OR ext:bak OR ext:sql OR ext:log OR inurl:.git OR inurl:phpinfo)", f"https://www.google.com/search?q={quote_plus(f'site:{d} (ext:env OR ext:yml OR ext:bak OR ext:sql OR ext:log OR inurl:.git OR inurl:phpinfo)')}"),
        ("边缘子域", "Bing", f"domain:{d} -site:www.{d}", f"https://www.bing.com/search?q={quote_plus(f'domain:{d} -site:www.{d}')}"),
        ("云存储/数据库", "Google", f'(site:s3.amazonaws.com OR site:firebaseio.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "{brand}"', f"https://www.google.com/search?q={quote_plus(f'(site:s3.amazonaws.com OR site:firebaseio.com OR site:blob.core.windows.net OR site:storage.googleapis.com) \"{brand}\"')}"),
        ("代码凭据泄露", "GitHub", f'"{d}" (password OR secret OR token OR api_key OR webhook OR internal)', f"https://github.com/search?type=code&q={quote_plus(f'\"{d}\" (password OR secret OR token OR api_key OR webhook OR internal)')}"),
        ("历史快照与IP", "URLScan", f"domain:{d}", f"https://urlscan.io/search/#domain%3A{quote_plus(d)}"),
        ("同证书旁站", "crt.sh", f"%.{d}", f"https://crt.sh/?q=%25.{quote_plus(d)}"),
        ("同证书/独立IP", "Shodan", f'ssl.cert.subject.cn:"{d}"', f"https://www.shodan.io/search?query={quote_plus(f'ssl.cert.subject.cn:\"{d}\"')}"),
        ("同证书/独立IP", "FOFA", f'cert="{d}" || domain="{d}"', f"https://fofa.info/result?qbase64="),
        ("同主体/旁站", "Hunter", f'cert.subject="{d}" || domain="{d}"', "https://hunter.qianxin.com/"),
    ]
    import base64

    out: list[dict[str, str]] = []
    for cat, engine, query, url in specs:
        if engine == "FOFA":
            q64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
            url = f"https://fofa.info/result?qbase64={quote_plus(q64)}"
        out.append({"category": cat, "engine": engine, "query": query, "url": url})
    return out
