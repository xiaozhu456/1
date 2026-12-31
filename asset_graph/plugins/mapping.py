"""Mapping API adapters: FOFA, Hunter, Quake, Shodan for single-node pivot & multi-engine parallel expansion."""

from __future__ import annotations

import base64
import re
import time
from typing import Any

import httpx

from ..guardrail import redact_secrets
from ..models import normalize_domain, normalize_ip, normalize_service_url

MAPPING_PLUGINS = ("mapping_fofa", "mapping_hunter", "mapping_quake", "mapping_shodan")


def _is_non_retryable_connect_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(tok in msg for tok in (
        "errno -9",
        "address family for hostname not supported",
        "errno 101",
        "network is unreachable",
        "name or service not known",
    ))


def _request_with_backoff(client: httpx.Client, method: str, url: str, **kwargs: Any) -> httpx.Response:
    """Execute HTTP request with bounded retry backoff on 429/502/503/504 and transient DNS/connect errors."""
    delays = (2.0, 5.0, 10.0)
    last_resp: httpx.Response | None = None
    last_exc: Exception | None = None
    verb = method.upper()
    for attempt in range(len(delays) + 1):
        try:
            if verb == "GET":
                resp = client.get(url, **kwargs)
            elif verb == "POST":
                resp = client.post(url, **kwargs)
            else:
                resp = client.request(verb, url, **kwargs)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.RemoteProtocolError) as exc:
            last_exc = exc
            if _is_non_retryable_connect_error(exc) or attempt >= len(delays):
                raise RuntimeError(redact_secrets(f"{type(exc).__name__}: {exc}")) from exc
            time.sleep(delays[attempt])
            continue
        last_resp = resp
        if resp.status_code not in (429, 502, 503, 504) or attempt >= len(delays):
            return resp
        retry_after = resp.headers.get("Retry-After", "").strip()
        wait_s = delays[attempt]
        if retry_after.isdigit():
            wait_s = max(1.0, min(float(retry_after), 15.0))
        time.sleep(wait_s)
    if last_resp is not None:
        return last_resp
    assert last_exc is not None
    raise RuntimeError(redact_secrets(f"{type(last_exc).__name__}: {last_exc}")) from last_exc



def _ipv4_client(timeout: float, *, proxy_url: str | None = None) -> httpx.Client:
    """Create an httpx.Client using `proxy_url` when set, otherwise IPv4-bound direct transport."""
    px = (proxy_url or "").strip() or None
    if px:
        return httpx.Client(proxy=px, timeout=timeout, follow_redirects=False)
    transport = httpx.HTTPTransport(local_address="0.0.0.0", retries=1)
    return httpx.Client(transport=transport, timeout=timeout, follow_redirects=False)


def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').strip()


def build_mapping_queries(intent_type: str, value: str) -> dict[str, str]:
    """Translate a structured asset intent into native dialects for all 4 mapping engines."""
    it = intent_type.strip().lower()
    raw = value.strip()
    if not raw:
        return {}
    if it == "raw":
        return {p: raw for p in MAPPING_PLUGINS}
    esc = _esc(raw)
    if it == "domain":
        d = normalize_domain(raw.lstrip("*.")) or raw
        de = _esc(d)
        return {
            "mapping_fofa": f'domain="{de}" || cert="{de}"',
            "mapping_hunter": f'domain.suffix="{de}" || cert.subject="{de}"',
            "mapping_quake": f'domain:"{de}" OR cert:"{de}"',
            "mapping_shodan": f'hostname:"{de}"',
        }
    if it == "cert":
        return {
            "mapping_fofa": f'cert="{esc}"',
            "mapping_hunter": f'cert.subject="{esc}"',
            "mapping_quake": f'cert:"{esc}"',
            "mapping_shodan": f'ssl.cert.subject.cn:"{esc}"',
        }
    if it == "favicon":
        return {
            "mapping_fofa": f'icon_hash="{esc}"',
            "mapping_hunter": f'favicon.hash="{esc}"',
            "mapping_quake": f'favicon:"{esc}"',
            "mapping_shodan": f'http.favicon.hash:{esc}',
        }
    if it == "title":
        return {
            "mapping_fofa": f'title="{esc}"',
            "mapping_hunter": f'web.title="{esc}"',
            "mapping_quake": f'title:"{esc}"',
            "mapping_shodan": f'http.title:"{esc}"',
        }
    if it == "ip":
        ip = normalize_ip(raw) or raw
        ie = _esc(ip)
        return {
            "mapping_fofa": f'ip="{ie}"',
            "mapping_hunter": f'ip="{ie}"',
            "mapping_quake": f'ip:"{ie}"',
            "mapping_shodan": f'ip:{ie}',
        }
    raise ValueError(f"unsupported mapping intent_type: {intent_type}")


def query_mapping_api(
    plugin_key: str,
    query: str,
    *,
    credentials: dict[str, Any],
    config: dict[str, Any] | None = None,
    size: int = 50,
    timeout: float = 20.0,
    proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    """Run one query against FOFA / Hunter / Quake / Shodan and normalize hits."""
    cfg = config or {}
    q = query.strip()
    if not q:
        return []
    eff_size = max(1, min(int(size), 100))

    client_ctx = _ipv4_client(timeout, proxy_url=proxy_url) if (proxy_url or "").strip() else _ipv4_client(timeout)
    with client_ctx as client:
        if plugin_key == "mapping_fofa":
            email = str(credentials.get("email") or "").strip()
            key = str(credentials.get("api_key") or "").strip()
            if not key:
                raise ValueError("mapping_fofa missing api_key")
            qbase64 = base64.b64encode(q.encode("utf-8")).decode("ascii")
            base = str(cfg.get("base_url") or "https://fofa.info/api/v1/search/all")
            params: dict[str, Any] = {
                "key": key,
                "qbase64": qbase64,
                "size": eff_size,
                "fields": "host,ip,port,protocol,title",
            }
            if email:
                params["email"] = email
            resp = _request_with_backoff(client, "GET", base, params=params)
            if resp.status_code >= 400:
                raise RuntimeError(f"FOFA HTTP {resp.status_code}: {redact_secrets(resp.text[:160])}")
            data = resp.json()
            if data.get("error"):
                raise RuntimeError(f"FOFA error: {data.get('errmsg') or data.get('error')}")
            out = []
            for row in data.get("results") or []:
                host, ip, port, proto, title = (list(row) + ["", "", "", "", ""])[:5]
                p_int = int(port) if str(port).isdigit() else 0
                host_s = str(host or "").strip()
                ip_s = normalize_ip(str(ip or ""))
                proto_s = str(proto or "").strip().lower()
                if "://" in host_s:
                    url = host_s
                else:
                    scheme = proto_s if proto_s in ("http", "https") else ("https" if p_int in (443, 8443, 9443) else "http")
                    target = host_s or ip_s
                    if not target:
                        continue
                    url = f"{scheme}://{target}" if (":" in target and ip_s != target) or not p_int else f"{scheme}://{target}:{p_int}"
                svc, svc_host, svc_port, _ = normalize_service_url(url)
                if svc:
                    dom = normalize_domain(svc_host) if not normalize_ip(svc_host) else ""
                    out.append({"url": svc, "ip": ip_s, "domain": dom, "port": p_int or svc_port, "title": str(title or ""), "source": "mapping_fofa"})
            return out

        if plugin_key == "mapping_hunter":
            key = str(credentials.get("api_key") or "").strip()
            if not key:
                raise ValueError("mapping_hunter missing api_key")
            qb = base64.urlsafe_b64encode(q.encode("utf-8")).decode("ascii")
            base = str(cfg.get("base_url") or "https://hunter.qianxin.com/openApi/search")
            resp = _request_with_backoff(client, "GET", base, params={"api-key": key, "search": qb, "page": 1, "page_size": eff_size})
            resp.raise_for_status()
            data = resp.json()
            code = data.get("code")
            if code is not None and int(code) != 200:
                raise RuntimeError(f"Hunter error ({code}): {data.get('message') or ''}")
            arr = (data.get("data") or {}).get("arr") or []
            out = []
            for item in arr:
                ip_s = normalize_ip(str(item.get("ip") or ""))
                p_int = int(item.get("port") or 0)
                raw_url = str(item.get("url") or "").strip()
                if not raw_url and ip_s and p_int:
                    scheme = "https" if p_int in (443, 8443, 9443) else "http"
                    raw_url = f"{scheme}://{ip_s}:{p_int}"
                svc, svc_host, svc_port, _ = normalize_service_url(raw_url)
                if svc:
                    dom = normalize_domain(str(item.get("domain") or "") or (svc_host if not normalize_ip(svc_host) else ""))
                    out.append({"url": svc, "ip": ip_s, "domain": dom, "port": p_int or svc_port, "title": str(item.get("web_title") or ""), "source": "mapping_hunter"})
            return out

        if plugin_key == "mapping_quake":
            key = str(credentials.get("api_key") or "").strip()
            if not key:
                raise ValueError("mapping_quake missing api_key")
            base = str(cfg.get("base_url") or "https://quake.360.net/api/v3/search/quake_service")
            resp = _request_with_backoff(client, "POST", base, headers={"X-QuakeToken": key}, json={"query": q, "start": 0, "size": eff_size})
            resp.raise_for_status()
            data = resp.json()
            code = data.get("code")
            if code is not None and str(code) not in ("0", "200"):
                raise RuntimeError(f"Quake error ({code}): {data.get('message') or ''}")
            out = []
            for item in data.get("data") or []:
                ip_s = normalize_ip(str(item.get("ip") or ""))
                p_int = int(item.get("port") or 0)
                svc_info = item.get("service") or {}
                http_info = svc_info.get("http") or {}
                host_s = str(http_info.get("host") or item.get("hostname") or "").strip()
                scheme = "https" if "tls" in str(svc_info.get("name") or "").lower() or p_int in (443, 8443, 9443) else "http"
                target = host_s or ip_s
                if not target or not p_int:
                    continue
                svc, svc_host, svc_port, _ = normalize_service_url(f"{scheme}://{target}:{p_int}")
                if svc:
                    dom = normalize_domain(svc_host) if not normalize_ip(svc_host) else ""
                    out.append({"url": svc, "ip": ip_s, "domain": dom, "port": p_int or svc_port, "title": str(http_info.get("title") or ""), "source": "mapping_quake"})
            return out

        if plugin_key == "mapping_shodan":
            key = str(credentials.get("api_key") or "").strip()
            if not key:
                raise ValueError("mapping_shodan missing api_key")
            base = str(cfg.get("base_url") or "https://api.shodan.io/shodan/host/search")
            sub_queries = [q]
            if " OR " in q:
                parts = [p.strip() for p in re.split(r"\s+OR\s+", q) if p.strip()]
                if len(parts) > 1:
                    sub_queries = [q]
            resp = _request_with_backoff(client, "GET", base, params={"key": key, "query": q})
            if resp.status_code == 400 and " OR " in q and "corporate" in resp.text.lower():
                raw_matches: list[dict[str, Any]] = []
                seen_ip_port: set[tuple[str, int]] = set()
                for sq in [p.strip() for p in q.split(" OR ") if p.strip()][:3]:
                    sr = _request_with_backoff(client, "GET", base, params={"key": key, "query": sq})
                    if sr.status_code >= 400:
                        raise RuntimeError(f"Shodan HTTP {sr.status_code}: {redact_secrets(sr.text[:160])}")
                    sd = sr.json()
                    if sd.get("error"):
                        raise RuntimeError(f"Shodan error: {sd.get('error')}")
                    for item in sd.get("matches") or []:
                        k = (str(item.get("ip_str") or ""), int(item.get("port") or 0))
                        if k not in seen_ip_port:
                            seen_ip_port.add(k)
                            raw_matches.append(item)
                data = {"matches": raw_matches}
            else:
                if resp.status_code >= 400:
                    raise RuntimeError(f"Shodan HTTP {resp.status_code}: {redact_secrets(resp.text[:160])}")
                data = resp.json()
                if data.get("error"):
                    raise RuntimeError(f"Shodan error: {data.get('error')}")
            out = []
            for m in (data.get("matches") or [])[:eff_size]:
                ip_s = normalize_ip(str(m.get("ip_str") or ""))
                p_int = int(m.get("port") or 0)
                if not ip_s or not p_int:
                    continue
                scheme = "https" if m.get("ssl") or p_int in (443, 8443, 9443) else "http"
                svc, _, svc_port, _ = normalize_service_url(f"{scheme}://[{ip_s}]:{p_int}" if ":" in ip_s else f"{scheme}://{ip_s}:{p_int}")
                if svc:
                    hnames = [normalize_domain(str(x)) for x in (m.get("hostnames") or []) if normalize_domain(str(x))]
                    title = str((m.get("http") or {}).get("title") or "")
                    out.append({"url": svc, "ip": ip_s, "domain": hnames[0] if hnames else "", "port": p_int or svc_port, "title": title, "source": "mapping_shodan"})
            return out

    raise ValueError(f"unsupported mapping plugin: {plugin_key}")
