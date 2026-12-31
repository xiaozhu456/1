"""Passive CT log plugins: crt.sh and CertSpotter (bounded timeout & quota-friendly)."""

from __future__ import annotations

from typing import Any

import httpx

from ..models import normalize_domain
from .free_intel import _ipv4_client


def query_ct_crtsh(
    domain: str,
    *,
    timeout: float = 15.0,
    max_results: int = 200,
    proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    base = normalize_domain(domain)
    if not base:
        return []
    url = "https://crt.sh/"
    client_ctx = _ipv4_client(timeout, proxy_url=proxy_url) if (proxy_url or "").strip() else _ipv4_client(timeout)
    with client_ctx as client:
        resp = client.get(url, params={"q": f"%.{base}", "output": "json"}, headers={"User-Agent": "asset-graph/0.2"})
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, list):
        return []
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        nv = str(row.get("name_value") or "")
        for part in nv.splitlines():
            dom = normalize_domain(part)
            if not dom or not (dom == base or dom.endswith(f".{base}")) or dom in seen:
                continue
            seen.add(dom)
            out.append(
                {
                    "domain": dom,
                    "source": "ct_crtsh",
                    "issuer": str(row.get("issuer_name") or "")[:120],
                    "not_after": str(row.get("not_after") or ""),
                }
            )
            if len(out) >= max_results:
                return out
    return out


def query_ct_certspotter(
    domain: str,
    *,
    api_key: str = "",
    timeout: float = 15.0,
    max_results: int = 200,
    proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    base = normalize_domain(domain)
    if not base:
        return []
    headers = {"User-Agent": "asset-graph/0.2"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    client_ctx = _ipv4_client(timeout, proxy_url=proxy_url) if (proxy_url or "").strip() else _ipv4_client(timeout)
    with client_ctx as client:
        resp = client.get(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": base, "include_subdomains": "true", "expand": "dns_names"},
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, list):
        return []
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        for raw_d in row.get("dns_names") or []:
            dom = normalize_domain(str(raw_d))
            if not dom or not (dom == base or dom.endswith(f".{base}")) or dom in seen:
                continue
            seen.add(dom)
            out.append({"domain": dom, "source": "ct_certspotter", "not_after": str(row.get("not_after") or "")})
            if len(out) >= max_results:
                return out
    return out
