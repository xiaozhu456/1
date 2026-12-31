"""Generic Passive DNS HTTP JSON adapter (records historical A/CNAME records for origin_candidate)."""

from __future__ import annotations

from typing import Any

import httpx

from ..models import normalize_domain, normalize_ip
from .free_intel import _ipv4_client


def query_pdns_generic(
    domain: str,
    *,
    config: dict[str, Any],
    credentials: dict[str, Any],
    timeout: float = 15.0,
    proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    """Query a user-configured passive DNS endpoint.

    Expected `config_json`:
      - `base_url`: e.g. "https://pdns.example.com/api/lookup?domain={domain}"
      - `records_path`: optional JSON key holding list (default: auto-detect `records`/`data`/`results`)
    Expected `credentials_json`:
      - `api_key`: optional header token
      - `header_name`: default "Authorization" (if api_key doesn't start with Bearer, sends as-is unless `bearer: true`)
    """
    base_url = str(config.get("base_url") or "").strip()
    if not base_url:
        return []
    dom = normalize_domain(domain)
    if not dom:
        return []
    url = base_url.replace("{domain}", dom) if "{domain}" in base_url else f"{base_url.rstrip('/')}/{dom}"
    headers = {"User-Agent": "asset-graph/0.2"}
    api_key = str(credentials.get("api_key") or "").strip()
    if api_key:
        hname = str(credentials.get("header_name") or "Authorization")
        headers[hname] = f"Bearer {api_key}" if config.get("bearer") and not api_key.lower().startswith("bearer ") else api_key

    client_ctx = _ipv4_client(timeout, proxy_url=proxy_url) if (proxy_url or "").strip() else _ipv4_client(timeout)
    with client_ctx as client:
        resp = client.get(url, headers=headers)
        resp.raise_for_status()
        payload = resp.json()

    rpath = str(config.get("records_path") or "").strip()
    items = payload.get(rpath) if (isinstance(payload, dict) and rpath) else None
    if items is None:
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            for key in ("records", "data", "results", "answers"):
                if isinstance(payload.get(key), list):
                    items = payload[key]
                    break
    if not isinstance(items, list):
        return []

    out: list[dict[str, Any]] = []
    for row in items:
        if not isinstance(row, dict):
            continue
        raw_ip = str(row.get("ip") or row.get("rdata") or row.get("answer") or "").strip()
        ip_norm = normalize_ip(raw_ip)
        if not ip_norm:
            continue
        out.append(
            {
                "domain": dom,
                "ip": ip_norm,
                "first_seen": str(row.get("first_seen") or row.get("time_first") or ""),
                "last_seen": str(row.get("last_seen") or row.get("time_last") or ""),
                "source": "pdns_generic",
            }
        )
    return out
