"""Unified outbound HTTP egress policy for passive intel & mapping plugins.

Separates:
- Target probing traffic: controlled strictly by `project.policy_json.proxy_url`.
- Third-party intel/mapping traffic: prefers `project.policy_json.proxy_url`, then
  optional global `AG_INTEL_PROXY_URL`, then direct IPv4-bound transport.

Also classifies deterministic socket failures (e.g. `Errno -9`, `Errno 101`) so callers
fail fast instead of wasting minutes on backoff retries.
"""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from .guardrail import redact_secrets

_FATAL_NET_MARKERS = (
    "errno -9",
    "address family for hostname not supported",
    "errno 101",
    "network is unreachable",
    "name or service not known",
)


def resolve_intel_proxy(project: dict[str, Any] | None = None) -> str | None:
    """Resolve outbound proxy URL for passive intel / mapping sources."""
    if isinstance(project, dict):
        pol = project.get("policy_json") or {}
        if isinstance(pol, dict):
            px = str(pol.get("intel_proxy_url") or pol.get("proxy_url") or "").strip()
            if px:
                return px
    global_px = os.environ.get("AG_INTEL_PROXY_URL", "").strip()
    return global_px or None


def is_fatal_net_error(exc: Exception) -> bool:
    """Return True for deterministic DNS/socket family/route failures that retrying won't fix."""
    msg = str(exc).lower()
    return any(tok in msg for tok in _FATAL_NET_MARKERS)


def make_egress_client(
    timeout: float,
    *,
    proxy_url: str | None = None,
    follow_redirects: bool = False,
) -> httpx.Client:
    """Build an `httpx.Client` honoring `proxy_url`, falling back to IPv4-bound direct transport."""
    px = (proxy_url or "").strip() or None
    if px:
        return httpx.Client(proxy=px, timeout=timeout, follow_redirects=follow_redirects)
    transport = httpx.HTTPTransport(local_address="0.0.0.0", retries=1)
    return httpx.Client(transport=transport, timeout=timeout, follow_redirects=follow_redirects)


def request_with_backoff(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    delays: tuple[float, ...] = (2.0, 5.0, 10.0),
    **kwargs: Any,
) -> httpx.Response:
    """Execute HTTP request with retry backoff on 429/5xx/transient timeouts; fail fast on fatal net errors."""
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
            if is_fatal_net_error(exc) or attempt >= len(delays):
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
