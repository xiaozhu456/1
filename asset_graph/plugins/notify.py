"""Webhook notification plugin with instant push, >50 burst coalescing, quiet_hours_utc,
Feishu/DingTalk/WeCom formatting, and DNS-checked SSRF guard.
"""

from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

BURST_COALESCE_THRESHOLD = 50


def in_quiet_hours_utc(quiet_hours_utc: str | None, now: datetime | None = None) -> bool:
    """Return True when current UTC HH:MM falls inside `HH:MM-HH:MM` (supports overnight wrap)."""
    if not quiet_hours_utc or "-" not in quiet_hours_utc:
        return False
    try:
        start_s, end_s = [p.strip() for p in quiet_hours_utc.split("-", 1)]
        sh, sm = [int(x) for x in start_s.split(":", 1)]
        eh, em = [int(x) for x in end_s.split(":", 1)]
        cur = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        cur_m = cur.hour * 60 + cur.minute
        start_m = sh * 60 + sm
        end_m = eh * 60 + em
        if start_m <= end_m:
            return start_m <= cur_m < end_m
        return cur_m >= start_m or cur_m < end_m
    except Exception:
        return False


def _is_forbidden_ip_obj(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or str(addr) in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254")
    )


def _check_webhook_url_safe(url: str, *, resolve_dns: bool = True) -> None:
    sp = urlsplit((url or "").strip())
    if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
        raise ValueError("webhook URL must be http(s)://...")
    host = sp.hostname.strip().lower().rstrip(".")
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254"):
        raise ValueError(f"forbidden webhook host: {host}")
    try:
        addr = ipaddress.ip_address(host)
        if _is_forbidden_ip_obj(addr):
            raise ValueError(f"forbidden webhook IP: {host}")
        return
    except ValueError as exc:
        if "forbidden" in str(exc):
            raise
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, sp.port or (443 if sp.scheme.lower() == "https" else 80), proto=socket.IPPROTO_TCP)
        except OSError:
            # Let the HTTP client report transport error cleanly if unresolvable in offline tests
            return
        for info in infos:
            ip_s = info[4][0]
            try:
                addr = ipaddress.ip_address(ip_s)
            except ValueError:
                continue
            if _is_forbidden_ip_obj(addr):
                raise ValueError(f"forbidden webhook resolved IP: {host} -> {ip_s}")


def _format_platform_payload(url: str, title: str, text_body: str, fallback: dict[str, Any]) -> dict[str, Any]:
    """Format payload for Feishu/Lark, DingTalk, WeCom, or generic Webhook receivers."""
    low = (url or "").lower()
    full_text = f"{title}\n{text_body}".strip()
    if "open.feishu.cn" in low or "open.larksuite.com" in low:
        return {"msg_type": "text", "content": {"text": full_text[:4000]}}
    if "oapi.dingtalk.com" in low or "qyapi.weixin.qq.com" in low:
        return {"msgtype": "text", "text": {"content": full_text[:4000]}}
    return fallback


def _post_webhook(
    url: str,
    payload: dict[str, Any],
    *,
    secret_header: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    _check_webhook_url_safe(url)
    headers = {"Content-Type": "application/json", "User-Agent": "asset-graph/0.3"}
    if secret_header:
        headers.update(secret_header)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.post(url, json=payload, headers=headers)
        resp.raise_for_status()
        return {"status": resp.status_code, "ok": True}


def send_webhook_instant(
    webhook_url: str,
    project_name: str,
    events: list[dict[str, Any]],
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Push instant events; coalesce into 1 summary card if batch exceeds 50 events."""
    if not webhook_url or not events:
        return {"sent": 0, "coalesced": False}
    if len(events) > BURST_COALESCE_THRESHOLD:
        counts: dict[str, int] = {}
        for e in events:
            ct = str(e.get("change_type") or "unknown")
            counts[ct] = counts.get(ct, 0) + 1
        top_lines = "\n".join(f"- `{k}`: {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))
        title = f"[asset_graph] {project_name} 爆发汇总 ({len(events)} 条即时信号)"
        generic_payload = {
            "msg_type": "text",
            "title": title,
            "project": project_name,
            "bucket": "instant_coalesced",
            "count": len(events),
            "summary": top_lines,
            "sample_events": events[:5],
        }
        payload = _format_platform_payload(webhook_url, title, top_lines, generic_payload)
        _post_webhook(webhook_url, payload, secret_header=headers)
        return {"sent": 1, "coalesced": True, "event_count": len(events)}

    lines = "\n".join(f"- [{e.get('severity')}] {e.get('change_type')}: {e.get('summary')}" for e in events)
    title = f"[asset_graph] {project_name} 即时信号 ({len(events)})"
    generic_payload = {
        "msg_type": "text",
        "title": title,
        "project": project_name,
        "bucket": "instant",
        "count": len(events),
        "summary": lines,
        "events": events,
    }
    payload = _format_platform_payload(webhook_url, title, lines, generic_payload)
    _post_webhook(webhook_url, payload, secret_header=headers)
    return {"sent": len(events), "coalesced": False, "event_count": len(events)}


def send_webhook_digest(
    webhook_url: str,
    project_name: str,
    events: list[dict[str, Any]],
    *,
    quiet_hours_utc: str | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Send daily_digest summary unless currently inside quiet_hours_utc."""
    if not webhook_url or not events:
        return {"sent": 0, "skipped_quiet": False}
    if in_quiet_hours_utc(quiet_hours_utc):
        return {"sent": 0, "skipped_quiet": True}
    counts: dict[str, int] = {}
    for e in events:
        ct = str(e.get("change_type") or "unknown")
        counts[ct] = counts.get(ct, 0) + 1
    body = "\n".join(f"- `{k}`: {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))
    title = f"[asset_graph] {project_name} 每日巡检摘要 ({len(events)})"
    generic_payload = {
        "msg_type": "text",
        "title": title,
        "project": project_name,
        "bucket": "daily_digest",
        "count": len(events),
        "summary": body,
        "events": events[:30],
    }
    payload = _format_platform_payload(webhook_url, title, body, generic_payload)
    _post_webhook(webhook_url, payload, secret_header=headers)
    return {"sent": len(events), "skipped_quiet": False}


def send_webhook_test(webhook_url: str, project_name: str = "global") -> dict[str, Any]:
    """Send a single lightweight test message verifying Feishu/DingTalk/WeCom/generic Webhook reachability."""
    url = (webhook_url or "").strip()
    _check_webhook_url_safe(url)
    msg = f"[asset_graph] 告警通道连通性测试（项目：{project_name}，时间：{datetime.now(timezone.utc).isoformat()}）"
    generic_payload = {"msg_type": "text", "title": "[asset_graph] Webhook 测试", "project": project_name, "text": msg, "bucket": "test"}
    payload = _format_platform_payload(url, "", msg, generic_payload)
    return _post_webhook(url, payload, timeout=10.0)
