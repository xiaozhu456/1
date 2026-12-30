"""Suppression rules, fingerprint blacklist, data sources, diagnostics, webhook test, and signature rules routes."""

from __future__ import annotations

import socket
import time
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException

from ...plugins.notify import send_webhook_instant, send_webhook_test
from ...rules import RuleValidationError, SignatureRuleEngine
from ...worker import RULES_PATH
from ..auth import require_admin
from ..deps import get_active_rules_path, get_store
from ..schemas import BlacklistReq, RulesUpdateReq, SuppressionReq, WebhookTestReq

router = APIRouter()


# ---- Suppression Rules & Blacklist ----
@router.get("/api/v1/suppression-rules")
def list_suppression(project_id: str | None = None, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_suppression_rules(project_id)


@router.post("/api/v1/suppression-rules")
def create_suppression(req: SuppressionReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    r = store.create_suppression_rule(req.model_dump())
    if req.project_id:
        store.apply_suppression_rules(req.project_id)
    return r


@router.delete("/api/v1/suppression-rules/{rid}")
def delete_suppression(rid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    store = get_store()
    target_pid: str | None = None
    for r in store.list_suppression_rules():
        if r["id"] == rid:
            target_pid = r.get("project_id")
            break
    if not store.delete_suppression_rule(rid):
        raise HTTPException(status_code=404, detail="rule not found")
    if target_pid:
        store.apply_suppression_rules(target_pid)
    else:
        for p in store.list_projects():
            store.apply_suppression_rules(p["id"])
    return {"ok": True}


@router.get("/api/v1/blacklist")
def list_blacklist(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_blacklist()


@router.post("/api/v1/blacklist")
def add_blacklist(req: BlacklistReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return get_store().add_blacklist_entry(req.sig_type, req.sig_value, req.label, req.project_id)


@router.delete("/api/v1/blacklist/{bid}")
def delete_blacklist(bid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not get_store().delete_blacklist(bid):
        raise HTTPException(status_code=404, detail="blacklist entry not found")
    return {"ok": True}


# ---- Sources & Webhook Test ----
@router.get("/api/v1/sources/diagnostics")
def sources_diagnostics(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Zero-secret health matrix for all data sources, Go CLI binaries, and DNS resolution latency."""
    from ...plugins.cli_scanners import detect_cli_tools

    _REQUIRES_KEY = {
        "mapping_fofa": "api_key",
        "mapping_shodan": "api_key",
        "mapping_hunter": "api_key",
        "mapping_quake": "api_key",
        "otx_pdns": "api_key",
        "llm_triage": "api_key",
        "webhook_generic": "webhook_url",
    }
    _KEY_HINTS = {
        "otx_pdns": "需免费 X-OTX-API-KEY（otx.alienvault.com）",
        "mapping_fofa": "需 FOFA API Key（免费额度/付费）",
        "mapping_shodan": "需 Shodan API Key",
        "mapping_hunter": "需奇安信 Hunter API Key",
        "mapping_quake": "需 360 Quake API Key",
        "llm_triage": "需 OpenAI 兼容 API Key",
        "webhook_generic": "需填写飞书/钉钉/企微或通用 Webhook 地址",
        "pdns_generic": "需配置自建 PDNS base_url",
    }
    rows = get_store().list_sources(redact_creds=False)
    items: list[dict[str, Any]] = []
    counts = {"ready": 0, "missing_key": 0, "quota_exhausted": 0, "disabled": 0}
    for s in rows:
        pk = str(s.get("plugin_key") or "")
        enabled = bool(s.get("enabled"))
        cred = s.get("credentials_json") or {}
        cfg = s.get("config_json") or {}
        req_field = _REQUIRES_KEY.get(pk)
        has_key = True
        if req_field:
            has_key = bool(str(cred.get(req_field) or cfg.get(req_field) or "").strip())
        elif pk == "pdns_generic":
            has_key = bool(str(cfg.get("base_url") or "").strip())
        quota = int(s.get("daily_quota") or 0)
        used = int(s.get("used_today") or 0)
        if not enabled:
            health = "disabled"
        elif not has_key:
            health = "missing_key"
        elif quota > 0 and used >= quota:
            health = "quota_exhausted"
        else:
            health = "ready"
        counts[health] += 1
        items.append({
            "plugin_key": pk,
            "display_name": str(s.get("display_name") or pk),
            "enabled": enabled,
            "requires_key": bool(req_field or pk == "pdns_generic"),
            "has_key": has_key,
            "daily_quota": quota,
            "used_today": used,
            "health": health,
            "note": "" if health == "ready" else _KEY_HINTS.get(pk, ""),
        })

    tools_raw = detect_cli_tools()
    tools = [
        {"name": name, "available": bool(info.get("available")), "path": str(info.get("path") or "")}
        for name, info in sorted(tools_raw.items())
    ]

    # Bounded DNS latency check (never blocks >1.5s)
    t0 = time.monotonic()
    dns_ok = False
    dns_err = ""
    try:
        prev_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(1.5)
        try:
            socket.getaddrinfo("example.com", 443, proto=socket.IPPROTO_TCP)
            dns_ok = True
        finally:
            socket.setdefaulttimeout(prev_to)
    except Exception as exc:
        dns_err = f"{type(exc).__name__}"
    dns_ms = int((time.monotonic() - t0) * 1000)

    return {
        "sources": items,
        "tools": tools,
        "dns": {"ok": dns_ok, "latency_ms": dns_ms, "error": dns_err},
        "summary": {
            "ready_sources": counts["ready"],
            "missing_key_sources": counts["missing_key"],
            "quota_exhausted_sources": counts["quota_exhausted"],
            "disabled_sources": counts["disabled"],
            "total_sources": len(items),
            "tools_ready": sum(1 for t in tools if t["available"]),
            "tools_total": len(tools),
        },
    }


@router.get("/api/v1/sources")
def list_sources(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_sources(redact_creds=True)


@router.put("/api/v1/sources/{plugin_key}")
def update_source(plugin_key: str, patch: dict[str, Any], _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    s = get_store().update_source(plugin_key, patch)
    if not s:
        raise HTTPException(status_code=404, detail="source not found")
    return s


@router.post("/api/v1/sources/webhook_generic/test")
def test_webhook(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    src = get_store().get_source("webhook_generic", redact_creds=False)
    if not src:
        raise HTTPException(status_code=404, detail="webhook source not found")
    url = str((src["credentials_json"] or {}).get("webhook_url") or (src["config_json"] or {}).get("webhook_url") or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="webhook_url not configured")
    return send_webhook_instant(url, "test", [{"severity": "info", "change_type": "test_ping", "summary": "asset_graph webhook test ok"}])


@router.post("/api/v1/notifications/test")
def test_webhook_notification(req: WebhookTestReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    url = (req.webhook_url or "").strip()
    if not url:
        src = store.get_source("webhook_generic", redact_creds=False) or {}
        url = str((src.get("config_json") or {}).get("webhook_url") or (src.get("credentials_json") or {}).get("webhook_url") or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="请先填写或保存 webhook_generic 的 Webhook 地址")
    try:
        return send_webhook_test(url, req.project_name)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Webhook 测试失败: {type(exc).__name__}: {exc}")


# ---- Rules Hot Reload ----
@router.get("/api/v1/rules/signatures")
def get_rules(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    p = get_active_rules_path()
    return {"path": str(p), "yaml_text": p.read_text(encoding="utf-8")}


@router.put("/api/v1/rules/signatures")
def update_rules(req: RulesUpdateReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        parsed = yaml.safe_load(req.yaml_text)
        eng = SignatureRuleEngine.from_dict(parsed, run_tests=True)
    except (yaml.YAMLError, RuleValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    RULES_PATH.write_text(req.yaml_text, encoding="utf-8")
    return {"ok": True, "version": eng.version, "rules": len(eng.rules)}


@router.get("/api/v1/system/metrics")
def system_metrics(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Runtime observability metrics: DB totals, 24h run status counts, per-project backoff stats, and Celery queue depths."""
    from ...tasks.common import get_redis

    data = get_store().get_system_metrics()
    queues: dict[str, int] = {}
    try:
        rc = get_redis()
        for qname in ("io_probe", "passive_api", "cpu_parse", "notify"):
            queues[qname] = int(rc.llen(qname))
    except Exception:
        queues = {}
    data["celery_queues"] = queues
    return data
