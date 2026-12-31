"""Scan runs, live scan status, SSE stream, resume/cancel, and unknown reprobe routes."""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select, text

from ...db.pg_models import FrontierItem, ScanRun
from ...models import NodeKind
from ...worker import (
    REDIS_URL,
    _redis_client,
    passive_expand_task,
    recorrelate_task,
    run_scan_task,
)
from ..auth import require_admin
from ..deps import get_store
from ..schemas import RunTriggerReq

router = APIRouter()


@router.get("/api/v1/projects/{pid}/scan-status")
def project_scan_status(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Unified live status showing whether a project is idle or still has active runs/frontier/queues."""
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    p_uuid = uuid.UUID(pid)
    run_counts = {"pending": 0, "running": 0, "completed": 0, "partial_failed": 0, "failed": 0, "cancelled": 0}
    last_finished_at = None
    frontier_active = {"pending": 0, "running": 0}
    rep_alive = 0
    ai_llm = 0
    ai_any = 0
    with store._session() as s:
        for st, cnt in s.execute(
            select(ScanRun.status, func.count()).where(ScanRun.project_id == p_uuid).group_by(ScanRun.status)
        ).all():
            if st in run_counts:
                run_counts[st] = int(cnt)
        lf = s.execute(
            select(func.max(ScanRun.finished_at)).where(ScanRun.project_id == p_uuid, ScanRun.finished_at.is_not(None))
        ).scalar_one_or_none()
        last_finished_at = lf.isoformat() if lf else None
        # Only count frontier items attached to currently active scan_runs (ignore stale orphan rows).
        for st, cnt in s.execute(
            select(FrontierItem.status, func.count())
            .join(ScanRun, FrontierItem.scan_run_id == ScanRun.id)
            .where(
                FrontierItem.project_id == p_uuid,
                ScanRun.status.in_(("pending", "running")),
                FrontierItem.status.in_(("pending", "running")),
            )
            .group_by(FrontierItem.status)
        ).all():
            if st in frontier_active:
                frontier_active[st] = int(cnt)
        rep_row = s.execute(
            text(
                """
                SELECT
                  count(*) AS rep_alive,
                  count(*) FILTER (WHERE props ? 'ai_analysis') AS ai_any,
                  count(*) FILTER (WHERE props->'ai_analysis'->>'mode' = 'llm') AS ai_llm
                FROM nodes
                WHERE project_id = :pid
                  AND kind = 'service'
                  AND in_scope = true
                  AND is_representative = true
                  AND liveness_tier != 'unreachable'
                """
            ),
            {"pid": str(p_uuid)},
        ).mappings().first()
        if rep_row:
            rep_alive = int(rep_row["rep_alive"] or 0)
            ai_any = int(rep_row["ai_any"] or 0)
            ai_llm = int(rep_row["ai_llm"] or 0)

    queues = {"io_probe": 0, "passive_api": 0, "cpu_parse": 0, "notify": 0}
    try:
        rc = _redis_client()
        for q in queues:
            queues[q] = int(rc.llen(q) or 0)
    except Exception:
        pass

    active_running = run_counts["running"] + frontier_active["running"]
    active_pending = run_counts["pending"] + frontier_active["pending"]
    if active_running > 0:
        state = "running"
    elif active_pending > 0:
        state = "queued"
    else:
        state = "idle"
    return {
        "project_id": pid,
        "state": state,
        "is_idle": state == "idle",
        "runs": run_counts,
        "frontier": frontier_active,
        "queues": queues,
        "ai_coverage": {
            "analyzed_llm": ai_llm,
            "analyzed_any": ai_any,
            "representative_alive": rep_alive,
        },
        "last_finished_at": last_finished_at,
    }


@router.get("/api/v1/projects/{pid}/health-diagnostics")
def project_health_diagnostics(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Summarize per-source run health and active blindspots (DNS/JS retry/Tarpit/proxy/stale runs)."""
    from datetime import datetime, timezone

    from ...http_egress import resolve_intel_proxy

    store = get_store()
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")

    runs = store.list_scan_runs(pid, limit=40)
    src_stats: dict[str, dict[str, Any]] = {}
    stale_running = 0
    now_dt = datetime.now(timezone.utc)
    for r in runs:
        st = r.get("stats") or {}
        key = str(st.get("tool") or st.get("source") or ("multi_mapping" if st.get("intent_type") else "main_scan"))
        bucket = src_stats.setdefault(key, {"source": key, "runs": 0, "ok": 0, "failed": 0, "partial": 0, "last_error": ""})
        bucket["runs"] += 1
        status = str(r.get("status") or "")
        if status == "completed":
            bucket["ok"] += 1
        elif status == "partial_failed":
            bucket["partial"] += 1
        elif status == "failed":
            bucket["failed"] += 1
        elif status == "running":
            ts_raw = str(r.get("started_at") or r.get("created_at") or "").strip()
            if ts_raw:
                try:
                    dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                    if (now_dt - dt).total_seconds() > 900:
                        stale_running += 1
                except ValueError:
                    pass
        if r.get("error_summary") and not bucket["last_error"]:
            bucket["last_error"] = str(r.get("error_summary"))[:180]

    js_dns_failed = 0
    js_circuit_open = 0
    hv_js_pending_retry = 0
    _hv_names = ("env-config", "config.js", "runtime", "app-config", "settings.js")
    for jn in store.list_nodes(pid, NodeKind.JS_ASSET):
        pr = jn.get("props") or {}
        fe = str(pr.get("js_fetch_error") or "")
        if fe == "dns_failed":
            js_dns_failed += 1
        elif fe == "circuit_open":
            js_circuit_open += 1
        if fe and not pr.get("http_status") and any(m in jn["canonical_key"].lower() for m in _hv_names):
            if int(pr.get("js_fetch_attempts") or 1) < 3:
                hv_js_pending_retry += 1

    tarpit_hosts: dict[str, int] = {}
    for sn in store.list_nodes(pid, NodeKind.SERVICE):
        pr = sn.get("props") or {}
        if pr.get("tarpit_suspected"):
            h = str(pr.get("host") or sn["canonical_key"]).lower()
            tarpit_hosts[h] = tarpit_hosts.get(h, 0) + 1
    top_tarpit = [
        {"host": h, "folded_services": c}
        for h, c in sorted(tarpit_hosts.items(), key=lambda x: -x[1])[:10]
    ]

    intel_px = resolve_intel_proxy(proj)
    return {
        "project_id": pid,
        "source_health": sorted(src_stats.values(), key=lambda x: (-x["failed"], -x["partial"], x["source"])),
        "blindspots": {
            "js_dns_failed_count": js_dns_failed,
            "js_circuit_open_count": js_circuit_open,
            "high_value_js_pending_retry": hv_js_pending_retry,
            "tarpit_suspected_host_count": len(tarpit_hosts),
            "tarpit_suspected_hosts": top_tarpit,
            "intel_proxy_configured": bool(intel_px),
            "stale_running_runs": stale_running,
        },
    }


@router.get("/api/v1/projects/{pid}/runs")
def list_runs(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_scan_runs(pid)


@router.post("/api/v1/projects/{pid}/templates/apply-defaults")
def apply_default_templates(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, int]:
    return get_store().apply_default_noise_templates(pid)


@router.post("/api/v1/projects/{pid}/runs")
def trigger_run(pid: str, req: RunTriggerReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    if req.mode == "recorrelate":
        task = recorrelate_task.delay(pid)
        return {"mode": "recorrelate", "task_id": task.id}
    if req.mode == "passive_only":
        dom = req.domain or ""
        if not dom:
            raise HTTPException(status_code=400, detail="domain required for passive_only")
        task = passive_expand_task.delay(pid, dom, req.plugin_key or "ct_crtsh", bool(req.auto_enqueue))
        return {"mode": "passive_only", "task_id": task.id, "domain": dom, "auto_enqueue": bool(req.auto_enqueue)}
    run_id = store.create_scan_run(pid, mode=req.mode, trigger_type="manual")
    run_scan_task.delay(run_id, pid, req.mode)
    return {"run_id": run_id, "mode": req.mode, "status": "pending"}


@router.get("/api/v1/runs/{run_id}")
def get_run(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    r = store.get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    r["frontier_counts"] = store.frontier_counts(run_id)
    return r


@router.get("/api/v1/runs/{run_id}/seed-fanout")
def get_seed_fanout(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    r = get_store().get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    return {"run_id": run_id, "seed_fanout": r["seed_fanout"]}


@router.post("/api/v1/runs/{run_id}/resume")
def resume_run(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    r = store.get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    store.reset_running_frontier(run_id)
    run_scan_task.delay(run_id, r["project_id"], r["mode"])
    return {"run_id": run_id, "status": "resumed"}


@router.post("/api/v1/runs/{run_id}/cancel")
async def cancel_run(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    r = store.get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    rc = aioredis.from_url(REDIS_URL, decode_responses=True)
    try:
        await rc.set(f"ag:run:{run_id}:cancel", "1", ex=600)
    finally:
        await rc.aclose()
    cleared = store.cancel_scan_run(run_id)
    return {"run_id": run_id, "cancel_requested": True, "cleared_frontier": cleared}


@router.get("/api/v1/runs/{run_id}/events")
async def stream_run_events(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> StreamingResponse:
    async def _gen():
        store = get_store()
        rc = aioredis.from_url(REDIS_URL, decode_responses=True)
        pubsub = rc.pubsub()
        await pubsub.subscribe(f"ag:run:{run_id}:events")
        try:
            snap = store.get_scan_run(run_id)
            if snap:
                yield f"data: {json.dumps({'type': 'snapshot', 'status': snap['status'], 'requests_used': snap['requests_used'], 'frontier_counts': store.frontier_counts(run_id)}, ensure_ascii=False)}\n\n"
                if snap["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                    return
            for _ in range(300):
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg and msg.get("data"):
                    raw = msg["data"]
                    yield f"data: {raw}\n\n"
                    try:
                        parsed = json.loads(raw)
                        if parsed.get("done"):
                            return
                    except Exception:
                        pass
                else:
                    cur = store.get_scan_run(run_id)
                    if cur and cur["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                        yield f"data: {json.dumps({'type': 'done', 'status': cur['status'], 'requests_used': cur['requests_used'], 'stats': cur['stats'], 'frontier_counts': store.frontier_counts(run_id)}, ensure_ascii=False)}\n\n"
                        return
                    yield ": heartbeat\n\n"
                await asyncio.sleep(0.2)
        finally:
            await pubsub.unsubscribe(f"ag:run:{run_id}:events")
            await pubsub.aclose()
            await rc.aclose()

    return StreamingResponse(_gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/api/v1/projects/{pid}/reprobe-unknown")
def reprobe_unknown_services(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    unknown_svcs = [
        n["canonical_key"] for n in store.list_nodes(pid, NodeKind.SERVICE)
        if n.get("in_scope") and n.get("liveness_tier") == "unknown"
    ][:60]
    if not unknown_svcs:
        return {"queued": 0, "run_id": None}
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
    for u in unknown_svcs:
        store.enqueue_frontier(pid, run_id, "service", u, depth=0, priority=8, source_ref="reprobe_unknown", trigger_reason="reprobe_unknown_manual")
    run_scan_task.delay(run_id, pid, "incremental")
    return {"queued": len(unknown_svcs), "run_id": run_id}
