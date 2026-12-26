"""FastAPI REST API (/api/v1) for asset_graph v2.0-lean."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import redis.asyncio as aioredis
import yaml
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..db.pg_store import PGAssetStore
from ..export import export_csv, export_graph_json, export_loop_samples, export_report_md, export_targets_txt
from ..ingest import load_seeds_from_text
from ..models import FrontierStatus, NodeKind, NodeLifecycle, ScopeStatus, TriageStatus, infer_env_tag, ip_subnet_24, normalize_service_url
from ..plugins.notify import send_webhook_instant
from ..rules import DEFAULT_RULES_PATH, RuleValidationError, SignatureRuleEngine
from ..worker import (
    RAW_ROOT,
    REDIS_URL,
    EXPORT_ROOT,
    RULES_PATH,
    cli_tool_task,
    free_intel_task,
    multi_mapping_task,
    passive_expand_task,
    pivot_mapping_task,
    recorrelate_task,
    run_scan_task,
)
from .auth import issue_token, require_admin, verify_credentials

app = FastAPI(title="asset_graph API (v2.0-lean)", version="0.2.0")
_cors_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


def _store() -> PGAssetStore:
    return PGAssetStore(RAW_ROOT)


def _active_rules_path() -> Path:
    return RULES_PATH if RULES_PATH.exists() else DEFAULT_RULES_PATH


# ---- Pydantic schemas ----
class LoginReq(BaseModel):
    username: str
    password: str


class ProjectCreateReq(BaseModel):
    name: str
    description: str = ""
    allowed_hosts: list[str] = Field(default_factory=lambda: ["*"])
    allowed_cidrs: list[str] = Field(default_factory=list)
    denied_hosts: list[str] = Field(default_factory=list)
    allowed_ports: list[int] | None = None
    allow_private_ips: bool = False
    verify_tls: bool = True
    schedule_cron: str | None = None
    quiet_hours_utc: str | None = None
    max_qps: int = 5
    max_requests_per_service: int = 40
    max_daily_requests: int = 8000
    max_depth: int = 2
    raw_retention_days: int = 30
    policy_json: dict[str, Any] = Field(default_factory=dict)


class NodePatchReq(BaseModel):
    triage_status: TriageStatus | None = None
    tags: list[str] | None = None
    starred: bool | None = None
    user_note: str | None = None
    lifecycle: NodeLifecycle | None = None


class ClusterSplitReq(BaseModel):
    node_ids: list[str]


class ClusterMergeReq(BaseModel):
    cluster_ids: list[str]
    representative_node_id: str | None = None


class PivotReq(BaseModel):
    plugin_key: str = "mapping_fofa"
    query: str
    auto_enqueue: bool = False


class MultiMappingReq(BaseModel):
    plugins: list[str] = Field(default_factory=list)
    intent_type: str = "domain"
    value: str = ""
    auto_enqueue: bool = False


class RunTriggerReq(BaseModel):
    mode: str = "incremental"
    domain: str | None = None
    plugin_key: str | None = None
    auto_enqueue: bool = False


class ImportTextReq(BaseModel):
    fmt: str = "auto"
    content: str
    source_name: str = "paste"
    auto_run: bool = False


class SuppressionReq(BaseModel):
    project_id: str | None = None
    name: str
    enabled: bool = True
    match_json: dict[str, Any]
    action: str = "hide_in_default"


class BlacklistReq(BaseModel):
    project_id: str | None = None
    sig_type: str
    sig_value: str
    label: str




class CliToolRunReq(BaseModel):
    tool: str
    target: str = ""
    ports: str = "top-100"
    depth: int = 2
    auto_enqueue: bool = True


class FreeIntelRunReq(BaseModel):
    source: str
    target: str = ""
    auto_enqueue: bool = False


class RulesUpdateReq(BaseModel):
    yaml_text: str


# ---- Health & Auth ----
@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    store = _store()
    _ = store.list_projects()
    return {"status": "ok", "version": "2.0-lean"}


@app.post("/api/v1/auth/login")
def login(req: LoginReq, response: Response) -> dict[str, Any]:
    if not verify_credentials(req.username, req.password):
        raise HTTPException(status_code=401, detail="invalid credentials")
    tok = issue_token(req.username)
    response.set_cookie("ag_token", tok, httponly=True, samesite="lax", max_age=86400 * 7)
    return {"token": tok, "username": req.username}


@app.post("/api/v1/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie("ag_token")
    return {"ok": True}


@app.get("/api/v1/auth/me")
def me(user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return {"username": user["sub"]}


# ---- Projects ----
@app.get("/api/v1/projects")
def list_projects(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_projects()


@app.post("/api/v1/projects")
def create_project(req: ProjectCreateReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        return _store().create_project(req.model_dump(exclude_none=True))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/projects/{pid}")
def get_project(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    p = _store().get_project(pid)
    if not p:
        raise HTTPException(status_code=404, detail="project not found")
    return p


@app.patch("/api/v1/projects/{pid}")
def update_project(pid: str, patch: dict[str, Any], _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    p = _store().update_project(pid, patch)
    if not p:
        raise HTTPException(status_code=404, detail="project not found")
    return p


@app.delete("/api/v1/projects/{pid}")
def delete_project(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not _store().delete_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    return {"ok": True}


@app.get("/api/v1/projects/{pid}/overview")
def project_overview(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return _store().project_overview(pid)


# ---- Multi-format Imports ----
def _ingest_seeds_into_project(store: PGAssetStore, pid: str, content: str, source_name: str, fmt: str, auto_run: bool) -> dict[str, Any]:
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")
    from ..guardrail import AssetScopeGuard
    from ..worker import _scope_from_project, passive_expand_task

    guard = AssetScopeGuard(_scope_from_project(proj))
    seeds = load_seeds_from_text(content, source_name=source_name, fmt=fmt)
    run_id = store.create_scan_run(pid, mode="full", trigger_type="import") if auto_run else None
    counts = {"in_scope": 0, "out_of_scope_clue": 0, "denied": 0}
    wildcard_domains: list[str] = []
    for s in seeds:
        is_shadow = s.source in ("client_import", "wayback_import")
        if s.kind == NodeKind.SERVICE:
            if s.value.startswith("udp://"):
                st = guard.classify_host(str(s.extra_props.get("host") or ""))
                store.upsert_node(pid, NodeKind.SERVICE, s.value, protocol="udp", scope_status=st, source=s.source, props_patch=dict(s.extra_props))
                counts[st.value] += 1
                continue
            st = guard.classify_url(s.value)
            svc_key, host, port, _ = normalize_service_url(s.value)
            store.upsert_node(pid, NodeKind.SERVICE, svc_key, scope_status=st, source=s.source, is_shadow_candidate=True if is_shadow else None, props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host), **s.extra_props})
            if run_id and st == ScopeStatus.IN_SCOPE:
                store.enqueue_frontier(pid, run_id, "service", svc_key, depth=0, priority=10, source_ref=s.evidence_ref, trigger_reason=f"{s.source}_seed")
        elif s.kind == NodeKind.IP:
            st = guard.classify_ip(s.value)
            store.upsert_node(pid, NodeKind.IP, s.value, scope_status=st, source=s.source, props_patch={"subnet_24": ip_subnet_24(s.value), **s.extra_props})
            if run_id and st == ScopeStatus.IN_SCOPE and s.source != "portscan_import":
                store.enqueue_frontier(pid, run_id, "domain", s.value, depth=0, priority=5, source_ref=s.evidence_ref, trigger_reason=f"{s.source}_seed")
        else:
            st = guard.classify_host(s.value)
            store.upsert_node(pid, NodeKind.DOMAIN, s.value, scope_status=st, source=s.source, props_patch={"env_tag": infer_env_tag(s.value), **s.extra_props})
            if s.extra_props.get("is_wildcard_seed") and st == ScopeStatus.IN_SCOPE:
                wildcard_domains.append(s.value)
            if run_id and st == ScopeStatus.IN_SCOPE:
                store.enqueue_frontier(pid, run_id, "domain", s.value, depth=0, priority=8, source_ref=s.evidence_ref, trigger_reason=f"{s.source}_seed")
        counts[st.value] += 1
    wildcard_expanded = 0
    subfinder_triggered = 0
    if auto_run and wildcard_domains:
        uniq_wd = list(dict.fromkeys(wildcard_domains))
        ct_src = store.get_source("ct_crtsh", redact_creds=True)
        if ct_src and ct_src.get("enabled"):
            for wd in uniq_wd:
                passive_expand_task.delay(pid, wd, "ct_crtsh", True)
                wildcard_expanded += 1
        if bool((proj.get("policy_json") or {}).get("auto_cli_tools", True)):
            from ..plugins.cli_scanners import detect_cli_tools

            if detect_cli_tools().get("subfinder", {}).get("available"):
                for wd in uniq_wd:
                    sf_run = store.create_scan_run(pid, mode="passive_only", trigger_type="import")
                    cli_tool_task.delay(sf_run, pid, "subfinder", wd, {"timeout": 120, "from_auto_cli": True}, True)
                    subfinder_triggered += 1
    if run_id:
        run_scan_task.delay(run_id, pid, "full")
    return {"imported": len(seeds), "scope_counts": counts, "run_id": run_id, "wildcard_domains": list(dict.fromkeys(wildcard_domains)), "wildcard_expanded": wildcard_expanded, "subfinder_triggered": subfinder_triggered}


@app.post("/api/v1/projects/{pid}/imports")
async def import_seeds_file(
    pid: str,
    fmt: str = Form("auto"),
    auto_run: bool = Form(False),
    file: UploadFile = File(...),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    raw = await file.read()
    text = raw.decode("utf-8", errors="replace")
    return _ingest_seeds_into_project(_store(), pid, text, file.filename or "upload", fmt, auto_run)


@app.post("/api/v1/projects/{pid}/import/client-package")
async def import_client_package(
    pid: str,
    auto_run: bool = Form(False),
    file: UploadFile = File(...),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    """Parse an uploaded APK / AAB / IPA / ZIP / unencrypted .wxapkg in memory and ingest discovered domains/URLs."""
    from ..plugins.client_extractor import MAX_UPLOAD_BYTES, extract_client_package
    from ..worker import _scope_from_project

    store = _store()
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"文件超过大小上限 ({MAX_UPLOAD_BYTES // (1024 * 1024)} MiB)")
    try:
        parsed = extract_client_package(file.filename or "package.zip", raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    guard = AssetScopeGuard(_scope_from_project(proj))
    seeds = parsed.pop("seeds", [])
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="import") if auto_run and seeds else None
    counts = {"in_scope": 0, "out_of_scope_clue": 0, "denied": 0}
    for s in seeds:
        if s.kind == NodeKind.SERVICE:
            st = guard.classify_url(s.value)
            svc_key, host, port, _ = normalize_service_url(s.value)
            store.upsert_node(
                pid, NodeKind.SERVICE, svc_key, scope_status=st, source=s.source,
                is_shadow_candidate=True,
                props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host), **s.extra_props},
            )
            if run_id and st == ScopeStatus.IN_SCOPE:
                store.enqueue_frontier(pid, run_id, "service", svc_key, depth=0, priority=10, source_ref=s.evidence_ref, trigger_reason="client_pkg_seed")
        else:
            st = guard.classify_host(s.value)
            store.upsert_node(
                pid, NodeKind.DOMAIN, s.value, scope_status=st, source=s.source,
                is_shadow_candidate=True,
                props_patch={"env_tag": infer_env_tag(s.value), **s.extra_props},
            )
            if run_id and st == ScopeStatus.IN_SCOPE:
                store.enqueue_frontier(pid, run_id, "domain", s.value, depth=0, priority=8, source_ref=s.evidence_ref, trigger_reason="client_pkg_seed")
        counts[st.value] += 1
    if run_id:
        run_scan_task.delay(run_id, pid, "incremental")
    return {
        **parsed,
        "imported": len(seeds),
        "scope_counts": counts,
        "run_id": run_id,
    }


@app.post("/api/v1/projects/{pid}/imports/text")
def import_seeds_raw(pid: str, req: ImportTextReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return _ingest_seeds_into_project(_store(), pid, req.content, req.source_name, req.fmt, req.auto_run)


# ---- Runs, SSE, Resume, Seed Fanout ----
@app.get("/api/v1/projects/{pid}/scan-status")
def project_scan_status(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Unified live status showing whether a project is idle or still has active runs/frontier/queues."""
    import uuid as _uuid
    from sqlalchemy import func, select, text
    from ..db.pg_models import FrontierItem, Node, ScanRun
    from ..worker import _redis_client

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    p_uuid = _uuid.UUID(pid)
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


@app.get("/api/v1/projects/{pid}/runs")
def list_runs(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_scan_runs(pid)


@app.post("/api/v1/projects/{pid}/templates/apply-defaults")
def apply_default_templates(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, int]:
    return _store().apply_default_noise_templates(pid)


@app.post("/api/v1/projects/{pid}/runs")
def trigger_run(pid: str, req: RunTriggerReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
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


@app.get("/api/v1/runs/{run_id}")
def get_run(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
    r = store.get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    r["frontier_counts"] = store.frontier_counts(run_id)
    return r


@app.get("/api/v1/runs/{run_id}/seed-fanout")
def get_seed_fanout(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    r = _store().get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    return {"run_id": run_id, "seed_fanout": r["seed_fanout"]}


@app.post("/api/v1/runs/{run_id}/resume")
def resume_run(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
    r = store.get_scan_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    store.reset_running_frontier(run_id)
    run_scan_task.delay(run_id, r["project_id"], r["mode"])
    return {"run_id": run_id, "status": "resumed"}


@app.post("/api/v1/runs/{run_id}/cancel")
async def cancel_run(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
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


@app.get("/api/v1/runs/{run_id}/events")
async def stream_run_events(run_id: str, _user: dict[str, Any] = Depends(require_admin)) -> StreamingResponse:
    async def _gen():
        store = _store()
        rc = aioredis.from_url(REDIS_URL, decode_responses=True)
        pubsub = rc.pubsub()
        await pubsub.subscribe(f"ag:run:{run_id}:events")
        try:
            # Emit initial snapshot immediately so client gets instant feedback.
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
                    # Periodic heartbeat & completion check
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


# ---- Nodes, Triage, JS Diff, Pivot ----
@app.get("/api/v1/projects/{pid}/nodes")
def list_nodes(
    pid: str,
    kind: str | None = None,
    in_scope: bool | None = None,
    lifecycle: str | None = None,
    liveness_tier: str | None = None,
    status_class: str | None = None,
    asset_category: str | None = None,
    side_tag: str | None = None,
    auth_scheme: str | None = None,
    is_shadow_candidate: bool | None = None,
    triage_status: str | None = None,
    min_legacy_score: int | None = None,
    min_score: int | None = None,
    only_rep: bool = False,
    hide_suppressed: bool = True,
    include_inferred: bool = False,
    has_openapi_or_sourcemap: bool = False,
    has_customization: bool = False,
    auth_outlier: bool = False,
    edge_side_site: bool = False,
    non_cdn_vuln_ip: bool = False,
    ai_high_risk: bool = False,
    ai_risk_tag: str | None = None,
    has_js_secrets: bool = False,
    tarpit_suspected: bool = False,
    hide_tarpit: bool = False,
    subnet_24: str | None = None,
    q: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    filters = {
        "kind": kind, "in_scope": in_scope, "lifecycle": lifecycle,
        "liveness_tier": liveness_tier, "status_class": status_class,
        "asset_category": asset_category, "side_tag": side_tag,
        "auth_scheme": auth_scheme, "is_shadow_candidate": is_shadow_candidate,
        "triage_status": triage_status, "min_legacy_score": min_legacy_score,
        "min_score": min_score, "only_rep": only_rep,
        "hide_suppressed": hide_suppressed, "include_inferred": include_inferred,
        "has_openapi_or_sourcemap": has_openapi_or_sourcemap,
        "has_customization": has_customization, "auth_outlier": auth_outlier,
        "edge_side_site": edge_side_site, "non_cdn_vuln_ip": non_cdn_vuln_ip,
        "ai_high_risk": ai_high_risk, "ai_risk_tag": ai_risk_tag, "has_js_secrets": has_js_secrets,
        "tarpit_suspected": tarpit_suspected, "hide_tarpit": hide_tarpit,
        "subnet_24": subnet_24, "q": q, "limit": limit, "offset": offset,
    }
    items, total = _store().query_nodes(pid, filters)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.get("/api/v1/nodes/{nid}")
def get_node_detail(nid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
    n = store.get_node(nid)
    if not n:
        raise HTTPException(status_code=404, detail="node not found")
    n["observations"] = store.list_observations(nid, limit=30)
    if n["kind"] == NodeKind.JS_ASSET.value:
        n["js_diff"] = store.get_js_diff(nid)
    elif n["kind"] == NodeKind.SERVICE.value:
        linked: list[dict[str, Any]] = []
        edges = store.list_edges(n["project_id"])
        js_ids = [e["dst_id"] for e in edges if e["src_id"] == nid and e["rel"] == "loads_js"]
        for jid in dict.fromkeys(js_ids):
            jn = store.get_node(jid)
            if not jn:
                continue
            jd = store.get_js_diff(jid)
            linked.append(
                {
                    "js_node_id": jid,
                    "js_url": jn["canonical_key"],
                    **jd,
                }
            )
        n["linked_js_diffs"] = linked
    return n


@app.patch("/api/v1/nodes/{nid}")
def patch_node(nid: str, req: NodePatchReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    n = _store().patch_node_user_fields(
        nid,
        triage_status=req.triage_status,
        tags=req.tags,
        starred=req.starred,
        user_note=req.user_note,
        lifecycle=req.lifecycle,
    )
    if not n:
        raise HTTPException(status_code=404, detail="node not found")
    return n


@app.get("/api/v1/nodes/{nid}/js-diff")
def get_js_diff(nid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return _store().get_js_diff(nid)


@app.post("/api/v1/nodes/{nid}/pivot")
def pivot_node(nid: str, req: PivotReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
    n = store.get_node(nid)
    if not n:
        raise HTTPException(status_code=404, detail="node not found")
    run_id = store.create_scan_run(n["project_id"], mode="pivot_mapping", trigger_type="manual")
    if req.plugin_key == "__all__":
        task = multi_mapping_task.delay(run_id, n["project_id"], [], "raw", req.query, bool(req.auto_enqueue))
        return {"run_id": run_id, "task_id": task.id, "plugin_key": "__all__", "query": req.query}
    task = pivot_mapping_task.delay(n["project_id"], req.plugin_key, req.query, run_id, bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "plugin_key": req.plugin_key, "query": req.query}


# ---- Clusters, Subnets, Graph ----
@app.get("/api/v1/projects/{pid}/clusters")
def list_clusters(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_clusters(pid)


@app.post("/api/v1/clusters/{cid}/split")
def split_cluster(cid: str, req: ClusterSplitReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        new_cid = _store().split_cluster(cid, req.node_ids)
        return {"new_cluster_id": new_cid, "manual_locked": True}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/clusters/merge")
def merge_clusters(req: ClusterMergeReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        cid = _store().merge_clusters(req.cluster_ids, req.representative_node_id)
        return {"cluster_id": cid, "manual_locked": True}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/projects/{pid}/subnets")
def list_subnets(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_subnets(pid)


@app.get("/api/v1/projects/{pid}/graph")
def get_graph(
    pid: str,
    center: str | None = None,
    hops: int = Query(1, ge=1, le=2),
    rels: str | None = None,
    limit: int = Query(200, ge=1, le=200),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    rel_list = [r.strip() for r in rels.split(",") if r.strip()] if rels else None
    return _store().get_subgraph(pid, center_node_id=center, hops=hops, rels=rel_list, limit=limit)


# ---- Changes & Overlaps ----
@app.get("/api/v1/projects/{pid}/changes")
def list_changes(
    pid: str,
    digest_bucket: str | None = None,
    acknowledged: bool | None = None,
    limit: int = Query(200, ge=1, le=500),
    _user: dict[str, Any] = Depends(require_admin),
) -> list[dict[str, Any]]:
    return _store().list_changes(pid, digest_bucket=digest_bucket, acknowledged=acknowledged, limit=limit)


@app.post("/api/v1/changes/{cid}/ack")
def ack_change(cid: int, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not _store().ack_change(cid):
        raise HTTPException(status_code=404, detail="change not found")
    return {"ok": True}


@app.get("/api/v1/overlaps")
def list_overlaps(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_overlaps()


# ---- Suppression Rules & Blacklist ----
@app.get("/api/v1/suppression-rules")
def list_suppression(project_id: str | None = None, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_suppression_rules(project_id)


@app.post("/api/v1/suppression-rules")
def create_suppression(req: SuppressionReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
    r = store.create_suppression_rule(req.model_dump())
    if req.project_id:
        store.apply_suppression_rules(req.project_id)
    return r


@app.delete("/api/v1/suppression-rules/{rid}")
def delete_suppression(rid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not _store().delete_suppression_rule(rid):
        raise HTTPException(status_code=404, detail="rule not found")
    return {"ok": True}


@app.get("/api/v1/blacklist")
def list_blacklist(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_blacklist()


@app.post("/api/v1/blacklist")
def add_blacklist(req: BlacklistReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return _store().add_blacklist_entry(req.sig_type, req.sig_value, req.label, req.project_id)


@app.delete("/api/v1/blacklist/{bid}")
def delete_blacklist(bid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not _store().delete_blacklist(bid):
        raise HTTPException(status_code=404, detail="blacklist entry not found")
    return {"ok": True}


# ---- Sources & Webhook Test ----
@app.get("/api/v1/sources/diagnostics")
def sources_diagnostics(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Zero-secret health matrix for all data sources, Go CLI binaries, and DNS resolution latency."""
    import socket
    import time
    from ..plugins.cli_scanners import detect_cli_tools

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
    rows = _store().list_sources(redact_creds=False)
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


@app.get("/api/v1/sources")
def list_sources(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return _store().list_sources(redact_creds=True)


@app.put("/api/v1/sources/{plugin_key}")
def update_source(plugin_key: str, patch: dict[str, Any], _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    s = _store().update_source(plugin_key, patch)
    if not s:
        raise HTTPException(status_code=404, detail="source not found")
    return s


@app.post("/api/v1/sources/webhook_generic/test")
def test_webhook(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    src = _store().get_source("webhook_generic", redact_creds=False)
    if not src:
        raise HTTPException(status_code=404, detail="webhook source not found")
    url = str((src["credentials_json"] or {}).get("webhook_url") or (src["config_json"] or {}).get("webhook_url") or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="webhook_url not configured")
    return send_webhook_instant(url, "test", [{"severity": "info", "change_type": "test_ping", "summary": "asset_graph webhook test ok"}])


# ---- Rules Hot Reload ----
@app.get("/api/v1/rules/signatures")
def get_rules(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    p = _active_rules_path()
    return {"path": str(p), "yaml_text": p.read_text(encoding="utf-8")}


@app.put("/api/v1/rules/signatures")
def update_rules(req: RulesUpdateReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        parsed = yaml.safe_load(req.yaml_text)
        eng = SignatureRuleEngine.from_dict(parsed, run_tests=True)
    except (yaml.YAMLError, RuleValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    RULES_PATH.write_text(req.yaml_text, encoding="utf-8")
    return {"ok": True, "version": eng.version, "rules": len(eng.rules)}




# ---- Optional Go CLI Recon Tools (subfinder / naabu / katana) ----
@app.get("/api/v1/tools")
def list_cli_tools(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..plugins.cli_scanners import detect_cli_tools

    return detect_cli_tools()


@app.post("/api/v1/projects/{pid}/tools/run")
def run_cli_tool(pid: str, req: CliToolRunReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..plugins.cli_scanners import detect_cli_tools

    tool = req.tool.strip().lower()
    if tool not in ("subfinder", "naabu", "katana", "udp", "fingerprintx", "gau", "httpx"):
        raise HTTPException(status_code=400, detail="tool must be subfinder, naabu, katana, udp, fingerprintx, gau, or httpx")
    tools = detect_cli_tools()
    if tool != "udp" and not tools.get(tool, {}).get("available"):
        raise HTTPException(status_code=400, detail=f"{tool} binary is not installed in container")
    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    mode = "passive_only" if tool in ("subfinder", "gau") else "incremental"
    run_id = store.create_scan_run(pid, mode=mode, trigger_type="manual")
    task = cli_tool_task.delay(run_id, pid, tool, req.target.strip(), {"ports": req.ports, "depth": req.depth}, bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "tool": tool}




class EdgePromoteReq(BaseModel):
    node_ids: list[str]
    run_scan: bool = True


@app.post("/api/v1/projects/{pid}/edge/promote")
def promote_edge_nodes(pid: str, req: EdgePromoteReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Promote detached same-cert/mapping/portscan edge services into project scope and optionally probe them."""
    import ipaddress
    from urllib.parse import urlsplit
    from ..models import ScopeStatus, normalize_domain, normalize_ip
    from ..worker import run_scan_task

    store = _store()
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")
    node_ids = list(dict.fromkeys(str(x).strip() for x in (req.node_ids or []) if str(x).strip()))[:50]
    if not node_ids:
        raise HTTPException(status_code=400, detail="node_ids required")

    allowed_hosts = list(proj.get("allowed_hosts") or [])
    allowed_cidrs = list(proj.get("allowed_cidrs") or [])
    allowed_ports = list(proj.get("allowed_ports") or [])
    denied_hosts = set(proj.get("denied_hosts") or [])
    promoted: list[str] = []
    skipped: list[dict[str, str]] = []
    fake_net = ipaddress.ip_network("198.18.0.0/15")

    for nid in node_ids:
        node = store.get_node(nid)
        if not node or str(node.get("project_id")) != str(pid) or node.get("kind") != NodeKind.SERVICE.value:
            skipped.append({"id": nid, "reason": "not_found_or_not_service"})
            continue
        url = str(node["canonical_key"])
        parts = urlsplit(url if "://" in url else f"https://{url}")
        host = (parts.hostname or "").strip().lower()
        port = parts.port or (443 if (parts.scheme or "").lower() == "https" else 80)
        ip_norm = normalize_ip(host)
        if ip_norm:
            addr = ipaddress.ip_address(ip_norm)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or (addr.version == 4 and addr in fake_net):
                skipped.append({"id": nid, "reason": f"forbidden_ip:{ip_norm}"})
                continue
            cidr = f"{ip_norm}/32" if addr.version == 4 else f"{ip_norm}/128"
            if cidr not in allowed_cidrs:
                allowed_cidrs.append(cidr)
        else:
            dom = normalize_domain(host)
            if not dom or dom in denied_hosts:
                skipped.append({"id": nid, "reason": f"invalid_or_denied:{host}"})
                continue
            if dom not in allowed_hosts:
                allowed_hosts.append(dom)
        if allowed_ports and port not in allowed_ports:
            allowed_ports.append(port)
        store.upsert_node(
            pid, NodeKind.SERVICE, url,
            scope_status=ScopeStatus.IN_SCOPE,
            source="edge_promote",
            props_patch={"promoted_from_edge": True},
        )
        promoted.append(url)

    if promoted:
        store.update_project(pid, {
            "allowed_hosts": allowed_hosts,
            "allowed_cidrs": allowed_cidrs,
            "allowed_ports": allowed_ports,
        })
    queued_run_id: str | None = None
    if req.run_scan and promoted:
        queued_run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
        for u in dict.fromkeys(promoted):
            store.enqueue_frontier(pid, queued_run_id, "service", u, depth=0, priority=9, source_ref="edge_promote", trigger_reason="edge_promote_manual")
        run_scan_task.delay(queued_run_id, pid, "incremental")
    return {
        "promoted_count": len(promoted),
        "promoted": promoted,
        "skipped": skipped,
        "queued_run_id": queued_run_id,
    }


@app.post("/api/v1/projects/{pid}/ai-triage")
def trigger_ai_triage(
    pid: str,
    top_n: int = Query(10, ge=1, le=30),
    node_id: str | None = Query(None),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    from ..worker import ai_triage_task

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="passive_only", trigger_type="manual")
    store.update_scan_run(run_id, status="pending", stats={"source": "ai_triage", "top_n": top_n, "node_id": node_id})
    task = ai_triage_task.delay(pid, top_n=top_n, node_id=node_id, skip_analyzed=False, run_id=run_id)
    return {"run_id": run_id, "task_id": task.id, "project_id": pid, "top_n": top_n, "node_id": node_id}


class LlmProbeReq(BaseModel):
    api_base: str = ""
    api_key: str = ""
    model: str = ""


def _resolve_llm_probe_cfg(store: PGAssetStore, req: LlmProbeReq) -> tuple[str, str, str]:
    import ipaddress
    from urllib.parse import urlparse

    src = store.get_source("llm_triage", redact_creds=False) or {}
    cfg = src.get("config_json") or {}
    saved_key = str((src.get("credentials_json") or {}).get("api_key") or "").strip()
    saved_base = str(cfg.get("api_base") or cfg.get("base_url") or os.environ.get("AG_LLM_API_BASE") or "https://api.openai.com/v1").strip()
    saved_model = str(cfg.get("model") or os.environ.get("AG_LLM_MODEL") or "gpt-4o-mini").strip()

    raw_key = req.api_key.strip()
    if not raw_key or set(raw_key) <= {"*", "•"} or "***" in raw_key:
        eff_key = saved_key or os.environ.get("AG_LLM_API_KEY", "").strip()
    else:
        eff_key = raw_key
    eff_base = (req.api_base.strip() or saved_base).rstrip("/")
    for suffix in ("/chat/completions", "/models"):
        if eff_base.endswith(suffix):
            eff_base = eff_base[: -len(suffix)].rstrip("/")
    eff_model = req.model.strip() or saved_model

    parsed = urlparse(eff_base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="接口地址必须以 http:// 或 https:// 开头")
    host = parsed.hostname.strip().lower()
    if host == "169.254.169.254":
        raise HTTPException(status_code=400, detail="禁止访问云元数据地址 169.254.169.254")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local:
            raise HTTPException(status_code=400, detail="禁止访问链路本地地址 (169.254.0.0/16)")
    except ValueError:
        pass
    return eff_base, eff_key, eff_model


@app.post("/api/v1/ai-triage/models")
def list_llm_models(req: LlmProbeReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    import urllib.error
    import urllib.request

    eff_base, eff_key, _ = _resolve_llm_probe_cfg(_store(), req)
    headers = {"Accept": "application/json", "User-Agent": "asset-graph/0.2"}
    if eff_key:
        headers["Authorization"] = f"Bearer {eff_key}"
    http_req = urllib.request.Request(f"{eff_base}/models", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(http_req, timeout=10) as resp:
            raw = resp.read(2 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = (exc.read(512) or b"").decode("utf-8", errors="replace")
        raise HTTPException(status_code=502, detail=f"获取模型列表失败 (HTTP {exc.code}): {body[:160]}")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"无法连接模型服务：{type(exc).__name__}: {exc}")

    items_raw = data.get("data") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    seen: set[str] = set()
    models: list[dict[str, Any]] = []
    for item in items_raw or []:
        if isinstance(item, str):
            mid = item.strip()
            meta: dict[str, Any] = {}
        elif isinstance(item, dict):
            mid = str(item.get("id") or item.get("name") or "").strip()
            meta = item
        else:
            continue
        if not mid or mid in seen:
            continue
        seen.add(mid)
        ctx_len = meta.get("context_length") or meta.get("max_model_len") or meta.get("context_window") or None
        models.append({
            "id": mid,
            "owned_by": str(meta.get("owned_by") or "")[:40],
            "context_length": int(ctx_len) if str(ctx_len).isdigit() else None,
        })
    models.sort(key=lambda x: x["id"].lower())
    return {"ok": True, "api_base": eff_base, "count": len(models), "models": models}


@app.post("/api/v1/ai-triage/test")
def test_llm_connection(req: LlmProbeReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    import time
    import urllib.error
    import urllib.request

    eff_base, eff_key, eff_model = _resolve_llm_probe_cfg(_store(), req)
    headers = {"Content-Type": "application/json", "User-Agent": "asset-graph/0.2"}
    if eff_key:
        headers["Authorization"] = f"Bearer {eff_key}"
    payload = {
        "model": eff_model,
        "messages": [{"role": "user", "content": "reply ok"}],
        "max_tokens": 8,
        "temperature": 0,
    }
    http_req = urllib.request.Request(
        f"{eff_base}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(http_req, timeout=15) as resp:
            raw = resp.read(512 * 1024)
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = (exc.read(512) or b"").decode("utf-8", errors="replace")
        raise HTTPException(status_code=502, detail=f"检测失败 (HTTP {exc.code}): {body[:160]}")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"连接失败：{type(exc).__name__}: {exc}")
    latency_ms = int((time.perf_counter() - t0) * 1000)
    reply = str((((data.get("choices") or [{}])[0].get("message") or {}).get("content")) or "").strip()[:80]
    return {"ok": True, "model": eff_model, "latency_ms": latency_ms, "reply": reply}


@app.get("/api/v1/ai-triage/status")
def ai_triage_status(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = _store()
    src = store.get_source("llm_triage", redact_creds=False) or {}
    cfg = src.get("config_json") or {}
    src_key = str((src.get("credentials_json") or {}).get("api_key") or "").strip()
    if src.get("enabled") and src_key:
        return {
            "configured": True,
            "source": "settings",
            "enabled": True,
            "api_base": str(cfg.get("api_base") or cfg.get("base_url") or "https://api.openai.com/v1"),
            "model": str(cfg.get("model") or "gpt-4o-mini"),
        }
    env_key = os.environ.get("AG_LLM_API_KEY", "").strip()
    if env_key:
        return {
            "configured": True,
            "source": "env",
            "enabled": True,
            "api_base": os.environ.get("AG_LLM_API_BASE", "https://api.openai.com/v1"),
            "model": os.environ.get("AG_LLM_MODEL", "gpt-4o-mini"),
        }
    return {
        "configured": False,
        "source": "offline",
        "enabled": bool(src.get("enabled")),
        "api_base": str(cfg.get("api_base") or cfg.get("base_url") or "https://api.openai.com/v1"),
        "model": str(cfg.get("model") or "gpt-4o-mini"),
    }


@app.get("/api/v1/projects/{pid}/ai-triage/results")
def ai_triage_results(
    pid: str,
    limit: int = Query(30, ge=1, le=100),
    _user: dict[str, Any] = Depends(require_admin),
) -> list[dict[str, Any]]:
    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    rows = []
    for n in store.list_nodes(pid, NodeKind.SERVICE):
        ai = (n.get("props") or {}).get("ai_analysis")
        if not isinstance(ai, dict) or not ai.get("summary"):
            continue
        rows.append({
            "id": n["id"],
            "url": n["canonical_key"],
            "priority_score": int(n.get("priority_score") or 0),
            "liveness_tier": n.get("liveness_tier"),
            "status_class": n.get("status_class"),
            "ai_analysis": ai,
        })
    rows.sort(key=lambda x: (str(x["ai_analysis"].get("analyzed_at") or ""), x["priority_score"]), reverse=True)
    return rows[:limit]


# ---- Free Keyless Intel & Local Search Dorks ----
@app.get("/api/v1/projects/{pid}/dorks")
def get_project_dorks(pid: str, domain: str = Query(""), _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..models import normalize_domain
    from ..plugins.free_intel import build_dork_queries

    store = _store()
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")
    domains: list[str] = []
    if domain.strip():
        d = normalize_domain(domain.lstrip("*."))
        if d:
            domains.append(d)
    else:
        for h in (proj.get("allowed_hosts") or []):
            s = str(h).strip()
            if s.startswith("*."):
                d = normalize_domain(s[2:])
                if d and d not in domains:
                    domains.append(d)
            elif s and not s.startswith(("http://", "https://")):
                d = normalize_domain(s)
                if d and "." in d and d not in domains:
                    domains.append(d)
        if not domains:
            for n in store.list_nodes(pid, NodeKind.DOMAIN):
                if n.get("in_scope"):
                    parts = n["canonical_key"].split(".")
                    if len(parts) >= 2:
                        d = ".".join(parts[-2:])
                        if d not in domains:
                            domains.append(d)
        domains = domains[:5]
    items: list[dict[str, str]] = []
    for dom in domains:
        for q in build_dork_queries(dom):
            items.append({**q, "domain": dom})
    return {"domains": domains, "items": items}


@app.post("/api/v1/projects/{pid}/free-intel/run")
def run_free_intel(pid: str, req: FreeIntelRunReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    src = req.source.strip().lower()
    if src not in ("internetdb", "urlscan", "otx_pdns"):
        raise HTTPException(status_code=400, detail="source must be internetdb, urlscan, or otx_pdns")
    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="passive_only", trigger_type="manual")
    task = free_intel_task.delay(run_id, pid, src, req.target.strip(), bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "source": src}


# ---- Multi-Engine Mapping Expansion ----
@app.get("/api/v1/projects/{pid}/mapping/queries")
def preview_mapping_queries(
    pid: str,
    intent_type: str = Query("domain", pattern="^(domain|cert|favicon|title|ip|raw)$"),
    value: str = Query(""),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    from ..plugins.mapping import MAPPING_PLUGINS, build_mapping_queries

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    queries = build_mapping_queries(intent_type, value) if value.strip() else {}
    sources = {s["plugin_key"]: s for s in store.list_sources(redact_creds=True)}
    engines = []
    for pk in MAPPING_PLUGINS:
        s = sources.get(pk) or {}
        creds = s.get("credentials_json") or {}
        has_key = bool(creds.get("api_key")) or bool(s.get("has_api_key")) or bool(s.get("configured"))
        engines.append({
            "plugin_key": pk,
            "enabled": bool(s.get("enabled")),
            "has_key": has_key,
            "daily_quota": s.get("daily_quota", 0),
            "used_today": s.get("used_today", 0),
            "query": queries.get(pk, ""),
        })
    return {"intent_type": intent_type, "value": value, "engines": engines}


@app.post("/api/v1/projects/{pid}/mapping/expand")
def expand_mapping_multi(pid: str, req: MultiMappingReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    if req.intent_type not in ("domain", "cert", "favicon", "title", "ip", "raw"):
        raise HTTPException(status_code=400, detail="invalid intent_type")
    if not req.value.strip():
        raise HTTPException(status_code=400, detail="value is required")
    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="pivot_mapping", trigger_type="manual")
    task = multi_mapping_task.delay(run_id, pid, req.plugins, req.intent_type, req.value.strip(), bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "plugins": req.plugins or ["__all__"], "intent_type": req.intent_type}




# ---- v2.3 Deep Discovery Endpoints (M2/M3/M4/M5) ----
@app.post("/api/v1/projects/{pid}/origin/verify")
def trigger_origin_verify(pid: str, domain: str | None = Query(None), _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..models import ScanStatus
    from ..worker import origin_verify_task

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
    store.update_scan_run(run_id, status=ScanStatus.PENDING, stats={"source": "origin_verify"})
    task = origin_verify_task.delay(run_id, pid, domain)
    return {"run_id": run_id, "task_id": task.id}


@app.get("/api/v1/projects/{pid}/pivot/candidates")
def list_pivot_candidates(pid: str, limit: int = Query(12, ge=1, le=30), _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..worker import build_pivot_candidates

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    return {"items": build_pivot_candidates(store, pid, limit=limit)}


class PivotRunReq(BaseModel):
    candidates: list[dict[str, str]]
    plugins: list[str] | None = None


@app.post("/api/v1/projects/{pid}/pivot/run")
def run_pivot_candidates(pid: str, req: PivotRunReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..worker import multi_mapping_task

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    selected = (req.candidates or [])[:5]
    if not selected:
        raise HTTPException(status_code=400, detail="candidates required")
    runs: list[dict[str, Any]] = []
    for c in selected:
        it = str(c.get("intent_type") or "").strip().lower()
        val = str(c.get("value") or "").strip()
        if it not in ("favicon", "title", "cert", "domain", "ip", "raw") or not val:
            continue
        rid = store.create_scan_run(pid, mode="pivot_mapping", trigger_type="manual")
        t = multi_mapping_task.delay(rid, pid, req.plugins, it, val, False)
        runs.append({"run_id": rid, "task_id": t.id, "intent_type": it, "value": val})
    return {"queued": len(runs), "runs": runs}


@app.post("/api/v1/projects/{pid}/console/harvest")
def trigger_console_harvest(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..models import ScanStatus
    from ..worker import console_harvest_task

    store = _store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
    store.update_scan_run(run_id, status=ScanStatus.PENDING, stats={"source": "console_harvest"})
    task = console_harvest_task.delay(run_id, pid)
    return {"run_id": run_id, "task_id": task.id}


@app.post("/api/v1/projects/{pid}/reprobe-unknown")
def reprobe_unknown_services(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..worker import run_scan_task

    store = _store()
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


class WebhookTestReq(BaseModel):
    webhook_url: str = ""
    project_name: str = "global"


@app.post("/api/v1/notifications/test")
def test_webhook_notification(req: WebhookTestReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ..plugins.notify import send_webhook_test

    store = _store()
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


# ---- Exports ----
@app.get("/api/v1/projects/{pid}/export")
def export_project(pid: str, format: str = Query("json", pattern="^(json|csv|markdown|loop_samples|urls_txt|domains_txt)$"), _user: dict[str, Any] = Depends(require_admin)) -> Response:
    store = _store()
    out_dir = Path(EXPORT_ROOT) / pid
    out_dir.mkdir(parents=True, exist_ok=True)
    if format == "json":
        p = out_dir / "graph.json"
        export_graph_json(store, pid, p)
        return FileResponse(p, media_type="application/json", filename=f"{pid}-graph.json")
    if format == "csv":
        p = out_dir / "assets.csv"
        export_csv(store, pid, p)
        return FileResponse(p, media_type="text/csv", filename=f"{pid}-assets.csv")
    if format == "markdown":
        p = out_dir / "report.md"
        txt = export_report_md(store, pid, p)
        return PlainTextResponse(txt, media_type="text/markdown")
    if format == "urls_txt":
        p = out_dir / "alive_urls.txt"
        export_targets_txt(store, pid, p, mode="urls")
        return FileResponse(p, media_type="text/plain; charset=utf-8", filename=f"{pid}-alive_urls.txt")
    if format == "domains_txt":
        p = out_dir / "domains.txt"
        export_targets_txt(store, pid, p, mode="domains")
        return FileResponse(p, media_type="text/plain; charset=utf-8", filename=f"{pid}-domains.txt")
    p = out_dir / "loop_samples.json"
    export_loop_samples(store, pid, p)
    return FileResponse(p, media_type="application/json", filename=f"{pid}-loop_samples.json")
