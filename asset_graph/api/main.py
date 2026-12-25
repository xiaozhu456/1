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


@app.post("/api/v1/projects/{pid}/imports/text")
def import_seeds_raw(pid: str, req: ImportTextReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return _ingest_seeds_into_project(_store(), pid, req.content, req.source_name, req.fmt, req.auto_run)


# ---- Runs, SSE, Resume, Seed Fanout ----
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


@app.post("/api/v1/projects/{pid}/ai-triage")
def trigger_ai_triage(
    pid: str,
    top_n: int = Query(10, ge=1, le=30),
    node_id: str | None = Query(None),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    from ..worker import ai_triage_task

    if not _store().get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    task = ai_triage_task.delay(pid, top_n=top_n, node_id=node_id)
    return {"task_id": task.id, "project_id": pid, "top_n": top_n, "node_id": node_id}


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
