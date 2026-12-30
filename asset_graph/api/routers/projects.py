"""Health, auth, project CRUD, multi-format imports, and project export routes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse

from ...correlate import compute_expansion_funnel
from ...db.pg_store import PGAssetStore
from ...export import (
    build_ai_handoff_bundle,
    export_csv,
    export_graph_json,
    export_loop_samples,
    export_report_md,
    export_targets_txt,
)
from ...guardrail import AssetScopeGuard
from ...ingest import load_seeds_from_text
from ...models import NodeKind, ScopeStatus, infer_env_tag, ip_subnet_24, normalize_service_url
from ...worker import (
    EXPORT_ROOT,
    _scope_from_project,
    cli_tool_task,
    passive_expand_task,
    run_scan_task,
)
from ..auth import TOKEN_TTL_SEC, issue_token, require_admin, set_admin_password, verify_credentials
from ..deps import get_store
from ..schemas import ChangePasswordReq, ImportTextReq, LoginReq, ProjectCreateReq

router = APIRouter()


# ---- Health & Auth ----
@router.get("/api/v1/health")
def health() -> dict[str, Any]:
    store = get_store()
    _ = store.list_projects()
    return {"status": "ok", "version": "2.0-lean"}


@router.post("/api/v1/auth/login")
def login(req: LoginReq, response: Response) -> dict[str, Any]:
    if not verify_credentials(req.username, req.password):
        raise HTTPException(status_code=401, detail="invalid credentials")
    tok = issue_token(req.username)
    response.set_cookie("ag_token", tok, httponly=True, samesite="lax", max_age=TOKEN_TTL_SEC)
    return {"token": tok, "username": req.username}


@router.post("/api/v1/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie("ag_token")
    return {"ok": True}


@router.get("/api/v1/auth/me")
def me(user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return {"username": user["sub"]}


@router.post("/api/v1/auth/change-password")
def change_password(
    req: ChangePasswordReq,
    response: Response,
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    username = str(user["sub"])
    if not verify_credentials(username, req.current_password):
        raise HTTPException(status_code=401, detail="当前密码不正确")
    new_pwd = req.new_password
    if len(new_pwd) < 8:
        raise HTTPException(status_code=400, detail="新密码长度至少为 8 位")
    if len(new_pwd) > 128:
        raise HTTPException(status_code=400, detail="新密码长度不能超过 128 位")
    if req.confirm_password is not None and req.confirm_password != new_pwd:
        raise HTTPException(status_code=400, detail="两次输入的新密码不一致")
    if new_pwd == req.current_password:
        raise HTTPException(status_code=400, detail="新密码不能与当前密码相同")

    ver = set_admin_password(username, new_pwd)
    tok = issue_token(username)
    response.set_cookie("ag_token", tok, httponly=True, samesite="lax", max_age=TOKEN_TTL_SEC)
    return {"ok": True, "username": username, "token": tok, "token_version": ver}


# ---- Projects ----
@router.get("/api/v1/projects")
def list_projects(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_projects()


@router.post("/api/v1/projects")
def create_project(req: ProjectCreateReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        return get_store().create_project(req.model_dump(exclude_none=True))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/api/v1/projects/{pid}")
def get_project(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    p = get_store().get_project(pid)
    if not p:
        raise HTTPException(status_code=404, detail="project not found")
    return p


@router.patch("/api/v1/projects/{pid}")
def update_project(pid: str, patch: dict[str, Any], _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    p = get_store().update_project(pid, patch)
    if not p:
        raise HTTPException(status_code=404, detail="project not found")
    return p


@router.delete("/api/v1/projects/{pid}")
def delete_project(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not get_store().delete_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    return {"ok": True}


@router.get("/api/v1/projects/{pid}/overview")
def project_overview(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return get_store().project_overview(pid)


# ---- Multi-format Imports ----
def _ingest_seeds_into_project(store: PGAssetStore, pid: str, content: str, source_name: str, fmt: str, auto_run: bool) -> dict[str, Any]:
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")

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
            from ...plugins.cli_scanners import detect_cli_tools

            if detect_cli_tools().get("subfinder", {}).get("available"):
                for wd in uniq_wd:
                    sf_run = store.create_scan_run(pid, mode="passive_only", trigger_type="import")
                    cli_tool_task.delay(sf_run, pid, "subfinder", wd, {"timeout": 120, "from_auto_cli": True}, True)
                    subfinder_triggered += 1
    if run_id:
        run_scan_task.delay(run_id, pid, "full")
    return {"imported": len(seeds), "scope_counts": counts, "run_id": run_id, "wildcard_domains": list(dict.fromkeys(wildcard_domains)), "wildcard_expanded": wildcard_expanded, "subfinder_triggered": subfinder_triggered}


@router.post("/api/v1/projects/{pid}/imports")
async def import_seeds_file(
    pid: str,
    fmt: str = Form("auto"),
    auto_run: bool = Form(False),
    file: UploadFile = File(...),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    raw = await file.read()
    text = raw.decode("utf-8", errors="replace")
    return _ingest_seeds_into_project(get_store(), pid, text, file.filename or "upload", fmt, auto_run)


@router.post("/api/v1/projects/{pid}/import/client-package")
async def import_client_package(
    pid: str,
    auto_run: bool = Form(False),
    file: UploadFile = File(...),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    """Parse an uploaded APK / AAB / IPA / ZIP / unencrypted .wxapkg in memory and ingest discovered domains/URLs."""
    from ...plugins.client_extractor import MAX_UPLOAD_BYTES, extract_client_package

    store = get_store()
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


@router.post("/api/v1/projects/{pid}/imports/text")
def import_seeds_raw(pid: str, req: ImportTextReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return _ingest_seeds_into_project(get_store(), pid, req.content, req.source_name, req.fmt, req.auto_run)


# ---- Exports ----
@router.get("/api/v1/projects/{pid}/export")
def export_project(pid: str, format: str = Query("json", pattern="^(json|csv|markdown|loop_samples|urls_txt|domains_txt)$"), _user: dict[str, Any] = Depends(require_admin)) -> Response:
    store = get_store()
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


@router.get("/api/v1/projects/{pid}/expansion-funnel")
def project_expansion_funnel(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    return compute_expansion_funnel(store, pid)


@router.get("/api/v1/projects/{pid}/ai-handoff-bundle")
def project_ai_handoff_bundle(
    pid: str,
    limit: int = Query(30, ge=1, le=100),
    min_score: int = Query(0, ge=-100, le=200),
    pattern: str | None = Query(None),
    exclude_false_positive: bool = Query(True),
    compact: bool = Query(False),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    return build_ai_handoff_bundle(
        store,
        pid,
        limit=limit,
        min_score=min_score,
        pattern=pattern or None,
        exclude_false_positive=exclude_false_positive,
        compact=compact,
    )


@router.get("/api/v1/projects/{pid}/cross-project-hints")
def project_cross_project_hints(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Read-only cross-project asset-family overlap hints (cert org / favicon / shared hosts)."""
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    my_orgs: set[str] = set()
    my_favs: set[str] = set()
    for n in store.list_nodes(pid, NodeKind.CERT):
        org = str((n.get("props") or {}).get("subject_o") or "").strip().lower()
        if org and org not in ("let's encrypt", "digicert inc", "sectigo limited", "globalsign nv-sa", "amazon", "cloudflare, inc.", "google trust services"):
            my_orgs.add(org)
    for n in store.list_nodes(pid, NodeKind.SERVICE):
        fav = str((n.get("props") or {}).get("favicon_mmh3") or "").strip()
        if fav and fav not in ("0", "-0"):
            my_favs.add(fav)
    family_matches: list[dict[str, Any]] = []
    for other in store.list_projects():
        if other["id"] == pid:
            continue
        shared_orgs: set[str] = set()
        shared_favs: set[str] = set()
        if my_orgs:
            for n in store.list_nodes(other["id"], NodeKind.CERT):
                org = str((n.get("props") or {}).get("subject_o") or "").strip().lower()
                if org in my_orgs:
                    shared_orgs.add(org)
        if my_favs:
            for n in store.list_nodes(other["id"], NodeKind.SERVICE):
                fav = str((n.get("props") or {}).get("favicon_mmh3") or "").strip()
                if fav in my_favs:
                    shared_favs.add(fav)
        if shared_orgs or shared_favs:
            family_matches.append({
                "other_project_id": other["id"],
                "other_project_name": other["name"],
                "shared_cert_orgs": sorted(shared_orgs)[:10],
                "shared_favicons": sorted(shared_favs)[:10],
            })
    overlaps = [o for o in store.list_cross_project_overlaps() if pid in (o.get("project_ids") or [])][:30]
    return {"project_id": pid, "family_matches": family_matches, "node_overlaps": overlaps}
