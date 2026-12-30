"""Nodes, triage, JS diff, edge promotion, clusters, subnets, graph, changes, and overlaps routes."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query

from ...models import NodeKind, ScopeStatus, TriageStatus, normalize_domain, normalize_ip, utc_now_iso
from ...worker import multi_mapping_task, pivot_mapping_task, recorrelate_task, run_scan_task
from ..auth import require_admin
from ..deps import get_store
from ..schemas import (
    BatchVerificationFeedbackReq,
    ClusterMergeReq,
    ClusterSplitReq,
    EdgePromoteReq,
    NodePatchReq,
    PivotReq,
    VerificationFeedbackReq,
)

router = APIRouter()


@router.get("/api/v1/projects/{pid}/nodes")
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
    items, total = get_store().query_nodes(pid, filters)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/api/v1/nodes/{nid}")
def get_node_detail(nid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    n = store.get_node(nid)
    if not n:
        raise HTTPException(status_code=404, detail="node not found")
    n["observations"] = store.list_observations(nid, limit=30)
    if n["kind"] == NodeKind.JS_ASSET.value:
        n["js_diff"] = store.get_js_diff(nid)
    elif n["kind"] == NodeKind.SERVICE.value:
        from ...correlate import build_c_to_b_checklist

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
        ep_nodes = [
            store.get_node(e["dst_id"])
            for e in edges
            if e["src_id"] == nid and e["rel"] == "exposes_endpoint"
        ]
        ep_nodes = [x for x in ep_nodes if x]
        cb_peer_urls: list[str] = []
        my_side = str(n.get("side_tag") or "")
        for e in edges:
            if e["rel"] in ("c_b_hint", "sso_linked") and (e["src_id"] == nid or e["dst_id"] == nid):
                oid = e["dst_id"] if e["src_id"] == nid else e["src_id"]
                on = store.get_node(oid)
                if not on:
                    continue
                o_side = str(on.get("side_tag") or "")
                o_cat = str(on.get("asset_category") or "")
                o_host = str((on.get("props") or {}).get("host") or "").lower()
                if my_side == "b_side":
                    # When inspecting a B-side admin node, list actual C-side origins (never call docs/passport "B-side targets").
                    if o_side == "c_side":
                        cb_peer_urls.append(on["canonical_key"])
                else:
                    if o_host.startswith(("docs.", "doc.", "help.", "wiki.", "passport.", "passport-")):
                        continue
                    if o_side == "b_side" or o_cat in ("ops_console", "monitoring_apm", "registry_config", "mq_console", "cicd", "debug_metrics", "db_ui"):
                        cb_peer_urls.append(on["canonical_key"])
        auth_fields: list[str] = []
        b_keywords: list[str] = []
        for e in edges:
            if e["src_id"] == nid and e["rel"] == "discovered_by_clue":
                cn = store.get_node(e["dst_id"])
                if not cn:
                    continue
                cp = cn.get("props") or {}
                ct = str(cp.get("clue_type") or "")
                val = str(cp.get("value") or "").strip()
                if ct == "auth_field_hint" and val:
                    auth_fields.append(val)
                elif ct == "b_side_keyword" and val:
                    b_keywords.append(val)
        n["c_to_b_checklist"] = build_c_to_b_checklist(
            n,
            endpoints=ep_nodes,
            c_b_peers=cb_peer_urls,
            auth_fields=auth_fields,
            b_keywords=b_keywords,
        )
        props = n.get("props") or {}
        fi = props.get("frontend_intel") if isinstance(props.get("frontend_intel"), dict) else {}
        fi_auth = fi.get("auth_profile") if isinstance(fi.get("auth_profile"), dict) else {}
        n["frontend_whitebox_summary"] = {
            "whitelist_paths": list(fi_auth.get("whitelist_paths") or [])[:20],
            "token_storage": list(fi_auth.get("token_storage") or [])[:10],
            "token_header": list(fi_auth.get("token_header") or [])[:10],
            "env_config_count": len(fi.get("env_config_map") or {}) if isinstance(fi.get("env_config_map"), dict) else 0,
            "error_code_count": len(fi.get("error_code_dict") or []) if isinstance(fi.get("error_code_dict"), list) else 0,
            "callback_params": list(fi.get("callback_params") or [])[:15],
            "is_microapp_entry": bool(props.get("is_microapp_entry")),
            "role_cb_hint": bool(auth_fields and (b_keywords or n.get("side_tag") == "c_side")),
        }
    return n


def _apply_verification_feedback(store: Any, n: dict[str, Any], req: VerificationFeedbackReq) -> dict[str, Any]:
    nid = str(n["id"])
    props = dict(n.get("props") or {})
    history = [x for x in (props.get("verification_feedback") or []) if isinstance(x, dict)]
    prev_verdict = str(history[-1].get("verdict") or "") if history else ""
    entry = {
        "verdict": req.verdict,
        "vuln_class": req.vuln_class.strip()[:64],
        "evidence_ref": req.evidence_ref.strip()[:256],
        "source": req.source.strip()[:64] or "manual",
        "note": req.note.strip()[:500],
        "recorded_at": utc_now_iso(),
    }
    history.append(entry)
    history = history[-20:]
    store.upsert_node(
        n["project_id"],
        NodeKind(n["kind"]),
        n["canonical_key"],
        props_patch={"verification_feedback": history},
    )

    triage_map = {
        "confirmed_vuln": TriageStatus.REPORTED,
        "false_positive": TriageStatus.IGNORED,
        "needs_recheck": TriageStatus.INVESTIGATING,
    }
    store.patch_node_user_fields(nid, triage_status=triage_map[req.verdict])

    # Remove previous feedback score delta before applying the new verdict delta
    prev_delta = 20 if prev_verdict == "confirmed_vuln" else (-25 if prev_verdict == "false_positive" else 0)
    new_delta = 20 if req.verdict == "confirmed_vuln" else (-25 if req.verdict == "false_positive" else 0)
    cur_score = int(n.get("priority_score") or 0)
    new_score = max(0, min(120, cur_score - prev_delta + new_delta))
    reasons = [
        r for r in (n.get("priority_reasons") or [])
        if not str(r).startswith(("verification_confirmed_vuln", "verification_false_positive"))
    ]
    if req.verdict == "confirmed_vuln":
        reasons.append(f"verification_confirmed_vuln({entry['vuln_class']})" if entry["vuln_class"] else "verification_confirmed_vuln")
    elif req.verdict == "false_positive":
        reasons.append("verification_false_positive")
    store.update_node_priority(nid, new_score, reasons)
    return store.get_node(nid) or n


@router.post("/api/v1/nodes/{nid}/verification-feedback")
def submit_verification_feedback(
    nid: str,
    req: VerificationFeedbackReq,
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    """Bidirectional verification feedback loop (from loop_pentest or analyst) adjusting triage & priority weight."""
    store = get_store()
    n = store.get_node(nid)
    if not n:
        raise HTTPException(status_code=404, detail="node not found")
    return _apply_verification_feedback(store, n, req)


@router.post("/api/v1/projects/{pid}/verification-feedback/batch")
def submit_verification_feedback_batch(
    pid: str,
    req: BatchVerificationFeedbackReq,
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    """Batch回写 verification verdicts (<=100 items) and trigger one recorrelate pass."""
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    updated = 0
    skipped: list[dict[str, str]] = []
    updated_ids: list[str] = []
    for item in req.items:
        nid = item.node_id.strip()
        n = store.get_node(nid) if nid else None
        if not n:
            skipped.append({"node_id": nid, "reason": "not_found"})
            continue
        if str(n.get("project_id")) != str(pid):
            skipped.append({"node_id": nid, "reason": "wrong_project"})
            continue
        _apply_verification_feedback(store, n, item)
        updated += 1
        updated_ids.append(nid)
    recorrelate_queued = False
    if updated > 0:
        recorrelate_task.delay(pid)
        recorrelate_queued = True
    return {
        "project_id": pid,
        "updated": updated,
        "skipped": skipped,
        "updated_ids": updated_ids,
        "recorrelate_queued": recorrelate_queued,
    }


@router.patch("/api/v1/nodes/{nid}")
def patch_node(nid: str, req: NodePatchReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    n = get_store().patch_node_user_fields(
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


@router.get("/api/v1/nodes/{nid}/js-diff")
def get_js_diff(nid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return get_store().get_js_diff(nid)


@router.post("/api/v1/nodes/{nid}/pivot")
def pivot_node(nid: str, req: PivotReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    n = store.get_node(nid)
    if not n:
        raise HTTPException(status_code=404, detail="node not found")
    run_id = store.create_scan_run(n["project_id"], mode="pivot_mapping", trigger_type="manual")
    if req.plugin_key == "__all__":
        task = multi_mapping_task.delay(run_id, n["project_id"], [], "raw", req.query, bool(req.auto_enqueue))
        return {"run_id": run_id, "task_id": task.id, "plugin_key": "__all__", "query": req.query}
    task = pivot_mapping_task.delay(n["project_id"], req.plugin_key, req.query, run_id, bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "plugin_key": req.plugin_key, "query": req.query}


@router.post("/api/v1/projects/{pid}/edge/promote")
def promote_edge_nodes(pid: str, req: EdgePromoteReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Promote detached same-cert/mapping/portscan edge services into project scope and optionally probe them."""
    store = get_store()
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


# ---- Clusters, Subnets, Graph ----
@router.get("/api/v1/projects/{pid}/clusters")
def list_clusters(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_clusters(pid)


@router.post("/api/v1/clusters/{cid}/split")
def split_cluster(cid: str, req: ClusterSplitReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        new_cid = get_store().split_cluster(cid, req.node_ids)
        return {"new_cluster_id": new_cid, "manual_locked": True}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/v1/clusters/merge")
def merge_clusters(req: ClusterMergeReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        cid = get_store().merge_clusters(req.cluster_ids, req.representative_node_id)
        return {"cluster_id": cid, "manual_locked": True}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/api/v1/projects/{pid}/subnets")
def list_subnets(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_subnets(pid)


@router.get("/api/v1/projects/{pid}/graph")
def get_graph(
    pid: str,
    center: str | None = None,
    hops: int = Query(1, ge=1, le=2),
    rels: str | None = None,
    limit: int = Query(200, ge=1, le=200),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    rel_list = [r.strip() for r in rels.split(",") if r.strip()] if rels else None
    return get_store().get_subgraph(pid, center_node_id=center, hops=hops, rels=rel_list, limit=limit)


@router.get("/api/v1/projects/{pid}/attack-paths")
def list_attack_paths(
    pid: str,
    pattern: str | None = None,
    limit: int = Query(40, ge=1, le=100),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    from ...correlate import synthesize_attack_paths

    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    all_paths = synthesize_attack_paths(store, pid, limit=200)
    by_pattern: dict[str, int] = {}
    for p in all_paths:
        pat = str(p.get("pattern") or "")
        by_pattern[pat] = by_pattern.get(pat, 0) + 1
    filtered = [p for p in all_paths if p.get("pattern") == pattern] if pattern else all_paths
    return {
        "project_id": pid,
        "total": len(all_paths),
        "by_pattern": by_pattern,
        "items": filtered[:limit],
    }


# ---- Changes & Overlaps ----
@router.get("/api/v1/projects/{pid}/changes")
def list_changes(
    pid: str,
    digest_bucket: str | None = None,
    acknowledged: bool | None = None,
    limit: int = Query(200, ge=1, le=500),
    _user: dict[str, Any] = Depends(require_admin),
) -> list[dict[str, Any]]:
    return get_store().list_changes(pid, digest_bucket=digest_bucket, acknowledged=acknowledged, limit=limit)


@router.post("/api/v1/changes/{cid}/ack")
def ack_change(cid: int, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, bool]:
    if not get_store().ack_change(cid):
        raise HTTPException(status_code=404, detail="change not found")
    return {"ok": True}


@router.get("/api/v1/overlaps")
def list_overlaps(_user: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
    return get_store().list_overlaps()
