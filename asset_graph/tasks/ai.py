"""AI / LLM triage Celery task."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..guardrail import redact_secrets
from ..models import NodeKind, ScanStatus
from .common import celery_app, get_redis, get_store


@celery_app.task(name="asset_graph.worker.ai_triage_task")
def ai_triage_task(
    project_id: str,
    top_n: int = 10,
    node_id: str | None = None,
    skip_analyzed: bool = False,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Generate structured AI (or offline heuristic fallback) triage briefs for top representative services."""
    from ..correlate import synthesize_attack_paths
    from ..export import build_neighbor_profile, build_service_context_pack
    from ..plugins.ai_triage import analyze_node_with_llm

    store = get_store()
    if run_id:
        store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "ai_triage", "top_n": int(top_n)})
    proj = store.get_project(project_id)
    if not proj:
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}

    all_nodes = store.list_nodes(project_id, include_inferred=True)
    by_id = {n["id"]: n for n in all_nodes}
    edges = store.list_edges(project_id)
    svc_eps: dict[str, list[dict[str, Any]]] = {}
    cb_peers: dict[str, list[str]] = {}
    env_peers: dict[str, list[str]] = {}
    owner_peers: dict[str, list[str]] = {}
    neighbor_ids: dict[str, list[str]] = {}
    ip_to_svcs: dict[str, list[str]] = {}
    svc_auth_fields: dict[str, list[str]] = {}
    svc_b_keywords: dict[str, list[str]] = {}
    for e in edges:
        rel = e.get("rel")
        src, dst = by_id.get(e["src_id"]), by_id.get(e["dst_id"])
        if not src or not dst:
            continue
        if rel == "exposes_endpoint" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.ENDPOINT.value:
            svc_eps.setdefault(src["id"], []).append(dst)
        elif rel == "serves" and src["kind"] == NodeKind.IP.value and dst["kind"] == NodeKind.SERVICE.value:
            if not (src.get("props") or {}).get("cdn_waf_vendor"):
                ip_to_svcs.setdefault(src["id"], []).append(dst["id"])
        elif rel == "discovered_by_clue" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.CLUE.value:
            dp = dst.get("props") or {}
            ct = str(dp.get("clue_type") or "")
            val = str(dp.get("value") or "").strip()
            if ct == "auth_field_hint" and val:
                svc_auth_fields.setdefault(src["id"], []).append(val)
            elif ct == "b_side_keyword" and val:
                svc_b_keywords.setdefault(src["id"], []).append(val)
        elif rel in ("c_b_hint", "sso_linked"):
            cb_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            cb_peers.setdefault(dst["id"], []).append(src["canonical_key"])
            neighbor_ids.setdefault(src["id"], []).append(dst["id"])
            neighbor_ids.setdefault(dst["id"], []).append(src["id"])
        elif rel == "env_pair":
            env_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            env_peers.setdefault(dst["id"], []).append(src["canonical_key"])
            neighbor_ids.setdefault(src["id"], []).append(dst["id"])
            neighbor_ids.setdefault(dst["id"], []).append(src["id"])
        elif rel == "owner_match":
            owner_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            owner_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel in ("origin_candidate", "service_boundary"):
            neighbor_ids.setdefault(src["id"], []).append(dst["id"])
            neighbor_ids.setdefault(dst["id"], []).append(src["id"])
    for sids in ip_to_svcs.values():
        uniq = list(dict.fromkeys(sids))
        if 2 <= len(uniq) <= 8:
            for sid in uniq:
                for oid in uniq:
                    if oid != sid:
                        neighbor_ids.setdefault(sid, []).append(oid)

    skipped_low_signal = 0
    if node_id:
        targets = [by_id[node_id]] if node_id in by_id else []
    else:
        def _is_high_signal_ai_target(node: dict[str, Any]) -> bool:
            props = node.get("props") or {}
            if props.get("tarpit_suspected"):
                return False
            tier = str(node.get("liveness_tier") or "")
            if tier in ("biz_alive", "auth_gated"):
                return True
            if str(node.get("status_class") or "") == "bare_server_404":
                return True
            if str(props.get("http_substate") or "") == "upstream_down_502_504":
                return True
            if tier == "tcp_only" and str(props.get("tcp_banner") or "").strip():
                return True
            return False

        in_scope_reps = [
            n for n in all_nodes
            if n["kind"] == NodeKind.SERVICE.value
            and n.get("in_scope")
            and n.get("is_representative")
        ]
        svcs = [n for n in in_scope_reps if _is_high_signal_ai_target(n)]
        skipped_low_signal = len(in_scope_reps) - len(svcs)
        if skip_analyzed:
            svcs = [
                n for n in svcs
                if not (isinstance((n.get("props") or {}).get("ai_analysis"), dict) and (n.get("props") or {}).get("ai_analysis", {}).get("mode") == "llm")
            ]
        svcs.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
        targets = svcs[: max(1, min(int(top_n), 30))]

    llm_cfg = store.get_source("llm_triage", redact_creds=False) or {}
    llm_base: str | None = None
    llm_key: str | None = None
    llm_model: str | None = None
    if llm_cfg.get("enabled") and str((llm_cfg.get("credentials_json") or {}).get("api_key") or "").strip():
        llm_key = str((llm_cfg.get("credentials_json") or {}).get("api_key") or "").strip()
        cfg_j = llm_cfg.get("config_json") or {}
        llm_base = str(cfg_j.get("api_base") or cfg_j.get("base_url") or "https://api.openai.com/v1").strip()
        llm_model = str(cfg_j.get("model") or "gpt-4o-mini").strip()

    svc_attack_paths: dict[str, list[dict[str, Any]]] = {}
    try:
        for ap in synthesize_attack_paths(store, project_id, limit=60):
            eid = ap["entry"]["id"]
            tid = ap["target"]["id"]
            svc_attack_paths.setdefault(eid, []).append(ap)
            if tid != eid:
                svc_attack_paths.setdefault(tid, []).append(ap)
    except Exception:
        pass

    analyzed = 0
    modes: dict[str, int] = {}
    try:
        for n in targets:
            peer_cands: list[dict[str, Any]] = []
            seen_pids: set[str] = {n["id"]}
            for ap in svc_attack_paths.get(n["id"]) or []:
                for cand_id in (ap["entry"]["id"], ap["target"]["id"]):
                    if cand_id not in seen_pids and cand_id in by_id and by_id[cand_id]["kind"] == NodeKind.SERVICE.value:
                        seen_pids.add(cand_id)
                        peer_cands.append(by_id[cand_id])
            for cand_id in neighbor_ids.get(n["id"]) or []:
                if cand_id not in seen_pids and cand_id in by_id and by_id[cand_id]["kind"] == NodeKind.SERVICE.value:
                    seen_pids.add(cand_id)
                    peer_cands.append(by_id[cand_id])
            peer_cands.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
            n_profiles = [build_neighbor_profile(p, endpoints=svc_eps.get(p["id"])) for p in peer_cands[:6]]

            ctx = build_service_context_pack(
                n,
                endpoints=svc_eps.get(n["id"]),
                c_b_peers=cb_peers.get(n["id"]),
                env_peers=env_peers.get(n["id"]),
                owner_peers=owner_peers.get(n["id"]),
                neighbor_profiles=n_profiles,
                attack_paths=svc_attack_paths.get(n["id"]),
                auth_fields=svc_auth_fields.get(n["id"]),
                b_keywords=svc_b_keywords.get(n["id"]),
            )
            brief = analyze_node_with_llm(n["canonical_key"], ctx, api_base=llm_base, api_key=llm_key, model=llm_model)
            store.upsert_node(project_id, NodeKind.SERVICE, n["canonical_key"], props_patch={"ai_analysis": brief})
            m = str(brief.get("mode") or "heuristic")
            if m == "llm":
                try:
                    store.record_source_usage("llm_triage", 1)
                except Exception:
                    pass
            modes[m] = modes.get(m, 0) + 1
            analyzed += 1
    except Exception as exc:
        if run_id:
            store.update_scan_run(
                run_id,
                status=ScanStatus.FAILED,
                finished_at=datetime.now(timezone.utc).isoformat(),
                stats={"source": "ai_triage", "analyzed": analyzed, "skipped_low_signal": skipped_low_signal, "modes": modes, "skip_analyzed": bool(skip_analyzed)},
                error_summary=redact_secrets(f"{type(exc).__name__}: {exc}")[:500],
            )
        raise
    # Release auto-ai cooldown if nothing was analyzed yet (e.g. fired before naabu/mapping found alive HTTP services).
    if analyzed == 0 and not node_id:
        try:
            get_redis().delete(f"ag:autoai:{project_id}")
        except Exception:
            pass
    out = {"source": "ai_triage", "project_id": project_id, "analyzed": analyzed, "skipped_low_signal": skipped_low_signal, "modes": modes, "skip_analyzed": bool(skip_analyzed)}
    if run_id:
        store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=out)
    return out


def _resolve_llm_credentials(store: Any) -> tuple[str | None, str | None, str | None]:
    llm_cfg = store.get_source("llm_triage", redact_creds=False) or {}
    if llm_cfg.get("enabled") and str((llm_cfg.get("credentials_json") or {}).get("api_key") or "").strip():
        cfg_j = llm_cfg.get("config_json") or {}
        return (
            str(cfg_j.get("api_base") or cfg_j.get("base_url") or "https://api.openai.com/v1").strip(),
            str((llm_cfg.get("credentials_json") or {}).get("api_key") or "").strip(),
            str(cfg_j.get("model") or "gpt-4o-mini").strip(),
        )
    return None, None, None


@celery_app.task(name="asset_graph.worker.ai_chain_task")
def ai_chain_task(
    run_id: str,
    project_id: str,
    mode: str = "auto",
    node_ids: list[str] | None = None,
    max_groups: int = 5,
) -> dict[str, Any]:
    """Multi-node subgraph AI chain analysis persisted in `scan_runs.stats_json` (zero migration)."""
    from ..correlate import build_ai_subgraphs
    from ..plugins.ai_triage import analyze_subgraph_with_llm

    store = get_store()
    store.update_scan_run(
        run_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.now(timezone.utc).isoformat(),
        stats={"source": "ai_chain", "mode": mode, "node_ids": list(node_ids or [])[:6]},
    )
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}

    eff_mode = "manual" if (mode == "manual" or (node_ids and len(node_ids) >= 2)) else "auto"
    subgraphs = build_ai_subgraphs(
        store,
        project_id,
        node_ids=(node_ids[:6] if eff_mode == "manual" else None),
        max_groups=max(1, min(int(max_groups), 10)),
        max_nodes_per_group=6,
    )
    llm_base, llm_key, llm_model = _resolve_llm_credentials(store)
    results: list[dict[str, Any]] = []
    modes: dict[str, int] = {}
    total_chains = 0
    try:
        for sg in subgraphs:
            brief = analyze_subgraph_with_llm(sg, api_base=llm_base, api_key=llm_key, model=llm_model)
            m = str(brief.get("mode") or "heuristic")
            modes[m] = modes.get(m, 0) + 1
            if m == "llm":
                try:
                    store.record_source_usage("llm_triage", 1)
                except Exception:
                    pass
            chains = list(brief.get("chains") or [])
            total_chains += len(chains)
            results.append({
                "subgraph_id": sg["subgraph_id"],
                "label": sg["label"],
                "node_ids": sg["node_ids"],
                "node_urls": sg["node_urls"],
                "reason_tags": sg["reason_tags"],
                "subgraph_score": sg["score"],
                "edge_count": len(sg.get("edges") or []),
                "shared_artifacts": sg.get("shared_artifacts") or {},
                "chain_summary": brief.get("chain_summary", ""),
                "chains": chains,
                "mode": m,
                "model": brief.get("model", ""),
                "analyzed_at": brief.get("analyzed_at", ""),
            })
    except Exception as exc:
        store.update_scan_run(
            run_id,
            status=ScanStatus.FAILED,
            finished_at=datetime.now(timezone.utc).isoformat(),
            stats={"source": "ai_chain", "mode": eff_mode, "subgraphs": len(results), "modes": modes, "results": results},
            error_summary=redact_secrets(f"{type(exc).__name__}: {exc}")[:500],
        )
        raise

    out = {
        "source": "ai_chain",
        "project_id": project_id,
        "mode": eff_mode,
        "subgraphs_analyzed": len(results),
        "total_chains": total_chains,
        "modes": modes,
        "results": results,
    }
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=out)
    return out
