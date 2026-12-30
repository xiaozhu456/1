"""Core scan orchestration and graph recorrelation Celery tasks."""

from __future__ import annotations

import os
import threading
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from ..models import NodeKind, ScanStatus, utc_now_iso
from ..runner import AssetGraphRunner, is_node_due_for_probe, select_rescan_frontier_nodes
from .common import (
    EXPORT_ROOT,
    _is_primary_completed_scan,
    _project_root_domains_for_intel,
    _rules_file,
    _scope_from_project,
    _worker_attr,
    celery_app,
    get_redis,
    get_store,
    publish_run_event,
)


@celery_app.task(name="asset_graph.worker.run_scan_task")
def run_scan_task(run_id: str, project_id: str, mode: str = "incremental") -> dict[str, Any]:
    from .ai import ai_triage_task
    from .cli_tools import cli_tool_task
    from .deep import console_harvest_task, js_enrich_task, origin_verify_task, sourcemap_harvest_task
    from .intel import free_intel_task
    from .notify import dispatch_notifications_task
    from .pivot import build_pivot_candidates, multi_mapping_task

    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        return {"error": "project not found"}

    cfg = _scope_from_project(proj)
    out_dir = Path(_worker_attr("EXPORT_ROOT", EXPORT_ROOT)) / str(project_id)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Seed frontier for fresh runs that don't yet have queued frontier items.
    existing_frontier = store.list_frontier(run_id)
    selection_summary: dict[str, int] | None = None
    if not existing_frontier:
        if hasattr(store, "list_rescan_candidates"):
            sel_svcs, sel_doms, skipped = store.list_rescan_candidates(
                project_id,
                mode=mode,
                allow_private_ips=bool(cfg.allow_private_ips),
            )
        else:
            nodes = store.list_nodes(project_id, include_inferred=False)
            sel_svcs, sel_doms, skipped = select_rescan_frontier_nodes(
                nodes,
                mode=mode,
                allow_private_ips=bool(cfg.allow_private_ips),
            )
        for n in sel_svcs:
            store.enqueue_frontier(project_id, run_id, "service", n["canonical_key"], depth=0, priority=10, source_ref="project_rescan", trigger_reason=f"{mode}_rescan")
        for n in sel_doms:
            store.enqueue_frontier(project_id, run_id, "domain", n["canonical_key"], depth=0, priority=8, source_ref="project_rescan", trigger_reason=f"{mode}_rescan")
        selection_summary = {
            "enqueued_services": len(sel_svcs),
            "enqueued_domains": len(sel_doms),
            "skipped_backoff": skipped["backoff"],
            "skipped_blocked_scope": skipped["blocked_scope"],
        }

    cancel_key = f"ag:run:{run_id}:cancel"
    rc = get_redis()

    stop_evt = threading.Event()

    def _on_progress(payload: dict[str, Any]) -> None:
        if rc.get(cancel_key):
            stop_evt.set()
        publish_run_event(run_id, {"type": "progress", **payload})

    publish_run_event(run_id, {"type": "started", "run_id": run_id, "mode": mode})
    from ..probe import make_dns_resolver
    policy = proj.get("policy_json") or {}
    doh_url = str(policy.get("doh_url") or os.getenv("ASSET_GRAPH_DOH_URL", "https://dns.alidns.com/resolve"))
    proxy_url = str(policy.get("proxy_url") or "").strip() or None
    runner = AssetGraphRunner(
        cfg,
        out_dir,
        store=store,
        rules_path=_rules_file(),
        resolver=make_dns_resolver(doh_url, proxy_url=proxy_url),
        stop_event=stop_evt,
        on_progress=_on_progress,
        write_exports=True,
        probe_concurrency=int((proj.get("policy_json") or {}).get("probe_concurrency") or 10),
        incremental_mode=(str(mode or "incremental").lower() == "incremental"),
    )
    if existing_frontier:
        # Restore seed keys for fanout stats on initial run.
        for f in existing_frontier:
            if f["depth"] == 0:
                runner._seed_keys.add(f["target_key"])
                node = store.get_node_by_key(project_id, NodeKind.SERVICE if f["target_kind"] == "service" else NodeKind.DOMAIN, f["target_key"])
                if node:
                    runner._seed_ids.append(node["id"])
    try:
        res = runner.run_seed_records([], run_id=run_id)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"[:800]
        try:
            store.update_scan_run(
                run_id,
                status=ScanStatus.FAILED,
                error_summary=err_msg,
                finished_at=utc_now_iso(),
            )
        except Exception:
            pass
        try:
            store.reset_running_frontier(run_id)
        except Exception:
            pass
        publish_run_event(run_id, {"type": "failed", "run_id": run_id, "error": err_msg})
        raise
    if selection_summary is not None:
        res["incremental_selection"] = selection_summary
    store.apply_suppression_rules(project_id)
    dispatch_notifications_task.delay(project_id, run_id)

    # Auto-chain follow-up enrichment pipelines once per cooldown window on primary completed scans.
    auto_chained: list[str] = []
    policy = dict(proj.get("policy_json") or {})
    if _is_primary_completed_scan(existing_frontier, res) and (
        int(res.get("processed_frontier", 0)) > 0 or str(mode or "").lower() == "full"
    ):
        rc = get_redis()
        # 1) Go CLI scanners (1h cooldown)
        if bool(policy.get("auto_cli_tools", True)):
            from ..plugins.cli_scanners import detect_cli_tools

            tools = detect_cli_tools()
            if tools.get("naabu", {}).get("available") and rc.set(f"ag:autocli:{project_id}:naabu", "1", nx=True, ex=3600):
                nb_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                cli_tool_task.delay(nb_run, project_id, "naabu", "", {"ports": "top-1000", "skip_cdn_ips": True, "timeout": 180, "from_auto_cli": True}, True)
                auto_chained.append("naabu(top-1000)")
            if tools.get("fingerprintx", {}).get("available") and rc.set(f"ag:autofpx:{project_id}", "1", nx=True, ex=3600):
                fpx_cands = [
                    n for n in store.list_nodes(project_id, NodeKind.SERVICE)
                    if n.get("in_scope")
                    and n.get("liveness_tier") in ("tcp_only", "unknown")
                    and (n.get("props") or {}).get("port") not in (None, 0, 80, 443)
                ]
                if fpx_cands:
                    fx_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                    cli_tool_task.delay(fx_run, project_id, "fingerprintx", "", {"udp": False, "timeout": 90, "from_auto_cli": True}, False)
                    auto_chained.append("fingerprintx")
            if tools.get("katana", {}).get("available") and rc.set(f"ag:autocli:{project_id}:katana", "1", nx=True, ex=3600):
                kt_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                cli_tool_task.delay(kt_run, project_id, "katana", "", {"depth": 2, "timeout": 120, "from_auto_cli": True}, False)
                auto_chained.append("katana")

        # 2) Free intel sources (urlscan + internetdb: 2h cooldown; otx_pdns if enabled+keyed: 6h cooldown)
        if bool(policy.get("auto_free_intel", True)):
            if rc.set(f"ag:autofree:{project_id}:urlscan", "1", nx=True, ex=7200):
                us_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
                free_intel_task.delay(us_run, project_id, "urlscan", "", False)
                auto_chained.append("urlscan")
            if rc.set(f"ag:autofree:{project_id}:internetdb", "1", nx=True, ex=7200):
                idb_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
                free_intel_task.delay(idb_run, project_id, "internetdb", "", False)
                auto_chained.append("internetdb")
            otx_src = store.get_source("otx_pdns", redact_creds=False) or {}
            if otx_src.get("enabled") and str((otx_src.get("credentials_json") or {}).get("api_key") or "").strip():
                if rc.set(f"ag:autofree:{project_id}:otx_pdns", "1", nx=True, ex=21600):
                    otx_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
                    free_intel_task.delay(otx_run, project_id, "otx_pdns", "", False)
                    auto_chained.append("otx_pdns")

        # 3) Multi-engine mapping concurrent expansion (24h cooldown, 1 primary root domain = 1 quota/engine/day)
        if bool(policy.get("auto_multi_mapping", True)):
            from ..plugins.mapping import MAPPING_PLUGINS

            runnable_mapping = [
                pk for pk in MAPPING_PLUGINS
                if (s := store.get_source(pk, redact_creds=False))
                and s.get("enabled")
                and str((s.get("credentials_json") or {}).get("api_key") or "").strip()
            ]
            roots = _project_root_domains_for_intel(store, proj)
            if runnable_mapping and roots and rc.set(f"ag:automapping:{project_id}", "1", nx=True, ex=86400):
                mp_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
                multi_mapping_task.delay(mp_run, project_id, runnable_mapping, "domain", roots[0], True)
                auto_chained.append(f"multi_mapping({','.join(runnable_mapping)})")

        # 4) LLM deep triage on newly discovered/unanalyzed high-score services (6h cooldown, skip_analyzed=True)
        if bool(policy.get("auto_ai_triage", True)):
            llm_src = store.get_source("llm_triage", redact_creds=False) or {}
            if llm_src.get("enabled") and str((llm_src.get("credentials_json") or {}).get("api_key") or "").strip():
                if rc.set(f"ag:autoai:{project_id}", "1", nx=True, ex=21600):
                    top_n = max(1, min(int(policy.get("auto_ai_triage_top_n") or 10), 30))
                    ai_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
                    store.update_scan_run(ai_run, status=ScanStatus.PENDING, stats={"source": "ai_triage", "top_n": top_n})
                    ai_triage_task.delay(project_id, top_n, None, True, ai_run)
                    auto_chained.append(f"ai_triage(top={top_n})")

        # 5) M2: Read-only Host + SNI direct-to-origin verification (12h cooldown)
        if bool(policy.get("auto_origin_verify", True)) and rc.set(f"ag:autoorigin:{project_id}", "1", nx=True, ex=43200):
            ov_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
            store.update_scan_run(ov_run, status=ScanStatus.PENDING, stats={"source": "origin_verify"})
            origin_verify_task.delay(ov_run, project_id, None)
            auto_chained.append("origin_verify")

        # 6) M3: Gated auto Favicon/Title Pivot expansion (24h cooldown, max 2 new pivots, Redis dedupe)
        if bool(policy.get("auto_pivot_expand", True)):
            from ..plugins.mapping import MAPPING_PLUGINS

            runnable_pivot_engines = [
                pk for pk in MAPPING_PLUGINS
                if (s := store.get_source(pk, redact_creds=False))
                and s.get("enabled")
                and str((s.get("credentials_json") or {}).get("api_key") or "").strip()
            ]
            if runnable_pivot_engines and rc.set(f"ag:autopivot:{project_id}", "1", nx=True, ex=86400):
                pivoted_key = f"ag:pivoted:{project_id}"
                cands = build_pivot_candidates(store, project_id, limit=8)
                picked: list[dict[str, Any]] = []
                for c in cands:
                    ck = f"{c['intent_type']}:{c['value']}"
                    if rc.sismember(pivoted_key, ck):
                        continue
                    picked.append(c)
                    if len(picked) >= 2:
                        break
                if picked:
                    for c in picked:
                        ck = f"{c['intent_type']}:{c['value']}"
                        rc.sadd(pivoted_key, ck)
                        pv_run = store.create_scan_run(project_id, mode="pivot_mapping", trigger_type="manual")
                        multi_mapping_task.delay(pv_run, project_id, runnable_pivot_engines, c["intent_type"], c["value"], False)
                    rc.expire(pivoted_key, 86400 * 30)
                    auto_chained.append(f"pivot_expand({len(picked)})")
                else:
                    rc.delete(f"ag:autopivot:{project_id}")

        # 7) P2+: Auto JS status backfill + extract_js_clues + jsluice AST extraction (12h cooldown, max 120 JS)
        if bool(policy.get("auto_jsluice", True)) and rc.set(f"ag:autojsluice:{project_id}", "1", nx=True, ex=43200):
            js_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
            store.update_scan_run(js_run, status=ScanStatus.PENDING, stats={"source": "js_enrich"})
            js_enrich_task.delay(js_run, project_id, 120)
            auto_chained.append("js_enrich")

        # 8) P2+: Auto SourceMap explicit + blind first-party mining (24h cooldown, max 40 maps)
        if bool(policy.get("auto_sourcemap", True)) and rc.set(f"ag:autosmap:{project_id}", "1", nx=True, ex=86400):
            sm_cands = [
                n for n in store.list_nodes(project_id, NodeKind.JS_ASSET)
                if (n.get("props") or {}).get("sourcemap_url")
                or (n.get("in_scope") and int((n.get("props") or {}).get("http_status") or 0) == 200)
            ]
            if sm_cands:
                sm_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                store.update_scan_run(sm_run, status=ScanStatus.PENDING, stats={"source": "sourcemap_harvest"})
                sourcemap_harvest_task.delay(sm_run, project_id, 40)
                auto_chained.append("sourcemap_harvest")
            else:
                rc.delete(f"ag:autosmap:{project_id}")

        # 9) P2+: Auto read-only console inventory harvest (24h cooldown, max 20 consoles)
        if bool(policy.get("auto_console_harvest", True)) and rc.set(f"ag:autoconsole:{project_id}", "1", nx=True, ex=86400):
            c_cats = {"ops_console", "monitoring_apm", "registry_config", "mq_console", "cicd", "api_gateway", "db_ui"}
            has_console = any(
                n.get("in_scope") and n.get("liveness_tier") in ("biz_alive", "auth_gated") and (n.get("asset_category") in c_cats)
                for n in store.list_nodes(project_id, NodeKind.SERVICE)
            )
            if has_console:
                ch_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                store.update_scan_run(ch_run, status=ScanStatus.PENDING, stats={"source": "console_harvest"})
                console_harvest_task.delay(ch_run, project_id, 20)
                auto_chained.append("console_harvest")
            else:
                rc.delete(f"ag:autoconsole:{project_id}")

        # 10) Wave 3: Low-frequency historical archive mining via gau (24h cooldown, root domains only)
        if bool(policy.get("auto_gau", True)) and rc.set(f"ag:autogau:{project_id}", "1", nx=True, ex=86400):
            from ..plugins.cli_scanners import detect_cli_tools
            roots = _project_root_domains_for_intel(store, proj)
            if roots and detect_cli_tools().get("gau", {}).get("available"):
                gau_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                store.update_scan_run(gau_run, status=ScanStatus.PENDING, stats={"tool": "gau"})
                cli_tool_task.delay(gau_run, project_id, "gau", roots[0], {"providers": "wayback,otx,urlscan", "timeout": 90}, False)
                auto_chained.append("gau")
            else:
                rc.delete(f"ag:autogau:{project_id}")
    if auto_chained:
        res["auto_chained_cli"] = auto_chained
    if selection_summary is not None or auto_chained:
        persisted_stats = {
            k: v for k, v in res.items() if k not in ("run_id", "status", "seed_fanout")
        }
        store.update_scan_run(run_id, stats=persisted_stats)
    return res


@celery_app.task(name="asset_graph.worker.recorrelate_task")
def recorrelate_task(project_id: str) -> dict[str, Any]:
    from ..correlate import build_correlations_and_scores
    from ..dedupe import cluster_services

    rc = get_redis()
    lock_key = f"ag:recorrelate:{project_id}"
    if not rc.set(lock_key, "1", nx=True, ex=120):
        return {"skipped": True, "reason": "recorrelate_locked"}
    try:
        store = get_store()
        lock_cm = store.correlate_lock(project_id) if hasattr(store, "correlate_lock") else nullcontext()
        with lock_cm:
            store.clear_derived_clusters_and_edges(project_id)
            cstats = cluster_services(store, project_id)
            rstats = build_correlations_and_scores(store, project_id)
        supp_hits = store.apply_suppression_rules(project_id)
        return {**cstats, **rstats, "suppression_hits": supp_hits}
    finally:
        rc.delete(lock_key)
