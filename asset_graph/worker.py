"""Celery application with 4 isolated queues (io_probe, passive_api, cpu_parse, notify) and Beat scheduler."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import redis
from celery import Celery
from celery.schedules import crontab
from croniter import croniter

from .db.pg_store import PGAssetStore
from .guardrail import AssetScopeGuard
from .models import AssetCategory, ChangeSeverity, ChangeType, EdgeRel, FrontierStatus, LivenessTier, NodeKind, ProbeKind, ScanStatus, ScopeConfig, ScopeStatus, SeedRecord, infer_env_tag, ip_subnet_24, normalize_domain
from .plugins.ct_logs import query_ct_certspotter, query_ct_crtsh
from .plugins.mapping import query_mapping_api
from .plugins.notify import send_webhook_digest, send_webhook_instant
from .plugins.passive_dns import query_pdns_generic
from .runner import AssetGraphRunner

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
RULES_PATH = Path(os.environ.get("RULES_PATH", "/data/rules/signatures.yaml"))
RAW_ROOT = os.environ.get("RAW_ROOT", "/data/raw")
EXPORT_ROOT = os.environ.get("EXPORT_ROOT", "/data/exports")

celery_app = Celery(
    "asset_graph",
    broker=REDIS_URL,
    backend=REDIS_URL,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"visibility_timeout": 900},
    task_routes={
        "asset_graph.worker.run_scan_task": {"queue": "io_probe"},
        "asset_graph.worker.cli_tool_task": {"queue": "io_probe"},
        "asset_graph.worker.origin_verify_task": {"queue": "io_probe"},
        "asset_graph.worker.console_harvest_task": {"queue": "io_probe"},
        "asset_graph.worker.js_enrich_task": {"queue": "io_probe"},
        "asset_graph.worker.sourcemap_harvest_task": {"queue": "io_probe"},
        "asset_graph.worker.free_intel_task": {"queue": "passive_api"},
        "asset_graph.worker.passive_expand_task": {"queue": "passive_api"},
        "asset_graph.worker.pivot_mapping_task": {"queue": "passive_api"},
        "asset_graph.worker.multi_mapping_task": {"queue": "passive_api"},
        "asset_graph.worker.recorrelate_task": {"queue": "cpu_parse"},
        "asset_graph.worker.ai_triage_task": {"queue": "cpu_parse"},
        "asset_graph.worker.dispatch_notifications_task": {"queue": "notify"},
        "asset_graph.worker.dispatch_daily_digest_task": {"queue": "notify"},
        "asset_graph.worker.scheduler_tick_task": {"queue": "notify"},
        "asset_graph.worker.gc_raw_task": {"queue": "notify"},
    },
    beat_schedule={
        "cron-scheduler-tick": {
            "task": "asset_graph.worker.scheduler_tick_task",
            "schedule": 60.0,
        },
        "daily-digest-dispatch": {
            "task": "asset_graph.worker.dispatch_daily_digest_task",
            "schedule": crontab(hour=1, minute=0),
        },
        "raw-blob-gc": {
            "task": "asset_graph.worker.gc_raw_task",
            "schedule": crontab(hour=3, minute=30),
        },
    },
)


def _redis_client() -> redis.Redis:
    return redis.Redis.from_url(REDIS_URL, decode_responses=True)


def publish_run_event(run_id: str, event: dict[str, Any]) -> None:
    try:
        r = _redis_client()
        r.publish(f"ag:run:{run_id}:events", json.dumps(event, ensure_ascii=False))
    except Exception:
        pass


def _scope_from_project(proj: dict[str, Any]) -> ScopeConfig:
    policy = dict(proj.get("policy_json") or {})
    eff_qps = max(1, int(proj.get("max_qps", 5)))
    return ScopeConfig(
        project=str(proj["id"]),
        allowed_hosts=tuple(proj.get("allowed_hosts") or ()),
        allowed_cidrs=tuple(proj.get("allowed_cidrs") or ()),
        denied_hosts=tuple(proj.get("denied_hosts") or ()),
        allowed_ports=() if proj.get("allowed_ports") is None else tuple(int(p) for p in proj["allowed_ports"]),
        allow_private_ips=bool(proj.get("allow_private_ips", False)),
        verify_tls=bool(proj.get("verify_tls", True)),
        max_qps=eff_qps,
        global_max_qps=eff_qps if eff_qps <= 2 else max(eff_qps, eff_qps * 2),
        per_host_max_qps=eff_qps,
        user_agent=str(policy.get("user_agent") or "asset-graph/0.2 (authorized-inventory)"),
        max_requests_per_service=int(proj.get("max_requests_per_service", 40)),
        max_total_requests=int(proj.get("max_daily_requests", 8000)),
        max_depth=int(proj.get("max_depth", 2)),
        max_js_files_per_service=int(policy.get("max_js_files", 15)),
        raw_retention_days=int(proj.get("raw_retention_days", 30)),
        parse_sourcemap_meta=bool(policy.get("parse_sourcemap_meta", True)),
        enable_inferred_hints=bool(policy.get("enable_inferred_hints", False)),
        check_version_coexistence=bool(policy.get("check_version_coexistence", True)),
        policy_json=policy,
    )


def _rules_file() -> Path:
    if RULES_PATH.exists():
        return RULES_PATH
    return Path(__file__).parent / "rules" / "signatures.yaml"


@celery_app.task(name="asset_graph.worker.run_scan_task")
def run_scan_task(run_id: str, project_id: str, mode: str = "incremental") -> dict[str, Any]:
    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        return {"error": "project not found"}

    cfg = _scope_from_project(proj)
    out_dir = Path(EXPORT_ROOT) / str(project_id)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Seed frontier for fresh runs that don't yet have queued frontier items.
    existing_frontier = store.list_frontier(run_id)
    if not existing_frontier:
        nodes = store.list_nodes(project_id, include_inferred=False)
        for n in nodes:
            if not n.get("in_scope") or n.get("lifecycle") == "suppressed":
                continue
            if n["kind"] == NodeKind.SERVICE.value and not n["canonical_key"].startswith("udp://"):
                store.enqueue_frontier(project_id, run_id, "service", n["canonical_key"], depth=0, priority=10, source_ref="project_rescan", trigger_reason=f"{mode}_rescan")
            elif n["kind"] == NodeKind.DOMAIN.value:
                store.enqueue_frontier(project_id, run_id, "domain", n["canonical_key"], depth=0, priority=8, source_ref="project_rescan", trigger_reason=f"{mode}_rescan")

    cancel_key = f"ag:run:{run_id}:cancel"
    rc = _redis_client()

    import threading
    stop_evt = threading.Event()

    def _on_progress(payload: dict[str, Any]) -> None:
        if rc.get(cancel_key):
            stop_evt.set()
        publish_run_event(run_id, {"type": "progress", **payload})

    publish_run_event(run_id, {"type": "started", "run_id": run_id, "mode": mode})
    from .probe import make_dns_resolver
    doh_url = str((proj.get("policy_json") or {}).get("doh_url") or os.getenv("ASSET_GRAPH_DOH_URL", "https://dns.alidns.com/resolve"))
    runner = AssetGraphRunner(
        cfg,
        out_dir,
        store=store,
        rules_path=_rules_file(),
        resolver=make_dns_resolver(doh_url),
        stop_event=stop_evt,
        on_progress=_on_progress,
        write_exports=True,
        probe_concurrency=int((proj.get("policy_json") or {}).get("probe_concurrency") or 10),
    )
    if existing_frontier:
        # Restore seed keys for fanout stats on initial run.
        for f in existing_frontier:
            if f["depth"] == 0:
                runner._seed_keys.add(f["target_key"])
                node = store.get_node_by_key(project_id, NodeKind.SERVICE if f["target_kind"] == "service" else NodeKind.DOMAIN, f["target_key"])
                if node:
                    runner._seed_ids.append(node["id"])
    res = runner.run_seed_records([], run_id=run_id)
    store.apply_suppression_rules(project_id)
    dispatch_notifications_task.delay(project_id, run_id)

    # Auto-chain follow-up enrichment pipelines once per cooldown window on primary completed scans.
    auto_chained: list[str] = []
    policy = dict(proj.get("policy_json") or {})
    if _is_primary_completed_scan(existing_frontier, res):
        rc = _redis_client()
        # 1) Go CLI scanners (1h cooldown)
        if bool(policy.get("auto_cli_tools", True)):
            from .plugins.cli_scanners import detect_cli_tools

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
            from .plugins.mapping import MAPPING_PLUGINS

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
            from .plugins.mapping import MAPPING_PLUGINS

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

        # 7) P2: Auto JS status backfill + jsluice AST extraction (12h cooldown, max 60 JS)
        if bool(policy.get("auto_jsluice", True)) and rc.set(f"ag:autojsluice:{project_id}", "1", nx=True, ex=43200):
            js_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
            store.update_scan_run(js_run, status=ScanStatus.PENDING, stats={"source": "js_enrich"})
            js_enrich_task.delay(js_run, project_id, 60)
            auto_chained.append("js_enrich")

        # 8) P2: Auto SourceMap first-party source & comment mining (24h cooldown, max 25 maps)
        if bool(policy.get("auto_sourcemap", True)) and rc.set(f"ag:autosmap:{project_id}", "1", nx=True, ex=86400):
            sm_cands = [
                n for n in store.list_nodes(project_id, NodeKind.JS_ASSET)
                if (n.get("props") or {}).get("sourcemap_url")
            ]
            if sm_cands:
                sm_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                store.update_scan_run(sm_run, status=ScanStatus.PENDING, stats={"source": "sourcemap_harvest"})
                sourcemap_harvest_task.delay(sm_run, project_id, 25)
                auto_chained.append("sourcemap_harvest")
            else:
                rc.delete(f"ag:autosmap:{project_id}")

        # 9) P2: Auto read-only console inventory harvest (24h cooldown, max 15 consoles)
        if bool(policy.get("auto_console_harvest", True)) and rc.set(f"ag:autoconsole:{project_id}", "1", nx=True, ex=86400):
            c_cats = {"ops_console", "monitoring_apm", "registry_config", "mq_console", "cicd", "api_gateway", "db_ui"}
            has_console = any(
                n.get("in_scope") and n.get("liveness_tier") in ("biz_alive", "auth_gated") and (n.get("asset_category") in c_cats)
                for n in store.list_nodes(project_id, NodeKind.SERVICE)
            )
            if has_console:
                ch_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                store.update_scan_run(ch_run, status=ScanStatus.PENDING, stats={"source": "console_harvest"})
                console_harvest_task.delay(ch_run, project_id, 15)
                auto_chained.append("console_harvest")
            else:
                rc.delete(f"ag:autoconsole:{project_id}")
    if auto_chained:
        res["auto_chained_cli"] = auto_chained
    return res


_AUTO_REENTRY_PREFIXES = (
    "naabu_",
    "katana_",
    "cli_auto_",
    "mapping_auto_",
    "urlscan_auto_",
    "idb_auto_",
    "otx_auto_",
    "passive_auto_",
)


def _is_primary_completed_scan(existing_frontier: list[dict[str, Any]], res: dict[str, Any]) -> bool:
    if res.get("status") != "completed":
        return False
    # Prevent infinite loops: never re-chain from runs spawned by auto-chained tool/intel/mapping outputs.
    if any(str(f.get("trigger_reason") or "").startswith(_AUTO_REENTRY_PREFIXES) for f in (existing_frontier or [])):
        return False
    return True


def _should_auto_chain_cli(proj: dict[str, Any], existing_frontier: list[dict[str, Any]], res: dict[str, Any]) -> bool:
    if not bool((proj.get("policy_json") or {}).get("auto_cli_tools", True)):
        return False
    return _is_primary_completed_scan(existing_frontier, res)


def _passive_in_scope(dom: str, proj: dict[str, Any]) -> bool:
    denied = any(
        dom == p or (p.startswith("*.") and (dom == p[2:] or dom.endswith("." + p[2:])))
        for p in (proj.get("denied_hosts") or [])
    )
    if denied:
        return False
    return any(
        p.strip() == "*" or dom == p or (p.startswith("*.") and (dom == p[2:] or dom.endswith("." + p[2:])))
        for p in (proj.get("allowed_hosts") or [])
    )


@celery_app.task(name="asset_graph.worker.passive_expand_task")
def passive_expand_task(project_id: str, domain: str, plugin_key: str = "ct_crtsh", auto_enqueue: bool = False) -> dict[str, Any]:
    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    src = store.get_source(plugin_key, redact_creds=False)
    if not proj or not src or not src["enabled"]:
        return {"skipped": True, "reason": "disabled_or_missing"}
    if not store.consume_source_quota(plugin_key, 1):
        return {"skipped": True, "reason": "quota_exceeded"}

    added = 0
    new_in_scope: list[str] = []
    effective_plugin = plugin_key
    if plugin_key == "ct_crtsh":
        try:
            hits = query_ct_crtsh(domain)
        except Exception:
            cs_src = store.get_source("ct_certspotter", redact_creds=False) or {}
            cs_key = str(((cs_src.get("credentials_json") or {}) if isinstance(cs_src, dict) else {}).get("api_key") or "")
            hits = query_ct_certspotter(domain, api_key=cs_key)
            effective_plugin = "ct_certspotter"
        for h in hits:
            dom = normalize_domain(h["domain"])
            in_scope = _passive_in_scope(dom, proj)
            _, created = store.upsert_node(project_id, NodeKind.DOMAIN, dom, scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE, source=effective_plugin, props_patch={"env_tag": infer_env_tag(dom), "issuer": h.get("issuer", "")})
            if created:
                added += 1
                if in_scope:
                    new_in_scope.append(dom)
    elif plugin_key == "ct_certspotter":
        hits = query_ct_certspotter(domain, api_key=str((src["credentials_json"] or {}).get("api_key") or ""))
        for h in hits:
            dom = normalize_domain(h["domain"])
            in_scope = _passive_in_scope(dom, proj)
            _, created = store.upsert_node(project_id, NodeKind.DOMAIN, dom, scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE, source="ct_certspotter", props_patch={"env_tag": infer_env_tag(dom)})
            if created:
                added += 1
                if in_scope:
                    new_in_scope.append(dom)
    elif plugin_key == "pdns_generic":
        hits = query_pdns_generic(domain, config=src["config_json"], credentials=src["credentials_json"])
        did, _ = store.upsert_node(project_id, NodeKind.DOMAIN, normalize_domain(domain), scope_status=ScopeStatus.IN_SCOPE, source="pdns_generic")
        for h in hits:
            ip = h["ip"]
            ip_id, created = store.upsert_node(project_id, NodeKind.IP, ip, scope_status=ScopeStatus.IN_SCOPE, source="pdns_generic", props_patch={"subnet_24": ip_subnet_24(ip), "hist_last_seen": h.get("last_seen", "")})
            store.upsert_edge(project_id, did, ip_id, EdgeRel.RESOLVES_TO_HIST, "pdns_generic", f"pdns:{domain}")
            store.add_observation(project_id, None, did, ProbeKind.DNS_HIST, url=domain, meta=h)
            if created:
                added += 1
    queued_run_id = None
    if auto_enqueue and new_in_scope:
        queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
        for dom in dict.fromkeys(new_in_scope):
            store.enqueue_frontier(project_id, queued_run_id, "domain", dom, depth=0, priority=7, source_ref=f"{plugin_key}:{domain}", trigger_reason="passive_auto_enqueue")
        run_scan_task.delay(queued_run_id, project_id, "incremental")
    return {"plugin_key": plugin_key, "domain": domain, "added": added, "queued_run_id": queued_run_id, "queued_domains": len(new_in_scope) if queued_run_id else 0}


def _ingest_mapping_hit(
    store: PGAssetStore,
    project_id: str,
    proj: dict[str, Any],
    guard: AssetScopeGuard,
    run_id: str | None,
    hit: dict[str, Any],
    query: str,
    source_label: str,
    is_cdn_fn: Any,
) -> tuple[bool, str | None]:
    from .models import normalize_ip

    url = str(hit.get("url") or "").strip()
    if not url:
        return False, None
    st = guard.classify_url(url)
    ip_val = normalize_ip(str(hit.get("ip") or ""))
    dom_val = normalize_domain(str(hit.get("domain") or ""))
    nid, created = store.upsert_node(
        project_id,
        NodeKind.SERVICE,
        url,
        scope_status=st,
        source=source_label,
        props_patch={
            "title": str(hit.get("title") or ""),
            "pivot_query": query,
            "ip": ip_val,
            "port": int(hit.get("port") or 0),
            "mapping_sources": sorted(set(hit.get("sources") or [source_label])),
        },
    )
    if ip_val:
        ip_props: dict[str, Any] = {"subnet_24": ip_subnet_24(ip_val)}
        if is_cdn_fn(ip_val):
            ip_props["cdn_waf_vendor"] = "cloudflare"
        ip_id, _ = store.upsert_node(
            project_id,
            NodeKind.IP,
            ip_val,
            scope_status=guard.classify_ip(ip_val),
            source=source_label,
            props_patch=ip_props,
        )
        store.upsert_edge(project_id, ip_id, nid, EdgeRel.SERVES, source_label, f"{source_label}:{query[:60]}")
        if dom_val:
            dom_in = _passive_in_scope(dom_val, proj)
            dom_id, _ = store.upsert_node(
                project_id,
                NodeKind.DOMAIN,
                dom_val,
                scope_status=ScopeStatus.IN_SCOPE if dom_in else ScopeStatus.OUT_OF_SCOPE_CLUE,
                source=source_label,
                props_patch={"env_tag": infer_env_tag(dom_val)},
            )
            store.upsert_edge(project_id, dom_id, ip_id, EdgeRel.RESOLVES_TO_HIST, source_label, f"{source_label}:{query[:60]}")
    store.add_observation(project_id, run_id, nid, ProbeKind.PASSIVE_API, url=url, meta={"query": query, **hit})
    return created, (url if (created and st == ScopeStatus.IN_SCOPE) else None)


@celery_app.task(name="asset_graph.worker.pivot_mapping_task")
def pivot_mapping_task(
    project_id: str,
    plugin_key: str,
    query: str,
    run_id: str | None = None,
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    from .plugins.free_intel import is_known_cdn_ip

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    src = store.get_source(plugin_key, redact_creds=False)
    if not src or not src["enabled"]:
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=f"{plugin_key} disabled")
        return {"skipped": True, "reason": "plugin_disabled"}
    if not store.consume_source_quota(plugin_key, 1):
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=f"{plugin_key} quota_exceeded")
        return {"skipped": True, "reason": "quota_exceeded"}
    if run_id:
        store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat())
    guard = AssetScopeGuard(_scope_from_project(proj))
    try:
        hits = query_mapping_api(plugin_key, query, credentials=src["credentials_json"], config=src["config_json"])
        added = 0
        new_in_scope: list[str] = []
        for h in hits:
            created, enqueue_url = _ingest_mapping_hit(store, project_id, proj, guard, run_id, h, query, plugin_key, is_known_cdn_ip)
            if created:
                added += 1
            if enqueue_url:
                new_in_scope.append(enqueue_url)
        queued_run_id: str | None = None
        if auto_enqueue and new_in_scope:
            queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
            for u in dict.fromkeys(new_in_scope):
                store.enqueue_frontier(project_id, queued_run_id, "service", u, depth=0, priority=7, source_ref=f"{plugin_key}:{query[:40]}", trigger_reason="mapping_auto_enqueue")
            run_scan_task.delay(queued_run_id, project_id, "incremental")
        if hits:
            recorrelate_task.delay(project_id)
        stats = {"plugin": plugin_key, "query": query, "hits": len(hits), "added": added, "new_in_scope": len(new_in_scope), "queued_run_id": queued_run_id}
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
        return stats
    except Exception as exc:
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=f"{type(exc).__name__}: {exc}")
        return {"plugin_key": plugin_key, "error": str(exc)}


@celery_app.task(name="asset_graph.worker.multi_mapping_task")
def multi_mapping_task(
    run_id: str,
    project_id: str,
    plugins: list[str] | None,
    intent_type: str,
    value: str,
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from .plugins.free_intel import is_known_cdn_ip
    from .plugins.mapping import MAPPING_PLUGINS, build_mapping_queries

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat())
    queries = build_mapping_queries(intent_type, value)
    if not queries:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="empty mapping query value")
        return {"error": "empty_query"}
    wanted = [p for p in (plugins or list(MAPPING_PLUGINS)) if p in MAPPING_PLUGINS]
    enabled_sources: list[dict[str, Any]] = []
    skipped: dict[str, str] = {}
    for pk in wanted:
        src = store.get_source(pk, redact_creds=False)
        if not src or not src.get("enabled"):
            skipped[pk] = "disabled"
            continue
        if not str((src.get("credentials_json") or {}).get("api_key") or "").strip():
            skipped[pk] = "missing_api_key"
            continue
        if not store.consume_source_quota(pk, 1):
            skipped[pk] = "quota_exceeded"
            continue
        enabled_sources.append(src)
    if not enabled_sources:
        msg = f"no runnable mapping plugins ({skipped})"
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=msg)
        return {"error": "no_enabled_plugins", "skipped": skipped}

    _ENGINE_MIN_SPACING = {
        "mapping_fofa": 3.0,
        "mapping_shodan": 1.5,
        "mapping_hunter": 2.0,
        "mapping_quake": 2.0,
    }

    def _run_one(src_row: dict[str, Any]) -> tuple[str, list[dict[str, Any]], str]:
        import time as _time
        pk = src_row["plugin_key"]
        spacing = _ENGINE_MIN_SPACING.get(pk, 2.0)
        rc_rate = _redis_client()
        lock_key = f"ag:rate:{pk}"
        # Wait up to 12s for per-engine spacing slot to eliminate concurrent 429 bursts
        for _ in range(24):
            if rc_rate.set(lock_key, "1", nx=True, px=int(spacing * 1000)):
                break
            _time.sleep(0.5)
        try:
            rows = query_mapping_api(pk, queries[pk], credentials=src_row["credentials_json"], config=src_row["config_json"])
            return pk, rows, ""
        except Exception as exc:
            from .guardrail import redact_secrets
            return pk, [], redact_secrets(f"{type(exc).__name__}: {exc}")

    merged: dict[str, dict[str, Any]] = {}
    per_engine: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(4, len(enabled_sources))) as pool:
        futs = [pool.submit(_run_one, s) for s in enabled_sources]
        for fut in as_completed(futs):
            pk, rows, err = fut.result()
            per_engine[pk] = {"query": queries[pk], "hits": len(rows), "error": err}
            for h in rows:
                u = h["url"]
                if u not in merged:
                    merged[u] = {**h, "sources": [pk]}
                else:
                    if pk not in merged[u]["sources"]:
                        merged[u]["sources"].append(pk)
                    if not merged[u].get("ip") and h.get("ip"):
                        merged[u]["ip"] = h["ip"]
                    if not merged[u].get("domain") and h.get("domain"):
                        merged[u]["domain"] = h["domain"]
                    if not merged[u].get("title") and h.get("title"):
                        merged[u]["title"] = h["title"]

    guard = AssetScopeGuard(_scope_from_project(proj))
    added = 0
    new_in_scope: list[str] = []
    for h in merged.values():
        primary_src = h["sources"][0]
        created, enqueue_url = _ingest_mapping_hit(
            store, project_id, proj, guard, run_id, h, queries.get(primary_src, value), primary_src, is_known_cdn_ip
        )
        if created:
            added += 1
        if enqueue_url:
            new_in_scope.append(enqueue_url)
    queued_run_id: str | None = None
    if auto_enqueue and new_in_scope:
        queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
        for u in dict.fromkeys(new_in_scope):
            store.enqueue_frontier(project_id, queued_run_id, "service", u, depth=0, priority=7, source_ref=f"multi_mapping:{intent_type}", trigger_reason="mapping_auto_enqueue")
        run_scan_task.delay(queued_run_id, project_id, "incremental")
    if merged:
        recorrelate_task.delay(project_id)
    any_ok = any(not v["error"] for v in per_engine.values())
    any_err = any(bool(v["error"]) for v in per_engine.values())
    final_status = ScanStatus.PARTIAL_FAILED if (any_ok and any_err) else (ScanStatus.COMPLETED if any_ok else ScanStatus.FAILED)
    stats = {
        "intent_type": intent_type,
        "value": value,
        "per_engine": per_engine,
        "skipped": skipped,
        "unique_hits": len(merged),
        "added": added,
        "new_in_scope": len(new_in_scope),
        "queued_run_id": queued_run_id,
    }
    err_summary = "; ".join(f"{k}: {v['error']}" for k, v in per_engine.items() if v["error"])
    store.update_scan_run(
        run_id,
        status=final_status,
        finished_at=datetime.now(timezone.utc).isoformat(),
        stats=stats,
        error_summary=err_summary[:500] if err_summary else None,
    )
    return stats


@celery_app.task(name="asset_graph.worker.ai_triage_task")
def ai_triage_task(
    project_id: str,
    top_n: int = 10,
    node_id: str | None = None,
    skip_analyzed: bool = False,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Generate structured AI (or offline heuristic fallback) triage briefs for top representative services."""
    from .export import build_service_context_pack
    from .plugins.ai_triage import analyze_node_with_llm

    store = PGAssetStore(RAW_ROOT)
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
    for e in edges:
        rel = e.get("rel")
        src, dst = by_id.get(e["src_id"]), by_id.get(e["dst_id"])
        if not src or not dst:
            continue
        if rel == "exposes_endpoint" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.ENDPOINT.value:
            svc_eps.setdefault(src["id"], []).append(dst)
        elif rel in ("c_b_hint", "sso_linked"):
            cb_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            cb_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel == "env_pair":
            env_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            env_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel == "owner_match":
            owner_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            owner_peers.setdefault(dst["id"], []).append(src["canonical_key"])

    if node_id:
        targets = [by_id[node_id]] if node_id in by_id else []
    else:
        svcs = [
            n for n in all_nodes
            if n["kind"] == NodeKind.SERVICE.value
            and n.get("in_scope")
            and n.get("is_representative")
            and n.get("liveness_tier") != "unreachable"
        ]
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

    analyzed = 0
    modes: dict[str, int] = {}
    try:
        for n in targets:
            ctx = build_service_context_pack(
                n,
                endpoints=svc_eps.get(n["id"]),
                c_b_peers=cb_peers.get(n["id"]),
                env_peers=env_peers.get(n["id"]),
                owner_peers=owner_peers.get(n["id"]),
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
                stats={"source": "ai_triage", "analyzed": analyzed, "modes": modes, "skip_analyzed": bool(skip_analyzed)},
                error_summary=f"{type(exc).__name__}: {exc}"[:500],
            )
        raise
    # Release auto-ai cooldown if nothing was analyzed yet (e.g. fired before naabu/mapping found alive HTTP services).
    if analyzed == 0 and not node_id:
        try:
            _redis_client().delete(f"ag:autoai:{project_id}")
        except Exception:
            pass
    out = {"source": "ai_triage", "project_id": project_id, "analyzed": analyzed, "modes": modes, "skip_analyzed": bool(skip_analyzed)}
    if run_id:
        store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=out)
    return out


@celery_app.task(name="asset_graph.worker.recorrelate_task")
def recorrelate_task(project_id: str) -> dict[str, Any]:
    from .correlate import build_correlations_and_scores
    from .dedupe import cluster_services

    rc = _redis_client()
    lock_key = f"ag:recorrelate:{project_id}"
    if not rc.set(lock_key, "1", nx=True, ex=120):
        return {"skipped": True, "reason": "recorrelate_locked"}
    try:
        store = PGAssetStore(RAW_ROOT)
        store.clear_derived_clusters_and_edges(project_id)
        cstats = cluster_services(store, project_id)
        rstats = build_correlations_and_scores(store, project_id)
        supp_hits = store.apply_suppression_rules(project_id)
        return {**cstats, **rstats, "suppression_hits": supp_hits}
    finally:
        rc.delete(lock_key)


@celery_app.task(name="asset_graph.worker.dispatch_notifications_task")
def dispatch_notifications_task(project_id: str, run_id: str) -> dict[str, Any]:
    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    wh = store.get_source("webhook_generic", redact_creds=False)
    if not proj or not wh or not wh["enabled"]:
        return {"skipped": True}
    url = str((wh["credentials_json"] or {}).get("webhook_url") or (wh["config_json"] or {}).get("webhook_url") or "").strip()
    if not url:
        return {"skipped": True, "reason": "no_webhook_url"}
    raw_events = [e for e in store.list_changes(project_id, digest_bucket="instant", limit=200) if e.get("scan_run_id") == run_id and not e.get("notified_at")]
    if not raw_events:
        return {"sent": 0, "muted": 0}
    muted_ids = store.get_muted_node_ids(project_id)
    muted_events = [e for e in raw_events if str(e.get("node_id") or "") in muted_ids]
    events = [e for e in raw_events if str(e.get("node_id") or "") not in muted_ids]
    if muted_events:
        store.mark_changes_notified([int(e["id"]) for e in muted_events])
    if not events:
        return {"sent": 0, "muted": len(muted_events)}
    res = send_webhook_instant(url, proj["name"], events)
    store.mark_changes_notified([int(e["id"]) for e in events])
    return {**res, "muted": len(muted_events)}


@celery_app.task(name="asset_graph.worker.dispatch_daily_digest_task")
def dispatch_daily_digest_task() -> dict[str, Any]:
    store = PGAssetStore(RAW_ROOT)
    wh = store.get_source("webhook_generic", redact_creds=False)
    if not wh or not wh["enabled"]:
        return {"skipped": True}
    url = str((wh["credentials_json"] or {}).get("webhook_url") or (wh["config_json"] or {}).get("webhook_url") or "").strip()
    if not url:
        return {"skipped": True}
    results = {}
    for proj in store.list_projects():
        raw_events = [e for e in store.list_changes(proj["id"], digest_bucket="daily_digest", limit=100) if not e.get("notified_at")]
        if not raw_events:
            continue
        muted_ids = store.get_muted_node_ids(proj["id"])
        muted_events = [e for e in raw_events if str(e.get("node_id") or "") in muted_ids]
        events = [e for e in raw_events if str(e.get("node_id") or "") not in muted_ids]
        if muted_events:
            store.mark_changes_notified([int(e["id"]) for e in muted_events])
        if not events:
            results[proj["name"]] = {"sent": 0, "muted": len(muted_events)}
            continue
        r = send_webhook_digest(url, proj["name"], events, quiet_hours_utc=proj.get("quiet_hours_utc"))
        if not r.get("skipped_quiet"):
            store.mark_changes_notified([int(e["id"]) for e in events])
        results[proj["name"]] = {**r, "muted": len(muted_events)}
    return results


@celery_app.task(name="asset_graph.worker.scheduler_tick_task")
def scheduler_tick_task() -> dict[str, Any]:
    """Check project `schedule_cron` every minute and enqueue incremental scans when due."""
    store = PGAssetStore(RAW_ROOT)
    rc = _redis_client()
    now = datetime.now(timezone.utc)
    minute_key = now.strftime("%Y%m%d%H%M")
    triggered: list[str] = []
    for proj in store.list_projects():
        cron_expr = (proj.get("schedule_cron") or "").strip()
        if not cron_expr:
            continue
        try:
            if not croniter.match(cron_expr, now):
                continue
        except Exception:
            continue
        lock_k = f"ag:cron:{proj['id']}:{minute_key}"
        if not rc.set(lock_k, "1", nx=True, ex=90):
            continue
        run_id = store.create_scan_run(proj["id"], mode="incremental", trigger_type="scheduled")
        run_scan_task.delay(run_id, proj["id"], "incremental")
        triggered.append(proj["name"])
    reaped: list[str] = []
    try:
        from datetime import timedelta
        from .db.pg_models import FrontierItem, ScanRun
        from sqlalchemy import select, update

        cutoff_run = now - timedelta(minutes=90)
        cutoff_pend = now - timedelta(minutes=60)
        with store._session() as s:
            stale_rows = s.execute(
                select(ScanRun).where(
                    ((ScanRun.status == "running") & (ScanRun.started_at < cutoff_run))
                    | ((ScanRun.status == "pending") & (ScanRun.created_at < cutoff_pend))
                )
            ).scalars().all()
            for r in stale_rows:
                r.status = "failed"
                r.finished_at = now
                r.error_summary = (r.error_summary or "") + " [reaped: stale run timeout]"
                s.execute(
                    update(FrontierItem)
                    .where(FrontierItem.scan_run_id == r.id, FrontierItem.status == "running")
                    .values(status="pending")
                )
                reaped.append(str(r.id))
            if stale_rows:
                s.commit()
    except Exception:
        pass
    return {"triggered": triggered, "reaped": reaped}


@celery_app.task(name="asset_graph.worker.gc_raw_task")
def gc_raw_task() -> dict[str, Any]:
    store = PGAssetStore(RAW_ROOT)
    removed = store.gc_raw(dry_run=False)
    return {"removed_count": len(removed)}


@celery_app.task(name="asset_graph.worker.cli_tool_task")
def cli_tool_task(
    run_id: str,
    project_id: str,
    tool: str,
    target: str = "",
    options: dict[str, Any] | None = None,
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    from .models import normalize_endpoint_key, normalize_service_url
    from .plugins.cli_scanners import run_katana, run_naabu, run_subfinder
    from .probe import make_dns_resolver

    opts = dict(options or {})
    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}

    guard = AssetScopeGuard(_scope_from_project(proj))
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat())
    max_qps = max(1, int(proj.get("max_qps") or 5))
    added = 0
    queued_run_id: str | None = None
    try:
        if tool == "subfinder":
            base = normalize_domain(target)
            if not base:
                raise ValueError("subfinder requires a valid domain target")
            res = run_subfinder(base, rate_limit=max_qps, timeout=int(opts.get("timeout") or 120))
            new_in_scope: list[str] = []
            for h in res["hits"]:
                dom = normalize_domain(h["domain"])
                in_scope = _passive_in_scope(dom, proj)
                _, created = store.upsert_node(
                    project_id, NodeKind.DOMAIN, dom,
                    scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE,
                    source="subfinder",
                    props_patch={"env_tag": infer_env_tag(dom), "subfinder_sources": h.get("sources") or []},
                )
                if created:
                    added += 1
                    if in_scope:
                        new_in_scope.append(dom)
            if auto_enqueue and new_in_scope:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for dom in dict.fromkeys(new_in_scope):
                    store.enqueue_frontier(project_id, queued_run_id, "domain", dom, depth=0, priority=7, source_ref=f"subfinder:{base}", trigger_reason="subfinder_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            stats = {"tool": "subfinder", "domain": base, "hits": len(res["hits"]), "added": added, "queued_run_id": queued_run_id, "queued_domains": len(new_in_scope) if queued_run_id else 0}
        elif tool == "naabu":
            known_cdn_ips = {
                n["canonical_key"]
                for n in store.list_nodes(project_id, NodeKind.IP)
                if (n.get("props") or {}).get("cdn_waf_vendor")
            }
            if target.strip():
                raw_targets = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                dom_nodes = [n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.DOMAIN) if n.get("in_scope")][:60]
                non_cdn_ip_nodes = [
                    n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.IP)
                    if n.get("in_scope") and n["canonical_key"] not in known_cdn_ips
                ][:30]
                raw_targets = list(dict.fromkeys(dom_nodes + non_cdn_ip_nodes))
            resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
            ports = str(opts.get("ports") or "top-100")
            rate = max(10, min(max_qps * 10, 200))
            eff_timeout = int(opts.get("timeout") or (300 if ports.strip().lower() in ("full", "all", "1-65535", "-") else 180))
            res = run_naabu(
                raw_targets, ports=ports, rate=rate, timeout=eff_timeout,
                resolver=resolver, allow_private_ips=bool(proj.get("allow_private_ips")),
                skip_cdn_ips=bool(opts.get("skip_cdn_ips", True)),
                extra_cdn_ips=known_cdn_ips,
            )
            # Tarpit / WAF all-ports circuit breaker: avoid flooding nodes with 100s of fake open ports per host
            _PRIORITY_WEB_PORTS = {80, 443, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9443, 3000, 5000, 5601, 15672, 22, 3306, 6379, 27017}
            hits_by_host: dict[str, list[dict[str, Any]]] = {}
            for h in res["hits"]:
                hits_by_host.setdefault(str(h.get("host") or h.get("ip") or ""), []).append(h)
            tarpit_hosts: list[str] = []
            filtered_hits: list[dict[str, Any]] = []
            for hname, hlist in hits_by_host.items():
                non_std = [x for x in hlist if int(x.get("port") or 0) not in (80, 443)]
                if len(non_std) > 25:
                    tarpit_hosts.append(hname)
                    kept = [x for x in hlist if int(x.get("port") or 0) in _PRIORITY_WEB_PORTS]
                    kept.sort(key=lambda x: int(x.get("port") or 0))
                    for x in kept[:10]:
                        x["_tarpit_suspected"] = True
                    filtered_hits.extend(kept[:10])
                else:
                    filtered_hits.extend(hlist)

            new_svcs: list[str] = []
            for h in filtered_hits:
                st = guard.classify_url(h["service_url"])
                if st != ScopeStatus.IN_SCOPE:
                    continue
                ip_id, _ = store.upsert_node(project_id, NodeKind.IP, h["ip"], scope_status=guard.classify_ip(h["ip"]), source="naabu", props_patch={"subnet_24": ip_subnet_24(h["ip"])})
                spatch: dict[str, Any] = {"host": h["host"], "port": h["port"], "from_portscan": True}
                if h.get("_tarpit_suspected"):
                    spatch["tarpit_suspected"] = True
                svc_id, created = store.upsert_node(project_id, NodeKind.SERVICE, h["service_url"], scope_status=st, source="naabu", props_patch=spatch)
                store.upsert_edge(project_id, ip_id, svc_id, EdgeRel.SERVES, "naabu", f"naabu:{ports}")
                if created:
                    added += 1
                    if not h.get("_tarpit_suspected"):
                        new_svcs.append(h["service_url"])
            if auto_enqueue and new_svcs:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for svc_url in dict.fromkeys(new_svcs):
                    store.enqueue_frontier(project_id, queued_run_id, "service", svc_url, depth=0, priority=8, source_ref=f"naabu:{ports}", trigger_reason="naabu_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            fpx_targets = list(dict.fromkeys(
                f"{h['ip']}:{h['port']}" for h in filtered_hits
                if int(h.get("port") or 0) not in (0, 80, 443) and not h.get("_tarpit_suspected")
            ))[:50]
            fpx_run_id: str | None = None
            if fpx_targets and bool((proj.get("policy_json") or {}).get("auto_cli_tools", True)):
                from .plugins.cli_scanners import detect_cli_tools

                if detect_cli_tools().get("fingerprintx", {}).get("available") and _redis_client().set(f"ag:autofpx:{project_id}", "1", nx=True, ex=1800):
                    fpx_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                    cli_tool_task.delay(fpx_run_id, project_id, "fingerprintx", ",".join(fpx_targets), {"udp": False, "timeout": 90, "from_auto_cli": True}, False)
            stats = {"tool": "naabu", "ports": ports, "scanned_ips": res.get("scanned_ips", 0), "skipped_cdn_ips": res.get("skipped_cdn_ips", []), "raw_hits": len(res["hits"]), "hits": len(filtered_hits), "tarpit_hosts": tarpit_hosts, "added": added, "queued_run_id": queued_run_id, "chained_fingerprintx_run_id": fpx_run_id}
        elif tool == "katana":
            if target.strip():
                seed_urls = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                seed_urls = [
                    n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.SERVICE)
                    if n.get("in_scope") and n.get("liveness_tier") in ("biz_alive", "auth_gated")
                ][:15]
            seed_urls = [u for u in seed_urls if guard.classify_url(u) == ScopeStatus.IN_SCOPE]
            res = run_katana(seed_urls, depth=int(opts.get("depth") or 2), rate_limit=max_qps, timeout=int(opts.get("timeout") or 180))
            js_added = 0
            ep_added = 0
            new_svcs: list[str] = []
            for h in res["hits"]:
                if guard.classify_url(h["url"]) != ScopeStatus.IN_SCOPE:
                    continue
                svc_key, _, _, _ = normalize_service_url(h["url"])
                if not svc_key:
                    continue
                svc_id, svc_created = store.upsert_node(project_id, NodeKind.SERVICE, svc_key, scope_status=ScopeStatus.IN_SCOPE, source="katana")
                if svc_created:
                    new_svcs.append(svc_key)
                if h["is_js"] and h["js_url"]:
                    jid, jnew = store.upsert_node(project_id, NodeKind.JS_ASSET, h["js_url"], scope_status=ScopeStatus.IN_SCOPE, source="katana", props_patch={"parent_service": svc_key})
                    store.upsert_edge(project_id, svc_id, jid, EdgeRel.LOADS_JS, "katana", f"katana:{run_id[:8]}")
                    if jnew:
                        js_added += 1
                        added += 1
                else:
                    eff_method = str(h.get("method") or "GET").upper()
                    raw_target = h.get("url") or h.get("path") or "/"
                    ekey, ptmpl, params = normalize_endpoint_key(svc_key, raw_target, eff_method)
                    eid, enew = store.upsert_node(project_id, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="katana", props_patch={"method": eff_method, "path_template": ptmpl, "param_names": params})
                    store.upsert_edge(project_id, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "katana", f"katana:{run_id[:8]}")
                    if enew:
                        ep_added += 1
                        added += 1
            if auto_enqueue and new_svcs:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for svc_url in dict.fromkeys(new_svcs):
                    store.enqueue_frontier(project_id, queued_run_id, "service", svc_url, depth=0, priority=7, source_ref=f"katana:{run_id[:8]}", trigger_reason="katana_svc_baseline")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            if added > 0:
                recorrelate_task.delay(project_id)
            stats = {"tool": "katana", "scanned_urls": res.get("scanned_urls", 0), "hits": len(res["hits"]), "added": added, "js_added": js_added, "ep_added": ep_added, "new_services": len(new_svcs), "queued_run_id": queued_run_id}
        elif tool == "udp":
            from .plugins.cli_scanners import run_udp_discovery

            if target.strip():
                raw_targets = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                raw_targets = [n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.IP) if n.get("in_scope")][:50]
            resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
            known_cdn_ips = {
                n["canonical_key"]
                for n in store.list_nodes(project_id, NodeKind.IP)
                if (n.get("props") or {}).get("cdn_waf_vendor")
            }
            raw_ports = opts.get("ports") or (161, 5353, 123, 1900)
            if isinstance(raw_ports, str):
                udp_ports = tuple(int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit())
            else:
                udp_ports = tuple(int(p) for p in raw_ports)
            res = run_udp_discovery(
                raw_targets,
                ports=udp_ports or (161, 5353, 123, 1900),
                timeout=float(opts.get("timeout") or 1.5),
                resolver=resolver,
                allow_private_ips=bool(proj.get("allow_private_ips")),
                skip_cdn_ips=bool(opts.get("skip_cdn_ips", True)),
                extra_cdn_ips=known_cdn_ips,
            )
            for h in res["hits"]:
                ip_id, _ = store.upsert_node(
                    project_id, NodeKind.IP, h["ip"],
                    scope_status=guard.classify_ip(h["ip"]), source="udp_probe",
                    props_patch={"subnet_24": ip_subnet_24(h["ip"])},
                )
                svc_id, created = store.upsert_node(
                    project_id, NodeKind.SERVICE, h["service_url"],
                    protocol="udp", scope_status=guard.classify_ip(h["ip"]), source="udp_probe",
                    liveness_tier="tcp_only", asset_category="unknown_edge",
                    props_patch={"host": h["ip"], "port": h["port"], "tcp_proto": h["proto"], "tcp_banner": h["banner"]},
                )
                store.upsert_edge(project_id, ip_id, svc_id, EdgeRel.SERVES, "udp_probe", f"udp:{h['port']}")
                store.add_observation(project_id, run_id, svc_id, ProbeKind.TCP_BANNER, url=h["service_url"], meta=h)
                if created:
                    added += 1
            if added > 0:
                recorrelate_task.delay(project_id)
            stats = {"tool": "udp", "ports": res["ports"], "scanned_ips": res["scanned_ips"], "hits": len(res["hits"]), "added": added}
        elif tool == "fingerprintx":
            from urllib.parse import urlsplit
            from .models import normalize_ip
            from .plugins.cli_scanners import run_fingerprintx

            resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
            # Map (ip, port) -> existing in-scope service node so fingerprintx enriches domain nodes instead of duplicating IP URLs.
            ip_port_map: dict[tuple[str, int], dict[str, Any]] = {}
            all_svcs = store.list_nodes(project_id, NodeKind.SERVICE)
            for n in all_svcs:
                if not n.get("in_scope"):
                    continue
                pr = n.get("props") or {}
                try:
                    pt = int(pr.get("port") or 0)
                except (TypeError, ValueError):
                    pt = 0
                if pt <= 0:
                    continue
                ip_val = normalize_ip(str(pr.get("ip") or ""))
                if ip_val:
                    ip_port_map.setdefault((ip_val, pt), n)

            raw_targets: list[str] = []
            if target.strip():
                cand_list = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
                for c in cand_list[:80]:
                    if ":" not in c:
                        continue
                    hp, pp = c.rsplit(":", 1)
                    hp = hp.strip("[]")
                    if not pp.isdigit():
                        continue
                    if normalize_ip(hp):
                        raw_targets.append(f"{hp}:{pp}")
                    else:
                        ips = resolver(hp)
                        if ips:
                            raw_targets.append(f"{ips[0]}:{pp}")
            else:
                # Prioritize non-80/443 tcp_only / unknown services first.
                cands = [
                    n for n in all_svcs
                    if n.get("in_scope") and n.get("liveness_tier") in ("tcp_only", "unknown")
                ]
                cands.sort(key=lambda n: (0 if int((n.get("props") or {}).get("port") or 0) not in (0, 80, 443) else 1, -int(n.get("priority_score") or 0)))
                for n in cands[:60]:
                    pr = n.get("props") or {}
                    try:
                        pt = int(pr.get("port") or 0)
                    except (TypeError, ValueError):
                        pt = 0
                    if pt <= 0:
                        continue
                    host_val = str(pr.get("host") or urlsplit(n["canonical_key"]).hostname or "").strip()
                    ip_val = normalize_ip(str(pr.get("ip") or ""))
                    if not ip_val and host_val:
                        ips = resolver(host_val)
                        ip_val = ips[0] if ips else ""
                    if ip_val:
                        ip_port_map.setdefault((ip_val, pt), n)
                        ip_fmt = f"[{ip_val}]" if ":" in ip_val else ip_val
                        raw_targets.append(f"{ip_fmt}:{pt}")
            raw_targets = list(dict.fromkeys(raw_targets))
            res = run_fingerprintx(raw_targets, udp=bool(opts.get("udp", False)), timeout=int(opts.get("timeout") or 90))
            updated = 0
            for h in res["hits"]:
                ip_val = h["ip"]
                pt = int(h["port"])
                ip_st = guard.classify_ip(ip_val)
                if ip_st == ScopeStatus.DENIED:
                    continue
                existing = ip_port_map.get((ip_val, pt))
                if not existing and ip_st != ScopeStatus.IN_SCOPE:
                    continue
                ip_id, _ = store.upsert_node(project_id, NodeKind.IP, ip_val, scope_status=ScopeStatus.IN_SCOPE if existing else ip_st, source="fingerprintx", props_patch={"subnet_24": ip_subnet_24(ip_val)})
                patch: dict[str, Any] = {
                    "ip": ip_val,
                    "port": pt,
                    "tcp_proto": h["proto"],
                }
                if h.get("version"):
                    patch["tcp_banner"] = h["version"]
                if h.get("status_code") is not None:
                    patch["http_status"] = h["status_code"]
                if h.get("technologies"):
                    patch["tech"] = h["technologies"]
                if h.get("cpes"):
                    patch["cpes"] = h["cpes"]
                if h.get("server"):
                    patch["server"] = h["server"]
                if h.get("csp_hint"):
                    patch["csp_hint"] = h["csp_hint"]
                new_tier: LivenessTier | None = None
                if h["proto"] in ("http", "https"):
                    sc = h.get("status_code")
                    if sc is not None and 200 <= sc < 400:
                        new_tier = LivenessTier.BIZ_ALIVE
                    elif sc in (401, 403):
                        new_tier = LivenessTier.AUTH_GATED
                    elif sc is not None:
                        new_tier = LivenessTier.HTTP_ERR_OR_BLANK
                else:
                    new_tier = LivenessTier.TCP_ONLY
                if existing:
                    target_key = existing["canonical_key"]
                    patch["host"] = str((existing.get("props") or {}).get("host") or urlsplit(target_key).hostname or ip_val)
                    svc_id, created = store.upsert_node(
                        project_id, NodeKind.SERVICE, target_key,
                        scope_status=ScopeStatus.IN_SCOPE, source="fingerprintx",
                        liveness_tier=new_tier,
                        props_patch=patch,
                    )
                    updated += 1
                else:
                    patch["host"] = h["host"]
                    svc_id, created = store.upsert_node(
                        project_id, NodeKind.SERVICE, h["service_url"],
                        protocol=h["transport"], scope_status=ip_st, source="fingerprintx",
                        liveness_tier=new_tier or LivenessTier.TCP_ONLY,
                        asset_category=AssetCategory.UNKNOWN_EDGE if h["proto"] not in ("http", "https") else None,
                        props_patch=patch,
                    )
                    if created:
                        added += 1
                store.upsert_edge(project_id, ip_id, svc_id, EdgeRel.SERVES, "fingerprintx", f"fingerprintx:{h['proto']}")
            if res["hits"]:
                recorrelate_task.delay(project_id)
            stats = {"tool": "fingerprintx", "scanned_targets": res.get("scanned_targets", 0), "hits": len(res["hits"]), "added": added, "updated": updated}
        elif tool == "gau":
            from .plugins.cli_scanners import run_gau

            base = normalize_domain(target) if target.strip() else (_project_root_domains_for_intel(store, proj) or [""])[0]
            if not base:
                raise ValueError("gau requires a root domain")
            res = run_gau(base, providers=str(opts.get("providers") or "wayback,otx,urlscan"), timeout=int(opts.get("timeout") or 120))
            js_added = 0
            legacy_added = 0
            for h in res["hits"]:
                if guard.classify_url(h["url"]) != ScopeStatus.IN_SCOPE:
                    continue
                from .models import normalize_endpoint_key, normalize_service_url
                svc_key, _, _, _ = normalize_service_url(h["url"])
                if not svc_key:
                    continue
                svc_id, _ = store.upsert_node(project_id, NodeKind.SERVICE, svc_key, scope_status=ScopeStatus.IN_SCOPE, source="gau")
                if h["is_js"] and h["js_url"]:
                    jid, jnew = store.upsert_node(project_id, NodeKind.JS_ASSET, h["js_url"], scope_status=ScopeStatus.IN_SCOPE, source="gau", props_patch={"parent_service": svc_key})
                    store.upsert_edge(project_id, svc_id, jid, EdgeRel.LOADS_JS, "gau", f"gau:{base}")
                    if jnew:
                        js_added += 1
                        added += 1
                else:
                    ekey, ptmpl, params = normalize_endpoint_key(svc_key, h["url"], "ANY")
                    ep_props = {"method": "ANY", "path_template": ptmpl, "param_names": params}
                    if h["is_legacy"]:
                        ep_props["legacy_archive_hint"] = True
                        legacy_added += 1
                    eid, enew = store.upsert_node(project_id, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="gau", props_patch=ep_props)
                    store.upsert_edge(project_id, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "gau", f"gau:{base}")
                    if enew:
                        added += 1
            if added > 0:
                recorrelate_task.delay(project_id)
            stats = {"tool": "gau", "domain": base, "hits": len(res["hits"]), "added": added, "js_added": js_added, "legacy_hints": legacy_added}
        elif tool == "httpx":
            from .plugins.cli_scanners import run_httpx

            if target.strip():
                raw_urls = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                raw_urls = [
                    n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.SERVICE)
                    if n.get("in_scope") and not str(n["canonical_key"]).startswith(("udp://", "tcp://"))
                ][:80]
            resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
            res = run_httpx(
                raw_urls,
                method=str(opts.get("method") or "GET"),
                rate_limit=max_qps,
                timeout=int(opts.get("timeout") or 120),
                resolver=resolver,
                allow_private_ips=bool(proj.get("allow_private_ips")),
            )
            for h in res["hits"]:
                st = guard.classify_url(h["service_url"])
                if st != ScopeStatus.IN_SCOPE:
                    continue
                patch: dict[str, Any] = {
                    "host": h["host"],
                    "port": h["port"],
                    "http_status": h.get("status_code"),
                    "title": h.get("title") or "",
                    "tech": h.get("tech") or [],
                }
                if h.get("allow_methods"):
                    patch["allow_methods"] = h["allow_methods"]
                if h.get("favicon_mmh3"):
                    patch["favicon_mmh3"] = h["favicon_mmh3"]
                if h.get("ip"):
                    patch["ip"] = h["ip"]
                if h.get("cdn_name"):
                    patch["cdn_waf_vendor"] = h["cdn_name"]
                _, created = store.upsert_node(project_id, NodeKind.SERVICE, h["service_url"], scope_status=st, source="httpx", props_patch=patch)
                if created:
                    added += 1
            if res["hits"]:
                recorrelate_task.delay(project_id)
            stats = {"tool": "httpx", "scanned_targets": res.get("scanned_targets", 0), "hits": len(res["hits"]), "added": added}
        else:
            raise ValueError(f"unsupported tool: {tool}")
        store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
        return stats
    except Exception as exc:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=f"{type(exc).__name__}: {exc}")
        return {"tool": tool, "error": str(exc)}



def _project_root_domains_for_intel(store: PGAssetStore, proj: dict[str, Any], explicit_target: str = "") -> list[str]:
    if explicit_target.strip():
        out = []
        for raw in explicit_target.replace(",", "\n").split():
            d = normalize_domain(raw.lstrip("*."))
            if d and d not in out:
                out.append(d)
        return out
    raw_roots: list[str] = []
    for h in (proj.get("allowed_hosts") or []):
        s = str(h).strip()
        if s.startswith("*."):
            d = normalize_domain(s[2:])
            if d and d not in raw_roots:
                raw_roots.append(d)
        elif s and not s.startswith(("http://", "https://")):
            d = normalize_domain(s)
            if d and "." in d and d not in raw_roots:
                raw_roots.append(d)
    raw_roots.sort(key=len)
    roots: list[str] = []
    for d in raw_roots:
        if any(d == r or d.endswith("." + r) for r in roots):
            continue
        roots.append(d)
    if not roots:
        for n in store.list_nodes(proj["id"], NodeKind.DOMAIN):
            if n.get("in_scope"):
                parts = n["canonical_key"].split(".")
                if len(parts) >= 2:
                    d = ".".join(parts[-2:])
                    if d not in roots:
                        roots.append(d)
    return roots[:10]


@celery_app.task(name="asset_graph.worker.free_intel_task")
def free_intel_task(
    run_id: str,
    project_id: str,
    source: str,
    target: str = "",
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    import ipaddress
    import time
    from .models import normalize_ip, normalize_service_url
    from .plugins.free_intel import (
        is_known_cdn_ip,
        query_otx_passive_dns,
        query_shodan_internetdb,
        query_urlscan_search,
    )

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}

    guard = AssetScopeGuard(_scope_from_project(proj))
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat())
    added = 0
    queued_run_id: str | None = None
    src = source.strip().lower()
    fake_net = ipaddress.ip_network("198.18.0.0/15")

    def _is_public_ip(ip_val: str) -> bool:
        try:
            a = ipaddress.ip_address(ip_val)
            if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
                return False
            if a.version == 4 and a in fake_net:
                return False
            return True
        except ValueError:
            return False

    try:
        if src == "internetdb":
            from concurrent.futures import ThreadPoolExecutor, as_completed
            from datetime import timedelta

            skipped_recent = 0
            if target.strip():
                ips = []
                for tok in target.replace(",", "\n").split():
                    ip_n = normalize_ip(tok)
                    if ip_n and _is_public_ip(ip_n) and ip_n not in ips:
                        ips.append(ip_n)
            else:
                cutoff_dt = datetime.now(timezone.utc) - timedelta(hours=24)
                ips = []
                for n in store.list_nodes(project_id, NodeKind.IP):
                    ip_k = n["canonical_key"]
                    if not _is_public_ip(ip_k):
                        continue
                    ts_raw = str((n.get("props") or {}).get("internetdb_updated_at") or "").strip()
                    if ts_raw:
                        try:
                            if datetime.fromisoformat(ts_raw.replace("Z", "+00:00")) >= cutoff_dt:
                                skipped_recent += 1
                                continue
                        except ValueError:
                            pass
                    ips.append(ip_k)
                    if len(ips) >= 60:
                        break
            enriched = 0
            cdn_ips: list[str] = []
            non_cdn_ips: list[str] = []
            vuln_ips: list[str] = []
            new_svcs: list[str] = []
            new_doms = 0
            errors: list[str] = []
            now_iso = datetime.now(timezone.utc).isoformat()

            def _fetch_idb(ip_val: str) -> tuple[str, dict[str, Any] | None, str]:
                try:
                    return ip_val, query_shodan_internetdb(ip_val, timeout=6.0), ""
                except Exception as exc:
                    return ip_val, None, type(exc).__name__

            idb_results: list[tuple[str, dict[str, Any] | None, str]] = []
            if ips:
                with ThreadPoolExecutor(max_workers=min(4, len(ips))) as pool:
                    futs = [pool.submit(_fetch_idb, ip) for ip in ips]
                    for fut in as_completed(futs):
                        idb_results.append(fut.result())

            for ip, info, err in idb_results:
                if err:
                    errors.append(f"{ip}: {err}")
                    continue
                if not info:
                    continue
                enriched += 1
                vendor = info.get("cdn_vendor") or ""
                props_patch: dict[str, Any] = {
                    "subnet_24": ip_subnet_24(ip),
                    "internetdb_ports": info.get("ports") or [],
                    "internetdb_tags": info.get("tags") or [],
                    "internetdb_cpes": info.get("cpes") or [],
                    "internetdb_vulns": info.get("vulns") or [],
                    "internetdb_updated_at": now_iso,
                }
                if vendor:
                    props_patch["cdn_waf_vendor"] = vendor
                    cdn_ips.append(ip)
                else:
                    non_cdn_ips.append(ip)
                ip_id, ip_created = store.upsert_node(
                    project_id, NodeKind.IP, ip,
                    scope_status=guard.classify_ip(ip),
                    source="shodan_internetdb",
                    props_patch=props_patch,
                )
                if ip_created:
                    added += 1
                if not vendor:
                    for port in info.get("ports") or []:
                        scheme = "https" if port in (443, 8443, 9443) else "http"
                        svc_url, _, _, _ = normalize_service_url(f"{scheme}://{ip}:{port}")
                        if not svc_url:
                            continue
                        st = guard.classify_url(svc_url)
                        if st == ScopeStatus.IN_SCOPE:
                            svc_id, sc = store.upsert_node(
                                project_id, NodeKind.SERVICE, svc_url,
                                scope_status=st, source="shodan_internetdb",
                                props_patch={"host": ip, "port": port, "from_portscan": True},
                            )
                            store.upsert_edge(project_id, ip_id, svc_id, EdgeRel.SERVES, "shodan_internetdb", f"internetdb:{ip}:{port}")
                            if sc:
                                added += 1
                                new_svcs.append(svc_url)
                    ip_is_in_scope = guard.classify_ip(ip) == ScopeStatus.IN_SCOPE
                    oos_added = 0
                    for h in info.get("hostnames") or []:
                        in_scope = _passive_in_scope(h, proj)
                        if not in_scope:
                            if not ip_is_in_scope or oos_added >= 3:
                                continue
                            oos_added += 1
                        _, dc = store.upsert_node(
                            project_id, NodeKind.DOMAIN, h,
                            scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE,
                            source="shodan_internetdb",
                            props_patch={"env_tag": infer_env_tag(h)},
                        )
                        if dc:
                            new_doms += 1
                            added += 1
                    vulns = info.get("vulns") or []
                    if vulns:
                        vuln_ips.append(ip)
                        top_cves = ", ".join(vulns[:8])
                        store.record_change(
                            project_id, run_id, ip_id,
                            f"internetdb_vulns:{ip}:{','.join(sorted(vulns)[:10])}",
                            ChangeType.SHADOW_ASSET_FOUND,
                            ChangeSeverity.HIGH,
                            f"Shodan InternetDB 命中 IP {ip} 存在 {len(vulns)} 个历史漏洞线索: {top_cves}",
                            {"ip": ip, "vulns": vulns[:20], "ports": info.get("ports") or [], "cpes": info.get("cpes") or []},
                        )
            if auto_enqueue and new_svcs:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for svc_url in dict.fromkeys(new_svcs):
                    store.enqueue_frontier(project_id, queued_run_id, "service", svc_url, depth=0, priority=7, source_ref="shodan_internetdb", trigger_reason="internetdb_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            if enriched > 0:
                recorrelate_task.delay(project_id)
            stats = {
                "source": "internetdb",
                "queried_ips": len(ips),
                "enriched_ips": enriched,
                "cdn_ips": cdn_ips,
                "non_cdn_ips": non_cdn_ips,
                "vuln_ips": vuln_ips,
                "new_domains": new_doms,
                "new_services": len(new_svcs),
                "added": added,
                "errors": errors[:10],
                "queued_run_id": queued_run_id,
            }
        elif src == "urlscan":
            roots = _project_root_domains_for_intel(store, proj, target)
            if not roots:
                raise ValueError("urlscan requires a domain target or project allowed_hosts")
            s_cfg = store.get_source("urlscan_free", redact_creds=False) or {}
            api_key = str((s_cfg.get("credentials_json") or {}).get("api_key") or "").strip()
            total_hits = 0
            new_in_scope: list[str] = []
            new_out_clues: list[str] = []
            hist_edges = 0
            for idx, base in enumerate(roots):
                if idx > 0:
                    time.sleep(0.5)
                hits = query_urlscan_search(base, api_key=api_key, size=100)
                total_hits += len(hits)
                for h in hits:
                    dom = normalize_domain(h.get("domain") or "")
                    if not dom:
                        continue
                    in_scope = _passive_in_scope(dom, proj)
                    dom_id, created = store.upsert_node(
                        project_id, NodeKind.DOMAIN, dom,
                        scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE,
                        source="urlscan",
                        props_patch={"env_tag": infer_env_tag(dom), "urlscan_title": h.get("title") or "", "urlscan_asn": h.get("asn") or "", "urlscan_asnname": h.get("asnname") or ""},
                    )
                    if created:
                        added += 1
                        if in_scope:
                            new_in_scope.append(dom)
                        else:
                            new_out_clues.append(dom)
                    ip = normalize_ip(h.get("ip") or "")
                    if ip and _is_public_ip(ip):
                        ip_props: dict[str, Any] = {"subnet_24": ip_subnet_24(ip)}
                        if is_known_cdn_ip(ip):
                            ip_props["cdn_waf_vendor"] = "cloudflare"
                        if h.get("asn"):
                            ip_props["asn"] = h["asn"]
                        if h.get("asnname"):
                            ip_props["asnname"] = h["asnname"]
                        ip_id, ip_created = store.upsert_node(
                            project_id, NodeKind.IP, ip,
                            scope_status=guard.classify_ip(ip),
                            source="urlscan",
                            props_patch=ip_props,
                        )
                        if ip_created:
                            added += 1
                        store.upsert_edge(project_id, dom_id, ip_id, EdgeRel.RESOLVES_TO_HIST, "urlscan", f"urlscan:{base}")
                        hist_edges += 1
                    raw_url = str(h.get("url") or "").strip()
                    if in_scope and raw_url.startswith(("http://", "https://")):
                        svc_url, host, port, _ = normalize_service_url(raw_url)
                        if svc_url and guard.classify_url(svc_url) == ScopeStatus.IN_SCOPE:
                            _, sc = store.upsert_node(
                                project_id, NodeKind.SERVICE, svc_url,
                                scope_status=ScopeStatus.IN_SCOPE, source="urlscan",
                                props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host)},
                            )
                            if sc:
                                added += 1
            if auto_enqueue and new_in_scope:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for dom in dict.fromkeys(new_in_scope):
                    store.enqueue_frontier(project_id, queued_run_id, "domain", dom, depth=0, priority=7, source_ref="urlscan", trigger_reason="urlscan_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            if total_hits > 0:
                recorrelate_task.delay(project_id)
            stats = {
                "source": "urlscan",
                "domains_queried": roots,
                "hits": total_hits,
                "hist_edges": hist_edges,
                "added": added,
                "new_in_scope": new_in_scope[:30],
                "new_out_of_scope_clues": new_out_clues[:30],
                "queued_run_id": queued_run_id,
            }
        elif src == "otx_pdns":
            s_cfg = store.get_source("otx_pdns", redact_creds=False) or {}
            api_key = str((s_cfg.get("credentials_json") or {}).get("api_key") or "").strip()
            if not api_key:
                p_cfg = store.get_source("pdns_generic", redact_creds=False) or {}
                api_key = str((p_cfg.get("credentials_json") or {}).get("api_key") or "").strip()
            if not api_key:
                raise ValueError("OTX Passive DNS 需要免费 API Key（请在系统配置 -> otx_pdns 中填写 X-OTX-API-KEY）")
            roots = _project_root_domains_for_intel(store, proj, target)
            if not roots:
                raise ValueError("otx_pdns requires a domain target or project allowed_hosts")
            total_hits = 0
            hist_edges = 0
            new_in_scope = []
            for idx, base in enumerate(roots):
                if idx > 0:
                    time.sleep(0.3)
                hits = query_otx_passive_dns(base, api_key=api_key)
                total_hits += len(hits)
                for h in hits:
                    dom = normalize_domain(h.get("domain") or "")
                    ip = normalize_ip(h.get("ip") or "")
                    if not dom or not ip or not _is_public_ip(ip):
                        continue
                    in_scope = _passive_in_scope(dom, proj)
                    dom_id, dc = store.upsert_node(
                        project_id, NodeKind.DOMAIN, dom,
                        scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE,
                        source="otx_pdns",
                        props_patch={"env_tag": infer_env_tag(dom)},
                    )
                    if dc:
                        added += 1
                        if in_scope:
                            new_in_scope.append(dom)
                    ip_props = {"subnet_24": ip_subnet_24(ip)}
                    if is_known_cdn_ip(ip):
                        ip_props["cdn_waf_vendor"] = "cloudflare"
                    ip_id, ic = store.upsert_node(
                        project_id, NodeKind.IP, ip,
                        scope_status=guard.classify_ip(ip), source="otx_pdns", props_patch=ip_props,
                    )
                    if ic:
                        added += 1
                    store.upsert_edge(project_id, dom_id, ip_id, EdgeRel.RESOLVES_TO_HIST, "otx_pdns", f"otx:{base}:{h.get('last') or ''}")
                    hist_edges += 1
            if auto_enqueue and new_in_scope:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for dom in dict.fromkeys(new_in_scope):
                    store.enqueue_frontier(project_id, queued_run_id, "domain", dom, depth=0, priority=7, source_ref="otx_pdns", trigger_reason="otx_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            if hist_edges > 0:
                recorrelate_task.delay(project_id)
            stats = {
                "source": "otx_pdns",
                "domains_queried": roots,
                "hits": total_hits,
                "hist_edges": hist_edges,
                "added": added,
                "queued_run_id": queued_run_id,
            }
        else:
            raise ValueError(f"unsupported free intel source: {source}")
        store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
        return stats
    except Exception as exc:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=f"{type(exc).__name__}: {exc}")
        return {"source": src, "error": str(exc)}


_GENERIC_PIVOT_TITLES = (
    "404", "403", "502", "503", "nginx", "apache", "iis", "openresty",
    "welcome", "login", "sign in", "登录", "管理后台", "首页", "index", "home",
    "just a moment", "attention required", "error", "redirect",
)


def build_pivot_candidates(store: PGAssetStore, project_id: str, limit: int = 12) -> list[dict[str, Any]]:
    """M3: Select high-discriminability non-blacklisted favicon/title/custom_sig pivot candidates."""
    from .plugins.mapping import build_mapping_queries

    all_nodes = store.list_nodes(project_id)
    svcs = [
        n for n in all_nodes
        if n["kind"] == NodeKind.SERVICE.value
        and n.get("in_scope")
        and n.get("is_representative")
        and n.get("liveness_tier") in ("biz_alive", "auth_gated")
    ]
    svcs.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
    seen_val: set[tuple[str, str]] = set()
    cands: list[dict[str, Any]] = []
    for n in svcs:
        props = n.get("props") or {}
        fav = str(props.get("favicon_mmh3") or "").strip()
        fav_sha = str(props.get("favicon_sha256") or "").strip()
        if fav and fav not in ("0", "-0") and not store.is_blacklisted_fingerprint("favicon_mmh3", fav) and not (
            fav_sha and store.is_blacklisted_fingerprint("favicon_sha256", fav_sha)
        ):
            key = ("favicon", fav)
            if key not in seen_val:
                seen_val.add(key)
                cands.append({
                    "intent_type": "favicon",
                    "value": fav,
                    "source_url": n["canonical_key"],
                    "reason": f"favicon_mmh3={fav}",
                    "score": int(n.get("priority_score") or 0) + 20,
                    "queries": build_mapping_queries("favicon", fav),
                })
        title = str(props.get("title") or "").strip()
        tl = title.lower()
        if len(title) >= 6 and not any(g in tl for g in _GENERIC_PIVOT_TITLES):
            key = ("title", title)
            if key not in seen_val:
                seen_val.add(key)
                cands.append({
                    "intent_type": "title",
                    "value": title[:80],
                    "source_url": n["canonical_key"],
                    "reason": f"unique_title={title[:40]}",
                    "score": int(n.get("priority_score") or 0) + 10,
                    "queries": build_mapping_queries("title", title[:80]),
                })
        if len(cands) >= limit * 2:
            break
    cands.sort(key=lambda x: (-x["score"], x["intent_type"], x["value"]))
    return cands[:limit]


@celery_app.task(name="asset_graph.worker.origin_verify_task")
def origin_verify_task(run_id: str, project_id: str, domain: str | None = None, max_pairs: int = 40) -> dict[str, Any]:
    """M2: Verify historical / same-cert non-CDN candidate IPs directly using Host + TLS SNI."""
    from urllib.parse import urlsplit
    from .models import normalize_ip
    from .plugins.free_intel import is_known_cdn_ip
    from .plugins.origin_verifier import verify_origin_candidate

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "origin_verify"})

    all_nodes = store.list_nodes(project_id, include_inferred=True)
    by_id = {n["id"]: n for n in all_nodes}
    edges = store.list_edges(project_id)

    # Map domain -> service baseline (best alive service on that domain)
    svc_by_host: dict[str, dict[str, Any]] = {}
    certs_by_svc: dict[str, str] = {}
    for e in edges:
        if e.get("rel") == "presents_cert":
            cn = by_id.get(e["dst_id"])
            if cn and cn.get("kind") == NodeKind.CERT.value:
                certs_by_svc[e["src_id"]] = str((cn.get("props") or {}).get("sha256") or "")
    for n in all_nodes:
        if n["kind"] != NodeKind.SERVICE.value or not n.get("in_scope"):
            continue
        h = normalize_domain(urlsplit(n["canonical_key"]).hostname or "")
        if not h:
            continue
        cur = svc_by_host.get(h)
        if not cur or int(n.get("priority_score") or 0) > int(cur.get("priority_score") or 0):
            svc_by_host[h] = n

    # Gather (domain, candidate_ip, port, scheme) pairs from RESOLVES_TO_HIST + edge_side_site same-cert IPs
    pairs: list[tuple[str, str, int, str, str]] = []
    seen_pairs: set[tuple[str, str, int]] = set()
    target_dom = normalize_domain(domain or "")
    for e in edges:
        if e.get("rel") != "resolves_to_hist":
            continue
        dn, ipn = by_id.get(e["src_id"]), by_id.get(e["dst_id"])
        if not dn or not ipn or dn["kind"] != NodeKind.DOMAIN.value or ipn["kind"] != NodeKind.IP.value:
            continue
        dom = normalize_domain(dn["canonical_key"])
        ip = normalize_ip(ipn["canonical_key"])
        if not dom or not ip or (target_dom and dom != target_dom):
            continue
        if is_known_cdn_ip(ip) or (ipn.get("props") or {}).get("cdn_waf_vendor"):
            continue
        if (dom, ip, 443) not in seen_pairs:
            seen_pairs.add((dom, ip, 443))
            pairs.append((dom, ip, 443, "https", dn["id"]))

    # Also test top non-CDN detached edge IPs against the project's primary root domain
    if not target_dom:
        roots = _project_root_domains_for_intel(store, proj)
        if roots:
            primary_dom = roots[0]
            pd_node = store.get_node_by_key(project_id, NodeKind.DOMAIN, primary_dom)
            if pd_node:
                for n in all_nodes:
                    if n["kind"] != NodeKind.SERVICE.value or n.get("in_scope"):
                        continue
                    pr = n.get("props") or {}
                    if not (pr.get("mapping_sources") or "cert=" in str(pr.get("pivot_query") or "")):
                        continue
                    ip = normalize_ip(str(pr.get("ip") or ""))
                    if not ip or is_known_cdn_ip(ip):
                        continue
                    pt = int(pr.get("port") or 443)
                    sch = urlsplit(n["canonical_key"]).scheme or ("https" if pt in (443, 8443) else "http")
                    if (primary_dom, ip, pt) not in seen_pairs:
                        seen_pairs.add((primary_dom, ip, pt))
                        pairs.append((primary_dom, ip, pt, sch, pd_node["id"]))

    checked = 0
    verified = 0
    probable = 0
    allow_priv = bool(proj.get("allow_private_ips"))
    verify_tls = bool(proj.get("verify_tls"))
    for dom, ip, pt, sch, dom_id in pairs[: max(1, min(int(max_pairs), 60))]:
        svc = svc_by_host.get(dom)
        baseline = None
        if svc:
            sp = svc.get("props") or {}
            baseline = {
                "http_status": sp.get("http_status"),
                "title": sp.get("title"),
                "skeleton_hash": sp.get("skeleton_hash"),
                "cert_sha256": certs_by_svc.get(svc["id"], ""),
                "body_len": int(sp.get("body_len") or 0),
            }
        vr = verify_origin_candidate(
            dom, ip, pt, scheme=sch, baseline=baseline,
            verify_tls=verify_tls, timeout=5.0, allow_private_ips=allow_priv,
        )
        checked += 1
        if vr["verdict"] in ("verified_origin", "probable_origin"):
            ip_id, _ = store.upsert_node(
                project_id, NodeKind.IP, ip,
                scope_status=ScopeStatus.OUT_OF_SCOPE_CLUE, source="origin_verify",
                props_patch={"subnet_24": ip_subnet_24(ip)},
            )
            store.upsert_edge(
                project_id, dom_id, ip_id, EdgeRel.ORIGIN_CANDIDATE,
                "origin_verify", f"host_sni:{','.join(vr['reasons'])}",
                confidence=int(vr["confidence"]),
            )
            if vr["verdict"] == "verified_origin":
                verified += 1
                store.record_change(
                    project_id, run_id, dom_id, f"{run_id}:{dom}:verified_origin:{ip}:{pt}",
                    ChangeType.ORIGIN_CANDIDATE_FOUND, ChangeSeverity.CRITICAL_SIGNAL,
                    f"已直连校验确认疑似源站 {dom} -> {ip}:{pt}（置信度 {vr['confidence']}）",
                    vr,
                )
            else:
                probable += 1
            if svc:
                cur_vo = list((svc.get("props") or {}).get("verified_origins") or [])
                if not any(x.get("ip") == ip and int(x.get("port") or 0) == pt for x in cur_vo if isinstance(x, dict)):
                    cur_vo.append({
                        "ip": ip, "port": pt, "verdict": vr["verdict"],
                        "confidence": vr["confidence"], "reasons": vr["reasons"], "checked_at": vr["checked_at"],
                    })
                    store.upsert_node(project_id, NodeKind.SERVICE, svc["canonical_key"], props_patch={"verified_origins": cur_vo[:10]})
    stats = {"source": "origin_verify", "candidates": len(pairs), "checked": checked, "verified": verified, "probable": probable}
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    if verified or probable:
        recorrelate_task.delay(project_id)
    return stats


@celery_app.task(name="asset_graph.worker.console_harvest_task")
def console_harvest_task(run_id: str, project_id: str, max_services: int = 15) -> dict[str, Any]:
    """M4: Run read-only console inventory harvesting against identified console/registry/API-doc services."""
    from .plugins.console_harvester import harvest_console_inventory
    from .probe import make_dns_resolver

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "console_harvest"})

    guard = AssetScopeGuard(_scope_from_project(proj))
    resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
    console_cats = {"ops_console", "monitoring_apm", "registry_config", "mq_console", "cicd", "debug_metrics", "api_gateway", "api_doc"}
    console_kw = ("nacos", "consul", "prometheus", "grafana", "kibana", "rabbitmq", "swagger", "openapi", "yapi", "eureka", "actuator", "trellix", "jenkins")

    cands = []
    for n in store.list_nodes(project_id, NodeKind.SERVICE):
        if not n.get("in_scope") or n.get("liveness_tier") not in ("biz_alive", "auth_gated"):
            continue
        pr = n.get("props") or {}
        blob = " ".join([
            str(n.get("asset_category") or ""),
            " ".join(str(t) for t in (pr.get("tech") or [])),
            str(pr.get("tcp_banner") or ""),
            str(pr.get("csp_hint") or ""),
            str(pr.get("title") or ""),
        ]).lower()
        if n.get("asset_category") in console_cats or any(kw in blob for kw in console_kw):
            cands.append(n)
    cands.sort(key=lambda x: -int(x.get("priority_score") or 0))

    harvested = 0
    total_items = 0
    for n in cands[: max(1, min(int(max_services), 30))]:
        pr = n.get("props") or {}
        techs = list(pr.get("tech") or [])
        if any(k in str(pr.get("csp_hint") or "").lower() for k in ("trellix",)):
            techs.append("trellix")
        low_url = n["canonical_key"].lower()
        for kw in ("consul", "nacos", "grafana", "kibana", "swagger", "openapi", "knife4j", "rabbitmq", "jenkins", "harbor", "gitlab", "yapi", "apisix", "kong", "traefik", "druid", "prometheus", "eureka"):
            if kw in low_url:
                techs.append(kw)
        res = harvest_console_inventory(n["canonical_key"], techs, guard=guard, resolver=resolver)
        if res.get("total_items", 0) > 0:
            harvested += 1
            total_items += int(res["total_items"])
            store.upsert_node(
                project_id, NodeKind.SERVICE, n["canonical_key"],
                props_patch={
                    "console_harvest_sources": res.get("harvested_sources") or [],
                    "console_harvest_count": int(res["total_items"]),
                    "internal_service_hints": list(res.get("domains") or [])[:40] + list(res.get("ips") or [])[:20],
                },
            )
    stats = {"source": "console_harvest", "scanned": min(len(cands), max_services), "harvested": harvested, "total_items": total_items}
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    return stats


@celery_app.task(name="asset_graph.worker.js_enrich_task")
def js_enrich_task(run_id: str, project_id: str, max_js: int = 60) -> dict[str, Any]:
    """P2: Backfill http_status on first-party JS assets and run `jsluice` AST urls/secrets extraction."""
    import hashlib
    from .guardrail import redact_secrets
    from .models import normalize_endpoint_key
    from .plugins.cli_scanners import detect_cli_tools, run_jsluice
    from .probe import decode_body, fetch_http_pinned, make_dns_resolver

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "js_enrich"})

    guard = AssetScopeGuard(_scope_from_project(proj))
    resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
    has_jsluice = bool(detect_cli_tools().get("jsluice", {}).get("available"))

    from urllib.parse import urlsplit as _us

    _THIRD_PARTY_JS_MARKERS = (
        "googletagmanager.com", "google-analytics.com", "gstatic.com", "googleapis.com",
        "doubleclick.net", "hs-scripts.com", "hs-analytics.net", "hubspot.com", "hsforms.net",
        "intercomcdn.com", "cdn.segment.com", "amplitude.com", "mixpanel.com", "hotjar.com",
        "sentry-cdn.com", "cloudflareinsights.com", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        "clarity.ms", "linkedin.com", "facebook.net", "tiktok.com", "baidu.com", "cnzz.com",
    )
    _APP_BUNDLE_HINTS = ("app", "main", "index", "bundle", "chunk", "vendor", "runtime", "api", "admin", "portal", "config", "env", "route")

    svc_index: dict[str, tuple[bool, int, str]] = {}
    for sn in store.list_nodes(project_id, NodeKind.SERVICE):
        if not sn.get("in_scope"):
            continue
        is_alive = sn.get("liveness_tier") in ("biz_alive", "auth_gated")
        prio = int(sn.get("priority_score") or 0)
        shost = (_us(sn["canonical_key"]).hostname or "").lower()
        svc_index[sn["canonical_key"]] = (is_alive, prio, shost)

    skipped_oos = 0
    skipped_3p = 0
    raw_js_nodes = store.list_nodes(project_id, NodeKind.JS_ASSET)
    scored_js: list[tuple[tuple[int, int, int, int, str], dict[str, Any]]] = []
    for n in raw_js_nodes:
        if not n.get("in_scope"):
            continue
        pr = n.get("props") or {}
        if pr.get("http_status") or pr.get("js_enrich_tried_at"):
            continue
        url = n["canonical_key"]
        jhost = (_us(url).hostname or "").lower()
        if any(jhost == mk or jhost.endswith(f".{mk}") for mk in _THIRD_PARTY_JS_MARKERS):
            skipped_3p += 1
            continue
        if guard.classify_url(url) != ScopeStatus.IN_SCOPE:
            skipped_oos += 1
            continue
        parent_svc = str(pr.get("parent_service") or "")
        if not parent_svc:
            parent_svc, _, _, _ = normalize_service_url(url)
        p_alive, p_prio, p_host = svc_index.get(parent_svc, (False, 0, ""))
        same_origin = bool(p_host and jhost == p_host)
        low_path = (_us(url).path or "").lower()
        is_app_bundle = any(hk in low_path for hk in _APP_BUNDLE_HINTS)
        sort_key = (
            0 if p_alive else 1,
            -p_prio,
            0 if same_origin else 1,
            0 if is_app_bundle else 1,
            url,
        )
        scored_js.append((sort_key, n))
    scored_js.sort(key=lambda pair: pair[0])
    all_js = [pair[1] for pair in scored_js]

    fetched = 0
    fetch_errors = 0
    ep_added = 0
    secrets_found = 0
    sm_detected = 0
    import re as _re
    _SMAP_RE = _re.compile(r"//#\s*sourceMappingURL=(\S+)", _re.IGNORECASE)
    now_iso = datetime.now(timezone.utc).isoformat()

    for jn in all_js[: max(1, min(int(max_js), 120))]:
        url = jn["canonical_key"]
        resp = fetch_http_pinned(url, guard=guard, max_bytes=2 * 1024 * 1024, skip_binary=False, resolver=resolver)
        if resp.error_kind != "ok" or resp.status is None:
            fetch_errors += 1
            store.upsert_node(
                project_id, NodeKind.JS_ASSET, url,
                props_patch={"js_enrich_tried_at": now_iso, "js_fetch_error": str(resp.error_kind or "error")},
            )
            continue
        fetched += 1
        jpatch: dict[str, Any] = {
            "http_status": int(resp.status),
            "body_len": len(resp.body),
            "content_type": resp.content_type,
            "js_enrich_tried_at": now_iso,
        }
        if resp.status == 200 and resp.body:
            jpatch["sha256"] = hashlib.sha256(resp.body).hexdigest()[:16]
            text = decode_body(resp.body, resp.content_type)
            sm = _SMAP_RE.search(text[-4096:])
            if sm:
                from urllib.parse import urljoin
                jpatch["sourcemap_url"] = urljoin(url, sm.group(1).strip())
                sm_detected += 1
            if has_jsluice and len(text) >= 32:
                parent_svc = str((jn.get("props") or {}).get("parent_service") or "")
                if not parent_svc:
                    parent_svc, _, _, _ = normalize_service_url(url)
                svc_node = store.get_node_by_key(project_id, NodeKind.SERVICE, parent_svc) if parent_svc else None
                try:
                    ures = run_jsluice(text, mode="urls", resolve_paths=parent_svc or "", timeout=20, max_results=120)
                    for h in ures.get("hits") or []:
                        raw_u = str(h.get("url") or "").strip()
                        if not raw_u or not parent_svc:
                            continue
                        if raw_u.startswith(("http://", "https://")):
                            if guard.classify_url(raw_u) != ScopeStatus.IN_SCOPE:
                                continue
                            h_svc, _, _, _ = normalize_service_url(raw_u)
                            if h_svc != parent_svc:
                                continue
                        ekey, ptmpl, params = normalize_endpoint_key(parent_svc, raw_u, str(h.get("method") or "ANY"))
                        eid, enew = store.upsert_node(
                            project_id, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE,
                            source="jsluice", props_patch={"method": h.get("method", "ANY"), "path_template": ptmpl, "param_names": sorted(set(params + list(h.get("query_params") or [])))},
                        )
                        if svc_node:
                            store.upsert_edge(project_id, svc_node["id"], eid, EdgeRel.EXPOSES_ENDPOINT, "jsluice", url[:80])
                        if enew:
                            ep_added += 1
                    sres = run_jsluice(text, mode="secrets", timeout=20, max_results=20)
                    shits = sres.get("hits") or []
                    if shits and svc_node:
                        clean_hints = [
                            {"kind": str(x.get("kind") or "secret"), "severity": str(x.get("severity") or "medium"), "snippet": redact_secrets(str(x.get("snippet") or ""))[:140], "js": url[:120]}
                            for x in shits[:10]
                        ]
                        cur_hints = list((svc_node.get("props") or {}).get("js_secret_hints") or [])
                        seen_snips = {str(h.get("snippet") or "") for h in cur_hints}
                        for ch in clean_hints:
                            if ch["snippet"] not in seen_snips:
                                cur_hints.append(ch)
                                seen_snips.add(ch["snippet"])
                                secrets_found += 1
                        store.upsert_node(project_id, NodeKind.SERVICE, parent_svc, props_patch={"js_secret_hints": cur_hints[:20]})
                except Exception:
                    pass
        store.upsert_node(project_id, NodeKind.JS_ASSET, url, props_patch=jpatch)
    if ep_added or secrets_found or sm_detected:
        recorrelate_task.delay(project_id)
    stats = {
        "source": "js_enrich",
        "candidates": len(all_js),
        "skipped_third_party": skipped_3p,
        "skipped_out_of_scope": skipped_oos,
        "fetched": fetched,
        "fetch_errors": fetch_errors,
        "ep_added": ep_added,
        "secrets_found": secrets_found,
        "sourcemaps_found": sm_detected,
        "jsluice_enabled": has_jsluice,
    }
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    return stats


@celery_app.task(name="asset_graph.worker.sourcemap_harvest_task")
def sourcemap_harvest_task(run_id: str, project_id: str, max_maps: int = 25) -> dict[str, Any]:
    """P2: Parse discovered `.js.map` files to extract first-party sources & sensitive comment hints."""
    import re as _re
    from .guardrail import redact_secrets
    from .probe import fetch_http_pinned, make_dns_resolver

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "sourcemap_harvest"})

    guard = AssetScopeGuard(_scope_from_project(proj))
    resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
    _HINT_RE = _re.compile(r"(?://|/\*)\s*(TODO|FIXME|HACK|DEBUG|XXX|INTERNAL|BYPASS|SKIPAUTH)[^\n*]{0,120}", _re.IGNORECASE)
    _NOISE_PREFIXES = ("node_modules/", "webpack/", "(webpack)", "vite/", "<anonymous>", "external ")

    cands = [
        n for n in store.list_nodes(project_id, NodeKind.JS_ASSET)
        if (n.get("props") or {}).get("sourcemap_url") and not (n.get("props") or {}).get("sourcemap_parsed_at")
    ]
    parsed = 0
    first_party_total = 0
    hints_total = 0
    for jn in cands[: max(1, min(int(max_maps), 50))]:
        pr = jn.get("props") or {}
        sm_url = str(pr.get("sourcemap_url") or "").strip()
        if not sm_url or guard.classify_url(sm_url) != ScopeStatus.IN_SCOPE:
            continue
        resp = fetch_http_pinned(sm_url, guard=guard, max_bytes=4 * 1024 * 1024, skip_binary=False, resolver=resolver)
        if resp.error_kind != "ok" or resp.status != 200 or not resp.body:
            store.upsert_node(project_id, NodeKind.JS_ASSET, jn["canonical_key"], props_patch={"sourcemap_parsed_at": datetime.now(timezone.utc).isoformat(), "sourcemap_status": resp.status})
            continue
        try:
            obj = json.loads(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            store.upsert_node(project_id, NodeKind.JS_ASSET, jn["canonical_key"], props_patch={"sourcemap_parsed_at": datetime.now(timezone.utc).isoformat(), "sourcemap_status": "invalid_json"})
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("sources"), list):
            continue
        parsed += 1
        fp_sources: list[str] = []
        hints: list[str] = []
        sources_content = obj.get("sourcesContent") if isinstance(obj.get("sourcesContent"), list) else []
        for idx, sname in enumerate(obj["sources"][:500]):
            s_str = str(sname or "").strip()
            clean = s_str.replace("webpack:///", "").replace("webpack://", "").lstrip("./")
            if not clean or any(clean.lower().startswith(pf) or "/node_modules/" in clean.lower() for pf in _NOISE_PREFIXES):
                continue
            if len(fp_sources) < 60:
                fp_sources.append(clean[:140])
            if idx < len(sources_content) and isinstance(sources_content[idx], str):
                for m in _HINT_RE.finditer(sources_content[idx][:65536]):
                    h_txt = redact_secrets(m.group(0).strip())[:140]
                    if h_txt not in hints and len(hints) < 20:
                        hints.append(h_txt)
        first_party_total += len(fp_sources)
        hints_total += len(hints)
        store.upsert_node(
            project_id, NodeKind.JS_ASSET, jn["canonical_key"],
            props_patch={"sourcemap_parsed_at": datetime.now(timezone.utc).isoformat(), "sourcemap_status": 200, "sourcemap_first_party_sources": fp_sources[:30]},
        )
        parent_svc = str(pr.get("parent_service") or "")
        if parent_svc and (fp_sources or hints):
            svc_node = store.get_node_by_key(project_id, NodeKind.SERVICE, parent_svc)
            if svc_node:
                sp = svc_node.get("props") or {}
                merged_fp = list(dict.fromkeys(list(sp.get("sourcemap_first_party_sources") or []) + fp_sources))[:60]
                merged_hints = list(dict.fromkeys(list(sp.get("sourcemap_comment_hints") or []) + hints))[:30]
                store.upsert_node(
                    project_id, NodeKind.SERVICE, parent_svc,
                    props_patch={"sourcemap_first_party_sources": merged_fp, "sourcemap_comment_hints": merged_hints},
                )
    if hints_total:
        recorrelate_task.delay(project_id)
    stats = {"source": "sourcemap_harvest", "candidates": len(cands), "parsed": parsed, "first_party_sources": first_party_total, "comment_hints": hints_total}
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    return stats
