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
from .models import ChangeSeverity, ChangeType, EdgeRel, FrontierStatus, NodeKind, ProbeKind, ScanStatus, ScopeConfig, ScopeStatus, SeedRecord, infer_env_tag, ip_subnet_24, normalize_domain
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
    broker_transport_options={"visibility_timeout": 3600},
    task_routes={
        "asset_graph.worker.run_scan_task": {"queue": "io_probe"},
        "asset_graph.worker.cli_tool_task": {"queue": "io_probe"},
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
        probe_concurrency=int((proj.get("policy_json") or {}).get("probe_concurrency") or 6),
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

    # Auto-chain naabu (console-24) + katana (depth=2) once per cooldown window on primary completed scans.
    auto_chained: list[str] = []
    if _should_auto_chain_cli(proj, existing_frontier, res):
        from .plugins.cli_scanners import detect_cli_tools

        tools = detect_cli_tools()
        rc = _redis_client()
        if tools.get("naabu", {}).get("available") and rc.set(f"ag:autocli:{project_id}:naabu", "1", nx=True, ex=600):
            nb_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
            cli_tool_task.delay(nb_run, project_id, "naabu", "", {"ports": "console-24", "timeout": 120, "from_auto_cli": True}, True)
            auto_chained.append("naabu")
        if tools.get("katana", {}).get("available") and rc.set(f"ag:autocli:{project_id}:katana", "1", nx=True, ex=600):
            kt_run = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
            cli_tool_task.delay(kt_run, project_id, "katana", "", {"depth": 2, "timeout": 120, "from_auto_cli": True}, False)
            auto_chained.append("katana")
    if _should_auto_chain_cli(proj, existing_frontier, res) and bool((proj.get("policy_json") or {}).get("auto_free_intel", True)):
        rc = _redis_client()
        if rc.set(f"ag:autofree:{project_id}:urlscan", "1", nx=True, ex=1800):
            us_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
            free_intel_task.delay(us_run, project_id, "urlscan", "", False)
            auto_chained.append("urlscan")
        if rc.set(f"ag:autofree:{project_id}:internetdb", "1", nx=True, ex=1800):
            idb_run = store.create_scan_run(project_id, mode="passive_only", trigger_type="manual")
            free_intel_task.delay(idb_run, project_id, "internetdb", "", False)
            auto_chained.append("internetdb")
    if auto_chained:
        res["auto_chained_cli"] = auto_chained
    return res


def _should_auto_chain_cli(proj: dict[str, Any], existing_frontier: list[dict[str, Any]], res: dict[str, Any]) -> bool:
    if not bool((proj.get("policy_json") or {}).get("auto_cli_tools", True)):
        return False
    if res.get("status") != "completed":
        return False
    # Prevent infinite loops: never re-chain from runs spawned by CLI tool outputs.
    if any(str(f.get("trigger_reason") or "").startswith(("naabu_", "katana_", "cli_auto_")) for f in (existing_frontier or [])):
        return False
    return True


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
        queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="passive_expand")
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

    def _run_one(src_row: dict[str, Any]) -> tuple[str, list[dict[str, Any]], str]:
        pk = src_row["plugin_key"]
        try:
            rows = query_mapping_api(pk, queries[pk], credentials=src_row["credentials_json"], config=src_row["config_json"])
            return pk, rows, ""
        except Exception as exc:
            return pk, [], f"{type(exc).__name__}: {exc}"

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
def ai_triage_task(project_id: str, top_n: int = 10, node_id: str | None = None) -> dict[str, Any]:
    """Generate structured AI (or offline heuristic fallback) triage briefs for top representative services."""
    from .export import build_service_context_pack
    from .plugins.ai_triage import analyze_node_with_llm

    store = PGAssetStore(RAW_ROOT)
    proj = store.get_project(project_id)
    if not proj:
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
        svcs.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
        targets = svcs[: max(1, min(int(top_n), 30))]

    analyzed = 0
    modes: dict[str, int] = {}
    for n in targets:
        ctx = build_service_context_pack(
            n,
            endpoints=svc_eps.get(n["id"]),
            c_b_peers=cb_peers.get(n["id"]),
            env_peers=env_peers.get(n["id"]),
            owner_peers=owner_peers.get(n["id"]),
        )
        brief = analyze_node_with_llm(n["canonical_key"], ctx)
        store.upsert_node(project_id, NodeKind.SERVICE, n["canonical_key"], props_patch={"ai_analysis": brief})
        m = str(brief.get("mode") or "heuristic")
        modes[m] = modes.get(m, 0) + 1
        analyzed += 1
    return {"project_id": project_id, "analyzed": analyzed, "modes": modes}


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
    return {"triggered": triggered}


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
            if target.strip():
                raw_targets = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                dom_nodes = [n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.DOMAIN) if n.get("in_scope")]
                raw_targets = dom_nodes[:80]
            resolver = make_dns_resolver((proj.get("policy_json") or {}).get("doh_url"))
            ports = str(opts.get("ports") or "top-100")
            rate = max(10, min(max_qps * 10, 200))
            known_cdn_ips = {
                n["canonical_key"]
                for n in store.list_nodes(project_id, NodeKind.IP)
                if (n.get("props") or {}).get("cdn_waf_vendor")
            }
            eff_timeout = int(opts.get("timeout") or (300 if ports.strip().lower() in ("full", "all", "1-65535", "-") else 180))
            res = run_naabu(
                raw_targets, ports=ports, rate=rate, timeout=eff_timeout,
                resolver=resolver, allow_private_ips=bool(proj.get("allow_private_ips")),
                skip_cdn_ips=bool(opts.get("skip_cdn_ips", True)),
                extra_cdn_ips=known_cdn_ips,
            )
            new_svcs: list[str] = []
            for h in res["hits"]:
                st = guard.classify_url(h["service_url"])
                if st != ScopeStatus.IN_SCOPE:
                    continue
                ip_id, _ = store.upsert_node(project_id, NodeKind.IP, h["ip"], scope_status=guard.classify_ip(h["ip"]), source="naabu", props_patch={"subnet_24": ip_subnet_24(h["ip"])})
                svc_id, created = store.upsert_node(project_id, NodeKind.SERVICE, h["service_url"], scope_status=st, source="naabu", props_patch={"host": h["host"], "port": h["port"], "from_portscan": True})
                store.upsert_edge(project_id, ip_id, svc_id, EdgeRel.SERVES, "naabu", f"naabu:{ports}")
                if created:
                    added += 1
                    new_svcs.append(h["service_url"])
            if auto_enqueue and new_svcs:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for svc_url in dict.fromkeys(new_svcs):
                    store.enqueue_frontier(project_id, queued_run_id, "service", svc_url, depth=0, priority=8, source_ref=f"naabu:{ports}", trigger_reason="naabu_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            stats = {"tool": "naabu", "ports": ports, "scanned_ips": res.get("scanned_ips", 0), "skipped_cdn_ips": res.get("skipped_cdn_ips", []), "hits": len(res["hits"]), "added": added, "queued_run_id": queued_run_id}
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
            from .plugins.cli_scanners import run_fingerprintx

            if target.strip():
                raw_targets = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                raw_targets = [
                    f"{(n.get('props') or {}).get('host') or n['canonical_key']}:{(n.get('props') or {}).get('port')}"
                    for n in store.list_nodes(project_id, NodeKind.SERVICE)
                    if n.get("in_scope") and n.get("liveness_tier") in ("tcp_only", "unknown") and (n.get("props") or {}).get("port")
                ][:80]
            res = run_fingerprintx(raw_targets, udp=bool(opts.get("udp", True)), timeout=int(opts.get("timeout") or 120))
            for h in res["hits"]:
                ip_st = guard.classify_ip(h["ip"])
                if ip_st != ScopeStatus.IN_SCOPE:
                    continue
                ip_id, _ = store.upsert_node(project_id, NodeKind.IP, h["ip"], scope_status=ip_st, source="fingerprintx", props_patch={"subnet_24": ip_subnet_24(h["ip"])})
                svc_id, created = store.upsert_node(
                    project_id, NodeKind.SERVICE, h["service_url"],
                    protocol=h["transport"], scope_status=ip_st, source="fingerprintx",
                    liveness_tier="tcp_only" if h["proto"] not in ("http", "https") else None,
                    asset_category="unknown_edge" if h["proto"] not in ("http", "https") else None,
                    props_patch={"host": h["host"], "port": h["port"], "tcp_proto": h["proto"], "tcp_banner": h.get("version", "")},
                )
                store.upsert_edge(project_id, ip_id, svc_id, EdgeRel.SERVES, "fingerprintx", f"fingerprintx:{h['proto']}")
                if created:
                    added += 1
            if added > 0:
                recorrelate_task.delay(project_id)
            stats = {"tool": "fingerprintx", "scanned_targets": res.get("scanned_targets", 0), "hits": len(res["hits"]), "added": added}
        elif tool == "gau":
            from .plugins.cli_scanners import run_gau

            base = normalize_domain(target) if target.strip() else (_project_root_domains_for_intel(store, proj) or [""])[0]
            if not base:
                raise ValueError("gau requires a root domain")
            res = run_gau(base, timeout=int(opts.get("timeout") or 120))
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
            res = run_httpx(raw_urls, rate_limit=max_qps, timeout=int(opts.get("timeout") or 120))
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
    roots: list[str] = []
    for h in (proj.get("allowed_hosts") or []):
        s = str(h).strip()
        if s.startswith("*."):
            d = normalize_domain(s[2:])
            if d and d not in roots:
                roots.append(d)
        elif s and not s.startswith(("http://", "https://")):
            d = normalize_domain(s)
            if d and "." in d and d not in roots:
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
            if target.strip():
                ips = []
                for tok in target.replace(",", "\n").split():
                    ip_n = normalize_ip(tok)
                    if ip_n and _is_public_ip(ip_n) and ip_n not in ips:
                        ips.append(ip_n)
            else:
                ips = [
                    n["canonical_key"]
                    for n in store.list_nodes(project_id, NodeKind.IP)
                    if _is_public_ip(n["canonical_key"])
                ][:60]
            enriched = 0
            cdn_ips: list[str] = []
            non_cdn_ips: list[str] = []
            vuln_ips: list[str] = []
            new_svcs: list[str] = []
            new_doms = 0
            errors: list[str] = []
            for idx, ip in enumerate(ips):
                if idx > 0:
                    time.sleep(0.2)
                try:
                    info = query_shodan_internetdb(ip, timeout=8.0)
                except Exception as exc:
                    errors.append(f"{ip}: {type(exc).__name__}")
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
