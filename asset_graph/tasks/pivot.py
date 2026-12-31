"""Multi-engine mapping expansion and favicon/title pivot Celery tasks."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from ..db.pg_store import PGAssetStore
from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import (
    EdgeRel,
    NodeKind,
    ProbeKind,
    ScanStatus,
    ScopeStatus,
    infer_env_tag,
    ip_subnet_24,
    normalize_domain,
    normalize_ip,
)
from ..plugins.mapping import MAPPING_PLUGINS, build_mapping_queries, query_mapping_api
from .common import (
    _passive_in_scope,
    _scope_from_project,
    _worker_attr,
    celery_app,
    get_redis,
    get_store,
)
from .scan import recorrelate_task, run_scan_task

_GENERIC_PIVOT_TITLES = (
    "404", "403", "502", "503", "nginx", "apache", "iis", "openresty",
    "welcome", "login", "sign in", "登录", "管理后台", "首页", "index", "home",
    "just a moment", "attention required", "error", "redirect",
)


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
    from ..plugins.free_intel import is_known_cdn_ip

    store = get_store()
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
    from ..http_egress import resolve_intel_proxy

    guard = AssetScopeGuard(_scope_from_project(proj))
    proxy_url = resolve_intel_proxy(proj)
    query_fn = _worker_attr("query_mapping_api", query_mapping_api)
    try:
        q_kwargs: dict[str, Any] = {"credentials": src["credentials_json"], "config": src["config_json"]}
        if proxy_url:
            q_kwargs["proxy_url"] = proxy_url
        hits = query_fn(plugin_key, query, **q_kwargs)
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
            batch = list(dict.fromkeys(new_in_scope))[:100]
            can_enqueue = True
            try:
                can_enqueue = bool(get_redis().set(f"ag:autoprobe:{project_id}:{plugin_key}", "1", nx=True, ex=60))
            except Exception:
                pass
            if can_enqueue:
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for u in batch:
                    store.enqueue_frontier(project_id, queued_run_id, "service", u, depth=0, priority=7, source_ref=f"{plugin_key}:{query[:40]}", trigger_reason="mapping_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
        if hits:
            recorrelate_task.delay(project_id)
        stats = {"plugin": plugin_key, "query": query, "hits": len(hits), "added": added, "new_in_scope": len(new_in_scope), "queued_run_id": queued_run_id}
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
        return stats
    except Exception as exc:
        err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")
        if run_id:
            store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=err_msg[:500])
        return {"plugin_key": plugin_key, "error": err_msg[:300]}


@celery_app.task(name="asset_graph.worker.multi_mapping_task")
def multi_mapping_task(
    run_id: str,
    project_id: str,
    plugins: list[str] | None,
    intent_type: str,
    value: str,
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    from ..plugins.free_intel import is_known_cdn_ip

    store = get_store()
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
    from ..http_egress import resolve_intel_proxy

    proxy_url = resolve_intel_proxy(proj)
    query_fn = _worker_attr("query_mapping_api", query_mapping_api)

    def _run_one(src_row: dict[str, Any]) -> tuple[str, list[dict[str, Any]], str]:
        pk = src_row["plugin_key"]
        spacing = _ENGINE_MIN_SPACING.get(pk, 2.0)
        try:
            rc_rate = get_redis()
            lock_key = f"ag:rate:{pk}"
            # Wait up to 12s for per-engine spacing slot to eliminate concurrent 429 bursts
            for _ in range(24):
                if rc_rate.set(lock_key, "1", nx=True, px=int(spacing * 1000)):
                    break
                time.sleep(0.5)
        except Exception:
            pass
        try:
            q_kwargs: dict[str, Any] = {"credentials": src_row["credentials_json"], "config": src_row["config_json"]}
            if proxy_url:
                q_kwargs["proxy_url"] = proxy_url
            rows = query_fn(pk, queries[pk], **q_kwargs)
            return pk, rows, ""
        except Exception as exc:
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
        batch = list(dict.fromkeys(new_in_scope))[:100]
        can_enqueue = True
        try:
            can_enqueue = bool(get_redis().set(f"ag:autoprobe:{project_id}:multi_mapping", "1", nx=True, ex=60))
        except Exception:
            pass
        if can_enqueue:
            queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
            for u in batch:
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


def build_pivot_candidates(store: PGAssetStore, project_id: str, limit: int = 12) -> list[dict[str, Any]]:
    """M3: Select high-discriminability non-blacklisted favicon/title/custom_sig pivot candidates."""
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
