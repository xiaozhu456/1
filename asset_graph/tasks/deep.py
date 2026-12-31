"""Deep discovery tasks: origin verification, console harvest, JS enrichment, SourceMap mining."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import (
    ChangeSeverity,
    ChangeType,
    EdgeRel,
    NodeKind,
    ScanStatus,
    ScopeStatus,
    ip_subnet_24,
    normalize_domain,
    normalize_endpoint_key,
    normalize_ip,
    normalize_service_url,
)
from .common import (
    _project_root_domains_for_intel,
    _scope_from_project,
    celery_app,
    get_store,
)
from .scan import recorrelate_task


@celery_app.task(name="asset_graph.worker.origin_verify_task")
def origin_verify_task(run_id: str, project_id: str, domain: str | None = None, max_pairs: int = 40) -> dict[str, Any]:
    """M2: Verify historical / same-cert non-CDN candidate IPs directly using Host + TLS SNI."""
    from ..plugins.free_intel import is_known_cdn_ip
    from ..plugins.origin_verifier import verify_origin_candidate

    store = get_store()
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

    # Gather current live DNS IPs per domain so origin_verify never mislabels active entry IPs as CDN-bypass origins.
    live_ips_by_dom: dict[str, set[str]] = {}
    for e in edges:
        if e.get("rel") != "resolves_to":
            continue
        dn, ipn = by_id.get(e["src_id"]), by_id.get(e["dst_id"])
        if not dn or not ipn or dn["kind"] != NodeKind.DOMAIN.value or ipn["kind"] != NodeKind.IP.value:
            continue
        dom = normalize_domain(dn["canonical_key"])
        ip = normalize_ip(ipn["canonical_key"])
        if dom and ip:
            live_ips_by_dom.setdefault(dom, set()).add(ip)

    # Gather (domain, candidate_ip, port, scheme) pairs from RESOLVES_TO_HIST + edge_side_site same-cert IPs
    guard = AssetScopeGuard(_scope_from_project(proj))
    pairs: list[tuple[str, str, int, str, str]] = []
    seen_pairs: set[tuple[str, str, int]] = set()
    skipped_out_of_scope = 0
    skipped_live_dns = 0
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
        if not dn.get("in_scope") or guard.classify_host(dom) != ScopeStatus.IN_SCOPE:
            skipped_out_of_scope += 1
            continue
        if ip in live_ips_by_dom.get(dom, ()):
            skipped_live_dns += 1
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
            if pd_node and pd_node.get("in_scope") and guard.classify_host(primary_dom) == ScopeStatus.IN_SCOPE:
                for n in all_nodes:
                    if n["kind"] != NodeKind.SERVICE.value or n.get("in_scope"):
                        continue
                    pr = n.get("props") or {}
                    if not (pr.get("mapping_sources") or "cert=" in str(pr.get("pivot_query") or "")):
                        continue
                    ip = normalize_ip(str(pr.get("ip") or ""))
                    if not ip or is_known_cdn_ip(ip):
                        continue
                    if ip in live_ips_by_dom.get(primary_dom, ()):
                        skipped_live_dns += 1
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
    stats = {
        "source": "origin_verify",
        "candidates": len(pairs),
        "skipped_live_dns": skipped_live_dns,
        "skipped_out_of_scope": skipped_out_of_scope,
        "checked": checked,
        "verified": verified,
        "probable": probable,
        "skipped_out_of_scope": skipped_out_of_scope,
    }
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    if verified or probable:
        recorrelate_task.delay(project_id)
    return stats


@celery_app.task(name="asset_graph.worker.console_harvest_task")
def console_harvest_task(run_id: str, project_id: str, max_services: int = 15) -> dict[str, Any]:
    """M4: Run read-only console inventory harvesting against identified console/registry/API-doc services."""
    from ..plugins.console_harvester import harvest_console_inventory, ingest_console_harvest_result
    from ..probe import make_dns_resolver

    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "console_harvest"})

    guard = AssetScopeGuard(_scope_from_project(proj))
    _pol = proj.get("policy_json") or {}
    resolver = make_dns_resolver(_pol.get("doh_url"), proxy_url=str(_pol.get("proxy_url") or "").strip() or None)
    console_cats = {"ops_console", "monitoring_apm", "registry_config", "mq_console", "cicd", "debug_metrics", "api_gateway", "api_doc"}
    console_kw = (
        "nacos", "consul", "prometheus", "grafana", "kibana", "rabbitmq", "swagger", "openapi",
        "yapi", "eureka", "actuator", "trellix", "jenkins", "gitlab", "harbor",
        "splunk", "splunkd", "airflow", "airbyte", "litellm", "argocd", "metabase",
        "superset", "redash", "keycloak", "apisix", "kong", "traefik", "druid", "redoc", "knife4j",
    )

    cands = []
    for n in store.list_nodes(project_id, NodeKind.SERVICE):
        if not n.get("in_scope") or n.get("liveness_tier") not in ("biz_alive", "auth_gated"):
            continue
        pr = n.get("props") or {}
        blob = " ".join([
            str(n.get("asset_category") or ""),
            str(n.get("canonical_key") or ""),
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
    auth_blocked_total = 0
    not_found_total = 0
    error_count = 0
    last_error = ""
    ingested_totals = {"clues": 0, "domains": 0, "ips": 0, "services": 0, "endpoints": 0}
    for n in cands[: max(1, min(int(max_services), 30))]:
        pr = n.get("props") or {}
        techs = list(pr.get("tech") or [])
        if any(k in str(pr.get("csp_hint") or "").lower() for k in ("trellix",)):
            techs.append("trellix")
        blob_low = f"{n['canonical_key']} {pr.get('title') or ''} {pr.get('tcp_banner') or ''}".lower()
        for kw in (
            "consul", "nacos", "grafana", "kibana", "swagger", "openapi", "knife4j",
            "rabbitmq", "jenkins", "harbor", "gitlab", "yapi", "apisix", "kong",
            "traefik", "druid", "prometheus", "eureka", "splunk", "splunkd",
            "airflow", "airbyte", "argocd", "litellm", "redoc",
        ):
            if kw in blob_low and kw not in techs:
                techs.append(kw)
        try:
            res = harvest_console_inventory(n["canonical_key"], techs, guard=guard, resolver=resolver)
        except Exception as exc:
            error_count += 1
            last_error = redact_secrets(f"{type(exc).__name__}: {exc}")[:160]
            continue
        if res.get("errors"):
            error_count += len(res.get("errors") or [])
            last_error = redact_secrets(str((res.get("errors") or [""])[0]))[:160]
        auth_blocked_total += int(res.get("auth_blocked") or 0)
        not_found_total += int(res.get("not_found") or 0)
        if res.get("total_items", 0) > 0:
            harvested += 1
            total_items += int(res["total_items"])
            ic = ingest_console_harvest_result(store, project_id, run_id, n, res, guard)
            for k in ingested_totals:
                ingested_totals[k] += int(ic.get(k) or 0)
    if sum(ingested_totals.values()) > 0:
        recorrelate_task.delay(project_id)
    stats = {
        "source": "console_harvest",
        "scanned": min(len(cands), max_services),
        "harvested": harvested,
        "auth_blocked": auth_blocked_total,
        "not_found": not_found_total,
        "error_count": error_count,
        "last_error": last_error,
        "total_items": total_items,
        "ingested": ingested_totals,
    }
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    return stats


@celery_app.task(name="asset_graph.worker.js_enrich_task")
def js_enrich_task(run_id: str, project_id: str, max_js: int = 120) -> dict[str, Any]:
    """P2+: Backfill http_status on first-party JS assets, run `extract_js_clues` + `frontend_intel` merge, and `jsluice` AST extraction."""
    from ..extract import extract_js_clues
    from ..models import ClueType, normalize_clue_key
    from ..plugins.cli_scanners import detect_cli_tools, run_jsluice
    from ..probe import decode_body, fetch_http_pinned, make_dns_resolver
    from ..runner import _merge_frontend_intel

    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "js_enrich"})

    guard = AssetScopeGuard(_scope_from_project(proj))
    _pol = proj.get("policy_json") or {}
    resolver = make_dns_resolver(_pol.get("doh_url"), proxy_url=str(_pol.get("proxy_url") or "").strip() or None)
    has_jsluice = bool(detect_cli_tools().get("jsluice", {}).get("available"))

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
        shost = (urlsplit(sn["canonical_key"]).hostname or "").lower()
        svc_index[sn["canonical_key"]] = (is_alive, prio, shost)

    _HIGH_VALUE_JS_NAMES = ("env-config", "config.js", "runtime", "app-config", "settings.js")

    def _is_high_value_js(u: str) -> bool:
        lp = (urlsplit(u).path or "").lower()
        return any(mk in lp for mk in _HIGH_VALUE_JS_NAMES)

    def _retry_due(pr: dict[str, Any], u: str, now_dt: datetime) -> bool:
        err_kind = str(pr.get("js_fetch_error") or "").strip().lower()
        if not err_kind:
            return not bool(pr.get("js_enrich_tried_at"))
        attempts = int(pr.get("js_fetch_attempts") or 1)
        hv = _is_high_value_js(u)
        max_attempts = 3 if hv else 2
        if attempts >= max_attempts:
            return False
        if err_kind not in ("timeout", "dns_failed", "circuit_open", "budget_exceeded", "tls_error"):
            return False
        next_raw = str(pr.get("js_next_retry_at") or "").strip()
        if not next_raw:
            # Legacy rows written before tiered retries: allow high-value retry immediately, cooldown others.
            return hv
        try:
            due_dt = datetime.fromisoformat(next_raw.replace("Z", "+00:00"))
            return now_dt >= due_dt
        except ValueError:
            return hv

    skipped_oos = 0
    skipped_3p = 0
    skipped_permanent = 0
    deferred_cooldown = 0
    now_dt = datetime.now(timezone.utc)
    raw_js_nodes = store.list_nodes(project_id, NodeKind.JS_ASSET)
    scored_js: list[tuple[tuple[int, int, int, int, int, str], dict[str, Any]]] = []
    for n in raw_js_nodes:
        if not n.get("in_scope"):
            continue
        pr = n.get("props") or {}
        url = n["canonical_key"]
        if pr.get("http_status"):
            skipped_permanent += 1
            continue
        if pr.get("js_enrich_tried_at") and not _retry_due(pr, url, now_dt):
            if str(pr.get("js_fetch_error") or "") in ("timeout", "dns_failed", "circuit_open"):
                deferred_cooldown += 1
            else:
                skipped_permanent += 1
            continue
        jhost = (urlsplit(url).hostname or "").lower()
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
        low_path = (urlsplit(url).path or "").lower()
        is_app_bundle = any(hk in low_path for hk in _APP_BUNDLE_HINTS)
        hv_flag = 0 if _is_high_value_js(url) else 1
        sort_key = (
            hv_flag,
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
    retried_high_value = 0
    ep_added = 0
    secrets_found = 0
    sm_detected = 0
    intel_merged = 0
    bundles_changed = 0
    extract_errors = 0
    last_extract_error = ""
    new_env_domains: list[str] = []
    _SMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s\"'<>]{1,200})", re.IGNORECASE)
    now_iso = now_dt.isoformat()
    batch_limit = max(1, min(int(max_js), 250))

    from datetime import timedelta as _td

    for jn in all_js[:batch_limit]:
        url = jn["canonical_key"]
        prev_pr = jn.get("props") or {}
        is_hv = _is_high_value_js(url)
        prev_attempts = int(prev_pr.get("js_fetch_attempts") or 0)
        if prev_attempts > 0 and is_hv:
            retried_high_value += 1
        req_timeout = 18.0 if is_hv else 10.0
        resp = fetch_http_pinned(
            url,
            guard=guard,
            max_bytes=2 * 1024 * 1024,
            timeout=req_timeout,
            skip_binary=False,
            resolver=resolver,
        )
        if resp.error_kind != "ok" or resp.status is None:
            fetch_errors += 1
            cur_attempts = prev_attempts + 1
            cooldown = _td(minutes=10) if is_hv else _td(hours=6)
            store.upsert_node(
                project_id, NodeKind.JS_ASSET, url,
                props_patch={
                    "js_enrich_tried_at": now_iso,
                    "js_fetch_error": str(resp.error_kind or "error"),
                    "js_fetch_attempts": cur_attempts,
                    "js_next_retry_at": (now_dt + cooldown).isoformat(),
                },
            )
            continue
        fetched += 1
        jpatch: dict[str, Any] = {
            "http_status": int(resp.status),
            "body_len": len(resp.body),
            "content_type": resp.content_type,
            "js_enrich_tried_at": now_iso,
            "js_fetch_error": "",
            "js_fetch_attempts": prev_attempts + 1,
            "js_next_retry_at": "",
        }
        if resp.status == 200 and resp.body:
            old_sha = str((jn.get("props") or {}).get("sha256") or "")
            new_sha = hashlib.sha256(resp.body).hexdigest()[:16]
            jpatch["sha256"] = new_sha
            if old_sha and old_sha != new_sha:
                bundles_changed += 1
                store.record_change(
                    project_id, run_id, jn["id"], f"{run_id}:{jn['id']}:js_changed:{new_sha}",
                    ChangeType.JS_BUNDLE_CHANGED, ChangeSeverity.HIGH,
                    f"JS bundle 内容变更: {url[:120]} ({old_sha} → {new_sha})",
                    {"js_url": url, "old_sha256": old_sha, "new_sha256": new_sha},
                )
            text = decode_body(resp.body, resp.content_type)
            sm = _SMAP_RE.search(text[-4096:])
            if sm:
                raw_sm = sm.group(1).strip()
                if not raw_sm.startswith("data:"):
                    try:
                        jpatch["sourcemap_url"] = urljoin(url, raw_sm)
                        sm_detected += 1
                    except ValueError:
                        pass
            parent_svc = str((jn.get("props") or {}).get("parent_service") or "")
            if not parent_svc:
                parent_svc, _, _, _ = normalize_service_url(url)
            svc_node = store.get_node_by_key(project_id, NodeKind.SERVICE, parent_svc) if parent_svc else None
            # Run static JS clue extraction (frontend_intel, whitelist_paths, env_config_map, error_code_dict, b-side, routes)
            if parent_svc and svc_node and len(text) >= 32:
                try:
                    jclues = extract_js_clues(parent_svc, text, js_url=url)
                    for emethod, epath, eparams in (jclues.endpoints or [])[:80]:
                        ekey, ptmpl, pnames = normalize_endpoint_key(parent_svc, epath, emethod or "ANY")
                        eid, enew = store.upsert_node(
                            project_id, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE,
                            source="extract_js", props_patch={"method": emethod or "ANY", "path_template": ptmpl, "param_names": sorted(set(pnames + list(eparams or [])))},
                        )
                        store.upsert_edge(project_id, svc_node["id"], eid, EdgeRel.EXPOSES_ENDPOINT, "extract_js", url[:80])
                        if enew:
                            ep_added += 1
                    sp = svc_node.get("props") or {}
                    spatch: dict[str, Any] = {}
                    if isinstance(jclues.frontend_intel, dict) and jclues.frontend_intel:
                        spatch["frontend_intel"] = _merge_frontend_intel(sp.get("frontend_intel"), jclues.frontend_intel)
                    if jclues.routes:
                        spatch["frontend_routes"] = sorted(set(list(sp.get("frontend_routes") or []) + list(jclues.routes)))[:100]
                    if jclues.b_side_feature_tags:
                        spatch["b_side_feature_tags"] = sorted(set(list(sp.get("b_side_feature_tags") or []) + list(jclues.b_side_feature_tags)))[:20]
                    if jclues.is_microapp_entry:
                        spatch["is_microapp_entry"] = True
                    if jclues.sourcemap_ref and not jpatch.get("sourcemap_url") and not jclues.sourcemap_ref.startswith("data:"):
                        try:
                            jpatch["sourcemap_url"] = urljoin(url, jclues.sourcemap_ref)
                            sm_detected += 1
                        except ValueError:
                            pass
                    if spatch:
                        store.upsert_node(project_id, NodeKind.SERVICE, parent_svc, props_patch=spatch)
                        intel_merged += 1
                        svc_node = store.get_node_by_key(project_id, NodeKind.SERVICE, parent_svc)
                    for af in (jclues.auth_fields or [])[:10]:
                        cid, _ = store.upsert_node(project_id, NodeKind.CLUE, normalize_clue_key(ClueType.AUTH_FIELD_HINT, af), scope_status=ScopeStatus.IN_SCOPE, source="extract_js", props_patch={"clue_type": ClueType.AUTH_FIELD_HINT.value, "value": af})
                        store.upsert_edge(project_id, svc_node["id"], cid, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", url[:80])
                    for bk in (jclues.b_side_hits or [])[:10]:
                        cid, _ = store.upsert_node(project_id, NodeKind.CLUE, normalize_clue_key(ClueType.B_SIDE_KEYWORD, bk), scope_status=ScopeStatus.IN_SCOPE, source="extract_js", props_patch={"clue_type": ClueType.B_SIDE_KEYWORD.value, "value": bk})
                        store.upsert_edge(project_id, svc_node["id"], cid, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", url[:80])
                    for av in (jclues.api_version_sets or [])[:5]:
                        cid, _ = store.upsert_node(project_id, NodeKind.CLUE, normalize_clue_key(ClueType.API_VERSION_SET, av), scope_status=ScopeStatus.IN_SCOPE, source="extract_js", props_patch={"clue_type": ClueType.API_VERSION_SET.value, "value": av})
                        store.upsert_edge(project_id, svc_node["id"], cid, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", url[:80])
                    for eh in (jclues.env_hosts or [])[:10]:
                        cid, _ = store.upsert_node(project_id, NodeKind.CLUE, normalize_clue_key(ClueType.ENV_HOST, eh), scope_status=ScopeStatus.IN_SCOPE, source="extract_js", props_patch={"clue_type": ClueType.ENV_HOST.value, "value": eh})
                        store.upsert_edge(project_id, svc_node["id"], cid, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", url[:80])
                        eh_dom = normalize_domain(eh)
                        if eh_dom and guard.classify_host(eh_dom) == ScopeStatus.IN_SCOPE and not store.get_node_by_key(project_id, NodeKind.DOMAIN, eh_dom):
                            if eh_dom not in new_env_domains:
                                new_env_domains.append(eh_dom)
                except Exception as exc:
                    extract_errors += 1
                    last_extract_error = f"{type(exc).__name__}: {exc}"[:160]
            if has_jsluice and len(text) >= 32:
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
                except Exception as exc:
                    extract_errors += 1
                    last_extract_error = f"{type(exc).__name__}: {exc}"[:160]
        store.upsert_node(project_id, NodeKind.JS_ASSET, url, props_patch=jpatch)
    remaining_unprobed = max(0, len(all_js) - batch_limit)
    env_backfilled_run_id: str | None = None
    if new_env_domains and bool((proj.get("policy_json") or {}).get("auto_env_backfill", True)):
        from .common import get_redis
        from .scan import run_scan_task
        try:
            if get_redis().set(f"ag:envbackfill:{project_id}", "1", nx=True, ex=21600):
                env_backfilled_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for ed in new_env_domains[:30]:
                    store.enqueue_frontier(project_id, env_backfilled_run_id, "domain", ed, depth=0, priority=8, source_ref="env_config_backfill", trigger_reason="env_config_auto_enqueue")
                run_scan_task.delay(env_backfilled_run_id, project_id, "incremental")
        except Exception:
            env_backfilled_run_id = None
    if ep_added or secrets_found or sm_detected or intel_merged:
        recorrelate_task.delay(project_id)
    stats = {
        "source": "js_enrich",
        "candidates": len(all_js),
        "remaining_unprobed": remaining_unprobed,
        "skipped_third_party": skipped_3p,
        "skipped_out_of_scope": skipped_oos,
        "skipped_permanent": skipped_permanent,
        "deferred_cooldown": deferred_cooldown,
        "retried_high_value": retried_high_value,
        "fetched": fetched,
        "fetch_errors": fetch_errors,
        "ep_added": ep_added,
        "intel_merged": intel_merged,
        "bundles_changed": bundles_changed,
        "env_backfill_domains": len(new_env_domains[:30]) if env_backfilled_run_id else 0,
        "env_backfill_run_id": env_backfilled_run_id,
        "extract_errors": extract_errors,
        "last_extract_error": last_extract_error,
        "secrets_found": secrets_found,
        "sourcemaps_found": sm_detected,
        "jsluice_enabled": has_jsluice,
    }
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    return stats


@celery_app.task(name="asset_graph.worker.sourcemap_harvest_task")
def sourcemap_harvest_task(run_id: str, project_id: str, max_maps: int = 40) -> dict[str, Any]:
    """P2+: Parse declared `.js.map` files and blind-probe `.js.map` on ok_200 first-party bundles."""
    from ..models import ClueType, normalize_clue_key
    from ..probe import fetch_http_pinned, make_dns_resolver
    from ..extract import _VENDOR_JS_URL_RE

    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": "sourcemap_harvest"})

    guard = AssetScopeGuard(_scope_from_project(proj))
    _pol = proj.get("policy_json") or {}
    resolver = make_dns_resolver(_pol.get("doh_url"), proxy_url=str(_pol.get("proxy_url") or "").strip() or None)
    _HINT_RE = re.compile(r"(?://|/\*)\s*(TODO|FIXME|HACK|DEBUG|XXX|INTERNAL|BYPASS|SKIPAUTH)[^\n*]{0,120}", re.IGNORECASE)
    _NOISE_PREFIXES = ("node_modules/", "webpack/", "(webpack)", "vite/", "<anonymous>", "external ")
    now_iso = datetime.now(timezone.utc).isoformat()

    all_js = store.list_nodes(project_id, NodeKind.JS_ASSET)
    explicit_cands = []
    for n in all_js:
        pr = n.get("props") or {}
        sm_u = str(pr.get("sourcemap_url") or "").strip()
        if not sm_u or pr.get("sourcemap_parsed_at"):
            continue
        if guard.classify_url(sm_u) != ScopeStatus.IN_SCOPE:
            continue
        explicit_cands.append((n, False))
    blind_cands: list[tuple[dict[str, Any], bool]] = []
    for n in all_js:
        pr = n.get("props") or {}
        sm_u = str(pr.get("sourcemap_url") or "").strip()
        if sm_u or pr.get("sourcemap_parsed_at") or pr.get("sourcemap_blind_tried_at"):
            continue
        if not n.get("in_scope") or int(pr.get("http_status") or 0) != 200:
            continue
        jurl = str(n["canonical_key"])
        clean_path = jurl.split("?", 1)[0]
        if not clean_path.lower().endswith(".js") or _VENDOR_JS_URL_RE.search(clean_path):
            continue
        if guard.classify_url(jurl) != ScopeStatus.IN_SCOPE:
            continue
        blind_cands.append((n, True))

    cands = (explicit_cands + blind_cands)[: max(1, min(int(max_maps), 80))]
    parsed = 0
    blind_hits = 0
    first_party_total = 0
    hints_total = 0
    for jn, is_blind in cands:
        pr = jn.get("props") or {}
        if is_blind:
            sm_url = jn["canonical_key"].split("?", 1)[0] + ".map"
        else:
            sm_url = str(pr.get("sourcemap_url") or "").strip()
        if not sm_url or guard.classify_url(sm_url) != ScopeStatus.IN_SCOPE:
            continue
        resp = fetch_http_pinned(sm_url, guard=guard, max_bytes=4 * 1024 * 1024, skip_binary=False, resolver=resolver)
        tried_patch: dict[str, Any] = {"sourcemap_parsed_at": now_iso, "sourcemap_status": resp.status}
        if is_blind:
            tried_patch["sourcemap_blind_tried_at"] = now_iso
        if resp.error_kind != "ok" or resp.status != 200 or not resp.body:
            store.upsert_node(project_id, NodeKind.JS_ASSET, jn["canonical_key"], props_patch=tried_patch)
            continue
        try:
            obj = json.loads(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            tried_patch["sourcemap_status"] = "invalid_json"
            store.upsert_node(project_id, NodeKind.JS_ASSET, jn["canonical_key"], props_patch=tried_patch)
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("sources"), list):
            store.upsert_node(project_id, NodeKind.JS_ASSET, jn["canonical_key"], props_patch=tried_patch)
            continue
        parsed += 1
        if is_blind:
            blind_hits += 1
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
        ok_patch: dict[str, Any] = {
            **tried_patch,
            "sourcemap_url": sm_url,
            "sourcemap_status": 200,
            "sourcemap_blind_hit": bool(is_blind),
            "sourcemap_first_party_sources": fp_sources[:30],
        }
        store.upsert_node(project_id, NodeKind.JS_ASSET, jn["canonical_key"], props_patch=ok_patch)
        parent_svc = str(pr.get("parent_service") or "")
        if not parent_svc:
            parent_svc, _, _, _ = normalize_service_url(jn["canonical_key"])
        if parent_svc:
            svc_node = store.get_node_by_key(project_id, NodeKind.SERVICE, parent_svc)
            if svc_node:
                sp = svc_node.get("props") or {}
                merged_fp = list(dict.fromkeys(list(sp.get("sourcemap_first_party_sources") or []) + fp_sources))[:60]
                merged_hints = list(dict.fromkeys(list(sp.get("sourcemap_comment_hints") or []) + hints))[:30]
                spatch: dict[str, Any] = {"sourcemap_first_party_sources": merged_fp, "sourcemap_comment_hints": merged_hints}
                if is_blind:
                    spatch["sourcemap_blind_hit"] = True
                store.upsert_node(project_id, NodeKind.SERVICE, parent_svc, props_patch=spatch)
                cid, _ = store.upsert_node(project_id, NodeKind.CLUE, normalize_clue_key(ClueType.SOURCEMAP_REF, sm_url), scope_status=ScopeStatus.IN_SCOPE, source="sourcemap_harvest", props_patch={"clue_type": ClueType.SOURCEMAP_REF.value, "value": sm_url})
                store.upsert_edge(project_id, svc_node["id"], cid, EdgeRel.DISCOVERED_BY_CLUE, "sourcemap_harvest", sm_url[:80])
    if parsed or hints_total:
        recorrelate_task.delay(project_id)
    stats = {
        "source": "sourcemap_harvest",
        "explicit_candidates": len(explicit_cands),
        "blind_candidates": len(blind_cands),
        "candidates": len(cands),
        "parsed": parsed,
        "blind_hits": blind_hits,
        "first_party_sources": first_party_total,
        "comment_hints": hints_total,
    }
    store.update_scan_run(run_id, status=ScanStatus.COMPLETED, finished_at=datetime.now(timezone.utc).isoformat(), stats=stats)
    return stats
