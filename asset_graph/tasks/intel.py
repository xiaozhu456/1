"""Passive CT / PDNS expansion and free keyless intelligence Celery tasks."""

from __future__ import annotations

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import (
    ChangeSeverity,
    ChangeType,
    EdgeRel,
    NodeKind,
    ProbeKind,
    ScanStatus,
    ScopeStatus,
    infer_env_tag,
    ip_subnet_24,
    normalize_domain,
    normalize_ip,
    normalize_service_url,
)
from ..plugins.ct_logs import query_ct_certspotter, query_ct_crtsh
from ..plugins.passive_dns import query_pdns_generic
from .common import (
    _passive_in_scope,
    _project_root_domains_for_intel,
    _scope_from_project,
    celery_app,
    get_store,
)
from .scan import recorrelate_task, run_scan_task


@celery_app.task(name="asset_graph.worker.passive_expand_task")
def passive_expand_task(project_id: str, domain: str, plugin_key: str = "ct_crtsh", auto_enqueue: bool = False) -> dict[str, Any]:
    store = get_store()
    proj = store.get_project(project_id)
    src = store.get_source(plugin_key, redact_creds=False)
    if not proj or not src or not src["enabled"]:
        return {"skipped": True, "reason": "disabled_or_missing"}
    if not store.consume_source_quota(plugin_key, 1):
        return {"skipped": True, "reason": "quota_exceeded"}

    added = 0
    new_in_scope: list[str] = []
    effective_plugin = plugin_key
    proxy_url = str((proj.get("policy_json") or {}).get("proxy_url") or "").strip() or None
    if plugin_key == "ct_crtsh":
        try:
            hits = query_ct_crtsh(domain, proxy_url=proxy_url) if proxy_url else query_ct_crtsh(domain)
        except Exception:
            cs_src = store.get_source("ct_certspotter", redact_creds=False) or {}
            cs_key = str(((cs_src.get("credentials_json") or {}) if isinstance(cs_src, dict) else {}).get("api_key") or "")
            hits = query_ct_certspotter(domain, api_key=cs_key, proxy_url=proxy_url) if proxy_url else query_ct_certspotter(domain, api_key=cs_key)
            effective_plugin = "ct_certspotter"
        for h in hits:
            dom = normalize_domain(h["domain"])
            in_scope = _passive_in_scope(dom, proj)
            _, created = store.upsert_node(
                project_id, NodeKind.DOMAIN, dom,
                scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE,
                source=effective_plugin,
                props_patch={"env_tag": infer_env_tag(dom), "issuer": h.get("issuer", "")},
            )
            if created:
                added += 1
                if in_scope:
                    new_in_scope.append(dom)
    elif plugin_key == "ct_certspotter":
        cs_key = str((src["credentials_json"] or {}).get("api_key") or "")
        hits = query_ct_certspotter(domain, api_key=cs_key, proxy_url=proxy_url) if proxy_url else query_ct_certspotter(domain, api_key=cs_key)
        for h in hits:
            dom = normalize_domain(h["domain"])
            in_scope = _passive_in_scope(dom, proj)
            _, created = store.upsert_node(
                project_id, NodeKind.DOMAIN, dom,
                scope_status=ScopeStatus.IN_SCOPE if in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE,
                source="ct_certspotter",
                props_patch={"env_tag": infer_env_tag(dom)},
            )
            if created:
                added += 1
                if in_scope:
                    new_in_scope.append(dom)
    elif plugin_key == "pdns_generic":
        hits = (
            query_pdns_generic(domain, config=src["config_json"], credentials=src["credentials_json"], proxy_url=proxy_url)
            if proxy_url
            else query_pdns_generic(domain, config=src["config_json"], credentials=src["credentials_json"])
        )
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


@celery_app.task(name="asset_graph.worker.free_intel_task")
def free_intel_task(
    run_id: str,
    project_id: str,
    source: str,
    target: str = "",
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    from ..plugins.free_intel import (
        is_known_cdn_ip,
        query_otx_passive_dns,
        query_shodan_internetdb,
        query_urlscan_search,
    )

    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}

    guard = AssetScopeGuard(_scope_from_project(proj))
    proxy_url = str((proj.get("policy_json") or {}).get("proxy_url") or "").strip() or None
    src = source.strip().lower()
    store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc).isoformat(), stats={"source": src})
    added = 0
    queued_run_id: str | None = None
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
                    info = query_shodan_internetdb(ip_val, timeout=6.0, proxy_url=proxy_url) if proxy_url else query_shodan_internetdb(ip_val, timeout=6.0)
                    return ip_val, info, ""
                except Exception as exc:
                    return ip_val, None, redact_secrets(f"{type(exc).__name__}: {exc}")[:120]

            idb_results: list[tuple[str, dict[str, Any] | None, str]] = []
            if ips:
                # Batch in chunks of 6 so deterministic network errors fail fast instead of burning minutes.
                batch_sz = 6
                for start in range(0, len(ips), batch_sz):
                    chunk = ips[start : start + batch_sz]
                    with ThreadPoolExecutor(max_workers=min(4, len(chunk))) as pool:
                        futs = [pool.submit(_fetch_idb, ip) for ip in chunk]
                        for fut in as_completed(futs):
                            idb_results.append(fut.result())
                    ok_so_far = sum(1 for _ip, info_v, err_v in idb_results if not err_v and info_v is not None)
                    err_so_far = sum(1 for _ip, _info_v, err_v in idb_results if err_v)
                    if ok_so_far == 0 and err_so_far >= len(chunk):
                        break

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
                for svc_url in list(dict.fromkeys(new_svcs))[:100]:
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
            if ips and enriched == 0 and errors:
                store.update_scan_run(
                    run_id,
                    status=ScanStatus.FAILED,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    stats=stats,
                    error_summary=errors[0][:500],
                )
                return stats
        elif src == "urlscan":
            roots = _project_root_domains_for_intel(store, proj, target)
            if not roots:
                raise ValueError("urlscan requires a domain target or project allowed_hosts")
            s_cfg = store.get_source("urlscan_free", redact_creds=False) or {}
            api_key = str((s_cfg.get("credentials_json") or {}).get("api_key") or "").strip()
            total_hits = 0
            new_in_scope: list[str] = []
            new_svcs_urlscan: list[str] = []
            new_out_clues: list[str] = []
            hist_edges = 0
            for idx, base in enumerate(roots):
                if idx > 0:
                    time.sleep(0.5)
                _px = str((proj.get("policy_json") or {}).get("proxy_url") or "").strip() or None
                hits = query_urlscan_search(base, api_key=api_key, size=100, proxy_url=_px)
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
                                new_svcs_urlscan.append(svc_url)
            if auto_enqueue and (new_in_scope or new_svcs_urlscan):
                queued_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="import")
                for svc_url in list(dict.fromkeys(new_svcs_urlscan))[:100]:
                    store.enqueue_frontier(project_id, queued_run_id, "service", svc_url, depth=0, priority=7, source_ref="urlscan", trigger_reason="urlscan_auto_enqueue")
                for dom in list(dict.fromkeys(new_in_scope))[:60]:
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
                hits = query_otx_passive_dns(base, api_key=api_key, proxy_url=proxy_url) if proxy_url else query_otx_passive_dns(base, api_key=api_key)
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
        err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")
        store.update_scan_run(
            run_id,
            status=ScanStatus.FAILED,
            finished_at=datetime.now(timezone.utc).isoformat(),
            stats={"source": src},
            error_summary=err_msg[:500],
        )
        return {"source": src, "error": err_msg[:300]}
