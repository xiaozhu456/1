"""Go CLI scanner & UDP discovery Celery tasks."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import (
    AssetCategory,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ProbeKind,
    ScanStatus,
    ScopeStatus,
    infer_env_tag,
    ip_subnet_24,
    normalize_domain,
    normalize_endpoint_key,
    normalize_ip,
    normalize_service_url,
)
from .common import (
    _passive_in_scope,
    _project_root_domains_for_intel,
    _scope_from_project,
    celery_app,
    get_redis,
    get_store,
)
from .scan import recorrelate_task, run_scan_task


@celery_app.task(name="asset_graph.worker.cli_tool_task")
def cli_tool_task(
    run_id: str,
    project_id: str,
    tool: str,
    target: str = "",
    options: dict[str, Any] | None = None,
    auto_enqueue: bool = False,
) -> dict[str, Any]:
    from ..plugins.cli_scanners import run_katana, run_naabu, run_subfinder
    from ..probe import make_dns_resolver

    opts = dict(options or {})
    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary="project not found")
        return {"error": "project_not_found"}

    proxy_url = str((proj.get("policy_json") or {}).get("proxy_url") or "").strip() or None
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
            res = run_subfinder(base, rate_limit=max_qps, timeout=int(opts.get("timeout") or 120), proxy_url=proxy_url)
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
            _STORAGE_HOST_MARKERS = (
                ".ufile.", ".oss-", ".cos.", ".s3.", ".obs.", ".r2.", ".blob.core.windows.net", ".storage.googleapis.com",
            )

            def _is_object_storage_host(host_str: str) -> bool:
                hl = f".{(host_str or '').strip().lower()}."
                return any(mk in hl for mk in _STORAGE_HOST_MARKERS)

            existing_svcs = store.list_nodes(project_id, NodeKind.SERVICE)
            hist_ports_by_host: dict[str, set[int]] = {}
            known_tarpit_hosts: set[str] = set()
            for sn in existing_svcs:
                sp = sn.get("props") or {}
                sh = str(sp.get("host") or "").strip().lower()
                pt = int(sp.get("port") or 0)
                if sh:
                    if sp.get("tarpit_suspected"):
                        known_tarpit_hosts.add(sh)
                    if pt and pt not in (80, 443):
                        hist_ports_by_host.setdefault(sh, set()).add(pt)
            for sh, pset in hist_ports_by_host.items():
                if len(pset) >= 25:
                    known_tarpit_hosts.add(sh)

            known_cdn_ips = {
                n["canonical_key"]
                for n in store.list_nodes(project_id, NodeKind.IP)
                if (n.get("props") or {}).get("cdn_waf_vendor") or (n.get("props") or {}).get("tarpit_suspected")
            }
            skipped_storage_hosts = 0
            skipped_tarpit_targets = 0
            if target.strip():
                raw_targets = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                dom_nodes: list[str] = []
                for n in store.list_nodes(project_id, NodeKind.DOMAIN):
                    if not n.get("in_scope"):
                        continue
                    dk = n["canonical_key"]
                    if _is_object_storage_host(dk):
                        skipped_storage_hosts += 1
                        continue
                    if dk.lower() in known_tarpit_hosts:
                        skipped_tarpit_targets += 1
                        continue
                    dom_nodes.append(dk)
                    if len(dom_nodes) >= 60:
                        break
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
            # Cross-batch Tarpit / WAF all-ports circuit breaker: merge with historical DB ports per host
            _PRIORITY_WEB_PORTS = {80, 443, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9443, 3000, 5000, 5601, 15672, 22, 3306, 6379, 27017}
            hits_by_host: dict[str, list[dict[str, Any]]] = {}
            for h in res["hits"]:
                hits_by_host.setdefault(str(h.get("host") or h.get("ip") or ""), []).append(h)
            tarpit_hosts: list[str] = []
            filtered_hits: list[dict[str, Any]] = []
            for hname, hlist in hits_by_host.items():
                hlow = hname.strip().lower()
                cur_non_std = {int(x.get("port") or 0) for x in hlist if int(x.get("port") or 0) not in (0, 80, 443)}
                total_non_std = len(cur_non_std | hist_ports_by_host.get(hlow, set()))
                if hlow in known_tarpit_hosts or total_non_std >= 25:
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
                for svc_url in list(dict.fromkeys(new_svcs))[:100]:
                    store.enqueue_frontier(project_id, queued_run_id, "service", svc_url, depth=0, priority=8, source_ref=f"naabu:{ports}", trigger_reason="naabu_auto_enqueue")
                run_scan_task.delay(queued_run_id, project_id, "incremental")
            fpx_targets = list(dict.fromkeys(
                f"{h['ip']}:{h['port']}" for h in filtered_hits
                if int(h.get("port") or 0) not in (0, 80, 443) and not h.get("_tarpit_suspected")
            ))[:50]
            fpx_run_id: str | None = None
            if fpx_targets and bool((proj.get("policy_json") or {}).get("auto_cli_tools", True)):
                from ..plugins.cli_scanners import detect_cli_tools

                if detect_cli_tools().get("fingerprintx", {}).get("available") and get_redis().set(f"ag:autofpx:{project_id}", "1", nx=True, ex=1800):
                    fpx_run_id = store.create_scan_run(project_id, mode="incremental", trigger_type="manual")
                    cli_tool_task.delay(fpx_run_id, project_id, "fingerprintx", ",".join(fpx_targets), {"udp": False, "timeout": 90, "from_auto_cli": True}, False)
            stats = {
                "tool": "naabu",
                "ports": ports,
                "scanned_ips": res.get("scanned_ips", 0),
                "skipped_cdn_ips": res.get("skipped_cdn_ips", []),
                "skipped_storage_hosts": skipped_storage_hosts,
                "skipped_tarpit_targets": skipped_tarpit_targets,
                "raw_hits": len(res["hits"]),
                "hits": len(filtered_hits),
                "tarpit_hosts": tarpit_hosts,
                "added": added,
                "queued_run_id": queued_run_id,
                "chained_fingerprintx_run_id": fpx_run_id,
            }
        elif tool == "katana":
            if target.strip():
                seed_urls = [x.strip() for x in target.replace(",", "\n").splitlines() if x.strip()]
            else:
                seed_urls = [
                    n["canonical_key"] for n in store.list_nodes(project_id, NodeKind.SERVICE)
                    if n.get("in_scope") and n.get("liveness_tier") in ("biz_alive", "auth_gated")
                ][:15]
            seed_urls = [u for u in seed_urls if guard.classify_url(u) == ScopeStatus.IN_SCOPE]
            res = run_katana(seed_urls, depth=int(opts.get("depth") or 2), rate_limit=max_qps, timeout=int(opts.get("timeout") or 180), proxy_url=proxy_url)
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
            from ..plugins.cli_scanners import run_udp_discovery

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
            from ..plugins.cli_scanners import run_fingerprintx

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
            from ..plugins.cli_scanners import run_gau

            base = normalize_domain(target) if target.strip() else (_project_root_domains_for_intel(store, proj) or [""])[0]
            if not base:
                raise ValueError("gau requires a root domain")
            res = run_gau(base, providers=str(opts.get("providers") or "wayback,otx,urlscan"), timeout=int(opts.get("timeout") or 120), proxy_url=proxy_url)
            js_added = 0
            legacy_added = 0
            for h in res["hits"]:
                if guard.classify_url(h["url"]) != ScopeStatus.IN_SCOPE:
                    continue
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
                    ep_props: dict[str, Any] = {"method": "ANY", "path_template": ptmpl, "param_names": params}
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
            from ..plugins.cli_scanners import run_httpx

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
                proxy_url=proxy_url,
            )
            for h in res["hits"]:
                st = guard.classify_url(h["service_url"])
                if st != ScopeStatus.IN_SCOPE:
                    continue
                patch = {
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
        err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")
        store.update_scan_run(run_id, status=ScanStatus.FAILED, finished_at=datetime.now(timezone.utc).isoformat(), error_summary=err_msg[:500])
        return {"tool": tool, "error": err_msg[:300]}
