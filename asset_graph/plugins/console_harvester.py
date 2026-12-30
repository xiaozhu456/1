"""Read-only secondary inventory harvester for exposed DevOps/gateway/registry consoles (P1-3).

Safety invariants:
- Strictly read-only GET requests via `fetch_http_pinned` (honors ScopeGuard, QPS, redirects, byte caps).
- Extracts topology metadata ONLY (service names, hosts, IPs, ports, endpoint paths, job/repo names).
- Never persists passwords, tokens, secret values, or raw `/actuator/env` property values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import (
    ChangeSeverity,
    ChangeType,
    ClueType,
    EdgeRel,
    NodeKind,
    ScopeStatus,
    infer_env_tag,
    ip_subnet_24,
    normalize_clue_key,
    normalize_domain,
    normalize_endpoint_key,
    normalize_ip,
    normalize_service_url,
)
from ..probe import decode_body, fetch_http_pinned

_TRAEFIK_HOST_RE = re.compile(r"Host\(`([^`]{2,120})`\)")
_TRAEFIK_PATH_RE = re.compile(r"PathPrefix\(`([^`]{1,120})`\)")
_HOST_PORT_RE = re.compile(r"^(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9.\-]+)):(\d{1,5})$")
_MAX_ITEMS = 200


def _parse_json_dict_or_list(body: bytes, content_type: str) -> Any:
    text = decode_body(body, content_type).strip()
    if not text or text[0] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _add_unique(lst: list[Any], item: Any, seen: set[Any], limit: int = _MAX_ITEMS) -> None:
    if len(lst) >= limit:
        return
    key = json.dumps(item, sort_keys=True, ensure_ascii=False) if isinstance(item, dict) else item
    if key in seen:
        return
    seen.add(key)
    lst.append(item)


def _record_host_or_ip(
    raw: str,
    domains: list[str],
    ips: list[str],
    clues: list[dict[str, str]],
    seen_dom: set[str],
    seen_ip: set[str],
    seen_clue: set[Any],
    *,
    tag: str = "internal_topology",
) -> None:
    val = (raw or "").strip()
    if not val:
        return
    if "://" in val:
        val = (urlsplit(val).hostname or "").strip()
    m = _HOST_PORT_RE.match(val)
    if m:
        val = m.group(1) or m.group(2) or ""
    ip_norm = normalize_ip(val)
    if ip_norm:
        _add_unique(ips, ip_norm, seen_ip)
        return
    dom = normalize_domain(val)
    if dom and "." in dom:
        _add_unique(domains, dom, seen_dom)
    elif dom:
        _add_unique(clues, {"clue_type": tag, "value": redact_secrets(dom)[:120]}, seen_clue)


def harvest_console_inventory(
    service_url: str,
    tech_tags: list[str],
    *,
    guard: AssetScopeGuard,
    resolver: Callable[[str], list[str]] | None = None,
    max_bytes: int = 1_048_576,
) -> dict[str, Any]:
    """Probe read-only inventory endpoints matching `tech_tags` and return normalized topology metadata."""
    svc_key, _h, _p, _ = normalize_service_url(service_url)
    tags = {str(t).lower() for t in (tech_tags or []) if t}
    domains: list[str] = []
    ips: list[str] = []
    services: list[str] = []
    endpoints: list[dict[str, Any]] = []
    clues: list[dict[str, str]] = []
    harvested_sources: list[str] = []
    auth_blocked = 0
    not_found = 0

    seen_dom: set[str] = set()
    seen_ip: set[str] = set()
    seen_svc: set[str] = set()
    seen_ep: set[Any] = set()
    seen_clue: set[Any] = set()

    def _get(path: str) -> Any:
        nonlocal auth_blocked, not_found
        url = f"{svc_key}{path}"
        resp = fetch_http_pinned(url, guard=guard, max_bytes=max_bytes, resolver=resolver)
        if resp.error_kind != "ok":
            return None
        if resp.status in (401, 403):
            auth_blocked += 1
            return None
        if resp.status == 404:
            not_found += 1
            return None
        if resp.status != 200 or not resp.body:
            return None
        return _parse_json_dict_or_list(resp.body, resp.content_type)

    # 1. Nacos
    if "nacos" in tags:
        data = _get("/nacos/v1/ns/service/list?pageNo=1&pageSize=100")
        if isinstance(data, dict) and isinstance(data.get("doms"), list):
            harvested_sources.append("nacos_services")
            for name in data["doms"][:100]:
                if isinstance(name, str) and name.strip():
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"nacos:{name.strip()}"[:120]}, seen_clue)
        cat = _get("/nacos/v1/ns/catalog/services?hasIpCount=true&withInstances=true&pageNo=1&pageSize=50")
        if isinstance(cat, dict) and isinstance(cat.get("serviceList"), list):
            harvested_sources.append("nacos_catalog")
            for svc in cat["serviceList"][:50]:
                if not isinstance(svc, dict):
                    continue
                sname = str(svc.get("name") or "").strip()
                if sname:
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"nacos:{sname}"[:120]}, seen_clue)

    # 2. Eureka
    if "eureka" in tags:
        data = _get("/eureka/apps")
        apps = (((data or {}).get("applications") or {}).get("application")) if isinstance(data, dict) else None
        if isinstance(apps, list):
            harvested_sources.append("eureka_apps")
            for app in apps[:100]:
                if not isinstance(app, dict):
                    continue
                aname = str(app.get("name") or "").strip()
                if aname:
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"eureka:{aname}"[:120]}, seen_clue)
                insts = app.get("instance") if isinstance(app.get("instance"), list) else ([app["instance"]] if isinstance(app.get("instance"), dict) else [])
                for inst in insts[:10]:
                    if not isinstance(inst, dict):
                        continue
                    _record_host_or_ip(str(inst.get("ipAddr") or ""), domains, ips, clues, seen_dom, seen_ip, seen_clue)
                    hp = str(inst.get("homePageUrl") or "").strip()
                    if hp.startswith(("http://", "https://")):
                        sk, _, _, _ = normalize_service_url(hp)
                        if sk:
                            _add_unique(services, sk, seen_svc)

    # 3. Consul
    if "consul" in tags:
        svcs = _get("/v1/catalog/services")
        if isinstance(svcs, dict):
            harvested_sources.append("consul_services")
            for sname in list(svcs.keys())[:100]:
                _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"consul:{sname}"[:120]}, seen_clue)
        nodes = _get("/v1/catalog/nodes")
        if isinstance(nodes, list):
            harvested_sources.append("consul_nodes")
            for nd in nodes[:100]:
                if isinstance(nd, dict):
                    _record_host_or_ip(str(nd.get("Address") or ""), domains, ips, clues, seen_dom, seen_ip, seen_clue)

    # 4. Prometheus
    if "prometheus" in tags:
        data = _get("/api/v1/targets")
        active = (((data or {}).get("data") or {}).get("activeTargets")) if isinstance(data, dict) else None
        if isinstance(active, list):
            harvested_sources.append("prometheus_targets")
            for tgt in active[:150]:
                if not isinstance(tgt, dict):
                    continue
                labels = tgt.get("labels") or {}
                dlabels = tgt.get("discoveredLabels") or {}
                addr = str(dlabels.get("__address__") or labels.get("instance") or "").strip()
                job = str(labels.get("job") or dlabels.get("job") or "").strip()
                scrape_url = str(tgt.get("scrapeUrl") or "").strip()
                if addr:
                    _record_host_or_ip(addr, domains, ips, clues, seen_dom, seen_ip, seen_clue)
                if job:
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"prom_job:{job}"[:120]}, seen_clue)
                if scrape_url.startswith(("http://", "https://")):
                    sk, _, _, _ = normalize_service_url(scrape_url)
                    if sk:
                        _add_unique(services, sk, seen_svc)

    # 5. Grafana
    if "grafana" in tags:
        ds = _get("/api/datasources")
        if isinstance(ds, list):
            harvested_sources.append("grafana_datasources")
            for item in ds[:50]:
                if not isinstance(item, dict):
                    continue
                ds_url = str(item.get("url") or "").strip()
                ds_type = str(item.get("type") or "").strip()
                if ds_url:
                    _record_host_or_ip(ds_url, domains, ips, clues, seen_dom, seen_ip, seen_clue)
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": redact_secrets(f"grafana_ds:{ds_type}:{ds_url}")[:120]}, seen_clue)

    # 6. Spring Boot Actuator (endpoint mappings + env KEY names ONLY)
    if "spring-boot" in tags:
        maps = _get("/actuator/mappings")
        if isinstance(maps, dict):
            harvested_sources.append("actuator_mappings")
            raw_contexts = maps.get("contexts") or {}
            if isinstance(raw_contexts, dict):
                for ctx_val in raw_contexts.values():
                    if not isinstance(ctx_val, dict):
                        continue
                    disp = (((ctx_val.get("mappings") or {}).get("dispatcherServlets")) or {})
                    if not isinstance(disp, dict):
                        continue
                    for mlist in disp.values():
                        if not isinstance(mlist, list):
                            continue
                        for mentry in mlist[:200]:
                            if not isinstance(mentry, dict):
                                continue
                            pred = str(mentry.get("predicate") or "")
                            pm = re.search(r"\[(/[^\]\s,]{1,120})\]", pred)
                            if pm:
                                mm = re.search(r"\b(GET|POST|PUT|DELETE|PATCH)\b", pred)
                                _add_unique(endpoints, {"method": mm.group(1) if mm else "ANY", "path": pm.group(1)}, seen_ep)
        env = _get("/actuator/env")
        if isinstance(env, dict) and isinstance(env.get("propertySources"), list):
            harvested_sources.append("actuator_env_keys")
            for ps in env["propertySources"][:20]:
                if isinstance(ps, dict) and isinstance(ps.get("properties"), dict):
                    for k in list(ps["properties"].keys())[:50]:
                        if any(tok in k.lower() for tok in ("host", "url", "addr", "endpoint", "service", "db", "datasource", "redis", "nacos", "kafka")):
                            _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"env_key:{k}"[:120]}, seen_clue)

    # 7. APISIX Admin API
    if "apisix" in tags:
        data = _get("/apisix/admin/routes")
        items = data.get("list") if isinstance(data, dict) else (data if isinstance(data, list) else None)
        if isinstance(items, list):
            harvested_sources.append("apisix_routes")
            for item in items[:150]:
                val = item.get("value") if isinstance(item, dict) and isinstance(item.get("value"), dict) else item
                if not isinstance(val, dict):
                    continue
                for h in (val.get("hosts") or ([val["host"]] if val.get("host") else [])):
                    if isinstance(h, str):
                        _record_host_or_ip(h, domains, ips, clues, seen_dom, seen_ip, seen_clue)
                for uri in (val.get("uris") or ([val["uri"]] if val.get("uri") else [])):
                    if isinstance(uri, str) and uri.startswith("/"):
                        clean_p = uri.rstrip("*") or "/"
                        _add_unique(endpoints, {"method": "ANY", "path": clean_p}, seen_ep)
                nodes = ((val.get("upstream") or {}).get("nodes"))
                if isinstance(nodes, dict):
                    for addr in nodes.keys():
                        _record_host_or_ip(str(addr), domains, ips, clues, seen_dom, seen_ip, seen_clue)
                elif isinstance(nodes, list):
                    for nd in nodes:
                        if isinstance(nd, dict) and nd.get("host"):
                            _record_host_or_ip(str(nd["host"]), domains, ips, clues, seen_dom, seen_ip, seen_clue)

    # 8. Kong Admin API
    if "kong" in tags:
        k_svcs = _get("/services")
        if isinstance(k_svcs, dict) and isinstance(k_svcs.get("data"), list):
            harvested_sources.append("kong_services")
            for s in k_svcs["data"][:100]:
                if isinstance(s, dict) and s.get("host"):
                    _record_host_or_ip(str(s["host"]), domains, ips, clues, seen_dom, seen_ip, seen_clue)
        k_rts = _get("/routes")
        if isinstance(k_rts, dict) and isinstance(k_rts.get("data"), list):
            harvested_sources.append("kong_routes")
            for r in k_rts["data"][:100]:
                if not isinstance(r, dict):
                    continue
                for h in r.get("hosts") or []:
                    if isinstance(h, str):
                        _record_host_or_ip(h, domains, ips, clues, seen_dom, seen_ip, seen_clue)
                for p in r.get("paths") or []:
                    if isinstance(p, str) and p.startswith("/"):
                        _add_unique(endpoints, {"method": "ANY", "path": p}, seen_ep)

    # 9. Traefik Dashboard API
    if "traefik" in tags:
        rts = _get("/api/http/routers")
        if isinstance(rts, list):
            harvested_sources.append("traefik_routers")
            for r in rts[:150]:
                if not isinstance(r, dict):
                    continue
                rule = str(r.get("rule") or "")
                for hm in _TRAEFIK_HOST_RE.findall(rule):
                    _record_host_or_ip(hm, domains, ips, clues, seen_dom, seen_ip, seen_clue)
                for pm in _TRAEFIK_PATH_RE.findall(rule):
                    if pm.startswith("/"):
                        _add_unique(endpoints, {"method": "ANY", "path": pm}, seen_ep)
        svcs = _get("/api/http/services")
        if isinstance(svcs, list):
            harvested_sources.append("traefik_services")
            for s in svcs[:100]:
                lb = ((s.get("loadBalancer") or {}).get("servers")) if isinstance(s, dict) else None
                if isinstance(lb, list):
                    for srv in lb[:10]:
                        if isinstance(srv, dict) and srv.get("url"):
                            _record_host_or_ip(str(srv["url"]), domains, ips, clues, seen_dom, seen_ip, seen_clue)

    # 10. Jenkins
    if "jenkins" in tags:
        data = _get("/api/json?tree=jobs[name,url]")
        if isinstance(data, dict) and isinstance(data.get("jobs"), list):
            harvested_sources.append("jenkins_jobs")
            for j in data["jobs"][:100]:
                if isinstance(j, dict) and j.get("name"):
                    jurl = str(j.get("url") or "").strip()
                    val = f"jenkins:{j['name']}" + (f" ({redact_secrets(jurl)})" if jurl else "")
                    _add_unique(clues, {"clue_type": ClueType.CICD_JOB.value, "value": val[:160]}, seen_clue)
                    if jurl.startswith(("http://", "https://")):
                        _record_host_or_ip(jurl, domains, ips, clues, seen_dom, seen_ip, seen_clue)

    # 11. GitLab public projects
    if "gitlab" in tags:
        data = _get("/api/v4/projects?visibility=public&per_page=100")
        if isinstance(data, list):
            harvested_sources.append("gitlab_projects")
            for p in data[:100]:
                if isinstance(p, dict) and p.get("path_with_namespace"):
                    _add_unique(clues, {"clue_type": ClueType.REPO_URL.value, "value": redact_secrets(str(p.get("web_url") or p["path_with_namespace"]))[:160]}, seen_clue)

    # 12. Harbor public projects
    if "harbor" in tags:
        data = _get("/api/v2.0/projects?page_size=100")
        if isinstance(data, list):
            harvested_sources.append("harbor_projects")
            for p in data[:100]:
                if isinstance(p, dict) and p.get("name"):
                    _add_unique(clues, {"clue_type": ClueType.CICD_JOB.value, "value": f"harbor:{p['name']}"[:120]}, seen_clue)

    # 13. Druid
    if "druid" in tags:
        wu = _get("/druid/weburi.json")
        rows = (wu or {}).get("Content") if isinstance(wu, dict) else None
        if isinstance(rows, list):
            harvested_sources.append("druid_weburi")
            for row in rows[:150]:
                uri = str((row or {}).get("URI") or "").strip() if isinstance(row, dict) else ""
                if uri.startswith("/"):
                    _add_unique(endpoints, {"method": "ANY", "path": uri}, seen_ep)
        ds = _get("/druid/datasource.json")
        ds_rows = (ds or {}).get("Content") if isinstance(ds, dict) else None
        if isinstance(ds_rows, list):
            harvested_sources.append("druid_datasource")
            for row in ds_rows[:30]:
                if isinstance(row, dict) and row.get("URL"):
                    raw_jdbc = str(row["URL"])
                    # Strip query parameters/credentials from JDBC string
                    clean_jdbc = redact_secrets(raw_jdbc.split("?", 1)[0])
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"druid_db:{clean_jdbc}"[:140]}, seen_clue)

    # 14. Swagger / OpenAPI / Knife4j direct endpoint & group discovery
    if "api-doc-platform" in tags or "swagger" in tags or "openapi" in tags or "knife4j" in tags:
        res = _get("/swagger-resources")
        if isinstance(res, list):
            harvested_sources.append("swagger_resources")
            for item in res[:30]:
                if isinstance(item, dict) and item.get("url"):
                    doc_url = urljoin(f"{svc_key}/", str(item["url"]))
                    _add_unique(clues, {"clue_type": ClueType.OPENAPI_REF.value, "value": doc_url[:180]}, seen_clue)
        for doc_path in ("/v3/api-docs", "/v2/api-docs", "/openapi.json"):
            doc = _get(doc_path)
            if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
                harvested_sources.append(f"openapi:{doc_path.strip('/')}")
                for p, methods in list(doc["paths"].items())[:200]:
                    if not isinstance(p, str) or not p.startswith("/"):
                        continue
                    if isinstance(methods, dict):
                        for m in methods.keys():
                            if str(m).upper() in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                                _add_unique(endpoints, {"method": str(m).upper(), "path": p[:160]}, seen_ep)
                    else:
                        _add_unique(endpoints, {"method": "ANY", "path": p[:160]}, seen_ep)
                break

    # 15. YApi public group / exposure check
    if "yapi" in tags:
        yp = _get("/api/group/list")
        rows = (yp or {}).get("data") if isinstance(yp, dict) else None
        if isinstance(rows, list):
            harvested_sources.append("yapi_groups")
            for g in rows[:50]:
                if isinstance(g, dict) and g.get("group_name"):
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"yapi_group:{g['group_name']}"[:120]}, seen_clue)

    # 16. Kibana status metadata
    if "kibana" in tags:
        ks = _get("/api/status")
        if isinstance(ks, dict) and (ks.get("version") or ks.get("name")):
            harvested_sources.append("kibana_status")
            ver = (ks.get("version") or {}).get("number") if isinstance(ks.get("version"), dict) else str(ks.get("version") or "")
            if ver:
                _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"kibana_version:{ver}"[:80]}, seen_clue)

    # 17. RabbitMQ Management overview (cluster nodes & version only)
    if "rabbitmq" in tags:
        rmq = _get("/api/overview")
        if isinstance(rmq, dict) and (rmq.get("rabbitmq_version") or rmq.get("cluster_name")):
            harvested_sources.append("rabbitmq_overview")
            if rmq.get("cluster_name"):
                _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"rabbitmq_cluster:{rmq['cluster_name']}"[:100]}, seen_clue)
            if rmq.get("node"):
                _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"rabbitmq_node:{rmq['node']}"[:120]}, seen_clue)

    # 18. Splunk server metadata (version/serverName only, strictly read-only)
    if "splunk" in tags or "splunkd" in tags:
        sp = _get("/services/server/info?output_mode=json")
        if isinstance(sp, dict) and isinstance(sp.get("entry"), list):
            harvested_sources.append("splunk_info")
            for ent in sp["entry"][:5]:
                content = ent.get("content") if isinstance(ent, dict) and isinstance(ent.get("content"), dict) else {}
                sname = str(content.get("serverName") or "").strip()
                ver = str(content.get("version") or "").strip()
                if sname or ver:
                    _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"splunk:{sname or 'unknown'}:{ver}"[:120]}, seen_clue)

    # 19. OpenAPI / Swagger / ReDoc read-only schema endpoints
    if any(t in tags for t in ("openapi-ui", "openapi", "swagger", "redoc", "knife4j", "api-doc-platform")):
        for spec_path in ("/openapi.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/v2/api-docs"):
            spec = _get(spec_path)
            if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                harvested_sources.append(f"openapi:{spec_path}")
                _add_unique(clues, {"clue_type": ClueType.OPENAPI_REF.value, "value": f"{svc_key}{spec_path}"[:160]}, seen_clue)
                for pth, pitem in list(spec["paths"].items())[:200]:
                    if not isinstance(pth, str) or not pth.startswith("/"):
                        continue
                    methods = [k.upper() for k in (pitem.keys() if isinstance(pitem, dict) else ()) if k.lower() in ("get", "post", "put", "delete", "patch")]
                    for mm in (methods or ["ANY"])[:3]:
                        _add_unique(endpoints, {"method": mm, "path": pth[:160]}, seen_ep)
                break

    # 20. Airflow / ArgoCD / LiteLLM read-only health metadata
    if "airflow" in tags:
        af = _get("/api/v1/health")
        if isinstance(af, dict) and any(k in af for k in ("metadatabase", "scheduler")):
            harvested_sources.append("airflow_health")
            _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": "airflow_api_v1_health_exposed"}, seen_clue)
    if "argocd" in tags:
        ag = _get("/api/version")
        if isinstance(ag, dict) and ag.get("Version"):
            harvested_sources.append("argocd_version")
            _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"argocd_version:{ag['Version']}"[:80]}, seen_clue)
    if "litellm" in tags:
        ll = _get("/health/readiness")
        if isinstance(ll, dict) and ll.get("status"):
            harvested_sources.append("litellm_readiness")
            _add_unique(clues, {"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": f"litellm_status:{ll['status']}"[:80]}, seen_clue)

    return {
        "harvested_sources": harvested_sources,
        "domains": domains,
        "ips": ips,
        "services": services,
        "endpoints": endpoints,
        "clues": clues,
        "auth_blocked": auth_blocked,
        "not_found": not_found,
        "total_items": len(domains) + len(ips) + len(services) + len(endpoints) + len(clues),
    }


_ALLOWED_HARVEST_CLUE_TYPES = {
    ClueType.INTERNAL_TOPOLOGY.value,
    ClueType.CICD_JOB.value,
    ClueType.REPO_URL.value,
    ClueType.OPENAPI_REF.value,
}


def ingest_console_harvest_result(
    store: Any,
    project_id: str,
    run_id: str | None,
    console_node: dict[str, Any],
    harvest_res: dict[str, Any],
    guard: AssetScopeGuard,
) -> dict[str, int]:
    """v3.2 Persist harvested DevOps console inventory into graph nodes (CLUE/DOMAIN/IP/SERVICE/ENDPOINT) and edges."""
    svc_key = str(console_node["canonical_key"])
    svc_id = str(console_node["id"])
    sources = list(harvest_res.get("harvested_sources") or [])
    ev_ref = f"console:{','.join(sources[:3]) or 'harvest'}"

    store.upsert_node(
        project_id,
        NodeKind.SERVICE,
        svc_key,
        props_patch={
            "console_harvest_sources": sources,
            "console_harvest_count": int(harvest_res.get("total_items") or 0),
            "internal_service_hints": list(harvest_res.get("domains") or [])[:40] + list(harvest_res.get("ips") or [])[:20],
        },
    )

    counts = {"clues": 0, "domains": 0, "ips": 0, "services": 0, "endpoints": 0}

    for cl in (harvest_res.get("clues") or [])[:100]:
        if not isinstance(cl, dict):
            continue
        ct = str(cl.get("clue_type") or ClueType.INTERNAL_TOPOLOGY.value).strip()
        if ct not in _ALLOWED_HARVEST_CLUE_TYPES:
            ct = ClueType.INTERNAL_TOPOLOGY.value
        val = redact_secrets(str(cl.get("value") or "").strip())[:160]
        if not val:
            continue
        ckey = normalize_clue_key(ct, val)
        cid, created = store.upsert_node(
            project_id,
            NodeKind.CLUE,
            ckey,
            scope_status=ScopeStatus.IN_SCOPE,
            source="console_harvest",
            discovered_from_id=svc_id,
            props_patch={"clue_type": ct, "value": val, "console_sources": sources[:6]},
        )
        store.upsert_edge(project_id, svc_id, cid, EdgeRel.DISCOVERED_BY_CLUE, "console_harvest", ev_ref)
        if created:
            counts["clues"] += 1

    for raw_dom in (harvest_res.get("domains") or [])[:60]:
        dom = normalize_domain(str(raw_dom or ""))
        if not dom:
            continue
        st = guard.classify_host(dom)
        if st == ScopeStatus.DENIED:
            continue
        did, created = store.upsert_node(
            project_id,
            NodeKind.DOMAIN,
            dom,
            scope_status=st,
            source="console_harvest",
            discovered_from_id=svc_id,
            props_patch={"env_tag": infer_env_tag(dom)},
        )
        store.upsert_edge(project_id, svc_id, did, EdgeRel.DISCOVERED_BY_CLUE, "console_harvest", ev_ref)
        if created:
            counts["domains"] += 1

    for raw_ip in (harvest_res.get("ips") or [])[:40]:
        ip = normalize_ip(str(raw_ip or ""))
        if not ip:
            continue
        st = guard.classify_ip(ip)
        if st == ScopeStatus.DENIED:
            continue
        ip_id, created = store.upsert_node(
            project_id,
            NodeKind.IP,
            ip,
            scope_status=st,
            source="console_harvest",
            discovered_from_id=svc_id,
            props_patch={"subnet_24": ip_subnet_24(ip)},
        )
        store.upsert_edge(project_id, svc_id, ip_id, EdgeRel.DISCOVERED_BY_CLUE, "console_harvest", ev_ref)
        if created:
            counts["ips"] += 1

    for raw_svc in (harvest_res.get("services") or [])[:40]:
        sk, host, port, _ = normalize_service_url(str(raw_svc or ""))
        if not sk or sk == svc_key:
            continue
        st = guard.classify_url(sk)
        if st == ScopeStatus.DENIED:
            continue
        nsid, created = store.upsert_node(
            project_id,
            NodeKind.SERVICE,
            sk,
            scope_status=st,
            source="console_harvest",
            discovered_from_id=svc_id,
            is_shadow_candidate=True,
            props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host)},
        )
        store.upsert_edge(project_id, svc_id, nsid, EdgeRel.REFERENCES, "console_harvest", ev_ref)
        if created:
            counts["services"] += 1

    for ep in (harvest_res.get("endpoints") or [])[:100]:
        if not isinstance(ep, dict):
            continue
        path = str(ep.get("path") or "").strip()
        if not path.startswith("/"):
            continue
        method = str(ep.get("method") or "ANY").upper()
        ekey, ptmpl, params = normalize_endpoint_key(svc_key, path, method)
        eid, created = store.upsert_node(
            project_id,
            NodeKind.ENDPOINT,
            ekey,
            scope_status=ScopeStatus.IN_SCOPE,
            source="console_harvest",
            discovered_from_id=svc_id,
            props_patch={"method": method, "path_template": ptmpl, "param_names": params},
        )
        store.upsert_edge(project_id, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "console_harvest", ev_ref)
        if created:
            counts["endpoints"] += 1

    total_new = sum(counts.values())
    if run_id and total_new > 0:
        store.record_change(
            project_id,
            run_id,
            svc_id,
            f"console_inventory:{svc_id}:{','.join(sorted(sources))}:{total_new}",
            ChangeType.CONSOLE_INVENTORY_HARVESTED,
            ChangeSeverity.HIGH,
            f"研运管控台 {svc_key} 只读台账入图：新增 {counts['clues']} 线索 / {counts['domains']} 域名 / {counts['ips']} IP / {counts['services']} 服务 / {counts['endpoints']} 接口",
            {"sources": sources, **counts},
        )
    return counts
