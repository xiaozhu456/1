"""Correlation engine: env_pair, origin_candidate, cert_owner_match, service_boundary, SSO, C<->B, pivot_queries, and v2.0-lean priority scoring."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .db.sqlite_store import SQLiteAssetStore
from .plugins.free_intel import is_known_cdn_ip
from .models import (
    AssetCategory,
    AuthScheme,
    ChangeSeverity,
    ChangeType,
    ClueType,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScopeStatus,
    SideTag,
    StatusClass,
    infer_env_tag,
    infer_side_tag,
    is_b_side_host,
)

_HIGH_FANOUT_THRESHOLD = 50
_PUBLIC_CA_ORGS = {"let's encrypt", "digicert inc", "sectigo limited", "globalsign nv-sa", "amazon", "cloudflare, inc.", "google trust services"}
_NON_BUSINESS_CATS = {
    AssetCategory.API_GATEWAY.value,
    AssetCategory.OPS_CONSOLE.value,
    AssetCategory.MONITORING_APM.value,
    AssetCategory.REGISTRY_CONFIG.value,
    AssetCategory.MQ_CONSOLE.value,
    AssetCategory.CICD.value,
    AssetCategory.DEBUG_METRICS.value,
    AssetCategory.DB_UI.value,
    AssetCategory.UNKNOWN_EDGE.value,
}
_SHADOW_SOURCES = {"probe_tls", "extract_js", "pdns_generic", "client_import", "wayback_import", "ct_crtsh", "ct_certspotter", "urlscan", "shodan_internetdb", "otx_pdns"}
_STRONG_SHADOW_SOURCES = {"probe_tls", "pdns_generic", "client_import", "wayback_import", "otx_pdns"}
_NON_PROD_ENVS = {"dev", "test", "uat", "pre", "gray", "legacy", "internal"}
_NOISY_THIRD_PARTY_MARKERS = (
    "googleapis.com", "gstatic.com", "googletagmanager.com", "google-analytics.com",
    "doubleclick.net", "clarity.ms", "cdn.jsdelivr.net", "unpkg.com",
    "cdnjs.cloudflare.com", "w3.org", "schema.org", "hs-analytics.net", "hsforms.net",
    "hs-scripts.com", "typekit.net", "fontawesome.com", "cloudflareinsights.com",
)
_B_SIDE_EP_MARKERS = (
    "/admin", "/internal/", "/manage/", "/console/", "/roles", "/permissions",
    "/audit", "/batch", "/export", "/import", "/settings/system", "/users/delete",
)
_REAL_TCP_BANNER_PROTOS = {"ssh", "http", "redis", "memcached", "mysql", "vnc", "amqp", "mqtt", "ftp", "smtp", "rtsp", "jmx", "rdp", "postgres"}


def is_noisy_sdk_clue(value: str) -> bool:
    low = str(value or "").strip().lower()
    if not low:
        return True
    return any(low == m or low.endswith(f".{m}") or f"//{m}" in low for m in _NOISY_THIRD_PARTY_MARKERS)


def _build_pivot_queries(
    node: dict[str, Any],
    store: SQLiteAssetStore,
    certs_for_svc: list[dict[str, Any]],
) -> dict[str, list[str]]:
    """Auto-generate FOFA/Hunter/Quake/Shodan pivot queries from non-blacklisted unique fingerprints."""
    props = node["props"]
    fofa: list[str] = []
    hunter: list[str] = []
    quake: list[str] = []
    shodan: list[str] = []

    fav_mmh3 = str(props.get("favicon_mmh3") or "")
    fav_sha = str(props.get("favicon_sha256") or "")
    if fav_mmh3 and not store.is_blacklisted_fingerprint("favicon_mmh3", fav_mmh3) and not (
        fav_sha and store.is_blacklisted_fingerprint("favicon_sha256", fav_sha)
    ):
        fofa.append(f'icon_hash="{fav_mmh3}"')
        hunter.append(f'web.icon=="{fav_mmh3}"')
        quake.append(f'favicon:"{fav_mmh3}"')
        shodan.append(f"http.favicon.hash:{fav_mmh3}")

    for ch in props.get("custom_headers") or []:
        fofa.append(f'header="{ch}"')
        hunter.append(f'header.name=="{ch}"')
        quake.append(f'response:"{ch}"')

    for cert in certs_for_svc:
        org = str(cert["props"].get("subject_o") or "").strip()
        if org and org.lower() not in _PUBLIC_CA_ORGS:
            fofa.append(f'cert.subject="{org}"')

    title = str(props.get("title") or "").strip()
    if title and title.lower() not in ("404 not found", "403 forbidden", "welcome to nginx!", "index"):
        fofa.append(f'title="{title}"')

    return {"fofa": fofa, "hunter": hunter, "quake": quake, "shodan": shodan}


def build_correlations_and_scores(
    store: SQLiteAssetStore,
    project: str,
    *,
    run_id: str | None = None,
    seed_keys: set[str] | None = None,
) -> dict[str, int]:
    """Derive v2.0-lean edges, shadow flags, auth outliers, pivot_queries, and explainable priority scores."""
    nodes = store.list_nodes(project, include_inferred=True)
    edges = store.list_edges(project)
    by_id = {n["id"]: n for n in nodes}
    services = [n for n in nodes if n["kind"] == NodeKind.SERVICE.value]
    domains = [n for n in nodes if n["kind"] == NodeKind.DOMAIN.value]
    certs = [n for n in nodes if n["kind"] == NodeKind.CERT.value]
    clues = [n for n in nodes if n["kind"] == NodeKind.CLUE.value]
    clusters = {c["id"]: c for c in store.list_clusters(project)}

    ip_to_services: dict[str, list[str]] = defaultdict(list)
    cert_to_services: dict[str, list[str]] = defaultdict(list)
    svc_to_certs: dict[str, list[dict[str, Any]]] = defaultdict(list)
    service_endpoints: dict[str, list[dict[str, Any]]] = defaultdict(list)
    service_clues: dict[str, list[dict[str, Any]]] = defaultdict(list)
    domain_hist_ips: dict[str, list[str]] = defaultdict(list)
    domain_curr_ips: dict[str, list[str]] = defaultdict(list)
    domain_has_cname: set[str] = set()
    referenced_dst_ids: set[str] = set()

    for e in edges:
        src = by_id.get(e["src_id"])
        dst = by_id.get(e["dst_id"])
        if not src or not dst:
            continue
        rel = e["rel"]
        if rel == EdgeRel.SERVES.value and src["kind"] == NodeKind.IP.value and dst["kind"] == NodeKind.SERVICE.value:
            ip_to_services[src["id"]].append(dst["id"])
        elif rel == EdgeRel.PRESENTS_CERT.value and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.CERT.value:
            cert_to_services[dst["id"]].append(src["id"])
            svc_to_certs[src["id"]].append(dst)
        elif rel == EdgeRel.EXPOSES_ENDPOINT.value and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.ENDPOINT.value:
            if not dst.get("is_inferred"):
                service_endpoints[src["id"]].append(dst)
        elif rel == EdgeRel.DISCOVERED_BY_CLUE.value and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.CLUE.value:
            service_clues[src["id"]].append(dst)
        elif rel == EdgeRel.RESOLVES_TO_HIST.value and src["kind"] == NodeKind.DOMAIN.value and dst["kind"] == NodeKind.IP.value:
            domain_hist_ips[src["id"]].append(dst["id"])
        elif rel == EdgeRel.RESOLVES_TO.value and src["kind"] == NodeKind.DOMAIN.value and dst["kind"] == NodeKind.IP.value:
            domain_curr_ips[src["id"]].append(dst["id"])
        elif rel == EdgeRel.CNAME_TO.value and src["kind"] == NodeKind.DOMAIN.value:
            domain_has_cname.add(src["id"])
        elif rel in (EdgeRel.REFERENCES.value, EdgeRel.CERT_MENTIONS.value, EdgeRel.REDIRECTS_TO.value, EdgeRel.LOADS_JS.value):
            referenced_dst_ids.add(dst["id"])

    # Mark high-fanout shared infrastructure (>50 services).
    high_fanout_infra: set[str] = set()
    for infra_map in (ip_to_services, cert_to_services):
        for infra_id, sids in infra_map.items():
            if len(set(sids)) > _HIGH_FANOUT_THRESHOLD:
                high_fanout_infra.add(infra_id)
                store.upsert_node(
                    project,
                    NodeKind(by_id[infra_id]["kind"]),
                    by_id[infra_id]["canonical_key"],
                    props_patch={"high_fanout_shared_infra": True, "fanout_count": len(set(sids))},
                )

    def _distinct_host_count(sids: set[str]) -> int:
        return len({str((by_id.get(sid, {}).get("props") or {}).get("host") or by_id.get(sid, {}).get("canonical_key") or "") for sid in sids if sid in by_id})

    def _all_behind_cdn(sids: set[str]) -> bool:
        if not sids:
            return False
        return all(bool(((by_id.get(sid, {}).get("props") or {}).get("proxy_profile") or {}).get("is_behind_cdn_waf")) for sid in sids if sid in by_id)

    shared_non_cdn_services: set[str] = set()
    for infra_id, sids in ip_to_services.items():
        if _is_cdn_ip_node(by_id.get(infra_id)):
            continue
        uniq = set(sids)
        if 2 <= _distinct_host_count(uniq) <= _HIGH_FANOUT_THRESHOLD and not _all_behind_cdn(uniq):
            shared_non_cdn_services.update(uniq)
    for infra_id, sids in cert_to_services.items():
        c_node = by_id.get(infra_id, {})
        c_cn = str((c_node.get("props") or {}).get("subject_cn") or c_node.get("canonical_key") or "")
        if c_cn.startswith("*."):
            continue
        uniq = set(sids)
        if 2 <= _distinct_host_count(uniq) <= _HIGH_FANOUT_THRESHOLD and not _all_behind_cdn(uniq):
            shared_non_cdn_services.update(uniq)

    env_pairs_added = 0
    origin_candidates_added = 0
    cert_owner_matches_added = 0
    owner_matches_added = 0
    custom_groups_added = 0
    boundaries_added = 0
    sso_linked_added = 0
    cb_hints_added = 0
    shadow_found = 0

    # 1. origin_candidate: domain behind CDN/CNAME with historical non-CDN IP
    origin_svcs: set[str] = set()
    svc_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in services:
        svc_by_host[str(s["props"].get("host") or "")].append(s)

    for dom in domains:
        did = dom["id"]
        dhost = dom["canonical_key"]
        hist_ids = set(domain_hist_ips.get(did, ()))
        if not hist_ids:
            continue
        curr_ids = set(domain_curr_ips.get(did, ()))
        behind_cdn = (did in domain_has_cname) or bool(dom["props"].get("cdn_waf_vendor")) or any(
            bool((s["props"].get("proxy_profile") or {}).get("is_behind_cdn_waf")) for s in svc_by_host.get(dhost, ())
        )
        if not behind_cdn:
            continue
        for hip_id in sorted(hist_ids - curr_ids):
            hip = by_id[hip_id]
            if _is_cdn_ip_node(hip):
                continue
            store.upsert_edge(
                project, did, hip_id, EdgeRel.ORIGIN_CANDIDATE, "correlate", "pdns_hist_vs_cdn", confidence=80
            )
            origin_candidates_added += 1
            for s in svc_by_host.get(dhost, ()):
                origin_svcs.add(s["id"])
                pp = dict(s["props"].get("proxy_profile") or {})
                oc = list(dict.fromkeys(list(pp.get("origin_candidates") or []) + [hip["canonical_key"]]))
                pp["origin_candidates"] = oc
                store.upsert_node(project, NodeKind.SERVICE, s["canonical_key"], props_patch={"proxy_profile": pp})
            if run_id:
                store.record_change(
                    project, run_id, did, f"{run_id}:{did}:origin_candidate:{hip['canonical_key']}",
                    ChangeType.ORIGIN_CANDIDATE_FOUND, ChangeSeverity.HIGH,
                    f"Historical non-CDN origin candidate for {dhost}: {hip['canonical_key']}",
                    {"domain": dhost, "origin_ip": hip["canonical_key"]},
                )

    # 2. cert_owner_match: non-public-CA certificates sharing subject_o or email
    owner_buckets: dict[str, list[str]] = defaultdict(list)
    for c in certs:
        org = str(c["props"].get("subject_o") or "").strip().lower()
        email = str(c["props"].get("email") or "").strip().lower()
        if org and org not in _PUBLIC_CA_ORGS:
            owner_buckets[f"org:{org}"].append(c["id"])
        if email:
            owner_buckets[f"email:{email}"].append(c["id"])
    for key, cids in owner_buckets.items():
        uniq = sorted(set(cids))
        if 2 <= len(uniq) <= _HIGH_FANOUT_THRESHOLD:
            anchor = uniq[0]
            for other in uniq[1:]:
                store.upsert_edge(
                    project, anchor, other, EdgeRel.CERT_OWNER_MATCH, "correlate", f"cert_owner:{key}", confidence=85
                )
                cert_owner_matches_added += 1

    # 2b. owner_match (6th correlation dimension: shared owner_email / owner_team across services)
    svc_owner_buckets: dict[str, list[str]] = defaultdict(list)
    for s in services:
        for cl in service_clues.get(s["id"], ()):
            ct = str(cl["props"].get("clue_type") or "")
            val = str(cl["props"].get("value") or "").strip().lower()
            if not val:
                continue
            if ct == ClueType.OWNER_EMAIL.value:
                svc_owner_buckets[f"email:{val}"].append(s["id"])
            elif ct == ClueType.OWNER_TEAM.value and val not in _PUBLIC_CA_ORGS:
                svc_owner_buckets[f"team:{val}"].append(s["id"])
        for cert in svc_to_certs.get(s["id"], ()):
            cem = str(cert["props"].get("email") or "").strip().lower()
            if cem:
                svc_owner_buckets[f"email:{cem}"].append(s["id"])
    for okey, sids in svc_owner_buckets.items():
        uniq = sorted(set(sids))
        if 2 <= len(uniq) <= _HIGH_FANOUT_THRESHOLD:
            anchor = uniq[0]
            for other in uniq[1:]:
                store.upsert_edge(
                    project, other, anchor, EdgeRel.OWNER_MATCH, "correlate", f"owner:{okey}", confidence=80
                )
                owner_matches_added += 1

    # 3. env_pair: non-prod paired with prod via shared cluster, non-high-fanout cert, OR hostname env-stem
    import re as _re
    _ENV_STRIP_RE = _re.compile(
        r"(?:^|(?<=[.\-_]))(?:dev(?:elop(?:ment)?)?\d*|test(?:ing)?\d*|qa\d*|sit\d*|uat\d*|stag(?:e|ing)\d*|pre(?:prod)?\d*|rc\d*|gray\d*|grey\d*|canary\d*|beta\d*|alpha\d*|sandbox\d*|demo\d*|old\d*|bak\d*|legacy\d*|temp\d*|tmp\d*|archive\d*|internal\d*|intranet\d*|intra\d*)(?:$|(?=[.\-_]))",
        _re.IGNORECASE,
    )

    def _env_stem_key(svc_node: dict[str, Any]) -> str:
        from urllib.parse import urlsplit as _us
        host = (_us(svc_node["canonical_key"]).hostname or "").lower().rstrip(".")
        if not host or "." not in host:
            return ""
        parts = host.split(".")
        if len(parts) < 3:
            return ""
        root = ".".join(parts[-2:])
        sub = ".".join(parts[:-2])
        cleaned = _ENV_STRIP_RE.sub("", sub)
        cleaned = _re.sub(r"[.\-_]{2,}", ".", cleaned).strip(".-_")
        if not cleaned:
            return ""
        return f"{cleaned}.{root}"

    pair_groups: list[tuple[str, list[str], int]] = []
    for cid, cobj in clusters.items():
        if not cobj["is_generic_default"] and cobj["member_count"] >= 2:
            mids = [n["id"] for n in services if n["cluster_id"] == cid and _node_in_scope(n)]
            if len(mids) >= 2:
                pair_groups.append((f"cluster:{cid}", mids, 85))
    for cert_id, sids in cert_to_services.items():
        c_node = by_id.get(cert_id) or {}
        c_cn = str((c_node.get("props") or {}).get("subject_cn") or c_node.get("canonical_key") or "").strip()
        # Skip wildcard certificates for env_pair to avoid pairing unrelated subdomains (e.g. beta-api <-> my).
        if c_cn.startswith("*."):
            continue
        in_sids = [sid for sid in set(sids) if _node_in_scope(by_id.get(sid, {}))]
        if cert_id not in high_fanout_infra and len(in_sids) >= 2:
            pair_groups.append((f"cert:{c_node['canonical_key'][:12]}", in_sids, 85))

    stem_buckets: dict[str, list[str]] = defaultdict(list)
    for n in services:
        if not _node_in_scope(n):
            continue
        sk = _env_stem_key(n)
        if sk:
            stem_buckets[sk].append(n["id"])
    for sk, sids in stem_buckets.items():
        if 2 <= len(sids) <= 20:
            pair_groups.append((f"name_stem:{sk}", sids, 70))

    env_paired_services: set[str] = set()
    seen_env_pairs: set[tuple[str, str]] = set()
    for reason_ref, group_ids, conf in pair_groups:
        prods = [sid for sid in group_ids if _service_env(by_id[sid]) == "prod"]
        non_prods = [sid for sid in group_ids if _service_env(by_id[sid]) in ("dev", "test", "uat", "pre", "gray", "legacy", "internal", "demo")]
        for np_id in non_prods:
            for p_id in prods:
                if (np_id, p_id) in seen_env_pairs:
                    continue
                seen_env_pairs.add((np_id, p_id))
                store.upsert_edge(project, np_id, p_id, EdgeRel.ENV_PAIR, "correlate", reason_ref, confidence=conf)
                env_paired_services.add(np_id)
                env_paired_services.add(p_id)
                env_pairs_added += 1

    # 4. custom_sig_group: shared unique custom header or deviated error_shape_sig
    sig_buckets: dict[str, list[str]] = defaultdict(list)
    for n in services:
        props = n["props"]
        for ch in props.get("custom_headers") or []:
            sig_buckets[f"hdr:{ch}"].append(n["id"])
        if props.get("error_shape_deviation") and props.get("error_shape_sig"):
            sig_buckets[f"err:{props['error_shape_sig']}"].append(n["id"])
    for skey, sids in sig_buckets.items():
        uniq = sorted(set(sids))
        if 2 <= len(uniq) <= _HIGH_FANOUT_THRESHOLD:
            anchor = uniq[0]
            for other in uniq[1:]:
                store.upsert_edge(project, other, anchor, EdgeRel.CUSTOM_SIG_GROUP, "correlate", f"sig:{skey}", confidence=75)
                custom_groups_added += 1

    # 5. service_boundary: split by URL prefix + error shape / X-Service-Name
    for s in services:
        eps = service_endpoints.get(s["id"], [])
        prefix_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ep in eps:
            pt = str(ep["props"].get("path_template") or "")
            if "%5c" in pt.lower() or "\\" in pt:
                continue
            segs = [seg for seg in pt.split("/") if seg]
            if segs:
                pfx = "/" + "/".join(segs[:2]) if len(segs) >= 2 and segs[0].lower() in ("api", "v1", "v2", "v3") else "/" + segs[0]
                if "%5c" in pfx.lower() or "\\" in pfx:
                    continue
                prefix_groups[pfx].append(ep)
        prefixes = sorted(prefix_groups.keys())
        pp = dict(s["props"].get("proxy_profile") or {})
        if prefixes or pp.get("route_prefixes"):
            pp["route_prefixes"] = prefixes[:20]
            store.upsert_node(project, NodeKind.SERVICE, s["canonical_key"], props_patch={"proxy_profile": pp})
        if len(prefixes) >= 2:
            # Represent distinct service boundaries via route clue nodes & service_boundary edges.
            for pfx in prefixes[:12]:
                ckey = f"api_prefix:{pfx}"
                cid_node, _ = store.upsert_node(
                    project, NodeKind.CLUE, ckey, scope_status=ScopeStatus.IN_SCOPE,
                    source="correlate", props_patch={"clue_type": ClueType.API_PREFIX.value, "value": pfx},
                )
                store.upsert_edge(
                    project, s["id"], cid_node, EdgeRel.SERVICE_BOUNDARY, "correlate",
                    f"prefix:{pfx}", confidence=75,
                    meta={"error_shape_sig": s["props"].get("error_shape_sig", ""), "endpoint_count": len(prefix_groups[pfx])},
                )
                boundaries_added += 1

    # 5b. Propagate wildcard_dns flag from clue nodes to child services so suppression rules match accurately
    wc_parents = {
        str(cl["props"].get("value") or "").strip().lower().lstrip("*.")
        for cl in clues
        if cl["props"].get("clue_type") == ClueType.WILDCARD_DNS.value
    }
    wc_parents.discard("")
    if wc_parents:
        for s in services:
            shost = str(s["props"].get("host") or "").strip().lower()
            if shost and any(shost == wp or shost.endswith("." + wp) for wp in wc_parents):
                if not s["props"].get("wildcard_dns"):
                    store.upsert_node(project, NodeKind.SERVICE, s["canonical_key"], props_patch={"wildcard_dns": True})
                    s["props"]["wildcard_dns"] = True

    # 6. C<->B correlation (5 channels) + SSO linked + auth consistency outliers
    cb_services: set[str] = set()
    b_side_services: list[dict[str, Any]] = []
    c_side_services: list[dict[str, Any]] = []
    for s in services:
        host = str(s["props"].get("host") or "")
        title_low = str(s["props"].get("title") or "").lower()
        s_clues = service_clues.get(s["id"], [])
        path_hints = [str(cl["props"].get("value") or "") for cl in s_clues if cl["props"].get("clue_type") == ClueType.B_SIDE_KEYWORD.value]
        b_tags = list(s["props"].get("b_side_feature_tags") or [])
        strong_b_signal = (
            is_b_side_host(host)
            or len(set(path_hints)) >= 2
            or any(kw in title_low for kw in ("管理后台", "管理系统", "管理平台", "运营后台", "admin console", "backoffice"))
        )
        side = infer_side_tag(host, s.get("asset_category", AssetCategory.UNKNOWN.value), path_hints if strong_b_signal else None)
        if strong_b_signal and side not in (SideTag.OPS_INFRA, SideTag.SHARED_API):
            side = SideTag.B_SIDE
        cb_eligible = s["liveness_tier"] in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value)
        if side == SideTag.C_SIDE and not cb_eligible and s.get("asset_category") != AssetCategory.BUSINESS_WEB.value:
            side = SideTag.UNKNOWN
        if side.value != s.get("side_tag"):
            store.upsert_node(project, NodeKind.SERVICE, s["canonical_key"], side_tag=side)
            s["side_tag"] = side.value
        if cb_eligible:
            if side == SideTag.B_SIDE or is_b_side_host(host):
                b_side_services.append(s)
            elif side in (SideTag.C_SIDE, SideTag.SHARED_API):
                c_side_services.append(s)

    # Precompute non-wildcard, non-high-fanout certificates so *.example.com certs don't trigger SSO/C->B fan-out.
    non_wildcard_cert_ids: set[str] = set()
    for cid_key, c_sids in cert_to_services.items():
        c_node = by_id.get(cid_key) or {}
        c_cn = str((c_node.get("props") or {}).get("subject_cn") or c_node.get("canonical_key") or "").strip()
        if c_cn.startswith("*."):
            continue
        uniq_svcs = {sid for sid in c_sids if sid in by_id}
        if cid_key in high_fanout_infra or len(uniq_svcs) > 6:
            continue
        non_wildcard_cert_ids.add(cid_key)

    _DOC_HOST_PREFIXES = ("docs.", "doc.", "help.", "wiki.", "support-docs.", "kb.", "changelog.")

    def _is_doc_host(node: dict[str, Any]) -> bool:
        h = str((node.get("props") or {}).get("host") or "").lower()
        return any(h.startswith(px) for px in _DOC_HOST_PREFIXES)

    for cn in c_side_services:
        c_clues = service_clues.get(cn["id"], [])
        c_iss = set(cn["props"].get("jwt_issuers") or [])
        c_certs = {c["id"] for c in svc_to_certs.get(cn["id"], ()) if c["id"] in non_wildcard_cert_ids}
        c_err = str(cn["props"].get("error_shape_sig") or "") if cn["props"].get("error_shape_deviation") else ""
        c_is_doc = _is_doc_host(cn)
        if any(cl["props"].get("clue_type") in (ClueType.B_SIDE_KEYWORD.value, ClueType.AUTH_FIELD_HINT.value) for cl in c_clues):
            cb_services.add(cn["id"])
        c_pfxs = {
            p for p in (list((cn["props"].get("proxy_profile") or {}).get("route_prefixes") or []) + [
                str(cl["props"].get("value") or "") for cl in c_clues if cl["props"].get("clue_type") == ClueType.API_PREFIX.value
            ])
            if p and p not in ("/", "/api") and len(p) >= 4
        }
        c_b_kw_vals = {
            str(cl["props"].get("value") or "").lower()
            for cl in c_clues
            if cl["props"].get("clue_type") == ClueType.B_SIDE_KEYWORD.value
        }
        for bn in b_side_services:
            if bn["id"] == cn["id"]:
                continue
            b_host = str(bn["props"].get("host") or "").lower()
            if str(cn["props"].get("host") or "").lower() == b_host and cn["props"].get("port") == bn["props"].get("port"):
                continue
            linked_reason = ""
            b_clues = service_clues.get(bn["id"], [])
            b_pfxs = {
                p for p in (list((bn["props"].get("proxy_profile") or {}).get("route_prefixes") or []) + [
                    str(cl["props"].get("value") or "") for cl in b_clues if cl["props"].get("clue_type") == ClueType.API_PREFIX.value
                ])
                if p and p not in ("/", "/api") and len(p) >= 4
            }
            if c_pfxs and b_pfxs and (c_pfxs & b_pfxs):
                store.upsert_edge(project, cn["id"], bn["id"], EdgeRel.C_B_HINT, "correlate", "shared_api_prefix", confidence=80)
                cb_services.add(cn["id"])
                cb_services.add(bn["id"])
                cb_hints_added += 1
            elif (not c_is_doc) and _same_domain_family(str(cn["props"].get("host") or ""), b_host) and any(b_host and b_host in kw for kw in c_b_kw_vals):
                store.upsert_edge(project, cn["id"], bn["id"], EdgeRel.C_B_HINT, "correlate", "domain_family_ref", confidence=72)
                cb_services.add(cn["id"])
                cb_services.add(bn["id"])
                cb_hints_added += 1
            b_iss = set(bn["props"].get("jwt_issuers") or [])
            b_certs = {c["id"] for c in svc_to_certs.get(bn["id"], ()) if c["id"] in non_wildcard_cert_ids}
            b_err = str(bn["props"].get("error_shape_sig") or "") if bn["props"].get("error_shape_deviation") else ""
            if c_iss and b_iss and (c_iss & b_iss):
                linked_reason = "shared_jwt_iss"
            elif c_certs and b_certs and (c_certs & b_certs):
                linked_reason = "shared_cert"
            elif c_err and b_err and c_err == b_err:
                linked_reason = "shared_error_shape"
            if linked_reason:
                store.upsert_edge(project, cn["id"], bn["id"], EdgeRel.SSO_LINKED, "correlate", linked_reason, confidence=90)
                cb_services.add(cn["id"])
                cb_services.add(bn["id"])
                sso_linked_added += 1

    # Auth consistency outlier detection within SSO clusters or shared cert groups.
    outlier_svcs: set[str] = set()
    for _reason_ref, group_ids, _conf in pair_groups:
        schemes = {sid: str(by_id[sid].get("auth_scheme") or AuthScheme.UNKNOWN.value) for sid in group_ids}
        if AuthScheme.SSO_REDIRECT.value in schemes.values():
            for sid, sch in schemes.items():
                if sch in (AuthScheme.NO_OBVIOUS_AUTH.value, AuthScheme.SESSION_COOKIE.value):
                    outlier_svcs.add(sid)
                    store.upsert_node(
                        project, NodeKind.SERVICE, by_id[sid]["canonical_key"],
                        props_patch={"auth_inconsistency_outlier": True},
                    )

    # 6b. Cross-batch Tarpit / WAF fake-open port detection:
    # Either >=20 no-banner tcp_only ports OR >=25 total non-80/443 naabu/portscan ports per host/IP.
    _REAL_PROTO_NAMES = {"ssh", "http", "redis", "memcached", "mysql", "vnc", "amqp", "mqtt", "ftp", "smtp", "rtsp", "jmx", "rdp", "postgres"}
    _tarpit_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    _portscan_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in services:
        sp = s.get("props") or {}
        tkey = str(sp.get("host") or sp.get("ip") or "").strip().lower()
        if not tkey:
            continue
        pt = int(sp.get("port") or 0)
        if pt and pt not in (80, 443) and (sp.get("from_portscan") or "naabu" in (s.get("source_set") or [])):
            if not str(sp.get("tcp_banner") or "").strip() and s.get("liveness_tier") not in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value):
                _portscan_buckets[tkey].append(s)
        if s.get("liveness_tier") != LivenessTier.TCP_ONLY.value:
            continue
        if str(sp.get("tcp_banner") or "").strip():
            continue
        if str(sp.get("tcp_proto") or "").strip().lower() in _REAL_PROTO_NAMES:
            continue
        _tarpit_buckets[tkey].append(s)
    tarpit_svc_ids: set[str] = set()
    tarpit_hosts_detected: set[str] = set()
    all_tarpit_cands: dict[str, list[dict[str, Any]]] = {}
    for tkey, tlist in _tarpit_buckets.items():
        if len(tlist) >= 20:
            all_tarpit_cands[tkey] = list(tlist)
    for tkey, plist in _portscan_buckets.items():
        uniq_ports = {int((x.get("props") or {}).get("port") or 0) for x in plist}
        if len(uniq_ports) >= 25:
            prev = all_tarpit_cands.get(tkey, [])
            seen_sids = {x["id"] for x in prev}
            all_tarpit_cands[tkey] = prev + [x for x in plist if x["id"] not in seen_sids]
    for tkey, tlist in all_tarpit_cands.items():
        tarpit_hosts_detected.add(tkey)
        for s in tlist:
            tarpit_svc_ids.add(s["id"])
            if not (s.get("props") or {}).get("tarpit_suspected"):
                s["props"]["tarpit_suspected"] = True
                store.upsert_node(
                    project, NodeKind.SERVICE, s["canonical_key"],
                    props_patch={"tarpit_suspected": True},
                )
        for s in tlist:
            sip = str((s.get("props") or {}).get("ip") or "").strip()
            if sip and sip != tkey:
                store.upsert_node(project, NodeKind.IP, sip, props_patch={"tarpit_suspected": True})
                break

    # 6c. Elevate blocked_scope (private-IP DNS leak) services into deduplicated INTERNAL_TOPOLOGY clues
    dns_leak_hosts: set[str] = set()
    domain_by_key = {d["canonical_key"]: d for d in domains}
    for s in services:
        sp = s.get("props") or {}
        if str(sp.get("error_reason") or "").strip().lower() != "blocked_scope":
            continue
        lhost = str(sp.get("host") or "").strip().lower()
        if not lhost or _is_ip_literal(lhost) or lhost in dns_leak_hosts:
            continue
        dns_leak_hosts.add(lhost)
        lip = str(sp.get("ip") or "").strip()
        leak_val = f"dns_leak:{lhost}->{lip}" if lip else f"dns_leak:{lhost}"
        ckey = f"{ClueType.INTERNAL_TOPOLOGY.value}:{leak_val}"
        dom_node = domain_by_key.get(lhost)
        clue_id, _ = store.upsert_node(
            project,
            NodeKind.CLUE,
            ckey,
            scope_status=ScopeStatus.IN_SCOPE,
            source="correlate",
            discovered_from_id=dom_node["id"] if dom_node else s["id"],
            props_patch={
                "clue_type": ClueType.INTERNAL_TOPOLOGY.value,
                "value": leak_val,
                "host": lhost,
                "internal_ip": lip,
                "env_tag": infer_env_tag(lhost),
            },
        )
        store.upsert_edge(
            project,
            dom_node["id"] if dom_node else s["id"],
            clue_id,
            EdgeRel.DISCOVERED_BY_CLUE,
            "correlate",
            f"dns_leak:{lhost}",
        )

    # 6d. Tag noisy third_party_sdk clues so they never drown high-signal clues or AI context_packs
    noisy_clues_tagged = 0
    for cl in clues:
        cp = cl.get("props") or {}
        if str(cp.get("clue_type") or "") == ClueType.THIRD_PARTY_SDK.value and is_noisy_sdk_clue(str(cp.get("value") or "")):
            if not cp.get("clue_noise"):
                cp["clue_noise"] = True
                store.upsert_node(project, NodeKind.CLUE, cl["canonical_key"], props_patch={"clue_noise": True})
            noisy_clues_tagged += 1

    # 6e. SaaS/API side_tag inference from OpenAPI/JS endpoints and b_side_feature_tags
    for s in services:
        if not _node_in_scope(s):
            continue
        sp = s.get("props") or {}
        eps_s = service_endpoints.get(s["id"], [])
        has_b_ep = any(
            any(mk in str((ep.get("props") or {}).get("path_template") or ep.get("canonical_key") or "").lower() for mk in _B_SIDE_EP_MARKERS)
            for ep in eps_s
        )
        has_b_feat = bool(sp.get("b_side_feature_tags"))
        cur_side = str(s.get("side_tag") or SideTag.UNKNOWN.value)
        if cur_side in (SideTag.UNKNOWN.value, "") and (has_b_ep or has_b_feat):
            new_side = SideTag.B_SIDE if str(s.get("asset_category") or "") in _NON_BUSINESS_CATS else SideTag.SHARED_API
            s["side_tag"] = new_side.value
            store.upsert_node(
                project, NodeKind.SERVICE, s["canonical_key"],
                side_tag=new_side,
                props_patch={"side_tag_reason": "endpoint_or_feature_inferred"},
            )

    # 7. Shadow asset detection & orphan live service & pivot_queries & unified priority scoring (Section 4)
    seed_set = seed_keys or set()
    pivot_bulk: list[tuple[str, dict[str, Any]]] = []
    priority_bulk: list[tuple[str, int, list[str]]] = []
    for n in services:
        nid = n["id"]
        props = n["props"]
        srcs = set(n.get("source_set") or [])
        live = n["liveness_tier"] not in (LivenessTier.UNREACHABLE.value, LivenessTier.UNKNOWN.value)
        shadow_hits = sorted(srcs & _SHADOW_SOURCES)
        strong_shadow_hits = sorted(srcs & _STRONG_SHADOW_SOURCES)
        svc_env = _service_env(n)
        svc_port_num = int(props.get("port") or 0)
        svc_cat = str(n.get("asset_category") or AssetCategory.UNKNOWN.value)
        is_nav_linked = (nid in referenced_dst_ids) and ("extract_js" in srcs)
        is_unusual_surface = (
            svc_env in _NON_PROD_ENVS
            or svc_cat in _NON_BUSINESS_CATS
            or (svc_port_num > 0 and svc_port_num not in (80, 443))
        )
        is_shadow = False
        shadow_qualifies = (
            (bool(strong_shadow_hits) and not is_nav_linked)
            or (bool(shadow_hits) and is_unusual_surface)
            or (len(shadow_hits) >= 2 and not is_nav_linked)
        )
        if live and shadow_qualifies and (n["canonical_key"] not in seed_set) and ("file_import" not in srcs and "lab" not in srcs):
            is_shadow = True
            eff_shadow_sources = strong_shadow_hits or shadow_hits
            store.upsert_node(
                project, NodeKind.SERVICE, n["canonical_key"],
                is_shadow_candidate=True,
                props_patch={"shadow_sources": eff_shadow_sources},
            )
            shadow_found += 1
            if run_id:
                store.record_change(
                    project, run_id, nid, f"{run_id}:{nid}:shadow_asset_found",
                    ChangeType.SHADOW_ASSET_FOUND, ChangeSeverity.HIGH,
                    f"Shadow asset discovered via {', '.join(eff_shadow_sources)}: {n['canonical_key']}",
                    {"shadow_sources": eff_shadow_sources},
                )
        elif n.get("is_shadow_candidate"):
            store.upsert_node(
                project, NodeKind.SERVICE, n["canonical_key"],
                is_shadow_candidate=False,
                props_patch={"shadow_sources": []},
            )

        # Orphan live service legacy bonus (+20)
        legacy_score = int(n.get("legacy_score") or 0)
        legacy_hints = list(props.get("legacy_hints") or [])
        if live and nid not in referenced_dst_ids and n["canonical_key"] not in seed_set and "orphan_live_service" not in legacy_hints:
            legacy_score += 20
            legacy_hints.append("orphan_live_service")
            store.upsert_node(
                project, NodeKind.SERVICE, n["canonical_key"],
                legacy_score=legacy_score,
                props_patch={"legacy_hints": legacy_hints},
            )

        # Pivot queries auto-generation (FOFA / Hunter / Quake / Shodan)
        pivots = _build_pivot_queries(n, store, svc_to_certs.get(nid, ()))
        pivot_bulk.append((nid, {"pivot_queries": pivots}))

        # Section 4 unified priority scoring formula
        score = 0
        reasons: list[str] = []
        cat = str(n.get("asset_category") or AssetCategory.UNKNOWN.value)
        err_reason = str(props.get("error_reason") or "").strip().lower()
        tcp_proto = str(props.get("tcp_proto") or "").strip().lower()
        svc_port = int(props.get("port") or 0)
        is_transport_err_only = (
            n["liveness_tier"] == LivenessTier.TCP_ONLY.value
            and tcp_proto in ("", "non_http", "tls_only")
            and not props.get("tcp_banner")
            and (
                err_reason in ("network_reset", "request_timeout", "tls_error", "connect_failed", "fake_ip_timeout", "fake_ip_reset")
                or (not err_reason and svc_port in (80, 443))
            )
        )
        if not _node_in_scope(n) or err_reason == "blocked_scope":
            priority_bulk.append((nid, -30, ["out_of_scope_clue"]))
            continue

        if cat in _NON_BUSINESS_CATS and not (is_transport_err_only and cat == AssetCategory.UNKNOWN_EDGE.value):
            score += 35
            reasons.append(f"console_or_edge({cat})")

        if nid in env_paired_services and _service_env(n) in ("dev", "test", "uat", "pre", "gray", "legacy"):
            score += 30
            reasons.append("non_prod_paired_with_prod")

        if nid in origin_svcs:
            score += 25
            reasons.append("origin_candidate")

        if is_transport_err_only:
            reasons.append(f"transport_error({err_reason})")
        elif (
            n["liveness_tier"] == LivenessTier.TCP_ONLY.value
            or n["status_class"] == StatusClass.BARE_SERVER_404.value
            or props.get("http_substate") == "upstream_down_502_504"
        ):
            score += 25
            reasons.append("bare_middleware_or_upstream_down")

        s_clues = service_clues.get(nid, [])
        ctype_set = {str(cl["props"].get("clue_type")) for cl in s_clues}
        if ClueType.OPENAPI_REF.value in ctype_set or props.get("open_api_detected"):
            score += 25
            reasons.append("openapi_exposed")

        cust_ev = list(props.get("customization_evidence") or [])
        if cust_ev:
            strong_cust = any(
                str(ev).startswith(("custom_error_json_keys:", "stack_package:", "custom_server_banner:"))
                for ev in cust_ev
            )
            if strong_cust:
                score += 20
                reasons.append("custom_behavior_hint")
            else:
                score += 5
                reasons.append("custom_header_hint")

        if is_shadow:
            score += 20
            reasons.append(f"shadow_asset({','.join(shadow_hits or props.get('shadow_sources') or ['derived'])})")

        if props.get("cors_risk_hint") in ("wildcard_origin_with_credentials", "arbitrary_origin_reflected_with_credentials"):
            score += 15
            reasons.append(f"cors_risk({props['cors_risk_hint']})")

        if props.get("js_secret_hints"):
            score += 20
            reasons.append(f"js_secret_hints({len(props['js_secret_hints'])})")

        if props.get("verified_origins"):
            score += 20
            reasons.append(f"verified_origin({len(props['verified_origins'])})")

        ai_obj = props.get("ai_analysis")
        if isinstance(ai_obj, dict) and float(ai_obj.get("confidence") or 0) >= 0.75:
            ai_boost = max(-5, min(20, int(ai_obj.get("suggested_boost") or 0)))
            if ai_boost:
                score += ai_boost
                reasons.append(f"ai_triage_boost({ai_boost:+d})")

        if props.get("tarpit_suspected"):
            score -= 40
            reasons.append("tarpit_suspected")

        vfb_list = [x for x in (props.get("verification_feedback") or []) if isinstance(x, dict)]
        if vfb_list:
            latest_verdict = str(vfb_list[-1].get("verdict") or "")
            if latest_verdict == "confirmed_vuln":
                v_cls = str(vfb_list[-1].get("vuln_class") or "").strip()
                score += 20
                reasons.append(f"verification_confirmed_vuln({v_cls})" if v_cls else "verification_confirmed_vuln")
            elif latest_verdict == "false_positive":
                score -= 25
                reasons.append("verification_false_positive")

        ep_count = len(service_endpoints.get(nid, []))
        if ep_count >= 5:
            score += 20
            reasons.append(f"js_api_surface(n={ep_count})")

        if props.get("b_side_feature_tags"):
            score += 20
            reasons.append("b_side_high_value_features")

        if legacy_score >= 40:
            score += 15
            reasons.append("legacy_system")

        if ClueType.API_VERSION_SET.value in ctype_set or props.get("version_coexistence"):
            ver_vals = [str(cl["props"].get("value")) for cl in s_clues if cl["props"].get("clue_type") == ClueType.API_VERSION_SET.value]
            label = ver_vals[0] if ver_vals else "coexist"
            score += 15
            reasons.append(f"multi_version_api({label})")

        if ClueType.SOURCEMAP_REF.value in ctype_set:
            score += 15
            reasons.append("sourcemap_declared")

        # v3.2 Frontend white-box clue weighting (auth whitelist, env config, error dict, role/C-B, microapp, callback)
        fi_obj = props.get("frontend_intel") if isinstance(props.get("frontend_intel"), dict) else {}
        fi_auth = fi_obj.get("auth_profile") if isinstance(fi_obj.get("auth_profile"), dict) else {}
        fi_wl = list(fi_auth.get("whitelist_paths") or [])
        if fi_wl:
            score += 12
            reasons.append(f"frontend_auth_whitelist(n={len(fi_wl)})")
        fi_envs = fi_obj.get("env_config_map") if isinstance(fi_obj.get("env_config_map"), dict) else {}
        if fi_envs:
            score += 10
            reasons.append(f"frontend_env_config(n={len(fi_envs)})")
        fi_errs = [e for e in (fi_obj.get("error_code_dict") or []) if isinstance(e, dict)]
        has_admin_err = any(
            any(kw in f"{e.get('code', '')} {e.get('msg', '')}".lower() for kw in _ADMIN_ERR_KEYWORDS)
            for e in fi_errs
        )
        if len(fi_errs) >= 3 or has_admin_err:
            score += 8
            reasons.append(f"frontend_error_dict(n={len(fi_errs)})")
        if ClueType.AUTH_FIELD_HINT.value in ctype_set and (
            ClueType.B_SIDE_KEYWORD.value in ctype_set or str(n.get("side_tag") or "") == SideTag.C_SIDE.value
        ):
            score += 10
            reasons.append("frontend_role_cb_hint")
        if props.get("is_microapp_entry") or ClueType.MICROAPP_ENTRY.value in ctype_set:
            score += 8
            reasons.append("microapp_surface")
        fi_cb_params = list(fi_obj.get("callback_params") or [])
        if fi_cb_params:
            score += 6
            reasons.append(f"frontend_callback_surface(n={len(fi_cb_params)})")

        if nid in cb_services or ClueType.B_SIDE_KEYWORD.value in ctype_set:
            score += 15
            reasons.append("c_to_b_linked")

        if nid in outlier_svcs:
            score += 15
            reasons.append("auth_inconsistency_outlier")

        cid = n["cluster_id"]
        cobj = clusters.get(cid) if cid else None
        if n["is_representative"] and cobj and not cobj["is_generic_default"] and cobj["member_count"] >= 2:
            score += 15
            reasons.append(f"cluster_rep(n={cobj['member_count']})")

        if nid in shared_non_cdn_services:
            score += 10
            reasons.append("shared_non_cdn_infra")

        if cid and cobj and not cobj["is_generic_default"] and not n["is_representative"]:
            score -= 20
            reasons.append("non_rep_same_cluster")

        priority_bulk.append((nid, score, reasons))

    if hasattr(store, "bulk_patch_node_props"):
        store.bulk_patch_node_props(pivot_bulk)
    else:
        by_nid_key = {x["id"]: x["canonical_key"] for x in services}
        for pnid, ppatch in pivot_bulk:
            store.upsert_node(project, NodeKind.SERVICE, by_nid_key[pnid], props_patch=ppatch)

    if hasattr(store, "bulk_update_node_priorities"):
        store.bulk_update_node_priorities(priority_bulk)
    else:
        for pnid, pscore, preasons in priority_bulk:
            store.update_node_priority(pnid, pscore, preasons)

    attack_paths = synthesize_attack_paths(store, project, limit=120)
    ap_by_pattern: dict[str, int] = defaultdict(int)
    for ap in attack_paths:
        ap_by_pattern[str(ap.get("pattern") or "other")] += 1

    return {
        "env_pairs": env_pairs_added,
        "origin_candidates": origin_candidates_added,
        "cert_owner_matches": cert_owner_matches_added,
        "owner_matches": owner_matches_added,
        "custom_sig_groups": custom_groups_added,
        "service_boundaries": boundaries_added,
        "sso_linked": sso_linked_added,
        "c_b_hints": cb_hints_added,
        "shadow_assets": shadow_found,
        "auth_outliers": len(outlier_svcs),
        "total_clues": len(clues),
        "noisy_clues_tagged": noisy_clues_tagged,
        "attack_paths": len(attack_paths),
        "attack_paths_by_pattern": dict(ap_by_pattern),
        "tarpit_hosts": len(tarpit_hosts_detected),
        "dns_leak_clues": len(dns_leak_hosts),
    }


_ADMIN_ERR_KEYWORDS = (
    "admin", "role", "permission", "forbidden", "super", "privilege",
    "管理员", "权限", "超级", "后台",
)

_WEAK_AUTH_SCHEMES = {AuthScheme.NO_OBVIOUS_AUTH.value, AuthScheme.UNKNOWN.value}
_STRONG_AUTH_SCHEMES = {AuthScheme.SSO_REDIRECT.value, AuthScheme.JWT_BEARER.value, AuthScheme.SESSION_COOKIE.value}


def _node_brief(n: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": n["id"],
        "url": n["canonical_key"],
        "env": _service_env(n),
        "category": str(n.get("asset_category") or AssetCategory.UNKNOWN.value),
        "side_tag": str(n.get("side_tag") or SideTag.UNKNOWN.value),
        "auth_scheme": str(n.get("auth_scheme") or AuthScheme.UNKNOWN.value),
        "liveness_tier": str(n.get("liveness_tier") or LivenessTier.UNKNOWN.value),
        "priority_score": int(n.get("priority_score") or 0),
        "legacy_score": int(n.get("legacy_score") or 0),
    }


def _is_cdn_ip_node(ip_node: dict[str, Any] | None) -> bool:
    if not ip_node:
        return False
    if (ip_node.get("props") or {}).get("cdn_waf_vendor"):
        return True
    return is_known_cdn_ip(str(ip_node.get("canonical_key") or ""))


def _host_fold_key(n: dict[str, Any]) -> str:
    """Fold HTTP(80)/HTTPS(443) of the same host into one key, preserving non-standard ports."""
    from urllib.parse import urlsplit as _us

    url = str(n.get("url") or n.get("canonical_key") or "")
    p = _us(url)
    host = (p.hostname or str((n.get("props") or {}).get("host") or "")).strip().lower()
    if not host:
        return url.lower()
    port = p.port or int((n.get("props") or {}).get("port") or (443 if p.scheme == "https" else 80))
    return host if port in (0, 80, 443) else f"{host}:{port}"


def _path_fold_rank(item: dict[str, Any]) -> tuple[int, int, int, int]:
    e_url = str(item["entry"].get("url") or "")
    t_url = str(item["target"].get("url") or "")
    e_alive = 1 if item["entry"].get("liveness_tier") in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value) else 0
    t_alive = 1 if item["target"].get("liveness_tier") in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value) else 0
    https_bonus = (1 if e_url.startswith("https://") else 0) + (1 if t_url.startswith("https://") else 0)
    return (int(item["score"]), e_alive + t_alive, https_bonus, int(item["confidence"]))


def _is_same_host_web_pair(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Return True if two service nodes are merely HTTP(80)/HTTPS(443) of the exact same hostname."""
    from urllib.parse import urlsplit as _us

    pa = _us(str(a.get("canonical_key") or ""))
    pb = _us(str(b.get("canonical_key") or ""))
    ha = (pa.hostname or str((a.get("props") or {}).get("host") or "")).strip().lower()
    hb = (pb.hostname or str((b.get("props") or {}).get("host") or "")).strip().lower()
    if not ha or ha != hb:
        return False
    port_a = pa.port or int((a.get("props") or {}).get("port") or (443 if pa.scheme == "https" else 80))
    port_b = pb.port or int((b.get("props") or {}).get("port") or (443 if pb.scheme == "https" else 80))
    return port_a in (0, 80, 443) and port_b in (0, 80, 443)


def _is_usable_service(n: dict[str, Any]) -> bool:
    if n.get("kind") != NodeKind.SERVICE.value:
        return False
    if not _node_in_scope(n) or n.get("lifecycle") == "suppressed":
        return False
    if n.get("liveness_tier") == LivenessTier.UNREACHABLE.value:
        return False
    if (n.get("props") or {}).get("tarpit_suspected"):
        return False
    return True


def compute_pattern_priors(store: SQLiteAssetStore, project: str) -> dict[str, dict[str, Any]]:
    """Bayesian-smoothed feedback priors from analyst/AI verification verdicts (zero cold-start bias)."""
    stats: dict[str, dict[str, int]] = defaultdict(lambda: {"confirmed": 0, "fp": 0, "inconclusive": 0})
    for n in store.list_nodes(project, NodeKind.SERVICE):
        vfb = [x for x in ((n.get("props") or {}).get("verification_feedback") or []) if isinstance(x, dict)]
        if not vfb:
            continue
        verdict = str(vfb[-1].get("verdict") or "")
        cat = str(n.get("asset_category") or "unknown")
        if verdict == "confirmed_vuln":
            stats[cat]["confirmed"] += 1
        elif verdict == "false_positive":
            stats[cat]["fp"] += 1
        else:
            stats[cat]["inconclusive"] += 1
    out: dict[str, dict[str, Any]] = {}
    for k, v in stats.items():
        total = v["confirmed"] + v["fp"]
        delta = round(max(-0.15, min(0.15, ((v["confirmed"] + 1) / (total + 2)) - 0.5)), 4) if total > 0 else 0.0
        out[k] = {**v, "delta_ratio": delta}
    return out


def synthesize_attack_paths(
    store: SQLiteAssetStore,
    project: str,
    *,
    limit: int = 40,
) -> list[dict[str, Any]]:
    """v3.2 Graph-level attack path synthesizer producing deterministic cross-node paths."""
    nodes = store.list_nodes(project, include_inferred=True)
    by_id = {n["id"]: n for n in nodes}
    edges = store.list_edges(project)
    clusters = {c["id"]: c for c in store.list_clusters(project)}

    usable_svcs = {n["id"]: n for n in nodes if _is_usable_service(n)}
    if not usable_svcs:
        return []

    svc_clue_types: dict[str, set[str]] = {}
    ip_to_svcs: dict[str, list[str]] = {}
    dom_to_ips: dict[str, set[str]] = {}
    svc_to_ips: dict[str, set[str]] = {}
    for e in edges:
        rel = str(e.get("rel") or "")
        src_id, dst_id = e["src_id"], e["dst_id"]
        src_n, dst_n = by_id.get(src_id), by_id.get(dst_id)
        if not src_n or not dst_n:
            continue
        if rel == EdgeRel.DISCOVERED_BY_CLUE.value and src_id in usable_svcs and dst_n["kind"] == NodeKind.CLUE.value:
            ct = str((dst_n.get("props") or {}).get("clue_type") or "")
            if ct:
                svc_clue_types.setdefault(src_id, set()).add(ct)
        elif rel == EdgeRel.SERVES.value and src_n["kind"] == NodeKind.IP.value and dst_id in usable_svcs:
            ip_to_svcs.setdefault(src_id, []).append(dst_id)
            svc_to_ips.setdefault(dst_id, set()).add(src_id)
        elif rel == EdgeRel.RESOLVES_TO.value and src_n["kind"] == NodeKind.DOMAIN.value and dst_n["kind"] == NodeKind.IP.value:
            dom_to_ips.setdefault(src_n["canonical_key"], set()).add(dst_id)

    # Also resolve service -> ip via host domain when SERVES edge wasn't explicitly written
    for sid, sn in usable_svcs.items():
        host = str((sn.get("props") or {}).get("host") or "").lower()
        for ip_id in dom_to_ips.get(host, ()):
            if sid not in ip_to_svcs.get(ip_id, ()):
                ip_to_svcs.setdefault(ip_id, []).append(sid)
                svc_to_ips.setdefault(sid, set()).add(ip_id)

    raw_paths: dict[tuple[str, str, str], dict[str, Any]] = {}

    def _add_path(item: dict[str, Any]) -> None:
        key = (item["pattern"], _host_fold_key(item["entry"]), _host_fold_key(item["target"]))
        cur = raw_paths.get(key)
        if cur is None or _path_fold_rank(item) > _path_fold_rank(cur):
            raw_paths[key] = item

    # Pattern 1: legacy_cohosted_core (weak/legacy/edge service sharing a non-CDN IP with core business service)
    for ip_id, sids in ip_to_svcs.items():
        ip_node = by_id.get(ip_id)
        if not ip_node:
            continue
        ip_props = ip_node.get("props") or {}
        if _is_cdn_ip_node(ip_node):
            continue
        uniq_sids = list(dict.fromkeys(sids))
        if len(uniq_sids) < 2:
            continue
        weak_entries = [
            usable_svcs[sid]
            for sid in uniq_sids
            if int(usable_svcs[sid].get("legacy_score") or 0) >= 20
            or str(usable_svcs[sid].get("asset_category") or "") in _NON_BUSINESS_CATS
            or usable_svcs[sid].get("liveness_tier") == LivenessTier.TCP_ONLY.value
            or _service_env(usable_svcs[sid]) in _NON_PROD_ENVS
        ]
        core_targets = [
            usable_svcs[sid]
            for sid in uniq_sids
            if usable_svcs[sid].get("liveness_tier") in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value)
            and (
                int(usable_svcs[sid].get("priority_score") or 0) >= 30
                or str(usable_svcs[sid].get("asset_category") or "") in (AssetCategory.BUSINESS_WEB.value, AssetCategory.API_GATEWAY.value)
            )
            and _service_env(usable_svcs[sid]) not in _NON_PROD_ENVS
        ]
        if not weak_entries or not core_targets:
            continue
        weak_entries.sort(key=lambda x: (-int(x.get("legacy_score") or 0), -int(x.get("priority_score") or 0), x["canonical_key"]))
        core_targets.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
        for entry_n in weak_entries[:3]:
            for target_n in core_targets[:3]:
                if entry_n["id"] == target_n["id"] or _is_same_host_web_pair(entry_n, target_n):
                    continue
                signals: list[str] = [f"shared_non_cdn_ip:{ip_node['canonical_key']}"]
                score = 65
                if int(entry_n.get("legacy_score") or 0) >= 40:
                    score += 15
                    signals.append(f"legacy_score={entry_n['legacy_score']}")
                if str(entry_n.get("asset_category") or "") in _NON_BUSINESS_CATS:
                    score += 10
                    signals.append(f"edge_cat={entry_n['asset_category']}")
                if entry_n.get("liveness_tier") == LivenessTier.TCP_ONLY.value:
                    score += 8
                    signals.append("tcp_only_middleware")
                if ip_props.get("internetdb_vulns"):
                    score += 10
                    signals.append(f"ip_cves={len(ip_props['internetdb_vulns'])}")
                score = min(100, score)
                _add_path({
                    "id": f"ap:legacy_cohosted_core:{entry_n['id'][:8]}:{target_n['id'][:8]}",
                    "pattern": "legacy_cohosted_core",
                    "title": f"老旧/边缘服务与核心同机部署 ({ip_node['canonical_key']})",
                    "severity": "critical" if score >= 85 else "high",
                    "score": score,
                    "confidence": 85,
                    "entry": _node_brief(entry_n),
                    "target": _node_brief(target_n),
                    "hops": [
                        {"rel": "serves", "from": ip_node["canonical_key"], "to": entry_n["canonical_key"], "evidence": f"ip={ip_node['canonical_key']}"},
                        {"rel": "serves", "from": ip_node["canonical_key"], "to": target_n["canonical_key"], "evidence": f"subnet={ip_props.get('subnet_24', '')}"},
                    ],
                    "signals": signals,
                    "next_step": f"优先排查低维护入口 {entry_n['canonical_key']} 的中间件/默认配置与老版本接口，验证同宿主机横向影响面。",
                })

    # Pattern 2: nonprod_mirrors_prod (env_pair connecting dev/test/uat/pre/gray/legacy to prod)
    for e in edges:
        if str(e.get("rel") or "") != EdgeRel.ENV_PAIR.value:
            continue
        sn, dn = usable_svcs.get(e["src_id"]), usable_svcs.get(e["dst_id"])
        if not sn or not dn or sn["id"] == dn["id"] or _is_same_host_web_pair(sn, dn):
            continue
        s_env, d_env = _service_env(sn), _service_env(dn)
        if s_env in _NON_PROD_ENVS and d_env not in _NON_PROD_ENVS:
            entry_n, target_n = sn, dn
        elif d_env in _NON_PROD_ENVS and s_env not in _NON_PROD_ENVS:
            entry_n, target_n = dn, sn
        else:
            continue
        # Skip low-signal mirror pairs where both endpoints are blank/error pages or unknown liveness.
        _live_tiers = {LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value}
        if entry_n.get("liveness_tier") not in _live_tiers and target_n.get("liveness_tier") not in _live_tiers:
            continue
        signals = [f"env_pair:{_service_env(entry_n)}->{_service_env(target_n) or 'prod'}", f"ev={e.get('evidence_ref') or 'correlate'}"]
        score = 72
        e_auth = str(entry_n.get("auth_scheme") or "")
        t_auth = str(target_n.get("auth_scheme") or "")
        if e_auth in _WEAK_AUTH_SCHEMES and t_auth in _STRONG_AUTH_SCHEMES:
            score += 15
            signals.append(f"weaker_auth:{e_auth}<{t_auth}")
        if not (entry_n.get("props") or {}).get("cdn_waf_vendor") and (target_n.get("props") or {}).get("cdn_waf_vendor"):
            score += 10
            signals.append("nonprod_no_waf")
        if ((entry_n.get("props") or {}).get("frontend_intel") or {}).get("auth_profile", {}).get("whitelist_paths"):
            score += 8
            signals.append("frontend_auth_whitelist")
        score = min(100, score)
        _add_path({
            "id": f"ap:nonprod_mirrors_prod:{entry_n['id'][:8]}:{target_n['id'][:8]}",
            "pattern": "nonprod_mirrors_prod",
            "title": f"测试/预发环境同源镜像生产 ({_service_env(entry_n)} → prod)",
            "severity": "critical" if score >= 85 else "high",
            "score": score,
            "confidence": int(e.get("confidence") or 75),
            "entry": _node_brief(entry_n),
            "target": _node_brief(target_n),
            "hops": [
                {"rel": "env_pair", "from": entry_n["canonical_key"], "to": target_n["canonical_key"], "evidence": str(e.get("evidence_ref") or "env_pair")},
            ],
            "signals": signals,
            "next_step": f"先在弱防护测试入口 {entry_n['canonical_key']} 梳理接口、鉴权与配置差异，再在授权范围内比对生产 {target_n['canonical_key']}。",
        })

    # Pattern 3: family_auth_outlier (auth_inconsistency_outlier or weak-auth peer inside same fingerprint/SSO/custom family)
    family_neighbors: dict[str, list[tuple[str, str, str]]] = {}
    for e in edges:
        rel = str(e.get("rel") or "")
        if rel not in (EdgeRel.SAME_FINGERPRINT.value, EdgeRel.CUSTOM_SIG_GROUP.value, EdgeRel.SSO_LINKED.value):
            continue
        a, b = e["src_id"], e["dst_id"]
        if a in usable_svcs and b in usable_svcs and a != b:
            ev = str(e.get("evidence_ref") or rel)
            family_neighbors.setdefault(a, []).append((b, rel, ev))
            family_neighbors.setdefault(b, []).append((a, rel, ev))
    by_cluster: dict[str, list[str]] = {}
    for sid, sn in usable_svcs.items():
        cid = sn.get("cluster_id")
        cobj = clusters.get(cid) if cid else None
        if cid and cobj and not cobj.get("is_generic_default") and int(cobj.get("member_count") or 0) >= 2:
            by_cluster.setdefault(cid, []).append(sid)
    for cid, members in by_cluster.items():
        for a in members:
            for b in members:
                if a != b:
                    family_neighbors.setdefault(a, []).append((b, "same_cluster", f"cluster:{cid[:8]}"))

    for sid, sn in usable_svcs.items():
        sp = sn.get("props") or {}
        s_auth = str(sn.get("auth_scheme") or "")
        is_outlier = bool(sp.get("auth_inconsistency_outlier")) or (s_auth == AuthScheme.NO_OBVIOUS_AUTH.value)
        if not is_outlier:
            continue
        strong_peers = [
            (peer_id, rel, ev)
            for peer_id, rel, ev in family_neighbors.get(sid, ())
            if str(usable_svcs[peer_id].get("auth_scheme") or "") in _STRONG_AUTH_SCHEMES
            and not _is_same_host_web_pair(sn, usable_svcs[peer_id])
        ]
        if not strong_peers:
            continue
        strong_peers.sort(key=lambda x: (-int(usable_svcs[x[0]].get("priority_score") or 0), usable_svcs[x[0]]["canonical_key"]))
        peer_id, rel, ev = strong_peers[0]
        target_n = usable_svcs[peer_id]
        uniq_peers = len({p[0] for p in strong_peers})
        score = min(100, 74 + (12 if sp.get("auth_inconsistency_outlier") else 0) + min(12, uniq_peers * 3))
        signals = [f"outlier_auth={s_auth}", f"peer_auth={target_n.get('auth_scheme')}", f"family_peers={uniq_peers}", f"rel={rel}"]
        _add_path({
            "id": f"ap:family_auth_outlier:{sn['id'][:8]}:{target_n['id'][:8]}",
            "pattern": "family_auth_outlier",
            "title": f"同族/同 SSO 鉴权离群薄弱子系统（波及 {uniq_peers} 个同源节点）",
            "severity": "critical" if score >= 85 else "high",
            "score": score,
            "confidence": 82,
            "entry": _node_brief(sn),
            "target": _node_brief(target_n),
            "hops": [
                {"rel": rel, "from": sn["canonical_key"], "to": target_n["canonical_key"], "evidence": ev},
            ],
            "signals": signals,
            "next_step": f"核查弱鉴权离群节点 {sn['canonical_key']} 是否缺少 SSO/Token 校验，确认同框架缺陷是否影响 {target_n['canonical_key']} 等 {uniq_peers} 个同源系统。",
        })

    # Pattern 4: c_to_b_vertical_bridge (C-side linked to B-side via c_b_hint/sso_linked, or rich C-side role+B-keyword+whitelist self-clue)
    _doc_prefixes = ("docs.", "doc.", "help.", "wiki.", "support-docs.", "kb.", "changelog.")
    cb_shared_cert_fanout: dict[str, int] = defaultdict(int)
    for e in edges:
        if str(e.get("rel") or "") == EdgeRel.SSO_LINKED.value and str(e.get("evidence_ref") or "") == "shared_cert":
            cb_shared_cert_fanout[e["src_id"]] += 1
            cb_shared_cert_fanout[e["dst_id"]] += 1

    cb_pair_added: set[str] = set()
    for e in edges:
        rel = str(e.get("rel") or "")
        if rel not in (EdgeRel.C_B_HINT.value, EdgeRel.SSO_LINKED.value):
            continue
        sn, dn = usable_svcs.get(e["src_id"]), usable_svcs.get(e["dst_id"])
        if not sn or not dn or sn["id"] == dn["id"] or _is_same_host_web_pair(sn, dn):
            continue
        ev_ref = str(e.get("evidence_ref") or "")
        # Suppress legacy fan-out shared_cert SSO edges and bare doc-site C->B pairings.
        if rel == EdgeRel.SSO_LINKED.value and ev_ref == "shared_cert" and (cb_shared_cert_fanout.get(sn["id"], 0) > 6 or cb_shared_cert_fanout.get(dn["id"], 0) > 6):
            continue
        s_side, d_side = str(sn.get("side_tag") or ""), str(dn.get("side_tag") or "")
        if s_side == SideTag.C_SIDE.value and (d_side == SideTag.B_SIDE.value or str(dn.get("asset_category") or "") in _NON_BUSINESS_CATS):
            entry_n, target_n = sn, dn
        elif d_side == SideTag.C_SIDE.value and (s_side == SideTag.B_SIDE.value or str(sn.get("asset_category") or "") in _NON_BUSINESS_CATS):
            entry_n, target_n = dn, sn
        elif rel == EdgeRel.C_B_HINT.value:
            entry_n, target_n = sn, dn
        else:
            continue
        e_host = str((entry_n.get("props") or {}).get("host") or "").lower()
        if any(e_host.startswith(px) for px in _doc_prefixes):
            continue
        cb_pair_added.add(entry_n["id"])
        e_clues = svc_clue_types.get(entry_n["id"], set())
        t_props = target_n.get("props") or {}
        e_wl = ((entry_n.get("props") or {}).get("frontend_intel") or {}).get("auth_profile", {}).get("whitelist_paths") or []
        signals = [f"rel={rel}", f"ev={e.get('evidence_ref') or 'correlate'}"]
        score = 72
        if ClueType.AUTH_FIELD_HINT.value in e_clues:
            score += 10
            signals.append("c_side_auth_role_fields")
        if ClueType.B_SIDE_KEYWORD.value in e_clues:
            score += 8
            signals.append("c_side_js_b_routes")
        if t_props.get("b_side_feature_tags"):
            score += 10
            signals.append(f"b_side_features={','.join(list(t_props['b_side_feature_tags'])[:4])}")
        if e_wl:
            score += 6
            signals.append(f"whitelist_paths={len(e_wl)}")
        score = min(100, score)
        _add_path({
            "id": f"ap:c_to_b_vertical_bridge:{entry_n['id'][:8]}:{target_n['id'][:8]}",
            "pattern": "c_to_b_vertical_bridge",
            "title": "C 端用户面串联 B 端高危管理面",
            "severity": "critical" if score >= 85 else "high",
            "score": score,
            "confidence": int(e.get("confidence") or 75),
            "entry": _node_brief(entry_n),
            "target": _node_brief(target_n),
            "hops": [
                {"rel": rel, "from": entry_n["canonical_key"], "to": target_n["canonical_key"], "evidence": str(e.get("evidence_ref") or rel)},
            ],
            "signals": signals,
            "next_step": f"核查 {entry_n['canonical_key']} 登录凭据在 {target_n['canonical_key']} 接口层的角色权限校验（垂直越权与批量/导出/配置功能）。",
        })

    # Single-node C-side rich white-box vertical bridge clue (when B-side host isn't separately linked yet)
    for sid, sn in usable_svcs.items():
        if sid in cb_pair_added:
            continue
        clues_s = svc_clue_types.get(sid, set())
        fi = (sn.get("props") or {}).get("frontend_intel") or {}
        wl = (fi.get("auth_profile") or {}).get("whitelist_paths") or []
        has_role = ClueType.AUTH_FIELD_HINT.value in clues_s
        has_bkw = ClueType.B_SIDE_KEYWORD.value in clues_s
        if has_role and (has_bkw or wl):
            signals = ["c_side_auth_role_fields"]
            if has_bkw:
                signals.append("js_admin_route_residue")
            if wl:
                signals.append(f"whitelist_paths={len(wl)}")
            score = 68 + (8 if has_bkw else 0) + (8 if wl else 0)
            _add_path({
                "id": f"ap:c_to_b_vertical_bridge:{sid[:8]}:{sid[:8]}",
                "pattern": "c_to_b_vertical_bridge",
                "title": "前端白盒暴露角色模型与后台/免鉴权线索",
                "severity": "high",
                "score": min(100, score),
                "confidence": 72,
                "entry": _node_brief(sn),
                "target": _node_brief(sn),
                "hops": [
                    {"rel": "frontend_whitebox", "from": sn["canonical_key"], "to": sn["canonical_key"], "evidence": ",".join(signals)},
                ],
                "signals": signals,
                "next_step": f"检查 {sn['canonical_key']} 前端残留管理路由与免鉴权白名单路径，确认后端 API 是否存在缺失角色校验。",
            })

    # Pre-index endpoints & internal DNS leak clues for Patterns 5-9
    svc_eps_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in edges:
        if str(e.get("rel") or "") == EdgeRel.EXPOSES_ENDPOINT.value and e["src_id"] in usable_svcs:
            dn = by_id.get(e["dst_id"])
            if dn and dn["kind"] == NodeKind.ENDPOINT.value:
                svc_eps_map[e["src_id"]].append(dn)

    dns_leak_clues = [
        n for n in nodes
        if n["kind"] == NodeKind.CLUE.value
        and str((n.get("props") or {}).get("clue_type") or "") == ClueType.INTERNAL_TOPOLOGY.value
        and str((n.get("props") or {}).get("value") or "").startswith("dns_leak:")
    ]
    leaks_by_stem: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for lc in dns_leak_clues:
        lh = str((lc.get("props") or {}).get("host") or "").lower()
        first_label = lh.split(".", 1)[0] if lh else ""
        for tok in re.split(r"[-_.]", first_label):
            if len(tok) >= 4 and tok not in ("prod", "dev", "test", "staging", "internal", "www", "api", "app", "web", "service", "services", "data"):
                leaks_by_stem[tok].append(lc)

    # Pattern 5: verified_origin_bypass (CDN-fronted service with verified direct origin IP)
    for sid, sn in usable_svcs.items():
        sp = sn.get("props") or {}
        v_orig = [x for x in (sp.get("verified_origins") or []) if x]
        if not v_orig:
            continue
        first_orig = str(v_orig[0].get("ip") if isinstance(v_orig[0], dict) else v_orig[0])
        score = min(100, 86 + min(10, len(v_orig) * 3))
        signals = [f"verified_origins={len(v_orig)}", f"direct_ip={first_orig}"]
        if (sp.get("proxy_profile") or {}).get("is_behind_cdn_waf"):
            signals.append("bypass_cdn_waf")
            score = min(100, score + 4)
        _add_path({
            "id": f"ap:verified_origin_bypass:{sid[:8]}:{sid[:8]}",
            "pattern": "verified_origin_bypass",
            "title": f"已核验直连源站可绕过 CDN/WAF ({first_orig})",
            "severity": "critical",
            "score": score,
            "confidence": 92,
            "entry": _node_brief(sn),
            "target": _node_brief(sn),
            "hops": [
                {"rel": "origin_candidate", "from": sn["canonical_key"], "to": first_orig, "evidence": f"verified_origins={len(v_orig)}"},
            ],
            "signals": signals,
            "next_step": f"携带目标 Host/SNI 直连源站 {first_orig} 验证是否绕过 CDN/WAF 策略，并核查源站开放端口与未授权接口。",
        })

    # Pattern 6: openapi_or_sourcemap_surface (OpenAPI admin/export/batch specs, SourceMap hints, JS secrets, auth whitelist)
    for sid, sn in usable_svcs.items():
        sp = sn.get("props") or {}
        eps = svc_eps_map.get(sid, [])
        openapi_eps = [ep for ep in eps if "extract_openapi" in (ep.get("source_set") or [])]
        sens_eps = [
            ep for ep in eps
            if any(mk in str((ep.get("props") or {}).get("path_template") or ep.get("canonical_key") or "").lower() for mk in _B_SIDE_EP_MARKERS)
        ]
        sm_hints = list(sp.get("sourcemap_comment_hints") or [])
        sec_hints = list(sp.get("js_secret_hints") or [])
        high_sec_hints = [
            h for h in sec_hints
            if isinstance(h, dict) and str(h.get("severity") or "").lower() in ("high", "critical", "medium")
        ]
        low_sec_hints = [
            h for h in sec_hints
            if not (isinstance(h, dict) and str(h.get("severity") or "").lower() in ("high", "critical", "medium"))
        ]
        wl_paths = list(((sp.get("frontend_intel") or {}).get("auth_profile") or {}).get("whitelist_paths") or [])
        has_signal = (
            len(openapi_eps) >= 5
            or bool(sm_hints)
            or bool(sec_hints)
            or bool(wl_paths)
            or len(sens_eps) >= 3
        )
        if not has_signal:
            continue
        score = 62
        signals = []
        if openapi_eps:
            score += 14
            signals.append(f"openapi_eps={len(openapi_eps)}")
        if sens_eps:
            score += 10
            signals.append(f"sensitive_eps={len(sens_eps)}")
        if sm_hints:
            score += 12
            signals.append(f"sourcemap_hints={len(sm_hints)}")
        if high_sec_hints:
            score += 16
            signals.append(f"js_secrets_high={len(high_sec_hints)}")
        elif low_sec_hints:
            score += 3
            signals.append(f"js_secrets_low={len(low_sec_hints)}")
        if wl_paths:
            score += 8
            signals.append(f"auth_whitelist={len(wl_paths)}")
        score = min(100, score)
        _add_path({
            "id": f"ap:openapi_or_sourcemap_surface:{sid[:8]}:{sid[:8]}",
            "pattern": "openapi_or_sourcemap_surface",
            "title": "白盒暴露面（OpenAPI / SourceMap / JS 密钥 / 免鉴权白名单）",
            "severity": "critical" if (high_sec_hints or score >= 88) else "high",
            "score": score,
            "confidence": 86,
            "entry": _node_brief(sn),
            "target": _node_brief(sn),
            "hops": [
                {"rel": "exposes_endpoint", "from": sn["canonical_key"], "to": sn["canonical_key"], "evidence": ",".join(signals[:4])},
            ],
            "signals": signals,
            "next_step": f"优先审计 {sn['canonical_key']} 的 {', '.join(signals[:3])}，验证免鉴权接口、管理/导出动作与泄露凭据的有效范围。",
        })

    # Pattern 7: api_version_downgrade (coexisting v1/v2/v3 or version_auth_gap)
    for sid, sn in usable_svcs.items():
        sp = sn.get("props") or {}
        has_ver = bool(sp.get("version_coexistence")) or bool(sp.get("version_auth_gap")) or (ClueType.API_VERSION_SET.value in svc_clue_types.get(sid, set()))
        if not has_ver:
            continue
        auth_gap = bool(sp.get("version_auth_gap"))
        vers = list(sp.get("version_coexistence") or [])
        score = 84 if auth_gap else 68
        signals = [f"versions={','.join(str(v) for v in vers[:5]) or 'multi'}"]
        if auth_gap:
            signals.append("version_auth_gap_200_vs_401_403")
        _add_path({
            "id": f"ap:api_version_downgrade:{sid[:8]}:{sid[:8]}",
            "pattern": "api_version_downgrade",
            "title": "多版本 API 共存疑似旧版鉴权绕过" + (" (Auth Gap)" if auth_gap else ""),
            "severity": "critical" if auth_gap else "high",
            "score": score,
            "confidence": 88 if auth_gap else 72,
            "entry": _node_brief(sn),
            "target": _node_brief(sn),
            "hops": [
                {"rel": "version_coexist", "from": sn["canonical_key"], "to": sn["canonical_key"], "evidence": ",".join(signals)},
            ],
            "signals": signals,
            "next_step": f"对比 {sn['canonical_key']} 新旧版本端点在鉴权校验、速率限制与输入过滤上的差异，重点验证旧版是否绕过新版限制。",
        })

    # Pattern 8: internal_dns_topology_bridge (in-scope alive service sharing stem with internal RFC1918 DNS leaks)
    if dns_leak_clues:
        seen_bridge_svc: set[str] = set()
        for sid, sn in usable_svcs.items():
            if sn.get("liveness_tier") not in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value):
                continue
            shost = str((sn.get("props") or {}).get("host") or "").lower()
            slabel = shost.split(".", 1)[0] if shost else ""
            matched_leaks: list[dict[str, Any]] = []
            for tok in re.split(r"[-_.]", slabel):
                if tok in leaks_by_stem:
                    matched_leaks.extend(leaks_by_stem[tok])
            if not matched_leaks or sid in seen_bridge_svc:
                continue
            seen_bridge_svc.add(sid)
            uniq_hosts = sorted({str((m.get("props") or {}).get("host") or "") for m in matched_leaks if (m.get("props") or {}).get("host")})
            sample_leak = uniq_hosts[0]
            score = min(92, 66 + min(18, len(uniq_hosts) * 2))
            _add_path({
                "id": f"ap:internal_dns_topology_bridge:{sid[:8]}:{sid[:8]}",
                "pattern": "internal_dns_topology_bridge",
                "title": f"公网入口关联内网 DNS 泄漏拓扑（{len(uniq_hosts)} 个内网域名）",
                "severity": "high" if score >= 75 else "medium",
                "score": score,
                "confidence": 74,
                "entry": _node_brief(sn),
                "target": _node_brief(sn),
                "hops": [
                    {"rel": "internal_dns_leak", "from": sn["canonical_key"], "to": sample_leak, "evidence": f"dns_leaks={len(uniq_hosts)}"},
                ],
                "signals": [f"internal_dns_leaks={len(uniq_hosts)}", f"sample={sample_leak}"],
                "next_step": f"从 {sn['canonical_key']} 重点排查 SSRF、反代配置或跨环境配置，目标内网邻居示例：{', '.join(uniq_hosts[:3])}。",
            })

    # Pattern 9: cors_or_bare_entry (CORS reflection w/ creds, bare middleware 404, upstream 502, real TCP banner)
    for sid, sn in usable_svcs.items():
        sp = sn.get("props") or {}
        cors_h = str(sp.get("cors_risk_hint") or "")
        scls = str(sn.get("status_class") or "")
        sub = str(sp.get("http_substate") or "")
        tproto = str(sp.get("tcp_proto") or "").lower()
        tbanner = str(sp.get("tcp_banner") or "").strip()
        is_cors = cors_h in ("arbitrary_origin_reflected_with_credentials", "wildcard_origin_with_credentials")
        is_bare = scls == StatusClass.BARE_SERVER_404.value or sub == "upstream_down_502_504"
        is_real_tcp = sn.get("liveness_tier") == LivenessTier.TCP_ONLY.value and bool(tbanner) and tproto in _REAL_TCP_BANNER_PROTOS
        if not (is_cors or is_bare or is_real_tcp):
            continue
        signals = []
        score = 60
        title = "高信号裸露/配置异常入口"
        if is_cors:
            signals.append(f"cors={cors_h}")
            score = 80 if cors_h == "arbitrary_origin_reflected_with_credentials" else 72
            title = "CORS 凭据反射风险入口"
        elif is_real_tcp:
            signals.append(f"tcp_proto={tproto}")
            score = 74 if tproto in ("redis", "memcached", "jmx", "mysql", "postgres", "amqp", "vnc") else 64
            title = f"真实非 HTTP 协议端口暴露 ({tproto})"
        elif is_bare:
            signals.append(f"bare={sub or scls}")
            score = 62
            title = "裸中间件 404 / 上游 502-504 异常入口"
        _add_path({
            "id": f"ap:cors_or_bare_entry:{sid[:8]}:{sid[:8]}",
            "pattern": "cors_or_bare_entry",
            "title": title,
            "severity": "high" if score >= 74 else "medium",
            "score": score,
            "confidence": 82,
            "entry": _node_brief(sn),
            "target": _node_brief(sn),
            "hops": [
                {"rel": "entry_signal", "from": sn["canonical_key"], "to": sn["canonical_key"], "evidence": ",".join(signals)},
            ],
            "signals": signals,
            "next_step": f"核查 {sn['canonical_key']} ({', '.join(signals)}) 的默认配置、未授权访问或跨源凭据读取边界。",
        })

    # Multi-hop composite chains (Wave 2): 2-hop bridges combining high-signal atomic paths
    base_paths = list(raw_paths.values())
    np_by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    orig_by_entry: dict[str, dict[str, Any]] = {}
    cb_by_entry: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ver_by_entry: dict[str, dict[str, Any]] = {}
    for bp in base_paths:
        pat = bp["pattern"]
        if pat == "nonprod_mirrors_prod":
            np_by_target[bp["target"]["id"]].append(bp)
        elif pat == "verified_origin_bypass":
            orig_by_entry[bp["entry"]["id"]] = bp
        elif pat == "c_to_b_vertical_bridge":
            cb_by_entry[bp["entry"]["id"]].append(bp)
        elif pat == "api_version_downgrade":
            ver_by_entry[bp["entry"]["id"]] = bp

    for t_id, np_list in np_by_target.items():
        orig_p = orig_by_entry.get(t_id)
        if not orig_p:
            continue
        np_p = np_list[0]
        score = min(100, max(np_p["score"], orig_p["score"]) + 5)
        _add_path({
            "id": f"ap:nonprod_to_origin_chain:{np_p['entry']['id'][:8]}:{orig_p['target']['id'][:8]}",
            "pattern": "nonprod_to_origin_chain",
            "title": "复合链：测试/灰度入口 → 生产镜像 → 直连源站绕 CDN",
            "severity": "critical",
            "score": score,
            "confidence": 88,
            "entry": np_p["entry"],
            "target": orig_p["target"],
            "hops": list(np_p.get("hops") or []) + list(orig_p.get("hops") or []),
            "signals": list(dict.fromkeys(list(np_p.get("signals") or [])[:2] + list(orig_p.get("signals") or [])[:2])),
            "next_step": f"先在弱防护入口 {np_p['entry']['url']} 验证接口/漏洞，再通过已核验源站直连验证生产 {orig_p['target']['url']}。",
        })

    for e_id, cb_list in cb_by_entry.items():
        for cb_p in cb_list:
            ver_p = ver_by_entry.get(cb_p["target"]["id"])
            if not ver_p:
                continue
            score = min(100, max(cb_p["score"], ver_p["score"]) + 6)
            _add_path({
                "id": f"ap:c_to_b_plus_version_gap:{cb_p['entry']['id'][:8]}:{ver_p['target']['id'][:8]}",
                "pattern": "c_to_b_plus_version_gap",
                "title": "复合链：C 端低权 → B 端管理面 → 旧版 API 鉴权降级",
                "severity": "critical",
                "score": score,
                "confidence": 85,
                "entry": cb_p["entry"],
                "target": ver_p["target"],
                "hops": list(cb_p.get("hops") or []) + list(ver_p.get("hops") or []),
                "signals": list(dict.fromkeys(list(cb_p.get("signals") or [])[:2] + list(ver_p.get("signals") or [])[:2])),
                "next_step": f"使用 {cb_p['entry']['url']} 低权会话优先验证 {ver_p['target']['url']} 旧版本端点是否存在垂直越权绕过。",
            })

    # Apply Bayesian feedback prior delta per entry asset_category (zero change when no feedback exists)
    priors = compute_pattern_priors(store, project)
    paths = list(raw_paths.values())
    if priors:
        for p_item in paths:
            e_node = by_id.get(p_item["entry"]["id"])
            cat = str((e_node or {}).get("asset_category") or "unknown")
            pr_info = priors.get(cat)
            if pr_info and pr_info["delta_ratio"]:
                adj = int(round(pr_info["delta_ratio"] * 80))
                p_item["score"] = max(1, min(100, int(p_item["score"]) + adj))

    paths.sort(key=lambda x: (-int(x["score"]), -int(x["confidence"]), x["pattern"], x["entry"]["url"], x["target"]["url"]))
    return paths[: max(1, int(limit))]


def compute_expansion_funnel(store: SQLiteAssetStore, project: str) -> dict[str, Any]:
    """Compute the 6-stage PDF-aligned attack-surface expansion funnel for a project."""
    all_nodes = store.list_nodes(project, include_inferred=True)
    svcs = [n for n in all_nodes if n["kind"] == NodeKind.SERVICE.value]
    doms = [n for n in all_nodes if n["kind"] == NodeKind.DOMAIN.value]
    ips = [n for n in all_nodes if n["kind"] == NodeKind.IP.value]
    certs = [n for n in all_nodes if n["kind"] == NodeKind.CERT.value]
    eps = [n for n in all_nodes if n["kind"] == NodeKind.ENDPOINT.value]
    jss = [n for n in all_nodes if n["kind"] == NodeKind.JS_ASSET.value]
    clues = [n for n in all_nodes if n["kind"] == NodeKind.CLUE.value]

    in_scope_js = [j for j in jss if _node_in_scope(j)]
    probed_js = [j for j in in_scope_js if (j.get("props") or {}).get("http_status") is not None]
    sm_hits = [j for j in jss if (j.get("props") or {}).get("sourcemap_status") == 200 or (j.get("props") or {}).get("sourcemap_first_party_sources")]
    openapi_eps = [e for e in eps if "extract_openapi" in (e.get("source_set") or [])]
    spa_xhr_eps = [e for e in eps if "playwright_xhr" in (e.get("source_set") or [])]
    spa_rendered_count = sum(1 for s in svcs if _node_in_scope(s) and (s.get("props") or {}).get("spa_rendered_at"))

    alive_reps = [
        s for s in svcs
        if _node_in_scope(s)
        and s.get("is_representative")
        and s.get("lifecycle") != "suppressed"
        and s.get("liveness_tier") in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value)
        and not (s.get("props") or {}).get("tarpit_suspected")
    ]
    tarpit_folded = sum(1 for s in svcs if (s.get("props") or {}).get("tarpit_suspected"))
    consoles_harvested = sum(1 for s in svcs if (s.get("props") or {}).get("console_harvest_sources"))
    verified_origins = sum(len((s.get("props") or {}).get("verified_origins") or []) for s in svcs if _node_in_scope(s))
    wl_svcs = sum(
        1 for s in svcs
        if _node_in_scope(s) and (((s.get("props") or {}).get("frontend_intel") or {}).get("auth_profile") or {}).get("whitelist_paths")
    )

    dns_leak_clues = sum(
        1 for c in clues
        if str((c.get("props") or {}).get("clue_type") or "") == ClueType.INTERNAL_TOPOLOGY.value
        and str((c.get("props") or {}).get("value") or "").startswith("dns_leak:")
    )
    noisy_clues = sum(
        1 for c in clues
        if (c.get("props") or {}).get("clue_noise")
        or (str((c.get("props") or {}).get("clue_type") or "") == ClueType.THIRD_PARTY_SDK.value and is_noisy_sdk_clue(str((c.get("props") or {}).get("value") or "")))
    )
    high_signal_clues = len(clues) - noisy_clues

    aps = synthesize_attack_paths(store, project, limit=120)
    by_pattern: dict[str, int] = defaultdict(int)
    for ap in aps:
        by_pattern[str(ap.get("pattern") or "other")] += 1

    ai_ready_ids = {ap["entry"]["id"] for ap in aps} | {ap["target"]["id"] for ap in aps} | {s["id"] for s in alive_reps}
    js_cov_pct = round((len(probed_js) / len(in_scope_js) * 100.0), 1) if in_scope_js else 0.0

    # Wave 4 anti-vanity efficiency KPIs
    suppressed_svcs = sum(1 for s in svcs if s.get("lifecycle") == "suppressed")
    raw_total = len(svcs) + len(clues)
    noise_reduction_pct = round(((tarpit_folded + noisy_clues + suppressed_svcs) / max(1, raw_total)) * 100.0, 1)

    in_scope_reps = [s for s in svcs if _node_in_scope(s) and s.get("is_representative")]
    def _is_hs(n: dict[str, Any]) -> bool:
        pr = n.get("props") or {}
        if pr.get("tarpit_suspected"):
            return False
        t = str(n.get("liveness_tier") or "")
        if t in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value):
            return True
        if str(n.get("status_class") or "") == StatusClass.BARE_SERVER_404.value:
            return True
        if str(pr.get("http_substate") or "") == "upstream_down_502_504":
            return True
        return t == LivenessTier.TCP_ONLY.value and bool(str(pr.get("tcp_banner") or "").strip())
    hs_reps = sum(1 for s in in_scope_reps if _is_hs(s))
    ai_waste_avoided_pct = round(((len(in_scope_reps) - hs_reps) / max(1, len(in_scope_reps))) * 100.0, 1) if in_scope_reps else 0.0

    fb_confirmed = 0
    fb_fp = 0
    fb_inc = 0
    for s in svcs:
        vfb = [x for x in ((s.get("props") or {}).get("verification_feedback") or []) if isinstance(x, dict)]
        if not vfb:
            continue
        vd = str(vfb[-1].get("verdict") or "")
        if vd == "confirmed_vuln":
            fb_confirmed += 1
        elif vd == "false_positive":
            fb_fp += 1
        else:
            fb_inc += 1
    fb_total = fb_confirmed + fb_fp + fb_inc
    total_reqs = 0
    try:
        for r in store.list_scan_runs(project, limit=200):
            total_reqs += int(r.get("requests_used") or 0)
    except Exception:
        total_reqs = 0
    paths_per_100_reqs = round((len(aps) / max(1, total_reqs)) * 100.0, 2) if total_reqs > 0 else 0.0

    return {
        "discovered_domains": len(doms),
        "discovered_ips": len(ips),
        "certs": len(certs),
        "total_services": len(svcs),
        "tarpit_folded": tarpit_folded,
        "alive_reps": len(alive_reps),
        "js_in_scope_total": len(in_scope_js),
        "js_probed": len(probed_js),
        "js_coverage_pct": js_cov_pct,
        "sourcemap_hits": len(sm_hits),
        "openapi_endpoints": len(openapi_eps),
        "spa_rendered_count": spa_rendered_count,
        "spa_xhr_endpoints": len(spa_xhr_eps),
        "total_endpoints": len(eps),
        "consoles_harvested": consoles_harvested,
        "verified_origins": verified_origins,
        "auth_whitelist_services": wl_svcs,
        "dns_leak_clues": dns_leak_clues,
        "high_signal_clues": high_signal_clues,
        "noisy_clues_folded": noisy_clues,
        "attack_paths_total": len(aps),
        "attack_paths_by_pattern": dict(by_pattern),
        "ai_ready_targets": len(ai_ready_ids),
        "total_requests_used": total_reqs,
        "paths_per_100_reqs": paths_per_100_reqs,
        "noise_reduction_pct": noise_reduction_pct,
        "ai_waste_avoided_pct": ai_waste_avoided_pct,
        "feedback_stats": {
            "confirmed_vuln": fb_confirmed,
            "false_positive": fb_fp,
            "inconclusive": fb_inc,
            "total": fb_total,
            "feedback_rate_pct": round((fb_total / max(1, len(ai_ready_ids))) * 100.0, 1) if ai_ready_ids else 0.0,
        },
    }


_CB_ENTITY_RE = re.compile(r"/(?:api(?:/v\d+)?|v\d+)/([a-z][a-z0-9_-]{1,24})(?:/|$)", re.IGNORECASE)
_CB_NON_ENTITIES = {
    "auth", "login", "logout", "oauth", "sso", "token", "refresh", "captcha",
    "health", "healthz", "ready", "readyz", "ping", "status", "metrics", "version",
    "public", "static", "assets", "media", "img", "images", "css", "js", "fonts",
    "graphql", "ws", "wss", "socket", "webhook", "callback", "v1", "v2", "v3", "v4",
    "admin", "manage", "console", "backend", "ops", "internal", "common", "misc",
}
_CB_ADMIN_PREFIXES = ("admin", "console", "manage", "ops", "backend")


def build_c_to_b_checklist(
    node: dict[str, Any],
    *,
    endpoints: list[dict[str, Any]] | None = None,
    c_b_peers: list[str] | None = None,
    auth_fields: list[str] | None = None,
    b_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """v3.2 Read-only C-side -> B-side candidate route & vertical-privilege review checklist."""
    from urllib.parse import urlsplit as _us

    props = node.get("props") or {}
    side_tag = str(node.get("side_tag") or "")
    fi = props.get("frontend_intel") if isinstance(props.get("frontend_intel"), dict) else {}
    wl_paths = list((fi.get("auth_profile") or {}).get("whitelist_paths") or [])[:15]
    role_fields = sorted({str(x).strip() for x in (auth_fields or []) if str(x).strip()})[:15]
    js_b_kw = sorted({str(x).strip() for x in (b_keywords or []) if str(x).strip()})[:20]
    peers = sorted({str(x).strip() for x in (c_b_peers or []) if str(x).strip()})[:10]
    b_features = list(props.get("b_side_feature_tags") or [])[:10]

    entities: list[str] = []
    seen_ent: set[str] = set()
    for ep in endpoints or []:
        ep_props = ep.get("props") or {}
        ptmpl = str(ep_props.get("path_template") or ep.get("canonical_key") or "")
        m = _CB_ENTITY_RE.search(ptmpl)
        if not m:
            continue
        ent = m.group(1).strip().lower()
        if ent in _CB_NON_ENTITIES or ent in seen_ent:
            continue
        seen_ent.add(ent)
        entities.append(ent)
        if len(entities) >= 6:
            break

    inferred_admin_paths: list[dict[str, Any]] = []
    for ent in entities:
        for action in ("list", "manage", "export"):
            inferred_admin_paths.append({
                "path": f"/admin/{ent}/{action}",
                "entity": ent,
                "is_inferred": True,
                "reason": f"derived_from_c_entity:{ent}",
            })

    host = (_us(str(node.get("canonical_key") or "")).hostname or str(props.get("host") or "")).strip().lower()
    inferred_b_hosts: list[str] = []
    if host and "." in host and not _is_ip_literal(host):
        parts = host.split(".")
        root = ".".join(parts[-2:]) if len(parts) >= 2 else host
        if len(parts) >= 3 and parts[-2] in ("com", "net", "org", "gov", "edu", "co") and len(parts[-1]) == 2:
            root = ".".join(parts[-3:])
        existing_hosts = {(_us(p).hostname or "").lower() for p in peers}
        existing_hosts.add(host)
        for pfx in _CB_ADMIN_PREFIXES:
            cand = f"{pfx}.{root}"
            if cand not in existing_hosts:
                inferred_b_hosts.append(cand)

    has_signal = (
        side_tag == SideTag.C_SIDE.value
        or bool(peers)
        or bool(role_fields)
        or bool(js_b_kw)
        or (bool(entities) and bool(wl_paths))
    )
    if not has_signal:
        return {}

    checks: list[str] = []
    if side_tag == SideTag.B_SIDE.value:
        if peers:
            checks.append(f"当前节点属 B 端管理面：核查其 API 层是否拒绝来自低权/关联 C 端入口 ({', '.join(peers[:3])}) 的会话凭据（垂直越权）")
        if role_fields:
            checks.append(f"核查当前 B 端接口的角色字段 ({', '.join(role_fields[:5])}) 是否完全依赖服务端会话校验")
        if js_b_kw:
            checks.append(f"核查前端 JS 提到的管理/子系统地址 ({', '.join(js_b_kw[:4])}) 的鉴权边界")
        if wl_paths:
            checks.append(f"核查当前 B 端免鉴权白名单 ({', '.join(wl_paths[:4])}) 是否包含敏感操作")
    else:
        if peers:
            checks.append(f"使用 C 端低权限会话验证同源 B 端入口 ({', '.join(peers[:3])}) API 层的角色校验（垂直越权）")
        if role_fields:
            checks.append(f"检查前端/响应暴露的角色字段 ({', '.join(role_fields[:5])}) 是否在 JWT/Session 或参数中可篡改")
        if js_b_kw:
            checks.append(f"核查前端 JS 残留后台路由/关键词 ({', '.join(js_b_kw[:4])}) 对应接口是否仅做前端隐藏")
        if wl_paths:
            checks.append(f"核查前端拦截器免鉴权白名单 ({', '.join(wl_paths[:4])}) 是否包含未授权敏感操作")
        if inferred_admin_paths:
            checks.append(f"按 C 端业务实体 ({', '.join(entities[:4])}) 对照核查 B 端管理/批量/导出接口权限边界")

    return {
        "is_inferred": True,
        "entities": entities,
        "candidate_admin_paths": inferred_admin_paths[:18],
        "linked_b_peers": peers,
        "candidate_b_hosts": inferred_b_hosts[:5],
        "role_fields": role_fields,
        "js_b_keywords": js_b_kw,
        "whitelist_paths": wl_paths,
        "b_side_feature_tags": b_features,
        "review_checks": checks,
    }


def _is_ip_literal(val: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(val.strip("[]"))
        return True
    except ValueError:
        return False


_STRONG_SUBGRAPH_RELS = frozenset({
    EdgeRel.SSO_LINKED.value,
    EdgeRel.C_B_HINT.value,
    EdgeRel.ENV_PAIR.value,
    EdgeRel.ORIGIN_CANDIDATE.value,
    EdgeRel.SERVICE_BOUNDARY.value,
    EdgeRel.CUSTOM_SIG_GROUP.value,
})


def build_ai_subgraphs(
    store: SQLiteAssetStore,
    project: str,
    *,
    node_ids: list[str] | None = None,
    max_groups: int = 5,
    max_nodes_per_group: int = 6,
) -> list[dict[str, Any]]:
    """Build compact connected multi-node subgraphs for cross-site AI chain reasoning.

    Supports both:
    - Manual mode (`node_ids` with 2-6 services)
    - Auto mode (connected components across explicit graph edges, non-CDN shared IPs,
      and implicit runtime `env_config_map` / endpoint / clue host references).
    """
    from urllib.parse import urlsplit as _us
    from .export import build_neighbor_profile

    all_nodes = store.list_nodes(project, include_inferred=True)
    by_id = {n["id"]: n for n in all_nodes}
    edges = store.list_edges(project)

    usable_svcs = {n["id"]: n for n in all_nodes if _is_usable_service(n)}
    if len(usable_svcs) < 2:
        return []

    svc_eps: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ip_to_svcs: dict[str, set[str]] = defaultdict(set)
    dom_to_ips: dict[str, set[str]] = defaultdict(set)
    svc_to_ips: dict[str, set[str]] = defaultdict(set)
    svc_to_certs: dict[str, set[str]] = defaultdict(set)
    svc_ref_hosts: dict[str, set[str]] = defaultdict(set)

    for e in edges:
        rel = str(e.get("rel") or "")
        src_id, dst_id = e["src_id"], e["dst_id"]
        src_n, dst_n = by_id.get(src_id), by_id.get(dst_id)
        if not src_n or not dst_n:
            continue
        if rel == EdgeRel.EXPOSES_ENDPOINT.value and src_id in usable_svcs and dst_n["kind"] == NodeKind.ENDPOINT.value:
            svc_eps[src_id].append(dst_n)
            ep_key = str(dst_n.get("canonical_key") or "")
            if "://" in ep_key:
                for token in ep_key.split():
                    if token.startswith(("http://", "https://")):
                        eh = (_us(token).hostname or "").lower()
                        if eh:
                            svc_ref_hosts[src_id].add(eh)
        elif rel == EdgeRel.SERVES.value and src_n["kind"] == NodeKind.IP.value and dst_id in usable_svcs:
            ip_to_svcs[src_id].add(dst_id)
            svc_to_ips[dst_id].add(src_id)
        elif rel == EdgeRel.RESOLVES_TO.value and src_n["kind"] == NodeKind.DOMAIN.value and dst_n["kind"] == NodeKind.IP.value:
            dom_to_ips[src_n["canonical_key"]].add(dst_id)
        elif rel == EdgeRel.PRESENTS_CERT.value and src_id in usable_svcs and dst_n["kind"] == NodeKind.CERT.value:
            svc_to_certs[src_id].add(dst_n["canonical_key"])
        elif rel == EdgeRel.DISCOVERED_BY_CLUE.value and src_id in usable_svcs and dst_n["kind"] == NodeKind.CLUE.value:
            cp = dst_n.get("props") or {}
            ct = str(cp.get("clue_type") or "")
            val = str(cp.get("value") or "").strip()
            if ct in (ClueType.ENV_HOST.value, ClueType.INTERNAL_TOPOLOGY.value) and val:
                vh = (_us(val if "://" in val else f"https://{val}").hostname or "").lower()
                if vh and "." in vh:
                    svc_ref_hosts[src_id].add(vh)

    for sid, sn in usable_svcs.items():
        host = (_us(str(sn.get("canonical_key") or "")).hostname or str((sn.get("props") or {}).get("host") or "")).lower()
        for ip_id in dom_to_ips.get(host, ()):
            ip_to_svcs[ip_id].add(sid)
            svc_to_ips[sid].add(ip_id)
        pr = sn.get("props") or {}
        fi = pr.get("frontend_intel") if isinstance(pr.get("frontend_intel"), dict) else {}
        env_map = fi.get("env_config_map") if isinstance(fi.get("env_config_map"), dict) else {}
        for v in env_map.values():
            sv = str(v or "").strip()
            if "://" in sv:
                vh = (_us(sv).hostname or "").lower()
                if vh and "." in vh:
                    svc_ref_hosts[sid].add(vh)
        for mc in (pr.get("meta_clues") or []):
            sm = str(mc or "").strip()
            if "://" in sm:
                vh = (_us(sm).hostname or "").lower()
                if vh and "." in vh:
                    svc_ref_hosts[sid].add(vh)

    svc_by_host: dict[str, dict[str, Any]] = {}
    for sid, sn in usable_svcs.items():
        h = (_us(str(sn.get("canonical_key") or "")).hostname or str((sn.get("props") or {}).get("host") or "")).lower()
        if not h:
            continue
        cur = svc_by_host.get(h)
        if not cur or int(sn.get("priority_score") or 0) > int(cur.get("priority_score") or 0):
            svc_by_host[h] = sn

    # Collect weighted candidate edges between usable services
    cand_edges: list[dict[str, Any]] = []
    seen_edge_keys: set[tuple[str, str, str]] = set()

    def _add_edge(a: str, b: str, rel: str, ev: str, weight: int) -> None:
        if a == b or a not in usable_svcs or b not in usable_svcs:
            return
        if _is_same_host_web_pair(usable_svcs[a], usable_svcs[b]):
            return
        k = (min(a, b), max(a, b), rel)
        if k in seen_edge_keys:
            return
        seen_edge_keys.add(k)
        cand_edges.append({"src_id": a, "dst_id": b, "rel": rel, "evidence": str(ev)[:120], "weight": weight})

    for e in edges:
        rel = str(e.get("rel") or "")
        if rel in _STRONG_SUBGRAPH_RELS:
            _add_edge(e["src_id"], e["dst_id"], rel, str(e.get("evidence_ref") or rel), 10)

    for ip_id, sids in ip_to_svcs.items():
        ip_node = by_id.get(ip_id)
        if not ip_node or _is_cdn_ip_node(ip_node):
            continue
        uniq = sorted(sids)
        if 2 <= len(uniq) <= 8:
            for i in range(len(uniq)):
                for j in range(i + 1, len(uniq)):
                    _add_edge(uniq[i], uniq[j], "shared_non_cdn_ip", ip_node["canonical_key"], 7)

    for sid, ref_hosts in svc_ref_hosts.items():
        for rh in ref_hosts:
            tn = svc_by_host.get(rh)
            if tn and tn["id"] != sid:
                _add_edge(sid, tn["id"], "env_config_ref", f"ref:{rh}", 9)

    all_aps = synthesize_attack_paths(store, project, limit=120)

    def _pack_group(group_ids: list[str], idx: int) -> dict[str, Any]:
        gset = set(group_ids)
        g_nodes = [usable_svcs[sid] for sid in group_ids]
        g_nodes.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
        g_edges = [
            {
                "from": usable_svcs[ce["src_id"]]["canonical_key"],
                "to": usable_svcs[ce["dst_id"]]["canonical_key"],
                "rel": ce["rel"],
                "evidence": ce["evidence"],
            }
            for ce in cand_edges
            if ce["src_id"] in gset and ce["dst_id"] in gset
        ]
        packed_nodes: list[dict[str, Any]] = []
        ip_counts: dict[str, int] = defaultdict(int)
        cert_counts: dict[str, int] = defaultdict(int)
        hdr_counts: dict[str, int] = defaultdict(int)
        auth_schemes: set[str] = set()
        for sn in g_nodes:
            prof = build_neighbor_profile(sn, endpoints=svc_eps.get(sn["id"]))
            pr = sn.get("props") or {}
            fi = pr.get("frontend_intel") if isinstance(pr.get("frontend_intel"), dict) else {}
            env_map = fi.get("env_config_map") if isinstance(fi.get("env_config_map"), dict) else {}
            if env_map:
                prof["env_config_map"] = {str(k)[:48]: str(v)[:140] for k, v in list(env_map.items())[:12]}
            sm_hints = pr.get("sourcemap_comment_hints") or []
            if sm_hints:
                prof["sourcemap_comment_hints"] = [str(x)[:120] for x in sm_hints[:5]]
            packed_nodes.append(prof)
            auth_schemes.add(str(sn.get("auth_scheme") or "unknown"))
            for ip_id in svc_to_ips.get(sn["id"], ()):
                ipn = by_id.get(ip_id)
                if ipn and not _is_cdn_ip_node(ipn):
                    ip_counts[ipn["canonical_key"]] += 1
            for ck in svc_to_certs.get(sn["id"], ()):
                cert_counts[ck] += 1
            for hk in prof.get("token_header") or []:
                hdr_counts[str(hk)] += 1

        shared_ips = [k for k, c in ip_counts.items() if c >= 2][:6]
        shared_certs = [k[:24] for k, c in cert_counts.items() if c >= 2][:6]
        shared_hdrs = [k for k, c in hdr_counts.items() if c >= 2][:6]

        base_aps = [
            {
                "pattern": ap.get("pattern"),
                "title": ap.get("title"),
                "severity": ap.get("severity"),
                "score": ap.get("score"),
                "confidence": ap.get("confidence"),
                "entry_url": ap["entry"]["url"],
                "target_url": ap["target"]["url"],
                "signals": (ap.get("signals") or [])[:4],
                "next_step": ap.get("next_step", ""),
            }
            for ap in all_aps
            if ap["entry"]["id"] in gset and ap["target"]["id"] in gset
        ][:6]

        rel_tags = sorted({e["rel"] for e in g_edges})
        avg_score = sum(int(n.get("priority_score") or 0) for n in g_nodes) / max(1, len(g_nodes))
        boundary_bonus = 15 if (auth_schemes & _WEAK_AUTH_SCHEMES) and (auth_schemes & _STRONG_AUTH_SCHEMES) else 0
        sg_score = int(round(avg_score + 12 * len(rel_tags) + boundary_bonus + 10 * len(base_aps)))
        top_hosts = [(_us(n["canonical_key"]).hostname or n["canonical_key"]) for n in g_nodes[:3]]
        return {
            "subgraph_id": f"sg-{idx}-{g_nodes[0]['id'][:8]}",
            "label": " ↔ ".join(top_hosts),
            "node_ids": [n["id"] for n in g_nodes],
            "node_urls": [n["canonical_key"] for n in g_nodes],
            "reason_tags": rel_tags,
            "score": sg_score,
            "nodes": packed_nodes,
            "edges": g_edges[:24],
            "shared_artifacts": {
                "shared_ips": shared_ips,
                "shared_certs": shared_certs,
                "shared_token_headers": shared_hdrs,
            },
            "baseline_attack_paths": base_aps,
        }

    # Manual mode: caller specified exact 2-6 service node IDs
    if node_ids:
        picked = [str(nid).strip() for nid in dict.fromkeys(node_ids) if str(nid).strip() in usable_svcs][:max(2, int(max_nodes_per_group))]
        if len(picked) < 2:
            return []
        return [_pack_group(picked, 1)]

    # Auto mode: Union-Find connected components across candidate edges
    parent: dict[str, str] = {}

    def _find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: str, b: str) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    adj: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for ce in cand_edges:
        _union(ce["src_id"], ce["dst_id"])
        adj[ce["src_id"]].append((ce["weight"], ce["dst_id"]))
        adj[ce["dst_id"]].append((ce["weight"], ce["src_id"]))

    comps: dict[str, list[str]] = defaultdict(list)
    for nid in parent:
        comps[_find(nid)].append(nid)

    cap = max(2, min(int(max_nodes_per_group), 6))
    packed: list[dict[str, Any]] = []
    for idx, members in enumerate(comps.values(), start=1):
        if len(members) < 2:
            continue
        members.sort(key=lambda sid: (-int(usable_svcs[sid].get("priority_score") or 0), usable_svcs[sid]["canonical_key"]))
        if len(members) > cap:
            # BFS from highest-value anchor choosing strongest connected neighbors
            chosen = [members[0]]
            chosen_set = {members[0]}
            while len(chosen) < cap:
                best_cand: tuple[int, int, str] | None = None
                for cid in list(chosen):
                    for w, nb in adj.get(cid, ()):
                        if nb in chosen_set:
                            continue
                        rank = (w, int(usable_svcs[nb].get("priority_score") or 0), nb)
                        if best_cand is None or rank > best_cand:
                            best_cand = rank
                if best_cand is None:
                    break
                chosen.append(best_cand[2])
                chosen_set.add(best_cand[2])
            members = chosen
        packed.append(_pack_group(members, idx))

    packed.sort(key=lambda x: (-int(x["score"]), -len(x["edges"]), x["label"]))
    return packed[: max(1, min(int(max_groups), 10))]


def compute_seed_fanout(store: SQLiteAssetStore, project: str, seed_ids: list[str]) -> dict[str, dict[str, int]]:
    """Trace `discovered_from_id` ancestry back to root seeds to quantify expansion fanout."""
    nodes = store.list_nodes(project, include_inferred=False)
    by_id = {n["id"]: n for n in nodes}
    seed_set = set(seed_ids)

    def _root_for(nid: str) -> str | None:
        cur = nid
        seen: set[str] = set()
        while cur and cur not in seen:
            if cur in seed_set:
                return cur
            seen.add(cur)
            parent = by_id.get(cur, {}).get("discovered_from_id")
            if not parent:
                return None
            cur = str(parent)
        return None

    stats: dict[str, dict[str, int]] = {}
    for sid in seed_ids:
        n = by_id.get(sid)
        if not n:
            continue
        stats[n["canonical_key"]] = {"discovered_nodes": 0, "new_services": 0, "new_endpoints": 0}

    for n in nodes:
        if n["id"] in seed_set:
            continue
        root_id = _root_for(n["id"])
        if not root_id:
            continue
        rkey = by_id[root_id]["canonical_key"]
        bucket = stats.setdefault(rkey, {"discovered_nodes": 0, "new_services": 0, "new_endpoints": 0})
        bucket["discovered_nodes"] += 1
        if n["kind"] == NodeKind.SERVICE.value:
            bucket["new_services"] += 1
        elif n["kind"] == NodeKind.ENDPOINT.value:
            bucket["new_endpoints"] += 1
    return stats


def _node_in_scope(node: dict[str, Any]) -> bool:
    if "in_scope" in node:
        return bool(node["in_scope"])
    return str(node.get("scope_status") or "") == ScopeStatus.IN_SCOPE.value


def _service_env(node: dict[str, Any]) -> str:
    host = str(node["props"].get("host") or "")
    return str(node["props"].get("env_tag") or infer_env_tag(host))


def _same_domain_family(h1: str, h2: str) -> bool:
    if not h1 or not h2 or h1 == h2:
        return False
    p1 = h1.split(".")
    p2 = h2.split(".")
    return len(p1) >= 2 and len(p2) >= 2 and p1[-2:] == p2[-2:]
