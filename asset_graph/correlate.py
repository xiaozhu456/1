"""Correlation engine: env_pair, origin_candidate, cert_owner_match, service_boundary, SSO, C<->B, pivot_queries, and v2.0-lean priority scoring."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .db.sqlite_store import SQLiteAssetStore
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
        if (by_id.get(infra_id, {}).get("props") or {}).get("cdn_waf_vendor"):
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
            if hip["props"].get("cdn_waf_vendor"):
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
        in_sids = [sid for sid in set(sids) if _node_in_scope(by_id.get(sid, {}))]
        if cert_id not in high_fanout_infra and len(in_sids) >= 2:
            pair_groups.append((f"cert:{by_id[cert_id]['canonical_key'][:12]}", in_sids, 85))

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
            segs = [seg for seg in pt.split("/") if seg]
            if segs:
                pfx = "/" + "/".join(segs[:2]) if len(segs) >= 2 and segs[0].lower() in ("api", "v1", "v2", "v3") else "/" + segs[0]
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

    for cn in c_side_services:
        c_clues = service_clues.get(cn["id"], [])
        c_iss = set(cn["props"].get("jwt_issuers") or [])
        c_certs = {c["id"] for c in svc_to_certs.get(cn["id"], ())}
        c_err = str(cn["props"].get("error_shape_sig") or "") if cn["props"].get("error_shape_deviation") else ""
        if any(cl["props"].get("clue_type") in (ClueType.B_SIDE_KEYWORD.value, ClueType.AUTH_FIELD_HINT.value) for cl in c_clues):
            cb_services.add(cn["id"])
        c_pfxs = {
            p for p in (list((cn["props"].get("proxy_profile") or {}).get("route_prefixes") or []) + [
                str(cl["props"].get("value") or "") for cl in c_clues if cl["props"].get("clue_type") == ClueType.API_PREFIX.value
            ])
            if p and p not in ("/", "/api") and len(p) >= 4
        }
        for bn in b_side_services:
            if bn["id"] == cn["id"]:
                continue
            if str(cn["props"].get("host") or "").lower() == str(bn["props"].get("host") or "").lower() and cn["props"].get("port") == bn["props"].get("port"):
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
            elif _same_domain_family(str(cn["props"].get("host") or ""), str(bn["props"].get("host") or "")):
                store.upsert_edge(project, cn["id"], bn["id"], EdgeRel.C_B_HINT, "correlate", "domain_family", confidence=70)
                cb_services.add(cn["id"])
                cb_services.add(bn["id"])
                cb_hints_added += 1
            b_iss = set(bn["props"].get("jwt_issuers") or [])
            b_certs = {c["id"] for c in svc_to_certs.get(bn["id"], ())}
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
    }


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
