"""Report, graph JSON, formula-safe CSV, loop_samples JSON, and run diff exporters."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from pathlib import Path
from typing import Any

from .db.sqlite_store import SQLiteAssetStore
from .models import LivenessTier, NodeKind, ScopeStatus, utc_now_iso

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe_cell(val: Any) -> str:
    text = str(val if val is not None else "")
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def export_graph_json(store: SQLiteAssetStore, project: str, out_path: str | Path) -> dict[str, Any]:
    payload = {
        "schema_version": "1.0",
        "exported_at": utc_now_iso(),
        "project": project,
        "nodes": store.list_nodes(project),
        "edges": store.list_edges(project),
        "clusters": store.list_clusters(project),
        "changes": store.list_changes(project),
    }
    Path(out_path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def export_csv(store: SQLiteAssetStore, project: str, out_path: str | Path) -> int:
    services = store.list_nodes(project, NodeKind.SERVICE)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "canonical_key",
            "scope_status",
            "lifecycle",
            "liveness_tier",
            "http_substate",
            "baseline_mode",
            "block_layer",
            "status_class",
            "asset_category",
            "side_tag",
            "auth_scheme",
            "is_shadow_candidate",
            "legacy_score",
            "scan_decision",
            "triage_status",
            "is_representative",
            "priority_score",
            "priority_reasons",
            "title",
            "tech",
        ]
    )
    for n in services:
        props = n["props"]
        writer.writerow(
            [
                csv_safe_cell(n["canonical_key"]),
                csv_safe_cell(n["scope_status"]),
                csv_safe_cell(n["lifecycle"]),
                csv_safe_cell(n["liveness_tier"]),
                csv_safe_cell(props.get("http_substate", "")),
                csv_safe_cell(n["baseline_mode"]),
                csv_safe_cell(props.get("block_layer", "")),
                csv_safe_cell(n["status_class"]),
                csv_safe_cell(n.get("asset_category", "unknown")),
                csv_safe_cell(n.get("side_tag", "unknown")),
                csv_safe_cell(n.get("auth_scheme", "unknown")),
                csv_safe_cell(n.get("is_shadow_candidate", False)),
                csv_safe_cell(n.get("legacy_score", 0)),
                csv_safe_cell(n["scan_decision"]),
                csv_safe_cell(n.get("triage_status", "untriaged")),
                csv_safe_cell(n["is_representative"]),
                csv_safe_cell(n["priority_score"]),
                csv_safe_cell(";".join(n["priority_reasons"])),
                csv_safe_cell(props.get("title", "")),
                csv_safe_cell(",".join(props.get("tech") or [])),
            ]
        )
    Path(out_path).write_text("\ufeff" + buf.getvalue(), encoding="utf-8")
    return len(services)


_WHITEBOX_ADMIN_ERR_KW = ("admin", "role", "permission", "forbidden", "super", "privilege", "管理员", "权限", "超级", "后台")


def _summarize_frontend_whitebox(props: dict[str, Any]) -> dict[str, Any]:
    fi = props.get("frontend_intel") if isinstance(props.get("frontend_intel"), dict) else {}
    auth_prof = fi.get("auth_profile") if isinstance(fi.get("auth_profile"), dict) else {}
    err_dict = [e for e in (fi.get("error_code_dict") or []) if isinstance(e, dict)]
    admin_errs = [
        e for e in err_dict
        if any(kw in f"{e.get('code', '')} {e.get('msg', '')}".lower() for kw in _WHITEBOX_ADMIN_ERR_KW)
    ]
    return {
        "whitelist_paths": list(auth_prof.get("whitelist_paths") or [])[:15],
        "token_storage": list(auth_prof.get("token_storage") or [])[:5],
        "token_header": list(auth_prof.get("token_header") or [])[:5],
        "env_config_map": dict(fi.get("env_config_map") or {}),
        "error_code_count": len(err_dict),
        "admin_error_codes": admin_errs[:10],
        "callback_params": list(fi.get("callback_params") or [])[:15],
        "sdk_count": len(fi.get("sdk_inventory") or []),
        "is_microapp_entry": bool(props.get("is_microapp_entry", False)),
    }


def build_neighbor_profile(
    node: dict[str, Any],
    *,
    endpoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compact (~350-500B) high-signal profile of a related service for multi-node & neighbor AI reasoning."""
    from urllib.parse import urlsplit as _us

    props = node.get("props") or {}
    fi = props.get("frontend_intel") if isinstance(props.get("frontend_intel"), dict) else {}
    auth_prof = fi.get("auth_profile") if isinstance(fi.get("auth_profile"), dict) else {}
    env_map = fi.get("env_config_map") if isinstance(fi.get("env_config_map"), dict) else {}
    env_hosts: list[str] = []
    for v in env_map.values():
        sv = str(v or "")
        if "://" in sv:
            h = (_us(sv).hostname or "").lower()
            if h and h not in env_hosts:
                env_hosts.append(h)
        if len(env_hosts) >= 8:
            break
    top_eps: list[dict[str, Any]] = []
    for ep in (endpoints or [])[:6]:
        ep_props = ep.get("props") or {}
        top_eps.append({
            "method": ep_props.get("method", "ANY"),
            "path": str(ep_props.get("path_template") or "")[:100],
            "params": [str(p)[:32] for p in (ep_props.get("param_names") or [])][:6],
        })
    sk = props.get("storage_key_names") if isinstance(props.get("storage_key_names"), dict) else {}
    return {
        "id": str(node.get("id") or ""),
        "url": str(node.get("canonical_key") or ""),
        "priority_score": int(node.get("priority_score") or 0),
        "liveness_tier": node.get("liveness_tier"),
        "status_class": node.get("status_class"),
        "asset_category": node.get("asset_category"),
        "side_tag": node.get("side_tag"),
        "auth_scheme": node.get("auth_scheme"),
        "block_layer": props.get("block_layer", "none"),
        "cors_risk_hint": props.get("cors_risk_hint", ""),
        "is_shadow_candidate": bool(node.get("is_shadow_candidate", False)),
        "title": str(props.get("spa_rendered_title") or props.get("title") or "")[:120],
        "whitelist_paths": [str(x)[:80] for x in (auth_prof.get("whitelist_paths") or [])][:6],
        "callback_params": [str(x)[:40] for x in (fi.get("callback_params") or [])][:6],
        "token_storage": [str(x)[:40] for x in (auth_prof.get("token_storage") or [])][:4],
        "token_header": [str(x)[:40] for x in (auth_prof.get("token_header") or [])][:4],
        "storage_key_names": {
            "localStorage": [str(k)[:40] for k in (sk.get("localStorage") or [])][:10],
            "sessionStorage": [str(k)[:40] for k in (sk.get("sessionStorage") or [])][:10],
        } if (sk.get("localStorage") or sk.get("sessionStorage")) else {},
        "verified_origins_count": len(props.get("verified_origins") or []),
        "version_auth_gap": bool(props.get("version_auth_gap", False)),
        "b_side_feature_tags": list(props.get("b_side_feature_tags") or [])[:6],
        "env_config_hosts": env_hosts,
        "top_endpoints": top_eps,
    }


def build_service_context_pack(
    node: dict[str, Any],
    *,
    endpoints: list[dict[str, Any]] | None = None,
    c_b_peers: list[str] | None = None,
    env_peers: list[str] | None = None,
    owner_peers: list[str] | None = None,
    neighbor_profiles: list[dict[str, Any]] | None = None,
    recent_js_diff: dict[str, Any] | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
    auth_fields: list[str] | None = None,
    b_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """Build a structured Schema v3.1 context pack with high-signal relational fields ordered first to survive truncation."""
    from .correlate import build_c_to_b_checklist
    props = node.get("props") or {}
    ep_samples: list[dict[str, Any]] = []
    for ep in (endpoints or [])[:30]:
        ep_props = ep.get("props") or {}
        ep_samples.append({
            "method": ep_props.get("method", "ANY"),
            "path_template": ep_props.get("path_template", ""),
            "param_names": list(ep_props.get("param_names") or [])[:12],
            "auth_hint": ep_props.get("auth_hint", ""),
            "is_inferred": bool(ep.get("is_inferred", False)),
        })
    return {
        "schema_version": "3.1",
        # Core posture + relational/attack-path fields FIRST so prompt slicing never drops them
        "liveness_tier": node.get("liveness_tier"),
        "baseline_mode": node.get("baseline_mode"),
        "block_layer": props.get("block_layer", "none"),
        "status_class": node.get("status_class"),
        "scan_decision": node.get("scan_decision"),
        "asset_category": node.get("asset_category"),
        "side_tag": node.get("side_tag"),
        "auth_scheme": node.get("auth_scheme"),
        "is_shadow_candidate": bool(node.get("is_shadow_candidate", False)),
        "tarpit_suspected": bool(props.get("tarpit_suspected", False)),
        "legacy_score": int(node.get("legacy_score") or 0),
        "priority_score": int(node.get("priority_score") or 0),
        "priority_reasons": list(node.get("priority_reasons") or []),
        "title": props.get("spa_rendered_title") or props.get("title", ""),
        "tech": list(props.get("tech") or []),
        "cors_risk_hint": props.get("cors_risk_hint", ""),
        "version_auth_gap": bool(props.get("version_auth_gap", False)),
        "version_coexistence": list(props.get("version_coexistence") or []),
        "version_status_map": dict(props.get("version_status_map") or {}),
        "verified_origins": list(props.get("verified_origins") or [])[:10],
        "console_harvest_sources": list(props.get("console_harvest_sources") or []),
        "attack_paths": list(attack_paths or [])[:10],
        "neighbor_profiles": list(neighbor_profiles or [])[:6],
        "c_b_linked_peers": sorted(set(c_b_peers or []))[:10],
        "env_pair_peers": sorted(set(env_peers or []))[:10],
        "owner_match_peers": sorted(set(owner_peers or []))[:10],
        "c_to_b_checklist": build_c_to_b_checklist(
            node,
            endpoints=endpoints,
            c_b_peers=c_b_peers,
            auth_fields=auth_fields,
            b_keywords=b_keywords,
        ),
        "frontend_whitebox_summary": _summarize_frontend_whitebox(props),
        "b_side_feature_tags": list(props.get("b_side_feature_tags") or []),
        "js_secret_hints": list(props.get("js_secret_hints") or [])[:15],
        "internetdb_vulns": list(props.get("internetdb_vulns") or props.get("vulns") or [])[:25],
        "allow_methods": list(props.get("allow_methods") or []),
        "proxy_profile": dict(props.get("proxy_profile") or {}),
        "customization_evidence": list(props.get("customization_evidence") or [])[:15],
        "sourcemap_first_party_sources": list(props.get("sourcemap_first_party_sources") or [])[:30],
        "sourcemap_comment_hints": list(props.get("sourcemap_comment_hints") or [])[:15],
        "sourcemap_blind_hit": bool(props.get("sourcemap_blind_hit", False)),
        "meta_clues": list(props.get("meta_clues") or [])[:20],
        "frontend_routes": list(props.get("frontend_routes") or [])[:30],
        "endpoints_sample": ep_samples,
        "frontend_intel": dict(props.get("frontend_intel") or {}),
        "recent_js_diff": dict(recent_js_diff or {}),
        "ai_analysis": dict(props.get("ai_analysis") or {}),
    }


def export_loop_samples(
    store: SQLiteAssetStore,
    project: str,
    out_path: str | Path,
    *,
    min_score: int = 0,
    only_representatives: bool = True,
) -> list[dict[str, Any]]:
    """Export loosely coupled TrafficSample-compatible JSON array enriched with Schema v2.0 `context_pack`."""
    all_nodes = store.list_nodes(project, include_inferred=True)
    by_id = {n["id"]: n for n in all_nodes}
    edges = store.list_edges(project)

    svc_endpoints: dict[str, list[dict[str, Any]]] = {}
    cb_peers: dict[str, list[str]] = {}
    env_peers: dict[str, list[str]] = {}
    owner_peers: dict[str, list[str]] = {}
    svc_auth_fields: dict[str, list[str]] = {}
    svc_b_keywords: dict[str, list[str]] = {}
    for e in edges:
        rel = e.get("rel")
        src, dst = by_id.get(e["src_id"]), by_id.get(e["dst_id"])
        if not src or not dst:
            continue
        if rel == "exposes_endpoint" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.ENDPOINT.value:
            svc_endpoints.setdefault(src["id"], []).append(dst)
        elif rel == "discovered_by_clue" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.CLUE.value:
            dp = dst.get("props") or {}
            ct = str(dp.get("clue_type") or "")
            val = str(dp.get("value") or "").strip()
            if ct == "auth_field_hint" and val:
                svc_auth_fields.setdefault(src["id"], []).append(val)
            elif ct == "b_side_keyword" and val:
                svc_b_keywords.setdefault(src["id"], []).append(val)
        elif rel in ("c_b_hint", "sso_linked"):
            cb_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            cb_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel == "env_pair":
            env_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            env_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel == "owner_match":
            owner_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            owner_peers.setdefault(dst["id"], []).append(src["canonical_key"])

    from .correlate import synthesize_attack_paths

    all_attack_paths = synthesize_attack_paths(store, project, limit=60)
    svc_attack_paths: dict[str, list[dict[str, Any]]] = {}
    for ap in all_attack_paths:
        e_id = ap["entry"]["id"]
        t_id = ap["target"]["id"]
        svc_attack_paths.setdefault(e_id, []).append(ap)
        if t_id != e_id:
            svc_attack_paths.setdefault(t_id, []).append(ap)

    services = [n for n in all_nodes if n["kind"] == NodeKind.SERVICE.value]
    services.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
    samples: list[dict[str, Any]] = []
    for idx, n in enumerate(services, start=1):
        if n["scope_status"] != ScopeStatus.IN_SCOPE.value:
            continue
        if only_representatives and not n["is_representative"]:
            continue
        if n["priority_score"] < min_score:
            continue
        if n["liveness_tier"] == LivenessTier.UNREACHABLE.value:
            continue
        reasons = ",".join(n["priority_reasons"])
        ctx_pack = build_service_context_pack(
            n,
            endpoints=svc_endpoints.get(n["id"]),
            c_b_peers=cb_peers.get(n["id"]),
            env_peers=env_peers.get(n["id"]),
            owner_peers=owner_peers.get(n["id"]),
            attack_paths=svc_attack_paths.get(n["id"]),
            auth_fields=svc_auth_fields.get(n["id"]),
            b_keywords=svc_b_keywords.get(n["id"]),
        )
        samples.append(
            {
                "sample_id": f"ag-{idx:03d}",
                "method": "GET",
                "url": n["canonical_key"],
                "role": "anonymous",
                "headers": {},
                "body": "",
                "response_status": n["props"].get("http_status"),
                "response_snippet": f"tier={n['liveness_tier']}; class={n['status_class']}; score={n['priority_score']}; reasons={reasons}",
                "context_pack": ctx_pack,
            }
        )
    Path(out_path).write_text(json.dumps(samples, ensure_ascii=False, indent=2), encoding="utf-8")
    return samples


def _build_verification_hypotheses(
    pattern: str,
    entry_node: dict[str, Any],
    target_node: dict[str, Any],
    ctx: dict[str, Any],
    ap: dict[str, Any] | None = None,
) -> list[str]:
    """Generate deterministic, actionable verification hypotheses for AI / analyst handoff."""
    hyps: list[str] = []
    e_url = entry_node["canonical_key"]
    t_url = target_node["canonical_key"]
    if ap and ap.get("next_step"):
        hyps.append(str(ap["next_step"]))
    if pattern == "verified_origin_bypass":
        origins = ctx.get("verified_origins") or []
        if origins:
            o0 = origins[0].get("ip") if isinstance(origins[0], dict) else origins[0]
            hyps.append(f"使用 Host/SNI={e_url} 直连源站 IP {o0}，确认是否绕过 CDN/WAF 并暴露额外端口。")
    elif pattern == "openapi_or_sourcemap_surface":
        if ctx.get("js_secret_hints"):
            hyps.append(f"核查 {e_url} 中检出的 {len(ctx['js_secret_hints'])} 条脱敏密钥线索所属服务与权限边界。")
        if ctx.get("sourcemap_comment_hints"):
            hyps.append(f"审计 {e_url} SourceMap 注释线索（TODO/INTERNAL/BYPASS）对应的接口与逻辑。")
        wl = (ctx.get("frontend_whitebox_summary") or {}).get("whitelist_paths") or []
        if wl:
            hyps.append(f"验证前端免鉴权白名单路径（示例：{', '.join(wl[:3])}）是否在后端缺失鉴权。")
    elif pattern == "api_version_downgrade":
        vers = ctx.get("version_coexistence") or []
        hyps.append(f"对比 {e_url} 共存版本 {vers[:4]} 的鉴权与校验差异，测试旧版接口是否绕过新版限制。")
    elif pattern == "c_to_b_vertical_bridge":
        hyps.append(f"用低权 C 端会话访问 {t_url} 的管理/批量/导出端点，验证后端 API 是否严格校验角色。")
    elif pattern == "nonprod_mirrors_prod":
        hyps.append(f"先在弱防护测试入口 {e_url} 摸清接口/认证差异，再于授权范围内核查生产 {t_url}。")
    elif pattern == "cors_or_bare_entry":
        if ctx.get("cors_risk_hint"):
            hyps.append(f"核查 {e_url} 跨源策略（{ctx['cors_risk_hint']}）是否允许携带凭据读取敏感响应。")
    if not hyps:
        hyps.append(f"核查 {e_url} 的鉴权边界、高危端点与默认配置（优先级 {ctx.get('priority_score', 0)}）。")
    return hyps[:5]


def _compact_context_pack(ctx: dict[str, Any]) -> dict[str, Any]:
    """Shrink Schema v3.0 context_pack from ~13 KB down to ~2-3 KB for multi-target AI prompts."""
    wb = ctx.get("frontend_whitebox_summary") or {}
    eps = [
        {"m": e.get("method", "ANY"), "p": e.get("path_template", ""), "q": list(e.get("param_names") or [])[:6]}
        for e in (ctx.get("endpoints_sample") or [])[:12]
    ]
    fi = ctx.get("frontend_intel") or {}
    env_keys = sorted((fi.get("env_config_map") or {}).keys())[:15]
    sec_brief = [
        {"kind": h.get("kind"), "severity": h.get("severity"), "snippet": str(h.get("snippet") or "")[:90]}
        for h in (ctx.get("js_secret_hints") or [])[:6]
        if isinstance(h, dict)
    ]
    return {
        "schema_version": "3.0-compact",
        "liveness_tier": ctx.get("liveness_tier"),
        "status_class": ctx.get("status_class"),
        "asset_category": ctx.get("asset_category"),
        "side_tag": ctx.get("side_tag"),
        "auth_scheme": ctx.get("auth_scheme"),
        "priority_score": ctx.get("priority_score"),
        "priority_reasons": list(ctx.get("priority_reasons") or [])[:6],
        "tech": list(ctx.get("tech") or [])[:8],
        "allow_methods": list(ctx.get("allow_methods") or [])[:8],
        "cors_risk_hint": ctx.get("cors_risk_hint", ""),
        "verified_origins": list(ctx.get("verified_origins") or [])[:5],
        "whitelist_paths": list(wb.get("whitelist_paths") or [])[:10],
        "env_config_keys": env_keys,
        "sourcemap_comment_hints": list(ctx.get("sourcemap_comment_hints") or [])[:6],
        "js_secret_hints": sec_brief,
        "version_coexistence": list(ctx.get("version_coexistence") or [])[:5],
        "endpoints_top": eps,
        "c_b_peers": list(ctx.get("c_b_linked_peers") or [])[:5],
        "env_peers": list(ctx.get("env_pair_peers") or [])[:5],
    }


def build_ai_handoff_bundle(
    store: SQLiteAssetStore,
    project: str,
    *,
    limit: int = 30,
    min_score: int = 0,
    pattern: str | None = None,
    exclude_false_positive: bool = True,
    compact: bool = False,
) -> dict[str, Any]:
    """Build Schema v3.1 live AI/loop_pentest handoff bundle ranked by attack paths + context packs."""
    from .correlate import compute_expansion_funnel, synthesize_attack_paths
    from .guardrail import redact_secrets

    all_nodes = store.list_nodes(project, include_inferred=True)
    by_id = {n["id"]: n for n in all_nodes}
    edges = store.list_edges(project)

    svc_endpoints: dict[str, list[dict[str, Any]]] = {}
    cb_peers: dict[str, list[str]] = {}
    env_peers: dict[str, list[str]] = {}
    owner_peers: dict[str, list[str]] = {}
    svc_auth_fields: dict[str, list[str]] = {}
    svc_b_keywords: dict[str, list[str]] = {}
    for e in edges:
        rel = e.get("rel")
        src, dst = by_id.get(e["src_id"]), by_id.get(e["dst_id"])
        if not src or not dst:
            continue
        if rel == "exposes_endpoint" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.ENDPOINT.value:
            svc_endpoints.setdefault(src["id"], []).append(dst)
        elif rel == "discovered_by_clue" and src["kind"] == NodeKind.SERVICE.value and dst["kind"] == NodeKind.CLUE.value:
            dp = dst.get("props") or {}
            if dp.get("clue_noise"):
                continue
            ct = str(dp.get("clue_type") or "")
            val = str(dp.get("value") or "").strip()
            if ct == "auth_field_hint" and val:
                svc_auth_fields.setdefault(src["id"], []).append(val)
            elif ct == "b_side_keyword" and val:
                svc_b_keywords.setdefault(src["id"], []).append(val)
        elif rel in ("c_b_hint", "sso_linked"):
            cb_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            cb_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel == "env_pair":
            env_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            env_peers.setdefault(dst["id"], []).append(src["canonical_key"])
        elif rel == "owner_match":
            owner_peers.setdefault(src["id"], []).append(dst["canonical_key"])
            owner_peers.setdefault(dst["id"], []).append(src["canonical_key"])

    def _is_false_positive(node: dict[str, Any]) -> bool:
        vfb = [x for x in ((node.get("props") or {}).get("verification_feedback") or []) if isinstance(x, dict)]
        return bool(vfb and str(vfb[-1].get("verdict") or "") == "false_positive")

    def _pack_for(node: dict[str, Any], aps_for_node: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return build_service_context_pack(
            node,
            endpoints=svc_endpoints.get(node["id"]),
            c_b_peers=cb_peers.get(node["id"]),
            env_peers=env_peers.get(node["id"]),
            owner_peers=owner_peers.get(node["id"]),
            attack_paths=aps_for_node,
            auth_fields=svc_auth_fields.get(node["id"]),
            b_keywords=svc_b_keywords.get(node["id"]),
        )

    eff_limit = max(1, min(int(limit), 100))
    all_aps = synthesize_attack_paths(store, project, limit=120)
    if pattern:
        all_aps = [a for a in all_aps if str(a.get("pattern") or "") == pattern]

    targets: list[dict[str, Any]] = []
    covered_ids: set[str] = set()
    for ap in all_aps:
        eid = ap["entry"]["id"]
        tid = ap["target"]["id"]
        en = by_id.get(eid)
        tn = by_id.get(tid) or en
        if not en or not tn:
            continue
        if exclude_false_positive and (_is_false_positive(en) or _is_false_positive(tn)):
            continue
        score = int(ap.get("score") or 0)
        if score < min_score:
            continue
        covered_ids.add(eid)
        covered_ids.add(tid)
        ctx = _pack_for(en, [ap])
        pat = str(ap.get("pattern") or "")
        targets.append({
            "target_id": ap["id"],
            "source_kind": "attack_path",
            "pattern": pat,
            "title": ap.get("title", ""),
            "severity": ap.get("severity", "medium"),
            "score": score,
            "confidence": int(ap.get("confidence") or 75),
            "entry_url": en["canonical_key"],
            "target_url": tn["canonical_key"],
            "hops": ap.get("hops") or [],
            "signals": ap.get("signals") or [],
            "verification_hypotheses": _build_verification_hypotheses(pat, en, tn, ctx, ap),
            "evidence_pointers": {
                "entry_node_id": en["id"],
                "target_node_id": tn["id"],
                "endpoint_count": len(svc_endpoints.get(en["id"], [])),
                "internal_dns_leaks": [s for s in (ap.get("signals") or []) if "dns_leak" in s or "sample=" in s][:5],
            },
            "feedback_endpoint": f"/api/v1/nodes/{en['id']}/verification-feedback",
            "context_pack": _compact_context_pack(ctx) if compact else ctx,
        })
        if len(targets) >= eff_limit:
            break

    # Backfill remaining slots with high-signal representative services not already covered by an attack path
    if not pattern and len(targets) < eff_limit:
        rem_svcs = [
            n for n in all_nodes
            if n["kind"] == NodeKind.SERVICE.value
            and n.get("in_scope")
            and n.get("is_representative")
            and n["id"] not in covered_ids
            and n.get("lifecycle") != "suppressed"
            and n.get("liveness_tier") in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value)
            and not (n.get("props") or {}).get("tarpit_suspected")
            and not (exclude_false_positive and _is_false_positive(n))
            and int(n.get("priority_score") or 0) >= min_score
        ]
        rem_svcs.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
        for sn in rem_svcs:
            ctx = _pack_for(sn, [])
            targets.append({
                "target_id": f"svc:{sn['id'][:12]}",
                "source_kind": "high_signal_service",
                "pattern": "standalone_alive",
                "title": f"高信号存活代表服务 ({sn.get('liveness_tier')})",
                "severity": "medium" if int(sn.get("priority_score") or 0) < 60 else "high",
                "score": int(sn.get("priority_score") or 0),
                "confidence": int(sn.get("confidence") or 80),
                "entry_url": sn["canonical_key"],
                "target_url": sn["canonical_key"],
                "hops": [],
                "signals": list(sn.get("priority_reasons") or [])[:8],
                "verification_hypotheses": _build_verification_hypotheses("standalone_alive", sn, sn, ctx),
                "evidence_pointers": {
                    "entry_node_id": sn["id"],
                    "target_node_id": sn["id"],
                    "endpoint_count": len(svc_endpoints.get(sn["id"], [])),
                },
                "feedback_endpoint": f"/api/v1/nodes/{sn['id']}/verification-feedback",
                "context_pack": _compact_context_pack(ctx) if compact else ctx,
            })
            if len(targets) >= eff_limit:
                break

    bundle = {
        "schema_version": "3.1-compact" if compact else "3.1",
        "project": project,
        "compact": bool(compact),
        "expansion_funnel": compute_expansion_funnel(store, project),
        "target_count": len(targets),
        "targets": targets,
    }
    return json.loads(redact_secrets(json.dumps(bundle, ensure_ascii=False)))


def export_report_md(store: SQLiteAssetStore, project: str, out_path: str | Path) -> str:
    nodes = store.list_nodes(project)
    edges = store.list_edges(project)
    clusters = store.list_clusters(project)
    changes = store.list_changes(project)
    services = [n for n in nodes if n["kind"] == NodeKind.SERVICE.value]
    alive_services = [n for n in services if n["liveness_tier"] != LivenessTier.UNREACHABLE.value]
    biz_clusters = [c for c in clusters if not c["is_generic_default"]]
    generic_clusters = [c for c in clusters if c["is_generic_default"]]

    kind_cnt = Counter(n["kind"] for n in nodes)
    live_cnt = Counter(n["liveness_tier"] for n in services)
    cls_cnt = Counter(n["status_class"] for n in services)
    scope_cnt = Counter(n["scope_status"] for n in nodes)
    ratio = (len(alive_services) / len(biz_clusters)) if biz_clusters else 0.0

    lines = [
        f"# `asset_graph` 资产展开与降噪报告 · {project}",
        "",
        f"> 生成时间：{utc_now_iso()}",
        "",
        "## 1. 降噪漏斗摘要",
        "",
        "| 指标 | 数量 |",
        "|---|---:|",
        f"| 图节点总数 | {len(nodes)} |",
        f"| 关系边总数 | {len(edges)} |",
        f"| 服务节点 (`service`) | {len(services)}（存活 {len(alive_services)}） |",
        f"| 业务指纹簇（非黑名单） | {len(biz_clusters)}（压缩比 `{ratio:.2f}:1`） |",
        f"| 通用默认页簇（防误合并隔离） | {len(generic_clusters)} |",
        f"| 授权范围分布 | `in_scope={scope_cnt['in_scope']}` / `out_of_scope_clue={scope_cnt['out_of_scope_clue']}` / `denied={scope_cnt['denied']}` |",
        f"| 节点类型分布 | {', '.join(f'`{k}={v}`' for k, v in sorted(kind_cnt.items()))} |",
        "",
        "### 存活分级与响应分类",
        "",
        f"- **liveness_tier**: {', '.join(f'`{k}={v}`' for k, v in sorted(live_cnt.items())) or '-'}",
        f"- **status_class**: {', '.join(f'`{k}={v}`' for k, v in sorted(cls_cnt.items())) or '-'}",
        "",
        "## 2. Top 高优先级代表资产（可解释原因）",
        "",
        "| 分数 | 服务 | 存活 | 分类 | 决策 | 代表 | 理由 |",
        "|---:|---|---|---|---|---|---|",
    ]
    for n in sorted(services, key=lambda x: (-x["priority_score"], x["canonical_key"]))[:25]:
        lines.append(
            f"| {n['priority_score']} | `{n['canonical_key']}` | `{n['liveness_tier']}` | "
            f"`{n['status_class']}` | `{n['scan_decision']}` | {'YES' if n['is_representative'] else 'no'} | "
            f"{', '.join(n['priority_reasons']) or '-'} |"
        )

    out_clues = [n for n in nodes if n["scope_status"] == ScopeStatus.OUT_OF_SCOPE_CLUE.value]
    if out_clues:
        lines += ["", "## 3. 越界线索（只记不扫，供人工确认扩权）", ""]
        for n in out_clues[:20]:
            lines.append(f"- `{n['kind']}`: `{n['canonical_key']}`（来源: `{', '.join(n['source_set'])}`）")

    if changes:
        lines += ["", "## 4. 变更事件摘要", ""]
        for ch in changes[:20]:
            lines.append(f"- **[{ch['severity']}]** `{ch['change_type']}`: {ch['summary']}")

    lines.append("")
    text = "\n".join(lines)
    Path(out_path).write_text(text, encoding="utf-8")
    return text


def diff_stores(old_db: str | Path, new_db: str | Path, project: str) -> dict[str, list[str]]:
    old_s = SQLiteAssetStore(old_db)
    new_s = SQLiteAssetStore(new_db)
    try:
        old_keys = {f"{n['kind']}:{n['canonical_key']}" for n in old_s.list_nodes(project)}
        new_keys = {f"{n['kind']}:{n['canonical_key']}" for n in new_s.list_nodes(project)}
        return {
            "added": sorted(new_keys - old_keys),
            "removed": sorted(old_keys - new_keys),
        }
    finally:
        old_s.close()
        new_s.close()


def export_targets_txt(store: SQLiteAssetStore, project: str, out_path: str | Path, *, mode: str = "urls") -> str:
    """Export clean newline-delimited targets (`urls` for httpx/nuclei/katana, `domains` for dnsx/naabu)."""
    lines: list[str] = []
    if mode == "domains":
        for n in store.list_nodes(project, NodeKind.DOMAIN):
            if n.get("in_scope", True) or n.get("scope_status") == ScopeStatus.IN_SCOPE.value:
                lines.append(str(n["canonical_key"]))
    else:
        for n in store.list_nodes(project, NodeKind.SERVICE):
            if n.get("liveness_tier") in ("biz_alive", "auth_gated"):
                lines.append(str(n["canonical_key"]))
    text = "\n".join(sorted(set(lines))) + ("\n" if lines else "")
    Path(out_path).write_text(text, encoding="utf-8")
    return text
