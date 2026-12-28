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


def build_service_context_pack(
    node: dict[str, Any],
    *,
    endpoints: list[dict[str, Any]] | None = None,
    c_b_peers: list[str] | None = None,
    env_peers: list[str] | None = None,
    owner_peers: list[str] | None = None,
    recent_js_diff: dict[str, Any] | None = None,
    attack_paths: list[dict[str, Any]] | None = None,
    auth_fields: list[str] | None = None,
    b_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """Build a structured Schema v3.0 context pack for AI triage and `loop_pentest`."""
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
        "schema_version": "3.0",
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
        "title": props.get("title", ""),
        "tech": list(props.get("tech") or []),
        "allow_methods": list(props.get("allow_methods") or []),
        "cors_risk_hint": props.get("cors_risk_hint", ""),
        "proxy_profile": dict(props.get("proxy_profile") or {}),
        "customization_evidence": list(props.get("customization_evidence") or [])[:15],
        "frontend_intel": dict(props.get("frontend_intel") or {}),
        "frontend_whitebox_summary": _summarize_frontend_whitebox(props),
        "frontend_routes": list(props.get("frontend_routes") or [])[:30],
        "sourcemap_first_party_sources": list(props.get("sourcemap_first_party_sources") or [])[:30],
        "sourcemap_comment_hints": list(props.get("sourcemap_comment_hints") or [])[:15],
        "sourcemap_blind_hit": bool(props.get("sourcemap_blind_hit", False)),
        "js_secret_hints": list(props.get("js_secret_hints") or [])[:15],
        "b_side_feature_tags": list(props.get("b_side_feature_tags") or []),
        "console_harvest_sources": list(props.get("console_harvest_sources") or []),
        "meta_clues": list(props.get("meta_clues") or [])[:20],
        "verified_origins": list(props.get("verified_origins") or [])[:10],
        "internetdb_vulns": list(props.get("internetdb_vulns") or props.get("vulns") or [])[:25],
        "version_coexistence": list(props.get("version_coexistence") or []),
        "version_status_map": dict(props.get("version_status_map") or {}),
        "version_auth_gap": bool(props.get("version_auth_gap", False)),
        "endpoints_sample": ep_samples,
        "c_b_linked_peers": sorted(set(c_b_peers or []))[:10],
        "env_pair_peers": sorted(set(env_peers or []))[:10],
        "owner_match_peers": sorted(set(owner_peers or []))[:10],
        "recent_js_diff": dict(recent_js_diff or {}),
        "attack_paths": list(attack_paths or [])[:10],
        "c_to_b_checklist": build_c_to_b_checklist(
            node,
            endpoints=endpoints,
            c_b_peers=c_b_peers,
            auth_fields=auth_fields,
            b_keywords=b_keywords,
        ),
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
