"""Optional Celery task for headless Playwright SPA dynamic rendering (queue: spa_render)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import (
    ClueType,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScanStatus,
    ScopeStatus,
    StatusClass,
    normalize_clue_key,
    normalize_endpoint_key,
    normalize_js_url,
)
from ..plugins.spa_renderer import is_playwright_available, render_spa_page
from .common import _scope_from_project, celery_app, get_store
from .scan import recorrelate_task


def select_spa_candidates(store: Any, project_id: str, max_services: int = 10) -> tuple[list[dict[str, Any]], int, int]:
    """Select high-entropy SPA candidates: `spa_shell` first, then `biz_alive` with 0 endpoints & empty routes."""
    nodes = store.list_nodes(project_id, include_inferred=False)
    edges = store.list_edges(project_id)
    ep_counts: dict[str, int] = {}
    for e in edges:
        if e.get("rel") == EdgeRel.EXPOSES_ENDPOINT.value:
            ep_counts[e["src_id"]] = ep_counts.get(e["src_id"], 0) + 1

    spa_shells: list[dict[str, Any]] = []
    alive_zero_ep: list[dict[str, Any]] = []
    for n in nodes:
        if n["kind"] != NodeKind.SERVICE.value or not n.get("in_scope"):
            continue
        if n.get("lifecycle") == "suppressed":
            continue
        pr = n.get("props") or {}
        if pr.get("tarpit_suspected") or pr.get("spa_rendered_at"):
            continue
        if str(n.get("status_class") or "") == StatusClass.SPA_SHELL.value:
            spa_shells.append(n)
        elif (
            str(n.get("liveness_tier") or "") == LivenessTier.BIZ_ALIVE.value
            and ep_counts.get(n["id"], 0) == 0
            and not (pr.get("frontend_routes") or [])
        ):
            alive_zero_ep.append(n)

    spa_shells.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
    alive_zero_ep.sort(key=lambda x: (-int(x.get("priority_score") or 0), x["canonical_key"]))
    combined = (spa_shells + alive_zero_ep)[: max(1, min(int(max_services), 30))]
    return combined, len(spa_shells), len(alive_zero_ep)


@celery_app.task(name="asset_graph.worker.spa_render_task")
def spa_render_task(
    run_id: str,
    project_id: str,
    max_services: int = 10,
    capture_screenshot: bool = False,
) -> dict[str, Any]:
    """Render SPA shells in isolated Chromium (`worker-spa`) to harvest dynamic XHR/JS/routes/storage key names."""
    store = get_store()
    proj = store.get_project(project_id)
    if not proj:
        store.update_scan_run(
            run_id,
            status=ScanStatus.FAILED,
            finished_at=datetime.now(timezone.utc).isoformat(),
            error_summary="project not found",
        )
        return {"error": "project_not_found"}

    if not is_playwright_available():
        msg = "playwright_not_installed: deploy worker-spa (docker compose --profile spa up -d --build worker-spa)"
        store.update_scan_run(
            run_id,
            status=ScanStatus.FAILED,
            finished_at=datetime.now(timezone.utc).isoformat(),
            error_summary=msg,
            stats={"source": "spa_render", "available": False},
        )
        return {"available": False, "error": "playwright_not_installed"}

    store.update_scan_run(
        run_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.now(timezone.utc).isoformat(),
        stats={"source": "spa_render"},
    )

    guard = AssetScopeGuard(_scope_from_project(proj))
    proxy_url = str((proj.get("policy_json") or {}).get("proxy_url") or "").strip() or None
    cands, shell_total, zero_ep_total = select_spa_candidates(store, project_id, max_services=max_services)

    rendered = 0
    errors = 0
    xhr_ep_added = 0
    js_added = 0
    now_iso = datetime.now(timezone.utc).isoformat()
    last_error = ""

    for svc in cands:
        url = svc["canonical_key"]
        try:
            res = render_spa_page(
                url,
                guard=guard,
                proxy_url=proxy_url,
                timeout_sec=20,
                max_xhr=80,
                max_js=40,
                capture_screenshot=bool(capture_screenshot),
            )
        except Exception as exc:
            errors += 1
            last_error = f"{type(exc).__name__}: {exc}"[:180]
            continue

        if not res.get("ok"):
            errors += 1
            last_error = str(res.get("error") or "render_failed")[:180]
            continue

        rendered += 1
        ep_new_here = 0
        for rec in res.get("xhr_endpoints") or []:
            ep_url = str(rec.get("url") or "")
            ep_path = str(rec.get("path") or "/")
            ep_method = str(rec.get("method") or "GET").upper()
            ep_params = list(rec.get("param_names") or [])
            if not ep_url or guard.classify_url(ep_url) != ScopeStatus.IN_SCOPE:
                continue
            ekey, ptmpl, pnames = normalize_endpoint_key(url, ep_path, ep_method)
            eid, is_new = store.upsert_node(
                project_id,
                NodeKind.ENDPOINT,
                ekey,
                scope_status=ScopeStatus.IN_SCOPE,
                source="playwright_xhr",
                props_patch={
                    "method": ep_method,
                    "path_template": ptmpl,
                    "param_names": sorted(set(pnames + ep_params)),
                    "xhr_status": rec.get("status"),
                },
            )
            store.upsert_edge(project_id, svc["id"], eid, EdgeRel.EXPOSES_ENDPOINT, "playwright_xhr", url[:80])
            if is_new:
                xhr_ep_added += 1
                ep_new_here += 1

        for raw_js in res.get("loaded_js_urls") or []:
            njs = normalize_js_url(str(raw_js))
            if not njs:
                continue
            jscope = guard.classify_url(njs)
            if jscope == ScopeStatus.DENIED:
                continue
            jid, j_new = store.upsert_node(
                project_id,
                NodeKind.JS_ASSET,
                njs,
                scope_status=jscope,
                source="playwright_js",
                props_patch={"parent_service": url, "discovered_by": "playwright"},
            )
            store.upsert_edge(project_id, svc["id"], jid, EdgeRel.LOADS_JS, "playwright_js", url[:80])
            if j_new:
                js_added += 1

        for ext_host in (res.get("blocked_external_hosts") or [])[:15]:
            cid, _ = store.upsert_node(
                project_id,
                NodeKind.CLUE,
                normalize_clue_key(ClueType.THIRD_PARTY_SDK, ext_host),
                scope_status=ScopeStatus.OUT_OF_SCOPE_CLUE,
                source="playwright_spa",
                props_patch={"clue_type": ClueType.THIRD_PARTY_SDK.value, "value": ext_host},
            )
            store.upsert_edge(project_id, svc["id"], cid, EdgeRel.DISCOVERED_BY_CLUE, "playwright_spa", url[:80])

        sp = svc.get("props") or {}
        fi = dict(sp.get("frontend_intel") or {}) if isinstance(sp.get("frontend_intel"), dict) else {}
        win_cfg = res.get("window_config_keys") or {}
        if win_cfg:
            merged_env = dict(fi.get("env_config_map") or {})
            for k, v in win_cfg.items():
                if k not in merged_env:
                    merged_env[k] = redact_secrets(str(v))[:200]
            fi["env_config_map"] = dict(list(merged_env.items())[:80])

        link_routes: list[str] = []
        for lk in res.get("rendered_links") or []:
            lp = urlsplit(str(lk)).path
            if lp and lp.startswith("/") and lp not in link_routes:
                link_routes.append(lp[:120])

        patch: dict[str, Any] = {
            "spa_rendered_at": now_iso,
            "spa_xhr_count": len(res.get("xhr_endpoints") or []),
            "spa_xhr_new": ep_new_here,
            "spa_rendered_title": res.get("rendered_title", ""),
            "storage_key_names": res.get("storage_key_names") or {"localStorage": [], "sessionStorage": []},
            "spa_nav_mode": res.get("nav_mode", ""),
            "spa_forms_count": len(res.get("forms") or []),
            "spa_blocked_writes": len(res.get("blocked_writes") or []),
            "spa_blocked_media": int(res.get("blocked_media_count") or 0),
        }
        if fi:
            patch["frontend_intel"] = fi
        if link_routes:
            patch["frontend_routes"] = sorted(set(list(sp.get("frontend_routes") or []) + link_routes))[:120]

        shot_b64 = str(res.get("screenshot_b64") or "")
        if capture_screenshot and shot_b64:
            try:
                jpg_bytes = base64.b64decode(shot_b64)
                sha, _rel, _raw_sz, _zst_sz = store.raw_store.put(jpg_bytes, content_type="image/jpeg")
                patch["spa_screenshot_sha256"] = sha
            except Exception:
                pass

        store.upsert_node(project_id, NodeKind.SERVICE, url, props_patch=patch)

    if rendered or xhr_ep_added or js_added:
        recorrelate_task.delay(project_id)

    stats = {
        "source": "spa_render",
        "available": True,
        "spa_shell_pool": shell_total,
        "alive_zero_ep_pool": zero_ep_total,
        "selected": len(cands),
        "rendered": rendered,
        "errors": errors,
        "xhr_ep_added": xhr_ep_added,
        "js_added": js_added,
        "last_error": last_error,
    }
    store.update_scan_run(
        run_id,
        status=ScanStatus.COMPLETED,
        finished_at=datetime.now(timezone.utc).isoformat(),
        stats=stats,
    )
    return stats
