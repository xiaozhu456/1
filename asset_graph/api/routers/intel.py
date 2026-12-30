"""CLI tools, AI triage, free intel/dorks, multi-engine mapping, and deep discovery routes."""

from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query

from ...db.pg_store import PGAssetStore
from ...models import NodeKind, ScanStatus, normalize_domain
from ...worker import (
    ai_chain_task,
    ai_triage_task,
    build_pivot_candidates,
    cli_tool_task,
    console_harvest_task,
    free_intel_task,
    multi_mapping_task,
    origin_verify_task,
    spa_render_task,
)
from ..auth import require_admin
from ..deps import get_store
from ..schemas import AiChainReq, CliToolRunReq, FreeIntelRunReq, LlmProbeReq, MultiMappingReq, PivotRunReq

router = APIRouter()


# ---- Optional Go CLI Recon Tools ----
@router.get("/api/v1/tools")
def list_cli_tools(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ...plugins.cli_scanners import detect_cli_tools

    return detect_cli_tools()


@router.post("/api/v1/projects/{pid}/tools/run")
def run_cli_tool(pid: str, req: CliToolRunReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ...plugins.cli_scanners import detect_cli_tools

    tool = req.tool.strip().lower()
    if tool not in ("subfinder", "naabu", "katana", "udp", "fingerprintx", "gau", "httpx"):
        raise HTTPException(status_code=400, detail="tool must be subfinder, naabu, katana, udp, fingerprintx, gau, or httpx")
    tools = detect_cli_tools()
    if tool != "udp" and not tools.get(tool, {}).get("available"):
        raise HTTPException(status_code=400, detail=f"{tool} binary is not installed in container")
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    mode = "passive_only" if tool in ("subfinder", "gau") else "incremental"
    run_id = store.create_scan_run(pid, mode=mode, trigger_type="manual")
    task = cli_tool_task.delay(run_id, pid, tool, req.target.strip(), {"ports": req.ports, "depth": req.depth}, bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "tool": tool}


# ---- AI Triage & LLM Connectivity ----
@router.post("/api/v1/projects/{pid}/ai-triage")
def trigger_ai_triage(
    pid: str,
    top_n: int = Query(10, ge=1, le=30),
    node_id: str | None = Query(None),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="passive_only", trigger_type="manual")
    store.update_scan_run(run_id, status="pending", stats={"source": "ai_triage", "top_n": top_n, "node_id": node_id})
    task = ai_triage_task.delay(pid, top_n=top_n, node_id=node_id, skip_analyzed=False, run_id=run_id)
    return {"run_id": run_id, "task_id": task.id, "project_id": pid, "top_n": top_n, "node_id": node_id}


def _resolve_llm_probe_cfg(store: PGAssetStore, req: LlmProbeReq) -> tuple[str, str, str]:
    src = store.get_source("llm_triage", redact_creds=False) or {}
    cfg = src.get("config_json") or {}
    saved_key = str((src.get("credentials_json") or {}).get("api_key") or "").strip()
    saved_base = str(cfg.get("api_base") or cfg.get("base_url") or os.environ.get("AG_LLM_API_BASE") or "https://api.openai.com/v1").strip()
    saved_model = str(cfg.get("model") or os.environ.get("AG_LLM_MODEL") or "gpt-4o-mini").strip()

    raw_key = req.api_key.strip()
    if not raw_key or set(raw_key) <= {"*", "•"} or "***" in raw_key:
        eff_key = saved_key or os.environ.get("AG_LLM_API_KEY", "").strip()
    else:
        eff_key = raw_key
    eff_base = (req.api_base.strip() or saved_base).rstrip("/")
    for suffix in ("/chat/completions", "/models"):
        if eff_base.endswith(suffix):
            eff_base = eff_base[: -len(suffix)].rstrip("/")
    eff_model = req.model.strip() or saved_model

    parsed = urlparse(eff_base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="接口地址必须以 http:// 或 https:// 开头")
    host = parsed.hostname.strip().lower()
    if host == "169.254.169.254":
        raise HTTPException(status_code=400, detail="禁止访问云元数据地址 169.254.169.254")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local:
            raise HTTPException(status_code=400, detail="禁止访问链路本地地址 (169.254.0.0/16)")
    except ValueError:
        pass
    return eff_base, eff_key, eff_model


@router.post("/api/v1/ai-triage/models")
def list_llm_models(req: LlmProbeReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    eff_base, eff_key, _ = _resolve_llm_probe_cfg(get_store(), req)
    headers = {"Accept": "application/json", "User-Agent": "asset-graph/0.2"}
    if eff_key:
        headers["Authorization"] = f"Bearer {eff_key}"
    http_req = urllib.request.Request(f"{eff_base}/models", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(http_req, timeout=10) as resp:
            raw = resp.read(2 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = (exc.read(512) or b"").decode("utf-8", errors="replace")
        raise HTTPException(status_code=502, detail=f"获取模型列表失败 (HTTP {exc.code}): {body[:160]}")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"无法连接模型服务：{type(exc).__name__}: {exc}")

    items_raw = data.get("data") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    seen: set[str] = set()
    models: list[dict[str, Any]] = []
    for item in items_raw or []:
        if isinstance(item, str):
            mid = item.strip()
            meta: dict[str, Any] = {}
        elif isinstance(item, dict):
            mid = str(item.get("id") or item.get("name") or "").strip()
            meta = item
        else:
            continue
        if not mid or mid in seen:
            continue
        seen.add(mid)
        ctx_len = meta.get("context_length") or meta.get("max_model_len") or meta.get("context_window") or None
        models.append({
            "id": mid,
            "owned_by": str(meta.get("owned_by") or "")[:40],
            "context_length": int(ctx_len) if str(ctx_len).isdigit() else None,
        })
    models.sort(key=lambda x: x["id"].lower())
    return {"ok": True, "api_base": eff_base, "count": len(models), "models": models}


@router.post("/api/v1/ai-triage/test")
def test_llm_connection(req: LlmProbeReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    eff_base, eff_key, eff_model = _resolve_llm_probe_cfg(get_store(), req)
    headers = {"Content-Type": "application/json", "User-Agent": "asset-graph/0.2"}
    if eff_key:
        headers["Authorization"] = f"Bearer {eff_key}"
    payload = {
        "model": eff_model,
        "messages": [{"role": "user", "content": "reply ok"}],
        "max_tokens": 8,
        "temperature": 0,
    }
    http_req = urllib.request.Request(
        f"{eff_base}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(http_req, timeout=15) as resp:
            raw = resp.read(512 * 1024)
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = (exc.read(512) or b"").decode("utf-8", errors="replace")
        raise HTTPException(status_code=502, detail=f"检测失败 (HTTP {exc.code}): {body[:160]}")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"连接失败：{type(exc).__name__}: {exc}")
    latency_ms = int((time.perf_counter() - t0) * 1000)
    reply = str((((data.get("choices") or [{}])[0].get("message") or {}).get("content")) or "").strip()[:80]
    return {"ok": True, "model": eff_model, "latency_ms": latency_ms, "reply": reply}


@router.get("/api/v1/ai-triage/status")
def ai_triage_status(_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    src = store.get_source("llm_triage", redact_creds=False) or {}
    cfg = src.get("config_json") or {}
    src_key = str((src.get("credentials_json") or {}).get("api_key") or "").strip()
    if src.get("enabled") and src_key:
        return {
            "configured": True,
            "source": "settings",
            "enabled": True,
            "api_base": str(cfg.get("api_base") or cfg.get("base_url") or "https://api.openai.com/v1"),
            "model": str(cfg.get("model") or "gpt-4o-mini"),
        }
    env_key = os.environ.get("AG_LLM_API_KEY", "").strip()
    if env_key:
        return {
            "configured": True,
            "source": "env",
            "enabled": True,
            "api_base": os.environ.get("AG_LLM_API_BASE", "https://api.openai.com/v1"),
            "model": os.environ.get("AG_LLM_MODEL", "gpt-4o-mini"),
        }
    return {
        "configured": False,
        "source": "offline",
        "enabled": bool(src.get("enabled")),
        "api_base": str(cfg.get("api_base") or cfg.get("base_url") or "https://api.openai.com/v1"),
        "model": str(cfg.get("model") or "gpt-4o-mini"),
    }


@router.get("/api/v1/projects/{pid}/ai-triage/results")
def ai_triage_results(
    pid: str,
    limit: int = Query(30, ge=1, le=100),
    hide_low_signal: bool = Query(True),
    _user: dict[str, Any] = Depends(require_admin),
) -> list[dict[str, Any]]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    rows = []
    for n in store.list_nodes(pid, NodeKind.SERVICE):
        pr = n.get("props") or {}
        ai = pr.get("ai_analysis")
        if not isinstance(ai, dict) or not ai.get("summary"):
            continue
        score = int(n.get("priority_score") or 0)
        tier = str(n.get("liveness_tier") or "")
        if hide_low_signal and (pr.get("tarpit_suspected") or (score < 20 and tier not in ("biz_alive", "auth_gated"))):
            continue
        rows.append({
            "id": n["id"],
            "url": n["canonical_key"],
            "priority_score": score,
            "liveness_tier": n.get("liveness_tier"),
            "status_class": n.get("status_class"),
            "ai_analysis": ai,
        })
    rows.sort(key=lambda x: (x["priority_score"], str(x["ai_analysis"].get("analyzed_at") or "")), reverse=True)
    return rows[:limit]


# ---- Free Keyless Intel & Local Search Dorks ----
@router.get("/api/v1/projects/{pid}/dorks")
def get_project_dorks(pid: str, domain: str = Query(""), _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ...plugins.free_intel import build_dork_queries

    store = get_store()
    proj = store.get_project(pid)
    if not proj:
        raise HTTPException(status_code=404, detail="project not found")
    domains: list[str] = []
    if domain.strip():
        d = normalize_domain(domain.lstrip("*."))
        if d:
            domains.append(d)
    else:
        for h in (proj.get("allowed_hosts") or []):
            s = str(h).strip()
            if s.startswith("*."):
                d = normalize_domain(s[2:])
                if d and d not in domains:
                    domains.append(d)
            elif s and not s.startswith(("http://", "https://")):
                d = normalize_domain(s)
                if d and "." in d and d not in domains:
                    domains.append(d)
        if not domains:
            for n in store.list_nodes(pid, NodeKind.DOMAIN):
                if n.get("in_scope"):
                    parts = n["canonical_key"].split(".")
                    if len(parts) >= 2:
                        d = ".".join(parts[-2:])
                        if d not in domains:
                            domains.append(d)
        domains = domains[:5]
    items: list[dict[str, str]] = []
    for dom in domains:
        for q in build_dork_queries(dom):
            items.append({**q, "domain": dom})
    return {"domains": domains, "items": items}


@router.post("/api/v1/projects/{pid}/free-intel/run")
def run_free_intel(pid: str, req: FreeIntelRunReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    src = req.source.strip().lower()
    if src not in ("internetdb", "urlscan", "otx_pdns"):
        raise HTTPException(status_code=400, detail="source must be internetdb, urlscan, or otx_pdns")
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="passive_only", trigger_type="manual")
    task = free_intel_task.delay(run_id, pid, src, req.target.strip(), bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "source": src}


# ---- Multi-Engine Mapping Expansion ----
@router.get("/api/v1/projects/{pid}/mapping/queries")
def preview_mapping_queries(
    pid: str,
    intent_type: str = Query("domain", pattern="^(domain|cert|favicon|title|ip|raw)$"),
    value: str = Query(""),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    from ...plugins.mapping import MAPPING_PLUGINS, build_mapping_queries

    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    queries = build_mapping_queries(intent_type, value) if value.strip() else {}
    sources = {s["plugin_key"]: s for s in store.list_sources(redact_creds=True)}
    engines = []
    for pk in MAPPING_PLUGINS:
        s = sources.get(pk) or {}
        creds = s.get("credentials_json") or {}
        has_key = bool(creds.get("api_key")) or bool(s.get("has_api_key")) or bool(s.get("configured"))
        engines.append({
            "plugin_key": pk,
            "enabled": bool(s.get("enabled")),
            "has_key": has_key,
            "daily_quota": s.get("daily_quota", 0),
            "used_today": s.get("used_today", 0),
            "query": queries.get(pk, ""),
        })
    return {"intent_type": intent_type, "value": value, "engines": engines}


@router.post("/api/v1/projects/{pid}/mapping/expand")
def expand_mapping_multi(pid: str, req: MultiMappingReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    if req.intent_type not in ("domain", "cert", "favicon", "title", "ip", "raw"):
        raise HTTPException(status_code=400, detail="invalid intent_type")
    if not req.value.strip():
        raise HTTPException(status_code=400, detail="value is required")
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="pivot_mapping", trigger_type="manual")
    task = multi_mapping_task.delay(run_id, pid, req.plugins, req.intent_type, req.value.strip(), bool(req.auto_enqueue))
    return {"run_id": run_id, "task_id": task.id, "plugins": req.plugins or ["__all__"], "intent_type": req.intent_type}


# ---- v2.3 Deep Discovery Endpoints (M2/M3/M4/M5) ----
@router.post("/api/v1/projects/{pid}/origin/verify")
def trigger_origin_verify(pid: str, domain: str | None = Query(None), _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
    store.update_scan_run(run_id, status=ScanStatus.PENDING, stats={"source": "origin_verify"})
    task = origin_verify_task.delay(run_id, pid, domain)
    return {"run_id": run_id, "task_id": task.id}


@router.get("/api/v1/projects/{pid}/pivot/candidates")
def list_pivot_candidates(pid: str, limit: int = Query(12, ge=1, le=30), _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    return {"items": build_pivot_candidates(store, pid, limit=limit)}


@router.post("/api/v1/projects/{pid}/pivot/run")
def run_pivot_candidates(pid: str, req: PivotRunReq, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    selected = (req.candidates or [])[:5]
    if not selected:
        raise HTTPException(status_code=400, detail="candidates required")
    runs: list[dict[str, Any]] = []
    for c in selected:
        it = str(c.get("intent_type") or "").strip().lower()
        val = str(c.get("value") or "").strip()
        if it not in ("favicon", "title", "cert", "domain", "ip", "raw") or not val:
            continue
        rid = store.create_scan_run(pid, mode="pivot_mapping", trigger_type="manual")
        t = multi_mapping_task.delay(rid, pid, req.plugins, it, val, False)
        runs.append({"run_id": rid, "task_id": t.id, "intent_type": it, "value": val})
    return {"queued": len(runs), "runs": runs}


@router.post("/api/v1/projects/{pid}/console/harvest")
def trigger_console_harvest(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
    store.update_scan_run(run_id, status=ScanStatus.PENDING, stats={"source": "console_harvest"})
    task = console_harvest_task.delay(run_id, pid)
    return {"run_id": run_id, "task_id": task.id}


# ---- Optional Playwright SPA Dynamic Renderer ----
@router.get("/api/v1/projects/{pid}/spa-status")
def get_spa_status(pid: str, _user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    from ...plugins.spa_renderer import get_spa_runtime_status
    from ...tasks.spa import select_spa_candidates

    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    rt = get_spa_runtime_status()
    _, shell_cnt, zero_ep_cnt = select_spa_candidates(store, pid, max_services=30)
    rendered_cnt = sum(
        1 for n in store.list_nodes(pid, NodeKind.SERVICE)
        if n.get("in_scope") and (n.get("props") or {}).get("spa_rendered_at")
    )
    return {
        **rt,
        "spa_shell_count": shell_cnt,
        "alive_zero_ep_count": zero_ep_cnt,
        "spa_rendered_count": rendered_cnt,
    }


@router.post("/api/v1/projects/{pid}/spa-render")
def trigger_spa_render(
    pid: str,
    max_services: int = Query(10, ge=1, le=30),
    capture_screenshot: bool = Query(False),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    from ...plugins.spa_renderer import get_spa_runtime_status

    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    rt = get_spa_runtime_status()
    if not rt.get("available"):
        raise HTTPException(
            status_code=503,
            detail="worker-spa 未上线或 Playwright 未安装（请运行 docker compose --profile spa up -d --build worker-spa）",
        )
    run_id = store.create_scan_run(pid, mode="incremental", trigger_type="manual")
    store.update_scan_run(
        run_id,
        status=ScanStatus.PENDING,
        stats={"source": "spa_render", "max_services": max_services, "capture_screenshot": capture_screenshot},
    )
    task = spa_render_task.delay(run_id, pid, max_services=max_services, capture_screenshot=capture_screenshot)
    return {"run_id": run_id, "task_id": task.id, "max_services": max_services, "capture_screenshot": capture_screenshot}


# ---- Multi-Node Subgraph AI Chain Analysis ----
@router.post("/api/v1/projects/{pid}/ai-chain-analysis")
def trigger_ai_chain_analysis(
    pid: str,
    req: AiChainReq,
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    clean_ids = [str(x).strip() for x in (req.node_ids or []) if str(x).strip()][:6]
    if req.mode == "manual" and len(clean_ids) < 2:
        raise HTTPException(status_code=400, detail="手动串联模式至少需要选择 2 个服务节点")
    run_id = store.create_scan_run(pid, mode="passive_only", trigger_type="manual")
    store.update_scan_run(
        run_id,
        status=ScanStatus.PENDING,
        stats={"source": "ai_chain", "mode": req.mode, "node_ids": clean_ids, "max_groups": req.max_groups},
    )
    task = ai_chain_task.delay(run_id, pid, mode=req.mode, node_ids=clean_ids, max_groups=req.max_groups)
    return {"run_id": run_id, "task_id": task.id, "mode": req.mode, "node_count": len(clean_ids), "max_groups": req.max_groups}


@router.get("/api/v1/projects/{pid}/ai-chain-results")
def get_ai_chain_results(
    pid: str,
    limit: int = Query(20, ge=1, le=50),
    _user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    store = get_store()
    if not store.get_project(pid):
        raise HTTPException(status_code=404, detail="project not found")
    runs = store.list_scan_runs(pid, limit=40)
    url_to_id: dict[str, str] = {}
    for n in store.list_nodes(pid, NodeKind.SERVICE):
        url_to_id[str(n["canonical_key"])] = str(n["id"])
    items: list[dict[str, Any]] = []
    latest_run: dict[str, Any] | None = None
    for r in runs:
        st = r.get("stats") or {}
        if st.get("source") != "ai_chain":
            continue
        if latest_run is None:
            latest_run = {
                "run_id": r["id"],
                "status": r["status"],
                "mode": st.get("mode", "auto"),
                "subgraphs_analyzed": st.get("subgraphs_analyzed", 0),
                "total_chains": st.get("total_chains", 0),
                "modes": st.get("modes") or {},
                "created_at": r.get("created_at"),
                "finished_at": r.get("finished_at"),
                "error_summary": r.get("error_summary") or "",
            }
        for sg in (st.get("results") or []):
            for ch in (sg.get("chains") or []):
                seq = list(ch.get("node_sequence") or [])
                entry_url = seq[0] if seq else ""
                items.append({
                    **ch,
                    "run_id": r["id"],
                    "subgraph_id": sg.get("subgraph_id"),
                    "subgraph_label": sg.get("label"),
                    "reason_tags": sg.get("reason_tags") or [],
                    "shared_artifacts": sg.get("shared_artifacts") or {},
                    "chain_summary": sg.get("chain_summary") or "",
                    "mode": sg.get("mode") or "heuristic",
                    "model": sg.get("model") or "",
                    "analyzed_at": sg.get("analyzed_at") or r.get("finished_at") or "",
                    "entry_node_id": url_to_id.get(entry_url, (sg.get("node_ids") or [""])[0]),
                })
                if len(items) >= limit:
                    break
            if len(items) >= limit:
                break
        if len(items) >= limit:
            break
    return {
        "project_id": pid,
        "latest_run": latest_run,
        "total": len(items),
        "node_url_to_id": url_to_id,
        "items": items,
    }
