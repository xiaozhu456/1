"""Shared Celery application, config constants, Redis/store helpers, and scope utilities."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import redis
from celery import Celery
from celery.schedules import crontab

from ..db.pg_store import PGAssetStore
from ..models import NodeKind, ScopeConfig, normalize_domain

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
RULES_PATH = Path(os.environ.get("RULES_PATH", "/data/rules/signatures.yaml"))
RAW_ROOT = os.environ.get("RAW_ROOT", "/data/raw")
EXPORT_ROOT = os.environ.get("EXPORT_ROOT", "/data/exports")
CRON_CATCHUP_MAX_AGE_HOURS = float(os.environ.get("AG_CRON_CATCHUP_HOURS", "24"))
CRON_CATCHUP_PACE_SECONDS = int(os.environ.get("AG_CRON_CATCHUP_PACE_SECONDS", "180"))

celery_app = Celery(
    "asset_graph",
    broker=REDIS_URL,
    backend=REDIS_URL,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"visibility_timeout": 900},
    task_routes={
        "asset_graph.worker.run_scan_task": {"queue": "io_probe"},
        "asset_graph.worker.cli_tool_task": {"queue": "io_probe"},
        "asset_graph.worker.origin_verify_task": {"queue": "io_probe"},
        "asset_graph.worker.console_harvest_task": {"queue": "io_probe"},
        "asset_graph.worker.js_enrich_task": {"queue": "io_probe"},
        "asset_graph.worker.sourcemap_harvest_task": {"queue": "io_probe"},
        "asset_graph.worker.spa_render_task": {"queue": "spa_render"},
        "asset_graph.worker.free_intel_task": {"queue": "passive_api"},
        "asset_graph.worker.passive_expand_task": {"queue": "passive_api"},
        "asset_graph.worker.pivot_mapping_task": {"queue": "passive_api"},
        "asset_graph.worker.multi_mapping_task": {"queue": "passive_api"},
        "asset_graph.worker.recorrelate_task": {"queue": "cpu_parse"},
        "asset_graph.worker.ai_triage_task": {"queue": "cpu_parse"},
        "asset_graph.worker.ai_chain_task": {"queue": "cpu_parse"},
        "asset_graph.worker.dispatch_notifications_task": {"queue": "notify"},
        "asset_graph.worker.dispatch_daily_digest_task": {"queue": "notify"},
        "asset_graph.worker.scheduler_tick_task": {"queue": "notify"},
        "asset_graph.worker.gc_raw_task": {"queue": "notify"},
    },
    beat_schedule={
        "cron-scheduler-tick": {
            "task": "asset_graph.worker.scheduler_tick_task",
            "schedule": 60.0,
        },
        "daily-digest-dispatch": {
            "task": "asset_graph.worker.dispatch_daily_digest_task",
            "schedule": crontab(hour=1, minute=0),
        },
        "raw-blob-gc": {
            "task": "asset_graph.worker.gc_raw_task",
            "schedule": crontab(hour=3, minute=30),
        },
    },
)


def _worker_attr(name: str, default: Any) -> Any:
    """Resolve symbol through `asset_graph.worker` if loaded so test patches on `worker` take effect."""
    mod = sys.modules.get("asset_graph.worker")
    return getattr(mod, name, default) if mod is not None else default


def _redis_client() -> redis.Redis:
    return redis.Redis.from_url(REDIS_URL, decode_responses=True)


def get_redis() -> redis.Redis:
    fn = _worker_attr("_redis_client", _redis_client)
    return fn()


def get_store() -> PGAssetStore:
    cls = _worker_attr("PGAssetStore", PGAssetStore)
    raw_root = _worker_attr("RAW_ROOT", RAW_ROOT)
    return cls(raw_root)


def publish_run_event(run_id: str, event: dict[str, Any]) -> None:
    try:
        r = get_redis()
        r.publish(f"ag:run:{run_id}:events", json.dumps(event, ensure_ascii=False))
    except Exception:
        pass


def _scope_from_project(proj: dict[str, Any]) -> ScopeConfig:
    policy = dict(proj.get("policy_json") or {})
    eff_qps = max(1, int(proj.get("max_qps", 5)))
    return ScopeConfig(
        project=str(proj["id"]),
        allowed_hosts=tuple(proj.get("allowed_hosts") or ()),
        allowed_cidrs=tuple(proj.get("allowed_cidrs") or ()),
        denied_hosts=tuple(proj.get("denied_hosts") or ()),
        allowed_ports=() if proj.get("allowed_ports") is None else tuple(int(p) for p in proj["allowed_ports"]),
        allow_private_ips=bool(proj.get("allow_private_ips", False)),
        verify_tls=bool(proj.get("verify_tls", True)),
        max_qps=eff_qps,
        global_max_qps=eff_qps if eff_qps <= 2 else max(eff_qps, eff_qps * 2),
        per_host_max_qps=eff_qps,
        user_agent=str(policy.get("user_agent") or "asset-graph/0.2 (authorized-inventory)"),
        max_requests_per_service=int(proj.get("max_requests_per_service", 40)),
        max_total_requests=int(proj.get("max_daily_requests", 8000)),
        max_depth=int(proj.get("max_depth", 2)),
        max_js_files_per_service=int(policy.get("max_js_files", 15)),
        raw_retention_days=int(proj.get("raw_retention_days", 30)),
        parse_sourcemap_meta=bool(policy.get("parse_sourcemap_meta", True)),
        enable_inferred_hints=bool(policy.get("enable_inferred_hints", False)),
        check_version_coexistence=bool(policy.get("check_version_coexistence", True)),
        policy_json=policy,
    )


def _rules_file() -> Path:
    rules_path = Path(_worker_attr("RULES_PATH", RULES_PATH))
    if rules_path.exists():
        return rules_path
    return Path(__file__).resolve().parent.parent / "rules" / "signatures.yaml"


_AUTO_REENTRY_PREFIXES = (
    "naabu_",
    "katana_",
    "cli_auto_",
    "mapping_auto_",
    "urlscan_auto_",
    "idb_auto_",
    "otx_auto_",
    "passive_auto_",
    "env_config_auto_",
    "gau_auto_",
)


def _is_primary_completed_scan(existing_frontier: list[dict[str, Any]], res: dict[str, Any]) -> bool:
    if res.get("status") != "completed":
        return False
    # Prevent infinite loops: never re-chain from runs spawned by auto-chained tool/intel/mapping outputs.
    if any(str(f.get("trigger_reason") or "").startswith(_AUTO_REENTRY_PREFIXES) for f in (existing_frontier or [])):
        return False
    return True


def _should_auto_chain_cli(proj: dict[str, Any], existing_frontier: list[dict[str, Any]], res: dict[str, Any]) -> bool:
    if not bool((proj.get("policy_json") or {}).get("auto_cli_tools", True)):
        return False
    return _is_primary_completed_scan(existing_frontier, res)


def _passive_in_scope(dom: str, proj: dict[str, Any]) -> bool:
    denied = any(
        dom == p or (p.startswith("*.") and (dom == p[2:] or dom.endswith("." + p[2:])))
        for p in (proj.get("denied_hosts") or [])
    )
    if denied:
        return False
    return any(
        p.strip() == "*" or dom == p or (p.startswith("*.") and (dom == p[2:] or dom.endswith("." + p[2:])))
        for p in (proj.get("allowed_hosts") or [])
    )


def _project_root_domains_for_intel(store: PGAssetStore, proj: dict[str, Any], explicit_target: str = "") -> list[str]:
    if explicit_target.strip():
        out = []
        for raw in explicit_target.replace(",", "\n").split():
            d = normalize_domain(raw.lstrip("*."))
            if d and d not in out:
                out.append(d)
        return out
    raw_roots: list[str] = []
    for h in (proj.get("allowed_hosts") or []):
        s = str(h).strip()
        if s.startswith("*."):
            d = normalize_domain(s[2:])
            if d and d not in raw_roots:
                raw_roots.append(d)
        elif s and not s.startswith(("http://", "https://")):
            d = normalize_domain(s)
            if d and "." in d and d not in raw_roots:
                raw_roots.append(d)
    raw_roots.sort(key=len)
    roots: list[str] = []
    for d in raw_roots:
        if any(d == r or d.endswith("." + r) for r in roots):
            continue
        roots.append(d)
    if not roots:
        for n in store.list_nodes(proj["id"], NodeKind.DOMAIN):
            if n.get("in_scope"):
                parts = n["canonical_key"].split(".")
                if len(parts) >= 2:
                    d = ".".join(parts[-2:])
                    if d not in roots:
                        roots.append(d)
    return roots[:10]
