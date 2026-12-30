"""Modular Celery task package split out from `asset_graph.worker`."""

from __future__ import annotations

from .ai import ai_chain_task, ai_triage_task
from .cli_tools import cli_tool_task
from .common import (
    CRON_CATCHUP_MAX_AGE_HOURS,
    CRON_CATCHUP_PACE_SECONDS,
    EXPORT_ROOT,
    RAW_ROOT,
    REDIS_URL,
    RULES_PATH,
    _AUTO_REENTRY_PREFIXES,
    _is_primary_completed_scan,
    _passive_in_scope,
    _project_root_domains_for_intel,
    _redis_client,
    _rules_file,
    _scope_from_project,
    _should_auto_chain_cli,
    celery_app,
    get_redis,
    get_store,
    publish_run_event,
)
from .deep import (
    console_harvest_task,
    js_enrich_task,
    origin_verify_task,
    sourcemap_harvest_task,
)
from .intel import free_intel_task, passive_expand_task
from .notify import (
    dispatch_daily_digest_task,
    dispatch_notifications_task,
    gc_raw_task,
    resolve_due_cron_slot,
    scheduler_tick_task,
)
from .pivot import (
    _GENERIC_PIVOT_TITLES,
    _ingest_mapping_hit,
    build_pivot_candidates,
    multi_mapping_task,
    pivot_mapping_task,
)
from .scan import recorrelate_task, run_scan_task
from .spa import spa_render_task

__all__ = [
    "CRON_CATCHUP_MAX_AGE_HOURS",
    "CRON_CATCHUP_PACE_SECONDS",
    "EXPORT_ROOT",
    "RAW_ROOT",
    "REDIS_URL",
    "RULES_PATH",
    "_AUTO_REENTRY_PREFIXES",
    "_GENERIC_PIVOT_TITLES",
    "_ingest_mapping_hit",
    "_is_primary_completed_scan",
    "_passive_in_scope",
    "_project_root_domains_for_intel",
    "_redis_client",
    "_rules_file",
    "_scope_from_project",
    "_should_auto_chain_cli",
    "ai_chain_task",
    "ai_triage_task",
    "build_pivot_candidates",
    "celery_app",
    "cli_tool_task",
    "console_harvest_task",
    "dispatch_daily_digest_task",
    "dispatch_notifications_task",
    "free_intel_task",
    "gc_raw_task",
    "get_redis",
    "get_store",
    "js_enrich_task",
    "multi_mapping_task",
    "origin_verify_task",
    "passive_expand_task",
    "pivot_mapping_task",
    "publish_run_event",
    "recorrelate_task",
    "resolve_due_cron_slot",
    "run_scan_task",
    "scheduler_tick_task",
    "sourcemap_harvest_task",
    "spa_render_task",
]
