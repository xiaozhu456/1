"""FastAPI REST API (/api/v1) entrypoint for asset_graph v2.0-lean."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from ..db.pg_store import PGAssetStore
from ..rules import DEFAULT_RULES_PATH
from ..worker import RAW_ROOT, RULES_PATH
from .routers import ALL_ROUTERS
from .routers.intel import (
    _resolve_llm_probe_cfg,
    ai_triage_results,
    ai_triage_status,
    expand_mapping_multi,
    get_project_dorks,
    list_cli_tools,
    list_llm_models,
    list_pivot_candidates,
    preview_mapping_queries,
    run_cli_tool,
    run_free_intel,
    run_pivot_candidates,
    test_llm_connection,
    trigger_ai_triage,
    trigger_console_harvest,
    trigger_origin_verify,
)
from .routers.nodes import (
    ack_change,
    get_graph,
    get_js_diff,
    get_node_detail,
    list_attack_paths,
    list_changes,
    list_clusters,
    list_nodes,
    list_overlaps,
    list_subnets,
    merge_clusters,
    patch_node,
    pivot_node,
    promote_edge_nodes,
    split_cluster,
)
from .routers.projects import (
    _ingest_seeds_into_project,
    change_password,
    create_project,
    delete_project,
    export_project,
    get_project,
    health,
    import_client_package,
    import_seeds_file,
    import_seeds_raw,
    list_projects,
    login,
    logout,
    me,
    project_overview,
    update_project,
)
from .routers.runs import (
    apply_default_templates,
    cancel_run,
    get_run,
    get_seed_fanout,
    list_runs,
    project_scan_status,
    reprobe_unknown_services,
    resume_run,
    stream_run_events,
    trigger_run,
)
from .routers.settings import (
    add_blacklist,
    create_suppression,
    delete_blacklist,
    delete_suppression,
    get_rules,
    list_blacklist,
    list_sources,
    list_suppression,
    sources_diagnostics,
    test_webhook,
    test_webhook_notification,
    update_rules,
    update_source,
)
from .schemas import (
    BlacklistReq,
    ChangePasswordReq,
    CliToolRunReq,
    ClusterMergeReq,
    ClusterSplitReq,
    EdgePromoteReq,
    FreeIntelRunReq,
    ImportTextReq,
    LlmProbeReq,
    LoginReq,
    MultiMappingReq,
    NodePatchReq,
    PivotReq,
    PivotRunReq,
    ProjectCreateReq,
    RulesUpdateReq,
    RunTriggerReq,
    SuppressionReq,
    WebhookTestReq,
)

app = FastAPI(title="asset_graph API (v2.0-lean)", version="0.2.0")
_cors_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


def _store() -> PGAssetStore:
    return PGAssetStore(RAW_ROOT)


def _active_rules_path() -> Path:
    return RULES_PATH if RULES_PATH.exists() else DEFAULT_RULES_PATH


for _router in ALL_ROUTERS:
    app.include_router(_router)
