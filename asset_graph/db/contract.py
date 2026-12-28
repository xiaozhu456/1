"""Shared repository contract enforced across PostgreSQL (PGAssetStore) and SQLite (SQLiteAssetStore)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from ..models import (
    ChangeSeverity,
    ChangeType,
    EdgeRel,
    FrontierStatus,
    NodeKind,
    NodeLifecycle,
    ProbeKind,
    ScanStatus,
    TriageStatus,
)

# Canonical method set that MUST exist with compatible semantics on both PGAssetStore and SQLiteAssetStore.
CORE_STORE_METHODS: tuple[str, ...] = (
    "create_scan_run",
    "update_scan_run",
    "get_latest_run",
    "enqueue_frontier",
    "pop_next_frontier",
    "mark_frontier",
    "reset_running_frontier",
    "list_frontier",
    "upsert_node",
    "get_node",
    "get_node_by_key",
    "list_nodes",
    "list_rescan_candidates",
    "patch_node_user_fields",
    "update_node_priority",
    "record_probe_health",
    "upsert_edge",
    "list_edges",
    "clear_derived_clusters_and_edges",
    "correlate_lock",
    "add_observation",
    "list_observations",
    "save_raw_blob",
    "save_js_snapshot_and_diff",
    "get_js_diff",
    "record_change",
    "list_changes",
    "add_blacklist_entry",
    "is_blacklisted_fingerprint",
    "list_blacklist",
)


@runtime_checkable
class AssetStoreProtocol(Protocol):
    def create_scan_run(self, project: str, mode: str = "full", *, trigger_type: str = "manual") -> str: ...
    def update_scan_run(self, run_id: str, *, status: ScanStatus | None = None, **kwargs: Any) -> None: ...
    def get_latest_run(self, project: str) -> dict[str, Any] | None: ...
    def enqueue_frontier(self, project: str, scan_run_id: str, target_kind: str, target_key: str, **kwargs: Any) -> bool: ...
    def pop_next_frontier(self, scan_run_id: str) -> dict[str, Any] | None: ...
    def mark_frontier(self, item_id: int, status: FrontierStatus, error_detail: str = "") -> None: ...
    def reset_running_frontier(self, scan_run_id: str) -> None: ...
    def list_frontier(self, scan_run_id: str) -> list[dict[str, Any]]: ...
    def upsert_node(self, project: str, kind: NodeKind, canonical_key: str, **kwargs: Any) -> tuple[str, bool]: ...
    def get_node(self, node_id: str) -> dict[str, Any] | None: ...
    def get_node_by_key(self, project: str, kind: NodeKind, canonical_key: str) -> dict[str, Any] | None: ...
    def list_nodes(self, project: str, kind: NodeKind | None = None, *, include_inferred: bool = True) -> list[dict[str, Any]]: ...
    def list_rescan_candidates(
        self,
        project: str,
        *,
        mode: str = "incremental",
        allow_private_ips: bool = False,
        now: datetime | None = None,
        grace_minutes: int = 30,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]: ...
    def patch_node_user_fields(
        self,
        node_id: str,
        *,
        triage_status: TriageStatus | None = None,
        tags: list[str] | None = None,
        starred: bool | None = None,
        user_note: str | None = None,
        lifecycle: NodeLifecycle | None = None,
    ) -> Any: ...
    def record_probe_health(self, node_id: str, scan_run_id: str, project: str, *, reachable: bool) -> str: ...
    def upsert_edge(self, project: str, src_id: str, dst_id: str, rel: EdgeRel, source: str, evidence_ref: str, **kwargs: Any) -> None: ...
    def list_edges(self, project: str, rel: EdgeRel | None = None) -> list[dict[str, Any]]: ...
    def clear_derived_clusters_and_edges(self, project: str) -> None: ...
    def add_observation(self, project: str, scan_run_id: str | None, node_id: str, probe_kind: ProbeKind, **kwargs: Any) -> int: ...
    def list_observations(self, node_id: str, limit: int = 50) -> list[dict[str, Any]]: ...
    def save_raw_blob(self, data: bytes, content_type: str, retention_days: int = 30) -> str: ...
    def save_js_snapshot_and_diff(self, project: str, js_node_id: str, raw_sha256: str, **kwargs: Any) -> dict[str, Any] | None: ...
    def get_js_diff(self, js_node_id: str) -> dict[str, Any]: ...
    def record_change(
        self,
        project: str,
        scan_run_id: str | None,
        node_id: str | None,
        dedup_key: str,
        change_type: ChangeType,
        severity: ChangeSeverity,
        summary: str,
        diff: dict[str, Any] | None = None,
    ) -> bool: ...
    def list_changes(self, project: str, **kwargs: Any) -> list[dict[str, Any]]: ...
    def add_blacklist_entry(self, sig_type: str, sig_value: str, label: str, project_id: str | None = None) -> Any: ...
    def list_blacklist(self, project_id: str | None = None) -> list[dict[str, Any]]: ...
    def apply_suppression_rules(self, project: str) -> int: ...
