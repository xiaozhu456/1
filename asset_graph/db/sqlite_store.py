"""SQLite WAL local store mirroring the v2.0-lean PostgreSQL 16 schema semantics."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..guardrail import redact_secrets
from ..models import (
    AssetCategory,
    AuthScheme,
    BaselineMode,
    ChangeSeverity,
    ChangeType,
    DigestBucket,
    EdgeRel,
    FrontierStatus,
    LivenessTier,
    NodeKind,
    NodeLifecycle,
    ProbeKind,
    ScanDecision,
    ScanStatus,
    ScopeStatus,
    SideTag,
    StatusClass,
    TriageStatus,
    classify_digest_bucket,
    utc_now_iso,
)
from ..raw_store import RawBlobStore

_SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS raw_blobs (
    sha256 TEXT PRIMARY KEY,
    storage_path TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_raw INTEGER NOT NULL,
    size_zst INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'active',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fingerprint_blacklist (
    id TEXT PRIMARY KEY,
    sig_type TEXT NOT NULL,
    sig_value TEXT NOT NULL,
    label TEXT NOT NULL,
    UNIQUE (sig_type, sig_value)
);

CREATE TABLE IF NOT EXISTS clusters (
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    sig_type TEXT NOT NULL,
    sig_value TEXT NOT NULL,
    is_generic_default INTEGER NOT NULL DEFAULT 0,
    manual_locked INTEGER NOT NULL DEFAULT 0,
    match_reasons_json TEXT NOT NULL DEFAULT '[]',
    representative_node_id TEXT,
    member_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (project, sig_type, sig_value)
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    kind TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    display_label TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'http',
    scope_status TEXT NOT NULL DEFAULT 'out_of_scope_clue',
    lifecycle TEXT NOT NULL DEFAULT 'new',
    triage_status TEXT NOT NULL DEFAULT 'untriaged',
    liveness_tier TEXT NOT NULL DEFAULT 'unknown',
    baseline_mode TEXT NOT NULL DEFAULT 'unknown',
    status_class TEXT NOT NULL DEFAULT 'unknown',
    scan_decision TEXT NOT NULL DEFAULT 'pending',
    asset_category TEXT NOT NULL DEFAULT 'unknown',
    side_tag TEXT NOT NULL DEFAULT 'unknown',
    auth_scheme TEXT NOT NULL DEFAULT 'unknown',
    is_shadow_candidate INTEGER NOT NULL DEFAULT 0,
    legacy_score INTEGER NOT NULL DEFAULT 0,
    confidence INTEGER NOT NULL DEFAULT 100,
    is_inferred INTEGER NOT NULL DEFAULT 0,
    discovered_from_id TEXT,
    expansion_depth INTEGER NOT NULL DEFAULT 0,
    cluster_id TEXT,
    is_representative INTEGER NOT NULL DEFAULT 0,
    priority_score INTEGER NOT NULL DEFAULT 0,
    priority_reasons_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    starred INTEGER NOT NULL DEFAULT 0,
    user_note TEXT NOT NULL DEFAULT '',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    source_set_json TEXT NOT NULL DEFAULT '[]',
    props_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_probed_at TEXT,
    next_probe_at TEXT,
    UNIQUE (project, kind, canonical_key)
);
CREATE INDEX IF NOT EXISTS idx_nodes_project_kind ON nodes(project, kind, scope_status);
CREATE INDEX IF NOT EXISTS idx_nodes_cluster ON nodes(cluster_id);
CREATE INDEX IF NOT EXISTS idx_nodes_cat ON nodes(project, asset_category, side_tag);

CREATE TABLE IF NOT EXISTS edges (
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    src_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    dst_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rel TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 80,
    evidence_ref TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    is_active INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (project, src_id, dst_id, rel, source)
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(project, src_id, rel);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(project, dst_id, rel);

CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    stats_json TEXT NOT NULL DEFAULT '{}',
    seed_fanout_json TEXT NOT NULL DEFAULT '{}',
    requests_used INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT NOT NULL DEFAULT '',
    started_at TEXT,
    finished_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS frontier_items (
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    scan_run_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL,
    target_key TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL DEFAULT 0,
    source_ref TEXT NOT NULL DEFAULT '',
    trigger_reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE (scan_run_id, target_kind, target_key)
);
CREATE INDEX IF NOT EXISTS idx_frontier_pick ON frontier_items(scan_run_id, status, priority DESC, depth ASC);

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    scan_run_id TEXT,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    probe_kind TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    status INTEGER,
    error_kind TEXT NOT NULL DEFAULT 'ok',
    latency_ms INTEGER,
    headers_redacted_json TEXT NOT NULL DEFAULT '{}',
    body_len INTEGER NOT NULL DEFAULT 0,
    raw_sha256 TEXT REFERENCES raw_blobs(sha256) ON DELETE SET NULL,
    skeleton_hash TEXT,
    redirect_location TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}',
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_node_time ON observations(node_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS js_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    js_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    content_sha256 TEXT NOT NULL,
    endpoints_json TEXT NOT NULL DEFAULT '[]',
    routes_json TEXT NOT NULL DEFAULT '[]',
    env_hosts_json TEXT NOT NULL DEFAULT '[]',
    b_side_hits_json TEXT NOT NULL DEFAULT '[]',
    sourcemap_sources_json TEXT NOT NULL DEFAULT '[]',
    frontend_intel_json TEXT NOT NULL DEFAULT '{}',
    captured_at TEXT NOT NULL,
    UNIQUE (js_node_id, content_sha256)
);
CREATE INDEX IF NOT EXISTS idx_js_snap_node ON js_snapshots(js_node_id, id DESC);

CREATE TABLE IF NOT EXISTS change_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    scan_run_id TEXT,
    node_id TEXT,
    dedup_key TEXT NOT NULL,
    change_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    digest_bucket TEXT NOT NULL DEFAULT 'daily_digest',
    summary TEXT NOT NULL,
    diff_json TEXT NOT NULL DEFAULT '{}',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    notified_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (project, dedup_key)
);
"""

_MIGRATION_ALTERS = (
    ("clusters", "manual_locked", "INTEGER NOT NULL DEFAULT 0"),
    ("clusters", "match_reasons_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("nodes", "protocol", "TEXT NOT NULL DEFAULT 'http'"),
    ("nodes", "triage_status", "TEXT NOT NULL DEFAULT 'untriaged'"),
    ("nodes", "asset_category", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("nodes", "side_tag", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("nodes", "auth_scheme", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("nodes", "is_shadow_candidate", "INTEGER NOT NULL DEFAULT 0"),
    ("nodes", "legacy_score", "INTEGER NOT NULL DEFAULT 0"),
    ("nodes", "confidence", "INTEGER NOT NULL DEFAULT 100"),
    ("nodes", "is_inferred", "INTEGER NOT NULL DEFAULT 0"),
    ("nodes", "discovered_from_id", "TEXT"),
    ("nodes", "expansion_depth", "INTEGER NOT NULL DEFAULT 0"),
    ("scan_runs", "seed_fanout_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("frontier_items", "trigger_reason", "TEXT NOT NULL DEFAULT ''"),
    ("change_events", "digest_bucket", "TEXT NOT NULL DEFAULT 'daily_digest'"),
    ("change_events", "notified_at", "TEXT"),
)

_DERIVED_EDGE_RELS = (
    EdgeRel.SAME_FINGERPRINT.value,
    EdgeRel.ENV_PAIR.value,
    EdgeRel.CUSTOM_SIG_GROUP.value,
    EdgeRel.C_B_HINT.value,
    EdgeRel.ORIGIN_CANDIDATE.value,
    EdgeRel.CERT_OWNER_MATCH.value,
    EdgeRel.SERVICE_BOUNDARY.value,
    EdgeRel.SSO_LINKED.value,
    EdgeRel.INFERRED_PAIR.value,
)


def compute_next_probe_iso(
    *,
    lifecycle: str,
    liveness_tier: str,
    starred: bool,
    priority_score: int,
    is_representative: bool,
    now: datetime | None = None,
) -> str:
    """Compute adaptive re-probe timestamp per v2.0-lean section 3.14."""
    base = now or datetime.now(timezone.utc)
    if lifecycle == NodeLifecycle.GONE.value or liveness_tier == LivenessTier.UNREACHABLE.value:
        delta = timedelta(days=7)
    elif lifecycle == NodeLifecycle.STALE.value:
        delta = timedelta(hours=12)
    elif starred or priority_score >= 50:
        delta = timedelta(hours=24)
    elif is_representative:
        delta = timedelta(hours=48)
    else:
        delta = timedelta(hours=72)
    return (base + delta).isoformat().replace("+00:00", "Z")


class SQLiteAssetStore:
    """Thread-safe local SQLite repository for Phase 1.5 CLI, Mock Lab, and automated tests."""

    def __init__(self, db_path: str | Path, raw_store: RawBlobStore | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.raw_store = raw_store or RawBlobStore(self.db_path.parent / "raw")
        self._lock = threading.Lock()
        self._correlate_locks_guard = threading.Lock()
        self._correlate_locks: dict[str, threading.Lock] = {}
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA_SQL)
        self._ensure_columns()
        self._conn.commit()

    def _ensure_columns(self) -> None:
        cache: dict[str, set[str]] = {}
        for table, col, ddl in _MIGRATION_ALTERS:
            if table not in cache:
                rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
                cache[table] = {str(r["name"]) for r in rows}
            if col not in cache[table]:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
                cache[table].add(col)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self._conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def add_blacklist_entry(self, sig_type: str, sig_value: str, label: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO fingerprint_blacklist(id, sig_type, sig_value, label) VALUES(?, ?, ?, ?)",
                (uuid.uuid4().hex, sig_type, sig_value, label),
            )
            self._conn.commit()

    def is_blacklisted_fingerprint(self, sig_type: str, sig_value: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM fingerprint_blacklist WHERE sig_type=? AND sig_value=?",
                (sig_type, sig_value),
            ).fetchone()
            return row is not None

    def list_blacklist(self, project_id: str | None = None) -> list[dict[str, Any]]:
        _ = project_id
        with self._lock:
            rows = self._conn.execute("SELECT * FROM fingerprint_blacklist ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def save_raw_blob(
        self,
        payload: bytes,
        content_type: str,
        *,
        retention_days: int = 30,
        pinned: bool = False,
    ) -> str:
        digest, rel_path, size_raw, size_zst = self.raw_store.put(payload, content_type)
        now = utc_now_iso()
        exp = (datetime.now(timezone.utc) + timedelta(days=max(1, retention_days))).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO raw_blobs(sha256, storage_path, content_type, size_raw, size_zst, pinned, state, first_seen, last_seen, expires_at)
                VALUES(?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    expires_at=CASE WHEN excluded.expires_at > raw_blobs.expires_at THEN excluded.expires_at ELSE raw_blobs.expires_at END,
                    pinned=CASE WHEN excluded.pinned = 1 THEN 1 ELSE raw_blobs.pinned END
                """,
                (digest, rel_path, content_type, size_raw, size_zst, 1 if pinned else 0, now, now, exp),
            )
            self._conn.commit()
        return digest

    def gc_raw(self, *, dry_run: bool = False) -> list[str]:
        now = utc_now_iso()
        with self._lock:
            rows = self._conn.execute(
                "SELECT sha256 FROM raw_blobs WHERE pinned=0 AND state='active' AND expires_at < ?",
                (now,),
            ).fetchall()
            targets = [str(r["sha256"]) for r in rows]
            if dry_run or not targets:
                return targets
            for sha in targets:
                self._conn.execute("UPDATE raw_blobs SET state='pending_delete' WHERE sha256=?", (sha,))
            self._conn.commit()
            for sha in targets:
                self.raw_store.delete(sha)
                self._conn.execute("DELETE FROM raw_blobs WHERE sha256=? AND state='pending_delete'", (sha,))
            self._conn.commit()
        return targets

    def create_scan_run(self, project: str, mode: str = "full") -> str:
        run_id = uuid.uuid4().hex
        with self._lock:
            self._conn.execute(
                "INSERT INTO scan_runs(id, project, mode, status, created_at) VALUES(?, ?, ?, ?, ?)",
                (run_id, project, mode, ScanStatus.PENDING.value, utc_now_iso()),
            )
            self._conn.commit()
        return run_id

    def update_scan_run(
        self,
        run_id: str,
        *,
        status: ScanStatus | None = None,
        stats: dict[str, Any] | None = None,
        seed_fanout: dict[str, Any] | None = None,
        requests_used: int | None = None,
        error_summary: str | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
    ) -> None:
        sets: list[str] = []
        vals: list[Any] = []
        if status is not None:
            sets.append("status=?")
            vals.append(status.value)
        if stats is not None:
            sets.append("stats_json=?")
            vals.append(json.dumps(stats, ensure_ascii=False))
        if seed_fanout is not None:
            sets.append("seed_fanout_json=?")
            vals.append(json.dumps(seed_fanout, ensure_ascii=False))
        if requests_used is not None:
            sets.append("requests_used=?")
            vals.append(requests_used)
        if error_summary is not None:
            sets.append("error_summary=?")
            vals.append(redact_secrets(error_summary))
        if started_at is not None:
            sets.append("started_at=?")
            vals.append(started_at)
        if finished_at is not None:
            sets.append("finished_at=?")
            vals.append(finished_at)
        if not sets:
            return
        vals.append(run_id)
        with self._lock:
            self._conn.execute(f"UPDATE scan_runs SET {', '.join(sets)} WHERE id=?", vals)
            self._conn.commit()

    def get_latest_run(self, project: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if project:
                row = self._conn.execute(
                    "SELECT * FROM scan_runs WHERE project=? ORDER BY created_at DESC LIMIT 1", (project,)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM scan_runs ORDER BY created_at DESC LIMIT 1").fetchone()
            if not row:
                return None
            d = dict(row)
            d["stats"] = json.loads(d.pop("stats_json") or "{}")
            d["seed_fanout"] = json.loads(d.pop("seed_fanout_json") or "{}")
            return d

    def upsert_node(
        self,
        project: str,
        kind: NodeKind,
        canonical_key: str,
        *,
        display_label: str = "",
        protocol: str | None = None,
        scope_status: ScopeStatus | None = None,
        source: str = "",
        props_patch: dict[str, Any] | None = None,
        liveness_tier: LivenessTier | None = None,
        baseline_mode: BaselineMode | None = None,
        status_class: StatusClass | None = None,
        scan_decision: ScanDecision | None = None,
        lifecycle: NodeLifecycle | None = None,
        triage_status: TriageStatus | None = None,
        asset_category: AssetCategory | None = None,
        side_tag: SideTag | None = None,
        auth_scheme: AuthScheme | None = None,
        is_shadow_candidate: bool | None = None,
        legacy_score: int | None = None,
        confidence: int | None = None,
        is_inferred: bool | None = None,
        discovered_from_id: str | None = None,
        expansion_depth: int | None = None,
    ) -> tuple[str, bool]:
        """Idempotent upsert preserving human triage fields (`triage_status`, `tags`, `starred`, `user_note`)."""
        now = utc_now_iso()
        inferred_proto = protocol
        if inferred_proto is None:
            if kind == NodeKind.SERVICE:
                if canonical_key.startswith("https://"):
                    inferred_proto = "https"
                elif canonical_key.startswith("tcp://"):
                    inferred_proto = "tcp"
                elif canonical_key.startswith("udp://"):
                    inferred_proto = "udp"
                else:
                    inferred_proto = "http"
            elif kind in (NodeKind.DOMAIN, NodeKind.IP, NodeKind.CERT, NodeKind.CLUE):
                inferred_proto = "na"
            else:
                inferred_proto = "http"

        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE project=? AND kind=? AND canonical_key=?",
                (project, kind.value, canonical_key),
            ).fetchone()
            if row is None:
                nid = uuid.uuid4().hex
                sources = [source] if source else []
                self._conn.execute(
                    """
                    INSERT INTO nodes(
                        id, project, kind, canonical_key, display_label, protocol, scope_status,
                        lifecycle, triage_status, liveness_tier, baseline_mode, status_class, scan_decision,
                        asset_category, side_tag, auth_scheme, is_shadow_candidate, legacy_score,
                        confidence, is_inferred, discovered_from_id, expansion_depth,
                        source_set_json, props_json, first_seen, last_seen
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        nid,
                        project,
                        kind.value,
                        canonical_key,
                        display_label or canonical_key,
                        inferred_proto,
                        (scope_status or ScopeStatus.OUT_OF_SCOPE_CLUE).value,
                        (lifecycle or NodeLifecycle.NEW).value,
                        (triage_status or TriageStatus.UNTRIAGED).value,
                        (liveness_tier or LivenessTier.UNKNOWN).value,
                        (baseline_mode or BaselineMode.UNKNOWN).value,
                        (status_class or StatusClass.UNKNOWN).value,
                        (scan_decision or ScanDecision.PENDING).value,
                        (asset_category or AssetCategory.UNKNOWN).value,
                        (side_tag or SideTag.UNKNOWN).value,
                        (auth_scheme or AuthScheme.UNKNOWN).value,
                        1 if is_shadow_candidate else 0,
                        int(legacy_score or 0),
                        int(confidence if confidence is not None else 100),
                        1 if is_inferred else 0,
                        discovered_from_id,
                        int(expansion_depth or 0),
                        json.dumps(sources, ensure_ascii=False),
                        json.dumps(props_patch or {}, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                self._conn.commit()
                return nid, True

            nid = str(row["id"])
            sources_set = set(json.loads(row["source_set_json"] or "[]"))
            if source:
                sources_set.add(source)
            props = json.loads(row["props_json"] or "{}")
            if props_patch:
                props.update(props_patch)
            # Keep first discovered_from_id and minimum expansion_depth unless unset.
            eff_parent = row["discovered_from_id"] or discovered_from_id
            eff_depth = int(row["expansion_depth"])
            if expansion_depth is not None and (eff_depth == 0 and row["discovered_from_id"] is None or expansion_depth < eff_depth):
                eff_depth = int(expansion_depth)
            # An observed update upgrades an inferred node to observed.
            eff_inferred = int(row["is_inferred"])
            eff_conf = int(row["confidence"])
            if is_inferred is False:
                eff_inferred = 0
                eff_conf = int(confidence if confidence is not None else max(eff_conf, 100))
            elif is_inferred is True and eff_inferred == 1:
                eff_conf = int(confidence if confidence is not None else eff_conf)
            elif confidence is not None:
                eff_conf = max(eff_conf, int(confidence))

            self._conn.execute(
                """
                UPDATE nodes SET
                    display_label=?,
                    protocol=?,
                    scope_status=?,
                    lifecycle=?,
                    triage_status=?,
                    liveness_tier=?,
                    baseline_mode=?,
                    status_class=?,
                    scan_decision=?,
                    asset_category=?,
                    side_tag=?,
                    auth_scheme=?,
                    is_shadow_candidate=?,
                    legacy_score=?,
                    confidence=?,
                    is_inferred=?,
                    discovered_from_id=?,
                    expansion_depth=?,
                    source_set_json=?,
                    props_json=?,
                    last_seen=?
                WHERE id=?
                """,
                (
                    display_label or row["display_label"],
                    protocol if protocol is not None else row["protocol"],
                    scope_status.value if scope_status is not None else row["scope_status"],
                    lifecycle.value if lifecycle is not None else row["lifecycle"],
                    triage_status.value if triage_status is not None else row["triage_status"],
                    liveness_tier.value if liveness_tier is not None else row["liveness_tier"],
                    baseline_mode.value if baseline_mode is not None else row["baseline_mode"],
                    status_class.value if status_class is not None else row["status_class"],
                    scan_decision.value if scan_decision is not None else row["scan_decision"],
                    asset_category.value if asset_category is not None else row["asset_category"],
                    side_tag.value if side_tag is not None else row["side_tag"],
                    auth_scheme.value if auth_scheme is not None else row["auth_scheme"],
                    (1 if is_shadow_candidate else 0) if is_shadow_candidate is not None else row["is_shadow_candidate"],
                    int(legacy_score) if legacy_score is not None else row["legacy_score"],
                    eff_conf,
                    eff_inferred,
                    eff_parent,
                    eff_depth,
                    json.dumps(sorted(sources_set), ensure_ascii=False),
                    json.dumps(props, ensure_ascii=False),
                    now,
                    nid,
                ),
            )
            self._conn.commit()
            return nid, False

    def patch_node_user_fields(
        self,
        node_id: str,
        *,
        triage_status: TriageStatus | None = None,
        tags: list[str] | None = None,
        starred: bool | None = None,
        user_note: str | None = None,
        lifecycle: NodeLifecycle | None = None,
    ) -> None:
        sets: list[str] = []
        vals: list[Any] = []
        if triage_status is not None:
            sets.append("triage_status=?")
            vals.append(triage_status.value)
        if tags is not None:
            sets.append("tags_json=?")
            vals.append(json.dumps(tags, ensure_ascii=False))
        if starred is not None:
            sets.append("starred=?")
            vals.append(1 if starred else 0)
        if user_note is not None:
            sets.append("user_note=?")
            vals.append(user_note)
        if lifecycle is not None:
            sets.append("lifecycle=?")
            vals.append(lifecycle.value)
        if not sets:
            return
        vals.append(node_id)
        with self._lock:
            self._conn.execute(f"UPDATE nodes SET {', '.join(sets)} WHERE id=?", vals)
            self._conn.commit()

    def get_node_by_key(self, project: str, kind: NodeKind, canonical_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE project=? AND kind=? AND canonical_key=?",
                (project, kind.value, canonical_key),
            ).fetchone()
            return self._decode_node(row) if row else None

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
            return self._decode_node(row) if row else None

    def list_rescan_candidates(
        self,
        project: str,
        *,
        mode: str = "incremental",
        allow_private_ips: bool = False,
        now: datetime | None = None,
        grace_minutes: int = 30,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
        """SQL-pushed selection of due in-scope service/domain nodes for rescan (mirrors PGAssetStore)."""
        ref = now if now is not None else datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        cutoff_dt = ref + timedelta(minutes=max(0, int(grace_minutes)))
        is_incremental = str(mode or "incremental").lower() == "incremental"

        with self._lock:
            sup_row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM nodes WHERE project=? AND is_inferred=0 AND (scope_status!=? OR lifecycle=?)",
                (project, ScopeStatus.IN_SCOPE.value, NodeLifecycle.SUPPRESSED.value),
            ).fetchone()
            suppressed_or_oob = int(sup_row["c"]) if sup_row else 0
            rows = self._conn.execute(
                "SELECT * FROM nodes WHERE project=? AND is_inferred=0 AND scope_status=? AND lifecycle!=? "
                "AND kind IN (?, ?) AND canonical_key NOT LIKE 'udp://%' "
                "ORDER BY priority_score DESC, canonical_key ASC",
                (project, ScopeStatus.IN_SCOPE.value, NodeLifecycle.SUPPRESSED.value, NodeKind.SERVICE.value, NodeKind.DOMAIN.value),
            ).fetchall()

        services: list[dict[str, Any]] = []
        domains: list[dict[str, Any]] = []
        skipped_blocked = 0
        skipped_backoff = 0
        for r in rows:
            d = self._decode_node(r)
            if is_incremental:
                if (
                    d["kind"] == NodeKind.SERVICE.value
                    and not allow_private_ips
                    and str((d.get("props") or {}).get("error_reason") or "") == "blocked_scope"
                ):
                    skipped_blocked += 1
                    continue
                raw_next = str(d.get("next_probe_at") or "").strip()
                if raw_next:
                    try:
                        ts = raw_next[:-1] + "+00:00" if raw_next.endswith("Z") else raw_next
                        due = datetime.fromisoformat(ts)
                        if due.tzinfo is None:
                            due = due.replace(tzinfo=timezone.utc)
                        if due > cutoff_dt:
                            skipped_backoff += 1
                            continue
                    except ValueError:
                        pass
            if d["kind"] == NodeKind.SERVICE.value:
                services.append(d)
            elif d["kind"] == NodeKind.DOMAIN.value:
                domains.append(d)

        return services, domains, {
            "backoff": skipped_backoff,
            "blocked_scope": skipped_blocked,
            "suppressed_or_oob": suppressed_or_oob,
        }

    def record_probe_health(self, node_id: str, scan_run_id: str, project: str, *, reachable: bool) -> str:
        """Apply stale(2 failures) -> gone(5 failures) -> resurfaced state transitions + adaptive next_probe_at."""
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat().replace("+00:00", "Z")
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
            if not row:
                return ""
            old_lc = str(row["lifecycle"])
            fails = int(row["consecutive_failures"])
            if old_lc == NodeLifecycle.SUPPRESSED.value:
                return old_lc

            new_lc = old_lc
            if reachable:
                fails = 0
                if old_lc == NodeLifecycle.GONE.value:
                    new_lc = NodeLifecycle.ACTIVE.value
                    self._insert_change_locked(
                        project,
                        scan_run_id,
                        node_id,
                        f"{scan_run_id}:{node_id}:node_resurfaced",
                        ChangeType.NODE_RESURFACED,
                        ChangeSeverity.MEDIUM,
                        f"Asset resurfaced: {row['canonical_key']}",
                        {"from": old_lc, "to": new_lc},
                    )
                elif old_lc in (NodeLifecycle.NEW.value, NodeLifecycle.STALE.value):
                    new_lc = NodeLifecycle.ACTIVE.value
            else:
                fails += 1
                if fails >= 5 and old_lc != NodeLifecycle.GONE.value:
                    new_lc = NodeLifecycle.GONE.value
                    self._insert_change_locked(
                        project,
                        scan_run_id,
                        node_id,
                        f"{scan_run_id}:{node_id}:node_removed",
                        ChangeType.NODE_REMOVED,
                        ChangeSeverity.LOW,
                        f"Asset gone after {fails} consecutive failures: {row['canonical_key']}",
                        {"from": old_lc, "to": new_lc, "failures": fails},
                    )
                elif fails >= 2 and old_lc in (NodeLifecycle.NEW.value, NodeLifecycle.ACTIVE.value):
                    new_lc = NodeLifecycle.STALE.value

            next_probe = compute_next_probe_iso(
                lifecycle=new_lc,
                liveness_tier=str(row["liveness_tier"]),
                starred=bool(row["starred"]),
                priority_score=int(row["priority_score"]),
                is_representative=bool(row["is_representative"]),
                now=now_dt,
            )
            self._conn.execute(
                "UPDATE nodes SET consecutive_failures=?, lifecycle=?, last_probed_at=?, last_seen=?, next_probe_at=? WHERE id=?",
                (fails, new_lc, now, now, next_probe, node_id),
            )
            self._conn.commit()
            return new_lc

    def upsert_edge(
        self,
        project: str,
        src_id: str,
        dst_id: str,
        rel: EdgeRel,
        source: str,
        evidence_ref: str,
        *,
        confidence: int = 80,
        meta: dict[str, Any] | None = None,
    ) -> None:
        if src_id == dst_id:
            return
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO edges(id, project, src_id, dst_id, rel, source, confidence, evidence_ref, meta_json, is_active, first_seen, last_seen)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(project, src_id, dst_id, rel, source) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    is_active=1,
                    evidence_ref=excluded.evidence_ref,
                    confidence=excluded.confidence,
                    meta_json=excluded.meta_json
                """,
                (
                    uuid.uuid4().hex,
                    project,
                    src_id,
                    dst_id,
                    rel.value,
                    source,
                    int(confidence),
                    evidence_ref,
                    json.dumps(meta or {}, ensure_ascii=False),
                    now,
                    now,
                ),
            )
            self._conn.commit()

    def add_observation(
        self,
        project: str,
        scan_run_id: str | None,
        node_id: str,
        probe_kind: ProbeKind,
        *,
        method: str = "",
        url: str = "",
        status: int | None = None,
        error_kind: str = "ok",
        latency_ms: int | None = None,
        headers_redacted: dict[str, str] | None = None,
        body_len: int = 0,
        raw_sha256: str | None = None,
        skeleton_hash: str | None = None,
        redirect_location: str = "",
        meta: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO observations(
                    project, scan_run_id, node_id, probe_kind, method, url, status,
                    error_kind, latency_ms, headers_redacted_json, body_len, raw_sha256,
                    skeleton_hash, redirect_location, meta_json, observed_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project,
                    scan_run_id,
                    node_id,
                    probe_kind.value,
                    method,
                    url,
                    status,
                    error_kind,
                    latency_ms,
                    json.dumps(headers_redacted or {}, ensure_ascii=False),
                    int(body_len),
                    raw_sha256,
                    skeleton_hash,
                    redirect_location,
                    json.dumps(meta or {}, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def save_js_snapshot_and_diff(
        self,
        project: str,
        js_node_id: str,
        content_sha256: str,
        *,
        endpoints: list[str],
        routes: list[str],
        env_hosts: list[str],
        b_side_hits: list[str],
        sourcemap_sources: list[str],
        frontend_intel: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Persist JS snapshot and return structured diff if a previous distinct snapshot exists."""
        with self._lock:
            prev = self._conn.execute(
                "SELECT * FROM js_snapshots WHERE js_node_id=? ORDER BY id DESC LIMIT 1",
                (js_node_id,),
            ).fetchone()
            self._conn.execute(
                """
                INSERT OR IGNORE INTO js_snapshots(
                    project, js_node_id, content_sha256, endpoints_json, routes_json,
                    env_hosts_json, b_side_hits_json, sourcemap_sources_json, frontend_intel_json, captured_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project,
                    js_node_id,
                    content_sha256,
                    json.dumps(sorted(set(endpoints)), ensure_ascii=False),
                    json.dumps(sorted(set(routes)), ensure_ascii=False),
                    json.dumps(sorted(set(env_hosts)), ensure_ascii=False),
                    json.dumps(sorted(set(b_side_hits)), ensure_ascii=False),
                    json.dumps(sorted(set(sourcemap_sources)), ensure_ascii=False),
                    json.dumps(frontend_intel, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
            if prev is None or str(prev["content_sha256"]) == content_sha256:
                return None

            prev_eps = set(json.loads(prev["endpoints_json"] or "[]"))
            prev_routes = set(json.loads(prev["routes_json"] or "[]"))
            prev_envs = set(json.loads(prev["env_hosts_json"] or "[]"))
            prev_bhits = set(json.loads(prev["b_side_hits_json"] or "[]"))
            prev_sm = set(json.loads(prev["sourcemap_sources_json"] or "[]"))
            curr_eps = set(endpoints)
            curr_routes = set(routes)
            curr_envs = set(env_hosts)
            curr_bhits = set(b_side_hits)
            curr_sm = set(sourcemap_sources)
            return {
                "prev_sha256": str(prev["content_sha256"]),
                "curr_sha256": content_sha256,
                "added_endpoints": sorted(curr_eps - prev_eps),
                "removed_endpoints": sorted(prev_eps - curr_eps),
                "added_routes": sorted(curr_routes - prev_routes),
                "added_env_hosts": sorted(curr_envs - prev_envs),
                "added_b_side_hits": sorted(curr_bhits - prev_bhits),
                "added_sourcemap_sources": sorted(curr_sm - prev_sm),
            }

    def get_js_diff(self, js_node_id: str) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM js_snapshots WHERE js_node_id=? ORDER BY id DESC LIMIT 2",
                (js_node_id,),
            ).fetchall()
            if not rows:
                return {"snapshots": 0, "diff": None}
            if len(rows) == 1:
                r = rows[0]
                return {
                    "snapshots": 1,
                    "latest_sha256": str(r["content_sha256"]),
                    "diff": None,
                }
            curr, prev = rows[0], rows[1]
            diff = {
                "prev_sha256": str(prev["content_sha256"]),
                "curr_sha256": str(curr["content_sha256"]),
                "added_endpoints": sorted(set(json.loads(curr["endpoints_json"])) - set(json.loads(prev["endpoints_json"]))),
                "removed_endpoints": sorted(set(json.loads(prev["endpoints_json"])) - set(json.loads(curr["endpoints_json"]))),
                "added_routes": sorted(set(json.loads(curr["routes_json"])) - set(json.loads(prev["routes_json"]))),
                "added_env_hosts": sorted(set(json.loads(curr["env_hosts_json"])) - set(json.loads(prev["env_hosts_json"]))),
                "added_b_side_hits": sorted(set(json.loads(curr["b_side_hits_json"])) - set(json.loads(prev["b_side_hits_json"]))),
                "added_sourcemap_sources": sorted(set(json.loads(curr["sourcemap_sources_json"])) - set(json.loads(prev["sourcemap_sources_json"]))),
            }
            return {"snapshots": 2, "latest_sha256": str(curr["content_sha256"]), "diff": diff}

    def enqueue_frontier(
        self,
        project: str,
        scan_run_id: str,
        target_kind: str,
        target_key: str,
        *,
        depth: int = 0,
        priority: int = 0,
        source_ref: str = "",
        trigger_reason: str = "",
        status: FrontierStatus = FrontierStatus.PENDING,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO frontier_items(
                    id, project, scan_run_id, target_kind, target_key,
                    depth, priority, source_ref, trigger_reason, status, attempts, last_error, updated_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?)
                """,
                (
                    uuid.uuid4().hex,
                    project,
                    scan_run_id,
                    target_kind,
                    target_key,
                    int(depth),
                    int(priority),
                    source_ref,
                    trigger_reason,
                    status.value,
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def pop_next_frontier(self, scan_run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM frontier_items
                WHERE scan_run_id=? AND status IN ('pending', 'retry_wait')
                ORDER BY priority DESC, depth ASC, updated_at ASC
                LIMIT 1
                """,
                (scan_run_id,),
            ).fetchone()
            if not row:
                return None
            self._conn.execute(
                "UPDATE frontier_items SET status='running', attempts=attempts+1, updated_at=? WHERE id=?",
                (utc_now_iso(), row["id"]),
            )
            self._conn.commit()
            return dict(row)

    def mark_frontier(self, item_id: str, status: FrontierStatus, last_error: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE frontier_items SET status=?, last_error=?, updated_at=? WHERE id=?",
                (status.value, last_error[:500], utc_now_iso(), item_id),
            )
            self._conn.commit()

    def reset_running_frontier(self, scan_run_id: str) -> int:
        """Recover items left in 'running' after SIGTERM/crash so resume never loses work."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE frontier_items SET status='pending', updated_at=? WHERE scan_run_id=? AND status='running'",
                (utc_now_iso(), scan_run_id),
            )
            self._conn.commit()
            return cur.rowcount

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
        digest_bucket: DigestBucket | None = None,
    ) -> bool:
        eff_diff = diff or {}
        bucket = digest_bucket or classify_digest_bucket(change_type, eff_diff)
        with self._lock:
            inserted = self._insert_change_locked(
                project, scan_run_id, node_id, dedup_key, change_type, severity, summary, eff_diff, bucket
            )
            self._conn.commit()
            return inserted

    def _insert_change_locked(
        self,
        project: str,
        scan_run_id: str | None,
        node_id: str | None,
        dedup_key: str,
        change_type: ChangeType,
        severity: ChangeSeverity,
        summary: str,
        diff: dict[str, Any],
        digest_bucket: DigestBucket | None = None,
    ) -> bool:
        bucket = digest_bucket or classify_digest_bucket(change_type, diff)
        cur = self._conn.execute(
            """
            INSERT OR IGNORE INTO change_events(
                project, scan_run_id, node_id, dedup_key, change_type, severity, digest_bucket, summary, diff_json, acknowledged, created_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                project,
                scan_run_id,
                node_id,
                dedup_key,
                change_type.value,
                severity.value,
                bucket.value,
                summary,
                json.dumps(diff, ensure_ascii=False),
                utc_now_iso(),
            ),
        )
        return cur.rowcount > 0

    def upsert_cluster(
        self,
        project: str,
        sig_type: str,
        sig_value: str,
        *,
        is_generic_default: bool,
        representative_node_id: str | None,
        member_count: int,
        manual_locked: bool = False,
        match_reasons: list[str] | None = None,
        summary: dict[str, Any] | None = None,
    ) -> str:
        now = utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT id, manual_locked FROM clusters WHERE project=? AND sig_type=? AND sig_value=?",
                (project, sig_type, sig_value),
            ).fetchone()
            if row is None:
                cid = uuid.uuid4().hex
                self._conn.execute(
                    """
                    INSERT INTO clusters(
                        id, project, sig_type, sig_value, is_generic_default, manual_locked,
                        match_reasons_json, representative_node_id, member_count, summary_json, first_seen, last_seen
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        project,
                        sig_type,
                        sig_value,
                        1 if is_generic_default else 0,
                        1 if manual_locked else 0,
                        json.dumps(match_reasons or [], ensure_ascii=False),
                        representative_node_id,
                        member_count,
                        json.dumps(summary or {}, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
            else:
                cid = str(row["id"])
                if bool(row["manual_locked"]) and not manual_locked:
                    return cid
                self._conn.execute(
                    """
                    UPDATE clusters SET
                        is_generic_default=?, manual_locked=?, match_reasons_json=?,
                        representative_node_id=?, member_count=?, summary_json=?, last_seen=?
                    WHERE id=?
                    """,
                    (
                        1 if is_generic_default else 0,
                        1 if (manual_locked or bool(row["manual_locked"])) else 0,
                        json.dumps(match_reasons or [], ensure_ascii=False),
                        representative_node_id,
                        member_count,
                        json.dumps(summary or {}, ensure_ascii=False),
                        now,
                        cid,
                    ),
                )
            self._conn.commit()
            return cid

    def split_cluster(self, project: str, cluster_id: str, node_ids: list[str]) -> str:
        """Split selected nodes into a new manually locked cluster and lock the original cluster."""
        now = utc_now_iso()
        with self._lock:
            orig = self._conn.execute(
                "SELECT * FROM clusters WHERE id=? AND project=?", (cluster_id, project)
            ).fetchone()
            if not orig:
                raise ValueError(f"cluster not found: {cluster_id}")
            members = [
                str(r["id"])
                for r in self._conn.execute("SELECT id FROM nodes WHERE project=? AND cluster_id=?", (project, cluster_id)).fetchall()
            ]
            split_set = [nid for nid in node_ids if nid in members]
            if not split_set:
                raise ValueError("no matching member nodes to split")
            remain = [nid for nid in members if nid not in split_set]

            new_cid = uuid.uuid4().hex
            self._conn.execute(
                """
                INSERT INTO clusters(
                    id, project, sig_type, sig_value, is_generic_default, manual_locked,
                    match_reasons_json, representative_node_id, member_count, summary_json, first_seen, last_seen
                ) VALUES(?, ?, 'manual_split', ?, 0, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_cid,
                    project,
                    f"split:{new_cid[:12]}",
                    json.dumps([f"manual_split_from:{cluster_id[:8]}"], ensure_ascii=False),
                    split_set[0],
                    len(split_set),
                    json.dumps({"manual_split": True}, ensure_ascii=False),
                    now,
                    now,
                ),
            )
            for idx, nid in enumerate(split_set):
                self._conn.execute(
                    "UPDATE nodes SET cluster_id=?, is_representative=? WHERE id=?",
                    (new_cid, 1 if idx == 0 else 0, nid),
                )
            # Lock and update remaining original cluster.
            if remain:
                rep = str(orig["representative_node_id"]) if str(orig["representative_node_id"]) in remain else remain[0]
                self._conn.execute(
                    "UPDATE clusters SET manual_locked=1, representative_node_id=?, member_count=?, last_seen=? WHERE id=?",
                    (rep, len(remain), now, cluster_id),
                )
                for nid in remain:
                    self._conn.execute(
                        "UPDATE nodes SET is_representative=? WHERE id=?",
                        (1 if nid == rep else 0, nid),
                    )
            else:
                self._conn.execute("DELETE FROM clusters WHERE id=?", (cluster_id,))
            self._conn.commit()
            return new_cid

    def merge_clusters(self, project: str, cluster_ids: list[str], representative_node_id: str | None = None) -> str:
        """Merge multiple clusters into one manually locked cluster."""
        now = utc_now_iso()
        if len(cluster_ids) < 2:
            raise ValueError("need at least 2 clusters to merge")
        with self._lock:
            target_cid = cluster_ids[0]
            all_members: list[str] = []
            for cid in cluster_ids:
                rows = self._conn.execute(
                    "SELECT id FROM nodes WHERE project=? AND cluster_id=?", (project, cid)
                ).fetchall()
                all_members.extend(str(r["id"]) for r in rows)
            uniq_members = list(dict.fromkeys(all_members))
            if not uniq_members:
                raise ValueError("no members in clusters to merge")
            rep = representative_node_id if representative_node_id in uniq_members else uniq_members[0]
            self._conn.execute(
                """
                UPDATE clusters SET
                    manual_locked=1,
                    is_generic_default=0,
                    match_reasons_json=?,
                    representative_node_id=?,
                    member_count=?,
                    last_seen=?
                WHERE id=? AND project=?
                """,
                (
                    json.dumps([f"manual_merge:{','.join(c[:6] for c in cluster_ids)}"], ensure_ascii=False),
                    rep,
                    len(uniq_members),
                    now,
                    target_cid,
                    project,
                ),
            )
            for nid in uniq_members:
                self._conn.execute(
                    "UPDATE nodes SET cluster_id=?, is_representative=? WHERE id=?",
                    (target_cid, 1 if nid == rep else 0, nid),
                )
            for cid in cluster_ids[1:]:
                self._conn.execute("DELETE FROM clusters WHERE id=? AND project=?", (cid, project))
            self._conn.commit()
            return target_cid

    def update_node_cluster(self, node_id: str, cluster_id: str | None, is_representative: bool) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE nodes SET cluster_id=?, is_representative=? WHERE id=?",
                (cluster_id, 1 if is_representative else 0, node_id),
            )
            self._conn.commit()

    def update_node_priority(self, node_id: str, score: int, reasons: list[str]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE nodes SET priority_score=?, priority_reasons_json=? WHERE id=?",
                (int(score), json.dumps(reasons, ensure_ascii=False), node_id),
            )
            self._conn.commit()

    @contextmanager
    def correlate_lock(self, project: str):
        """Serialize clear+cluster+correlate passes per project in-process."""
        with self._correlate_locks_guard:
            lock = self._correlate_locks.setdefault(project, threading.Lock())
        with lock:
            yield

    def clear_derived_clusters_and_edges(self, project: str) -> None:
        """Clear unlocked auto clusters and derived edges while preserving manual_locked clusters."""
        with self._lock:
            locked_rows = self._conn.execute(
                "SELECT id FROM clusters WHERE project=? AND manual_locked=1", (project,)
            ).fetchall()
            locked_ids = [str(r["id"]) for r in locked_rows]
            if locked_ids:
                ph = ",".join("?" * len(locked_ids))
                self._conn.execute(
                    f"UPDATE nodes SET cluster_id=NULL, is_representative=0 WHERE project=? AND (cluster_id IS NULL OR cluster_id NOT IN ({ph}))",
                    [project, *locked_ids],
                )
                self._conn.execute("DELETE FROM clusters WHERE project=? AND manual_locked=0", (project,))
            else:
                self._conn.execute("UPDATE nodes SET cluster_id=NULL, is_representative=0 WHERE project=?", (project,))
                self._conn.execute("DELETE FROM clusters WHERE project=?", (project,))
            rel_ph = ",".join("?" * len(_DERIVED_EDGE_RELS))
            self._conn.execute(
                f"DELETE FROM edges WHERE project=? AND rel IN ({rel_ph}) "
                "AND NOT (rel = 'origin_candidate' AND source = 'origin_verify')",
                [project, *_DERIVED_EDGE_RELS],
            )
            self._conn.commit()

    @staticmethod
    def _decode_node(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["props"] = json.loads(d.pop("props_json") or "{}")
        d["source_set"] = json.loads(d.pop("source_set_json") or "[]")
        d["priority_reasons"] = json.loads(d.pop("priority_reasons_json") or "[]")
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        d["is_representative"] = bool(d["is_representative"])
        d["is_shadow_candidate"] = bool(d.get("is_shadow_candidate", 0))
        d["is_inferred"] = bool(d.get("is_inferred", 0))
        d["starred"] = bool(d["starred"])
        return d

    def list_nodes(self, project: str, kind: NodeKind | None = None, *, include_inferred: bool = True) -> list[dict[str, Any]]:
        with self._lock:
            clauses = ["project=?"]
            params: list[Any] = [project]
            if kind is not None:
                clauses.append("kind=?")
                params.append(kind.value)
            if not include_inferred:
                clauses.append("is_inferred=0")
            sql = f"SELECT * FROM nodes WHERE {' AND '.join(clauses)} ORDER BY priority_score DESC, canonical_key ASC"
            rows = self._conn.execute(sql, params).fetchall()
            return [self._decode_node(r) for r in rows]

    def list_edges(self, project: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM edges WHERE project=? AND is_active=1", (project,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["meta"] = json.loads(d.pop("meta_json") or "{}")
                d["is_active"] = bool(d["is_active"])
                out.append(d)
            return out

    def list_clusters(self, project: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM clusters WHERE project=? ORDER BY member_count DESC, id ASC", (project,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["summary"] = json.loads(d.pop("summary_json") or "{}")
                d["match_reasons"] = json.loads(d.pop("match_reasons_json") or "[]")
                d["is_generic_default"] = bool(d["is_generic_default"])
                d["manual_locked"] = bool(d.get("manual_locked", 0))
                out.append(d)
            return out

    def list_changes(self, project: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM change_events WHERE project=? ORDER BY id DESC", (project,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["diff"] = json.loads(d.pop("diff_json") or "{}")
                d["acknowledged"] = bool(d["acknowledged"])
                out.append(d)
            return out

    def list_frontier(self, scan_run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM frontier_items WHERE scan_run_id=? ORDER BY depth ASC, target_key ASC",
                (scan_run_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_observations(self, node_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM observations WHERE node_id=? ORDER BY id DESC LIMIT ?",
                (node_id, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["headers_redacted"] = json.loads(d.pop("headers_redacted_json") or "{}")
                d["meta"] = json.loads(d.pop("meta_json") or "{}")
                out.append(d)
            return out
