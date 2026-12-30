"""SQLAlchemy 2.0 ORM models for asset_graph v2.0-lean (PostgreSQL 16, 13 tables)."""

from __future__ import annotations

import os
import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CHAR,
    Date,
    DateTime,
    ForeignKey,
    Identity,
    Integer,
    SmallInteger,
    Text,
    UniqueConstraint,
    create_engine,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class SourceConfig(Base):
    __tablename__ = "source_configs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    plugin_key: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    credentials_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    daily_quota: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    used_today: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    quota_reset_date: Mapped[date] = mapped_column(Date, nullable=False, server_default=func.current_date())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    name: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    allowed_hosts: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    allowed_cidrs: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    denied_hosts: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    allowed_ports: Mapped[list[int]] = mapped_column(ARRAY(Integer), nullable=False, default=list)
    allow_private_ips: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    schedule_cron: Mapped[str | None] = mapped_column(Text, nullable=True)
    quiet_hours_utc: Mapped[str | None] = mapped_column(Text, nullable=True)
    max_qps: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    max_requests_per_service: Mapped[int] = mapped_column(Integer, nullable=False, default=40)
    max_daily_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=8000)
    max_depth: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=2)
    raw_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    policy_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class RawBlob(Base):
    __tablename__ = "raw_blobs"

    sha256: Mapped[str] = mapped_column(CHAR(64), primary_key=True)
    storage_path: Mapped[str] = mapped_column(Text, nullable=False)
    content_type: Mapped[str] = mapped_column(Text, nullable=False, default="application/octet-stream")
    size_raw: Mapped[int] = mapped_column(Integer, nullable=False)
    size_zst: Mapped[int] = mapped_column(Integer, nullable=False)
    pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class FingerprintBlacklist(Base):
    __tablename__ = "fingerprint_blacklist"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    sig_type: Mapped[str] = mapped_column(Text, nullable=False)
    sig_value: Mapped[str] = mapped_column(Text, nullable=False)
    label: Mapped[str] = mapped_column(Text, nullable=False)


class Cluster(Base):
    __tablename__ = "clusters"
    __table_args__ = (UniqueConstraint("project_id", "sig_type", "sig_value"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    sig_type: Mapped[str] = mapped_column(Text, nullable=False)
    sig_value: Mapped[str] = mapped_column(Text, nullable=False)
    is_generic_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    manual_locked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    match_reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    representative_node_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="SET NULL"))
    member_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Node(Base):
    __tablename__ = "nodes"
    __table_args__ = (UniqueConstraint("project_id", "kind", "canonical_key"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_key: Mapped[str] = mapped_column(Text, nullable=False)
    display_label: Mapped[str] = mapped_column(Text, nullable=False, default="")
    protocol: Mapped[str] = mapped_column(Text, nullable=False, default="http")
    in_scope: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scope_status: Mapped[str] = mapped_column(Text, nullable=False, default="out_of_scope_clue")
    lifecycle: Mapped[str] = mapped_column(Text, nullable=False, default="new")
    triage_status: Mapped[str] = mapped_column(Text, nullable=False, default="untriaged")
    liveness_tier: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    baseline_mode: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    status_class: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    scan_decision: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    asset_category: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    side_tag: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    auth_scheme: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    is_shadow_candidate: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    legacy_score: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    confidence: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=100)
    is_inferred: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    discovered_from_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="SET NULL"))
    expansion_depth: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("clusters.id", ondelete="SET NULL"))
    is_representative: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    priority_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    priority_reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    starred: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    user_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    consecutive_failures: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    source_set: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    props: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_probed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_probe_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Edge(Base):
    __tablename__ = "edges"
    __table_args__ = (UniqueConstraint("project_id", "src_id", "dst_id", "rel", "source"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    src_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    dst_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    rel: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=80)
    evidence_ref: Mapped[str] = mapped_column(Text, nullable=False)
    meta: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class SuppressionRule(Base):
    __tablename__ = "suppression_rules"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    match_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    trigger_type: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    stats_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    seed_fanout_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    requests_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class FrontierItem(Base):
    __tablename__ = "frontier_items"
    __table_args__ = (UniqueConstraint("scan_run_id", "target_kind", "target_key"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False)
    target_kind: Mapped[str] = mapped_column(Text, nullable=False)
    target_key: Mapped[str] = mapped_column(Text, nullable=False)
    depth: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_ref: Mapped[str] = mapped_column(Text, nullable=False, default="")
    trigger_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Observation(Base):
    __tablename__ = "observations"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    scan_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("scan_runs.id", ondelete="SET NULL"))
    node_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    probe_kind: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(Text, nullable=False, default="")
    url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[int | None] = mapped_column(Integer)
    error_kind: Mapped[str] = mapped_column(Text, nullable=False, default="ok")
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    headers_redacted: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    body_len: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    raw_sha256: Mapped[str | None] = mapped_column(CHAR(64), ForeignKey("raw_blobs.sha256", ondelete="SET NULL"))
    skeleton_hash: Mapped[str | None] = mapped_column(Text)
    redirect_location: Mapped[str | None] = mapped_column(Text)
    meta: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class JsSnapshot(Base):
    __tablename__ = "js_snapshots"
    __table_args__ = (UniqueConstraint("js_node_id", "content_sha256"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    js_node_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    content_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    endpoints_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    routes_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    env_hosts_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    b_side_hits_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    sourcemap_sources: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    frontend_intel: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ChangeEvent(Base):
    __tablename__ = "change_events"
    __table_args__ = (UniqueConstraint("project_id", "dedup_key"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    scan_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("scan_runs.id", ondelete="SET NULL"))
    node_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("nodes.id", ondelete="SET NULL"))
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False)
    change_type: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    digest_bucket: Mapped[str] = mapped_column(Text, nullable=False, default="daily_digest")
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    diff_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    acknowledged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


def get_database_url() -> str:
    return os.environ.get("DATABASE_URL", "postgresql+psycopg://asset_graph:asset_graph@postgres:5432/asset_graph")


_ENGINE = None
_SESSION_FACTORY = None


def get_engine():
    global _ENGINE
    if _ENGINE is None:
        pool_size = max(2, int(os.environ.get("PG_POOL_SIZE", "4")))
        max_overflow = max(2, int(os.environ.get("PG_MAX_OVERFLOW", "6")))
        _ENGINE = create_engine(
            get_database_url(),
            pool_pre_ping=True,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=30,
            pool_recycle=1800,
        )
    return _ENGINE


def get_session_factory():
    global _SESSION_FACTORY
    if _SESSION_FACTORY is None:
        _SESSION_FACTORY = sessionmaker(bind=get_engine(), expire_on_commit=False)
    return _SESSION_FACTORY
