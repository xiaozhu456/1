"""PostgreSQL 16 repository mirroring SQLiteAssetStore and exposing v2.0-lean API operations."""

from __future__ import annotations

import json
import re
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Integer, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..guardrail import redact_secrets
from ..models import (
    AssetCategory,
    AuthScheme,
    BaselineMode,
    ChangeSeverity,
    DEFAULT_ALLOWED_PORTS,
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
)
from ..raw_store import RawBlobStore
from .pg_models import (
    ChangeEvent,
    Cluster,
    Edge,
    FingerprintBlacklist,
    FrontierItem,
    JsSnapshot,
    Node,
    Observation,
    Project,
    RawBlob,
    ScanRun,
    SourceConfig,
    SuppressionRule,
    get_session_factory,
)
from .sqlite_store import _DERIVED_EDGE_RELS, compute_next_probe_iso


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _as_uuid(val: str | uuid.UUID) -> uuid.UUID:
    return val if isinstance(val, uuid.UUID) else uuid.UUID(str(val))


def _project_dict(p: Project) -> dict[str, Any]:
    return {
        "id": str(p.id),
        "name": p.name,
        "description": p.description,
        "allowed_hosts": list(p.allowed_hosts or []),
        "allowed_cidrs": list(p.allowed_cidrs or []),
        "denied_hosts": list(p.denied_hosts or []),
        "allowed_ports": list(p.allowed_ports or []),
        "allow_private_ips": bool(p.allow_private_ips),
        "verify_tls": bool(p.verify_tls),
        "schedule_cron": p.schedule_cron,
        "quiet_hours_utc": p.quiet_hours_utc,
        "max_qps": int(p.max_qps),
        "max_requests_per_service": int(p.max_requests_per_service),
        "max_daily_requests": int(p.max_daily_requests),
        "max_depth": int(p.max_depth),
        "raw_retention_days": int(p.raw_retention_days),
        "policy_json": dict(p.policy_json or {}),
        "created_at": _iso(p.created_at),
        "updated_at": _iso(p.updated_at),
    }


def _node_dict(n: Node, project_name: str = "") -> dict[str, Any]:
    return {
        "id": str(n.id),
        "project_id": str(n.project_id),
        "project": project_name or str(n.project_id),
        "kind": n.kind,
        "canonical_key": n.canonical_key,
        "display_label": n.display_label,
        "protocol": n.protocol,
        "in_scope": bool(n.in_scope),
        "scope_status": str(n.scope_status or (ScopeStatus.IN_SCOPE.value if n.in_scope else ScopeStatus.OUT_OF_SCOPE_CLUE.value)),
        "lifecycle": n.lifecycle,
        "triage_status": n.triage_status,
        "liveness_tier": n.liveness_tier,
        "baseline_mode": n.baseline_mode,
        "status_class": n.status_class,
        "scan_decision": n.scan_decision,
        "asset_category": n.asset_category,
        "side_tag": n.side_tag,
        "auth_scheme": n.auth_scheme,
        "is_shadow_candidate": bool(n.is_shadow_candidate),
        "legacy_score": int(n.legacy_score),
        "confidence": int(n.confidence),
        "is_inferred": bool(n.is_inferred),
        "discovered_from_id": str(n.discovered_from_id) if n.discovered_from_id else None,
        "expansion_depth": int(n.expansion_depth),
        "cluster_id": str(n.cluster_id) if n.cluster_id else None,
        "is_representative": bool(n.is_representative),
        "priority_score": int(n.priority_score),
        "priority_reasons": list(n.priority_reasons or []),
        "tags": list(n.tags or []),
        "starred": bool(n.starred),
        "user_note": n.user_note,
        "consecutive_failures": int(n.consecutive_failures),
        "source_set": list(n.source_set or []),
        "props": dict(n.props or {}),
        "first_seen": _iso(n.first_seen),
        "last_seen": _iso(n.last_seen),
        "last_probed_at": _iso(n.last_probed_at),
        "next_probe_at": _iso(n.next_probe_at),
    }


def _cluster_dict(c: Cluster) -> dict[str, Any]:
    return {
        "id": str(c.id),
        "project_id": str(c.project_id),
        "sig_type": c.sig_type,
        "sig_value": c.sig_value,
        "is_generic_default": bool(c.is_generic_default),
        "manual_locked": bool(c.manual_locked),
        "match_reasons": list(c.match_reasons or []),
        "representative_node_id": str(c.representative_node_id) if c.representative_node_id else None,
        "member_count": int(c.member_count),
        "summary": dict(c.summary_json or {}),
        "first_seen": _iso(c.first_seen),
        "last_seen": _iso(c.last_seen),
    }


def _edge_dict(e: Edge) -> dict[str, Any]:
    return {
        "id": str(e.id),
        "project_id": str(e.project_id),
        "src_id": str(e.src_id),
        "dst_id": str(e.dst_id),
        "rel": e.rel,
        "source": e.source,
        "confidence": int(e.confidence),
        "evidence_ref": e.evidence_ref,
        "meta": dict(e.meta or {}),
        "is_active": bool(e.is_active),
        "first_seen": _iso(e.first_seen),
        "last_seen": _iso(e.last_seen),
    }


def _change_dict(c: ChangeEvent) -> dict[str, Any]:
    return {
        "id": int(c.id),
        "project_id": str(c.project_id),
        "scan_run_id": str(c.scan_run_id) if c.scan_run_id else None,
        "node_id": str(c.node_id) if c.node_id else None,
        "dedup_key": c.dedup_key,
        "change_type": c.change_type,
        "severity": c.severity,
        "digest_bucket": c.digest_bucket,
        "summary": c.summary,
        "diff": dict(c.diff_json or {}),
        "acknowledged": bool(c.acknowledged),
        "notified_at": _iso(c.notified_at),
        "created_at": _iso(c.created_at),
    }


def _run_dict(r: ScanRun) -> dict[str, Any]:
    return {
        "id": str(r.id),
        "project_id": str(r.project_id),
        "trigger_type": r.trigger_type,
        "mode": r.mode,
        "status": r.status,
        "stats": dict(r.stats_json or {}),
        "seed_fanout": dict(r.seed_fanout_json or {}),
        "requests_used": int(r.requests_used),
        "error_summary": r.error_summary,
        "started_at": _iso(r.started_at),
        "finished_at": _iso(r.finished_at),
        "created_at": _iso(r.created_at),
    }


def _source_dict(s: SourceConfig, *, redact_creds: bool = True) -> dict[str, Any]:
    creds = dict(s.credentials_json or {})
    if redact_creds:
        creds = {k: ("***" if v else "") for k, v in creds.items()}
    return {
        "id": str(s.id),
        "plugin_key": s.plugin_key,
        "display_name": s.display_name,
        "enabled": bool(s.enabled),
        "credentials_json": creds,
        "config_json": dict(s.config_json or {}),
        "daily_quota": int(s.daily_quota),
        "used_today": int(s.used_today),
        "quota_reset_date": s.quota_reset_date.isoformat() if s.quota_reset_date else None,
        "updated_at": _iso(s.updated_at),
    }


class PGAssetStore:
    """Runner-compatible & API-ready PostgreSQL 16 repository."""

    def __init__(self, raw_root: str = "/data/raw", session_factory=None) -> None:
        self.raw_store = RawBlobStore(raw_root)
        self._sf = session_factory or get_session_factory()
        self._project_id_cache: dict[str, uuid.UUID] = {}

    def close(self) -> None:
        return

    def _session(self) -> Session:
        return self._sf()

    def _pid(self, session: Session, project_ref: str) -> uuid.UUID:
        if project_ref in self._project_id_cache:
            return self._project_id_cache[project_ref]
        try:
            u = uuid.UUID(str(project_ref))
            self._project_id_cache[project_ref] = u
            return u
        except ValueError:
            pass
        p = session.execute(select(Project).where(Project.name == project_ref)).scalar_one_or_none()
        if p is None:
            raise ValueError(f"project not found: {project_ref}")
        self._project_id_cache[project_ref] = p.id
        return p.id

    # ---- Projects ----
    def create_project(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._session() as s:
            p = Project(
                name=str(data["name"]).strip(),
                description=str(data.get("description") or ""),
                allowed_hosts=list(data["allowed_hosts"]) if data.get("allowed_hosts") is not None else ["*"],
                allowed_cidrs=list(data.get("allowed_cidrs") or []),
                denied_hosts=list(data.get("denied_hosts") or []),
                allowed_ports=[int(x) for x in data["allowed_ports"]] if data.get("allowed_ports") is not None else list(DEFAULT_ALLOWED_PORTS),
                allow_private_ips=bool(data.get("allow_private_ips", False)),
                verify_tls=bool(data.get("verify_tls", True)),
                schedule_cron=data.get("schedule_cron") or None,
                quiet_hours_utc=data.get("quiet_hours_utc") or None,
                max_qps=int(data.get("max_qps", 5)),
                max_requests_per_service=int(data.get("max_requests_per_service", 40)),
                max_daily_requests=int(data.get("max_daily_requests", 8000)),
                max_depth=int(data.get("max_depth", 2)),
                raw_retention_days=int(data.get("raw_retention_days", 30)),
                policy_json=dict(data.get("policy_json") or {}),
            )
            s.add(p)
            s.commit()
            s.refresh(p)
            return _project_dict(p)

    def list_projects(self) -> list[dict[str, Any]]:
        with self._session() as s:
            rows = s.execute(select(Project).order_by(Project.created_at.desc())).scalars().all()
            return [_project_dict(p) for p in rows]

    def get_project(self, pid: str) -> dict[str, Any] | None:
        with self._session() as s:
            try:
                u = self._pid(s, pid)
            except ValueError:
                return None
            p = s.get(Project, u)
            return _project_dict(p) if p else None

    def update_project(self, pid: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._session() as s:
            p = s.get(Project, self._pid(s, pid))
            if not p:
                return None
            for k in (
                "description", "allowed_hosts", "allowed_cidrs", "denied_hosts",
                "allowed_ports", "allow_private_ips", "verify_tls", "schedule_cron",
                "quiet_hours_utc", "max_qps", "max_requests_per_service",
                "max_daily_requests", "max_depth", "raw_retention_days", "policy_json",
            ):
                if k in patch:
                    setattr(p, k, patch[k])
            p.updated_at = datetime.now(timezone.utc)
            s.commit()
            s.refresh(p)
            return _project_dict(p)

    def delete_project(self, pid: str) -> bool:
        with self._session() as s:
            p = s.get(Project, self._pid(s, pid))
            if not p:
                return False
            s.delete(p)
            s.commit()
            return True

    # ---- Source configs & quota ----
    def list_sources(self, *, redact_creds: bool = True) -> list[dict[str, Any]]:
        with self._session() as s:
            rows = s.execute(select(SourceConfig).order_by(SourceConfig.plugin_key)).scalars().all()
            return [_source_dict(r, redact_creds=redact_creds) for r in rows]

    def get_source(self, plugin_key: str, *, redact_creds: bool = False) -> dict[str, Any] | None:
        with self._session() as s:
            r = s.execute(select(SourceConfig).where(SourceConfig.plugin_key == plugin_key)).scalar_one_or_none()
            return _source_dict(r, redact_creds=redact_creds) if r else None

    def update_source(self, plugin_key: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._session() as s:
            r = s.execute(select(SourceConfig).where(SourceConfig.plugin_key == plugin_key)).scalar_one_or_none()
            if not r:
                return None
            if "enabled" in patch:
                r.enabled = bool(patch["enabled"])
            if "display_name" in patch and patch["display_name"]:
                r.display_name = str(patch["display_name"])
            if "daily_quota" in patch:
                r.daily_quota = max(0, int(patch["daily_quota"]))
            if "config_json" in patch and isinstance(patch["config_json"], dict):
                merged_cfg = dict(r.config_json or {})
                merged_cfg.update(patch["config_json"])
                r.config_json = merged_cfg
            if "credentials_json" in patch and isinstance(patch["credentials_json"], dict):
                merged_cred = dict(r.credentials_json or {})
                for k, v in patch["credentials_json"].items():
                    if v != "***":
                        merged_cred[k] = v
                r.credentials_json = merged_cred
            r.updated_at = datetime.now(timezone.utc)
            s.commit()
            s.refresh(r)
            return _source_dict(r, redact_creds=True)

    def consume_source_quota(self, plugin_key: str, amount: int = 1) -> bool:
        today = date.today()
        with self._session() as s:
            r = s.execute(select(SourceConfig).where(SourceConfig.plugin_key == plugin_key).with_for_update()).scalar_one_or_none()
            if not r or not r.enabled:
                return False
            if r.quota_reset_date != today:
                r.used_today = 0
                r.quota_reset_date = today
            if r.used_today + amount > r.daily_quota:
                s.commit()
                return False
            r.used_today += amount
            s.commit()
            return True

    def record_source_usage(self, plugin_key: str, amount: int = 1) -> None:
        """Increment used_today counter without blocking callers (for LLM / metered telemetry)."""
        today = date.today()
        with self._session() as s:
            r = s.execute(select(SourceConfig).where(SourceConfig.plugin_key == plugin_key).with_for_update()).scalar_one_or_none()
            if not r:
                return
            if r.quota_reset_date != today:
                r.used_today = 0
                r.quota_reset_date = today
            r.used_today += max(0, int(amount))
            s.commit()

    # ---- Blacklist & suppression ----
    def add_blacklist_entry(self, sig_type: str, sig_value: str, label: str, project_id: str | None = None) -> dict[str, Any]:
        with self._session() as s:
            pid = self._pid(s, project_id) if project_id else None
            existing = s.execute(
                select(FingerprintBlacklist).where(
                    FingerprintBlacklist.project_id == pid,
                    FingerprintBlacklist.sig_type == sig_type,
                    FingerprintBlacklist.sig_value == sig_value,
                )
            ).scalar_one_or_none()
            if existing:
                return {"id": str(existing.id), "sig_type": existing.sig_type, "sig_value": existing.sig_value, "label": existing.label, "project_id": str(existing.project_id) if existing.project_id else None}
            row = FingerprintBlacklist(project_id=pid, sig_type=sig_type, sig_value=sig_value, label=label)
            s.add(row)
            s.commit()
            s.refresh(row)
            return {"id": str(row.id), "sig_type": row.sig_type, "sig_value": row.sig_value, "label": row.label, "project_id": str(row.project_id) if row.project_id else None}

    def list_blacklist(self) -> list[dict[str, Any]]:
        with self._session() as s:
            rows = s.execute(select(FingerprintBlacklist)).scalars().all()
            return [{"id": str(r.id), "project_id": str(r.project_id) if r.project_id else None, "sig_type": r.sig_type, "sig_value": r.sig_value, "label": r.label} for r in rows]

    def delete_blacklist(self, bid: str) -> bool:
        with self._session() as s:
            row = s.get(FingerprintBlacklist, _as_uuid(bid))
            if not row:
                return False
            s.delete(row)
            s.commit()
            return True

    def is_blacklisted_fingerprint(self, sig_type: str, sig_value: str) -> bool:
        with self._session() as s:
            row = s.execute(
                select(FingerprintBlacklist.id).where(
                    FingerprintBlacklist.sig_type == sig_type,
                    FingerprintBlacklist.sig_value == sig_value,
                ).limit(1)
            ).first()
            return row is not None

    def list_suppression_rules(self, project_id: str | None = None) -> list[dict[str, Any]]:
        with self._session() as s:
            q = select(SuppressionRule)
            if project_id:
                pid = self._pid(s, project_id)
                q = q.where((SuppressionRule.project_id == pid) | (SuppressionRule.project_id.is_(None)))
            rows = s.execute(q.order_by(SuppressionRule.updated_at.desc())).scalars().all()
            return [
                {
                    "id": str(r.id),
                    "project_id": str(r.project_id) if r.project_id else None,
                    "name": r.name,
                    "enabled": bool(r.enabled),
                    "match_json": dict(r.match_json or {}),
                    "action": r.action,
                    "hit_count": int(r.hit_count),
                    "updated_at": _iso(r.updated_at),
                }
                for r in rows
            ]

    def create_suppression_rule(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._session() as s:
            pid = self._pid(s, data["project_id"]) if data.get("project_id") else None
            r = SuppressionRule(
                project_id=pid,
                name=str(data["name"]),
                enabled=bool(data.get("enabled", True)),
                match_json=dict(data.get("match_json") or {}),
                action=str(data.get("action") or "hide_in_default"),
            )
            s.add(r)
            s.commit()
            s.refresh(r)
            return {
                "id": str(r.id), "project_id": str(r.project_id) if r.project_id else None,
                "name": r.name, "enabled": bool(r.enabled), "match_json": dict(r.match_json or {}),
                "action": r.action, "hit_count": int(r.hit_count), "updated_at": _iso(r.updated_at),
            }

    def delete_suppression_rule(self, rid: str) -> bool:
        with self._session() as s:
            r = s.get(SuppressionRule, _as_uuid(rid))
            if not r:
                return False
            s.delete(r)
            s.commit()
            return True

    @staticmethod
    def _node_matches_suppression(n: Node, mj: dict[str, Any]) -> bool:
        if mj.get("kind") and n.kind != mj["kind"]:
            return False
        if mj.get("status_class") and n.status_class != mj["status_class"]:
            return False
        if mj.get("asset_category") and n.asset_category != mj["asset_category"]:
            return False
        if mj.get("path_prefix") and mj["path_prefix"] not in n.canonical_key:
            return False
        props = dict(n.props or {})
        if mj.get("favicon_mmh3") and str(props.get("favicon_mmh3") or "") != str(mj["favicon_mmh3"]):
            return False
        if mj.get("key_regex"):
            try:
                if not re.search(str(mj["key_regex"]), n.canonical_key):
                    return False
            except re.error:
                return False
        if mj.get("http_status") is not None:
            try:
                if props.get("http_status") != int(mj["http_status"]):
                    return False
            except (TypeError, ValueError):
                return False
        if "wildcard_dns" in mj and bool(props.get("wildcard_dns") or props.get("wildcard_folded")) != bool(mj["wildcard_dns"]):
            return False
        if mj.get("baseline_mode") and n.baseline_mode != mj["baseline_mode"]:
            return False
        if mj.get("liveness_tier") and n.liveness_tier != mj["liveness_tier"]:
            return False
        if mj.get("side_tag") and n.side_tag != mj["side_tag"]:
            return False
        return True

    def get_muted_node_ids(self, project_id: str) -> set[str]:
        with self._session() as s:
            pid = self._pid(s, project_id)
            rules = s.execute(
                select(SuppressionRule).where(
                    SuppressionRule.enabled.is_(True),
                    SuppressionRule.action == "mute_alerts",
                    (SuppressionRule.project_id == pid) | (SuppressionRule.project_id.is_(None)),
                )
            ).scalars().all()
            if not rules:
                return set()
            nodes = s.execute(select(Node).where(Node.project_id == pid)).scalars().all()
            muted: set[str] = set()
            for r in rules:
                mj = dict(r.match_json or {})
                for n in nodes:
                    if self._node_matches_suppression(n, mj):
                        muted.add(str(n.id))
            return muted

    def apply_suppression_rules(self, project_id: str) -> int:
        total_hits = 0
        with self._session() as s:
            pid = self._pid(s, project_id)
            rules = s.execute(
                select(SuppressionRule).where(
                    SuppressionRule.enabled.is_(True),
                    (SuppressionRule.project_id == pid) | (SuppressionRule.project_id.is_(None)),
                )
            ).scalars().all()
            nodes = s.execute(select(Node).where(Node.project_id == pid)).scalars().all()
            suppressed_ids: set[uuid.UUID] = set()
            for r in rules:
                mj = dict(r.match_json or {})
                hits = 0
                for n in nodes:
                    if not self._node_matches_suppression(n, mj):
                        continue
                    hits += 1
                    if r.action == "hide_in_default":
                        suppressed_ids.add(n.id)
                        if n.lifecycle != NodeLifecycle.SUPPRESSED.value:
                            n.lifecycle = NodeLifecycle.SUPPRESSED.value
                r.hit_count = hits
                total_hits += hits
            # Re-activate nodes that were previously suppressed by rules that are now disabled/deleted
            for n in nodes:
                if n.lifecycle == NodeLifecycle.SUPPRESSED.value and n.id not in suppressed_ids:
                    n.lifecycle = NodeLifecycle.ACTIVE.value if n.last_probed_at is not None else NodeLifecycle.NEW.value
            s.commit()
        return total_hits

    # ---- Raw blobs ----
    def save_raw_blob(self, payload: bytes, content_type: str, *, retention_days: int = 30, pinned: bool = False) -> str:
        digest, rel_path, size_raw, size_zst = self.raw_store.put(payload, content_type)
        now = datetime.now(timezone.utc)
        exp = now + timedelta(days=max(1, retention_days))
        with self._session() as s:
            existing = s.get(RawBlob, digest)
            if existing is None:
                s.add(RawBlob(sha256=digest, storage_path=rel_path, content_type=content_type, size_raw=size_raw, size_zst=size_zst, pinned=pinned, first_seen=now, last_seen=now, expires_at=exp))
            else:
                existing.last_seen = now
                if exp > existing.expires_at:
                    existing.expires_at = exp
                if pinned:
                    existing.pinned = True
            s.commit()
        return digest

    def gc_raw(self, *, dry_run: bool = False) -> list[str]:
        now = datetime.now(timezone.utc)
        with self._session() as s:
            rows = s.execute(select(RawBlob).where(RawBlob.pinned.is_(False), RawBlob.expires_at < now)).scalars().all()
            targets = [str(r.sha256).strip() for r in rows]
            if dry_run or not targets:
                return targets
            for r in rows:
                self.raw_store.delete(str(r.sha256).strip())
                s.delete(r)
            s.commit()
        return targets

    # ---- Scan runs & frontier ----
    def create_scan_run(self, project: str, mode: str = "full", trigger_type: str = "manual") -> str:
        with self._session() as s:
            pid = self._pid(s, project)
            r = ScanRun(project_id=pid, trigger_type=trigger_type, mode=mode, status=ScanStatus.PENDING.value)
            s.add(r)
            s.commit()
            s.refresh(r)
            return str(r.id)

    def get_scan_run(self, run_id: str) -> dict[str, Any] | None:
        with self._session() as s:
            r = s.get(ScanRun, _as_uuid(run_id))
            return _run_dict(r) if r else None

    def list_scan_runs(self, project: str, limit: int = 30) -> list[dict[str, Any]]:
        with self._session() as s:
            pid = self._pid(s, project)
            rows = s.execute(select(ScanRun).where(ScanRun.project_id == pid).order_by(ScanRun.created_at.desc()).limit(limit)).scalars().all()
            return [_run_dict(r) for r in rows]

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
        with self._session() as s:
            r = s.get(ScanRun, _as_uuid(run_id))
            if not r:
                return
            if status is not None:
                raw_st = status.value if hasattr(status, "value") else str(status)
                val = raw_st if raw_st in ("pending", "running", "completed", "partial_failed", "failed", "cancelled") else "failed"
                r.status = val
            if stats is not None:
                r.stats_json = stats
            if seed_fanout is not None:
                r.seed_fanout_json = seed_fanout
            if requests_used is not None:
                r.requests_used = int(requests_used)
            if error_summary is not None:
                r.error_summary = redact_secrets(error_summary)
            if started_at is not None:
                r.started_at = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
            if finished_at is not None:
                r.finished_at = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
            s.commit()

    def get_latest_run(self, project: str | None = None) -> dict[str, Any] | None:
        with self._session() as s:
            q = select(ScanRun)
            if project:
                q = q.where(ScanRun.project_id == self._pid(s, project))
            r = s.execute(q.order_by(ScanRun.created_at.desc()).limit(1)).scalar_one_or_none()
            return _run_dict(r) if r else None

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
        eff_st = status.value if status.value in ("pending", "queued", "running", "retry_wait", "done", "skipped_scope", "skipped_budget", "failed_permanent") else "skipped_scope"
        with self._session() as s:
            pid = self._pid(s, project)
            rid = _as_uuid(scan_run_id)
            stmt = (
                pg_insert(FrontierItem)
                .values(
                    project_id=pid,
                    scan_run_id=rid,
                    target_kind=target_kind,
                    target_key=target_key,
                    depth=int(depth),
                    priority=int(priority),
                    source_ref=source_ref,
                    trigger_reason=trigger_reason,
                    status=eff_st,
                )
                .on_conflict_do_nothing(index_elements=["scan_run_id", "target_kind", "target_key"])
                .returning(FrontierItem.id)
            )
            inserted = s.execute(stmt).first()
            s.commit()
            return inserted is not None

    def pop_next_frontier(self, scan_run_id: str) -> dict[str, Any] | None:
        rid = _as_uuid(scan_run_id)
        with self._session() as s:
            row = s.execute(
                select(FrontierItem)
                .where(FrontierItem.scan_run_id == rid, FrontierItem.status.in_(["pending", "retry_wait"]))
                .order_by(FrontierItem.priority.desc(), FrontierItem.depth.asc(), FrontierItem.updated_at.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            ).scalar_one_or_none()
            if not row:
                return None
            row.status = "running"
            row.attempts = int(row.attempts) + 1
            row.updated_at = datetime.now(timezone.utc)
            s.commit()
            return {
                "id": str(row.id),
                "project_id": str(row.project_id),
                "scan_run_id": str(row.scan_run_id),
                "target_kind": row.target_kind,
                "target_key": row.target_key,
                "depth": int(row.depth),
                "priority": int(row.priority),
                "source_ref": row.source_ref,
                "trigger_reason": row.trigger_reason,
                "status": row.status,
                "attempts": int(row.attempts),
                "last_error": row.last_error,
            }

    def mark_frontier(self, item_id: str, status: FrontierStatus, last_error: str = "") -> None:
        eff_st = status.value if status.value in ("pending", "queued", "running", "retry_wait", "done", "skipped_scope", "skipped_budget", "failed_permanent") else "failed_permanent"
        with self._session() as s:
            row = s.get(FrontierItem, _as_uuid(item_id))
            if row:
                row.status = eff_st
                row.last_error = last_error[:500]
                row.updated_at = datetime.now(timezone.utc)
                s.commit()

    def reset_running_frontier(self, scan_run_id: str) -> int:
        with self._session() as s:
            res = s.execute(
                text("UPDATE frontier_items SET status='pending', updated_at=NOW() WHERE scan_run_id=:rid AND status='running'"),
                {"rid": _as_uuid(scan_run_id)},
            )
            s.commit()
            return int(res.rowcount or 0)

    def cancel_scan_run(self, scan_run_id: str) -> int:
        rid = _as_uuid(scan_run_id)
        with self._session() as s:
            res = s.execute(
                text(
                    "UPDATE frontier_items "
                    "SET status='skipped_budget', last_error='cancelled', updated_at=NOW() "
                    "WHERE scan_run_id=:rid AND status IN ('pending','queued','running','retry_wait')"
                ),
                {"rid": rid},
            )
            s.execute(
                text(
                    "UPDATE scan_runs "
                    "SET status='cancelled', finished_at=COALESCE(finished_at, NOW()) "
                    "WHERE id=:rid AND status IN ('pending','running')"
                ),
                {"rid": rid},
            )
            s.commit()
            return int(res.rowcount or 0)

    def list_frontier(self, scan_run_id: str) -> list[dict[str, Any]]:
        with self._session() as s:
            rows = s.execute(
                select(FrontierItem).where(FrontierItem.scan_run_id == _as_uuid(scan_run_id)).order_by(FrontierItem.depth.asc(), FrontierItem.target_key.asc())
            ).scalars().all()
            return [
                {
                    "id": str(r.id), "target_kind": r.target_kind, "target_key": r.target_key,
                    "depth": int(r.depth), "priority": int(r.priority), "source_ref": r.source_ref,
                    "trigger_reason": r.trigger_reason, "status": r.status, "attempts": int(r.attempts),
                    "last_error": r.last_error, "updated_at": _iso(r.updated_at),
                }
                for r in rows
            ]

    def frontier_counts(self, scan_run_id: str) -> dict[str, int]:
        with self._session() as s:
            rows = s.execute(
                select(FrontierItem.status, func.count()).where(FrontierItem.scan_run_id == _as_uuid(scan_run_id)).group_by(FrontierItem.status)
            ).all()
            return {str(st): int(cnt) for st, cnt in rows}

    # ---- Nodes ----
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
        now = datetime.now(timezone.utc)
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

        parent_uuid = _as_uuid(discovered_from_id) if discovered_from_id else None
        for _attempt in range(2):
            try:
                return self._upsert_node_once(
                    project, kind, canonical_key,
                    display_label=display_label, protocol=protocol, inferred_proto=inferred_proto,
                    scope_status=scope_status, source=source, props_patch=props_patch,
                    liveness_tier=liveness_tier, baseline_mode=baseline_mode,
                    status_class=status_class, scan_decision=scan_decision,
                    lifecycle=lifecycle, triage_status=triage_status,
                    asset_category=asset_category, side_tag=side_tag,
                    auth_scheme=auth_scheme, is_shadow_candidate=is_shadow_candidate,
                    legacy_score=legacy_score, confidence=confidence,
                    is_inferred=is_inferred, parent_uuid=parent_uuid,
                    expansion_depth=expansion_depth,
                )
            except IntegrityError:
                if _attempt == 1:
                    raise
        raise RuntimeError("unreachable")

    def _upsert_node_once(
        self,
        project: str,
        kind: NodeKind,
        canonical_key: str,
        *,
        display_label: str,
        protocol: str | None,
        inferred_proto: str,
        scope_status: ScopeStatus | None,
        source: str,
        props_patch: dict[str, Any] | None,
        liveness_tier: LivenessTier | None,
        baseline_mode: BaselineMode | None,
        status_class: StatusClass | None,
        scan_decision: ScanDecision | None,
        lifecycle: NodeLifecycle | None,
        triage_status: TriageStatus | None,
        asset_category: AssetCategory | None,
        side_tag: SideTag | None,
        auth_scheme: AuthScheme | None,
        is_shadow_candidate: bool | None,
        legacy_score: int | None,
        confidence: int | None,
        is_inferred: bool | None,
        parent_uuid: uuid.UUID | None,
        expansion_depth: int | None,
    ) -> tuple[str, bool]:
        now = datetime.now(timezone.utc)
        with self._session() as s:
            pid = self._pid(s, project)
            n = s.execute(
                select(Node).where(Node.project_id == pid, Node.kind == kind.value, Node.canonical_key == canonical_key)
            ).scalar_one_or_none()
            if n is None:
                n = Node(
                    project_id=pid,
                    kind=kind.value,
                    canonical_key=canonical_key,
                    display_label=display_label or canonical_key,
                    protocol=inferred_proto,
                    in_scope=(scope_status == ScopeStatus.IN_SCOPE) if scope_status is not None else False,
                    scope_status=(scope_status or ScopeStatus.OUT_OF_SCOPE_CLUE).value,
                    lifecycle=(lifecycle or NodeLifecycle.NEW).value,
                    triage_status=(triage_status or TriageStatus.UNTRIAGED).value,
                    liveness_tier=(liveness_tier or LivenessTier.UNKNOWN).value,
                    baseline_mode=(baseline_mode or BaselineMode.UNKNOWN).value,
                    status_class=(status_class or StatusClass.UNKNOWN).value,
                    scan_decision=(scan_decision or ScanDecision.PENDING).value,
                    asset_category=(asset_category or AssetCategory.UNKNOWN).value,
                    side_tag=(side_tag or SideTag.UNKNOWN).value,
                    auth_scheme=(auth_scheme or AuthScheme.UNKNOWN).value,
                    is_shadow_candidate=bool(is_shadow_candidate),
                    legacy_score=int(legacy_score or 0),
                    confidence=int(confidence if confidence is not None else 100),
                    is_inferred=bool(is_inferred),
                    discovered_from_id=parent_uuid,
                    expansion_depth=int(expansion_depth or 0),
                    source_set=[source] if source else [],
                    props=dict(props_patch or {}),
                    first_seen=now,
                    last_seen=now,
                )
                s.add(n)
                s.commit()
                s.refresh(n)
                return str(n.id), True

            if display_label:
                n.display_label = display_label
            if protocol is not None:
                n.protocol = protocol
            if scope_status is not None:
                n.in_scope = scope_status == ScopeStatus.IN_SCOPE
                n.scope_status = scope_status.value
            if lifecycle is not None:
                n.lifecycle = lifecycle.value
            if triage_status is not None:
                n.triage_status = triage_status.value
            if liveness_tier is not None:
                n.liveness_tier = liveness_tier.value
            if baseline_mode is not None:
                n.baseline_mode = baseline_mode.value
            if status_class is not None:
                n.status_class = status_class.value
            if scan_decision is not None:
                n.scan_decision = scan_decision.value
            if asset_category is not None:
                n.asset_category = asset_category.value
            if side_tag is not None:
                n.side_tag = side_tag.value
            if auth_scheme is not None:
                n.auth_scheme = auth_scheme.value
            if is_shadow_candidate is not None:
                n.is_shadow_candidate = bool(is_shadow_candidate)
            if legacy_score is not None:
                n.legacy_score = int(legacy_score)
            if is_inferred is False:
                n.is_inferred = False
                n.confidence = int(confidence if confidence is not None else max(n.confidence, 100))
            elif is_inferred is True and n.is_inferred:
                n.confidence = int(confidence if confidence is not None else n.confidence)
            elif confidence is not None:
                n.confidence = max(int(n.confidence), int(confidence))
            if n.discovered_from_id is None and parent_uuid is not None:
                n.discovered_from_id = parent_uuid
            if expansion_depth is not None and (int(n.expansion_depth) == 0 and n.discovered_from_id is None or expansion_depth < int(n.expansion_depth)):
                n.expansion_depth = int(expansion_depth)
            if source:
                srcs = set(n.source_set or [])
                srcs.add(source)
                n.source_set = sorted(srcs)
            if props_patch:
                merged = dict(n.props or {})
                merged.update(props_patch)
                n.props = merged
            n.last_seen = now
            s.commit()
            return str(n.id), False

    def patch_node_user_fields(
        self,
        node_id: str,
        *,
        triage_status: TriageStatus | None = None,
        tags: list[str] | None = None,
        starred: bool | None = None,
        user_note: str | None = None,
        lifecycle: NodeLifecycle | None = None,
    ) -> dict[str, Any] | None:
        with self._session() as s:
            n = s.get(Node, _as_uuid(node_id))
            if not n:
                return None
            if triage_status is not None:
                n.triage_status = triage_status.value
            if tags is not None:
                n.tags = list(tags)
            if starred is not None:
                n.starred = bool(starred)
            if user_note is not None:
                n.user_note = user_note
            if lifecycle is not None:
                n.lifecycle = lifecycle.value
            s.commit()
            s.refresh(n)
            return _node_dict(n)

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self._session() as s:
            n = s.get(Node, _as_uuid(node_id))
            return _node_dict(n) if n else None

    def get_node_by_key(self, project: str, kind: NodeKind, canonical_key: str) -> dict[str, Any] | None:
        with self._session() as s:
            pid = self._pid(s, project)
            n = s.execute(select(Node).where(Node.project_id == pid, Node.kind == kind.value, Node.canonical_key == canonical_key)).scalar_one_or_none()
            return _node_dict(n) if n else None

    def list_nodes(self, project: str, kind: NodeKind | None = None, *, include_inferred: bool = True) -> list[dict[str, Any]]:
        with self._session() as s:
            pid = self._pid(s, project)
            q = select(Node).where(Node.project_id == pid)
            if kind is not None:
                q = q.where(Node.kind == kind.value)
            if not include_inferred:
                q = q.where(Node.is_inferred.is_(False))
            rows = s.execute(q.order_by(Node.priority_score.desc(), Node.canonical_key.asc())).scalars().all()
            return [_node_dict(n, project) for n in rows]

    def query_nodes(self, project_id: str, filters: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
        with self._session() as s:
            pid = self._pid(s, project_id)
            q = select(Node).where(Node.project_id == pid)
            if filters.get("kind"):
                q = q.where(Node.kind == filters["kind"])
            if filters.get("in_scope") is not None:
                q = q.where(Node.in_scope.is_(bool(filters["in_scope"])))
            if filters.get("lifecycle"):
                q = q.where(Node.lifecycle == filters["lifecycle"])
            if filters.get("liveness_tier"):
                q = q.where(Node.liveness_tier == filters["liveness_tier"])
            if filters.get("status_class"):
                q = q.where(Node.status_class == filters["status_class"])
            if filters.get("asset_category"):
                cats = [c.strip() for c in str(filters["asset_category"]).split(",") if c.strip()]
                q = q.where(Node.asset_category.in_(cats))
            if filters.get("side_tag"):
                q = q.where(Node.side_tag == filters["side_tag"])
            if filters.get("auth_scheme"):
                q = q.where(Node.auth_scheme == filters["auth_scheme"])
            if filters.get("is_shadow_candidate") is not None:
                q = q.where(Node.is_shadow_candidate.is_(bool(filters["is_shadow_candidate"])))
            if filters.get("triage_status"):
                q = q.where(Node.triage_status == filters["triage_status"])
            if filters.get("min_legacy_score") is not None:
                q = q.where(Node.legacy_score >= int(filters["min_legacy_score"]))
            if filters.get("min_score") is not None:
                q = q.where(Node.priority_score >= int(filters["min_score"]))
            if filters.get("only_rep"):
                q = q.where(Node.is_representative.is_(True))
            if filters.get("hide_suppressed", True):
                q = q.where(Node.lifecycle != NodeLifecycle.SUPPRESSED.value)
            if not filters.get("include_inferred", False):
                q = q.where(Node.is_inferred.is_(False))
            if filters.get("q"):
                term = f"%{filters['q']}%"
                q = q.where(Node.canonical_key.ilike(term))
            if filters.get("subnet_24"):
                q = q.where(Node.props["subnet_24"].astext == str(filters["subnet_24"]))
            if filters.get("has_openapi_or_sourcemap"):
                q = q.where(
                    (Node.props["open_api_detected"].astext == "true")
                    | (Node.props["sourcemap_sources"].astext != "[]")
                )
            if filters.get("has_customization"):
                q = q.where(func.jsonb_array_length(func.coalesce(Node.props["customization_evidence"], text("'[]'::jsonb"))) > 0)
            if filters.get("auth_outlier"):
                q = q.where(Node.props["auth_inconsistency_outlier"].astext == "true")
            if filters.get("edge_side_site"):
                q = q.where(
                    Node.kind == NodeKind.SERVICE.value,
                    Node.in_scope.is_(False),
                    (
                        Node.props.has_key("mapping_sources")
                        | (Node.props["pivot_query"].astext.ilike("%cert=%"))
                        | (Node.props["from_portscan"].astext == "true")
                    ),
                )
            if filters.get("non_cdn_vuln_ip"):
                q = q.where(
                    Node.kind == NodeKind.IP.value,
                    func.jsonb_array_length(func.coalesce(Node.props["internetdb_vulns"], text("'[]'::jsonb"))) > 0,
                    func.coalesce(Node.props["cdn_waf_vendor"].astext, "") == "",
                )
            if filters.get("ai_high_risk"):
                q = q.where(
                    Node.kind == NodeKind.SERVICE.value,
                    Node.props.has_key("ai_analysis"),
                    (
                        (func.jsonb_array_length(func.coalesce(Node.props["ai_analysis"]["risk_tags"], text("'[]'::jsonb"))) > 0)
                        | (func.coalesce(Node.props["ai_analysis"]["suggested_boost"].astext, "0").cast(Integer) >= 10)
                    ),
                )
            if filters.get("ai_risk_tag"):
                raw_tags = [t.strip().lower() for t in str(filters["ai_risk_tag"]).split(",") if t.strip()]
                if raw_tags:
                    from sqlalchemy import or_
                    q = q.where(
                        Node.kind == NodeKind.SERVICE.value,
                        Node.props.has_key("ai_analysis"),
                        or_(*(Node.props["ai_analysis"]["risk_tags"].contains([t]) for t in raw_tags)),
                    )
            if filters.get("has_js_secrets"):
                q = q.where(
                    Node.kind == NodeKind.SERVICE.value,
                    func.jsonb_array_length(func.coalesce(Node.props["js_secret_hints"], text("'[]'::jsonb"))) > 0,
                )
            if filters.get("tarpit_suspected"):
                q = q.where(
                    Node.kind == NodeKind.SERVICE.value,
                    Node.props["tarpit_suspected"].astext == "true",
                )
            elif filters.get("hide_tarpit"):
                q = q.where(func.coalesce(Node.props["tarpit_suspected"].astext, "false") != "true")
            total = int(s.execute(select(func.count()).select_from(q.subquery())).scalar_one())
            limit = min(500, max(1, int(filters.get("limit", 100))))
            offset = max(0, int(filters.get("offset", 0)))
            rows = s.execute(q.order_by(Node.priority_score.desc(), Node.canonical_key.asc()).limit(limit).offset(offset)).scalars().all()
            return [_node_dict(n) for n in rows], total

    def list_rescan_candidates(
        self,
        project: str,
        *,
        mode: str = "incremental",
        allow_private_ips: bool = False,
        now: datetime | None = None,
        grace_minutes: int = 30,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
        """SQL-pushed selection of due in-scope service/domain nodes for rescan without loading the entire graph."""
        from sqlalchemy import or_

        ref = now if now is not None else datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        cutoff = ref + timedelta(minutes=max(0, int(grace_minutes)))
        is_incremental = str(mode or "incremental").lower() == "incremental"

        with self._session() as s:
            pid = self._pid(s, project)
            base_q = select(Node).where(
                Node.project_id == pid,
                Node.is_inferred.is_(False),
                Node.in_scope.is_(True),
                Node.lifecycle != NodeLifecycle.SUPPRESSED.value,
                Node.kind.in_((NodeKind.SERVICE.value, NodeKind.DOMAIN.value)),
                ~Node.canonical_key.like("udp://%"),
            )
            suppressed_or_oob = int(
                s.execute(
                    select(func.count(Node.id)).where(
                        Node.project_id == pid,
                        Node.is_inferred.is_(False),
                        or_(Node.in_scope.is_(False), Node.lifecycle == NodeLifecycle.SUPPRESSED.value),
                    )
                ).scalar_one()
            )
            skipped_blocked = 0
            skipped_backoff = 0
            q = base_q
            if is_incremental:
                if not allow_private_ips:
                    blocked_cond = (Node.kind == NodeKind.SERVICE.value) & (
                        func.coalesce(Node.props["error_reason"].astext, "") == "blocked_scope"
                    )
                    skipped_blocked = int(
                        s.execute(select(func.count()).select_from(base_q.where(blocked_cond).subquery())).scalar_one()
                    )
                    q = q.where(~blocked_cond)
                backoff_cond = Node.next_probe_at.is_not(None) & (Node.next_probe_at > cutoff)
                skipped_backoff = int(
                    s.execute(select(func.count()).select_from(q.where(backoff_cond).subquery())).scalar_one()
                )
                q = q.where(or_(Node.next_probe_at.is_(None), Node.next_probe_at <= cutoff))

            rows = s.execute(q.order_by(Node.priority_score.desc(), Node.canonical_key.asc())).scalars().all()
            services: list[dict[str, Any]] = []
            domains: list[dict[str, Any]] = []
            for n in rows:
                d = _node_dict(n)
                if n.kind == NodeKind.SERVICE.value:
                    services.append(d)
                elif n.kind == NodeKind.DOMAIN.value:
                    domains.append(d)
            return services, domains, {
                "backoff": skipped_backoff,
                "blocked_scope": skipped_blocked,
                "suppressed_or_oob": suppressed_or_oob,
            }

    def get_system_metrics(self) -> dict[str, Any]:
        """Lightweight SQL-aggregated operational observability metrics across all projects."""
        now_dt = datetime.now(timezone.utc)
        since_24h = now_dt - timedelta(hours=24)
        with self._session() as s:
            projs = s.execute(select(Project).order_by(Project.created_at.desc())).scalars().all()
            total_nodes = int(s.execute(select(func.count(Node.id))).scalar_one())
            total_edges = int(s.execute(select(func.count(Edge.id))).scalar_one())
            run_rows = s.execute(
                select(ScanRun.status, func.count(ScanRun.id))
                .where(ScanRun.created_at >= since_24h)
                .group_by(ScanRun.status)
            ).all()
            runs_24h = {str(st): int(cnt) for st, cnt in run_rows}
            per_project: list[dict[str, Any]] = []
            for p in projs:
                svc_active = int(
                    s.execute(
                        select(func.count(Node.id)).where(
                            Node.project_id == p.id,
                            Node.kind == NodeKind.SERVICE.value,
                            Node.in_scope.is_(True),
                            Node.lifecycle != NodeLifecycle.SUPPRESSED.value,
                        )
                    ).scalar_one()
                )
                svc_suppressed = int(
                    s.execute(
                        select(func.count(Node.id)).where(
                            Node.project_id == p.id,
                            Node.kind == NodeKind.SERVICE.value,
                            Node.lifecycle == NodeLifecycle.SUPPRESSED.value,
                        )
                    ).scalar_one()
                )
                backed_off = int(
                    s.execute(
                        select(func.count(Node.id)).where(
                            Node.project_id == p.id,
                            Node.in_scope.is_(True),
                            Node.lifecycle != NodeLifecycle.SUPPRESSED.value,
                            Node.kind.in_((NodeKind.SERVICE.value, NodeKind.DOMAIN.value)),
                            Node.next_probe_at.is_not(None),
                            Node.next_probe_at > now_dt,
                        )
                    ).scalar_one()
                )
                per_project.append({
                    "project_id": str(p.id),
                    "name": p.name,
                    "active_services": svc_active,
                    "suppressed_services": svc_suppressed,
                    "backed_off_nodes": backed_off,
                })
            return {
                "timestamp": _iso(now_dt),
                "projects_total": len(projs),
                "nodes_total": total_nodes,
                "edges_total": total_edges,
                "runs_24h_by_status": runs_24h,
                "projects": per_project,
            }

    def record_probe_health(self, node_id: str, scan_run_id: str, project: str, *, reachable: bool) -> str:
        now_dt = datetime.now(timezone.utc)
        with self._session() as s:
            n = s.get(Node, _as_uuid(node_id))
            if not n:
                return ""
            old_lc = n.lifecycle
            if old_lc == NodeLifecycle.SUPPRESSED.value:
                return old_lc
            fails = int(n.consecutive_failures)
            new_lc = old_lc
            if reachable:
                fails = 0
                if old_lc == NodeLifecycle.GONE.value:
                    new_lc = NodeLifecycle.ACTIVE.value
                    self._insert_change_in_session(s, n.project_id, _as_uuid(scan_run_id), n.id, f"{scan_run_id}:{n.id}:node_resurfaced", ChangeType.NODE_RESURFACED, ChangeSeverity.MEDIUM, f"Asset resurfaced: {n.canonical_key}", {"from": old_lc, "to": new_lc})
                elif old_lc in (NodeLifecycle.NEW.value, NodeLifecycle.STALE.value):
                    new_lc = NodeLifecycle.ACTIVE.value
            else:
                fails += 1
                if fails >= 5 and old_lc != NodeLifecycle.GONE.value:
                    new_lc = NodeLifecycle.GONE.value
                    self._insert_change_in_session(s, n.project_id, _as_uuid(scan_run_id), n.id, f"{scan_run_id}:{n.id}:node_removed", ChangeType.NODE_REMOVED, ChangeSeverity.LOW, f"Asset gone after {fails} failures: {n.canonical_key}", {"from": old_lc, "to": new_lc, "failures": fails})
                elif fails >= 2 and old_lc in (NodeLifecycle.NEW.value, NodeLifecycle.ACTIVE.value):
                    new_lc = NodeLifecycle.STALE.value
            n.consecutive_failures = fails
            n.lifecycle = new_lc
            n.last_probed_at = now_dt
            n.last_seen = now_dt
            n.next_probe_at = datetime.fromisoformat(
                compute_next_probe_iso(lifecycle=new_lc, liveness_tier=n.liveness_tier, starred=n.starred, priority_score=n.priority_score, is_representative=n.is_representative, now=now_dt).replace("Z", "+00:00")
            )
            s.commit()
            return new_lc

    # ---- Edges ----
    def upsert_edge(self, project: str, src_id: str, dst_id: str, rel: EdgeRel, source: str, evidence_ref: str, *, confidence: int = 80, meta: dict[str, Any] | None = None) -> None:
        if src_id == dst_id:
            return
        now = datetime.now(timezone.utc)
        with self._session() as s:
            pid = self._pid(s, project)
            s_id, d_id = _as_uuid(src_id), _as_uuid(dst_id)
            stmt = (
                pg_insert(Edge)
                .values(
                    project_id=pid,
                    src_id=s_id,
                    dst_id=d_id,
                    rel=rel.value,
                    source=source,
                    confidence=int(confidence),
                    evidence_ref=evidence_ref,
                    meta=meta or {},
                    is_active=True,
                    first_seen=now,
                    last_seen=now,
                )
                .on_conflict_do_update(
                    index_elements=["project_id", "src_id", "dst_id", "rel", "source"],
                    set_={
                        "last_seen": now,
                        "is_active": True,
                        "evidence_ref": evidence_ref,
                        "confidence": int(confidence),
                        "meta": meta or {},
                    },
                )
            )
            s.execute(stmt)
            s.commit()

    def list_edges(self, project: str) -> list[dict[str, Any]]:
        with self._session() as s:
            pid = self._pid(s, project)
            rows = s.execute(select(Edge).where(Edge.project_id == pid, Edge.is_active.is_(True))).scalars().all()
            return [_edge_dict(e) for e in rows]

    def get_subgraph(self, project_id: str, *, center_node_id: str | None = None, hops: int = 1, rels: list[str] | None = None, limit: int = 200) -> dict[str, Any]:
        eff_limit = min(200, max(1, int(limit)))
        eff_hops = 2 if hops >= 2 else 1
        with self._session() as s:
            pid = self._pid(s, project_id)
            edge_q = select(Edge).where(Edge.project_id == pid, Edge.is_active.is_(True))
            if rels:
                edge_q = edge_q.where(Edge.rel.in_(rels))
            all_edges = s.execute(edge_q).scalars().all()
            if center_node_id:
                frontier = {_as_uuid(center_node_id)}
                visited = set(frontier)
                for _ in range(eff_hops):
                    nxt: set[uuid.UUID] = set()
                    for e in all_edges:
                        if e.src_id in frontier and e.dst_id not in visited:
                            nxt.add(e.dst_id)
                        if e.dst_id in frontier and e.src_id not in visited:
                            nxt.add(e.src_id)
                    visited.update(nxt)
                    frontier = nxt
                    if len(visited) >= eff_limit:
                        break
                picked_ids = list(visited)[:eff_limit]
            else:
                top_nodes = s.execute(select(Node.id).where(Node.project_id == pid, Node.is_inferred.is_(False)).order_by(Node.priority_score.desc()).limit(eff_limit)).scalars().all()
                picked_ids = list(top_nodes)
            picked_set = set(picked_ids)
            node_rows = s.execute(select(Node).where(Node.id.in_(picked_ids))).scalars().all() if picked_ids else []
            kept_edges = [_edge_dict(e) for e in all_edges if e.src_id in picked_set and e.dst_id in picked_set]
            return {"nodes": [_node_dict(n) for n in node_rows], "edges": kept_edges, "limit": eff_limit, "hops": eff_hops}

    # ---- Observations & JS Snapshots ----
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
        with self._session() as s:
            pid = self._pid(s, project)
            o = Observation(
                project_id=pid,
                scan_run_id=_as_uuid(scan_run_id) if scan_run_id else None,
                node_id=_as_uuid(node_id),
                probe_kind=probe_kind.value,
                method=method,
                url=url,
                status=status,
                error_kind=error_kind,
                latency_ms=latency_ms,
                headers_redacted=headers_redacted or {},
                body_len=int(body_len),
                raw_sha256=raw_sha256,
                skeleton_hash=skeleton_hash,
                redirect_location=redirect_location,
                meta=meta or {},
            )
            s.add(o)
            s.commit()
            s.refresh(o)
            return int(o.id)

    def list_observations(self, node_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._session() as s:
            rows = s.execute(select(Observation).where(Observation.node_id == _as_uuid(node_id)).order_by(Observation.id.desc()).limit(limit)).scalars().all()
            return [
                {
                    "id": int(r.id), "probe_kind": r.probe_kind, "method": r.method, "url": r.url,
                    "status": r.status, "error_kind": r.error_kind, "latency_ms": r.latency_ms,
                    "headers_redacted": dict(r.headers_redacted or {}), "body_len": int(r.body_len),
                    "raw_sha256": r.raw_sha256, "skeleton_hash": r.skeleton_hash,
                    "redirect_location": r.redirect_location, "meta": dict(r.meta or {}),
                    "observed_at": _iso(r.observed_at),
                }
                for r in rows
            ]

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
        with self._session() as s:
            pid = self._pid(s, project)
            jid = _as_uuid(js_node_id)
            prev = s.execute(select(JsSnapshot).where(JsSnapshot.js_node_id == jid).order_by(JsSnapshot.id.desc()).limit(1)).scalar_one_or_none()
            exists = s.execute(select(JsSnapshot.id).where(JsSnapshot.js_node_id == jid, JsSnapshot.content_sha256 == content_sha256)).first()
            if not exists:
                s.add(
                    JsSnapshot(
                        project_id=pid,
                        js_node_id=jid,
                        content_sha256=content_sha256,
                        endpoints_json=sorted(set(endpoints)),
                        routes_json=sorted(set(routes)),
                        env_hosts_json=sorted(set(env_hosts)),
                        b_side_hits_json=sorted(set(b_side_hits)),
                        sourcemap_sources=sorted(set(sourcemap_sources)),
                        frontend_intel=frontend_intel,
                    )
                )
                s.commit()
            if prev is None or str(prev.content_sha256).strip() == content_sha256:
                return None
            return {
                "prev_sha256": str(prev.content_sha256).strip(),
                "curr_sha256": content_sha256,
                "added_endpoints": sorted(set(endpoints) - set(prev.endpoints_json or [])),
                "removed_endpoints": sorted(set(prev.endpoints_json or []) - set(endpoints)),
                "added_routes": sorted(set(routes) - set(prev.routes_json or [])),
                "added_env_hosts": sorted(set(env_hosts) - set(prev.env_hosts_json or [])),
                "added_b_side_hits": sorted(set(b_side_hits) - set(prev.b_side_hits_json or [])),
                "added_sourcemap_sources": sorted(set(sourcemap_sources) - set(prev.sourcemap_sources or [])),
            }

    def get_js_diff(self, js_node_id: str) -> dict[str, Any]:
        with self._session() as s:
            rows = s.execute(select(JsSnapshot).where(JsSnapshot.js_node_id == _as_uuid(js_node_id)).order_by(JsSnapshot.id.desc()).limit(2)).scalars().all()
            if not rows:
                return {"snapshots": 0, "diff": None}
            if len(rows) == 1:
                return {"snapshots": 1, "latest_sha256": str(rows[0].content_sha256).strip(), "diff": None}
            curr, prev = rows[0], rows[1]
            return {
                "snapshots": 2,
                "latest_sha256": str(curr.content_sha256).strip(),
                "diff": {
                    "prev_sha256": str(prev.content_sha256).strip(),
                    "curr_sha256": str(curr.content_sha256).strip(),
                    "added_endpoints": sorted(set(curr.endpoints_json or []) - set(prev.endpoints_json or [])),
                    "removed_endpoints": sorted(set(prev.endpoints_json or []) - set(curr.endpoints_json or [])),
                    "added_routes": sorted(set(curr.routes_json or []) - set(prev.routes_json or [])),
                    "added_env_hosts": sorted(set(curr.env_hosts_json or []) - set(prev.env_hosts_json or [])),
                    "added_b_side_hits": sorted(set(curr.b_side_hits_json or []) - set(prev.b_side_hits_json or [])),
                    "added_sourcemap_sources": sorted(set(curr.sourcemap_sources or []) - set(prev.sourcemap_sources or [])),
                },
            }

    # ---- Change events ----
    def _insert_change_in_session(self, s: Session, pid: uuid.UUID, rid: uuid.UUID | None, nid: uuid.UUID | None, dedup_key: str, ctype: ChangeType, sev: ChangeSeverity, summary: str, diff: dict[str, Any], bucket: DigestBucket | None = None) -> bool:
        exists = s.execute(select(ChangeEvent.id).where(ChangeEvent.project_id == pid, ChangeEvent.dedup_key == dedup_key)).first()
        if exists:
            return False
        eff_b = bucket or classify_digest_bucket(ctype, diff)
        s.add(ChangeEvent(project_id=pid, scan_run_id=rid, node_id=nid, dedup_key=dedup_key, change_type=ctype.value, severity=sev.value, digest_bucket=eff_b.value, summary=summary, diff_json=diff))
        return True

    def record_change(self, project: str, scan_run_id: str | None, node_id: str | None, dedup_key: str, change_type: ChangeType, severity: ChangeSeverity, summary: str, diff: dict[str, Any] | None = None, digest_bucket: DigestBucket | None = None) -> bool:
        with self._session() as s:
            pid = self._pid(s, project)
            inserted = self._insert_change_in_session(s, pid, _as_uuid(scan_run_id) if scan_run_id else None, _as_uuid(node_id) if node_id else None, dedup_key, change_type, severity, summary, diff or {}, digest_bucket)
            s.commit()
            return inserted

    def list_changes(self, project: str, *, digest_bucket: str | None = None, acknowledged: bool | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._session() as s:
            pid = self._pid(s, project)
            q = select(ChangeEvent).where(ChangeEvent.project_id == pid)
            if digest_bucket:
                q = q.where(ChangeEvent.digest_bucket == digest_bucket)
            if acknowledged is not None:
                q = q.where(ChangeEvent.acknowledged.is_(acknowledged))
            rows = s.execute(q.order_by(ChangeEvent.id.desc()).limit(limit)).scalars().all()
            return [_change_dict(c) for c in rows]

    def ack_change(self, cid: int) -> bool:
        with self._session() as s:
            c = s.get(ChangeEvent, int(cid))
            if not c:
                return False
            c.acknowledged = True
            s.commit()
            return True

    def mark_changes_notified(self, change_ids: list[int]) -> int:
        if not change_ids:
            return 0
        with self._session() as s:
            res = s.execute(
                text("UPDATE change_events SET notified_at=NOW() WHERE id = ANY(:ids)"),
                {"ids": [int(x) for x in change_ids]},
            )
            s.commit()
            return int(res.rowcount or 0)

    # ---- Clusters ----
    @contextmanager
    def correlate_lock(self, project: str):
        """Serialize clear+cluster+correlate passes per project via PG session advisory lock."""
        with self._session() as s:
            pid = self._pid(s, project)
            bind = s.get_bind()
        lock_key = f"ag:correlate:{pid}"
        with bind.connect() as conn:
            conn.execute(text("SELECT pg_advisory_lock(hashtextextended(:k, 0))"), {"k": lock_key})
            conn.commit()
            try:
                yield
            finally:
                try:
                    conn.execute(text("SELECT pg_advisory_unlock(hashtextextended(:k, 0))"), {"k": lock_key})
                    conn.commit()
                except Exception:
                    try:
                        conn.rollback()
                    except Exception:
                        pass

    def upsert_cluster(self, project: str, sig_type: str, sig_value: str, *, is_generic_default: bool, representative_node_id: str | None, member_count: int, manual_locked: bool = False, match_reasons: list[str] | None = None, summary: dict[str, Any] | None = None) -> str:
        now = datetime.now(timezone.utc)
        rep = _as_uuid(representative_node_id) if representative_node_id else None
        reasons = list(match_reasons or [])
        summary_dict = dict(summary or {})
        with self._session() as s:
            pid = self._pid(s, project)
            set_values: dict[str, Any] = {
                "is_generic_default": is_generic_default,
                "manual_locked": True if manual_locked else Cluster.manual_locked,
                "match_reasons": reasons,
                "representative_node_id": rep,
                "member_count": member_count,
                "summary_json": summary_dict,
                "last_seen": now,
            }
            conflict_kwargs: dict[str, Any] = {
                "index_elements": ["project_id", "sig_type", "sig_value"],
                "set_": set_values,
            }
            if not manual_locked:
                conflict_kwargs["where"] = Cluster.manual_locked.is_(False)
            stmt = (
                pg_insert(Cluster)
                .values(
                    project_id=pid,
                    sig_type=sig_type,
                    sig_value=sig_value,
                    is_generic_default=is_generic_default,
                    manual_locked=manual_locked,
                    match_reasons=reasons,
                    representative_node_id=rep,
                    member_count=member_count,
                    summary_json=summary_dict,
                    first_seen=now,
                    last_seen=now,
                )
                .on_conflict_do_update(**conflict_kwargs)
                .returning(Cluster.id)
            )
            cid = s.execute(stmt).scalar_one_or_none()
            if cid is None:
                cid = s.execute(
                    select(Cluster.id).where(
                        Cluster.project_id == pid,
                        Cluster.sig_type == sig_type,
                        Cluster.sig_value == sig_value,
                    )
                ).scalar_one()
            s.commit()
            return str(cid)

    def update_node_cluster(self, node_id: str, cluster_id: str | None, is_representative: bool) -> None:
        with self._session() as s:
            n = s.get(Node, _as_uuid(node_id))
            if n:
                n.cluster_id = _as_uuid(cluster_id) if cluster_id else None
                n.is_representative = bool(is_representative)
                try:
                    s.commit()
                except IntegrityError:
                    s.rollback()

    def bulk_update_node_priorities(self, updates: list[tuple[str, int, list[str]]]) -> None:
        if not updates:
            return
        with self._session() as s:
            stmt = text(
                "UPDATE nodes SET priority_score = :score, priority_reasons = CAST(:reasons AS jsonb) WHERE id = CAST(:nid AS uuid)"
            )
            params = [
                {"nid": str(nid), "score": int(score), "reasons": json.dumps(list(reasons), ensure_ascii=False)}
                for nid, score, reasons in updates
            ]
            s.execute(stmt, params)
            s.commit()

    def bulk_update_node_clusters(self, updates: list[tuple[str, str | None, bool]]) -> None:
        if not updates:
            return
        with self._session() as s:
            stmt = text(
                "UPDATE nodes SET cluster_id = CAST(:cid AS uuid), is_representative = :is_rep WHERE id = CAST(:nid AS uuid)"
            )
            params = [
                {"nid": str(nid), "cid": str(cid) if cid else None, "is_rep": bool(is_rep)}
                for nid, cid, is_rep in updates
            ]
            try:
                s.execute(stmt, params)
                s.commit()
            except IntegrityError:
                s.rollback()

    def bulk_patch_node_props(self, updates: list[tuple[str, dict[str, Any]]]) -> None:
        if not updates:
            return
        now = datetime.now(timezone.utc)
        with self._session() as s:
            stmt = text(
                "UPDATE nodes SET props = props || CAST(:patch AS jsonb), last_seen = :now WHERE id = CAST(:nid AS uuid)"
            )
            params = [
                {"nid": str(nid), "patch": json.dumps(patch, ensure_ascii=False), "now": now}
                for nid, patch in updates
            ]
            s.execute(stmt, params)
            s.commit()

    def update_node_priority(self, node_id: str, score: int, reasons: list[str]) -> None:
        with self._session() as s:
            n = s.get(Node, _as_uuid(node_id))
            if n:
                n.priority_score = int(score)
                n.priority_reasons = list(reasons)
                s.commit()

    def clear_derived_clusters_and_edges(self, project: str) -> None:
        with self._session() as s:
            pid = self._pid(s, project)
            locked_ids = list(s.execute(select(Cluster.id).where(Cluster.project_id == pid, Cluster.manual_locked.is_(True))).scalars().all())
            # Keep previous is_representative flags during rebuild so concurrent overview reads never flash 0;
            # cluster_services atomically overwrites cluster_id & is_representative for every node immediately after.
            if locked_ids:
                s.execute(text("UPDATE nodes SET cluster_id=NULL WHERE project_id=:pid AND (cluster_id IS NULL OR cluster_id != ALL(:lids))"), {"pid": pid, "lids": locked_ids})
                s.execute(text("DELETE FROM clusters WHERE project_id=:pid AND manual_locked=FALSE"), {"pid": pid})
            else:
                s.execute(text("UPDATE nodes SET cluster_id=NULL WHERE project_id=:pid"), {"pid": pid})
                s.execute(text("DELETE FROM clusters WHERE project_id=:pid"), {"pid": pid})
            s.execute(
                text(
                    "DELETE FROM edges WHERE project_id=:pid AND rel = ANY(:rels) "
                    "AND NOT (rel = 'origin_candidate' AND source = 'origin_verify')"
                ),
                {"pid": pid, "rels": list(_DERIVED_EDGE_RELS)},
            )
            s.commit()

    def list_clusters(self, project: str) -> list[dict[str, Any]]:
        with self._session() as s:
            pid = self._pid(s, project)
            rows = s.execute(select(Cluster).where(Cluster.project_id == pid).order_by(Cluster.member_count.desc(), Cluster.id.asc())).scalars().all()
            return [_cluster_dict(c) for c in rows]

    def split_cluster(self, cluster_id: str, node_ids: list[str]) -> str:
        with self._session() as s:
            orig = s.get(Cluster, _as_uuid(cluster_id))
            if not orig:
                raise ValueError(f"cluster not found: {cluster_id}")
            members = list(s.execute(select(Node).where(Node.cluster_id == orig.id)).scalars().all())
            split_set = {str(x) for x in node_ids}
            to_move = [n for n in members if str(n.id) in split_set]
            if not to_move:
                raise ValueError("no matching member nodes to split")
            remain = [n for n in members if str(n.id) not in split_set]
            new_c = Cluster(
                project_id=orig.project_id,
                sig_type="manual_split",
                sig_value=f"split:{uuid.uuid4().hex[:12]}",
                is_generic_default=False,
                manual_locked=True,
                match_reasons=[f"manual_split_from:{str(orig.id)[:8]}"],
                representative_node_id=to_move[0].id,
                member_count=len(to_move),
                summary_json={"manual_split": True},
            )
            s.add(new_c)
            s.flush()
            for idx, n in enumerate(to_move):
                n.cluster_id = new_c.id
                n.is_representative = idx == 0
            if remain:
                rep_id = orig.representative_node_id if any(n.id == orig.representative_node_id for n in remain) else remain[0].id
                orig.manual_locked = True
                orig.representative_node_id = rep_id
                orig.member_count = len(remain)
                for n in remain:
                    n.is_representative = n.id == rep_id
            else:
                s.delete(orig)
            s.commit()
            return str(new_c.id)

    def merge_clusters(self, cluster_ids: list[str], representative_node_id: str | None = None) -> str:
        if len(cluster_ids) < 2:
            raise ValueError("need at least 2 clusters to merge")
        with self._session() as s:
            cuuids = [_as_uuid(c) for c in cluster_ids]
            target = s.get(Cluster, cuuids[0])
            if not target:
                raise ValueError("target cluster not found")
            members = list(s.execute(select(Node).where(Node.cluster_id.in_(cuuids))).scalars().all())
            if not members:
                raise ValueError("no members in clusters to merge")
            rep_uuid = _as_uuid(representative_node_id) if representative_node_id else members[0].id
            if not any(n.id == rep_uuid for n in members):
                rep_uuid = members[0].id
            target.manual_locked = True
            target.is_generic_default = False
            target.match_reasons = [f"manual_merge:{','.join(str(x)[:6] for x in cuuids)}"]
            target.representative_node_id = rep_uuid
            target.member_count = len(members)
            for n in members:
                n.cluster_id = target.id
                n.is_representative = n.id == rep_uuid
            for extra_id in cuuids[1:]:
                extra = s.get(Cluster, extra_id)
                if extra:
                    s.delete(extra)
            s.commit()
            return str(target.id)

    # ---- Views & Aggregations ----
    def list_overlaps(self) -> list[dict[str, Any]]:
        with self._session() as s:
            rows = s.execute(text("SELECT kind, canonical_key, project_count, projects FROM v_cross_project_overlaps ORDER BY project_count DESC, canonical_key ASC")).mappings().all()
            return [dict(r) for r in rows]

    def list_subnets(self, project_id: str) -> list[dict[str, Any]]:
        with self._session() as s:
            pid = self._pid(s, project_id)
            rows = s.execute(
                text(
                    """
                    SELECT COALESCE(props->>'subnet_24', 'unknown') AS subnet_24,
                           COUNT(*) AS ip_count,
                           ARRAY_AGG(canonical_key ORDER BY canonical_key) AS ips
                    FROM nodes
                    WHERE project_id = :pid AND kind = 'ip'
                    GROUP BY 1
                    ORDER BY ip_count DESC, subnet_24 ASC
                    """
                ),
                {"pid": pid},
            ).mappings().all()
            return [dict(r) for r in rows]

    def project_overview(self, project_id: str) -> dict[str, Any]:
        with self._session() as s:
            pid = self._pid(s, project_id)
            kind_rows = s.execute(select(Node.kind, func.count()).where(Node.project_id == pid, Node.is_inferred.is_(False)).group_by(Node.kind)).all()
            live_rows = s.execute(select(Node.liveness_tier, func.count()).where(Node.project_id == pid, Node.kind == "service").group_by(Node.liveness_tier)).all()
            cat_rows = s.execute(select(Node.asset_category, func.count()).where(Node.project_id == pid, Node.kind == "service").group_by(Node.asset_category)).all()
            shadow_cnt = int(s.execute(select(func.count()).where(Node.project_id == pid, Node.is_shadow_candidate.is_(True))).scalar_one())
            cluster_cnt = int(s.execute(select(func.count()).where(Cluster.project_id == pid, Cluster.is_generic_default.is_(False))).scalar_one())
            generic_cnt = int(s.execute(select(func.count()).where(Cluster.project_id == pid, Cluster.is_generic_default.is_(True))).scalar_one())
            instant_unread = int(s.execute(select(func.count()).where(ChangeEvent.project_id == pid, ChangeEvent.digest_bucket == "instant", ChangeEvent.acknowledged.is_(False))).scalar_one())
            digest_unread = int(s.execute(select(func.count()).where(ChangeEvent.project_id == pid, ChangeEvent.digest_bucket == "daily_digest", ChangeEvent.acknowledged.is_(False))).scalar_one())
            edge_rows = s.execute(select(Edge.rel, func.count()).where(Edge.project_id == pid).group_by(Edge.rel)).all()
            status_rows = s.execute(select(Node.status_class, func.count()).where(Node.project_id == pid, Node.kind == "service").group_by(Node.status_class)).all()
            side_rows = s.execute(select(Node.side_tag, func.count()).where(Node.project_id == pid, Node.kind == "service").group_by(Node.side_tag)).all()
            supp_cnt = int(s.execute(select(func.count()).where(SuppressionRule.enabled.is_(True), (SuppressionRule.project_id == pid) | (SuppressionRule.project_id.is_(None)))).scalar_one())
            bl_cnt = int(s.execute(select(func.count()).where((FingerprintBlacklist.project_id == pid) | (FingerprintBlacklist.project_id.is_(None)))).scalar_one())
            js_snap_cnt = int(s.execute(text("SELECT count(*) FROM js_snapshots js JOIN nodes n ON n.id=js.js_node_id WHERE n.project_id=:pid"), {"pid": pid}).scalar_one())
            ver_coexist_cnt = int(s.execute(text("SELECT count(*) FROM nodes WHERE project_id=:pid AND kind='clue' AND (props->>'clue_type')='api_version_set'"), {"pid": pid}).scalar_one())
            auth_outliers = int(
                s.execute(
                    text("SELECT count(*) FROM nodes WHERE project_id=:pid AND kind='service' AND COALESCE((props->>'auth_inconsistency_outlier')::boolean, false) = true"),
                    {"pid": pid},
                ).scalar_one()
            )
            latest_run = s.execute(select(ScanRun).where(ScanRun.project_id == pid).order_by(ScanRun.created_at.desc()).limit(1)).scalar_one_or_none()
            return {
                "kinds": {str(k): int(v) for k, v in kind_rows},
                "liveness": {str(k): int(v) for k, v in live_rows},
                "categories": {str(k): int(v) for k, v in cat_rows},
                "edge_counts": {str(k): int(v) for k, v in edge_rows},
                "status_classes": {str(k): int(v) for k, v in status_rows},
                "side_tags": {str(k): int(v) for k, v in side_rows},
                "suppression_rules_count": supp_cnt,
                "blacklist_count": bl_cnt,
                "js_snapshots": js_snap_cnt,
                "version_coexistence_count": ver_coexist_cnt,
                "auth_outliers": auth_outliers,
                "shadow_assets": shadow_cnt,
                "biz_clusters": cluster_cnt,
                "generic_clusters": generic_cnt,
                "instant_unread": instant_unread,
                "daily_digest_unread": digest_unread,
                "latest_run": _run_dict(latest_run) if latest_run else None,
            }

    def apply_default_noise_templates(self, project_id: str | None = None) -> dict[str, int]:
        """Idempotently seed computed default error-page blacklist hashes and common suppression templates."""
        from ..dedupe import compute_skeleton_and_title

        default_pages = [
            ("nginx-default-404", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>"),
            ("nginx-welcome", "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed.</p></body></html>"),
            ("openresty-default-404", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>openresty</center></body></html>"),
            ("tengine-default-404", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>Tengine</center></body></html>"),
            ("apache-default-404", "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p><hr><address>Apache/2.4 Server</address></body></html>"),
            ("tomcat-default-404", "<html><head><title>HTTP Status 404 - Not Found</title></head><body><h1>HTTP Status 404 - Not Found</h1><hr><p>Apache Tomcat</p></body></html>"),
            ("iis-default-404", "<html><head><title>404 - File or directory not found.</title></head><body><div id='header'><h1>Server Error</h1></div><div id='content'><h2>404 - File or directory not found.</h2></div></body></html>"),
            ("cloudflare-403", "<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>Cloudflare Ray ID</p></body></html>"),
            ("cloudflare-404", "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><hr><p>cloudflare</p></body></html>"),
            ("baota-default-site", "<html><head><title>没有找到站点</title></head><body><div><h1>没有找到站点</h1><p>请检查域名绑定</p></div></body></html>"),
        ]
        bl_added = 0
        for label, html in default_pages:
            skel, _ = compute_skeleton_and_title(html, "text/html")
            if skel and not self.is_blacklisted_fingerprint("skeleton_hash", skel):
                self.add_blacklist_entry("skeleton_hash", skel, label, project_id=None)
                bl_added += 1

        templates = [
            ("默认隐藏-CDN/WAF 404", {"kind": "service", "status_class": "cdn_waf_404"}, "hide_in_default"),
            ("默认静默-泛解析 404 告警", {"kind": "service", "wildcard_dns": True, "http_status": 404}, "mute_alerts"),
            ("默认静默-硬封锁全站 403 告警", {"kind": "service", "status_class": "hard_block_403"}, "mute_alerts"),
        ]
        existing_rows = {r["name"]: r for r in self.list_suppression_rules(project_id)}
        sup_added = 0
        sup_updated = 0
        for name, match_json, action in templates:
            if name not in existing_rows:
                self.create_suppression_rule({"name": name, "match_json": match_json, "action": action, "project_id": project_id})
                sup_added += 1
            elif name == "默认静默-泛解析 404 告警" and existing_rows[name].get("match_json", {}).get("key_regex") == "__ag_wc_":
                with self._session() as s:
                    row = s.get(SuppressionRule, _as_uuid(existing_rows[name]["id"]))
                    if row:
                        row.match_json = match_json
                        s.commit()
                        sup_updated += 1
        sup_hits = self.apply_suppression_rules(project_id) if project_id else 0
        return {"blacklist_added": bl_added, "suppression_added": sup_added, "suppression_updated": sup_updated, "suppression_hits": sup_hits}
