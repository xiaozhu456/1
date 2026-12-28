"""Notification dispatch, raw blob GC, and Cron scheduler (with wake-up catch-up) Celery tasks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from croniter import croniter

from ..models import ScanStatus
from ..plugins.notify import send_webhook_digest, send_webhook_instant
from .common import (
    CRON_CATCHUP_MAX_AGE_HOURS,
    CRON_CATCHUP_PACE_SECONDS,
    _worker_attr,
    celery_app,
    get_redis,
    get_store,
)


def _parse_iso_utc(raw: Any) -> datetime | None:
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc) if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def resolve_due_cron_slot(
    cron_expr: str,
    now: datetime,
    *,
    last_scheduled_at: datetime | None = None,
    project_created_at: datetime | None = None,
    has_active_run: bool = False,
    catchup_enabled: bool = True,
    max_catchup_hours: float = CRON_CATCHUP_MAX_AGE_HOURS,
) -> tuple[datetime | None, bool]:
    """Return `(due_slot_utc, is_catchup)` if cron matches now or missed a slot while host was asleep."""
    expr = (cron_expr or "").strip()
    if not expr:
        return None, False
    now_utc = (now if now.tzinfo else now.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    now_min = now_utc.replace(second=0, microsecond=0)
    try:
        if croniter.match(expr, now_min):
            return now_min, False
        if not catchup_enabled or max_catchup_hours <= 0 or has_active_run:
            return None, False
        prev_slot = croniter(expr, now_min).get_prev(datetime)
    except Exception:
        return None, False
    prev_slot = (
        prev_slot.astimezone(timezone.utc)
        if prev_slot.tzinfo
        else prev_slot.replace(tzinfo=timezone.utc)
    ).replace(second=0, microsecond=0)
    age = now_min - prev_slot
    if age <= timedelta(0) or age > timedelta(hours=max_catchup_hours):
        return None, False
    if project_created_at is not None and project_created_at > prev_slot:
        return None, False
    if last_scheduled_at is not None and last_scheduled_at >= prev_slot:
        return None, False
    return prev_slot, True


@celery_app.task(name="asset_graph.worker.dispatch_notifications_task")
def dispatch_notifications_task(project_id: str, run_id: str) -> dict[str, Any]:
    store = get_store()
    proj = store.get_project(project_id)
    wh = store.get_source("webhook_generic", redact_creds=False)
    if not proj or not wh or not wh["enabled"]:
        return {"skipped": True}
    url = str((wh["credentials_json"] or {}).get("webhook_url") or (wh["config_json"] or {}).get("webhook_url") or "").strip()
    if not url:
        return {"skipped": True, "reason": "no_webhook_url"}
    raw_events = [e for e in store.list_changes(project_id, digest_bucket="instant", limit=200) if e.get("scan_run_id") == run_id and not e.get("notified_at")]
    if not raw_events:
        return {"sent": 0, "muted": 0}
    muted_ids = store.get_muted_node_ids(project_id)
    muted_events = [e for e in raw_events if str(e.get("node_id") or "") in muted_ids]
    events = [e for e in raw_events if str(e.get("node_id") or "") not in muted_ids]
    if muted_events:
        store.mark_changes_notified([int(e["id"]) for e in muted_events])
    if not events:
        return {"sent": 0, "muted": len(muted_events)}
    res = send_webhook_instant(url, proj["name"], events)
    store.mark_changes_notified([int(e["id"]) for e in events])
    return {**res, "muted": len(muted_events)}


@celery_app.task(name="asset_graph.worker.dispatch_daily_digest_task")
def dispatch_daily_digest_task() -> dict[str, Any]:
    store = get_store()
    wh = store.get_source("webhook_generic", redact_creds=False)
    if not wh or not wh["enabled"]:
        return {"skipped": True}
    url = str((wh["credentials_json"] or {}).get("webhook_url") or (wh["config_json"] or {}).get("webhook_url") or "").strip()
    if not url:
        return {"skipped": True}
    results = {}
    for proj in store.list_projects():
        raw_events = [e for e in store.list_changes(proj["id"], digest_bucket="daily_digest", limit=100) if not e.get("notified_at")]
        if not raw_events:
            continue
        muted_ids = store.get_muted_node_ids(proj["id"])
        muted_events = [e for e in raw_events if str(e.get("node_id") or "") in muted_ids]
        events = [e for e in raw_events if str(e.get("node_id") or "") not in muted_ids]
        if muted_events:
            store.mark_changes_notified([int(e["id"]) for e in muted_events])
        if not events:
            results[proj["name"]] = {"sent": 0, "muted": len(muted_events)}
            continue
        r = send_webhook_digest(url, proj["name"], events, quiet_hours_utc=proj.get("quiet_hours_utc"))
        if not r.get("skipped_quiet"):
            store.mark_changes_notified([int(e["id"]) for e in events])
        results[proj["name"]] = {**r, "muted": len(muted_events)}
    return results


@celery_app.task(name="asset_graph.worker.scheduler_tick_task")
def scheduler_tick_task() -> dict[str, Any]:
    """Check project `schedule_cron` every minute and enqueue incremental scans when due or missed after wake."""
    from .scan import run_scan_task

    store = get_store()
    rc = get_redis()
    now = datetime.now(timezone.utc)
    max_catchup_hours = float(_worker_attr("CRON_CATCHUP_MAX_AGE_HOURS", CRON_CATCHUP_MAX_AGE_HOURS))
    pace_seconds = int(_worker_attr("CRON_CATCHUP_PACE_SECONDS", CRON_CATCHUP_PACE_SECONDS))
    scan_task = _worker_attr("run_scan_task", run_scan_task)

    triggered: list[str] = []
    catchup_triggered: list[str] = []
    for proj in store.list_projects():
        cron_expr = (proj.get("schedule_cron") or "").strip()
        if not cron_expr:
            continue
        policy = dict(proj.get("policy_json") or {})
        catchup_enabled = bool(policy.get("cron_catchup", True))
        proj_created = _parse_iso_utc(proj.get("created_at"))
        last_sched: datetime | None = None
        has_active = False
        try:
            recent_runs = store.list_scan_runs(proj["id"], limit=30)
        except Exception:
            recent_runs = []
        for r in recent_runs:
            st = str(r.get("status") or "")
            if st in ("running", "pending") and str(r.get("mode") or "") in ("incremental", "full"):
                has_active = True
            if str(r.get("trigger_type") or "") == "scheduled":
                rdt = _parse_iso_utc(r.get("created_at") or r.get("started_at"))
                if rdt is not None and (last_sched is None or rdt > last_sched):
                    last_sched = rdt

        due_slot, is_catchup = resolve_due_cron_slot(
            cron_expr,
            now,
            last_scheduled_at=last_sched,
            project_created_at=proj_created,
            has_active_run=has_active,
            catchup_enabled=catchup_enabled,
            max_catchup_hours=max_catchup_hours,
        )
        if due_slot is None:
            continue
        slot_key = due_slot.strftime("%Y%m%d%H%M")
        lock_ttl = max(90, int(max_catchup_hours * 3600) + 3600) if is_catchup else 90
        lock_k = f"ag:cron:{proj['id']}:{slot_key}"
        if is_catchup:
            if rc.exists(lock_k):
                continue
            if pace_seconds > 0 and not rc.set("ag:cron:catchup_pace", str(proj["id"]), nx=True, ex=pace_seconds):
                continue
        if not rc.set(lock_k, "1", nx=True, ex=lock_ttl):
            continue
        run_id = store.create_scan_run(proj["id"], mode="incremental", trigger_type="scheduled")
        if is_catchup:
            try:
                store.update_scan_run(
                    run_id,
                    status=ScanStatus.PENDING,
                    stats={"scheduled_slot_utc": due_slot.isoformat(), "catchup": True},
                )
            except Exception:
                pass
        scan_task.delay(run_id, proj["id"], "incremental")
        triggered.append(proj["name"])
        if is_catchup:
            catchup_triggered.append(proj["name"])

    reaped: list[str] = []
    try:
        from sqlalchemy import select, update
        from ..db.pg_models import FrontierItem, ScanRun

        cutoff_run = now - timedelta(minutes=90)
        cutoff_pend = now - timedelta(minutes=60)
        with store._session() as s:
            stale_rows = s.execute(
                select(ScanRun).where(
                    ((ScanRun.status == "running") & (ScanRun.started_at < cutoff_run))
                    | ((ScanRun.status == "pending") & (ScanRun.created_at < cutoff_pend))
                )
            ).scalars().all()
            for r in stale_rows:
                r.status = "failed"
                r.finished_at = now
                r.error_summary = (r.error_summary or "") + " [reaped: stale run timeout]"
                s.execute(
                    update(FrontierItem)
                    .where(FrontierItem.scan_run_id == r.id, FrontierItem.status == "running")
                    .values(status="pending")
                )
                reaped.append(str(r.id))
            if stale_rows:
                s.commit()
    except Exception:
        pass
    return {"triggered": triggered, "catchup": catchup_triggered, "reaped": reaped}


@celery_app.task(name="asset_graph.worker.gc_raw_task")
def gc_raw_task() -> dict[str, Any]:
    store = get_store()
    removed = store.gc_raw(dry_run=False)
    return {"removed_count": len(removed)}
