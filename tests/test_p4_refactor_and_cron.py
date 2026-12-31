"""Unit tests for P4 modular refactor parity (tasks + API routers) and Cron wake-up catch-up."""

from __future__ import annotations

import importlib
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

try:
    import celery  # noqa: F401
    import redis  # noqa: F401
    from croniter import croniter  # noqa: F401

    _HAS_WORKER_DEPS = True
except Exception:
    _HAS_WORKER_DEPS = False

try:
    import fastapi  # noqa: F401

    _HAS_API_DEPS = True
except Exception:
    _HAS_API_DEPS = False


class _FakeRedis:
    """Minimal in-memory Redis subset supporting set(nx=True), exists, and delete."""

    def __init__(self) -> None:
        self._keys: dict[str, str] = {}

    def set(self, key: str, val: str, nx: bool = False, ex: int | None = None, px: int | None = None) -> bool:
        if nx and key in self._keys:
            return False
        self._keys[key] = val
        return True

    def exists(self, key: str) -> int:
        return 1 if key in self._keys else 0

    def delete(self, key: str) -> int:
        return 1 if self._keys.pop(key, None) is not None else 0


@unittest.skipUnless(_HAS_WORKER_DEPS, "celery/redis/croniter not installed in local env")
class P4WorkerAndCronCatchupTests(unittest.TestCase):
    def test_worker_facade_registers_all_18_tasks_and_routes(self) -> None:
        from asset_graph import worker

        expected = {
            "asset_graph.worker.run_scan_task",
            "asset_graph.worker.cli_tool_task",
            "asset_graph.worker.origin_verify_task",
            "asset_graph.worker.console_harvest_task",
            "asset_graph.worker.js_enrich_task",
            "asset_graph.worker.sourcemap_harvest_task",
            "asset_graph.worker.spa_render_task",
            "asset_graph.worker.free_intel_task",
            "asset_graph.worker.passive_expand_task",
            "asset_graph.worker.pivot_mapping_task",
            "asset_graph.worker.multi_mapping_task",
            "asset_graph.worker.recorrelate_task",
            "asset_graph.worker.ai_triage_task",
            "asset_graph.worker.ai_chain_task",
            "asset_graph.worker.dispatch_notifications_task",
            "asset_graph.worker.dispatch_daily_digest_task",
            "asset_graph.worker.scheduler_tick_task",
            "asset_graph.worker.gc_raw_task",
        }
        registered = set(worker.celery_app.tasks.keys())
        routed = set(worker.celery_app.conf.task_routes.keys())
        self.assertTrue(expected.issubset(registered), f"missing tasks: {expected - registered}")
        self.assertEqual(expected, routed)
        for full_name in expected:
            short_name = full_name.rsplit(".", 1)[-1]
            self.assertTrue(hasattr(worker, short_name), f"worker missing re-export {short_name}")

    def test_resolve_due_cron_slot_exact_and_missed_window_cases(self) -> None:
        from asset_graph.tasks.notify import resolve_due_cron_slot

        created = datetime(2026, 12, 21, 1, 0, tzinfo=timezone.utc)

        # 1. Exact minute match -> fires immediately, not catchup
        now_exact = datetime(2026, 12, 27, 18, 0, 25, tzinfo=timezone.utc)
        slot, is_cu = resolve_due_cron_slot("0 18 * * *", now_exact, project_created_at=created)
        self.assertEqual(slot, datetime(2026, 12, 27, 18, 0, tzinfo=timezone.utc))
        self.assertFalse(is_cu)

        # 2. Woke up after overnight suspend -> catches up missed 18:00 UTC slot
        now_wake = datetime(2026, 12, 28, 8, 5, 10, tzinfo=timezone.utc)
        slot, is_cu = resolve_due_cron_slot(
            "0 18 * * *",
            now_wake,
            last_scheduled_at=datetime(2026, 12, 26, 18, 0, tzinfo=timezone.utc),
            project_created_at=created,
        )
        self.assertEqual(slot, datetime(2026, 12, 27, 18, 0, tzinfo=timezone.utc))
        self.assertTrue(is_cu)

        # 3. Already satisfied after prev_slot -> skipped
        slot, is_cu = resolve_due_cron_slot(
            "0 18 * * *",
            now_wake,
            last_scheduled_at=datetime(2026, 12, 27, 18, 0, tzinfo=timezone.utc),
            project_created_at=created,
        )
        self.assertIsNone(slot)
        self.assertFalse(is_cu)

        # 4. Brand-new project created AFTER prev_slot -> skipped
        slot, _ = resolve_due_cron_slot(
            "0 18 * * *",
            now_wake,
            project_created_at=datetime(2026, 12, 28, 7, 50, tzinfo=timezone.utc),
        )
        self.assertIsNone(slot)

        # 5. Active running scan -> skipped
        slot, _ = resolve_due_cron_slot(
            "0 18 * * *",
            now_wake,
            project_created_at=created,
            has_active_run=True,
        )
        self.assertIsNone(slot)

        # 6. Opt-out via catchup_enabled=False -> skipped
        slot, _ = resolve_due_cron_slot(
            "0 18 * * *",
            now_wake,
            project_created_at=created,
            catchup_enabled=False,
        )
        self.assertIsNone(slot)

        # 7. Outside max_catchup_hours -> skipped
        slot, _ = resolve_due_cron_slot(
            "0 18 * * *",
            now_wake,
            project_created_at=created,
            max_catchup_hours=6,
        )
        self.assertIsNone(slot)

    def test_scheduler_tick_catchup_stagger_and_dedupe(self) -> None:
        from asset_graph import worker
        from asset_graph.tasks import notify as notify_mod

        fake_rc = _FakeRedis()
        store = MagicMock()
        store.list_projects.return_value = [
            {
                "id": "p-a",
                "name": "ProjA",
                "schedule_cron": "0 18 * * *",
                "created_at": "2026-12-21T01:00:00Z",
                "policy_json": {},
            },
            {
                "id": "p-b",
                "name": "ProjB",
                "schedule_cron": "30 18 * * *",
                "created_at": "2026-12-21T01:00:00Z",
                "policy_json": {},
            },
        ]
        store.list_scan_runs.return_value = []
        store.create_scan_run.side_effect = ["run-a", "run-b"]

        fixed_now = datetime(2026, 12, 28, 8, 5, 0, tzinfo=timezone.utc)

        class _FixedDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now

        with patch.object(worker, "PGAssetStore", return_value=store), \
             patch.object(worker, "_redis_client", return_value=fake_rc), \
             patch.object(worker.run_scan_task, "delay") as mock_delay, \
             patch.object(notify_mod, "datetime", _FixedDateTime):
            # Tick 1: ProjA catches up, ProjB is staggered by global catchup pace lock
            r1 = worker.scheduler_tick_task.run()
            self.assertEqual(r1["triggered"], ["ProjA"])
            self.assertEqual(r1["catchup"], ["ProjA"])
            mock_delay.assert_called_once_with("run-a", "p-a", "incremental")

            # Tick 2 while pace lock still held: neither fires
            r2 = worker.scheduler_tick_task.run()
            self.assertEqual(r2["triggered"], [])

            # Once pace lock expires: ProjA stays deduped via slot lock, ProjB now catches up
            fake_rc.delete("ag:cron:catchup_pace")
            r3 = worker.scheduler_tick_task.run()
            self.assertEqual(r3["triggered"], ["ProjB"])
            self.assertEqual(r3["catchup"], ["ProjB"])
            self.assertEqual(mock_delay.call_count, 2)


@unittest.skipUnless(_HAS_API_DEPS and _HAS_WORKER_DEPS, "fastapi/worker deps not installed in local env")
class P4ApiRouterParityTests(unittest.TestCase):
    def test_all_api_v1_routes_registered_without_duplicates(self) -> None:
        api_main = importlib.import_module("asset_graph.api.main")
        from asset_graph.api.routers import ALL_ROUTERS

        router_pairs: list[tuple[str, str]] = []
        for router in ALL_ROUTERS:
            for route in getattr(router, "routes", ()):
                path = getattr(route, "path", "")
                if not path.startswith("/api/v1/"):
                    continue
                for m in sorted(getattr(route, "methods", ()) or ()):
                    if m in ("HEAD", "OPTIONS"):
                        continue
                    router_pairs.append((m, path))
        self.assertEqual(len(router_pairs), len(set(router_pairs)), "duplicate (method, path) routes found")
        self.assertEqual(len(router_pairs), 79)

        schema_paths = api_main.app.openapi().get("paths") or {}
        openapi_pairs: set[tuple[str, str]] = set()
        for path, ops in schema_paths.items():
            if not path.startswith("/api/v1/") or not isinstance(ops, dict):
                continue
            for method in ops:
                m = str(method).upper()
                if m in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    openapi_pairs.add((m, path))

        expected_core = {
            ("GET", "/api/v1/health"),
            ("POST", "/api/v1/auth/login"),
            ("POST", "/api/v1/auth/change-password"),
            ("GET", "/api/v1/projects"),
            ("POST", "/api/v1/projects/{pid}/import/client-package"),
            ("GET", "/api/v1/projects/{pid}/scan-status"),
            ("GET", "/api/v1/projects/{pid}/health-diagnostics"),
            ("GET", "/api/v1/projects/{pid}/nodes"),
            ("GET", "/api/v1/projects/{pid}/attack-paths"),
            ("GET", "/api/v1/projects/{pid}/expansion-funnel"),
            ("GET", "/api/v1/projects/{pid}/ai-handoff-bundle"),
            ("GET", "/api/v1/projects/{pid}/cross-project-hints"),
            ("POST", "/api/v1/projects/{pid}/edge/promote"),
            ("GET", "/api/v1/sources/diagnostics"),
            ("GET", "/api/v1/system/metrics"),
            ("POST", "/api/v1/nodes/{nid}/verification-feedback"),
            ("POST", "/api/v1/projects/{pid}/verification-feedback/batch"),
            ("GET", "/api/v1/projects/{pid}/spa-status"),
            ("POST", "/api/v1/projects/{pid}/spa-render"),
            ("POST", "/api/v1/projects/{pid}/ai-triage"),
            ("POST", "/api/v1/projects/{pid}/ai-chain-analysis"),
            ("GET", "/api/v1/projects/{pid}/ai-chain-results"),
            ("GET", "/api/v1/projects/{pid}/export"),
            ("POST", "/api/v1/notifications/test"),
        }
        self.assertTrue(expected_core.issubset(openapi_pairs), f"missing core routes: {expected_core - openapi_pairs}")
        self.assertEqual(openapi_pairs, set(router_pairs))


if __name__ == "__main__":
    unittest.main()
