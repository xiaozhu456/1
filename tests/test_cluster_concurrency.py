"""Regression tests for cluster concurrency safety, PG advisory lock, and run_scan_task failure fallback."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
import uuid
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

from sqlalchemy.dialects import postgresql

from asset_graph.db.pg_store import PGAssetStore
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.models import ScanStatus
from asset_graph.tasks import scan as scan_tasks


class TestClusterConcurrency(unittest.TestCase):
    def test_pg_upsert_cluster_uses_atomic_on_conflict_and_respects_manual_locked(self) -> None:
        captured: list[object] = []
        pid = uuid.uuid4()
        cid = uuid.uuid4()

        fake_result = MagicMock()
        fake_result.scalar_one_or_none.return_value = cid
        fake_session = MagicMock()
        fake_session.__enter__.return_value = fake_session
        fake_session.__exit__.return_value = False
        fake_session.execute.side_effect = lambda stmt, *a, **kw: (captured.append(stmt), fake_result)[1]

        store = PGAssetStore(raw_root=tempfile.gettempdir(), session_factory=lambda: fake_session)
        store._project_id_cache["proj-a"] = pid

        out = store.upsert_cluster(
            "proj-a",
            "skeleton_hash",
            "singleton:http://trust.example.com:2083",
            is_generic_default=False,
            representative_node_id=None,
            member_count=1,
            manual_locked=False,
            match_reasons=[],
            summary={"representative_key": "http://trust.example.com:2083"},
        )
        self.assertEqual(out, str(cid))
        self.assertEqual(len(captured), 1)
        sql = str(captured[0].compile(dialect=postgresql.dialect()))
        self.assertIn("ON CONFLICT (project_id, sig_type, sig_value) DO UPDATE", sql)
        self.assertIn("clusters.manual_locked IS false", sql)
        self.assertIn("RETURNING clusters.id", sql)
        fake_session.commit.assert_called_once()

        # When existing row is manual_locked and incoming manual_locked=False,
        # ON CONFLICT WHERE skips update (RETURNING -> None), fallback SELECT returns existing id.
        captured.clear()
        fake_session.commit.reset_mock()
        r_upsert = MagicMock()
        r_upsert.scalar_one_or_none.return_value = None
        r_select = MagicMock()
        r_select.scalar_one.return_value = cid
        fake_session.execute.side_effect = lambda stmt, *a, **kw: (
            captured.append(stmt),
            r_upsert if len(captured) == 1 else r_select,
        )[1]

        out2 = store.upsert_cluster(
            "proj-a",
            "skeleton_hash",
            "singleton:http://trust.example.com:2083",
            is_generic_default=False,
            representative_node_id=None,
            member_count=2,
            manual_locked=False,
        )
        self.assertEqual(out2, str(cid))
        self.assertEqual(len(captured), 2)
        self.assertIn("SELECT clusters.id", str(captured[1].compile(dialect=postgresql.dialect())))
        fake_session.commit.assert_called_once()

        # manual_locked=True overwrites without the manual_locked IS false filter
        captured.clear()
        r_locked = MagicMock()
        r_locked.scalar_one_or_none.return_value = cid
        fake_session.execute.side_effect = lambda stmt, *a, **kw: (captured.append(stmt), r_locked)[1]
        out3 = store.upsert_cluster(
            "proj-a",
            "skeleton_hash",
            "singleton:http://trust.example.com:2083",
            is_generic_default=False,
            representative_node_id=None,
            member_count=3,
            manual_locked=True,
        )
        self.assertEqual(out3, str(cid))
        sql3 = str(captured[0].compile(dialect=postgresql.dialect()))
        self.assertIn("ON CONFLICT (project_id, sig_type, sig_value) DO UPDATE", sql3)
        self.assertNotIn("WHERE clusters.manual_locked IS false", sql3)

    def test_pg_correlate_lock_acquires_and_releases_advisory_lock(self) -> None:
        pid = uuid.uuid4()
        events: list[str] = []

        fake_conn = MagicMock()
        fake_conn.__enter__.return_value = fake_conn
        fake_conn.__exit__.return_value = False
        fake_conn.execute.side_effect = lambda stmt, params=None: events.append(f"exec:{stmt}")
        fake_conn.commit.side_effect = lambda: events.append("commit")

        fake_bind = MagicMock()
        fake_bind.connect.return_value = fake_conn

        fake_session = MagicMock()
        fake_session.__enter__.return_value = fake_session
        fake_session.__exit__.return_value = False
        fake_session.get_bind.return_value = fake_bind

        store = PGAssetStore(raw_root=tempfile.gettempdir(), session_factory=lambda: fake_session)
        store._project_id_cache["proj-b"] = pid

        with self.assertRaisesRegex(RuntimeError, "inner_boom"):
            with store.correlate_lock("proj-b"):
                events.append("body")
                raise RuntimeError("inner_boom")

        self.assertIn("body", events)
        self.assertTrue(any("pg_advisory_lock" in e for e in events))
        self.assertTrue(any("pg_advisory_unlock" in e for e in events))
        lock_idx = next(i for i, e in enumerate(events) if "pg_advisory_lock" in e)
        body_idx = events.index("body")
        unlock_idx = next(i for i, e in enumerate(events) if "pg_advisory_unlock" in e)
        self.assertLess(lock_idx, body_idx)
        self.assertLess(body_idx, unlock_idx)
        self.assertEqual(events.count("commit"), 2)

    def test_sqlite_correlate_lock_serializes_threads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                order: list[str] = []
                lock = threading.Lock()

                def worker(label: str) -> None:
                    with st.correlate_lock("p1"):
                        with lock:
                            order.append(f"{label}:enter")
                        time.sleep(0.08)
                        with lock:
                            order.append(f"{label}:exit")

                t1 = threading.Thread(target=worker, args=("t1",))
                t2 = threading.Thread(target=worker, args=("t2",))
                t1.start()
                time.sleep(0.01)
                t2.start()
                t1.join()
                t2.join()
                self.assertIn(order, [["t1:enter", "t1:exit", "t2:enter", "t2:exit"], ["t2:enter", "t2:exit", "t1:enter", "t1:exit"]])
            finally:
                st.close()

    def test_run_scan_task_marks_failed_on_unexpected_exception(self) -> None:
        fake_store = MagicMock()
        fake_store.get_project.return_value = {
            "id": "p1",
            "allowed_hosts": ["*.example.com"],
            "denied_hosts": [],
            "allow_private_ips": False,
            "policy_json": {},
        }
        fake_store.list_frontier.return_value = [{"depth": 0, "target_kind": "domain", "target_key": "a.example.com"}]
        fake_store.get_node_by_key.return_value = None

        fake_runner = MagicMock()
        fake_runner.run_seed_records.side_effect = RuntimeError("UniqueViolation boom")
        fake_runner._seed_keys = set()
        fake_runner._seed_ids = []

        fake_redis = MagicMock()
        events: list[dict[str, object]] = []

        with patch.object(scan_tasks, "get_store", return_value=fake_store), \
             patch.object(scan_tasks, "get_redis", return_value=fake_redis), \
             patch.object(scan_tasks, "publish_run_event", side_effect=lambda rid, ev: events.append(ev)), \
             patch.object(scan_tasks, "AssetGraphRunner", return_value=fake_runner):
            with self.assertRaisesRegex(RuntimeError, "UniqueViolation boom"):
                scan_tasks.run_scan_task.run("run-1", "p1", "incremental")

        fake_store.update_scan_run.assert_called_once()
        kwargs = fake_store.update_scan_run.call_args.kwargs
        self.assertEqual(kwargs["status"], ScanStatus.FAILED)
        self.assertIn("RuntimeError: UniqueViolation boom", kwargs["error_summary"])
        self.assertTrue(kwargs.get("finished_at"))
        fake_store.reset_running_frontier.assert_called_once_with("run-1")
        self.assertTrue(any(e.get("type") == "failed" for e in events))

    def test_recorrelate_task_uses_correlate_lock(self) -> None:
        order: list[str] = []
        fake_store = MagicMock()

        @contextmanager
        def _fake_lock(pid: str):
            order.append(f"lock:{pid}")
            try:
                yield
            finally:
                order.append(f"unlock:{pid}")

        fake_store.correlate_lock.side_effect = _fake_lock
        fake_store.clear_derived_clusters_and_edges.side_effect = lambda pid: order.append("clear")
        fake_store.apply_suppression_rules.side_effect = lambda pid: (order.append("suppress"), 0)[1]

        fake_redis = MagicMock()
        fake_redis.set.return_value = True

        with patch.object(scan_tasks, "get_redis", return_value=fake_redis), \
             patch.object(scan_tasks, "get_store", return_value=fake_store), \
             patch("asset_graph.dedupe.cluster_services", side_effect=lambda s, p: (order.append("cluster"), {"clusters": 1})[1]), \
             patch("asset_graph.correlate.build_correlations_and_scores", side_effect=lambda s, p: (order.append("correlate"), {"attack_paths": 0})[1]):
            res = scan_tasks.recorrelate_task.run("p1")

        self.assertEqual(order, ["lock:p1", "clear", "cluster", "correlate", "unlock:p1", "suppress"])
        self.assertEqual(res["clusters"], 1)
        fake_redis.delete.assert_called_once_with("ag:recorrelate:p1")


if __name__ == "__main__":
    unittest.main()
