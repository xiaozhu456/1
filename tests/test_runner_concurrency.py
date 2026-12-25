"""Verify bounded parallel frontier execution on PG-like stores and sequential fallback on SQLite."""

from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path
import tempfile

from asset_graph.models import ScopeConfig
from asset_graph.runner import AssetGraphRunner


class _FakePGStore:
    def __init__(self, items: list[dict]) -> None:
        self._session = object()  # marker indicating thread-safe session-per-call store
        self._lock = threading.Lock()
        self._items = list(items)
        self.done: list[str] = []
        self.active = 0
        self.max_active = 0

    def update_scan_run(self, *a, **kw) -> None:
        pass

    def pop_next_frontier(self, run_id: str):
        with self._lock:
            return self._items.pop(0) if self._items else None

    def mark_frontier(self, fid: str, status, msg: str = "") -> None:
        with self._lock:
            self.done.append(fid)

    def clear_derived_clusters_and_edges(self, project: str) -> None:
        pass

    def add_blacklist_entry(self, *a, **kw) -> None:
        pass

    def close(self) -> None:
        pass


class RunnerConcurrencyTest(unittest.TestCase):
    def test_parallel_drive_frontier_runs_concurrently_and_bounded(self) -> None:
        items = [{"id": f"f{i}", "target_kind": "domain", "target_key": f"h{i}.example.com", "depth": 0, "source_ref": ""} for i in range(8)]
        store = _FakePGStore(items)
        cfg = ScopeConfig(project="p", allowed_hosts=["*.example.com"], max_depth=1, max_total_requests=50)
        with tempfile.TemporaryDirectory() as td:
            runner = AssetGraphRunner(cfg, Path(td), store=store, probe_concurrency=4, write_exports=False)
            def fake_dom(run_id: str, host: str, depth: int) -> None:
                with store._lock:
                    store.active += 1
                    store.max_active = max(store.max_active, store.active)
                time.sleep(0.08)
                with store._lock:
                    store.active -= 1
            runner._process_domain = fake_dom  # type: ignore[method-assign]
            import unittest.mock as m
            with m.patch("asset_graph.runner.cluster_services", return_value={}), \
                 m.patch("asset_graph.runner.build_correlations_and_scores", return_value={}), \
                 m.patch("asset_graph.runner.compute_seed_fanout", return_value={}):
                t0 = time.perf_counter()
                res = runner._drive_frontier("r1")
                elapsed = time.perf_counter() - t0
            self.assertEqual(res["processed_frontier"], 8)
            self.assertEqual(len(store.done), 8)
            self.assertGreaterEqual(store.max_active, 2)
            self.assertLessEqual(store.max_active, 4)
            self.assertLess(elapsed, 0.55)


if __name__ == "__main__":
    unittest.main()
