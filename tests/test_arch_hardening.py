"""Regression tests for architectural hardening: malformed IPv6 URLs, secondary fault isolation, Store parity, SQL pushdown, and verification feedback scoring."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.contract import CORE_STORE_METHODS
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.extract import extract_js_clues
from asset_graph.guardrail import AssetScopeGuard
from asset_graph.models import (
    LivenessTier,
    NodeKind,
    NodeLifecycle,
    ScopeConfig,
    ScopeStatus,
    normalize_endpoint_key,
    normalize_js_url,
    normalize_service_url,
)
from asset_graph.runner import AssetGraphRunner


class TestArchHardening(unittest.TestCase):
    def test_malformed_ipv6_url_never_crashes_normalizers_guard_or_extractor(self) -> None:
        dirty_urls = [
            "https://[not-an-ipv6]/api/v1/test",
            "http://a[0].example.com/assets/chunk.js",
            "https://example.com:[port]/admin",
            "https://example.com:99999/api/v1/users",
        ]
        cfg = ScopeConfig(project="u", allowed_hosts=("*.example.com", "example.com"))
        guard = AssetScopeGuard(cfg)
        for u in dirty_urls:
            svc, host, port, pq = normalize_service_url(u)
            self.assertIsInstance(svc, str)
            self.assertIsInstance(host, str)
            self.assertIsInstance(port, int)
            self.assertIsInstance(pq, str)
            self.assertIsInstance(normalize_js_url(u), str)
            ekey, tmpl, params = normalize_endpoint_key("https://example.com", u, "GET")
            self.assertTrue(ekey.startswith("https://example.com GET "))
            self.assertIsInstance(tmpl, str)
            self.assertIsInstance(params, list)
            st = guard.classify_url(u)
            self.assertIn(st, (ScopeStatus.IN_SCOPE, ScopeStatus.OUT_OF_SCOPE_CLUE, ScopeStatus.DENIED))

        # Dirty minified JS resembling vendor-Cm9NFHa8.js must NOT raise ValueError: Invalid IPv6 URL
        js_body = (
            'var bad1="https://[foo]/bar";'
            'var bad2="http://host[0].example.com/a.js";'
            'var bad3="https://example.com:[port]/v1/x";'
            'var good="https://api.example.com/api/v1/orders";'
        )
        clues = extract_js_clues("https://app.example.com", js_body, js_url="https://app.example.com/vendor.js")
        self.assertTrue(any("/api/v1/orders" in ep[1] for ep in clues.endpoints))

    def test_secondary_js_asset_failure_does_not_fail_scan_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = ScopeConfig(project="iso", allowed_hosts=("app.example.com",), allow_private_ips=True)
            runner = AssetGraphRunner(cfg, td, check_openapi=False, check_favicon=False, write_exports=False)
            try:
                run_id = runner.store.create_scan_run("iso", "incremental")
                runner.store.enqueue_frontier("iso", run_id, "service", "https://app.example.com", depth=0, priority=10)
                runner.store.enqueue_frontier("iso", run_id, "js_asset", "https://app.example.com/vendor.js", depth=0, priority=7, source_ref="https://app.example.com")

                with patch.object(runner, "_process_service", return_value=None), \
                     patch.object(runner, "_process_js_asset", side_effect=ValueError("Invalid IPv6 URL")):
                    res = runner._drive_frontier(run_id)

                self.assertEqual(res["status"], "completed")
                self.assertEqual(res["core_failures"], 0)
                self.assertEqual(res["secondary_failures"], 1)
                self.assertEqual(len(res["secondary_failure_samples"]), 1)

                # Core service failure must still mark partial_failed
                run_id2 = runner.store.create_scan_run("iso", "incremental")
                runner.store.enqueue_frontier("iso", run_id2, "service", "https://app.example.com", depth=0, priority=10)
                with patch.object(runner, "_process_service", side_effect=RuntimeError("core_boom")):
                    res2 = runner._drive_frontier(run_id2)
                self.assertEqual(res2["status"], "partial_failed")
                self.assertEqual(res2["core_failures"], 1)
            finally:
                runner.close()

    def test_store_contract_parity_between_sqlite_and_pg(self) -> None:
        for method in CORE_STORE_METHODS:
            self.assertTrue(callable(getattr(SQLiteAssetStore, method, None)), f"SQLiteAssetStore missing {method}")
        if importlib.util.find_spec("sqlalchemy") is not None:
            from asset_graph.db.pg_store import PGAssetStore

            for method in CORE_STORE_METHODS:
                self.assertTrue(callable(getattr(PGAssetStore, method, None)), f"PGAssetStore missing {method}")

    def test_sqlite_list_rescan_candidates_sql_pushdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "pushdown.db")
            try:
                now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
                iso = lambda dt: dt.isoformat().replace("+00:00", "Z")

                s_due, _ = st.upsert_node("p", NodeKind.SERVICE, "https://due.example.com", scope_status=ScopeStatus.IN_SCOPE)
                s_back, _ = st.upsert_node("p", NodeKind.SERVICE, "https://back.example.com", scope_status=ScopeStatus.IN_SCOPE)
                s_blk, _ = st.upsert_node("p", NodeKind.SERVICE, "http://priv.example.com", scope_status=ScopeStatus.IN_SCOPE, props_patch={"error_reason": "blocked_scope"})
                s_sup, _ = st.upsert_node("p", NodeKind.SERVICE, "https://sup.example.com", scope_status=ScopeStatus.IN_SCOPE)
                st.patch_node_user_fields(s_sup, lifecycle=NodeLifecycle.SUPPRESSED)
                d_due, _ = st.upsert_node("p", NodeKind.DOMAIN, "due.example.com", scope_status=ScopeStatus.IN_SCOPE)
                d_back, _ = st.upsert_node("p", NodeKind.DOMAIN, "back.example.com", scope_status=ScopeStatus.IN_SCOPE)
                # Non-rescan kinds must never appear in service/domain outputs
                st.upsert_node("p", NodeKind.ENDPOINT, "https://due.example.com GET /api/v1/x", scope_status=ScopeStatus.IN_SCOPE)
                st.upsert_node("p", NodeKind.CLUE, "owner_email:a@example.com", scope_status=ScopeStatus.IN_SCOPE)

                st._conn.execute("UPDATE nodes SET next_probe_at=? WHERE id=?", (iso(now - timedelta(hours=1)), s_due))
                st._conn.execute("UPDATE nodes SET next_probe_at=? WHERE id=?", (iso(now + timedelta(days=5)), s_back))
                st._conn.execute("UPDATE nodes SET next_probe_at=? WHERE id=?", (iso(now + timedelta(days=3)), d_back))
                st._conn.commit()

                svcs, doms, skip = st.list_rescan_candidates("p", mode="incremental", allow_private_ips=False, now=now)
                self.assertEqual([n["canonical_key"] for n in svcs], ["https://due.example.com"])
                self.assertEqual([n["canonical_key"] for n in doms], ["due.example.com"])
                self.assertEqual(skip["backoff"], 2)
                self.assertEqual(skip["blocked_scope"], 1)
                self.assertEqual(skip["suppressed_or_oob"], 1)

                svcs_full, doms_full, _ = st.list_rescan_candidates("p", mode="full", allow_private_ips=False, now=now)
                self.assertEqual(len(svcs_full), 3)
                self.assertEqual(len(doms_full), 2)
            finally:
                st.close()

    def test_verification_feedback_scoring_preserved_on_recorrelate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "fb.db")
            try:
                s1, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://vuln.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "vuln.example.com", "port": 443, "http_status": 200,
                        "verification_feedback": [
                            {"verdict": "confirmed_vuln", "vuln_class": "idor", "source": "loop_pentest"}
                        ],
                    },
                )
                s2, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://fp.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "fp.example.com", "port": 443, "http_status": 200,
                        "verification_feedback": [
                            {"verdict": "false_positive", "vuln_class": "cors", "source": "ui_analyst"}
                        ],
                    },
                )
                build_correlations_and_scores(st, "p")
                n1 = st.get_node(s1)
                n2 = st.get_node(s2)
                self.assertIn("verification_confirmed_vuln(idor)", n1["priority_reasons"])
                self.assertIn("verification_false_positive", n2["priority_reasons"])
                self.assertGreater(n1["priority_score"], n2["priority_score"])
            finally:
                st.close()


if __name__ == "__main__":
    unittest.main()
