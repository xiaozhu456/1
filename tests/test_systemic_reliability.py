"""Unit tests for systemic reliability invariants (egress routing, DoH fallback, tiered JS retry, cross-batch Tarpit, diagnostics)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.http_egress import is_fatal_net_error, request_with_backoff, resolve_intel_proxy
from asset_graph.models import HttpResponseData, LivenessTier, NodeKind, ScopeStatus
from asset_graph.probe import make_dns_resolver

try:
    import fastapi  # noqa: F401
    import celery  # noqa: F401

    _HAS_API_DEPS = True
except Exception:
    _HAS_API_DEPS = False


class TestSystemicReliability(unittest.TestCase):
    def test_resolve_intel_proxy_precedence_and_fatal_net_failfast(self) -> None:
        with patch.dict(os.environ, {"AG_INTEL_PROXY_URL": "http://global:7897"}, clear=False):
            self.assertEqual(resolve_intel_proxy({"policy_json": {}}), "http://global:7897")
            self.assertEqual(
                resolve_intel_proxy({"policy_json": {"proxy_url": "http://proj:7897"}}),
                "http://proj:7897",
            )
            self.assertEqual(
                resolve_intel_proxy({"policy_json": {"proxy_url": "http://proj:7897", "intel_proxy_url": "http://intel:7897"}}),
                "http://intel:7897",
            )
        with patch.dict(os.environ, {"AG_INTEL_PROXY_URL": ""}, clear=False):
            self.assertIsNone(resolve_intel_proxy({"policy_json": {}}))

        self.assertTrue(is_fatal_net_error(httpx.ConnectError("[Errno -9] Address family for hostname not supported")))
        self.assertTrue(is_fatal_net_error(httpx.ConnectError("[Errno 101] Network is unreachable")))
        self.assertFalse(is_fatal_net_error(httpx.ReadTimeout("timed out")))

        fake_client = MagicMock()
        fake_client.get.side_effect = httpx.ConnectError("[Errno 101] Network is unreachable")
        with patch("asset_graph.http_egress.time.sleep") as mk_sleep:
            with self.assertRaises(RuntimeError):
                request_with_backoff(fake_client, "GET", "https://example.com")
        self.assertEqual(fake_client.get.call_count, 1)
        mk_sleep.assert_not_called()

    def test_make_dns_resolver_falls_back_to_doh_on_empty_system_dns(self) -> None:
        with patch("asset_graph.probe.resolve_host_ips", return_value=[]), \
             patch("asset_graph.probe.resolve_host_ips_doh", return_value=["106.75.79.228"]) as mock_doh:
            res = make_dns_resolver("https://dns.alidns.com/resolve")("docs.ucloud.cn")
        self.assertEqual(res, ["106.75.79.228"])
        mock_doh.assert_called_once()

    def test_correlate_folds_cross_batch_portscan_tarpit_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                for p in range(8001, 8028):
                    store.upsert_node(
                        "p1", NodeKind.SERVICE, f"http://ucloud.cn:{p}",
                        scope_status=ScopeStatus.IN_SCOPE,
                        liveness_tier=LivenessTier.UNKNOWN,
                        source="naabu",
                        props_patch={"host": "ucloud.cn", "port": p, "from_portscan": True},
                    )
                res = build_correlations_and_scores(store, "p1")
                self.assertGreaterEqual(res["tarpit_hosts"], 1)
                sample = store.get_node_by_key("p1", NodeKind.SERVICE, "http://ucloud.cn:8001")
                assert sample is not None
                self.assertTrue((sample.get("props") or {}).get("tarpit_suspected"))
            finally:
                store.close()

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_js_enrich_retries_high_value_env_config_after_timeout(self) -> None:
        from asset_graph.tasks import deep as deep_mod

        fake_store = MagicMock()
        fake_store.get_project.return_value = {"id": "p1", "allowed_hosts": ["*.example.com"], "policy_json": {}}
        fake_store.list_nodes.side_effect = lambda pid, kind=None: (
            [{"id": "s1", "canonical_key": "https://api.example.com", "in_scope": True, "liveness_tier": "biz_alive", "priority_score": 80, "props": {}}]
            if kind == NodeKind.SERVICE
            else [{
                "id": "j1",
                "canonical_key": "https://api.example.com/env-config.js?v=1",
                "in_scope": True,
                "props": {
                    "parent_service": "https://api.example.com",
                    "js_enrich_tried_at": "2026-12-30T18:00:00Z",
                    "js_fetch_error": "timeout",
                    "js_fetch_attempts": 1,
                },
            }]
        )
        fake_store.get_node_by_key.return_value = {"id": "s1", "canonical_key": "https://api.example.com", "props": {}}
        fake_resp = HttpResponseData(url="https://api.example.com/env-config.js?v=1", method="GET", pinned_ip="93.184.216.34", status=200, headers={}, body=b"window.cfg={};", content_type="application/javascript", error_kind="ok")
        with patch.object(deep_mod, "get_store", return_value=fake_store), \
             patch("asset_graph.probe.fetch_http_pinned", return_value=fake_resp, autospec=True) as mock_fetch, \
             patch("asset_graph.plugins.cli_scanners.detect_cli_tools", return_value={}):
            res = deep_mod.js_enrich_task.run("r1", "p1", max_js=10)
        self.assertEqual(res["retried_high_value"], 1)
        self.assertEqual(res["fetched"], 1)
        self.assertEqual(mock_fetch.call_args.kwargs.get("timeout"), 18.0)

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_health_diagnostics_endpoint_reports_blindspots(self) -> None:
        from asset_graph.api.routers import runs as runs_router

        fake_store = MagicMock()
        fake_store.get_project.return_value = {"id": "p1", "policy_json": {}}
        fake_store.list_scan_runs.return_value = [
            {"id": "r1", "status": "failed", "stats": {"source": "internetdb"}, "error_summary": "Errno -9"},
        ]
        fake_store.list_nodes.side_effect = lambda pid, kind=None: (
            [{"canonical_key": "https://api.example.com/env-config.js", "props": {"js_fetch_error": "dns_failed", "js_fetch_attempts": 1}}]
            if kind == NodeKind.JS_ASSET
            else [{"canonical_key": "http://ucloud.cn:8001", "props": {"host": "ucloud.cn", "tarpit_suspected": True}}]
        )
        with patch.object(runs_router, "get_store", return_value=fake_store), \
             patch.dict(os.environ, {"AG_INTEL_PROXY_URL": ""}, clear=False):
            out = runs_router.project_health_diagnostics("p1", _user={"sub": "admin"})
        self.assertEqual(out["blindspots"]["js_dns_failed_count"], 1)
        self.assertEqual(out["blindspots"]["high_value_js_pending_retry"], 1)
        self.assertEqual(out["blindspots"]["tarpit_suspected_host_count"], 1)
        self.assertFalse(out["blindspots"]["intel_proxy_configured"])
        self.assertEqual(out["source_health"][0]["failed"], 1)


if __name__ == "__main__":
    unittest.main()
