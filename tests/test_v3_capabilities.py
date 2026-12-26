"""Comprehensive unit tests for asset_graph v3.0 core capabilities."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.export import build_service_context_pack
from asset_graph.guardrail import AssetScopeGuard, ScopeConfig
from asset_graph.models import EdgeRel, LivenessTier, NodeKind, ScopeStatus
from asset_graph.plugins.ai_triage import _clamp_boost, _extract_json_object, analyze_node_with_llm
from asset_graph.plugins.console_harvester import harvest_console_inventory
from asset_graph.plugins.notify import _check_webhook_url_safe, send_webhook_digest, send_webhook_instant


class V3CoreCapabilitiesTests(unittest.TestCase):
    def test_stem_env_pair_and_scoring_signals(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "v3.db")
            try:
                proj = "v3-corr"
                _, _ = store.upsert_node(proj, NodeKind.SERVICE, "https://bi.acme.com", scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"env_tag": "prod"})
                _, _ = store.upsert_node(
                    proj, NodeKind.SERVICE, "https://bi-dev.acme.com", scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "env_tag": "dev",
                        "cors_risk_hint": "arbitrary_origin_reflected_with_credentials",
                        "js_secret_hints": [{"kind": "token", "snippet": "[REDACTED]"}],
                        "ai_analysis": {"confidence": 0.9, "suggested_boost": 99},
                    },
                )
                tarpit_id, _ = store.upsert_node(
                    proj, NodeKind.SERVICE, "http://tarpit.acme.com:8899", scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.TCP_ONLY,
                    props_patch={"tarpit_suspected": True, "port": 8899},
                )
                stats = build_correlations_and_scores(store, proj)
                self.assertGreaterEqual(stats["env_pairs"], 1)
                edges = [e for e in store.list_edges(proj) if e["rel"] == EdgeRel.ENV_PAIR.value]
                self.assertTrue(any("name_stem:bi.acme.com" in str(e.get("evidence_ref") or "") for e in edges))
                dev_node = store.get_node_by_key(proj, NodeKind.SERVICE, "https://bi-dev.acme.com")
                reasons = dev_node["priority_reasons"]
                self.assertTrue(any("cors_risk(" in r for r in reasons))
                self.assertTrue(any("js_secret_hints(" in r for r in reasons))
                self.assertTrue(any("ai_triage_boost(+20)" in r for r in reasons))  # clamped to +20
                tp_node = store.get_node_by_key(proj, NodeKind.SERVICE, "http://tarpit.acme.com:8899")
                self.assertIn("tarpit_suspected", tp_node["priority_reasons"])
                self.assertLess(tp_node["priority_score"], dev_node["priority_score"])
                self.assertIsNotNone(tarpit_id)
            finally:
                store.close()

    def test_notify_platform_formatting_and_dns_ssrf_guard(self) -> None:
        with self.assertRaises(ValueError):
            _check_webhook_url_safe("http://[::1]:8080/hook")
        with patch("asset_graph.plugins.notify.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("169.254.169.254", 80))]):
            with self.assertRaises(ValueError):
                _check_webhook_url_safe("http://evil-rebind.example/hook")

        captured = []

        class FakeResp:
            status_code = 200
            def raise_for_status(self): pass

        class FakeClient:
            def __init__(self, **kw): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def post(self, url, json=None, headers=None):
                captured.append((url, json))
                return FakeResp()

        events = [{"severity": "high", "change_type": "shadow_asset_found", "summary": "test"}]
        with patch("asset_graph.plugins.notify.httpx.Client", FakeClient), patch("asset_graph.plugins.notify._check_webhook_url_safe"):
            send_webhook_instant("https://open.feishu.cn/open-apis/bot/v2/hook/X", "demo", events)
            send_webhook_digest("https://oapi.dingtalk.com/robot/send?access_token=X", "demo", events)
            send_webhook_instant("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=X", "demo", events)
        self.assertIn("content", captured[0][1])
        self.assertIn("text", captured[1][1])
        self.assertIn("text", captured[2][1])

    def test_ai_triage_json_extraction_boost_clamp_and_retry(self) -> None:
        self.assertEqual(_clamp_boost(99), 20)
        self.assertEqual(_clamp_boost(-99), -5)
        self.assertEqual(_extract_json_object('```json\n{"summary": "ok"}\n```'), {"summary": "ok"})
        self.assertEqual(_extract_json_object('prefix {"summary": "extracted"} suffix'), {"summary": "extracted"})

        calls = {"n": 0}

        class FakeResp:
            def __init__(self, code: int, body: dict):
                self.status_code = code
                self._body = body
            def raise_for_status(self):
                if self.status_code >= 400:
                    raise RuntimeError(f"HTTP {self.status_code}")
            def json(self):
                return self._body

        class FakeClient:
            def __init__(self, **kw): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def post(self, url, json=None, headers=None):
                calls["n"] += 1
                if calls["n"] == 1:
                    return FakeResp(429, {})
                return FakeResp(200, {"choices": [{"message": {"content": '{"summary":"hit","auth_assessment":"weak","attack_surface_notes":[],"next_checks":[],"risk_tags":["cors_risk","invalid_tag"],"suggested_boost":50,"confidence":0.85}'}}]})

        with patch("asset_graph.plugins.ai_triage.httpx.Client", FakeClient), patch("asset_graph.plugins.ai_triage.time.sleep"):
            res = analyze_node_with_llm("https://demo.acme.com", {}, api_base="https://llm.invalid/v1", api_key="TESTKEY", model="m")
        self.assertEqual(res["mode"], "llm")
        self.assertEqual(res["suggested_boost"], 20)
        self.assertEqual(res["risk_tags"], ["cors_risk"])
        self.assertEqual(calls["n"], 2)

    def test_export_context_pack_schema_v3(self) -> None:
        pack = build_service_context_pack({
            "liveness_tier": "biz_alive",
            "props": {
                "verified_origins": [{"ip": "1.2.3.4", "confidence": 85}],
                "meta_clues": [{"kind": "csp", "value": "api.acme.com"}],
                "js_secret_hints": [{"kind": "tok", "snippet": "[REDACTED]"}],
                "internetdb_vulns": ["CVE-2024-0001"],
                "tarpit_suspected": False,
                "ai_analysis": {"mode": "llm", "summary": "ok"},
            },
        })
        self.assertEqual(pack["schema_version"], "3.0")
        self.assertEqual(len(pack["verified_origins"]), 1)
        self.assertEqual(pack["internetdb_vulns"], ["CVE-2024-0001"])
        self.assertEqual(pack["ai_analysis"]["mode"], "llm")

    def test_sources_diagnostics_zero_secret_and_states(self) -> None:
        import asset_graph.api.main as api_main

        fake_sources = [
            {"plugin_key": "ct_crtsh", "display_name": "crt.sh", "enabled": True, "credentials_json": {}, "config_json": {}, "daily_quota": 100, "used_today": 1},
            {"plugin_key": "otx_pdns", "display_name": "OTX", "enabled": True, "credentials_json": {}, "config_json": {}, "daily_quota": 100, "used_today": 0},
            {"plugin_key": "mapping_fofa", "display_name": "FOFA", "enabled": True, "credentials_json": {"api_key": "SUPER_SECRET_TOKEN"}, "config_json": {}, "daily_quota": 5, "used_today": 5},
            {"plugin_key": "webhook_generic", "display_name": "Webhook", "enabled": False, "credentials_json": {}, "config_json": {}, "daily_quota": 100, "used_today": 0},
        ]

        class FakeStore:
            def list_sources(self, redact_creds: bool = True):
                return fake_sources

        with patch.object(api_main, "_store", return_value=FakeStore()), patch(
            "asset_graph.plugins.cli_scanners.detect_cli_tools",
            return_value={"jsluice": {"available": True, "path": "/opt/tools/jsluice"}},
        ), patch("socket.getaddrinfo", return_value=[]):
            diag = api_main.sources_diagnostics(_user={"username": "admin", "role": "admin"})
        raw_json = json.dumps(diag, ensure_ascii=False)
        self.assertNotIn("SUPER_SECRET_TOKEN", raw_json)
        self.assertEqual(diag["summary"]["ready_sources"], 1)
        self.assertEqual(diag["summary"]["missing_key_sources"], 1)
        self.assertEqual(diag["summary"]["quota_exhausted_sources"], 1)
        self.assertEqual(diag["summary"]["disabled_sources"], 1)
        self.assertTrue(diag["dns"]["ok"])

    def test_console_harvester_new_consoles(self) -> None:
        from asset_graph.probe import HttpResponseData

        fake_map = {
            "/v3/api-docs": json.dumps({"paths": {"/api/users": {"get": {}, "post": {}}}}).encode(),
            "/api/status": json.dumps({"version": {"number": "8.11.0"}}).encode(),
            "/api/overview": json.dumps({"rabbitmq_version": "3.12", "cluster_name": "prod-rmq", "node": "rabbit@n1"}).encode(),
            "/api/group/list": json.dumps({"data": [{"group_name": "core-team"}]}).encode(),
        }

        def fake_fetch(url, **kw):
            for path, body in fake_map.items():
                if url.endswith(path):
                    return HttpResponseData(url=url, method="GET", pinned_ip="93.184.216.34", status=200, headers={"Content-Type": "application/json"}, header_order=[], body=body, content_type="application/json", error_kind="ok")
            return HttpResponseData(url=url, method="GET", pinned_ip="93.184.216.34", status=404, headers={}, header_order=[], body=b"", content_type="", error_kind="ok")

        guard = AssetScopeGuard(ScopeConfig(project="t", allowed_hosts=("demo.acme.com",)))
        with patch("asset_graph.plugins.console_harvester.fetch_http_pinned", side_effect=fake_fetch):
            res = harvest_console_inventory("https://demo.acme.com", ["openapi", "kibana", "rabbitmq", "yapi"], guard=guard)
        self.assertIn("openapi:v3/api-docs", res["harvested_sources"])
        self.assertIn("kibana_status", res["harvested_sources"])
        self.assertIn("rabbitmq_overview", res["harvested_sources"])
        self.assertIn("yapi_groups", res["harvested_sources"])
        self.assertEqual(len(res["endpoints"]), 2)


if __name__ == "__main__":
    unittest.main()
