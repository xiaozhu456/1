"""Unit tests for P0/P1/P2 QA screenshot audit fixes."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from asset_graph.correlate import build_c_to_b_checklist, build_correlations_and_scores, synthesize_attack_paths
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.dedupe import cluster_services
from asset_graph.extract import extract_js_clues
from asset_graph.models import EdgeRel, LivenessTier, NodeKind, ScopeStatus, SideTag, StatusClass

try:
    import fastapi  # noqa: F401
    import celery  # noqa: F401

    _HAS_API_DEPS = True
except Exception:
    _HAS_API_DEPS = False


class TestQaAuditFixes(unittest.TestCase):
    def test_extract_filters_oss_author_domains_and_escaped_backslash_paths(self) -> None:
        js = (
            '/* https://feross.org/opensource */\n'
            'const u = "https://github.com/lodash/lodash";\n'
            'const r = "https://sdk.vendor-analytics.example/collect";\n'
            'axios.get("/%5C");\n'
            'axios.get("/30001%5C");\n'
            'axios.get("/api/v1/profile");\n'
            'function template_render(x) { return x; }\n'
        )
        clues = extract_js_clues("https://console.example.com", js, js_url="https://console.example.com/app.js")
        sdk_domains = [x.get("domain") for x in (clues.frontend_intel or {}).get("sdk_inventory") or [] if x.get("domain")]
        self.assertNotIn("feross.org", sdk_domains)
        self.assertNotIn("github.com", sdk_domains)
        self.assertIn("sdk.vendor-analytics.example", sdk_domains)
        ep_paths = [p for _m, p, _ps in clues.endpoints]
        self.assertFalse(any("%5c" in p.lower() for p in ep_paths))
        self.assertIn("/api/v1/profile", ep_paths)
        self.assertNotIn("template_script", clues.b_side_feature_tags)

    def test_b_side_checklist_does_not_label_c_peers_as_b_targets(self) -> None:
        node = {
            "id": "b1",
            "canonical_key": "https://console.ucloud.cn",
            "side_tag": SideTag.B_SIDE.value,
            "props": {"host": "console.ucloud.cn"},
        }
        chk = build_c_to_b_checklist(node, c_b_peers=["http://docs.ucloud.cn", "http://passport.ucloud.cn"])
        checks_text = " ".join(chk.get("review_checks") or [])
        self.assertIn("当前节点属 B 端管理面", checks_text)
        self.assertNotIn("验证同源 B 端入口", checks_text)

    def test_correlate_suppresses_wildcard_cert_sso_fanout_and_doc_cb_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                cert_id, _ = store.upsert_node(
                    "p1", NodeKind.CERT, "wc-cert-1234",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"subject_cn": "*.ucloud.cn"},
                )
                s_doc, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "http://docs.ucloud.cn",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    side_tag=SideTag.C_SIDE,
                    props_patch={"host": "docs.ucloud.cn"},
                )
                s_con, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://console-10086.ucloud.cn",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    side_tag=SideTag.B_SIDE,
                    props_patch={"host": "console-10086.ucloud.cn", "b_side_feature_tags": ["template_script"]},
                )
                store.upsert_edge("p1", s_doc, cert_id, EdgeRel.PRESENTS_CERT, "probe", "wc")
                store.upsert_edge("p1", s_con, cert_id, EdgeRel.PRESENTS_CERT, "probe", "wc")
                # Also simulate a dirty `%5C` endpoint
                ep_bad, _ = store.upsert_node(
                    "p1", NodeKind.ENDPOINT, "GET https://console-10086.ucloud.cn/%5C",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"path_template": "/%5C"},
                )
                store.upsert_edge("p1", s_con, ep_bad, EdgeRel.EXPOSES_ENDPOINT, "extract_js", "test")

                build_correlations_and_scores(store, "p1")
                edges = store.list_edges("p1")
                self.assertFalse(any(e["rel"] == EdgeRel.SSO_LINKED.value for e in edges))
                aps = synthesize_attack_paths(store, "p1", limit=50)
                self.assertFalse(any(ap["pattern"] == "c_to_b_vertical_bridge" and "docs.ucloud.cn" in ap["entry"]["url"] for ap in aps))
                con_node = store.get_node(s_con)
                assert con_node is not None
                self.assertNotIn("/%5C", (con_node.get("props") or {}).get("proxy_profile", {}).get("route_prefixes") or [])
            finally:
                store.close()

    def test_dedupe_blacklists_error_page_hash_matching_skeleton_blacklist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                store.add_blacklist_entry("skeleton_hash", "f3db9701878ae2ef", "generic_err")
                for i in range(3):
                    store.upsert_node(
                        "p1", NodeKind.SERVICE, f"https://s{i}.example.com",
                        scope_status=ScopeStatus.IN_SCOPE,
                        liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK,
                        status_class=StatusClass.SOFT_404,
                        props_patch={"host": f"s{i}.example.com", "error_page_hash": "f3db9701878ae2ef", "skeleton_hash": "f3db9701878ae2ef"},
                    )
                cluster_services(store, "p1")
                clusters = store.list_clusters("p1")
                self.assertTrue(clusters)
                self.assertTrue(all(c["is_generic_default"] for c in clusters if c["sig_value"] == "f3db9701878ae2ef"))
            finally:
                store.close()

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_ai_triage_results_sorts_by_score_and_hides_low_signal(self) -> None:
        from asset_graph.api.routers import intel as intel_router

        fake_store = MagicMock()
        fake_store.get_project.return_value = {"id": "p1"}
        fake_store.list_nodes.return_value = [
            {
                "id": "low",
                "canonical_key": "http://ucloud.cn:9848",
                "priority_score": -30,
                "liveness_tier": "tcp_only",
                "status_class": "unknown",
                "props": {"ai_analysis": {"summary": "timeout", "analyzed_at": "2026-12-30T00:50:00Z"}},
            },
            {
                "id": "mid",
                "canonical_key": "https://docs.ucloud.cn",
                "priority_score": 70,
                "liveness_tier": "biz_alive",
                "status_class": "ok_biz",
                "props": {"ai_analysis": {"summary": "docs", "analyzed_at": "2026-12-30T00:40:00Z"}},
            },
            {
                "id": "high",
                "canonical_key": "https://spt.ucloud.cn",
                "priority_score": 120,
                "liveness_tier": "biz_alive",
                "status_class": "ok_biz",
                "props": {"ai_analysis": {"summary": "spt", "analyzed_at": "2026-12-30T00:30:00Z"}},
            },
        ]
        with patch.object(intel_router, "get_store", return_value=fake_store):
            res = intel_router.ai_triage_results("p1", limit=10, hide_low_signal=True, _user={"sub": "admin"})
        self.assertEqual([r["id"] for r in res], ["high", "mid"])

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_origin_verify_skips_active_resolves_to_ip(self) -> None:
        from asset_graph.tasks import deep as deep_mod

        fake_store = MagicMock()
        fake_store.get_project.return_value = {"id": "p1", "allowed_hosts": ["*.ucloud.cn"], "allow_private_ips": False, "verify_tls": True, "policy_json": {}}
        dom_n = {"id": "d1", "kind": "domain", "canonical_key": "spt.ucloud.cn", "in_scope": True, "props": {}}
        ip_n = {"id": "ip1", "kind": "ip", "canonical_key": "106.75.79.228", "in_scope": False, "props": {}}
        svc_n = {"id": "s1", "kind": "service", "canonical_key": "https://spt.ucloud.cn", "in_scope": True, "priority_score": 120, "props": {"host": "spt.ucloud.cn"}}
        fake_store.list_nodes.return_value = [dom_n, ip_n, svc_n]
        fake_store.list_edges.return_value = [
            {"src_id": "d1", "dst_id": "ip1", "rel": "resolves_to"},
            {"src_id": "d1", "dst_id": "ip1", "rel": "resolves_to_hist"},
        ]
        fake_store.get_node_by_key.return_value = dom_n
        with patch.object(deep_mod, "get_store", return_value=fake_store), \
             patch("asset_graph.plugins.origin_verifier.verify_origin_candidate") as mock_v:
            res = deep_mod.origin_verify_task.run("r1", "p1", domain="spt.ucloud.cn")
        mock_v.assert_not_called()
        self.assertEqual(res["skipped_live_dns"], 1)
        self.assertEqual(res["checked"], 0)

    def test_mapping_backoff_fails_fast_on_errno_minus_9(self) -> None:
        import httpx
        from asset_graph.plugins.mapping import _request_with_backoff

        fake_client = MagicMock()
        fake_client.get.side_effect = httpx.ConnectError("[Errno -9] Address family for hostname not supported")
        with patch("asset_graph.plugins.mapping.time.sleep") as mock_sleep:
            with self.assertRaises(RuntimeError) as ctx:
                _request_with_backoff(fake_client, "GET", "https://fofa.info/api/v1/search/all")
        self.assertIn("Errno -9", str(ctx.exception))
        self.assertEqual(fake_client.get.call_count, 1)
        mock_sleep.assert_not_called()

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_free_intel_preserves_source_on_error_and_marks_internetdb_failed(self) -> None:
        from asset_graph.tasks import intel as intel_mod

        fake_store = MagicMock()
        fake_store.get_project.return_value = {
            "id": "p1",
            "allowed_hosts": ["*.cyberghostvpn.com"],
            "policy_json": {"proxy_url": "http://192.168.8.1:7897"},
        }
        fake_store.get_source.return_value = {"credentials_json": {"api_key": "k"}}
        with patch.object(intel_mod, "get_store", return_value=fake_store), \
             patch("asset_graph.plugins.free_intel.query_otx_passive_dns", side_effect=TimeoutError("timed out")) as mock_otx:
            res = intel_mod.free_intel_task.run("r-otx", "p1", "otx_pdns", "cyberghostvpn.com", False)
        self.assertIn("timed out", res["error"])
        self.assertEqual(mock_otx.call_args.kwargs.get("proxy_url"), "http://192.168.8.1:7897")
        last_call = fake_store.update_scan_run.call_args
        self.assertEqual(last_call.kwargs["stats"], {"source": "otx_pdns"})

        fake_store.reset_mock()
        fake_store.list_nodes.return_value = [{"canonical_key": "1.1.1.1", "props": {}}]
        with patch.object(intel_mod, "get_store", return_value=fake_store), \
             patch("asset_graph.plugins.free_intel.query_shodan_internetdb", side_effect=RuntimeError("ConnectError: [Errno -9]")) as mock_idb:
            res2 = intel_mod.free_intel_task.run("r-idb", "p1", "internetdb", "", False)
        self.assertEqual(res2["enriched_ips"], 0)
        self.assertEqual(mock_idb.call_args.kwargs.get("proxy_url"), "http://192.168.8.1:7897")
        self.assertEqual(fake_store.update_scan_run.call_args.kwargs["status"].value, "failed")


if __name__ == "__main__":
    unittest.main()
