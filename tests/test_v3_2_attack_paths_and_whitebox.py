"""Unit tests for v3.2 graph-level attack path synthesizer, frontend white-box weighting, and export."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from asset_graph.correlate import build_correlations_and_scores, synthesize_attack_paths
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.export import build_service_context_pack, export_loop_samples
from asset_graph.models import (
    AssetCategory,
    AuthScheme,
    ClueType,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScopeStatus,
    SideTag,
)


class V32AttackPathsAndWhiteboxTests(unittest.TestCase):
    def test_frontend_whitebox_clue_weighting_and_context_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db", Path(td) / "raw")
            proj = "wb"
            sid, _ = store.upsert_node(
                proj,
                NodeKind.SERVICE,
                "https://app.acme.com",
                scope_status=ScopeStatus.IN_SCOPE,
                source="seed",
                liveness_tier=LivenessTier.BIZ_ALIVE,
                asset_category=AssetCategory.BUSINESS_WEB,
                side_tag=SideTag.C_SIDE,
                props_patch={
                    "host": "app.acme.com",
                    "port": 443,
                    "is_microapp_entry": True,
                    "frontend_intel": {
                        "auth_profile": {
                            "token_storage": ["localStorage"],
                            "token_header": ["Authorization"],
                            "refresh_endpoints": ["/api/auth/refresh"],
                            "whitelist_paths": ["/api/public/export", "/api/debug/ping"],
                        },
                        "env_config_map": {"dev": "https://dev-api.acme.com", "prod": "https://api.acme.com"},
                        "error_code_dict": [
                            {"code": "E4031", "msg": "仅管理员权限可访问"},
                            {"code": "E1002", "msg": "参数无效"},
                        ],
                        "sdk_inventory": [{"name": "amap", "domain": "restapi.amap.com"}],
                        "callback_params": ["redirect_uri", "callbackUrl"],
                    },
                },
            )
            c1, _ = store.upsert_node(
                proj, NodeKind.CLUE, "auth_field_hint:isAdmin",
                scope_status=ScopeStatus.IN_SCOPE, source="extract_js",
                props_patch={"clue_type": ClueType.AUTH_FIELD_HINT.value, "value": "isAdmin"},
            )
            c2, _ = store.upsert_node(
                proj, NodeKind.CLUE, "b_side_keyword:/admin/users",
                scope_status=ScopeStatus.IN_SCOPE, source="extract_js",
                props_patch={"clue_type": ClueType.B_SIDE_KEYWORD.value, "value": "/admin/users"},
            )
            store.upsert_edge(proj, sid, c1, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", "obs:1")
            store.upsert_edge(proj, sid, c2, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", "obs:1")

            stats = build_correlations_and_scores(store, proj)
            self.assertGreaterEqual(stats["attack_paths"], 1)

            svc = store.get_node_by_key(proj, NodeKind.SERVICE, "https://app.acme.com")
            self.assertIsNotNone(svc)
            reasons = svc["priority_reasons"]
            self.assertIn("frontend_auth_whitelist(n=2)", reasons)
            self.assertIn("frontend_env_config(n=2)", reasons)
            self.assertIn("frontend_error_dict(n=2)", reasons)
            self.assertIn("frontend_role_cb_hint", reasons)
            self.assertIn("microapp_surface", reasons)
            self.assertIn("frontend_callback_surface(n=2)", reasons)
            self.assertGreaterEqual(svc["priority_score"], 54)

            pack = build_service_context_pack(svc)
            self.assertEqual(pack["schema_version"], "3.0")
            wb = pack["frontend_whitebox_summary"]
            self.assertEqual(wb["whitelist_paths"], ["/api/public/export", "/api/debug/ping"])
            self.assertEqual(wb["error_code_count"], 2)
            self.assertEqual(len(wb["admin_error_codes"]), 1)
            self.assertTrue(wb["is_microapp_entry"])
            self.assertEqual(wb["sdk_count"], 1)
            store.close()

    def test_synthesize_all_four_attack_path_patterns_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db", Path(td) / "raw")
            proj = "ap"

            # 1) legacy_cohosted_core: non-CDN IP with old service + core service (+ tarpit excluded)
            ip_real, _ = store.upsert_node(
                proj, NodeKind.IP, "203.0.113.10", scope_status=ScopeStatus.IN_SCOPE, source="dns",
                props_patch={"subnet_24": "203.0.113.0/24", "internetdb_vulns": ["CVE-2024-9999"]},
            )
            ip_cdn, _ = store.upsert_node(
                proj, NodeKind.IP, "104.18.1.2", scope_status=ScopeStatus.IN_SCOPE, source="dns",
                props_patch={"cdn_waf_vendor": "cloudflare"},
            )
            old_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "http://legacy.acme.com:8080",
                scope_status=ScopeStatus.IN_SCOPE, source="naabu",
                liveness_tier=LivenessTier.TCP_ONLY, asset_category=AssetCategory.OPS_CONSOLE,
                legacy_score=45, props_patch={"host": "legacy.acme.com", "port": 8080},
            )
            core_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "https://pay.acme.com",
                scope_status=ScopeStatus.IN_SCOPE, source="seed",
                liveness_tier=LivenessTier.BIZ_ALIVE, asset_category=AssetCategory.BUSINESS_WEB,
                auth_scheme=AuthScheme.SSO_REDIRECT,
                props_patch={"host": "pay.acme.com", "port": 443, "cdn_waf_vendor": "cloudflare"},
            )
            tarpit_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "http://pay.acme.com:19999",
                scope_status=ScopeStatus.IN_SCOPE, source="naabu",
                liveness_tier=LivenessTier.TCP_ONLY, asset_category=AssetCategory.UNKNOWN_EDGE,
                props_patch={"host": "pay.acme.com", "port": 19999, "tarpit_suspected": True},
            )
            store.upsert_edge(proj, ip_real, old_id, EdgeRel.SERVES, "naabu", "ip1")
            store.upsert_edge(proj, ip_real, core_id, EdgeRel.SERVES, "dns", "ip1")
            store.upsert_edge(proj, ip_real, tarpit_id, EdgeRel.SERVES, "naabu", "ip1")
            store.upsert_edge(proj, ip_cdn, old_id, EdgeRel.SERVES, "dns", "cdn")
            store.upsert_edge(proj, ip_cdn, core_id, EdgeRel.SERVES, "dns", "cdn")

            # 2) nonprod_mirrors_prod: dev -> prod via env_pair
            dev_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "https://pay-dev.acme.com",
                scope_status=ScopeStatus.IN_SCOPE, source="ct_crtsh",
                liveness_tier=LivenessTier.BIZ_ALIVE, asset_category=AssetCategory.BUSINESS_WEB,
                auth_scheme=AuthScheme.NO_OBVIOUS_AUTH,
                props_patch={"host": "pay-dev.acme.com", "port": 443, "env_tag": "dev"},
            )
            store.upsert_edge(proj, dev_id, core_id, EdgeRel.ENV_PAIR, "correlate", "name_stem:pay", confidence=70)

            # 3) family_auth_outlier: weak auth peer sharing same_fingerprint with SSO core
            weak_peer_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "https://report.acme.com",
                scope_status=ScopeStatus.IN_SCOPE, source="seed",
                liveness_tier=LivenessTier.BIZ_ALIVE, asset_category=AssetCategory.BUSINESS_WEB,
                auth_scheme=AuthScheme.NO_OBVIOUS_AUTH,
                props_patch={"host": "report.acme.com", "port": 443, "auth_inconsistency_outlier": True},
            )
            store.upsert_edge(proj, weak_peer_id, core_id, EdgeRel.SAME_FINGERPRINT, "dedupe", "fav:1234", confidence=85)

            # 4) c_to_b_vertical_bridge: C-side -> B-side via c_b_hint
            c_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "https://www.acme.com",
                scope_status=ScopeStatus.IN_SCOPE, source="seed",
                liveness_tier=LivenessTier.BIZ_ALIVE, side_tag=SideTag.C_SIDE,
                props_patch={"host": "www.acme.com", "port": 443},
            )
            b_id, _ = store.upsert_node(
                proj, NodeKind.SERVICE, "https://admin.acme.com",
                scope_status=ScopeStatus.IN_SCOPE, source="seed",
                liveness_tier=LivenessTier.AUTH_GATED, side_tag=SideTag.B_SIDE,
                props_patch={"host": "admin.acme.com", "port": 443, "b_side_feature_tags": ["batch_op", "sql_query"]},
            )
            store.upsert_edge(proj, c_id, b_id, EdgeRel.C_B_HINT, "correlate", "domain_family", confidence=80)

            paths = synthesize_attack_paths(store, proj, limit=50)
            patterns = {p["pattern"] for p in paths}
            self.assertEqual(
                patterns,
                {"legacy_cohosted_core", "nonprod_mirrors_prod", "family_auth_outlier", "c_to_b_vertical_bridge"},
            )
            # Tarpit port must never appear in attack paths
            all_urls = {p["entry"]["url"] for p in paths} | {p["target"]["url"] for p in paths}
            self.assertNotIn("http://pay.acme.com:19999", all_urls)

            # Export loop_samples must embed attack_paths inside context_pack
            out_json = Path(td) / "loop_samples.json"
            samples = export_loop_samples(store, proj, out_json, only_representatives=False)
            loaded = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(samples), len(loaded))
            pay_sample = next(s for s in loaded if s["url"] == "https://pay.acme.com")
            self.assertGreaterEqual(len(pay_sample["context_pack"]["attack_paths"]), 2)
            self.assertIn("frontend_whitebox_summary", pay_sample["context_pack"])
            store.close()


if __name__ == "__main__":
    unittest.main()
