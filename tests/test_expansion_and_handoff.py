"""Tests for expansion & AI handoff bundle (Pillars 1-4)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from asset_graph.correlate import build_correlations_and_scores, compute_expansion_funnel, is_noisy_sdk_clue, synthesize_attack_paths
from asset_graph.export import build_ai_handoff_bundle
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.models import (
    ClueType,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScopeStatus,
    SideTag,
    StatusClass,
)
from asset_graph.rules import DEFAULT_RULES_PATH, SignatureRuleEngine


class TestExpansionAndHandoff(unittest.TestCase):
    def test_new_console_signature_rules_self_test(self) -> None:
        engine = SignatureRuleEngine.load_file(DEFAULT_RULES_PATH, run_tests=True)
        for rid in ("console_splunk", "console_airflow", "console_airbyte", "console_argocd", "console_litellm", "console_swagger_redoc"):
            self.assertTrue(any(r.get("id") == rid for r in engine.rules), f"missing rule {rid}")
        m = engine.classify(200, {}, "<title>splunkdservicesservicesNSstatic</title>")
        self.assertIsNotNone(m)
        self.assertEqual(m.asset_category.value, "monitoring_apm")
        self.assertEqual(m.tech_tag, "splunk")

    def test_noisy_sdk_clue_helper(self) -> None:
        self.assertTrue(is_noisy_sdk_clue("fonts.googleapis.com"))
        self.assertTrue(is_noisy_sdk_clue("www.googletagmanager.com"))
        self.assertTrue(is_noisy_sdk_clue("cdn.jsdelivr.net"))
        self.assertFalse(is_noisy_sdk_clue("auth.stripe.com"))
        self.assertFalse(is_noisy_sdk_clue("my-bucket.s3.amazonaws.com"))

    def test_five_new_attack_path_patterns_funnel_and_handoff_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                # 1. verified_origin_bypass
                s_orig, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://app.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "app.example.com",
                        "verified_origins": [{"ip": "203.0.113.10", "status": 200}],
                        "proxy_profile": {"is_behind_cdn_waf": True},
                    },
                )
                store.upsert_node("p1", NodeKind.SERVICE, "https://app.example.com", props_patch={})
                store.update_node_priority(s_orig, 60, ["verified_origin"])

                # 2. openapi_or_sourcemap_surface + side_tag inference -> b_side / shared_api
                s_api, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://api.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "api.example.com",
                        "sourcemap_comment_hints": ["// TODO: remove bypass token=SUPERSECRET123"],
                        "frontend_intel": {"auth_profile": {"whitelist_paths": ["/api/public/config"]}},
                    },
                )
                for idx in range(5):
                    ep_id, _ = store.upsert_node(
                        "p1", NodeKind.ENDPOINT, f"https://api.example.com GET /api/admin/export/{idx}",
                        scope_status=ScopeStatus.IN_SCOPE,
                        source="extract_openapi",
                        props_patch={"method": "GET", "path_template": f"/api/admin/export/{idx}"},
                    )
                    store.upsert_edge("p1", s_api, ep_id, EdgeRel.EXPOSES_ENDPOINT, "extract_openapi", "spec")

                # 3. api_version_downgrade
                store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://ver.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.AUTH_GATED,
                    props_patch={"host": "ver.example.com", "version_coexistence": ["v1", "v3"], "version_auth_gap": True},
                )

                # 4. internal_dns_topology_bridge
                store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://airflow.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "airflow.example.com"},
                )
                store.upsert_node(
                    "p1", NodeKind.CLUE, "internal_topology:dns_leak:airflow-worker.internal.example.com->10.1.2.3",
                    scope_status=ScopeStatus.IN_SCOPE,
                    source="correlate",
                    props_patch={"clue_type": ClueType.INTERNAL_TOPOLOGY.value, "value": "dns_leak:airflow-worker.internal.example.com->10.1.2.3", "host": "airflow-worker.internal.example.com"},
                )

                # 5. cors_or_bare_entry
                store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://cors.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "cors.example.com", "cors_risk_hint": "arbitrary_origin_reflected_with_credentials"},
                )

                # Noisy SDK clue + false positive node (must be excluded from bundle)
                n_clue, _ = store.upsert_node(
                    "p1", NodeKind.CLUE, "third_party_sdk:fonts.googleapis.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"clue_type": ClueType.THIRD_PARTY_SDK.value, "value": "fonts.googleapis.com"},
                )
                store.upsert_edge("p1", s_api, n_clue, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", "js")
                store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://fp.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "fp.example.com",
                        "cors_risk_hint": "arbitrary_origin_reflected_with_credentials",
                        "verification_feedback": [{"verdict": "false_positive"}],
                    },
                )

                summary = build_correlations_and_scores(store, "p1")
                self.assertEqual(summary["noisy_clues_tagged"], 1)
                api_node = store.get_node_by_key("p1", NodeKind.SERVICE, "https://api.example.com")
                self.assertIn(api_node["side_tag"], (SideTag.B_SIDE.value, SideTag.SHARED_API.value))

                pats = set(summary["attack_paths_by_pattern"].keys())
                for expected in (
                    "verified_origin_bypass",
                    "openapi_or_sourcemap_surface",
                    "api_version_downgrade",
                    "internal_dns_topology_bridge",
                    "cors_or_bare_entry",
                ):
                    self.assertIn(expected, pats, f"missing pattern {expected} in {pats}")

                funnel = compute_expansion_funnel(store, "p1")
                self.assertEqual(funnel["openapi_endpoints"], 5)
                self.assertEqual(funnel["verified_origins"], 1)
                self.assertEqual(funnel["dns_leak_clues"], 1)
                self.assertEqual(funnel["noisy_clues_folded"], 1)
                self.assertGreaterEqual(funnel["attack_paths_total"], 5)

                bundle = build_ai_handoff_bundle(store, "p1", limit=20, exclude_false_positive=True)
                self.assertEqual(bundle["schema_version"], "3.1")
                raw_json = json.dumps(bundle, ensure_ascii=False)
                self.assertNotIn("SUPERSECRET123", raw_json)
                self.assertNotIn("https://fp.example.com", [t["entry_url"] for t in bundle["targets"]])
                self.assertTrue(all(t["verification_hypotheses"] for t in bundle["targets"]))
                self.assertTrue(all(t["feedback_endpoint"].startswith("/api/v1/nodes/") for t in bundle["targets"]))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
