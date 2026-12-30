"""Final-mile regression tests: AIza redaction, secret severity weighting, wildcard env_pair suppression, window._env_ mining, compact bundle, CLI proxy passthrough."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.export import build_ai_handoff_bundle
from asset_graph.extract import extract_js_clues
from asset_graph.guardrail import redact_secrets
from asset_graph.models import EdgeRel, LivenessTier, NodeKind, ScopeStatus
from asset_graph.plugins.cli_scanners import run_httpx, run_katana, run_subfinder


class TestFinalMile(unittest.TestCase):
    def test_redact_gcp_and_sendgrid_keys(self) -> None:
        fake_gcp = "AIza" + "A" * 35
        fake_sg = "SG." + "B" * 22 + "." + "C" * 22
        out = redact_secrets(f"k1={fake_gcp} k2={fake_sg}")
        self.assertNotIn(fake_gcp, out)
        self.assertNotIn(fake_sg, out)
        self.assertIn("[REDACTED_GCP_KEY]", out)
        self.assertIn("[REDACTED_SENDGRID_KEY]", out)

    def test_window_env_block_extracted_and_redacted(self) -> None:
        js = (
            'window._env_ = { "API_URL": "https://dev-api.example.com", '
            '"APP_ENV": "staging", "SECRET_KEY": "do_not_expose_me" };'
        )
        clues = extract_js_clues("https://app.example.com", js, js_url="https://app.example.com/env-config.js")
        env_map = (clues.frontend_intel or {}).get("env_config_map") or {}
        self.assertEqual(env_map.get("API_URL"), "https://dev-api.example.com")
        self.assertEqual(env_map.get("APP_ENV"), "staging")
        self.assertEqual(env_map.get("SECRET_KEY"), "[REDACTED]")

    def test_low_severity_secret_no_false_critical_and_wildcard_cert_no_env_overpair(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                # 1. Wildcard cert shared by beta-api (gray) & my (prod) should NOT create env_pair
                cert_id, _ = store.upsert_node(
                    "p1", NodeKind.CERT, "cert_wc_1",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"subject_cn": "*.example.com"},
                )
                s_beta, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://beta-api.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "beta-api.example.com"},
                )
                s_my, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://my.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "my.example.com"},
                )
                s_api, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://api.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "api.example.com"},
                )
                for sid in (s_beta, s_my, s_api):
                    store.upsert_edge("p1", sid, cert_id, EdgeRel.PRESENTS_CERT, "probe_tls", "tls")

                # 2. Low-severity client Firebase key alone should NOT become critical (100)
                s_low, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://spa.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "spa.example.com",
                        "js_secret_hints": [{"kind": "gcpKey", "severity": "low", "snippet": "[REDACTED_GCP_KEY]"}],
                    },
                )
                summary = build_correlations_and_scores(store, "p1")
                edges = [e for e in store.list_edges("p1") if e["rel"] == EdgeRel.ENV_PAIR.value]
                # Only beta-api <-> api (matching name_stem), NOT beta-api <-> my
                pair_keys = {(e["src_id"], e["dst_id"]) for e in edges}
                self.assertIn((s_beta, s_api), pair_keys)
                self.assertNotIn((s_beta, s_my), pair_keys)

                full_b = build_ai_handoff_bundle(store, "p1", limit=20, compact=False)
                compact_b = build_ai_handoff_bundle(store, "p1", limit=20, compact=True)
                self.assertEqual(compact_b["schema_version"], "3.1-compact")
                spa_t = next(t for t in full_b["targets"] if t["entry_url"] == "https://spa.example.com")
                self.assertEqual(spa_t["severity"], "high")
                self.assertLess(spa_t["score"], 80)
                for ct in compact_b["targets"]:
                    self.assertLess(len(json.dumps(ct, ensure_ascii=False)), 3500)
                    self.assertTrue(ct["verification_hypotheses"])
                    self.assertTrue(ct["feedback_endpoint"].startswith("/api/v1/nodes/"))
            finally:
                store.close()

    def test_cli_scanners_pass_proxy_url(self) -> None:
        with patch("asset_graph.plugins.cli_scanners._find_binary", return_value="/bin/tool"), \
             patch("asset_graph.plugins.cli_scanners._run_bounded", return_value=(0, "", "")) as mock_run:
            run_katana(["https://example.com"], proxy_url="http://192.168.8.1:7897")
            self.assertIn("-proxy", mock_run.call_args_list[0].args[0])
            self.assertIn("http://192.168.8.1:7897", mock_run.call_args_list[0].args[0])

            run_httpx(["https://example.com"], proxy_url="http://192.168.8.1:7897")
            self.assertIn("-proxy", mock_run.call_args_list[1].args[0])

            run_subfinder("example.com", proxy_url="http://192.168.8.1:7897")
            self.assertEqual(mock_run.call_args_list[2].kwargs["extra_env"]["HTTPS_PROXY"], "http://192.168.8.1:7897")


if __name__ == "__main__":
    unittest.main()
