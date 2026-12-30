"""Tests for max-capability handbook Waves 1-4."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from asset_graph.correlate import build_correlations_and_scores, compute_expansion_funnel, compute_pattern_priors
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.extract import extract_js_clues
from asset_graph.guardrail import redact_secrets
from asset_graph.models import EdgeRel, LivenessTier, NodeKind, ScopeStatus
from asset_graph.plugins.cli_scanners import run_gau
from asset_graph.plugins.free_intel import query_urlscan_search
from asset_graph.rules import DEFAULT_RULES_PATH, SignatureRuleEngine


class TestMaxCapability(unittest.TestCase):
    def test_nested_company_prefixed_window_config_and_env_hosts(self) -> None:
        js = (
            '// For Devops use\n'
            'window.connecteamConfig={"env":{"type":"production","url":"https://app.connecteam.com",'
            '"ncUrl":"https://nc.app.connecteam.com","otelUrl":"https://otel.app.connecteam.com",'
            '"secretToken":"super_secret_abc"}};'
        )
        clues = extract_js_clues("https://app.connecteam.com", js, js_url="https://app.connecteam.com/env-config.js")
        env_map = (clues.frontend_intel or {}).get("env_config_map") or {}
        self.assertEqual(env_map.get("env.ncUrl"), "https://nc.app.connecteam.com")
        self.assertEqual(env_map.get("env.otelUrl"), "https://otel.app.connecteam.com")
        self.assertEqual(env_map.get("env.secretToken"), "[REDACTED]")
        self.assertIn("nc.app.connecteam.com", clues.env_hosts)
        self.assertIn("otel.app.connecteam.com", clues.env_hosts)

    def test_urlscan_uses_page_domain_and_filters_cross_site_noise(self) -> None:
        fake_resp = MagicMock()
        fake_resp.raise_for_status.return_value = None
        fake_resp.json.return_value = {
            "results": [
                {"page": {"domain": "support.cyberghostvpn.com", "ip": "1.2.3.4", "url": "https://support.cyberghostvpn.com/"}},
                {"page": {"domain": "tmpsend.com", "ip": "5.6.7.8", "url": "https://tmpsend.com/cyberghostvpn.com"}},
            ]
        }
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.__exit__.return_value = False
        fake_client.get.return_value = fake_resp
        with patch("asset_graph.plugins.free_intel._ipv4_client", return_value=fake_client):
            hits = query_urlscan_search("cyberghostvpn.com")
        self.assertEqual(fake_client.get.call_args.kwargs["params"]["q"], "page.domain:cyberghostvpn.com")
        self.assertEqual([h["domain"] for h in hits], ["support.cyberghostvpn.com"])

    def test_secret_redaction_fuzz_gate(self) -> None:
        samples = [
            "ASIA" + "1234567890ABCDEF",
            "gho_" + "a" * 24,
            "ghs_" + "b" * 24,
            "AIza" + "C" * 35,
            "SG." + "D" * 22 + "." + "E" * 22,
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "https://fofa.info/api?key=0123456789abcdef01234567&q=1",
        ]
        for s in samples:
            out = redact_secrets(s)
            self.assertIn("REDACTED", out, f"failed to redact: {s[:24]}")

    def test_multi_hop_chains_priors_and_anti_vanity_kpis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                s_beta, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://beta-api.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "beta-api.example.com"},
                )
                s_api, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://api.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "api.example.com",
                        "verified_origins": [{"ip": "203.0.113.9", "status": 200}],
                        "verification_feedback": [{"verdict": "confirmed_vuln"}],
                    },
                )
                s_c, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://www.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "www.example.com"},
                )
                s_b, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://admin.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.AUTH_GATED,
                    props_patch={"host": "admin.example.com", "version_coexistence": ["v1", "v2"], "version_auth_gap": True},
                )
                store.upsert_edge("p1", s_c, s_b, EdgeRel.C_B_HINT, "correlate", "test")

                priors = compute_pattern_priors(store, "p1")
                self.assertGreater(priors["unknown"]["delta_ratio"], 0)

                summary = build_correlations_and_scores(store, "p1")
                pats = set(summary["attack_paths_by_pattern"].keys())
                self.assertIn("nonprod_to_origin_chain", pats)
                self.assertIn("c_to_b_plus_version_gap", pats)

                funnel = compute_expansion_funnel(store, "p1")
                self.assertIn("paths_per_100_reqs", funnel)
                self.assertIn("noise_reduction_pct", funnel)
                self.assertIn("ai_waste_avoided_pct", funnel)
                self.assertEqual(funnel["feedback_stats"]["confirmed_vuln"], 1)
            finally:
                store.close()

    def test_cn_console_rules_and_gau_proxy_env(self) -> None:
        eng = SignatureRuleEngine.load_file(DEFAULT_RULES_PATH, run_tests=True)
        for rid in ("console_dolphinscheduler", "console_jumpserver", "console_rancher", "console_emqx", "console_metabase", "console_superset", "console_redash"):
            self.assertTrue(any(r.get("id") == rid for r in eng.rules), f"missing {rid}")
        with patch("asset_graph.plugins.cli_scanners._find_binary", return_value="/bin/gau"), \
             patch("asset_graph.plugins.cli_scanners._run_bounded", return_value=(0, "", "")) as mock_run:
            run_gau("example.com", proxy_url="http://192.168.8.1:7897")
            self.assertEqual(mock_run.call_args.kwargs["extra_env"]["HTTPS_PROXY"], "http://192.168.8.1:7897")


if __name__ == "__main__":
    unittest.main()
