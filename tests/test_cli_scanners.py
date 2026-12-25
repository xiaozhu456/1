"""Unit tests for subfinder / naabu / katana CLI scanner adapters."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from asset_graph.plugins.cli_scanners import (
    parse_katana_jsonl,
    parse_naabu_jsonl,
    parse_subfinder_jsonl,
    run_naabu,
)


class CliScannersTests(unittest.TestCase):
    def test_parse_subfinder_jsonl_scopes_to_base(self) -> None:
        raw = '\n'.join([
            '{"host":"app.example.com","sources":["crtsh","hackertarget"]}',
            '{"host":"evil.other.com","sources":["crtsh"]}',
            'api.example.com',
            '{"host":"app.example.com","sources":["virustotal"]}',
        ])
        hits = parse_subfinder_jsonl(raw, "example.com")
        self.assertEqual([h["domain"] for h in hits], ["app.example.com", "api.example.com"])
        self.assertEqual(hits[0]["sources"], ["crtsh", "hackertarget"])

    def test_parse_naabu_jsonl_filters_meta_and_fake_ip(self) -> None:
        raw = '\n'.join([
            '{"ip":"203.0.113.9","port":8443}',
            '{"ip":"169.254.169.254","port":80}',
            '{"ip":"198.18.1.5","port":443}',
        ])
        hits = parse_naabu_jsonl(raw, {"203.0.113.9": ["api.example.com"]})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["service_url"], "https://api.example.com:8443")

    def test_run_naabu_blocks_private_and_fake_ip_before_exec(self) -> None:
        with patch("asset_graph.plugins.cli_scanners._find_binary", return_value="/opt/tools/naabu"), patch(
            "asset_graph.plugins.cli_scanners._run_bounded"
        ) as mock_run:
            res = run_naabu(
                ["fake.example.com", "169.254.169.254", "10.0.0.5"],
                resolver=lambda _h: ["198.18.1.99"],
                allow_private_ips=False,
            )
            self.assertEqual(res["scanned_ips"], 0)
            mock_run.assert_not_called()

    def test_parse_katana_jsonl_separates_js_and_endpoints(self) -> None:
        raw = '\n'.join([
            '{"request":{"method":"GET","endpoint":"https://app.example.com/static/chunk.js"}}',
            '{"request":{"method":"POST","endpoint":"https://app.example.com/api/v1/login"}}',
            '{"request":{"method":"GET","endpoint":"not-a-url"}}',
        ])
        hits = parse_katana_jsonl(raw)
        self.assertEqual(len(hits), 2)
        self.assertTrue(hits[0]["is_js"])
        self.assertFalse(hits[1]["is_js"])
        self.assertEqual(hits[1]["method"], "POST")



    def test_should_auto_chain_cli_prevents_loops_and_respects_toggle(self) -> None:
        from asset_graph.worker import _should_auto_chain_cli

        self.assertTrue(_should_auto_chain_cli({"policy_json": {}}, [], {"status": "completed"}))
        self.assertFalse(_should_auto_chain_cli({"policy_json": {"auto_cli_tools": False}}, [], {"status": "completed"}))
        self.assertFalse(_should_auto_chain_cli({"policy_json": {}}, [], {"status": "failed"}))
        self.assertFalse(_should_auto_chain_cli({"policy_json": {}}, [{"trigger_reason": "naabu_auto_enqueue"}], {"status": "completed"}))
        self.assertFalse(_should_auto_chain_cli({"policy_json": {}}, [{"trigger_reason": "katana_auto_enqueue"}], {"status": "completed"}))


if __name__ == "__main__":
    unittest.main()
