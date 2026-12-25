"""Unit tests for free keyless intel adapters, local dork builder, and naabu CDN-skip/full-port mode."""

from __future__ import annotations

import base64
import unittest
from unittest.mock import MagicMock, patch

from asset_graph.plugins import cli_scanners, free_intel


class FreeIntelTest(unittest.TestCase):
    def test_is_known_cdn_ip(self) -> None:
        self.assertTrue(free_intel.is_known_cdn_ip("104.18.110.38"))
        self.assertTrue(free_intel.is_known_cdn_ip("172.64.153.110"))
        self.assertTrue(free_intel.is_known_cdn_ip("2606:4700::6812:6e26"))
        self.assertTrue(free_intel.is_known_cdn_ip("2a06:98c1:3120::3"))
        self.assertFalse(free_intel.is_known_cdn_ip("66.33.60.34"))
        self.assertFalse(free_intel.is_known_cdn_ip("198.18.0.1"))
        self.assertFalse(free_intel.is_known_cdn_ip("not-an-ip"))

    def test_detect_cdn_from_internetdb(self) -> None:
        self.assertEqual(free_intel.detect_cdn_from_internetdb({"tags": ["cdn"], "hostnames": ["x.cloudflare.net"]}), "cloudflare")
        self.assertEqual(free_intel.detect_cdn_from_internetdb({"tags": ["cdn"], "cpes": []}), "cdn")
        self.assertEqual(free_intel.detect_cdn_from_internetdb({"tags": ["cloud"], "hostnames": ["app.example.com"]}), "")

    def test_query_shodan_internetdb_skips_private_and_fake_ip(self) -> None:
        self.assertIsNone(free_intel.query_shodan_internetdb("10.32.0.110"))
        self.assertIsNone(free_intel.query_shodan_internetdb("198.18.1.5"))
        self.assertIsNone(free_intel.query_shodan_internetdb("169.254.169.254"))

    def test_query_shodan_internetdb_mocked(self) -> None:
        resp = MagicMock(status_code=200)
        resp.json.return_value = {
            "ip": "66.33.60.34",
            "ports": [80, 443],
            "hostnames": ["cname.vercel-dns.com"],
            "cpes": ["cpe:/a:nginx:nginx"],
            "tags": ["cloud"],
            "vulns": ["CVE-2024-0001"],
        }
        client_cm = MagicMock()
        client_cm.__enter__.return_value.get.return_value = resp
        with patch("asset_graph.plugins.free_intel.httpx.Client", return_value=client_cm):
            info = free_intel.query_shodan_internetdb("66.33.60.34")
        assert info is not None
        self.assertEqual(info["ports"], [80, 443])
        self.assertEqual(info["vulns"], ["CVE-2024-0001"])
        self.assertEqual(info["cdn_vendor"], "")

    def test_query_urlscan_search_mocked(self) -> None:
        resp = MagicMock(status_code=200)
        resp.json.return_value = {
            "results": [
                {"page": {"domain": "clerk.ai-data.internal.connecteam.com", "ip": "104.18.34.146", "url": "https://clerk.ai-data.internal.connecteam.com/", "title": "Auth", "status": 200, "asn": "AS13335", "asnname": "CLOUDFLARENET"}},
                {"page": {"domain": "connecteam.okta.com", "ip": "13.248.212.212", "url": "https://connecteam.okta.com/", "title": "Okta"}},
                {"page": {"domain": "clerk.ai-data.internal.connecteam.com", "ip": "104.18.34.146"}},
            ]
        }
        client_cm = MagicMock()
        client_cm.__enter__.return_value.get.return_value = resp
        with patch("asset_graph.plugins.free_intel.httpx.Client", return_value=client_cm):
            rows = free_intel.query_urlscan_search("connecteam.com")
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0]["in_family"])
        self.assertFalse(rows[1]["in_family"])

    def test_build_dork_queries_local_and_fofa_b64(self) -> None:
        rows = free_intel.build_dork_queries("Connecteam.COM")
        self.assertGreaterEqual(len(rows), 10)
        engines = {r["engine"] for r in rows}
        self.assertTrue({"Google", "Bing", "GitHub", "URLScan", "crt.sh", "Shodan", "FOFA", "Hunter"}.issubset(engines))
        fofa = next(r for r in rows if r["engine"] == "FOFA")
        expected_b64 = base64.b64encode(fofa["query"].encode("utf-8")).decode("ascii")
        self.assertIn(expected_b64.replace("=", "%3D"), fofa["url"])

    def test_naabu_skips_cdn_and_uses_full_ports(self) -> None:
        captured_cmd: list[str] = []

        def fake_run(cmd: list[str], timeout: int = 180) -> tuple[int, str, str]:
            captured_cmd.extend(cmd)
            return 0, '{"ip":"66.33.60.34","port":443}\n', ""

        with patch.object(cli_scanners, "_find_binary", return_value="/opt/tools/naabu"), \
             patch.object(cli_scanners, "_run_bounded", side_effect=fake_run):
            res = cli_scanners.run_naabu(
                ["104.18.110.38", "76.76.21.164", "66.33.60.34"],
                ports="full",
                extra_cdn_ips={"76.76.21.164"},
            )
        self.assertEqual(res["scanned_ips"], 1)
        self.assertEqual(res["skipped_cdn_ips"], ["104.18.110.38", "76.76.21.164"])
        self.assertIn("-p", captured_cmd)
        self.assertEqual(captured_cmd[captured_cmd.index("-p") + 1], "-")


if __name__ == "__main__":
    unittest.main()
