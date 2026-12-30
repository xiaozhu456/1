"""Regression tests for 2026-12-30 combat audit fixes (REAL-01..REAL-08)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.extract import extract_html_clues, extract_js_clues
from asset_graph.guardrail import AssetScopeGuard, is_permanent_blocked_ip, redact_secrets, unwrap_ip
from asset_graph.models import (
    BaselineMode,
    ClueType,
    HttpResponseData,
    LivenessTier,
    NodeKind,
    ScopeConfig,
    ScopeStatus,
    StatusClass,
)
from asset_graph.plugins.cli_scanners import _is_forbidden_ip
from asset_graph.plugins.mapping import _request_with_backoff
from asset_graph.plugins.notify import _is_forbidden_ip_obj
from asset_graph.probe import classify_service, parse_http_banner
from asset_graph.rules import DEFAULT_RULES_PATH, SignatureRuleEngine


class TestCombatFixes(unittest.TestCase):
    def _default_rules(self) -> SignatureRuleEngine:
        return SignatureRuleEngine.load_file(DEFAULT_RULES_PATH)

    def test_redact_secrets_url_query_params(self) -> None:
        msg = (
            "Client error '429 Too Many Requests' for url "
            "'https://fofa.info/api/v1/search/all?key=0123456789abcdef0123456789abcdef&qbase64=abc&apikey=xyz987&sig=deadbeef&token=tok_12345'"
        )
        red = redact_secrets(msg)
        self.assertNotIn("0123456789abcdef0123456789abcdef", red)
        self.assertNotIn("xyz987", red)
        self.assertNotIn("deadbeef", red)
        self.assertNotIn("tok_12345", red)
        self.assertIn("key=[REDACTED]", red)
        self.assertIn("apikey=[REDACTED]", red)
        self.assertIn("sig=[REDACTED]", red)
        self.assertIn("token=[REDACTED]", red)
        self.assertIn("qbase64=abc", red)

    def test_ipv4_mapped_ipv6_and_metadata_ssrf_blocked(self) -> None:
        import ipaddress

        cfg = ScopeConfig(project="t", allowed_hosts=("*",), allow_private_ips=False)
        guard = AssetScopeGuard(cfg)
        for bad_ip in (
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "100.100.100.200",
            "169.254.170.2",
            "fd00:ec2::254",
        ):
            self.assertFalse(guard.is_ip_connect_allowed(bad_ip), bad_ip)
            self.assertEqual(guard.classify_ip(bad_ip), ScopeStatus.DENIED, bad_ip)

        for meta_or_loop in (
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "100.100.100.200",
            "169.254.170.2",
            "fd00:ec2::254",
        ):
            self.assertTrue(_is_forbidden_ip_obj(ipaddress.ip_address(meta_or_loop)), meta_or_loop)

        for meta_ip in ("::ffff:169.254.169.254", "100.100.100.200", "169.254.170.2", "fd00:ec2::254"):
            self.assertTrue(is_permanent_blocked_ip(meta_ip), meta_ip)
            self.assertTrue(_is_forbidden_ip(meta_ip), meta_ip)

        self.assertTrue(_is_forbidden_ip("::ffff:127.0.0.1"))
        self.assertEqual(str(unwrap_ip("::ffff:8.8.8.8")), "8.8.8.8")
        # Even with allow_private_ips=True, metadata endpoints remain permanently blocked
        priv_guard = AssetScopeGuard(ScopeConfig(project="t", allowed_hosts=("*",), allow_private_ips=True))
        self.assertFalse(priv_guard.is_ip_connect_allowed("::ffff:169.254.169.254"))
        self.assertFalse(priv_guard.is_ip_connect_allowed("100.100.100.200"))

    def test_http_banner_reclassification_and_tls_upgrade(self) -> None:
        rules = self._default_rules()
        reset_resp = HttpResponseData(
            url="http://shmcafee.ucloud.cn:8081/",
            method="GET",
            pinned_ip="1.2.3.4",
            status=None,
            error_kind="reset",
        )
        cls_200 = classify_service(
            reset_resp,
            BaselineMode.UNKNOWN,
            [],
            rules,
            tcp_open=True,
            tcp_banner_info={"open": True, "proto": "http", "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\n", "http_substate": "http_nonstd"},
            port=8081,
        )
        self.assertEqual(cls_200["liveness_tier"], LivenessTier.BIZ_ALIVE)
        self.assertEqual(cls_200["status_class"], StatusClass.OK_BIZ)
        self.assertEqual(cls_200["http_status"], 200)
        self.assertIn("nginx/1.24", cls_200["tech"])

        cls_417 = classify_service(
            reset_resp,
            BaselineMode.UNKNOWN,
            [],
            rules,
            tcp_open=True,
            tcp_banner_info={"open": True, "proto": "http", "banner": "HTTP/1.1 417 Expectation Failed\r\nServer: uewaf/4.0.6\r\n", "http_substate": "http_nonstd"},
            port=80,
        )
        self.assertEqual(cls_417["liveness_tier"], LivenessTier.HTTP_ERR_OR_BLANK)
        self.assertEqual(cls_417["status_class"], StatusClass.HTTP_4XX)
        self.assertEqual(cls_417["http_status"], 417)
        self.assertIn("uewaf/4.0.6", cls_417["tech"])

        cls_tls = classify_service(
            reset_resp,
            BaselineMode.UNKNOWN,
            [],
            rules,
            tcp_open=True,
            tcp_banner_info={
                "open": True,
                "proto": "http",
                "banner": "HTTP/1.1 400 Bad Request\r\nThis combination of host and port requires TLS.",
                "http_substate": "http_nonstd",
            },
            port=8443,
        )
        self.assertEqual(cls_tls["http_substate"], "tls_port_plain_http")
        self.assertEqual(cls_tls["liveness_tier"], LivenessTier.HTTP_ERR_OR_BLANK)
        self.assertIsNotNone(parse_http_banner("HTTP/1.1 200 OK"))

    def test_malformed_ipv6_url_in_js_and_html_extract(self) -> None:
        bad_js = 'import("http://[invalid-ipv6/chunk.js"); const p = "./[bad.js"; axios.get("/api/v1/users");'
        clues = extract_js_clues("https://example.com", bad_js, js_url="https://example.com/assets/vendor.js")
        self.assertTrue(any("/api/v1/users" in str(ep) for ep in clues.endpoints))
        bad_html = '<script src="http://[broken.js"></script><a href="http://[bad">x</a>'
        hclues = extract_html_clues("https://example.com/", bad_html)
        self.assertIsInstance(hclues.script_urls, list)

    def test_correlate_tarpit_detection_and_dns_leak_clues(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "ag.db"
            store = SQLiteAssetStore(db_path)
            try:
                # 25 no-banner tcp_only ports on same host -> tarpit_suspected=True
                for port in range(10000, 10025):
                    store.upsert_node(
                        "p1",
                        NodeKind.SERVICE,
                        f"http://tarpit.example.com:{port}",
                        scope_status=ScopeStatus.IN_SCOPE,
                        liveness_tier=LivenessTier.TCP_ONLY,
                        props_patch={"host": "tarpit.example.com", "ip": "1.2.3.4", "port": port, "tcp_proto": "non_http"},
                    )
                # Real ssh banner should NOT be marked tarpit
                store.upsert_node(
                    "p1",
                    NodeKind.SERVICE,
                    "http://tarpit.example.com:22",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.TCP_ONLY,
                    props_patch={"host": "tarpit.example.com", "ip": "1.2.3.4", "port": 22, "tcp_proto": "ssh", "tcp_banner": "SSH-2.0-OpenSSH"},
                )
                # blocked_scope internal DNS leak
                store.upsert_node(
                    "p1",
                    NodeKind.SERVICE,
                    "https://litellm.internal.prod.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.UNREACHABLE,
                    props_patch={"host": "litellm.internal.prod.example.com", "ip": "10.0.1.5", "error_reason": "blocked_scope"},
                )
                summary = build_correlations_and_scores(store, "p1")
                self.assertEqual(summary["tarpit_hosts"], 1)
                self.assertEqual(summary["dns_leak_clues"], 1)

                fake_node = store.get_node_by_key("p1", NodeKind.SERVICE, "http://tarpit.example.com:10005")
                self.assertTrue(fake_node["props"].get("tarpit_suspected"))
                self.assertLess(fake_node["priority_score"], 0)

                ssh_node = store.get_node_by_key("p1", NodeKind.SERVICE, "http://tarpit.example.com:22")
                self.assertFalse(ssh_node["props"].get("tarpit_suspected"))

                clues = store.list_nodes("p1", NodeKind.CLUE)
                self.assertTrue(
                    any(
                        c["props"].get("clue_type") == ClueType.INTERNAL_TOPOLOGY.value
                        and "litellm.internal.prod.example.com" in str(c["props"].get("value") or "")
                        for c in clues
                    )
                )
            finally:
                store.close()

    def test_mapping_backoff_retries_connect_error_and_429(self) -> None:
        client = MagicMock()
        req = httpx.Request("GET", "https://fofa.info/api/v1/search/all?key=secret_abc123")
        ok_resp = httpx.Response(200, json={"results": []}, request=req)
        r429 = httpx.Response(429, headers={"Retry-After": "1"}, request=req)
        client.get.side_effect = [
            httpx.ConnectError("Temporary failure in name resolution", request=req),
            r429,
            ok_resp,
        ]
        with patch("asset_graph.plugins.mapping.time.sleep") as mock_sleep:
            resp = _request_with_backoff(client, "GET", "https://fofa.info/api/v1/search/all", params={"key": "secret_abc123"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(client.get.call_count, 3)
        self.assertEqual(mock_sleep.call_count, 2)

        # Permanent connect error must redact URL query key
        client2 = MagicMock()
        client2.get.side_effect = httpx.ConnectError(f"failed for {req.url}", request=req)
        with patch("asset_graph.plugins.mapping.time.sleep"):
            with self.assertRaises(RuntimeError) as ctx:
                _request_with_backoff(client2, "GET", str(req.url))
        self.assertNotIn("secret_abc123", str(ctx.exception))
        self.assertIn("key=[REDACTED]", str(ctx.exception))

    def test_sqlite_update_scan_run_redacts_error_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                rid = store.create_scan_run("p1")
                store.update_scan_run(rid, error_summary="GET https://fofa.info/api?key=SUPERSECRETKEY12345&q=1 failed")
                row = store.get_latest_run("p1")
                self.assertNotIn("SUPERSECRETKEY12345", row["error_summary"])
                self.assertIn("key=[REDACTED]", row["error_summary"])
            finally:
                store.close()

    def test_fake_ip_detects_poisoned_and_reserved_and_js_clues_routes_field(self) -> None:
        from asset_graph.extract import JsClues
        from asset_graph.probe import is_fake_ip, make_dns_resolver

        self.assertTrue(is_fake_ip("198.18.0.1"))
        self.assertTrue(is_fake_ip("249.129.46.48"))
        self.assertTrue(is_fake_ip("2001::1"))
        self.assertFalse(is_fake_ip("172.66.132.11"))
        self.assertFalse(is_fake_ip("104.21.61.30"))
        self.assertIn("routes", JsClues.__dataclass_fields__)
        self.assertNotIn("route_paths", JsClues.__dataclass_fields__)

        with patch("asset_graph.probe.resolve_host_ips_doh", return_value=["172.66.132.11"]) as mock_doh:
            r = make_dns_resolver(proxy_url="http://192.168.8.1:7897")
            self.assertEqual(r("www.cyberghostvpn.com"), ["172.66.132.11"])
            mock_doh.assert_called_once()
            self.assertEqual(mock_doh.call_args.kwargs["doh_url"], "https://1.1.1.1/dns-query")
            self.assertEqual(mock_doh.call_args.kwargs["proxy_url"], "http://192.168.8.1:7897")


if __name__ == "__main__":
    unittest.main()
