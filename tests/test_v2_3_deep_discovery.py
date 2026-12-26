"""Unit tests for asset_graph v2.3 Deep Discovery (M1 meta, M2 origin verifier, M3 pivot, M5 webhook guard)."""

from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from asset_graph.guardrail import AssetScopeGuard
from asset_graph.models import ScopeConfig
from asset_graph.plugins.meta_harvester import (
    _parse_crossdomain_xml,
    _parse_manifest_json,
    _parse_openid_config,
    _parse_robots_txt,
    _parse_security_txt,
    _parse_sitemap_xml,
    extract_header_clues,
)
from asset_graph.plugins.notify import _check_webhook_url_safe
from asset_graph.plugins.origin_verifier import _is_forbidden_origin_ip, verify_origin_candidate


class _OriginHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        if host == "real.example.com":
            body = b"<html><head><title>Acme Corp Internal Portal</title></head><body><div id='app'>Welcome Acme</div></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif host == "blocked.example.com":
            body = b"<html><title>Attention Required! | Cloudflare</title></html>"
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"<html><head><title>Welcome to nginx!</title></head><body>default</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)


class TestV23DeepDiscovery(unittest.TestCase):
    def test_m1_extract_header_clues_filters_public_cdn(self) -> None:
        headers = {
            "Content-Security-Policy": "default-src 'self' *.trellix.com https://api.acme-corp.internal https://fonts.googleapis.com https://cdn.jsdelivr.net",
            "Access-Control-Allow-Origin": "https://portal.acme-corp.com",
            "Link": '<https://docs.acme-corp.com/openapi.json>; rel="describedby"',
            "X-SourceMap": "/static/app.js.map",
        }
        res = extract_header_clues(headers, "https://app.acme-corp.com")
        self.assertIn("trellix.com", res["domains"])
        self.assertIn("api.acme-corp.internal", res["domains"])
        self.assertIn("portal.acme-corp.com", res["domains"])
        self.assertIn("docs.acme-corp.com", res["domains"])
        self.assertNotIn("fonts.googleapis.com", res["domains"])
        self.assertNotIn("cdn.jsdelivr.net", res["domains"])
        self.assertIn("/static/app.js.map", res["paths"])

    def test_m1_meta_parsers(self) -> None:
        doms: set[str] = set()
        paths: list[str] = []
        seen_p: set[str] = set()
        emails: set[str] = set()
        clues: list[dict[str, str]] = []

        _parse_robots_txt("Disallow: /admin/console\nSitemap: https://hidden.acme.com/sitemap.xml\n", "www.acme.com", doms, paths, seen_p, clues)
        _parse_sitemap_xml("<urlset><url><loc>https://beta.acme.com/api/v2</loc></url></urlset>", "www.acme.com", doms, paths, seen_p, clues)
        issuer = _parse_openid_config('{"issuer":"https://sso.acme.com","authorization_endpoint":"https://sso.acme.com/oauth2/auth"}', "www.acme.com", doms, paths, seen_p, clues)
        _parse_security_txt("Contact: mailto:sec@acme.com\nContact: mailto:noreply@acme.com\n", "www.acme.com", doms, emails, clues)
        _parse_manifest_json('{"start_url":"/dashboard","scope":"https://m.acme.com/app"}', "www.acme.com", doms, paths, seen_p)
        _parse_crossdomain_xml('<cross-domain-policy><allow-access-from domain="*.partner.acme.com"/></cross-domain-policy>', "www.acme.com", doms, clues)

        self.assertIn("hidden.acme.com", doms)
        self.assertIn("beta.acme.com", doms)
        self.assertIn("sso.acme.com", doms)
        self.assertIn("partner.acme.com", doms)
        self.assertEqual(issuer, "https://sso.acme.com")
        self.assertIn("/admin/console", paths)
        self.assertIn("sec@acme.com", emails)
        self.assertNotIn("noreply@acme.com", emails)

    def test_m2_origin_verifier_blocks_cdn_meta_fake_ip(self) -> None:
        self.assertTrue(_is_forbidden_origin_ip("169.254.169.254"))
        self.assertTrue(_is_forbidden_origin_ip("198.18.0.5"))
        self.assertTrue(_is_forbidden_origin_ip("104.18.111.38"))  # Cloudflare
        self.assertTrue(_is_forbidden_origin_ip("127.0.0.1", allow_private_ips=False))
        self.assertFalse(_is_forbidden_origin_ip("127.0.0.1", allow_private_ips=True))

    def test_m2_origin_verifier_verified_vs_rejected_live_mock(self) -> None:
        srv = HTTPServer(("127.0.0.1", 0), _OriginHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ok = verify_origin_candidate(
                "real.example.com", "127.0.0.1", port, scheme="http",
                baseline={"http_status": 200, "title": "Acme Corp Internal Portal", "body_len": 108},
                allow_private_ips=True,
            )
            self.assertIn(ok["verdict"], ("verified_origin", "probable_origin"))
            self.assertGreaterEqual(ok["confidence"], 30)

            nx = verify_origin_candidate(
                "real.example.com", "127.0.0.1", port, scheme="http",
                baseline=None, allow_private_ips=True,
            )
            self.assertEqual(nx["verdict"], "probable_origin")

            blk = verify_origin_candidate(
                "blocked.example.com", "127.0.0.1", port, scheme="http",
                baseline={"http_status": 200, "title": "Acme"}, allow_private_ips=True,
            )
            self.assertEqual(blk["verdict"], "rejected")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_m5_webhook_ssrf_guard(self) -> None:
        for bad in ("http://169.254.169.254/latest", "http://127.0.0.1:8080/hook", "ftp://example.com/a"):
            with self.assertRaises(ValueError):
                _check_webhook_url_safe(bad)
        _check_webhook_url_safe("https://open.feishu.cn/open-apis/bot/v2/hook/test")


if __name__ == "__main__":
    unittest.main()
