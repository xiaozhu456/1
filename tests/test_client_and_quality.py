"""Unit tests for client_extractor (APK/ZIP/wxapkg), status_class hygiene, and partial_failed error summaries."""

from __future__ import annotations

import io
import struct
import unittest
import zipfile

from asset_graph.models import BaselineMode, NodeKind, StatusClass
from asset_graph.plugins.client_extractor import extract_client_package
from asset_graph.probe import HttpResponseData, classify_service
from asset_graph.rules import SignatureRuleEngine


def _build_wxapkg(files: dict[str, bytes]) -> bytes:
    """Construct a valid unencrypted WeChat .wxapkg binary container."""
    idx_entries = bytearray()
    body = bytearray()
    names_and_data = list(files.items())
    # Compute index length first: 4-byte file_count + sum(4 + len(name) + 8)
    index_len = 4 + sum(4 + len(k.encode("utf-8")) + 8 for k, _ in names_and_data)
    data_start = 14 + index_len
    idx_entries += struct.pack(">I", len(names_and_data))
    for name, content in names_and_data:
        nb = name.encode("utf-8")
        offset = data_start + len(body)
        idx_entries += struct.pack(">I", len(nb)) + nb + struct.pack(">II", offset, len(content))
        body += content
    header = struct.pack(">BIIIB", 0xBE, 0, len(idx_entries), len(body), 0xED)
    return header + bytes(idx_entries) + bytes(body)


class ClientExtractorAndQualityTests(unittest.TestCase):
    def test_extract_apk_zip_endpoints_and_redact_secrets(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "assets/config.js",
                """
                const api = "https://mobile-api.acme-test.com/v1/login";
                const ws = "wss://rt.acme-test.com/socket";
                const path = "/api/v2/users";
                const oss = "https://acme-static.oss-cn-hangzhou.aliyuncs.com/app.js";
                const key = "sk_live_TESTONLY0123456789ABCDEF";
                const noise = "https://schemas.android.com/apk/res/android";
                """,
            )
            zf.writestr("classes.dex", b"\x00\x01\x00https://hidden-dex.acme-test.com/internal\x00\x00")
            # Traversal entry must never touch disk and still be safely handled in memory
            zf.writestr("../../evil.txt", b"https://traversal.acme-test.com/ping")
        res = extract_client_package("demo.apk", buf.getvalue())
        self.assertEqual(res["package_type"], "apk")
        self.assertIn("mobile-api.acme-test.com", res["domains"])
        self.assertIn("hidden-dex.acme-test.com", res["domains"])
        self.assertNotIn("schemas.android.com", res["domains"])
        self.assertIn("wss://rt.acme-test.com/socket", res["ws_urls"])
        self.assertIn("/api/v2/users", res["api_paths"])
        self.assertTrue(any("oss-cn-hangzhou.aliyuncs.com" in u for u in res["cloud_urls"]))
        # Secrets must be redacted
        self.assertTrue(res["secret_hints"])
        for h in res["secret_hints"]:
            self.assertNotIn("TESTONLY0123456789ABCDEF", h["preview"])
        # Seeds use exact SeedRecord dataclass fields
        self.assertTrue(all(s.kind in (NodeKind.SERVICE, NodeKind.DOMAIN) and s.source == "client_import" for s in res["seeds"]))

    def test_extract_wxapkg_binary(self) -> None:
        raw = _build_wxapkg(
            {
                "/app-service.js": b'wx.request({url:"https://mini.acme-test.com/api/order"}); const p="/api/v1/profile";',
                "/app.json": b'{"entry":"pages/index/index","host":"mp-gw.acme-test.com"}',
            }
        )
        res = extract_client_package("miniapp.wxapkg", raw)
        self.assertEqual(res["package_type"], "wxapkg")
        self.assertEqual(res["scanned_entries"], 2)
        self.assertIn("mini.acme-test.com", res["domains"])
        self.assertIn("mp-gw.acme-test.com", res["domains"])
        self.assertIn("/api/v1/profile", res["api_paths"])

    def test_reject_invalid_and_oversized_packages(self) -> None:
        with self.assertRaises(ValueError):
            extract_client_package("bad.wxapkg", b"NOT_A_WXAPKG")
        with self.assertRaises(ValueError):
            extract_client_package("bad.apk", b"not a zip")
        with self.assertRaises(ValueError):
            extract_client_package("huge.zip", b"x" * 100, max_upload_bytes=10)

    def test_classify_tls_port_plain_http_http4xx_and_tcp_reset(self) -> None:
        rules = SignatureRuleEngine.load_file()

        r400 = HttpResponseData(
            url="http://demo.test:8443/",
            method="GET",
            pinned_ip="93.184.216.34",
            status=400,
            headers={"Content-Type": "text/html"},
            header_order=["Content-Type"],
            body=b"<html><title>400 The plain HTTP request was sent to HTTPS port</title></html>",
            content_type="text/html",
            error_kind="ok",
        )
        c400 = classify_service(r400, BaselineMode.UNKNOWN, [], rules, tcp_open=True, port=8443)
        self.assertEqual(c400["status_class"], StatusClass.NON_HTTP)
        self.assertEqual(c400["http_substate"], "tls_port_plain_http")

        r417 = HttpResponseData(
            url="https://api.demo.test/",
            method="GET",
            pinned_ip="93.184.216.34",
            status=417,
            headers={"Content-Type": "text/plain"},
            header_order=["Content-Type"],
            body=b"Expectation Failed",
            content_type="text/plain",
            error_kind="ok",
        )
        c417 = classify_service(r417, BaselineMode.UNKNOWN, [], rules, tcp_open=True, port=443)
        self.assertEqual(c417["status_class"], StatusClass.HTTP_4XX)
        self.assertEqual(c417["http_substate"], "http_417")

        r_reset = HttpResponseData(
            url="https://dead.demo.test/",
            method="GET",
            pinned_ip="93.184.216.34",
            status=None,
            headers={},
            header_order=[],
            body=b"",
            content_type="",
            error_kind="reset",
        )
        c_reset = classify_service(r_reset, BaselineMode.UNKNOWN, [], rules, tcp_open=True, port=443)
        self.assertEqual(c_reset["status_class"], StatusClass.NON_HTTP)
        self.assertEqual(c_reset["http_substate"], "tcp_open_http_reset")


if __name__ == "__main__":
    unittest.main()
