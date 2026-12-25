"""Phase 3 tests for passive DNS, mapping API adapters, and webhook instant/digest/coalescing."""

from __future__ import annotations

import http.server
import json
import threading
import unittest
from datetime import datetime, timezone
from typing import Any

from asset_graph.plugins.mapping import query_mapping_api
from asset_graph.plugins.notify import in_quiet_hours_utc, send_webhook_digest, send_webhook_instant
from asset_graph.plugins.passive_dns import query_pdns_generic


class _MockApiServer:
    def __init__(self) -> None:
        self.received: list[tuple[str, dict[str, Any]]] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                return

            def _json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/pdns"):
                    self._json(200, {"records": [{"ip": "203.0.113.55", "first_seen": "2024-01-01", "last_seen": "2025-02-01"}]})
                elif self.path.startswith("/fofa"):
                    self._json(200, {"error": False, "results": [["https://fofa-hit.example.com", "203.0.113.10", 443, "https", "FOFA Title"]]})
                elif self.path.startswith("/hunter"):
                    self._json(200, {"data": {"arr": [{"url": "http://hunter-hit.example.com:8080", "ip": "203.0.113.11", "port": 8080, "web_title": "Hunter"}]}})
                elif self.path.startswith("/shodan"):
                    self._json(200, {"matches": [{"ip_str": "203.0.113.12", "port": 8443, "ssl": {}, "http": {"title": "Shodan"}}]})
                else:
                    self._json(404, {})

            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(ln).decode("utf-8")) if ln else {}
                outer.received.append((self.path, body))
                if self.path.startswith("/quake"):
                    self._json(200, {"data": [{"ip": "203.0.113.13", "port": 9000, "service": {"name": "http", "http": {"title": "Quake"}}}]})
                else:
                    self._json(200, {"ok": True})

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self) -> _MockApiServer:
        self.t.start()
        return self

    def __exit__(self, *a: object) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.t.join(timeout=2)


class Phase3PluginTests(unittest.TestCase):
    def test_pdns_and_mapping_adapters(self) -> None:
        with _MockApiServer() as srv:
            pdns = query_pdns_generic(
                "www.example.com",
                config={"base_url": f"{srv.base}/pdns?domain={{domain}}", "bearer": True},
                credentials={"api_key": "k-pdns"},
            )
            self.assertEqual(len(pdns), 1)
            self.assertEqual(pdns[0]["ip"], "203.0.113.55")

            fofa = query_mapping_api("mapping_fofa", 'icon_hash="123"', credentials={"api_key": "k"}, config={"base_url": f"{srv.base}/fofa"})
            self.assertEqual(fofa[0]["url"], "https://fofa-hit.example.com")

            hunter = query_mapping_api("mapping_hunter", 'web.icon=="123"', credentials={"api_key": "k"}, config={"base_url": f"{srv.base}/hunter"})
            self.assertEqual(hunter[0]["url"], "http://hunter-hit.example.com:8080")

            quake = query_mapping_api("mapping_quake", 'favicon:"123"', credentials={"api_key": "k"}, config={"base_url": f"{srv.base}/quake"})
            self.assertEqual(quake[0]["url"], "http://203.0.113.13:9000")

            shodan = query_mapping_api("mapping_shodan", "http.favicon.hash:123", credentials={"api_key": "k"}, config={"base_url": f"{srv.base}/shodan"})
            self.assertEqual(shodan[0]["url"], "https://203.0.113.12:8443")

    def test_webhook_coalescing_and_quiet_hours(self) -> None:
        self.assertTrue(in_quiet_hours_utc("16:00-23:00", datetime(2026, 12, 21, 18, 0, tzinfo=timezone.utc)))
        self.assertFalse(in_quiet_hours_utc("16:00-23:00", datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)))
        self.assertTrue(in_quiet_hours_utc("22:00-06:00", datetime(2026, 12, 21, 2, 0, tzinfo=timezone.utc)))

        with _MockApiServer() as srv:
            wh = f"{srv.base}/webhook"
            r_small = send_webhook_instant(wh, "demo", [{"severity": "high", "change_type": "console_exposed", "summary": "nacos"}])
            self.assertEqual(r_small, {"sent": 1, "coalesced": False, "event_count": 1})

            burst = [{"severity": "high", "change_type": "env_clue_added", "summary": f"e{i}"} for i in range(60)]
            r_burst = send_webhook_instant(wh, "demo", burst)
            self.assertTrue(r_burst["coalesced"])
            self.assertEqual(r_burst["sent"], 1)
            self.assertEqual(srv.received[-1][1]["bucket"], "instant_coalesced")

            # Quiet hours suppresses daily_digest
            r_quiet = send_webhook_digest(wh, "demo", burst[:3], quiet_hours_utc="00:00-23:59")
            self.assertTrue(r_quiet["skipped_quiet"])
            self.assertEqual(r_quiet["sent"], 0)
