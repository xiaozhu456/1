"""Regression tests for P0-1 (fetch_http_pinned extra_headers / CORS probe) and P0-2 (incremental backoff & private-IP anti-bloat)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.guardrail import AssetScopeGuard
from asset_graph.models import EdgeRel, LivenessTier, NodeKind, NodeLifecycle, ScopeConfig, ScopeStatus, SeedRecord
from asset_graph.probe import fetch_http_pinned
from asset_graph.runner import AssetGraphRunner, is_node_due_for_probe, select_rescan_frontier_nodes


class TestP0CorsAndBackoff(unittest.TestCase):
    def test_fetch_http_pinned_extra_headers_and_protection(self) -> None:
        received: dict[str, str] = {}

        class _EchoHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                nonlocal received
                received = {k.lower(): v for k, v in self.headers.items()}
                body = json.dumps(received).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cfg = ScopeConfig(
                project="hdr",
                allowed_hosts=("127.0.0.1",),
                allowed_ports=(port,),
                allow_private_ips=True,
                max_qps=50,
                global_max_qps=100,
                per_host_max_qps=50,
            )
            guard = AssetScopeGuard(cfg)
            resp = fetch_http_pinned(
                f"http://127.0.0.1:{port}/",
                guard=guard,
                extra_headers={
                    "Origin": "https://ag-cors-probe.invalid",
                    "X-Test-Probe": "ok",
                    "Host": "evil.attacker.invalid",
                    "Connection": "keep-alive",
                    "Bad\r\nHeader": "ignored",
                    "X-Inject": "val\r\nEvil: 1",
                },
                resolver=lambda _h: ["127.0.0.1"],
            )
            self.assertEqual(resp.error_kind, "ok")
            self.assertEqual(resp.status, 200)
            self.assertEqual(received.get("origin"), "https://ag-cors-probe.invalid")
            self.assertEqual(received.get("x-test-probe"), "ok")
            self.assertEqual(received.get("host"), f"127.0.0.1:{port}")
            self.assertEqual(received.get("connection"), "close")
            self.assertNotIn("x-inject", received)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_runner_cors_arbitrary_origin_reflection_completes_cleanly(self) -> None:
        class _CorsReflectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/":
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"not found")
                    return
                origin = self.headers.get("Origin")
                body = b"<html><title>CORS Portal</title><body>hello world</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self) -> None:  # noqa: N802
                # Intentionally omit ACAO on OPTIONS so runner exercises the GET extra_headers CORS probe.
                self.send_response(204)
                self.send_header("Allow", "GET, OPTIONS")
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _CorsReflectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = ScopeConfig(
                    project="cors_p0",
                    allowed_hosts=("127.0.0.1",),
                    allowed_ports=(port,),
                    allow_private_ips=True,
                    max_qps=50,
                    global_max_qps=100,
                    per_host_max_qps=50,
                )
                runner = AssetGraphRunner(
                    cfg,
                    td,
                    resolver=lambda _h: ["127.0.0.1"],
                    check_openapi=False,
                    check_favicon=False,
                    write_exports=False,
                )
                try:
                    svc_url = f"http://127.0.0.1:{port}"
                    res = runner.run_seed_records(
                        [SeedRecord(raw=svc_url, kind=NodeKind.SERVICE, value=svc_url, source="manual_seed", evidence_ref="test")]
                    )
                    self.assertEqual(res["status"], "completed")
                    node = runner.store.get_node_by_key("cors_p0", NodeKind.SERVICE, svc_url)
                    self.assertIsNotNone(node)
                    self.assertEqual(node["props"]["cors_risk_hint"], "arbitrary_origin_reflected_with_credentials")
                finally:
                    runner.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_process_domain_skips_private_ip_services_and_sets_domain_backoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = ScopeConfig(
                project="priv_dom",
                allowed_hosts=("*.example.com",),
                allow_private_ips=False,
                max_qps=50,
                global_max_qps=100,
                per_host_max_qps=50,
            )
            runner = AssetGraphRunner(
                cfg,
                td,
                resolver=lambda h: ["10.32.0.110"] if h == "internal.example.com" else [],
                check_openapi=False,
                check_favicon=False,
                write_exports=False,
            )
            try:
                res = runner.run_seed_records(
                    [SeedRecord(raw="internal.example.com", kind=NodeKind.DOMAIN, value="internal.example.com", source="manual_seed", evidence_ref="test")]
                )
                self.assertEqual(res["status"], "completed")
                # Must NOT spawn phantom http/https SERVICE nodes for RFC1918 IP
                svcs = runner.store.list_nodes("priv_dom", NodeKind.SERVICE)
                self.assertEqual(svcs, [])
                # Must still preserve the IP node and RESOLVES_TO topology edge
                ip_node = runner.store.get_node_by_key("priv_dom", NodeKind.IP, "10.32.0.110")
                dom_node = runner.store.get_node_by_key("priv_dom", NodeKind.DOMAIN, "internal.example.com")
                self.assertIsNotNone(ip_node)
                self.assertIsNotNone(dom_node)
                edges = runner.store.list_edges("priv_dom")
                self.assertTrue(
                    any(e["rel"] == EdgeRel.RESOLVES_TO.value and e["src_id"] == dom_node["id"] and e["dst_id"] == ip_node["id"] for e in edges)
                )
                # Domain should be backed off (~7 days) and flagged private_ip_only
                self.assertTrue((dom_node.get("props") or {}).get("private_ip_only"))
                self.assertEqual(dom_node.get("liveness_tier"), LivenessTier.UNREACHABLE.value)
                self.assertEqual(int(dom_node.get("consecutive_failures") or 0), 1)
                self.assertFalse(is_node_due_for_probe(dom_node))
            finally:
                runner.close()

    def test_select_rescan_frontier_nodes_respects_backoff_and_blocked_scope(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        iso = lambda dt: dt.isoformat().replace("+00:00", "Z")
        nodes = [
            # Due (past)
            {"kind": "service", "canonical_key": "https://due.example.com", "in_scope": True, "lifecycle": "active", "next_probe_at": iso(now - timedelta(hours=1)), "props": {}},
            # Due within 30m grace window
            {"kind": "service", "canonical_key": "https://grace.example.com", "in_scope": True, "lifecycle": "active", "next_probe_at": iso(now + timedelta(minutes=15)), "props": {}},
            # Backed off (future)
            {"kind": "service", "canonical_key": "https://backoff.example.com", "in_scope": True, "lifecycle": "stale", "next_probe_at": iso(now + timedelta(days=6)), "props": {}},
            # Legacy blocked_scope private-IP phantom service (even if next_probe_at is missing)
            {"kind": "service", "canonical_key": "http://internal.example.com", "in_scope": True, "lifecycle": "new", "next_probe_at": None, "props": {"error_reason": "blocked_scope"}},
            # Suppressed
            {"kind": "service", "canonical_key": "https://sup.example.com", "in_scope": True, "lifecycle": "suppressed", "next_probe_at": None, "props": {}},
            # Domain due (never probed)
            {"kind": "domain", "canonical_key": "new.example.com", "in_scope": True, "lifecycle": "new", "next_probe_at": None, "props": {}},
            # Domain backed off
            {"kind": "domain", "canonical_key": "dead.example.com", "in_scope": True, "lifecycle": "stale", "next_probe_at": iso(now + timedelta(days=5)), "props": {}},
        ]

        svcs_inc, doms_inc, skip_inc = select_rescan_frontier_nodes(nodes, mode="incremental", allow_private_ips=False, now=now)
        self.assertEqual([n["canonical_key"] for n in svcs_inc], ["https://due.example.com", "https://grace.example.com"])
        self.assertEqual([n["canonical_key"] for n in doms_inc], ["new.example.com"])
        self.assertEqual(skip_inc["backoff"], 2)
        self.assertEqual(skip_inc["blocked_scope"], 1)
        self.assertEqual(skip_inc["suppressed_or_oob"], 1)

        # Full mode ignores backoff & blocked_scope, still respects suppressed
        svcs_full, doms_full, skip_full = select_rescan_frontier_nodes(nodes, mode="full", allow_private_ips=False, now=now)
        self.assertEqual(len(svcs_full), 4)
        self.assertEqual(len(doms_full), 2)
        self.assertEqual(skip_full["suppressed_or_oob"], 1)

    def test_incremental_process_domain_skips_backed_off_existing_service(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "inc.db")
            try:
                cfg = ScopeConfig(
                    project="inc_dom",
                    allowed_hosts=("app.example.com",),
                    allow_private_ips=True,
                    max_qps=50,
                    global_max_qps=100,
                    per_host_max_qps=50,
                )
                runner = AssetGraphRunner(
                    cfg,
                    td,
                    store=st,
                    resolver=lambda _h: ["127.0.0.1"],
                    check_openapi=False,
                    check_favicon=False,
                    write_exports=False,
                    incremental_mode=True,
                )
                # Pre-create https (backed off +7d) and http (due -1h)
                s_https, _ = st.upsert_node(
                    "inc_dom", NodeKind.SERVICE, "https://app.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.UNREACHABLE,
                )
                s_http, _ = st.upsert_node(
                    "inc_dom", NodeKind.SERVICE, "http://app.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE,
                )
                future_iso = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat().replace("+00:00", "Z")
                past_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
                st._conn.execute("UPDATE nodes SET next_probe_at=? WHERE id=?", (future_iso, s_https))
                st._conn.execute("UPDATE nodes SET next_probe_at=? WHERE id=?", (past_iso, s_http))
                st._conn.commit()

                run_id = st.create_scan_run("inc_dom", "incremental")
                runner._process_domain(run_id, "app.example.com", 0)
                frontier = st.list_frontier(run_id)
                keys = [f["target_key"] for f in frontier]
                self.assertIn("http://app.example.com", keys)
                self.assertNotIn("https://app.example.com", keys)
            finally:
                st.close()


if __name__ == "__main__":
    unittest.main()
