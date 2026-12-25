"""Regression tests for asset_graph v2.1 P0-1..P0-6, P1-1 (deep SourceMap), and P1-3 (console harvester)."""

from __future__ import annotations

import ast
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.dedupe import compute_header_signature
from asset_graph.extract import parse_sourcemap_intel
from asset_graph.guardrail import AssetScopeGuard
from asset_graph.models import (
    AssetCategory,
    BaselineMode,
    ClueType,
    EdgeRel,
    HttpResponseData,
    LivenessTier,
    NodeKind,
    ScopeConfig,
    ScopeStatus,
    StatusClass,
    infer_env_tag,
    normalize_endpoint_key,
)
from asset_graph.plugins.console_harvester import harvest_console_inventory
from asset_graph.probe import classify_service
from asset_graph.rules import SignatureRuleEngine
from asset_graph.runner import AssetGraphRunner


class _MockConsoleHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        routes: dict[str, tuple[int, dict[str, str], str]] = {
            "/nacos/v1/ns/service/list?pageNo=1&pageSize=100": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"count": 2, "doms": ["order-service", "user-service"]}),
            ),
            "/eureka/apps": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "applications": {
                        "application": [
                            {
                                "name": "PAY-SVC",
                                "instance": [{"ipAddr": "127.0.0.1", "homePageUrl": "http://127.0.0.1:18088/"}],
                            }
                        ]
                    }
                }),
            ),
            "/api/v1/targets": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "data": {
                        "activeTargets": [
                            {
                                "labels": {"job": "billing-api", "instance": "127.0.0.1:9100"},
                                "discoveredLabels": {"__address__": "127.0.0.1:9100"},
                                "scrapeUrl": "http://127.0.0.1:9100/metrics",
                            }
                        ]
                    }
                }),
            ),
            "/actuator/mappings": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "contexts": {
                        "app": {
                            "mappings": {
                                "dispatcherServlets": {
                                    "dispatcherServlet": [
                                        {"predicate": "{POST [/internal/admin/export]}"}
                                    ]
                                }
                            }
                        }
                    }
                }),
            ),
            "/actuator/env": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "propertySources": [
                        {
                            "name": "env",
                            "properties": {
                                "spring.datasource.url": {"value": "jdbc:mysql://secret-user:SUPERSECRET123@db.internal/prod"},
                                "app.db.password": {"value": "SUPERSECRET123"},
                            },
                        }
                    ]
                }),
            ),
            "/apisix/admin/routes": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "list": [
                        {
                            "value": {
                                "hosts": ["gw-backend.example.internal"],
                                "uris": ["/api/v2/orders/*"],
                                "upstream": {"nodes": {"127.0.0.1:19001": 1}},
                            }
                        }
                    ]
                }),
            ),
            "/api/json?tree=jobs[name,url]": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"jobs": [{"name": "core-payment-prod", "url": "http://127.0.0.1/job/core-payment-prod/"}]}),
            ),
            "/druid/datasource.json": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"Content": [{"URL": "jdbc:mysql://db.internal:3306/erp?user=root&password=SUPERSECRET123"}]}),
            ),
            "/druid/weburi.json": (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"Content": [{"URI": "/admin/report/export"}]}),
            ),
        }
        status, hdrs, body = routes.get(self.path, (404, {"Content-Type": "text/plain"}, "not found"))
        raw = body.encode("utf-8")
        self.send_response(status)
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class V21FixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = SignatureRuleEngine.load_file(
            Path(__file__).resolve().parent.parent / "asset_graph" / "rules" / "signatures.yaml",
            run_tests=False,
        )

    def test_p0_1_worker_katana_endpoint_arg_order(self) -> None:
        worker_src = (Path(__file__).resolve().parent.parent / "asset_graph" / "worker.py").read_text(encoding="utf-8")
        tree = ast.parse(worker_src)
        calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "normalize_endpoint_key"
        ]
        self.assertTrue(calls, "expected normalize_endpoint_key call in worker.py")
        for c in calls:
            src_seg = ast.unparse(c)
            self.assertNotIn('h["method"], h["path"]', src_seg)
        # Direct behavioral sanity check
        ekey, ptmpl, params = normalize_endpoint_key("https://example.com", "https://example.com/api/v2/items/42?page=1&sort=asc", "GET")
        self.assertEqual(ptmpl, "/api/v2/items/{id}")
        self.assertEqual(params, ["page", "sort"])
        self.assertIn(" GET /api/v2/items/{id}?page&sort", ekey)

    def test_p0_2_generic_404_split_and_default_template(self) -> None:
        resp = HttpResponseData(
            url="https://app.example.com/",
            method="GET",
            pinned_ip="1.2.3.4",
            status=404,
            headers={"Content-Type": "text/html", "Server": "custom-app"},
            body=b"<html><title>Custom Missing</title><p>Sorry page missing here</p></html>",
            content_type="text/html",
        )
        cls = classify_service(resp, BaselineMode.CLEAN_404, [], self.rules, tcp_open=True, port=443)
        self.assertEqual(cls["status_class"], StatusClass.GENERIC_404)
        self.assertEqual(cls["rule_id"], "fallback_generic_404")

        pg_src = (Path(__file__).resolve().parent.parent / "asset_graph" / "db" / "pg_store.py").read_text(encoding="utf-8")
        self.assertNotIn('("默认隐藏-裸中间件 404"', pg_src)

    def test_p0_3_saas_headers_and_server_banners_not_custom(self) -> None:
        hdrs = {
            "Server": "HubSpot",
            "X-Hs-Cache-Config": "EdgeCache",
            "X-Hs-Cfworker-Meta": "ok",
            "X-Hs-Portal-Id": "12345",
            "X-Akamai-Transformed": "9",
            "X-Datadog-Trace-Id": "999",
            "X-Gateway-Version": "gw-2.1",
            "X-MyCorp-Build": "abc",
        }
        _sig, custom = compute_header_signature(hdrs)
        self.assertEqual(custom, ["x-gateway-version", "x-mycorp-build"])

        resp = HttpResponseData(
            url="https://www.example.com/",
            method="GET",
            pinned_ip="1.2.3.4",
            status=200,
            headers={"Server": "HubSpot", "Content-Type": "text/html", "X-Hs-Portal-Id": "123"},
            body=b"<html><title>Home</title></html>",
            content_type="text/html",
        )
        cls = classify_service(resp, BaselineMode.CLEAN_404, [], self.rules, tcp_open=True, port=443)
        self.assertEqual(cls["customization_evidence"], [])

        # Weak unknown header only should give +5 custom_header_hint, not +20
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "s.db")
            try:
                nid, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://a.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "a.example.com", "port": 443, "customization_evidence": ["non_standard_x_header: x-foo"]},
                )
                build_correlations_and_scores(st, "p", seed_keys={"https://a.example.com"})
                node = st.get_node(nid)
                self.assertIn("custom_header_hint", node["priority_reasons"])
                self.assertNotIn("custom_behavior_hint", node["priority_reasons"])
            finally:
                st.close()

    def test_p0_4_demo_env_jquery_and_shadow_tightening(self) -> None:
        self.assertEqual(infer_env_tag("book-a-demo.connecteam.com"), "demo")
        self.assertEqual(infer_env_tag("old-portal.connecteam.com"), "legacy")

        resp = HttpResponseData(
            url="https://book-a-demo.example.com/",
            method="GET",
            pinned_ip="1.2.3.4",
            status=200,
            headers={"Server": "HubSpot", "Content-Type": "text/html"},
            body=b"<html><script src='/jquery-1.7.1.min.js'></script><title>Demo</title></html>",
            content_type="text/html",
        )
        cls = classify_service(resp, BaselineMode.CLEAN_404, [], self.rules, tcp_open=True, port=443)
        self.assertEqual(cls["legacy_score"], 5)
        self.assertIn("old_frontend_lib(jquery-1.7)", cls["legacy_hints"])

        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "shadow.db")
            try:
                src_id, _ = st.upsert_node("p", NodeKind.SERVICE, "https://www.example.com", scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"host": "www.example.com", "port": 443})
                nav_id, _ = st.upsert_node("p", NodeKind.SERVICE, "https://book-a-demo.example.com", scope_status=ScopeStatus.IN_SCOPE, source="extract_js", liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"host": "book-a-demo.example.com", "port": 443, "env_tag": "demo"})
                st.upsert_edge("p", src_id, nav_id, EdgeRel.REFERENCES, "extract_js", "obs:1")
                passive_id, _ = st.upsert_node("p", NodeKind.SERVICE, "https://hidden.example.com", scope_status=ScopeStatus.IN_SCOPE, source="probe_tls", liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"host": "hidden.example.com", "port": 443})
                build_correlations_and_scores(st, "p", seed_keys={"https://www.example.com"})
                self.assertFalse(st.get_node(nav_id)["is_shadow_candidate"])
                self.assertTrue(st.get_node(passive_id)["is_shadow_candidate"])
            finally:
                st.close()

    def test_p0_5_third_party_urls_not_inserted_as_service(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = ScopeConfig(project="oos", allowed_hosts=("*.example.com",), allow_private_ips=True)
            runner = AssetGraphRunner(cfg, td, resolver=lambda _h: ["127.0.0.1"])
            try:
                src_id, _ = runner.store.upsert_node("oos", NodeKind.SERVICE, "https://www.example.com", scope_status=ScopeStatus.IN_SCOPE)
                runner._enqueue_clue_service(
                    "r1", src_id, "https://www.facebook.com/connecteam",
                    "references", "extract_js", "obs:1", 0,  # type: ignore[arg-type]
                )
                svcs = [n["canonical_key"] for n in runner.store.list_nodes("oos", NodeKind.SERVICE)]
                clues = [n["canonical_key"] for n in runner.store.list_nodes("oos", NodeKind.CLUE)]
                self.assertNotIn("https://www.facebook.com", svcs)
                self.assertIn("third_party_sdk:www.facebook.com", clues)
            finally:
                runner.close()

    def test_p0_6_port_443_tls_error_not_labeled_non_http(self) -> None:
        resp = HttpResponseData(url="https://x.example.com/", method="GET", pinned_ip="1.2.3.4", status=None, error_kind="tls_error")
        cls = classify_service(resp, BaselineMode.UNKNOWN, [], self.rules, tcp_open=True, tcp_banner_info={"open": True, "proto": "non_http", "banner": ""}, port=443)
        self.assertEqual(cls["liveness_tier"], LivenessTier.HTTP_ERR_OR_BLANK)
        self.assertEqual(cls["http_substate"], "tls_handshake_failed")
        self.assertEqual(cls["status_class"], StatusClass.UNKNOWN)
        self.assertEqual(cls["asset_category"], AssetCategory.UNKNOWN)

    def test_p1_1_parse_sourcemap_intel_filters_vendor_and_scans_first_party(self) -> None:
        sm = json.dumps({
            "version": 3,
            "sources": [
                "node_modules/.pnpm/lodash/index.js",
                "bpm:///HubspotToolsMenu@1.640/js/index.js",
                "webpack://webpack/bootstrap",
                "src/api/admin.ts",
            ],
            "sourcesContent": [
                "// TODO vendor noise should be ignored",
                "// TODO hubspot noise",
                "// webpack runtime",
                (
                    "// TODO 上线前删除 内部接口别外暴露\n"
                    "const whiteList = ['/api/open/ping'];\n"
                    "const dev = 'https://dev-admin.example.com/admin/users';\n"
                    "axios.post('/admin/system/export', { token: 'sk_live_abcdefgh1234567890' });\n"
                ),
            ],
            "mappings": "AAAA",
        })
        intel = parse_sourcemap_intel(sm, "https://app.example.com")
        self.assertTrue(intel["is_sourcemap"])
        self.assertEqual(intel["first_party_sources"], ["src/api/admin.ts"])
        self.assertEqual(intel["vendor_count"], 3)
        self.assertEqual(len(intel["comment_hints"]), 1)
        self.assertIn("上线前删除", intel["comment_hints"][0]["snippet"])
        ep_paths = [p for _m, p, _ps in intel["endpoints"]]
        self.assertIn("/admin/system/export", ep_paths)
        self.assertIn("dev-admin.example.com", intel["env_hosts"])
        self.assertIn("/api/open/ping", intel["frontend_intel"]["auth_profile"]["whitelist_paths"])

        # Non-sourcemap soft-404 rejected
        self.assertFalse(parse_sourcemap_intel('{"ok": true, "sources": []}')["is_sourcemap"])

    def test_p1_3_console_harvester_extracts_without_leaking_secrets(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockConsoleHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cfg = ScopeConfig(
                project="harv",
                allowed_hosts=("127.0.0.1",),
                allowed_ports=(port, 18088, 9100),
                allow_private_ips=True,
                max_qps=50,
                global_max_qps=100,
                per_host_max_qps=50,
                max_requests_per_service=40,
            )
            guard = AssetScopeGuard(cfg)
            res = harvest_console_inventory(
                f"http://127.0.0.1:{port}",
                ["nacos", "eureka", "prometheus", "spring-boot", "apisix", "jenkins", "druid"],
                guard=guard,
                resolver=lambda _h: ["127.0.0.1"],
            )
            self.assertIn("nacos_services", res["harvested_sources"])
            self.assertIn("eureka_apps", res["harvested_sources"])
            self.assertIn("prometheus_targets", res["harvested_sources"])
            self.assertIn("actuator_mappings", res["harvested_sources"])
            self.assertIn("actuator_env_keys", res["harvested_sources"])
            self.assertIn("apisix_routes", res["harvested_sources"])
            self.assertIn("jenkins_jobs", res["harvested_sources"])
            self.assertIn("druid_weburi", res["harvested_sources"])
            self.assertIn("druid_datasource", res["harvested_sources"])

            ep_paths = {e["path"] for e in res["endpoints"]}
            self.assertIn("/internal/admin/export", ep_paths)
            self.assertIn("/api/v2/orders/", ep_paths)
            self.assertIn("/admin/report/export", ep_paths)

            clue_vals = {c["value"] for c in res["clues"]}
            self.assertIn("nacos:order-service", clue_vals)
            self.assertIn("prom_job:billing-api", clue_vals)
            self.assertIn("jenkins:core-payment-prod", clue_vals)
            self.assertIn("env_key:spring.datasource.url", clue_vals)

            # Ensure secret values are NEVER persisted anywhere in output
            dump = json.dumps(res, ensure_ascii=False)
            self.assertNotIn("SUPERSECRET123", dump)
            self.assertNotIn("password=", dump)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p1_2_large_js_window_whitelist_and_error_noise_filter(self) -> None:
        from asset_graph.extract import extract_js_clues

        padding = "const x = 1;\n" * 50000  # ~650 KB (>512KB old truncation limit)
        tail = (
            "const skipAuth = ['/api/public/health'];\n"
            "if (cfg.url.startsWith('/api/captcha/')) return cfg;\n"
            "const routes = [{ path: '/public-report', meta: { requiresAuth: false } }];\n"
            "const years = { 2024: '2024', 2025: '#ffffff', 40012: '管理员专属功能未授权' };\n"
        )
        clues = extract_js_clues("https://app.example.com", padding + tail)
        wl = set(clues.frontend_intel["auth_profile"]["whitelist_paths"])
        self.assertIn("/api/public/health", wl)
        self.assertIn("/api/captcha/", wl)
        self.assertIn("/public-report", wl)
        codes = {e["code"] for e in clues.frontend_intel["error_code_dict"]}
        self.assertIn("40012", codes)
        self.assertNotIn("2024", codes)
        self.assertNotIn("2025", codes)

    def test_p1_4_infer_sibling_endpoints_and_version_auth_gap(self) -> None:
        from asset_graph.extract import infer_sibling_endpoints

        inferred = infer_sibling_endpoints([("GET", "/api/v2/orders/list", [])])
        paths = {p for _m, p, _ps in inferred}
        self.assertIn("/api/v2/orders/export", paths)
        self.assertIn("/api/v2/orders/delete", paths)
        self.assertIn("/admin/orders/manage", paths)
        self.assertNotIn("/api/v2/orders/list", paths)

        class _VerHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/v1/users/profile":
                    body = b'{"user":"old-unauth"}'
                    self.send_response(200)
                elif self.path == "/v3/users/profile":
                    body = b'{"error":"unauthorized"}'
                    self.send_response(401)
                else:
                    body = b"not found"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _VerHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = ScopeConfig(
                    project="vergap",
                    allowed_hosts=("127.0.0.1",),
                    allowed_ports=(port,),
                    allow_private_ips=True,
                    max_qps=50,
                    global_max_qps=100,
                    per_host_max_qps=50,
                )
                runner = AssetGraphRunner(cfg, td, resolver=lambda _h: ["127.0.0.1"])
                try:
                    svc_key = f"http://127.0.0.1:{port}"
                    svc_id, _ = runner.store.upsert_node("vergap", NodeKind.SERVICE, svc_key, scope_status=ScopeStatus.IN_SCOPE)
                    svc_node = runner.store.get_node(svc_id)
                    runner._check_version_coexistence("r1", svc_id, svc_key, svc_node, [("GET", "/v3/users/profile", [])])
                    updated = runner.store.get_node(svc_id)
                    self.assertEqual(updated["props"]["version_coexistence"], ["v1", "v3"])
                    self.assertEqual(updated["props"]["version_status_map"], {"v1": 200, "v3": 401})
                    self.assertTrue(updated["props"]["version_auth_gap"])
                    changes = runner.store.list_changes("vergap")
                    self.assertTrue(any(c["change_type"] == "version_coexistence_found" and c["severity"] == "critical_signal" for c in changes))
                finally:
                    runner.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p1_5_active_tcp_banner_and_udp_discovery(self) -> None:
        import socket
        from asset_graph.plugins.cli_scanners import probe_udp_port, run_udp_discovery
        from asset_graph.probe import read_tcp_banner

        # Active TCP probe mock: waits for Redis PING before replying +PONG
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)
        tcp_port = lsock.getsockname()[1]

        def _tcp_srv() -> None:
            try:
                conn, _ = lsock.accept()
                with conn:
                    conn.settimeout(2.0)
                    data = conn.recv(128)
                    if b"PING" in data:
                        conn.sendall(b"+PONG\r\n")
            except OSError:
                pass
            finally:
                lsock.close()

        t_tcp = threading.Thread(target=_tcp_srv, daemon=True)
        t_tcp.start()
        from unittest.mock import patch
        with patch.dict("asset_graph.probe._ACTIVE_TCP_PROBES", {tcp_port: b"*1\r\n$4\r\nPING\r\n"}):
            binfo = read_tcp_banner("127.0.0.1", tcp_port, timeout=1.5)
        self.assertTrue(binfo["open"])
        self.assertEqual(binfo["proto"], "redis")
        self.assertIn("+PONG", binfo["banner"])

        # UDP mock: replies to SNMP-style request and verifies forbidden IP is rejected
        self.assertIsNone(probe_udp_port("169.254.169.254", 161, timeout=0.3))
        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        usock.bind(("127.0.0.1", 0))
        uport = usock.getsockname()[1]

        def _udp_srv() -> None:
            try:
                usock.settimeout(2.0)
                _data, addr = usock.recvfrom(1024)
                usock.sendto(b"\x30\x20\x04\x06public\x04\x12Linux router-01 6.1", addr)
            except OSError:
                pass
            finally:
                usock.close()

        t_udp = threading.Thread(target=_udp_srv, daemon=True)
        t_udp.start()
        with patch.dict("asset_graph.plugins.cli_scanners._UDP_PROBES", {uport: ("snmp", b"\x30\x05probe")}):
            res = run_udp_discovery(["127.0.0.1"], ports=(uport,), timeout=1.0, allow_private_ips=True, skip_cdn_ips=False)
        self.assertEqual(len(res["hits"]), 1)
        self.assertEqual(res["hits"][0]["proto"], "snmp")
        self.assertIn("Linux router-01", res["hits"][0]["banner"])


if __name__ == "__main__":
    unittest.main()
