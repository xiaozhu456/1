"""Regression tests for v2.2 open-source tool adapters, OWNER_MATCH, OPTIONS probe, loop_samples v2, and AI triage."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.export import export_loop_samples
from asset_graph.extract import extract_html_clues, extract_js_clues
from asset_graph.models import (
    ClueType,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScopeConfig,
    ScopeStatus,
)
from asset_graph.plugins.ai_triage import (
    analyze_node_with_llm,
    build_heuristic_brief,
    build_triage_prompt,
)
from asset_graph.plugins.cli_scanners import (
    detect_cli_tools,
    parse_fingerprintx_jsonl,
    parse_gau_output,
    parse_httpx_jsonl,
    parse_jsluice_jsonl,
)
from asset_graph.runner import AssetGraphRunner


class V22ToolsAndAiTests(unittest.TestCase):
    def test_detect_cli_tools_includes_new_binaries(self) -> None:
        tools = detect_cli_tools(tool_dir="/nonexistent-tool-dir-check")
        for name in ("subfinder", "naabu", "katana", "fingerprintx", "gau", "jsluice", "httpx"):
            self.assertIn(name, tools)

    def test_fingerprintx_parser_and_forbidden_ip_filter(self) -> None:
        raw = "\n".join([
            json.dumps({"ip": "203.0.113.10", "host": "db.example.com", "port": 6379, "transport": "tcp", "protocol": "redis", "metadata": {"version": "7.2"}}),
            json.dumps({"ip": "203.0.113.10", "port": 161, "transport": "udp", "protocol": "snmp"}),
            json.dumps({"ip": "169.254.169.254", "port": 80, "transport": "tcp", "protocol": "http"}),
            json.dumps({"ip": "198.18.0.5", "port": 443, "transport": "tcp", "protocol": "https"}),
        ])
        hits = parse_fingerprintx_jsonl(raw)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0]["service_url"], "tcp://203.0.113.10:6379")
        self.assertEqual(hits[0]["proto"], "redis")
        self.assertEqual(hits[1]["service_url"], "udp://203.0.113.10:161")

    def test_gau_parser_scopes_and_tags_js_and_legacy(self) -> None:
        raw = "\n".join([
            "https://app.example.com/static/main.js?v=1",
            "https://old.example.com/erp/login.do",
            "https://app.example.com/static/main.js.map",
            "https://www.facebook.com/evil.js",
        ])
        hits = parse_gau_output(raw, "example.com")
        self.assertEqual(len(hits), 3)
        by_path = {h["path"]: h for h in hits}
        self.assertTrue(by_path["/static/main.js"]["is_js"])
        self.assertTrue(by_path["/erp/login.do"]["is_legacy"])
        self.assertTrue(by_path["/static/main.js.map"]["is_map"])

    def test_jsluice_parser_urls_and_redacted_secrets(self) -> None:
        urls_raw = json.dumps({"url": "https://api.example.com/v2/export", "method": "POST", "queryParams": ["id", "fmt"], "type": "fetch"})
        uhits = parse_jsluice_jsonl(urls_raw, mode="urls")
        self.assertEqual(uhits[0]["method"], "POST")
        self.assertEqual(uhits[0]["query_params"], ["fmt", "id"])

        sec_raw = json.dumps({"kind": "apiKey", "severity": "high", "data": {"token": "sk_live_ABCDEF1234567890XYZ"}})
        shits = parse_jsluice_jsonl(sec_raw, mode="secrets")
        self.assertEqual(len(shits), 1)
        self.assertNotIn("ABCDEF1234567890XYZ", shits[0]["snippet"])

    def test_httpx_parser_extracts_tech_favicon_and_allow_methods(self) -> None:
        raw = json.dumps({
            "url": "https://admin.example.com:8443",
            "status_code": 200,
            "title": "Admin Console",
            "tech": ["Nginx", "Vue.js"],
            "cdn": False,
            "favicon": "123456789",
            "header": {"allow": "GET, POST, OPTIONS"},
        })
        hits = parse_httpx_jsonl(raw)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["tech"], ["Nginx", "Vue.js"])
        self.assertEqual(hits[0]["allow_methods"], ["GET", "OPTIONS", "POST"])
        self.assertEqual(hits[0]["favicon_mmh3"], "123456789")

    def test_owner_match_extraction_and_correlation(self) -> None:
        html = '<meta name="author" content="Platform-Team"><p>ops@acme-corp.internal</p><p>noreply@github.com</p>'
        hc = extract_html_clues("https://a.acme-corp.internal", html)
        self.assertIn("ops@acme-corp.internal", hc.owner_emails)
        self.assertNotIn("noreply@github.com", hc.owner_emails)
        self.assertIn("Platform-Team", hc.owner_hints)

        jc = extract_js_clues("https://b.acme-corp.internal", "// @author Platform-Team\n// contact: dev@example.com")
        self.assertIn("Platform-Team", jc.owner_hints)
        self.assertEqual(jc.owner_emails, [])

        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "owner.db")
            try:
                s1, _ = st.upsert_node("p", NodeKind.SERVICE, "https://a.acme.internal", scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"host": "a.acme.internal", "port": 443})
                s2, _ = st.upsert_node("p", NodeKind.SERVICE, "https://b.acme.internal", scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"host": "b.acme.internal", "port": 443})
                c1, _ = st.upsert_node("p", NodeKind.CLUE, "owner_email:ops@acme.internal", scope_status=ScopeStatus.IN_SCOPE, props_patch={"clue_type": ClueType.OWNER_EMAIL.value, "value": "ops@acme.internal"})
                st.upsert_edge("p", s1, c1, EdgeRel.DISCOVERED_BY_CLUE, "extract_html", "obs:1")
                st.upsert_edge("p", s2, c1, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", "obs:2")
                res = build_correlations_and_scores(st, "p")
                self.assertEqual(res["owner_matches"], 1)
                self.assertTrue(any(e["rel"] == EdgeRel.OWNER_MATCH.value for e in st.list_edges("p")))
            finally:
                st.close()

    def test_options_probe_populates_allow_methods_and_cors_hint(self) -> None:
        class _OptHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                body = b"<html><title>API Root</title></html>" if self.path == "/" else b"not found"
                self.send_response(200 if self.path == "/" else 404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self) -> None:  # noqa: N802
                self.send_response(204)
                self.send_header("Allow", "GET, POST, PUT, OPTIONS")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _OptHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = ScopeConfig(
                    project="opt",
                    allowed_hosts=("127.0.0.1",),
                    allowed_ports=(port,),
                    allow_private_ips=True,
                    max_qps=50,
                    global_max_qps=100,
                    per_host_max_qps=50,
                )
                runner = AssetGraphRunner(cfg, td, resolver=lambda _h: ["127.0.0.1"], check_openapi=False, check_favicon=False)
                try:
                    svc_url = f"http://127.0.0.1:{port}"
                    runner._process_service("r1", svc_url, 0)
                    node = runner.store.get_node_by_key("opt", NodeKind.SERVICE, svc_url)
                    self.assertEqual(node["props"]["allow_methods"], ["GET", "OPTIONS", "POST", "PUT"])
                    self.assertEqual(node["props"]["cors_risk_hint"], "wildcard_origin_with_credentials")
                finally:
                    runner.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_loop_samples_v2_and_ai_triage_offline_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "ai.db")
            try:
                s1, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://admin.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "admin.example.com",
                        "port": 443,
                        "http_status": 200,
                        "b_side_feature_tags": ["batch_op", "sql_query"],
                        "version_auth_gap": True,
                        "version_status_map": {"v1": 200, "v3": 401},
                        "frontend_intel": {"auth_profile": {"whitelist_paths": ["/api/open/ping"]}},
                        "sourcemap_first_party_sources": ["src/api/admin.ts"],
                        "sourcemap_comment_hints": [{"source": "src/api/admin.ts", "tag": "todo_debug", "snippet": "// TODO remove"}],
                        "console_harvest_sources": ["actuator_mappings"],
                    },
                )
                st.update_node_cluster(s1, "c1", True)
                st.update_node_priority(s1, 95, ["b_side_high_value_features"])
                out_path = Path(td) / "loop_samples.json"
                samples = export_loop_samples(st, "p", out_path)
                self.assertEqual(len(samples), 1)
                ctx = samples[0]["context_pack"]
                self.assertIn(ctx["schema_version"], ("2.0", "3.0"))
                self.assertTrue(ctx["version_auth_gap"])
                self.assertIn("batch_op", ctx["b_side_feature_tags"])

                brief = analyze_node_with_llm("https://admin.example.com", ctx, api_key="")
                self.assertEqual(brief["mode"], "heuristic")
                self.assertTrue(brief["next_checks"])
                self.assertIn("白名单", brief["auth_assessment"])
                self.assertIn("鉴权落差", brief["auth_assessment"])

                prompt = build_triage_prompt("https://admin.example.com", {**ctx, "note": "token=sk_live_SECRETTOKEN999999"})
                self.assertNotIn("SECRETTOKEN999999", prompt)
            finally:
                st.close()


if __name__ == "__main__":
    unittest.main()
