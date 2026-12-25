"""M1 regression matrix: asserts all 14 article capabilities produce concrete non-zero signals."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from asset_graph.correlate import build_correlations_and_scores
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.dedupe import compute_skeleton_and_title
from asset_graph.models import (
    AssetCategory,
    ClueType,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScopeConfig,
    ScopeStatus,
    SeedRecord,
    SideTag,
    StatusClass,
)
from asset_graph.runner import AssetGraphRunner
from benchmarks.mock_surface_lab import MockSurfaceLab


class FourteenCapabilitiesMatrixTests(unittest.TestCase):
    def test_lab_and_correlation_cover_all_14_capabilities(self) -> None:
        nginx_skel, _ = compute_skeleton_and_title(
            "<html><head><title>404 Not Found</title></head>"
            "<body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>",
            "text/html",
        )
        with MockSurfaceLab() as lab, tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "matrix"
            cfg = ScopeConfig(
                project="matrix14",
                allowed_hosts=("127.0.0.1", "*.example.internal"),
                allowed_ports=tuple(sorted(set(lab.ports.values()))),
                allow_private_ips=True,
                verify_tls=False,
                max_qps=80,
                global_max_qps=160,
                per_host_max_qps=80,
                max_requests_per_service=50,
                max_total_requests=2000,
                max_depth=2,
                parse_sourcemap_meta=True,
                enable_inferred_hints=True,
                check_version_coexistence=True,
            )
            seeds = [
                SeedRecord(raw=u, kind=NodeKind.SERVICE, value=u, source="lab", evidence_ref=f"lab:{name}")
                for name, u in lab.urls.items()
                if name != "wildcard_router"
            ]
            runner = AssetGraphRunner(
                cfg,
                out_dir,
                resolver=lambda _h: ["127.0.0.1"],
                blacklist_entries=[("skeleton_hash", nginx_skel, "nginx-default-404")],
            )
            try:
                summary = runner.run_seed_records(seeds)
                self.assertEqual(summary["status"], "completed")
                st = runner.store
                services = {n["canonical_key"]: n for n in st.list_nodes("matrix14", NodeKind.SERVICE)}
                clusters = st.list_clusters("matrix14")
                edges = st.list_edges("matrix14")
                changes = st.list_changes("matrix14")
                status_classes = {s["status_class"] for s in services.values()}
                liveness_tiers = {s["liveness_tier"] for s in services.values()}

                # #1 seed -> graph
                self.assertGreater(len(edges), 20)
                # #2 403/404 attribution (3x 403 + 3x 404)
                for sc in ("hard_block_403", "proxy_rule_403", "app_auth_403", "bare_server_404", "framework_404", "gateway_404"):
                    self.assertIn(sc, status_classes, f"missing status_class {sc}")
                # #3 non-boolean liveness
                for lt in ("biz_alive", "auth_gated"):
                    self.assertIn(lt, liveness_tiers, f"missing liveness_tier {lt}")
                # #4 generic default cluster isolation
                self.assertTrue(any(c["is_generic_default"] for c in clusters))
                # #5 JS/OpenAPI/SourceMap endpoints
                self.assertGreater(len(st.list_nodes("matrix14", NodeKind.ENDPOINT, include_inferred=False)), 5)
                # #6 frontend intel
                spa_props = services[lab.urls["spa_app"]]["props"]
                self.assertTrue(spa_props["frontend_intel"]["error_code_dict"])
                # #7 shadow SAN
                self.assertTrue(any(e["rel"] == EdgeRel.CERT_OWNER_MATCH.value for e in edges))
                # #8 ops console
                self.assertEqual(services[lab.urls["console_nacos"]]["asset_category"], AssetCategory.REGISTRY_CONFIG.value)
                # #9 legacy + version coexistence
                self.assertGreaterEqual(services[lab.urls["legacy_erp"]]["legacy_score"], 40)
                self.assertIn("version_coexistence_found", {c["change_type"] for c in changes})
                # #10 proxy_profile
                self.assertEqual(services[lab.urls["apisix_404"]]["props"]["proxy_profile"]["proxy_type"], "apisix")
                # #11 custom_sig_group + pivot_queries
                self.assertTrue(any(e["rel"] == "custom_sig_group" for e in edges))
                self.assertTrue(spa_props["pivot_queries"]["fofa"])
                # #12 service_boundary + microapp
                self.assertTrue(any(e["rel"] == EdgeRel.SERVICE_BOUNDARY.value for e in edges))
                self.assertTrue(spa_props.get("is_microapp_entry"))
                # #13 b-side high value tags
                self.assertTrue(spa_props.get("b_side_feature_tags"))
                # #14 instant + daily_digest buckets
                buckets = {c["digest_bucket"] for c in changes}
                self.assertEqual(buckets, {"instant", "daily_digest"})
            finally:
                runner.close()

    def test_correlate_wildcard_propagation_env_sso_cb_shared_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "corr.db")
            try:
                # Wildcard clue should propagate to child 404 service
                st.upsert_node(
                    "p", NodeKind.CLUE, "wildcard_dns:app-us-east.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"clue_type": ClueType.WILDCARD_DNS.value, "value": "app-us-east.example.com"},
                )
                wc_svc_id, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://nc.app-us-east.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK,
                    status_class=StatusClass.UNKNOWN,
                    props_patch={"host": "nc.app-us-east.example.com", "http_status": 404},
                )
                # Shared cert + JWT issuer + neutral host B-side + shared API prefix + env pair + origin candidate
                cert_id, _ = st.upsert_node(
                    "p", NodeKind.CERT, "cert-sha-1",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"subject_o": "Acme Corp"},
                )
                dom_id, _ = st.upsert_node(
                    "p", NodeKind.DOMAIN, "www.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    props_patch={"cdn_waf_vendor": "cloudflare"},
                )
                hip_id, _ = st.upsert_node("p", NodeKind.IP, "198.51.100.7", scope_status=ScopeStatus.IN_SCOPE)
                st.upsert_edge("p", dom_id, hip_id, EdgeRel.RESOLVES_TO_HIST, "pdns_generic", "pdns:1")

                c_id, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://www.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    asset_category=AssetCategory.BUSINESS_WEB,
                    props_patch={
                        "host": "www.example.com",
                        "jwt_issuers": ["https://sso.example.com"],
                        "proxy_profile": {"route_prefixes": ["/billing/api"], "is_behind_cdn_waf": True},
                    },
                )
                # Neutral hostname B-side inferred via strong title + 2 b_side_feature_tags
                b_id, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://sys.other-tenant.example.net",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.AUTH_GATED,
                    asset_category=AssetCategory.UNKNOWN,
                    props_patch={
                        "host": "sys.other-tenant.example.net",
                        "title": "内部运营管理后台",
                        "b_side_feature_tags": ["batch_op", "system_config"],
                        "jwt_issuers": ["https://sso.example.com"],
                        "proxy_profile": {"route_prefixes": ["/billing/api"]},
                    },
                )
                dev_id, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://dev.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "dev.example.com", "env_tag": "dev"},
                )
                st.upsert_edge("p", c_id, cert_id, EdgeRel.PRESENTS_CERT, "probe_tls", "tls:1")
                st.upsert_edge("p", b_id, cert_id, EdgeRel.PRESENTS_CERT, "probe_tls", "tls:2")
                st.upsert_edge("p", dev_id, cert_id, EdgeRel.PRESENTS_CERT, "probe_tls", "tls:3")

                res = build_correlations_and_scores(st, "p", run_id="r-m1", seed_keys={"https://www.example.com"})
                self.assertTrue(st.get_node(wc_svc_id)["props"].get("wildcard_dns"))
                self.assertEqual(st.get_node(b_id)["side_tag"], SideTag.B_SIDE.value)
                self.assertGreaterEqual(res["origin_candidates"], 1)
                self.assertGreaterEqual(res["sso_linked"], 1)
                self.assertGreaterEqual(res["c_b_hints"], 1)
                self.assertTrue(
                    any(e["rel"] == EdgeRel.C_B_HINT.value and e["evidence_ref"] == "shared_api_prefix" for e in st.list_edges("p"))
                )
                self.assertGreaterEqual(res["env_pairs"], 1)
                self.assertEqual(st.get_node(wc_svc_id)["side_tag"], SideTag.UNKNOWN.value)
            finally:
                st.close()

    def test_offline_importers_masscan_and_wayback_unwrap(self) -> None:
        from asset_graph.ingest import load_seeds_from_text

        ms = load_seeds_from_text(
            '{"ip": "203.0.113.55", "ports": [{"port": 8081, "proto": "tcp", "service": {"name": "http"}}, {"port": 161, "proto": "udp"}]}',
            fmt="auto",
        )
        vals = {s.value for s in ms}
        self.assertIn("http://203.0.113.55:8081", vals)
        self.assertIn("udp://203.0.113.55:161", vals)
        self.assertTrue(all(s.source == "portscan_import" for s in ms))

        wb = load_seeds_from_text(
            '{"url": "https://web.archive.org/web/20220102030405id_/https://legacy.example.com/admin/v1/export"}',
            fmt="wayback_jsonl",
        )
        self.assertEqual(len(wb), 1)
        self.assertEqual(wb[0].value, "https://legacy.example.com")
        self.assertEqual(wb[0].extra_props["wayback_timestamp"], "20220102030405")
        self.assertEqual(wb[0].source, "wayback_import")

    def test_dns_resolver_fake_ip_default_doh_fallback(self) -> None:
        from unittest.mock import patch
        from asset_graph.probe import DEFAULT_DOH_URL, make_dns_resolver

        calls: list[tuple[str, str]] = []

        def fake_doh(host: str, doh_url: str = DEFAULT_DOH_URL, timeout: float = 4.0) -> list[str]:
            calls.append((host, doh_url))
            return ["104.18.110.38"]

        with patch("asset_graph.probe.resolve_host_ips", return_value=["198.18.1.122"]), patch(
            "asset_graph.probe.resolve_host_ips_doh", side_effect=fake_doh
        ):
            self.assertEqual(make_dns_resolver(None)("dev.connecteam.com"), ["104.18.110.38"])
            self.assertEqual(calls[-1], ("dev.connecteam.com", DEFAULT_DOH_URL))
            self.assertEqual(make_dns_resolver("off")("dev.connecteam.com"), [])

    def test_cloud_headers_excluded_and_sentry_dsn_rejected(self) -> None:
        from asset_graph.dedupe import compute_header_signature
        from asset_graph.extract import extract_js_clues

        _, custom_h = compute_header_signature({
            "Server": "CloudFront",
            "X-Amz-Cf-Id": "abc",
            "X-Amz-Cf-Pop": "NRT57",
            "X-Amz-Server-Side-Encryption": "AES256",
            "X-Ct-Sections-Field-Cache": "HIT",
        })
        self.assertEqual(custom_h, ["x-ct-sections-field-cache"])

        js = 'const dsn = "https://35169a24f80b5bcb9693566a003bd3db@o4511106003238912.ingest.de.sentry.io/451"; const u = "https://api.example.com/v1";'
        clues = extract_js_clues("https://app.example.com", js)
        self.assertFalse(any("35169a24" in r for r in clues.referenced_urls))
        self.assertIn("https://api.example.com", clues.referenced_urls)

    def test_combo_imports_chunks_export_and_transport_error_scoring(self) -> None:
        from asset_graph.export import export_targets_txt
        from asset_graph.extract import extract_js_clues
        from asset_graph.ingest import load_seeds_from_text

        js = 'const a = () => import("./assets/AdminPanel-Ab12.js"); const b = "_next/static/chunks/billing-99.js";'
        jc = extract_js_clues("https://app.example.com", js, js_url="https://app.example.com/static/main.js")
        self.assertIn("https://app.example.com/static/assets/AdminPanel-Ab12.js", jc.chunk_urls)
        self.assertTrue(any("_next/static/chunks/billing-99.js" in u for u in jc.chunk_urls))

        og = load_seeds_from_text("Host: 203.0.113.7 ()\tPorts: 80/open/tcp//http///, 8080/open/tcp//http-proxy///, 161/open/udp//snmp///", fmt="auto")
        og_vals = {s.value for s in og}
        self.assertIn("http://203.0.113.7", og_vals)
        self.assertIn("http://203.0.113.7:8080", og_vals)
        self.assertIn("udp://203.0.113.7:161", og_vals)
        nb = load_seeds_from_text("api.example.com:8443\n203.0.113.8:9000", fmt="auto")
        self.assertEqual({s.value for s in nb}, {"https://api.example.com:8443", "http://203.0.113.8:9000"})

        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "t.db")
            try:
                st.upsert_node("p", NodeKind.DOMAIN, "app.example.com", scope_status=ScopeStatus.IN_SCOPE)
                st.upsert_node("p", NodeKind.SERVICE, "https://app.example.com", scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE, asset_category=AssetCategory.BUSINESS_WEB, props_patch={"host": "app.example.com"})
                s_err, _ = st.upsert_node("p", NodeKind.SERVICE, "http://timeout.example.com", scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.TCP_ONLY, asset_category=AssetCategory.UNKNOWN_EDGE, props_patch={"host": "timeout.example.com", "error_reason": "request_timeout", "tcp_proto": "non_http"})
                build_correlations_and_scores(st, "p")
                self.assertEqual(st.get_node(s_err)["priority_score"], 0)
                self.assertIn("transport_error(request_timeout)", st.get_node(s_err)["priority_reasons"])
                urls_txt = export_targets_txt(st, "p", Path(td) / "u.txt", mode="urls")
                doms_txt = export_targets_txt(st, "p", Path(td) / "d.txt", mode="domains")
                self.assertEqual(urls_txt.strip(), "https://app.example.com")
                self.assertEqual(doms_txt.strip(), "app.example.com")
            finally:
                st.close()
