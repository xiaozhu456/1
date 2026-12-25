"""L3 end-to-end tests running asset_graph v2.0-lean against the expanded MockSurfaceLab."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from asset_graph.dedupe import compute_skeleton_and_title
from asset_graph.export import diff_stores
from asset_graph.models import (
    AssetCategory,
    AuthScheme,
    BaselineMode,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScanDecision,
    ScopeConfig,
    ScopeStatus,
    SeedRecord,
    StatusClass,
)
from asset_graph.runner import AssetGraphRunner
from benchmarks.mock_surface_lab import MockSurfaceLab


def _load_loop_samples(path: Path) -> list[dict[str, object]]:
    """Use loop_pentest.cli.load_samples when present, else validate loose JSON contract directly."""
    try:
        from loop_pentest.cli import load_samples  # type: ignore[import-not-found]
        return load_samples([], str(path))
    except ImportError:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, list)
        for item in data:
            assert {"sample_id", "method", "url", "role"}.issubset(item.keys())
        return data


class AssetGraphE2ETests(unittest.TestCase):
    def test_full_mock_surface_lab_pipeline_v2_lean(self) -> None:
        nginx_skel, _ = compute_skeleton_and_title(
            "<html><head><title>404 Not Found</title></head>"
            "<body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>",
            "text/html",
        )
        with MockSurfaceLab() as lab, tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "run1"
            allowed_ports = tuple(sorted(set(lab.ports.values())))
            cfg = ScopeConfig(
                project="lab-e2e",
                allowed_hosts=("127.0.0.1", "*.example.internal"),
                allowed_ports=allowed_ports,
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
            # Add a simulated client_import shadow seed to verify shadow detection
            runner = AssetGraphRunner(
                cfg,
                out_dir,
                resolver=lambda _h: ["127.0.0.1"],
                blacklist_entries=[("skeleton_hash", nginx_skel, "nginx-default-404")],
            )
            try:
                summary = runner.run_seed_records(seeds)
                self.assertEqual(summary["status"], "completed")
                self.assertIn("seed_fanout", summary)

                services = {n["canonical_key"]: n for n in runner.store.list_nodes("lab-e2e", NodeKind.SERVICE)}
                nodes = runner.store.list_nodes("lab-e2e", include_inferred=True)
                obs_endpoints = runner.store.list_nodes("lab-e2e", NodeKind.ENDPOINT, include_inferred=False)
                inf_endpoints = [n for n in runner.store.list_nodes("lab-e2e", NodeKind.ENDPOINT, include_inferred=True) if n["is_inferred"]]
                edges = runner.store.list_edges("lab-e2e")
                clusters = runner.store.list_clusters("lab-e2e")
                changes = runner.store.list_changes("lab-e2e")
                change_types = {c["change_type"] for c in changes}

                # 1. (3.2) 403/404 attribution, 3+1 random Host baseline & Allow echo
                self.assertEqual(services[lab.urls["nginx_1"]]["status_class"], StatusClass.BARE_SERVER_404.value)
                self.assertEqual(services[lab.urls["spring_404"]]["status_class"], StatusClass.FRAMEWORK_404.value)
                self.assertIn("GET", services[lab.urls["spring_404"]]["props"]["allow_methods"])
                self.assertEqual(services[lab.urls["apisix_404"]]["status_class"], StatusClass.GATEWAY_404.value)
                self.assertEqual(services[lab.urls["apisix_404"]]["props"]["block_layer"], "reverse_proxy")
                self.assertEqual(services[lab.urls["waf_403"]]["baseline_mode"], BaselineMode.HARD_LOCK_ALL.value)
                self.assertEqual(services[lab.urls["waf_403"]]["props"]["block_layer"], "waf_cdn")
                self.assertEqual(services[lab.urls["waf_403"]]["scan_decision"], ScanDecision.SKIP_PATH_ENUM.value)
                self.assertEqual(services[lab.urls["proxy_403"]]["status_class"], StatusClass.PROXY_RULE_403.value)
                self.assertEqual(services[lab.urls["proxy_403"]]["props"]["block_layer"], "reverse_proxy")
                self.assertEqual(services[lab.urls["app_403"]]["status_class"], StatusClass.APP_AUTH_403.value)
                self.assertEqual(services[lab.urls["app_403"]]["props"]["block_layer"], "app_auth")
                self.assertEqual(services[lab.urls["spa_app"]]["baseline_mode"], BaselineMode.SOFT_404.value)

                # 2. (3.3) Liveness substates & TCP banner grabbing
                self.assertEqual(services[lab.urls["tcp_only"]]["liveness_tier"], LivenessTier.TCP_ONLY.value)
                self.assertIn("SSH-2.0", services[lab.urls["tcp_only"]]["props"]["tcp_banner"])
                self.assertEqual(services[lab.urls["upstream_502"]]["props"]["http_substate"], "upstream_down_502_504")
                self.assertEqual(services[lab.urls["sso_login"]]["liveness_tier"], LivenessTier.AUTH_GATED.value)
                self.assertEqual(services[lab.urls["sso_login"]]["props"]["http_substate"], "login_redirect")
                self.assertEqual(services[lab.urls["sso_login"]]["auth_scheme"], AuthScheme.SSO_REDIRECT.value)

                # 3. (3.4) 5D fingerprint clustering + match_reasons + nginx anti-false-merge
                spa_cid = services[lab.urls["spa_app"]]["cluster_id"]
                self.assertEqual(spa_cid, services[lab.urls["dup_biz_1"]]["cluster_id"])
                self.assertEqual(spa_cid, services[lab.urls["dup_biz_2"]]["cluster_id"])
                spa_cluster = next(c for c in clusters if c["id"] == spa_cid)
                self.assertTrue(len(spa_cluster["match_reasons"]) >= 1)
                self.assertNotEqual(
                    services[lab.urls["nginx_1"]]["cluster_id"],
                    services[lab.urls["nginx_2"]]["cluster_id"],
                )
                self.assertTrue(any(c["is_generic_default"] for c in clusters))

                # 4. (3.5 & 3.6) Real HTTP Method, Router table, SourceMap sources[], frontend_intel, inferred hints
                self.assertTrue(any(ep["props"]["method"] == "POST" and ep["props"]["path_template"] == "/api/v1/orders/create" for ep in obs_endpoints))
                self.assertTrue(any(ep["props"].get("auth_hint") == "frontend_whitelist" for ep in obs_endpoints))
                self.assertGreater(len(inf_endpoints), 0)
                self.assertTrue(all(ep["confidence"] == 30 for ep in inf_endpoints))
                spa_props = services[lab.urls["spa_app"]]["props"]
                self.assertIn("/orders/export", spa_props["frontend_routes"])
                self.assertIn("src/api/order.js", spa_props["sourcemap_sources"])
                self.assertEqual(spa_props["frontend_intel"]["env_config_map"]["VITE_API_SECRET"], "[REDACTED]")
                self.assertTrue(any(e["code"] == "40301" for e in spa_props["frontend_intel"]["error_code_dict"]))
                self.assertTrue(spa_props.get("open_api_detected"))

                # 5. (3.7) TLS SAN & cert_owner_match
                domains = {n["canonical_key"]: n for n in runner.store.list_nodes("lab-e2e", NodeKind.DOMAIN)}
                self.assertIn("san-in.example.internal", domains)
                self.assertEqual(domains["san-in.example.internal"]["scope_status"], ScopeStatus.IN_SCOPE.value)
                self.assertIn("external-partner.other.org", domains)
                self.assertEqual(domains["external-partner.other.org"]["scope_status"], ScopeStatus.OUT_OF_SCOPE_CLUE.value)
                self.assertTrue(any(e["rel"] == EdgeRel.CERT_OWNER_MATCH.value for e in edges))

                # 6. (3.8) Console fingerprinting
                self.assertEqual(services[lab.urls["console_nacos"]]["asset_category"], AssetCategory.REGISTRY_CONFIG.value)
                self.assertEqual(services[lab.urls["console_nacos"]]["scan_decision"], ScanDecision.FLAG_CONSOLE.value)
                self.assertIn("console_exposed", change_types)

                # 7. (3.9) Legacy heuristics & API multi-version coexistence
                legacy_svc = services[lab.urls["legacy_erp"]]
                self.assertGreaterEqual(legacy_svc["legacy_score"], 40)
                self.assertIn("version_coexistence_found", change_types)

                # 8. (3.10 & 3.11) proxy_profile, customization_evidence, pivot_queries
                self.assertEqual(services[lab.urls["apisix_404"]]["props"]["proxy_profile"]["proxy_type"], "apisix")
                self.assertIn("X-Canary", services[lab.urls["apisix_404"]]["props"]["proxy_profile"]["vary_headers"])
                self.assertEqual(services[lab.urls["upstream_502"]]["props"]["proxy_profile"]["upstream_state"], "down_or_unreachable")
                self.assertTrue(services[lab.urls["custom_err"]]["props"]["error_shape_deviation"])
                self.assertTrue(len(services[lab.urls["custom_err"]]["props"]["customization_evidence"]) >= 1)
                self.assertTrue(len(services[lab.urls["spa_app"]]["props"]["pivot_queries"]["fofa"]) >= 1)
                self.assertTrue(any(e["rel"] == "custom_sig_group" for e in edges))

                # 9. (3.12 & 3.13) Microapp, service_boundary, B-side feature tags, SSRF redirect guard, gzip bomb
                self.assertTrue(spa_props.get("is_microapp_entry"))
                self.assertIn("batch_op", spa_props["b_side_feature_tags"])
                self.assertIn("b_side_feature_added", change_types)
                self.assertTrue(any(e["rel"] == EdgeRel.SERVICE_BOUNDARY.value for e in edges))
                self.assertIn("http://169.254.169.254", services)
                self.assertEqual(services["http://169.254.169.254"]["scope_status"], ScopeStatus.DENIED.value)
                self.assertLessEqual(services[lab.urls["gzip_bomb"]]["props"]["body_len"], cfg.max_html_bytes)

                # 10. (3.14) Clues, digest buckets, seed_fanout, exports
                clue_keys = {n["canonical_key"] for n in nodes if n["kind"] == NodeKind.CLUE.value}
                self.assertIn("env_host:test-api.example.internal", clue_keys)
                self.assertIn("sourcemap_ref:app.js.map", clue_keys)
                self.assertIn("openapi_ref:/v3/api-docs", clue_keys)
                self.assertTrue(any(k.startswith("error_package:com.acme.billing") for k in clue_keys))
                self.assertTrue(any(c["digest_bucket"] == "instant" for c in changes))
                self.assertTrue(any(c["digest_bucket"] == "daily_digest" for c in changes))
                self.assertIn("openapi_exposed", change_types)
                self.assertIn("sourcemap_declared", change_types)
                self.assertIn("env_clue_added", change_types)
                self.assertGreater(summary["seed_fanout"][lab.urls["spa_app"]]["new_endpoints"], 0)

                # Exports valid
                self.assertTrue((out_dir / "report.md").exists())
                self.assertTrue((out_dir / "graph.json").exists())
                self.assertTrue((out_dir / "assets.csv").exists())
                samples = _load_loop_samples(out_dir / "loop_samples.json")
                self.assertGreater(len(samples), 0)
            finally:
                runner.close()

    def test_kill_switch_pause_and_resume(self) -> None:
        with MockSurfaceLab() as lab, tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "resume-test"
            cfg = ScopeConfig(
                project="res-e2e",
                allowed_hosts=("127.0.0.1",),
                allowed_ports=tuple(sorted(set(lab.ports.values()))),
                allow_private_ips=True,
                verify_tls=False,
                max_qps=50,
                global_max_qps=100,
                per_host_max_qps=50,
                max_depth=0,
            )
            seeds = [
                SeedRecord(raw=lab.urls["nginx_1"], kind=NodeKind.SERVICE, value=lab.urls["nginx_1"], source="lab", evidence_ref="lab:1"),
                SeedRecord(raw=lab.urls["spring_404"], kind=NodeKind.SERVICE, value=lab.urls["spring_404"], source="lab", evidence_ref="lab:2"),
            ]
            stop_evt = threading.Event()
            stop_evt.set()
            r1 = AssetGraphRunner(cfg, out_dir, stop_event=stop_evt, resolver=lambda _h: ["127.0.0.1"])
            try:
                res1 = r1.run_seed_records(seeds)
                self.assertEqual(res1["status"], "blocked_scope")
                self.assertEqual(res1["requests_used"], 0)
            finally:
                r1.close()

            r2 = AssetGraphRunner(cfg, out_dir, resolver=lambda _h: ["127.0.0.1"])
            try:
                rid = r2.store.create_scan_run("res-e2e", "full")
                r2.store.enqueue_frontier("res-e2e", rid, "service", lab.urls["nginx_1"], depth=0)
                r2.store.enqueue_frontier("res-e2e", rid, "service", lab.urls["spring_404"], depth=0)
                res2 = r2.resume(rid)
                self.assertEqual(res2["status"], "completed")
                self.assertGreater(res2["requests_used"], 0)
                self.assertTrue(all(f["status"] == "done" for f in r2.store.list_frontier(rid)))
            finally:
                r2.close()

            empty_db = Path(td) / "empty.db"
            r3 = AssetGraphRunner(cfg, empty_db.parent / "empty_out")
            r3.close()
            d = diff_stores(empty_db.parent / "empty_out" / "state.db", out_dir / "state.db", "res-e2e")
            self.assertGreater(len(d["added"]), 0)

    def test_origin_candidate_and_shadow_correlation(self) -> None:
        from asset_graph.correlate import build_correlations_and_scores
        from asset_graph.db.sqlite_store import SQLiteAssetStore

        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "state.db")
            try:
                did, _ = st.upsert_node(
                    "p", NodeKind.DOMAIN, "www.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, props_patch={"cdn_waf_vendor": "cloudflare"},
                )
                hip, _ = st.upsert_node("p", NodeKind.IP, "203.0.113.99", scope_status=ScopeStatus.IN_SCOPE)
                st.upsert_edge("p", did, hip, EdgeRel.RESOLVES_TO_HIST, "pdns_generic", "pdns:1")
                sid, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://www.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "www.example.com"},
                )
                shadow_id, _ = st.upsert_node(
                    "p", NodeKind.SERVICE, "https://shadow.example.com",
                    scope_status=ScopeStatus.IN_SCOPE, source="client_import",
                    liveness_tier=LivenessTier.BIZ_ALIVE, props_patch={"host": "shadow.example.com"},
                )
                res = build_correlations_and_scores(st, "p", run_id="r1", seed_keys={"https://www.example.com"})
                self.assertEqual(res["origin_candidates"], 1)
                self.assertEqual(res["shadow_assets"], 1)
                self.assertTrue(st.get_node(shadow_id)["is_shadow_candidate"])
                self.assertTrue(any(e["rel"] == EdgeRel.ORIGIN_CANDIDATE.value for e in st.list_edges("p")))
                self.assertIn("203.0.113.99", st.get_node(sid)["props"]["proxy_profile"]["origin_candidates"])
            finally:
                st.close()
