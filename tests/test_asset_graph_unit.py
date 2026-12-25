"""L1 deterministic unit tests for asset_graph Phase 1 core."""

from __future__ import annotations

import hashlib
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.dedupe import (
    compute_favicon_hashes,
    compute_header_signature,
    compute_skeleton_and_title,
    detect_error_shape_deviation,
    mmh3_32,
)
from asset_graph.export import csv_safe_cell
from asset_graph.extract import extract_js_clues, parse_openapi_doc
from asset_graph.guardrail import AssetScopeGuard, GuardBlockedError, redact_headers, redact_secrets
from asset_graph.models import (
    NodeKind,
    NodeLifecycle,
    ScopeConfig,
    ScopeStatus,
    normalize_domain,
    normalize_endpoint_key,
    normalize_ip,
    normalize_service_url,
)
from asset_graph.raw_store import RawBlobStore


class AssetGraphUnitTests(unittest.TestCase):
    def test_normalization_helpers(self) -> None:
        self.assertEqual(normalize_domain("*.API.Example.COM."), "api.example.com")
        self.assertEqual(normalize_ip("[2001:0db8::0001]"), "2001:db8::1")
        svc, host, port, _ = normalize_service_url("https://API.EXAMPLE.COM:443/v1/test")
        self.assertEqual((svc, host, port), ("https://api.example.com", "api.example.com", 443))
        canon, tmpl, params = normalize_endpoint_key(
            "https://api.example.com", "/api/v1/orders/12345/items/550e8400-e29b-41d4-a716-446655440000?b=secret2&a=val1"
        )
        self.assertEqual(tmpl, "/api/v1/orders/{id}/items/{id}")
        self.assertEqual(params, ["a", "b"])
        self.assertNotIn("secret2", canon)

    def test_scope_three_state_and_ssrf_guard(self) -> None:
        cfg = ScopeConfig(
            project="t",
            allowed_hosts=("*.example.com", "127.0.0.1"),
            denied_hosts=("deny.example.com",),
            allow_private_ips=False,
            expires_at="2099-01-01T00:00:00Z",
        )
        guard = AssetScopeGuard(cfg)
        self.assertEqual(guard.classify_host("deny.example.com"), ScopeStatus.DENIED)
        self.assertEqual(guard.classify_host("api.example.com"), ScopeStatus.IN_SCOPE)
        self.assertEqual(guard.classify_host("other.org"), ScopeStatus.OUT_OF_SCOPE_CLUE)
        # Private & metadata blocked when allow_private_ips=False
        self.assertFalse(guard.is_ip_connect_allowed("127.0.0.1"))
        self.assertFalse(guard.is_ip_connect_allowed("10.0.0.5"))
        self.assertFalse(guard.is_ip_connect_allowed("169.254.169.254"))

        # Even with allow_private_ips=True, cloud metadata stays permanently blocked.
        priv_guard = AssetScopeGuard(ScopeConfig(project="p", allowed_hosts=("127.0.0.1",), allow_private_ips=True))
        self.assertTrue(priv_guard.is_ip_connect_allowed("127.0.0.1"))
        self.assertFalse(priv_guard.is_ip_connect_allowed("169.254.169.254"))

        # Expired project rejected immediately.
        exp_guard = AssetScopeGuard(
            ScopeConfig(project="e", allowed_hosts=("api.example.com",), expires_at="2020-01-01T00:00:00Z"),
            wall_clock=lambda: datetime(2026, 12, 21, tzinfo=timezone.utc),
        )
        with self.assertRaises(GuardBlockedError):
            exp_guard.check_and_acquire("GET", "https://api.example.com/", service_key="https://api.example.com")

    def test_circuit_breaker_and_method_block(self) -> None:
        guard = AssetScopeGuard(ScopeConfig(project="c", allowed_hosts=("api.example.com",), allowed_methods=("GET",)))
        with self.assertRaises(GuardBlockedError):
            guard.check_and_acquire("DELETE", "https://api.example.com/", service_key="https://api.example.com")
        tripped = False
        for _ in range(6):
            tripped = guard.record_outcome("https://api.example.com", failed_or_429=True)
        self.assertTrue(tripped)
        with self.assertRaises(GuardBlockedError) as cm:
            guard.check_and_acquire("GET", "https://api.example.com/", service_key="https://api.example.com")
        self.assertEqual(cm.exception.error_kind, "circuit_open")

    def test_redaction_and_raw_blob_store_gc(self) -> None:
        hdrs = redact_headers({"Authorization": "Bearer abcdefgh12345", "Cookie": "sid=secret", "Server": "nginx"})
        self.assertEqual(hdrs["Authorization"], "[REDACTED]")
        self.assertEqual(hdrs["Cookie"], "[REDACTED]")
        self.assertEqual(hdrs["Server"], "nginx")
        self.assertNotIn("mysecretpw", redact_secrets('{"password":"mysecretpw"}'))

        with tempfile.TemporaryDirectory() as td:
            rs = RawBlobStore(Path(td) / "raw")
            store = SQLiteAssetStore(Path(td) / "state.db", raw_store=rs)
            try:
                s1 = store.save_raw_blob(b'{"password":"topsecretvalue"}', "application/json", retention_days=1)
                self.assertNotIn(b"topsecretvalue", rs.get(s1) or b"")
                # Mark blob expired and verify unpinned GC removes it while pinned survives.
                s_pin = store.save_raw_blob(b"keep-me", "text/plain", retention_days=1, pinned=True)
                store._conn.execute("UPDATE raw_blobs SET expires_at='2020-01-01T00:00:00Z'")
                store._conn.commit()
                removed = store.gc_raw()
                self.assertEqual(removed, [s1])
                self.assertIsNone(rs.get(s1))
                self.assertEqual(rs.get(s_pin), b"keep-me")
            finally:
                store.close()

    def test_fingerprints_and_error_deviation(self) -> None:
        self.assertEqual(mmh3_32(b""), 0)
        mmh, sha = compute_favicon_hashes(b"icon-bytes")
        self.assertTrue(mmh.lstrip("-").isdigit())
        self.assertEqual(sha, hashlib.sha256(b"icon-bytes").hexdigest())

        h1, t1 = compute_skeleton_and_title('<html><title>Hi</title><div data-x="1"><script src="/app.abc12345.js"></script></div></html>', "text/html")
        h2, t2 = compute_skeleton_and_title('<html><title>Hi</title><div data-x="2"><script src="/app.def67890.js"></script></div></html>', "text/html")
        self.assertEqual(h1, h2)
        self.assertEqual(t1, "Hi")
        self.assertEqual(t2, "Hi")

        _, custom_h = compute_header_signature({"Server": "nginx/1.24", "Date": "now", "X-Gateway-Version": "v2"})
        self.assertEqual(custom_h, ["x-gateway-version"])

        _, is_dev_std, _ = detect_error_shape_deviation(
            404, '{"timestamp":"t","status":404,"error":"Not Found","path":"/x"}', {}, {"spring": ["error", "path", "status", "timestamp"]}
        )
        _, is_dev_custom, keys = detect_error_shape_deviation(
            404, '{"code":40401,"msg":"nope","traceId":"t1"}', {}, {"spring": ["error", "path", "status", "timestamp"]}
        )
        self.assertFalse(is_dev_std)
        self.assertTrue(is_dev_custom)
        self.assertEqual(keys, ["code", "msg", "traceId"])

    def test_phase15_unit_helpers(self) -> None:
        from asset_graph.dedupe import strip_dynamic_noise
        from asset_graph.extract import extract_js_clues, infer_sibling_endpoints, parse_openapi_doc, parse_sourcemap_sources
        from asset_graph.ingest import load_seeds_from_text
        from asset_graph.models import TriageStatus, infer_env_tag

        # Noise stripping
        s1 = strip_dynamic_noise('{"request_id":"abc","ts":1700000000,"id":"123e4567-e89b-12d3-a456-426614174000"}')
        s2 = strip_dynamic_noise('{"request_id":"xyz","ts":1700009999,"id":"987e6543-e21b-12d3-a456-426614174000"}')
        self.assertEqual(s1, s2)

        # Enhanced env_tag regex
        self.assertEqual(infer_env_tag("uat2-api.example.com"), "uat")
        self.assertEqual(infer_env_tag("portal-preprod.example.com"), "pre")
        self.assertEqual(infer_env_tag("old.erp.example.com"), "legacy")

        # Multi-format importers
        ps = load_seeds_from_text('{"ip":"203.0.113.10","port":18082,"protocol":"tcp"}\n{"ip":"203.0.113.10","port":161,"protocol":"udp"}', fmt="portscan_jsonl")
        self.assertTrue(any(s.value == "http://203.0.113.10:18082" for s in ps))
        self.assertTrue(any(s.value == "udp://203.0.113.10:161" for s in ps))
        cl = load_seeds_from_text('{"source":"apk_jadx","app":"foo.apk","url":"https://gray-api.example.com/v1/debug"}', fmt="client_jsonl")
        self.assertEqual(cl[0].source, "client_import")
        wb = load_seeds_from_text('{"url":"https://old.example.com/api/v1/export","timestamp":"20230512"}', fmt="wayback_jsonl")
        self.assertEqual(wb[0].source, "wayback_import")
        har = load_seeds_from_text('{"log":{"entries":[{"request":{"method":"GET","url":"https://har.example.com/api/me"}}]}}', fmt="har")
        self.assertEqual(har[0].value, "https://har.example.com")

        # Channel A/B/D + frontend_intel + inferred hints + OpenAPI YAML
        js = '''
        const baseURL = "/api";
        const VUE_APP_TEST_API = "https://test-api.example.com";
        const VUE_APP_SECRET_KEY = "my-secret";
        const whiteList = ["/api/public/ping"];
        const errs = { 40301: "仅管理员操作" };
        axios.delete("/v1/orders/42");
        const routes = [{ path: "/billing/export" }];
        // 批量导出 webhook
        '''
        jc = extract_js_clues("https://app.example.com", js)
        self.assertTrue(any(m == "DELETE" and p == "/api/v1/orders/{id}" for m, p, _ in jc.endpoints))
        self.assertIn("/billing/export", jc.routes)
        self.assertEqual(jc.frontend_intel["env_config_map"]["VUE_APP_SECRET_KEY"], "[REDACTED]")
        self.assertIn("/api/public/ping", jc.frontend_intel["auth_profile"]["whitelist_paths"])
        self.assertIn("batch_op", jc.b_side_feature_tags)
        self.assertIn("system_config", jc.b_side_feature_tags)
        self.assertEqual(parse_sourcemap_sources('{"version":3,"sources":["src/api/a.js"]}'), ["src/api/a.js"])
        is_oa, eps = parse_openapi_doc("openapi: 3.0.0\npaths:\n  /ping:\n    get:\n      parameters:\n        - name: q\n")
        self.assertTrue(is_oa)
        self.assertEqual(eps, [("GET", "/ping", ["q"])])
        inf = infer_sibling_endpoints([("POST", "/api/v1/order/create", [])])
        self.assertTrue(any(p == "/admin/order/manage" for _, p, _ in inf))

        # Manual split/merge + triage preservation + JS snapshot diff
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "state.db")
            try:
                n1, _ = st.upsert_node("p", NodeKind.SERVICE, "https://a.example.com")
                n2, _ = st.upsert_node("p", NodeKind.SERVICE, "https://b.example.com")
                n3, _ = st.upsert_node("p", NodeKind.SERVICE, "https://c.example.com")
                st.patch_node_user_fields(n1, triage_status=TriageStatus.INVESTIGATING, user_note="keep")
                st.upsert_node("p", NodeKind.SERVICE, "https://a.example.com", props_patch={"title": "new"})
                self.assertEqual(st.get_node(n1)["triage_status"], "investigating")
                self.assertEqual(st.get_node(n1)["user_note"], "keep")

                cid = st.upsert_cluster("p", "favicon_mmh3", "111", is_generic_default=False, representative_node_id=n1, member_count=3)
                for nid in (n1, n2, n3):
                    st.update_node_cluster(nid, cid, nid == n1)
                new_cid = st.split_cluster("p", cid, [n3])
                self.assertTrue(all(c["manual_locked"] for c in st.list_clusters("p")))
                merged = st.merge_clusters("p", [cid, new_cid], n1)
                self.assertEqual([c for c in st.list_clusters("p") if c["id"] == merged][0]["member_count"], 3)

                js_id, _ = st.upsert_node("p", NodeKind.JS_ASSET, "https://a.example.com/app.js")
                d0 = st.save_js_snapshot_and_diff("p", js_id, "a" * 64, endpoints=["GET /api/a"], routes=["/a"], env_hosts=[], b_side_hits=[], sourcemap_sources=[], frontend_intel={})
                self.assertIsNone(d0)
                d1 = st.save_js_snapshot_and_diff("p", js_id, "b" * 64, endpoints=["GET /api/a", "POST /api/b"], routes=["/a", "/b"], env_hosts=["dev.example.com"], b_side_hits=[], sourcemap_sources=["src/b.js"], frontend_intel={})
                self.assertEqual(d1["added_endpoints"], ["POST /api/b"])
                self.assertEqual(d1["added_env_hosts"], ["dev.example.com"])
            finally:
                st.close()

    def test_js_extractor_redos_safety_and_openapi(self) -> None:
        huge = '"' + ("a/" * 40000) + '"' + ' fetch("/api/v1/items/99"); fetch("/api/v3/items"); // https://dev-api.example.com'
        t0 = time.monotonic()
        clues = extract_js_clues("https://www.example.com", huge)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIn("dev-api.example.com", clues.env_hosts)
        self.assertTrue(any("v1" in vs and "v3" in vs for vs in clues.api_version_sets))

        is_oa, eps = parse_openapi_doc('{"openapi":"3.0.0","paths":{"/x":{"get":{"parameters":[{"name":"id"}]}}}}')
        self.assertTrue(is_oa)
        self.assertEqual(eps, [("GET", "/x", ["id"])])

    def test_csv_formula_escape_and_lifecycle_debounce(self) -> None:
        self.assertEqual(csv_safe_cell("=CMD|'/C calc'!A0"), "'=CMD|'/C calc'!A0")
        self.assertEqual(csv_safe_cell("@SUM(1,2)"), "'@SUM(1,2)")
        self.assertEqual(csv_safe_cell("normal"), "normal")

        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "state.db")
            try:
                nid, _ = store.upsert_node("p", NodeKind.SERVICE, "https://a.example.com", lifecycle=NodeLifecycle.ACTIVE)
                self.assertEqual(store.record_probe_health(nid, "r1", "p", reachable=False), NodeLifecycle.ACTIVE.value)
                self.assertEqual(store.record_probe_health(nid, "r1", "p", reachable=False), NodeLifecycle.STALE.value)
                for _ in range(3):
                    lc = store.record_probe_health(nid, "r1", "p", reachable=False)
                self.assertEqual(lc, NodeLifecycle.GONE.value)
                self.assertEqual(store.record_probe_health(nid, "r2", "p", reachable=True), NodeLifecycle.ACTIVE.value)
                ctypes = [c["change_type"] for c in store.list_changes("p")]
                self.assertIn("node_removed", ctypes)
                self.assertIn("node_resurfaced", ctypes)
            finally:
                store.close()
