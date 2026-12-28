"""Regression tests for noise-reduction fixes:
1. origin_verify_task restricts probes to in_scope domains; clear_derived_clusters_and_edges preserves origin_verify edges.
2. Cloudflare IPv6 (e.g. 2606:4700:20::681a:d79) is recognized as CDN even without cdn_waf_vendor prop.
3. synthesize_attack_paths folds HTTP/HTTPS pairs by host and skips blank/error-only nonprod mirrors.
"""

from __future__ import annotations

import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

from asset_graph.correlate import synthesize_attack_paths
from asset_graph.db.pg_store import PGAssetStore
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.models import (
    AssetCategory,
    EdgeRel,
    LivenessTier,
    NodeKind,
    ScopeStatus,
)
from asset_graph.plugins.free_intel import is_known_cdn_ip
from asset_graph.tasks import deep as deep_tasks


class TestNoiseReductionFixes(unittest.TestCase):
    def test_origin_verify_task_skips_out_of_scope_domains(self) -> None:
        fake_store = MagicMock()
        fake_store.get_project.return_value = {
            "id": "p1",
            "allowed_hosts": ["*.acme.example"],
            "denied_hosts": [],
            "allow_private_ips": False,
            "verify_tls": True,
        }
        dom_in = {
            "id": "d-in",
            "kind": "domain",
            "canonical_key": "app.acme.example",
            "in_scope": True,
            "props": {},
        }
        dom_oob = {
            "id": "d-oob",
            "kind": "domain",
            "canonical_key": "thirdparty.other.org",
            "in_scope": False,
            "props": {},
        }
        ip_node = {
            "id": "ip-1",
            "kind": "ip",
            "canonical_key": "203.0.113.55",
            "in_scope": False,
            "props": {},
        }
        fake_store.list_nodes.return_value = [dom_in, dom_oob, ip_node]
        fake_store.list_edges.return_value = [
            {"src_id": "d-in", "dst_id": "ip-1", "rel": "resolves_to_hist"},
            {"src_id": "d-oob", "dst_id": "ip-1", "rel": "resolves_to_hist"},
        ]
        fake_store.get_node_by_key.return_value = None
        fake_store.upsert_node.return_value = ("ip-1", False)

        checked_domains: list[str] = []

        def fake_verify(dom: str, ip: str, pt: int, **kw: object) -> dict[str, object]:
            checked_domains.append(dom)
            return {
                "verdict": "verified_origin",
                "confidence": 80,
                "reasons": ["cert_san_match"],
                "checked_at": "2026-12-28T00:00:00Z",
            }

        with patch.object(deep_tasks, "get_store", return_value=fake_store), \
             patch("asset_graph.plugins.origin_verifier.verify_origin_candidate", side_effect=fake_verify), \
             patch.object(deep_tasks.recorrelate_task, "delay") as mock_rec:
            stats = deep_tasks.origin_verify_task.run("r1", "p1", None, 40)

        self.assertEqual(checked_domains, ["app.acme.example"])
        self.assertEqual(stats["verified"], 1)
        self.assertEqual(stats["skipped_out_of_scope"], 1)
        mock_rec.assert_called_once_with("p1")

    def test_clear_derived_edges_preserves_origin_verify_edges_sqlite_and_pg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                d_id, _ = st.upsert_node("p", NodeKind.DOMAIN, "app.acme.example", scope_status=ScopeStatus.IN_SCOPE, source="seed")
                ip1, _ = st.upsert_node("p", NodeKind.IP, "203.0.113.10", scope_status=ScopeStatus.OUT_OF_SCOPE_CLUE, source="origin_verify")
                ip2, _ = st.upsert_node("p", NodeKind.IP, "203.0.113.20", scope_status=ScopeStatus.OUT_OF_SCOPE_CLUE, source="pdns")
                st.upsert_edge("p", d_id, ip1, EdgeRel.ORIGIN_CANDIDATE, "origin_verify", "host_sni:cert_san_match", confidence=80)
                st.upsert_edge("p", d_id, ip2, EdgeRel.ORIGIN_CANDIDATE, "correlate", "pdns_hist_vs_cdn", confidence=70)

                st.clear_derived_clusters_and_edges("p")
                rem = [(e["rel"], e["source"], e["dst_id"]) for e in st.list_edges("p")]
                self.assertEqual(rem, [(EdgeRel.ORIGIN_CANDIDATE.value, "origin_verify", ip1)])
            finally:
                st.close()

        # Verify PG SQL preserves origin_verify edges
        executed_sql: list[str] = []
        pid = uuid.uuid4()
        fake_res = MagicMock()
        fake_res.scalars.return_value.all.return_value = []
        fake_sess = MagicMock()
        fake_sess.__enter__.return_value = fake_sess
        fake_sess.__exit__.return_value = False
        fake_sess.execute.side_effect = lambda stmt, *a, **kw: (executed_sql.append(str(stmt)), fake_res)[1]

        pg_store = PGAssetStore(raw_root=tempfile.gettempdir(), session_factory=lambda: fake_sess)
        pg_store._project_id_cache["p-pg"] = pid
        pg_store.clear_derived_clusters_and_edges("p-pg")
        self.assertTrue(any("source = 'origin_verify'" in sql for sql in executed_sql))

    def test_attack_paths_ignores_cf_ipv6_folds_http_https_and_skips_blank_mirrors(self) -> None:
        self.assertTrue(is_known_cdn_ip("2606:4700:20::681a:d79"))
        with tempfile.TemporaryDirectory() as td:
            st = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                proj = "nr"
                # 1) Cloudflare IPv6 WITHOUT cdn_waf_vendor prop must NOT produce legacy_cohosted_core
                cf_v6, _ = st.upsert_node(
                    proj, NodeKind.IP, "2606:4700:20::681a:d79",
                    scope_status=ScopeStatus.IN_SCOPE, source="probe_dns",
                    props_patch={},
                )
                s_core, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "https://trust.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="seed",
                    liveness_tier=LivenessTier.BIZ_ALIVE, asset_category=AssetCategory.BUSINESS_WEB,
                    props_patch={"host": "trust.acme.example", "port": 443},
                )
                st.update_node_priority(s_core, 80, ["core"])
                s_edge, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "http://trust.acme.example:2083",
                    scope_status=ScopeStatus.IN_SCOPE, source="naabu",
                    liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK, legacy_score=20,
                    props_patch={"host": "trust.acme.example", "port": 2083},
                )
                st.upsert_edge(proj, cf_v6, s_core, EdgeRel.SERVES, "probe_http", "cf")
                st.upsert_edge(proj, cf_v6, s_edge, EdgeRel.SERVES, "naabu", "cf")

                # 2) HTTP/HTTPS duplicates of alive test->prod pair must fold into 1 path (preferring https)
                qa_http, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "http://qa.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="seed",
                    liveness_tier=LivenessTier.AUTH_GATED, props_patch={"host": "qa.acme.example", "port": 80, "env_tag": "test"},
                )
                qa_https, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "https://qa.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="seed",
                    liveness_tier=LivenessTier.AUTH_GATED, props_patch={"host": "qa.acme.example", "port": 443, "env_tag": "test"},
                )
                pr_http, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "http://prod.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="seed",
                    liveness_tier=LivenessTier.AUTH_GATED, props_patch={"host": "prod.acme.example", "port": 80, "env_tag": "prod"},
                )
                pr_https, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "https://prod.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="seed",
                    liveness_tier=LivenessTier.AUTH_GATED, props_patch={"host": "prod.acme.example", "port": 443, "env_tag": "prod"},
                )
                for a in (qa_http, qa_https):
                    for b in (pr_http, pr_https):
                        st.upsert_edge(proj, a, b, EdgeRel.ENV_PAIR, "correlate", "stem:acme", confidence=75)

                # 3) Blank/error-only nonprod->prod mirror must be skipped
                dev_blank, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "https://gw.dev.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="ct_crtsh",
                    liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK, props_patch={"host": "gw.dev.acme.example", "port": 443, "env_tag": "dev"},
                )
                prod_blank, _ = st.upsert_node(
                    proj, NodeKind.SERVICE, "https://gw.prod.acme.example",
                    scope_status=ScopeStatus.IN_SCOPE, source="ct_crtsh",
                    liveness_tier=LivenessTier.HTTP_ERR_OR_BLANK, props_patch={"host": "gw.prod.acme.example", "port": 443, "env_tag": "prod"},
                )
                st.upsert_edge(proj, dev_blank, prod_blank, EdgeRel.ENV_PAIR, "correlate", "stem:gw", confidence=70)

                paths = synthesize_attack_paths(st, proj, limit=50)
                self.assertEqual([p["pattern"] for p in paths], ["nonprod_mirrors_prod"])
                self.assertEqual(paths[0]["entry"]["url"], "https://qa.acme.example")
                self.assertEqual(paths[0]["target"]["url"], "https://prod.acme.example")
            finally:
                st.close()


if __name__ == "__main__":
    unittest.main()
