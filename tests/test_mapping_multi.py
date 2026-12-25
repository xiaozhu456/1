"""Unit tests for multi-engine mapping API, error checks, Redis recorrelate lock, and fan-out dedupe."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from asset_graph.plugins import mapping
from asset_graph import worker


class MappingMultiTest(unittest.TestCase):
    def test_build_mapping_queries_all_intents(self) -> None:
        q_dom = mapping.build_mapping_queries("domain", "*.Example.com")
        self.assertIn('domain="example.com"', q_dom["mapping_fofa"])
        self.assertIn('cert.subject="example.com"', q_dom["mapping_hunter"])
        self.assertIn('domain:"example.com"', q_dom["mapping_quake"])
        self.assertIn('hostname:"example.com"', q_dom["mapping_shodan"])

        q_fav = mapping.build_mapping_queries("favicon", "-123456")
        self.assertEqual(q_fav["mapping_shodan"], "http.favicon.hash:-123456")
        self.assertEqual(q_fav["mapping_fofa"], 'icon_hash="-123456"')

        q_cert = mapping.build_mapping_queries("cert", "Acme Corp")
        self.assertEqual(q_cert["mapping_hunter"], 'cert.subject="Acme Corp"')

    def test_hunter_and_quake_api_error_codes_raise(self) -> None:
        bad_hunter = MagicMock(status_code=200)
        bad_hunter.json.return_value = {"code": 401, "message": "bad key"}
        cm = MagicMock()
        cm.__enter__.return_value.get.return_value = bad_hunter
        with patch("asset_graph.plugins.mapping.httpx.Client", return_value=cm):
            with self.assertRaises(RuntimeError):
                mapping.query_mapping_api("mapping_hunter", 'domain="a.com"', credentials={"api_key": "k"})

        bad_quake = MagicMock(status_code=200)
        bad_quake.json.return_value = {"code": "u3005", "message": "quota exhausted"}
        cm2 = MagicMock()
        cm2.__enter__.return_value.post.return_value = bad_quake
        with patch("asset_graph.plugins.mapping.httpx.Client", return_value=cm2):
            with self.assertRaises(RuntimeError):
                mapping.query_mapping_api("mapping_quake", 'domain:"a.com"', credentials={"api_key": "k"})

    def test_fofa_blank_protocol_and_ip_normalization(self) -> None:
        ok = MagicMock(status_code=200)
        ok.json.return_value = {
            "error": False,
            "results": [["1.2.3.4", "1.2.3.4", "8443", "", "Admin"], ["app.example.com", "5.6.7.8", "443", "https", "App"]],
        }
        cm = MagicMock()
        cm.__enter__.return_value.get.return_value = ok
        with patch("asset_graph.plugins.mapping.httpx.Client", return_value=cm):
            rows = mapping.query_mapping_api("mapping_fofa", 'domain="example.com"', credentials={"api_key": "k"})
        self.assertEqual(rows[0]["url"], "https://1.2.3.4:8443")
        self.assertEqual(rows[1]["url"], "https://app.example.com")
        self.assertEqual(rows[1]["domain"], "app.example.com")

    def test_recorrelate_task_redis_lock_skips_when_busy(self) -> None:
        fake_r = MagicMock()
        fake_r.set.return_value = False
        with patch.object(worker, "_redis_client", return_value=fake_r):
            res = worker.recorrelate_task.run("pid-1")
        self.assertTrue(res["skipped"])
        self.assertEqual(res["reason"], "recorrelate_locked")

    def test_multi_mapping_task_merges_and_isolates_errors(self) -> None:
        store = MagicMock()
        store.get_project.return_value = {"id": "p1", "allowed_hosts": ["*.example.com"], "denied_hosts": [], "allow_private_ips": False}
        store.get_source.side_effect = lambda pk, redact_creds=False: {
            "plugin_key": pk,
            "enabled": pk in ("mapping_fofa", "mapping_shodan"),
            "credentials_json": {"api_key": "k"} if pk in ("mapping_fofa", "mapping_shodan") else {},
            "config_json": {},
        }
        store.consume_source_quota.return_value = True
        store.upsert_node.return_value = ("n1", True)

        def fake_query(pk: str, q: str, **kw: object) -> list[dict[str, object]]:
            if pk == "mapping_shodan":
                raise RuntimeError("shodan down")
            return [{"url": "https://edge.example.com:8443", "ip": "1.2.3.4", "domain": "edge.example.com", "port": 8443, "title": "Edge", "source": pk}]

        with patch.object(worker, "PGAssetStore", return_value=store), \
             patch.object(worker, "query_mapping_api", side_effect=fake_query), \
             patch.object(worker.recorrelate_task, "delay") as mock_rec:
            res = worker.multi_mapping_task.run("r1", "p1", [], "domain", "example.com", False)
        self.assertEqual(res["unique_hits"], 1)
        self.assertEqual(res["added"], 1)
        self.assertIn("shodan down", res["per_engine"]["mapping_shodan"]["error"])
        self.assertEqual(res["per_engine"]["mapping_fofa"]["hits"], 1)
        mock_rec.assert_called_once_with("p1")


if __name__ == "__main__":
    unittest.main()
