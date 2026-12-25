"""L2 golden corpus & signatures.yaml embedded regression tests."""

from __future__ import annotations

import unittest

from asset_graph.models import ScanDecision, StatusClass
from asset_graph.rules import DEFAULT_RULES_PATH, RuleValidationError, SignatureRuleEngine


class AssetGraphGoldenTests(unittest.TestCase):
    def test_default_signatures_pass_embedded_tests(self) -> None:
        eng = SignatureRuleEngine.load_file(DEFAULT_RULES_PATH, run_tests=True)
        self.assertGreaterEqual(len(eng.rules), 10)

    def test_invalid_rule_rejected(self) -> None:
        with self.assertRaises(RuleValidationError):
            SignatureRuleEngine.from_dict(
                {
                    "version": "bad",
                    "rules": [
                        {
                            "id": "r1",
                            "match": {"status_in": [404]},
                            "result": {"status_class": "bare_server_404", "scan_decision": "flag_middleware"},
                            "test_cases": [{"status": 200, "headers": {}, "body": "", "expect_match": True}],
                        }
                    ],
                },
                run_tests=True,
            )

    def test_golden_corpus_classification_matrix(self) -> None:
        eng = SignatureRuleEngine.load_file(DEFAULT_RULES_PATH, run_tests=True)
        cases = [
            (404, {"Server": "APISIX/3.9"}, '{"error_msg":"404 Route Not Found"}', StatusClass.GATEWAY_404, ScanDecision.FLAG_GATEWAY),
            (404, {"Server": "kong/3.7"}, '{"message":"no Route matched with those values"}', StatusClass.GATEWAY_404, ScanDecision.FLAG_GATEWAY),
            (404, {}, "<html><h1>Whitelabel Error Page</h1></html>", StatusClass.FRAMEWORK_404, ScanDecision.FLAG_FRAMEWORK),
            (404, {}, '{"timestamp":"2026","status":404,"error":"Not Found","path":"/a"}', StatusClass.FRAMEWORK_404, ScanDecision.FLAG_FRAMEWORK),
            (404, {}, "<h1>Page not found</h1><p>Using the URLconf defined in app.urls</p>", StatusClass.FRAMEWORK_404, ScanDecision.FLAG_FRAMEWORK),
            (404, {}, '<script id="__NEXT_DATA__">{}</script>', StatusClass.FRAMEWORK_404, ScanDecision.FLAG_FRAMEWORK),
            (403, {}, "<title>Access Denied by WAF</title>", StatusClass.HARD_BLOCK_403, ScanDecision.SKIP_PATH_ENUM),
            (404, {"Server": "nginx/1.24"}, "<h1>404 Not Found</h1><hr>nginx/1.24", StatusClass.BARE_SERVER_404, ScanDecision.FLAG_MIDDLEWARE),
            (404, {}, "<h1>HTTP Status 404</h1><p>Apache Tomcat/10</p>", StatusClass.BARE_SERVER_404, ScanDecision.FLAG_MIDDLEWARE),
            (404, {"Server": "Apache/2.4"}, "<h1>Not Found</h1><p>The requested URL was missing</p>", StatusClass.BARE_SERVER_404, ScanDecision.FLAG_MIDDLEWARE),
            (200, {"Content-Type": "text/html"}, '<div id="root"></div><script src="/a.js"></script><script src="/b.js"></script>', StatusClass.SPA_SHELL, ScanDecision.EXPAND_JS),
            (200, {"Content-Type": "text/html"}, "<title>Nacos</title><div>Nacos Console</div>", StatusClass.OK_BIZ, ScanDecision.FLAG_CONSOLE),
            (200, {"Content-Type": "text/html"}, "<title>Druid Stat Index</title>", StatusClass.OK_BIZ, ScanDecision.FLAG_CONSOLE),
            (502, {"Server": "nginx/1.24"}, "<h1>502 Bad Gateway</h1>", StatusClass.SERVER_ERROR, ScanDecision.FLAG_GATEWAY),
            (403, {"Server": "openresty/1.21"}, "<title>403 Forbidden</title>openresty", StatusClass.PROXY_RULE_403, ScanDecision.FLAG_GATEWAY),
            (403, {"Content-Type": "application/json"}, '{"code":403,"msg":"无权限"}', StatusClass.APP_AUTH_403, ScanDecision.FLAG_AUTH_SURFACE),
        ]
        for status, hdrs, body, exp_cls, exp_dec in cases:
            m = eng.classify(status, hdrs, body)
            self.assertIsNotNone(m, f"expected match for {exp_cls}")
            assert m is not None
            self.assertEqual(m.status_class, exp_cls)
            self.assertEqual(m.scan_decision, exp_dec)
