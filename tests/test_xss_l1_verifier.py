"""P1.1: deterministic verifier contract, detailed guardrail exchange and XSS L1."""

from __future__ import annotations

import html
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from loop_pentest import Finding, GuardrailGateway, ScopePolicy
from loop_pentest.verifiers import VerifyResult, resolve_verifier_spec
from loop_pentest.verifiers.xss_verifier import XssVerifier


def _finding(
    *,
    endpoint: str = "http://lab.test/reflect",
    parameter: str = "q",
    payload: str = "<script>window.__xss_canary__='xss_can_00000000'</script>",
    stored: bool = False,
    setup_request: str = "",
    repro_request: str = "",
) -> Finding:
    from urllib.parse import quote

    if not repro_request:
        repro_request = f"GET /reflect?{parameter}={quote(payload, safe='')}"
    return Finding(
        vuln_type="XSS",
        severity="high",
        endpoint=endpoint,
        parameter=parameter,
        title="candidate",
        evidence="raw reflection suspected",
        repro_request=repro_request,
        model_id="test-model",
        round_idx=1,
        evidence_marker="xss_can_00000000",
        stored=stored,
        setup_request=setup_request,
    )


class TestXssL1Verifier(unittest.TestCase):
    def _gateway(self, transport):
        return GuardrailGateway(
            ScopePolicy(allowed_hosts=("lab.test",), max_qps=100),
            transport,
        )

    def test_registry_exposes_xss_verifier_and_result_contract(self) -> None:
        spec = resolve_verifier_spec("XSS")
        self.assertIsNotNone(spec)
        self.assertIs(spec.verifier_factory, XssVerifier)
        result = VerifyResult("candidate", "L1_http", "xss_can_12345678", False, False)
        self.assertEqual(result.created_resources, ())
        self.assertEqual(result.csp_violations, ())

    def test_raw_reflection_is_candidate_never_confirmed_and_canary_is_fresh(self) -> None:
        seen_headers: list[dict[str, str]] = []

        def transport(method, url, body, headers):
            seen_headers.append(dict(headers))
            value = parse_qs(urlsplit(url).query).get("q", [""])[0]
            return 200, f"<div>{value}</div>", {"Content-Type": "text/html; charset=utf-8"}

        gateway = self._gateway(transport)
        verifier = XssVerifier(browser_enabled=False)
        result = verifier.verify(
            _finding(),
            {"http://lab.test"},
            requester=gateway,
            allowed_hosts=("lab.test",),
        )
        self.assertEqual(result.status, "candidate")
        self.assertEqual(result.layer, "L1_http")
        self.assertFalse(result.payload_triggered)
        self.assertFalse(result.control_triggered)
        self.assertNotEqual(result.canary, "xss_can_00000000")
        self.assertRegex(result.canary, r"^xss_can_[0-9a-f]{8}$")
        self.assertIn(result.canary, result.raw_evidence)
        self.assertIn("execution is still required", result.reason)
        self.assertEqual(len(seen_headers), 2)  # control first, then payload
        self.assertTrue(all(h.get("X-POC-Actor") == "hunter" for h in seen_headers))
        # Detailed gateway returns real response headers while legacy send stays compatible.
        exchange = gateway.send_detailed("GET", "http://lab.test/reflect?q=x")
        self.assertEqual(exchange.status, 200)
        self.assertEqual(exchange.response_headers["content-type"], "text/html; charset=utf-8")
        status, body = gateway.send("GET", "http://lab.test/reflect?q=x")
        self.assertEqual((status, body), (200, "<div>x</div>"))

    def test_escaped_reflection_is_negative_html_escape(self) -> None:
        def transport(method, url, body, headers):
            value = parse_qs(urlsplit(url).query).get("q", [""])[0]
            return 200, f"<div>{html.escape(value, quote=True)}</div>", {"Content-Type": "text/html"}

        result = XssVerifier(browser_enabled=False).verify(
            _finding(),
            {"http://lab.test"},
            requester=self._gateway(transport),
            allowed_hosts=("lab.test",),
        )
        self.assertEqual(result.status, "negative")
        self.assertEqual(result.block_layer, "html_escape")
        self.assertFalse(result.payload_triggered)

    def test_non_executable_content_type_is_negative(self) -> None:
        def transport(method, url, body, headers):
            value = parse_qs(urlsplit(url).query).get("q", [""])[0]
            return 200, json.dumps({"q": value}), {"Content-Type": "application/json"}

        result = XssVerifier(browser_enabled=False).verify(
            _finding(),
            {"http://lab.test"},
            requester=self._gateway(transport),
            allowed_hosts=("lab.test",),
        )
        self.assertEqual(result.status, "negative")
        self.assertEqual(result.block_layer, "content_type")

    def test_no_reflection_remains_candidate_for_dom_browser_check(self) -> None:
        gateway = self._gateway(
            lambda method, url, body, headers: (
                200,
                '<div id="out"></div><script>/* client-side sink */</script>',
                {"Content-Type": "text/html"},
            )
        )
        result = XssVerifier(browser_enabled=False).verify(
            _finding(),
            {"http://lab.test"},
            requester=gateway,
            allowed_hosts=("lab.test",),
        )
        self.assertEqual(result.status, "candidate")
        self.assertIn("requires L2", result.reason)
        self.assertEqual(result.block_layer, "")

    def test_stored_l1_runs_post_write_then_get_read_with_control_first(self) -> None:
        calls: list[tuple[str, str, str]] = []
        stored: list[str] = []

        def transport(method, url, body, headers):
            calls.append((method, url, body))
            if method == "POST":
                stored.append(parse_qs(body).get("comment", [""])[0])
                return 200, "saved", {"Content-Type": "text/plain"}
            return 200, "<div>" + "".join(stored) + "</div>", {"Content-Type": "text/html"}

        finding = _finding(
            parameter="comment",
            stored=True,
            setup_request=(
                "POST /comments body=comment="
                "<img src=x onerror=\"window.__xss_canary__='xss_can_00000000'\">"
            ),
            repro_request="GET /comments",
        )
        result = XssVerifier(browser_enabled=False).verify(
            finding,
            {"http://lab.test"},
            requester=self._gateway(transport),
            allowed_hosts=("lab.test",),
        )
        self.assertEqual(result.status, "candidate")
        self.assertEqual([c[0] for c in calls], ["POST", "GET", "POST", "GET"])
        self.assertEqual(len(stored), 2)
        self.assertTrue(stored[0].startswith("ctrl_"))
        self.assertIn(result.canary, stored[1])
        self.assertEqual(len(result.created_resources), 2)

    def test_stored_missing_setup_is_rejected_without_network(self) -> None:
        calls: list[object] = []
        gateway = self._gateway(lambda *args: calls.append(args) or (200, "ok", {}))
        result = XssVerifier(browser_enabled=False).verify(
            _finding(stored=True, repro_request="GET /comments"),
            {"http://lab.test"},
            requester=gateway,
            allowed_hosts=("lab.test",),
        )
        self.assertEqual(result.status, "candidate")
        self.assertIn("missing setup_request", result.reason)
        self.assertEqual(calls, [])

    def test_out_of_scope_host_is_rejected_before_request(self) -> None:
        calls: list[object] = []
        gateway = self._gateway(lambda *args: calls.append(args) or (200, "ok", {}))
        result = XssVerifier(browser_enabled=False).verify(
            _finding(),
            {"http://lab.test"},
            requester=gateway,
            allowed_hosts=("other.test",),
        )
        self.assertEqual(result.status, "candidate")
        self.assertIn("out_of_scope_host", result.reason)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
