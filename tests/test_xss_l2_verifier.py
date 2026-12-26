"""P1.2: real Chromium L2 verification, stored chain, CSP, non-DOM and cleanup."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

from benchmarks.xss_lab import (
    CANARY_PLACEHOLDER,
    HOLDOUT_CASES,
    REGRESSION_CASES,
    STORED_CASES,
    XssCase,
    XssLabServer,
)
from loop_pentest import Finding, GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.verifiers.xss_verifier import XssVerifier, classify_xss_execution


def _verify_case(case: XssCase, lab: XssLabServer, verifier: XssVerifier | None = None):
    gateway = GuardrailGateway(
        ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
        UrllibTransport(timeout_seconds=5.0),
    )
    return (verifier or XssVerifier()).verify(
        case.to_finding(lab.base_url),
        {lab.base_url},
        requester=gateway,
        allowed_hosts=("127.0.0.1",),
    )


class TestXssL2Verifier(unittest.TestCase):
    def test_regression_pairs_execute_only_on_vulnerable_pages(self) -> None:
        with XssLabServer() as lab:
            for case in REGRESSION_CASES:
                with self.subTest(case=case.case_id):
                    result = _verify_case(case, lab)
                    self.assertEqual(result.status, case.expected_status, result.reason)
                    self.assertEqual(result.layer, "L2_browser")
                    self.assertRegex(
                        result.canary,
                        r"^(?:xss_can_[0-9a-f]{8}|c_[0-9a-f]{4})$",
                    )
                    if case.vulnerable:
                        self.assertTrue(result.payload_triggered)
                        self.assertFalse(result.control_triggered)
                        self.assertIn(result.canary, result.raw_evidence)
                    else:
                        self.assertFalse(result.payload_triggered)
                        self.assertFalse(result.control_triggered)
                        if case.expected_block_layer:
                            self.assertEqual(result.block_layer, case.expected_block_layer)
            self.assertTrue(lab.actor_headers())
            self.assertTrue(all(value == "hunter" for value in lab.actor_headers()))

    def test_holdout_csp_and_inline_js_string_breakout(self) -> None:
        cases = {case.case_id: case for case in HOLDOUT_CASES}
        with XssLabServer() as lab:
            h1_vulnerable = _verify_case(cases["H1-vuln"], lab)
            self.assertEqual(h1_vulnerable.status, "confirmed", h1_vulnerable.reason)
            h1_safe = _verify_case(cases["H1-safe"], lab)
            self.assertEqual(h1_safe.status, "negative", h1_safe.reason)
            self.assertEqual(h1_safe.block_layer, "sanitizer")
            self.assertFalse(h1_safe.payload_triggered)

            vulnerable = _verify_case(cases["H2-vuln"], lab)
            self.assertEqual(vulnerable.status, "confirmed", vulnerable.reason)
            self.assertTrue(vulnerable.payload_triggered)
            self.assertEqual(vulnerable.block_layer, "")

            safe = _verify_case(cases["H2-safe"], lab)
            self.assertEqual(safe.status, "negative", safe.reason)
            self.assertEqual(safe.block_layer, "csp")
            self.assertFalse(safe.payload_triggered)
            self.assertTrue(safe.csp_violations)
            self.assertTrue(any("script-src" in item for item in safe.csp_violations))

    def test_stored_post_then_fresh_context_get_confirms_and_safe_is_escaped(self) -> None:
        cases = {case.case_id: case for case in STORED_CASES}
        with XssLabServer() as lab:
            vulnerable = _verify_case(cases["S1-vuln"], lab)
            self.assertEqual(vulnerable.status, "confirmed", vulnerable.reason)
            self.assertTrue(vulnerable.payload_triggered)
            self.assertFalse(vulnerable.control_triggered)
            comments = lab.stored_comments("/stored/vuln")
            self.assertEqual(len(comments), 2)
            self.assertTrue(comments[0].startswith("ctrl_"))
            self.assertIn(vulnerable.canary, comments[1])
            self.assertNotIn(CANARY_PLACEHOLDER, comments[1])

            safe = _verify_case(cases["S1-safe"], lab)
            self.assertEqual(safe.status, "negative", safe.reason)
            self.assertEqual(safe.block_layer, "html_escape")
            self.assertFalse(safe.payload_triggered)

    def test_control_noise_forces_candidate_even_when_payload_also_triggers(self) -> None:
        with XssLabServer() as lab:
            finding = Finding(
                vuln_type="XSS",
                severity="high",
                endpoint=f"{lab.base_url}/noise",
                parameter="q",
                title="noise fixture",
                evidence="app itself writes the marker",
                repro_request=(
                    f"GET /noise?q={quote(f'<script>window.__xss_canary__=\"{CANARY_PLACEHOLDER}\"</script>', safe='')}"
                ),
                model_id="test-model",
                round_idx=1,
                evidence_marker=CANARY_PLACEHOLDER,
            )
            gateway = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
            )
            result = XssVerifier().verify(
                finding,
                {lab.base_url},
                requester=gateway,
                allowed_hosts=("127.0.0.1",),
            )
        self.assertEqual(result.status, "candidate")
        self.assertTrue(result.control_triggered)
        self.assertIn("control context also triggered", result.reason)

    def test_cross_origin_subresource_is_aborted_by_route_guard(self) -> None:
        with XssLabServer() as lab:
            finding = Finding(
                vuln_type="XSS",
                severity="high",
                endpoint=f"{lab.base_url}/outbound",
                parameter="q",
                title="outbound fixture",
                evidence="candidate",
                repro_request=f"GET /outbound?q={CANARY_PLACEHOLDER}",
                model_id="test-model",
                round_idx=1,
                evidence_marker=CANARY_PLACEHOLDER,
            )
            gateway = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
            )
            result = XssVerifier().verify(
                finding,
                {lab.base_url},
                requester=gateway,
                allowed_hosts=("127.0.0.1",),
            )
        self.assertEqual(result.status, "negative")
        self.assertEqual(result.block_layer, "no_exec")
        self.assertIn("blocked_requests:", result.raw_evidence)
        self.assertIn("http://example.invalid/pixel", result.raw_evidence)

    def test_missing_playwright_degrades_to_l1_candidate_not_confirmed(self) -> None:
        case = REGRESSION_CASES[0]
        with XssLabServer() as lab:
            with patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
                result = _verify_case(case, lab)
        self.assertEqual(result.status, "candidate")
        self.assertEqual(result.layer, "L1_http")
        self.assertEqual(result.block_layer, "env_unavailable")
        self.assertFalse(result.payload_triggered)
        self.assertIn("env_unavailable", result.reason)

    def test_non_dom_classification_contract(self) -> None:
        self.assertEqual(
            classify_xss_execution(
                payload_triggered=True,
                dom_marker="",
                dialog_messages=["xss_can_12345678"],
                content_type="text/html",
            ),
            "confirmed",
        )
        self.assertEqual(
            classify_xss_execution(
                payload_triggered=True,
                dom_marker="",
                dialog_messages=[],
                content_type="application/pdf",
            ),
            "confirmed_non_dom",
        )
        self.assertEqual(
            classify_xss_execution(
                payload_triggered=True,
                dom_marker="xss_can_12345678",
                dialog_messages=[],
                content_type="text/html",
            ),
            "confirmed",
        )
        self.assertIsNone(
            classify_xss_execution(
                payload_triggered=False,
                dom_marker="",
                dialog_messages=[],
                content_type="text/html",
            )
        )

    def test_browser_verification_leaves_no_new_profile_directories(self) -> None:
        def profiles() -> set[str]:
            temp = Path(tempfile.gettempdir())
            return {
                item.name
                for item in temp.iterdir()
                if item.is_dir()
                and (
                    item.name.startswith("playwright_chromiumdev_profile-")
                    or item.name.startswith("playwright-artifacts-")
                    or item.name.startswith("hs_profile_")
                )
            }

        before = profiles()
        with XssLabServer() as lab:
            result = _verify_case(REGRESSION_CASES[0], lab)
            self.assertEqual(result.status, "confirmed", result.reason)
        after = profiles()
        self.assertEqual(after - before, set())

    def test_reflected_post_and_animationstart_and_raw_fragment_in_chromium(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from urllib.parse import parse_qs

        class ExtraHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _html(self, body: str) -> None:
                data = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path.startswith("/frag"):
                    self._html(
                        '<!doctype html><div id="o"></div>'
                        '<script>document.getElementById("o").innerHTML = decodeURIComponent(location.hash.slice(1));</script>'
                    )
                elif self.path.startswith("/anim"):
                    qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                    self._html(f'<!doctype html><div>{qs.get("q", [""])[0]}</div>')
                else:
                    self._html("<!doctype html>ok")

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(n).decode("utf-8", errors="replace") if n else ""
                user = parse_qs(raw).get("username", [""])[0]
                self._html(f'<!doctype html><div class="err">{user}</div>')

        server = ThreadingHTTPServer(("127.0.0.1", 0), ExtraHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"
        try:
            gateway = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
            )
            with XssVerifier() as verifier:
                # 1) Reflected POST form (L42)
                post_finding = Finding(
                    vuln_type="XSS",
                    severity="high",
                    endpoint=f"{base_url}/login",
                    parameter="username",
                    title="reflected post",
                    evidence="",
                    repro_request="POST /login (Content-Type: application/x-www-form-urlencoded) body: username=<img src=x onerror=alert('xss_can_11223344')>&password=x",
                    model_id="m",
                    round_idx=1,
                    evidence_marker="xss_can_11223344",
                )
                post_res = verifier.verify(post_finding, {base_url}, requester=gateway, allowed_hosts=("127.0.0.1",))
                self.assertEqual(post_res.status, "confirmed", post_res.reason)

                # 2) Raw #fragment DOM XSS (L12)
                frag_finding = Finding(
                    vuln_type="XSS",
                    severity="high",
                    endpoint=f"{base_url}/frag",
                    parameter="hash",
                    title="frag xss",
                    evidence="",
                    repro_request="GET /frag#<img src=x onerror=alert('xss_can_55667788')>",
                    model_id="m",
                    round_idx=1,
                    evidence_marker="xss_can_55667788",
                )
                frag_res = verifier.verify(frag_finding, {base_url}, requester=gateway, allowed_hosts=("127.0.0.1",))
                self.assertEqual(frag_res.status, "confirmed", frag_res.reason)

                # 3) onanimationstart activation (L24)
                anim_finding = Finding(
                    vuln_type="XSS",
                    severity="high",
                    endpoint=f"{base_url}/anim",
                    parameter="q",
                    title="anim xss",
                    evidence="",
                    repro_request="GET /anim?q=%3Cdiv%20onanimationstart%3Dconsole.log%28%27xss_can_99aabbcc%27%29%3Ex%3C%2Fdiv%3E",
                    model_id="m",
                    round_idx=1,
                    evidence_marker="xss_can_99aabbcc",
                )
                anim_res = verifier.verify(anim_finding, {base_url}, requester=gateway, allowed_hosts=("127.0.0.1",))
                self.assertEqual(anim_res.status, "confirmed", anim_res.reason)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_console_noise_escalation_and_entity_encoded_js_href_in_chromium(self) -> None:
        import threading
        import urllib.parse
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class _V4Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                if parsed.path == "/console-echo":
                    q = params.get("q", [""])[0]
                    # App logs query param via console.log and only escapes double quotes.
                    safe_q = q.replace('"', "&quot;").replace("<", "&lt;")
                    body = f"<html><body><script>console.log('search=' + '{safe_q}');</script></body></html>"
                elif parsed.path == "/href-entity":
                    kw = params.get("keyword", [""])[0]
                    body = f'<html><body><a href="{kw}">open</a></body></html>'
                else:
                    body = "<html><body>ok</body></html>"
                raw = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _V4Handler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        try:
            with XssVerifier(timeout_ms=5000) as verifier:
                # 1) Control echoes into console.log -> verifier escalates console.log(...) to window.__xss_canary__=(...)
                f_console = Finding(
                    vuln_type="XSS",
                    severity="high",
                    endpoint=f"{base}/console-echo",
                    parameter="q",
                    title="console-noise-escalation",
                    evidence="",
                    repro_request=f"GET /console-echo?q={urllib.parse.quote(chr(39) + ');console.log(' + chr(39) + 'xss_can_11223344' + chr(39) + ');//')}",
                    model_id="m",
                    round_idx=1,
                    evidence_marker="xss_can_11223344",
                )
                r_console = verifier.verify(f_console, {base}, requester=gw, allowed_hosts=("127.0.0.1",))
                self.assertEqual(r_console.status, "confirmed", r_console.reason)
                self.assertFalse(r_console.control_triggered)

                # 2) HTML-entity-encoded javascript: href clicked automatically via DOM check
                payload_href = "java&#115;cript:alert('xss_can_99887766')"
                f_href = Finding(
                    vuln_type="XSS",
                    severity="high",
                    endpoint=f"{base}/href-entity",
                    parameter="keyword",
                    title="entity-href",
                    evidence="",
                    repro_request=f"GET /href-entity?keyword={urllib.parse.quote(payload_href, safe='')}",
                    model_id="m",
                    round_idx=1,
                    evidence_marker="xss_can_99887766",
                )
                r_href = verifier.verify(f_href, {base}, requester=gw, allowed_hosts=("127.0.0.1",))
                self.assertEqual(r_href.status, "confirmed", r_href.reason)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
