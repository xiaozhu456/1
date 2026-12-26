"""Tests for lightweight XSS differential probe and XSS runtime prompt wiring."""

from __future__ import annotations

import html
import subprocess
import unittest
from urllib.parse import parse_qs, urlsplit

from loop_pentest import (
    GuardrailGateway,
    ObservedExchange,
    PiCliConfig,
    PiCliRuntime,
    ScopePolicy,
    TrafficSample,
)
from loop_pentest.xss_probe import probe_sample_for_xss


class _FakeDetailedGateway:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str]] = []

    def send(self, method: str, url: str, body: str = "", headers=None):
        ex = self.send_detailed(method, url, body, headers)
        return ex.status, ex.response_body

    def send_detailed(self, method: str, url: str, body: str = "", headers=None):
        self.calls.append((method, url))
        status, resp_body, resp_headers = self._handler(method, url)
        return ObservedExchange(
            method=method,
            url=url,
            request_body=body,
            status=status,
            response_body=resp_body,
            response_headers={k.lower(): v for k, v in resp_headers.items()},
        )


def _param(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query, keep_blank_values=True).get(name, [""])[0]


class TestXssDifferentialProbe(unittest.TestCase):
    def test_raw_html_text_reflection(self) -> None:
        gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f"<!doctype html><div>{_param(u, 'q')}</div>",
                {"Content-Type": "text/html; charset=utf-8"},
            )
        )
        obs = probe_sample_for_xss(TrafficSample("s1", "GET", "http://127.0.0.1/search?q=hi"), gw)
        self.assertIsNotNone(obs)
        assert obs is not None
        self.assertTrue(obs.reflected)
        self.assertEqual(obs.context, "html_text")
        self.assertEqual(obs.surviving_chars, ('"', "'", "<", ">", "(", ")", "/"))
        self.assertEqual(obs.escaped_chars, {})
        self.assertEqual(obs.stripped_chars, ())

    def test_html_escaped_reflection_and_csp(self) -> None:
        gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f"<div>{html.escape(_param(u, 'q'), quote=True)}</div>",
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "Content-Security-Policy": "default-src 'self'",
                },
            )
        )
        obs = probe_sample_for_xss(TrafficSample("s2", "GET", "http://127.0.0.1/safe?q=hi"), gw)
        assert obs is not None
        self.assertTrue(obs.reflected)
        self.assertEqual(obs.context, "html_text")
        self.assertIn("<", obs.escaped_chars)
        self.assertIn(">", obs.escaped_chars)
        self.assertIn('"', obs.escaped_chars)
        self.assertIn("'", obs.escaped_chars)
        self.assertNotIn("<", obs.surviving_chars)
        self.assertEqual(obs.csp, "default-src 'self'")
        text = obs.format_for_prompt()
        self.assertIn("CSP: default-src 'self'", text)

    def test_html_attr_double_and_url_attr_contexts(self) -> None:
        attr_gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f'<input value="{_param(u, "v")}">',
                {"Content-Type": "text/html"},
            )
        )
        obs_attr = probe_sample_for_xss(TrafficSample("a", "GET", "http://127.0.0.1/attr?v=1"), attr_gw)
        assert obs_attr is not None
        self.assertEqual(obs_attr.context, "html_attr_double")
        self.assertIn('"', obs_attr.surviving_chars)

        href_gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f'<a href="{_param(u, "u")}">go</a>',
                {"Content-Type": "text/html"},
            )
        )
        obs_href = probe_sample_for_xss(TrafficSample("h", "GET", "http://127.0.0.1/link?u=1"), href_gw)
        assert obs_href is not None
        self.assertEqual(obs_href.context, "url_attr")

    def test_stripped_chars_and_js_string_context(self) -> None:
        strip_gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f"<div>{_param(u, 'q').replace('<', '').replace('>', '')}</div>",
                {"Content-Type": "text/html"},
            )
        )
        obs_strip = probe_sample_for_xss(TrafficSample("st", "GET", "http://127.0.0.1/f?q=1"), strip_gw)
        assert obs_strip is not None
        self.assertIn("<", obs_strip.stripped_chars)
        self.assertIn(">", obs_strip.stripped_chars)
        self.assertIn("(", obs_strip.surviving_chars)

        js_gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f"<script>var name = '{_param(u, 'n')}';</script>",
                {"Content-Type": "text/html"},
            )
        )
        obs_js = probe_sample_for_xss(TrafficSample("j", "GET", "http://127.0.0.1/js?n=bob"), js_gw)
        assert obs_js is not None
        self.assertEqual(obs_js.context, "js_string_single")

    def test_dom_sink_detection_without_server_reflection(self) -> None:
        dom_gw = _FakeDetailedGateway(
            lambda _m, _u: (
                200,
                "<div id='out'></div><script>const q = new URLSearchParams(location.search).get('q'); out.innerHTML = q;</script>",
                {"Content-Type": "text/html"},
            )
        )
        obs = probe_sample_for_xss(TrafficSample("d", "GET", "http://127.0.0.1/dom?q=1"), dom_gw)
        assert obs is not None
        self.assertFalse(obs.reflected)
        self.assertIn("URLSearchParams", obs.dom_sources)
        self.assertIn("location.search", obs.dom_sources)
        self.assertIn("innerHTML", obs.dom_sinks)

    def test_non_get_skipped_to_avoid_state_mutation(self) -> None:
        gw = _FakeDetailedGateway(lambda _m, _u: (200, "ok", {"Content-Type": "text/html"}))
        obs = probe_sample_for_xss(
            TrafficSample("p", "POST", "http://127.0.0.1/comment", body="msg=hello"), gw
        )
        self.assertIsNone(obs)
        self.assertEqual(gw.calls, [])

    def test_pi_runtime_injects_xss_prompt_and_probe_only_for_xss_profile(self) -> None:
        captured: list[list[str]] = []

        def fake_runner(cmd, **kwargs):
            captured.append(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        gw = _FakeDetailedGateway(
            lambda _m, u: (
                200,
                f"<div>{_param(u, 'q')}</div>",
                {"Content-Type": "text/html"},
            )
        )
        sample = TrafficSample("s1", "GET", "http://127.0.0.1:8080/search?q=hi")

        # Legacy / no profile: untouched prompt, zero extra probe calls.
        base_rt = PiCliRuntime(config=PiCliConfig(executable="pi.cmd"), runner=fake_runner)
        base_rt.run_worker(
            model_id="m",
            sample=sample,
            clean_surface_prompt="",
            round_idx=1,
            followup_hint="",
            requester=gw,
        )
        self.assertEqual(len(gw.calls), 0)
        base_sys = captured[-1][captured[-1].index("--append-system-prompt") + 1]
        self.assertNotIn("XSS-ONLY TRUST BOUNDARY RESEARCH MODE", base_sys)

        # XSS profile: compact XSS system prompt + 1 differential probe in user prompt.
        xss_rt = PiCliRuntime(
            config=PiCliConfig(executable="pi.cmd", profile="xss"),
            runner=fake_runner,
        )
        xss_rt.run_worker(
            model_id="m",
            sample=sample,
            clean_surface_prompt="",
            round_idx=1,
            followup_hint="",
            requester=gw,
        )
        self.assertEqual(len(gw.calls), 1)
        xss_cmd = captured[-1]
        xss_sys = xss_cmd[xss_cmd.index("--append-system-prompt") + 1]
        xss_user = xss_cmd[-1]
        self.assertIn("XSS-ONLY TRUST BOUNDARY RESEARCH MODE", xss_sys)
        self.assertIn("negative_conclusions", xss_sys)
        self.assertIn("Observed Differential Probe", xss_user)
        self.assertIn("Context: html_text", xss_user)
        self.assertIn("surviving:", xss_user)

    def test_finding_store_preserves_confirmed_against_weaker_overwrite(self) -> None:
        from dataclasses import replace
        from loop_pentest import Finding, FindingStore

        store = FindingStore()
        base = Finding(
            vuln_type="XSS",
            severity="medium",
            endpoint="http://127.0.0.1/lvl",
            parameter="x",
            title="t1",
            evidence="ev",
            repro_request="GET /lvl?x=1",
            model_id="m1",
            round_idx=1,
            evidence_marker="xss_can_12345678",
            status="confirmed",
            control_checked=True,
        )
        _is_new, key = store.add(base)
        store.update_verification(key, base, verified=True, note="confirmed")
        # Higher-severity unverified observation must not replace verified primary.
        store.add(replace(base, severity="critical", title="later-raw", status="candidate"))
        item = store.unique_findings()[0]
        self.assertEqual(item.primary.title, "t1")
        # Weaker negative/candidate verification must not downgrade confirmed.
        store.update_verification(
            key,
            replace(base, title="weaker", status="negative"),
            verified=False,
            note="no_exec",
        )
        item = store.unique_findings()[0]
        self.assertTrue(item.verified)
        self.assertEqual(item.primary.status, "confirmed")
        self.assertEqual(item.primary.title, "t1")
        # Lower confirmed_non_dom must not overwrite confirmed.
        store.update_verification(
            key,
            replace(base, title="non-dom", status="confirmed_non_dom"),
            verified=True,
            note="non_dom",
        )
        item = store.unique_findings()[0]
        self.assertEqual(item.primary.status, "confirmed")
        self.assertEqual(item.primary.title, "t1")

    def test_select_canary_preserves_compact_placeholder_length(self) -> None:
        from loop_pentest import Finding
        from loop_pentest.verifiers.xss_verifier import _parse_request, _select_canary

        short_finding = Finding(
            vuln_type="XSS",
            severity="high",
            endpoint="http://127.0.0.1/r12/vuln",
            parameter="q",
            title="short",
            evidence="",
            repro_request="GET /r12/vuln?q=%3Csvg%20onload%3Dalert('xss_can_')%3E",
            model_id="m",
            round_idx=1,
            evidence_marker="xss_can_",
        )
        short_repro = _parse_request(short_finding.repro_request, short_finding, {"http://127.0.0.1"})
        assert short_repro is not None
        short_canary = _select_canary(short_repro, short_finding)
        self.assertTrue(short_canary.startswith("c_"))
        self.assertEqual(len(short_canary), 6)

        long_finding = Finding(
            vuln_type="XSS",
            severity="high",
            endpoint="http://127.0.0.1/r1/vuln",
            parameter="q",
            title="long",
            evidence="",
            repro_request="GET /r1/vuln?q=%3Cscript%3Ewindow.__xss_canary__%3D'xss_can_00000000'%3C%2Fscript%3E",
            model_id="m",
            round_idx=1,
            evidence_marker="xss_can_00000000",
        )
        long_repro = _parse_request(long_finding.repro_request, long_finding, {"http://127.0.0.1"})
        assert long_repro is not None
        long_canary = _select_canary(long_repro, long_finding)
        self.assertTrue(long_canary.startswith("xss_can_"))
        self.assertEqual(len(long_canary), 16)

    def test_stage_a_numeric_short_canary_structure_fallbacks_and_truncation(self) -> None:
        from loop_pentest import Finding
        from loop_pentest.verifiers.xss_verifier import (
            _fallback_payloads,
            _looks_truncated,
            _parse_request,
            _select_canary,
        )

        # Unquoted numeric short placeholder stays numeric (no JS ReferenceError).
        num_finding = Finding(
            vuln_type="XSS",
            severity="high",
            endpoint="http://127.0.0.1/r12/vuln",
            parameter="q",
            title="num",
            evidence="",
            repro_request="GET /r12/vuln?q=%3Csvg%20onload%3Dalert(123456)%3E",
            model_id="m",
            round_idx=1,
            evidence_marker="123456",
        )
        num_repro = _parse_request(num_finding.repro_request, num_finding, {"http://127.0.0.1"})
        assert num_repro is not None
        num_canary = _select_canary(num_repro, num_finding)
        self.assertTrue(num_canary.isdigit(), num_canary)
        self.assertEqual(len(num_canary), 6)
        self.assertNotEqual(num_canary, "123456")

        # Comment breakout fallback preserves `-->` prefix (R8).
        comment_fbs = _fallback_payloads("xss_can_12345678", "--><img src=x onerror=alert(1)>")
        self.assertTrue(all(fb.startswith("-->") for fb in comment_fbs))

        # Entity-encoded paren fallback avoids literal `()` (R11).
        entity_fbs = _fallback_payloads("xss_can_12345678", "<img src=x onerror=alert&#40;'1'&#41;>")
        self.assertTrue(all("&#40;" in fb and "(" not in fb for fb in entity_fbs))

        # Truncation detection triggers on raw prefix, not on HTML-escaped output (R12).
        full = "<svg onload=alert('xss_can_12345678')>"
        self.assertTrue(_looks_truncated(f"<div>{full[:30]}</div>", full))
        self.assertFalse(_looks_truncated(f"<div>{full}</div>", full))
        self.assertFalse(
            _looks_truncated("<div>&lt;svg onload=alert(&#x27;xss_can_12345678&#x27;)&gt;</div>", full)
        )

    def test_stage_b_multi_param_external_js_template_and_priority(self) -> None:
        from loop_pentest.models import TrafficSample
        from loop_pentest.xss_probe import probe_sample_for_xss, route_template_for
        from loop_pentest.guardrail import ObservedExchange

        self.assertEqual(route_template_for("http://127.0.0.1/items/42/comments"), "/items/{id}/comments")
        self.assertEqual(
            route_template_for("http://127.0.0.1/u/550e8400-e29b-41d4-a716-446655440000"),
            "/u/{uuid}",
        )
        # Opaque short hex blind aliases must NOT be collapsed.
        self.assertEqual(route_template_for("http://127.0.0.1/x/a1b2c3d4"), "/x/a1b2c3d4")

        seen_urls: list[str] = []

        class SpaRequester:
            def send(self, method: str, url: str, body: str = "", headers: dict[str, str] | None = None):
                ex = self.send_detailed(method, url, body, headers=headers)
                return ex.status, ex.response_body

            def send_detailed(self, method: str, url: str, body: str = "", headers: dict[str, str] | None = None):
                seen_urls.append(url)
                if url.endswith("/static/app.js"):
                    return ObservedExchange(
                        method="GET",
                        url=url,
                        request_body="",
                        status=200,
                        response_body="const q = new URLSearchParams(location.search).get('q'); el.innerHTML = q;",
                        response_headers={"content-type": "application/javascript"},
                    )
                from urllib.parse import parse_qs, urlsplit
                qs = parse_qs(urlsplit(url).query)
                second = qs.get("p2", [""])[0]
                return ObservedExchange(
                    method="GET",
                    url=url,
                    request_body="",
                    status=200,
                    response_body=(
                        f'<html><div id="app">{second}</div>'
                        '<script src="/static/app.js"></script>'
                        '<script src="https://cdn.example.com/tracker.js"></script></html>'
                    ),
                    response_headers={"content-type": "text/html; charset=utf-8"},
                )

        obs = probe_sample_for_xss(
            TrafficSample("s1", "GET", "http://127.0.0.1:8080/items/123?p1=a&p2=b"),
            SpaRequester(),
        )
        assert obs is not None
        self.assertEqual(obs.route_template, "/items/{id}")
        self.assertEqual(obs.priority, "high")
        self.assertEqual(obs.parameter, "p2")
        self.assertTrue(obs.reflected)
        self.assertEqual(len(obs.param_results), 2)
        self.assertFalse(obs.param_results[0].reflected)
        self.assertTrue(obs.param_results[1].reflected)
        self.assertEqual(len(obs.external_js), 1)
        self.assertIn("URLSearchParams", obs.external_js[0].sources)
        self.assertIn("innerHTML", obs.external_js[0].sinks)
        # Cross-origin tracker script must NOT be fetched.
        self.assertFalse(any("cdn.example.com" in u for u in seen_urls))
        rendered = obs.format_for_prompt()
        self.assertIn("Template: /items/{id}", rendered)
        self.assertIn("Priority: high", rendered)
        self.assertIn("External JS (/static/app.js)", rendered)

    def test_verifier_post_compound_fragment_noise_and_timeout_fixes(self) -> None:
        from loop_pentest import Finding
        from loop_pentest.verifiers.xss_verifier import (
            XssVerifier,
            _BrowserObservation,
            _fallback_payloads,
            _materialize_request,
            _parse_compound_request,
            _parse_request,
        )
        from loop_pentest.verifiers.base import VerifyResult

        base = {"http://192.168.111.20"}
        f = Finding(
            vuln_type="XSS",
            severity="high",
            endpoint="http://192.168.111.20/level23/index.php",
            parameter="comment",
            title="t",
            evidence="",
            repro_request='POST /level23/comment.php with {"author":"a","comment":"<img src=x onerror=alert(\'xss_can_11223344\')>"} then GET /level23/index.php',
            model_id="m",
            round_idx=1,
            evidence_marker="xss_can_11223344",
            stored=True,
        )
        setup, read = _parse_compound_request(f.repro_request, f, base)
        assert setup is not None and read is not None
        self.assertEqual(setup.method, "POST")
        self.assertEqual(setup.url, "http://192.168.111.20/level23/comment.php")
        self.assertTrue(setup.body.startswith('{"author"'))
        self.assertEqual(read.method, "GET")
        self.assertEqual(read.url, "http://192.168.111.20/level23/index.php")

        # Parenthetical Content-Type + `body:` prefix (L42) and `with body` (L3/L27/L29).
        p42 = _parse_request(
            "POST /level42/index.php (Content-Type: application/x-www-form-urlencoded) body: username=<img src=x>&password=x",
            f,
            base,
        )
        assert p42 is not None
        self.assertEqual(p42.body, "username=<img src=x>&password=x")

        p29 = _parse_request(
            "POST /level29/index.php with body author=a&text=%3Csvg%3E",
            f,
            base,
        )
        assert p29 is not None
        self.assertEqual(p29.body, "author=a&text=%3Csvg%3E")

        # Raw URL fragment mutation (L12).
        frag_finding = Finding(
            vuln_type="XSS",
            severity="high",
            endpoint="http://192.168.111.20/level12/index.php",
            parameter="hash",
            title="frag",
            evidence="",
            repro_request="GET /level12/index.php#<img src=x onerror=alert('xss_can_7b1c4e90')>",
            model_id="m",
            round_idx=1,
            evidence_marker="xss_can_7b1c4e90",
        )
        frag_req = _parse_request(frag_finding.repro_request, frag_finding, base)
        assert frag_req is not None
        ctrl_frag = _materialize_request(frag_req, frag_finding, "ctrl_1234", control=True)
        pay_frag = _materialize_request(frag_req, frag_finding, "xss_can_deadbeef", control=False)
        self.assertTrue(ctrl_frag.url.endswith("#ctrl_1234"))
        self.assertIn("xss_can_deadbeef", pay_frag.url)
        self.assertNotIn("7b1c4e90", pay_frag.url)

        # Backtick template fallback preservation (L33).
        bt_fbs = _fallback_payloads("xss_can_12345678", "'-alert`xss_can_12345678`-'")
        self.assertTrue(any("alert`xss_can_12345678`" in fb for fb in bt_fbs))

        # Benign console echo in control does not mask stronger dialog/DOM execution (L14/L21).
        ctrl_console = _BrowserObservation(triggered=True, consoles=["query=ctrl_aaaa"])
        pay_dialog = _BrowserObservation(triggered=True, dialogs=["xss_can_bbbb"])
        self.assertFalse(
            XssVerifier._has_matching_control_noise(ctrl_console, "ctrl_aaaa", pay_dialog, "xss_can_bbbb")
        )
        # Same-channel console noise or DOM marker noise still fails closed.
        pay_console = _BrowserObservation(triggered=True, consoles=["xss_can_bbbb"])
        self.assertTrue(
            XssVerifier._has_matching_control_noise(ctrl_console, "ctrl_aaaa", pay_console, "xss_can_bbbb")
        )
        ctrl_dom = _BrowserObservation(triggered=True, dom_marker="ctrl_aaaa")
        self.assertTrue(
            XssVerifier._has_matching_control_noise(ctrl_dom, "ctrl_aaaa", pay_dialog, "xss_can_bbbb")
        )

        # Navigation timeout never falsely degrades to negative/html_escape (L45).
        v = XssVerifier()
        l1_neg = VerifyResult(
            status="negative",
            layer="L1_http",
            canary="xss_can_12345678",
            control_triggered=False,
            payload_triggered=False,
            block_layer="html_escape",
            reason="escaped",
            raw_evidence="raw",
        )
        degraded = v._degrade_to_l1(
            l1_neg,
            finding=f,
            requester=None,  # type: ignore[arg-type]
            allowed_hosts=("192.168.111.20",),
            canary="xss_can_12345678",
            control_token="ctrl_1234",
            repro=read,
            setup=setup,
            error=RuntimeError("payload=navigation_error:TimeoutError:Page.goto: Timeout 8000ms exceeded"),
        )
        self.assertEqual(degraded.status, "candidate")
        self.assertEqual(degraded.block_layer, "env_unavailable")

    def test_xss_probe_skips_external_js_on_json_response(self) -> None:
        from loop_pentest.guardrail import ObservedExchange
        from loop_pentest.models import TrafficSample
        from loop_pentest.xss_probe import probe_sample_for_xss

        calls: list[str] = []

        class _JsonRequester:
            def send_detailed(self, method: str, url: str, body: str = "", headers=None):
                calls.append(url)
                return ObservedExchange(
                    method=method,
                    url=url,
                    status=200,
                    request_body=body,
                    response_body='{"html":"<script src=\\"/app.js\\"></script>"}',
                    response_headers={"Content-Type": "application/json; charset=utf-8"},
                )

        sample = TrafficSample(sample_id="j1", method="GET", url="http://127.0.0.1/api/search?q=hi")
        obs = probe_sample_for_xss(sample, _JsonRequester())
        assert obs is not None
        self.assertEqual(len(calls), 1)
        self.assertEqual(obs.external_js, ())
        self.assertEqual(obs.priority, "low")
        self.assertIn("Fast path:", obs.format_for_prompt())


if __name__ == "__main__":
    unittest.main()
