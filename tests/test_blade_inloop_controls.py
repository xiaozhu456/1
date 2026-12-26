"""Tests for Step 1 blade upgrades: no-redirect transport, domain-scoped cookies,
in-loop browser_open/submit_poc proxy endpoints, mutation ledger, and --simple CLI."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from loop_pentest import Finding, GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.cli import build_arg_parser
from loop_pentest.proxy import GuardrailHttpProxy
from loop_pentest.traffic import SessionVault
from loop_pentest.verifiers.xss_verifier import _split_browser_auth


class _TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A002
        return

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/redir"):
            self._send(302, "moved", "text/plain", {"Location": "http://169.254.169.254/latest/meta-data/"})
            return
        if self.path.startswith("/app.js"):
            self._send(200, "console.log('app_loaded');", "application/javascript")
            return
        if self.path.startswith("/xss"):
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            self._send(200, f'<!doctype html><div>{qs.get("q", [""])[0]}</div><script src="/app.js"></script>')
            return
        if self.path.startswith("/auth"):
            if "sid=secret-tok" not in self.headers.get("Cookie", ""):
                self._send(401, "nope", "text/plain")
                return
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            self._send(200, f'<!doctype html><main>{qs.get("q", [""])[0]}</main>')
            return
        self._send(200, "<!doctype html>ok")

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n).decode("utf-8", errors="replace") if n else ""
        val = parse_qs(raw).get("name", [""])[0]
        self._send(200, f'<!doctype html><p>{val}</p>')


def _post_json(url: str, payload: dict) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestBladeInLoopControls(unittest.TestCase):
    def setUp(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def test_transport_does_not_auto_follow_cross_origin_redirect(self) -> None:
        t = UrllibTransport(timeout_seconds=3.0)
        status, _body, headers = t.send_detailed("GET", f"{self.base_url}/redir")
        self.assertEqual(status, 302)
        self.assertIn("169.254.169.254", headers.get("location", ""))

    def test_split_browser_auth_scopes_cookies_by_origin(self) -> None:
        vault = SessionVault()
        vault.register("admin", headers={"X-Auth": "abc"}, cookies={"sid": "secret-tok"})
        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), UrllibTransport(), session_vault=vault)
        f = Finding("XSS", "high", f"{self.base_url}/auth", "q", "t", "", f"GET {self.base_url}/auth", "m", 1, session_id="admin")
        headers, cookies = _split_browser_auth(f, gw, f"{self.base_url}/auth")
        self.assertNotIn("Cookie", headers)
        self.assertNotIn("cookie", headers)
        self.assertEqual(headers.get("X-Auth"), "abc")
        self.assertEqual(cookies, [{"name": "sid", "value": "secret-tok", "url": self.base_url}])

    def test_proxy_browser_open_submit_poc_scope_and_ledger(self) -> None:
        vault = SessionVault()
        vault.register("admin", cookies={"sid": "secret-tok"})
        gw = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
            session_vault=vault,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            ledger = Path(tmpdir) / "created_resources.jsonl"
            with GuardrailHttpProxy(gw, ledger_path=ledger) as proxy:
                # 1) Out-of-scope browser_open blocked.
                code, blocked = _post_json(
                    f"{proxy.proxy_url}/__pentest__/browser_open",
                    {"url": "http://example.invalid/"},
                )
                self.assertEqual(code, 403)
                self.assertEqual(blocked.get("error"), "blocked_by_guardrail")

                # 2) Authenticated browser_open returns DOM + console + external script.
                code, obs = _post_json(
                    f"{proxy.proxy_url}/__pentest__/browser_open",
                    {"url": f"{self.base_url}/auth?q=hello_auth", "session_id": "admin"},
                )
                self.assertEqual(code, 200)
                self.assertEqual(obs["status"], 200)
                self.assertIn("hello_auth", obs["dom_snippet"])

                code, obs_js = _post_json(
                    f"{proxy.proxy_url}/__pentest__/browser_open",
                    {"url": f"{self.base_url}/xss?q=hi"},
                )
                self.assertEqual(code, 200)
                self.assertTrue(any("app_loaded" in c for c in obs_js["consoles"]))
                self.assertTrue(any(u.endswith("/app.js") for u in obs_js["external_scripts"]))

                # 3) In-loop structured submit_poc confirms both GET and POST XSS immediately.
                code, vr_get = _post_json(
                    f"{proxy.proxy_url}/__pentest__/submit_poc",
                    {
                        "vuln_type": "XSS",
                        "endpoint": f"{self.base_url}/auth",
                        "parameter": "q",
                        "session_id": "admin",
                        "canary_marker": "xss_can_11223344",
                        "read_request": {
                            "method": "GET",
                            "url": f"{self.base_url}/auth?q=%3Cimg%20src=x%20onerror=alert('xss_can_11223344')%3E",
                        },
                    },
                )
                self.assertEqual(code, 200)
                self.assertEqual(vr_get["status"], "confirmed", vr_get)

                code, vr_post = _post_json(
                    f"{proxy.proxy_url}/__pentest__/submit_poc",
                    {
                        "vuln_type": "XSS",
                        "endpoint": f"{self.base_url}/submit",
                        "parameter": "name",
                        "canary_marker": "xss_can_55667788",
                        "read_request": {
                            "method": "POST",
                            "url": f"{self.base_url}/submit",
                            "body": "name=<img src=x onerror=alert('xss_can_55667788')>",
                        },
                    },
                )
                self.assertEqual(code, 200)
                self.assertEqual(vr_post["status"], "confirmed", vr_post)

                # 4) Forwarding a mutation through proxy appends to created_resources.jsonl.
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.proxy_url}))
                req = urllib.request.Request(
                    f"{self.base_url}/submit",
                    data=b"name=ledger_test",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    method="POST",
                )
                with opener.open(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                self.assertTrue(ledger.is_file())
                lines = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
                self.assertTrue(any(item["method"] == "POST" and "/submit" in item["url"] for item in lines))
                # 5) All browser_open + submit_poc calls reused a single Chromium launch.
                self.assertEqual(proxy.browser_launch_count, 1)

    def test_cli_simple_flag_parses(self) -> None:
        args = build_arg_parser().parse_args(["--url", "http://127.0.0.1/", "--simple"])
        self.assertTrue(args.simple)

    def test_pi_runtime_enables_browser_open_and_submit_poc_for_xss_profile(self) -> None:
        from loop_pentest.pi_runtime import PiCliConfig, PiCliRuntime

        rt_xss = PiCliRuntime(PiCliConfig(tool_mode="guarded-extension", profile="xss"))
        cmd_xss = rt_xss.build_command(model_id="m", user_prompt="hi")
        idx = cmd_xss.index("--tools")
        self.assertEqual(cmd_xss[idx + 1], "http_probe,browser_open,submit_poc")

        rt_xss_flows = PiCliRuntime(
            PiCliConfig(tool_mode="guarded-extension", profile="xss", flows_file="flows.json")
        )
        cmd_xss_flows = rt_xss_flows.build_command(model_id="m", user_prompt="hi")
        idx_f = cmd_xss_flows.index("--tools")
        self.assertEqual(cmd_xss_flows[idx_f + 1], "http_probe,get_flow_detail,replay_flow,browser_open,submit_poc")

        rt_generic = PiCliRuntime(PiCliConfig(tool_mode="guarded-extension"))
        cmd_generic = rt_generic.build_command(model_id="m", user_prompt="hi")
        idx_g = cmd_generic.index("--tools")
        self.assertEqual(cmd_generic[idx_g + 1], "http_probe")

    def test_inloop_confirmed_survives_worker_timeout_and_logs_error(self) -> None:
        from loop_pentest.engine import DualLoopOrchestrator, ModelScheduleItem
        from loop_pentest.models import TrafficSample, WorkerReport
        from loop_pentest.pi_runtime import PiRunRecord, PiTokenUsage
        from loop_pentest.state import ExternalAttackSurface, FindingStore

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            confirmed_jsonl = tmp_path / "inloop_confirmed.jsonl"
            error_jsonl = tmp_path / "worker_errors.jsonl"
            rounds_jsonl = tmp_path / "rounds.jsonl"
            with GuardrailHttpProxy(gw, confirmed_path=confirmed_jsonl) as proxy:
                base_url = self.base_url

                class _TimeoutAfterSubmitRuntime:
                    def __init__(self) -> None:
                        self.run_records: list[PiRunRecord] = []

                    def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                        scope_id = getattr(requester, "scope_id", "")
                        if scope_id:
                            proxy.register_scope(scope_id, requester)
                        try:
                            req = urllib.request.Request(
                                f"{proxy.proxy_url}/__pentest__/submit_poc",
                                data=json.dumps(
                                    {
                                        "vuln_type": "XSS",
                                        "endpoint": f"{base_url}/xss",
                                        "parameter": "q",
                                        "canary_marker": "xss_can_a1b2c3d4",
                                        "read_request": {
                                            "method": "GET",
                                            "url": f"{base_url}/xss?q=%3Cimg%20src%3Dx%20onerror%3Dalert('xss_can_a1b2c3d4')%3E",
                                        },
                                    }
                                ).encode("utf-8"),
                                headers={
                                    "Content-Type": "application/json",
                                    **({"X-Pentest-Scope": scope_id} if scope_id else {}),
                                },
                                method="POST",
                            )
                            with urllib.request.urlopen(req, timeout=20) as resp:
                                body = json.loads(resp.read().decode("utf-8"))
                                assert body["status"] == "confirmed", body
                        finally:
                            if scope_id:
                                proxy.unregister_scope(scope_id)
                        self.run_records.append(
                            PiRunRecord(
                                model_id=model_id,
                                round_idx=round_idx,
                                returncode=-1,
                                tool_executions=3,
                                usage=PiTokenUsage(),
                                raw_assistant_text="",
                                sample_id=sample.sample_id,
                                timed_out=True,
                                elapsed_seconds=180.0,
                                stderr_preview="timeout Authorization: Bearer secret123",
                            )
                        )
                        return WorkerReport(probes_executed=3, coverage_notes="pi timed out after 180.0s")

                findings = FindingStore()
                orchestrator = DualLoopOrchestrator(
                    runtime=_TimeoutAfterSubmitRuntime(),
                    guardrail=gw,
                    surface=ExternalAttackSurface(target_name="127.0.0.1"),
                    findings=findings,
                    max_captain_retries=0,
                    rounds_log_path=rounds_jsonl,
                    error_log_path=error_jsonl,
                    confirmed_source=proxy,
                    artifact_dir=tmp_path,
                )
                metrics = orchestrator.run(
                    samples=[TrafficSample(sample_id="s1", method="GET", url=f"{base_url}/xss")],
                    schedule=[ModelScheduleItem(model_id="m", rounds=1)],
                )
                self.assertEqual(metrics.confirmed_findings, 1)
                self.assertEqual(metrics.verifier_pass, 1)
                self.assertEqual(metrics.tool_errors, 1)
                items = findings.unique_findings()
                self.assertEqual(len(items), 1)
                self.assertTrue(items[0].verified)
                self.assertTrue((tmp_path / items[0].primary.evidence_ref).is_file())
                self.assertTrue(confirmed_jsonl.is_file())
                err_rows = [json.loads(line) for line in error_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
                self.assertEqual(len(err_rows), 1)
                self.assertTrue(err_rows[0]["timed_out"])
                self.assertEqual(err_rows[0]["returncode"], -1)
                self.assertNotIn("secret123", err_rows[0]["stderr_preview"])
                round_rows = [json.loads(line) for line in rounds_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
                self.assertEqual(round_rows[0]["returncode"], -1)
                self.assertTrue(round_rows[0]["timed_out"])

    def test_http_probe_budget_nudge_and_hard_cap(self) -> None:
        import subprocess

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        with GuardrailHttpProxy(gw, browser_pool_size=1) as proxy:
            node_script = """
import registerExt from "./loop_pentest/pi_extensions/http_probe.mjs";
const tools = new Map();
registerExt({ registerTool(def) { tools.set(def.name, def); } });
const out = [];
for (let i = 0; i < 6; i++) {
  const res = await tools.get("http_probe").execute(String(i), { method: "GET", url: process.env.TARGET_URL });
  out.push({ text: res.content[0].text, exhausted: Boolean(res.details?.budget_exhausted) });
}
const sub = await tools.get("submit_poc").execute("s1", {
  vuln_type: "XSS",
  endpoint: process.env.TARGET_URL,
  parameter: "q",
  canary_marker: "xss_can_deadbeef",
  read_request: { method: "GET", url: process.env.TARGET_URL + "?q=alert(1)" },
});
out.push({ submit: sub.content[0].text });
console.log(JSON.stringify(out));
"""
            env = {
                "PENTEST_PROXY": proxy.proxy_url,
                "PENTEST_MAX_PROBES": "4",
                "TARGET_URL": f"{self.base_url}/xss",
                "SystemRoot": "C:\\Windows",
            }
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", node_script],
                cwd="e:\\ai\\gemini",
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=True,
            )
            results = json.loads(proc.stdout.strip())
            self.assertIn("[budget]", results[0]["text"])
            self.assertTrue(results[4]["exhausted"])
            self.assertIn("[budget_exhausted]", results[4]["text"])
            self.assertIn("canary_marker_not_present_in_request", results[6]["submit"])

    def test_proxy_browser_pool_limits_launches_and_handles_concurrent_requests(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        with GuardrailHttpProxy(gw, browser_pool_size=2) as proxy:
            def _open(_idx: int) -> int:
                code, data = _post_json(
                    f"{proxy.proxy_url}/__pentest__/browser_open",
                    {"url": f"{self.base_url}/xss?q=pool_test"},
                )
                self.assertEqual(code, 200, data)
                return code

            with ThreadPoolExecutor(max_workers=4) as pool:
                codes = list(pool.map(_open, range(4)))
            self.assertEqual(codes, [200, 200, 200, 200])
            self.assertLessEqual(proxy.browser_launch_count, 2)
            self.assertGreaterEqual(proxy.browser_launch_count, 1)

    def test_submit_poc_rejects_missing_canary_without_browser_launch(self) -> None:
        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        with GuardrailHttpProxy(gw, browser_pool_size=1) as proxy:
            code, data = _post_json(
                f"{proxy.proxy_url}/__pentest__/submit_poc",
                {
                    "vuln_type": "XSS",
                    "endpoint": f"{self.base_url}/xss",
                    "parameter": "q",
                    "canary_marker": "xss_can_missing1",
                    "read_request": {"method": "GET", "url": f"{self.base_url}/xss?q=alert(1)"},
                },
            )
            self.assertEqual(code, 200)
            self.assertEqual(data["status"], "candidate")
            self.assertEqual(data["reason"], "canary_marker_not_present_in_request")
            self.assertIn("hint", data)
            self.assertEqual(proxy.browser_launch_count, 0)

    def test_simple_mode_skips_captain_and_reuses_inloop_negative_verdict(self) -> None:
        from loop_pentest.engine import DualLoopOrchestrator, ModelScheduleItem
        from loop_pentest.models import Finding, TrafficSample, WorkerReport
        from loop_pentest.state import ExternalAttackSurface, FindingStore

        class _CountingCaptain:
            def __init__(self) -> None:
                self.calls = 0

            def review(self, **_kwargs):
                self.calls += 1
                raise AssertionError("Captain must not run when max_captain_retries == 0")

        class _FakeVerdictSource:
            def pop_confirmed(self, *, scope_id=None):
                return []

            def pop_inloop_verdicts(self, *, scope_id: str):
                return [
                    {
                        "path": "/safe",
                        "parameter": "q",
                        "repro_sig": "GET http://127.0.0.1/safe?q=xss_can_12345678",
                        "status": "negative",
                        "reason": "escaped",
                    }
                ]

        class _SingleFindingRuntime:
            run_records: list = []

            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                return WorkerReport(
                    probes_executed=2,
                    findings=[
                        Finding(
                            vuln_type="XSS",
                            severity="high",
                            endpoint="http://127.0.0.1/safe",
                            parameter="q",
                            title="cached-neg",
                            evidence="",
                            repro_request="GET http://127.0.0.1/safe?q=xss_can_12345678",
                            model_id=model_id,
                            round_idx=round_idx,
                            evidence_marker="xss_can_12345678",
                        )
                    ],
                )

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        captain = _CountingCaptain()
        findings = FindingStore()
        orchestrator = DualLoopOrchestrator(
            runtime=_SingleFindingRuntime(),
            guardrail=gw,
            surface=ExternalAttackSurface(target_name="127.0.0.1"),
            findings=findings,
            captain=captain,
            max_captain_retries=0,
            confirmed_source=_FakeVerdictSource(),
        )
        metrics = orchestrator.run(
            samples=[TrafficSample(sample_id="s1", method="GET", url="http://127.0.0.1/safe?q=1")],
            schedule=[ModelScheduleItem(model_id="m", rounds=1)],
        )
        self.assertEqual(captain.calls, 0)
        self.assertEqual(metrics.verifier_fail, 1)
        item = findings.unique_findings()[0]
        self.assertEqual(item.primary.status, "negative")
        self.assertIn("inloop_cached[negative]", item.verification_note)

    def test_plugin_spec_omits_browser_open_for_sqli_profile(self) -> None:
        from loop_pentest.pi_runtime import PiCliConfig, PiCliRuntime

        sqli_rt = PiCliRuntime(config=PiCliConfig(profile="sqli", tool_mode="guarded-extension"))
        sqli_cmd = sqli_rt.build_command(model_id="test-model", user_prompt="hi")
        sqli_tools = sqli_cmd[sqli_cmd.index("--tools") + 1]
        self.assertNotIn("browser_open", sqli_tools)
        self.assertIn("submit_poc", sqli_tools)
        self.assertEqual(sqli_rt.build_env()["PENTEST_MAX_PROBES"], "12")

        xss_rt = PiCliRuntime(config=PiCliConfig(profile="xss", tool_mode="guarded-extension"))
        xss_cmd = xss_rt.build_command(model_id="test-model", user_prompt="hi")
        xss_tools = xss_cmd[xss_cmd.index("--tools") + 1]
        self.assertIn("browser_open", xss_tools)
        self.assertIn("submit_poc", xss_tools)
        self.assertEqual(xss_rt.build_env()["PENTEST_MAX_PROBES"], "16")

    def test_submit_poc_dispatches_sqli_without_launching_chromium(self) -> None:
        from benchmarks.sqli_lab import SqliLabServer

        with SqliLabServer() as lab:
            gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000), transport=UrllibTransport())
            with GuardrailHttpProxy(gw, browser_pool_size=1) as proxy:
                code, data = _post_json(
                    f"{proxy.proxy_url}/__pentest__/submit_poc",
                    {
                        "vuln_type": "SQLi",
                        "endpoint": f"{lab.base_url}/q1/vuln?id=1",
                        "parameter": "id",
                        "read_request": {"method": "GET", "url": f"{lab.base_url}/q1/vuln?id=1"},
                    },
                )
                self.assertEqual(code, 200, data)
                self.assertEqual(data["status"], "confirmed", data)
                self.assertEqual(data["layer"], "L2_diff")
                self.assertEqual(proxy.browser_launch_count, 0)
                self.assertEqual(len(proxy.confirmed_records), 1)
                self.assertEqual(proxy.confirmed_records[0]["vuln_type"], "SQLi")

    def test_engine_reuses_inloop_verdicts_for_non_xss_types(self) -> None:
        from loop_pentest.engine import DualLoopOrchestrator, ModelScheduleItem
        from loop_pentest.models import Finding, TrafficSample, WorkerReport
        from loop_pentest.state import ExternalAttackSurface, FindingStore

        class _FakeSqliVerdictSource:
            def pop_confirmed(self, *, scope_id=None):
                return []

            def pop_inloop_verdicts(self, *, scope_id: str):
                return [
                    {
                        "path": "/q1/safe",
                        "parameter": "id",
                        "repro_sig": "GET http://127.0.0.1/q1/safe?id=1",
                        "status": "negative",
                        "reason": "parameterized",
                    }
                ]

        class _SingleSqliRuntime:
            run_records: list = []

            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                return WorkerReport(
                    probes_executed=2,
                    findings=[
                        Finding(
                            vuln_type="SQLi",
                            severity="high",
                            endpoint="http://127.0.0.1/q1/safe",
                            parameter="id",
                            title="cached-sqli-neg",
                            evidence="",
                            repro_request="GET http://127.0.0.1/q1/safe?id=1",
                            model_id=model_id,
                            round_idx=round_idx,
                        )
                    ],
                )

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        findings = FindingStore()
        orchestrator = DualLoopOrchestrator(
            runtime=_SingleSqliRuntime(),
            guardrail=gw,
            surface=ExternalAttackSurface(target_name="127.0.0.1"),
            findings=findings,
            max_captain_retries=0,
            confirmed_source=_FakeSqliVerdictSource(),
        )
        metrics = orchestrator.run(
            samples=[TrafficSample(sample_id="s1", method="GET", url="http://127.0.0.1/q1/safe?id=1")],
            schedule=[ModelScheduleItem(model_id="m", rounds=1)],
        )
        self.assertEqual(metrics.verifier_fail, 1)
        item = findings.unique_findings()[0]
        self.assertEqual(item.primary.status, "negative")
        self.assertIn("inloop_cached[negative]", item.verification_note)

    def test_pi_runtime_timeout_message_reports_effective_timeout(self) -> None:
        import subprocess
        from loop_pentest.models import TrafficSample
        from loop_pentest.pi_runtime import PiCliConfig, PiCliRuntime

        def _timeout_runner(*_args, **kwargs):
            raise subprocess.TimeoutExpired(cmd="pi", timeout=kwargs["timeout"])

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        rt = PiCliRuntime(
            config=PiCliConfig(
                profile="sqli",
                timeout_seconds=180.0,
                round_timeout_seconds=90.0,
            ),
            runner=_timeout_runner,
        )
        report = rt.run_worker(
            model_id="m",
            sample=TrafficSample(sample_id="s1", method="GET", url="http://127.0.0.1/item?id=1"),
            clean_surface_prompt="",
            round_idx=1,
            followup_hint="",
            requester=gw,
        )
        self.assertIn("105.0s", report.coverage_notes)
        self.assertNotIn("180.0s", report.coverage_notes)

    def test_enforce_min_rounds_ignores_stagnant_cutoff_and_zero_anchors(self) -> None:
        from loop_pentest.engine import DualLoopOrchestrator, ModelScheduleItem
        from loop_pentest.models import AssetDelta, BudgetPolicy, TrafficSample, WorkerReport
        from loop_pentest.pi_runtime import PiCliRuntime
        from loop_pentest.state import ExternalAttackSurface, FindingStore

        seen_models: list[str] = []
        seen_prompts: list[str] = []

        class _RecordingRuntime:
            run_records: list = []

            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                seen_models.append(model_id)
                prompt = PiCliRuntime.build_user_prompt(
                    sample=sample,
                    clean_surface_prompt=clean_surface_prompt,
                    round_idx=round_idx,
                    followup_hint=followup_hint,
                )
                seen_prompts.append(prompt)
                if round_idx == 1:
                    return WorkerReport(
                        delta=AssetDelta(parameters={"/search": {"user_id"}}),
                        negative_conclusions=["SECRET_CONCLUSION_ANCHOR"],
                    )
                return WorkerReport()

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), transport=UrllibTransport())
        orchestrator = DualLoopOrchestrator(
            runtime=_RecordingRuntime(),
            guardrail=gw,
            surface=ExternalAttackSurface(target_name="127.0.0.1"),
            findings=FindingStore(),
            max_captain_retries=0,
            budget_policy=BudgetPolicy(
                max_stagnant_rounds=3,
                max_seconds_per_sample=0.0,
                enforce_min_rounds=5,
            ),
        )
        orchestrator.run(
            samples=[TrafficSample(sample_id="s1", method="GET", url="http://127.0.0.1/search")],
            schedule=[
                ModelScheduleItem(model_id="ds", rounds=3),
                ModelScheduleItem(model_id="glm", rounds=2),
            ],
        )
        self.assertEqual(seen_models, ["ds", "ds", "ds", "glm", "glm"])
        self.assertIn("user_id", seen_prompts[1])
        for p in seen_prompts[1:]:
            self.assertIn("Independent pass:", p)
            self.assertNotIn("SECRET_CONCLUSION_ANCHOR", p)


if __name__ == "__main__":
    unittest.main()
