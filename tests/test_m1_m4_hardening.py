"""Regression tests covering M1-M4 hardening: defaults, proxy reuse, forms, redaction, MCP."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from loop_pentest import (
    DualLoopOrchestrator,
    ExternalAttackSurface,
    Finding,
    FindingStore,
    FlowStore,
    GuardrailGateway,
    GuardrailHttpProxy,
    ModelScheduleItem,
    PiCliConfig,
    PiCliRuntime,
    ScopePolicy,
    TrafficSample,
    WorkerReport,
)
from loop_pentest.cli import DEFAULT_MODEL_SCHEDULE, parse_model_schedule, validate_min_rounds
from loop_pentest.guardrail import ObservedExchange
from loop_pentest.observer import detect_session_expiry, extract_traffic_delta
from loop_pentest.state import redact_secrets, save_markdown_report, save_state_artifacts
from loop_pentest.t3_bridge import format_merge_back_markdown


class TestM1ToM4Hardening(unittest.TestCase):
    def test_m1_default_five_round_schedule_and_min_rounds_check(self) -> None:
        schedule = parse_model_schedule(DEFAULT_MODEL_SCHEDULE)
        self.assertEqual(validate_min_rounds(schedule, 5), 5)
        self.assertTrue(any(item.model_id.startswith("pi@") for item in schedule))
        self.assertTrue(any(item.model_id.startswith("omo@") for item in schedule))
        with self.assertRaises(ValueError):
            validate_min_rounds([ModelScheduleItem("pi@m1", 2)], 5)

    def test_m2_shared_proxy_scope_dispatch_and_html_summary_budget(self) -> None:
        captured_headers: list[dict[str, str]] = []

        def fake_transport(method: str, url: str, body: str, headers: dict[str, str]) -> tuple[int, str]:
            captured_headers.append(dict(headers))
            big_html = (
                "<html><head><script>" + ("var x=1;" * 900) + "</script></head>"
                "<body><form action='/account/update'><input name='csrf_token'>"
                "<input name='email'></form><p>" + ("ok " * 600) + "</p></body></html>"
            )
            return 200, big_html

        gateway = GuardrailGateway(
            policy=ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=50),
            transport=fake_transport,
        )
        scoped = gateway.new_round_scope()

        with GuardrailHttpProxy(gateway) as shared_proxy:
            def runner_fn(cmd, **kwargs):
                env = kwargs["env"]
                self.assertEqual(env["PENTEST_PROXY"], shared_proxy.proxy_url)
                self.assertEqual(env["PENTEST_SCOPE_ID"], scoped.scope_id)

                node_code = """
import registerExt from "./loop_pentest/pi_extensions/http_probe.mjs";
const tools = new Map();
registerExt({ registerTool(def) { tools.set(def.name, def); } });
const res = await tools.get("http_probe").execute("1", {
  method: "GET",
  url: "http://127.0.0.1:9999/account",
  session_id: "member"
});
console.log(res.content[0].text);
"""
                out = subprocess.run(
                    ["node", "--input-type=module", "-e", node_code],
                    cwd="e:\\ai\\gemini",
                    env={
                        **env,
                        "PENTEST_MAX_BODY_CHARS": "400",
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                self.assertIn("[HTML summary: forms=/account/update | inputs=csrf_token,email]", out.stdout)
                self.assertLess(len(out.stdout), 900)
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=json.dumps({"type": "message_end", "message": {"role": "assistant", "content": []}}),
                    stderr="",
                )

            rt = PiCliRuntime(
                config=PiCliConfig(executable="pi.cmd", proxy_url=shared_proxy.proxy_url),
                runner=runner_fn,
                shared_proxy=shared_proxy,
            )
            rt.run_worker(
                model_id="magpie/auto/deepseek-v4.1-flash",
                sample=TrafficSample("s1", "GET", "http://127.0.0.1:9999/account", role="member"),
                clean_surface_prompt="# Surface",
                round_idx=1,
                followup_hint="",
                requester=scoped,
            )

        self.assertEqual(len(scoped.round_exchanges), 1)
        self.assertEqual(len(captured_headers), 1)
        lowered = {k.lower() for k in captured_headers[0]}
        self.assertNotIn("x-pentest-scope", lowered)
        self.assertNotIn("x-pentest-session", lowered)

    def test_m2_timeout_preserves_recovered_probe_count(self) -> None:
        def timeout_runner(cmd, **kwargs):
            partial = "\n".join(
                [
                    json.dumps({"type": "tool_execution_end", "toolName": "http_probe"}),
                    json.dumps({"type": "tool_execution_end", "toolName": "http_probe"}),
                    json.dumps(
                        {
                            "type": "message_end",
                            "message": {
                                "role": "assistant",
                                "content": [{"type": "text", "text": "still inspecting..."}],
                            },
                        }
                    ),
                ]
            )
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5.0, output=partial.encode("utf-8"), stderr=b"")

        rt = PiCliRuntime(
            config=PiCliConfig(executable="pi.cmd", proxy_url="http://127.0.0.1:9999", timeout_seconds=5.0),
            runner=timeout_runner,
        )
        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), lambda m, u, b: (200, "ok"))
        report = rt.run_worker(
            model_id="m1",
            sample=TrafficSample("s1", "GET", "http://127.0.0.1:8080/x"),
            clean_surface_prompt="# Surface",
            round_idx=1,
            followup_hint="",
            requester=gw,
        )
        self.assertEqual(report.probes_executed, 2)
        self.assertIn("timed out", report.coverage_notes)

    def test_m3_html_form_extraction_session_expiry_and_secret_redaction(self) -> None:
        exchanges = [
            ObservedExchange(
                method="POST",
                url="http://127.0.0.1:8080/settings",
                request_body="email=alice@example.com&role=member",
                status=200,
                response_body=(
                    '<form action="/settings/password">'
                    '<input type="hidden" name="user_token" value="tok123">'
                    '<input type="password" name="new_pw">'
                    "</form>"
                ),
            )
        ]
        delta = extract_traffic_delta(exchanges)
        self.assertIn("/settings/password", delta.endpoints)
        self.assertIn("email", delta.parameters["/settings"])
        self.assertIn("role", delta.parameters["/settings"])
        self.assertIn("user_token", delta.parameters["/settings/password"])

        # Expired session stops remaining rounds cleanly.
        member_sample = TrafficSample("s1", "GET", "http://127.0.0.1:8080/orders", role="member")
        self.assertIsNone(detect_session_expiry(exchanges, TrafficSample("s0", "GET", "http://127.0.0.1:8080/orders")))

        class ExpiredRuntime:
            def __init__(self) -> None:
                self.calls = 0

            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                self.calls += 1
                requester.send("GET", sample.url)
                return WorkerReport(probes_executed=1)

        rt = ExpiredRuntime()
        gw = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",)),
            lambda m, u, b: (302, '<form action="/login"><input type="password" name="pw"></form>'),
        )
        orch = DualLoopOrchestrator(
            runtime=rt,
            guardrail=gw,
            surface=ExternalAttackSurface("127.0.0.1"),
            findings=FindingStore(),
            max_captain_retries=2,
            verify_pocs=False,
        )
        metrics = orch.run(
            samples=[member_sample],
            schedule=[ModelScheduleItem("m1", 3), ModelScheduleItem("m2", 2)],
        )
        self.assertIn("member", metrics.expired_sessions)
        self.assertEqual(rt.calls, 1)

        # Redact cookies / bearer tokens across persisted artifacts.
        flow_store = FlowStore()
        flow_store.add_flow(
            method="GET",
            url="http://127.0.0.1:8080/orders",
            session_id="member",
            headers={"Authorization": "Bearer super-secret-jwt", "Cookie": "PHPSESSID=xyz123"},
            body="token=abc",
            response_status=200,
            response_body="Authorization: Bearer leaked-in-body PHPSESSID=secret999",
        )
        findings = FindingStore()
        _, key = findings.add(
            Finding(
                "InfoLeak",
                "high",
                "/orders",
                "id",
                "Leaks Bearer tok-abc",
                "Cookie: PHPSESSID=secret999",
                "GET /orders?PHPSESSID=secret999",
                "m1",
                1,
            )
        )
        findings.mark_verification(key, verified=True, note="ok")
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            flow_store.save_json(out / "flows.json")
            save_state_artifacts(out, ExternalAttackSurface("127.0.0.1"), findings)
            save_markdown_report(out, ExternalAttackSurface("127.0.0.1"), findings, {"expired_sessions": metrics.expired_sessions})
            mb = format_merge_back_markdown(
                surface=ExternalAttackSurface("127.0.0.1"),
                findings=findings,
                summary={"expired_sessions": metrics.expired_sessions},
            )
            self.assertNotIn("secret999", (out / "findings.json").read_text(encoding="utf-8"))
            self.assertNotIn("secret999", (out / "report.md").read_text(encoding="utf-8"))
            self.assertNotIn("super-secret-jwt", (out / "flows.json").read_text(encoding="utf-8"))
            self.assertNotIn("tok-abc", mb)
            self.assertIn("Expired Sessions", mb)
            self.assertIn("[REDACTED]", redact_secrets("Authorization: Bearer raw-secret"))

    def test_m4_mcp_subprocess_stdio_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            msgs = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "pentest_add_hint",
                                "arguments": {"issue_dir": tmpdir, "hint": "focus authz"},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "pentest_status", "arguments": {"issue_dir": tmpdir}},
                        }
                    ),
                ]
            ) + "\n"
            proc = subprocess.run(
                ["loop-pentest-mcp"],
                input=msgs,
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            replies = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
            self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4])
            self.assertIn("focus authz", (Path(tmpdir) / "human_hints.txt").read_text(encoding="utf-8"))
            self.assertIn("pending_or_empty", replies[3]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
