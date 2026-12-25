"""Tests for local Pi CLI adapter, JSONL parser, HTTP guardrail proxy, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from benchmarks.local_lab import LocalLabServer
from loop_pentest import (
    DualLoopOrchestrator,
    ExternalAttackSurface,
    FindingStore,
    GuardrailGateway,
    GuardrailHttpProxy,
    ModelScheduleItem,
    PiCliConfig,
    PiCliRuntime,
    ScopePolicy,
    TrafficSample,
    UrllibTransport,
)
from loop_pentest.cli import main as cli_main
from loop_pentest.cli import parse_model_schedule
from loop_pentest.pi_runtime import parse_pi_json_stream, resolve_pi_command_prefix


def _fake_pi_jsonl_output() -> str:
    events = [
        {"type": "session", "id": "ephemeral"},
        {"type": "tool_execution_start", "toolName": "powershell"},
        {"type": "tool_execution_end", "toolName": "powershell"},
        {"type": "tool_execution_start", "toolName": "powershell"},
        {"type": "tool_execution_end", "toolName": "powershell"},
        {"type": "tool_execution_start", "toolName": "powershell"},
        {"type": "tool_execution_end", "toolName": "powershell"},
        {
            "type": "message_end",
            "message": {
                "role": "assistant",
                "usage": {
                    "input": 2000,
                    "output": 250,
                    "cacheRead": 1800,
                    "cacheWrite": 100,
                    "totalTokens": 2250,
                },
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Completed probing.\n```json\n"
                            + json.dumps(
                                {
                                    "delta": {
                                        "endpoints": ["/api/v2/export"],
                                        "parameters": {"/api/v2/export": ["file"]},
                                        "auth_notes": ["anonymous allowed"],
                                        "tech_hints": ["python-http"],
                                    },
                                    "findings": [
                                        {
                                            "vuln_type": "IDOR",
                                            "severity": "medium",
                                            "endpoint": "/api/v1/profile",
                                            "parameter": "id",
                                            "title": "Profile IDOR",
                                            "evidence": "ssn_last4 leaked",
                                            "repro_request": "GET /api/v1/profile?id=2",
                                        }
                                    ],
                                    "coverage_notes": "checked profile and export",
                                    "negative_conclusions": ["/api/v1/health looks fine"],
                                }
                            )
                            + "\n```"
                        ),
                    }
                ],
            },
        },
    ]
    return "\n".join(json.dumps(e) for e in events)


class TestPiRuntimeAndProxy(unittest.TestCase):
    def test_command_builder_and_jsonl_parsing(self) -> None:
        captured_cmds: list[list[str]] = []
        captured_envs: list[dict[str, str]] = []

        def fake_runner(cmd, **kwargs):
            captured_cmds.append(cmd)
            captured_envs.append(kwargs["env"])
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=_fake_pi_jsonl_output(),
                stderr="",
            )

        runtime = PiCliRuntime(
            config=PiCliConfig(
                executable="pi.cmd",
                skill_paths=("./skills/pentest.md",),
                proxy_url="http://127.0.0.1:18080",
            ),
            runner=fake_runner,
        )
        gateway = GuardrailGateway(
            policy=ScopePolicy(allowed_hosts=("127.0.0.1",), blocked_ports=(4000,)),
            transport=lambda m, u, b: (200, "ok"),
        )
        surface = ExternalAttackSurface(target_name="lab")
        findings = FindingStore()

        orchestrator = DualLoopOrchestrator(
            runtime=runtime,
            guardrail=gateway,
            surface=surface,
            findings=findings,
            max_captain_retries=1,
        )
        metrics = orchestrator.run(
            samples=[TrafficSample("s1", "GET", "http://127.0.0.1:9000/api/v1/profile?id=1")],
            schedule=[ModelScheduleItem("deepseek/deepseek-chat", 2)],
        )

        self.assertEqual(metrics.total_outer_rounds, 2)
        self.assertEqual(metrics.unique_findings, 1)
        self.assertEqual(len(runtime.run_records), 2)
        self.assertEqual(runtime.run_records[0].usage.cache_read_tokens, 1800)
        self.assertEqual(runtime.run_records[0].tool_executions, 3)

        cmd0 = captured_cmds[0]
        self.assertIn("--mode", cmd0)
        self.assertIn("json", cmd0)
        self.assertIn("--no-session", cmd0)
        self.assertIn("--no-builtin-tools", cmd0)
        self.assertIn("--extension", cmd0)
        self.assertIn("http_probe", cmd0)
        self.assertIn("--skill", cmd0)
        # Default guarded-extension mode leaves HTTP_PROXY untouched so local LLM gateways never collide.
        self.assertEqual(captured_envs[0]["PENTEST_PROXY"], "http://127.0.0.1:18080")

        # Negative conclusions from round 1 must not appear in round 2 prompt.
        round2_prompt = captured_cmds[1][-1]
        self.assertIn("/api/v2/export", round2_prompt)
        self.assertNotIn("looks fine", round2_prompt)

        # Shell mode still sets HTTP_PROXY/HTTPS_PROXY + NO_PROXY when requested.
        shell_runtime = PiCliRuntime(
            config=PiCliConfig(
                tool_mode="shell",
                proxy_url="http://127.0.0.1:18080",
                no_proxy_hosts=("llm-gw.local",),
            )
        )
        shell_env = shell_runtime.build_env()
        self.assertEqual(shell_env["HTTP_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(shell_env["NO_PROXY"], "llm-gw.local")

    def test_parse_pi_json_stream_handles_empty_or_invalid_lines(self) -> None:
        text, tools, usage = parse_pi_json_stream("not-json\n{\"type\":\"tool_execution_end\"}\n")
        self.assertEqual(text, "")
        self.assertEqual(tools, 1)
        self.assertEqual(usage.total_tokens, 0)

    def test_timeout_returns_partial_report_without_crashing(self) -> None:
        def timeout_runner(cmd, **kwargs):
            raise subprocess.TimeoutExpired(
                cmd=cmd,
                timeout=1.0,
                output=b'{"type":"tool_execution_end"}\n{"type":"tool_execution_end"}\n',
                stderr=b"",
            )

        rt = PiCliRuntime(
            config=PiCliConfig(executable="pi.cmd", timeout_seconds=1.0),
            runner=timeout_runner,
        )
        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), lambda m, u, b: (200, "ok"))
        report = rt.run_worker(
            model_id="magpie/auto/deepseek-v4.1-flash",
            sample=TrafficSample("s1", "GET", "http://127.0.0.1:8080/health"),
            clean_surface_prompt="# Surface",
            round_idx=1,
            followup_hint="",
            requester=gw,
        )
        self.assertEqual(report.probes_executed, 2)
        self.assertIn("timed out", report.coverage_notes)
        self.assertEqual(rt.run_records[0].returncode, -1)

    @patch.dict(
        os.environ,
        {
            "NO_PROXY": "",
            "no_proxy": "",
            "HTTP_PROXY": "",
            "HTTPS_PROXY": "",
            "http_proxy": "",
            "https_proxy": "",
            "ALL_PROXY": "",
            "all_proxy": "",
        },
    )
    def test_guardrail_http_proxy_forwards_allowed_and_blocks_disallowed(self) -> None:
        with LocalLabServer() as lab:
            gateway = GuardrailGateway(
                policy=ScopePolicy(allowed_hosts=("127.0.0.1",), blocked_ports=(4000,), max_qps=50),
                transport=UrllibTransport(),
            )
            with GuardrailHttpProxy(gateway=gateway) as proxy:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy.proxy_url})
                )

                # Allowed request goes through proxy -> gateway -> LocalLabServer.
                with opener.open(f"{lab.base_url}/api/v1/profile?id=2", timeout=3.0) as resp:
                    self.assertEqual(resp.status, 200)
                    body = resp.read().decode("utf-8")
                    self.assertIn("ssn_last4", body)

                # Blocked HTTP DELETE returns 403 from proxy.
                del_req = urllib.request.Request(f"{lab.base_url}/api/v1/users/all", method="DELETE")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(del_req, timeout=3.0)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

                # Local LLM gateway port (4000 on same 127.0.0.1) returns 403.
                with self.assertRaises(urllib.error.HTTPError) as ctx_port:
                    opener.open("http://127.0.0.1:4000/v1/chat/completions", timeout=3.0)
                self.assertEqual(ctx_port.exception.code, 403)
                ctx_port.exception.close()

                # Out-of-scope host returns 403 without leaving localhost.
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    opener.open("http://evil.example.org/admin", timeout=3.0)
                self.assertEqual(ctx2.exception.code, 403)
                ctx2.exception.close()

            blocked_count = sum(1 for entry in gateway.audit_log if not entry.allowed)
            self.assertEqual(blocked_count, 3)

    def test_cli_schedule_parser_and_dry_run(self) -> None:
        prefix = resolve_pi_command_prefix()
        self.assertTrue(any(part.endswith("cli.js") for part in prefix) or len(prefix) == 1)
        schedule = parse_model_schedule("deepseek/deepseek-chat:3,zai/glm-4.5:2")
        self.assertEqual(len(schedule), 2)
        self.assertEqual(schedule[0].rounds, 3)
        self.assertEqual(schedule[1].model_id, "zai/glm-4.5")

        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--url",
                        "http://127.0.0.1:8080/api/v1/health",
                        "--models",
                        "deepseek/deepseek-chat:2",
                        "--out-dir",
                        tmpdir,
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("[DRY-RUN] sample=url-1 harness=pi model=deepseek/deepseek-chat rounds=2", buf.getvalue())

    def test_pi_runtime_auto_spins_ephemeral_proxy_for_scoped_gateway(self) -> None:
        seen_proxies: list[str] = []

        def fake_runner(cmd, **kwargs):
            seen_proxies.append(kwargs["env"]["PENTEST_PROXY"])
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=_fake_pi_jsonl_output(), stderr="")

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), lambda m, u, b: (200, "ok"))
        scoped = gw.new_round_scope()
        rt = PiCliRuntime(config=PiCliConfig(executable="pi.cmd", proxy_url=None), runner=fake_runner)
        rt.run_worker(
            model_id="deepseek/deepseek-chat",
            sample=TrafficSample("s1", "GET", "http://127.0.0.1:8080/health"),
            clean_surface_prompt="# Surface",
            round_idx=1,
            followup_hint="",
            requester=scoped,
        )
        self.assertEqual(len(seen_proxies), 1)
        self.assertTrue(seen_proxies[0].startswith("http://127.0.0.1:"))


if __name__ == "__main__":
    unittest.main()
