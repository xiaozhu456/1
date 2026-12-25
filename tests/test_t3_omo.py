"""Tests for OmO harness adapter, MultiHarnessRuntime routing, and T3Code bridge."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from loop_pentest import (
    DualLoopOrchestrator,
    ExternalAttackSurface,
    FindingStore,
    GuardrailGateway,
    ModelScheduleItem,
    MultiHarnessRuntime,
    PentestJobConfig,
    PiCliConfig,
    PiCliRuntime,
    ScopePolicy,
    TrafficSample,
    resolve_cli_command_prefix,
    run_pentest_job,
    split_harness_model,
)
from loop_pentest.cli import main as cli_main


def _fake_omo_jsonl(finding_endpoint: str, model_note: str) -> str:
    return "\n".join(
        [
            json.dumps({"type": "tool_execution_end", "toolName": "http_probe"}),
            json.dumps({"type": "tool_execution_end", "toolName": "http_probe"}),
            json.dumps({"type": "tool_execution_end", "toolName": "http_probe"}),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "usage": {"input": 1000, "output": 120, "cacheRead": 800, "totalTokens": 1120},
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"Done ({model_note}).\n```json\n"
                                    + json.dumps(
                                        {
                                            "delta": {
                                                "routes": ["http://127.0.0.1:8080"],
                                                "endpoints": [finding_endpoint],
                                                "parameters": {finding_endpoint: ["id"]},
                                            },
                                            "findings": [
                                                {
                                                    "vuln_type": "IDOR",
                                                    "severity": "high",
                                                    "endpoint": finding_endpoint,
                                                    "parameter": "id",
                                                    "title": f"IDOR via {model_note}",
                                                    "evidence": "ssn_last4",
                                                    "evidence_marker": "ssn_last4",
                                                    "repro_request": f"GET {finding_endpoint}?id=2",
                                                }
                                            ],
                                        }
                                    )
                                    + "\n```"
                                ),
                            }
                        ],
                    },
                }
            ),
        ]
    )


class TestT3AndOmoIntegration(unittest.TestCase):
    def test_omo_command_resolution_and_flags(self) -> None:
        prefix = resolve_cli_command_prefix("omo")
        self.assertTrue(any("omo" in part.lower() for part in prefix))

        rt = PiCliRuntime(
            config=PiCliConfig(
                harness="omo",
                executable="omo.cmd",
                session_dir="./omo_sessions",
                root_session_id="t3-root-001",
            )
        )
        cmd = rt.build_command(model_id="magpie/auto/glm-5.3", user_prompt="probe", round_idx=2)
        self.assertNotIn("--no-mcp", cmd)
        self.assertNotIn("--no-session", cmd)
        self.assertIn("--no-builtin-tools", cmd)
        self.assertIn("--no-extensions", cmd)
        self.assertIn("--spawned-by", cmd)
        spawn_json = json.loads(cmd[cmd.index("--spawned-by") + 1])
        self.assertEqual(spawn_json["rootSessionId"], "t3-root-001")
        self.assertEqual(spawn_json["taskId"], "loop-r2")

    def test_multi_harness_routing_pi_and_omo(self) -> None:
        self.assertEqual(split_harness_model("omo@magpie/auto/glm-5.3", "pi"), ("omo", "magpie/auto/glm-5.3"))
        self.assertEqual(split_harness_model("magpie/auto/deepseek-v4.1-flash", "pi"), ("pi", "magpie/auto/deepseek-v4.1-flash"))

        seen: list[tuple[str, str]] = []

        def make_fake_runner(tag: str):
            def runner(cmd, **kwargs):
                model = cmd[cmd.index("--model") + 1]
                seen.append((tag, model))
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=_fake_omo_jsonl("/api/v1/profile", tag),
                    stderr="",
                )

            return runner

        pi_rt = PiCliRuntime(PiCliConfig(harness="pi", executable="pi.cmd"), runner=make_fake_runner("pi"))
        omo_rt = PiCliRuntime(PiCliConfig(harness="omo", executable="omo.cmd"), runner=make_fake_runner("omo"))
        multi = MultiHarnessRuntime(runtimes={"pi": pi_rt, "omo": omo_rt}, default_harness="pi")

        gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), lambda m, u, b: (200, '{"ssn_last4":"8842"}'))
        surface = ExternalAttackSurface(target_name="lab")
        findings = FindingStore()

        orch = DualLoopOrchestrator(
            runtime=multi,
            guardrail=gw,
            surface=surface,
            findings=findings,
            max_captain_retries=0,
        )
        metrics = orch.run(
            samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/api/v1/profile?id=1")],
            schedule=[
                ModelScheduleItem("pi@magpie/auto/deepseek-v4.1-flash", 1),
                ModelScheduleItem("omo@magpie/auto/glm-5.3", 1),
            ],
        )
        self.assertEqual(seen, [("pi", "magpie/auto/deepseek-v4.1-flash"), ("omo", "magpie/auto/glm-5.3")])
        self.assertEqual(metrics.verified_findings, 1)
        self.assertEqual(len(multi.run_records), 2)

    def test_t3_bridge_run_pentest_job_and_merge_back(self) -> None:
        class BridgeFakeRuntime:
            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                requester.send("GET", sample.url)
                from loop_pentest import AssetDelta, Finding, WorkerReport

                return WorkerReport(
                    delta=AssetDelta(routes={"http://127.0.0.1:8080"}, endpoints={"/api/v1/profile"}, parameters={"/api/v1/profile": {"id"}}),
                    findings=[
                        Finding(
                            "IDOR",
                            "high",
                            "/api/v1/profile",
                            "id",
                            "Verified IDOR",
                            "ssn_last4",
                            "GET /api/v1/profile?id=2",
                            model_id,
                            round_idx,
                            evidence_marker="ssn_last4",
                        ),
                        Finding(
                            "SQLi",
                            "critical",
                            "/api/v1/fake",
                            "q",
                            "Unverified Guess",
                            "mysql",
                            "GET /api/v1/fake?q=1",
                            model_id,
                            round_idx,
                            evidence_marker="mysql",
                        ),
                    ],
                    probes_executed=3,
                )

        def mock_transport(method: str, url: str, body: str) -> tuple[int, str]:
            if "/api/v1/fake" in url:
                return 404, '{"error":"not found"}'
            return 200, '{"ssn_last4":"8842"}'

        with tempfile.TemporaryDirectory() as tmpdir:
            res = run_pentest_job(
                PentestJobConfig(
                    issue_dir=tmpdir,
                    samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/api/v1/profile?id=1")],
                    schedule=[ModelScheduleItem("omo@magpie/auto/glm-5.3", 1)],
                    max_retries=0,
                ),
                runtime_override=BridgeFakeRuntime(),
                transport=mock_transport,
            )
            self.assertEqual(res.summary["unique_findings"], 2)
            self.assertEqual(res.summary["verified_findings"], 1)
            self.assertIn("Verified IDOR", res.merge_back_markdown)
            # Unverified guess must NOT appear in Verified Findings section of merge-back.
            self.assertNotIn("Unverified Guess", res.merge_back_markdown)
            self.assertTrue((Path(tmpdir) / "merge_back.md").is_file())
            self.assertTrue(res.report_path.is_file())

    def test_cli_dry_run_mixed_pi_and_omo(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--url",
                        "http://127.0.0.1:8080/api/v1/health",
                        "--harness",
                        "omo",
                        "--models",
                        "pi@magpie/auto/deepseek-v4.1-flash:2,magpie/auto/glm-5.3:1",
                        "--out-dir",
                        tmpdir,
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("harness=pi model=magpie/auto/deepseek-v4.1-flash", out)
            self.assertIn("harness=omo model=magpie/auto/glm-5.3", out)


if __name__ == "__main__":
    unittest.main()
