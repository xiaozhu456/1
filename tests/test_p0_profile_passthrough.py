"""P0.2 acceptance: profile/skill/run-mode plumbing through CLI and T3 bridge."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from loop_pentest import ModelScheduleItem, PentestJobConfig, TrafficSample, WorkerReport
from loop_pentest.cli import main as cli_main
from loop_pentest.t3_bridge import validate_run_policy
from loop_pentest.verifiers.registry import get_plugin, resolve_skill_paths


class TestP0ProfilePassthrough(unittest.TestCase):
    def test_registry_resolves_xss_default_and_explicit_skill_overrides(self) -> None:
        spec = get_plugin("xss")
        self.assertEqual(spec.vuln_type, "XSS")
        self.assertTrue(spec.default_skill.is_file())
        self.assertEqual(resolve_skill_paths("xss"), (str(spec.default_skill),))
        self.assertEqual(
            resolve_skill_paths("xss", (r"C:\custom\SKILL.md",)),
            (r"C:\custom\SKILL.md",),
        )
        self.assertEqual(resolve_skill_paths(None, ()), ())
        with self.assertRaises(ValueError):
            resolve_skill_paths("not-registered")

    def test_non_dry_run_constructs_pi_and_omo_with_resolved_skill_paths(self) -> None:
        created: list[object] = []

        class CapturingRuntime:
            def __init__(self, config=None, runner=None, shared_proxy=None) -> None:
                self.config = config
                self.run_records = []
                created.append(self)

            def run_worker(self, **kwargs) -> WorkerReport:
                return WorkerReport(probes_executed=3)

        expected_skill = str(get_plugin("xss").default_skill)
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("loop_pentest.t3_bridge.PiCliRuntime", CapturingRuntime):
                result = __import__(
                    "loop_pentest.t3_bridge", fromlist=["run_pentest_job"]
                ).run_pentest_job(
                    PentestJobConfig(
                        issue_dir=tmpdir,
                        samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/health")],
                        schedule=[ModelScheduleItem("magic/model", 1)],
                        profile="xss",
                        run_mode="pure-blackbox",
                        max_retries=0,
                    ),
                    transport=lambda method, url, body: (200, "ok"),
                )

        self.assertEqual(len(created), 2)
        by_harness = {rt.config.harness: rt for rt in created}
        self.assertEqual(set(by_harness), {"pi", "omo"})
        for runtime in by_harness.values():
            self.assertEqual(runtime.config.skill_paths, (expected_skill,))
            self.assertEqual(runtime.config.tool_mode, "guarded-extension")
            self.assertEqual(runtime.config.workdir, tmpdir)
        self.assertEqual(result.summary["run_mode"], "pure-blackbox")
        self.assertEqual(result.summary["profile"], "xss")
        self.assertEqual(result.summary["skill_paths"], [expected_skill])

    def test_cli_passes_all_p0_fields_to_job_config(self) -> None:
        captured: list[PentestJobConfig] = []

        def fake_run_pentest_job(config: PentestJobConfig):
            captured.append(config)
            return SimpleNamespace(summary={"accepted": True})

        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            with patch("loop_pentest.cli.run_pentest_job", side_effect=fake_run_pentest_job):
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(
                        [
                            "--url",
                            "http://127.0.0.1:8080/health",
                            "--profile",
                            "xss",
                            "--skill",
                            r"C:\custom\SKILL.md",
                            "--mode",
                            "hint-assisted",
                            "--max-budget-tokens",
                            "300000",
                            "--max-rounds-per-sample",
                            "6",
                            "--max-seconds-per-sample",
                            "180",
                            "--clues-file",
                            r"C:\tmp\clues.jsonl",
                            "--models",
                            "magic/model:1",
                            "--max-retries",
                            "0",
                            "--out-dir",
                            tmpdir,
                        ]
                    )
        self.assertEqual(rc, 0)
        self.assertIn("accepted", buf.getvalue())
        config = captured[0]
        self.assertEqual(config.skill_paths, (r"C:\custom\SKILL.md",))
        self.assertEqual(config.profile, "xss")
        self.assertEqual(config.run_mode, "hint-assisted")
        self.assertEqual(config.max_budget_tokens, 300000)
        self.assertEqual(config.max_rounds_per_sample, 6)
        self.assertEqual(config.max_seconds_per_sample, 180.0)
        self.assertEqual(str(config.clues_file), r"C:\tmp\clues.jsonl")

    def test_dry_run_profile_default_and_explicit_override(self) -> None:
        default_skill = str(get_plugin("xss").default_skill)
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--url",
                        "http://127.0.0.1:8080/health",
                        "--profile",
                        "xss",
                        "--models",
                        "magic/model:1",
                        "--out-dir",
                        tmpdir,
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn(f"--skill {default_skill}", buf.getvalue())

            buf_override = io.StringIO()
            with contextlib.redirect_stdout(buf_override):
                rc = cli_main(
                    [
                        "--url",
                        "http://127.0.0.1:8080/health",
                        "--profile",
                        "xss",
                        "--skill",
                        r"C:\custom\SKILL.md",
                        "--models",
                        "magic/model:1",
                        "--out-dir",
                        tmpdir,
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn(r"--skill C:\custom\SKILL.md", buf_override.getvalue())
            self.assertNotIn(default_skill, buf_override.getvalue())

    def test_blackbox_policy_fails_closed_on_rsi_benchmark_or_shell(self) -> None:
        with self.assertRaises(ValueError):
            validate_run_policy(
                run_mode="pure-blackbox",
                tool_mode="guarded-extension",
                skill_paths=(r"E:\ai\gemini\rsi\xss\SKILL.candidate.md",),
                workdir=r"E:\ai\gemini\runs\job",
            )
        with self.assertRaises(ValueError):
            validate_run_policy(
                run_mode="pure-blackbox",
                tool_mode="guarded-extension",
                skill_paths=(),
                workdir=r"E:\ai\gemini\benchmarks\out",
            )
        with self.assertRaises(ValueError):
            validate_run_policy(
                run_mode="pure-blackbox",
                tool_mode="shell",
                skill_paths=(),
                workdir=r"E:\ai\gemini\runs\job",
            )
        validate_run_policy(
            run_mode="whitebox",
            tool_mode="shell",
            skill_paths=(r"E:\ai\gemini\rsi\xss\SKILL.candidate.md",),
            workdir=r"E:\ai\gemini\rsi\xss",
        )
        with self.assertRaises(ValueError):
            PentestJobConfig(
                issue_dir="unused",
                samples=[],
                schedule=[],
                max_budget_tokens=-1,
            )
        with self.assertRaises(ValueError):
            PentestJobConfig(issue_dir="unused", samples=[], schedule=[], run_mode="unknown")


if __name__ == "__main__":
    unittest.main()

