"""SQLi evaluation harness and shared eval_runner tests."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from benchmarks import eval_runner, sqli_eval, xss_eval
from benchmarks.sqli_eval import (
    DEFAULT_LIVE_MODELS,
    compare_evals,
    compare_skills,
    main,
    run_live_eval,
    run_verifier_eval,
)
from benchmarks.sqli_lab import SqliLabServer
from loop_pentest import (
    AssetDelta,
    Finding,
    ModelScheduleItem,
    PiRunRecord,
    PiTokenUsage,
    WorkerReport,
)
from loop_pentest.verifiers import registry as verifier_registry
from loop_pentest.verifiers.base import VerifyResult


REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeSqliWorkerRuntime:
    """Deterministic worker stub reporting SQLi findings on lab endpoints."""

    def __init__(self, *, report_vulns: bool = True, report_safe: bool = False) -> None:
        self.report_vulns = report_vulns
        self.report_safe = report_safe
        self.seen_sample_ids: list[str] = []
        self.run_records = [
            PiRunRecord(
                model_id="fake-model",
                round_idx=1,
                returncode=0,
                tool_executions=2,
                usage=PiTokenUsage(
                    input_tokens=80,
                    output_tokens=40,
                    cache_read_tokens=10,
                    total_tokens=120,
                ),
                raw_assistant_text="",
            )
        ]

    def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
        self.seen_sample_ids.append(sample.sample_id)
        parsed = urlsplit(sample.url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        param = next(iter(params), "id")
        should_report = (parsed.path.endswith("/vuln") and self.report_vulns) or (
            parsed.path.endswith("/safe") and self.report_safe
        )
        findings: list[Finding] = []
        if should_report:
            findings.append(
                Finding(
                    vuln_type="SQLi",
                    severity="high",
                    endpoint=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                    parameter=param,
                    title=f"fake SQLi finding on {parsed.path}",
                    evidence="ctx=test | flow=control/diff | assumption=test | impact=read",
                    repro_request=f"GET {sample.url}",
                    model_id=model_id,
                    round_idx=round_idx,
                )
            )
        return WorkerReport(delta=AssetDelta(), findings=findings, probes_executed=1)


def _fake_sqli_verifier_cls(mode: str = "truthful"):
    class _FakeSqliVerifier:
        vuln_type = "SQLi"

        def verify(self, finding, known_routes, *, requester, allowed_hosts=()):
            path = urlsplit(finding.endpoint).path
            is_vuln = path.endswith("/vuln")
            if mode == "all_confirm" or (mode == "truthful" and is_vuln):
                return VerifyResult(
                    status="confirmed",
                    layer="L2_diff",
                    canary="sqli_probe_deadbeef",
                    control_triggered=False,
                    payload_triggered=True,
                    reason="fake verifier confirmed",
                    raw_evidence="fake raw evidence",
                )
            return VerifyResult(
                status="negative",
                layer="L2_diff",
                canary="sqli_probe_deadbeef",
                control_triggered=False,
                payload_triggered=False,
                block_layer="parameterized",
                reason="fake verifier negative",
                raw_evidence="fake negative evidence",
            )

    return _FakeSqliVerifier


def _patched_sqli_registry(fake_cls):
    spec = dataclasses.replace(
        verifier_registry.PLUGIN_REGISTRY["sqli"],
        verifier_factory=fake_cls,
    )
    return patch.dict(verifier_registry.PLUGIN_REGISTRY, {"sqli": spec})


class TestSqliEvalAndSharedRunner(unittest.TestCase):
    def test_verifier_regression_mode_and_cli(self) -> None:
        result = run_verifier_eval("regression")
        self.assertEqual(
            {k: result[k] for k in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 2, "fn": 0, "fp": 0, "tn": 2, "unresolved": 0},
        )
        self.assertEqual(result["mode"], "verifier")
        self.assertEqual(result["profile"], "sqli")
        self.assertEqual(result["split"], "regression")
        self.assertEqual(result["total_tokens_incl_cache"], 0)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--mode", "verifier", "--split", "regression"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["tp"], 2)
        self.assertEqual(parsed["tn"], 2)

    def test_live_eval_dry_run_and_missing_skill(self) -> None:
        result = run_live_eval("regression", dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["mode"], "live")
        self.assertEqual(result["profile"], "sqli")
        self.assertEqual(result["split"], "regression")
        self.assertEqual(len(result["case_ids"]), 4)
        self.assertLessEqual(result["skill_lines"], 120)
        self.assertTrue(result["skill_within_budget"])
        self.assertEqual(result["total_tokens_incl_cache"], 0)
        self.assertEqual(
            result["schedule"],
            [{"model_id": DEFAULT_LIVE_MODELS.rsplit(":", 1)[0], "rounds": 1}],
        )

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--mode", "live", "--split", "regression", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["dry_run"])

        rc_missing = main(["--mode", "live", "--skill", "does-not-exist-SQLI-SKILL.md", "--dry-run"])
        self.assertEqual(rc_missing, 2)

    def test_live_eval_scores_mocked_runtime_and_verifier(self) -> None:
        holder: dict[str, _FakeSqliWorkerRuntime] = {}

        def factory(_lab: SqliLabServer):
            rt = _FakeSqliWorkerRuntime(report_vulns=True, report_safe=False)
            holder["rt"] = rt
            return rt

        with tempfile.TemporaryDirectory() as tmpdir:
            with _patched_sqli_registry(_fake_sqli_verifier_cls("truthful")):
                res = run_live_eval(
                    "regression",
                    schedule=[ModelScheduleItem("fake-model", 1)],
                    runtime_factory=factory,
                    job_dir=tmpdir,
                )
        self.assertEqual(
            {k: res[k] for k in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 2, "fn": 0, "fp": 0, "tn": 2, "unresolved": 0},
        )
        self.assertEqual(res["worker_stats"]["matched_findings"], 2)
        self.assertEqual(res["total_tokens_incl_cache"], 130)
        self.assertEqual(res["total_tokens"], 120)
        self.assertEqual(len(holder["rt"].seen_sample_ids), 4)

        # Worker FP rejected by verifier stays end-to-end clean.
        with tempfile.TemporaryDirectory() as tmpdir:
            with _patched_sqli_registry(_fake_sqli_verifier_cls("truthful")):
                res_fp = run_live_eval(
                    "regression",
                    schedule=[ModelScheduleItem("fake-model", 1)],
                    runtime_override=_FakeSqliWorkerRuntime(report_vulns=True, report_safe=True),
                    job_dir=tmpdir,
                )
        self.assertEqual(
            {k: res_fp[k] for k in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 2, "fn": 0, "fp": 0, "tn": 2, "unresolved": 0},
        )
        self.assertEqual(res_fp["worker_stats"]["false_positive_cases"], 2)

        # Verifier false confirmation counts as FP.
        with tempfile.TemporaryDirectory() as tmpdir:
            with _patched_sqli_registry(_fake_sqli_verifier_cls("all_confirm")):
                res_bad = run_live_eval(
                    "regression",
                    schedule=[ModelScheduleItem("fake-model", 1)],
                    runtime_override=_FakeSqliWorkerRuntime(report_vulns=True, report_safe=True),
                    job_dir=tmpdir,
                )
        self.assertEqual(res_bad["tp"], 2)
        self.assertEqual(res_bad["fp"], 2)
        self.assertEqual(res_bad["tn"], 0)

    def test_compare_skills_with_mocked_runner_and_cli(self) -> None:
        def _run(tp: int, fp: int, cases: dict[str, str], uo: int = 1000) -> dict:
            return {
                "tp": tp,
                "fp": fp,
                "case_results": cases,
                "case_expectations": {
                    "Q1-vuln": "confirmed",
                    "Q1-safe": "negative",
                    "Q2-vuln": "confirmed",
                    "Q2-safe": "negative",
                },
                "elapsed_seconds": 3.0,
                "job_summary": {"cost": {"worker_uncached_in": uo, "worker_out": 0, "tool_errors": 0}},
            }

        calls: list[tuple[str, str]] = []

        def _fake_live(split: str, **kw):
            skill = str(kw["skill_path"])
            calls.append((split, skill))
            is_new = "new" in skill
            return _run(
                2 if is_new else 1,
                0,
                {
                    "Q1-vuln": "confirmed",
                    "Q1-safe": "negative",
                    "Q2-vuln": "confirmed" if is_new else "negative",
                    "Q2-safe": "negative",
                },
                uo=1000,
            )

        buf = io.StringIO()
        with patch("benchmarks.sqli_eval.run_live_eval", side_effect=_fake_live), contextlib.redirect_stdout(buf):
            rc = main(
                ["--compare-skills", "old.md", "new.md", "--repeats", "2", "--split", "regression"]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(
            calls,
            [
                ("regression", "old.md"),
                ("regression", "old.md"),
                ("regression", "new.md"),
                ("regression", "new.md"),
            ],
        )
        rep = json.loads(buf.getvalue())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["old"]["tp_mean"], 1.0)
        self.assertEqual(rep["new"]["tp_mean"], 2.0)

        # Dry-run compare-skills passes through without running live evals
        buf_dry = io.StringIO()
        with patch("benchmarks.sqli_eval.run_live_eval", side_effect=_fake_live), contextlib.redirect_stdout(buf_dry):
            rc_dry = main(["--compare-skills", "old.md", "new.md", "--dry-run"])
        self.assertEqual(rc_dry, 0)
        self.assertTrue(json.loads(buf_dry.getvalue())["dry_run"])

        # Regression fails compare-skills with exit code 1
        def _fake_regress(_split: str, **kw):
            is_new = "new" in str(kw["skill_path"])
            return _run(
                1 if is_new else 2,
                0,
                {
                    "Q1-vuln": "negative" if is_new else "confirmed",
                    "Q1-safe": "negative",
                    "Q2-vuln": "confirmed",
                    "Q2-safe": "negative",
                },
                uo=1000,
            )

        buf_reg = io.StringIO()
        with patch("benchmarks.sqli_eval.run_live_eval", side_effect=_fake_regress), contextlib.redirect_stdout(buf_reg):
            rc_reg = main(["--compare-skills", "old.md", "new.md", "--repeats", "2"])
        self.assertEqual(rc_reg, 1)
        self.assertIn("stable_old_tp_lost>0", json.loads(buf_reg.getvalue())["reasons"])

    def test_compare_evals_and_shared_runner_identity(self) -> None:
        self.assertIs(xss_eval.summarize_skill_ab, eval_runner.summarize_skill_ab)
        self.assertIs(sqli_eval.summarize_skill_ab, eval_runner.summarize_skill_ab)
        self.assertIs(xss_eval._summarize_runs, eval_runner._summarize_runs)
        self.assertIs(sqli_eval._summarize_runs, eval_runner._summarize_runs)
        self.assertIs(compare_evals, eval_runner.compare_evals)

        # Direct compare_skills_with_runner check
        def _runner(split: str, *, skill_path, dry_run=False):
            is_new = "v2" in str(skill_path)
            return {
                "tp": 2 if is_new else 1,
                "fp": 0,
                "case_results": {"Q1-vuln": "confirmed", "Q2-vuln": "confirmed" if is_new else "negative"},
                "case_expectations": {"Q1-vuln": "confirmed", "Q2-vuln": "confirmed"},
                "elapsed_seconds": 1.0,
                "job_summary": {"cost": {"worker_uncached_in": 500, "worker_out": 0}},
            }

        rep = eval_runner.compare_skills_with_runner(_runner, "v1.md", "v2.md", split="regression", repeats=2)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["split"], "regression")
        self.assertEqual(rep["old_skill"], "v1.md")
        self.assertEqual(rep["new_skill"], "v2.md")
        self.assertTrue(callable(compare_skills))

    def test_hunt_sqli_skill_budget_and_contract(self) -> None:
        repo_skill = REPO_ROOT / "skills" / "hunt-sqli" / "SKILL.md"
        text = repo_skill.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 120)
        for token in (
            "name: hunt-sqli",
            "string",
            "int",
            "identifier",
            "ORDER BY",
            "LIMIT",
            "JSON",
            "LIKE",
            "second-order",
            "submit_poc",
            "negative_conclusions",
            "ctx=",
            "flow=",
            "assumption=",
            "impact=",
        ):
            self.assertIn(token, text, token)


if __name__ == "__main__":
    unittest.main()
