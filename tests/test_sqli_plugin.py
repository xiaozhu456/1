"""P2.4: second vulnerability plugin (SQLi) 4-piece contract and registry/engine dispatch."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.sqli_eval import main as sqli_eval_main
from benchmarks.sqli_eval import run_verifier_eval
from benchmarks.sqli_lab import REGRESSION_CASES, SqliLabServer
from loop_pentest import (
    AssetDelta,
    Finding,
    GuardrailGateway,
    ModelScheduleItem,
    ScopePolicy,
    TrafficSample,
    UrllibTransport,
    WorkerReport,
    run_pentest_job,
)
from loop_pentest.t3_bridge import PentestJobConfig
from loop_pentest.verifiers.registry import (
    get_plugin,
    registered_profiles,
    resolve_skill_paths,
)
from loop_pentest.verifiers.sqli_verifier import SqliVerifier


class _SqliFindingRuntime:
    def __init__(self) -> None:
        self.run_records = []

    def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
        return WorkerReport(
            delta=AssetDelta(),
            findings=[
                Finding(
                    vuln_type="SQLi",
                    severity="high",
                    endpoint=sample.url,
                    parameter="id",
                    title="fake SQLi candidate",
                    evidence="worker candidate",
                    repro_request="GET /q1/vuln?id=1",
                    model_id=model_id,
                    round_idx=round_idx,
                )
            ],
            probes_executed=2,
        )


class TestSqliPlugin(unittest.TestCase):
    def test_sqli_verifier_paired_regression(self) -> None:
        with SqliLabServer() as lab:
            gateway = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
            )
            verifier = SqliVerifier()
            for case in REGRESSION_CASES:
                with self.subTest(case=case.case_id):
                    result = verifier.verify(
                        case.to_finding(lab.base_url),
                        {lab.base_url},
                        requester=gateway,
                        allowed_hosts=("127.0.0.1",),
                    )
                    self.assertEqual(result.status, case.expected_status, result.reason)
                    self.assertEqual(result.layer, "L2_diff")
                    self.assertRegex(result.canary, r"^sqli_probe_[0-9a-f]{8}$")
                    if case.vulnerable:
                        self.assertTrue(result.payload_triggered)
                        self.assertFalse(result.control_triggered)
                    else:
                        self.assertFalse(result.payload_triggered)
                        self.assertEqual(result.block_layer, case.expected_block_layer)
            self.assertTrue(lab.actor_headers())
            self.assertTrue(all(value == "hunter" for value in lab.actor_headers()))

    def test_sqli_registered_as_second_plugin(self) -> None:
        self.assertIn("xss", registered_profiles())
        self.assertIn("sqli", registered_profiles())
        spec = get_plugin("sqli")
        self.assertEqual(spec.vuln_type, "SQLi")
        self.assertIs(spec.verifier_factory, SqliVerifier)
        skill_paths = resolve_skill_paths("sqli")
        self.assertEqual(len(skill_paths), 1)
        self.assertTrue(skill_paths[0].replace("\\", "/").endswith("hunt-sqli/SKILL.md"))
        self.assertTrue(Path(skill_paths[0]).is_file())
        self.assertLessEqual(len(Path(skill_paths[0]).read_text(encoding="utf-8").splitlines()), 120)

    def test_engine_dispatches_sqli_verifier_without_engine_changes(self) -> None:
        with SqliLabServer() as lab, tempfile.TemporaryDirectory() as tmpdir:
            config = PentestJobConfig(
                issue_dir=tmpdir,
                samples=[TrafficSample("s1", "GET", f"{lab.base_url}/q1/vuln?id=1")],
                schedule=[ModelScheduleItem("fake-model", 1)],
                allowed_hosts=("127.0.0.1",),
                profile="sqli",
                run_mode="pure-blackbox",
            )
            job = run_pentest_job(config, runtime_override=_SqliFindingRuntime())
            summary = job.summary
            self.assertEqual(summary["verifier"]["pass"], 1)
            self.assertEqual(summary["findings"]["confirmed"], 1)
            findings = json.loads(Path(job.findings_path).read_text(encoding="utf-8"))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["status"], "confirmed")
            self.assertRegex(findings[0]["evidence_marker"], r"^sqli_probe_[0-9a-f]{8}$")
            evidence_ref = findings[0]["evidence_ref"]
            self.assertTrue(evidence_ref)
            evidence_file = Path(tmpdir) / evidence_ref
            self.assertTrue(evidence_file.is_file())
            self.assertIn("SQLi deterministic boolean differential verification", evidence_file.read_text(encoding="utf-8"))

    def test_sqli_eval_cli_and_metrics(self) -> None:
        result = run_verifier_eval("regression")
        self.assertEqual(
            {key: result[key] for key in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 2, "fn": 0, "fp": 0, "tn": 2, "unresolved": 0},
        )
        self.assertEqual(result["profile"], "sqli")
        self.assertEqual(result["total_tokens_incl_cache"], 0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sqli_eval_main(["--mode", "verifier", "--split", "regression"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["tp"], 2)
        self.assertEqual(parsed["tn"], 2)

    def test_sqli_verifier_recovers_baseline_from_mutated_repro_payload(self) -> None:
        with SqliLabServer() as lab:
            gateway = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
            )
            verifier = SqliVerifier()
            samples = [
                ("/q1/vuln", "id", "1 AND 1=1", "confirmed"),
                ("/q1/vuln", "id", "1 AND 1=2", "confirmed"),
                ("/q1/safe", "id", "1 AND 1=2", "negative"),
                ("/q2/vuln", "name", "alice' AND '1'='1'--", "confirmed"),
                ("/q2/vuln", "name", "alice' AND '1'='2", "confirmed"),
                ("/q2/safe", "name", "alice' AND '1'='1'--", "negative"),
            ]
            for path, param, raw_val, expected in samples:
                with self.subTest(path=path, raw_val=raw_val):
                    res = verifier.verify_structured(
                        {
                            "vuln_type": "SQLi",
                            "endpoint": f"{lab.base_url}{path}",
                            "parameter": param,
                            "read_request": {
                                "method": "GET",
                                "url": f"{lab.base_url}{path}?{param}={raw_val}",
                            },
                        },
                        requester=gateway,
                        allowed_hosts=("127.0.0.1",),
                    )
                    self.assertEqual(res.status, expected, res.reason)


if __name__ == "__main__":
    unittest.main()
