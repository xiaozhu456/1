"""P1.3: engine budget/limits, evidence persistence, verifier dispatch and billing."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from benchmarks.xss_lab import REGRESSION_CASES, XssLabServer
from loop_pentest import (
    AssetDelta,
    BudgetPolicy,
    BudgetTracker,
    DualLoopOrchestrator,
    ExternalAttackSurface,
    Finding,
    FindingStore,
    GuardrailGateway,
    ModelScheduleItem,
    PiRunRecord,
    PiTokenUsage,
    ScopePolicy,
    TrafficSample,
    UrllibTransport,
    WorkerReport,
    run_pentest_job,
)
from loop_pentest.state import save_state_artifacts
from loop_pentest.t3_bridge import PentestJobConfig
from loop_pentest.verifiers.registry import get_plugin


class UsageRuntime:
    def __init__(
        self,
        *,
        usage=(500, 200, 300),
        progress=True,
        finding_factory=None,
        advance_clock=None,
    ) -> None:
        self.usage = usage
        self.progress = progress
        self.finding_factory = finding_factory
        self.advance_clock = advance_clock
        self.calls = 0
        self.run_records: list[PiRunRecord] = []

    def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
        self.calls += 1
        if self.advance_clock is not None:
            self.advance_clock()
        uncached_in, out, cache_read = self.usage
        self.run_records.append(
            PiRunRecord(
                model_id=model_id,
                round_idx=round_idx,
                returncode=0,
                tool_executions=3,
                usage=PiTokenUsage(
                    input_tokens=uncached_in,
                    output_tokens=out,
                    cache_read_tokens=cache_read,
                    total_tokens=uncached_in + out,
                ),
                raw_assistant_text="",
            )
        )
        delta = AssetDelta(endpoints={f"/progress/{self.calls}"}) if self.progress else AssetDelta()
        findings = [self.finding_factory(model_id, round_idx)] if self.finding_factory else []
        return WorkerReport(delta=delta, findings=findings, probes_executed=3)


def _orchestrator(runtime, **kwargs):
    gateway = kwargs.pop(
        "gateway",
        GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            lambda method, url, body: (200, "ok"),
        ),
    )
    surface = ExternalAttackSurface("lab")
    findings = FindingStore()
    orchestrator = DualLoopOrchestrator(
        runtime=runtime,
        guardrail=gateway,
        surface=surface,
        findings=findings,
        max_captain_retries=0,
        **kwargs,
    )
    return orchestrator, surface, findings


class TestEngineGuardrails(unittest.TestCase):
    def test_budget_checkpoint_at_70_percent_stops_new_rounds_and_counts_usage(self) -> None:
        runtime = UsageRuntime(usage=(500, 200, 300))
        orchestrator, _, _ = _orchestrator(runtime, max_budget_tokens=1000)
        metrics = orchestrator.run(
            samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/start")],
            schedule=[ModelScheduleItem("m", 3)],
        )
        self.assertEqual(runtime.calls, 1)
        self.assertEqual(metrics.total_outer_rounds, 1)
        self.assertTrue(metrics.checkpoint_reached)
        self.assertFalse(metrics.budget_exhausted)
        self.assertEqual(metrics.status, "checkpoint_completed")
        self.assertEqual(metrics.worker_uncached_in, 500)
        self.assertEqual(metrics.worker_out, 200)
        self.assertEqual(metrics.worker_cache_read, 300)

    def test_budget_hard_limit_100_percent_exhausts_job_before_next_sample(self) -> None:
        runtime = UsageRuntime(usage=(900, 100, 500))
        orchestrator, _, _ = _orchestrator(runtime, max_budget_tokens=1000)
        metrics = orchestrator.run(
            samples=[
                TrafficSample("s1", "GET", "http://127.0.0.1:8080/a"),
                TrafficSample("s2", "GET", "http://127.0.0.1:8080/b"),
            ],
            schedule=[ModelScheduleItem("m", 3)],
        )
        self.assertEqual(runtime.calls, 1)
        self.assertEqual(metrics.total_outer_rounds, 1)
        self.assertTrue(metrics.budget_exhausted)
        self.assertTrue(metrics.checkpoint_reached)
        self.assertEqual(metrics.status, "budget_exhausted")
        self.assertEqual(metrics.worker_cache_read, 500)

    def test_per_sample_round_limit_switches_to_next_sample(self) -> None:
        runtime = UsageRuntime(usage=(0, 0, 0))
        orchestrator, _, _ = _orchestrator(runtime, max_rounds_per_sample=1)
        metrics = orchestrator.run(
            samples=[
                TrafficSample("s1", "GET", "http://127.0.0.1:8080/a"),
                TrafficSample("s2", "GET", "http://127.0.0.1:8080/b"),
            ],
            schedule=[ModelScheduleItem("m", 3)],
        )
        self.assertEqual(runtime.calls, 2)
        self.assertEqual(metrics.total_outer_rounds, 2)
        self.assertEqual(metrics.status, "completed")
        self.assertTrue(any("max_rounds_per_sample=1" in reason for reason in metrics.stop_reasons))

    def test_per_sample_time_limit_switches_to_next_sample(self) -> None:
        now = [0.0]

        def advance() -> None:
            now[0] += 6.0

        runtime = UsageRuntime(usage=(0, 0, 0), advance_clock=advance)
        orchestrator, _, _ = _orchestrator(
            runtime,
            max_seconds_per_sample=10.0,
            clock=lambda: now[0],
        )
        metrics = orchestrator.run(
            samples=[
                TrafficSample("s1", "GET", "http://127.0.0.1:8080/a"),
                TrafficSample("s2", "GET", "http://127.0.0.1:8080/b"),
            ],
            schedule=[ModelScheduleItem("m", 3)],
        )
        self.assertEqual(runtime.calls, 4)
        self.assertEqual(metrics.total_outer_rounds, 4)
        self.assertEqual(metrics.elapsed_seconds, 24.0)
        self.assertTrue(any("max_seconds_per_sample=10.0" in reason for reason in metrics.stop_reasons))

    def test_stagnation_limit_switches_to_next_sample(self) -> None:
        runtime = UsageRuntime(usage=(0, 0, 0), progress=False)
        orchestrator, _, _ = _orchestrator(runtime, max_stagnant_rounds=2)
        metrics = orchestrator.run(
            samples=[
                TrafficSample("s1", "GET", "http://127.0.0.1:8080/a"),
                TrafficSample("s2", "GET", "http://127.0.0.1:8080/b"),
            ],
            schedule=[ModelScheduleItem("m", 5)],
        )
        self.assertEqual(runtime.calls, 4)
        self.assertEqual(metrics.total_outer_rounds, 4)
        self.assertTrue(any("stagnant_rounds=2" in reason for reason in metrics.stop_reasons))

    def test_round_end_persistence_downgrades_unbacked_confirmed_claim(self) -> None:
        def finding_factory(model_id: str, round_idx: int) -> Finding:
            return Finding(
                vuln_type="XSS",
                severity="high",
                endpoint="http://127.0.0.1:8080/reflect",
                parameter="q",
                title="unbacked claim",
                evidence="worker claimed confirmed",
                repro_request="GET /reflect?q=x",
                model_id=model_id,
                round_idx=round_idx,
                evidence_marker="1",
                status="confirmed",
                control_checked=False,
            )

        runtime = UsageRuntime(usage=(0, 0, 0), finding_factory=finding_factory)
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            orchestrator, _, _ = _orchestrator(
                runtime,
                verify_pocs=False,
                artifact_dir=out,
                on_round_end=lambda _round, surface, findings: save_state_artifacts(
                    out, surface, findings
                ),
            )
            metrics = orchestrator.run(
                samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/reflect")],
                schedule=[ModelScheduleItem("m", 1)],
            )
            entry = json.loads((out / "findings.jsonl").read_text(encoding="utf-8").strip())
        self.assertEqual(metrics.confirmed_findings, 0)
        self.assertEqual(metrics.candidate_findings, 1)
        self.assertEqual(entry["status"], "candidate")
        self.assertIn("contract_downgrade", entry["evidence"])

    def test_duplicate_evidence_ref_only_keeps_first_confirmed(self) -> None:
        def confirmed(endpoint: str, marker: str) -> Finding:
            return Finding(
                vuln_type="XSS",
                severity="high",
                endpoint=endpoint,
                parameter="q",
                title="confirmed",
                evidence="observed",
                repro_request="GET /reflect?q=x",
                model_id="m",
                round_idx=1,
                evidence_marker=marker,
                status="confirmed",
                control_checked=True,
                evidence_ref="evidence/shared.txt",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            (out / "evidence").mkdir()
            (out / "evidence" / "shared.txt").write_text("nonempty evidence\n", encoding="utf-8")
            store = FindingStore()
            store.add(confirmed("http://127.0.0.1:8080/a", "xss_can_11111111"))
            store.add(confirmed("http://127.0.0.1:8080/b", "xss_can_22222222"))
            save_state_artifacts(out, ExternalAttackSurface("lab"), store)
            entries = [
                json.loads(line)
                for line in (out / "findings.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            counts = store.status_counts(base_dir=out)
        self.assertEqual([entry["status"] for entry in entries], ["confirmed", "candidate"])
        self.assertIn("duplicate_evidence_ref", entries[1]["evidence"])
        self.assertEqual(counts["confirmed"], 1)
        self.assertEqual(counts["candidate"], 1)

    def test_budget_tracker_counts_verifier_cache_reads(self) -> None:
        tracker = BudgetTracker(BudgetPolicy(max_tokens=0))
        tracker.record_verifier_usage(uncached_in=12000, out=3000, cache_read=180000)
        self.assertEqual(tracker.verifier_uncached_in, 12000)
        self.assertEqual(tracker.verifier_out, 3000)
        self.assertEqual(tracker.verifier_cache_read, 180000)
        self.assertEqual(tracker.total_tokens_incl_cache, 195000)

    def test_t3_bridge_uses_xss_verifier_and_persists_independent_evidence(self) -> None:
        class SingleFindingRuntime:
            def __init__(self, finding: Finding) -> None:
                self.finding = finding
                self.calls = 0

            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                self.calls += 1
                return WorkerReport(
                    findings=[self.finding] if self.calls == 1 else [],
                    probes_executed=3,
                )

        case = next(item for item in REGRESSION_CASES if item.case_id == "R1-vuln")
        with XssLabServer() as lab, tempfile.TemporaryDirectory() as tmpdir:
            runtime = SingleFindingRuntime(case.to_finding(lab.base_url))
            result = run_pentest_job(
                PentestJobConfig(
                    issue_dir=tmpdir,
                    samples=[TrafficSample("s1", "GET", f"{lab.base_url}/r1/vuln?q=probe")],
                    schedule=[ModelScheduleItem("magic/model", 1)],
                    allowed_hosts=("127.0.0.1",),
                    profile="xss",
                    max_retries=0,
                ),
                runtime_override=runtime,
                transport=UrllibTransport(timeout_seconds=5.0),
            )
            out = Path(tmpdir)
            entry = json.loads((out / "findings.jsonl").read_text(encoding="utf-8").strip())
            evidence_path = out / entry["evidence_ref"]
            evidence_text = evidence_path.read_text(encoding="utf-8")
            evidence_exists = evidence_path.is_file()
        self.assertEqual(runtime.calls, 1)
        self.assertEqual(result.summary["findings"]["confirmed"], 1)
        self.assertEqual(result.summary["findings"]["candidate"], 0)
        self.assertEqual(result.summary["verifier"]["pass"], 1)
        self.assertEqual(result.summary["verifier"]["fail"], 0)
        self.assertEqual(entry["status"], "confirmed")
        self.assertTrue(entry["control_checked"])
        self.assertRegex(entry["evidence_marker"], r"^xss_can_[0-9a-f]{8}$")
        self.assertTrue(entry["evidence_ref"].startswith("evidence/"))
        self.assertIn(entry["evidence_marker"], evidence_text)
        self.assertTrue(evidence_exists)

    def test_summary_reports_complete_cost_breakdown_including_cache_read(self) -> None:
        runtime = UsageRuntime(usage=(1000, 120, 800))
        with tempfile.TemporaryDirectory() as tmpdir:
            result = run_pentest_job(
                PentestJobConfig(
                    issue_dir=tmpdir,
                    samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/start")],
                    schedule=[ModelScheduleItem("magic/model", 1)],
                    profile="xss",
                    max_retries=0,
                ),
                runtime_override=runtime,
                transport=lambda method, url, body: (200, "ok"),
            )
        summary = result.summary
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["cost"]["worker_uncached_in"], 1000)
        self.assertEqual(summary["cost"]["worker_out"], 120)
        self.assertEqual(summary["cost"]["worker_cache_read"], 800)
        self.assertEqual(summary["cost"]["total_tokens_incl_cache"], 1920)
        self.assertEqual(summary["cost"]["tool_errors"], 0)
        self.assertGreaterEqual(summary["cost"]["elapsed_seconds"], 0.0)
        for key in ("pass", "fail", "downgraded", "uncached_in", "out", "cache_read"):
            self.assertIn(key, summary["verifier"])
        self.assertEqual(summary["safety"]["temp_profiles_leaked"], 0)
        self.assertEqual(summary["safety"]["cleaned_resources"], 0)
        self.assertEqual(summary["findings"]["unique"], 0)
        expected_hash = hashlib.sha256(get_plugin("xss").default_skill.read_bytes()).hexdigest()
        self.assertEqual(summary["skill_sha256"], expected_hash)


if __name__ == "__main__":
    unittest.main()
