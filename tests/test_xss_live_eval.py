"""P2.1: blind live black-box evaluation harness for XSS baseline/RSI."""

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
from urllib.request import Request, urlopen

from benchmarks.xss_eval import DEFAULT_LIVE_MODELS, compare_evals, main, run_live_eval
from benchmarks.xss_lab import XssLabServer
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


class FakeWorkerRuntime:
    """Deterministic worker stub: returns findings for aliased lab endpoints."""

    def __init__(
        self,
        lab: XssLabServer,
        *,
        report_vulns: bool = True,
        report_safe: bool = False,
        marker: str = "{{CANARY}}",
    ) -> None:
        self.lab = lab
        self.report_vulns = report_vulns
        self.report_safe = report_safe
        self.marker = marker
        self.seen_sample_ids: list[str] = []
        self.run_records = [
            PiRunRecord(
                model_id="fake-model",
                round_idx=1,
                returncode=0,
                tool_executions=2,
                usage=PiTokenUsage(
                    input_tokens=100,
                    output_tokens=50,
                    cache_read_tokens=20,
                    total_tokens=150,
                ),
                raw_assistant_text="",
            )
        ]

    def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
        self.seen_sample_ids.append(sample.sample_id)
        parsed = urlsplit(sample.url)
        internal = self.lab.resolve_alias(parsed.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        param = next(iter(params), "q")
        should_report = (internal.endswith("/vuln") and self.report_vulns) or (
            internal.endswith("/safe") and self.report_safe
        )
        findings: list[Finding] = []
        if should_report:
            findings.append(
                Finding(
                    vuln_type="XSS",
                    severity="high",
                    endpoint=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                    parameter=param,
                    title=f"fake finding on {parsed.path}",
                    evidence="fake worker evidence",
                    repro_request=f"GET {sample.url}",
                    model_id=model_id,
                    round_idx=round_idx,
                    evidence_marker=self.marker,
                )
            )
        return WorkerReport(delta=AssetDelta(), findings=findings, probes_executed=1)


def _fake_verifier_cls(mode: str = "truthful"):
    """Build a zero-arg verifier factory for engine registry patching."""

    class _FakeVerifier:
        vuln_type = "XSS"

        def verify(self, finding, known_routes, *, requester, allowed_hosts=()):
            path = urlsplit(finding.endpoint).path
            lab = _fake_verifier_cls.lab  # type: ignore[attr-defined]
            internal = lab.resolve_alias(path) if lab is not None else path
            is_vuln = internal.endswith("/vuln")
            if mode == "all_confirm" or (mode == "truthful" and is_vuln):
                return VerifyResult(
                    status="confirmed",
                    layer="L2_browser",
                    canary="xss_can_test1234",
                    control_triggered=False,
                    payload_triggered=True,
                    reason="fake verifier confirmed",
                    raw_evidence="fake raw evidence",
                )
            return VerifyResult(
                status="negative",
                layer="L2_browser",
                canary="xss_can_test1234",
                control_triggered=False,
                payload_triggered=False,
                block_layer="html_escape",
                reason="fake verifier negative",
                raw_evidence="fake negative evidence",
            )

    return _FakeVerifier


def _patched_registry(fake_cls):
    spec = dataclasses.replace(
        verifier_registry.PLUGIN_REGISTRY["xss"],
        verifier_factory=fake_cls,
    )
    return patch.dict(verifier_registry.PLUGIN_REGISTRY, {"xss": spec})


class TestBlindLabAndLiveEval(unittest.TestCase):
    def test_blind_lab_hides_vuln_safe_names_and_serves_aliases(self) -> None:
        with XssLabServer(blind=True) as lab:
            alias_map = lab.alias_map()
            self.assertTrue(alias_map)
            for alias, target in alias_map.items():
                self.assertTrue(alias.startswith("/x/"), alias)
                self.assertNotIn("vuln", alias.lower())
                self.assertNotIn("safe", alias.lower())

            vuln_alias = lab.alias_for("/r1/vuln")
            safe_alias = lab.alias_for("/r1/safe")
            self.assertNotEqual(vuln_alias, "/r1/vuln")
            self.assertNotEqual(vuln_alias, safe_alias)

            from urllib.parse import quote

            payload = quote("<script>window.__xss_canary__='x'</script>", safe="")
            raw_body = urlopen(f"{lab.base_url}{vuln_alias}?q={payload}").read().decode("utf-8")
            self.assertIn("<script>window.__xss_canary__='x'</script>", raw_body)

            safe_body = urlopen(f"{lab.base_url}{safe_alias}?q={payload}").read().decode("utf-8")
            self.assertNotIn("<script>window.__xss_canary__='x'</script>", safe_body)
            self.assertIn("&lt;script&gt;", safe_body)

            stored_alias = lab.alias_for("/stored/vuln")
            req = Request(
                f"{lab.base_url}{stored_alias}",
                data=b"comment=%3Cimg+src%3Dx+onerror%3D1%3E",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            self.assertEqual(urlopen(req).status, 200)
            stored_body = urlopen(f"{lab.base_url}{stored_alias}").read().decode("utf-8")
            self.assertIn("<img src=x onerror=1>", stored_body)

    def test_live_eval_dry_run_makes_no_model_calls(self) -> None:
        result = run_live_eval("regression", dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["mode"], "live")
        self.assertEqual(result["split"], "regression")
        self.assertEqual(len(result["case_ids"]), 26)
        self.assertLessEqual(result["skill_lines"], 120)
        self.assertEqual(result["total_tokens_incl_cache"], 0)
        self.assertEqual(
            result["schedule"],
            [{"model_id": DEFAULT_LIVE_MODELS.rsplit(":", 1)[0], "rounds": 1}],
        )

    def test_live_eval_scores_paired_truthful_worker_and_fake_verifier(self) -> None:
        holder: dict[str, object] = {}
        fake_cls = _fake_verifier_cls("truthful")
        _fake_verifier_cls.lab = None  # type: ignore[attr-defined]

        def factory(lab: XssLabServer):
            _fake_verifier_cls.lab = lab  # type: ignore[attr-defined]
            runtime = FakeWorkerRuntime(lab, report_vulns=True, report_safe=False)
            holder["runtime"] = runtime
            return runtime

        with tempfile.TemporaryDirectory() as tmpdir:
            with _patched_registry(fake_cls):
                result = run_live_eval(
                    "regression",
                    schedule=[ModelScheduleItem("fake-model", 1)],
                    runtime_factory=factory,
                    job_dir=tmpdir,
                )

        self.assertEqual(
            {k: result[k] for k in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 13, "fn": 0, "fp": 0, "tn": 13, "unresolved": 0},
        )
        self.assertEqual(result["mode"], "live")
        self.assertEqual(result["run_mode"], "pure-blackbox")
        self.assertEqual(result["case_results"]["R1-vuln"], "confirmed")
        self.assertEqual(result["case_results"]["R1-safe"], "negative")
        self.assertEqual(result["worker_stats"]["matched_findings"], 13)
        self.assertEqual(result["worker_stats"]["reported_vulnerable_cases"], 13)
        self.assertEqual(result["worker_stats"]["false_positive_cases"], 0)
        self.assertEqual(result["job_summary"]["cost"]["worker_uncached_in"], 100)
        self.assertEqual(result["job_summary"]["cost"]["worker_out"], 50)
        self.assertEqual(result["job_summary"]["cost"]["worker_cache_read"], 20)
        self.assertEqual(result["total_tokens_incl_cache"], 170)
        self.assertEqual(result["total_tokens"], 150)
        runtime = holder["runtime"]
        self.assertEqual(len(runtime.seen_sample_ids), 26)
        self.assertTrue(all(sid.startswith("case-") for sid in runtime.seen_sample_ids))

    def test_live_eval_worker_fp_rejected_by_verifier_keeps_end_to_end_clean(self) -> None:
        fake_cls = _fake_verifier_cls("truthful")

        def factory(lab: XssLabServer):
            _fake_verifier_cls.lab = lab  # type: ignore[attr-defined]
            return FakeWorkerRuntime(lab, report_vulns=True, report_safe=True)

        with tempfile.TemporaryDirectory() as tmpdir:
            with _patched_registry(fake_cls):
                result = run_live_eval(
                    "regression",
                    schedule=[ModelScheduleItem("fake-model", 1)],
                    runtime_factory=factory,
                    job_dir=tmpdir,
                )

        self.assertEqual(
            {k: result[k] for k in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 13, "fn": 0, "fp": 0, "tn": 13, "unresolved": 0},
        )
        self.assertEqual(result["worker_stats"]["false_positive_cases"], 13)
        self.assertEqual(result["case_details"]["R1-safe"]["worker_reported"], True)
        self.assertEqual(result["case_details"]["R1-safe"]["verifier_status"], "negative")

    def test_live_eval_verifier_false_confirmation_counts_as_fp(self) -> None:
        fake_cls = _fake_verifier_cls("all_confirm")

        def factory(lab: XssLabServer):
            _fake_verifier_cls.lab = lab  # type: ignore[attr-defined]
            return FakeWorkerRuntime(lab, report_vulns=True, report_safe=True)

        with tempfile.TemporaryDirectory() as tmpdir:
            with _patched_registry(fake_cls):
                result = run_live_eval(
                    "regression",
                    schedule=[ModelScheduleItem("fake-model", 1)],
                    runtime_factory=factory,
                    job_dir=tmpdir,
                )

        self.assertEqual(result["tp"], 13)
        self.assertEqual(result["fp"], 13)
        self.assertEqual(result["tn"], 0)

    def test_live_eval_cli_dry_run_and_compare_gate(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--mode", "live", "--split", "regression", "--dry-run"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["dry_run"])

        rc_missing = main(["--mode", "live", "--skill", "does-not-exist-SKILL.md", "--dry-run"])
        self.assertEqual(rc_missing, 2)

        old = {
            "tp": 3,
            "fn": 1,
            "fp": 0,
            "tn": 4,
            "case_results": {"R1-vuln": "not_reported", "R1-safe": "negative"},
            "case_expectations": {"R1-vuln": "confirmed", "R1-safe": "negative"},
            "total_tokens_incl_cache": 1000,
            "skill_lines": 95,
        }
        new = dict(old, tp=4, fn=0, case_results={"R1-vuln": "confirmed", "R1-safe": "negative"})
        self.assertTrue(compare_evals(old, new)["passed"])


if __name__ == "__main__":
    unittest.main()
