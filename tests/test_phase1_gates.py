"""Tests for Phase 1 RSI gates, digest alerts, runtime skill trimming, and XSS unresolved_reason."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.eval_runner import summarize_skill_ab
from loop_pentest.pi_runtime import _prepare_runtime_skill_path, strip_review_only_section
from loop_pentest.rsi_digest import digest_run
from loop_pentest.verifiers.xss_verifier import XssVerifier


class TestPhase1GatesAndTrimming(unittest.TestCase):
    def test_strip_review_only_leaves_source_untouched(self) -> None:
        repo_skill = Path(__file__).resolve().parents[1] / "skills" / "hunt-sqli" / "SKILL.md"
        raw = repo_skill.read_text(encoding="utf-8")
        self.assertIn("## 防御性分类评审补充", raw)
        stripped = strip_review_only_section(raw)
        self.assertNotIn("## 防御性分类评审补充", stripped)
        self.assertLess(len(stripped), len(raw))
        self.assertIn("submit_poc", stripped)

        staged_path = Path(_prepare_runtime_skill_path(str(repo_skill)))
        self.assertNotEqual(staged_path.resolve(), repo_skill.resolve())
        self.assertEqual(staged_path.name, "SKILL.md")
        self.assertNotIn("## 防御性分类评审补充", staged_path.read_text(encoding="utf-8"))
        # Source file on disk remains byte-identical for mirror parity.
        self.assertEqual(repo_skill.read_text(encoding="utf-8"), raw)

    def test_summarize_skill_ab_blocks_false_negative_as_safe(self) -> None:
        def _run(tp: int, fn_safe: int) -> dict:
            return {
                "tp": tp,
                "fp": 0,
                "split_metrics": {"false_negative_as_safe": fn_safe},
                "case_results": {"c1": "confirmed" if tp else "negative"},
                "case_expectations": {"c1": "confirmed"},
                "elapsed_seconds": 1.0,
                "job_summary": {"cost": {"worker_uncached_in": 100, "worker_out": 50}},
            }

        rep = summarize_skill_ab([_run(0, 0)], [_run(1, 1)])
        self.assertFalse(rep["passed"])
        self.assertIn("false_negative_as_safe>0", rep["reasons"])
        self.assertEqual(rep["new"]["false_negative_as_safe_total"], 1)
        self.assertIn("elapsed_min", rep["new"])
        self.assertIn("uncached_out_per_case_max", rep["new"])

    def test_rsi_digest_surfaces_suspicious_negatives_and_unresolved_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "summary.json").write_text(json.dumps({"total_outer_rounds": 1, "cost": {"total_tokens_incl_cache": 100}}), encoding="utf-8")
            (root / "findings.json").write_text(
                json.dumps(
                    [
                        {
                            "vuln_type": "SQLi",
                            "severity": "critical",
                            "endpoint": "/rest/user/login",
                            "status": "negative",
                            "block_layer": "parameterized",
                            "verification_note": "no diff",
                            "evidence": "",
                        },
                        {
                            "vuln_type": "IDOR",
                            "severity": "high",
                            "endpoint": "/books/v1/x",
                            "status": "candidate",
                            "block_layer": "",
                            "verification_note": "unresolved_reason=expired_session",
                            "evidence": "",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            dig = digest_run(root)
            self.assertEqual(len(dig["suspicious_negatives"]), 1)
            self.assertEqual(dig["suspicious_negatives"][0]["vuln_type"], "SQLi")
            self.assertEqual(dig["code_fix_signals"].get("expired_session"), 1)

    def test_xss_candidate_sets_unresolved_reason(self) -> None:
        res = XssVerifier._candidate("xss_can_1234abcd", "unparseable repro_request")
        self.assertEqual(res.status, "candidate")
        self.assertEqual(res.unresolved_reason, "inconclusive")


if __name__ == "__main__":
    unittest.main()
