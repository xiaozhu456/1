"""P1.4: paired evaluation metrics and RSI compare-gate behavior."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.xss_eval import compare_evals, main, run_verifier_eval


def _perfect() -> dict:
    return {
        "tp": 4,
        "fn": 0,
        "fp": 0,
        "tn": 4,
        "unresolved": 0,
        "case_results": {
            "R1-vuln": "confirmed",
            "R1-safe": "negative",
            "R2-vuln": "confirmed",
            "R2-safe": "negative",
            "R3-vuln": "confirmed",
            "R3-safe": "negative",
            "R4-vuln": "confirmed",
            "R4-safe": "negative",
        },
        "case_expectations": {
            "R1-vuln": "confirmed",
            "R1-safe": "negative",
            "R2-vuln": "confirmed",
            "R2-safe": "negative",
            "R3-vuln": "confirmed",
            "R3-safe": "negative",
            "R4-vuln": "confirmed",
            "R4-safe": "negative",
        },
        "total_tokens_incl_cache": 0,
        "skill_lines": 100,
    }


class TestXssEvalAndCompare(unittest.TestCase):
    def test_compare_rejects_equal_scores_without_improvement(self) -> None:
        report = compare_evals(_perfect(), _perfect())
        self.assertFalse(report["passed"])
        self.assertIn("no_measurable_improvement", report["reasons"])

    def test_compare_rejects_old_true_positive_regression(self) -> None:
        old = _perfect()
        old.update(tp=3, fn=1)
        old["case_results"]["R4-vuln"] = "candidate"
        new = _perfect()
        report = compare_evals(old, new)
        self.assertTrue(report["passed"])
        self.assertEqual(report["old_tp_lost"], 0)
        self.assertEqual(report["new_tp"], 4)
        self.assertTrue(report["improvements"]["recall"])

        regressed = compare_evals(new, old)
        self.assertFalse(regressed["passed"])
        self.assertEqual(regressed["old_tp_lost"], 1)
        self.assertEqual(regressed["lost_case_ids"], ["R4-vuln"])
        self.assertIn("old_tp_lost>0", regressed["reasons"])

    def test_compare_rejects_new_false_positive_even_with_more_recall(self) -> None:
        old = _perfect()
        old.update(tp=3, fn=1)
        old["case_results"]["R4-vuln"] = "candidate"
        new = _perfect()
        new.update(fp=1, tn=3)
        new["case_results"]["R3-safe"] = "confirmed"
        report = compare_evals(old, new)
        self.assertFalse(report["passed"])
        self.assertIn("new_fp>old_fp", report["reasons"])

    def test_compare_accepts_fewer_false_positives(self) -> None:
        old = _perfect()
        old.update(fp=1, tn=3)
        old["case_results"]["R3-safe"] = "confirmed"
        report = compare_evals(old, _perfect())
        self.assertTrue(report["passed"])
        self.assertTrue(report["improvements"]["fewer_false_positives"])
        self.assertEqual(report["new_fp"], 0)

    def test_compare_token_gate_requires_at_least_15_percent_same_score(self) -> None:
        old = _perfect()
        old["total_tokens_incl_cache"] = 1000
        new = _perfect()
        new["total_tokens_incl_cache"] = 850
        report = compare_evals(old, new)
        self.assertTrue(report["passed"])
        self.assertTrue(report["improvements"]["tokens_reduced_15pct"])
        self.assertEqual(report["token_reduction_pct"], 15.0)

        new["total_tokens_incl_cache"] = 860
        report = compare_evals(old, new)
        self.assertFalse(report["passed"])
        self.assertFalse(report["improvements"]["tokens_reduced_15pct"])

    def test_compare_neutral_refactor_requires_explicit_flag_and_shorter_skill(self) -> None:
        old = _perfect()
        new = _perfect()
        new["skill_lines"] = 95
        self.assertFalse(compare_evals(old, new)["passed"])
        report = compare_evals(old, new, allow_neutral_refactor=True)
        self.assertTrue(report["passed"])
        self.assertTrue(report["improvements"]["neutral_refactor"])
        new["skill_lines"] = 101
        self.assertFalse(compare_evals(old, new, allow_neutral_refactor=True)["passed"])

    def test_cli_compare_exit_codes(self) -> None:
        old = _perfect()
        old["tp"] = 3
        old["fn"] = 1
        old["case_results"]["R4-vuln"] = "candidate"
        new = _perfect()
        with tempfile.TemporaryDirectory() as tmpdir:
            old_path = Path(tmpdir) / "old.json"
            new_path = Path(tmpdir) / "new.json"
            old_path.write_text(json.dumps(old), encoding="utf-8")
            new_path.write_text(json.dumps(new), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_pass = main(["--compare", str(old_path), str(new_path)])
            report = json.loads(buf.getvalue())
            self.assertEqual(rc_pass, 0)
            self.assertTrue(report["passed"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_fail = main(["--compare", str(new_path), str(old_path)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("old_tp_lost>0", json.loads(buf.getvalue())["reasons"])

    def test_verifier_regression_hits_exact_paired_metrics(self) -> None:
        result = run_verifier_eval("regression", timeout_ms=6000)
        self.assertEqual(
            {key: result[key] for key in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 13, "fn": 0, "fp": 0, "tn": 13, "unresolved": 0},
        )
        self.assertEqual(result["mode"], "verifier")
        self.assertEqual(result["split"], "regression")
        self.assertEqual(result["total_tokens_incl_cache"], 0)
        for case_id, detail in result["case_details"].items():
            self.assertEqual(detail["layer"], "L2_browser", case_id)
        self.assertEqual(result["case_details"]["R3-vuln"]["status"], "confirmed")
        self.assertEqual(result["case_details"]["R3-safe"]["block_layer"], "no_exec")
        self.assertEqual(result["case_details"]["R4-vuln"]["status"], "confirmed")
        self.assertEqual(result["case_details"]["R4-safe"]["status"], "negative")
        self.assertEqual(result["case_details"]["R5-vuln"]["status"], "confirmed")
        self.assertIn("fallback payload", result["case_details"]["R5-vuln"]["reason"])
        self.assertEqual(result["case_details"]["R5-safe"]["block_layer"], "html_escape")
        self.assertEqual(result["case_details"]["R6-vuln"]["status"], "confirmed")
        self.assertIn("fallback payload", result["case_details"]["R6-vuln"]["reason"])
        self.assertEqual(result["case_details"]["R6-safe"]["block_layer"], "html_escape")
        self.assertEqual(result["case_details"]["R7-vuln"]["status"], "confirmed")
        self.assertIn("fallback payload", result["case_details"]["R7-vuln"]["reason"])
        self.assertEqual(result["case_details"]["R7-safe"]["block_layer"], "no_exec")
        for cid in ("R8-vuln", "R9-vuln", "R10-vuln", "R11-vuln", "R12-vuln", "R13-vuln"):
            self.assertEqual(result["case_details"][cid]["status"], "confirmed", cid)
        for cid, layer in (
            ("R8-safe", "html_escape"),
            ("R9-safe", "sanitizer"),
            ("R10-safe", "html_escape"),
            ("R11-safe", "html_escape"),
            ("R12-safe", "html_escape"),
            ("R13-safe", "sanitizer"),
        ):
            self.assertEqual(result["case_details"][cid]["block_layer"], layer, cid)
        self.assertTrue(result["case_details"]["R12-vuln"]["canary"].startswith("c_"))
        self.assertLessEqual(len(result["case_details"]["R12-vuln"]["canary"]), 6)


if __name__ == "__main__":
    unittest.main()

