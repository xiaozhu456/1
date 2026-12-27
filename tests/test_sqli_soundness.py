"""Soundness regression tests for SqliVerifier backed by real SQLite query tracing."""

from __future__ import annotations

import unittest

from benchmarks.sqli_soundness import (
    SOUNDNESS_CASES,
    run_soundness_eval,
    sql_skeleton,
)
from loop_pentest.verifiers.sqli_verifier import SqliVerifier


class TestSqliSoundness(unittest.TestCase):
    def test_sql_skeleton_distinguishes_bound_param_from_concat(self) -> None:
        safe = sql_skeleton("SELECT * FROM users WHERE email = 'alice'' OR 1=1--'")
        vuln = sql_skeleton("SELECT * FROM users WHERE email = 'alice' OR 1=1--'")
        self.assertEqual(safe, ("SELECT", "*", "FROM", "USERS", "WHERE", "EMAIL", "=", "<STR>"))
        self.assertNotEqual(safe, vuln)
        self.assertIn("OR", vuln)
        self.assertIn("<LINE_COMMENT>", vuln)

    def test_fail_closed_soundness_and_ast_oracle(self) -> None:
        report = run_soundness_eval(SqliVerifier(), SOUNDNESS_CASES)
        metrics = report["metrics"]
        by_id = {row["case_id"]: row for row in report["cases"]}

        # Hard invariant 1: zero false `negative (parameterized)` on AST-mutable/vulnerable queries.
        self.assertEqual(
            metrics["false_negative_as_safe"],
            0,
            f"false_negative_as_safe cases: {[r for r in report['cases'] if r['vulnerable'] and r['status'] == 'negative']}",
        )
        self.assertEqual(metrics["ast_mutable_stamped_negative"], 0)

        # Hard invariant 2: zero false `confirmed` on parameterized/patched twins.
        self.assertEqual(
            metrics["fp"],
            0,
            f"false positive cases: {[r for r in report['cases'] if not r['vulnerable'] and r['status'] in ('confirmed', 'confirmed_non_dom')]}",
        )

        # Hard invariant 3: every unresolved candidate carries a structured unresolved_reason.
        self.assertEqual(
            metrics["missing_unresolved_reason"],
            0,
            f"missing unresolved_reason: {[r for r in report['cases'] if r['status'] == 'candidate' and not r['unresolved_reason']]}",
        )

        # Real-shape cases that MUST confirm cleanly (not merely become candidate).
        for case in SOUNDNESS_CASES:
            row = by_id[case.case_id]
            if case.require_confirmed:
                self.assertEqual(row["status"], "confirmed", f"{case.case_id}: {row['reason']}")
            if not case.vulnerable and not case.mutated_submission:
                self.assertEqual(row["status"], "negative", f"{case.case_id}: {row['reason']}")
                self.assertEqual(row["block_layer"], "parameterized", f"{case.case_id}: {row['reason']}")

        # Exotic unmatched context returning SQLITE_ERROR must fail closed to candidate, never negative.
        self.assertEqual(by_id["EXOTIC-ERRONLY-unmatched"]["status"], "candidate")
        self.assertEqual(
            by_id["EXOTIC-ERRONLY-unmatched"]["unresolved_reason"],
            "syntax_error_unmatched_context",
        )
        # Unrecoverable mutated payloads on safe twins must fail closed to candidate, never negative.
        self.assertEqual(by_id["JS-LOGIN-safe-mutated"]["status"], "candidate")
        self.assertEqual(
            by_id["JS-LOGIN-safe-mutated"]["unresolved_reason"],
            "mutated_baseline_unrecoverable",
        )
        self.assertEqual(by_id["MUT-UNION-safe"]["status"], "candidate")
        self.assertEqual(
            by_id["MUT-UNION-safe"]["unresolved_reason"],
            "mutated_baseline_unrecoverable",
        )


if __name__ == "__main__":
    unittest.main()
