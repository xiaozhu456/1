"""Fail-closed soundness tests for IdorVerifier using server-side authz audit logs."""

from __future__ import annotations

import unittest

from benchmarks.idor_soundness import IDOR_SOUNDNESS_CASES, run_idor_soundness_eval
from loop_pentest.verifiers.idor_verifier import IdorVerifier


class TestIdorSoundness(unittest.TestCase):
    def test_idor_fail_closed_and_audit_oracle(self) -> None:
        report = run_idor_soundness_eval(IdorVerifier(), IDOR_SOUNDNESS_CASES)
        metrics = report["metrics"]
        self.assertEqual(metrics["false_negative_as_safe"], 0, report["cases"])
        self.assertEqual(metrics["fp"], 0, report["cases"])
        self.assertEqual(metrics["missing_unresolved_reason"], 0, report["cases"])

        for row in report["cases"]:
            if row["expect_status"]:
                self.assertEqual(row["status"], row["expect_status"], row)
            if row["expect_unresolved"]:
                self.assertEqual(row["unresolved_reason"], row["expect_unresolved"], row)
            if row["audit_cross_boundary_allowed"]:
                self.assertNotEqual(row["status"], "negative", row)


if __name__ == "__main__":
    unittest.main()
