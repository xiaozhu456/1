"""Soundness regression tests for SqliVerifier backed by real SQLite query tracing."""

from __future__ import annotations

import unittest

from urllib.parse import quote

from benchmarks.sqli_hard_lab import HARD_SQLI_CASES, HardSqliLabServer
from benchmarks.sqli_soundness import (
    SOUNDNESS_CASES,
    run_soundness_eval,
    sql_skeleton,
)
from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.models import Finding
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

    def test_order_by_and_limit_soundness_and_mutated_seeds(self) -> None:
        verifier = SqliVerifier()
        with HardSqliLabServer() as lab:
            gateway = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
            )
            expectations = {
                "HARD-ORD-vuln": ("confirmed", ""),
                "HARD-ORD-safe": ("negative", "parameterized"),
                "HARD-LIM-vuln": ("confirmed", ""),
                "HARD-LIM-safe": ("negative", "parameterized"),
                "HARD-BLIND-vuln": ("confirmed", ""),
                "HARD-BLIND-safe": ("negative", "parameterized"),
            }
            for case in HARD_SQLI_CASES:
                if case.case_id not in expectations:
                    continue
                gateway.reset_round_budget()
                lab.clear_traces()
                exp_status, exp_block = expectations[case.case_id]
                f = Finding(
                    vuln_type="SQLi",
                    severity="high",
                    endpoint=f"{lab.base_url}{case.endpoint}",
                    parameter=case.parameter,
                    title=case.case_id,
                    evidence="hard split verifier test",
                    repro_request=f"{case.method} {case.endpoint}{case.seed_url_suffix}",
                    model_id="test",
                    round_idx=1,
                )
                res = verifier.verify(f, {lab.base_url}, requester=gateway, allowed_hosts=("127.0.0.1",))
                with self.subTest(case=case.case_id):
                    self.assertEqual(res.status, exp_status, res.reason)
                    if exp_block:
                        self.assertEqual(res.block_layer, exp_block, res.reason)
                    if case.vulnerable:
                        self.assertTrue(lab.ast_mutable(case.endpoint), case.case_id)
                    elif case.case_id != "HARD-ORD-safe":
                        self.assertFalse(lab.ast_mutable(case.endpoint), case.case_id)
                    else:
                        # Allowlist switches only between permitted identifiers (ID/NAME/PRICE), never injected clauses.
                        with lab._state.lock:
                            traces = list(lab._state.traces.get(case.endpoint, []))
                        self.assertTrue(all("CASE" not in t and "AND" not in t for t in traces), traces)

            # Mutated ORDER BY / LIMIT payloads submitted by workers recover clean baselines.
            mutated_cases = [
                ("/hard/order/vuln", "sort", "(CASE WHEN 1=1 THEN name END) DESC", "confirmed"),
                ("/hard/order/vuln", "sort", "name DESC", "confirmed"),
                ("/hard/order/safe", "sort", "name DESC", "negative"),
                ("/hard/limit/vuln", "limit", "1+1", "confirmed"),
                ("/hard/limit/safe", "limit", "1+1", "negative"),
            ]
            for path, param, raw_val, exp_status in mutated_cases:
                gateway.reset_round_budget()
                f = Finding(
                    vuln_type="SQLi",
                    severity="high",
                    endpoint=f"{lab.base_url}{path}",
                    parameter=param,
                    title=f"mut:{path}:{raw_val}",
                    evidence="mutated seed test",
                    repro_request=f"GET {path}?{param}={quote(raw_val, safe='')}",
                    model_id="test",
                    round_idx=1,
                )
                res = verifier.verify(f, {lab.base_url}, requester=gateway, allowed_hosts=("127.0.0.1",))
                with self.subTest(path=path, raw_val=raw_val):
                    self.assertEqual(res.status, exp_status, res.reason)


if __name__ == "__main__":
    unittest.main()
