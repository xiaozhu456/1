"""Tests for deterministic RSI digest, strict sanitization, and upgraded eval_gate."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.eval_gate import compare_evals
from loop_pentest.rsi_digest import classify_finding, digest_run, format_digest_markdown, sanitize_text


class TestRsiDigestAndEvalGate(unittest.TestCase):
    def test_sanitize_text_strips_sensitive_and_target_details(self) -> None:
        raw = (
            "GET http://192.168.111.20:8080/level5/index.php?q=<img src=x onerror=alert('xss_can_11223344')> "
            "Cookie: sid=supersecret; Authorization: Bearer abc.def.ghi"
        )
        cleaned = sanitize_text(raw, limit=400)
        for forbidden in ("192.168.111.20", "supersecret", "abc.def.ghi", "<img", "xss_can_11223344"):
            self.assertNotIn(forbidden, cleaned)
        self.assertIn("[URL]", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_classify_finding_routes_bugs_to_code_and_gaps_to_skill(self) -> None:
        self.assertEqual(
            classify_finding({"status": "confirmed", "endpoint": "/level1/index.php"})[0],
            "confirmed",
        )
        self.assertEqual(
            classify_finding(
                {
                    "status": "candidate",
                    "block_layer": "env_unavailable",
                    "verification_note": "control=unsupported_browser_method:POST",
                }
            ),
            ("tool_or_verifier_bug", "unsupported_browser_method"),
        )
        self.assertEqual(
            classify_finding(
                {
                    "status": "candidate",
                    "block_layer": "policy_literal_only",
                    "verification_note": "exact literal required",
                }
            ),
            ("policy_conflict", "policy_literal_only"),
        )
        self.assertEqual(
            classify_finding(
                {
                    "status": "negative",
                    "block_layer": "csp",
                    "verification_note": "CSP blocked payload",
                }
            ),
            ("real_defense", "csp"),
        )
        self.assertEqual(
            classify_finding({"status": "negative", "block_layer": "parameterized"}),
            ("real_defense", "parameterized"),
        )
        self.assertEqual(
            classify_finding({"status": "negative", "block_layer": "authz"}),
            ("real_defense", "authz"),
        )
        cleaned_multi = sanitize_text("canary sqli_probe_a1b2c3d4 and idor_probe_99887766")
        self.assertNotIn("sqli_probe_a1b2c3d4", cleaned_multi)
        self.assertNotIn("idor_probe_99887766", cleaned_multi)
        self.assertEqual(
            classify_finding(
                {
                    "status": "candidate",
                    "block_layer": "authz",
                    "verification_note": "blocked by guardrail: QPS rate limit exceeded",
                }
            ),
            ("tool_or_verifier_bug", "qps_rate_limited"),
        )
        self.assertEqual(
            classify_finding(
                {
                    "status": "candidate",
                    "verification_note": "true payload failed: request_error:GuardrailViolation",
                }
            ),
            ("tool_or_verifier_bug", "guardrail_blocked"),
        )
        self.assertEqual(
            classify_finding(
                {
                    "status": "candidate",
                    "verification_note": "parameter not found in request; cannot build control",
                }
            ),
            ("tool_or_verifier_bug", "unparseable_request"),
        )
        self.assertEqual(
            classify_finding(
                {
                    "status": "candidate",
                    "block_layer": "",
                    "verification_note": "raw payload reflection present but no browser execution observed",
                }
            ),
            ("reasoning_gap", "raw_reflection_untriggered"),
        )

    def test_digest_run_buckets_dedup_and_mutation_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            findings = [
                {"status": "confirmed", "endpoint": "http://10.0.0.1/level5/a.php"},
                {"status": "confirmed", "endpoint": "http://10.0.0.1/level5/b.php"},
                {
                    "status": "candidate",
                    "endpoint": "http://10.0.0.1/level3/index.php",
                    "verification_note": "unsupported_browser_method:POST",
                },
                {
                    "status": "candidate",
                    "endpoint": "http://10.0.0.1/level14/index.php",
                    "verification_note": "control context also triggered",
                },
                {
                    "status": "negative",
                    "endpoint": "http://10.0.0.1/level31/index.php",
                    "block_layer": "csp",
                },
                {
                    "status": "candidate",
                    "endpoint": "http://10.0.0.1/level9/index.php",
                    "verification_note": "raw payload reflection present",
                },
            ]
            (root / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
            (root / "summary.json").write_text(
                json.dumps(
                    {
                        "skill_sha256": "abc123",
                        "total_outer_rounds": 5,
                        "captain_retries": 2,
                        "total_tokens": 50000,
                        "cost": {"total_tokens_incl_cache": 50000, "tool_errors": 1},
                        "safety": {"cleaned_resources": 0},
                    }
                ),
                encoding="utf-8",
            )
            (root / "created_resources.jsonl").write_text(
                json.dumps({"method": "POST", "url": "http://10.0.0.1/level3/index.php", "status": 200}) + "\n",
                encoding="utf-8",
            )
            digest = digest_run(root)
            self.assertEqual(digest["confirmed_groups"], 1)
            self.assertEqual(digest["duplicate_confirmed_in_same_group"], 1)
            self.assertEqual(digest["code_fix_signals"]["unsupported_browser_method"], 1)
            self.assertEqual(digest["code_fix_signals"]["control_noise"], 1)
            self.assertEqual(digest["buckets"]["real_defense"], 1)
            self.assertEqual(digest["buckets"]["reasoning_gap"], 1)
            self.assertEqual(digest["mutations"]["total"], 1)
            md = format_digest_markdown(digest)
            self.assertNotIn("10.0.0.1", md)
            self.assertIn("Route to Code Fixes", md)

    def test_eval_gate_always_reports_per_case_token_delta_and_change_scope(self) -> None:
        old = {
            "tp": 3,
            "fp": 0,
            "skill_sha256": "aaa",
            "total_tokens_incl_cache": 729717,
            "case_results": {f"R{i}-vuln": "confirmed" if i <= 3 else "candidate" for i in range(1, 6)}
            | {f"R{i}-safe": "negative" for i in range(1, 6)},
            "case_expectations": {f"R{i}-vuln": "confirmed" for i in range(1, 6)}
            | {f"R{i}-safe": "negative" for i in range(1, 6)},
            "job_summary": {"cost": {"worker_uncached_in": 54840, "worker_out": 59325}},
        }
        new = {
            "tp": 10,
            "fp": 0,
            "skill_sha256": "bbb",
            "total_tokens_incl_cache": 1077024,
            "case_results": {f"R{i}-vuln": "confirmed" for i in range(1, 11)}
            | {f"R{i}-safe": "negative" for i in range(1, 17)},
            "job_summary": {"cost": {"worker_uncached_in": 157165, "worker_out": 112563}},
        }
        report = compare_evals(old, new)
        self.assertTrue(report["passed"])
        self.assertEqual(report["change_scope"], "skill")
        self.assertLess(report["token_per_case_delta_pct"], -40.0)
        self.assertLess(report["uncached_out_per_case_delta_pct"], 0.0)


if __name__ == "__main__":
    unittest.main()
