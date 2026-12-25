"""End-to-end benchmark tests running over live localhost HTTP via GuardrailGateway."""

from __future__ import annotations

import unittest

from loop_pentest.benchmark import run_benchmark_comparison


class TestBenchmarkComparison(unittest.TestCase):
    def test_dual_loop_outperforms_single_pass_on_live_local_lab(self) -> None:
        reports = {rep.strategy_name: rep for rep in run_benchmark_comparison()}

        single = reports["single_pass_baseline"]
        dual = reports["dual_loop_article_baseline"]

        # Single-pass misses deep hidden endpoints & receives no Captain retries.
        self.assertLess(single.planted_matched, dual.planted_matched)
        self.assertEqual(single.high_critical_matched, 0)

        # Dual-loop hits all 5 planted vulnerabilities (including high & critical),
        # deduplicates cross-model duplicates, blocks destructive DELETE, and keeps
        # high prompt-prefix overlap.
        self.assertEqual(dual.planted_matched, 5)
        self.assertEqual(dual.recall_pct, 100.0)
        self.assertEqual(dual.high_critical_matched, 2)
        self.assertGreater(dual.metrics.raw_findings, dual.metrics.unique_findings)
        self.assertEqual(dual.metrics.guardrail_blocks, 1)
        self.assertGreaterEqual(dual.prefix_cache_hit_pct, 80.0)


if __name__ == "__main__":
    unittest.main()
