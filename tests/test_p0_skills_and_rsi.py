"""P0.4 acceptance: core.md increment, tracked skill mirror and RSI skeleton."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from loop_pentest.verifiers.registry import get_plugin


REPO_ROOT = Path(__file__).resolve().parents[1]
GLOBAL_CORE = Path.home() / ".agents" / "skills" / "hunt-core" / "core.md"
GLOBAL_XSS = Path.home() / ".agents" / "skills" / "hunt-xss" / "SKILL.md"


class TestP0SkillsAndRsiSkeleton(unittest.TestCase):
    def test_core_appends_exactly_seven_lines_and_mirror_matches_global(self) -> None:
        global_text = GLOBAL_CORE.read_text(encoding="utf-8")
        mirror_text = (REPO_ROOT / "skills" / "hunt-core" / "core.md").read_text(encoding="utf-8")
        self.assertEqual(global_text, mirror_text)
        lines = global_text.splitlines()
        self.assertEqual(len(lines), 71)
        self.assertLessEqual(len(lines), 80)
        tail = lines[-7:]
        self.assertEqual(tail[0], "## 跨类线索交接")
        self.assertEqual(tail[5], "## 工具降级")
        joined = "\n".join(tail)
        for required in (
            "rsi/clues.jsonl",
            "source_vuln / primitive / target / param / evidence_ref / suggested_next",
            "Worker 不读取 rsi/",
            "不互读 SKILL.md",
            "browser_*",
            "外置验证器或 loop_pentest",
            "唯一 canary",
            "不要裸跑无护栏临时脚本",
        ):
            self.assertIn(required, joined)
        # Original discipline remains intact.
        self.assertTrue(global_text.startswith("# 漏洞挖掘核心工作流"))
        self.assertIn("## 证据分层", global_text)
        self.assertIn("## 验证后置", global_text)

    def test_xss_skill_mirror_and_measured_baseline_are_consistent(self) -> None:
        global_bytes = GLOBAL_XSS.read_bytes()
        mirror_bytes = (REPO_ROOT / "skills" / "hunt-xss" / "SKILL.md").read_bytes()
        self.assertEqual(global_bytes, mirror_bytes)
        lines = global_bytes.decode("utf-8").splitlines()
        self.assertLessEqual(len(lines), 120)
        digest = hashlib.sha256(global_bytes).hexdigest()

        baseline = json.loads((REPO_ROOT / "rsi" / "xss" / "baseline_v0.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline["status"], "measured")
        self.assertEqual(baseline["mode"], "live")
        self.assertEqual(baseline["run_mode"], "pure-blackbox")
        self.assertEqual(baseline["profile"], "xss")
        self.assertEqual(baseline["skill_path"], "hunt-xss/SKILL.md")
        self.assertRegex(baseline["skill_sha256"], r"^[0-9a-f]{64}$")
        self.assertLessEqual(baseline["skill_lines"], 120)
        self.assertLessEqual(len(lines), 120)
        for key in ("tp", "fn", "fp", "tn", "total_tokens_incl_cache", "elapsed_seconds"):
            self.assertIsInstance(baseline[key], (int, float), key)
        self.assertIn("R1-vuln", baseline["case_results"])
        self.assertIn("R5-vuln", baseline["case_results"])

    def test_rsi_skeleton_is_present_and_worker_default_is_runtime_only(self) -> None:
        rsi = REPO_ROOT / "rsi"
        for relative in (
            "clues.jsonl",
            "xss/staging.md",
            "xss/changelog.md",
            "xss/baseline_v0.json",
        ):
            self.assertTrue((rsi / relative).is_file(), relative)
        self.assertEqual((rsi / "clues.jsonl").read_text(encoding="utf-8"), "")
        staging = (rsi / "xss" / "staging.md").read_text(encoding="utf-8")
        changelog = (rsi / "xss" / "changelog.md").read_text(encoding="utf-8")
        self.assertIn("pending", staging)
        self.assertIn("人工 3 问", staging)
        self.assertIn("未晋升任何候选", changelog)
        self.assertIn("尚未测量", changelog)
        for text in (staging, changelog):
            self.assertNotIn("http://", text)
            self.assertNotIn("https://", text)
        default_skill = get_plugin("xss").default_skill
        self.assertNotIn("rsi", {part.lower() for part in default_skill.parts})
        self.assertNotIn("benchmarks", {part.lower() for part in default_skill.parts})


if __name__ == "__main__":
    unittest.main()

