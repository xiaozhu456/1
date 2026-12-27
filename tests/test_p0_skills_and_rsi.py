"""P0.4 acceptance: core.md discipline, single-source repo skill parity, and RSI skeleton."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from loop_pentest.verifiers.registry import get_plugin


REPO_ROOT = Path(__file__).resolve().parents[1]
REPO_SKILLS = REPO_ROOT / "skills"
GLOBAL_SKILLS = Path.home() / ".agents" / "skills"
GLOBAL_CORE = GLOBAL_SKILLS / "hunt-core" / "core.md"
GLOBAL_XSS = GLOBAL_SKILLS / "hunt-xss" / "SKILL.md"


class TestP0SkillsAndRsiSkeleton(unittest.TestCase):
    def test_core_preserves_original_discipline_and_mirror_matches_global(self) -> None:
        global_text = GLOBAL_CORE.read_text(encoding="utf-8")
        mirror_text = (REPO_SKILLS / "hunt-core" / "core.md").read_text(encoding="utf-8")
        self.assertEqual(global_text, mirror_text)
        lines = global_text.splitlines()
        self.assertLessEqual(len(lines), 120)
        self.assertIn("## 跨类线索交接", lines)
        self.assertIn("## 工具降级", lines)
        for required in (
            "coverage_notes",
            "source_vuln / primitive / target / param / evidence_ref / suggested_next",
            "Worker 不读取 rsi/",
            "不互读 SKILL.md",
            "browser_*",
            "外置验证器或 loop_pentest",
            "唯一 canary",
            "不要裸跑无护栏临时脚本",
        ):
            self.assertIn(required, global_text)
        # Original discipline remains intact.
        self.assertTrue(global_text.startswith("# 漏洞挖掘核心工作流"))
        self.assertIn("## 证据分层", global_text)
        self.assertIn("## 验证后置", global_text)

    def test_all_tracked_hunt_skills_match_global_mirror_and_stay_compact(self) -> None:
        for rel in (
            "hunt-core/core.md",
            "hunt-core/catalog.md",
            "hunt-xss/SKILL.md",
            "hunt-sqli/SKILL.md",
            "hunt-idor/SKILL.md",
            "hunt-rsi/SKILL.md",
            "hunt-authn/SKILL.md",
            "hunt-cors/SKILL.md",
            "hunt-csrf/SKILL.md",
            "hunt-disclosure/SKILL.md",
            "hunt-file/SKILL.md",
            "hunt-logic/SKILL.md",
            "hunt-redirect/SKILL.md",
            "hunt-ssrf/SKILL.md",
        ):
            repo_file = REPO_SKILLS / rel
            global_file = GLOBAL_SKILLS / rel
            self.assertTrue(repo_file.is_file(), f"missing repo skill: {rel}")
            self.assertTrue(global_file.is_file(), f"missing global skill: {rel}")
            self.assertEqual(repo_file.read_bytes(), global_file.read_bytes(), f"mirror drift: {rel}")
            self.assertLessEqual(len(repo_file.read_text(encoding="utf-8").splitlines()), 120, rel)

    def test_xss_skill_mirror_and_measured_baseline_are_consistent(self) -> None:
        global_bytes = GLOBAL_XSS.read_bytes()
        mirror_bytes = (REPO_SKILLS / "hunt-xss" / "SKILL.md").read_bytes()
        self.assertEqual(global_bytes, mirror_bytes)
        lines = global_bytes.decode("utf-8").splitlines()
        self.assertLessEqual(len(lines), 120)
        digest = hashlib.sha256(global_bytes).hexdigest()
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

        baseline = json.loads((REPO_ROOT / "rsi" / "xss" / "baseline_v0.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline["status"], "measured")
        self.assertEqual(baseline["mode"], "live")
        self.assertEqual(baseline["run_mode"], "pure-blackbox")
        self.assertEqual(baseline["profile"], "xss")
        self.assertEqual(baseline["skill_path"], "hunt-xss/SKILL.md")
        self.assertRegex(baseline["skill_sha256"], r"^[0-9a-f]{64}$")
        self.assertLessEqual(baseline["skill_lines"], 120)
        for key in ("tp", "fn", "fp", "tn", "total_tokens_incl_cache", "elapsed_seconds"):
            self.assertIsInstance(baseline[key], (int, float), key)
        self.assertIn("R1-vuln", baseline["case_results"])
        self.assertIn("R5-vuln", baseline["case_results"])

    def test_rsi_skeleton_is_present_and_registry_prefers_repo_skills(self) -> None:
        rsi = REPO_ROOT / "rsi"
        for relative in (
            "xss/staging.md",
            "xss/changelog.md",
            "xss/baseline_v0.json",
            "sqli/staging.md",
            "sqli/changelog.md",
            "sqli/baseline_v0.json",
            "idor/staging.md",
            "idor/changelog.md",
            "idor/baseline_v0.json",
        ):
            self.assertTrue((rsi / relative).is_file(), relative)
        staging = (rsi / "xss" / "staging.md").read_text(encoding="utf-8")
        changelog = (rsi / "xss" / "changelog.md").read_text(encoding="utf-8")
        self.assertIn("pending", staging)
        self.assertIn("人工 3 问", staging)
        self.assertIn("未晋升任何候选", changelog)
        self.assertIn("尚未测量", changelog)
        for text in (staging, changelog):
            self.assertNotIn("http://", text)
            self.assertNotIn("https://", text)

        for profile in ("xss", "sqli", "idor"):
            default_skill = get_plugin(profile).default_skill.resolve()
            self.assertTrue(default_skill.is_relative_to(REPO_SKILLS.resolve()), (profile, default_skill))
            self.assertNotIn("rsi", {part.lower() for part in default_skill.parts})
            self.assertNotIn("benchmarks", {part.lower() for part in default_skill.parts})


if __name__ == "__main__":
    unittest.main()
