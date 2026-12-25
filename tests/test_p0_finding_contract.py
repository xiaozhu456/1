"""P0.3 acceptance: evidence contract fields and mandatory downgrade on persistence."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from loop_pentest import (
    ExternalAttackSurface,
    Finding,
    FindingStore,
    normalize_finding,
    save_state_artifacts,
)
from loop_pentest.pi_runtime import extract_worker_report


def _valid_confirmed() -> Finding:
    return Finding(
        vuln_type="XSS",
        severity="high",
        endpoint="/search",
        parameter="q",
        title="Reflected HTML-context XSS",
        evidence="control did not trigger; payload set the unique DOM marker",
        repro_request="GET /search?q=%3Cimg%20src%3Dx%20onerror%3D...%3E",
        model_id="magic/model",
        round_idx=2,
        evidence_marker="xss_can_9f3a2c1b",
        session_id="anonymous",
        status="confirmed",
        root_cause_key="/search/q/html_text",
        control_checked=True,
        setup_request="POST /comments body=comment=<payload>",
        evidence_ref="evidence/finding-001.txt",
        stored=True,
    )


class TestP0FindingContract(unittest.TestCase):
    def _persist(self, tmpdir: str, finding: Finding) -> dict:
        out = Path(tmpdir)
        (out / "evidence").mkdir(parents=True, exist_ok=True)
        (out / "evidence" / "finding-001.txt").write_text(
            "unique canary xss_can_9f3a2c1b observed in isolated browser context\n",
            encoding="utf-8",
        )
        store = FindingStore()
        store.add(finding)
        save_state_artifacts(out, ExternalAttackSurface("lab"), store)
        lines = (out / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        legacy = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        entry = json.loads(lines[0])
        self.assertEqual(legacy[0], entry)
        return entry

    def test_valid_confirmed_and_non_dom_are_preserved_with_jsonl_and_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            entry = self._persist(tmpdir, _valid_confirmed())
            self.assertEqual(entry["status"], "confirmed")
            self.assertTrue(entry["control_checked"])
            self.assertEqual(entry["setup_request"], "POST /comments body=comment=<payload>")
            self.assertEqual(entry["evidence_ref"], "evidence/finding-001.txt")
            self.assertEqual(entry["evidence_marker"], "xss_can_9f3a2c1b")

            loaded = FindingStore.load_json(Path(tmpdir) / "findings.jsonl")
            primary = loaded.unique_findings()[0].primary
            self.assertEqual(primary.status, "confirmed")
            self.assertTrue(primary.control_checked)
            self.assertTrue(primary.stored)
            self.assertEqual(primary.evidence_ref, "evidence/finding-001.txt")

            non_dom = self._persist(
                tmpdir,
                replace(_valid_confirmed(), vuln_type="Other", status="confirmed_non_dom"),
            )
            self.assertEqual(non_dom["status"], "confirmed_non_dom")

    def test_missing_or_generic_canary_downgrades_even_with_file_and_control(self) -> None:
        for marker in ("", "1", "true", "alert(1)", "  ALERT(1)  ", "<script>alert(1)</script>"):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmpdir:
                original = replace(_valid_confirmed(), evidence_marker=marker)
                entry = self._persist(tmpdir, original)
                self.assertEqual(entry["status"], "candidate")
                self.assertIn("missing_or_generic_evidence_marker", entry["evidence"])
                self.assertIn("contract_downgrade[confirmed]", entry["evidence"])
                self.assertEqual(original.status, "confirmed")

    def test_unchecked_control_downgrades(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            entry = self._persist(tmpdir, replace(_valid_confirmed(), control_checked=False))
        self.assertEqual(entry["status"], "candidate")
        self.assertIn("control_not_checked", entry["evidence"])

    def test_stored_requires_setup_request_but_reflected_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            stored_missing = replace(_valid_confirmed(), stored=True, setup_request="")
            entry = self._persist(tmpdir, stored_missing)
            self.assertEqual(entry["status"], "candidate")
            self.assertIn("stored_missing_setup_request", entry["evidence"])

        with tempfile.TemporaryDirectory() as tmpdir:
            reflected = replace(_valid_confirmed(), stored=False, setup_request="")
            entry = self._persist(tmpdir, reflected)
            self.assertEqual(entry["status"], "confirmed")

    def test_missing_empty_traversal_and_absolute_evidence_refs_downgrade(self) -> None:
        cases = [
            ("", "evidence_ref_missing"),
            ("evidence/does-not-exist.txt", "evidence_ref_missing_file"),
            ("evidence/empty.txt", "evidence_ref_empty_file"),
            ("../outside.txt", "evidence_ref_outside_evidence_dir"),
            (r"C:\Windows\win.ini", "evidence_ref_outside_evidence_dir"),
        ]
        for ref, expected in cases:
            with self.subTest(ref=ref), tempfile.TemporaryDirectory() as tmpdir:
                out = Path(tmpdir)
                (out / "evidence").mkdir()
                (out / "outside.txt").write_text("not evidence", encoding="utf-8")
                (out / "evidence" / "empty.txt").write_text("  \n", encoding="utf-8")
                entry = self._persist(tmpdir, replace(_valid_confirmed(), evidence_ref=ref))
                self.assertEqual(entry["status"], "candidate")
                self.assertIn(expected, entry["evidence"])

    def test_unknown_status_and_negative_without_block_layer_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            entry = self._persist(tmpdir, replace(_valid_confirmed(), status="verified"))
            self.assertEqual(entry["status"], "candidate")
            self.assertIn("unknown_status", entry["evidence"])
        with tempfile.TemporaryDirectory() as tmpdir:
            entry = self._persist(
                tmpdir,
                replace(_valid_confirmed(), status="negative", block_layer=""),
            )
            self.assertEqual(entry["status"], "candidate")
            self.assertIn("negative_missing_block_layer", entry["evidence"])
        with tempfile.TemporaryDirectory() as tmpdir:
            entry = self._persist(
                tmpdir,
                replace(_valid_confirmed(), status="negative", block_layer="csp"),
            )
            self.assertEqual(entry["status"], "negative")
            self.assertEqual(entry["block_layer"], "csp")

    def test_normalize_is_idempotent_and_worker_report_parses_new_fields(self) -> None:
        original = replace(_valid_confirmed(), control_checked=False)
        once = normalize_finding(original)
        twice = normalize_finding(once)
        self.assertEqual(once, twice)
        self.assertEqual(twice.evidence.count("contract_downgrade"), 1)

        report = extract_worker_report(
            assistant_text=(
                "```json\n"
                + json.dumps(
                    {
                        "findings": [
                            {
                                "vuln_type": "XSS",
                                "severity": "high",
                                "endpoint": "/comments",
                                "parameter": "comment",
                                "title": "Stored XSS",
                                "evidence": "observed marker",
                                "repro_request": "GET /comments",
                                "evidence_marker": "xss_can_89abcdef",
                                "status": "confirmed",
                                "control_checked": True,
                                "stored": True,
                                "setup_request": "POST /comments body=comment=x",
                                "evidence_ref": "evidence/finding-001.txt",
                                "root_cause_key": "/comments/comment/html_text",
                                "block_layer": "",
                            },
                            {
                                "vuln_type": "XSS",
                                "severity": "low",
                                "endpoint": "/safe",
                                "parameter": "q",
                                "title": "Blocked",
                                "status": "negative",
                                "block_layer": "csp",
                                "control_checked": "false",
                            },
                        ]
                    }
                )
                + "\n```"
            ),
            model_id="magic/model",
            round_idx=2,
            tool_executions=1,
        )
        confirmed, blocked = report.findings
        self.assertEqual(confirmed.status, "confirmed")
        self.assertTrue(confirmed.control_checked)
        self.assertTrue(confirmed.stored)
        self.assertEqual(confirmed.setup_request, "POST /comments body=comment=x")
        self.assertEqual(confirmed.root_cause_key, "/comments/comment/html_text")
        self.assertEqual(blocked.status, "negative")
        self.assertEqual(blocked.block_layer, "csp")
        self.assertFalse(blocked.control_checked)


if __name__ == "__main__":
    unittest.main()

