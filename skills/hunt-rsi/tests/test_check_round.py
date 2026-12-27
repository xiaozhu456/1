"""Synthetic records exercise isolation/integrity, not vulnerability reproduction."""

import contextlib
import copy
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path


SPEC = importlib.util.spec_from_file_location("check_round", Path(__file__).resolve().parents[1] / "scripts" / "check_round.py")
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class RoundContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hunt-rsi-contract-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "approved"
        self.root.mkdir()
        self.expected = {"scope_id": "review-test", "class_id": "authn", "focus_id": "F1", "snapshot_id": "S1"}
        artifacts = {}
        for ref, kind in (("case", "observation"), ("control", "control"), ("impact", "impact")):
            path = self.root / f"{ref}.txt"
            path.write_text(f"Synthetic contract fixture: {kind}. Not runtime security evidence.\n", encoding="utf-8")
            artifacts[ref] = {"path": str(path), "sha256": checker.digest(path), "locator": "line 1 (synthetic)", "snapshot_id": "S1", "kind": kind}
        self.data = {
            "schema_version": "hunt-review-v1", "mode": "review-only", **self.expected,
            **checker.skill_hashes("authn"), "round_id": "r01", "parent_round_id": None,
            "delta_from": None, "attempt": 1, "kind": "scheduled",
            "variant": {"id": "fixture-shape", "dimension": "contract", "change": "synthetic shape only"},
            "model": {"id": "manual-review", "reasoning_effort": "unknown"},
            "artifacts": artifacts, "review_refs": ["case"], "run_state": "done", "stop_reason": "",
            "increment": {"routes": [], "endpoints": [], "params": [], "facts": [{"id": "fact-1", "fact": "A synthetic fixture exists.", "evidence_refs": ["case"]}], "deadends": [], "findings": []},
            "negative_conclusions": [], "coverage_notes": [], "rule_gaps": [],
            "next_review": {"dimension": "local policy", "missing": []}, "notes": "Synthetic contract tests only.",
        }

    def save(self, data=None, name="round.json"):
        path = self.base / name
        path.write_text(json.dumps(self.data if data is None else data, ensure_ascii=False), encoding="utf-8")
        return path

    def validate(self, data=None, previous=None):
        return checker.validate_round(self.save(data), self.expected, [self.root], previous)

    def finding(self, status="candidate"):
        candidate = status == "candidate"
        item = {
            "id": "item-1", "root_cause_id": "root-1", "title": "Synthetic schema example",
            "status": status, "verification": "unresolved" if candidate else "rejected" if status == "negative" else "verified",
            "evidence_level": "hypothesis" if candidate else "verified",
            "evidence": "ctx=synthetic | flow=shape only | assumption=none asserted | impact=not assessed",
            "evidence_refs": ["case"], "control_refs": [] if candidate else ["control"],
            "impact_ref": None if candidate or status == "negative" else "impact",
            "impact": "Synthetic field; no security conclusion.", "fix": "Not a real finding.",
            "missing": ["No runtime claim has been tested."] if candidate else [],
        }
        if status == "negative":
            item["blocking_mechanism"] = "Synthetic field for format validation."
        return item

    def test_valid_record_only_attests_to_contract(self):
        self.data["increment"]["findings"] = [self.finding()]
        result = self.validate()
        self.assertEqual(result["contract"], "valid")
        self.assertEqual(result["evidence_truth"], "not_assessed")

    def test_complete_claim_shape_requires_control_and_impact(self):
        claim = self.finding("confirmed")
        self.data["increment"]["findings"] = [claim]
        self.assertEqual(self.validate()["findings"], 1)
        claim["control_refs"] = []
        with self.assertRaises(checker.ContractError):
            self.validate()
        claim["control_refs"] = ["control"]
        claim["impact_ref"] = None
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_candidate_must_keep_explicit_gap(self):
        claim = self.finding()
        claim["missing"] = []
        self.data["increment"]["findings"] = [claim]
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_negative_is_separate_and_needs_verified_block(self):
        claim = self.finding("negative")
        self.data["negative_conclusions"] = [claim]
        self.assertEqual(self.validate()["negative_conclusions"], 1)
        claim["evidence_level"] = "observed"
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_negative_cannot_pollute_findings(self):
        self.data["increment"]["findings"] = [self.finding("negative")]
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_another_class_is_not_the_same_review(self):
        self.data["class_id"] = "idor"
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_artifact_snapshot_cannot_be_inherited(self):
        self.data["artifacts"]["case"]["snapshot_id"] = "old-S0"
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_changed_skill_starts_a_new_episode(self):
        self.data["skill_sha256"] = "0" * 64
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_reference_must_resolve_inside_explicit_roots(self):
        outside = self.base / "outside.txt"
        outside.write_text("Synthetic outside-root fixture.", encoding="utf-8")
        self.data["artifacts"]["case"].update(path="outside.txt", sha256=checker.digest(outside))
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_digest_change_invalidates_reference(self):
        Path(self.data["artifacts"]["case"]["path"]).write_text("Changed synthetic fixture.", encoding="utf-8")
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_unknown_evidence_reference_is_rejected(self):
        self.data["increment"]["facts"][0]["evidence_refs"] = ["not-present"]
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_control_cannot_alias_the_observation_position(self):
        self.data["artifacts"]["control"] = {**self.data["artifacts"]["case"], "kind": "control"}
        self.data["increment"]["findings"] = [self.finding("confirmed")]
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_unc_reference_is_rejected_before_resolving(self):
        self.data["artifacts"]["case"]["path"] = r"\\example.invalid\share\fixture.txt"
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_followup_keeps_parent_and_boundary(self):
        previous = self.save(name="previous.json")
        self.data.update(round_id="r02", parent_round_id="r01", delta_from="r01", attempt=2)
        self.assertEqual(self.validate(previous=previous)["round_id"], "r02")
        self.data["parent_round_id"] = "unrelated-round"
        with self.assertRaises(checker.ContractError):
            self.validate(previous=previous)

    def test_followup_from_another_scope_is_rejected(self):
        old = copy.deepcopy(self.data)
        old["scope_id"] = "other-review"
        previous = self.save(old, "previous.json")
        self.data.update(round_id="r02", parent_round_id="r01", delta_from="r01", attempt=2)
        with self.assertRaises(checker.ContractError):
            self.validate(previous=previous)

    def test_handoff_is_a_neutral_clue_not_a_verdict(self):
        clue = {"clue_id": "clue-1", "parent_clue_id": None, "scope_id": "review-test", "snapshot_id": "S1", "source_vuln": "authn", "primitive": "field selection", "target": "fixture-handler", "param": "", "evidence_ref": "case", "suggested_next": "disclosure", "observed": "Synthetic field appears in the fixture.", "missing": ["Disclosure policy."]}
        self.data["coverage_notes"] = [clue]
        self.assertEqual(self.validate()["contract"], "valid")
        clue["status"] = "confirmed"
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_blocked_is_not_negative_or_an_effective_review(self):
        self.data.update(run_state="blocked", stop_reason="Synthetic dependency unavailable.", artifacts={}, review_refs=[])
        self.data["increment"]["facts"] = []
        self.assertEqual(self.validate()["contract"], "valid")
        self.data["run_state"] = "done"
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_unknown_increment_fields_cannot_be_silently_dropped(self):
        self.data["increment"]["negative_conclusions"] = []
        with self.assertRaises(checker.ContractError):
            self.validate()

    def test_duplicate_json_keys_are_rejected(self):
        path = self.save()
        path.write_text(path.read_text(encoding="utf-8").replace('"mode": "review-only"', '"mode": "review-only", "mode": "review-only"'), encoding="utf-8")
        with self.assertRaises(checker.ContractError):
            checker.validate_round(path, self.expected, [self.root])

    def test_cli_exit_codes_and_diagnostics_do_not_echo_record_contents(self):
        args = [str(self.save()), "--expect-scope", "review-test", "--expect-class", "authn", "--expect-focus", "F1", "--expect-snapshot", "S1", "--artifact-root", str(self.root)]
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(checker.main(args), 0)
        self.assertEqual(json.loads(captured.getvalue())["evidence_truth"], "not_assessed")
        self.data["notes"] = "SYNTHETIC_PRIVATE_SENTINEL"
        self.data["class_id"] = "other"
        self.save()
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(checker.main(args), 1)
        self.assertNotIn("SYNTHETIC_PRIVATE_SENTINEL", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
