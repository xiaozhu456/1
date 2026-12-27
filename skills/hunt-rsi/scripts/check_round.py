"""Read-only contract checks for local defensive review records; no runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


CLASSES = frozenset({"sqli", "xss", "idor", "authn", "disclosure", "redirect", "cors", "csrf", "ssrf", "file", "logic"})
BUCKETS = ("routes", "endpoints", "params", "facts", "deadends", "findings")
IDENTITY = ("scope_id", "class_id", "focus_id", "snapshot_id")
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
SKILLS_ROOT = Path(__file__).resolve().parents[2]
TOP_KEYS = {
    "schema_version", "mode", *IDENTITY, "core_sha256", "skill_sha256",
    "round_id", "parent_round_id", "delta_from", "attempt", "kind", "variant",
    "model", "artifacts", "review_refs", "run_state", "stop_reason", "increment",
    "negative_conclusions", "coverage_notes", "rule_gaps", "next_review", "notes",
}
FINDING_KEYS = {
    "id", "root_cause_id", "title", "status", "verification", "evidence_level",
    "evidence", "evidence_refs", "control_refs", "impact_ref", "impact", "fix", "missing",
}
CLUE_KEYS = {
    "clue_id", "parent_clue_id", "scope_id", "snapshot_id", "source_vuln",
    "primitive", "target", "param", "evidence_ref", "suggested_next", "observed", "missing",
}


class ContractError(ValueError):
    pass


def require(condition: bool, location: str, message: str) -> None:
    if not condition:
        raise ContractError(f"{location}: {message}")


def text(value, location: str, *, empty: bool = False) -> str:
    require(isinstance(value, str), location, "must be text")
    require(empty or bool(value.strip()), location, "must not be empty")
    return value


def identifier(value, location: str, *, nullable: bool = False):
    if value is None and nullable:
        return None
    require(bool(ID_RE.fullmatch(text(value, location))), location, "invalid identifier")
    return value


def record(value, keys: set[str], location: str) -> dict:
    require(isinstance(value, dict), location, "must be an object")
    require(set(value) == keys, location, "missing or unknown fields")
    return value


def items(value, location: str) -> list:
    require(isinstance(value, list), location, "must be an array")
    return value


def strings(value, location: str) -> list:
    result = items(value, location)
    for index, entry in enumerate(result):
        text(entry, f"{location}[{index}]")
    return result


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def skill_hashes(class_id: str) -> dict[str, str]:
    require(class_id in CLASSES, "class_id", "unregistered class")
    return {
        "core_sha256": digest(SKILLS_ROOT / "hunt-core" / "core.md"),
        "skill_sha256": digest(SKILLS_ROOT / f"hunt-{class_id}" / "SKILL.md"),
    }


def local_path(value, base: Path, location: str) -> Path:
    raw = text(str(value) if isinstance(value, Path) else value, location)
    require(not raw.startswith(("\\\\", "//")), location, "network paths are not allowed")
    require("://" not in raw, location, "URLs are not local evidence")
    path = Path(raw)
    resolved = (path if path.is_absolute() else base / path).resolve()
    require(not str(resolved).startswith(("\\\\", "//")), location, "resolved path is not local")
    # Windows alternate data streams are not regular evidence files.
    require(":" not in str(resolved)[len(resolved.anchor):], location, "alternate streams are not allowed")
    return resolved


def unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "json", "duplicate object key")
        result[key] = value
    return result


def read_round(path: Path) -> dict:
    require(path.is_file(), "round", "file is missing")
    require(path.stat().st_size <= 2_000_000, "round", "record exceeds 2 MB")
    return record(json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_object), TOP_KEYS, "round")


def validate_round(round_path, expected: dict, artifact_roots: list, previous_path=None) -> dict:
    """Check structure/integrity only. Does not establish that a claim is true."""
    record(expected, set(IDENTITY), "expected")
    require(bool(artifact_roots), "artifact_roots", "at least one explicit root is required")
    roots = [local_path(root, Path.cwd(), "artifact_root") for root in artifact_roots]
    require(all(root.is_dir() for root in roots), "artifact_roots", "root must be an existing directory")
    path = local_path(round_path, Path.cwd(), "round")
    data = read_round(path)
    require(data["schema_version"] == "hunt-review-v1", "schema_version", "unsupported version")
    require(data["mode"] == "review-only", "mode", "only defensive review records are supported")
    for key in IDENTITY:
        identifier(data[key], key)
        require(data[key] == expected[key], key, "does not match the expected review boundary")
    for key, actual in skill_hashes(data["class_id"]).items():
        require(data[key] == actual, key, "does not match the current local skill version")
    identifier(data["round_id"], "round_id")
    identifier(data["parent_round_id"], "parent_round_id", nullable=True)
    identifier(data["delta_from"], "delta_from", nullable=True)
    require(type(data["attempt"]) is int and data["attempt"] > 0, "attempt", "must be a positive integer")
    require(data["kind"] in ("scheduled", "rework"), "kind", "invalid review kind")
    for key in ("variant", "model", "next_review"):
        keys = {"id", "dimension", "change"} if key == "variant" else {"id", "reasoning_effort"} if key == "model" else {"dimension", "missing"}
        value = record(data[key], keys, key)
        for field, entry in value.items():
            strings(entry, f"{key}.{field}") if field == "missing" else text(entry, f"{key}.{field}")
    text(data["notes"], "notes", empty=True)
    require(data["run_state"] in ("done", "blocked", "error"), "run_state", "invalid run state")
    text(data["stop_reason"], "stop_reason", empty=data["run_state"] == "done")
    if previous_path is None:
        require(data["parent_round_id"] is None and data["delta_from"] is None, "parent_round_id", "provide --previous for a continuing review")
    else:
        previous = validate_round_header(previous_path, expected)
        require(data["round_id"] != previous["round_id"], "round_id", "must differ from the previous round")
        require(data["parent_round_id"] == previous["round_id"], "parent_round_id", "does not identify the previous round")
        allowed_delta = {previous["round_id"], previous["delta_from"]}
        require(data["delta_from"] in allowed_delta, "delta_from", "not linked to the previous incremental chain")

    artifacts = data["artifacts"]
    require(isinstance(artifacts, dict), "artifacts", "must be an object")
    signatures = {}
    for ref, artifact in artifacts.items():
        identifier(ref, "artifact_id")
        record(artifact, {"path", "sha256", "locator", "snapshot_id", "kind"}, f"artifacts.{ref}")
        require(artifact["snapshot_id"] == data["snapshot_id"], f"artifacts.{ref}", "snapshot mismatch")
        require(artifact["kind"] in ("source", "observation", "control", "impact", "blocker"), f"artifacts.{ref}", "invalid artifact kind")
        locator = text(artifact["locator"], f"artifacts.{ref}.locator")
        evidence_path = local_path(artifact["path"], path.parent, f"artifacts.{ref}.path")
        require(any(evidence_path.is_relative_to(root) for root in roots), f"artifacts.{ref}.path", "outside the explicit artifact roots")
        require(evidence_path.is_file(), f"artifacts.{ref}.path", "file is missing")
        sha = text(artifact["sha256"], f"artifacts.{ref}.sha256")
        require(bool(SHA_RE.fullmatch(sha)) and digest(evidence_path) == sha, f"artifacts.{ref}.sha256", "hash mismatch")
        signatures[ref] = (evidence_path, locator)

    def refs(value, location: str, *, nonempty: bool = True) -> list:
        result = strings(value, location)
        require(not nonempty or bool(result), location, "requires evidence references")
        require(len(result) == len(set(result)), location, "duplicate reference")
        require(all(ref in artifacts for ref in result), location, "unknown artifact reference")
        return result

    refs(data["review_refs"], "review_refs", nonempty=data["run_state"] == "done")
    increment = record(data["increment"], set(BUCKETS), "increment")
    for bucket in ("routes", "endpoints", "params"):
        strings(increment[bucket], f"increment.{bucket}")
    for bucket, keys in (("facts", {"id", "fact", "evidence_refs"}), ("deadends", {"target", "observed", "evidence_refs"})):
        for index, entry in enumerate(items(increment[bucket], bucket)):
            loc = f"increment.{bucket}[{index}]"
            record(entry, keys, loc)
            for field in keys - {"evidence_refs"}:
                text(entry[field], f"{loc}.{field}")
            refs(entry["evidence_refs"], f"{loc}.evidence_refs")

    finding_ids = set()
    for bucket, findings in (("findings", increment["findings"]), ("negative_conclusions", data["negative_conclusions"])):
        for index, finding in enumerate(items(findings, bucket)):
            loc = f"{bucket}[{index}]"
            negative = bucket == "negative_conclusions"
            record(finding, FINDING_KEYS | ({"blocking_mechanism"} if negative else set()), loc)
            for field in ("id", "root_cause_id", "title", "impact", "fix"):
                text(finding[field], f"{loc}.{field}")
            require(finding["id"] not in finding_ids, loc, "duplicate finding id")
            finding_ids.add(finding["id"])
            status = finding["status"]
            require(status in (("negative",) if negative else ("confirmed", "candidate")), loc, "status is in the wrong bucket")
            require(finding["evidence_level"] in ("observed", "hypothesis", "verified"), loc, "invalid evidence level")
            line = text(finding["evidence"], f"{loc}.evidence")
            parts = line.split(" | ")
            require("\n" not in line and "\r" not in line and len(parts) == 4 and all(part.startswith(prefix) and len(part) > len(prefix) for part, prefix in zip(parts, ("ctx=", "flow=", "assumption=", "impact="))), loc, "evidence must be one compact four-field line")
            observations = refs(finding["evidence_refs"], f"{loc}.evidence_refs")
            controls = refs(finding["control_refs"], f"{loc}.control_refs", nonempty=status != "candidate")
            missing = strings(finding["missing"], f"{loc}.missing")
            impact_ref = finding["impact_ref"]
            require(impact_ref is None or isinstance(impact_ref, str) and impact_ref in artifacts, loc, "unknown impact reference")
            if status == "candidate":
                require(finding["verification"] == "unresolved" and bool(missing), loc, "candidate requires unresolved verification and explicit missing evidence")
            else:
                require(data["run_state"] == "done", loc, "unfinished runs cannot assert confirmed or negative")
                require(finding["evidence_level"] == "verified" and not missing, loc, "requires verified evidence and no unresolved claim gaps")
                require(finding["verification"] == ("rejected" if negative else "verified"), loc, "verification contradicts the finding status")
                require(any(artifacts[ref]["kind"] in ("observation", "blocker") for ref in observations), loc, "requires an observation artifact")
                require(all(artifacts[ref]["kind"] == "control" for ref in controls), loc, "control references require control artifacts")
                require(not {signatures[ref] for ref in observations} & {signatures[ref] for ref in controls}, loc, "observation and control must identify distinct evidence positions")
                if negative:
                    text(finding["blocking_mechanism"], f"{loc}.blocking_mechanism")
                else:
                    require(impact_ref is not None and artifacts[impact_ref]["kind"] in ("impact", "observation"), loc, "confirmed requires a bounded impact reference")

    clue_ids = set()
    for index, clue in enumerate(items(data["coverage_notes"], "coverage_notes")):
        loc = f"coverage_notes[{index}]"
        record(clue, CLUE_KEYS, loc)
        identifier(clue["clue_id"], f"{loc}.clue_id")
        identifier(clue["parent_clue_id"], f"{loc}.parent_clue_id", nullable=True)
        require(clue["clue_id"] not in clue_ids, loc, "duplicate clue id")
        clue_ids.add(clue["clue_id"])
        require(clue["scope_id"] == data["scope_id"] and clue["snapshot_id"] == data["snapshot_id"], loc, "handoff boundary mismatch")
        require(clue["source_vuln"] == data["class_id"], loc, "handoff source class mismatch")
        require(clue["suggested_next"] in CLASSES - {data["class_id"]}, loc, "handoff requires another registered class")
        for field in ("primitive", "target", "observed"):
            text(clue[field], f"{loc}.{field}")
        text(clue["param"], f"{loc}.param", empty=True)
        require(bool(strings(clue["missing"], f"{loc}.missing")), loc, "handoff must identify a missing condition")
        refs([clue["evidence_ref"]], f"{loc}.evidence_ref")
    for index, gap in enumerate(items(data["rule_gaps"], "rule_gaps")):
        loc = f"rule_gaps[{index}]"
        record(gap, {"id", "observation", "missing_rule", "evidence_refs"}, loc)
        for field in ("id", "observation", "missing_rule"):
            text(gap[field], f"{loc}.{field}")
        refs(gap["evidence_refs"], f"{loc}.evidence_refs")
    return {"contract": "valid", "evidence_truth": "not_assessed", "round_id": data["round_id"], "class_id": data["class_id"], "artifacts": len(artifacts), "findings": len(increment["findings"]), "negative_conclusions": len(data["negative_conclusions"])}


def validate_round_header(previous_path, expected: dict) -> dict:
    previous = read_round(local_path(previous_path, Path.cwd(), "previous"))
    require(previous["schema_version"] == "hunt-review-v1" and previous["mode"] == "review-only", "previous", "incompatible review record")
    for key in IDENTITY:
        require(previous[key] == expected[key], "previous", "review boundary mismatch")
    for key, actual in skill_hashes(expected["class_id"]).items():
        require(previous[key] == actual, "previous", "skill version mismatch; start a new episode")
    identifier(previous["round_id"], "previous.round_id")
    identifier(previous["delta_from"], "previous.delta_from", nullable=True)
    return previous


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("round_file")
    for field in IDENTITY:
        parser.add_argument("--expect-" + field.removesuffix("_id").replace("_", "-"), dest=field, required=True)
    parser.add_argument("--artifact-root", action="append", required=True)
    parser.add_argument("--previous")
    args = parser.parse_args(argv)
    try:
        result = validate_round(args.round_file, {key: getattr(args, key) for key in IDENTITY}, args.artifact_root, args.previous)
    except (ContractError, OSError, ValueError, TypeError, KeyError, RecursionError):
        # Emit no record contents or secret-bearing OS error strings.
        print(json.dumps({"contract": "invalid", "evidence_truth": "not_assessed", "detail": "boundary, structure, reference or integrity check failed"}))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
