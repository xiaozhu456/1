"""Signature rule engine with schema validation and embedded regression test gate."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import AssetCategory, ScanDecision, StatusClass

DEFAULT_RULES_PATH = Path(__file__).parent / "rules" / "signatures.yaml"

_SPA_ROOT_RE = re.compile(r'<div\b[^>]*id=["\'](?:app|root|__nuxt)["\'][^>]*>\s*</div>', re.IGNORECASE)
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*\bsrc=", re.IGNORECASE)


@dataclass(frozen=True)
class RuleMatchResult:
    rule_id: str
    status_class: StatusClass
    scan_decision: ScanDecision
    tech_tag: str = ""
    asset_category: AssetCategory = AssetCategory.UNKNOWN


class RuleValidationError(ValueError):
    """Raised when signatures YAML fails schema checks or embedded regression cases."""


class SignatureRuleEngine:
    def __init__(self, version: str, rules: list[dict[str, Any]], standard_error_shapes: dict[str, list[str]]) -> None:
        self.version = version
        self.rules = sorted(rules, key=lambda r: int(r.get("priority", 0)), reverse=True)
        self.standard_error_shapes = {
            k: sorted(v) for k, v in standard_error_shapes.items()
        }

    @classmethod
    def load_file(cls, path: str | Path = DEFAULT_RULES_PATH, *, run_tests: bool = True) -> SignatureRuleEngine:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(raw, run_tests=run_tests)

    @classmethod
    def from_dict(cls, data: Any, *, run_tests: bool = True) -> SignatureRuleEngine:
        if not isinstance(data, dict) or "rules" not in data or not isinstance(data["rules"], list):
            raise RuleValidationError("rules YAML must be a mapping containing a 'rules' list")

        seen_ids: set[str] = set()
        for rule in data["rules"]:
            if not isinstance(rule, dict):
                raise RuleValidationError("each rule must be a mapping")
            rid = str(rule.get("id") or "").strip()
            if not rid or rid in seen_ids:
                raise RuleValidationError(f"missing or duplicate rule id: {rid!r}")
            seen_ids.add(rid)
            res = rule.get("result") or {}
            # Validate enum membership strictly.
            StatusClass(str(res.get("status_class")))
            ScanDecision(str(res.get("scan_decision")))
            if res.get("asset_category"):
                AssetCategory(str(res["asset_category"]))
            if not isinstance(rule.get("match"), dict):
                raise RuleValidationError(f"rule {rid} missing match dict")
            for h_pat in (rule["match"].get("header_regex") or {}).values():
                re.compile(str(h_pat), re.IGNORECASE)

        engine = cls(
            version=str(data.get("version") or "0"),
            rules=list(data["rules"]),
            standard_error_shapes=dict(data.get("standard_error_shapes") or {}),
        )
        if run_tests:
            failures = engine.run_embedded_tests()
            if failures:
                raise RuleValidationError("embedded rule test_cases failed: " + "; ".join(failures))
        return engine

    def run_embedded_tests(self) -> list[str]:
        failures: list[str] = []
        for rule in self.rules:
            rid = rule["id"]
            for idx, tc in enumerate(rule.get("test_cases") or [], start=1):
                matched = self._matches_rule(
                    rule["match"],
                    status=int(tc.get("status", 0)),
                    headers={str(k).lower(): str(v) for k, v in (tc.get("headers") or {}).items()},
                    body_text=str(tc.get("body") or ""),
                )
                expect = bool(tc.get("expect_match", True))
                if matched != expect:
                    failures.append(f"{rid}#case{idx}: expected {expect}, got {matched}")
        return failures

    def classify(self, status: int | None, headers: dict[str, str], body_text: str) -> RuleMatchResult | None:
        if status is None:
            return None
        norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        for rule in self.rules:
            if self._matches_rule(rule["match"], status=status, headers=norm_headers, body_text=body_text):
                res = rule["result"]
                cat_raw = res.get("asset_category")
                return RuleMatchResult(
                    rule_id=str(rule["id"]),
                    status_class=StatusClass(str(res["status_class"])),
                    scan_decision=ScanDecision(str(res["scan_decision"])),
                    tech_tag=str(res.get("tech_tag") or ""),
                    asset_category=AssetCategory(str(cat_raw)) if cat_raw else AssetCategory.UNKNOWN,
                )
        return None

    def _matches_rule(self, cond: dict[str, Any], *, status: int, headers: dict[str, str], body_text: str) -> bool:
        if "status_in" in cond and status not in cond["status_in"]:
            return False

        if "content_type_contains" in cond:
            ct = headers.get("content-type", "").lower()
            if str(cond["content_type_contains"]).lower() not in ct:
                return False

        if "header_regex" in cond:
            for hname, pat in cond["header_regex"].items():
                val = headers.get(str(hname).lower(), "")
                if not re.search(str(pat), val, re.IGNORECASE):
                    return False

        if "any_of" in cond:
            if not any(self._matches_rule(sub, status=status, headers=headers, body_text=body_text) for sub in cond["any_of"]):
                return False

        if "body_all_contains" in cond:
            low = body_text.lower()
            if not all(str(needle).lower() in low for needle in cond["body_all_contains"]):
                return False

        if "body_any_contains" in cond:
            low = body_text.lower()
            if not any(str(needle).lower() in low for needle in cond["body_any_contains"]):
                return False

        if "body_json_has" in cond:
            obj = _try_parse_json_dict(body_text)
            if obj is None:
                return False
            for k, v in cond["body_json_has"].items():
                if str(obj.get(k, "")) != str(v):
                    return False

        if "body_json_keys_superset" in cond:
            obj = _try_parse_json_dict(body_text)
            if obj is None:
                return False
            required = {str(k) for k in cond["body_json_keys_superset"]}
            if not required.issubset(set(obj.keys())):
                return False

        if cond.get("spa_root_mount"):
            if not (_SPA_ROOT_RE.search(body_text) and len(_SCRIPT_TAG_RE.findall(body_text)) >= 2):
                return False

        return True


def _try_parse_json_dict(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None
