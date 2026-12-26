"""Strict parity gate: every Python StrEnum member must exist in schema_pg16.sql CHECK constraints."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import asset_graph
from asset_graph.models import (
    AssetCategory,
    AuthScheme,
    BaselineMode,
    ChangeType,
    FrontierStatus,
    LivenessTier,
    ScanDecision,
    ScanStatus,
    SideTag,
    StatusClass,
)

SCHEMA_PATH = Path(asset_graph.__file__).resolve().parent / "db" / "schema_pg16.sql"


def _extract_check_values(sql: str, column_name: str) -> set[str]:
    # Match CHECK (<col> IN ('a','b',...)) across single or multiple lines
    pat = re.compile(rf"CHECK\s*\(\s*{re.escape(column_name)}\s+IN\s*\(([^)]+)\)", re.IGNORECASE | re.DOTALL)
    vals: set[str] = set()
    for m in pat.finditer(sql):
        for item in re.findall(r"'([^']+)'", m.group(1)):
            vals.add(item)
    return vals


class EnumDbParityTests(unittest.TestCase):
    def test_all_python_enums_exist_in_schema_pg16_checks(self) -> None:
        sql = SCHEMA_PATH.read_text(encoding="utf-8")
        mapping = [
            ("liveness_tier", LivenessTier),
            ("baseline_mode", BaselineMode),
            ("status_class", StatusClass),
            ("scan_decision", ScanDecision),
            ("asset_category", AssetCategory),
            ("side_tag", SideTag),
            ("auth_scheme", AuthScheme),
            ("change_type", ChangeType),
            ("status", ScanStatus),
            ("status", FrontierStatus),
        ]
        # Build table-aware check for `status` (scan_runs vs frontier_items)
        scan_runs_sql = re.split(r"CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+scan_runs\b", sql, maxsplit=1, flags=re.IGNORECASE)[1].split(");", 1)[0]
        frontier_sql = re.split(r"CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+frontier_items\b", sql, maxsplit=1, flags=re.IGNORECASE)[1].split(");", 1)[0]

        for col, enum_cls in mapping:
            if enum_cls is ScanStatus:
                allowed = _extract_check_values(scan_runs_sql, col)
            elif enum_cls is FrontierStatus:
                allowed = _extract_check_values(frontier_sql, col)
            else:
                allowed = _extract_check_values(sql, col)
            self.assertTrue(allowed, f"no CHECK constraint found for {col} ({enum_cls.__name__})")
            missing = sorted(e.value for e in enum_cls if e.value not in allowed)
            self.assertEqual(
                missing,
                [],
                f"{enum_cls.__name__} members missing from schema_pg16.sql CHECK({col}): {missing}",
            )


if __name__ == "__main__":
    unittest.main()
