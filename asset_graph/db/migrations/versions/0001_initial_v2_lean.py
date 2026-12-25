"""Initial v2.0-lean schema: 13 tables, v_cross_project_overlaps view, default sources & blacklist.

Revision ID: 0001_v2_lean
Revises:
Create Date: 2026-12-21
"""

from __future__ import annotations

from pathlib import Path

from alembic import op
from sqlalchemy import text

revision = "0001_v2_lean"
down_revision = None
branch_labels = None
depends_on = None

_DEFAULT_SOURCES = (
    ("file_import", "File Import (text / httpx JSONL / HAR)", True),
    ("portscan_import", "PortScan Import (naabu / masscan / nmap JSONL)", True),
    ("client_import", "Client Import (APK / MiniProgram / Desktop JSONL)", True),
    ("wayback_import", "Wayback / Archive Import (JSONL)", True),
    ("ct_crtsh", "CT Logs (crt.sh)", True),
    ("ct_certspotter", "CT Logs (CertSpotter)", False),
    ("pdns_generic", "Passive DNS (Generic HTTP JSON)", False),
    ("mapping_fofa", "Mapping API (FOFA)", False),
    ("mapping_hunter", "Mapping API (Hunter)", False),
    ("mapping_quake", "Mapping API (Quake)", False),
    ("mapping_shodan", "Mapping API (Shodan)", False),
    ("webhook_generic", "Webhook Notifications (instant / daily_digest)", False),
)


def upgrade() -> None:
    ddl_path = Path(__file__).resolve().parents[2] / "schema_pg16.sql"
    ddl = ddl_path.read_text(encoding="utf-8")
    conn = op.get_bind()
    conn.exec_driver_sql(ddl)
    for pkey, dname, enabled in _DEFAULT_SOURCES:
        conn.execute(
            text(
                """
                INSERT INTO source_configs(plugin_key, display_name, enabled)
                VALUES (:k, :n, :e)
                ON CONFLICT (plugin_key) DO NOTHING
                """
            ),
            {"k": pkey, "n": dname, "e": enabled},
        )


def downgrade() -> None:
    conn = op.get_bind()
    conn.execute(text("DROP VIEW IF EXISTS v_cross_project_overlaps"))
    for tbl in (
        "change_events",
        "js_snapshots",
        "observations",
        "frontier_items",
        "scan_runs",
        "suppression_rules",
        "edges",
        "nodes",
        "clusters",
        "fingerprint_blacklist",
        "raw_blobs",
        "projects",
        "source_configs",
    ):
        conn.execute(text(f"DROP TABLE IF EXISTS {tbl} CASCADE"))
