"""Add scope_status column to nodes table to preserve DENIED vs OUT_OF_SCOPE_CLUE.

Revision ID: 0002_node_scope_status
Revises: 0001_v2_lean
Create Date: 2026-12-30
"""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0002_node_scope_status"
down_revision = "0001_v2_lean"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    conn.execute(
        text(
            "ALTER TABLE nodes "
            "ADD COLUMN IF NOT EXISTS scope_status TEXT NOT NULL DEFAULT 'out_of_scope_clue'"
        )
    )
    conn.execute(
        text(
            "DO $$ BEGIN "
            "IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_nodes_scope_status') THEN "
            "ALTER TABLE nodes ADD CONSTRAINT ck_nodes_scope_status "
            "CHECK (scope_status IN ('in_scope','out_of_scope_clue','denied')); "
            "END IF; END $$;"
        )
    )
    conn.execute(
        text(
            "UPDATE nodes SET scope_status = 'in_scope' "
            "WHERE in_scope = TRUE AND scope_status != 'in_scope'"
        )
    )


def downgrade() -> None:
    conn = op.get_bind()
    conn.execute(text("ALTER TABLE nodes DROP CONSTRAINT IF EXISTS ck_nodes_scope_status"))
    conn.execute(text("ALTER TABLE nodes DROP COLUMN IF EXISTS scope_status"))
