"""File / JSONL / PortScan / Client / Wayback / HAR seed importer plugin."""

from __future__ import annotations

from ..ingest import load_seeds_from_text
from ..models import SeedRecord


def import_seeds_text(text: str, *, source_name: str = "upload", fmt: str = "auto") -> list[SeedRecord]:
    return load_seeds_from_text(text, source_name=source_name, fmt=fmt)
