"""Shared API dependency helpers (store & rules path resolution with test-patch compatibility)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from ..db.pg_store import PGAssetStore
from ..rules import DEFAULT_RULES_PATH
from ..worker import RAW_ROOT, RULES_PATH


def _api_main_attr(name: str, default: Any) -> Any:
    mod = sys.modules.get("asset_graph.api.main")
    return getattr(mod, name, default) if mod is not None else default


def get_store() -> PGAssetStore:
    fn = _api_main_attr("_store", None)
    if callable(fn) and fn is not get_store:
        return fn()
    return PGAssetStore(RAW_ROOT)


def get_active_rules_path() -> Path:
    fn = _api_main_attr("_active_rules_path", None)
    if callable(fn) and fn is not get_active_rules_path:
        return fn()
    return RULES_PATH if RULES_PATH.exists() else DEFAULT_RULES_PATH
