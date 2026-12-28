"""Domain-grouped FastAPI APIRouters for asset_graph."""

from __future__ import annotations

from .intel import router as intel_router
from .nodes import router as nodes_router
from .projects import router as projects_router
from .runs import router as runs_router
from .settings import router as settings_router

ALL_ROUTERS = (
    projects_router,
    runs_router,
    nodes_router,
    intel_router,
    settings_router,
)

__all__ = [
    "ALL_ROUTERS",
    "intel_router",
    "nodes_router",
    "projects_router",
    "runs_router",
    "settings_router",
]
