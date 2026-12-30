"""Tests for verification-feedback flywheel and optional Playwright SPA renderer."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from asset_graph.correlate import compute_expansion_funnel
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.guardrail import AssetScopeGuard
from asset_graph.models import LivenessTier, NodeKind, ScopeConfig, ScopeStatus
from asset_graph.plugins.spa_renderer import make_route_handler, render_spa_page

try:
    import fastapi  # noqa: F401
    import celery  # noqa: F401

    _HAS_API_DEPS = True
except Exception:
    _HAS_API_DEPS = False


def _load_handoff_bridge():
    path = Path(__file__).resolve().parent.parent / "scripts" / "handoff_bridge.py"
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location("handoff_bridge", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["handoff_bridge"] = mod
    spec.loader.exec_module(mod)
    return mod


class _FakeRoute:
    def __init__(self, url: str, method: str = "GET", resource_type: str = "xhr") -> None:
        self.request = SimpleNamespace(url=url, method=method, resource_type=resource_type)
        self.action = ""

    def abort(self) -> None:
        self.action = "abort"

    def continue_(self) -> None:
        self.action = "continue"


class _FakePage:
    def __init__(self, url: str, route_handler_capture: list) -> None:
        self.url = url
        self._route_handler_capture = route_handler_capture
        self._on_resp = None

    def route(self, _pattern: str, handler) -> None:
        self._route_handler_capture.append(handler)

    def on(self, event: str, cb) -> None:
        if event == "response":
            self._on_resp = cb

    def goto(self, url: str, wait_until: str = "networkidle", timeout: int = 20000) -> None:
        self.url = url
        if self._on_resp:
            self._on_resp(
                SimpleNamespace(
                    url="https://app.example.com/api/v1/users?token=SECRET123&page=2",
                    status=200,
                    headers={"content-type": "application/json"},
                    request=SimpleNamespace(resource_type="xhr", method="GET"),
                )
            )
            self._on_resp(
                SimpleNamespace(
                    url="https://app.example.com/assets/runtime.abc123.js",
                    status=200,
                    headers={"content-type": "application/javascript"},
                    request=SimpleNamespace(resource_type="script", method="GET"),
                )
            )
            self._on_resp(
                SimpleNamespace(
                    url="https://evil-outside.example.org/api/leak",
                    status=200,
                    headers={"content-type": "application/json"},
                    request=SimpleNamespace(resource_type="xhr", method="GET"),
                )
            )

    def evaluate(self, _script: str):
        return {
            "title": "Demo Portal",
            "links": ["/dashboard", "https://app.example.com/settings", "https://evil-outside.example.org/x"],
            "forms": [{"action": "/login", "method": "POST", "inputs": ["username"]}],
            "scripts": ["/assets/main.js"],
            "storage_keys": {"localStorage": ["access_token", "theme"], "sessionStorage": ["csrf_nonce"]},
            "window_configs": {
                "appConfig": {
                    "apiBase": "https://api.example.com",
                    "apiKey": "AIzaSyFAKE1234567890ABCDEFGHIJKLMNO",
                }
            },
        }


class _FakePlaywrightCtx:
    def __init__(self, capture: list) -> None:
        self._capture = capture

    def __enter__(self):
        page = _FakePage("https://app.example.com", self._capture)
        ctx = MagicMock()
        ctx.new_page.return_value = page
        browser = MagicMock()
        browser.new_context.return_value = ctx
        pw = MagicMock()
        pw.chromium.launch.return_value = browser
        return pw

    def __exit__(self, *args) -> bool:
        return False


class TestFlywheelAndSpa(unittest.TestCase):
    def test_handoff_bridge_verdict_enum_and_batch_stats(self) -> None:
        hb = _load_handoff_bridge()
        if hb is None:
            self.skipTest("scripts/handoff_bridge.py not present inside container test copy")

        # Reject legacy `inconclusive`
        with self.assertRaises(SystemExit):
            hb.main(["feedback", "--base", "http://x", "--node", "n1", "--verdict", "inconclusive"])

        with tempfile.TemporaryDirectory() as td:
            jl = Path(td) / "v.jsonl"
            jl.write_text(
                "\n".join([
                    json.dumps({"node_id": "n1", "verdict": "needs_recheck", "note": "check auth"}),
                    json.dumps({"node_id": "n2", "verdict": "false_positive", "note": "marketing redirect"}),
                ]),
                encoding="utf-8",
            )
            with patch.object(hb, "_http_json", return_value={"updated": 2, "skipped": [], "recorrelate_queued": True}) as mk:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = hb.main(["batch-feedback", "--base", "http://ag:8080", "--project", "p1", "--file", str(jl)])
                self.assertEqual(rc, 0)
                self.assertIn("/api/v1/projects/p1/verification-feedback/batch", mk.call_args.args[1])
                self.assertEqual(len(mk.call_args.kwargs["payload"]["items"]), 2)
                self.assertEqual(json.loads(buf.getvalue())["updated"], 2)

            with patch.object(hb, "_http_json", return_value={"alive_reps": 10, "spa_rendered_count": 3, "spa_xhr_endpoints": 7, "feedback_stats": {"confirmed_vuln": 1, "false_positive": 1, "inconclusive": 1}}) as mk:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = hb.main(["stats", "--base", "http://ag:8080", "--project", "p1"])
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["spa_rendered_count"], 3)
                self.assertEqual(out["spa_xhr_endpoints"], 7)

    def test_spa_route_handler_enforces_readonly_in_scope_safety(self) -> None:
        guard = AssetScopeGuard(ScopeConfig(project="p1", allowed_hosts=("*.example.com",)))
        ext_hosts: set[str] = set()
        writes: list[str] = []
        media = [0]
        handler = make_route_handler(
            guard,
            capture_screenshot=False,
            blocked_external_hosts=ext_hosts,
            blocked_writes=writes,
            blocked_media=media,
        )

        r_ok = _FakeRoute("https://app.example.com/api/v1/me", "GET", "xhr")
        r_post = _FakeRoute("https://app.example.com/api/v1/delete", "POST", "xhr")
        r_ext = _FakeRoute("https://tracker.other.org/collect", "GET", "xhr")
        r_meta = _FakeRoute("http://169.254.169.254/latest/meta-data/", "GET", "xhr")
        r_img = _FakeRoute("https://app.example.com/logo.png", "GET", "image")
        r_css = _FakeRoute("https://app.example.com/main.css", "GET", "stylesheet")
        for r in (r_ok, r_post, r_ext, r_meta, r_img, r_css):
            handler(r)

        self.assertEqual(r_ok.action, "continue")
        self.assertEqual(r_post.action, "abort")
        self.assertEqual(r_ext.action, "abort")
        self.assertEqual(r_meta.action, "abort")
        self.assertEqual(r_img.action, "abort")
        self.assertEqual(r_css.action, "abort")
        self.assertIn("tracker.other.org", ext_hosts)
        self.assertEqual(len(writes), 1)
        self.assertEqual(media[0], 2)

    def test_render_spa_page_graceful_fallback_and_mocked_capture(self) -> None:
        guard = AssetScopeGuard(ScopeConfig(project="p1", allowed_hosts=("*.example.com",)))
        with patch("asset_graph.plugins.spa_renderer.is_playwright_available", return_value=False):
            miss = render_spa_page("https://app.example.com", guard=guard)
        self.assertFalse(miss["available"])
        self.assertFalse(miss["ok"])
        self.assertEqual(miss["error"], "playwright_not_installed")

        captured_handlers: list = []
        res = render_spa_page(
            "https://app.example.com",
            guard=guard,
            playwright_factory=lambda: _FakePlaywrightCtx(captured_handlers),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["xhr_endpoints"]), 1)
        ep = res["xhr_endpoints"][0]
        self.assertEqual(ep["path"], "/api/v1/users")
        # Query param NAMES only — never SECRET123 value
        self.assertEqual(ep["param_names"], ["page", "token"])
        self.assertNotIn("SECRET123", json.dumps(res))
        # Storage KEY NAMES only
        self.assertEqual(res["storage_key_names"]["localStorage"], ["access_token", "theme"])
        # Sensitive window config keys redacted
        self.assertEqual(res["window_config_keys"]["appConfig.apiKey"], "[REDACTED]")
        self.assertEqual(res["window_config_keys"]["appConfig.apiBase"], "https://api.example.com")
        # Out-of-scope links excluded
        self.assertTrue(all("example.com" in lk for lk in res["rendered_links"]))

    def test_expansion_funnel_reports_spa_counts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://spa.example.com",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "spa.example.com", "spa_rendered_at": "2026-12-30T10:00:00Z"},
                )
                store.upsert_node(
                    "p1", NodeKind.ENDPOINT, "GET https://spa.example.com/api/me",
                    scope_status=ScopeStatus.IN_SCOPE,
                    source="playwright_xhr",
                    props_patch={"method": "GET", "path_template": "/api/me"},
                )
                fn = compute_expansion_funnel(store, "p1")
                self.assertEqual(fn["spa_rendered_count"], 1)
                self.assertEqual(fn["spa_xhr_endpoints"], 1)
            finally:
                store.close()

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_batch_feedback_api_updates_and_triggers_recorrelate(self) -> None:
        from asset_graph.api.routers import nodes as nodes_router
        from asset_graph.api.schemas import BatchVerificationFeedbackReq

        nid1 = "node-1"
        fake_store = MagicMock()
        fake_store.get_project.return_value = {"id": "p1"}
        fake_store.get_node.side_effect = lambda nid: {
            "id": nid1,
            "project_id": "p1",
            "kind": "service",
            "canonical_key": "https://a.example.com",
            "priority_score": 50,
            "priority_reasons": [],
            "props": {},
        } if nid == nid1 else None

        req = BatchVerificationFeedbackReq(
            items=[
                {"node_id": nid1, "verdict": "false_positive", "note": "marketing"},
                {"node_id": "missing", "verdict": "needs_recheck", "note": "gone"},
            ]
        )
        with patch.object(nodes_router, "get_store", return_value=fake_store), \
             patch.object(nodes_router.recorrelate_task, "delay") as mock_rec:
            res = nodes_router.submit_verification_feedback_batch("p1", req, {"sub": "admin"})
        self.assertEqual(res["updated"], 1)
        self.assertEqual(res["skipped"], [{"node_id": "missing", "reason": "not_found"}])
        self.assertTrue(res["recorrelate_queued"])
        mock_rec.assert_called_once_with("p1")
        fake_store.update_node_priority.assert_called_once()
        self.assertEqual(fake_store.update_node_priority.call_args.args[1], 25)


if __name__ == "__main__":
    unittest.main()
