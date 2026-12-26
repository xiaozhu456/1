"""Tests for SessionVault, FlowStore, HAR import, Playwright capture, and replay_flow tool."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from loop_pentest import (
    FlowStore,
    GuardrailGateway,
    GuardrailHttpProxy,
    PiCliConfig,
    PiCliRuntime,
    ScopePolicy,
    SessionVault,
    UrllibTransport,
    collect_with_playwright,
    import_har_file,
)
from loop_pentest.cli import main as cli_main


class _AuthAppHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send(self, status: int, content_type: str, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            html = (
                "<!doctype html><html><body>"
                "<script>fetch('/api/orders?page=1').then(r=>r.text());</script>"
                "</body></html>"
            )
            self._send(200, "text/html", html)
            return

        if self.path.startswith("/api/orders"):
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            has_x_internal = "X-Pentest-Session" in self.headers
            if "page=2" in self.path:
                self._send(
                    200,
                    "application/json",
                    json.dumps({"orders": [{"id": 99}], "admin_extra": True}),
                )
                return
            self._send(
                200,
                "application/json",
                json.dumps(
                    {
                        "orders": [{"id": 1}],
                        "auth_seen": auth,
                        "cookie_seen": cookie,
                        "leaked_internal_header": has_x_internal,
                    }
                ),
            )
            return

        self._send(404, "application/json", '{"error":"not found"}')


class _AuthAppServer:
    def __init__(self) -> None:
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthAppHandler)
        self.base_url = f"http://127.0.0.1:{self._srv.server_port}"
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> _AuthAppServer:
        self._t.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._t.join(timeout=2.0)


class TestTrafficFlowsAndSessions(unittest.TestCase):
    def test_session_vault_injects_credentials_and_strips_internal_header(self) -> None:
        with _AuthAppServer() as app:
            vault = SessionVault()
            vault.register(
                "admin",
                headers={"Authorization": "Bearer secret-admin-jwt"},
                cookies={"sid": "admin-cookie-999"},
            )
            gateway = GuardrailGateway(
                policy=ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=50),
                transport=UrllibTransport(),
                session_vault=vault,
            )
            status, body = gateway.send(
                "GET",
                f"{app.base_url}/api/orders?page=1",
                headers={"X-Pentest-Session": "admin"},
            )
            self.assertEqual(status, 200)
            parsed = json.loads(body)
            self.assertEqual(parsed["auth_seen"], "Bearer secret-admin-jwt")
            self.assertEqual(parsed["cookie_seen"], "sid=admin-cookie-999")
            self.assertFalse(parsed["leaked_internal_header"])

    def test_har_import_deduplicates_extracts_sessions_and_omits_secrets_from_samples(self) -> None:
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/static/app.js",
                            "headers": [],
                            "cookies": [],
                        },
                        "response": {"status": 200, "content": {"mimeType": "application/javascript", "text": ""}},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/api/orders?page=1",
                            "headers": [{"name": "Authorization", "value": "Bearer tok-123"}],
                            "cookies": [{"name": "sessionid", "value": "abc"}],
                        },
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/json", "text": '{"orders":[1]}'},
                        },
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/api/orders?page=2",
                            "headers": [{"name": "Authorization", "value": "Bearer tok-123"}],
                            "cookies": [],
                        },
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/json", "text": '{"orders":[2]}'},
                        },
                    },
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            har_path = Path(tmpdir) / "capture.har"
            har_path.write_text(json.dumps(har), encoding="utf-8")

            store, vault = import_har_file(har_path, session_id="member")
            self.assertEqual(len(store.flows), 2 - 1)  # static .js skipped, duplicate path deduped
            self.assertEqual(store.flows[0].flow_id, "req_001")
            self.assertEqual(vault.session_ids, ["member"])

            samples = store.to_traffic_samples()
            self.assertEqual(samples[0].role, "member")
            self.assertNotIn("Authorization", samples[0].headers)

    def test_node_extension_get_flow_detail_and_replay_flow_with_session_and_diff(self) -> None:
        with _AuthAppServer() as app, tempfile.TemporaryDirectory() as tmpdir:
            flows_path = Path(tmpdir) / "flows.json"
            store = FlowStore()
            store.add_flow(
                method="GET",
                url=f"{app.base_url}/api/orders?page=1",
                session_id="member",
                response_status=200,
                response_body='{"orders":[{"id":1}],"auth_seen":"","cookie_seen":"","leaked_internal_header":false}',
            )
            store.save_json(flows_path)

            vault = SessionVault()
            vault.register("admin", headers={"Authorization": "Bearer super-secret"})
            gateway = GuardrailGateway(
                policy=ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=50),
                transport=UrllibTransport(),
                session_vault=vault,
            )

            with GuardrailHttpProxy(gateway=gateway) as proxy:
                # Invoke the real Pi extension module via Node to verify get_flow_detail + replay_flow.
                node_script = """
import registerExt from "./loop_pentest/pi_extensions/http_probe.mjs";
const tools = new Map();
registerExt({ registerTool(def) { tools.set(def.name, def); } });
const detail = await tools.get("get_flow_detail").execute("1", { flow_id: "req_001" });
const replay = await tools.get("replay_flow").execute("2", {
  flow_id: "req_001",
  query_overrides: { page: "2" },
  session_id: "admin"
});
console.log(JSON.stringify({
  detail: JSON.parse(detail.content[0].text).flow_id,
  replayText: replay.content[0].text,
  diff: replay.details.diff
}));
"""
                env = {
                    "PENTEST_PROXY": proxy.proxy_url,
                    "PENTEST_FLOWS_FILE": str(flows_path),
                    "SystemRoot": "C:\\Windows",
                }
                proc = subprocess.run(
                    ["node", "--input-type=module", "-e", node_script],
                    cwd="e:\\ai\\gemini",
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                out = json.loads(proc.stdout.strip())
                self.assertEqual(out["detail"], "req_001")
                self.assertIn("REPLAY req_001 -> HTTP 200", out["replayText"])
                self.assertIn("admin_extra", out["diff"]["added_json_keys"])
                self.assertIn("auth_seen", out["diff"]["removed_json_keys"])

    def test_playwright_collector_and_cli_flows_dry_run(self) -> None:
        with _AuthAppServer() as app, tempfile.TemporaryDirectory() as tmpdir:
            store, _ = collect_with_playwright(
                f"{app.base_url}/",
                session_id="pw_user",
                headless=True,
                wait_seconds=0.5,
            )
            urls = [f.url for f in store.flows]
            self.assertTrue(any("/api/orders?page=1" in u for u in urls))

            flows_path = Path(tmpdir) / "flows.json"
            store.save_json(flows_path)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--flows-file",
                        str(flows_path),
                        "--models",
                        "magpie/auto/deepseek-v4.1-flash:1",
                        "--out-dir",
                        tmpdir,
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("http_probe,get_flow_detail,replay_flow", buf.getvalue())

            rt = PiCliRuntime(PiCliConfig(flows_file=str(flows_path), available_sessions=("pw_user",)))
            cmd = rt.build_command(model_id="m", user_prompt="hi")
            self.assertIn("http_probe,get_flow_detail,replay_flow", cmd)

    def test_is_noise_flow_and_prune_noise_filters_spa_polling_and_static_assets(self) -> None:
        from loop_pentest.traffic import is_noise_flow

        noisy = [
            ("http://127.0.0.1:3000/socket.io/?EIO=4&transport=polling&t=abc", ""),
            ("http://127.0.0.1:3000/ws/custom?EIO=4&transport=polling&sid=123", ""),
            ("http://127.0.0.1:3000/sockjs-node/info", ""),
            ("http://127.0.0.1:3000/assets/i18n/en.json", "application/json"),
            ("http://127.0.0.1:3000/locales/zh/common.json", "application/json"),
            ("http://127.0.0.1:3000/manifest.json", "application/json"),
            ("http://127.0.0.1:3000/ngsw.json", "application/json"),
            ("http://127.0.0.1:3000/static/bundle.js.map", ""),
            ("http://127.0.0.1:3000/img/logo.webp", ""),
            ("http://127.0.0.1:3000/api/dynamic-style", "text/css; charset=utf-8"),
            ("http://127.0.0.1:3000/assets/app.mjs", ""),
            ("http://127.0.0.1:3000/wasm/engine.wasm", "application/wasm"),
        ]
        for url, ct in noisy:
            self.assertTrue(is_noise_flow(url, content_type=ct), f"expected noise: {url} ({ct})")

        signal = [
            ("http://127.0.0.1:3000/", "text/html; charset=utf-8"),
            ("http://127.0.0.1:3000/rest/products/search?q=apple", "application/json"),
            ("http://127.0.0.1:3000/api/Challenges/?name=Score%20Board", "application/json"),
            ("http://127.0.0.1:3000/api/users/me", "application/json"),
            ("http://127.0.0.1:3000/rest/languages", "application/json"),
            ("http://127.0.0.1:3000/submit", "text/plain"),
        ]
        for url, ct in signal:
            self.assertFalse(is_noise_flow(url, content_type=ct), f"expected signal: {url} ({ct})")

        store = FlowStore()
        store.add_flow(method="GET", url="http://127.0.0.1:3000/", response_content_type="text/html")
        store.add_flow(method="GET", url="http://127.0.0.1:3000/socket.io/?EIO=4&transport=polling&t=1")
        store.add_flow(method="GET", url="http://127.0.0.1:3000/assets/i18n/en.json", response_content_type="application/json")
        store.add_flow(method="GET", url="http://127.0.0.1:3000/rest/products/search?q=", response_content_type="application/json")
        removed = store.prune_noise()
        self.assertEqual(removed, 2)
        self.assertEqual([f.url for f in store.flows], ["http://127.0.0.1:3000/", "http://127.0.0.1:3000/rest/products/search?q="])


if __name__ == "__main__":
    unittest.main()
