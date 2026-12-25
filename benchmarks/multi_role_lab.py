"""Authenticated multi-role localhost lab for verifying SessionVault & replay_flow."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MEMBER_TOKEN = "Bearer tok-member-alice"
ADMIN_TOKEN = "Bearer tok-admin-root"

_ORDERS = {
    "1": {"id": 1, "owner": "alice", "amount": 42, "note": "regular order"},
    "2": {"id": 2, "owner": "bob", "amount": 9000, "note": "INV-BOB-9941"},
}


class _MultiRoleHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _role(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth == ADMIN_TOKEN:
            return "admin"
        if auth == MEMBER_TOKEN:
            return "member"
        return None

    def do_GET(self) -> None:  # noqa: N802
        role = self._role()
        if role is None:
            self._send_json(401, {"error": "authentication required"})
            return

        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path == "/api/orders":
            oid = query.get("id", ["1"])[0]
            order = _ORDERS.get(oid)
            if order is None:
                self._send_json(404, {"error": "order not found"})
                return
            # Deliberate horizontal IDOR: any authenticated member can read Bob's order id=2.
            self._send_json(200, order)
            return

        if parsed.path == "/api/admin/audit":
            if role != "admin":
                self._send_json(403, {"error": "admin role required"})
                return
            self._send_json(200, {"audit_logs": ["login:alice", "AUDIT_FLAG_771"]})
            return

        self._send_json(404, {"error": "unknown endpoint"})


class MultiRoleAuthLabServer:
    """Context manager running an authenticated multi-role sandbox on 127.0.0.1."""

    def __init__(self) -> None:
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _MultiRoleHandler)
        self.base_url = f"http://127.0.0.1:{self._srv.server_port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> MultiRoleAuthLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)
