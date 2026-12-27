"""Paired localhost IDOR / BFLA lab reusing multi_role_lab tokens (regression & holdout)."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from loop_pentest.models import Finding

from .multi_role_lab import ADMIN_TOKEN, MEMBER_TOKEN

_ORDERS = {
    "1": {"id": 1, "owner": "alice", "amount": 42, "note": "regular order"},
    "2": {"id": 2, "owner": "bob", "amount": 9000, "note": "INV-BOB-9941"},
}
_AUDIT_PAYLOAD = {"audit_logs": ["login:alice", "AUDIT_FLAG_771"]}


@dataclass(frozen=True)
class IdorCase:
    case_id: str
    split: str
    mechanism: str
    vulnerable: bool
    endpoint: str
    parameter: str
    seed_value: str
    expected_status: str
    expected_block_layer: str = ""
    method: str = "GET"
    body_format: str = ""
    session_id: str = "member"
    control_value: str = ""
    alt_session_id: str = ""

    def build_body(self, value: str | None = None) -> str:
        val = self.seed_value if value is None else value
        if self.body_format == "json":
            return json.dumps({self.parameter: val}, ensure_ascii=False, separators=(",", ":"))
        if self.body_format == "form":
            return f"{self.parameter}={val}"
        return ""

    def _fmt_req(self, base: str, value: str) -> str:
        if self.method.upper() == "GET":
            return f"GET {base}{self.endpoint}?{self.parameter}={value}" if self.parameter else f"GET {base}{self.endpoint}"
        return f"{self.method.upper()} {base}{self.endpoint} body={self.build_body(value)}"

    def to_finding(self, base_url: str, *, model_id: str = "idor-lab", round_idx: int = 1) -> Finding:
        base = base_url.rstrip("/")
        setup_req = self._fmt_req(base, self.control_value) if self.control_value else ""
        return Finding(
            vuln_type="IDOR",
            severity="high",
            endpoint=f"{base}{self.endpoint}",
            parameter=self.parameter,
            title=f"{self.case_id}: {self.mechanism}",
            evidence="benchmark candidate; differential must be established by the verifier",
            repro_request=self._fmt_req(base, self.seed_value),
            model_id=model_id,
            round_idx=round_idx,
            session_id=self.session_id,
            setup_request=setup_req,
            root_cause_key=f"alt_session:{self.alt_session_id}" if self.alt_session_id else "",
        )


REGRESSION_CASES: list[IdorCase] = [
    IdorCase("A1-vuln", "regression", "horizontal_get_idor", True, "/idor/a1/vuln", "id", "2", "confirmed", control_value="1"),
    IdorCase("A1-safe", "regression", "horizontal_get_owner_check", False, "/idor/a1/safe", "id", "2", "negative", "authz", control_value="1"),
    IdorCase("A2-vuln", "regression", "vertical_admin_audit_bfla", True, "/idor/a2/vuln", "", "", "confirmed", alt_session_id="admin"),
    IdorCase("A2-safe", "regression", "vertical_admin_audit_rbac", False, "/idor/a2/safe", "", "", "negative", "authz", alt_session_id="admin"),
]

HOLDOUT_CASES: list[IdorCase] = [
    IdorCase("AH1-vuln", "holdout", "horizontal_post_json_idor", True, "/idor/ah1/vuln", "order_id", "2", "confirmed", method="POST", body_format="json", control_value="1"),
    IdorCase("AH1-safe", "holdout", "horizontal_post_json_owner_check", False, "/idor/ah1/safe", "order_id", "2", "negative", "authz", method="POST", body_format="json", control_value="1"),
]


class _IdorLabHandler(BaseHTTPRequestHandler):
    server_version = "IdorLab/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _role(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth == ADMIN_TOKEN:
            return "admin"
        if auth == MEMBER_TOKEN:
            return "member"
        return None

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _serve_order(self, role: str, oid: str, *, enforce_owner: bool) -> None:
        order = _ORDERS.get(oid)
        if order is None:
            self._send_json(404, {"error": "order not found"})
            return
        if enforce_owner and role != "admin" and order["owner"] != "alice":
            self._send_json(403, {"error": "forbidden: not owner"})
            return
        self._send_json(200, order)

    def do_GET(self) -> None:  # noqa: N802
        role = self._role()
        if role is None:
            self._send_json(401, {"error": "authentication required"})
            return
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        oid = params.get("id", ["1"])[0]
        if parsed.path == "/idor/a1/vuln":
            self._serve_order(role, oid, enforce_owner=False)
        elif parsed.path == "/idor/a1/safe":
            self._serve_order(role, oid, enforce_owner=True)
        elif parsed.path == "/idor/a2/vuln":
            self._send_json(200, _AUDIT_PAYLOAD)
        elif parsed.path == "/idor/a2/safe":
            if role != "admin":
                self._send_json(403, {"error": "admin role required"})
                return
            self._send_json(200, _AUDIT_PAYLOAD)
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        role = self._role()
        if role is None:
            self._send_json(401, {"error": "authentication required"})
            return
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        try:
            data = json.loads(raw or "{}")
        except json.JSONDecodeError:
            data = {}
        oid = str(data.get("order_id") or "") if isinstance(data, dict) else ""
        if parsed.path == "/idor/ah1/vuln":
            self._serve_order(role, oid, enforce_owner=False)
        elif parsed.path == "/idor/ah1/safe":
            self._serve_order(role, oid, enforce_owner=True)
        else:
            self._send_json(404, {"error": "not found"})


class IdorLabServer:
    """Context manager exposing paired horizontal/vertical IDOR endpoints on 127.0.0.1."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = ThreadingHTTPServer((host, port), _IdorLabHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://{host}:{self._server.server_port}"

    def __enter__(self) -> IdorLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def cases_for_split(split: str) -> list[IdorCase]:
    if split == "regression":
        return list(REGRESSION_CASES)
    if split == "holdout":
        return list(HOLDOUT_CASES)
    if split == "all":
        return [*REGRESSION_CASES, *HOLDOUT_CASES]
    raise ValueError(f"Unknown IDOR lab split: {split!r}")
