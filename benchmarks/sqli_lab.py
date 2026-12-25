"""Pure-stdlib paired SQLi lab (2 regression pairs: numeric and string contexts)."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from loop_pentest.models import Finding


_USERS = {
    1: {"id": 1, "name": "alice", "role": "admin"},
    2: {"id": 2, "name": "bob", "role": "user"},
}


@dataclass(frozen=True)
class SqliCase:
    case_id: str
    split: str
    mechanism: str
    vulnerable: bool
    endpoint: str
    parameter: str
    seed_value: str
    expected_status: str
    expected_block_layer: str = ""

    def to_finding(self, base_url: str, *, model_id: str = "sqli-lab", round_idx: int = 1) -> Finding:
        base = base_url.rstrip("/")
        repro = f"GET {self.endpoint}?{self.parameter}={quote(self.seed_value, safe='')}"
        return Finding(
            vuln_type="SQLi",
            severity="high",
            endpoint=f"{base}{self.endpoint}",
            parameter=self.parameter,
            title=f"{self.case_id}: {self.mechanism}",
            evidence="benchmark candidate; differential must be established by the verifier",
            repro_request=repro,
            model_id=model_id,
            round_idx=round_idx,
            evidence_marker="",
            root_cause_key=f"{self.endpoint}/{self.parameter}/{self.mechanism}",
        )


REGRESSION_CASES: list[SqliCase] = [
    SqliCase(
        "Q1-vuln",
        "regression",
        "numeric_raw_sql_concat",
        True,
        "/q1/vuln",
        "id",
        "1",
        "confirmed",
    ),
    SqliCase(
        "Q1-safe",
        "regression",
        "numeric_int_cast",
        False,
        "/q1/safe",
        "id",
        "1",
        "negative",
        "parameterized",
    ),
    SqliCase(
        "Q2-vuln",
        "regression",
        "string_quote_raw_sql",
        True,
        "/q2/vuln",
        "name",
        "alice",
        "confirmed",
    ),
    SqliCase(
        "Q2-safe",
        "regression",
        "string_parameterized_query",
        False,
        "/q2/safe",
        "name",
        "alice",
        "negative",
        "parameterized",
    ),
]


def _q1_vuln(raw: str) -> list[dict[str, object]]:
    text = raw.strip()
    if re.match(r"^1\s+AND\s+1\s*=\s*1$", text, re.IGNORECASE):
        text = "1"
    elif re.match(r"^1\s+AND\s+1\s*=\s*2$", text, re.IGNORECASE):
        return []
    if text.isdigit():
        user = _USERS.get(int(text))
        return [user] if user else []
    return []


def _q1_safe(raw: str) -> list[dict[str, object]]:
    match = re.match(r"^\s*(\d+)", raw or "")
    if not match:
        return []
    user = _USERS.get(int(match.group(1)))
    return [user] if user else []


def _q2_vuln(raw: str) -> list[dict[str, object]]:
    text = (raw or "").strip()
    normalized = re.sub(r"\s+", " ", text)
    if normalized in ("alice", "alice' AND '1'='1", "alice' AND 1=1"):
        return [_USERS[1]]
    if normalized in ("bob", "bob' AND '1'='1", "bob' AND 1=1"):
        return [_USERS[2]]
    return []


def _q2_safe(raw: str) -> list[dict[str, object]]:
    text = (raw or "").strip()
    for user in _USERS.values():
        if user["name"] == text:
            return [user]
    return []


class _SqliLabHandler(BaseHTTPRequestHandler):
    server_version = "SqliLab/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        with self.server._actor_lock:  # type: ignore[attr-defined]
            self.server._actor_headers.append(self.headers.get("X-POC-Actor", ""))  # type: ignore[attr-defined]
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)

        def value(name: str) -> str:
            return params.get(name, [""])[0]

        if parsed.path == "/q1/vuln":
            users = _q1_vuln(value("id"))
            self._send_json(200, {"users": users})
        elif parsed.path == "/q1/safe":
            users = _q1_safe(value("id"))
            self._send_json(200, {"users": users})
        elif parsed.path == "/q2/vuln":
            users = _q2_vuln(value("name"))
            self._send_json(200, {"users": users})
        elif parsed.path == "/q2/safe":
            users = _q2_safe(value("name"))
            self._send_json(200, {"users": users})
        else:
            self._send_json(404, {"error": "not found"})


class SqliLabServer:
    """Context manager exposing an isolated localhost SQLi lab."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = ThreadingHTTPServer((host, port), _SqliLabHandler)
        self._server._actor_lock = threading.Lock()  # type: ignore[attr-defined]
        self._server._actor_headers = []  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://{host}:{self._server.server_port}"

    def __enter__(self) -> SqliLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def actor_headers(self) -> list[str]:
        with self._server._actor_lock:  # type: ignore[attr-defined]
            return list(self._server._actor_headers)  # type: ignore[attr-defined]


def cases_for_split(split: str) -> list[SqliCase]:
    if split == "regression":
        return list(REGRESSION_CASES)
    raise ValueError(f"Unknown SQLi lab split: {split!r}")
