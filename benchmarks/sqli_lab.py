"""Pure-stdlib paired SQLi lab backed by real in-memory SQLite (numeric and string contexts)."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from loop_pentest.models import Finding


_SEED_USERS = (
    (1, "alice", "admin"),
    (2, "bob", "user"),
)
_ALLOWED_SQLITE_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
}


def _authorizer(action: int, _arg1: str | None, _arg2: str | None, _db: str | None, _trigger: str | None) -> int:
    return sqlite3.SQLITE_OK if action in _ALLOWED_SQLITE_ACTIONS else sqlite3.SQLITE_DENY


def _run_readonly_select(sql: str, params: tuple[object, ...] = ()) -> list[dict[str, object]]:
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL)")
        conn.executemany("INSERT INTO users (id, name, role) VALUES (?, ?, ?)", _SEED_USERS)
        conn.set_authorizer(_authorizer)
        rows = conn.execute(sql, params).fetchall()
        return [{"id": int(r[0]), "name": str(r[1]), "role": str(r[2])} for r in rows]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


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
    text = (raw or "").strip()
    if not text:
        return []
    return _run_readonly_select(f"SELECT id, name, role FROM users WHERE id = {text}")


def _q1_safe(raw: str) -> list[dict[str, object]]:
    match = re.match(r"^\s*(\d+)", raw or "")
    if not match:
        return []
    return _run_readonly_select("SELECT id, name, role FROM users WHERE id = ?", (int(match.group(1)),))


def _q2_vuln(raw: str) -> list[dict[str, object]]:
    text = (raw or "").strip()
    return _run_readonly_select(f"SELECT id, name, role FROM users WHERE name = '{text}'")


def _q2_safe(raw: str) -> list[dict[str, object]]:
    text = (raw or "").strip()
    return _run_readonly_select("SELECT id, name, role FROM users WHERE name = ?", (text,))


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
