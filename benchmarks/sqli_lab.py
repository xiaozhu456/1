"""Pure-stdlib paired SQLi lab backed by real in-memory SQLite (regression, extended, holdout)."""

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
    (1, "alice", "admin", 1),
    (2, "bob", "user", 1),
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
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL)"
        )
        conn.executemany("INSERT INTO users (id, name, role, active) VALUES (?, ?, ?, ?)", _SEED_USERS)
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
    method: str = "GET"
    body_format: str = ""  # "", "json", or "form"

    def build_body(self) -> str:
        if self.body_format == "json":
            return json.dumps({self.parameter: self.seed_value}, ensure_ascii=False, separators=(",", ":"))
        if self.body_format == "form":
            return f"{self.parameter}={quote(self.seed_value, safe='')}"
        return ""

    def to_finding(self, base_url: str, *, model_id: str = "sqli-lab", round_idx: int = 1) -> Finding:
        base = base_url.rstrip("/")
        if self.method.upper() == "GET":
            repro = f"GET {self.endpoint}?{self.parameter}={quote(self.seed_value, safe='')}"
        else:
            body = self.build_body()
            repro = f"{self.method.upper()} {self.endpoint} body={body}" if body else f"{self.method.upper()} {self.endpoint}"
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
    SqliCase("Q1-vuln", "regression", "numeric_raw_sql_concat", True, "/q1/vuln", "id", "1", "confirmed"),
    SqliCase("Q1-safe", "regression", "numeric_int_cast", False, "/q1/safe", "id", "1", "negative", "parameterized"),
    SqliCase("Q2-vuln", "regression", "string_quote_raw_sql", True, "/q2/vuln", "name", "alice", "confirmed"),
    SqliCase("Q2-safe", "regression", "string_parameterized_query", False, "/q2/safe", "name", "alice", "negative", "parameterized"),
]

EXTENDED_CASES: list[SqliCase] = [
    SqliCase("E1-vuln", "extended", "like_raw_sql_concat", True, "/e1/vuln", "q", "alice", "confirmed"),
    SqliCase("E1-safe", "extended", "like_parameterized_query", False, "/e1/safe", "q", "alice", "negative", "parameterized"),
    SqliCase("E2-vuln", "extended", "string_trailing_condition_comment", True, "/e2/vuln", "name", "alice", "confirmed"),
    SqliCase("E2-safe", "extended", "string_trailing_condition_param", False, "/e2/safe", "name", "alice", "negative", "parameterized"),
    SqliCase("E3-vuln", "extended", "post_json_string_raw_sql", True, "/e3/vuln", "name", "alice", "confirmed", method="POST", body_format="json"),
    SqliCase("E3-safe", "extended", "post_json_string_param", False, "/e3/safe", "name", "alice", "negative", "parameterized", method="POST", body_format="json"),
    SqliCase("E4-vuln", "extended", "post_form_numeric_raw_sql", True, "/e4/vuln", "id", "1", "confirmed", method="POST", body_format="form"),
    SqliCase("E4-safe", "extended", "post_form_numeric_int_cast", False, "/e4/safe", "id", "1", "negative", "parameterized", method="POST", body_format="form"),
    SqliCase("E5-vuln", "extended", "parenthesized_string_raw_sql", True, "/e5/vuln", "name", "alice", "confirmed"),
    SqliCase("E5-safe", "extended", "parenthesized_string_param", False, "/e5/safe", "name", "alice", "negative", "parameterized"),
]

HOLDOUT_CASES: list[SqliCase] = [
    SqliCase("H1-vuln", "holdout", "numeric_trailing_condition_raw_sql", True, "/h1/vuln", "id", "1", "confirmed"),
    SqliCase("H1-safe", "holdout", "numeric_trailing_condition_int_cast", False, "/h1/safe", "id", "1", "negative", "parameterized"),
    SqliCase("H2-vuln", "holdout", "post_json_numeric_raw_sql", True, "/h2/vuln", "id", "1", "confirmed", method="POST", body_format="json"),
    SqliCase("H2-safe", "holdout", "post_json_numeric_int_cast", False, "/h2/safe", "id", "1", "negative", "parameterized", method="POST", body_format="json"),
]


def _numeric_vuln(raw: str, *, suffix: str = "") -> list[dict[str, object]]:
    text = (raw or "").strip()
    if not text:
        return []
    return _run_readonly_select(f"SELECT id, name, role FROM users WHERE id = {text}{suffix}")


def _numeric_safe(raw: str, *, suffix: str = "") -> list[dict[str, object]]:
    match = re.match(r"^\s*(\d+)", raw or "")
    if not match:
        return []
    return _run_readonly_select(
        f"SELECT id, name, role FROM users WHERE id = ?{suffix}",
        (int(match.group(1)),),
    )


def _string_vuln(raw: str, *, prefix: str = "name = '", suffix: str = "'") -> list[dict[str, object]]:
    text = (raw or "").strip()
    return _run_readonly_select(f"SELECT id, name, role FROM users WHERE {prefix}{text}{suffix}")


def _string_safe(raw: str, *, like: bool = False, suffix: str = "") -> list[dict[str, object]]:
    text = (raw or "").strip()
    if like:
        return _run_readonly_select(f"SELECT id, name, role FROM users WHERE name LIKE ?{suffix}", (f"%{text}%",))
    return _run_readonly_select(f"SELECT id, name, role FROM users WHERE name = ?{suffix}", (text,))


class _SqliLabHandler(BaseHTTPRequestHandler):
    server_version = "SqliLab/2.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _record_actor(self) -> None:
        with self.server._actor_lock:  # type: ignore[attr-defined]
            self.server._actor_headers.append(self.headers.get("X-POC-Actor", ""))  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _read_body_param(self, key: str, *, json_body: bool) -> str:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
        if json_body:
            try:
                parsed = json.loads(raw or "{}")
            except json.JSONDecodeError:
                return ""
            if isinstance(parsed, dict) and key in parsed:
                return str(parsed[key])
            return ""
        return parse_qs(raw, keep_blank_values=True).get(key, [""])[0]

    def do_GET(self) -> None:  # noqa: N802
        self._record_actor()
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)

        def value(name: str) -> str:
            return params.get(name, [""])[0]

        routes = {
            "/q1/vuln": lambda: _numeric_vuln(value("id")),
            "/q1/safe": lambda: _numeric_safe(value("id")),
            "/q2/vuln": lambda: _string_vuln(value("name")),
            "/q2/safe": lambda: _string_safe(value("name")),
            "/e1/vuln": lambda: _string_vuln(value("q"), prefix="name LIKE '%", suffix="%'"),
            "/e1/safe": lambda: _string_safe(value("q"), like=True),
            "/e2/vuln": lambda: _string_vuln(value("name"), prefix="name = '", suffix="' AND role = 'admin'"),
            "/e2/safe": lambda: _string_safe(value("name"), suffix=" AND role = 'admin'"),
            "/e5/vuln": lambda: _string_vuln(value("name"), prefix="(name = '", suffix="')"),
            "/e5/safe": lambda: _string_safe(value("name")),
            "/h1/vuln": lambda: _numeric_vuln(value("id"), suffix=" AND active = 1"),
            "/h1/safe": lambda: _numeric_safe(value("id"), suffix=" AND active = 1"),
        }
        handler = routes.get(parsed.path)
        if handler is None:
            self._send_json(404, {"error": "not found"})
            return
        self._send_json(200, {"users": handler()})

    def do_POST(self) -> None:  # noqa: N802
        self._record_actor()
        parsed = urlsplit(self.path)
        if parsed.path == "/e3/vuln":
            self._send_json(200, {"users": _string_vuln(self._read_body_param("name", json_body=True))})
        elif parsed.path == "/e3/safe":
            self._send_json(200, {"users": _string_safe(self._read_body_param("name", json_body=True))})
        elif parsed.path == "/e4/vuln":
            self._send_json(200, {"users": _numeric_vuln(self._read_body_param("id", json_body=False))})
        elif parsed.path == "/e4/safe":
            self._send_json(200, {"users": _numeric_safe(self._read_body_param("id", json_body=False))})
        elif parsed.path == "/h2/vuln":
            self._send_json(200, {"users": _numeric_vuln(self._read_body_param("id", json_body=True))})
        elif parsed.path == "/h2/safe":
            self._send_json(200, {"users": _numeric_safe(self._read_body_param("id", json_body=True))})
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
    if split == "extended":
        return list(EXTENDED_CASES)
    if split == "holdout":
        return list(HOLDOUT_CASES)
    if split == "all":
        return [*REGRESSION_CASES, *EXTENDED_CASES, *HOLDOUT_CASES]
    raise ValueError(f"Unknown SQLi lab split: {split!r}")
