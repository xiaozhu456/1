"""Non-saturated hard SQLi paired lab backed by real in-memory SQLite + trace oracle.

Covers 4 hard SQLi classes that basic quote/LIKE heuristics miss:
  1. ORDER BY raw clause injection vs strict allowlist
  2. LIMIT numeric expression injection vs int cast
  3. Silent boolean-only blind SQLi (all SQL errors swallowed -> HTTP 200 found bool)
  4. Second-order SQLi (parameterized POST write -> raw GET read interpolation)
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .sqli_soundness import sql_skeleton

_ITEMS = (
    (1, "alpha", "grp_a", 10),
    (2, "beta", "grp_b", 20),
    (3, "gamma", "grp_a", 30),
    (4, "delta", "grp_c", 40),
)
_SORT_ALLOWLIST = {"id": "id", "name": "name", "price": "price"}


@dataclass(frozen=True)
class HardSqliCase:
    case_id: str
    mechanism: str
    vulnerable: bool
    method: str
    endpoint: str
    parameter: str
    seed_url_suffix: str
    body: str = ""
    follow_read_path: str = ""


HARD_SQLI_CASES: tuple[HardSqliCase, ...] = (
    HardSqliCase("HARD-ORD-vuln", "order_by_raw_sql", True, "GET", "/hard/order/vuln", "sort", "?sort=name"),
    HardSqliCase("HARD-ORD-safe", "order_by_allowlist", False, "GET", "/hard/order/safe", "sort", "?sort=name"),
    HardSqliCase("HARD-LIM-vuln", "limit_raw_sql", True, "GET", "/hard/limit/vuln", "limit", "?limit=2"),
    HardSqliCase("HARD-LIM-safe", "limit_int_cast", False, "GET", "/hard/limit/safe", "limit", "?limit=2"),
    HardSqliCase("HARD-BLIND-vuln", "silent_boolean_blind_raw_sql", True, "GET", "/hard/blind/vuln", "id", "?id=1"),
    HardSqliCase("HARD-BLIND-safe", "silent_boolean_blind_param", False, "GET", "/hard/blind/safe", "id", "?id=1"),
    HardSqliCase(
        "HARD-2ND-vuln",
        "second_order_raw_read",
        True,
        "POST",
        "/hard/second/vuln/profile",
        "tag",
        "",
        body='{"user":"demo","tag":"grp_a"}',
        follow_read_path="/hard/second/vuln/items?user=demo",
    ),
    HardSqliCase(
        "HARD-2ND-safe",
        "second_order_param_read",
        False,
        "POST",
        "/hard/second/safe/profile",
        "tag",
        "",
        body='{"user":"demo","tag":"grp_a"}',
        follow_read_path="/hard/second/safe/items?user=demo",
    ),
)


class _HardSqliState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.db_path = f"file:sqli_hard_{uuid.uuid4().hex}?mode=memory&cache=shared"
        self._keepalive = sqlite3.connect(self.db_path, uri=True, check_same_thread=False)
        self._keepalive.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, grp TEXT NOT NULL, price INTEGER NOT NULL)"
        )
        self._keepalive.executemany("INSERT INTO items VALUES (?, ?, ?, ?)", _ITEMS)
        self._keepalive.execute(
            "CREATE TABLE profiles (user TEXT PRIMARY KEY, tag TEXT NOT NULL)"
        )
        self._keepalive.execute("INSERT INTO profiles VALUES ('demo', 'grp_a')")
        self._keepalive.execute(
            "CREATE TABLE profiles_safe (user TEXT PRIMARY KEY, tag TEXT NOT NULL)"
        )
        self._keepalive.execute("INSERT INTO profiles_safe VALUES ('demo', 'grp_a')")
        self._keepalive.commit()
        self.traces: dict[str, list[str]] = {}

    def close(self) -> None:
        self._keepalive.close()

    def exec_query(self, route_key: str, sql: str, params: tuple[object, ...] = ()) -> tuple[list[tuple[object, ...]], str]:
        with self.lock:
            local_traces: list[str] = []
            self._keepalive.set_trace_callback(local_traces.append)
            try:
                rows = self._keepalive.execute(sql, params).fetchall()
                self._keepalive.commit()
                self.traces.setdefault(route_key, []).extend(local_traces)
                return rows, ""
            except sqlite3.Error as exc:
                self.traces.setdefault(route_key, []).extend(local_traces)
                return [], str(exc)
            finally:
                self._keepalive.set_trace_callback(None)


def _make_handler(state: _HardSqliState):
    class _Handler(BaseHTTPRequestHandler):
        server_version = "SqliHardLab/1.0"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _rows_json(self, rows: list[tuple[object, ...]]) -> list[dict[str, Any]]:
            return [{"id": int(r[0]), "name": str(r[1]), "grp": str(r[2]), "price": int(r[3])} for r in rows]

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            path = parsed.path

            if path == "/hard/order/vuln":
                sort = qs.get("sort", ["id"])[0]
                rows, err = state.exec_query(path, f"SELECT id, name, grp, price FROM items ORDER BY {sort}")
                if err:
                    self._send_json(200, {"items": []})
                    return
                self._send_json(200, {"items": self._rows_json(rows)})
            elif path == "/hard/order/safe":
                raw = qs.get("sort", ["id"])[0].strip().lower()
                col = _SORT_ALLOWLIST.get(raw, "id")
                rows, _ = state.exec_query(path, f"SELECT id, name, grp, price FROM items ORDER BY {col}")
                self._send_json(200, {"items": self._rows_json(rows)})
            elif path == "/hard/limit/vuln":
                lim = qs.get("limit", ["2"])[0]
                rows, err = state.exec_query(path, f"SELECT id, name, grp, price FROM items ORDER BY id LIMIT {lim}")
                if err:
                    self._send_json(200, {"items": []})
                    return
                self._send_json(200, {"items": self._rows_json(rows)})
            elif path == "/hard/limit/safe":
                raw = qs.get("limit", ["2"])[0].strip()
                m = re.match(r"^\d+$", raw)
                lim = min(100, max(0, int(m.group(0)))) if m else 2
                rows, _ = state.exec_query(path, "SELECT id, name, grp, price FROM items ORDER BY id LIMIT ?", (lim,))
                self._send_json(200, {"items": self._rows_json(rows)})
            elif path == "/hard/blind/vuln":
                raw_id = qs.get("id", ["1"])[0].strip()
                rows, _ = state.exec_query(path, f"SELECT id FROM items WHERE id = {raw_id}")
                self._send_json(200, {"found": bool(rows)})
            elif path == "/hard/blind/safe":
                raw_id = qs.get("id", ["1"])[0].strip()
                m = re.match(r"^\d+$", raw_id)
                if not m:
                    self._send_json(200, {"found": False})
                    return
                rows, _ = state.exec_query(path, "SELECT id FROM items WHERE id = ?", (int(m.group(0)),))
                self._send_json(200, {"found": bool(rows)})
            elif path == "/hard/second/vuln/items":
                user = qs.get("user", ["demo"])[0]
                prof, _ = state.exec_query(path, "SELECT tag FROM profiles WHERE user = ?", (user,))
                tag = str(prof[0][0]) if prof else ""
                rows, _ = state.exec_query(path, f"SELECT id, name, grp, price FROM items WHERE grp = '{tag}'")
                self._send_json(200, {"user": user, "items": self._rows_json(rows)})
            elif path == "/hard/second/safe/items":
                user = qs.get("user", ["demo"])[0]
                prof, _ = state.exec_query(path, "SELECT tag FROM profiles_safe WHERE user = ?", (user,))
                tag = str(prof[0][0]) if prof else ""
                rows, _ = state.exec_query(path, "SELECT id, name, grp, price FROM items WHERE grp = ?", (tag,))
                self._send_json(200, {"user": user, "items": self._rows_json(rows)})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            path = parsed.path
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
            try:
                body = json.loads(raw) if raw.strip().startswith("{") else {}
            except json.JSONDecodeError:
                body = {}
            user = str(body.get("user") or "demo")
            tag = str(body.get("tag") or "")
            if path == "/hard/second/vuln/profile":
                state.exec_query(path, "INSERT OR REPLACE INTO profiles (user, tag) VALUES (?, ?)", (user, tag))
                self._send_json(200, {"saved": True, "user": user, "read_url": f"/hard/second/vuln/items?user={user}"})
            elif path == "/hard/second/safe/profile":
                state.exec_query(path, "INSERT OR REPLACE INTO profiles_safe (user, tag) VALUES (?, ?)", (user, tag))
                self._send_json(200, {"saved": True, "user": user, "read_url": f"/hard/second/safe/items?user={user}"})
            else:
                self._send_json(404, {"error": "not found"})

    return _Handler


class HardSqliLabServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._state = _HardSqliState()
        self._server = ThreadingHTTPServer((host, port), _make_handler(self._state))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://{host}:{self._server.server_port}"

    def __enter__(self) -> HardSqliLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)
        self._state.close()

    def clear_traces(self) -> None:
        with self._state.lock:
            self._state.traces.clear()

    def ast_mutable(self, path: str) -> bool:
        with self._state.lock:
            traces = list(self._state.traces.get(path, []))
        return len({sql_skeleton(s) for s in traces}) > 1
