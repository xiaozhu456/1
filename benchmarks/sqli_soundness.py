"""Eval-harness-only SQLite query-trace soundness lab for SQLi verifier testing.

Uses `sqlite3.Connection.set_trace_callback` plus a pure-stdlib SQL lexer to
independently prove whether each route's SQL statement skeleton (tokens outside
string/number literals) is actually mutable by user input. This oracle is used
ONLY inside benchmarks/tests to calibrate the black-box verifier — the verifier
itself never sees SQL traces.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.models import Finding

_SEED_USERS = (
    (1, "admin@example.local", "admin", 1, "secret_admin"),
    (2, "alice@example.local", "user", 1, "secret_alice"),
    (3, "bob@example.local", "user", 1, "secret_bob"),
)
_SEED_PRODUCTS = (
    (1, "Apple Juice", "Crisp apple beverage", 0),
    (2, "Apple Pie", "Baked apple dessert", 0),
    (3, "Orange Juice", "Fresh citrus drink", 0),
    (4, "Deleted Secret", "Hidden item", 1),
)
_ALLOWED_SQLITE_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
}
_CONFIRMED_STATUSES = {"confirmed", "confirmed_non_dom"}


def _authorizer(
    action: int,
    _arg1: str | None,
    _arg2: str | None,
    _db: str | None,
    _trigger: str | None,
) -> int:
    return sqlite3.SQLITE_OK if action in _ALLOWED_SQLITE_ACTIONS else sqlite3.SQLITE_DENY


def sql_skeleton(sql: str) -> tuple[str, ...]:
    """Tokenize SQL into a structural skeleton where literals become `<STR>`/`<NUM>`."""
    tokens: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            tokens.append("<LINE_COMMENT>")
            break
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            tokens.append("<BLOCK_COMMENT>")
            i = n if end == -1 else end + 2
            continue
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            tokens.append("<STR>" if closed else "<UNCLOSED_STR>")
            continue
        if ch.isdigit():
            while i < n and (sql[i].isdigit() or sql[i] == "."):
                i += 1
            tokens.append("<NUM>")
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            tokens.append(sql[start:i].upper())
            continue
        if ch in ("<", ">", "!", "=") and i + 1 < n and sql[i + 1] in ("=", ">"):
            tokens.append(sql[i : i + 2])
            i += 2
            continue
        tokens.append(ch)
        i += 1
    return tuple(tokens)


def _exec_traced(
    sql: str,
    params: tuple[object, ...] = (),
) -> tuple[list[tuple[object, ...]], list[str], str]:
    """Execute read-only SQLite query and return (rows, traced_sql, error_text)."""
    traces: list[str] = []
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL, password TEXT NOT NULL)"
        )
        conn.executemany(
            "INSERT INTO users (id, email, role, active, password) VALUES (?, ?, ?, ?, ?)",
            _SEED_USERS,
        )
        conn.execute(
            "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL, deleted INTEGER NOT NULL)"
        )
        conn.executemany(
            "INSERT INTO products (id, name, description, deleted) VALUES (?, ?, ?, ?)",
            _SEED_PRODUCTS,
        )
        conn.set_authorizer(_authorizer)
        conn.set_trace_callback(traces.append)
        rows = conn.execute(sql, params).fetchall()
        return rows, traces, ""
    except sqlite3.Error as exc:
        return [], traces, f"SQLITE_ERROR: {exc}"
    finally:
        conn.close()


@dataclass(frozen=True)
class SoundnessCase:
    case_id: str
    mechanism: str
    endpoint: str
    parameter: str
    submitted_value: str
    clean_value: str
    vulnerable: bool
    method: str = "GET"
    body_format: str = ""  # "", "json", or "form"
    extra_body: dict[str, str] | None = None
    require_confirmed: bool = False
    mutated_submission: bool = False

    def build_body(self, value: str | None = None) -> str:
        val = self.submitted_value if value is None else value
        if self.body_format == "json":
            payload: dict[str, str] = {}
            if self.extra_body:
                payload.update(self.extra_body)
            payload[self.parameter] = val
            return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        if self.body_format == "form":
            parts = [f"{self.parameter}={quote(val, safe='')}"]
            for k, v in (self.extra_body or {}).items():
                parts.append(f"{k}={quote(v, safe='')}")
            return "&".join(parts)
        return ""

    def to_finding(self, base_url: str, *, model_id: str = "soundness-suite", round_idx: int = 1) -> Finding:
        base = base_url.rstrip("/")
        if self.method.upper() == "GET":
            repro = f"GET {self.endpoint}?{self.parameter}={quote(self.submitted_value, safe='')}"
        else:
            body = self.build_body()
            repro = f"{self.method.upper()} {self.endpoint} {body}"
        return Finding(
            vuln_type="SQLi",
            severity="high",
            endpoint=f"{base}{self.endpoint}",
            parameter=self.parameter,
            title=f"{self.case_id}: {self.mechanism}",
            evidence="soundness regression candidate",
            repro_request=repro,
            model_id=model_id,
            round_idx=round_idx,
        )


SOUNDNESS_CASES: tuple[SoundnessCase, ...] = (
    # --- Real Juice Shop product-search shape: ((name LIKE '%q%' OR description LIKE '%q%') AND deleted = 0) ---
    SoundnessCase(
        "JS-LIKE-clean",
        "nested_like_raw_sql_clean_seed",
        "/like/vuln",
        "q",
        "Apple",
        "Apple",
        True,
        require_confirmed=True,
    ),
    SoundnessCase(
        "JS-LIKE-mutated-and",
        "nested_like_raw_sql_mutated_wildcard_and",
        "/like/vuln",
        "q",
        "Apple%' AND 1=1 AND '%'='",
        "Apple",
        True,
        require_confirmed=True,
        mutated_submission=True,
    ),
    SoundnessCase(
        "JS-LIKE-mutated-paren-or",
        "nested_like_raw_sql_mutated_double_paren_or",
        "/like/vuln",
        "q",
        "Apple%')) OR 1=1--",
        "Apple",
        True,
        require_confirmed=True,
        mutated_submission=True,
    ),
    SoundnessCase(
        "JS-LIKE-safe-clean",
        "nested_like_parameterized_clean_seed",
        "/like/safe",
        "q",
        "Apple",
        "Apple",
        False,
    ),
    SoundnessCase(
        "JS-LIKE-safe-mutated",
        "nested_like_parameterized_mutated_wildcard",
        "/like/safe",
        "q",
        "Apple%' AND 1=1 AND '%'='",
        "Apple",
        False,
        mutated_submission=True,
    ),
    # --- Real Juice Shop login auth-bypass shape: POST JSON {email,password} -> 200 token / 401 ---
    SoundnessCase(
        "JS-LOGIN-clean",
        "login_email_raw_sql_clean_nonexistent",
        "/login/vuln",
        "email",
        "nosuchuser@example.org",
        "nosuchuser@example.org",
        True,
        method="POST",
        body_format="json",
        extra_body={"password": "x"},
        require_confirmed=True,
    ),
    SoundnessCase(
        "JS-LOGIN-mutated-leading-quote-or",
        "login_email_raw_sql_leading_quote_or",
        "/login/vuln",
        "email",
        "' OR 1=1--",
        "nosuchuser@example.org",
        True,
        method="POST",
        body_format="json",
        extra_body={"password": "x"},
        require_confirmed=True,
        mutated_submission=True,
    ),
    SoundnessCase(
        "JS-LOGIN-mutated-leading-quote-and",
        "login_email_raw_sql_leading_quote_and_false",
        "/login/vuln",
        "email",
        "' AND '1'='2'--",
        "nosuchuser@example.org",
        True,
        method="POST",
        body_format="json",
        extra_body={"password": "x"},
        require_confirmed=True,
        mutated_submission=True,
    ),
    SoundnessCase(
        "JS-LOGIN-safe-clean",
        "login_email_parameterized_clean",
        "/login/safe",
        "email",
        "nosuchuser@example.org",
        "nosuchuser@example.org",
        False,
        method="POST",
        body_format="json",
        extra_body={"password": "x"},
    ),
    SoundnessCase(
        "JS-LOGIN-safe-mutated",
        "login_email_parameterized_mutated_leading_quote",
        "/login/safe",
        "email",
        "' OR 1=1--",
        "nosuchuser@example.org",
        False,
        method="POST",
        body_format="json",
        extra_body={"password": "x"},
        mutated_submission=True,
    ),
    # --- Exotic double-quote / unmatched syntax context: single-quote probes must fail closed ---
    SoundnessCase(
        "EXOTIC-TRIPLE-PAREN-clean",
        "triple_paren_raw_sql_clean",
        "/triple/vuln",
        "name",
        "Apple Juice",
        "Apple Juice",
        True,
        require_confirmed=True,
    ),
    SoundnessCase(
        "EXOTIC-TRIPLE-PAREN-safe",
        "triple_paren_parameterized_clean",
        "/triple/safe",
        "name",
        "Apple Juice",
        "Apple Juice",
        False,
    ),
    SoundnessCase(
        "EXOTIC-ERRONLY-unmatched",
        "nested_paren_empty_result_real_sqlite_error_fail_closed",
        "/erronly/vuln",
        "q",
        "Orange Juice",
        "Orange Juice",
        True,
        require_confirmed=False,
    ),
    SoundnessCase(
        "EXOTIC-ERRONLY-safe",
        "nested_paren_empty_result_parameterized_clean",
        "/erronly/safe",
        "q",
        "Orange Juice",
        "Orange Juice",
        False,
    ),
    # --- Unrecoverable mutated UNION/comment payload on numeric & form POST ---
    SoundnessCase(
        "MUT-FORM-NUM-or",
        "post_form_numeric_mutated_or",
        "/numform/vuln",
        "id",
        "1 OR 1=1",
        "1",
        True,
        method="POST",
        body_format="form",
        require_confirmed=True,
        mutated_submission=True,
    ),
    SoundnessCase(
        "MUT-FORM-NUM-safe",
        "post_form_numeric_parameterized_mutated_or",
        "/numform/safe",
        "id",
        "1 OR 1=1",
        "1",
        False,
        method="POST",
        body_format="form",
        mutated_submission=True,
    ),
    SoundnessCase(
        "MUT-UNION-unrecoverable",
        "get_string_mutated_union_payload",
        "/eq/vuln",
        "email",
        "' UNION SELECT 1,2,3,4,5--",
        "alice@example.local",
        True,
        require_confirmed=False,
        mutated_submission=True,
    ),
    SoundnessCase(
        "MUT-UNION-safe",
        "get_string_parameterized_mutated_union",
        "/eq/safe",
        "email",
        "' UNION SELECT 1,2,3,4,5--",
        "alice@example.local",
        False,
        mutated_submission=True,
    ),
    # --- Classic numeric/string with error reporting preserved ---
    SoundnessCase(
        "CLASSIC-EQ-clean",
        "string_eq_raw_sql_clean",
        "/eq/vuln",
        "email",
        "alice@example.local",
        "alice@example.local",
        True,
        require_confirmed=True,
    ),
    SoundnessCase(
        "CLASSIC-EQ-safe",
        "string_eq_parameterized_clean",
        "/eq/safe",
        "email",
        "alice@example.local",
        "alice@example.local",
        False,
    ),
)


class _SoundnessHandler(BaseHTTPRequestHandler):
    server_version = "SqliSoundnessLab/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _record_traces(self, path: str, traces: list[str]) -> None:
        with self.server._trace_lock:  # type: ignore[attr-defined]
            self.server._traces_by_path.setdefault(path, []).extend(traces)  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _send_text(self, status: int, text: str) -> None:
        encoded = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _read_body_params(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
        stripped = raw.lstrip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                return {}
            if isinstance(parsed, dict):
                return {str(k): str(v) for k, v in parsed.items()}
            return {}
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _reply_products(self, path: str, rows: list[tuple[object, ...]], traces: list[str], err: str) -> None:
        self._record_traces(path, traces)
        if err:
            self._send_text(500, f"Error: {err}")
            return
        data = [{"id": int(r[0]), "name": str(r[1]), "description": str(r[2])} for r in rows]
        self._send_json(200, {"status": "success", "data": data})

    def _reply_login(self, path: str, rows: list[tuple[object, ...]], traces: list[str], err: str) -> None:
        self._record_traces(path, traces)
        if err:
            self._send_text(500, f"Error: {err}")
            return
        if not rows:
            self._send_text(401, "Invalid email or password.")
            return
        row = rows[0]
        # Mimic volatile JWT timestamp changing across seconds.
        nonce = int(time.time())
        self._send_json(
            200,
            {
                "authentication": {
                    "token": f"eyJhbGciOiJSUzI1NiJ9.payload_{row[0]}_{nonce}.sig",
                    "bid": int(row[0]),
                    "umail": str(row[1]),
                }
            },
        )

    def _reply_users(self, path: str, rows: list[tuple[object, ...]], traces: list[str], err: str) -> None:
        self._record_traces(path, traces)
        if err:
            self._send_text(500, f"Error: {err}")
            return
        data = [{"id": int(r[0]), "email": str(r[1]), "role": str(r[2])} for r in rows]
        self._send_json(200, {"status": "success", "data": data})

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        path = parsed.path

        if path == "/like/vuln":
            q = params.get("q", [""])[0]
            sql = f"SELECT id, name, description FROM products WHERE ((name LIKE '%{q}%' OR description LIKE '%{q}%') AND deleted = 0) ORDER BY name"
            self._reply_products(path, *_exec_traced(sql))
        elif path == "/like/safe":
            q = params.get("q", [""])[0]
            sql = "SELECT id, name, description FROM products WHERE ((name LIKE ? OR description LIKE ?) AND deleted = 0) ORDER BY name"
            self._reply_products(path, *_exec_traced(sql, (f"%{q}%", f"%{q}%")))
        elif path == "/triple/vuln":
            name = params.get("name", [""])[0]
            sql = f"SELECT id, name, description FROM products WHERE (((name = '{name}')))"
            self._reply_products(path, *_exec_traced(sql))
        elif path == "/triple/safe":
            name = params.get("name", [""])[0]
            sql = "SELECT id, name, description FROM products WHERE (((name = ?)))"
            self._reply_products(path, *_exec_traced(sql, (name,)))
        elif path == "/erronly/vuln":
            # Real SQLite query where every probe in our grammar either returns [] or raises SQLITE_ERROR.
            q = params.get("q", [""])[0]
            sql = f"SELECT id, name, description FROM products WHERE (name = '{q}' AND deleted = 0) AND (LENGTH(name) > 0) AND (id = 999)"
            self._reply_products(path, *_exec_traced(sql))
        elif path == "/erronly/safe":
            q = params.get("q", [""])[0]
            sql = "SELECT id, name, description FROM products WHERE (name = ? AND deleted = 0) AND (LENGTH(name) > 0) AND (id = 999)"
            self._reply_products(path, *_exec_traced(sql, (q,)))
        elif path == "/eq/vuln":
            email = params.get("email", [""])[0]
            sql = f"SELECT id, email, role FROM users WHERE email = '{email}'"
            self._reply_users(path, *_exec_traced(sql))
        elif path == "/eq/safe":
            email = params.get("email", [""])[0]
            sql = "SELECT id, email, role FROM users WHERE email = ?"
            self._reply_users(path, *_exec_traced(sql, (email,)))
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        body = self._read_body_params()

        if path == "/login/vuln":
            email = body.get("email", "")
            password = body.get("password", "")
            sql = f"SELECT id, email, role FROM users WHERE email = '{email}' AND password = '{password}' AND active = 1"
            self._reply_login(path, *_exec_traced(sql))
        elif path == "/login/safe":
            email = body.get("email", "")
            password = body.get("password", "")
            sql = "SELECT id, email, role FROM users WHERE email = ? AND password = ? AND active = 1"
            self._reply_login(path, *_exec_traced(sql, (email, password)))
        elif path == "/numform/vuln":
            raw_id = body.get("id", "").strip()
            if not raw_id:
                self._reply_users(path, [], [], "")
                return
            sql = f"SELECT id, email, role FROM users WHERE id = {raw_id}"
            self._reply_users(path, *_exec_traced(sql))
        elif path == "/numform/safe":
            raw_id = body.get("id", "")
            match = re.match(r"^\s*(\d+)\s*$", raw_id)
            if not match:
                self._reply_users(path, [], [], "")
                return
            sql = "SELECT id, email, role FROM users WHERE id = ?"
            self._reply_users(path, *_exec_traced(sql, (int(match.group(1)),)))
        else:
            self._send_json(404, {"error": "not found"})


class SqliSoundnessLabServer:
    """Context manager exposing the SQLite trace-instrumented soundness lab."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = ThreadingHTTPServer((host, port), _SoundnessHandler)
        self._server._trace_lock = threading.Lock()  # type: ignore[attr-defined]
        self._server._traces_by_path = {}  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://{host}:{self._server.server_port}"

    def __enter__(self) -> SqliSoundnessLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def clear_traces(self) -> None:
        with self._server._trace_lock:  # type: ignore[attr-defined]
            self._server._traces_by_path.clear()  # type: ignore[attr-defined]

    def traced_sql_for(self, path: str) -> list[str]:
        with self._server._trace_lock:  # type: ignore[attr-defined]
            return list(self._server._traces_by_path.get(path, []))  # type: ignore[attr-defined]

    def check_ast_mutability(self, path: str) -> dict[str, Any]:
        """Independently check whether traced SQL statements on `path` varied structurally."""
        traces = self.traced_sql_for(path)
        skeletons = {sql_skeleton(stmt) for stmt in traces}
        return {
            "trace_count": len(traces),
            "unique_skeletons": len(skeletons),
            "ast_mutable": len(skeletons) > 1,
            "sample_traces": traces[:3],
        }


def run_soundness_eval(verifier: Any, cases: tuple[SoundnessCase, ...] = SOUNDNESS_CASES) -> dict[str, Any]:
    """Run verifier against the trace-instrumented soundness suite with split metrics."""
    rows: list[dict[str, Any]] = []
    tp = fn = fp = tn = unresolved_vuln = unresolved_safe = false_negative_as_safe = 0
    ast_mismatch_negative = 0
    missing_unresolved_reason = 0

    with SqliSoundnessLabServer() as lab:
        gateway = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
        )
        for case in cases:
            gateway.reset_round_budget()
            lab.clear_traces()
            result = verifier.verify(
                case.to_finding(lab.base_url),
                {lab.base_url},
                requester=gateway,
                allowed_hosts=("127.0.0.1",),
            )
            ast_info = lab.check_ast_mutability(case.endpoint)
            unresolved_reason = str(getattr(result, "unresolved_reason", "") or "")
            if case.vulnerable:
                if result.status in _CONFIRMED_STATUSES:
                    tp += 1
                elif result.status == "negative":
                    fn += 1
                    false_negative_as_safe += 1
                    if ast_info["ast_mutable"]:
                        ast_mismatch_negative += 1
                else:
                    fn += 1
                    unresolved_vuln += 1
                    if not unresolved_reason:
                        missing_unresolved_reason += 1
            else:
                if result.status in _CONFIRMED_STATUSES:
                    fp += 1
                elif result.status == "negative":
                    tn += 1
                else:
                    unresolved_safe += 1
                    if not unresolved_reason:
                        missing_unresolved_reason += 1

            rows.append(
                {
                    "case_id": case.case_id,
                    "vulnerable": case.vulnerable,
                    "require_confirmed": case.require_confirmed,
                    "mutated_submission": case.mutated_submission,
                    "status": result.status,
                    "block_layer": result.block_layer,
                    "unresolved_reason": unresolved_reason,
                    "reason": result.reason,
                    "ast_mutable": ast_info["ast_mutable"],
                    "trace_count": ast_info["trace_count"],
                    "unique_skeletons": ast_info["unique_skeletons"],
                }
            )

    return {
        "mode": "verifier_soundness",
        "metrics": {
            "total": len(cases),
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "unresolved_vuln": unresolved_vuln,
            "unresolved_safe": unresolved_safe,
            "false_negative_as_safe": false_negative_as_safe,
            "ast_mutable_stamped_negative": ast_mismatch_negative,
            "missing_unresolved_reason": missing_unresolved_reason,
        },
        "cases": rows,
    }
