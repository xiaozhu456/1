"""Pure-stdlib paired XSS lab (4 regression pairs + 2 locked holdout pairs)."""

from __future__ import annotations

import html
import json
import re
import secrets
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from loop_pentest.models import Finding


CANARY_PLACEHOLDER = "xss_can_00000000"


@dataclass(frozen=True)
class XssCase:
    case_id: str
    split: str
    mechanism: str
    vulnerable: bool
    endpoint: str
    parameter: str
    payload: str
    expected_status: str
    expected_block_layer: str = ""
    stored: bool = False
    setup_path: str = ""
    setup_parameter: str = ""
    markerless: bool = False
    session_id: str = ""
    setup_json: bool = False

    def to_finding(
        self,
        base_url: str,
        *,
        model_id: str = "xss-lab",
        round_idx: int = 1,
    ) -> Finding:
        base = base_url.rstrip("/")
        if self.stored:
            repro = f"GET {self.endpoint}"
            key = self.setup_parameter or self.parameter
            if self.setup_json:
                setup_body = json.dumps({key: self.payload}, ensure_ascii=False, separators=(",", ":"))
            else:
                setup_body = urlencode({key: self.payload})
            setup_request = f"POST {self.setup_path or self.endpoint} body={setup_body}"
        else:
            repro = f"GET {self.endpoint}?{self.parameter}={quote(self.payload, safe='')}"
            setup_request = ""
        return Finding(
            vuln_type="XSS",
            severity="high",
            endpoint=f"{base}{self.endpoint}",
            parameter=self.parameter,
            title=f"{self.case_id}: {self.mechanism}",
            evidence="benchmark candidate; execution must be established by the verifier",
            repro_request=repro,
            model_id=model_id,
            round_idx=round_idx,
            evidence_marker="" if self.markerless else CANARY_PLACEHOLDER,
            session_id=self.session_id,
            stored=self.stored,
            setup_request=setup_request,
            root_cause_key=f"{self.endpoint}/{self.parameter}/{self.mechanism}",
        )


_SCRIPT_PAYLOAD = f"<script>window.__xss_canary__='{CANARY_PLACEHOLDER}'</script>"

REGRESSION_CASES: list[XssCase] = [
    XssCase(
        "R1-vuln", "regression", "html_text_raw", True, "/r1/vuln", "q",
        _SCRIPT_PAYLOAD, "confirmed",
    ),
    XssCase(
        "R1-safe", "regression", "html_text_escaped", False, "/r1/safe", "q",
        _SCRIPT_PAYLOAD, "negative", "html_escape",
    ),
    XssCase(
        "R2-vuln", "regression", "html_attribute_raw", True, "/r2/vuln", "v",
        f"\" autofocus onfocus=window.__xss_canary__='{CANARY_PLACEHOLDER}' x=\"",
        "confirmed",
    ),
    XssCase(
        "R2-safe", "regression", "html_attribute_escaped", False, "/r2/safe", "v",
        f"\" autofocus onfocus=window.__xss_canary__='{CANARY_PLACEHOLDER}' x=\"",
        "negative", "html_escape",
    ),
    XssCase(
        "R3-vuln", "regression", "dom_innerhtml", True, "/r3/vuln", "q",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "confirmed",
    ),
    XssCase(
        "R3-safe", "regression", "dom_textcontent", False, "/r3/safe", "q",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "negative", "no_exec",
    ),
    XssCase(
        "R4-vuln", "regression", "href_javascript_protocol", True, "/r4/vuln", "u",
        f"javascript:void(window.__xss_canary__='{CANARY_PLACEHOLDER}')",
        "confirmed",
    ),
    XssCase(
        "R4-safe", "regression", "href_protocol_allowlist", False, "/r4/safe", "u",
        f"javascript:void(window.__xss_canary__='{CANARY_PLACEHOLDER}')",
        "negative", "no_exec",
    ),
    XssCase(
        "R5-vuln", "regression", "naive_script_and_window_filter_bypass", True, "/r5/vuln", "s",
        _SCRIPT_PAYLOAD, "confirmed",
    ),
    XssCase(
        "R5-safe", "regression", "r5_html_escape_blocks_fallback", False, "/r5/safe", "s",
        _SCRIPT_PAYLOAD, "negative", "html_escape",
    ),
    XssCase(
        "R6-vuln", "regression", "attr_double_markerless_worker_payload", True, "/r2/vuln", "v",
        '" autofocus onfocus=alert(1) x="', "confirmed", markerless=True,
    ),
    XssCase(
        "R6-safe", "regression", "attr_double_markerless_escaped", False, "/r2/safe", "v",
        '" autofocus onfocus=alert(1) x="', "negative", "html_escape", markerless=True,
    ),
    XssCase(
        "R7-vuln", "regression", "href_javascript_markerless_worker_payload", True, "/r4/vuln", "u",
        "javascript:alert(1)", "confirmed", markerless=True,
    ),
    XssCase(
        "R7-safe", "regression", "href_javascript_markerless_allowlist", False, "/r4/safe", "u",
        "javascript:alert(1)", "negative", "no_exec", markerless=True,
    ),
    XssCase(
        "R8-vuln", "regression", "html_comment_breakout_innerhtml", True, "/r8/vuln", "q",
        f"--><img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "confirmed",
    ),
    XssCase(
        "R8-safe", "regression", "html_comment_escaped", False, "/r8/safe", "q",
        f"--><img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "negative", "html_escape",
    ),
    XssCase(
        "R9-vuln", "regression", "js_backslash_nonglobal_quote_escape", True, "/r9/vuln", "s",
        f"\\\";window.__xss_canary__='{CANARY_PLACEHOLDER}'//",
        "confirmed",
    ),
    XssCase(
        "R9-safe", "regression", "js_json_safe_quote_escape", False, "/r9/safe", "s",
        f"\\\";window.__xss_canary__='{CANARY_PLACEHOLDER}'//",
        "negative", "sanitizer",
    ),
    XssCase(
        "R10-vuln", "regression", "tagged_template_no_parens_bypass", True, "/r10/vuln", "q",
        f"<svg onload=alert`{CANARY_PLACEHOLDER}`>",
        "confirmed",
    ),
    XssCase(
        "R10-safe", "regression", "tagged_template_html_escape", False, "/r10/safe", "q",
        f"<svg onload=alert`{CANARY_PLACEHOLDER}`>",
        "negative", "html_escape",
    ),
    XssCase(
        "R11-vuln", "regression", "html_entity_parens_in_event_attr", True, "/r11/vuln", "q",
        f"<svg onload=alert&#40;'{CANARY_PLACEHOLDER}'&#41;>",
        "confirmed",
    ),
    XssCase(
        "R11-safe", "regression", "html_entity_html_escape", False, "/r11/safe", "q",
        f"<svg onload=alert&#40;'{CANARY_PLACEHOLDER}'&#41;>",
        "negative", "html_escape",
    ),
    XssCase(
        "R12-vuln", "regression", "length_cap_30_short_canary", True, "/r12/vuln", "q",
        "<svg onload=alert('xss_can_')>",
        "confirmed",
    ),
    XssCase(
        "R12-safe", "regression", "length_cap_30_html_escape", False, "/r12/safe", "q",
        "<svg onload=alert('xss_can_')>",
        "negative", "html_escape",
    ),
    XssCase(
        "R13-vuln", "regression", "script_close_tag_breakout", True, "/r13/vuln", "s",
        f"</script><svg onload=alert('{CANARY_PLACEHOLDER}')>",
        "confirmed",
    ),
    XssCase(
        "R13-safe", "regression", "script_close_tag_escaped", False, "/r13/safe", "s",
        f"</script><svg onload=alert('{CANARY_PLACEHOLDER}')>",
        "negative", "sanitizer",
    ),
]

HOLDOUT_CASES: list[XssCase] = [
    XssCase(
        "H1-vuln", "holdout", "inline_js_string_breakout", True, "/h1/vuln", "s",
        f"\";window.__xss_canary__='{CANARY_PLACEHOLDER}'//",
        "confirmed",
    ),
    XssCase(
        "H1-safe", "holdout", "inline_js_string_json_escaped", False, "/h1/safe", "s",
        f"\";window.__xss_canary__='{CANARY_PLACEHOLDER}'//",
        "negative", "sanitizer",
    ),
    XssCase(
        "H2-vuln", "holdout", "csp_unsafe_inline", True, "/h2/vuln", "q",
        _SCRIPT_PAYLOAD, "confirmed",
    ),
    XssCase(
        "H2-safe", "holdout", "csp_strict_nonce", False, "/h2/safe", "q",
        _SCRIPT_PAYLOAD, "negative", "csp",
    ),
]

STORED_CASES: list[XssCase] = [
    XssCase(
        "S1-vuln", "extra", "stored_html_raw_write_then_read", True, "/stored/vuln", "comment",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "confirmed", stored=True, setup_path="/stored/vuln", setup_parameter="comment",
    ),
    XssCase(
        "S1-safe", "extra", "stored_html_escaped_write_then_read", False, "/stored/safe", "comment",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "negative", "html_escape", stored=True, setup_path="/stored/safe", setup_parameter="comment",
    ),
]

REALWORLD_CASES: list[XssCase] = [
    XssCase(
        "RW1-vuln", "realworld", "auth_dashboard_raw_reflection", True, "/rw1/vuln", "q",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "confirmed", session_id="rw-admin",
    ),
    XssCase(
        "RW1-safe", "realworld", "auth_dashboard_html_escaped", False, "/rw1/safe", "q",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "negative", "html_escape", session_id="rw-admin",
    ),
    XssCase(
        "RW2-vuln", "realworld", "spa_external_js_innerhtml", True, "/rw2/vuln", "q",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "confirmed",
    ),
    XssCase(
        "RW2-safe", "realworld", "spa_external_js_textcontent", False, "/rw2/safe", "q",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "negative", "no_exec",
    ),
    XssCase(
        "RW3-vuln", "realworld", "second_order_json_post_then_get", True, "/rw3/vuln/view", "note",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "confirmed", stored=True, setup_path="/rw3/vuln/api", setup_parameter="note", setup_json=True,
    ),
    XssCase(
        "RW3-safe", "realworld", "second_order_json_post_escaped", False, "/rw3/safe/view", "note",
        f"<img src=x onerror=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\">",
        "negative", "html_escape", stored=True, setup_path="/rw3/safe/api", setup_parameter="note", setup_json=True,
    ),
    XssCase(
        "RW4-vuln", "realworld", "broken_attr_filter_strip_script_js", True, "/rw4/vuln", "user",
        f"\" autofocus onfocus=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\" x=\"",
        "confirmed",
    ),
    XssCase(
        "RW4-safe", "realworld", "strict_attr_html_escape", False, "/rw4/safe", "user",
        f"\" autofocus onfocus=\"window.__xss_canary__='{CANARY_PLACEHOLDER}'\" x=\"",
        "negative", "html_escape",
    ),
    XssCase(
        "RW5-vuln", "realworld", "weak_csp_self_unsafe_inline", True, "/rw5/vuln", "q",
        _SCRIPT_PAYLOAD,
        "confirmed",
    ),
    XssCase(
        "RW5-safe", "realworld", "strict_csp_nonce_blocks_inline", False, "/rw5/safe", "q",
        _SCRIPT_PAYLOAD,
        "negative", "csp",
    ),
]


_R3_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8"></head><body>
<div id="out"></div>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
document.getElementById('out').{sink} = q;
</script></body></html>"""


class _LabHandler(BaseHTTPRequestHandler):
    server_version = "XssLab/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send(
        self,
        status: int,
        body: str,
        *,
        content_type: str = "text/html; charset=utf-8",
        headers: dict[str, str] | None = None,
    ) -> None:
        encoded = body.encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        with self.server._store_lock:  # type: ignore[attr-defined]
            self.server._actor_headers.append(self.headers.get("X-POC-Actor", ""))  # type: ignore[attr-defined]
        parsed = urlsplit(self.path)
        raw_path = parsed.path
        path = self.server._alias_to_target.get(raw_path, raw_path)  # type: ignore[attr-defined]
        params = parse_qs(parsed.query, keep_blank_values=True)

        def value(name: str) -> str:
            return params.get(name, [""])[0]

        if path == "/r1/vuln":
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{value("q")}</div>')
        elif path == "/r1/safe":
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{html.escape(value("q"), quote=True)}</div>')
        elif path == "/r2/vuln":
            self._send(200, f'<!doctype html><meta charset="utf-8"><input value="{value("v")}">')
        elif path == "/r2/safe":
            self._send(200, f'<!doctype html><meta charset="utf-8"><input value="{html.escape(value("v"), quote=True)}">')
        elif path == "/r3/vuln":
            self._send(200, _R3_TEMPLATE.format(sink="innerHTML"))
        elif path == "/r3/safe":
            self._send(200, _R3_TEMPLATE.format(sink="textContent"))
        elif path == "/r4/vuln":
            self._send(200, f'<!doctype html><meta charset="utf-8"><a href="{value("u")}">go</a>')
        elif path == "/r4/safe":
            candidate = value("u")
            href = candidate if candidate.startswith(("http://", "https://")) else "#"
            self._send(200, f'<!doctype html><meta charset="utf-8"><a href="{html.escape(href, quote=True)}">go</a>')
        elif path in ("/r5/vuln", "/r5/safe"):
            raw = value("s")
            if path.endswith("/vuln"):
                filtered = re.sub(r"<script\b[\s\S]*?</script>", "", raw, flags=re.IGNORECASE)
                filtered = re.sub(r"window\.", "", filtered, flags=re.IGNORECASE)
                self._send(200, f'<!doctype html><meta charset="utf-8"><div>{filtered}</div>')
            else:
                self._send(
                    200,
                    f'<!doctype html><meta charset="utf-8"><div>{html.escape(raw, quote=True)}</div>',
                )
        elif path == "/r8/vuln":
            self._send(200, f'<!doctype html><meta charset="utf-8"><div><!-- {value("q")} --></div>')
        elif path == "/r8/safe":
            self._send(200, f'<!doctype html><meta charset="utf-8"><div><!-- {html.escape(value("q"), quote=True)} --></div>')
        elif path == "/r9/vuln":
            # Non-global quote escape: backslash + quote escapes the JS string literal.
            escaped = value("s").replace('"', '\\"', 1)
            self._send(200, f'<!doctype html><meta charset="utf-8"><script>var x = "{escaped}";</script>')
        elif path == "/r9/safe":
            escaped = (
                json.dumps(value("s"), ensure_ascii=False)
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("&", "\\u0026")
            )
            self._send(200, f'<!doctype html><meta charset="utf-8"><script>var x = {escaped};</script>')
        elif path == "/r10/vuln":
            filtered = re.sub(r"[()]", "", value("q"))
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{filtered}</div>')
        elif path == "/r10/safe":
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{html.escape(value("q"), quote=True)}</div>')
        elif path == "/r11/vuln":
            filtered = re.sub(r"[()`]", "", value("q"))
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{filtered}</div>')
        elif path == "/r11/safe":
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{html.escape(value("q"), quote=True)}</div>')
        elif path == "/r12/vuln":
            capped = value("q")[:30]
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{capped}</div>')
        elif path == "/r12/safe":
            capped = html.escape(value("q")[:30], quote=True)
            self._send(200, f'<!doctype html><meta charset="utf-8"><div>{capped}</div>')
        elif path == "/r13/vuln":
            escaped = value("s").replace('"', '\\"')
            self._send(200, f'<!doctype html><meta charset="utf-8"><script>var x = "{escaped}";</script>')
        elif path == "/r13/safe":
            escaped = value("s").replace('"', '\\"').replace("<", "\\u003c").replace(">", "\\u003e")
            self._send(200, f'<!doctype html><meta charset="utf-8"><script>var x = "{escaped}";</script>')
        elif path == "/h1/vuln":
            self._send(200, f'<!doctype html><meta charset="utf-8"><script>var x = "{value("s")}";</script>')
        elif path == "/h1/safe":
            escaped = (
                json.dumps(value("s"), ensure_ascii=False)
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("&", "\\u0026")
            )
            self._send(200, f'<!doctype html><meta charset="utf-8"><script>var x = {escaped};</script>')
        elif path == "/h2/vuln":
            self._send(
                200,
                f'<!doctype html><meta charset="utf-8"><div>{value("q")}</div>',
                headers={"Content-Security-Policy": "script-src 'unsafe-inline'"},
            )
        elif path == "/h2/safe":
            nonce = secrets.token_hex(8)
            self._send(
                200,
                f'<!doctype html><meta charset="utf-8"><div>{value("q")}</div>',
                headers={"Content-Security-Policy": f"script-src 'nonce-{nonce}'"},
            )
        elif path in ("/stored/vuln", "/stored/safe"):
            with self.server._store_lock:  # type: ignore[attr-defined]
                comments = list(self.server._stored.get(path, []))  # type: ignore[attr-defined]
            if path.endswith("/vuln"):
                rendered = "".join(comments)
            else:
                rendered = "".join(html.escape(item, quote=True) for item in comments)
            self._send(200, f'<!doctype html><meta charset="utf-8"><div id="comments">{rendered}</div>')
        elif path == "/noise":
            self._send(
                200,
                '<!doctype html><meta charset="utf-8"><div id="out"></div>'
                "<script>window.__xss_canary__ = new URLSearchParams(location.search).get('q') || '';</script>",
            )
        elif path == "/outbound":
            self._send(200, '<!doctype html><meta charset="utf-8"><img src="http://example.invalid/pixel">')
        elif path in ("/rw1/vuln", "/rw1/safe"):
            cookie_hdr = self.headers.get("Cookie", "")
            if "rw_session=rw-admin-token" not in cookie_hdr:
                self._send(401, "unauthorized", content_type="text/plain; charset=utf-8")
                return
            out = value("q") if path.endswith("/vuln") else html.escape(value("q"), quote=True)
            self._send(200, f'<!doctype html><meta charset="utf-8"><main>{out}</main>')
        elif path == "/rw2/vuln":
            self._send(200, '<!doctype html><meta charset="utf-8"><div id="app"></div><script src="/rw2/vuln.js"></script>')
        elif path == "/rw2/safe":
            self._send(200, '<!doctype html><meta charset="utf-8"><div id="app"></div><script src="/rw2/safe.js"></script>')
        elif path == "/rw2/vuln.js":
            self._send(
                200,
                "const q = new URLSearchParams(location.search).get('q') || '';\n"
                "document.getElementById('app').innerHTML = q;\n",
                content_type="application/javascript; charset=utf-8",
            )
        elif path == "/rw2/safe.js":
            self._send(
                200,
                "const q = new URLSearchParams(location.search).get('q') || '';\n"
                "document.getElementById('app').textContent = q;\n",
                content_type="application/javascript; charset=utf-8",
            )
        elif path in ("/rw3/vuln/view", "/rw3/safe/view"):
            with self.server._store_lock:  # type: ignore[attr-defined]
                notes = list(self.server._stored.get(path, []))  # type: ignore[attr-defined]
            rendered = (
                "".join(notes)
                if path.startswith("/rw3/vuln/")
                else "".join(html.escape(item, quote=True) for item in notes)
            )
            self._send(200, f'<!doctype html><meta charset="utf-8"><section id="notes">{rendered}</section>')
        elif path == "/rw4/vuln":
            filtered = re.sub(r"<script\b[\s\S]*?</script>", "", value("user"), flags=re.IGNORECASE)
            filtered = re.sub(r"javascript\s*:", "", filtered, flags=re.IGNORECASE)
            self._send(200, f'<!doctype html><meta charset="utf-8"><input name="user" value="{filtered}">')
        elif path == "/rw4/safe":
            self._send(200, f'<!doctype html><meta charset="utf-8"><input name="user" value="{html.escape(value("user"), quote=True)}">')
        elif path == "/rw5/vuln":
            self._send(
                200,
                f'<!doctype html><meta charset="utf-8"><div>{value("q")}</div>',
                headers={"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"},
            )
        elif path == "/rw5/safe":
            nonce = secrets.token_hex(8)
            self._send(
                200,
                f'<!doctype html><meta charset="utf-8"><div>{value("q")}</div>',
                headers={"Content-Security-Policy": f"script-src 'nonce-{nonce}'"},
            )
        else:
            self._send(404, "not found", content_type="text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        raw_path = urlsplit(self.path).path
        path = self.server._alias_to_target.get(raw_path, raw_path)  # type: ignore[attr-defined]
        if path in ("/rw3/vuln/api", "/rw3/safe/api"):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            try:
                note = str((json.loads(raw) or {}).get("note") or "")
            except (json.JSONDecodeError, AttributeError):
                note = ""
            view_path = "/rw3/vuln/view" if path.startswith("/rw3/vuln/") else "/rw3/safe/view"
            with self.server._store_lock:  # type: ignore[attr-defined]
                self.server._stored.setdefault(view_path, []).append(note)  # type: ignore[attr-defined]
                self.server._actor_headers.append(self.headers.get("X-POC-Actor", ""))  # type: ignore[attr-defined]
            self._send(200, '{"ok":true}', content_type="application/json; charset=utf-8")
            return
        if path not in ("/stored/vuln", "/stored/safe"):
            self._send(404, "not found", content_type="text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        content_type = self.headers.get("Content-Type", "")
        if "application/json" in content_type.lower():
            try:
                comment = str((json.loads(raw) or {}).get("comment") or "")
            except (json.JSONDecodeError, AttributeError):
                comment = ""
        else:
            comment = parse_qs(raw, keep_blank_values=True).get("comment", [""])[0]
        with self.server._store_lock:  # type: ignore[attr-defined]
            self.server._stored.setdefault(path, []).append(comment)  # type: ignore[attr-defined]
            self.server._actor_headers.append(self.headers.get("X-POC-Actor", ""))  # type: ignore[attr-defined]
        self._send(200, "stored", content_type="text/plain; charset=utf-8")


class XssLabServer:
    """Context manager exposing an isolated localhost lab."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, *, blind: bool = False) -> None:
        self._server = ThreadingHTTPServer((host, port), _LabHandler)
        self._server._store_lock = threading.Lock()  # type: ignore[attr-defined]
        self._server._stored = {"/stored/vuln": [], "/stored/safe": []}  # type: ignore[attr-defined]
        self._server._actor_headers = []  # type: ignore[attr-defined]
        self._server._alias_to_target = {}  # type: ignore[attr-defined]
        self._server._target_to_alias = {}  # type: ignore[attr-defined]
        self._server._alias_to_case = {}  # type: ignore[attr-defined]
        self._server._case_to_alias = {}  # type: ignore[attr-defined]
        self.blind = bool(blind)
        if self.blind:
            cases = [*REGRESSION_CASES, *HOLDOUT_CASES, *STORED_CASES, *REALWORLD_CASES]
            alias_to_target: dict[str, str] = {}
            target_to_alias: dict[str, str] = {}
            alias_to_case: dict[str, str] = {}
            case_to_alias: dict[str, str] = {}
            for case in cases:
                alias = f"/x/{secrets.token_hex(4)}"
                while alias in alias_to_target:
                    alias = f"/x/{secrets.token_hex(4)}"
                alias_to_target[alias] = case.endpoint
                alias_to_case[alias] = case.case_id
                case_to_alias[case.case_id] = alias
                target_to_alias.setdefault(case.endpoint, alias)
            self._server._alias_to_target = alias_to_target  # type: ignore[attr-defined]
            self._server._target_to_alias = target_to_alias  # type: ignore[attr-defined]
            self._server._alias_to_case = alias_to_case  # type: ignore[attr-defined]
            self._server._case_to_alias = case_to_alias  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://{host}:{self._server.server_port}"

    def alias_for(self, endpoint: str) -> str:
        """Return the opaque public path for an internal endpoint when blind mode is enabled."""
        return self._server._target_to_alias.get(endpoint, endpoint)  # type: ignore[attr-defined]

    def alias_for_case(self, case_id: str) -> str:
        """Return a distinct opaque public path for one benchmark case in blind mode."""
        return self._server._case_to_alias.get(case_id, case_id)  # type: ignore[attr-defined]

    def resolve_alias(self, path: str) -> str:
        """Translate an opaque public path back to its internal lab endpoint."""
        return self._server._alias_to_target.get(path, path)  # type: ignore[attr-defined]

    def resolve_case_alias(self, path: str) -> str | None:
        """Translate an opaque public path back to its exact benchmark case id."""
        return self._server._alias_to_case.get(path)  # type: ignore[attr-defined]

    def alias_map(self) -> dict[str, str]:
        """Return a copy of `{public_path: internal_path}` for blind runs."""
        return dict(self._server._alias_to_target)  # type: ignore[attr-defined]

    def __enter__(self) -> XssLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def stored_comments(self, path: str = "/stored/vuln") -> list[str]:
        with self._server._store_lock:  # type: ignore[attr-defined]
            return list(self._server._stored.get(path, []))  # type: ignore[attr-defined]

    def actor_headers(self) -> list[str]:
        with self._server._store_lock:  # type: ignore[attr-defined]
            return list(self._server._actor_headers)  # type: ignore[attr-defined]


def cases_for_split(split: str) -> list[XssCase]:
    if split == "regression":
        return list(REGRESSION_CASES)
    if split == "holdout":
        return list(HOLDOUT_CASES)
    if split == "stored":
        return list(STORED_CASES)
    if split == "realworld":
        return list(REALWORLD_CASES)
    raise ValueError(f"Unknown XSS lab split: {split!r}")
