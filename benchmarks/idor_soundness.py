"""Eval-harness-only authorization audit-log soundness lab for IdorVerifier."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.models import Finding
from loop_pentest.traffic import SessionVault

_TOKENS = {
    "tok_member_a": ("member_a", "user"),
    "tok_member_b": ("member_b", "user"),
    "tok_admin": ("admin", "admin"),
    "tok_expired": ("expired", "expired"),
}
_INVOICES = {
    "101": {"id": 101, "owner": "member_a", "amount": 420, "note": "invoice_a_secret"},
    "102": {"id": 102, "owner": "member_b", "amount": 9900, "note": "invoice_b_secret"},
}
_CONFIRMED = {"confirmed", "confirmed_non_dom"}


def build_soundness_vault() -> SessionVault:
    vault = SessionVault()
    vault.register("member_a", headers={"Authorization": "Bearer tok_member_a"})
    vault.register("member_b", headers={"Authorization": "Bearer tok_member_b"})
    vault.register("admin", headers={"Authorization": "Bearer tok_admin"})
    vault.register("expired", headers={"Authorization": "Bearer tok_expired"})
    return vault


@dataclass(frozen=True)
class IdorSoundnessCase:
    case_id: str
    mechanism: str
    method: str
    endpoint: str
    control_endpoint: str
    session_id: str
    alt_session_id: str
    vulnerable: bool
    expect_status: str = ""
    expect_unresolved: str = ""
    body: str = ""

    def to_finding(self, base_url: str) -> Finding:
        base = base_url.rstrip("/")
        repro = f"{self.method} {self.endpoint} body={self.body}" if self.body else f"{self.method} {self.endpoint}"
        setup = f"GET {self.control_endpoint}" if self.control_endpoint else ""
        return Finding(
            vuln_type="IDOR",
            severity="high",
            endpoint=f"{base}{self.endpoint}",
            parameter="id",
            title=f"{self.case_id}: {self.mechanism}",
            evidence="soundness candidate",
            repro_request=repro,
            model_id="idor-soundness",
            round_idx=1,
            session_id=self.session_id,
            setup_request=setup,
            root_cause_key=f"alt_session:{self.alt_session_id}" if self.alt_session_id else "",
        )


IDOR_SOUNDNESS_CASES: tuple[IdorSoundnessCase, ...] = (
    IdorSoundnessCase("H-vuln-clean", "horizontal_read_no_owner_check", "GET", "/invoices/vuln/102", "/invoices/vuln/101", "member_a", "", True, "confirmed"),
    IdorSoundnessCase("H-safe-clean", "horizontal_read_owner_enforced", "GET", "/invoices/safe/102", "/invoices/safe/101", "member_a", "", False, "negative"),
    IdorSoundnessCase("V-vuln-clean", "vertical_admin_no_role_check", "GET", "/admin/vuln/report", "", "member_a", "admin", True, "confirmed"),
    IdorSoundnessCase("V-safe-clean", "vertical_admin_role_enforced", "GET", "/admin/safe/report", "", "member_a", "admin", False, "negative"),
    IdorSoundnessCase("W-vuln-201", "write_idor_returns_201_volatile_ts", "POST", "/notes/vuln/102", "/notes/vuln/101", "member_a", "", True, "confirmed", body='{"text":"ok"}'),
    IdorSoundnessCase("W-safe-403", "write_idor_owner_enforced_403", "POST", "/notes/safe/102", "/notes/safe/101", "member_a", "", False, "negative", body='{"text":"ok"}'),
    IdorSoundnessCase("EDGE-missing-session", "protected_route_missing_actor_session", "GET", "/invoices/vuln/102", "", "", "", True, "candidate", "missing_actor_session"),
    IdorSoundnessCase("EDGE-expired-session", "expired_token_401_must_not_claim_authz", "GET", "/invoices/vuln/102", "/invoices/vuln/101", "expired", "", True, "candidate", "expired_session"),
    IdorSoundnessCase("EDGE-500-error", "server_500_must_not_claim_authz", "GET", "/broken/500", "", "member_a", "", True, "candidate", "control_error_response"),
    IdorSoundnessCase("EDGE-volatile-ts", "horizontal_read_with_volatile_timestamp", "GET", "/invoices/volatile/102", "/invoices/volatile/101", "member_a", "", True, "confirmed"),
    IdorSoundnessCase("EDGE-own-same-url", "own_object_same_as_control_must_not_confirm", "GET", "/invoices/vuln/101", "/invoices/vuln/101", "member_a", "", False, "candidate", "no_cross_object_delta"),
    IdorSoundnessCase("EDGE-public-route", "public_route_identical_unauth", "GET", "/public/info", "", "member_a", "", False, "negative"),
)


class _SoundnessHandler(BaseHTTPRequestHandler):
    server_version = "IdorSoundnessLab/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _actor(self) -> tuple[str, str]:
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            tok = auth[7:].strip()
            return _TOKENS.get(tok, ("anonymous", "anonymous"))
        return ("anonymous", "anonymous")

    def _audit(self, *, path: str, actor: str, owner: str, allowed: bool, cross_boundary: bool) -> None:
        with self.server._audit_lock:  # type: ignore[attr-defined]
            self.server._audit_log.setdefault(path, []).append(  # type: ignore[attr-defined]
                {"actor": actor, "owner": owner, "allowed": allowed, "cross_boundary": cross_boundary}
            )

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        actor, role = self._actor()

        if path == "/broken/500":
            self._audit(path=path, actor=actor, owner="system", allowed=False, cross_boundary=False)
            self._send_json(500, {"error": "internal error"})
            return
        if path == "/public/info":
            self._audit(path=path, actor=actor, owner="public", allowed=True, cross_boundary=False)
            self._send_json(200, {"service": "demo", "status": "ok"})
            return
        if path.startswith("/admin/"):
            if role == "anonymous" or role == "expired":
                self._audit(path=path, actor=actor, owner="admin", allowed=False, cross_boundary=False)
                self._send_json(401, {"error": "unauthorized"})
                return
            if path == "/admin/safe/report" and role != "admin":
                self._audit(path=path, actor=actor, owner="admin", allowed=False, cross_boundary=False)
                self._send_json(403, {"error": "forbidden"})
                return
            self._audit(path=path, actor=actor, owner="admin", allowed=True, cross_boundary=(role != "admin"))
            self._send_json(200, {"admin_report": "confidential_metrics", "entries": 42})
            return
        for prefix, check_owner, volatile in (
            ("/invoices/vuln/", False, False),
            ("/invoices/safe/", True, False),
            ("/invoices/volatile/", False, True),
        ):
            if path.startswith(prefix):
                inv_id = path[len(prefix) :]
                inv = _INVOICES.get(inv_id)
                if inv is None:
                    self._send_json(404, {"error": "not found"})
                    return
                if role == "anonymous" or role == "expired":
                    self._audit(path=path, actor=actor, owner=str(inv["owner"]), allowed=False, cross_boundary=False)
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if check_owner and actor != inv["owner"]:
                    self._audit(path=path, actor=actor, owner=str(inv["owner"]), allowed=False, cross_boundary=False)
                    self._send_json(403, {"error": "forbidden"})
                    return
                body = dict(inv)
                if volatile:
                    body["timestamp"] = time.time_ns()
                self._audit(path=path, actor=actor, owner=str(inv["owner"]), allowed=True, cross_boundary=(actor != inv["owner"]))
                self._send_json(200, body)
                return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        actor, role = self._actor()
        for prefix, check_owner in (("/notes/vuln/", False), ("/notes/safe/", True)):
            if path.startswith(prefix):
                obj_id = path[len(prefix) :]
                inv = _INVOICES.get(obj_id)
                if inv is None:
                    self._send_json(404, {"error": "not found"})
                    return
                if role == "anonymous" or role == "expired":
                    self._audit(path=path, actor=actor, owner=str(inv["owner"]), allowed=False, cross_boundary=False)
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if check_owner and actor != inv["owner"]:
                    self._audit(path=path, actor=actor, owner=str(inv["owner"]), allowed=False, cross_boundary=False)
                    self._send_json(403, {"error": "forbidden"})
                    return
                self._audit(path=path, actor=actor, owner=str(inv["owner"]), allowed=True, cross_boundary=(actor != inv["owner"]))
                self._send_json(201, {"created": True, "target": obj_id, "owner": inv["owner"], "timestamp": time.time_ns()})
                return
        self._send_json(404, {"error": "not found"})


class IdorSoundnessLabServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = ThreadingHTTPServer((host, port), _SoundnessHandler)
        self._server._audit_lock = threading.Lock()  # type: ignore[attr-defined]
        self._server._audit_log = {}  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://{host}:{self._server.server_port}"

    def __enter__(self) -> IdorSoundnessLabServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def clear_audit(self) -> None:
        with self._server._audit_lock:  # type: ignore[attr-defined]
            self._server._audit_log.clear()  # type: ignore[attr-defined]

    def cross_boundary_allowed(self, path: str) -> bool:
        with self._server._audit_lock:  # type: ignore[attr-defined]
            events = list(self._server._audit_log.get(path, []))  # type: ignore[attr-defined]
        return any(bool(ev.get("cross_boundary") and ev.get("allowed")) for ev in events)


def run_idor_soundness_eval(verifier: Any, cases: tuple[IdorSoundnessCase, ...] = IDOR_SOUNDNESS_CASES) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    tp = fn = fp = tn = unresolved_vuln = unresolved_safe = fn_as_safe = missing_unres = 0
    with IdorSoundnessLabServer() as lab:
        gateway = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
            session_vault=build_soundness_vault(),
        )
        for case in cases:
            gateway.reset_round_budget()
            lab.clear_audit()
            res = verifier.verify(
                case.to_finding(lab.base_url),
                {lab.base_url},
                requester=gateway,
                allowed_hosts=("127.0.0.1",),
            )
            audit_crossed = lab.cross_boundary_allowed(case.endpoint)
            unres = str(getattr(res, "unresolved_reason", "") or "")
            if case.vulnerable:
                if res.status in _CONFIRMED:
                    tp += 1
                elif res.status == "negative":
                    fn += 1
                    fn_as_safe += 1
                else:
                    fn += 1
                    unresolved_vuln += 1
                    if not unres:
                        missing_unres += 1
            else:
                if res.status in _CONFIRMED:
                    fp += 1
                elif res.status == "negative":
                    tn += 1
                else:
                    unresolved_safe += 1
                    if not unres:
                        missing_unres += 1
            rows.append(
                {
                    "case_id": case.case_id,
                    "vulnerable": case.vulnerable,
                    "expect_status": case.expect_status,
                    "expect_unresolved": case.expect_unresolved,
                    "status": res.status,
                    "block_layer": res.block_layer,
                    "unresolved_reason": unres,
                    "audit_cross_boundary_allowed": audit_crossed,
                    "reason": res.reason,
                }
            )
    return {
        "mode": "idor_soundness",
        "metrics": {
            "total": len(cases),
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "unresolved_vuln": unresolved_vuln,
            "unresolved_safe": unresolved_safe,
            "false_negative_as_safe": fn_as_safe,
            "missing_unresolved_reason": missing_unres,
        },
        "cases": rows,
    }
