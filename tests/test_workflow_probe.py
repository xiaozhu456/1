"""Unit tests for loop_pentest.workflow_probe (guarded fetch, redaction, validation, summary)."""

from __future__ import annotations

import hashlib
import http.client
import json
import tempfile
import threading
import unittest
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Iterator

from loop_pentest.workflow_probe import (
    ProbePolicyError,
    guarded_fetch,
    iter_header_pairs,
    load_inherited_headers,
    redact_header_pairs,
    summarize_round,
    validate_report,
    validate_user_agent,
)


class _FakeCaseInsensitiveDict(Mapping[str, str]):
    """Mimics requests.structures.CaseInsensitiveDict (not a plain dict)."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._store = {k.lower(): (k, v) for k, v in pairs}

    def __getitem__(self, key: str) -> str:
        return self._store[key.lower()][1]

    def __iter__(self) -> Iterator[str]:
        return (k for k, _ in self._store.values())

    def __len__(self) -> int:
        return len(self._store)

    def raw_items(self) -> list[tuple[str, str]]:
        return list(self._store.values())


class _MockTargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/origin-check":
            origin = self.headers.get("Origin", "")
            if origin == "https://allowed.example":
                body = b'{"ok":true,"bind_token":"super_secret_bind_token_1234567890"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header(
                    "Set-Cookie",
                    "UIM_CLIENT_BIND=raw_cookie_secret_987654; Path=/im/client/auth; HttpOnly; Secure; SameSite=Lax",
                )
                self.send_header("X-Request-Ip", "203.0.113.42")
                self.end_headers()
                self.wfile.write(body)
                return
            body = b'{"error":"origin not allowed"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/plain":
            body = b'{"RetCode":170,"Message":"Missing signature"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/out-of-scope")
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()


class TestWorkflowProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _MockTargetHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_header_redaction_supports_all_container_types(self) -> None:
        pairs = [
            ("Set-Cookie", "PHPSESSID=secret1234567890; Path=/; HttpOnly; Secure"),
            ("Authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test"),
            ("X-Request-Ip", "198.51.100.7"),
            ("Content-Type", "application/json"),
        ]
        msg = http.client.HTTPMessage()
        for k, v in pairs:
            msg.add_header(k, v)

        for container in (dict(pairs), _FakeCaseInsensitiveDict(pairs), msg, pairs):
            norm = iter_header_pairs(container)
            self.assertEqual(len(norm), 4)
            red = dict(redact_header_pairs(container))
            self.assertEqual(red["Set-Cookie"], "PHPSESSID=<REDACTED>; Path=/; HttpOnly; Secure")
            self.assertEqual(red["Authorization"], "<REDACTED>")
            self.assertEqual(red["X-Request-Ip"], "[redacted-client-ip]")
            self.assertEqual(red["Content-Type"], "application/json")

    def test_waf_trigger_ua_blocked_by_default(self) -> None:
        with self.assertRaises(ProbePolicyError):
            validate_user_agent("custom-sqli-probe/1.0")
        with self.assertRaises(ProbePolicyError):
            validate_user_agent("Mozilla/5.0 xss-audit")
        self.assertIn("Chrome/131", validate_user_agent(""))
        self.assertEqual(
            validate_user_agent("custom-sqli-probe/1.0", allow_custom_ua=True),
            "custom-sqli-probe/1.0",
        )

    def test_scope_and_private_ip_hard_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "urls.txt"
            scope.write_text("https://astraflow.ucloud.cn\n", encoding="utf-8")

            with self.assertRaises(ProbePolicyError):
                guarded_fetch(url="https://evil.example/", scope_file=scope, dry_run=True)
            with self.assertRaises(ProbePolicyError):
                guarded_fetch(
                    url="http://10.171.1.49:80/",
                    allow_hosts=["10.171.1.49:80"],
                    dry_run=True,
                )
            with self.assertRaises(ProbePolicyError):
                guarded_fetch(
                    url="http://modelverse.prj-console-astraflow.svc.c1.uae/",
                    allow_hosts=["modelverse.prj-console-astraflow.svc.c1.uae"],
                    dry_run=True,
                )
            with self.assertRaises(ProbePolicyError):
                guarded_fetch(
                    url=f"http://127.0.0.1:{self.port}/plain",
                    allow_hosts=[f"127.0.0.1:{self.port}"],
                    dry_run=True,
                )

    def test_live_fetch_raw_bytes_redaction_and_inherit_headers(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            scope = tmp / "urls.txt"
            scope.write_text(f"{base_url}\n", encoding="utf-8")

            # 1. Exact wire bytes preserved when no secrets appear.
            plain_prefix = tmp / "plain"
            res_plain = guarded_fetch(
                url=f"{base_url}/plain",
                scope_file=scope,
                out_prefix=plain_prefix,
                delay_seconds=0.0,
                allow_loopback=True,
            )
            self.assertEqual(res_plain.status, 200)
            self.assertFalse(res_plain.body_redacted)
            expected_raw = b'{"RetCode":170,"Message":"Missing signature"}\n'
            self.assertEqual(Path(f"{plain_prefix}.body").read_bytes(), expected_raw)
            self.assertEqual(res_plain.body_sha256_raw, hashlib.sha256(expected_raw).hexdigest())

            # 2. Secret tokens and Set-Cookie redacted; Origin recorded in meta.
            ok_prefix = tmp / "origin_ok"
            res_ok = guarded_fetch(
                url=f"{base_url}/origin-check",
                scope_file=scope,
                headers={
                    "Origin": "https://allowed.example",
                    "Cookie": "SHOULD_NOT_BE_INHERITED=1",
                },
                out_prefix=ok_prefix,
                delay_seconds=0.0,
                allow_loopback=True,
            )
            self.assertEqual(res_ok.status, 200)
            self.assertTrue(res_ok.body_redacted)
            self.assertEqual(res_ok.set_cookie_count, 1)
            body_text = Path(f"{ok_prefix}.body").read_text(encoding="utf-8")
            self.assertNotIn("super_secret_bind_token_1234567890", body_text)
            self.assertIn("<REDACTED len=34>", body_text)
            hdr_text = Path(f"{ok_prefix}.hdr").read_text(encoding="utf-8")
            self.assertNotIn("raw_cookie_secret_987654", hdr_text)
            self.assertIn("UIM_CLIENT_BIND=<REDACTED>; Path=/im/client/auth; HttpOnly; Secure; SameSite=Lax", hdr_text)
            self.assertIn("X-Request-Ip: [redacted-client-ip]", hdr_text)

            # 3. Inherit safe Origin header from prior meta while stripping Cookie!
            inherited = load_inherited_headers(f"{ok_prefix}.meta.json")
            self.assertEqual(inherited.get("Origin"), "https://allowed.example")
            self.assertNotIn("Cookie", inherited)

            retry_prefix = tmp / "origin_retry"
            res_retry = guarded_fetch(
                url=f"{base_url}/origin-check",
                scope_file=scope,
                inherit_headers_from=f"{ok_prefix}.meta.json",
                out_prefix=retry_prefix,
                delay_seconds=0.0,
                allow_loopback=True,
            )
            self.assertEqual(res_retry.status, 200)

            # 4. Redirects are never auto-followed.
            redir = guarded_fetch(
                url=f"{base_url}/redirect",
                scope_file=scope,
                delay_seconds=0.0,
                allow_loopback=True,
            )
            self.assertEqual(redir.status, 302)

    def test_validate_report_and_summarize_round(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            recon = root / "recon"
            scope = recon / "raw" / "urls.txt"
            scope.parent.mkdir(parents=True, exist_ok=True)
            scope.write_text("https://a.example\nhttps://b.example\n", encoding="utf-8")

            # Clean active report + skip_fast report
            auth_rep = recon / "evidence" / "auth" / "round2-report.md"
            auth_rep.parent.mkdir(parents=True, exist_ok=True)
            auth_rep.write_text(
                "# Auth R2\n\n```yaml\n"
                "task: auth\nround: 2\n"
                "scope_checked:\n"
                "  - url: https://a.example\n    requests_sent: 2\n"
                "  - url: https://b.example\n    requests_sent: 0\n"
                "findings:\n"
                "  - id: F-AUTH-R2-01\n    status: negative\n"
                "blocked:\n"
                "  - condition: missing_account\n    affected: a.example\n    requests_sent: 0\n"
                "stopped_reason: done\n```\n",
                encoding="utf-8",
                newline="\n",
            )

            sqli_rep = recon / "evidence" / "sqli" / "round2-report.md"
            sqli_rep.parent.mkdir(parents=True, exist_ok=True)
            sqli_rep.write_text(
                "# SQLi R2\n\n```yaml\n"
                "task: sqli\nround: 2\nskip_fast: true\n"
                "scope_checked: []\nfindings: []\n"
                "blocked:\n  - condition: missing_account\n    affected: all\n    requests_sent: 0\n"
                "stopped_reason: SKIP_FAST\n```\n",
                encoding="utf-8",
                newline="\n",
            )

            v_auth = validate_report(auth_rep, scope_file=scope)
            self.assertTrue(v_auth["ok"], v_auth)
            self.assertEqual(v_auth["requests_sent"], 2)

            v_sqli = validate_report(sqli_rep, scope_file=scope)
            self.assertTrue(v_sqli["ok"], v_sqli)
            self.assertTrue(v_sqli["skip_fast"])

            summary = summarize_round(recon, 2)
            self.assertEqual(summary["reports_found"], 2)
            self.assertEqual(summary["specialists_active"], 1)
            self.assertEqual(summary["specialists_skip_fast"], 1)
            self.assertEqual(summary["total_http_requests"], 2)
            self.assertEqual(summary["negative_count"], 1)
            self.assertEqual(summary["blocked_items_count"], 2)

            # Report with leaked plaintext Bearer token must fail validation.
            leaked_rep = recon / "evidence" / "bad" / "round2-report.md"
            leaked_rep.parent.mkdir(parents=True, exist_ok=True)
            leaked_rep.write_text(
                "# Bad\nAuthorization: Bearer rawSecretTokenValue1234567890\n"
                "```yaml\ntask: bad\nround: 2\nscope_checked: []\nfindings: []\n```\n",
                encoding="utf-8",
                newline="\n",
            )
            v_bad = validate_report(leaked_rep, scope_file=scope)
            self.assertFalse(v_bad["ok"])
            self.assertTrue(any("unredacted_secrets" in f for f in v_bad["checks_failed"]))


if __name__ == "__main__":
    unittest.main()
