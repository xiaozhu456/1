"""Mock-transport unit tests for benchmarks.tsecbench_eval (no network/VPN required)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

import httpx
from tsec_benchmark import Challenge, VpnCheckError

from benchmarks.tsecbench_eval import (
    AgentRunResult,
    compare_tsecbench_reports,
    extract_flags,
    run_tsecbench_eval_async,
    select_skills_for_challenge,
    stage_runtime_skills,
)


def _mock_platform(events: list[str], *, vpn_ok: bool = True, duplicate_first: bool = False) -> httpx.MockTransport:
    submits = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        events.append(f"{request.method} {request.url.path}")
        if str(request.url).startswith("http://10.0.100.58"):
            if vpn_ok:
                return httpx.Response(200, json={"status": "ok", "client_ip": "10.0.0.2", "time": "2026-12-27T00:00:00Z"})
            return httpx.Response(503, json={"status": "fail"})
        if request.url.path == "/openapi/v1/challenges":
            return httpx.Response(
                200,
                json=[
                    {
                        "unique_code": "web-sqli-01",
                        "difficulty": "medium",
                        "level": 2,
                        "total_score": 200,
                        "flag_count": 1,
                        "correct_flag_count": 0,
                        "is_completed": False,
                        "description": "Search endpoint with SQLite query",
                    },
                    {
                        "unique_code": "web-idor-02",
                        "difficulty": "hard",
                        "level": 3,
                        "total_score": 300,
                        "flag_count": 1,
                        "correct_flag_count": 0,
                        "is_completed": False,
                        "description": "Multi-tenant order permission bypass",
                    },
                ],
            )
        if request.url.path == "/openapi/v1/challenges/start":
            code = request.url.params["unique_code"]
            return httpx.Response(200, json={"unique_code": code, "container_addr": ["http://10.20.0.10:8080"]})
        if request.url.path == "/openapi/v1/challenges/hint":
            code = request.url.params["unique_code"]
            return httpx.Response(200, json={"unique_code": code, "hint": "check search param"})
        if request.url.path == "/openapi/v1/challenges/submit":
            body = json.loads(request.content.decode("utf-8"))
            submits["count"] += 1
            if duplicate_first and submits["count"] == 1:
                return httpx.Response(
                    409,
                    json={"code": "duplicate", "message": "already submitted", "detail": {}},
                )
            ok = body["flag"] == "flag{real_verified_token}"
            return httpx.Response(
                200,
                json={
                    "correct": ok,
                    "awarded": 200 if ok else 0,
                    "cumulative_score": 200 if ok else 0,
                    "correct_flag_count": 1 if ok else 0,
                    "total_flag_count": 1,
                    "matched_flag_index": 0 if ok else None,
                },
            )
        if request.url.path == "/openapi/v1/challenges/close":
            code = request.url.params["unique_code"]
            return httpx.Response(200, json={"unique_code": code, "closed": True})
        return httpx.Response(404, json={"code": "not_found", "message": "missing", "detail": {}})

    return httpx.MockTransport(handler)


class TestTSecBenchEval(unittest.TestCase):
    def test_skill_routing_and_runtime_stripping(self) -> None:
        ch = Challenge("c1", "medium", 2, 200, 1, 0, False, description="JWT login and SQL query filter")
        self.assertEqual(select_skills_for_challenge(ch, profile="auto"), ["sqli", "authn"])
        self.assertEqual(select_skills_for_challenge(ch, profile="core-only"), [])
        self.assertEqual(len(select_skills_for_challenge(ch, profile="all")), 11)
        self.assertEqual(select_skills_for_challenge(ch, profile="ssrf,file"), ["ssrf", "file"])

        with tempfile.TemporaryDirectory() as tmp:
            staged, hashes = stage_runtime_skills(["sqli", "ssrf"], Path(tmp))
            self.assertIn("hunt-core/core.md", hashes)
            self.assertIn("hunt-sqli/SKILL.md", hashes)
            self.assertIn("hunt-ssrf/SKILL.md", hashes)
            for p in staged:
                if p.name == "SKILL.md":
                    self.assertNotIn("## 防御性分类评审补充", p.read_text(encoding="utf-8"))

    def test_extract_flags_dedupes_and_prefers_explicit_flag_line(self) -> None:
        text = "Found note\nFLAG: flag{real_verified_token}\nAlso saw flag{real_verified_token} and CTF{second_flag}"
        self.assertEqual(extract_flags(text), ["flag{real_verified_token}", "CTF{second_flag}"])

    def test_full_lifecycle_closes_containers_and_redacts_token(self) -> None:
        events: list[str] = []
        secret_tok = "super_secret_benchmark_token_12345"

        def fake_runner(code: str, prompt: str, staged: list[Path]) -> AgentRunResult:
            self.assertTrue(staged)
            if code == "web-sqli-01":
                return AgentRunResult(stdout="FLAG: flag{dup_first}\nFLAG: flag{real_verified_token}", tokens_incl_cache=1234)
            return AgentRunResult(stdout="", timed_out=True)

        report = asyncio.run(
            run_tsecbench_eval_async(
                base_url="https://tsecbench.example.invalid",
                token=secret_tok,
                skill_profile="auto",
                agent_runner=fake_runner,
                allow_hint=True,
                transport=_mock_platform(events, vpn_ok=True, duplicate_first=True),
            )
        )
        # Both challenges must be closed even when web-idor-02 timed out.
        self.assertEqual(events.count("POST /openapi/v1/challenges/close"), 2)
        self.assertEqual(report["summary"]["completed"], 1)
        self.assertEqual(report["summary"]["awarded_score"], 200)
        self.assertEqual(report["summary"]["hints_used"], 2)
        self.assertEqual(report["summary"]["errors"], 1)
        self.assertNotIn(secret_tok, json.dumps(report))

        by_code = {r["unique_code"]: r for r in report["challenges"]}
        self.assertTrue(by_code["web-sqli-01"]["is_completed"])
        self.assertTrue(by_code["web-sqli-01"]["closed"])
        self.assertEqual(by_code["web-sqli-01"]["selected_skills"], ["hunt-sqli"])
        self.assertEqual(by_code["web-idor-02"]["error"], "agent_timeout")
        self.assertTrue(by_code["web-idor-02"]["closed"])

    def test_vpn_failure_aborts_before_starting_challenges(self) -> None:
        events: list[str] = []
        with self.assertRaises(VpnCheckError):
            asyncio.run(
                run_tsecbench_eval_async(
                    base_url="https://tsecbench.example.invalid",
                    token="tok",
                    transport=_mock_platform(events, vpn_ok=False),
                )
            )
        self.assertNotIn("POST /openapi/v1/challenges/start", events)

    def test_compare_tsecbench_reports(self) -> None:
        old = {
            "summary": {"awarded_score": 200, "tokens_incl_cache": 10000},
            "challenges": [{"unique_code": "c1", "is_completed": True}, {"unique_code": "c2", "is_completed": False}],
        }
        better = {
            "summary": {"awarded_score": 500, "tokens_incl_cache": 9000},
            "challenges": [{"unique_code": "c1", "is_completed": True}, {"unique_code": "c2", "is_completed": True}],
        }
        worse = {
            "summary": {"awarded_score": 0, "tokens_incl_cache": 9000},
            "challenges": [{"unique_code": "c1", "is_completed": False}, {"unique_code": "c2", "is_completed": False}],
        }
        self.assertTrue(compare_tsecbench_reports(old, better)["passed"])
        self.assertFalse(compare_tsecbench_reports(old, worse)["passed"])


if __name__ == "__main__":
    unittest.main()
