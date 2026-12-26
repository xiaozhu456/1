"""Tests for LLMCaptainReviewer, human_hints/rounds log, MCP server, and MultiRoleAuthLab."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmarks.multi_role_lab import ADMIN_TOKEN, MEMBER_TOKEN, MultiRoleAuthLabServer
from loop_pentest import (
    DualLoopOrchestrator,
    ExternalAttackSurface,
    Finding,
    FindingStore,
    FlowStore,
    GuardrailGateway,
    GuardrailHttpProxy,
    LLMCaptainReviewer,
    ModelScheduleItem,
    PocVerifier,
    ScopePolicy,
    SessionVault,
    TrafficSample,
    UrllibTransport,
    WorkerReport,
)
from loop_pentest.mcp_server import handle_jsonrpc_message


def _fake_captain_output(decision: dict) -> str:
    return json.dumps(
        {
            "type": "message_end",
            "message": {
                "role": "assistant",
                "content": [{"type": "text", "text": f"```json\n{json.dumps(decision)}\n```"}],
            },
        }
    )


class TestCaptainMcpAndMultiRole(unittest.TestCase):
    def test_llm_captain_rejects_and_falls_back_gracefully(self) -> None:
        calls: list[list[str]] = []

        def reject_runner(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=_fake_captain_output(
                    {
                        "approved": False,
                        "reason": "HTTP 500 unprobed",
                        "followup_hint": "Probe /api/orders?id=2 for SQLi/IDOR",
                    }
                ),
                stderr="",
            )

        captain = LLMCaptainReviewer(model_spec="omo@magpie/auto/glm-5.3", runner=reject_runner)
        sample = TrafficSample("s1", "GET", "http://127.0.0.1:8080/api/orders?id=1")

        # Shallow probe count short-circuits before calling LLM.
        shallow = captain.review_with_coverage(
            sample=sample,
            report=WorkerReport(probes_executed=1),
            round_idx=1,
            expected_new_endpoints=set(),
            observed_endpoints={"/api/orders"},
        )
        self.assertFalse(shallow.approved)
        self.assertEqual(len(calls), 0)

        # Sufficient probes triggers semantic LLM review -> rejected with specific hint.
        semantic = captain.review_with_coverage(
            sample=sample,
            report=WorkerReport(probes_executed=5),
            round_idx=1,
            expected_new_endpoints=set(),
            observed_endpoints={"/api/orders"},
        )
        self.assertFalse(semantic.approved)
        self.assertIn("Probe /api/orders?id=2", semantic.followup_hint)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("--no-mcp", calls[0])

        # Timeout fails open safely.
        def timeout_runner(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)

        timeout_captain = LLMCaptainReviewer(model_spec="pi@m1", runner=timeout_runner)
        fallback = timeout_captain.review_with_coverage(
            sample=sample,
            report=WorkerReport(probes_executed=5),
            round_idx=1,
            expected_new_endpoints=set(),
            observed_endpoints={"/api/orders"},
        )
        self.assertTrue(fallback.approved)

    def test_human_hints_and_rounds_jsonl_logging(self) -> None:
        seen_hints: list[str] = []

        class HintCapturingRuntime:
            def run_worker(self, *, model_id, sample, clean_surface_prompt, round_idx, followup_hint, requester):
                seen_hints.append(followup_hint)
                requester.send("GET", sample.url)
                return WorkerReport(probes_executed=3)

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            hints_file = out / "human_hints.txt"
            hints_file.write_text("Focus on /api/orders id parameter", encoding="utf-8")
            rounds_log = out / "rounds.jsonl"

            gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), lambda m, u, b: (200, "ok"))
            orch = DualLoopOrchestrator(
                runtime=HintCapturingRuntime(),
                guardrail=gw,
                surface=ExternalAttackSurface("lab"),
                findings=FindingStore(),
                max_captain_retries=0,
                human_hints_path=hints_file,
                rounds_log_path=rounds_log,
            )
            orch.run(
                samples=[TrafficSample("s1", "GET", "http://127.0.0.1:8080/api/orders")],
                schedule=[ModelScheduleItem("m1", 2)],
            )
            self.assertEqual(len(seen_hints), 2)
            self.assertIn("HUMAN STEERING HINT: Focus on /api/orders id parameter", seen_hints[0])
            lines = rounds_log.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["sample_id"], "s1")

    def test_mcp_server_protocol_and_tools(self) -> None:
        init_res = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "loop-pentest-mcp")

        tools_res = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in tools_res["result"]["tools"]}
        self.assertEqual(tool_names, {"pentest_run", "pentest_status", "pentest_add_hint"})

        with tempfile.TemporaryDirectory() as tmpdir:
            hint_res = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "pentest_add_hint", "arguments": {"issue_dir": tmpdir, "hint": "check role"}},
                }
            )
            self.assertIn("Saved hint", hint_res["result"]["content"][0]["text"])
            self.assertIn("check role", (Path(tmpdir) / "human_hints.txt").read_text(encoding="utf-8"))

            status_res = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "pentest_status", "arguments": {"issue_dir": tmpdir}},
                }
            )
            self.assertIn("pending_or_empty", status_res["result"]["content"][0]["text"])

    def test_mcp_pentest_run_forwards_profile_simple_and_budgets(self) -> None:
        from unittest.mock import patch
        from loop_pentest.t3_bridge import PentestJobResult

        tools_res = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}})
        run_schema = next(t["inputSchema"]["properties"] for t in tools_res["result"]["tools"] if t["name"] == "pentest_run")
        for key in (
            "profile",
            "simple",
            "skill_paths",
            "run_mode",
            "samples_file",
            "max_budget_tokens",
            "max_rounds_per_sample",
            "max_seconds_per_sample",
        ):
            self.assertIn(key, run_schema)

        captured = {}

        def _fake_run(cfg):
            captured["cfg"] = cfg
            return PentestJobResult(
                issue_dir=cfg.issue_dir,
                summary={},
                merge_back_markdown="ok",
                report_path=cfg.issue_dir / "report.md",
                findings_path=cfg.issue_dir / "findings.json",
                surface_path=cfg.issue_dir / "surface.md",
            )

        with tempfile.TemporaryDirectory() as tmpdir, patch(
            "loop_pentest.mcp_server.run_pentest_job", side_effect=_fake_run
        ):
            res = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "pentest_run",
                        "arguments": {
                            "issue_dir": tmpdir,
                            "urls": ["http://127.0.0.1:8080/search?q=1"],
                            "profile": "xss",
                            "simple": True,
                            "run_mode": "hint-assisted",
                            "skill_paths": ["skills/hunt-xss/SKILL.md"],
                            "max_budget_tokens": 500000,
                            "max_rounds_per_sample": 2,
                            "max_seconds_per_sample": 120,
                            "max_retries": 5,
                        },
                    },
                }
            )
            self.assertEqual(res["result"]["content"][0]["text"], "ok")
            cfg = captured["cfg"]
            self.assertEqual(cfg.profile, "xss")
            self.assertEqual(cfg.max_retries, 0)
            self.assertEqual(cfg.run_mode, "hint-assisted")
            self.assertEqual(cfg.skill_paths, ("skills/hunt-xss/SKILL.md",))
            self.assertEqual(cfg.max_budget_tokens, 500000)
            self.assertEqual(cfg.max_rounds_per_sample, 2)
            self.assertEqual(cfg.max_seconds_per_sample, 120.0)

            handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "pentest_run",
                        "arguments": {
                            "issue_dir": tmpdir,
                            "urls": ["http://127.0.0.1:8080/search?q=1"],
                            "max_retries": 0,
                        },
                    },
                }
            )
            self.assertEqual(captured["cfg"].max_retries, 0)

    def test_multi_role_auth_lab_with_session_vault_and_replay_flow(self) -> None:
        with MultiRoleAuthLabServer() as lab, tempfile.TemporaryDirectory() as tmpdir:
            vault = SessionVault()
            vault.register("member", headers={"Authorization": MEMBER_TOKEN})
            vault.register("admin", headers={"Authorization": ADMIN_TOKEN})

            flows_path = Path(tmpdir) / "flows.json"
            store = FlowStore()
            store.add_flow(
                method="GET",
                url=f"{lab.base_url}/api/orders?id=1",
                session_id="member",
                response_status=200,
                response_body='{"id":1,"owner":"alice","amount":42,"note":"regular order"}',
            )
            store.add_flow(
                method="GET",
                url=f"{lab.base_url}/api/admin/audit",
                session_id="admin",
                response_status=200,
                response_body='{"audit_logs":["login:alice","AUDIT_FLAG_771"]}',
            )
            store.save_json(flows_path)

            gw = GuardrailGateway(
                policy=ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=50),
                transport=UrllibTransport(),
                session_vault=vault,
            )
            with GuardrailHttpProxy(gw) as proxy:
                node_script = """
import registerExt from "./loop_pentest/pi_extensions/http_probe.mjs";
const tools = new Map();
registerExt({ registerTool(def) { tools.set(def.name, def); } });
const idor = await tools.get("replay_flow").execute("1", {
  flow_id: "req_001",
  query_overrides: { id: "2" },
  session_id: "member"
});
const denied = await tools.get("replay_flow").execute("2", {
  flow_id: "req_002",
  session_id: "member"
});
console.log(JSON.stringify({ idor: idor.content[0].text, deniedStatus: denied.details.status }));
"""
                proc = subprocess.run(
                    ["node", "--input-type=module", "-e", node_script],
                    cwd="e:\\ai\\gemini",
                    env={
                        "PENTEST_PROXY": proxy.proxy_url,
                        "PENTEST_FLOWS_FILE": str(flows_path),
                        "SystemRoot": "C:\\Windows",
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                out = json.loads(proc.stdout.strip())
                self.assertIn("INV-BOB-9941", out["idor"])
                self.assertEqual(out["deniedStatus"], 403)

            # Verify PocVerifier injects session credentials for authenticated findings.
            verifier = PocVerifier(gw)
            unauth_ok, _ = verifier.verify(
                Finding("IDOR", "high", "/api/orders", "id", "Order IDOR", "INV-BOB-9941", "GET /api/orders?id=2", "m", 1, evidence_marker="INV-BOB-9941"),
                {lab.base_url},
            )
            auth_ok, note = verifier.verify(
                Finding("IDOR", "high", "/api/orders", "id", "Order IDOR", "INV-BOB-9941", "GET /api/orders?id=2", "m", 1, evidence_marker="INV-BOB-9941"),
                {lab.base_url},
                default_session_id="member",
            )
            self.assertFalse(unauth_ok)
            self.assertTrue(auth_ok, note)


if __name__ == "__main__":
    unittest.main()
