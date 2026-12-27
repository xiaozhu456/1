"""Third vulnerability plugin (IDOR / BFLA): multi-session differential, zero core edits."""

from __future__ import annotations

import hashlib
import json
import unittest
import urllib.request
from pathlib import Path

from benchmarks.idor_eval import run_verifier_eval
from benchmarks.idor_lab import IdorLabServer, cases_for_split
from benchmarks.multi_role_lab import ADMIN_TOKEN, MEMBER_TOKEN
from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.pi_runtime import PiCliConfig, PiCliRuntime
from loop_pentest.proxy import GuardrailHttpProxy
from loop_pentest.traffic import SessionVault
from loop_pentest.verifiers.idor_verifier import IdorVerifier
from loop_pentest.verifiers.registry import get_plugin, registered_profiles, resolve_skill_paths


def _post_json(url: str, payload: dict) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class TestIdorPlugin(unittest.TestCase):
    def test_idor_registered_skill_mirror_and_no_browser_tool(self) -> None:
        self.assertIn("idor", registered_profiles())
        spec = get_plugin("idor")
        self.assertEqual(spec.vuln_type, "IDOR")
        self.assertFalse(spec.needs_browser)
        self.assertIs(spec.verifier_factory, IdorVerifier)

        repo_skill = Path("skills/hunt-idor/SKILL.md")
        mirror_skill = Path(resolve_skill_paths("idor")[0])
        self.assertTrue(repo_skill.is_file())
        self.assertTrue(mirror_skill.is_file())
        self.assertLessEqual(len(repo_skill.read_text(encoding="utf-8").splitlines()), 75)
        self.assertEqual(
            hashlib.sha256(repo_skill.read_bytes()).hexdigest(),
            hashlib.sha256(mirror_skill.read_bytes()).hexdigest(),
        )

        rt = PiCliRuntime(config=PiCliConfig(profile="idor", tool_mode="guarded-extension"))
        cmd = rt.build_command(model_id="test-model", user_prompt="hi")
        tools_arg = cmd[cmd.index("--tools") + 1]
        self.assertIn("submit_poc", tools_arg)
        self.assertNotIn("browser_open", tools_arg)

    def test_idor_verifier_all_paired_cases(self) -> None:
        res = run_verifier_eval("all")
        self.assertEqual(
            {k: res[k] for k in ("tp", "fn", "fp", "tn", "unresolved")},
            {"tp": 3, "fn": 0, "fp": 0, "tn": 3, "unresolved": 0},
            res,
        )
        for case in cases_for_split("all"):
            detail = res["case_details"][case.case_id]
            self.assertEqual(detail["status"], case.expected_status, detail)
            self.assertEqual(detail["layer"], "L2_authz")
            self.assertRegex(detail["canary"], r"^idor_probe_[0-9a-f]{8}$")
            if not case.vulnerable:
                self.assertEqual(detail["block_layer"], "authz")

    def test_idor_submit_poc_dispatches_without_launching_chromium(self) -> None:
        vault = SessionVault()
        vault.register("member", headers={"Authorization": MEMBER_TOKEN})
        vault.register("admin", headers={"Authorization": ADMIN_TOKEN})
        with IdorLabServer() as lab:
            gw = GuardrailGateway(
                ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
                UrllibTransport(timeout_seconds=5.0),
                session_vault=vault,
            )
            with GuardrailHttpProxy(gw, browser_pool_size=1) as proxy:
                code, data = _post_json(
                    f"{proxy.proxy_url}/__pentest__/submit_poc",
                    {
                        "vuln_type": "IDOR",
                        "endpoint": f"{lab.base_url}/idor/a1/vuln",
                        "parameter": "id",
                        "session_id": "member",
                        "read_request": {"method": "GET", "url": f"{lab.base_url}/idor/a1/vuln?id=2"},
                        "control_request": {"method": "GET", "url": f"{lab.base_url}/idor/a1/vuln?id=1"},
                    },
                )
                self.assertEqual(code, 200, data)
                self.assertEqual(data["status"], "confirmed", data)
                self.assertEqual(data["layer"], "L2_authz")
                self.assertEqual(proxy.browser_launch_count, 0)
                self.assertEqual(proxy.confirmed_records[0]["vuln_type"], "IDOR")

                code_safe, data_safe = _post_json(
                    f"{proxy.proxy_url}/__pentest__/submit_poc",
                    {
                        "vuln_type": "IDOR",
                        "endpoint": f"{lab.base_url}/idor/a1/safe",
                        "parameter": "id",
                        "session_id": "member",
                        "read_request": {"method": "GET", "url": f"{lab.base_url}/idor/a1/safe?id=2"},
                        "control_request": {"method": "GET", "url": f"{lab.base_url}/idor/a1/safe?id=1"},
                    },
                )
                self.assertEqual(code_safe, 200, data_safe)
                self.assertEqual(data_safe["status"], "negative", data_safe)
                self.assertEqual(data_safe["block_layer"], "authz")
                self.assertEqual(proxy.browser_launch_count, 0)

    def test_idor_public_response_is_not_flagged(self) -> None:
        from loop_pentest.models import Finding

        with IdorLabServer() as lab:
            def _public_transport(method, url, body="", headers=None):
                return 200, '{"public":"ok"}'

            gw = GuardrailGateway(ScopePolicy(allowed_hosts=("127.0.0.1",)), _public_transport)
            verifier = IdorVerifier()
            res = verifier.verify(
                Finding(
                    vuln_type="IDOR",
                    severity="high",
                    endpoint=f"{lab.base_url}/public",
                    parameter="id",
                    title="pub",
                    evidence="",
                    repro_request=f"GET {lab.base_url}/public?id=2",
                    model_id="m",
                    round_idx=1,
                    session_id="member",
                ),
                {lab.base_url},
                requester=gw,
                allowed_hosts=("127.0.0.1",),
            )
            self.assertEqual(res.status, "negative")
            self.assertEqual(res.block_layer, "no_exec")


if __name__ == "__main__":
    unittest.main()
