"""Unit tests for single-node prompt ordering/truncation fix and multi-node AI chain analysis."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from asset_graph.correlate import build_ai_subgraphs
from asset_graph.db.sqlite_store import SQLiteAssetStore
from asset_graph.export import build_neighbor_profile, build_service_context_pack
from asset_graph.models import AuthScheme, EdgeRel, LivenessTier, NodeKind, ScopeStatus
from asset_graph.plugins.ai_triage import (
    analyze_node_with_llm,
    analyze_subgraph_with_llm,
    build_chain_prompt,
    build_triage_prompt,
)

try:
    import fastapi  # noqa: F401
    import celery  # noqa: F401

    _HAS_API_DEPS = True
except Exception:
    _HAS_API_DEPS = False


class TestAiChain(unittest.TestCase):
    def test_single_node_context_pack_orders_relations_first_and_survives_prompt_limit(self) -> None:
        node = {
            "id": "n-spt",
            "canonical_key": "https://spt.ucloud.cn",
            "liveness_tier": LivenessTier.BIZ_ALIVE.value,
            "priority_score": 120,
            "props": {
                "frontend_intel": {"big_blob": "x" * 15000},
                "title": "UCloud Support",
            },
        }
        peer = {
            "id": "n-pass",
            "canonical_key": "https://passport.ucloud.cn",
            "priority_score": 90,
            "liveness_tier": LivenessTier.AUTH_GATED.value,
            "auth_scheme": AuthScheme.SESSION_COOKIE.value,
            "props": {
                "frontend_intel": {
                    "auth_profile": {"whitelist_paths": ["/login"], "token_storage": ["document.cookie"]},
                    "callback_params": ["service", "redirect_uri"],
                }
            },
        }
        nb = build_neighbor_profile(peer)
        self.assertEqual(nb["callback_params"], ["service", "redirect_uri"])
        self.assertEqual(nb["whitelist_paths"], ["/login"])

        ctx = build_service_context_pack(
            node,
            neighbor_profiles=[nb],
            attack_paths=[{"pattern": "sso_chain", "entry": "spt", "target": "passport"}],
        )
        prompt = build_triage_prompt("https://spt.ucloud.cn", ctx)
        self.assertIn("passport.ucloud.cn", prompt)
        self.assertIn("callback_params", prompt)
        self.assertIn("sso_chain", prompt)

    def test_single_node_auth_assessment_not_truncated_at_400(self) -> None:
        long_auth = "鉴权分析：" + ("A" * 620) + " END_MARKER"
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.raise_for_status.return_value = None
        fake_resp.json.return_value = {
            "choices": [{
                "message": {
                    "content": json.dumps({
                        "summary": "ok",
                        "auth_assessment": long_auth,
                        "attack_surface_notes": ["note"],
                        "next_checks": ["check"],
                        "risk_tags": ["auth_bypass_hint"],
                        "suggested_boost": 5,
                        "confidence": 0.8,
                    }, ensure_ascii=False)
                }
            }]
        }
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.__exit__.return_value = False
        fake_client.post.return_value = fake_resp
        with patch("asset_graph.plugins.ai_triage.httpx.Client", return_value=fake_client):
            res = analyze_node_with_llm(
                "https://spt.ucloud.cn",
                {"priority_score": 100},
                api_base="https://api.example.com/v1",
                api_key="sk-test-fake",
                model="test-model",
            )
        self.assertEqual(res["mode"], "llm")
        self.assertIn("END_MARKER", res["auth_assessment"])
        self.assertGreater(len(res["auth_assessment"]), 600)

    def test_build_ai_subgraphs_clusters_implicit_env_refs_and_manual_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SQLiteAssetStore(Path(td) / "ag.db")
            try:
                s1, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://spt.ucloud.cn",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={
                        "host": "spt.ucloud.cn",
                        "frontend_intel": {
                            "env_config_map": {
                                "REACT_APP_PASSPORT": "https://passport.ucloud.cn",
                                "REACT_APP_WS": "https://websocket.ucloud.cn",
                            }
                        },
                    },
                )
                s2, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://passport.ucloud.cn",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.AUTH_GATED,
                    props_patch={"host": "passport.ucloud.cn"},
                )
                s3, _ = store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://websocket.ucloud.cn",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "websocket.ucloud.cn"},
                )
                store.upsert_node(
                    "p1", NodeKind.SERVICE, "https://tarpit.ucloud.cn",
                    scope_status=ScopeStatus.IN_SCOPE,
                    liveness_tier=LivenessTier.BIZ_ALIVE,
                    props_patch={"host": "tarpit.ucloud.cn", "tarpit_suspected": True},
                )
                store.update_node_priority(s1, 120, [])
                store.update_node_priority(s2, 95, [])
                store.update_node_priority(s3, 85, [])

                sgs = build_ai_subgraphs(store, "p1", max_groups=5)
                self.assertEqual(len(sgs), 1)
                self.assertEqual(set(sgs[0]["node_urls"]), {
                    "https://spt.ucloud.cn",
                    "https://passport.ucloud.cn",
                    "https://websocket.ucloud.cn",
                })
                self.assertIn("env_config_ref", sgs[0]["reason_tags"])

                manual = build_ai_subgraphs(store, "p1", node_ids=[s1, s2])
                self.assertEqual(len(manual), 1)
                self.assertEqual(len(manual[0]["node_ids"]), 2)
            finally:
                store.close()

    def test_analyze_subgraph_with_llm_redacts_parses_and_falls_back(self) -> None:
        sg = {
            "subgraph_id": "sg-1",
            "label": "spt.ucloud.cn ↔ passport.ucloud.cn",
            "nodes": [
                {"url": "https://spt.ucloud.cn", "priority_score": 120, "note": "AIza" + "F" * 35},
                {"url": "https://passport.ucloud.cn", "priority_score": 95},
            ],
            "edges": [{"from": "https://spt.ucloud.cn", "to": "https://passport.ucloud.cn", "rel": "env_config_ref"}],
            "shared_artifacts": {"shared_ips": [], "shared_certs": [], "shared_token_headers": ["Authorization"]},
            "baseline_attack_paths": [],
        }
        prompt = build_chain_prompt(sg)
        self.assertNotIn("AIza" + "F" * 10, prompt)
        self.assertIn("REDACTED", prompt)

        # Offline fallback without key
        fb = analyze_subgraph_with_llm(sg, api_key="", api_base="")
        self.assertEqual(fb["mode"], "heuristic")
        self.assertGreaterEqual(len(fb["chains"]), 1)

        # Mocked LLM JSON response
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.raise_for_status.return_value = None
        fake_resp.json.return_value = {
            "choices": [{
                "message": {
                    "content": json.dumps({
                        "chain_summary": "SSO 回调与客服会话串联",
                        "chains": [{
                            "chain_title": "passport 回跳 -> spt 会话劫持",
                            "severity": "critical",
                            "confidence": 0.82,
                            "node_sequence": ["https://passport.ucloud.cn", "https://spt.ucloud.cn"],
                            "trust_boundary_crossed": "匿名 -> SSO -> 客服会话",
                            "shared_state_or_token": "cookie/service",
                            "preconditions": ["service 回跳未严格校验"],
                            "verification_steps": ["只读检查 passport service 参数校验"],
                            "why_multi_node": "需同时观察 passport 校验与 spt 接收逻辑",
                        }],
                    }, ensure_ascii=False)
                }
            }]
        }
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.__exit__.return_value = False
        fake_client.post.return_value = fake_resp
        with patch("asset_graph.plugins.ai_triage.httpx.Client", return_value=fake_client):
            res = analyze_subgraph_with_llm(sg, api_base="https://api.example.com/v1", api_key="sk-fake", model="m")
        self.assertEqual(res["mode"], "llm")
        self.assertEqual(len(res["chains"]), 1)
        self.assertEqual(res["chains"][0]["severity"], "critical")

    @unittest.skipUnless(_HAS_API_DEPS, "fastapi/celery not installed locally")
    def test_get_ai_chain_results_api_reads_scan_runs(self) -> None:
        from asset_graph.api.routers import intel as intel_router

        fake_store = MagicMock()
        fake_store.get_project.return_value = {"id": "p1"}
        fake_store.list_nodes.return_value = [
            {"id": "n1", "canonical_key": "https://spt.ucloud.cn"},
            {"id": "n2", "canonical_key": "https://passport.ucloud.cn"},
        ]
        fake_store.list_scan_runs.return_value = [{
            "id": "run-1",
            "status": "completed",
            "created_at": "2026-12-30T10:00:00Z",
            "finished_at": "2026-12-30T10:00:05Z",
            "stats": {
                "source": "ai_chain",
                "mode": "manual",
                "subgraphs_analyzed": 1,
                "total_chains": 1,
                "modes": {"llm": 1},
                "results": [{
                    "subgraph_id": "sg-1",
                    "label": "spt ↔ passport",
                    "node_ids": ["n1", "n2"],
                    "reason_tags": ["env_config_ref"],
                    "shared_artifacts": {},
                    "chain_summary": "test",
                    "mode": "llm",
                    "model": "test-m",
                    "analyzed_at": "2026-12-30T10:00:05Z",
                    "chains": [{
                        "chain_title": "demo chain",
                        "severity": "high",
                        "node_sequence": ["https://spt.ucloud.cn", "https://passport.ucloud.cn"],
                    }],
                }],
            },
        }]
        with patch.object(intel_router, "get_store", return_value=fake_store):
            out = intel_router.get_ai_chain_results("p1", limit=10, _user={"sub": "admin"})
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["items"][0]["entry_node_id"], "n1")
        self.assertEqual(out["node_url_to_id"]["https://passport.ucloud.cn"], "n2")


if __name__ == "__main__":
    unittest.main()
