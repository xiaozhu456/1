"""AI triage bridge closing the PDF vision: 'Platform fans out seeds, AI dives deep'.

Supports any OpenAI-compatible chat completions endpoint via stdlib `urllib.request`,
plus a deterministic offline heuristic brief fallback when no LLM API key is configured.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import httpx

from ..guardrail import redact_secrets
from ..models import utc_now_iso

_VALID_RISK_TAGS = frozenset({
    "auth_bypass_hint",
    "origin_exposure",
    "console_exposed",
    "legacy_api",
    "secret_exposure",
    "cors_risk",
    "version_auth_gap",
    "b_side_exposed",
    "sourcemap_leak",
    "shadow_asset",
})
_JSON_OBJ_RE = re.compile(r"\{.*\}", re.DOTALL)


def _clamp_boost(raw: Any) -> int:
    try:
        return max(-5, min(20, int(round(float(raw)))))
    except (TypeError, ValueError):
        return 0


def _extract_json_object(content: str) -> dict[str, Any] | None:
    txt = (content or "").strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```(?:json)?\s*", "", txt, flags=re.IGNORECASE)
        txt = re.sub(r"\s*```$", "", txt)
    try:
        obj = json.loads(txt)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        m = _JSON_OBJ_RE.search(txt)
        if not m:
            return None
        try:
            obj = json.loads(m.group(0))
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None


def build_heuristic_brief(url: str, context_pack: dict[str, Any]) -> dict[str, Any]:
    """Generate a structured, actionable triage brief purely from collected signals (offline fallback)."""
    score = int(context_pack.get("priority_score") or 0)
    sc = str(context_pack.get("status_class") or "unknown")
    bm = str(context_pack.get("baseline_mode") or "unknown")
    bl = str(context_pack.get("block_layer") or "none")
    side = str(context_pack.get("side_tag") or "unknown")
    cat = str(context_pack.get("asset_category") or "unknown")
    auth = str(context_pack.get("auth_scheme") or "unknown")

    notes: list[str] = []
    checks: list[str] = []
    auth_notes: list[str] = []

    if sc == "bare_server_404":
        notes.append("裸中间件 404，后端路由未配全但中间件已暴露。")
        checks.append("优先核查默认管理端点、默认口令及已知解析配置问题（不要当死链丢弃）。")
    elif sc == "framework_404":
        notes.append("应用框架原生 404，说明应用存活且可能泄露框架信息。")
        checks.append("基于框架默认路由探测 actuator/swagger/debug 信息面。")
    elif sc == "gateway_404":
        notes.append("网关路由 404，说明入口位于 API 网关之后。")
        checks.append("转查网关管理面（APISIX 9180 / Kong 8001 / Traefik）并枚举 Host/路径前缀。")
    elif sc == "hard_block_403" or bm == "hard_lock_all":
        notes.append("全站硬封锁 403，直接扫路径属于负收益。")
        checks.append("转向旁路入口：历史源站 IP、同证书 SAN 其他子域、非标端口或客户端直连域名。")
    elif sc == "app_auth_403":
        auth_notes.append("应用鉴权层返回 403，路径存在但需要权限。")
        checks.append("寻找同源未授权端点、核查方法切换（OPTIONS/HEAD）与大小写/路径归一化差异。")

    if context_pack.get("console_harvest_sources"):
        srcs = ", ".join(context_pack["console_harvest_sources"])
        notes.append(f"已从管控台只读抽取拓扑清单：{srcs}。")
        checks.append("复核抽取出的内部服务名、路由和仓库线索，确认是否存在同网段未授权接口。")

    fi = context_pack.get("frontend_intel") or {}
    wl = ((fi.get("auth_profile") or {}).get("whitelist_paths")) or []
    if wl:
        auth_notes.append(f"前端鉴权白名单包含 {len(wl)} 条免登录路径：{', '.join(wl[:5])}。")
        checks.append("逐条核验白名单路径在后端是否确实允许匿名访问且无越权风险。")

    if context_pack.get("sourcemap_blind_hit") or context_pack.get("sourcemap_first_party_sources"):
        hints = context_pack.get("sourcemap_comment_hints") or []
        notes.append(
            f"一方 SourceMap 可还原（{len(context_pack.get('sourcemap_first_party_sources') or [])} 个文件，"
            f"{len(hints)} 条敏感注释线索）。"
        )
        checks.append("重点查看 SourceMap 中 TODO/调试/内部接口/skipAuth 注释对应的真实调用链。")

    if context_pack.get("version_auth_gap"):
        vmap = context_pack.get("version_status_map") or {}
        auth_notes.append(f"检测到多版本接口鉴权落差：{vmap}。")
        checks.append("优先对比低版本（v1/v2）与高版本（v3/v4）的鉴权与输入校验差异。")

    if context_pack.get("env_pair_peers"):
        peers = ", ".join(context_pack["env_pair_peers"][:3])
        notes.append(f"已配对同源测试/预发或生产兄弟节点：{peers}。")
        checks.append("优先在弱防护的非生产环境验证逻辑问题，再复核生产环境是否同源受影响。")

    if context_pack.get("c_b_linked_peers"):
        peers = ", ".join(context_pack["c_b_linked_peers"][:3])
        notes.append(f"存在 C↔B 端或 SSO 关联节点：{peers}。")
        checks.append("使用授权 C 端测试账号验证 B 端 API 是否存在缺失角色校验或跨端 token 复用。")

    btags = context_pack.get("b_side_feature_tags") or []
    if btags:
        notes.append(f"含高危后台功能特征：{', '.join(btags)}。")
        checks.append("对批量操作、导入导出、模板/脚本引擎、SQL 查询与系统配置重点核验权限边界。")

    if context_pack.get("cors_risk_hint") == "wildcard_origin_with_credentials":
        auth_notes.append("响应头疑似同时返回 ACAO: * 与 ACAC: true。")

    if not checks:
        checks.append("补充主动 JS/文档核查；若为标准 SPA，优先抓包完整走一遍授权业务流程。")

    summary = (
        f"{url}（score={score}, category={cat}, side={side}, status={sc}, baseline={bm}, block={bl}）："
        + ("；".join(notes[:2]) if notes else "基础存活目标，建议按价值分排队跟进。")
    )
    return {
        "summary": summary[:320],
        "auth_assessment": "；".join(auth_notes) if auth_notes else f"当前识别认证模式：{auth}。",
        "attack_surface_notes": notes[:8],
        "next_checks": checks[:8],
        "confidence": 0.7 if notes else 0.45,
        "mode": "heuristic",
        "model": "rule-based-v3.0",
        "risk_tags": sorted(set(
            (["console_exposed"] if context_pack.get("console_harvest_sources") else [])
            + (["version_auth_gap"] if context_pack.get("version_auth_gap") else [])
            + (["sourcemap_leak"] if context_pack.get("sourcemap_blind_hit") or context_pack.get("sourcemap_first_party_sources") else [])
            + (["cors_risk"] if context_pack.get("cors_risk_hint") else [])
            + (["shadow_asset"] if context_pack.get("is_shadow_candidate") else [])
            + (["secret_exposure"] if context_pack.get("js_secret_hints") else [])
        )),
        "suggested_boost": min(20, 5 * len(notes)),
        "analyzed_at": utc_now_iso(),
    }


def build_triage_prompt(url: str, context_pack: dict[str, Any]) -> str:
    """Render a compact, redacted JSON-only analysis prompt for an OpenAI-compatible LLM."""
    compact = json.dumps(context_pack, ensure_ascii=False)[:7000]
    compact = redact_secrets(compact)
    return (
        "你是资深授权资产暴露面分析助手。请基于以下资产采集上下文（纯事实数据），输出严格 JSON 对象（不要 Markdown 代码块），字段：\n"
        '{"summary": "一句话定性", "auth_assessment": "鉴权与白名单判断", "attack_surface_notes": ["关键观察"], '
        '"next_checks": ["按ROI排序的可执行只读/授权核查步骤"], "risk_tags": ["仅限 auth_bypass_hint/origin_exposure/console_exposed/legacy_api/secret_exposure/cors_risk/version_auth_gap/b_side_exposed/sourcemap_leak/shadow_asset"], '
        '"suggested_boost": -5到20整数, "confidence": 0.0-1.0}\n'
        f"目标：{url}\n"
        f"上下文：{compact}"
    )


def analyze_node_with_llm(
    url: str,
    context_pack: dict[str, Any],
    *,
    api_base: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Call an OpenAI-compatible chat completion API via httpx with retry/backoff; fall back to heuristic."""
    eff_key = (api_key if api_key is not None else os.environ.get("AG_LLM_API_KEY", "")).strip()
    eff_base = (api_base if api_base is not None else os.environ.get("AG_LLM_API_BASE", "https://api.openai.com/v1")).strip().rstrip("/")
    eff_model = (model if model is not None else os.environ.get("AG_LLM_MODEL", "gpt-4o-mini")).strip()

    if not eff_key or not eff_base.startswith(("http://", "https://")):
        return build_heuristic_brief(url, context_pack)

    endpoint = f"{eff_base}/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {eff_key}",
    }
    base_payload: dict[str, Any] = {
        "model": eff_model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": "输出合法 JSON，聚焦授权资产梳理与防御核查，不要编造未提供的事实。"},
            {"role": "user", "content": build_triage_prompt(url, context_pack)},
        ],
    }

    delays = (1.5, 4.0)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            resp: httpx.Response | None = None
            for attempt in range(len(delays) + 1):
                payload = dict(base_payload)
                if attempt == 0:
                    payload["response_format"] = {"type": "json_object"}
                resp = client.post(endpoint, json=payload, headers=headers)
                if resp.status_code == 400 and attempt == 0:
                    # Provider may reject response_format -> retry plain JSON prompt immediately
                    resp = client.post(endpoint, json=base_payload, headers=headers)
                if resp.status_code not in (429, 502, 503, 504) or attempt >= len(delays):
                    break
                time.sleep(delays[attempt])
            assert resp is not None
            resp.raise_for_status()
            raw = resp.json()
        content = str((((raw.get("choices") or [{}])[0].get("message") or {}).get("content")) or "").strip()
        parsed = _extract_json_object(content)
        if not isinstance(parsed, dict):
            return build_heuristic_brief(url, context_pack)
        raw_tags = parsed.get("risk_tags") or []
        clean_tags = sorted({str(t).strip().lower() for t in raw_tags if str(t).strip().lower() in _VALID_RISK_TAGS})
        return {
            "summary": redact_secrets(str(parsed.get("summary") or ""))[:400],
            "auth_assessment": redact_secrets(str(parsed.get("auth_assessment") or ""))[:400],
            "attack_surface_notes": [redact_secrets(str(x))[:200] for x in (parsed.get("attack_surface_notes") or [])][:10],
            "next_checks": [redact_secrets(str(x))[:200] for x in (parsed.get("next_checks") or [])][:10],
            "risk_tags": clean_tags[:8],
            "suggested_boost": _clamp_boost(parsed.get("suggested_boost", 0)),
            "confidence": max(0.0, min(1.0, float(parsed.get("confidence") or 0.6))),
            "mode": "llm",
            "model": eff_model,
            "analyzed_at": utc_now_iso(),
        }
    except Exception:
        return build_heuristic_brief(url, context_pack)
