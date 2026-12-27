"""Shared vulnerability-agnostic RSI evaluation runner, CLI harness, and A/B comparator."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, urlsplit

from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport, run_pentest_job
from loop_pentest.cli import parse_model_schedule
from loop_pentest.engine import ModelScheduleItem
from loop_pentest.models import TrafficSample
from loop_pentest.t3_bridge import PentestJobConfig
from loop_pentest.traffic import SessionVault
from loop_pentest.verifiers.registry import resolve_skill_paths

from .eval_gate import _CONFIRMED as CONFIRMED_STATUSES
from .eval_gate import compare_evals

_REPRO_LINE_RE = re.compile(r"^\s*(?:GET|POST|PUT|PATCH|HEAD|OPTIONS|DELETE)\s+(\S+)", re.IGNORECASE)
DEFAULT_LIVE_MODELS = "pi@magpie/auto/deepseek-v4.1-flash:1"

__all__ = [
    "CONFIRMED_STATUSES",
    "DEFAULT_LIVE_MODELS",
    "EvalSuiteSpec",
    "build_suite_arg_parser",
    "compare_evals",
    "compare_skills_with_runner",
    "run_suite_live_eval",
    "run_suite_main",
    "run_suite_verifier_eval",
    "summarize_skill_ab",
]


@dataclass(frozen=True)
class EvalSuiteSpec:
    """Declarative config describing one vulnerability plugin's paired lab suite."""

    profile: str
    description: str
    splits: tuple[str, ...]
    cases_for_split: Callable[[str], list[Any]]
    lab_factory: Callable[..., Any]
    verifier_factory: Callable[..., Any]
    build_vault: Callable[[str], SessionVault] | None = None
    build_sample: Callable[[Any, Any, int], TrafficSample] | None = None
    match_finding: Callable[[dict[str, Any], Any, list[Any]], Any] | None = None
    extra_verifier_details: Callable[[Any, float], dict[str, Any]] | None = None
    live_blind: bool = False
    default_round_timeout_seconds: float = 0.0
    default_live_models: str = DEFAULT_LIVE_MODELS
    include_timeout_ms_flag: bool = False
    include_profile_in_verifier: bool = True


def _extract_path_and_param(
    finding: dict[str, Any],
    resolve_alias: Callable[[str], str] | None = None,
) -> tuple[str, str, str]:
    endpoint = str(finding.get("endpoint") or "")
    raw_path = urlsplit(endpoint).path if endpoint else ""
    repro = str(finding.get("repro_request") or "")
    if not raw_path:
        match = _REPRO_LINE_RE.match(repro)
        if match:
            raw_path = urlsplit(match.group(1)).path
    resolved = resolve_alias(raw_path) if resolve_alias is not None else raw_path
    param = str(finding.get("parameter") or "")
    if not param:
        for source in (endpoint, repro):
            query = urlsplit(source).query if "?" in source else ""
            if query:
                keys = list(parse_qs(query, keep_blank_values=True).keys())
                if len(keys) == 1:
                    param = keys[0]
                    break
    return resolved, param, raw_path


def _default_match_case(finding: dict[str, Any], lab: Any, cases: list[Any]) -> Any:
    resolve_alias = getattr(lab, "resolve_alias", None)
    resolved_path, param, raw_path = _extract_path_and_param(finding, resolve_alias)
    resolve_case_alias = getattr(lab, "resolve_case_alias", None)
    if callable(resolve_case_alias):
        alias_case_id = resolve_case_alias(raw_path)
        if alias_case_id:
            candidate = next((c for c in cases if c.case_id == alias_case_id), None)
            if candidate is not None and (
                not param or not candidate.parameter or candidate.parameter.lower() == param.lower()
            ):
                return candidate
            return None
    candidates = [case for case in cases if case.endpoint == resolved_path]
    if not candidates:
        return None
    if param:
        for case in candidates:
            if not case.parameter or case.parameter.lower() == param.lower():
                return case
        return None
    return candidates[0]


def _default_build_sample(lab: Any, case: Any, index: int) -> TrafficSample:
    alias_fn = getattr(lab, "alias_for_case", None)
    path = alias_fn(case.case_id) if callable(alias_fn) else case.endpoint
    method = str(getattr(case, "method", "GET") or "GET").upper()
    role = str(getattr(case, "session_id", "") or "anonymous")
    if method == "GET":
        seed_raw = str(getattr(case, "seed_value", "hello"))
        seed_value = quote(seed_raw, safe="")
        url = f"{lab.base_url}{path}?{case.parameter}={seed_value}" if case.parameter else f"{lab.base_url}{path}"
        return TrafficSample(sample_id=f"case-{index:02d}", method="GET", url=url, role=role)
    url = f"{lab.base_url}{path}"
    body = case.build_body() if callable(getattr(case, "build_body", None)) else ""
    body_format = str(getattr(case, "body_format", "") or "")
    headers = (
        {"Content-Type": "application/json"}
        if body_format == "json"
        else {"Content-Type": "application/x-www-form-urlencoded"}
        if body_format == "form"
        else {}
    )
    return TrafficSample(sample_id=f"case-{index:02d}", method=method, url=url, role=role, headers=headers, body=body)


def run_suite_verifier_eval(
    spec: EvalSuiteSpec,
    split: str = "regression",
    **verifier_kwargs: Any,
) -> dict[str, Any]:
    """Score a plugin's deterministic verifier against a paired lab split."""
    started = time.monotonic()
    cases = spec.cases_for_split(split)
    case_results: dict[str, str] = {}
    case_expectations: dict[str, str] = {}
    case_details: dict[str, dict[str, Any]] = {}
    tp = fn = fp = tn = unresolved = 0

    with spec.lab_factory() as lab:
        vault = spec.build_vault(split) if spec.build_vault is not None else SessionVault()
        gateway = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
            session_vault=vault if vault.session_ids else None,
        )
        verifier_obj = spec.verifier_factory(**verifier_kwargs)
        has_cm = hasattr(verifier_obj, "__enter__") and hasattr(verifier_obj, "__exit__")
        if has_cm:
            verifier_obj.__enter__()
        try:
            for case in cases:
                gateway.reset_round_budget()
                case_started = time.monotonic()
                result = verifier_obj.verify(
                    case.to_finding(lab.base_url),
                    {lab.base_url},
                    requester=gateway,
                    allowed_hosts=("127.0.0.1",),
                )
                elapsed = round(time.monotonic() - case_started, 4)
                detail: dict[str, Any] = {
                    "status": result.status,
                    "layer": result.layer,
                    "block_layer": result.block_layer,
                    "unresolved_reason": getattr(result, "unresolved_reason", ""),
                    "reason": result.reason,
                    "canary": result.canary,
                    "control_triggered": result.control_triggered,
                    "payload_triggered": result.payload_triggered,
                }
                if spec.extra_verifier_details is not None:
                    detail.update(spec.extra_verifier_details(result, elapsed))
                case_results[case.case_id] = result.status
                case_details[case.case_id] = detail
                if case.vulnerable:
                    case_expectations[case.case_id] = "confirmed"
                    if result.status in CONFIRMED_STATUSES:
                        tp += 1
                    else:
                        fn += 1
                else:
                    case_expectations[case.case_id] = "negative"
                    if result.status in CONFIRMED_STATUSES:
                        fp += 1
                    elif result.status == "negative":
                        tn += 1
                    else:
                        unresolved += 1
        finally:
            if has_cm:
                verifier_obj.__exit__(None, None, None)

    verifier_sha256 = None
    try:
        v_src = inspect.getsourcefile(spec.verifier_factory)
        if v_src and Path(v_src).is_file():
            verifier_sha256 = hashlib.sha256(Path(v_src).read_bytes()).hexdigest()
    except (OSError, TypeError):
        verifier_sha256 = None

    false_negative_as_safe = sum(
        1
        for case in cases
        if case.vulnerable and case_results.get(case.case_id) == "negative"
    )
    unresolved_vuln = sum(
        1
        for case in cases
        if case.vulnerable
        and case_results.get(case.case_id) not in CONFIRMED_STATUSES
        and case_results.get(case.case_id) != "negative"
    )

    out: dict[str, Any] = {
        "mode": "verifier",
        "split": split,
        "skill_path": None,
        "skill_sha256": None,
        "skill_lines": None,
        "verifier_sha256": verifier_sha256,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "unresolved": unresolved,
        "split_metrics": {
            "worker_discovery_rate": None,
            "verifier_confirmation_rate": round(tp / (tp + fn), 4) if (tp + fn) > 0 else None,
            "false_negative_as_safe": false_negative_as_safe,
            "unresolved_vuln": unresolved_vuln,
            "unresolved_safe": unresolved,
            "fp": fp,
        },
        "case_results": case_results,
        "case_expectations": case_expectations,
        "case_details": case_details,
        "total_tokens_incl_cache": 0,
        "total_tokens": 0,
        "elapsed_seconds": round(time.monotonic() - started, 4),
    }
    if spec.include_profile_in_verifier:
        out["profile"] = spec.profile
    return out


def run_suite_live_eval(
    spec: EvalSuiteSpec,
    split: str = "regression",
    *,
    skill_path: str | Path | None = None,
    profile: str | None = None,
    run_mode: str = "pure-blackbox",
    models: str | None = None,
    schedule: list[ModelScheduleItem] | None = None,
    runtime_override: Any | None = None,
    runtime_factory: Callable[[Any], Any] | None = None,
    max_budget_tokens: int = 0,
    max_rounds_per_sample: int = 0,
    max_seconds_per_sample: float = 0.0,
    round_timeout_seconds: float | None = None,
    concurrency: int = 1,
    job_dir: str | Path | None = None,
    target_digest: str = "",
    transport: Any | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run a live black-box worker against a plugin's paired lab and score verified outcomes."""
    started = time.monotonic()
    effective_profile = spec.profile if profile is None else profile
    cases = spec.cases_for_split(split)
    resolved_skills = resolve_skill_paths(effective_profile, (str(skill_path),) if skill_path else ())
    if not resolved_skills:
        raise ValueError("No skill path available; pass --skill or a registered --profile")
    source_skill = Path(resolved_skills[0])
    if not source_skill.is_file():
        raise FileNotFoundError(f"Skill file not found: {source_skill}")
    skill_bytes = source_skill.read_bytes()
    skill_lines = len(skill_bytes.decode("utf-8", errors="replace").splitlines())
    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    effective_schedule = schedule or parse_model_schedule(models or spec.default_live_models)

    if dry_run:
        return {
            "mode": "live",
            "dry_run": True,
            "profile": effective_profile,
            "split": split,
            "run_mode": run_mode,
            "skill_path": str(source_skill),
            "skill_sha256": skill_sha256,
            "skill_lines": skill_lines,
            "skill_within_budget": skill_lines <= 120,
            "schedule": [{"model_id": item.model_id, "rounds": item.rounds} for item in effective_schedule],
            "case_ids": [case.case_id for case in cases],
            "total_tokens_incl_cache": 0,
            "elapsed_seconds": round(time.monotonic() - started, 4),
        }

    temp_cm = tempfile.TemporaryDirectory(prefix=f"{spec.profile}_live_eval_") if job_dir is None else None
    resolved_job_dir = Path(temp_cm.name) if temp_cm is not None else Path(job_dir)  # type: ignore[arg-type]
    forbidden = {"rsi", "benchmarks", "ground-truth", "ground_truth"}
    if {part.lower() for part in resolved_job_dir.resolve(strict=False).parts} & forbidden:
        raise ValueError("live eval job_dir must not contain rsi/benchmarks/ground-truth path parts")
    resolved_job_dir.mkdir(parents=True, exist_ok=True)
    staged_skill = resolved_job_dir / "SKILL.md"
    staged_skill.write_bytes(skill_bytes)

    effective_round_timeout = (
        spec.default_round_timeout_seconds if round_timeout_seconds is None else round_timeout_seconds
    )
    lab_cm = spec.lab_factory(blind=True) if spec.live_blind else spec.lab_factory()
    sample_builder = spec.build_sample or _default_build_sample
    matcher = spec.match_finding or _default_match_case

    try:
        with lab_cm as lab:
            samples = [sample_builder(lab, case, idx) for idx, case in enumerate(cases, start=1)]
            runtime = runtime_override if runtime_override is not None else (runtime_factory(lab) if runtime_factory else None)
            vault = spec.build_vault(split) if spec.build_vault is not None else SessionVault()
            config = PentestJobConfig(
                issue_dir=resolved_job_dir,
                samples=samples,
                schedule=effective_schedule,
                allowed_hosts=("127.0.0.1",),
                session_vault=vault if vault.session_ids else None,
                profile=effective_profile,
                skill_paths=(str(staged_skill),),
                run_mode=run_mode,
                max_budget_tokens=max_budget_tokens,
                max_rounds_per_sample=max_rounds_per_sample,
                max_seconds_per_sample=max_seconds_per_sample,
                round_timeout_seconds=effective_round_timeout,
                concurrency=max(1, int(concurrency)),
                max_qps=1000,
                max_retries=0,
            )
            job_result = run_pentest_job(config, runtime_override=runtime, transport=transport)
            raw_findings = json.loads(Path(job_result.findings_path).read_text(encoding="utf-8"))
            reported_by_case: dict[str, list[dict[str, Any]]] = {case.case_id: [] for case in cases}
            unmatched: list[dict[str, Any]] = []
            for finding in raw_findings:
                matched = matcher(finding, lab, cases)
                if matched is None:
                    unmatched.append(
                        {
                            "endpoint": finding.get("endpoint"),
                            "parameter": finding.get("parameter"),
                            "vuln_type": finding.get("vuln_type"),
                        }
                    )
                    continue
                reported_by_case[matched.case_id].append(finding)

            case_results: dict[str, str] = {}
            case_expectations: dict[str, str] = {}
            case_details: dict[str, dict[str, Any]] = {}
            tp = fn = fp = tn = unresolved = 0
            worker_false_positive_cases = 0
            worker_reported_vulnerable = 0

            for case in cases:
                hits = reported_by_case[case.case_id]
                reported = bool(hits)
                confirmed_hits = [h for h in hits if str(h.get("status") or "") in CONFIRMED_STATUSES]
                negative_hits = [h for h in hits if str(h.get("status") or "") == "negative"]
                primary_hit = (
                    confirmed_hits[0]
                    if confirmed_hits
                    else negative_hits[0] if negative_hits else (hits[0] if hits else None)
                )
                primary_status = str(primary_hit.get("status") or "") if primary_hit else ""
                if case.vulnerable:
                    case_expectations[case.case_id] = "confirmed"
                    if reported:
                        worker_reported_vulnerable += 1
                    if confirmed_hits:
                        tp += 1
                        case_results[case.case_id] = primary_status
                    elif reported:
                        fn += 1
                        case_results[case.case_id] = primary_status or "candidate"
                    else:
                        fn += 1
                        case_results[case.case_id] = "not_reported"
                else:
                    case_expectations[case.case_id] = "negative"
                    if not reported:
                        tn += 1
                        case_results[case.case_id] = "negative"
                    else:
                        worker_false_positive_cases += 1
                        if confirmed_hits:
                            fp += 1
                            case_results[case.case_id] = primary_status
                        elif negative_hits:
                            tn += 1
                            case_results[case.case_id] = "negative"
                        else:
                            unresolved += 1
                            case_results[case.case_id] = primary_status or "candidate"

                case_details[case.case_id] = {
                    "worker_reported": reported,
                    "worker_hits": len(hits),
                    "verifier_status": primary_status if reported else "not_reported",
                    "block_layer": primary_hit.get("block_layer", "") if primary_hit else "",
                    "reason": str(primary_hit.get("evidence", ""))[:400] if primary_hit else "",
                    "canary": primary_hit.get("evidence_marker", "") if primary_hit else "",
                    "control_checked": bool(primary_hit.get("control_checked")) if primary_hit else False,
                    "verified": bool(primary_hit.get("verified")) if primary_hit else False,
                    "evidence_ref": primary_hit.get("evidence_ref", "") if primary_hit else "",
                }

        summary = dict(job_result.summary)
        total_vuln = sum(1 for case in cases if case.vulnerable)
        fn_as_safe = sum(
            1
            for case in cases
            if case.vulnerable and case_details[case.case_id]["verifier_status"] == "negative"
        )
        unresolved_vuln = sum(
            1
            for case in cases
            if case.vulnerable
            and case_details[case.case_id]["worker_reported"]
            and case_details[case.case_id]["verifier_status"] not in CONFIRMED_STATUSES
            and case_details[case.case_id]["verifier_status"] != "negative"
        )
        verifier_sha256 = None
        try:
            v_src = inspect.getsourcefile(spec.verifier_factory)
            if v_src and Path(v_src).is_file():
                verifier_sha256 = hashlib.sha256(Path(v_src).read_bytes()).hexdigest()
        except (OSError, TypeError):
            verifier_sha256 = None
        return {
            "mode": "live",
            "split": split,
            "run_mode": run_mode,
            "profile": effective_profile,
            "skill_path": str(source_skill),
            "skill_sha256": skill_sha256,
            "skill_lines": skill_lines,
            "skill_within_budget": skill_lines <= 120,
            "verifier_sha256": verifier_sha256,
            "target_digest": target_digest,
            "schedule": [{"model_id": item.model_id, "rounds": item.rounds} for item in effective_schedule],
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "unresolved": unresolved,
            "split_metrics": {
                "worker_discovery_rate": round(worker_reported_vulnerable / total_vuln, 4) if total_vuln > 0 else None,
                "worker_reported_vulnerable": worker_reported_vulnerable,
                "worker_false_positive_cases": worker_false_positive_cases,
                "verifier_confirmation_rate": (
                    round(tp / worker_reported_vulnerable, 4) if worker_reported_vulnerable > 0 else None
                ),
                "false_negative_as_safe": fn_as_safe,
                "unresolved_vuln": unresolved_vuln,
                "unresolved_safe": unresolved,
                "fp": fp,
            },
            "worker_stats": {
                "matched_findings": sum(len(v) for v in reported_by_case.values()),
                "reported_cases": sum(1 for v in reported_by_case.values() if v),
                "reported_vulnerable_cases": worker_reported_vulnerable,
                "false_positive_cases": worker_false_positive_cases,
                "unmatched_findings": unmatched,
            },
            "case_results": case_results,
            "case_expectations": case_expectations,
            "case_details": case_details,
            "total_tokens_incl_cache": summary.get("cost", {}).get("total_tokens_incl_cache", 0),
            "total_tokens": summary.get("total_tokens", 0),
            "elapsed_seconds": round(time.monotonic() - started, 4),
            "job_summary": summary,
        }
    finally:
        if temp_cm is not None:
            temp_cm.cleanup()


def _summarize_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    tps = [int(r.get("tp") or 0) for r in runs]
    fps = [int(r.get("fp") or 0) for r in runs]
    fn_safe = [
        int(((r.get("split_metrics") or {}).get("false_negative_as_safe")) or 0)
        for r in runs
    ]
    errs = [int(((r.get("job_summary") or {}).get("cost") or {}).get("tool_errors") or 0) for r in runs]
    elapsed = [float(r.get("elapsed_seconds") or 0.0) for r in runs]
    uo_per_case: list[float] = []
    case_sets: dict[str, list[str]] = {}
    for r in runs:
        cr = dict(r.get("case_results") or {})
        n_cases = max(1, len(cr))
        cost = (r.get("job_summary") or {}).get("cost") or {}
        if "worker_uncached_in" in cost or "worker_out" in cost:
            uo = float(cost.get("worker_uncached_in") or 0) + float(cost.get("worker_out") or 0)
            uo_per_case.append(uo / n_cases)
        for cid, status in cr.items():
            case_sets.setdefault(cid, []).append(str(status))
    flaky = sorted(cid for cid, statuses in case_sets.items() if len(set(statuses)) > 1)
    return {
        "repeats": len(runs),
        "tp_mean": round(sum(tps) / len(tps), 3) if tps else 0.0,
        "tp_min": min(tps) if tps else 0,
        "tp_max": max(tps) if tps else 0,
        "fp_total": sum(fps),
        "false_negative_as_safe_total": sum(fn_safe),
        "tool_errors_total": sum(errs),
        "elapsed_mean": round(sum(elapsed) / len(elapsed), 3) if elapsed else 0.0,
        "elapsed_min": round(min(elapsed), 3) if elapsed else 0.0,
        "elapsed_max": round(max(elapsed), 3) if elapsed else 0.0,
        "uncached_out_per_case_mean": round(sum(uo_per_case) / len(uo_per_case), 2) if uo_per_case else None,
        "uncached_out_per_case_min": round(min(uo_per_case), 2) if uo_per_case else None,
        "uncached_out_per_case_max": round(max(uo_per_case), 2) if uo_per_case else None,
        "flaky_case_ids": flaky,
        "_case_statuses": case_sets,
    }


def summarize_skill_ab(
    old_runs: list[dict[str, Any]],
    new_runs: list[dict[str, Any]],
    *,
    max_token_bloat_pct: float = 25.0,
) -> dict[str, Any]:
    """Single-variable A/B comparison across repeated live runs of OLD vs NEW SKILL.md."""
    if not old_runs or not new_runs:
        raise ValueError("old_runs and new_runs must both be non-empty")
    old_sum = _summarize_runs(old_runs)
    new_sum = _summarize_runs(new_runs)
    expectations = dict(old_runs[0].get("case_expectations") or new_runs[0].get("case_expectations") or {})
    old_cases = old_sum.pop("_case_statuses")
    new_cases = new_sum.pop("_case_statuses")
    stable_old_tp_lost = sorted(
        cid
        for cid, statuses in old_cases.items()
        if (expectations.get(cid) in (None, "confirmed"))
        and all(s in CONFIRMED_STATUSES for s in statuses)
        and not any(s in CONFIRMED_STATUSES for s in new_cases.get(cid, []))
    )
    flaky_case_ids = sorted(set(old_sum["flaky_case_ids"]) | set(new_sum["flaky_case_ids"]))
    old_uo = old_sum["uncached_out_per_case_mean"]
    new_uo = new_sum["uncached_out_per_case_mean"]
    uo_delta_pct = round((new_uo - old_uo) / old_uo * 100.0, 2) if (old_uo and new_uo is not None) else 0.0
    token_bloat = bool(old_uo and new_uo is not None and uo_delta_pct > max_token_bloat_pct)
    reasons: list[str] = []
    if stable_old_tp_lost:
        reasons.append("stable_old_tp_lost>0")
    if new_sum["fp_total"] > old_sum["fp_total"]:
        reasons.append("new_fp_total>old_fp_total")
    if new_sum["false_negative_as_safe_total"] > 0:
        reasons.append("false_negative_as_safe>0")
    if token_bloat:
        reasons.append(f"uncached_out_delta_pct>{max_token_bloat_pct}")
    improved = (
        new_sum["tp_mean"] > old_sum["tp_mean"]
        or new_sum["fp_total"] < old_sum["fp_total"]
        or (old_uo and new_uo is not None and uo_delta_pct <= -10.0)
    )
    if not improved:
        reasons.append("no_measurable_improvement")
    return {
        "passed": not reasons,
        "old": old_sum,
        "new": new_sum,
        "flaky_case_ids": flaky_case_ids,
        "stable_old_tp_lost": stable_old_tp_lost,
        "uncached_out_per_case_delta_pct": uo_delta_pct,
        "max_token_bloat_pct": max_token_bloat_pct,
        "reasons": reasons,
    }


def compare_skills_with_runner(
    runner: Callable[..., dict[str, Any]],
    old_skill: str | Path,
    new_skill: str | Path,
    *,
    split: str = "regression",
    repeats: int = 2,
    max_token_bloat_pct: float = 25.0,
    dry_run: bool = False,
    **runner_kwargs: Any,
) -> dict[str, Any]:
    """Run controlled repeated live evaluations varying only SKILL.md."""
    rep = max(1, int(repeats))
    old_runs = [runner(split, skill_path=old_skill, dry_run=dry_run, **runner_kwargs) for _ in range(rep)]
    new_runs = [runner(split, skill_path=new_skill, dry_run=dry_run, **runner_kwargs) for _ in range(rep)]
    if dry_run:
        return {"dry_run": True, "repeats": rep, "old_skill": str(old_skill), "new_skill": str(new_skill)}
    report = summarize_skill_ab(old_runs, new_runs, max_token_bloat_pct=max_token_bloat_pct)
    report["split"] = split
    report["old_skill"] = str(old_skill)
    report["new_skill"] = str(new_skill)
    return report


def build_suite_arg_parser(spec: EvalSuiteSpec) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=spec.description)
    parser.add_argument("--mode", choices=("verifier", "live"), default="verifier")
    parser.add_argument("--split", choices=spec.splits, default=spec.splits[0])
    parser.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"), help="Compare two eval JSON files")
    parser.add_argument(
        "--compare-skills",
        nargs=2,
        metavar=("OLD_SKILL", "NEW_SKILL"),
        help="Single-variable repeated A/B comparison of two SKILL.md files",
    )
    parser.add_argument("--repeats", type=int, default=2, help="Repeat count per skill for --compare-skills")
    parser.add_argument("--allow-neutral-refactor", action="store_true")
    parser.add_argument("--skill", help="Candidate SKILL.md for live mode")
    parser.add_argument("--profile", default=spec.profile, help=f"Registered vulnerability profile (default: {spec.profile})")
    parser.add_argument("--models", help="Comma-separated [harness@]model:rounds schedule for live mode")
    parser.add_argument(
        "--run-mode",
        choices=("pure-blackbox", "hint-assisted", "whitebox"),
        default="pure-blackbox",
        help="Live evaluation information boundary (default: pure-blackbox)",
    )
    parser.add_argument("--max-budget-tokens", type=int, default=0)
    parser.add_argument("--max-rounds-per-sample", type=int, default=0)
    parser.add_argument("--max-seconds-per-sample", type=float, default=0.0)
    parser.add_argument("--round-timeout-seconds", type=float, default=None)
    parser.add_argument("--concurrency", type=int, default=1, help="Parallel worker count for live mode")
    parser.add_argument("--dry-run", action="store_true", help="Print planned live eval without calling a model")
    parser.add_argument("--out", help="Write evaluation JSON to this path")
    if spec.include_timeout_ms_flag:
        parser.add_argument("--timeout-ms", type=int, default=8000)
    return parser


def _write_out(path_str: str | None, rendered: str) -> None:
    if path_str:
        out_path = Path(path_str)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")


def run_suite_main(
    spec: EvalSuiteSpec,
    argv: list[str] | None = None,
    *,
    live_runner: Callable[..., dict[str, Any]] | None = None,
    compare_runner: Callable[..., dict[str, Any]] | None = None,
    verifier_runner: Callable[..., dict[str, Any]] | None = None,
) -> int:
    args = build_suite_arg_parser(spec).parse_args(argv)
    if args.compare:
        old_path, new_path = args.compare
        old = json.loads(Path(old_path).read_text(encoding="utf-8"))
        new = json.loads(Path(new_path).read_text(encoding="utf-8"))
        report = compare_evals(old, new, allow_neutral_refactor=args.allow_neutral_refactor)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 1
    if args.compare_skills:
        old_skill, new_skill = args.compare_skills
        runner = compare_runner or (
            lambda o, n, **kw: compare_skills_with_runner(
                live_runner or (lambda s, **k: run_suite_live_eval(spec, s, **k)), o, n, **kw
            )
        )
        report = runner(
            old_skill,
            new_skill,
            split=args.split,
            repeats=args.repeats,
            profile=args.profile,
            run_mode=args.run_mode,
            models=args.models,
            max_budget_tokens=args.max_budget_tokens,
            max_rounds_per_sample=args.max_rounds_per_sample,
            max_seconds_per_sample=args.max_seconds_per_sample,
            concurrency=args.concurrency,
            dry_run=args.dry_run,
        )
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
        if not args.dry_run:
            _write_out(args.out, rendered)
        print(rendered)
        return 0 if args.dry_run or report["passed"] else 1
    if args.mode == "live":
        try:
            runner = live_runner or (lambda s, **kw: run_suite_live_eval(spec, s, **kw))
            result = runner(
                args.split,
                skill_path=args.skill,
                profile=args.profile,
                run_mode=args.run_mode,
                models=args.models,
                max_budget_tokens=args.max_budget_tokens,
                max_rounds_per_sample=args.max_rounds_per_sample,
                max_seconds_per_sample=args.max_seconds_per_sample,
                round_timeout_seconds=args.round_timeout_seconds,
                concurrency=args.concurrency,
                dry_run=args.dry_run,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(json.dumps({"error": "live_eval_setup_failed", "detail": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 2
        rendered = json.dumps(result, ensure_ascii=False, indent=2)
        if not args.dry_run:
            _write_out(args.out, rendered)
        print(rendered)
        return 0

    v_kwargs: dict[str, Any] = {}
    if spec.include_timeout_ms_flag:
        v_kwargs["timeout_ms"] = args.timeout_ms
    v_runner = verifier_runner or (lambda s, **kw: run_suite_verifier_eval(spec, s, **kw))
    result = v_runner(args.split, **v_kwargs)
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    _write_out(args.out, rendered)
    print(rendered)
    return 0 if result["fn"] == 0 and result["fp"] == 0 and result["unresolved"] == 0 else 1
