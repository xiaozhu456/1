"""Shared vulnerability-agnostic RSI evaluation runner and A/B skill comparator."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .eval_gate import _CONFIRMED as CONFIRMED_STATUSES
from .eval_gate import compare_evals

__all__ = [
    "CONFIRMED_STATUSES",
    "compare_evals",
    "compare_skills_with_runner",
    "summarize_skill_ab",
]


def _summarize_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    tps = [int(r.get("tp") or 0) for r in runs]
    fps = [int(r.get("fp") or 0) for r in runs]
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
        "tool_errors_total": sum(errs),
        "elapsed_mean": round(sum(elapsed) / len(elapsed), 3) if elapsed else 0.0,
        "uncached_out_per_case_mean": round(sum(uo_per_case) / len(uo_per_case), 2) if uo_per_case else None,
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
    uo_delta_pct = 0.0
    if old_uo and new_uo is not None:
        uo_delta_pct = round((new_uo - old_uo) / old_uo * 100.0, 2)
    token_bloat = bool(old_uo and new_uo is not None and uo_delta_pct > max_token_bloat_pct)
    reasons: list[str] = []
    if stable_old_tp_lost:
        reasons.append("stable_old_tp_lost>0")
    if new_sum["fp_total"] > old_sum["fp_total"]:
        reasons.append("new_fp_total>old_fp_total")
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
    old_runs = [
        runner(split, skill_path=old_skill, dry_run=dry_run, **runner_kwargs)
        for _ in range(rep)
    ]
    new_runs = [
        runner(split, skill_path=new_skill, dry_run=dry_run, **runner_kwargs)
        for _ in range(rep)
    ]
    if dry_run:
        return {"dry_run": True, "repeats": rep, "old_skill": str(old_skill), "new_skill": str(new_skill)}
    report = summarize_skill_ab(old_runs, new_runs, max_token_bloat_pct=max_token_bloat_pct)
    report["split"] = split
    report["old_skill"] = str(old_skill)
    report["new_skill"] = str(new_skill)
    return report
