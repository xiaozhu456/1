"""Shared AND-gate comparison for vulnerability plugin RSI evaluations."""

from __future__ import annotations

from typing import Any

_CONFIRMED = {"confirmed", "confirmed_non_dom"}


def _case_count(eval_data: dict[str, Any]) -> int:
    results = eval_data.get("case_results")
    if isinstance(results, dict) and results:
        return len(results)
    return int(eval_data.get("tp") or 0) + int(eval_data.get("fn") or 0) + int(eval_data.get("fp") or 0) + int(eval_data.get("tn") or 0)


def _uncached_plus_out(eval_data: dict[str, Any]) -> float | None:
    cost = (eval_data.get("job_summary") or {}).get("cost") if isinstance(eval_data.get("job_summary"), dict) else None
    if not isinstance(cost, dict):
        return None
    if "worker_uncached_in" not in cost and "worker_out" not in cost:
        return None
    return float(cost.get("worker_uncached_in") or 0) + float(cost.get("worker_out") or 0)


def _infer_change_scope(old: dict[str, Any], new: dict[str, Any], explicit: str | None) -> str:
    if explicit in ("code", "skill", "mixed"):
        return explicit
    old_sha = str(old.get("skill_sha256") or "")
    new_sha = str(new.get("skill_sha256") or "")
    if old_sha and new_sha:
        return "skill" if old_sha != new_sha else "code"
    return "unknown"


def compare_evals(
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    allow_neutral_refactor: bool = False,
    change_scope: str | None = None,
) -> dict[str, Any]:
    """AND-gate: no old confirmed true positive lost, no new FP, and real improvement."""
    old_tp = int(old.get("tp") or 0)
    new_tp = int(new.get("tp") or 0)
    old_fp = int(old.get("fp") or 0)
    new_fp = int(new.get("fp") or 0)
    old_results = dict(old.get("case_results") or {})
    new_results = dict(new.get("case_results") or {})
    expectations = dict(old.get("case_expectations") or new.get("case_expectations") or {})

    lost_case_ids: list[str] = []
    for case_id, old_status in old_results.items():
        if old_status not in _CONFIRMED:
            continue
        expected = expectations.get(case_id)
        if expected is not None and expected != "confirmed":
            continue
        if new_results.get(case_id) not in _CONFIRMED:
            lost_case_ids.append(case_id)
    old_tp_lost = len(lost_case_ids)

    old_tokens = old.get("total_tokens_incl_cache")
    new_tokens = new.get("total_tokens_incl_cache")
    old_n = _case_count(old)
    new_n = _case_count(new)
    token_reduction_pct = 0.0
    token_per_case_delta_pct = 0.0
    uncached_out_per_case_delta_pct = 0.0
    token_improved = False
    if (
        isinstance(old_tokens, (int, float))
        and isinstance(new_tokens, (int, float))
        and old_tokens > 0
        and new_tokens >= 0
    ):
        if old_n > 0 and new_n > 0:
            old_pc = old_tokens / old_n
            new_pc = new_tokens / new_n
            token_per_case_delta_pct = round((new_pc - old_pc) / old_pc * 100.0, 2)
        if new_tp == old_tp and new_fp == old_fp:
            token_reduction_pct = round((old_tokens - new_tokens) / old_tokens * 100.0, 2)
            token_improved = new_tokens <= old_tokens * 0.85
    old_uo = _uncached_plus_out(old)
    new_uo = _uncached_plus_out(new)
    if old_uo and new_uo is not None and old_n > 0 and new_n > 0:
        old_uo_pc = old_uo / old_n
        new_uo_pc = new_uo / new_n
        uncached_out_per_case_delta_pct = round((new_uo_pc - old_uo_pc) / old_uo_pc * 100.0, 2)

    old_lines = old.get("skill_lines")
    new_lines = new.get("skill_lines")
    neutral_refactor = bool(
        allow_neutral_refactor
        and isinstance(old_lines, int)
        and isinstance(new_lines, int)
        and new_lines < old_lines
        and new_tp >= old_tp
        and new_fp <= old_fp
    )
    improvements = {
        "recall": new_tp > old_tp,
        "fewer_false_positives": new_fp < old_fp,
        "tokens_reduced_15pct": token_improved,
        "neutral_refactor": neutral_refactor,
    }
    reasons: list[str] = []
    if old_tp_lost > 0:
        reasons.append("old_tp_lost>0")
    if new_fp > old_fp:
        reasons.append("new_fp>old_fp")
    if not any(improvements.values()):
        reasons.append("no_measurable_improvement")
    passed = not reasons
    return {
        "passed": passed,
        "change_scope": _infer_change_scope(old, new, change_scope),
        "old_tp": old_tp,
        "new_tp": new_tp,
        "old_fp": old_fp,
        "new_fp": new_fp,
        "old_tp_lost": old_tp_lost,
        "lost_case_ids": lost_case_ids,
        "improvements": improvements,
        "token_reduction_pct": token_reduction_pct,
        "token_per_case_delta_pct": token_per_case_delta_pct,
        "uncached_out_per_case_delta_pct": uncached_out_per_case_delta_pct,
        "allow_neutral_refactor": allow_neutral_refactor,
        "reasons": reasons,
    }
