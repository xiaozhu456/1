"""Shared AND-gate comparison for vulnerability plugin RSI evaluations."""

from __future__ import annotations

from typing import Any

_CONFIRMED = {"confirmed", "confirmed_non_dom"}


def compare_evals(
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    allow_neutral_refactor: bool = False,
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
    token_reduction_pct = 0.0
    token_improved = False
    if (
        isinstance(old_tokens, (int, float))
        and isinstance(new_tokens, (int, float))
        and old_tokens > 0
        and new_tokens >= 0
        and new_tp == old_tp
        and new_fp == old_fp
    ):
        token_reduction_pct = round((old_tokens - new_tokens) / old_tokens * 100.0, 2)
        token_improved = new_tokens <= old_tokens * 0.85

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
        "old_tp": old_tp,
        "new_tp": new_tp,
        "old_fp": old_fp,
        "new_fp": new_fp,
        "old_tp_lost": old_tp_lost,
        "lost_case_ids": lost_case_ids,
        "improvements": improvements,
        "token_reduction_pct": token_reduction_pct,
        "allow_neutral_refactor": allow_neutral_refactor,
        "reasons": reasons,
    }
