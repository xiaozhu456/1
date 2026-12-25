"""XSS paired evaluation and RSI comparison gate (deterministic verifier mode first)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.verifiers.xss_verifier import XssVerifier

from .xss_lab import XssLabServer, cases_for_split


_CONFIRMED = {"confirmed", "confirmed_non_dom"}


def run_verifier_eval(split: str = "regression", *, timeout_ms: int = 8000) -> dict[str, Any]:
    """Score the deterministic verifier against the selected paired lab split."""
    started = time.monotonic()
    cases = cases_for_split(split)
    case_results: dict[str, str] = {}
    case_expectations: dict[str, str] = {}
    case_details: dict[str, dict[str, Any]] = {}
    tp = fn = fp = tn = unresolved = 0

    with XssLabServer() as lab:
        gateway = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
        )
        verifier = XssVerifier(timeout_ms=timeout_ms)
        for case in cases:
            case_started = time.monotonic()
            result = verifier.verify(
                case.to_finding(lab.base_url),
                {lab.base_url},
                requester=gateway,
                allowed_hosts=("127.0.0.1",),
            )
            elapsed = round(time.monotonic() - case_started, 4)
            case_results[case.case_id] = result.status
            case_details[case.case_id] = {
                "status": result.status,
                "layer": result.layer,
                "block_layer": result.block_layer,
                "reason": result.reason,
                "canary": result.canary,
                "control_triggered": result.control_triggered,
                "payload_triggered": result.payload_triggered,
                "csp_violations": list(result.csp_violations),
                "elapsed_seconds": elapsed,
            }
            if case.vulnerable:
                case_expectations[case.case_id] = "confirmed"
                if result.status in _CONFIRMED:
                    tp += 1
                else:
                    fn += 1
            else:
                case_expectations[case.case_id] = "negative"
                if result.status in _CONFIRMED:
                    fp += 1
                elif result.status == "negative":
                    tn += 1
                else:
                    unresolved += 1

    return {
        "mode": "verifier",
        "split": split,
        "skill_path": None,
        "skill_sha256": None,
        "skill_lines": None,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "unresolved": unresolved,
        "case_results": case_results,
        "case_expectations": case_expectations,
        "case_details": case_details,
        "total_tokens_incl_cache": 0,
        "total_tokens": 0,
        "elapsed_seconds": round(time.monotonic() - started, 4),
    }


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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="XSS paired lab evaluation and RSI gate")
    parser.add_argument("--mode", choices=("verifier", "live"), default="verifier")
    parser.add_argument("--split", choices=("regression", "holdout", "stored"), default="regression")
    parser.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"), help="Compare two eval JSON files")
    parser.add_argument("--allow-neutral-refactor", action="store_true")
    parser.add_argument("--skill", help="Candidate SKILL.md for live mode (P2)")
    parser.add_argument("--out", help="Write evaluation JSON to this path")
    parser.add_argument("--timeout-ms", type=int, default=8000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.compare:
        old_path, new_path = args.compare
        old = json.loads(Path(old_path).read_text(encoding="utf-8"))
        new = json.loads(Path(new_path).read_text(encoding="utf-8"))
        report = compare_evals(
            old,
            new,
            allow_neutral_refactor=args.allow_neutral_refactor,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 1
    if args.mode == "live":
        print(
            json.dumps(
                {
                    "error": "live_mode_pending_p2",
                    "detail": "P1 provides deterministic verifier evaluation only; no live baseline has been measured.",
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 2

    result = run_verifier_eval(args.split, timeout_ms=args.timeout_ms)
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if result["fn"] == 0 and result["fp"] == 0 and result["unresolved"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

