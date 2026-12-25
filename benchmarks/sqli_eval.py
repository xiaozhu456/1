"""SQLi paired lab deterministic verifier evaluation and shared RSI compare gate."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport
from loop_pentest.verifiers.sqli_verifier import SqliVerifier

from .eval_gate import compare_evals
from .sqli_lab import SqliLabServer, cases_for_split


_CONFIRMED = {"confirmed", "confirmed_non_dom"}


def run_verifier_eval(split: str = "regression") -> dict[str, Any]:
    """Score the deterministic SQLi verifier against the paired lab split."""
    started = time.monotonic()
    cases = cases_for_split(split)
    case_results: dict[str, str] = {}
    case_expectations: dict[str, str] = {}
    case_details: dict[str, dict[str, Any]] = {}
    tp = fn = fp = tn = unresolved = 0

    with SqliLabServer() as lab:
        gateway = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
        )
        verifier = SqliVerifier()
        for case in cases:
            result = verifier.verify(
                case.to_finding(lab.base_url),
                {lab.base_url},
                requester=gateway,
                allowed_hosts=("127.0.0.1",),
            )
            case_results[case.case_id] = result.status
            case_details[case.case_id] = {
                "status": result.status,
                "layer": result.layer,
                "block_layer": result.block_layer,
                "reason": result.reason,
                "canary": result.canary,
                "control_triggered": result.control_triggered,
                "payload_triggered": result.payload_triggered,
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
        "profile": "sqli",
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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SQLi paired lab evaluation and RSI gate")
    parser.add_argument("--mode", choices=("verifier",), default="verifier")
    parser.add_argument("--split", choices=("regression",), default="regression")
    parser.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"), help="Compare two eval JSON files")
    parser.add_argument("--allow-neutral-refactor", action="store_true")
    parser.add_argument("--out", help="Write evaluation JSON to this path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.compare:
        old_path, new_path = args.compare
        old = json.loads(Path(old_path).read_text(encoding="utf-8"))
        new = json.loads(Path(new_path).read_text(encoding="utf-8"))
        report = compare_evals(old, new, allow_neutral_refactor=args.allow_neutral_refactor)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 1

    result = run_verifier_eval(args.split)
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if result["fn"] == 0 and result["fp"] == 0 and result["unresolved"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
