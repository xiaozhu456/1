"""XSS paired evaluation and RSI comparison gate (verifier + live black-box mode)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, urlsplit

from loop_pentest import GuardrailGateway, ScopePolicy, UrllibTransport, run_pentest_job
from loop_pentest.cli import parse_model_schedule
from loop_pentest.engine import ModelScheduleItem
from loop_pentest.models import TrafficSample
from loop_pentest.t3_bridge import PentestJobConfig
from loop_pentest.verifiers.registry import resolve_skill_paths
from loop_pentest.verifiers.xss_verifier import XssVerifier

from .xss_lab import XssCase, XssLabServer, cases_for_split


_CONFIRMED = {"confirmed", "confirmed_non_dom"}
_REPRO_LINE_RE = re.compile(r"^\s*(?:GET|POST|PUT|PATCH|HEAD|OPTIONS|DELETE)\s+(\S+)", re.IGNORECASE)
DEFAULT_LIVE_MODELS = "pi@magpie/auto/deepseek-v4.1-flash:1"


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


def _extract_finding_path_and_param(
    finding: dict[str, Any],
    lab: XssLabServer,
) -> tuple[str, str]:
    endpoint = str(finding.get("endpoint") or "")
    raw_path = urlsplit(endpoint).path if endpoint else ""
    repro = str(finding.get("repro_request") or "")
    if not raw_path:
        match = _REPRO_LINE_RE.match(repro)
        if match:
            raw_path = urlsplit(match.group(1)).path
    resolved = lab.resolve_alias(raw_path)
    param = str(finding.get("parameter") or "")
    if not param:
        for source in (endpoint, repro):
            query = urlsplit(source).query if "?" in source else ""
            if query:
                keys = list(parse_qs(query, keep_blank_values=True).keys())
                if len(keys) == 1:
                    param = keys[0]
                    break
    return resolved, param


def _match_case(
    resolved_path: str,
    param: str,
    cases: list[XssCase],
) -> XssCase | None:
    candidates = [case for case in cases if case.endpoint == resolved_path]
    if not candidates:
        return None
    if param:
        for case in candidates:
            if not case.parameter or case.parameter.lower() == param.lower():
                return case
        return None
    return candidates[0]


def run_live_eval(
    split: str = "regression",
    *,
    skill_path: str | Path | None = None,
    profile: str | None = "xss",
    run_mode: str = "pure-blackbox",
    models: str | None = None,
    schedule: list[ModelScheduleItem] | None = None,
    runtime_override: Any | None = None,
    runtime_factory: Callable[[XssLabServer], Any] | None = None,
    max_budget_tokens: int = 0,
    max_rounds_per_sample: int = 0,
    max_seconds_per_sample: float = 0.0,
    job_dir: str | Path | None = None,
    transport: Any | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run a live black-box worker against the blind paired lab and score verified outcomes."""
    started = time.monotonic()
    cases = cases_for_split(split)
    resolved_skills = resolve_skill_paths(
        profile,
        (str(skill_path),) if skill_path else (),
    )
    if not resolved_skills:
        raise ValueError("No skill path available; pass --skill or a registered --profile")
    source_skill = Path(resolved_skills[0])
    if not source_skill.is_file():
        raise FileNotFoundError(f"Skill file not found: {source_skill}")
    skill_bytes = source_skill.read_bytes()
    skill_text = skill_bytes.decode("utf-8", errors="replace")
    skill_lines = len(skill_text.splitlines())
    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    effective_schedule = schedule or parse_model_schedule(models or DEFAULT_LIVE_MODELS)

    if dry_run:
        return {
            "mode": "live",
            "dry_run": True,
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

    temp_cm = (
        tempfile.TemporaryDirectory(prefix="xss_live_eval_") if job_dir is None else None
    )
    resolved_job_dir = Path(temp_cm.name) if temp_cm is not None else Path(job_dir)  # type: ignore[arg-type]
    forbidden = {"rsi", "benchmarks", "ground-truth", "ground_truth"}
    if {part.lower() for part in resolved_job_dir.resolve(strict=False).parts} & forbidden:
        raise ValueError("live eval job_dir must not contain rsi/benchmarks/ground-truth path parts")
    resolved_job_dir.mkdir(parents=True, exist_ok=True)
    # Copy the skill into the isolated job dir so pure-blackbox path checks never inspect rsi/.
    staged_skill = resolved_job_dir / "SKILL.md"
    staged_skill.write_bytes(skill_bytes)

    try:
        with XssLabServer(blind=True) as lab:
            samples: list[TrafficSample] = []
            for index, case in enumerate(cases, start=1):
                alias = lab.alias_for(case.endpoint)
                seed_value = quote("hello", safe="")
                url = (
                    f"{lab.base_url}{alias}?{case.parameter}={seed_value}"
                    if case.parameter
                    else f"{lab.base_url}{alias}"
                )
                samples.append(
                    TrafficSample(
                        sample_id=f"case-{index:02d}",
                        method="GET",
                        url=url,
                        role="anonymous",
                    )
                )

            runtime = runtime_override
            if runtime is None and runtime_factory is not None:
                runtime = runtime_factory(lab)

            config = PentestJobConfig(
                issue_dir=resolved_job_dir,
                samples=samples,
                schedule=effective_schedule,
                allowed_hosts=("127.0.0.1",),
                profile=profile,
                skill_paths=(str(staged_skill),),
                run_mode=run_mode,
                max_budget_tokens=max_budget_tokens,
                max_rounds_per_sample=max_rounds_per_sample,
                max_seconds_per_sample=max_seconds_per_sample,
                max_qps=1000,
                max_retries=0,
            )
            job_result = run_pentest_job(
                config,
                runtime_override=runtime,
                transport=transport,
            )

            raw_findings = json.loads(Path(job_result.findings_path).read_text(encoding="utf-8"))
            reported_by_case: dict[str, list[dict[str, Any]]] = {case.case_id: [] for case in cases}
            unmatched: list[dict[str, Any]] = []
            for finding in raw_findings:
                resolved_path, param = _extract_finding_path_and_param(finding, lab)
                matched = _match_case(resolved_path, param, cases)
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
                confirmed_hits = [h for h in hits if str(h.get("status") or "") in _CONFIRMED]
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
                            # Blind verifier rejected the worker's claim; end-to-end stays clean.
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
        return {
            "mode": "live",
            "split": split,
            "run_mode": run_mode,
            "profile": profile,
            "skill_path": str(source_skill),
            "skill_sha256": skill_sha256,
            "skill_lines": skill_lines,
            "skill_within_budget": skill_lines <= 120,
            "schedule": [{"model_id": item.model_id, "rounds": item.rounds} for item in effective_schedule],
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "unresolved": unresolved,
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
    parser.add_argument("--skill", help="Candidate SKILL.md for live mode")
    parser.add_argument("--profile", default="xss", help="Registered vulnerability profile (default: xss)")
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
    parser.add_argument("--dry-run", action="store_true", help="Print planned live eval without calling a model")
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
        try:
            result = run_live_eval(
                args.split,
                skill_path=args.skill,
                profile=args.profile,
                run_mode=args.run_mode,
                models=args.models,
                max_budget_tokens=args.max_budget_tokens,
                max_rounds_per_sample=args.max_rounds_per_sample,
                max_seconds_per_sample=args.max_seconds_per_sample,
                dry_run=args.dry_run,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(
                json.dumps(
                    {"error": "live_eval_setup_failed", "detail": str(exc)},
                    ensure_ascii=False,
                ),
                file=sys.stderr,
            )
            return 2
        rendered = json.dumps(result, ensure_ascii=False, indent=2)
        if args.out and not args.dry_run:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
        return 0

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

