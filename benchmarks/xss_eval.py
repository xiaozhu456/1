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
from loop_pentest.traffic import SessionVault
from loop_pentest.verifiers.registry import resolve_skill_paths
from loop_pentest.verifiers.xss_verifier import XssVerifier

from .xss_lab import XssCase, XssLabServer, cases_for_split
from .eval_gate import compare_evals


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
        vault = SessionVault()
        if split == "realworld":
            vault.register("rw-admin", cookies={"rw_session": "rw-admin-token"})
        gateway = GuardrailGateway(
            ScopePolicy(allowed_hosts=("127.0.0.1",), max_qps=1000),
            UrllibTransport(timeout_seconds=5.0),
            session_vault=vault,
        )
        with XssVerifier(timeout_ms=timeout_ms) as verifier:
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
) -> tuple[str, str, str]:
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
    return resolved, param, raw_path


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
    concurrency: int = 1,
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
                alias = lab.alias_for_case(case.case_id)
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
                        role=case.session_id or "anonymous",
                    )
                )

            runtime = runtime_override
            if runtime is None and runtime_factory is not None:
                runtime = runtime_factory(lab)

            vault = SessionVault()
            if split == "realworld":
                vault.register("rw-admin", cookies={"rw_session": "rw-admin-token"})

            config = PentestJobConfig(
                issue_dir=resolved_job_dir,
                samples=samples,
                schedule=effective_schedule,
                allowed_hosts=("127.0.0.1",),
                session_vault=vault if vault.session_ids else None,
                profile=profile,
                skill_paths=(str(staged_skill),),
                run_mode=run_mode,
                max_budget_tokens=max_budget_tokens,
                max_rounds_per_sample=max_rounds_per_sample,
                max_seconds_per_sample=max_seconds_per_sample,
                concurrency=max(1, int(concurrency)),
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
                resolved_path, param, raw_path = _extract_finding_path_and_param(finding, lab)
                alias_case_id = lab.resolve_case_alias(raw_path)
                matched = None
                if alias_case_id:
                    candidate = next((c for c in cases if c.case_id == alias_case_id), None)
                    if candidate is not None and (
                        not param
                        or not candidate.parameter
                        or candidate.parameter.lower() == param.lower()
                    ):
                        matched = candidate
                else:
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
    confirmed = {"confirmed", "confirmed_non_dom"}
    expectations = dict(old_runs[0].get("case_expectations") or new_runs[0].get("case_expectations") or {})
    old_cases = old_sum.pop("_case_statuses")
    new_cases = new_sum.pop("_case_statuses")
    stable_old_tp_lost = sorted(
        cid
        for cid, statuses in old_cases.items()
        if (expectations.get(cid) in (None, "confirmed"))
        and all(s in confirmed for s in statuses)
        and not any(s in confirmed for s in new_cases.get(cid, []))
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


def compare_skills(
    old_skill: str | Path,
    new_skill: str | Path,
    *,
    split: str = "regression",
    repeats: int = 2,
    profile: str = "xss",
    run_mode: str = "pure-blackbox",
    models: str | None = None,
    max_budget_tokens: int = 0,
    max_rounds_per_sample: int = 0,
    max_seconds_per_sample: float = 0.0,
    concurrency: int = 1,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run controlled repeated live evaluations varying only SKILL.md."""
    rep = max(1, int(repeats))
    old_runs = [
        run_live_eval(
            split,
            skill_path=old_skill,
            profile=profile,
            run_mode=run_mode,
            models=models,
            max_budget_tokens=max_budget_tokens,
            max_rounds_per_sample=max_rounds_per_sample,
            max_seconds_per_sample=max_seconds_per_sample,
            concurrency=concurrency,
            dry_run=dry_run,
        )
        for _ in range(rep)
    ]
    new_runs = [
        run_live_eval(
            split,
            skill_path=new_skill,
            profile=profile,
            run_mode=run_mode,
            models=models,
            max_budget_tokens=max_budget_tokens,
            max_rounds_per_sample=max_rounds_per_sample,
            max_seconds_per_sample=max_seconds_per_sample,
            concurrency=concurrency,
            dry_run=dry_run,
        )
        for _ in range(rep)
    ]
    if dry_run:
        return {"dry_run": True, "repeats": rep, "old_skill": str(old_skill), "new_skill": str(new_skill)}
    report = summarize_skill_ab(old_runs, new_runs)
    report["split"] = split
    report["old_skill"] = str(old_skill)
    report["new_skill"] = str(new_skill)
    return report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="XSS paired lab evaluation and RSI gate")
    parser.add_argument("--mode", choices=("verifier", "live"), default="verifier")
    parser.add_argument("--split", choices=("regression", "holdout", "stored", "realworld"), default="regression")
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
    parser.add_argument("--concurrency", type=int, default=1, help="Parallel worker count for live mode")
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
    if args.compare_skills:
        old_skill, new_skill = args.compare_skills
        report = compare_skills(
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
        if args.out and not args.dry_run:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
        return 0 if args.dry_run or report["passed"] else 1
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
                concurrency=args.concurrency,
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

