"""XSS paired evaluation and RSI comparison gate (thin wrapper over eval_runner)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from loop_pentest.traffic import SessionVault
from loop_pentest.verifiers.xss_verifier import XssVerifier

from .eval_runner import (
    DEFAULT_LIVE_MODELS,
    EvalSuiteSpec,
    _summarize_runs,
    build_suite_arg_parser,
    compare_evals,
    compare_skills_with_runner,
    run_suite_live_eval,
    run_suite_main,
    run_suite_verifier_eval,
    summarize_skill_ab,
)
from .xss_lab import XssLabServer, cases_for_split


def _build_xss_vault(split: str) -> SessionVault:
    vault = SessionVault()
    if split == "realworld":
        vault.register("rw-admin", cookies={"rw_session": "rw-admin-token"})
    return vault


XSS_SUITE = EvalSuiteSpec(
    profile="xss",
    description="XSS paired lab evaluation and RSI gate",
    splits=("regression", "holdout", "stored", "realworld"),
    cases_for_split=cases_for_split,
    lab_factory=XssLabServer,
    verifier_factory=XssVerifier,
    build_vault=_build_xss_vault,
    extra_verifier_details=lambda result, elapsed: {
        "csp_violations": list(result.csp_violations),
        "elapsed_seconds": elapsed,
    },
    live_blind=True,
    default_round_timeout_seconds=90.0,
    include_timeout_ms_flag=True,
    include_profile_in_verifier=False,
)


def run_verifier_eval(split: str = "regression", *, timeout_ms: int = 8000) -> dict[str, Any]:
    return run_suite_verifier_eval(XSS_SUITE, split, timeout_ms=timeout_ms)


def run_live_eval(split: str = "regression", **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("profile", "xss")
    return run_suite_live_eval(XSS_SUITE, split, **kwargs)


def compare_skills(old_skill: str | Path, new_skill: str | Path, **kwargs: Any) -> dict[str, Any]:
    return compare_skills_with_runner(run_live_eval, old_skill, new_skill, **kwargs)


def build_arg_parser():
    return build_suite_arg_parser(XSS_SUITE)


def main(argv: list[str] | None = None) -> int:
    return run_suite_main(
        XSS_SUITE,
        argv,
        live_runner=run_live_eval,
        compare_runner=compare_skills,
        verifier_runner=run_verifier_eval,
    )


__all__ = [
    "DEFAULT_LIVE_MODELS",
    "XSS_SUITE",
    "build_arg_parser",
    "compare_evals",
    "compare_skills",
    "main",
    "run_live_eval",
    "run_verifier_eval",
    "summarize_skill_ab",
]

if __name__ == "__main__":
    raise SystemExit(main())
