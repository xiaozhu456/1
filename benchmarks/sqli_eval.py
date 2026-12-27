"""SQLi paired lab evaluation and RSI comparison gate (thin wrapper over eval_runner)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from loop_pentest.verifiers.sqli_verifier import SqliVerifier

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
from .sqli_lab import SqliLabServer, cases_for_split

SQLI_SUITE = EvalSuiteSpec(
    profile="sqli",
    description="SQLi paired lab evaluation and RSI gate",
    splits=("regression", "extended", "holdout", "all"),
    cases_for_split=cases_for_split,
    lab_factory=SqliLabServer,
    verifier_factory=SqliVerifier,
    live_blind=False,
    default_round_timeout_seconds=90.0,
)


def run_verifier_eval(split: str = "regression") -> dict[str, Any]:
    return run_suite_verifier_eval(SQLI_SUITE, split)


def run_live_eval(split: str = "regression", **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("profile", "sqli")
    return run_suite_live_eval(SQLI_SUITE, split, **kwargs)


def compare_skills(old_skill: str | Path, new_skill: str | Path, **kwargs: Any) -> dict[str, Any]:
    return compare_skills_with_runner(run_live_eval, old_skill, new_skill, **kwargs)


def build_arg_parser():
    return build_suite_arg_parser(SQLI_SUITE)


def main(argv: list[str] | None = None) -> int:
    return run_suite_main(
        SQLI_SUITE,
        argv,
        live_runner=run_live_eval,
        compare_runner=compare_skills,
        verifier_runner=run_verifier_eval,
    )


__all__ = [
    "DEFAULT_LIVE_MODELS",
    "SQLI_SUITE",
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
