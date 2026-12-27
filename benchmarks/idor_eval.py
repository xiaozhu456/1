"""IDOR / broken-authz paired lab evaluation and RSI gate (thin wrapper over eval_runner)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from loop_pentest.traffic import SessionVault
from loop_pentest.verifiers.idor_verifier import IdorVerifier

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
from .idor_lab import IdorLabServer, cases_for_split
from .multi_role_lab import ADMIN_TOKEN, MEMBER_TOKEN


def _build_idor_vault(_split: str) -> SessionVault:
    vault = SessionVault()
    vault.register("member", headers={"Authorization": MEMBER_TOKEN})
    vault.register("admin", headers={"Authorization": ADMIN_TOKEN})
    return vault


IDOR_SUITE = EvalSuiteSpec(
    profile="idor",
    description="IDOR / broken-authz paired lab evaluation and RSI gate",
    splits=("regression", "holdout", "all"),
    cases_for_split=cases_for_split,
    lab_factory=IdorLabServer,
    verifier_factory=IdorVerifier,
    build_vault=_build_idor_vault,
    live_blind=False,
    default_round_timeout_seconds=90.0,
)


def run_verifier_eval(split: str = "regression") -> dict[str, Any]:
    return run_suite_verifier_eval(IDOR_SUITE, split)


def run_live_eval(split: str = "regression", **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("profile", "idor")
    return run_suite_live_eval(IDOR_SUITE, split, **kwargs)


def compare_skills(old_skill: str | Path, new_skill: str | Path, **kwargs: Any) -> dict[str, Any]:
    return compare_skills_with_runner(run_live_eval, old_skill, new_skill, **kwargs)


def build_arg_parser():
    return build_suite_arg_parser(IDOR_SUITE)


def main(argv: list[str] | None = None) -> int:
    return run_suite_main(
        IDOR_SUITE,
        argv,
        live_runner=run_live_eval,
        compare_runner=compare_skills,
        verifier_runner=run_verifier_eval,
    )


__all__ = [
    "DEFAULT_LIVE_MODELS",
    "IDOR_SUITE",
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
