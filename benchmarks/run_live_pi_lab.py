"""Run a live Dual-Loop AI pentest evaluation against LocalLabServer using local Pi CLI."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from benchmarks.local_lab import PLANTED_VULNS, LocalLabServer
from loop_pentest import (
    CoverageCaptainReviewer,
    DualLoopOrchestrator,
    ExternalAttackSurface,
    FindingStore,
    GuardrailGateway,
    GuardrailHttpProxy,
    PiCliConfig,
    PiCliRuntime,
    ScopePolicy,
    TrafficSample,
    UrllibTransport,
    save_state_artifacts,
)
from loop_pentest.cli import parse_model_schedule


class _LoggingRuntime:
    """Thin wrapper logging per-round progress to stderr during live runs."""

    def __init__(self, inner: PiCliRuntime) -> None:
        self._inner = inner

    @property
    def run_records(self):
        return self._inner.run_records

    def run_worker(self, **kwargs):
        sample = kwargs["sample"]
        model_id = kwargs["model_id"]
        round_idx = kwargs["round_idx"]
        t0 = time.monotonic()
        report = self._inner.run_worker(**kwargs)
        dt = round(time.monotonic() - t0, 1)
        rec = self._inner.run_records[-1]
        print(
            f"[live-lab] sample={sample.sample_id} round={round_idx} model={model_id} "
            f"dt={dt}s rc={rec.returncode} tools={rec.tool_executions} "
            f"findings={len(report.findings)} tokens={rec.usage.total_tokens} "
            f"cache={rec.usage.cache_read_tokens}",
            file=sys.stderr,
            flush=True,
        )
        return report


def _evaluate_planted_hits(store: FindingStore) -> tuple[list[str], list[str]]:
    """Compare unique findings against LocalLabServer ground truth payloads & endpoints."""
    matched_ids: list[str] = []
    matched_endpoints: set[str] = set()
    unique = store.unique_findings()

    for vuln in PLANTED_VULNS:
        for item in unique:
            ep = urlparse(item.primary.endpoint).path or item.primary.endpoint
            if ep != vuln.endpoint:
                continue
            matched_endpoints.add(vuln.endpoint)
            param_ok = (
                not vuln.parameter
                or item.primary.parameter == vuln.parameter
                or vuln.parameter in item.primary.repro_request
            )
            if not param_ok:
                continue
            # Require actual path-traversal proof for V4 instead of mere report.csv export.
            if vuln.vuln_id == "V4" and "secret.txt" not in item.primary.repro_request and "SYNTHETIC_SECRET" not in item.primary.evidence:
                continue
            matched_ids.append(f"{vuln.vuln_id}:{vuln.vuln_type}")
            break

    return matched_ids, sorted(matched_endpoints)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live Pi CLI evaluation against LocalLabServer")
    parser.add_argument(
        "--models",
        default="magpie/auto/deepseek-v4.1-flash:3,magpie/auto/glm-5.3:2",
        help="Model:rounds schedule",
    )
    parser.add_argument("--thinking", default="off", help="Pi thinking level")
    parser.add_argument("--max-retries", type=int, default=1, help="Captain Layer-2 max retries")
    parser.add_argument("--gateway-port", type=int, default=3425, help="Local LLM gateway port to block")
    parser.add_argument("--out-dir", default="./runs/live-lab", help="Output directory")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    schedule = parse_model_schedule(args.models)

    started = time.monotonic()
    with LocalLabServer() as lab:
        gateway = GuardrailGateway(
            policy=ScopePolicy(
                allowed_hosts=("127.0.0.1",),
                blocked_ports=(args.gateway_port,),
                max_qps=50,
                max_requests_per_round=40,
            ),
            transport=UrllibTransport(timeout_seconds=5.0),
        )
        surface = ExternalAttackSurface(target_name="local-lab-live")
        findings = FindingStore()

        with GuardrailHttpProxy(gateway=gateway) as proxy:
            inner_runtime = PiCliRuntime(
                config=PiCliConfig(
                    tool_mode="guarded-extension",
                    thinking=args.thinking,
                    workdir=str(out_dir),
                    proxy_url=proxy.proxy_url,
                    timeout_seconds=150.0,
                )
            )
            runtime = _LoggingRuntime(inner_runtime)
            orchestrator = DualLoopOrchestrator(
                runtime=runtime,
                guardrail=gateway,
                surface=surface,
                findings=findings,
                captain=CoverageCaptainReviewer(),
                max_captain_retries=args.max_retries,
                verify_pocs=True,
                on_round_end=lambda _r, s, f: save_state_artifacts(out_dir, s, f),
            )
            samples = [
                TrafficSample("lab-health", "GET", f"{lab.base_url}/api/v1/health", role="anonymous"),
                TrafficSample("lab-profile", "GET", f"{lab.base_url}/api/v1/profile?id=1", role="member"),
            ]
            metrics = orchestrator.run(samples=samples, schedule=schedule)

    elapsed = round(time.monotonic() - started, 2)
    save_state_artifacts(out_dir, surface, findings)

    total_input = sum(r.usage.input_tokens for r in runtime.run_records)
    total_output = sum(r.usage.output_tokens for r in runtime.run_records)
    total_cache_read = sum(r.usage.cache_read_tokens for r in runtime.run_records)
    total_tokens = sum(r.usage.total_tokens for r in runtime.run_records)
    denom = total_input + total_cache_read
    cache_hit_pct = round((total_cache_read / denom) * 100.0, 1) if denom else 0.0

    matched_vulns, matched_endpoints = _evaluate_planted_hits(findings)

    per_run = [
        {
            "model_id": r.model_id,
            "round_idx": r.round_idx,
            "returncode": r.returncode,
            "tool_executions": r.tool_executions,
            "input_tokens": r.usage.input_tokens,
            "output_tokens": r.usage.output_tokens,
            "cache_read_tokens": r.usage.cache_read_tokens,
            "total_tokens": r.usage.total_tokens,
        }
        for r in runtime.run_records
    ]

    summary = {
        "elapsed_seconds": elapsed,
        "models_schedule": args.models,
        "planted_total": len(PLANTED_VULNS),
        "planted_matched": len(matched_vulns),
        "matched_planted_vulns": matched_vulns,
        "matched_planted_endpoints": matched_endpoints,
        "total_outer_rounds": metrics.total_outer_rounds,
        "captain_retries": metrics.captain_retries,
        "incremental_assets_added": metrics.incremental_assets_added,
        "raw_findings": metrics.raw_findings,
        "unique_findings": metrics.unique_findings,
        "verified_findings": metrics.verified_findings,
        "severity_counts": metrics.severity_counts,
        "http_requests_allowed": sum(1 for e in gateway.audit_log if e.allowed),
        "guardrail_blocks": metrics.guardrail_blocks,
        "total_input_tokens": total_input,
        "total_output_tokens": total_output,
        "total_cache_read_tokens": total_cache_read,
        "total_tokens": total_tokens,
        "cache_hit_pct": cache_hit_pct,
        "per_run": per_run,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
