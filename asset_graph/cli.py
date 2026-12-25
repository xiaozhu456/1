"""CLI entrypoint (`assetctl` / `python -m asset_graph`) following Chapter 5 exit-code contract."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .db.sqlite_store import SQLiteAssetStore
from .export import diff_stores, export_csv, export_graph_json, export_loop_samples, export_report_md
from .guardrail import AssetScopeGuard
from .ingest import SUPPORTED_IMPORT_FORMATS, load_seeds, preview_seed_scopes
from .rules import DEFAULT_RULES_PATH, RuleValidationError, SignatureRuleEngine
from .runner import AssetGraphRunner, load_scope_config

_DEFAULT_SCOPE_TEMPLATE = {
    "project": "demo-src",
    "allowed_hosts": ["*.example.internal"],
    "allowed_cidrs": [],
    "denied_hosts": [],
    "allowed_ports": [80, 443, 8080, 8443],
    "allowed_methods": ["GET", "HEAD", "OPTIONS"],
    "allow_private_ips": False,
    "verify_tls": True,
    "expires_at": "2027-12-31T23:59:59Z",
    "max_qps": 5,
    "max_requests_per_service": 25,
    "max_total_requests": 500,
    "max_depth": 2,
    "max_js_files_per_service": 15,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="assetctl", description="asset_graph Phase 1 CLI")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON to stdout")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_init = sub.add_parser("init", help="Initialize run dir with scope.json and seeds.txt templates")
    sp_init.add_argument("--out", required=True)

    sp_run = sub.add_parser("run", help="Run BFS asset expansion from seeds file")
    sp_run.add_argument("--seeds", required=True)
    sp_run.add_argument("--scope", required=True)
    sp_run.add_argument("--out", required=True)
    sp_run.add_argument("--format", default="auto", choices=SUPPORTED_IMPORT_FORMATS)
    sp_run.add_argument("--dry-run", action="store_true")

    sp_jsd = sub.add_parser("js-diff", help="Show latest JS snapshot diff for a JS node")
    sp_jsd.add_argument("--out", required=True)
    sp_jsd.add_argument("--node", required=True)

    sp_res = sub.add_parser("resume", help="Resume an interrupted run from SQLite frontier")
    sp_res.add_argument("--scope", required=True)
    sp_res.add_argument("--out", required=True)
    sp_res.add_argument("--run-id")

    sp_exp = sub.add_parser("export", help="Re-export report/graph/csv/loop_samples from state.db")
    sp_exp.add_argument("--out", required=True)
    sp_exp.add_argument("--project", required=True)
    sp_exp.add_argument("--format", default="all", choices=("all", "report", "json", "csv", "loop_samples"))
    sp_exp.add_argument("--min-score", type=int, default=0)

    sp_diff = sub.add_parser("diff", help="Diff two state.db snapshots")
    sp_diff.add_argument("--old", required=True)
    sp_diff.add_argument("--new", required=True)
    sp_diff.add_argument("--project", required=True)

    sp_rv = sub.add_parser("rules-validate", help="Validate signatures.yaml schema & embedded tests")
    sp_rv.add_argument("--file", default=str(DEFAULT_RULES_PATH))

    sp_gc = sub.add_parser("gc-raw", help="Garbage-collect expired unpinned raw blobs")
    sp_gc.add_argument("--out", required=True)
    sp_gc.add_argument("--dry-run", action="store_true")
    return p


def _emit(payload: object, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if isinstance(payload, dict):
            for k, v in payload.items():
                print(f"{k}: {v}")
        else:
            print(payload)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "init":
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / "scope.json").write_text(json.dumps(_DEFAULT_SCOPE_TEMPLATE, indent=2), encoding="utf-8")
            (out / "seeds.txt").write_text("# Add one domain, URL, or IP per line\n", encoding="utf-8")
            _emit({"status": "initialized", "out": str(out)}, args.json)
            return 0

        if args.cmd == "rules-validate":
            eng = SignatureRuleEngine.load_file(args.file, run_tests=True)
            _emit({"status": "ok", "version": eng.version, "rules": len(eng.rules)}, args.json)
            return 0

        if args.cmd == "run":
            cfg = load_scope_config(args.scope)
            if args.dry_run:
                seeds = load_seeds(args.seeds, fmt=args.format)
                counts = preview_seed_scopes(seeds, AssetScopeGuard(cfg))
                _emit({"dry_run": True, "total_seeds": len(seeds), **counts}, args.json)
                return 0
            runner = AssetGraphRunner(cfg, args.out)
            try:
                res = runner.run_seeds(args.seeds, fmt=args.format)
            finally:
                runner.close()
            _emit(res, args.json)
            if res["status"] == "blocked_scope":
                return 3
            if res["status"] == "cancelled":
                return 130
            return 0

        if args.cmd == "resume":
            cfg = load_scope_config(args.scope)
            runner = AssetGraphRunner(cfg, args.out)
            try:
                res = runner.resume(args.run_id)
            finally:
                runner.close()
            _emit(res, args.json)
            return 130 if res["status"] == "cancelled" else 0

        if args.cmd == "export":
            out = Path(args.out)
            store = SQLiteAssetStore(out / "state.db")
            try:
                if args.format in ("all", "report"):
                    export_report_md(store, args.project, out / "report.md")
                if args.format in ("all", "json"):
                    export_graph_json(store, args.project, out / "graph.json")
                if args.format in ("all", "csv"):
                    export_csv(store, args.project, out / "assets.csv")
                if args.format in ("all", "loop_samples"):
                    export_loop_samples(store, args.project, out / "loop_samples.json", min_score=args.min_score)
            finally:
                store.close()
            _emit({"status": "exported", "out": str(out), "format": args.format}, args.json)
            return 0

        if args.cmd == "js-diff":
            out = Path(args.out)
            store = SQLiteAssetStore(out / "state.db")
            try:
                _emit(store.get_js_diff(args.node), args.json)
            finally:
                store.close()
            return 0

        if args.cmd == "diff":
            res = diff_stores(args.old, args.new, args.project)
            _emit(res, args.json)
            return 0

        if args.cmd == "gc-raw":
            out = Path(args.out)
            store = SQLiteAssetStore(out / "state.db")
            try:
                removed = store.gc_raw(dry_run=args.dry_run)
            finally:
                store.close()
            _emit({"dry_run": args.dry_run, "count": len(removed), "sha256": removed}, args.json)
            return 0

        return 2
    except RuleValidationError as exc:
        print(f"rule error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
