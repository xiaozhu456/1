#!/usr/bin/env python3
"""Zero-dependency CLI bridge between asset_graph and downstream AI / loop_pentest workflows.

Usage:
  AG_TOKEN=<token> python scripts/handoff_bridge.py pull --base http://192.168.8.134:8080 --project <id> --limit 15 --compact --out bundle.json
  AG_TOKEN=<token> python scripts/handoff_bridge.py feedback --base http://192.168.8.134:8080 --node <nid> --verdict confirmed_vuln --vuln-class idor --note "verified"
  AG_TOKEN=<token> python scripts/handoff_bridge.py batch-feedback --base http://192.168.8.134:8080 --project <id> --file verdicts.jsonl
  AG_TOKEN=<token> python scripts/handoff_bridge.py stats --base http://192.168.8.134:8080 --project <id>
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def _http_json(method: str, url: str, token: str, payload: dict[str, Any] | None = None, timeout: float = 30.0) -> Any:
    headers = {"Accept": "application/json", "User-Agent": "asset-graph-handoff-bridge/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {exc.code} {url}: {body}") from exc
    except URLError as exc:
        raise RuntimeError(f"Connection error {url}: {exc}") from exc


def cmd_pull(args: argparse.Namespace) -> int:
    params: dict[str, Any] = {
        "limit": args.limit,
        "min_score": args.min_score,
        "compact": "true" if args.compact else "false",
        "exclude_false_positive": "false" if args.include_fp else "true",
    }
    if args.pattern:
        params["pattern"] = args.pattern
    base = args.base.rstrip("/")
    url = f"{base}/api/v1/projects/{args.project}/ai-handoff-bundle?{urlencode(params)}"
    token = args.token or os.environ.get("AG_TOKEN", "")
    data = _http_json("GET", url, token, timeout=args.timeout)
    text = json.dumps(data, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"wrote {data.get('target_count', 0)} targets ({len(text)} bytes) to {out_path}")
    else:
        print(text)
    return 0


def cmd_feedback(args: argparse.Namespace) -> int:
    base = args.base.rstrip("/")
    url = f"{base}/api/v1/nodes/{args.node}/verification-feedback"
    token = args.token or os.environ.get("AG_TOKEN", "")
    payload = {
        "verdict": args.verdict,
        "vuln_class": args.vuln_class or "",
        "note": args.note or "",
        "source": args.source or "handoff_bridge",
    }
    res = _http_json("POST", url, token, payload=payload, timeout=args.timeout)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


VALID_VERDICTS = ("confirmed_vuln", "false_positive", "needs_recheck")


def _load_feedback_records(file_path: Path) -> list[dict[str, Any]]:
    raw = file_path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("JSON feedback file must be a list of objects")
        records = data
    else:
        records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    out: list[dict[str, Any]] = []
    for idx, rec in enumerate(records, start=1):
        if not isinstance(rec, dict):
            raise ValueError(f"record #{idx} must be a JSON object")
        nid = str(rec.get("node_id") or rec.get("id") or "").strip()
        verdict = str(rec.get("verdict") or "").strip()
        if not nid:
            raise ValueError(f"record #{idx} missing node_id")
        if verdict not in VALID_VERDICTS:
            raise ValueError(f"record #{idx} invalid verdict {verdict!r}; expected one of {VALID_VERDICTS}")
        out.append({
            "node_id": nid,
            "verdict": verdict,
            "vuln_class": str(rec.get("vuln_class") or ""),
            "evidence_ref": str(rec.get("evidence_ref") or ""),
            "source": str(rec.get("source") or "handoff_bridge"),
            "note": str(rec.get("note") or ""),
        })
    return out


def cmd_batch_feedback(args: argparse.Namespace) -> int:
    records = _load_feedback_records(Path(args.file))
    if not records:
        print(json.dumps({"updated": 0, "skipped": [], "message": "empty input"}, ensure_ascii=False))
        return 0
    base = args.base.rstrip("/")
    url = f"{base}/api/v1/projects/{args.project}/verification-feedback/batch"
    token = args.token or os.environ.get("AG_TOKEN", "")
    total_updated = 0
    all_skipped: list[dict[str, Any]] = []
    recorrelate_queued = False
    for i in range(0, len(records), 100):
        chunk = records[i : i + 100]
        res = _http_json("POST", url, token, payload={"items": chunk}, timeout=args.timeout)
        total_updated += int(res.get("updated") or 0)
        all_skipped.extend(res.get("skipped") or [])
        recorrelate_queued = recorrelate_queued or bool(res.get("recorrelate_queued"))
    print(json.dumps({
        "project_id": args.project,
        "submitted": len(records),
        "updated": total_updated,
        "failed": len(all_skipped),
        "skipped": all_skipped,
        "recorrelate_queued": recorrelate_queued,
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    base = args.base.rstrip("/")
    url = f"{base}/api/v1/projects/{args.project}/expansion-funnel"
    token = args.token or os.environ.get("AG_TOKEN", "")
    fn = _http_json("GET", url, token, timeout=args.timeout)
    if args.json:
        print(json.dumps(fn, ensure_ascii=False, indent=2))
        return 0
    fb = fn.get("feedback_stats") or {}
    summary = {
        "project_id": args.project,
        "alive_reps": fn.get("alive_reps", 0),
        "js_coverage_pct": fn.get("js_coverage_pct", 0.0),
        "spa_rendered_count": fn.get("spa_rendered_count", 0),
        "spa_xhr_endpoints": fn.get("spa_xhr_endpoints", 0),
        "attack_paths_total": fn.get("attack_paths_total", 0),
        "paths_per_100_reqs": fn.get("paths_per_100_reqs", 0.0),
        "noise_reduction_pct": fn.get("noise_reduction_pct", 0.0),
        "ai_waste_avoided_pct": fn.get("ai_waste_avoided_pct", 0.0),
        "feedback_stats": fb,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="asset_graph <-> AI/loop_pentest zero-dependency handoff CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pull = sub.add_parser("pull", help="Fetch ranked AI handoff bundle JSON")
    p_pull.add_argument("--base", required=True, help="Workbench base URL, e.g. http://192.168.8.134:8080")
    p_pull.add_argument("--project", required=True, help="Project UUID")
    p_pull.add_argument("--token", default="", help="Admin token (defaults to $AG_TOKEN)")
    p_pull.add_argument("--limit", type=int, default=15)
    p_pull.add_argument("--min-score", type=int, default=0)
    p_pull.add_argument("--pattern", default="")
    p_pull.add_argument("--compact", action="store_true", help="Request compact ~2-3KB/target context packs")
    p_pull.add_argument("--include-fp", action="store_true", help="Include nodes previously marked false_positive")
    p_pull.add_argument("--out", default="", help="Output file path (prints stdout if omitted)")
    p_pull.add_argument("--timeout", type=float, default=30.0)
    p_pull.set_defaults(func=cmd_pull)

    p_fb = sub.add_parser("feedback", help="Push verification verdict back into asset_graph")
    p_fb.add_argument("--base", required=True)
    p_fb.add_argument("--node", required=True, help="Service node UUID")
    p_fb.add_argument("--token", default="", help="Admin token (defaults to $AG_TOKEN)")
    p_fb.add_argument("--verdict", required=True, choices=VALID_VERDICTS)
    p_fb.add_argument("--vuln-class", default="")
    p_fb.add_argument("--note", default="")
    p_fb.add_argument("--source", default="handoff_bridge")
    p_fb.add_argument("--timeout", type=float, default=30.0)
    p_fb.set_defaults(func=cmd_feedback)

    p_bfb = sub.add_parser("batch-feedback", help="Batch push JSON/JSONL verification verdicts for a project")
    p_bfb.add_argument("--base", required=True)
    p_bfb.add_argument("--project", required=True, help="Project UUID")
    p_bfb.add_argument("--file", required=True, help="JSON array or JSONL file of verdicts")
    p_bfb.add_argument("--token", default="", help="Admin token (defaults to $AG_TOKEN)")
    p_bfb.add_argument("--timeout", type=float, default=60.0)
    p_bfb.set_defaults(func=cmd_batch_feedback)

    p_st = sub.add_parser("stats", help="Show expansion funnel efficiency and verification feedback stats")
    p_st.add_argument("--base", required=True)
    p_st.add_argument("--project", required=True, help="Project UUID")
    p_st.add_argument("--token", default="", help="Admin token (defaults to $AG_TOKEN)")
    p_st.add_argument("--json", action="store_true", help="Print full expansion-funnel payload")
    p_st.add_argument("--timeout", type=float, default=30.0)
    p_st.set_defaults(func=cmd_stats)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
