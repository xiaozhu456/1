#!/usr/bin/env python3
"""Zero-dependency CLI bridge between asset_graph and downstream AI / loop_pentest workflows.

Usage:
  AG_TOKEN=<token> python scripts/handoff_bridge.py pull --base http://192.168.8.134:8080 --project <id> --limit 15 --compact --out bundle.json
  AG_TOKEN=<token> python scripts/handoff_bridge.py feedback --base http://192.168.8.134:8080 --node <nid> --verdict confirmed_vuln --vuln-class idor --note "verified"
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
    p_fb.add_argument("--verdict", required=True, choices=("confirmed_vuln", "false_positive", "inconclusive"))
    p_fb.add_argument("--vuln-class", default="")
    p_fb.add_argument("--note", default="")
    p_fb.add_argument("--source", default="handoff_bridge")
    p_fb.add_argument("--timeout", type=float, default=30.0)
    p_fb.set_defaults(func=cmd_feedback)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
