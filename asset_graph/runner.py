"""End-to-end BFS asset expansion runner implementing all 14 v2.0-lean core capabilities."""

from __future__ import annotations

import json
import signal
import threading
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import nullcontext
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from .correlate import build_correlations_and_scores, compute_seed_fanout
from .db.sqlite_store import SQLiteAssetStore
from .dedupe import cluster_services, compute_favicon_hashes, compute_skeleton_and_title, strip_dynamic_noise
from .export import export_csv, export_graph_json, export_loop_samples, export_report_md
from .extract import (
    _VENDOR_JS_URL_RE,
    detect_api_doc_platform,
    extract_html_clues,
    extract_js_clues,
    infer_sibling_endpoints,
    parse_openapi_doc,
    parse_sourcemap_intel,
    parse_sourcemap_sources,
)
from .plugins.console_harvester import harvest_console_inventory
from .plugins.meta_harvester import extract_header_clues, harvest_meta_files
from .guardrail import AssetScopeGuard
from .ingest import load_seeds
from .models import (
    DEFAULT_ALLOWED_PORTS,
    AssetCategory,
    BaselineMode,
    ChangeSeverity,
    ChangeType,
    ClueType,
    EdgeRel,
    FrontierStatus,
    LivenessTier,
    NodeKind,
    NodeLifecycle,
    ProbeKind,
    ScanDecision,
    ScanStatus,
    ScopeConfig,
    ScopeStatus,
    SeedRecord,
    infer_env_tag,
    ip_subnet_24,
    normalize_clue_key,
    normalize_domain,
    normalize_endpoint_key,
    normalize_ip,
    normalize_js_url,
    normalize_service_url,
    safe_urlsplit,
    utc_now_iso,
)
from .probe import (
    classify_service,
    decode_body,
    detect_wildcard_dns,
    fetch_http_pinned,
    is_fake_ip,
    read_tcp_banner,
    resolve_host_ips,
    run_baseline_probes,
)
from .rules import DEFAULT_RULES_PATH, SignatureRuleEngine

_OPENAPI_CANDIDATE_PATHS = (
    "/v3/api-docs",
    "/v2/api-docs",
    "/swagger-resources",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/openapi.yaml",
    "/api/doc.json",
    "/doc.html",
    "/swagger-ui.html",
)
_CONSOLE_ALERT_CATS = {
    AssetCategory.OPS_CONSOLE.value,
    AssetCategory.MONITORING_APM.value,
    AssetCategory.REGISTRY_CONFIG.value,
    AssetCategory.MQ_CONSOLE.value,
    AssetCategory.CICD.value,
    AssetCategory.DEBUG_METRICS.value,
    AssetCategory.DB_UI.value,
}


def is_node_due_for_probe(
    node: dict[str, Any],
    *,
    now: datetime | None = None,
    grace_minutes: int = 30,
) -> bool:
    """Return True if a node has no next_probe_at or its scheduled re-probe window is due (with grace)."""
    raw = str(node.get("next_probe_at") or "").strip()
    if not raw:
        return True
    try:
        ts = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        due = datetime.fromisoformat(ts)
        if due.tzinfo is None:
            due = due.replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    ref = now if now is not None else datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return due <= ref + timedelta(minutes=max(0, int(grace_minutes)))


def select_rescan_frontier_nodes(
    nodes: list[dict[str, Any]],
    *,
    mode: str = "incremental",
    allow_private_ips: bool = False,
    now: datetime | None = None,
    grace_minutes: int = 30,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Select due in-scope services and domains for rescan, honoring adaptive next_probe_at backoff in incremental mode."""
    ref = now if now is not None else datetime.now(timezone.utc)
    is_incremental = str(mode or "incremental").lower() == "incremental"
    services: list[dict[str, Any]] = []
    domains: list[dict[str, Any]] = []
    skipped = {"backoff": 0, "blocked_scope": 0, "suppressed_or_oob": 0}

    for n in nodes:
        if not n.get("in_scope") or n.get("lifecycle") == NodeLifecycle.SUPPRESSED.value:
            skipped["suppressed_or_oob"] += 1
            continue
        kind = n.get("kind")
        if kind == NodeKind.SERVICE.value:
            key = str(n.get("canonical_key") or "")
            if key.startswith("udp://"):
                continue
            if is_incremental:
                err_reason = str((n.get("props") or {}).get("error_reason") or "")
                if err_reason == "blocked_scope" and not allow_private_ips:
                    skipped["blocked_scope"] += 1
                    continue
                if not is_node_due_for_probe(n, now=ref, grace_minutes=grace_minutes):
                    skipped["backoff"] += 1
                    continue
            services.append(n)
        elif kind == NodeKind.DOMAIN.value:
            if is_incremental and not is_node_due_for_probe(n, now=ref, grace_minutes=grace_minutes):
                skipped["backoff"] += 1
                continue
            domains.append(n)

    return services, domains, skipped


def load_scope_config(path: str | Path) -> ScopeConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    policy = dict(raw.get("policy_json") or {})
    return ScopeConfig(
        project=str(raw["project"]),
        allowed_hosts=tuple(raw.get("allowed_hosts") or ()),
        allowed_cidrs=tuple(raw.get("allowed_cidrs") or ()),
        denied_hosts=tuple(raw.get("denied_hosts") or ()),
        allowed_schemes=tuple(raw.get("allowed_schemes") or ("http", "https")),
        allowed_ports=tuple(int(p) for p in raw["allowed_ports"]) if raw.get("allowed_ports") is not None else DEFAULT_ALLOWED_PORTS,
        allowed_methods=tuple(raw.get("allowed_methods") or ("GET", "HEAD", "OPTIONS")),
        allow_private_ips=bool(raw.get("allow_private_ips", False)),
        verify_tls=bool(raw.get("verify_tls", True)),
        expires_at=str(raw.get("expires_at") or "2099-12-31T23:59:59Z"),
        paused=bool(raw.get("paused", False)),
        max_qps=int(raw.get("max_qps", 10)),
        global_max_qps=int(raw.get("global_max_qps", 20)),
        per_host_max_qps=int(raw.get("per_host_max_qps", 5)),
        max_requests_per_service=int(raw.get("max_requests_per_service", 40)),
        max_total_requests=int(raw.get("max_total_requests", 8000)),
        max_depth=int(raw.get("max_depth", 2)),
        max_js_files_per_service=int(raw.get("max_js_files_per_service", 15)),
        max_redirects=int(raw.get("max_redirects", 5)),
        baseline_probe_count=int(raw.get("baseline_probe_count", 3)),
        request_timeout_sec=float(raw.get("request_timeout_sec", 5.0)),
        max_html_bytes=int(raw.get("max_html_bytes", 524288)),
        max_js_bytes=int(raw.get("max_js_bytes", 2097152)),
        max_favicon_bytes=int(raw.get("max_favicon_bytes", 65536)),
        user_agent=str(raw.get("user_agent") or "asset-graph/0.2 (authorized-inventory)"),
        raw_retention_days=int(raw.get("raw_retention_days", 30)),
        prefer_non_prod_rep=bool(raw.get("prefer_non_prod_rep", True)),
        parse_sourcemap_meta=bool(raw.get("parse_sourcemap_meta", policy.get("parse_sourcemap_meta", True))),
        enable_inferred_hints=bool(raw.get("enable_inferred_hints", policy.get("enable_inferred_hints", False))),
        check_version_coexistence=bool(raw.get("check_version_coexistence", policy.get("check_version_coexistence", True))),
        policy_json=policy,
    )


class AssetGraphRunner:
    """Executes one complete or resumed asset expansion run into SQLite + raw/ + exports."""

    def __init__(
        self,
        config: ScopeConfig,
        out_dir: str | Path,
        *,
        store: Any | None = None,
        rules_path: str | Path = DEFAULT_RULES_PATH,
        resolver: Callable[[str], list[str]] | None = None,
        stop_event: threading.Event | None = None,
        default_schemes: tuple[str, ...] = ("https", "http"),
        check_openapi: bool = True,
        check_favicon: bool = True,
        blacklist_entries: list[tuple[str, str, str]] | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        write_exports: bool = True,
        probe_concurrency: int = 10,
        incremental_mode: bool = False,
    ) -> None:
        self.config = config
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.store = store if store is not None else SQLiteAssetStore(self.out_dir / "state.db")
        self.rules = SignatureRuleEngine.load_file(rules_path, run_tests=True)
        self.resolver = resolver
        self.stop_event = stop_event or threading.Event()
        self.guard = AssetScopeGuard(config, stop_event=self.stop_event)
        self.default_schemes = default_schemes
        self.check_openapi = check_openapi
        self.check_favicon = check_favicon
        self._wildcard_cache: dict[str, tuple[bool, list[str], str]] = {}
        self._js_count_per_service: dict[str, int] = {}
        self._seed_ids: list[str] = []
        self._seed_keys: set[str] = set()
        self._version_checked: set[str] = set()
        self._on_progress = on_progress
        self._write_exports = write_exports
        self._state_lock = threading.Lock()
        self.probe_concurrency = max(1, min(int(probe_concurrency), 12))
        self.incremental_mode = bool(incremental_mode)

        for stype, sval, label in blacklist_entries or []:
            self.store.add_blacklist_entry(stype, sval, label)

    def close(self) -> None:
        self.store.close()

    def run_seeds(self, seeds_path: str | Path, fmt: str = "auto") -> dict[str, Any]:
        seeds = load_seeds(seeds_path, fmt=fmt)
        return self.run_seed_records(seeds)

    def run_seed_records(self, seeds: list[SeedRecord], *, run_id: str | None = None) -> dict[str, Any]:
        project = self.config.project
        if self.guard.is_expired():
            rid = run_id or self.store.create_scan_run(project, "full")
            self.store.update_scan_run(rid, status=ScanStatus.BLOCKED_SCOPE, error_summary="project scope expired")
            return {"run_id": rid, "status": ScanStatus.BLOCKED_SCOPE.value, "requests_used": 0}
        if self.guard.is_paused:
            rid = run_id or self.store.create_scan_run(project, "full")
            self.store.update_scan_run(rid, status=ScanStatus.BLOCKED_SCOPE, error_summary="paused")
            return {"run_id": rid, "status": ScanStatus.BLOCKED_SCOPE.value, "requests_used": 0}

        if run_id is None:
            run_id = self.store.create_scan_run(project, "full")
            for s in seeds:
                self._ingest_seed(run_id, s)
        else:
            self.store.reset_running_frontier(run_id)

        return self._drive_frontier(run_id)

    def resume(self, run_id: str | None = None) -> dict[str, Any]:
        latest = self.store.get_latest_run(self.config.project) if run_id is None else {"id": run_id}
        if not latest:
            raise ValueError(f"no scan run found for project {self.config.project}")
        return self.run_seed_records([], run_id=str(latest["id"]))

    def _ingest_seed(self, run_id: str, seed: SeedRecord) -> None:
        project = self.config.project
        is_shadow_src = seed.source in ("client_import", "wayback_import")
        if seed.kind == NodeKind.SERVICE:
            if seed.value.startswith("udp://"):
                host = str(seed.extra_props.get("host") or "")
                scope_st = self.guard.classify_host(host)
                nid, _ = self.store.upsert_node(
                    project, NodeKind.SERVICE, seed.value, protocol="udp", scope_status=scope_st,
                    source=seed.source, liveness_tier=LivenessTier.UNKNOWN,
                    asset_category=AssetCategory.UNKNOWN_EDGE, expansion_depth=0,
                    props_patch={**seed.extra_props},
                )
                self.store.add_observation(project, run_id, nid, ProbeKind.PORTSCAN_IMPORT, url=seed.value, meta=dict(seed.extra_props))
                self._seed_ids.append(nid)
                self._seed_keys.add(seed.value)
                return

            status = self.guard.classify_url(seed.value)
            svc_key, host, port, _ = normalize_service_url(seed.value)
            nid, created = self.store.upsert_node(
                project,
                NodeKind.SERVICE,
                svc_key,
                scope_status=status,
                source=seed.source,
                is_shadow_candidate=True if is_shadow_src else None,
                expansion_depth=0,
                props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host), **seed.extra_props},
            )
            if created:
                self.store.record_change(
                    project, run_id, nid, f"{run_id}:{nid}:node_added",
                    ChangeType.NODE_ADDED, ChangeSeverity.INFO,
                    f"Seed service added: {svc_key}",
                    {"source": seed.source},
                )
            if seed.source == "portscan_import":
                self.store.add_observation(project, run_id, nid, ProbeKind.PORTSCAN_IMPORT, url=svc_key, meta=dict(seed.extra_props))
            elif seed.source == "client_import":
                self.store.add_observation(project, run_id, nid, ProbeKind.CLIENT_IMPORT, url=svc_key, meta=dict(seed.extra_props))
            elif seed.source == "wayback_import":
                self.store.add_observation(project, run_id, nid, ProbeKind.WAYBACK_IMPORT, url=svc_key, meta=dict(seed.extra_props))
            if not is_shadow_src:
                self._seed_ids.append(nid)
                self._seed_keys.add(svc_key)
            fstat = FrontierStatus.PENDING if status == ScopeStatus.IN_SCOPE else FrontierStatus.SKIPPED_SCOPE
            self.store.enqueue_frontier(
                project, run_id, "service", svc_key, depth=0, priority=10,
                source_ref=seed.evidence_ref, trigger_reason=f"{seed.source}_seed", status=fstat,
            )
        elif seed.kind == NodeKind.IP:
            status = self.guard.classify_ip(seed.value)
            nid, _ = self.store.upsert_node(
                project,
                NodeKind.IP,
                seed.value,
                scope_status=status,
                source=seed.source,
                expansion_depth=0,
                props_patch={"subnet_24": ip_subnet_24(seed.value), **seed.extra_props},
            )
            self._seed_ids.append(nid)
            self._seed_keys.add(seed.value)
            if seed.source != "portscan_import":
                fstat = FrontierStatus.PENDING if status == ScopeStatus.IN_SCOPE else FrontierStatus.SKIPPED_SCOPE
                self.store.enqueue_frontier(
                    project, run_id, "domain", seed.value, depth=0, priority=5,
                    source_ref=seed.evidence_ref, trigger_reason=f"{seed.source}_seed", status=fstat,
                )
        else:
            status = self.guard.classify_host(seed.value)
            nid, _ = self.store.upsert_node(
                project,
                NodeKind.DOMAIN,
                seed.value,
                scope_status=status,
                source=seed.source,
                expansion_depth=0,
                props_patch={"env_tag": infer_env_tag(seed.value), **seed.extra_props},
            )
            self._seed_ids.append(nid)
            self._seed_keys.add(seed.value)
            fstat = FrontierStatus.PENDING if status == ScopeStatus.IN_SCOPE else FrontierStatus.SKIPPED_SCOPE
            self.store.enqueue_frontier(
                project, run_id, "domain", seed.value, depth=0, priority=8,
                source_ref=seed.evidence_ref, trigger_reason=f"{seed.source}_seed", status=fstat,
            )

    def _drive_frontier(self, run_id: str) -> dict[str, Any]:
        project = self.config.project
        self.store.update_scan_run(run_id, status=ScanStatus.RUNNING, started_at=utc_now_iso())

        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
        is_main = threading.current_thread() is threading.main_thread()

        def _handle_stop(_signum: int, _frame: Any) -> None:
            self.stop_event.set()

        if is_main:
            signal.signal(signal.SIGINT, _handle_stop)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, _handle_stop)

        had_core_failures = False
        core_failures = 0
        secondary_failures = 0
        failure_samples: list[str] = []
        secondary_failure_samples: list[str] = []
        cancelled = False
        processed = 0
        workers = self.probe_concurrency if hasattr(self.store, "_session") else 1
        _SECONDARY_KINDS = {"js_asset", "sourcemap"}

        def _exec_item(item: dict[str, Any]) -> tuple[bool, bool, str, str, int]:
            kind = item["target_kind"]
            key = item["target_key"]
            depth = int(item["depth"])
            if depth > self.config.max_depth:
                self.store.mark_frontier(item["id"], FrontierStatus.SKIPPED_BUDGET, "max_depth exceeded")
                return False, False, kind, key, depth
            try:
                if kind == "domain":
                    self._process_domain(run_id, key, depth)
                elif kind == "service":
                    self._process_service(run_id, key, depth)
                elif kind == "js_asset":
                    self._process_js_asset(run_id, key, depth, item["source_ref"])
                elif kind == "sourcemap":
                    self._process_sourcemap(run_id, key, item["source_ref"])
                self.store.mark_frontier(item["id"], FrontierStatus.DONE)
                return False, False, kind, key, depth
            except Exception as exc:
                self.store.mark_frontier(item["id"], FrontierStatus.FAILED_PERMANENT, str(exc))
                is_secondary = kind in _SECONDARY_KINDS
                sample = f"{kind}:{key}:{type(exc).__name__}:{str(exc)[:80]}"
                with self._state_lock:
                    if is_secondary:
                        if len(secondary_failure_samples) < 5:
                            secondary_failure_samples.append(sample)
                    else:
                        if len(failure_samples) < 5:
                            failure_samples.append(sample)
                return True, is_secondary, kind, key, depth

        def _emit_progress(kind: str, key: str, depth: int) -> None:
            if self._on_progress is not None:
                try:
                    self._on_progress(
                        {
                            "run_id": run_id,
                            "processed": processed,
                            "last_kind": kind,
                            "last_key": key,
                            "depth": depth,
                            "requests_used": self.guard.total_requests_used,
                        }
                    )
                except Exception:
                    pass

        try:
            if workers <= 1:
                while True:
                    if self.stop_event.is_set() or self.guard.is_paused:
                        cancelled = True
                        break
                    item = self.store.pop_next_frontier(run_id)
                    if item is None:
                        break
                    processed += 1
                    failed, is_secondary, kind, key, depth = _exec_item(item)
                    if failed:
                        if is_secondary:
                            secondary_failures += 1
                        else:
                            core_failures += 1
                            had_core_failures = True
                    _emit_progress(kind, key, depth)
            else:
                in_flight: set[Future[tuple[bool, bool, str, str, int]]] = set()
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    while True:
                        if self.stop_event.is_set() or self.guard.is_paused:
                            cancelled = True
                            break
                        while len(in_flight) < workers:
                            if self.stop_event.is_set() or self.guard.is_paused:
                                cancelled = True
                                break
                            item = self.store.pop_next_frontier(run_id)
                            if item is None:
                                break
                            in_flight.add(pool.submit(_exec_item, item))
                        if cancelled or not in_flight:
                            break
                        done, in_flight = wait(in_flight, timeout=0.5, return_when=FIRST_COMPLETED)
                        for fut in done:
                            processed += 1
                            try:
                                failed, is_secondary, kind, key, depth = fut.result()
                            except Exception:
                                core_failures += 1
                                had_core_failures = True
                                continue
                            if failed:
                                if is_secondary:
                                    secondary_failures += 1
                                else:
                                    core_failures += 1
                                    had_core_failures = True
                            _emit_progress(kind, key, depth)
                    if in_flight:
                        done, _ = wait(in_flight, timeout=15.0)
                        for fut in done:
                            processed += 1
                            try:
                                failed, is_secondary, kind, key, depth = fut.result()
                                if failed:
                                    if is_secondary:
                                        secondary_failures += 1
                                    else:
                                        core_failures += 1
                                        had_core_failures = True
                                _emit_progress(kind, key, depth)
                            except Exception:
                                core_failures += 1
                                had_core_failures = True
        finally:
            if is_main:
                signal.signal(signal.SIGINT, prev_sigint)
                if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
                    signal.signal(signal.SIGTERM, prev_sigterm)

        lock_cm = self.store.correlate_lock(project) if hasattr(self.store, "correlate_lock") else nullcontext()
        with lock_cm:
            self.store.clear_derived_clusters_and_edges(project)
            cluster_stats = cluster_services(self.store, project, prefer_non_prod_rep=self.config.prefer_non_prod_rep)
            corr_stats = build_correlations_and_scores(self.store, project, run_id=run_id, seed_keys=self._seed_keys)
        seed_fanout = compute_seed_fanout(self.store, project, self._seed_ids)

        stats: dict[str, Any] = {
            "processed_frontier": processed,
            "requests_used": self.guard.total_requests_used,
            "core_failures": core_failures,
            "secondary_failures": secondary_failures,
            **cluster_stats,
            **corr_stats,
        }
        if secondary_failure_samples:
            stats["secondary_failure_samples"] = secondary_failure_samples
        final_status = ScanStatus.CANCELLED if cancelled else (ScanStatus.PARTIAL_FAILED if had_core_failures else ScanStatus.COMPLETED)
        err_summary = "; ".join(failure_samples[:5]) if final_status == ScanStatus.PARTIAL_FAILED else ""
        if final_status == ScanStatus.PARTIAL_FAILED and not err_summary:
            err_summary = "one or more frontier items failed without exception details"
        self.store.update_scan_run(
            run_id,
            status=final_status,
            stats=stats,
            seed_fanout=seed_fanout,
            requests_used=self.guard.total_requests_used,
            error_summary=err_summary[:800] if err_summary else None,
            finished_at=utc_now_iso(),
        )
        if cancelled:
            self.store.reset_running_frontier(run_id)

        if self._write_exports:
            export_report_md(self.store, project, self.out_dir / "report.md")
            export_graph_json(self.store, project, self.out_dir / "graph.json")
            export_csv(self.store, project, self.out_dir / "assets.csv")
            export_loop_samples(self.store, project, self.out_dir / "loop_samples.json")
        if self._on_progress is not None:
            try:
                self._on_progress({"run_id": run_id, "status": final_status.value, "done": True, **stats})
            except Exception:
                pass
        return {"run_id": run_id, "status": final_status.value, "seed_fanout": seed_fanout, **stats}

    def _enqueue_clue_host(
        self,
        run_id: str,
        src_node_id: str,
        raw_host: str,
        rel: EdgeRel,
        source: str,
        evidence_ref: str,
        depth: int,
        trigger_reason: str = "clue_host_expand",
    ) -> None:
        project = self.config.project
        host = normalize_domain(raw_host)
        if not host:
            return
        scope_st = self.guard.classify_host(host)
        dst_id, created = self.store.upsert_node(
            project,
            NodeKind.DOMAIN,
            host,
            scope_status=scope_st,
            source=source,
            discovered_from_id=src_node_id,
            expansion_depth=depth + 1,
            props_patch={"env_tag": infer_env_tag(host)},
        )
        self.store.upsert_edge(project, src_node_id, dst_id, rel, source, evidence_ref)
        if created and scope_st == ScopeStatus.IN_SCOPE and depth + 1 <= self.config.max_depth:
            self.store.enqueue_frontier(
                project, run_id, "domain", host, depth=depth + 1, priority=6,
                source_ref=evidence_ref, trigger_reason=trigger_reason,
            )

    def _enqueue_clue_service(
        self,
        run_id: str,
        src_node_id: str,
        raw_url: str,
        rel: EdgeRel,
        source: str,
        evidence_ref: str,
        depth: int,
        trigger_reason: str = "clue_service_expand",
    ) -> None:
        project = self.config.project
        svc_key, host, port, _ = normalize_service_url(raw_url)
        if not svc_key:
            return
        scope_st = self.guard.classify_url(svc_key)
        if scope_st == ScopeStatus.OUT_OF_SCOPE_CLUE:
            # P0-5: Do not pollute the service table with out-of-scope / third-party URLs; keep as clue only.
            if host:
                self._add_clue(src_node_id, ClueType.THIRD_PARTY_SDK, host, evidence_ref, depth)
            return
        dst_id, created = self.store.upsert_node(
            project,
            NodeKind.SERVICE,
            svc_key,
            scope_status=scope_st,
            source=source,
            discovered_from_id=src_node_id,
            expansion_depth=depth + 1,
            props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host)},
        )
        self.store.upsert_edge(project, src_node_id, dst_id, rel, source, evidence_ref)
        if created and scope_st == ScopeStatus.IN_SCOPE and depth + 1 <= self.config.max_depth:
            self.store.enqueue_frontier(
                project, run_id, "service", svc_key, depth=depth + 1, priority=8,
                source_ref=evidence_ref, trigger_reason=trigger_reason,
            )

    def _process_domain(self, run_id: str, host_or_ip: str, depth: int) -> None:
        project = self.config.project
        is_ip = bool(normalize_ip(host_or_ip))
        if is_ip:
            ips = [normalize_ip(host_or_ip)]
            src_id, _ = self.store.upsert_node(project, NodeKind.IP, ips[0], scope_status=self.guard.classify_ip(ips[0]))
        else:
            src_id, _ = self.store.upsert_node(project, NodeKind.DOMAIN, host_or_ip, scope_status=self.guard.classify_host(host_or_ip))
            labels = host_or_ip.split(".")
            if len(labels) >= 2:
                parent = ".".join(labels[1:]) if len(labels) >= 3 else host_or_ip
                with self._state_lock:
                    _wc_cached = parent in self._wildcard_cache
                if not _wc_cached:
                    is_wc, wc_ips = detect_wildcard_dns(parent, resolver=self.resolver)
                    wc_skel = ""
                    if is_wc and wc_ips:
                        ckey = normalize_clue_key(ClueType.WILDCARD_DNS, parent)
                        self.store.upsert_node(
                            project,
                            NodeKind.CLUE,
                            ckey,
                            scope_status=ScopeStatus.IN_SCOPE,
                            source="probe_dns",
                            discovered_from_id=src_id,
                            expansion_depth=depth + 1,
                            props_patch={"clue_type": ClueType.WILDCARD_DNS.value, "value": parent, "wildcard_ips": wc_ips},
                        )
                        wc_host = f"__ag_wchttp_{abs(hash(parent)) % 100000}.{parent}"
                        if self.guard.classify_host(wc_host) == ScopeStatus.IN_SCOPE and self.guard.is_ip_connect_allowed(wc_ips[0]):
                            wr = fetch_http_pinned(f"http://{wc_host}/", guard=self.guard, resolver=lambda _h, ips=wc_ips: ips)
                            if wr.error_kind == "ok" and wr.status is not None:
                                wc_skel, _ = compute_skeleton_and_title(decode_body(wr.body, wr.content_type), wr.content_type)
                    with self._state_lock:
                        self._wildcard_cache[parent] = (is_wc, wc_ips, wc_skel)

            ips = resolve_host_ips(host_or_ip, resolver=self.resolver)
            self.store.add_observation(
                project, run_id, src_id, ProbeKind.DNS, url=host_or_ip, error_kind="ok" if ips else "dns_failed", meta={"ips": ips}
            )

        connectable_ips: list[str] = []
        private_ips: list[str] = []
        for ip in ips:
            if is_fake_ip(ip):
                continue
            ip_props = {"subnet_24": ip_subnet_24(ip)}
            from .plugins.free_intel import is_known_cdn_ip
            if is_known_cdn_ip(ip):
                ip_props["cdn_waf_vendor"] = "cloudflare"
            ip_id, _ = self.store.upsert_node(
                project,
                NodeKind.IP,
                ip,
                scope_status=self.guard.classify_ip(ip),
                source="probe_dns",
                discovered_from_id=src_id if not is_ip else None,
                expansion_depth=depth + (0 if is_ip else 1),
                props_patch=ip_props,
            )
            if not is_ip:
                self.store.upsert_edge(project, src_id, ip_id, EdgeRel.RESOLVES_TO, "probe_dns", f"dns:{host_or_ip}")
            if not self.guard.is_ip_connect_allowed(ip):
                # Preserve internal/SSRF-blocked IP + RESOLVES_TO topology clue,
                # record internal DNS leak clue, and do not spawn unreachable HTTP/HTTPS service nodes for it.
                private_ips.append(ip)
                if not is_ip:
                    leak_val = f"dns_leak:{host_or_ip}->{ip}"
                    ckey = normalize_clue_key(ClueType.INTERNAL_TOPOLOGY, leak_val)
                    clue_id, _ = self.store.upsert_node(
                        project,
                        NodeKind.CLUE,
                        ckey,
                        scope_status=ScopeStatus.IN_SCOPE,
                        source="probe_dns",
                        discovered_from_id=src_id,
                        expansion_depth=depth + 1,
                        props_patch={
                            "clue_type": ClueType.INTERNAL_TOPOLOGY.value,
                            "value": leak_val,
                            "host": host_or_ip,
                            "internal_ip": ip,
                            "env_tag": infer_env_tag(host_or_ip),
                        },
                    )
                    self.store.upsert_edge(project, src_id, clue_id, EdgeRel.DISCOVERED_BY_CLUE, "probe_dns", f"dns_leak:{host_or_ip}")
                continue
            connectable_ips.append(ip)
            for scheme in self.default_schemes:
                port = 443 if scheme == "https" else 80
                if self.config.allowed_ports and port not in self.config.allowed_ports:
                    continue
                svc_key, _, _, _ = normalize_service_url(f"{scheme}://{host_or_ip}:{port}")
                if self.guard.classify_url(svc_key) != ScopeStatus.IN_SCOPE:
                    continue
                existing_svc = self.store.get_node_by_key(project, NodeKind.SERVICE, svc_key)
                if existing_svc and existing_svc.get("lifecycle") == NodeLifecycle.SUPPRESSED.value:
                    continue
                svc_id, created_svc = self.store.upsert_node(
                    project, NodeKind.SERVICE, svc_key, scope_status=ScopeStatus.IN_SCOPE, source="probe_dns",
                    discovered_from_id=ip_id, expansion_depth=depth + 1,
                    props_patch={"host": host_or_ip, "port": port, "env_tag": infer_env_tag(host_or_ip)},
                )
                self.store.upsert_edge(project, ip_id, svc_id, EdgeRel.SERVES, "probe_dns", f"dns:{host_or_ip}")
                if (
                    self.incremental_mode
                    and not created_svc
                    and existing_svc is not None
                    and not is_node_due_for_probe(existing_svc)
                ):
                    continue
                self.store.enqueue_frontier(
                    project, run_id, "service", svc_key, depth=depth, priority=9,
                    source_ref=f"dns:{host_or_ip}", trigger_reason="domain_dns_expand",
                )

        if not is_ip:
            has_connectable = bool(connectable_ips)
            self.store.upsert_node(
                project,
                NodeKind.DOMAIN,
                host_or_ip,
                liveness_tier=LivenessTier.UNKNOWN if has_connectable else LivenessTier.UNREACHABLE,
                props_patch={
                    "private_ip_only": bool(private_ips and not connectable_ips),
                    "dns_ip_count": len(connectable_ips),
                },
            )
            self.store.record_probe_health(src_id, run_id, project, reachable=has_connectable)

    def _process_service(self, run_id: str, service_key: str, depth: int) -> None:
        project = self.config.project
        svc_key, host, port, _ = normalize_service_url(service_key)
        scope_st = self.guard.classify_url(svc_key)
        svc_id, is_new_svc = self.store.upsert_node(
            project, NodeKind.SERVICE, svc_key, scope_status=scope_st,
            props_patch={"host": host, "port": port, "env_tag": infer_env_tag(host)},
        )
        if scope_st != ScopeStatus.IN_SCOPE:
            return

        # 1. Root request (no auto-redirect; manual hop-by-hop ScopeGuard check).
        cur_url = f"{svc_key}/"
        root_resp = fetch_http_pinned(cur_url, guard=self.guard, resolver=self.resolver)
        hops = 0
        while (
            root_resp.error_kind == "ok"
            and root_resp.status in (301, 302, 303, 307, 308)
            and root_resp.redirect_location
            and hops < self.config.max_redirects
        ):
            hops += 1
            loc = root_resp.redirect_location
            r_sha = self._persist_raw(root_resp)
            obs_id = self.store.add_observation(
                project, run_id, svc_id, ProbeKind.HTTP_ROOT, method="GET", url=root_resp.url,
                status=root_resp.status, error_kind=root_resp.error_kind, latency_ms=root_resp.latency_ms,
                body_len=len(root_resp.body), raw_sha256=r_sha, redirect_location=loc,
            )
            loc_svc, loc_host, loc_port, _ = normalize_service_url(loc)
            if not loc_svc:
                break
            loc_scope = self.guard.classify_url(loc)
            if loc_svc != svc_key:
                if loc_scope == ScopeStatus.OUT_OF_SCOPE_CLUE:
                    if loc_host:
                        self._add_clue(svc_id, ClueType.THIRD_PARTY_SDK, loc_host, f"obs:{obs_id}", depth)
                    break
                dst_id, _ = self.store.upsert_node(
                    project, NodeKind.SERVICE, loc_svc, scope_status=loc_scope, source="probe_http",
                    discovered_from_id=svc_id, expansion_depth=depth + 1,
                    props_patch={"host": loc_host, "port": loc_port, "env_tag": infer_env_tag(loc_host)},
                )
                self.store.upsert_edge(project, svc_id, dst_id, EdgeRel.REDIRECTS_TO, "probe_http", f"obs:{obs_id}")
                # Do not swallow login redirects on classification; preserve original redirect_resp for auth_scheme!
                if any(mk in loc.lower() for mk in ("/login", "/signin", "/sso", "/cas", "/oauth/authorize")):
                    break
                if loc_scope != ScopeStatus.IN_SCOPE:
                    break
                cur_url = loc
                root_resp = fetch_http_pinned(cur_url, guard=self.guard, resolver=self.resolver)
                continue
            if any(mk in loc.lower() for mk in ("/login", "/signin", "/sso", "/cas", "/oauth/authorize")):
                break
            cur_url = loc
            root_resp = fetch_http_pinned(cur_url, guard=self.guard, resolver=self.resolver)

        if root_resp.pinned_ip and not is_fake_ip(root_resp.pinned_ip):
            pinned_props = {"subnet_24": ip_subnet_24(root_resp.pinned_ip)}
            from .plugins.free_intel import is_known_cdn_ip
            if is_known_cdn_ip(root_resp.pinned_ip):
                pinned_props["cdn_waf_vendor"] = "cloudflare"
            ip_id, _ = self.store.upsert_node(
                project, NodeKind.IP, root_resp.pinned_ip,
                scope_status=self.guard.classify_ip(root_resp.pinned_ip),
                source="probe_http",
                props_patch=pinned_props,
            )
            self.store.upsert_edge(project, ip_id, svc_id, EdgeRel.SERVES, "probe_http", f"ip:{root_resp.pinned_ip}")

        # 2. TLS cert + SAN expansion
        if root_resp.tls_cert is not None:
            cert = root_resp.tls_cert
            cert_id, _ = self.store.upsert_node(
                project, NodeKind.CERT, cert.sha256,
                scope_status=ScopeStatus.IN_SCOPE,
                source="probe_tls",
                discovered_from_id=svc_id,
                expansion_depth=depth + 1,
                props_patch={
                    "subject_cn": cert.subject_cn,
                    "subject_o": cert.subject_o,
                    "subject_ou": cert.subject_ou,
                    "email": cert.email,
                    "issuer_cn": cert.issuer_cn,
                    "san_list": list(cert.san_list),
                    "not_before": cert.not_before,
                    "not_after": cert.not_after,
                    "serial": cert.serial,
                    "self_signed": cert.self_signed,
                },
            )
            self.store.upsert_edge(project, svc_id, cert_id, EdgeRel.PRESENTS_CERT, "probe_tls", f"cert:{cert.sha256[:12]}")
            for san_dom in cert.san_list:
                self._enqueue_clue_host(
                    run_id, cert_id, san_dom, EdgeRel.CERT_MENTIONS, "probe_tls",
                    f"cert:{cert.sha256[:12]}", depth, trigger_reason="cert_san_expand",
                )

        # 3. tcp_only + lightweight read-only banner grab (<=256 bytes)
        tcp_banner_info: dict[str, Any] | None = None
        tcp_open = False
        if root_resp.error_kind in ("reset", "timeout", "tls_error") and root_resp.pinned_ip:
            tcp_banner_info = read_tcp_banner(
                root_resp.pinned_ip, port, timeout=min(1.5, self.config.request_timeout_sec)
            )
            tcp_open = bool(tcp_banner_info.get("open"))
            if tcp_open:
                self.store.add_observation(
                    project, run_id, svc_id, ProbeKind.TCP_BANNER,
                    url=f"tcp://{root_resp.pinned_ip}:{port}", error_kind="ok",
                    meta=tcp_banner_info,
                )

        root_sha = self._persist_raw(root_resp)
        root_text = decode_body(root_resp.body, root_resp.content_type)
        root_skel, _ = compute_skeleton_and_title(root_text, root_resp.content_type)
        root_obs_id = self.store.add_observation(
            project, run_id, svc_id, ProbeKind.HTTP_ROOT, method="GET", url=root_resp.url,
            status=root_resp.status, error_kind=root_resp.error_kind, latency_ms=root_resp.latency_ms,
            body_len=len(root_resp.body), raw_sha256=root_sha, skeleton_hash=root_skel,
            redirect_location=root_resp.redirect_location,
        )

        # 4. 3 random paths + 1 random Host baseline
        baseline_mode = BaselineMode.UNKNOWN
        baseline_resps = []
        soft404_sig = ""
        host_probe = None
        if root_resp.error_kind == "ok" and root_resp.status is not None:
            baseline_mode, baseline_resps, soft404_sig, host_probe = run_baseline_probes(
                svc_key, guard=self.guard, resolver=self.resolver
            )
            for br in baseline_resps:
                bsha = self._persist_raw(br)
                self.store.add_observation(
                    project, run_id, svc_id, ProbeKind.HTTP_BASELINE, method="GET", url=br.url,
                    status=br.status, error_kind=br.error_kind, latency_ms=br.latency_ms,
                    body_len=len(br.body), raw_sha256=bsha,
                )
            if host_probe is not None:
                hsha = self._persist_raw(host_probe)
                self.store.add_observation(
                    project, run_id, svc_id, ProbeKind.HTTP_HOST_PROBE, method="GET", url=host_probe.url,
                    status=host_probe.status, error_kind=host_probe.error_kind, latency_ms=host_probe.latency_ms,
                    body_len=len(host_probe.body), raw_sha256=hsha,
                    meta={"host_probe": True},
                )

        # 5. Classify
        cls = classify_service(
            root_resp, baseline_mode, baseline_resps, self.rules,
            tcp_open=tcp_open, tcp_banner_info=tcp_banner_info, port=port,
        )
        labels = host.split(".")
        if len(labels) >= 3:
            parent = ".".join(labels[1:])
            with self._state_lock:
                wc_info = self._wildcard_cache.get(parent)
            if wc_info and wc_info[0] and wc_info[2] and root_skel == wc_info[2]:
                cls["scan_decision"] = ScanDecision.OBSERVE_ONLY
                cls["wildcard_folded"] = True

        # Safe single OPTIONS probe + read-only CORS arbitrary Origin reflection check
        cors_risk_hint = ""
        if (
            cls["liveness_tier"] in (LivenessTier.BIZ_ALIVE, LivenessTier.AUTH_GATED)
            and baseline_mode != BaselineMode.HARD_LOCK_ALL
        ):
            if not cls["allow_methods"] and bool(self.config.policy_json.get("enable_options_probe", True)):
                opt_r = fetch_http_pinned(
                    f"{svc_key}/", guard=self.guard, method="OPTIONS", max_bytes=4096, resolver=self.resolver
                )
                if opt_r.error_kind == "ok" and opt_r.status is not None and opt_r.status < 500:
                    oh = {k.lower(): v for k, v in opt_r.headers.items()}
                    methods_seen: set[str] = set(cls["allow_methods"])
                    for hname in ("allow", "access-control-allow-methods"):
                        for m in oh.get(hname, "").split(","):
                            mm = m.strip().upper()
                            if mm and mm in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                                methods_seen.add(mm)
                    cls["allow_methods"] = sorted(methods_seen)
                    if oh.get("access-control-allow-origin", "").strip() == "*" and oh.get("access-control-allow-credentials", "").strip().lower() == "true":
                        cors_risk_hint = "wildcard_origin_with_credentials"
            if not cors_risk_hint and bool(self.config.policy_json.get("enable_cors_probe", True)):
                probe_origin = "https://ag-cors-probe.invalid"
                cors_r = fetch_http_pinned(
                    f"{svc_key}/",
                    guard=self.guard,
                    method="GET",
                    extra_headers={"Origin": probe_origin},
                    max_bytes=2048,
                    resolver=self.resolver,
                )
                if cors_r.error_kind == "ok" and cors_r.status is not None and cors_r.status < 500:
                    ch = {k.lower(): v for k, v in cors_r.headers.items()}
                    acao = ch.get("access-control-allow-origin", "").strip().lower()
                    acac = ch.get("access-control-allow-credentials", "").strip().lower()
                    if acao == probe_origin and acac == "true":
                        cors_risk_hint = "arbitrary_origin_reflected_with_credentials"
                    elif acao == "*" and acac == "true":
                        cors_risk_hint = "wildcard_origin_with_credentials"

        fav_mmh3 = ""
        fav_sha = ""
        if self.check_favicon and cls["liveness_tier"] in (LivenessTier.BIZ_ALIVE, LivenessTier.AUTH_GATED):
            fav = fetch_http_pinned(
                f"{svc_key}/favicon.ico", guard=self.guard,
                max_bytes=self.config.max_favicon_bytes, skip_binary=False, resolver=self.resolver,
            )
            if fav.error_kind == "ok" and fav.status == 200 and fav.body:
                fav_mmh3, fav_sha = compute_favicon_hashes(fav.body)
                fsha = self._persist_raw(fav)
                self.store.add_observation(
                    project, run_id, svc_id, ProbeKind.HTTP_FAVICON, method="GET", url=fav.url,
                    status=fav.status, body_len=len(fav.body), raw_sha256=fsha,
                )

        props_patch: dict[str, Any] = {
            "host": host,
            "port": port,
            "http_status": cls.get("http_status") if cls.get("http_status") is not None else root_resp.status,
            "http_status": root_resp.status,
            "content_type": root_resp.content_type,
            "body_len": len(root_resp.body),
            "http_substate": cls["http_substate"],
            "tcp_banner": cls["tcp_banner"],
            "tcp_proto": cls["tcp_proto"],
            "block_layer": cls["block_layer"],
            "soft404_signature": soft404_sig,
            "title": cls["title"],
            "meta_generator": cls["meta_generator"],
            "static_assets": cls["static_assets"],
            "tech": cls["tech"],
            "skeleton_hash": cls["skeleton_hash"],
            "error_page_hash": cls["error_page_hash"],
            "header_sig": cls["header_sig"],
            "custom_headers": cls["custom_headers"],
            "allow_methods": cls["allow_methods"],
            "cors_risk_hint": cors_risk_hint,
            "error_shape_sig": cls["error_shape_sig"],
            "error_shape_deviation": cls["error_shape_deviation"],
            "customization_evidence": cls["customization_evidence"],
            "tech_surface_hints": cls["tech_surface_hints"],
            "proxy_profile": cls["proxy_profile"],
            "legacy_hints": cls["legacy_hints"],
            "redirect_target": root_resp.redirect_location,
            "rule_id": cls["rule_id"],
            "wildcard_folded": bool(cls.get("wildcard_folded", False)),
            "error_reason": str(cls.get("error_reason") or ""),
            "dns_fake_ip": bool(cls.get("dns_fake_ip", False)),
        }
        if fav_mmh3:
            props_patch["favicon_mmh3"] = fav_mmh3
            props_patch["favicon_sha256"] = fav_sha

        # Preserve last known live state on single transient network failure (demote only after >=2 consecutive failures)
        existing_svc = self.store.get_node_by_key(project, NodeKind.SERVICE, svc_key)
        prev_tier = str((existing_svc or {}).get("liveness_tier") or "")
        prev_fails = int((existing_svc or {}).get("consecutive_failures") or 0)
        is_transient_fail = root_resp.error_kind in ("timeout", "reset", "tls_error", "dns_failed") and cls["liveness_tier"] in (LivenessTier.UNREACHABLE, LivenessTier.HTTP_ERR_OR_BLANK) and not cls.get("http_status")
        if is_transient_fail and prev_tier in (LivenessTier.BIZ_ALIVE.value, LivenessTier.AUTH_GATED.value) and prev_fails < 1:
            self.store.upsert_node(
                project, NodeKind.SERVICE, svc_key,
                props_patch={"last_transient_error": root_resp.error_kind, "stale_transient": True},
            )
            self.store.record_probe_health(svc_id, run_id, project, reachable=False)
            return
        if not is_transient_fail:
            props_patch["stale_transient"] = False

        self.store.upsert_node(
            project, NodeKind.SERVICE, svc_key,
            scope_status=ScopeStatus.IN_SCOPE,
            source="probe_http",
            liveness_tier=cls["liveness_tier"],
            baseline_mode=baseline_mode,
            status_class=cls["status_class"],
            scan_decision=cls["scan_decision"],
            asset_category=cls["asset_category"],
            auth_scheme=cls["auth_scheme"],
            legacy_score=int(cls["legacy_score"]),
            props_patch=props_patch,
        )
        reachable = cls["liveness_tier"] != LivenessTier.UNREACHABLE
        self.store.record_probe_health(svc_id, run_id, project, reachable=reachable)

        if is_new_svc and reachable:
            self.store.record_change(
                project, run_id, svc_id, f"{run_id}:{svc_id}:node_added",
                ChangeType.NODE_ADDED, ChangeSeverity.INFO,
                f"Discovered service {svc_key} ({cls['status_class'].value})",
                {"liveness_tier": cls["liveness_tier"].value, "status_class": cls["status_class"].value},
            )

        if cls["asset_category"].value in _CONSOLE_ALERT_CATS:
            self.store.record_change(
                project, run_id, svc_id, f"{run_id}:{svc_id}:console_exposed",
                ChangeType.CONSOLE_EXPOSED, ChangeSeverity.CRITICAL_SIGNAL,
                f"Console/edge service exposed: {svc_key} ({cls['asset_category'].value})",
                {"asset_category": cls["asset_category"].value, "tech": cls["tech"]},
            )
        if svc_key.startswith("http://") and cls.get("http_substate") == "tls_port_plain_http":
            https_key, _, _, _ = normalize_service_url(f"https://{host}:{port}")
            if https_key and self.guard.classify_url(https_key) == ScopeStatus.IN_SCOPE:
                existing_https = self.store.get_node_by_key(project, NodeKind.SERVICE, https_key)
                if existing_https is None or existing_https.get("liveness_tier") == LivenessTier.UNKNOWN.value:
                    self.store.enqueue_frontier(
                        project, run_id, "service", https_key, depth=depth, priority=8,
                        source_ref=f"tls_upgrade:{svc_key}", trigger_reason="tls_port_upgrade",
                    )
        if (
            bool(self.config.policy_json.get("enable_console_harvest", True))
            and cls["tech"]
            and (
                cls["asset_category"].value in _CONSOLE_ALERT_CATS
                or cls["asset_category"] == AssetCategory.API_GATEWAY
            )
        ):
            self._harvest_console(run_id, svc_id, svc_key, list(cls["tech"]), f"obs:{root_obs_id}", depth)

        for ch in cls["custom_headers"]:
            self._add_clue(svc_id, ClueType.CUSTOM_HEADER, str(ch), f"obs:{root_obs_id}", depth)
        for sp in cls["sibling_paths"]:
            ekey, tmpl, qp = normalize_endpoint_key(svc_key, sp, "ANY")
            eid, _ = self.store.upsert_node(
                project, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="error_echo",
                discovered_from_id=svc_id, expansion_depth=depth + 1,
                props_patch={"method": "ANY", "path_template": tmpl, "param_names": qp},
            )
            self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "error_echo", f"obs:{root_obs_id}")
        for sso in cls["sso_subsystems"]:
            self._add_clue(svc_id, ClueType.SSO_SUBSYSTEM, sso["target"], f"obs:{root_obs_id}", depth)

        # 6. HTML & JS & micro-frontend expansion
        if (
            root_resp.error_kind == "ok"
            and "html" in root_resp.content_type.lower()
            and not cls.get("wildcard_folded")
            and baseline_mode != BaselineMode.HARD_LOCK_ALL
        ):
            html_clues = extract_html_clues(root_resp.url, root_text)
            for em in html_clues.owner_emails:
                self._add_clue(svc_id, ClueType.OWNER_EMAIL, em, f"obs:{root_obs_id}", depth)
            for oh in html_clues.owner_hints:
                self._add_clue(svc_id, ClueType.OWNER_TEAM, oh, f"obs:{root_obs_id}", depth)
            if html_clues.is_microapp_entry:
                self.store.upsert_node(project, NodeKind.SERVICE, svc_key, props_patch={"is_microapp_entry": True})
            for mu in html_clues.microapp_urls:
                self._add_clue(svc_id, ClueType.MICROAPP_ENTRY, mu, f"obs:{root_obs_id}", depth)
                self._enqueue_clue_service(
                    run_id, svc_id, mu, EdgeRel.REFERENCES, "extract_html", f"obs:{root_obs_id}",
                    depth, trigger_reason="microapp_expand",
                )
            for form_url, form_params in html_clues.forms:
                ekey, tmpl, qp = normalize_endpoint_key(svc_key, form_url, "POST")
                params = sorted(set(form_params) | set(qp))
                eid, _ = self.store.upsert_node(
                    project, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="extract_html",
                    discovered_from_id=svc_id, expansion_depth=depth + 1,
                    props_patch={"method": "POST", "path_template": tmpl, "param_names": params},
                )
                self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "extract_html", f"obs:{root_obs_id}")
            for js_url in html_clues.script_urls + html_clues.chunk_urls:
                self._enqueue_js(run_id, svc_id, svc_key, js_url, f"obs:{root_obs_id}", depth, is_chunk=(js_url in html_clues.chunk_urls))

        # 7. Probe OpenAPI / API doc platforms (channel C)
        if (
            self.check_openapi
            and baseline_mode not in (BaselineMode.UNIFORM_403, BaselineMode.HARD_LOCK_ALL)
            and cls["liveness_tier"] in (LivenessTier.BIZ_ALIVE, LivenessTier.AUTH_GATED)
            and not cls.get("wildcard_folded")
        ):
            for doc_path in _OPENAPI_CANDIDATE_PATHS:
                doc_url = f"{svc_key}{doc_path}"
                dr = fetch_http_pinned(doc_url, guard=self.guard, max_bytes=self.config.max_js_bytes, resolver=self.resolver)
                if dr.error_kind != "ok" or dr.status != 200 or not dr.body:
                    continue
                dtext = decode_body(dr.body, dr.content_type)
                is_oa, eps = parse_openapi_doc(dtext)
                platform = detect_api_doc_platform(dtext) if not is_oa else ""
                if not is_oa and not platform:
                    continue
                dsha = self._persist_raw(dr)
                dobs = self.store.add_observation(
                    project, run_id, svc_id, ProbeKind.HTTP_OPENAPI, method="GET", url=doc_url,
                    status=dr.status, body_len=len(dr.body), raw_sha256=dsha,
                )
                self.store.upsert_node(
                    project, NodeKind.SERVICE, svc_key,
                    props_patch={"open_api_detected": True, "api_doc_platform": platform or "openapi"},
                )
                self._add_clue(svc_id, ClueType.OPENAPI_REF, doc_path, f"obs:{dobs}", depth)
                self.store.record_change(
                    project, run_id, svc_id, f"{run_id}:{svc_id}:openapi_exposed:{doc_path}",
                    ChangeType.OPENAPI_EXPOSED, ChangeSeverity.CRITICAL_SIGNAL,
                    f"API docs ({platform or 'openapi'}) accessible at {doc_url} ({len(eps)} endpoints)",
                    {"path": doc_path, "platform": platform or "openapi", "endpoint_count": len(eps)},
                )
                for m, ptmpl, params in eps:
                    ekey, norm_tmpl, _ = normalize_endpoint_key(svc_key, ptmpl, m)
                    eid, _ = self.store.upsert_node(
                        project, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="extract_openapi",
                        discovered_from_id=svc_id, expansion_depth=depth + 1,
                        props_patch={"method": m, "path_template": norm_tmpl, "param_names": params},
                    )
                    self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "extract_openapi", f"obs:{dobs}")
                if is_oa:
                    break

        # 8. M1: Passive header clues + low-impact meta files (CSP/CORS/robots/sitemap/.well-known, 24h cached)
        if (
            bool(self.config.policy_json.get("auto_meta_harvest", True))
            and baseline_mode not in (BaselineMode.UNIFORM_403, BaselineMode.HARD_LOCK_ALL)
            and cls["liveness_tier"] in (LivenessTier.BIZ_ALIVE, LivenessTier.AUTH_GATED)
            and not cls.get("wildcard_folded")
        ):
            self._harvest_meta(run_id, svc_id, svc_key, root_resp.headers, f"obs:{root_obs_id}", depth)

    def _harvest_meta(
        self,
        run_id: str,
        svc_id: str,
        svc_key: str,
        headers: dict[str, str],
        ev_ref: str,
        depth: int,
    ) -> None:
        from datetime import datetime, timedelta, timezone

        project = self.config.project
        existing = self.store.get_node_by_key(project, NodeKind.SERVICE, svc_key)
        ex_props = (existing or {}).get("props") or {}
        meta_clues: list[dict[str, str]] = []

        # Passive headers (0 extra requests, always run)
        hc = extract_header_clues(headers, svc_key)
        for c in hc["clues"]:
            meta_clues.append(c)
        for dom in hc["domains"]:
            self._enqueue_clue_host(run_id, svc_id, dom, EdgeRel.REFERENCES, "meta_header", ev_ref, depth, trigger_reason="meta_csp_header")
        for pth in hc["paths"]:
            ekey, norm_tmpl, params = normalize_endpoint_key(svc_key, pth, "GET")
            eid, _ = self.store.upsert_node(
                project, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="meta_header",
                discovered_from_id=svc_id, expansion_depth=depth + 1,
                props_patch={"method": "GET", "path_template": norm_tmpl, "param_names": params},
            )
            self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "meta_header", ev_ref)

        # Active meta files (<=5 GETs, cached for 24h via meta_harvested_at)
        last_raw = str(ex_props.get("meta_harvested_at") or "").strip()
        need_active = True
        if last_raw:
            try:
                if datetime.fromisoformat(last_raw.replace("Z", "+00:00")) >= datetime.now(timezone.utc) - timedelta(hours=24):
                    need_active = False
            except ValueError:
                pass
        patch: dict[str, Any] = {}
        if need_active:
            mh = harvest_meta_files(svc_key, self.guard, resolver=self.resolver, max_requests=5)
            patch["meta_harvested_at"] = datetime.now(timezone.utc).isoformat()
            if mh["fetched_paths"]:
                patch["meta_fetched_paths"] = mh["fetched_paths"]
            if mh.get("env_config_map"):
                patch["frontend_intel"] = _merge_frontend_intel(
                    ex_props.get("frontend_intel"),
                    {"env_config_map": dict(mh["env_config_map"])},
                )
            if mh["sso_issuer"]:
                self._add_clue(svc_id, ClueType.SSO_SUBSYSTEM, mh["sso_issuer"], ev_ref, depth)
            for em in mh["emails"]:
                self._add_clue(svc_id, ClueType.OWNER_EMAIL, em, ev_ref, depth)
            for c in mh["clues"]:
                meta_clues.append(c)
            for dom in mh["domains"]:
                self._enqueue_clue_host(run_id, svc_id, dom, EdgeRel.REFERENCES, "meta_harvest", ev_ref, depth, trigger_reason="meta_file_expand")
            for pth in mh["paths"]:
                ekey, norm_tmpl, params = normalize_endpoint_key(svc_key, pth, "GET")
                eid, _ = self.store.upsert_node(
                    project, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="meta_harvest",
                    discovered_from_id=svc_id, expansion_depth=depth + 1,
                    props_patch={"method": "GET", "path_template": norm_tmpl, "param_names": params},
                )
                self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "meta_harvest", ev_ref)
        if meta_clues:
            merged_clues: list[dict[str, str]] = list(ex_props.get("meta_clues") or [])
            seen_mc = {(x.get("source"), x.get("kind"), x.get("value")) for x in merged_clues if isinstance(x, dict)}
            for c in meta_clues:
                k = (c.get("source"), c.get("kind"), c.get("value"))
                if k not in seen_mc and len(merged_clues) < 80:
                    seen_mc.add(k)
                    merged_clues.append(c)
            patch["meta_clues"] = merged_clues
        if patch:
            self.store.upsert_node(project, NodeKind.SERVICE, svc_key, props_patch=patch)

    def _enqueue_js(self, run_id: str, svc_id: str, svc_key: str, raw_js_url: str, ev_ref: str, depth: int, *, is_chunk: bool) -> None:
        js_url = normalize_js_url(raw_js_url)
        if not js_url:
            return
        scope_st = self.guard.classify_url(js_url)
        js_id, _ = self.store.upsert_node(
            self.config.project, NodeKind.JS_ASSET, js_url,
            scope_status=scope_st, source="extract_html",
            discovered_from_id=svc_id, expansion_depth=depth + 1,
            props_patch={"is_chunk": is_chunk, "parent_service": svc_key},
        )
        self.store.upsert_edge(self.config.project, svc_id, js_id, EdgeRel.LOADS_JS, "extract_html", ev_ref)
        if scope_st != ScopeStatus.IN_SCOPE:
            return
        with self._state_lock:
            used = self._js_count_per_service.get(svc_key, 0)
            if used >= self.config.max_js_files_per_service:
                return
            self._js_count_per_service[svc_key] = used + 1
        self.store.enqueue_frontier(
            self.config.project, run_id, "js_asset", js_url, depth=depth, priority=7,
            source_ref=svc_key, trigger_reason="js_chunk_expand" if is_chunk else "service_root_expand",
        )

    def _process_js_asset(self, run_id: str, js_url: str, depth: int, parent_svc_key: str) -> None:
        project = self.config.project
        svc_key = parent_svc_key or normalize_service_url(js_url)[0]
        svc_id, _ = self.store.upsert_node(project, NodeKind.SERVICE, svc_key, scope_status=self.guard.classify_url(svc_key))
        js_id, _ = self.store.upsert_node(project, NodeKind.JS_ASSET, js_url, scope_status=ScopeStatus.IN_SCOPE)

        resp = fetch_http_pinned(js_url, guard=self.guard, max_bytes=self.config.max_js_bytes, resolver=self.resolver)
        sha = self._persist_raw(resp)
        obs_id = self.store.add_observation(
            project, run_id, js_id, ProbeKind.HTTP_JS, method="GET", url=resp.url,
            status=resp.status, error_kind=resp.error_kind, latency_ms=resp.latency_ms,
            body_len=len(resp.body), raw_sha256=sha,
        )
        if resp.status is not None or resp.error_kind != "ok":
            self.store.upsert_node(
                project, NodeKind.JS_ASSET, js_url, source="extract_js",
                props_patch={"http_status": resp.status, "error_kind": resp.error_kind, "size_bytes": len(resp.body)},
            )
        if resp.error_kind != "ok" or resp.status != 200 or not resp.body:
            return

        js_text = decode_body(resp.body, resp.content_type)
        clues = extract_js_clues(svc_key, js_text, js_url=js_url)

        # Channel D: deep SourceMap parsing (explicit ref or blind `.js.map` probe on first-party bundles)
        sourcemap_sources: list[str] = []
        sm_intel: dict[str, Any] = {}
        sm_blind_hit = False
        sm_url_used = ""
        if clues.sourcemap_ref:
            self._add_clue(svc_id, ClueType.SOURCEMAP_REF, clues.sourcemap_ref, f"obs:{obs_id}", depth)
            self.store.record_change(
                project, run_id, svc_id, f"{run_id}:{svc_id}:sourcemap:{js_url}",
                ChangeType.SOURCEMAP_DECLARED, ChangeSeverity.CRITICAL_SIGNAL,
                f"SourceMap reference declared in {js_url}: {clues.sourcemap_ref}",
                {"js_url": js_url, "sourcemap_ref": clues.sourcemap_ref},
            )
            if self.config.parse_sourcemap_meta and not clues.sourcemap_ref.startswith("data:"):
                try:
                    cand_sm = urljoin(js_url, clues.sourcemap_ref)
                except ValueError:
                    cand_sm = ""
                if cand_sm and self.guard.classify_url(cand_sm) == ScopeStatus.IN_SCOPE:
                    sm_resp = fetch_http_pinned(cand_sm, guard=self.guard, max_bytes=self.config.max_js_bytes, resolver=self.resolver)
                    if sm_resp.error_kind == "ok" and sm_resp.status == 200 and sm_resp.body:
                        sm_intel = parse_sourcemap_intel(decode_body(sm_resp.body, sm_resp.content_type), svc_key)
                        if sm_intel.get("is_sourcemap"):
                            sourcemap_sources = list(sm_intel.get("all_sources") or [])
                            sm_url_used = cand_sm
                            self.store.add_observation(
                                project, run_id, js_id, ProbeKind.HTTP_SOURCEMAP, method="GET", url=cand_sm,
                                status=sm_resp.status, body_len=len(sm_resp.body),
                                meta={
                                    "sources_count": len(sourcemap_sources),
                                    "first_party_count": len(sm_intel.get("first_party_sources") or []),
                                    "comment_hints": len(sm_intel.get("comment_hints") or []),
                                    "blind_hit": False,
                                },
                            )
        elif (
            self.config.parse_sourcemap_meta
            and not _VENDOR_JS_URL_RE.search(js_url)
            and js_url.split("?", 1)[0].lower().endswith(".js")
        ):
            blind_sm = f"{js_url.split('?', 1)[0]}.map"
            if self.guard.classify_url(blind_sm) == ScopeStatus.IN_SCOPE:
                sm_resp = fetch_http_pinned(blind_sm, guard=self.guard, max_bytes=self.config.max_js_bytes, resolver=self.resolver)
                if sm_resp.error_kind == "ok" and sm_resp.status == 200 and sm_resp.body:
                    sm_intel = parse_sourcemap_intel(decode_body(sm_resp.body, sm_resp.content_type), svc_key)
                    if sm_intel.get("is_sourcemap"):
                        sm_blind_hit = True
                        sm_url_used = blind_sm
                        sourcemap_sources = list(sm_intel.get("all_sources") or [])
                        self._add_clue(svc_id, ClueType.SOURCEMAP_REF, blind_sm, f"obs:{obs_id}", depth)
                        self.store.add_observation(
                            project, run_id, js_id, ProbeKind.HTTP_SOURCEMAP, method="GET", url=blind_sm,
                            status=sm_resp.status, body_len=len(sm_resp.body),
                            meta={
                                "sources_count": len(sourcemap_sources),
                                "first_party_count": len(sm_intel.get("first_party_sources") or []),
                                "comment_hints": len(sm_intel.get("comment_hints") or []),
                                "blind_hit": True,
                            },
                        )
                        self.store.record_change(
                            project, run_id, svc_id, f"{run_id}:{svc_id}:sourcemap_blind:{blind_sm}",
                            ChangeType.SOURCEMAP_DECLARED, ChangeSeverity.CRITICAL_SIGNAL,
                            f"Blind-discovered SourceMap exposed at {blind_sm}",
                            {"js_url": js_url, "sourcemap_ref": blind_sm, "blind_hit": True},
                        )

        # Merge unminified intelligence from first-party SourceMap sourcesContent[]
        if sm_intel.get("is_sourcemap"):
            seen_ep_set = {(m, p) for m, p, _ in clues.endpoints}
            for ep in sm_intel.get("endpoints") or []:
                if (ep[0], ep[1]) not in seen_ep_set:
                    clues.endpoints.append(ep)
                    seen_ep_set.add((ep[0], ep[1]))
            clues.routes = sorted(set(clues.routes) | set(sm_intel.get("routes") or []))
            clues.env_hosts = sorted(set(clues.env_hosts) | set(sm_intel.get("env_hosts") or []))
            clues.b_side_hits = sorted(set(clues.b_side_hits) | set(sm_intel.get("b_side_hits") or []))
            clues.b_side_feature_tags = sorted(set(clues.b_side_feature_tags) | set(sm_intel.get("b_side_feature_tags") or []))
            if sm_intel.get("frontend_intel"):
                clues.frontend_intel = _merge_frontend_intel(clues.frontend_intel, sm_intel["frontend_intel"])

        ep_keys = [f"{m} {ptmpl}" for m, ptmpl, _ in clues.endpoints]
        # Save JS snapshot and emit exact diff event if content changed since prior snapshot!
        if sha:
            js_diff = self.store.save_js_snapshot_and_diff(
                project, js_id, sha,
                endpoints=ep_keys,
                routes=clues.routes,
                env_hosts=clues.env_hosts,
                b_side_hits=clues.b_side_hits,
                sourcemap_sources=sourcemap_sources,
                frontend_intel=clues.frontend_intel,
            )
            if js_diff and any(js_diff[k] for k in ("added_endpoints", "removed_endpoints", "added_routes", "added_env_hosts", "added_b_side_hits", "added_sourcemap_sources")):
                self.store.record_change(
                    project, run_id, js_id, f"{run_id}:{js_id}:js_diff:{sha[:12]}",
                    ChangeType.JS_BUNDLE_CHANGED, ChangeSeverity.HIGH,
                    f"JS bundle changed: {js_url} (+{len(js_diff['added_endpoints'])} eps, +{len(js_diff['added_env_hosts'])} env)",
                    js_diff,
                )

        # Merge JS intel into js_asset and parent service
        parent_node = self.store.get_node(svc_id)
        parent_props = dict(parent_node["props"]) if parent_node else {}
        prev_routes = list(parent_props.get("frontend_routes") or [])
        merged_routes = sorted(set(prev_routes) | set(clues.routes))
        prev_btags = list(parent_props.get("b_side_feature_tags") or [])
        merged_btags = sorted(set(prev_btags) | set(clues.b_side_feature_tags))
        prev_iss = list(parent_props.get("jwt_issuers") or [])
        merged_iss = sorted(set(prev_iss) | set(clues.jwt_issuers))
        prev_sm = list(parent_props.get("sourcemap_sources") or [])
        merged_sm = sorted(set(prev_sm) | set(sourcemap_sources))
        prev_sm_fp = list(parent_props.get("sourcemap_first_party_sources") or [])
        sm_fp_sources = sorted(set(prev_sm_fp) | set(sm_intel.get("first_party_sources") or []))
        prev_sm_hints = list(parent_props.get("sourcemap_comment_hints") or [])
        seen_sm_h = {(h.get("source"), h.get("snippet")) for h in prev_sm_hints if isinstance(h, dict)}
        for h in sm_intel.get("comment_hints") or []:
            if isinstance(h, dict) and (h.get("source"), h.get("snippet")) not in seen_sm_h:
                prev_sm_hints.append(h)
                seen_sm_h.add((h.get("source"), h.get("snippet")))

        svc_patch: dict[str, Any] = {
            "extracted_endpoint_count": max(int(parent_props.get("extracted_endpoint_count") or 0), len(clues.endpoints)),
            "frontend_routes": merged_routes,
            "b_side_feature_tags": merged_btags,
            "jwt_issuers": merged_iss,
            "sourcemap_sources": merged_sm,
            "sourcemap_first_party_sources": sm_fp_sources,
            "sourcemap_vendor_count": int(parent_props.get("sourcemap_vendor_count") or 0) + int(sm_intel.get("vendor_count") or 0),
            "sourcemap_comment_hints": prev_sm_hints[:40],
            "frontend_intel": _merge_frontend_intel(parent_props.get("frontend_intel"), clues.frontend_intel),
        }
        if sm_blind_hit:
            svc_patch["sourcemap_blind_hit"] = True
        if clues.is_microapp_entry:
            svc_patch["is_microapp_entry"] = True
        if clues.error_packages:
            cur_ev = list(parent_props.get("customization_evidence") or [])
            for pkg in clues.error_packages[:5]:
                ev_str = f"stack_package: {pkg}"
                if ev_str not in cur_ev:
                    cur_ev.append(ev_str)
            svc_patch["customization_evidence"] = cur_ev

        self.store.upsert_node(
            project, NodeKind.JS_ASSET, js_url, source="extract_js",
            props_patch={
                "http_status": resp.status,
                "error_kind": resp.error_kind,
                "content_sha256": sha,
                "size_bytes": len(resp.body),
                "sourcemap_url": clues.sourcemap_ref or sm_url_used,
                "sourcemap_sources": sourcemap_sources,
                "sourcemap_first_party_sources": list(sm_intel.get("first_party_sources") or []),
                "sourcemap_vendor_count": int(sm_intel.get("vendor_count") or 0),
                "sourcemap_comment_hints": list(sm_intel.get("comment_hints") or []),
                "sourcemap_blind_hit": sm_blind_hit,
                "extracted_endpoint_count": len(clues.endpoints),
                "frontend_routes": clues.routes,
                "b_side_hits": clues.b_side_hits,
                "b_side_feature_tags": clues.b_side_feature_tags,
                "frontend_intel": clues.frontend_intel,
            },
        )
        self.store.upsert_node(project, NodeKind.SERVICE, svc_key, props_patch=svc_patch)

        if clues.b_side_feature_tags:
            self.store.record_change(
                project, run_id, svc_id, f"{run_id}:{svc_id}:b_side_feature:{','.join(clues.b_side_feature_tags)}",
                ChangeType.B_SIDE_FEATURE_ADDED, ChangeSeverity.HIGH,
                f"B-side feature tags on {svc_key}: {', '.join(clues.b_side_feature_tags)}",
                {"tags": clues.b_side_feature_tags},
            )

        whitelist_set = set((clues.frontend_intel.get("auth_profile") or {}).get("whitelist_paths") or [])
        for method, ptmpl, params in clues.endpoints:
            ekey, norm_tmpl, _ = normalize_endpoint_key(svc_key, ptmpl, method)
            ep_props: dict[str, Any] = {"method": method, "path_template": norm_tmpl, "param_names": params}
            if norm_tmpl in whitelist_set or ptmpl in whitelist_set:
                ep_props["auth_hint"] = "frontend_whitelist"
            eid, ep_created = self.store.upsert_node(
                project, NodeKind.ENDPOINT, ekey, scope_status=ScopeStatus.IN_SCOPE, source="extract_js",
                is_inferred=False, confidence=100, discovered_from_id=js_id, expansion_depth=depth + 1,
                props_patch=ep_props,
            )
            self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "extract_js", f"obs:{obs_id}")
            if ep_created:
                self.store.record_change(
                    project, run_id, eid, f"{run_id}:{eid}:endpoint_added",
                    ChangeType.ENDPOINT_ADDED, ChangeSeverity.INFO,
                    f"Endpoint discovered: {method} {norm_tmpl}",
                    {"service": svc_key, "method": method, "path": norm_tmpl},
                )

        # Optional semantic inference (strictly isolated as is_inferred=True, confidence=30; optional read-only GET verify)
        if self.config.enable_inferred_hints and clues.endpoints:
            verify_inf = bool(self.config.policy_json.get("verify_inferred_endpoints", False))
            soft_sig = str(parent_props.get("soft404_signature") or "")
            verified_count = 0
            for im, itmpl, iparams in infer_sibling_endpoints(clues.endpoints):
                is_inf = True
                conf = 30
                src = "inferred_hint"
                ep_extra: dict[str, Any] = {}
                if verify_inf and verified_count < 8:
                    vr = fetch_http_pinned(f"{svc_key}{itmpl}", guard=self.guard, resolver=self.resolver)
                    verified_count += 1
                    if vr.error_kind == "ok" and vr.status is not None and vr.status not in (404, 410):
                        vskel, _ = compute_skeleton_and_title(strip_dynamic_noise(decode_body(vr.body, vr.content_type)), vr.content_type)
                        if not (soft_sig and vskel == soft_sig) and vr.status < 500:
                            is_inf = False
                            conf = 75
                            src = "verified_inferred"
                            ep_extra["verified_status"] = vr.status
                ikey, norm_i, _ = normalize_endpoint_key(svc_key, itmpl, im)
                iid, _ = self.store.upsert_node(
                    project, NodeKind.ENDPOINT, ikey, scope_status=ScopeStatus.IN_SCOPE, source=src,
                    is_inferred=is_inf, confidence=conf, discovered_from_id=js_id, expansion_depth=depth + 1,
                    props_patch={"method": im, "path_template": norm_i, "param_names": iparams, **ep_extra},
                )
                self.store.upsert_edge(
                    project, svc_id, iid, EdgeRel.EXPOSES_ENDPOINT if not is_inf else EdgeRel.INFERRED_PAIR,
                    src, f"obs:{obs_id}", confidence=conf,
                )

        # Optional API multi-version coexistence check (read-only GET comparison)
        if self.config.check_version_coexistence and parent_node:
            self._check_version_coexistence(run_id, svc_id, svc_key, parent_node, clues.endpoints)

        for rp in clues.routes:
            self._add_clue(svc_id, ClueType.ROUTE_PATH, rp, f"obs:{obs_id}", depth)
        for chunk_url in clues.chunk_urls:
            self._enqueue_js(run_id, svc_id, svc_key, chunk_url, f"obs:{obs_id}", depth, is_chunk=True)
        for mu in clues.microapp_urls:
            self._add_clue(svc_id, ClueType.MICROAPP_ENTRY, mu, f"obs:{obs_id}", depth)
            self._enqueue_clue_service(
                run_id, svc_id, mu, EdgeRel.REFERENCES, "extract_js", f"obs:{obs_id}",
                depth, trigger_reason="microapp_expand",
            )
        for sso in clues.sso_subsystems:
            self._add_clue(svc_id, ClueType.SSO_SUBSYSTEM, sso, f"obs:{obs_id}", depth)
        for ref_url in clues.referenced_urls:
            self._enqueue_clue_service(
                run_id, svc_id, ref_url, EdgeRel.REFERENCES, "extract_js", f"obs:{obs_id}",
                depth, trigger_reason="js_ref_expand",
            )
        for eh in clues.env_hosts:
            cid = self._add_clue(svc_id, ClueType.ENV_HOST, eh, f"obs:{obs_id}", depth)
            self.store.record_change(
                project, run_id, cid, f"{run_id}:{svc_id}:env_clue:{eh}",
                ChangeType.ENV_CLUE_ADDED, ChangeSeverity.HIGH, f"Environment host clue in JS: {eh}",
                {"from_service": svc_key, "env_host": eh},
            )
        for pfx in clues.api_prefixes:
            self._add_clue(svc_id, ClueType.API_PREFIX, pfx, f"obs:{obs_id}", depth)
        for vs in clues.api_version_sets:
            self._add_clue(svc_id, ClueType.API_VERSION_SET, vs, f"obs:{obs_id}", depth)
        for bh in clues.b_side_hits:
            self._add_clue(svc_id, ClueType.B_SIDE_KEYWORD, bh, f"obs:{obs_id}", depth)
        for af in clues.auth_fields:
            self._add_clue(svc_id, ClueType.AUTH_FIELD_HINT, af, f"obs:{obs_id}", depth)
        for pkg in clues.error_packages:
            self._add_clue(svc_id, ClueType.ERROR_PACKAGE, pkg, f"obs:{obs_id}", depth)
        for tp in clues.third_party_hosts:
            self._add_clue(svc_id, ClueType.THIRD_PARTY_SDK, tp, f"obs:{obs_id}", depth)
        for em in clues.owner_emails:
            self._add_clue(svc_id, ClueType.OWNER_EMAIL, em, f"obs:{obs_id}", depth)
        for oh in clues.owner_hints:
            self._add_clue(svc_id, ClueType.OWNER_TEAM, oh, f"obs:{obs_id}", depth)

    def _harvest_console(
        self,
        run_id: str,
        svc_id: str,
        svc_key: str,
        tech_tags: list[str],
        ev_ref: str,
        depth: int,
    ) -> None:
        project = self.config.project
        harv = harvest_console_inventory(
            svc_key,
            tech_tags,
            guard=self.guard,
            resolver=self.resolver,
            max_bytes=min(self.config.max_js_bytes, 1_048_576),
        )
        if not harv.get("total_items"):
            return
        for dom in harv["domains"]:
            self._enqueue_clue_host(
                run_id, svc_id, dom, EdgeRel.REFERENCES, "console_harvest", ev_ref, depth, trigger_reason="console_harvest"
            )
        for ip_val in harv["ips"]:
            ip_st = self.guard.classify_ip(ip_val)
            ip_id, _ = self.store.upsert_node(
                project,
                NodeKind.IP,
                ip_val,
                scope_status=ip_st,
                source="console_harvest",
                discovered_from_id=svc_id,
                expansion_depth=depth + 1,
                props_patch={"subnet_24": ip_subnet_24(ip_val)},
            )
            self.store.upsert_edge(project, svc_id, ip_id, EdgeRel.REFERENCES, "console_harvest", ev_ref)
        for s_url in harv["services"]:
            self._enqueue_clue_service(
                run_id, svc_id, s_url, EdgeRel.REFERENCES, "console_harvest", ev_ref, depth, trigger_reason="console_harvest"
            )
        for ep in harv["endpoints"]:
            ekey, norm_tmpl, qp = normalize_endpoint_key(svc_key, ep["path"], ep.get("method", "ANY"))
            eid, _ = self.store.upsert_node(
                project,
                NodeKind.ENDPOINT,
                ekey,
                scope_status=ScopeStatus.IN_SCOPE,
                source="console_harvest",
                discovered_from_id=svc_id,
                expansion_depth=depth + 1,
                props_patch={"method": ep.get("method", "ANY"), "path_template": norm_tmpl, "param_names": qp},
            )
            self.store.upsert_edge(project, svc_id, eid, EdgeRel.EXPOSES_ENDPOINT, "console_harvest", ev_ref)
        for cl in harv["clues"]:
            ctype_raw = str(cl.get("clue_type") or ClueType.INTERNAL_TOPOLOGY.value)
            try:
                ctype = ClueType(ctype_raw)
            except ValueError:
                ctype = ClueType.INTERNAL_TOPOLOGY
            self._add_clue(svc_id, ctype, str(cl.get("value") or ""), ev_ref, depth)
        self.store.upsert_node(
            project,
            NodeKind.SERVICE,
            svc_key,
            props_patch={"console_harvest_sources": harv["harvested_sources"], "console_harvest_count": harv["total_items"]},
        )
        self.store.record_change(
            project,
            run_id,
            svc_id,
            f"{run_id}:{svc_id}:console_harvested",
            ChangeType.CONSOLE_INVENTORY_HARVESTED,
            ChangeSeverity.CRITICAL_SIGNAL,
            f"Harvested {harv['total_items']} inventory items from {svc_key} ({', '.join(harv['harvested_sources'])})",
            {"sources": harv["harvested_sources"], "total_items": harv["total_items"]},
        )

    def _process_sourcemap(self, run_id: str, sm_url: str, parent_js_id: str) -> None:
        if self.guard.classify_url(sm_url) != ScopeStatus.IN_SCOPE:
            return
        resp = fetch_http_pinned(sm_url, guard=self.guard, max_bytes=self.config.max_js_bytes, resolver=self.resolver)
        if resp.error_kind == "ok" and resp.status == 200 and resp.body:
            js_node = self.store.get_node(parent_js_id)
            svc_key = str((js_node or {}).get("props", {}).get("parent_service") or normalize_service_url(sm_url)[0])
            sm_intel = parse_sourcemap_intel(decode_body(resp.body, resp.content_type), svc_key)
            if not sm_intel.get("is_sourcemap"):
                return
            sources = list(sm_intel.get("all_sources") or [])
            self.store.add_observation(
                self.config.project, run_id, parent_js_id, ProbeKind.HTTP_SOURCEMAP,
                method="GET", url=sm_url, status=resp.status, body_len=len(resp.body),
                meta={
                    "sources_count": len(sources),
                    "first_party_count": len(sm_intel.get("first_party_sources") or []),
                    "comment_hints": len(sm_intel.get("comment_hints") or []),
                },
            )
            if js_node:
                self.store.upsert_node(
                    self.config.project, NodeKind.JS_ASSET, js_node["canonical_key"],
                    source="extract_js",
                    props_patch={
                        "sourcemap_url": sm_url,
                        "sourcemap_sources": sources,
                        "sourcemap_first_party_sources": list(sm_intel.get("first_party_sources") or []),
                        "sourcemap_vendor_count": int(sm_intel.get("vendor_count") or 0),
                        "sourcemap_comment_hints": list(sm_intel.get("comment_hints") or []),
                    },
                )

    def _check_version_coexistence(
        self,
        run_id: str,
        svc_id: str,
        svc_key: str,
        svc_node: dict[str, Any],
        endpoints: list[tuple[str, str, list[str]]],
    ) -> None:
        import re as _re

        ver_re = _re.compile(r"^((?:/api)?)/(v[1-9]\d*)/([A-Za-z0-9_.\-/]+)$", _re.IGNORECASE)
        candidates: list[tuple[str, str]] = []
        seen_tails: set[tuple[str, str]] = set()
        for _m, tmpl, _p in endpoints:
            m = ver_re.match(tmpl)
            if not m:
                continue
            prefix, _ver, tail = m.group(1), m.group(2), m.group(3)
            if "{" in tail or not tail:
                continue
            key = (prefix or "/", tail)
            if key in seen_tails:
                continue
            seen_tails.add(key)
            candidates.append((prefix, tail))
            if len(candidates) >= 5:
                break

        if not candidates:
            return
        soft_sig = str(svc_node["props"].get("soft404_signature") or "")
        for prefix, tail in candidates:
            chk_key = f"{svc_key}|{prefix}|{tail}"
            with self._state_lock:
                if chk_key in self._version_checked:
                    continue
                self._version_checked.add(chk_key)

            live_versions: list[str] = []
            status_map: dict[str, int] = {}
            for ver in ("v1", "v2", "v3", "v4"):
                cand_path = f"{prefix}/{ver}/{tail}" if prefix else f"/{ver}/{tail}"
                r = fetch_http_pinned(f"{svc_key}{cand_path}", guard=self.guard, resolver=self.resolver)
                if r.error_kind != "ok" or r.status is None or r.status in (404, 410):
                    continue
                skel, _ = compute_skeleton_and_title(strip_dynamic_noise(decode_body(r.body, r.content_type)), r.content_type)
                if soft_sig and skel == soft_sig:
                    continue
                if 200 <= r.status < 500:
                    live_versions.append(ver)
                    status_map[ver] = int(r.status)
            if len(live_versions) >= 2:
                root_lbl = prefix or "/"
                vstr = f"{root_lbl}:{','.join(live_versions)}"
                has_200 = any(st == 200 for st in status_map.values())
                has_auth = any(st in (401, 403) for st in status_map.values())
                auth_gap = has_200 and has_auth
                self._add_clue(svc_id, ClueType.API_VERSION_SET, vstr, f"probe_ver:{tail}", 1)
                self.store.upsert_node(
                    self.config.project, NodeKind.SERVICE, svc_key,
                    props_patch={
                        "version_coexistence": live_versions,
                        "version_status_map": status_map,
                        "version_auth_gap": auth_gap,
                    },
                )
                sev = ChangeSeverity.CRITICAL_SIGNAL if auth_gap else ChangeSeverity.HIGH
                gap_note = " (AUTH GAP: 200 vs 401/403)" if auth_gap else ""
                self.store.record_change(
                    self.config.project, run_id, svc_id, f"{run_id}:{svc_id}:version_coexist:{tail}",
                    ChangeType.VERSION_COEXISTENCE_FOUND, sev,
                    f"API version coexistence on {svc_key}: {vstr}/{tail}{gap_note}",
                    {"versions": live_versions, "path_tail": tail, "status_map": status_map, "auth_gap": auth_gap},
                )

    def _add_clue(self, svc_id: str, ctype: ClueType, value: str, ev_ref: str, depth: int) -> str:
        ckey = normalize_clue_key(ctype, value)
        cid, _ = self.store.upsert_node(
            self.config.project, NodeKind.CLUE, ckey, scope_status=ScopeStatus.IN_SCOPE,
            source="extract_js", discovered_from_id=svc_id, expansion_depth=depth + 1,
            props_patch={"clue_type": ctype.value, "value": value},
        )
        self.store.upsert_edge(self.config.project, svc_id, cid, EdgeRel.DISCOVERED_BY_CLUE, "extract_js", ev_ref)
        return cid

    def _persist_raw(self, resp: Any) -> str | None:
        if not resp.body:
            return None
        return self.store.save_raw_blob(
            resp.body, resp.content_type or "application/octet-stream",
            retention_days=self.config.raw_retention_days,
        )


def _merge_frontend_intel(old: Any, new: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(old, dict) or not old:
        return new
    old_auth = dict(old.get("auth_profile") or {})
    new_auth = dict(new.get("auth_profile") or {})
    merged_auth = {
        "token_storage": sorted(set(old_auth.get("token_storage") or []) | set(new_auth.get("token_storage") or [])),
        "token_header": sorted(set(old_auth.get("token_header") or []) | set(new_auth.get("token_header") or [])),
        "refresh_endpoints": sorted(set(old_auth.get("refresh_endpoints") or []) | set(new_auth.get("refresh_endpoints") or [])),
        "whitelist_paths": sorted(set(old_auth.get("whitelist_paths") or []) | set(new_auth.get("whitelist_paths") or [])),
    }
    merged_env = {**(old.get("env_config_map") or {}), **(new.get("env_config_map") or {})}
    seen_err = {e["code"]: e for e in (old.get("error_code_dict") or []) if isinstance(e, dict) and "code" in e}
    for e in new.get("error_code_dict") or []:
        if isinstance(e, dict) and "code" in e:
            seen_err.setdefault(e["code"], e)
    merged_sdk = list(old.get("sdk_inventory") or [])
    seen_sdk = {(s.get("name"), s.get("domain", ""), s.get("version", "")) for s in merged_sdk if isinstance(s, dict)}
    for s in new.get("sdk_inventory") or []:
        if isinstance(s, dict):
            k = (s.get("name"), s.get("domain", ""), s.get("version", ""))
            if k not in seen_sdk:
                seen_sdk.add(k)
                merged_sdk.append(s)
    return {
        "auth_profile": merged_auth,
        "env_config_map": merged_env,
        "error_code_dict": list(seen_err.values())[:40],
        "sdk_inventory": merged_sdk[:30],
        "callback_params": sorted(set(old.get("callback_params") or []) | set(new.get("callback_params") or [])),
    }


def urlsplit_host(url: str) -> str:
    sp = safe_urlsplit(url)
    return (sp.hostname or "").lower() if sp is not None else ""
