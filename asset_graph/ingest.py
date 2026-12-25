"""Multi-source seed importer: text, httpx_jsonl, portscan_jsonl, client_jsonl, wayback_jsonl, and HAR."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

from .guardrail import AssetScopeGuard
from .models import (
    AssetCategory,
    NodeKind,
    ScopeStatus,
    SeedRecord,
    normalize_domain,
    normalize_ip,
    normalize_service_url,
)

SUPPORTED_IMPORT_FORMATS = (
    "auto",
    "text",
    "jsonl",
    "httpx_jsonl",
    "portscan_jsonl",
    "client_jsonl",
    "wayback_jsonl",
    "har",
)


_SEED_SPLIT_RE = re.compile(r"[,，;\s]+")
_INVALID_DOMAIN_CHARS_RE = re.compile(r"[\s,，;\"'*()\[\]{}<>]")
_NMAP_OG_PORT_RE = re.compile(r"(\d{1,5})/open/(tcp|udp)//([^/]*)/")
_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9.\-]+):(\d{1,5})$")


def _parse_text_seed_token(token: str, raw_line: str, ev_ref: str) -> SeedRecord | None:
    item = token.strip().strip("\"'")
    if not item:
        return None
    if "://" in item:
        wc_base = _extract_wildcard_domain(item)
        if wc_base:
            return SeedRecord(
                raw=item,
                kind=NodeKind.DOMAIN,
                value=wc_base,
                source="file_import",
                evidence_ref=ev_ref,
                extra_props={"is_wildcard_seed": True, "raw_pattern": f"*.{wc_base}"},
            )
        svc, _, _, _ = normalize_service_url(item)
        if svc:
            return SeedRecord(raw=item, kind=NodeKind.SERVICE, value=svc, source="file_import", evidence_ref=ev_ref)
        return None

    wc_base = _extract_wildcard_domain(item)
    if wc_base:
        return SeedRecord(
            raw=item,
            kind=NodeKind.DOMAIN,
            value=wc_base,
            source="file_import",
            evidence_ref=ev_ref,
            extra_props={"is_wildcard_seed": True, "raw_pattern": f"*.{wc_base}"},
        )

    hp = _HOST_PORT_RE.match(item)
    if hp and item.count(":") == 1:
        raw_h, raw_p = hp.group(1), hp.group(2)
        try:
            port_num = int(raw_p)
        except ValueError:
            port_num = 0
        if 1 <= port_num <= 65535:
            host_norm = normalize_ip(raw_h) or (normalize_domain(raw_h) if "." in raw_h and not _INVALID_DOMAIN_CHARS_RE.search(raw_h) else "")
            if host_norm:
                scheme = "https" if port_num in (443, 8443, 9443) else "http"
                svc, _, _, _ = normalize_service_url(f"{scheme}://{host_norm}:{port_num}")
                if svc:
                    return SeedRecord(
                        raw=item,
                        kind=NodeKind.SERVICE,
                        value=svc,
                        source="portscan_import",
                        evidence_ref=ev_ref,
                        extra_props={"host": host_norm, "port": port_num, "from_portscan": True, "try_tls_fallback": port_num not in (80, 443, 8443, 9443)},
                    )

    ip = normalize_ip(item)
    if ip:
        return SeedRecord(raw=item, kind=NodeKind.IP, value=ip, source="file_import", evidence_ref=ev_ref)

    dom = normalize_domain(item)
    if dom and not _INVALID_DOMAIN_CHARS_RE.search(dom):
        return SeedRecord(raw=item, kind=NodeKind.DOMAIN, value=dom, source="file_import", evidence_ref=ev_ref)
    return None


def _dedupe_seeds(seeds: list[SeedRecord]) -> list[SeedRecord]:
    deduped: list[SeedRecord] = []
    seen: dict[tuple[NodeKind, str], int] = {}
    for s in seeds:
        key = (s.kind, s.value)
        if key not in seen:
            seen[key] = len(deduped)
            deduped.append(s)
        elif s.extra_props.get("is_wildcard_seed"):
            existing = deduped[seen[key]]
            existing.extra_props["is_wildcard_seed"] = True
            existing.extra_props.setdefault("raw_pattern", s.extra_props.get("raw_pattern"))
    return deduped


def _extract_wildcard_domain(raw: str) -> str | None:
    """Return normalized base domain if raw target contains a `*.` wildcard host (e.g. `*.example.com` or `https://*.example.com/*`)."""
    text = raw.strip()
    if not text or text.startswith("{"):
        return None
    candidate = text
    if "://" in candidate:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").strip().lower()
    else:
        host = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().lower()
        if ":" in host and not host.startswith("["):
            host = host.split(":", 1)[0].strip()
    if host.startswith("*."):
        base = normalize_domain(host)
        if base and "*" not in base and "." in base:
            return base
    return None


def _parse_portscan_obj(line: str, obj: dict[str, Any], ev_ref: str) -> list[SeedRecord]:
    ip_raw = str(obj.get("ip") or obj.get("host") or "").strip()
    port_raw = obj.get("port")
    if not ip_raw or port_raw is None:
        return []
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        return []
    if port <= 0 or port > 65535:
        return []
    proto = str(obj.get("protocol") or obj.get("proto") or "tcp").strip().lower()
    if proto not in ("tcp", "udp"):
        proto = "tcp"
    ip_norm = normalize_ip(ip_raw)
    host = ip_norm or normalize_domain(ip_raw)
    if not host:
        return []
    host_fmt = f"[{host}]" if ":" in host else host
    out: list[SeedRecord] = []
    if ip_norm:
        out.append(
            SeedRecord(raw=line, kind=NodeKind.IP, value=ip_norm, source="portscan_import", evidence_ref=ev_ref)
        )
    if proto == "udp":
        svc_key = f"udp://{host_fmt}:{port}"
        out.append(
            SeedRecord(
                raw=line,
                kind=NodeKind.SERVICE,
                value=svc_key,
                source="portscan_import",
                evidence_ref=ev_ref,
                extra_props={
                    "protocol": "udp",
                    "port": port,
                    "host": host,
                    "asset_category": AssetCategory.UNKNOWN_EDGE.value,
                    "banner": str(obj.get("banner") or ""),
                    "from_portscan": True,
                },
            )
        )
    else:
        scheme = "https" if port in (443, 8443, 9443) else "http"
        svc_key, _, _, _ = normalize_service_url(f"{scheme}://{host_fmt}:{port}")
        out.append(
            SeedRecord(
                raw=line,
                kind=NodeKind.SERVICE,
                value=svc_key,
                source="portscan_import",
                evidence_ref=ev_ref,
                extra_props={
                    "protocol": scheme,
                    "port": port,
                    "host": host,
                    "from_portscan": True,
                    "raw_service_hint": str(obj.get("service") or obj.get("name") or ""),
                    "try_tls_fallback": port not in (80, 443, 8443, 9443),
                },
            )
        )
    return out


def _parse_client_obj(line: str, obj: dict[str, Any], ev_ref: str) -> list[SeedRecord]:
    raw_url = str(obj.get("url") or "").strip()
    if not raw_url:
        return []
    svc, host, port, pq = normalize_service_url(raw_url)
    if not svc:
        return []
    src_tag = str(obj.get("source") or "client").strip()
    app = str(obj.get("app") or "").strip()
    return [
        SeedRecord(
            raw=line,
            kind=NodeKind.SERVICE,
            value=svc,
            source="client_import",
            evidence_ref=ev_ref,
            extra_props={
                "host": host,
                "port": port,
                "client_source": src_tag,
                "client_app": app,
                "discovered_paths": [pq] if pq and pq != "/" else [],
                "shadow_source_hint": "client_import",
                "snippet": str(obj.get("snippet") or "")[:300],
            },
        )
    ]


_WAYBACK_PREFIX_RE = re.compile(r"^https?://web\.archive\.org/web/(\d+)(?:[a-z_]+)?/(https?://.+)$", re.IGNORECASE)


def _unwrap_wayback_url(raw_url: str, fallback_ts: str = "") -> tuple[str, str]:
    m = _WAYBACK_PREFIX_RE.match(raw_url.strip())
    if m:
        return m.group(2).strip(), fallback_ts or m.group(1)
    return raw_url.strip(), fallback_ts


def _parse_wayback_obj(line: str, obj: dict[str, Any], ev_ref: str) -> list[SeedRecord]:
    raw_url = str(obj.get("url") or "").strip()
    if not raw_url:
        return []
    raw_url, wb_ts = _unwrap_wayback_url(raw_url, str(obj.get("timestamp") or ""))
    svc, host, port, pq = normalize_service_url(raw_url)
    if not svc:
        return []
    return [
        SeedRecord(
            raw=line,
            kind=NodeKind.SERVICE,
            value=svc,
            source="wayback_import",
            evidence_ref=ev_ref,
            extra_props={
                "host": host,
                "port": port,
                "wayback_timestamp": wb_ts,
                "discovered_paths": [pq] if pq and pq != "/" else [],
                "shadow_source_hint": "wayback_import",
            },
        )
    ]


def load_seeds_from_text(text: str, *, source_name: str = "upload", fmt: str = "auto") -> list[SeedRecord]:
    """Parse seed records from raw text or JSON/JSONL/HAR content."""
    eff_fmt = "httpx_jsonl" if fmt == "jsonl" else fmt
    if eff_fmt == "har" or (eff_fmt == "auto" and text.lstrip().startswith('{"log"')):
        try:
            doc = json.loads(text)
            entries = (((doc or {}).get("log") or {}).get("entries") or [])
            seeds: list[SeedRecord] = []
            for idx, ent in enumerate(entries, start=1):
                req = (ent or {}).get("request") or {}
                url = str(req.get("url") or "").strip()
                if not url:
                    continue
                svc, host, port, pq = normalize_service_url(url)
                if not svc:
                    continue
                method = str(req.get("method") or "GET").upper()
                seeds.append(
                    SeedRecord(
                        raw=url,
                        kind=NodeKind.SERVICE,
                        value=svc,
                        source="file_import",
                        evidence_ref=f"import:{source_name}:har:{idx}",
                        extra_props={
                            "host": host,
                            "port": port,
                            "discovered_paths": [pq] if pq and pq != "/" else [],
                            "har_method": method,
                        },
                    )
                )
            return _dedupe_seeds(seeds)
        except json.JSONDecodeError:
            if eff_fmt == "har":
                return []

    seeds = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        ev_ref = f"import:{source_name}:{idx}"
        is_json = (eff_fmt in ("httpx_jsonl", "portscan_jsonl", "client_jsonl", "wayback_jsonl")) or (
            eff_fmt == "auto" and line.startswith("{")
        )
        if is_json:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            # Auto-dispatch specialized JSONL contracts.
            if eff_fmt == "portscan_jsonl" or (
                eff_fmt == "auto" and ("port" in obj or isinstance(obj.get("ports"), list)) and ("ip" in obj or "host" in obj or "protocol" in obj) and "url" not in obj
            ):
                if isinstance(obj.get("ports"), list) and "port" not in obj:
                    ip_val = obj.get("ip") or obj.get("host") or ""
                    for pentry in obj["ports"]:
                        if isinstance(pentry, dict) and pentry.get("port") is not None:
                            merged = {**pentry, "ip": ip_val}
                            seeds.extend(_parse_portscan_obj(line, merged, ev_ref))
                else:
                    seeds.extend(_parse_portscan_obj(line, obj, ev_ref))
                continue
            if eff_fmt == "client_jsonl" or (
                eff_fmt == "auto" and "url" in obj and ("app" in obj or obj.get("source") in ("apk_jadx", "miniprogram", "desktop"))
            ):
                seeds.extend(_parse_client_obj(line, obj, ev_ref))
                continue
            if eff_fmt == "wayback_jsonl" or (
                eff_fmt == "auto" and "url" in obj and "timestamp" in obj and "status_code" not in obj
            ):
                seeds.extend(_parse_wayback_obj(line, obj, ev_ref))
                continue

            url = str(obj.get("url") or obj.get("input") or obj.get("host") or "").strip()
            if not url:
                continue
            extra: dict[str, object] = {}
            for k in ("title", "tech", "webserver", "status_code"):
                if k in obj and obj[k] is not None:
                    extra[k] = obj[k]
            if "://" in url:
                svc, _, _, _ = normalize_service_url(url)
                if svc:
                    seeds.append(
                        SeedRecord(
                            raw=line,
                            kind=NodeKind.SERVICE,
                            value=svc,
                            source="httpx_jsonl",
                            evidence_ref=ev_ref,
                            extra_props=extra,
                        )
                    )
            else:
                ip = normalize_ip(url)
                if ip:
                    seeds.append(
                        SeedRecord(
                            raw=line,
                            kind=NodeKind.IP,
                            value=ip,
                            source="httpx_jsonl",
                            evidence_ref=ev_ref,
                            extra_props=extra,
                        )
                    )
                else:
                    dom = normalize_domain(url)
                    if dom:
                        seeds.append(
                            SeedRecord(
                                raw=line,
                                kind=NodeKind.DOMAIN,
                                value=dom,
                                source="httpx_jsonl",
                                evidence_ref=ev_ref,
                                extra_props=extra,
                            )
                        )
            continue

        if line.startswith("Host:") and "Ports:" in line:
            parts = line.split()
            og_host = parts[1] if len(parts) >= 2 else ""
            port_hits = _NMAP_OG_PORT_RE.findall(line)
            if og_host and port_hits:
                for p_str, proto, svc_name in port_hits:
                    seeds.extend(_parse_portscan_obj(line, {"ip": og_host, "port": int(p_str), "protocol": proto, "service": svc_name}, ev_ref))
                continue

        for token in _SEED_SPLIT_RE.split(line):
            rec = _parse_text_seed_token(token, line, ev_ref)
            if rec is not None:
                seeds.append(rec)

    return _dedupe_seeds(seeds)


def load_seeds(path: str | Path, fmt: str = "auto") -> list[SeedRecord]:
    """Load and normalize seed entries from a text, JSONL, or HAR file."""
    fpath = Path(path)
    text = fpath.read_text(encoding="utf-8", errors="replace")
    return load_seeds_from_text(text, source_name=fpath.name, fmt=fmt)


def preview_seed_scopes(seeds: list[SeedRecord], guard: AssetScopeGuard) -> dict[str, int]:
    """Return dry-run counts split by IN_SCOPE / OUT_OF_SCOPE_CLUE / DENIED."""
    counts = {
        ScopeStatus.IN_SCOPE.value: 0,
        ScopeStatus.OUT_OF_SCOPE_CLUE.value: 0,
        ScopeStatus.DENIED.value: 0,
    }
    for s in seeds:
        if s.kind == NodeKind.SERVICE:
            if s.value.startswith("udp://"):
                st = guard.classify_host(str(s.extra_props.get("host") or ""))
            else:
                st = guard.classify_url(s.value)
        elif s.kind == NodeKind.IP:
            st = guard.classify_ip(s.value)
        else:
            st = guard.classify_host(s.value)
        counts[st.value] += 1
    return counts
