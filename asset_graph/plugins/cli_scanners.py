"""Bounded subprocess adapters for optional Go recon binaries (subfinder / naabu / katana).

Safety invariants:
- `shell=False` argument arrays only; no shell interpolation.
- Hard execution timeout and stdout cap.
- Permanent block on 169.254.169.254 and VPN 198.18.0.0/15 Fake-IP targets for naabu.
- Rate limits aligned with the project's `max_qps` (never unbounded).
- Optional: if a binary is missing, `detect_cli_tools()` reports `available=False` and callers degrade cleanly.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..guardrail import is_permanent_blocked_ip, unwrap_ip
from ..models import DEFAULT_ALLOWED_PORTS, normalize_domain, normalize_ip, normalize_js_url, normalize_service_url
from ..probe import is_fake_ip

DEFAULT_TOOL_DIR = os.environ.get("AG_TOOL_DIR", "/opt/tools")
_MAX_STDOUT_BYTES = 16 * 1024 * 1024
_META_IP = "169.254.169.254"
_TOOL_NAMES = ("subfinder", "naabu", "katana", "fingerprintx", "gau", "jsluice", "httpx")


def _find_binary(name: str, tool_dir: str | None = None) -> str:
    tdir = Path(tool_dir or DEFAULT_TOOL_DIR)
    cand = tdir / name
    if cand.is_file() and os.access(cand, os.X_OK):
        return str(cand)
    found = shutil.which(name)
    return found or ""


def detect_cli_tools(tool_dir: str | None = None) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name in _TOOL_NAMES:
        path = _find_binary(name, tool_dir)
        out[name] = {"available": bool(path), "path": path, "name": name}
    return out


def _is_forbidden_ip(ip_str: str) -> bool:
    addr = unwrap_ip(ip_str)
    if addr is None:
        return True
    norm = str(addr)
    if is_permanent_blocked_ip(norm) or is_fake_ip(norm):
        return True
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    return False


def _run_bounded(cmd: list[str], *, timeout: int = 120, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    try:
        eff_env = ({**os.environ, **extra_env}) if extra_env else None
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=max(5, int(timeout)),
            check=False,
            env=eff_env,
        )
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout or ""
        if isinstance(raw_out, bytes):
            raw_out = raw_out.decode("utf-8", errors="replace")
        raw_err = exc.stderr or ""
        if isinstance(raw_err, bytes):
            raw_err = raw_err.decode("utf-8", errors="replace")
        stdout = raw_out
        stderr = f"{raw_err}\n[timeout_partial after {timeout}s]"
        rc = -1
    if len(stdout) > _MAX_STDOUT_BYTES:
        stdout = stdout[:_MAX_STDOUT_BYTES]
    return rc, stdout, stderr[-2000:]


def parse_subfinder_jsonl(raw_out: str, base_domain: str, *, max_results: int = 500) -> list[dict[str, Any]]:
    base = normalize_domain(base_domain)
    if not base:
        return []
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for line in raw_out.splitlines():
        s = line.strip()
        if not s:
            continue
        dom = ""
        sources: list[str] = []
        if s.startswith("{"):
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            dom = normalize_domain(str(obj.get("host") or ""))
            src_val = obj.get("sources") or obj.get("source") or []
            if isinstance(src_val, list):
                sources = [str(x) for x in src_val if x]
            elif src_val:
                sources = [str(src_val)]
        else:
            dom = normalize_domain(s)
        if not dom or not (dom == base or dom.endswith(f".{base}")) or dom in seen:
            continue
        seen.add(dom)
        out.append({"domain": dom, "sources": sources})
        if len(out) >= max_results:
            break
    return out


def run_subfinder(
    domain: str,
    *,
    timeout: int = 120,
    max_results: int = 500,
    rate_limit: int = 10,
    proxy_url: str | None = None,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    binary = _find_binary("subfinder", tool_dir)
    if not binary:
        raise FileNotFoundError("subfinder binary not installed")
    base = normalize_domain(domain)
    if not base:
        return {"tool": "subfinder", "domain": domain, "hits": [], "returncode": 0, "stderr": "invalid domain"}
    rl = max(1, min(int(rate_limit), 50))
    cmd = [binary, "-d", base, "-silent", "-oJ", "-cs", "-rl", str(rl), "-timeout", "10"]
    px = (proxy_url or "").strip()
    extra_env = {"HTTP_PROXY": px, "HTTPS_PROXY": px} if px else None
    rc, stdout, stderr = _run_bounded(cmd, timeout=timeout, extra_env=extra_env)
    hits = parse_subfinder_jsonl(stdout, base, max_results=max_results)
    return {"tool": "subfinder", "domain": base, "hits": hits, "returncode": rc, "stderr": stderr}


def parse_naabu_jsonl(
    raw_out: str,
    ip_to_hosts: dict[str, list[str]],
    *,
    max_results: int = 500,
) -> list[dict[str, Any]]:
    seen: set[tuple[str, int]] = set()
    out: list[dict[str, Any]] = []
    for line in raw_out.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        ip = normalize_ip(str(obj.get("ip") or obj.get("host") or ""))
        try:
            port = int(obj.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not ip or port < 1 or port > 65535 or _is_forbidden_ip(ip):
            continue
        targets = ip_to_hosts.get(ip) or [ip]
        for host in targets:
            key = (host, port)
            if key in seen:
                continue
            seen.add(key)
            scheme = "https" if port in (443, 8443, 9443) else "http"
            host_fmt = f"[{host}]" if ":" in host else host
            svc_key, _, _, _ = normalize_service_url(f"{scheme}://{host_fmt}:{port}")
            out.append({"host": host, "ip": ip, "port": port, "service_url": svc_key or f"{scheme}://{host_fmt}:{port}"})
            if len(out) >= max_results:
                return out
    return out


def run_naabu(
    targets: list[str],
    *,
    ports: str = "top-100",
    rate: int = 50,
    timeout: int = 180,
    max_results: int = 500,
    resolver: Callable[[str], list[str]] | None = None,
    allow_private_ips: bool = False,
    skip_cdn_ips: bool = True,
    extra_cdn_ips: set[str] | None = None,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    binary = _find_binary("naabu", tool_dir)
    if not binary:
        raise FileNotFoundError("naabu binary not installed")
    from .free_intel import is_known_cdn_ip

    ip_to_hosts: dict[str, list[str]] = {}
    skipped_cdn: list[str] = []
    for raw in targets:
        t = raw.strip()
        if not t:
            continue
        ip_norm = normalize_ip(t)
        if ip_norm:
            if _is_forbidden_ip(ip_norm):
                continue
            if not allow_private_ips and ipaddress.ip_address(ip_norm).is_private:
                continue
            if skip_cdn_ips and (is_known_cdn_ip(ip_norm) or (extra_cdn_ips and ip_norm in extra_cdn_ips)):
                skipped_cdn.append(ip_norm)
                continue
            ip_to_hosts.setdefault(ip_norm, [])
            if ip_norm not in ip_to_hosts[ip_norm]:
                ip_to_hosts[ip_norm].append(ip_norm)
            continue
        dom = normalize_domain(t)
        if not dom or not resolver:
            continue
        for rip in resolver(dom):
            if _is_forbidden_ip(rip):
                continue
            try:
                if not allow_private_ips and ipaddress.ip_address(rip).is_private:
                    continue
            except ValueError:
                continue
            if skip_cdn_ips and (is_known_cdn_ip(rip) or (extra_cdn_ips and rip in extra_cdn_ips)):
                skipped_cdn.append(rip)
                continue
            ip_to_hosts.setdefault(rip, [])
            if dom not in ip_to_hosts[rip]:
                ip_to_hosts[rip].append(dom)

    if not ip_to_hosts:
        return {"tool": "naabu", "hits": [], "scanned_ips": 0, "skipped_cdn_ips": sorted(set(skipped_cdn)), "returncode": 0, "stderr": "no valid non-fake non-CDN IPs"}

    port_arg = ports.strip().lower()
    if port_arg == "console-24":
        p_flags = ["-p", ",".join(str(p) for p in DEFAULT_ALLOWED_PORTS)]
    elif port_arg in ("top-100", "100"):
        p_flags = ["-top-ports", "100"]
    elif port_arg in ("top-1000", "1000"):
        p_flags = ["-top-ports", "1000"]
    elif port_arg in ("full", "all", "1-65535", "-"):
        p_flags = ["-p", "-"]
    else:
        safe_ports = [p.strip() for p in ports.split(",") if p.strip().replace("-", "").isdigit()]
        p_flags = ["-p", ",".join(safe_ports)] if safe_ports else ["-top-ports", "100"]

    eff_rate = max(10, min(int(rate), 300))
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(sorted(ip_to_hosts.keys())) + "\n")
        list_path = tf.name
    try:
        # Force connect scan (-scan-type c) so containers do not require NET_RAW.
        cmd = [binary, "-list", list_path, "-scan-type", "c", "-rate", str(eff_rate), "-j", "-silent", "-no-color", *p_flags]
        rc, stdout, stderr = _run_bounded(cmd, timeout=timeout)
    finally:
        Path(list_path).unlink(missing_ok=True)
    hits = parse_naabu_jsonl(stdout, ip_to_hosts, max_results=max_results)
    return {"tool": "naabu", "hits": hits, "scanned_ips": len(ip_to_hosts), "skipped_cdn_ips": sorted(set(skipped_cdn)), "returncode": rc, "stderr": stderr}


def parse_katana_jsonl(raw_out: str, *, max_results: int = 500) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for line in raw_out.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        req = obj.get("request") or {}
        endpoint_url = str(req.get("endpoint") or obj.get("url") or "").strip()
        method = str(req.get("method") or "GET").upper()
        source_url = str(req.get("source") or "").strip()
        if not endpoint_url.startswith(("http://", "https://")):
            continue
        key = (method, endpoint_url)
        if key in seen:
            continue
        seen.add(key)
        parts = urlsplit(endpoint_url)
        is_js = parts.path.lower().endswith(".js")
        out.append({
            "method": method,
            "url": endpoint_url,
            "source_url": source_url,
            "is_js": is_js,
            "js_url": normalize_js_url(endpoint_url) if is_js else "",
            "path": parts.path or "/",
        })
        if len(out) >= max_results:
            break
    return out


def run_katana(
    urls: list[str],
    *,
    depth: int = 2,
    rate_limit: int = 10,
    timeout: int = 180,
    max_results: int = 500,
    proxy_url: str | None = None,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    binary = _find_binary("katana", tool_dir)
    if not binary:
        raise FileNotFoundError("katana binary not installed")
    clean_urls = [u.strip() for u in urls if u.strip().startswith(("http://", "https://"))][:30]
    if not clean_urls:
        return {"tool": "katana", "hits": [], "returncode": 0, "stderr": "no valid urls"}
    eff_depth = max(1, min(int(depth), 3))
    eff_rl = max(1, min(int(rate_limit), 50))
    ct_sec = max(15, int(timeout) - 25)
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(clean_urls) + "\n")
        list_path = tf.name
    try:
        cmd = [
            binary, "-list", list_path, "-d", str(eff_depth),
            "-jc", "-xhr", "-fx", "-j", "-or", "-ob", "-silent", "-nc",
            "-rl", str(eff_rl), "-timeout", "10", "-ct", f"{ct_sec}s",
        ]
        px = (proxy_url or "").strip()
        if px:
            cmd.extend(["-proxy", px])
        rc, stdout, stderr = _run_bounded(cmd, timeout=timeout)
    finally:
        Path(list_path).unlink(missing_ok=True)
    hits = parse_katana_jsonl(stdout, max_results=max_results)
    return {"tool": "katana", "hits": hits, "scanned_urls": len(clean_urls), "returncode": rc, "stderr": stderr}


# ---- Pure-Python bounded read-only UDP service discovery (P1-5; zero NET_RAW required) ----

# Harmless read-only packets for SNMPv2c 'public' sysDescr.0, mDNS services PTR, SSDP M-SEARCH, NTP v3 client.
_UDP_PROBES: dict[int, tuple[str, bytes]] = {
    161: (
        "snmp",
        bytes.fromhex(
            "302902010104067075626c6963a01c020400000001020100020100300e300c06082b060102010101000500"
        ),
    ),
    5353: (
        "mdns",
        bytes.fromhex(
            "000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001"
        ),
    ),
    1900: (
        "ssdp",
        (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 1\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode("ascii"),
    ),
    123: ("ntp", b"\x1b" + b"\x00" * 47),
}


def _decode_udp_banner(proto: str, data: bytes) -> str:
    if not data:
        return ""
    if proto == "snmp":
        # Extract printable ASCII runs from ASN.1 SNMP response (sysDescr)
        printable = "".join(chr(b) if 32 <= b <= 126 else " " for b in data)
        parts = [seg.strip() for seg in printable.split("  ") if len(seg.strip()) >= 4 and seg.strip() != "public"]
        return (" ".join(parts))[:200]
    if proto == "ssdp":
        text = data.decode("utf-8", errors="replace")
        picked = [
            ln.strip()
            for ln in text.splitlines()
            if ln.lower().startswith(("server:", "location:", "st:"))
        ]
        return " | ".join(picked)[:200]
    if proto == "mdns":
        printable = "".join(chr(b) if 32 <= b <= 126 else " " for b in data)
        return " ".join(printable.split())[:200]
    if proto == "ntp" and len(data) >= 48:
        stratum = data[1]
        return f"ntp_stratum={stratum}"
    return ""


def probe_udp_port(ip: str, port: int, *, timeout: float = 1.5) -> dict[str, Any] | None:
    """Send a single harmless read-only UDP probe and return metadata if a response is received."""
    import socket

    spec = _UDP_PROBES.get(port)
    if not spec or _is_forbidden_ip(ip):
        return None
    proto, payload = spec
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as sock:
        sock.settimeout(max(0.2, min(float(timeout), 5.0)))
        try:
            sock.sendto(payload, (ip, port))
            data, _addr = sock.recvfrom(1500)
        except OSError:
            return None
    if not data:
        return None
    host_fmt = f"[{ip}]" if ":" in ip else ip
    return {
        "ip": ip,
        "port": port,
        "proto": proto,
        "service_url": f"udp://{host_fmt}:{port}",
        "banner": _decode_udp_banner(proto, data),
        "resp_len": len(data),
    }


def run_udp_discovery(
    targets: list[str],
    *,
    ports: tuple[int, ...] = (161, 5353, 123, 1900),
    timeout: float = 1.5,
    resolver: Callable[[str], list[str]] | None = None,
    allow_private_ips: bool = False,
    skip_cdn_ips: bool = True,
    extra_cdn_ips: set[str] | None = None,
    max_targets: int = 50,
) -> dict[str, Any]:
    """Run bounded read-only UDP discovery across SNMP/mDNS/NTP/SSDP (no NET_RAW required)."""
    from .free_intel import is_known_cdn_ip

    valid_ports = [int(p) for p in ports if int(p) in _UDP_PROBES]
    ips: list[str] = []
    seen_ips: set[str] = set()
    skipped_cdn: list[str] = []

    for raw in targets:
        t = raw.strip()
        if not t:
            continue
        candidates: list[str] = []
        ip_norm = normalize_ip(t)
        if ip_norm:
            candidates = [ip_norm]
        elif resolver:
            dom = normalize_domain(t)
            if dom:
                candidates = list(resolver(dom))
        for rip in candidates:
            if rip in seen_ips or _is_forbidden_ip(rip):
                continue
            try:
                if not allow_private_ips and ipaddress.ip_address(rip).is_private:
                    continue
            except ValueError:
                continue
            if skip_cdn_ips and (is_known_cdn_ip(rip) or (extra_cdn_ips and rip in extra_cdn_ips)):
                skipped_cdn.append(rip)
                continue
            seen_ips.add(rip)
            ips.append(rip)
            if len(ips) >= max_targets:
                break
        if len(ips) >= max_targets:
            break

    hits: list[dict[str, Any]] = []
    for ip in ips:
        for port in valid_ports:
            hit = probe_udp_port(ip, port, timeout=timeout)
            if hit:
                hits.append(hit)
    return {
        "tool": "udp",
        "ports": valid_ports,
        "scanned_ips": len(ips),
        "skipped_cdn_ips": sorted(set(skipped_cdn)),
        "hits": hits,
    }


# ---- Thin adapters for battle-tested single binaries (avoid reinventing wheels) ----
_LEGACY_EXT_RE = re.compile(r"\.(?:jsp|jspx|do|action|asp|aspx|php|bak|old|sql|zip|tar\.gz|map)(?:$|\?)", re.IGNORECASE)


def parse_fingerprintx_jsonl(raw_out: str, *, max_results: int = 500) -> list[dict[str, Any]]:
    """Parse `fingerprintx -json` output into normalized TCP/UDP service records."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for line in raw_out.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        ip = normalize_ip(str(obj.get("ip") or ""))
        host = str(obj.get("host") or ip).strip()
        try:
            port = int(obj.get("port") or 0)
        except (TypeError, ValueError):
            continue
        transport = str(obj.get("transport") or "tcp").lower()
        proto = str(obj.get("protocol") or "unknown").lower()
        if not ip or port < 1 or port > 65535 or _is_forbidden_ip(ip):
            continue
        if transport not in ("tcp", "udp"):
            transport = "tcp"
        key = (transport, ip, port)
        if key in seen:
            continue
        seen.add(key)
        meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        host_fmt = f"[{ip}]" if ":" in ip else ip
        if proto in ("http", "https"):
            svc_url, _, _, _ = normalize_service_url(f"{proto}://{host or host_fmt}:{port}")
        else:
            svc_url = f"{transport}://{host_fmt}:{port}"
        raw_ver = str(meta.get("version") or obj.get("version") or "").strip()
        if raw_ver.lower() == "undefined":
            raw_ver = ""
        techs = [str(t) for t in (meta.get("technologies") or []) if t] if isinstance(meta.get("technologies"), list) else []
        cpes = [str(x) for x in (meta.get("cpes") or []) if x] if isinstance(meta.get("cpes"), list) else []
        status_code = meta.get("statusCode")
        try:
            status_code = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            status_code = None
        rh = meta.get("responseHeaders") if isinstance(meta.get("responseHeaders"), dict) else {}
        server_hdr = ""
        for k, v in rh.items():
            if str(k).lower() == "server":
                sv = v[0] if isinstance(v, list) and v else v
                if sv and str(sv).strip().lower() != "undefined":
                    server_hdr = str(sv).strip()[:80]
                break
        csp_raw = ""
        for k, v in rh.items():
            if str(k).lower() == "content-security-policy":
                cv = v[0] if isinstance(v, list) and v else v
                if cv:
                    csp_raw = str(cv).strip()[:240]
                break
        out.append({
            "ip": ip,
            "host": host or ip,
            "port": port,
            "transport": transport,
            "proto": proto,
            "service_url": svc_url or f"{transport}://{host_fmt}:{port}",
            "version": raw_ver[:64],
            "status_code": status_code,
            "technologies": techs,
            "cpes": cpes,
            "server": server_hdr,
            "csp_hint": csp_raw,
            "tls": bool(obj.get("tls", False)),
            "metadata": meta,
        })
        if len(out) >= max_results:
            break
    return out


def run_fingerprintx(
    targets: list[str],
    *,
    udp: bool = True,
    timeout: int = 120,
    max_results: int = 500,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    """Run `fingerprintx` on `ip:port` / `host:port` targets (gracefully errors if binary absent)."""
    binary = _find_binary("fingerprintx", tool_dir)
    if not binary:
        raise FileNotFoundError("fingerprintx binary not installed")
    clean_targets: list[str] = []
    for raw in targets[:200]:
        t = raw.strip()
        if not t or ":" not in t:
            continue
        host_part = t.rsplit(":", 1)[0].strip("[]")
        ip_norm = normalize_ip(host_part)
        if ip_norm and _is_forbidden_ip(ip_norm):
            continue
        clean_targets.append(t)
    if not clean_targets:
        return {"tool": "fingerprintx", "hits": [], "returncode": 0, "stderr": "no valid targets"}
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(clean_targets) + "\n")
        list_path = tf.name
    try:
        cmd = [binary, "-l", list_path, "--json", "-w", "3000"]
        if udp:
            cmd.append("--udp")
        rc, stdout, stderr = _run_bounded(cmd, timeout=timeout)
    finally:
        Path(list_path).unlink(missing_ok=True)
    return {
        "tool": "fingerprintx",
        "hits": parse_fingerprintx_jsonl(stdout, max_results=max_results),
        "scanned_targets": len(clean_targets),
        "returncode": rc,
        "stderr": stderr,
    }


def parse_gau_output(raw_out: str, base_domain: str, *, max_results: int = 500) -> list[dict[str, Any]]:
    """Parse `gau` newline URL output scoped strictly to `base_domain` (tags `.js` & legacy extensions)."""
    base = normalize_domain(base_domain)
    if not base:
        return []
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for line in raw_out.splitlines():
        u = line.strip()
        if not u.startswith(("http://", "https://")) or u in seen:
            continue
        parts = urlsplit(u)
        host = normalize_domain(parts.hostname or "")
        if not host or not (host == base or host.endswith(f".{base}")):
            continue
        seen.add(u)
        path = parts.path or "/"
        is_js = path.lower().endswith(".js")
        is_legacy = bool(_LEGACY_EXT_RE.search(path))
        out.append({
            "url": u,
            "host": host,
            "path": path,
            "is_js": is_js,
            "is_legacy": is_legacy,
            "is_map": path.lower().endswith(".js.map"),
            "js_url": normalize_js_url(u) if is_js else "",
        })
        if len(out) >= max_results:
            break
    return out


def run_gau(
    domain: str,
    *,
    include_subs: bool = True,
    providers: str = "wayback,otx,urlscan",
    threads: int = 4,
    timeout: int = 120,
    max_results: int = 500,
    proxy_url: str | None = None,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    """Run `gau` (Wayback/OTX/URLScan by default; avoids slow CommonCrawl stalls) for historical URLs."""
    binary = _find_binary("gau", tool_dir)
    if not binary:
        raise FileNotFoundError("gau binary not installed")
    base = normalize_domain(domain)
    if not base:
        return {"tool": "gau", "domain": domain, "hits": [], "returncode": 0, "stderr": "invalid domain"}
    eff_threads = max(1, min(int(threads), 8))
    eff_timeout = max(30, min(int(timeout), 300))
    cmd = [binary, base, "--threads", str(eff_threads), "--timeout", "25", "--retries", "1"]
    if providers.strip():
        cmd += ["--providers", providers.strip()]
    if include_subs:
        cmd.append("--subs")
    px = (proxy_url or "").strip()
    extra_env = {"HTTP_PROXY": px, "HTTPS_PROXY": px} if px else None
    rc, stdout, stderr = _run_bounded(cmd, timeout=eff_timeout, extra_env=extra_env)
    return {
        "tool": "gau",
        "domain": base,
        "hits": parse_gau_output(stdout, base, max_results=max_results),
        "returncode": rc,
        "stderr": stderr,
    }


def parse_jsluice_jsonl(raw_out: str, *, mode: str = "urls", max_results: int = 500) -> list[dict[str, Any]]:
    """Parse `jsluice urls` / `jsluice secrets` JSONL output with secret redaction."""
    from ..guardrail import redact_secrets

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_out.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if mode == "secrets":
            kind = str(obj.get("kind") or "secret")[:64]
            data_str = redact_secrets(json.dumps(obj.get("data") or {}, ensure_ascii=False))[:240]
            key = f"{kind}:{data_str}"
            if key in seen:
                continue
            seen.add(key)
            out.append({"kind": kind, "severity": str(obj.get("severity") or "medium"), "snippet": data_str})
        else:
            raw_url = str(obj.get("url") or "").strip()
            if not raw_url or raw_url in seen:
                continue
            seen.add(raw_url)
            method = str(obj.get("method") or "ANY").upper()
            qparams = list(obj.get("queryParams") or []) if isinstance(obj.get("queryParams"), list) else []
            out.append({
                "url": raw_url,
                "method": method if method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") else "ANY",
                "query_params": sorted({str(p) for p in qparams if p}),
                "kind": str(obj.get("type") or ""),
            })
        if len(out) >= max_results:
            break
    return out


def run_jsluice(
    js_text: str,
    *,
    mode: str = "urls",
    resolve_paths: str = "",
    timeout: int = 30,
    max_results: int = 500,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    """Run Bishop Fox `jsluice` AST analyzer against a JS bundle string."""
    binary = _find_binary("jsluice", tool_dir)
    if not binary:
        raise FileNotFoundError("jsluice binary not installed")
    eff_mode = "secrets" if mode == "secrets" else "urls"
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8", errors="ignore") as tf:
        tf.write(js_text[:4 * 1024 * 1024])
        js_path = tf.name
    try:
        cmd = [binary, eff_mode]
        if eff_mode == "urls" and resolve_paths.startswith(("http://", "https://")):
            cmd += ["-R", resolve_paths]
        cmd.append(js_path)
        rc, stdout, stderr = _run_bounded(cmd, timeout=timeout)
    finally:
        Path(js_path).unlink(missing_ok=True)
    return {
        "tool": "jsluice",
        "mode": eff_mode,
        "hits": parse_jsluice_jsonl(stdout, mode=eff_mode, max_results=max_results),
        "returncode": rc,
        "stderr": stderr,
    }


def parse_httpx_jsonl(raw_out: str, *, max_results: int = 500) -> list[dict[str, Any]]:
    """Parse `httpx -json -td -title -status-code -method -x OPTIONS` output."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_out.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        raw_url = str(obj.get("url") or "").strip()
        svc_key, host, port, _ = normalize_service_url(raw_url)
        if not svc_key or svc_key in seen:
            continue
        seen.add(svc_key)
        hdrs = obj.get("header") if isinstance(obj.get("header"), dict) else {}
        low_h = {str(k).lower(): str(v) for k, v in hdrs.items()}
        allow_raw = low_h.get("allow") or low_h.get("access-control-allow-methods") or ""
        allow_methods = sorted({m.strip().upper() for m in allow_raw.split(",") if m.strip()})
        tech = [str(t) for t in (obj.get("tech") or []) if t] if isinstance(obj.get("tech"), list) else []
        out.append({
            "service_url": svc_key,
            "host": host,
            "port": port,
            "status_code": obj.get("status_code"),
            "title": str(obj.get("title") or "")[:120],
            "webserver": str(obj.get("webserver") or "")[:80],
            "content_type": str(obj.get("content_type") or "")[:80],
            "tech": tech,
            "cdn": bool(obj.get("cdn", False)),
            "cdn_name": str(obj.get("cdn_name") or ""),
            "favicon_mmh3": str(obj.get("favicon") or ""),
            "allow_methods": allow_methods,
        })
        if len(out) >= max_results:
            break
    return out


def run_httpx(
    targets: list[str],
    *,
    method: str = "GET",
    rate_limit: int = 20,
    timeout: int = 120,
    max_results: int = 500,
    resolver: Callable[[str], list[str]] | None = None,
    allow_private_ips: bool = False,
    proxy_url: str | None = None,
    tool_dir: str | None = None,
) -> dict[str, Any]:
    """Run ProjectDiscovery `httpx` with optional DoH real-IP resolution (-H Host + -sni) or -proxy."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from urllib.parse import urlsplit

    binary = _find_binary("httpx", tool_dir)
    if not binary:
        raise FileNotFoundError("httpx binary not installed")
    clean = [t.strip() for t in targets[:200] if t.strip()]
    if not clean:
        return {"tool": "httpx", "hits": [], "scanned_targets": 0, "returncode": 0, "stderr": "no valid targets"}
    eff_method = method.upper() if method.upper() in ("GET", "HEAD", "OPTIONS") else "GET"
    eff_rl = max(1, min(int(rate_limit), 50))
    px = (proxy_url or "").strip()

    if resolver is None or px:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
            tf.write("\n".join(clean) + "\n")
            list_path = tf.name
        try:
            cmd = [
                binary, "-l", list_path, "-silent", "-json", "-no-color",
                "-td", "-title", "-status-code", "-cdn", "-favicon", "-include-response-header",
                "-x", eff_method, "-rl", str(eff_rl), "-timeout", "10", "-retries", "0",
            ]
            if px:
                cmd.extend(["-proxy", px])
            rc, stdout, stderr = _run_bounded(cmd, timeout=timeout)
        finally:
            Path(list_path).unlink(missing_ok=True)
        return {
            "tool": "httpx",
            "hits": parse_httpx_jsonl(stdout, max_results=max_results),
            "scanned_targets": len(clean),
            "returncode": rc,
            "stderr": stderr,
        }

    # Resolve each hostname via DoH and probe real IP directly with Host + SNI so Fake-IP TUN DNS cannot hijack.
    resolved: list[tuple[str, str, str, int, str]] = []  # (orig_svc_url, scheme, host, port, real_ip)
    seen_targets: set[str] = set()
    for raw in clean:
        u = raw if "://" in raw else f"https://{raw}"
        svc_key, host, port, _ = normalize_service_url(u)
        if not svc_key or svc_key in seen_targets:
            continue
        seen_targets.add(svc_key)
        scheme = urlsplit(svc_key).scheme or "https"
        ip_lit = normalize_ip(host)
        if ip_lit:
            if _is_forbidden_ip(ip_lit):
                continue
            try:
                if not allow_private_ips and ipaddress.ip_address(ip_lit).is_private:
                    continue
            except ValueError:
                continue
            resolved.append((svc_key, scheme, host, port, ip_lit))
            continue
        ips = resolver(host)
        picked = ""
        for cand in ips:
            if _is_forbidden_ip(cand):
                continue
            try:
                if not allow_private_ips and ipaddress.ip_address(cand).is_private:
                    continue
            except ValueError:
                continue
            picked = cand
            break
        if picked:
            resolved.append((svc_key, scheme, host, port, picked))

    if not resolved:
        return {"tool": "httpx", "hits": [], "scanned_targets": 0, "returncode": 0, "stderr": "no valid non-fake IPs"}

    per_timeout = max(8, min(12, int(timeout)))

    def _probe_one(item: tuple[str, str, str, int, str]) -> list[dict[str, Any]]:
        orig_svc, scheme, host, port, real_ip = item
        ip_fmt = f"[{real_ip}]" if ":" in real_ip else real_ip
        target_url = f"{scheme}://{ip_fmt}:{port}"
        # Skip -favicon in DoH-IP mode because httpx re-requests https://<domain>/favicon.ico via system DNS (Fake-IP stall).
        cmd = [
            binary, "-u", target_url, "-silent", "-json", "-no-color",
            "-td", "-title", "-status-code", "-cdn", "-include-response-header",
            "-x", eff_method, "-timeout", "6", "-retries", "0",
            "-H", f"Host: {host}",
        ]
        if scheme == "https" and not normalize_ip(host):
            cmd += ["-sni", host]
        _, stdout, _ = _run_bounded(cmd, timeout=per_timeout)
        parsed = parse_httpx_jsonl(stdout, max_results=5)
        for h in parsed:
            h["service_url"] = orig_svc
            h["host"] = host
            h["port"] = port
            h["ip"] = real_ip
        return parsed

    hits: list[dict[str, Any]] = []
    workers = max(1, min(6, len(resolved)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_probe_one, it) for it in resolved]
        for fut in as_completed(futs):
            try:
                for h in fut.result():
                    hits.append(h)
                    if len(hits) >= max_results:
                        break
            except Exception:
                continue
            if len(hits) >= max_results:
                break
    return {
        "tool": "httpx",
        "hits": hits[:max_results],
        "scanned_targets": len(resolved),
        "returncode": 0,
        "stderr": "",
    }
