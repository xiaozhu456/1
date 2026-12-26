"""M2: Read-only Host + SNI direct-to-origin verifier for historical/same-cert non-CDN IPs."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from ..dedupe import compute_skeleton_and_title
from ..models import normalize_domain, normalize_ip
from ..probe import _PinnedHTTPConnection, _PinnedHTTPSConnection, parse_der_certificate, _read_bounded_body, decode_body, is_fake_ip
from .free_intel import is_known_cdn_ip

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERIC_TITLES = frozenset({
    "", "404 not found", "403 forbidden", "502 bad gateway", "503 service unavailable",
    "welcome to nginx!", "welcome to openresty!", "apache2 ubuntu default page",
    "apache2 debian default page", "iis windows server", "index", "home",
    "attention required! | cloudflare", "just a moment...",
})
_CF_ERROR_MARKERS = ("cloudflare", "attention required!", "cf-ray", "error 521", "error 522", "error 523")


def _extract_title(html: str) -> str:
    m = _TITLE_RE.search(html or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:160]


def _is_forbidden_origin_ip(ip_str: str, *, allow_private_ips: bool = False) -> bool:
    norm = normalize_ip(ip_str)
    if not norm or norm == "169.254.169.254" or is_fake_ip(norm):
        return True
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return True
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    if not allow_private_ips and (addr.is_private or addr.is_loopback or addr.is_reserved):
        return True
    return is_known_cdn_ip(norm)


def _san_covers_domain(sans: list[str], domain: str) -> bool:
    d = normalize_domain(domain)
    if not d:
        return False
    for raw in sans or []:
        pat = (raw or "").strip().lower().rstrip(".")
        if not pat:
            continue
        if pat == d:
            return True
        if pat.startswith("*.") and (d == pat[2:] or d.endswith("." + pat[2:])):
            return True
    return False


def verify_origin_candidate(
    domain: str,
    candidate_ip: str,
    port: int = 443,
    *,
    scheme: str = "https",
    baseline: dict[str, Any] | None = None,
    verify_tls: bool = False,
    timeout: float = 5.0,
    max_bytes: int = 262144,
    allow_private_ips: bool = False,
) -> dict[str, Any]:
    """Connect directly to `candidate_ip:port` with Host + TLS SNI set to `domain` and score origin match."""
    dom = normalize_domain(domain)
    ip = normalize_ip(candidate_ip)
    eff_scheme = "http" if scheme.lower() == "http" else "https"
    eff_port = int(port or (443 if eff_scheme == "https" else 80))
    now_iso = datetime.now(timezone.utc).isoformat()

    if not dom or not ip or _is_forbidden_origin_ip(ip, allow_private_ips=allow_private_ips):
        return {
            "domain": dom or domain,
            "ip": ip or candidate_ip,
            "port": eff_port,
            "scheme": eff_scheme,
            "verdict": "skipped",
            "confidence": 0,
            "reasons": ["forbidden_or_cdn_ip"],
            "checked_at": now_iso,
        }

    conn = None
    peer_der: bytes | None = None
    try:
        if eff_scheme == "https":
            conn = _PinnedHTTPSConnection(ip, eff_port, dom, timeout=timeout, verify_tls=verify_tls)
        else:
            conn = _PinnedHTTPConnection(ip, eff_port, timeout=timeout)
        conn.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
        host_hdr = dom if eff_port in (80, 443) else f"{dom}:{eff_port}"
        conn.putheader("Host", host_hdr)
        conn.putheader("User-Agent", "asset-graph-origin-verify/0.2")
        conn.putheader("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        status = int(resp.status)
        headers = {k: v for k, v in resp.getheaders()}
        ct = headers.get("Content-Type", headers.get("content-type", ""))
        ce = headers.get("Content-Encoding", headers.get("content-encoding", ""))
        body, _ = _read_bounded_body(resp, content_type=ct, content_encoding=ce, max_bytes=max_bytes, skip_binary=True)
        if isinstance(conn, _PinnedHTTPSConnection) and conn.peer_der:
            peer_der = conn.peer_der
    except Exception as exc:
        return {
            "domain": dom,
            "ip": ip,
            "port": eff_port,
            "scheme": eff_scheme,
            "verdict": "unreachable",
            "confidence": 0,
            "reasons": [f"connect_error:{type(exc).__name__}"],
            "checked_at": now_iso,
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    text = decode_body(body, ct)
    title = _extract_title(text)
    title_low = title.lower()
    skel, _skel_title = compute_skeleton_and_title(text, ct) if text else ("", "")
    body_len = len(body)
    low_text_head = text[:1200].lower()

    # Reject hard blocks / CDN error pages / bare default error pages immediately.
    if status in (403, 520, 521, 522, 523, 524) or (
        status >= 400 and any(mk in low_text_head for mk in _CF_ERROR_MARKERS)
    ):
        return {
            "domain": dom,
            "ip": ip,
            "port": eff_port,
            "scheme": eff_scheme,
            "status": status,
            "title": title,
            "verdict": "rejected",
            "confidence": 0,
            "reasons": [f"blocked_or_cdn_error:{status}"],
            "checked_at": now_iso,
        }

    cert_info = parse_der_certificate(peer_der) if peer_der else None
    if cert_info is None:
        cert_sha, cert_sans = "", []
    elif isinstance(cert_info, dict):
        cert_sha = str(cert_info.get("sha256") or cert_info.get("cert_sha256") or "")
        cert_sans = list(cert_info.get("san") or cert_info.get("san_domains") or [])
    else:
        cert_sha = str(getattr(cert_info, "sha256", "") or getattr(cert_info, "fingerprint_sha256", "") or "")
        cert_sans = list(getattr(cert_info, "san_list", None) or getattr(cert_info, "san", None) or getattr(cert_info, "san_domains", None) or [])

    score = 0
    reasons: list[str] = []
    base = baseline or {}
    base_status = base.get("http_status")
    base_title = str(base.get("title") or "").strip().lower()
    base_skel = str(base.get("skeleton_hash") or "").strip()
    base_cert_sha = str(base.get("cert_sha256") or "").strip()
    base_len = int(base.get("body_len") or 0)

    has_baseline = bool(base_skel or (base_title and base_title not in _GENERIC_TITLES) or base_cert_sha or base_len > 0)

    if cert_sha and base_cert_sha and cert_sha == base_cert_sha:
        score += 30
        reasons.append("cert_sha256_match")
    elif _san_covers_domain(cert_sans, dom):
        score += 30
        reasons.append("cert_san_match")

    if has_baseline:
        if skel and base_skel and skel == base_skel:
            score += 40
            reasons.append("skeleton_hash_match")
        if title_low and base_title and title_low == base_title and title_low not in _GENERIC_TITLES:
            score += 30
            reasons.append("title_match")
        if base_status is not None and 200 <= int(base_status) < 400 and 200 <= status < 400 and base_len > 0:
            diff_ratio = abs(body_len - base_len) / max(base_len, 1)
            if diff_ratio < 0.15:
                score += 15
                reasons.append("status_len_match")
    else:
        # NXDOMAIN / deleted-DNS fallback: live non-default app responding to Host header.
        if 200 <= status < 400 and title_low and title_low not in _GENERIC_TITLES:
            score += 45
            reasons.append("nxdomain_live_non_default")
        elif 200 <= status < 400 and body_len > 256 and not any(d in low_text_head for d in ("welcome to nginx", "apache2", "iis windows")):
            score += 35
            reasons.append("nxdomain_live_body")

    score = min(100, score)
    if score >= 60:
        verdict = "verified_origin"
    elif score >= 30:
        verdict = "probable_origin"
    else:
        verdict = "rejected"

    return {
        "domain": dom,
        "ip": ip,
        "port": eff_port,
        "scheme": eff_scheme,
        "status": status,
        "title": title,
        "body_len": body_len,
        "skeleton_hash": skel,
        "cert_sha256": cert_sha,
        "verdict": verdict,
        "confidence": score,
        "reasons": reasons,
        "checked_at": now_iso,
    }
