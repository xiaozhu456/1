"""Three-state authorization guardrail, SSRF protection, rate limiting, circuit breaker, and redaction."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlsplit

from .models import ScopeConfig, ScopeStatus, normalize_domain, normalize_ip, safe_url_port, safe_urlsplit

# Permanently blocked regardless of allow_private_ips (cloud metadata endpoints).
_PERMANENT_BLOCK_NETS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

_PRIVATE_OR_SPECIAL_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

# Common shared third-party SaaS/CDN domains folded as denied noise hints.
_DEFAULT_DENIED_SUFFIXES = (
    "googleapis.com",
    "gstatic.com",
    "googletagmanager.com",
    "google-analytics.com",
    "cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "w3.org",
    "schema.org",
)

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
}

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
    re.compile(r'(?i)(["\']?(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|passwd|client[_-]?secret|private[_-]?key)["\']?\s*[:=]\s*["\']?)([^"\'\s,&;}\]]{4,})'),
    re.compile(r"(?i)\b(cookie|set-cookie)\s*:\s*[^\r\n]+"),
    re.compile(r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{10,}|gh[posr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
    re.compile(r"""(?i)([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|auth[_-]?token|secret|password|passwd|pass|sig|x-api-key)=)([^&#\s'"`]+)"""),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,2048}?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
)


def redact_secrets(text: str) -> str:
    """Replace credentials, cookies, JWTs, URL query secrets, private keys, and common tokens with `[REDACTED]`."""
    if not text:
        return text
    out = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", text)
    out = _SECRET_PATTERNS[1].sub("[REDACTED_JWT]", out)
    out = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", out)
    out = _SECRET_PATTERNS[3].sub(r"\1: [REDACTED]", out)
    out = _SECRET_PATTERNS[4].sub("[REDACTED_AWS_KEY]", out)
    out = _SECRET_PATTERNS[5].sub(r"\1[REDACTED]", out)
    out = _SECRET_PATTERNS[6].sub("[REDACTED_GCP_KEY]", out)
    out = _SECRET_PATTERNS[7].sub("[REDACTED_SENDGRID_KEY]", out)
    out = _SECRET_PATTERNS[8].sub("[REDACTED_PRIVATE_KEY]", out)
    return out


def unwrap_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP string and unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254)."""
    ip_norm = normalize_ip(raw_ip)
    if not ip_norm:
        return None
    try:
        addr = ipaddress.ip_address(ip_norm)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_permanent_blocked_ip(raw_ip: str) -> bool:
    """Return True if raw_ip (including IPv4-mapped IPv6) hits cloud metadata endpoints."""
    addr = unwrap_ip(raw_ip)
    if addr is None:
        return True
    return any(addr in net for net in _PERMANENT_BLOCK_NETS)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return copy of headers with sensitive authentication values redacted."""
    clean: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            clean[k] = "[REDACTED]"
        else:
            clean[k] = redact_secrets(str(v))
    return clean


def redact_bytes(data: bytes, content_type: str = "") -> bytes:
    """Redact textual payloads prior to disk persistence; leave pure binary (favicon) intact."""
    ct = (content_type or "").lower()
    if any(t in ct for t in ("image/", "font/", "audio/", "video/", "octet-stream")):
        return data
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    redacted = redact_secrets(text)
    return redacted.encode("utf-8")


def _host_matches_pattern(host: str, pattern: str) -> bool:
    pat = pattern.strip().lower().rstrip(".")
    if not pat:
        return False
    if pat == "*":
        return True
    if pat.startswith("*."):
        base = pat[2:]
        return host == base or host.endswith(f".{base}")
    return host == pat


def _parse_iso_utc(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class GuardBlockedError(PermissionError):
    """Raised when a request is rejected by scope, expiry, kill switch, SSRF, or budget rules."""

    def __init__(self, reason: str, error_kind: str = "blocked_scope") -> None:
        super().__init__(reason)
        self.reason = reason
        self.error_kind = error_kind


class AssetScopeGuard:
    """Thread-safe authorization gate enforcing scope, expiry, kill-switch, SSRF, QPS & circuit breaker."""

    def __init__(
        self,
        config: ScopeConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        stop_event: threading.Event | None = None,
    ) -> None:
        self.config = config
        self._clock = clock
        self._wall_clock = wall_clock
        self._stop_event = stop_event or threading.Event()
        self._lock = threading.Lock()
        self._global_pause = False
        self._global_ts: deque[float] = deque()
        self._project_ts: deque[float] = deque()
        self._host_ts: dict[str, deque[float]] = {}
        self._service_counts: dict[str, int] = {}
        self._total_count = 0
        self._allowed_nets = [ipaddress.ip_network(c, strict=False) for c in config.allowed_cidrs]
        self._recent_outcomes: dict[str, deque[bool]] = {}
        self._circuit_open_until: dict[str, float] = {}
        self._circuit_trips: dict[str, int] = {}

    @property
    def total_requests_used(self) -> int:
        with self._lock:
            return self._total_count

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._global_pause or self.config.paused or self._stop_event.is_set()

    def set_global_pause(self, paused: bool) -> None:
        with self._lock:
            self._global_pause = bool(paused)

    def trigger_stop(self) -> None:
        self._stop_event.set()

    def is_expired(self) -> bool:
        try:
            exp = _parse_iso_utc(self.config.expires_at)
        except ValueError:
            return True
        return self._wall_clock() >= exp

    def classify_host(self, raw_host: str) -> ScopeStatus:
        """Classify host strictly in priority order: DENIED > IN_SCOPE > OUT_OF_SCOPE_CLUE."""
        ip_norm = normalize_ip(raw_host)
        if ip_norm:
            return self.classify_ip(ip_norm)

        host = normalize_domain(raw_host)
        if not host:
            return ScopeStatus.DENIED

        for pat in self.config.denied_hosts:
            if _host_matches_pattern(host, pat):
                return ScopeStatus.DENIED
        for suffix in _DEFAULT_DENIED_SUFFIXES:
            if _host_matches_pattern(host, f"*.{suffix}"):
                return ScopeStatus.DENIED

        for pat in self.config.allowed_hosts:
            if _host_matches_pattern(host, pat):
                return ScopeStatus.IN_SCOPE

        return ScopeStatus.OUT_OF_SCOPE_CLUE

    def classify_ip(self, raw_ip: str) -> ScopeStatus:
        addr = unwrap_ip(raw_ip)
        if addr is None:
            return ScopeStatus.DENIED
        ip_norm = str(addr)

        if any(addr in net for net in _PERMANENT_BLOCK_NETS):
            return ScopeStatus.DENIED
        if not self.config.allow_private_ips and any(addr in net for net in _PRIVATE_OR_SPECIAL_NETS):
            return ScopeStatus.DENIED

        for pat in self.config.denied_hosts:
            if "/" in pat:
                try:
                    if addr in ipaddress.ip_network(pat, strict=False):
                        return ScopeStatus.DENIED
                except ValueError:
                    pass
            elif ip_norm == normalize_ip(pat):
                return ScopeStatus.DENIED

        for net in self._allowed_nets:
            if addr in net:
                return ScopeStatus.IN_SCOPE
        for pat in self.config.allowed_hosts:
            if pat == ip_norm or pat.strip() == "*":
                return ScopeStatus.IN_SCOPE
        return ScopeStatus.OUT_OF_SCOPE_CLUE

    def is_ip_connect_allowed(self, raw_ip: str) -> bool:
        """SSRF gate called after DNS resolution before TCP/HTTP connection."""
        addr = unwrap_ip(raw_ip)
        if addr is None:
            return False
        if any(addr in net for net in _PERMANENT_BLOCK_NETS):
            return False
        if not self.config.allow_private_ips and any(addr in net for net in _PRIVATE_OR_SPECIAL_NETS):
            return False
        return True

    def classify_url(self, url: str) -> ScopeStatus:
        parts = safe_urlsplit(url if "://" in url else f"https://{url}")
        if parts is None:
            return ScopeStatus.DENIED
        scheme = (parts.scheme or "").lower()
        if scheme not in {s.lower() for s in self.config.allowed_schemes}:
            return ScopeStatus.DENIED
        host = parts.hostname or ""
        parsed_port = safe_url_port(parts)
        port = parsed_port or (443 if scheme == "https" else 80)
        status = self.classify_host(host)
        if status != ScopeStatus.IN_SCOPE:
            return status
        if self.config.allowed_ports and port not in self.config.allowed_ports:
            return ScopeStatus.OUT_OF_SCOPE_CLUE
        return ScopeStatus.IN_SCOPE

    def check_and_acquire(
        self,
        method: str,
        url: str,
        *,
        service_key: str,
        resolved_ip: str | None = None,
        wait_for_rate: bool = True,
    ) -> None:
        """Validate kill-switch, expiry, scope, SSRF, method, circuit breaker, budgets, and QPS."""
        norm_method = method.strip().upper()
        if norm_method not in {m.upper() for m in self.config.allowed_methods}:
            raise GuardBlockedError(f"disallowed HTTP method: {norm_method}", "blocked_scope")

        parts = safe_urlsplit(url)
        if parts is None:
            raise GuardBlockedError(f"malformed target URL: {url}", "invalid_url")
        host = (parts.hostname or "").lower()
        if self.classify_url(url) != ScopeStatus.IN_SCOPE:
            raise GuardBlockedError(f"out-of-scope or denied target: {url}", "blocked_scope")
        if resolved_ip is not None and not self.is_ip_connect_allowed(resolved_ip):
            raise GuardBlockedError(f"blocked resolved IP (SSRF policy): {resolved_ip}", "blocked_scope")

        while True:
            sleep_sec = 0.0
            with self._lock:
                if self._stop_event.is_set():
                    raise GuardBlockedError("stop signal received", "cancelled")
                if self._global_pause:
                    raise GuardBlockedError("global kill-switch active", "blocked_scope")
                if self.config.paused:
                    raise GuardBlockedError("project paused", "blocked_scope")
                if self.is_expired():
                    raise GuardBlockedError(f"project scope expired ({self.config.expires_at})", "blocked_scope")

                now = self._clock()
                open_until = self._circuit_open_until.get(service_key, 0.0)
                if now < open_until:
                    raise GuardBlockedError(
                        f"circuit open for {service_key} ({open_until - now:.1f}s remaining)",
                        "circuit_open",
                    )

                if self._total_count >= self.config.max_total_requests:
                    raise GuardBlockedError("project total request budget exceeded", "budget_exceeded")
                svc_used = self._service_counts.get(service_key, 0)
                if svc_used >= self.config.max_requests_per_service:
                    raise GuardBlockedError(f"per-service budget exceeded for {service_key}", "budget_exceeded")

                self._trim_window(self._global_ts, now)
                self._trim_window(self._project_ts, now)
                host_dq = self._host_ts.setdefault(host, deque())
                self._trim_window(host_dq, now)

                waits = []
                if len(self._global_ts) >= self.config.global_max_qps:
                    waits.append(1.0 - (now - self._global_ts[0]))
                if len(self._project_ts) >= self.config.max_qps:
                    waits.append(1.0 - (now - self._project_ts[0]))
                if len(host_dq) >= self.config.per_host_max_qps:
                    waits.append(1.0 - (now - host_dq[0]))

                if not waits:
                    self._global_ts.append(now)
                    self._project_ts.append(now)
                    host_dq.append(now)
                    self._total_count += 1
                    self._service_counts[service_key] = svc_used + 1
                    return

                sleep_sec = max(0.02, min(1.0, max(waits)))

            if not wait_for_rate:
                raise GuardBlockedError(f"QPS rate limit hit for {host}", "rate_limited")
            if self._stop_event.wait(sleep_sec):
                raise GuardBlockedError("stop signal received during rate wait", "cancelled")

    def record_outcome(self, service_key: str, *, failed_or_429: bool) -> bool:
        """Update circuit breaker window; returns True when the circuit transitions to open."""
        with self._lock:
            dq = self._recent_outcomes.setdefault(service_key, deque(maxlen=20))
            dq.append(failed_or_429)
            if len(dq) >= 6 and (sum(dq) / len(dq)) >= 0.5:
                trips = self._circuit_trips.get(service_key, 0) + 1
                self._circuit_trips[service_key] = trips
                cooldown = 600.0 if trips == 1 else (1800.0 if trips == 2 else 7200.0)
                self._circuit_open_until[service_key] = self._clock() + cooldown
                dq.clear()
                return True
            return False

    @staticmethod
    def _trim_window(dq: deque[float], now: float) -> None:
        while dq and (now - dq[0]) >= 1.0:
            dq.popleft()
