"""M1: Passive response-header & low-impact meta-file harvester (CSP/CORS/Link/robots/sitemap/.well-known/manifest/crossdomain)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..guardrail import AssetScopeGuard
from ..models import normalize_domain, normalize_service_url
from ..probe import decode_body, fetch_http_pinned

_PUBLIC_NOISE_SUFFIXES = (
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "googlesyndication.com",
    "cloudflare.com",
    "cloudflareinsights.com",
    "cdnjs.cloudflare.com",
    "jsdelivr.net",
    "unpkg.com",
    "facebook.net",
    "facebook.com",
    "twitter.com",
    "linkedin.com",
    "youtube.com",
    "vimeo.com",
    "w3.org",
    "schema.org",
    "sentry.io",
    "intercom.io",
    "hotjar.com",
    "segment.io",
    "gravatar.com",
)

_HIGH_VALUE_PATH_HINTS = (
    "/admin", "/internal", "/api", "/swagger", "/openapi", "/graphql",
    "/backup", "/console", "/debug", "/actuator", "/metrics", "/manage",
    "/ops", "/config", "/dev", "/staging", "/test", "/old", "/v1", "/v2",
)

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
_IGNORE_EMAIL_LOCAL = ("noreply", "no-reply", "donotreply", "do-not-reply", "example")
_IGNORE_EMAIL_DOM = ("example.com", "example.org", "w3.org", "sentry.io", "schema.org")
_URL_IN_HDR_RE = re.compile(r"https?://([^\s;,\"'<>)\]]+)", re.IGNORECASE)
_CSP_HOST_RE = re.compile(r"(?:\*\.)?([A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9\-]+)+)")
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_LINK_URL_RE = re.compile(r"<([^>]+)>")
_CROSSDOMAIN_RE = re.compile(r'domain\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_ROBOTS_DIRECTIVE_RE = re.compile(r"^\s*(disallow|allow|sitemap)\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)

_META_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/openid-configuration",
    "/.well-known/security.txt",
    "/manifest.json",
    "/crossdomain.xml",
)
_RUNTIME_CONFIG_PATHS = (
    "/env-config.js",
    "/config.js",
    "/runtime-config.js",
)


def _is_noise_domain(dom: str) -> bool:
    d = normalize_domain(dom)
    if not d or "." not in d:
        return True
    return any(d == s or d.endswith("." + s) for s in _PUBLIC_NOISE_SUFFIXES)


def _is_noise_email(email: str) -> bool:
    e = email.strip().lower()
    if "@" not in e:
        return True
    local, dom = e.split("@", 1)
    if any(local.startswith(p) for p in _IGNORE_EMAIL_LOCAL):
        return True
    return any(dom == s or dom.endswith("." + s) for s in _IGNORE_EMAIL_DOM)


def _add_dom(out: set[str], raw: str, self_host: str) -> None:
    d = normalize_domain(raw.lstrip("*."))
    if not d or d == self_host or _is_noise_domain(d):
        return
    out.add(d)


def _add_path(out: list[str], seen: set[str], raw: str, limit: int = 80) -> None:
    p = raw.strip()
    if not p or len(out) >= limit:
        return
    if p.startswith(("http://", "https://")):
        p = urlsplit(p).path or "/"
    if not p.startswith("/") or "*" in p or p in ("/",):
        return
    if p not in seen:
        seen.add(p)
        out.append(p[:180])


def extract_header_clues(headers: dict[str, str], svc_key: str) -> dict[str, Any]:
    """Passively extract hidden domains, paths, and sourcemap/CORS hints from HTTP headers (0 extra requests)."""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    self_host = normalize_domain(urlsplit(svc_key).hostname or "")
    domains: set[str] = set()
    paths: list[str] = []
    seen_paths: set[str] = set()
    clues: list[dict[str, str]] = []

    for hname in ("content-security-policy", "content-security-policy-report-only"):
        val = low.get(hname, "")
        if not val:
            continue
        for token in re.split(r"[\s;,]+", val):
            t = token.strip("'\"")
            if not t or t.lower() in ("self", "none", "unsafe-inline", "unsafe-eval", "data:", "blob:", "https:", "http:", "ws:", "wss:", "*"):
                continue
            if t.startswith(("http://", "https://", "ws://", "wss://")):
                sp = urlsplit(t)
                if sp.hostname:
                    before = len(domains)
                    _add_dom(domains, sp.hostname, self_host)
                    if len(domains) > before:
                        clues.append({"source": "csp", "kind": "domain", "value": normalize_domain(sp.hostname.lstrip("*."))})
                if sp.path and sp.path != "/":
                    _add_path(paths, seen_paths, sp.path)
            else:
                m = _CSP_HOST_RE.fullmatch(t.split("/")[0].split(":")[0])
                if m:
                    before = len(domains)
                    _add_dom(domains, m.group(1), self_host)
                    if len(domains) > before:
                        clues.append({"source": "csp", "kind": "domain", "value": normalize_domain(m.group(1))})

    acao = low.get("access-control-allow-origin", "").strip()
    if acao and acao != "*" and acao.lower() != "null":
        sp = urlsplit(acao if "://" in acao else f"https://{acao}")
        if sp.hostname:
            before = len(domains)
            _add_dom(domains, sp.hostname, self_host)
            if len(domains) > before:
                clues.append({"source": "cors", "kind": "domain", "value": normalize_domain(sp.hostname)})

    link_val = low.get("link", "")
    for m in _LINK_URL_RE.finditer(link_val):
        u = m.group(1).strip()
        full = urljoin(svc_key + "/", u)
        sp = urlsplit(full)
        if sp.hostname:
            _add_dom(domains, sp.hostname, self_host)
        if sp.path and sp.path != "/":
            _add_path(paths, seen_paths, sp.path)

    for hname in ("x-sourcemap", "sourcemap", "content-location"):
        val = low.get(hname, "").strip()
        if val:
            clues.append({"source": hname, "kind": "path", "value": val[:180]})
            _add_path(paths, seen_paths, val)

    for hname in ("report-to", "nel"):
        val = low.get(hname, "")
        for m in _URL_IN_HDR_RE.finditer(val):
            sp = urlsplit(f"https://{m.group(1)}")
            if sp.hostname:
                before = len(domains)
                _add_dom(domains, sp.hostname, self_host)
                if len(domains) > before:
                    clues.append({"source": hname, "kind": "domain", "value": normalize_domain(sp.hostname)})

    return {
        "domains": sorted(domains)[:60],
        "paths": paths[:40],
        "clues": clues[:60],
    }


def _parse_robots_txt(text: str, self_host: str, domains: set[str], paths: list[str], seen_paths: set[str], clues: list[dict[str, str]]) -> None:
    for m in _ROBOTS_DIRECTIVE_RE.finditer(text):
        directive = m.group(1).lower()
        val = m.group(2).strip()
        if directive == "sitemap":
            sp = urlsplit(val)
            if sp.hostname:
                before = len(domains)
                _add_dom(domains, sp.hostname, self_host)
                if len(domains) > before:
                    clues.append({"source": "robots", "kind": "domain", "value": normalize_domain(sp.hostname)})
            if sp.path:
                _add_path(paths, seen_paths, sp.path)
        else:
            p = val.rstrip("$")
            if p.startswith("/"):
                _add_path(paths, seen_paths, p)
                if any(h in p.lower() for h in _HIGH_VALUE_PATH_HINTS):
                    clues.append({"source": "robots", "kind": "path", "value": p[:160]})


def _parse_sitemap_xml(text: str, self_host: str, domains: set[str], paths: list[str], seen_paths: set[str], clues: list[dict[str, str]]) -> None:
    for m in _SITEMAP_LOC_RE.finditer(text):
        u = m.group(1).strip()
        sp = urlsplit(u)
        if sp.hostname:
            before = len(domains)
            _add_dom(domains, sp.hostname, self_host)
            if len(domains) > before:
                clues.append({"source": "sitemap", "kind": "domain", "value": normalize_domain(sp.hostname)})
        if sp.path and sp.path != "/":
            _add_path(paths, seen_paths, sp.path, limit=120)
        if len(paths) >= 120 and len(domains) >= 60:
            break


def _parse_openid_config(text: str, self_host: str, domains: set[str], paths: list[str], seen_paths: set[str], clues: list[dict[str, str]]) -> str:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return ""
    if not isinstance(obj, dict):
        return ""
    issuer = str(obj.get("issuer") or "").strip()
    for field in ("issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint"):
        val = str(obj.get(field) or "").strip()
        if not val.startswith(("http://", "https://")):
            continue
        sp = urlsplit(val)
        if sp.hostname:
            before = len(domains)
            _add_dom(domains, sp.hostname, self_host)
            if len(domains) > before:
                clues.append({"source": "well_known", "kind": "sso_domain", "value": normalize_domain(sp.hostname)})
        if sp.path and sp.path != "/":
            _add_path(paths, seen_paths, sp.path)
            clues.append({"source": "well_known", "kind": "sso_endpoint", "value": sp.path[:160]})
    return issuer[:200]


def _parse_security_txt(text: str, self_host: str, domains: set[str], emails: set[str], clues: list[dict[str, str]]) -> None:
    for line in text.splitlines():
        ls = line.strip()
        if not ls or ls.startswith("#"):
            continue
        low = ls.lower()
        if low.startswith(("contact:", "encryption:", "policy:", "hiring:", "canonical:")):
            for em in _EMAIL_RE.findall(ls):
                if not _is_noise_email(em):
                    emails.add(em.lower())
                    clues.append({"source": "security_txt", "kind": "email", "value": em.lower()})
            for m in _URL_IN_HDR_RE.finditer(ls):
                sp = urlsplit(f"https://{m.group(1)}")
                if sp.hostname:
                    before = len(domains)
                    _add_dom(domains, sp.hostname, self_host)
                    if len(domains) > before:
                        clues.append({"source": "security_txt", "kind": "domain", "value": normalize_domain(sp.hostname)})


def _parse_manifest_json(text: str, self_host: str, domains: set[str], paths: list[str], seen_paths: set[str]) -> None:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(obj, dict):
        return
    for field in ("start_url", "scope"):
        val = str(obj.get(field) or "").strip()
        if not val:
            continue
        if val.startswith(("http://", "https://")):
            sp = urlsplit(val)
            if sp.hostname:
                _add_dom(domains, sp.hostname, self_host)
            if sp.path:
                _add_path(paths, seen_paths, sp.path)
        else:
            _add_path(paths, seen_paths, val)


def _parse_crossdomain_xml(text: str, self_host: str, domains: set[str], clues: list[dict[str, str]]) -> None:
    for m in _CROSSDOMAIN_RE.finditer(text):
        d = m.group(1).strip()
        if d == "*":
            clues.append({"source": "crossdomain", "kind": "risk", "value": "wildcard_allow_access_from"})
            continue
        before = len(domains)
        _add_dom(domains, d, self_host)
        if len(domains) > before:
            clues.append({"source": "crossdomain", "kind": "domain", "value": normalize_domain(d.lstrip("*."))})


def harvest_meta_files(
    svc_key: str,
    guard: AssetScopeGuard,
    resolver: Callable[[str], list[str]] | None = None,
    *,
    max_requests: int = 5,
    max_bytes: int = 524288,
) -> dict[str, Any]:
    """Low-impact read-only harvest of robots/sitemap/.well-known/manifest/crossdomain (bounded)."""
    base_url, host, _, _ = normalize_service_url(svc_key)
    self_host = normalize_domain(host)
    domains: set[str] = set()
    paths: list[str] = []
    seen_paths: set[str] = set()
    emails: set[str] = set()
    clues: list[dict[str, str]] = []
    fetched: list[str] = []
    sso_issuer = ""

    for path in _META_PATHS[: max(0, int(max_requests))]:
        url = f"{base_url}{path}"
        resp = fetch_http_pinned(url, guard=guard, max_bytes=max_bytes, resolver=resolver)
        if resp.error_kind != "ok" or resp.status != 200 or not resp.body:
            continue
        text = decode_body(resp.body[:max_bytes], resp.content_type)
        ct = (resp.content_type or "").lower()
        fetched.append(path)
        if path == "/robots.txt" and "text/html" not in ct:
            _parse_robots_txt(text, self_host, domains, paths, seen_paths, clues)
        elif path == "/sitemap.xml" and ("xml" in ct or "<urlset" in text[:400].lower() or "<sitemapindex" in text[:400].lower()):
            _parse_sitemap_xml(text, self_host, domains, paths, seen_paths, clues)
        elif path == "/.well-known/openid-configuration" and text.lstrip().startswith("{"):
            sso_issuer = _parse_openid_config(text, self_host, domains, paths, seen_paths, clues) or sso_issuer
        elif path == "/.well-known/security.txt" and "text/html" not in ct:
            _parse_security_txt(text, self_host, domains, emails, clues)
        elif path == "/manifest.json" and text.lstrip().startswith("{"):
            _parse_manifest_json(text, self_host, domains, paths, seen_paths)
        elif path == "/crossdomain.xml" and "cross-domain-policy" in text[:400].lower():
            _parse_crossdomain_xml(text, self_host, domains, clues)

    env_config_map: dict[str, str] = {}
    from ..extract import extract_js_clues
    for rpath in _RUNTIME_CONFIG_PATHS:
        url = f"{base_url}{rpath}"
        resp = fetch_http_pinned(url, guard=guard, max_bytes=131072, resolver=resolver)
        if resp.error_kind != "ok" or resp.status != 200 or not resp.body:
            continue
        ct = (resp.content_type or "").lower()
        if "text/html" in ct:
            continue
        text = decode_body(resp.body[:131072], resp.content_type)
        if text.lstrip()[:15].lower().startswith("<!doctype"):
            continue
        fetched.append(rpath)
        jclues = extract_js_clues(base_url, text, js_url=url)
        rc_map = (jclues.frontend_intel or {}).get("env_config_map") or {}
        for k, v in list(rc_map.items())[:30]:
            env_config_map[str(k)] = str(v)
        for eh in (jclues.env_hosts or [])[:15]:
            _add_dom(domains, eh, self_host)

    return {
        "domains": sorted(domains)[:60],
        "paths": paths[:80],
        "emails": sorted(emails)[:20],
        "clues": clues[:80],
        "sso_issuer": sso_issuer,
        "fetched_paths": fetched,
        "env_config_map": env_config_map,
    }
