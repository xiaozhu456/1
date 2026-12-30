"""Optional lightweight headless Playwright SPA renderer with strict read-only scope guardrails.

Hard safety invariants:
- Lazy-imports `playwright.sync_api` so core images run cleanly without Chromium installed.
- `make_route_handler` ONLY allows `IN_SCOPE` `GET`/`HEAD` requests; aborts writes, out-of-scope
  origins, private/metadata SSRF, and heavy media/font/image assets.
- Extracts `localStorage`/`sessionStorage` KEY NAMES ONLY (never values).
- Passes all captured URLs/titles/config values through `redact_secrets()`.
"""

from __future__ import annotations

import base64
import importlib.util
import os
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..extract import _SECRET_ENV_KEY_RE, _flatten_config_dict
from ..guardrail import AssetScopeGuard, redact_secrets
from ..models import ScopeStatus

_SKIPPED_RESOURCE_TYPES = frozenset({"image", "media", "font", "eventsource", "websocket"})
_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
_STATIC_EXT_SKIP = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".css", ".map")
_MAX_XHR_DEFAULT = 80
_MAX_JS_DEFAULT = 40


def is_playwright_available() -> bool:
    """Return True if the `playwright` package is importable in the current environment."""
    if importlib.util.find_spec("playwright") is None:
        return False
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except Exception:
        return False


def _is_spa_worker_online(timeout: float = 1.5) -> bool:
    """Check whether any remote Celery worker is currently consuming the `spa_render` queue."""
    try:
        from ..tasks.common import celery_app

        insp = celery_app.control.inspect(timeout=timeout)
        active = insp.active_queues() or {}
        for queues in active.values():
            for q in queues or []:
                if isinstance(q, dict) and q.get("name") == "spa_render":
                    return True
    except Exception:
        return False
    return False


def get_spa_runtime_status() -> dict[str, Any]:
    local_ok = is_playwright_available()
    worker_ok = _is_spa_worker_online() if not local_ok else False
    return {
        "available": bool(local_ok or worker_ok),
        "local_playwright": local_ok,
        "worker_online": worker_ok,
    }


def _safe_endpoint_record(url: str, method: str, resource_type: str, status: int | None = None) -> dict[str, Any] | None:
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    path = parsed.path or "/"
    low_path = path.lower()
    if low_path.endswith(_STATIC_EXT_SKIP) or low_path.endswith(".js"):
        return None
    param_names = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k})[:20]
    rec: dict[str, Any] = {
        "method": (method or "GET").upper(),
        "url": f"{parsed.scheme}://{parsed.netloc}{path}",
        "path": path[:200],
        "param_names": param_names,
        "resource_type": resource_type,
    }
    if status is not None:
        rec["status"] = int(status)
    return rec


def make_route_handler(
    guard: AssetScopeGuard,
    *,
    capture_screenshot: bool = False,
    blocked_external_hosts: set[str] | None = None,
    blocked_writes: list[str] | None = None,
    blocked_media: list[int] | None = None,
):
    """Build a Playwright `page.route` callback enforcing read-only IN_SCOPE safety."""

    def _handler(route: Any) -> None:
        req = route.request
        url = str(getattr(req, "url", "") or "")
        method = str(getattr(req, "method", "GET") or "GET").upper()
        rtype = str(getattr(req, "resource_type", "") or "").lower()

        if rtype in _SKIPPED_RESOURCE_TYPES or (rtype == "stylesheet" and not capture_screenshot):
            if blocked_media is not None:
                blocked_media[0] += 1
            route.abort()
            return

        # Block non-HTTP(S) schemes other than harmless data/about blobs
        parsed = urlsplit(url)
        if parsed.scheme in ("data", "about", "blob"):
            route.continue_()
            return
        if parsed.scheme not in ("http", "https"):
            route.abort()
            return

        if method not in _ALLOWED_METHODS:
            if blocked_writes is not None and len(blocked_writes) < 50:
                blocked_writes.append(f"{method} {parsed.scheme}://{parsed.netloc}{parsed.path}"[:160])
            route.abort()
            return

        scope_st = guard.classify_url(url)
        if scope_st != ScopeStatus.IN_SCOPE:
            host = (parsed.hostname or "").lower()
            if host and blocked_external_hosts is not None and len(blocked_external_hosts) < 80:
                blocked_external_hosts.add(host)
            route.abort()
            return

        route.continue_()

    return _handler


def _extract_dom_snapshot(page: Any, final_url: str, guard: AssetScopeGuard) -> dict[str, Any]:
    """Evaluate read-only DOM extraction returning links, forms, storage KEY NAMES only, and redacted window config."""
    raw = page.evaluate(
        """() => {
            const safeKeys = (st) => {
                try { return Object.keys(st).slice(0, 80); } catch (e) { return []; }
            };
            const links = [];
            for (const a of Array.from(document.querySelectorAll('a[href]')).slice(0, 150)) {
                const h = a.getAttribute('href') || '';
                if (h && !h.startsWith('javascript:') && !h.startsWith('mailto:') && !h.startsWith('#')) {
                    links.push(h.slice(0, 240));
                }
            }
            const forms = [];
            for (const f of Array.from(document.querySelectorAll('form')).slice(0, 20)) {
                const inputs = Array.from(f.querySelectorAll('input[name],select[name],textarea[name]'))
                    .map(el => el.getAttribute('name')).filter(Boolean).slice(0, 20);
                forms.push({action: (f.getAttribute('action') || '').slice(0, 200), method: (f.getAttribute('method') || 'GET').toUpperCase(), inputs});
            }
            const scripts = Array.from(document.querySelectorAll('script[src]'))
                .map(s => (s.getAttribute('src') || '').slice(0, 300)).filter(Boolean).slice(0, 80);
            const winCfg = {};
            try {
                for (const k of Object.keys(window)) {
                    if (/(?:config|env)/i.test(k) && !/^webkit|^moz|^chrome|^on/i.test(k)) {
                        const v = window[k];
                        if (v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Element)) {
                            try {
                                const s = JSON.stringify(v);
                                if (s && s.length < 16384) winCfg[k] = JSON.parse(s);
                            } catch (e) {}
                        }
                    }
                    if (Object.keys(winCfg).length >= 10) break;
                }
            } catch (e) {}
            return {
                title: String(document.title || '').slice(0, 240),
                links,
                forms,
                scripts,
                storage_keys: {
                    localStorage: safeKeys(window.localStorage),
                    sessionStorage: safeKeys(window.sessionStorage),
                },
                window_configs: winCfg,
            };
        }"""
    )
    if not isinstance(raw, dict):
        return {}

    links: list[str] = []
    seen_links: set[str] = set()
    for href in raw.get("links") or []:
        abs_u = urljoin(final_url, str(href or "").strip())
        if not abs_u or abs_u in seen_links:
            continue
        if guard.classify_url(abs_u) == ScopeStatus.IN_SCOPE:
            seen_links.add(abs_u)
            links.append(redact_secrets(abs_u)[:260])
        if len(links) >= 100:
            break

    dom_scripts: list[str] = []
    for src in raw.get("scripts") or []:
        abs_s = urljoin(final_url, str(src or "").strip())
        if abs_s.startswith(("http://", "https://")) and abs_s not in dom_scripts:
            dom_scripts.append(redact_secrets(abs_s)[:300])

    flat_cfg: dict[str, str] = {}
    win_cfgs = raw.get("window_configs")
    if isinstance(win_cfgs, dict):
        for name, obj in win_cfgs.items():
            if isinstance(obj, dict):
                _flatten_config_dict(obj, str(name)[:40], flat_cfg, limit=50)
            elif isinstance(obj, (str, int, float, bool)):
                if _SECRET_ENV_KEY_RE.search(str(name)):
                    flat_cfg[str(name)[:40]] = "[REDACTED]"
                else:
                    flat_cfg[str(name)[:40]] = redact_secrets(str(obj))[:200]

    sk = raw.get("storage_keys") if isinstance(raw.get("storage_keys"), dict) else {}
    return {
        "rendered_title": redact_secrets(str(raw.get("title") or ""))[:200],
        "rendered_links": links,
        "forms": list(raw.get("forms") or [])[:20],
        "dom_scripts": dom_scripts[:60],
        "storage_key_names": {
            "localStorage": [str(k)[:80] for k in (sk.get("localStorage") or [])][:80],
            "sessionStorage": [str(k)[:80] for k in (sk.get("sessionStorage") or [])][:80],
        },
        "window_config_keys": flat_cfg,
    }


def render_spa_page(
    url: str,
    *,
    guard: AssetScopeGuard,
    proxy_url: str | None = None,
    timeout_sec: int = 20,
    max_xhr: int = _MAX_XHR_DEFAULT,
    max_js: int = _MAX_JS_DEFAULT,
    capture_screenshot: bool = False,
    playwright_factory: Any | None = None,
) -> dict[str, Any]:
    """Render one IN_SCOPE URL inside headless Chromium and collect read-only SPA intelligence."""
    if guard.classify_url(url) != ScopeStatus.IN_SCOPE:
        return {"available": True, "ok": False, "error": "target_out_of_scope", "url": url}

    if playwright_factory is None:
        if not is_playwright_available():
            return {"available": False, "ok": False, "error": "playwright_not_installed", "url": url}
        from playwright.sync_api import sync_playwright

        playwright_factory = sync_playwright

    timeout_ms = max(5, min(int(timeout_sec), 60)) * 1000
    xhr_map: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    js_urls: list[str] = []
    js_seen: set[str] = set()
    blocked_external_hosts: set[str] = set()
    blocked_writes: list[str] = []
    blocked_media = [0]

    def _on_response(resp: Any) -> None:
        try:
            r_url = str(getattr(resp, "url", "") or "")
            req = getattr(resp, "request", None)
            r_type = str(getattr(req, "resource_type", "") or "").lower()
            method = str(getattr(req, "method", "GET") or "GET").upper()
            status = getattr(resp, "status", None)
            headers = getattr(resp, "headers", None) or {}
            ctype = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()

            if guard.classify_url(r_url) != ScopeStatus.IN_SCOPE:
                return

            if r_type == "script" or ".js" in urlsplit(r_url).path.lower():
                clean_js = redact_secrets(r_url)[:300]
                if clean_js not in js_seen and len(js_urls) < max_js:
                    js_seen.add(clean_js)
                    js_urls.append(clean_js)
                return

            if r_type in ("xhr", "fetch") or "application/json" in ctype:
                rec = _safe_endpoint_record(r_url, method, r_type or "json", status)
                if rec and len(xhr_map) < max_xhr:
                    dedup_key = (rec["method"], rec["url"], tuple(rec["param_names"]))
                    xhr_map[dedup_key] = rec
        except Exception:
            return

    screenshot_b64 = ""
    with playwright_factory() as pw:
        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
        }
        exec_cand = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", "").strip()
        if not exec_cand and Path("/usr/bin/chromium").exists():
            exec_cand = "/usr/bin/chromium"
        if exec_cand:
            launch_kwargs["executable_path"] = exec_cand
        browser = pw.chromium.launch(**launch_kwargs)
        try:
            ctx_kwargs: dict[str, Any] = {
                "viewport": {"width": 800, "height": 500},
                "ignore_https_errors": not bool(getattr(guard.config, "verify_tls", True)),
                "user_agent": str(getattr(guard.config, "user_agent", "") or "asset-graph-spa/0.2"),
            }
            if proxy_url and str(proxy_url).strip():
                ctx_kwargs["proxy"] = {"server": str(proxy_url).strip()}
            context = browser.new_context(**ctx_kwargs)
            page = context.new_page()
            page.route(
                "**/*",
                make_route_handler(
                    guard,
                    capture_screenshot=capture_screenshot,
                    blocked_external_hosts=blocked_external_hosts,
                    blocked_writes=blocked_writes,
                    blocked_media=blocked_media,
                ),
            )
            page.on("response", _on_response)

            nav_mode = "networkidle"
            try:
                page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            except Exception:
                nav_mode = "domcontentloaded"
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_timeout(2000)
                except Exception:
                    pass

            final_url = redact_secrets(str(getattr(page, "url", url) or url))[:500]
            dom = _extract_dom_snapshot(page, final_url, guard)
            for s in dom.pop("dom_scripts", []):
                if s not in js_seen and len(js_urls) < max_js:
                    js_seen.add(s)
                    js_urls.append(s)

            if capture_screenshot:
                try:
                    img_bytes = page.screenshot(type="jpeg", quality=55, full_page=False)
                    if img_bytes:
                        screenshot_b64 = base64.b64encode(img_bytes).decode("ascii")
                except Exception:
                    screenshot_b64 = ""
            context.close()
        finally:
            browser.close()

    return {
        "available": True,
        "ok": True,
        "url": redact_secrets(url)[:500],
        "final_url": final_url,
        "nav_mode": nav_mode,
        "rendered_title": dom.get("rendered_title", ""),
        "xhr_endpoints": list(xhr_map.values()),
        "loaded_js_urls": js_urls,
        "rendered_links": dom.get("rendered_links", []),
        "forms": dom.get("forms", []),
        "storage_key_names": dom.get("storage_key_names", {"localStorage": [], "sessionStorage": []}),
        "window_config_keys": dom.get("window_config_keys", {}),
        "blocked_external_hosts": sorted(blocked_external_hosts)[:50],
        "blocked_writes": blocked_writes[:20],
        "blocked_media_count": blocked_media[0],
        "screenshot_b64": screenshot_b64,
    }
