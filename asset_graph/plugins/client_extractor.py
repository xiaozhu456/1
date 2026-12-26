"""Safe in-memory APK / AAB / IPA / ZIP / WeChat .wxapkg static endpoint & domain extractor.

Security guarantees:
- Pure in-memory parsing (never extracts files to disk -> zero Zip-Slip risk).
- Strict size & entry caps (default max upload 30 MiB, entry 10 MiB, total scanned 80 MiB, 2000 entries).
- Secrets are redacted via `guardrail.redact_secrets` before returning.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from typing import Any
from urllib.parse import urlsplit

from ..guardrail import redact_secrets
from ..models import NodeKind, SeedRecord, normalize_domain

MAX_UPLOAD_BYTES = 30 * 1024 * 1024
MAX_ENTRY_BYTES = 10 * 1024 * 1024
MAX_TOTAL_SCANNED_BYTES = 80 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2000

_INTERESTING_EXTS = (
    ".dex", ".js", ".mjs", ".cjs", ".json", ".xml", ".html", ".htm",
    ".txt", ".properties", ".cfg", ".conf", ".ini", ".plist", ".yaml", ".yml",
    ".wxss", ".wxml", ".wxs", ".appservice",
)
_INTERESTING_NAMES = ("androidmanifest.xml", "info.plist", "config.json", "app.json", "project.config.json")

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-:\[\]]{3,220}(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{0,200})?")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|cn|net|org|io|app|cloud|dev|co|me|ai|cc|tv|vip|xyz|info|biz|top|tech|site|online|store|shop|edu|gov|hk|tw|uk|us|de|jp|sg|au|eu)\b", re.IGNORECASE)
_API_PATH_RE = re.compile(r"""["'`](/(?:api|v[0-9]+|rest|graphql|oauth|auth|admin|manage|portal|internal|open|rpc|gateway|service)/[A-Za-z0-9._\-/{}:]{1,120})["'`]""")
_CLOUD_BUCKET_MARKERS = (
    "aliyuncs.com", "myqcloud.com", "amazonaws.com", "blob.core.windows.net",
    "storage.googleapis.com", "firebaseio.com", "firebasestorage.googleapis.com",
    "qiniucdn.com", "qiniup.com", "bcebos.com", "myhuaweicloud.com",
)
_NOISE_DOMAINS = frozenset({
    "schemas.android.com", "www.w3.org", "w3.org", "ns.adobe.com", "xml.org",
    "apache.org", "www.apache.org", "github.com", "www.github.com",
    "fonts.googleapis.com", "fonts.gstatic.com", "googleapis.com",
    "play.google.com", "apps.apple.com", "itunes.apple.com",
    "example.com", "www.example.com", "localhost.localdomain", "android.com",
    "developer.android.com", "facebook.com", "graph.facebook.com", "twitter.com",
    "youtube.com", "instagram.com", "linkedin.com", "weixin.qq.com", "res.wx.qq.com",
    "servicewechat.com", "map.qq.com", "sentry.io", "mozilla.org", "openxmlformats.org",
    "purl.org", "xmlpull.org", "creativecommons.org", "jquery.com", "npmjs.org",
})
_SECRET_PATTERNS = (
    ("aws_ak", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aliyun_ak", re.compile(r"\bLTAI[0-9A-Za-z]{12,24}\b")),
    ("github_tok", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b")),
    ("slack_tok", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("stripe_key", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)
_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")


def _is_noise_host(host: str) -> bool:
    h = normalize_domain(host)
    if not h or h in _NOISE_DOMAINS:
        return True
    if any(h.endswith(f".{nd}") for nd in ("android.com", "w3.org", "schemas.android.com", "example.com", "googleapis.com")):
        # Keep storage.googleapis.com / firebasestorage.googleapis.com as cloud clues
        if not any(mk in h for mk in _CLOUD_BUCKET_MARKERS):
            return True
    if h.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".js", ".css", ".java", ".kt", ".class", ".dex", ".xml")):
        return True
    return False


def _extract_strings_from_bytes(name: str, data: bytes) -> str:
    low = name.lower()
    if low.endswith(".dex") or b"\x00" in data[:1024]:
        # Binary DEX / compiled AndroidManifest / resources -> pull printable ASCII chunks cleanly.
        chunks = [m.group(0).decode("ascii", errors="ignore") for m in _PRINTABLE_ASCII_RE.finditer(data)]
        return "\n".join(chunks)
    try:
        return data.decode("utf-8", errors="ignore")
    except Exception:
        return data.decode("latin-1", errors="ignore")


def _parse_wxapkg_entries(raw: bytes) -> list[tuple[str, bytes]]:
    """Parse standard unencrypted WeChat MiniProgram `.wxapkg` container (0xBE ... 0xED)."""
    if len(raw) < 18 or raw[0] != 0xBE or raw[13] != 0xED:
        raise ValueError("不是有效的未加密 .wxapkg 文件（缺少 0xBE..0xED 文件头，可能为加密包）")
    _info1, index_len, _body_len = struct.unpack(">III", raw[1:13])
    if index_len <= 0 or 14 + index_len > len(raw):
        raise ValueError("无效的 .wxapkg 索引长度")
    pos = 14
    (file_count,) = struct.unpack(">I", raw[pos : pos + 4])
    pos += 4
    if file_count > MAX_ARCHIVE_ENTRIES:
        raise ValueError(f".wxapkg 条目数超限 ({file_count} > {MAX_ARCHIVE_ENTRIES})")
    entries: list[tuple[str, bytes]] = []
    total = 0
    for _ in range(file_count):
        if pos + 4 > 14 + index_len:
            break
        (name_len,) = struct.unpack(">I", raw[pos : pos + 4])
        pos += 4
        if name_len <= 0 or name_len > 1024 or pos + name_len + 8 > 14 + index_len:
            break
        fname = raw[pos : pos + name_len].decode("utf-8", errors="ignore")
        pos += name_len
        offset, size = struct.unpack(">II", raw[pos : pos + 8])
        pos += 8
        if size > MAX_ENTRY_BYTES or offset + size > len(raw):
            continue
        if total + size > MAX_TOTAL_SCANNED_BYTES:
            break
        total += size
        entries.append((fname, raw[offset : offset + size]))
    return entries


def _is_interesting_entry(name: str) -> bool:
    low = (name or "").lower().replace("\\", "/")
    base = low.rsplit("/", 1)[-1]
    if base in _INTERESTING_NAMES:
        return True
    return any(low.endswith(ext) for ext in _INTERESTING_EXTS)


def extract_client_package(
    filename: str,
    raw_bytes: bytes,
    *,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    max_urls: int = 400,
    max_domains: int = 300,
    max_api_paths: int = 200,
) -> dict[str, Any]:
    """Parse an uploaded `.apk`/`.aab`/`.ipa`/`.zip`/`.wxapkg` in memory and return extracted clues & SeedRecords."""
    if not raw_bytes:
        raise ValueError("上传文件为空")
    if len(raw_bytes) > max_upload_bytes:
        raise ValueError(f"文件过大（{len(raw_bytes)} bytes > 上限 {max_upload_bytes} bytes）")

    fname = (filename or "package.zip").strip()
    low = fname.lower()
    pkg_type = "wxapkg" if low.endswith(".wxapkg") else (
        "apk" if low.endswith(".apk") else (
            "aab" if low.endswith(".aab") else (
                "ipa" if low.endswith(".ipa") else "zip"
            )
        )
    )

    urls: set[str] = set()
    ws_urls: set[str] = set()
    domains: set[str] = set()
    api_paths: set[str] = set()
    cloud_urls: set[str] = set()
    secret_hints: list[dict[str, str]] = []
    seen_secrets: set[tuple[str, str]] = set()
    scanned_entries = 0
    scanned_bytes = 0
    skipped_large = 0

    def _scan_text(entry_name: str, text: str) -> None:
        for m in _URL_RE.finditer(text):
            u = m.group(0).rstrip(".,;\"')]>}")
            sp = urlsplit(u)
            host = normalize_domain(sp.hostname or "")
            if not host or _is_noise_host(host):
                continue
            if any(mk in host for mk in _CLOUD_BUCKET_MARKERS):
                if len(cloud_urls) < 100:
                    cloud_urls.add(u[:240])
            if sp.scheme.lower() in ("ws", "wss"):
                if len(ws_urls) < 100:
                    ws_urls.add(u[:240])
            elif len(urls) < max_urls:
                urls.add(u[:240])
            if len(domains) < max_domains:
                domains.add(host)

        for m in _DOMAIN_RE.finditer(text):
            host = normalize_domain(m.group(0))
            if not host or _is_noise_host(host):
                continue
            if len(domains) < max_domains:
                domains.add(host)

        for m in _API_PATH_RE.finditer(text):
            if len(api_paths) < max_api_paths:
                api_paths.add(m.group(1))

        for label, pat in _SECRET_PATTERNS:
            for m in pat.finditer(text):
                raw_val = m.group(0)
                red = redact_secrets(f"token={raw_val}")
                masked = red.split("=", 1)[-1][:48] if "=" in red else "[REDACTED]"
                # Show only short prefix + redacted marker
                short_key = (label, raw_val[:8])
                if short_key in seen_secrets or len(secret_hints) >= 30:
                    continue
                seen_secrets.add(short_key)
                secret_hints.append({"kind": label, "entry": entry_name[:80], "preview": masked})

    if pkg_type == "wxapkg":
        entries = _parse_wxapkg_entries(raw_bytes)
        for ename, edata in entries:
            if not _is_interesting_entry(ename):
                continue
            scanned_entries += 1
            scanned_bytes += len(edata)
            _scan_text(ename, _extract_strings_from_bytes(ename, edata))
    else:
        if not zipfile.is_zipfile(io.BytesIO(raw_bytes)):
            raise ValueError(f"无法识别为有效的 ZIP/APK/AAB/IPA 或 .wxapkg 包：{fname}")
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            infos = zf.infolist()[:MAX_ARCHIVE_ENTRIES]
            for info in infos:
                if info.is_dir() or not _is_interesting_entry(info.filename):
                    continue
                if info.file_size > MAX_ENTRY_BYTES or scanned_bytes + info.file_size > MAX_TOTAL_SCANNED_BYTES:
                    skipped_large += 1
                    continue
                with zf.open(info, "r") as fh:
                    data = fh.read(MAX_ENTRY_BYTES + 1)
                if len(data) > MAX_ENTRY_BYTES:
                    skipped_large += 1
                    continue
                scanned_entries += 1
                scanned_bytes += len(data)
                _scan_text(info.filename, _extract_strings_from_bytes(info.filename, data))

    # Build SeedRecords for ingestion (deduped URLs first, then bare domains)
    seeds: list[SeedRecord] = []
    seen_seed: set[str] = set()
    for u in sorted(urls):
        if u not in seen_seed:
            seen_seed.add(u)
            seeds.append(
                SeedRecord(
                    raw=u,
                    kind=NodeKind.SERVICE,
                    value=u,
                    source="client_import",
                    evidence_ref=f"client_pkg:{pkg_type}:{fname[:80]}",
                    extra_props={"package_type": pkg_type, "package_name": fname[:120]},
                )
            )
    for d in sorted(domains):
        if d not in seen_seed:
            seen_seed.add(d)
            seeds.append(
                SeedRecord(
                    raw=d,
                    kind=NodeKind.DOMAIN,
                    value=d,
                    source="client_import",
                    evidence_ref=f"client_pkg:{pkg_type}:{fname[:80]}",
                    extra_props={"package_type": pkg_type, "package_name": fname[:120]},
                )
            )

    return {
        "filename": fname,
        "package_type": pkg_type,
        "size_bytes": len(raw_bytes),
        "scanned_entries": scanned_entries,
        "scanned_bytes": scanned_bytes,
        "skipped_large": skipped_large,
        "urls": sorted(urls),
        "ws_urls": sorted(ws_urls),
        "domains": sorted(domains),
        "api_paths": sorted(api_paths),
        "cloud_urls": sorted(cloud_urls),
        "secret_hints": secret_hints,
        "seeds": seeds,
    }
