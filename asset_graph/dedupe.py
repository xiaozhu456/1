"""5-dimensional weighted fingerprinting, noise stripping, pure-Python mmh3_32, and clustering."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from html.parser import HTMLParser
from typing import Any

from .db.sqlite_store import SQLiteAssetStore
from .models import BaselineMode, EdgeRel, LivenessTier, NodeKind, ScopeStatus, infer_env_tag

_VOLATILE_HEADERS = {
    "date",
    "content-length",
    "etag",
    "last-modified",
    "age",
    "set-cookie",
    "x-request-id",
    "x-trace-id",
    "x-amzn-requestid",
    "cf-ray",
    "expires",
    "cache-control",
    "connection",
    "keep-alive",
    "transfer-encoding",
}

_STANDARD_HTTP_HEADERS = {
    "server",
    "content-type",
    "content-encoding",
    "vary",
    "location",
    "www-authenticate",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "content-security-policy",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "x-xss-protection",
    "x-powered-by",
    "via",
    "pragma",
    "alt-svc",
    "accept-ranges",
    "x-cache",
    "x-served-by",
    "x-download-options",
    "x-robots-tag",
    "x-permitted-cross-domain-policies",
    "x-dns-prefetch-control",
    "x-runtime",
    "x-version",
    "x-cache-hits",
    "x-cache-status",
    "x-origin-cache",
    "x-proxy-cache",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "x-correlation-id",
    "x-forwarded-for",
    "x-ua-compatible",
    "x-aspnet-version",
    "x-aspnetmvc-version",
}

_STANDARD_VENDOR_X_PREFIXES = (
    "x-amz-", "x-amzn-", "x-azure-", "x-goog-", "x-ms-", "x-gcp-",
    "x-fastly-", "x-vercel-", "x-netlify-", "x-cdn-", "x-timer", "x-varnish",
    "x-hs-", "x-hubspot-", "x-cf-", "x-akamai-", "x-edge-", "x-github-",
    "x-gitlab-", "x-shopify-", "x-shopid", "x-wp-", "x-wix-", "x-zendesk-",
    "x-intercom-", "x-squarespace-", "x-webflow-", "x-sucuri-", "x-litespeed-",
    "x-datadog-", "x-newrelic-", "x-sentry-", "x-b3-", "x-envoy-",
    "x-railway-", "x-render-", "x-fly-", "x-k8s-", "x-ingress-",
    "x-turbo-charged-by", "x-powered-cms",
)

_HASHED_ASSET_RE = re.compile(r"[.\-][0-9a-f]{6,32}(?=\.(?:js|css|png|svg|woff2?|ico))", re.IGNORECASE)
_UUID_INLINE_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_UNIX_TS_RE = re.compile(r"\b1[4-9]\d{8,11}\b")
_NOISE_KV_RE = re.compile(
    r'(["\']?(?:request_?id|trace_?id|nonce|timestamp|req_?id|span_?id)["\']?\s*[:=]\s*["\']?)[^"\'\s,;}&]+',
    re.IGNORECASE,
)


def strip_dynamic_noise(text: str) -> str:
    """Strip dynamic UUIDs, ISO/Unix timestamps, request/trace IDs, and nonces before hashing."""
    if not text:
        return ""
    out = _UUID_INLINE_RE.sub("<UUID>", text)
    out = _ISO_TS_RE.sub("<TS>", out)
    out = _UNIX_TS_RE.sub("<EPOCH>", out)
    out = _NOISE_KV_RE.sub(r"\1<NOISE>", out)
    return out


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python signed 32-bit MurmurHash3 (Shodan/FOFA compatible for favicon bytes)."""
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    nblocks = length // 4

    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4 : i * 4 + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 >= 0x80000000:
        h1 -= 0x100000000
    return h1


def compute_favicon_hashes(raw: bytes) -> tuple[str, str]:
    """Return `(favicon_mmh3_str, favicon_sha256_hex)` using base64-76 wrapping."""
    b64 = base64.encodebytes(raw)
    return str(mmh3_32(b64)), hashlib.sha256(raw).hexdigest()


class _SkeletonParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tokens: list[str] = []
        self._in_title = False
        self.title = ""
        self.meta_generator = ""
        self.static_assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if tl == "title":
            self._in_title = True
        elif tl == "meta" and amap.get("name", "").lower() == "generator" and amap.get("content"):
            self.meta_generator = amap["content"].strip()[:80]
        attr_names = sorted(amap.keys())
        static_hints: list[str] = []
        for k, v in attrs:
            if k.lower() in ("src", "href") and v:
                base_path = v.split("?", 1)[0].split("#", 1)[0]
                norm = _HASHED_ASSET_RE.sub("", base_path)
                if norm.lower().endswith((".js", ".css", ".ico", ".png", ".svg", ".woff", ".woff2")):
                    self.static_assets.append(norm[:96])
                    if norm.lower().endswith((".js", ".css", ".ico")):
                        static_hints.append(norm[:64])
        self.tokens.append(f"<{tl}:{','.join(attr_names)}:{','.join(sorted(static_hints))}>")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title) < 120:
            self.title += data.strip()


def extract_static_assets_and_meta(body_text: str) -> tuple[list[str], str]:
    """Extract normalized static asset paths (for Jaccard clustering) and `meta[name=generator]`."""
    if "<" not in body_text:
        return [], ""
    parser = _SkeletonParser()
    parser.feed(body_text[:131072])
    parser.close()
    return sorted(set(parser.static_assets)), parser.meta_generator


def compute_skeleton_and_title(body_text: str, content_type: str = "") -> tuple[str, str]:
    """Return `(skeleton_hash_16, title)` resilient to timestamps, UUIDs, nonces, and asset hashes."""
    ct = (content_type or "").lower()
    cleaned = strip_dynamic_noise(body_text)
    stripped = cleaned.strip()
    if "json" in ct or stripped.startswith("{") or stripped.startswith("["):
        try:
            obj = json.loads(stripped)
            shape = _json_shape(obj)
            return hashlib.sha256(shape.encode("utf-8")).hexdigest()[:16], ""
        except json.JSONDecodeError:
            pass

    if "<" in stripped:
        parser = _SkeletonParser()
        parser.feed(cleaned[:131072])
        parser.close()
        if parser.tokens:
            sig = "|".join(parser.tokens[:500])
            return hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16], parser.title[:120]

    norm = re.sub(r"\d+", "#", stripped[:4096])
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16], ""


def _json_shape(obj: Any, depth: int = 0) -> str:
    if depth >= 3:
        return type(obj).__name__
    if isinstance(obj, dict):
        items = ",".join(f"{k}:{_json_shape(obj[k], depth + 1)}" for k in sorted(obj.keys())[:40])
        return "{" + items + "}"
    if isinstance(obj, list):
        sample = _json_shape(obj[0], depth + 1) if obj else ""
        return f"[{sample}]"
    return type(obj).__name__


def compute_header_signature(headers: dict[str, str], header_order: list[str] | None = None) -> tuple[str, list[str]]:
    """Return `(header_sig_hash, custom_x_headers)` excluding volatile headers."""
    order = header_order if header_order else list(headers.keys())
    stable_seq: list[str] = []
    custom_headers: list[str] = []
    lower_map = {k.lower(): v for k, v in headers.items()}

    for raw_name in order:
        lname = raw_name.lower()
        if lname in _VOLATILE_HEADERS:
            continue
        if lname == "server":
            stable_seq.append(f"server={lower_map.get('server', '').split('/', 1)[0].lower()}")
        else:
            stable_seq.append(lname)
        if (
            lname.startswith("x-")
            and lname not in _STANDARD_HTTP_HEADERS
            and not lname.startswith(_STANDARD_VENDOR_X_PREFIXES)
        ):
            if lname not in custom_headers:
                custom_headers.append(lname)

    sig = hashlib.sha256("|".join(stable_seq).encode("utf-8")).hexdigest()[:16] if stable_seq else ""
    return sig, sorted(custom_headers)


def detect_error_shape_deviation(
    status: int | None,
    body_text: str,
    headers: dict[str, str],
    standard_shapes: dict[str, list[str]],
) -> tuple[str, bool, list[str]]:
    """Return `(error_shape_sig, is_deviation, sorted_keys)` for JSON 4xx/5xx responses."""
    if status is None or status < 400:
        return "", False, []
    stripped = body_text.strip()
    if not stripped.startswith("{"):
        return "", False, []
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return "", False, []
    if not isinstance(obj, dict) or not obj:
        return "", False, []
    keys = sorted(str(k) for k in obj.keys())
    sig = hashlib.sha256(",".join(keys).encode("utf-8")).hexdigest()[:16]
    known_shapes = list(standard_shapes.values())
    if keys in known_shapes:
        return sig, False, keys
    low_headers = {k.lower(): v.lower() for k, v in headers.items()}
    server = low_headers.get("server", "")
    is_custom = (
        bool(set(keys) & {"code", "traceid", "trace_id", "errcode", "errmsg", "msg"})
        or any(tok in server for tok in ("spring", "tomcat", "apisix", "kong"))
        or len(keys) >= 3
    )
    return sig, is_custom, keys


def jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


_EMPTY_BODY_HASH = "e3b0c44298fc1c14"


def cluster_services(
    store: SQLiteAssetStore,
    project: str,
    *,
    prefer_non_prod_rep: bool = True,
) -> dict[str, int]:
    """5-dimensional weighted clustering with blacklist filtering, match_reasons, and manual_locked respect."""
    locked_clusters = {c["id"] for c in store.list_clusters(project) if c.get("manual_locked")}
    services = [
        n for n in store.list_nodes(project, NodeKind.SERVICE)
        if n["liveness_tier"] != LivenessTier.UNREACHABLE.value and n.get("cluster_id") not in locked_clusters
    ]
    if not services:
        return {"clusters": 0, "generic_clusters": 0, "representatives": 0, "locked_clusters": len(locked_clusters)}

    by_id = {n["id"]: n for n in services}
    uf = _UnionFind(list(by_id.keys()))
    sig_buckets: dict[tuple[str, str], list[str]] = {}
    generic_buckets: dict[tuple[str, str], list[str]] = {}
    pair_reasons: dict[str, set[str]] = {nid: set() for nid in by_id}

    for node in services:
        props = node["props"]
        nid = node["id"]
        candidates: list[tuple[str, str]] = []
        fav_mmh3 = str(props.get("favicon_mmh3") or "")
        fav_sha = str(props.get("favicon_sha256") or "")
        err_hash = str(props.get("error_page_hash") or "")
        skel = str(props.get("skeleton_hash") or "")
        hsig = str(props.get("header_sig") or "")
        custom_h = list(props.get("custom_headers") or [])
        meta_gen = str(props.get("meta_generator") or "")

        if fav_mmh3:
            if fav_sha and store.is_blacklisted_fingerprint("favicon_sha256", fav_sha):
                generic_buckets.setdefault(("favicon_sha256", fav_sha), []).append(nid)
            else:
                candidates.append(("favicon_mmh3", fav_mmh3))
        if err_hash and err_hash != _EMPTY_BODY_HASH:
            if store.is_blacklisted_fingerprint("error_page_hash", err_hash) or store.is_blacklisted_fingerprint("skeleton_hash", err_hash):
                generic_buckets.setdefault(("error_page_hash", err_hash), []).append(nid)
            elif node["status_class"] not in ("bare_server_404", "cdn_waf_404", "hard_block_403", "non_http"):
                candidates.append(("error_page_hash", err_hash))
        if skel and skel != _EMPTY_BODY_HASH:
            if store.is_blacklisted_fingerprint("skeleton_hash", skel):
                generic_buckets.setdefault(("skeleton_hash", skel), []).append(nid)
            elif node["status_class"] not in ("bare_server_404", "cdn_waf_404", "hard_block_403", "non_http"):
                candidates.append(("skeleton_hash", skel))
        if hsig and (custom_h or meta_gen):
            key_val = f"{hsig}|{meta_gen}" if meta_gen else hsig
            candidates.append(("header_sig", key_val))

        for stype, sval in candidates:
            if store.is_blacklisted_fingerprint(stype, sval):
                generic_buckets.setdefault((stype, sval), []).append(nid)
            else:
                sig_buckets.setdefault((stype, sval), []).append(nid)

    # 1. Exact weighted dimensions (favicon_mmh3=100, error_page_hash=85, skeleton_hash=75, header_sig+custom/meta).
    cluster_bulk: list[tuple[str, str | None, bool]] = []
    for (stype, sval), members in sig_buckets.items():
        if len(members) >= 2:
            for i in range(len(members)):
                for j in range(i + 1, len(members)):
                    na, nb = by_id[members[i]], by_id[members[j]]
                    if _compatible_for_merge(na, nb, stype):
                        uf.union(members[i], members[j])
                        pair_reasons[members[i]].add(stype)
                        pair_reasons[members[j]].add(stype)

    # 2. Static assets Jaccard >= 0.7 (only when >= 2 static assets exist & not bare/waf noise).
    static_items = [
        (n["id"], set(n["props"].get("static_assets") or []))
        for n in services
        if len(n["props"].get("static_assets") or []) >= 2
        and n["status_class"] not in ("bare_server_404", "cdn_waf_404", "hard_block_403", "non_http")
    ]
    for i in range(len(static_items)):
        id_a, assets_a = static_items[i]
        for j in range(i + 1, len(static_items)):
            id_b, assets_b = static_items[j]
            if not _compatible_for_merge(by_id[id_a], by_id[id_b], "static_assets"):
                continue
            sim = jaccard_similarity(assets_a, assets_b)
            if sim >= 0.7:
                uf.union(id_a, id_b)
                reason = f"static_assets_jaccard={sim:.2f}"
                pair_reasons[id_a].add(reason)
                pair_reasons[id_b].add(reason)

    # Record generic default noise clusters WITHOUT merging business representatives.
    generic_count = 0
    for (stype, sval), members in generic_buckets.items():
        if members:
            store.upsert_cluster(
                project,
                stype,
                sval,
                is_generic_default=True,
                representative_node_id=None,
                member_count=len(members),
                match_reasons=[f"blacklisted:{stype}"],
                summary={"note": "blacklisted generic default fingerprint; not merged"},
            )
            generic_count += 1

    groups: dict[str, list[str]] = {}
    for nid in by_id:
        groups.setdefault(uf.find(nid), []).append(nid)

    rep_count = 0
    biz_cluster_count = 0
    for _root_id, members in groups.items():
        ranked = sorted(members, key=lambda nid: _rep_rank_key(by_id[nid], prefer_non_prod_rep), reverse=True)
        rep_id = ranked[0]
        rep_node = by_id[rep_id]
        rep_props = rep_node["props"]
        is_noise_class = rep_node["status_class"] in ("bare_server_404", "cdn_waf_404", "hard_block_403", "non_http")
        if len(members) >= 2 and not is_noise_class:
            if rep_props.get("favicon_mmh3") and not store.is_blacklisted_fingerprint("favicon_mmh3", str(rep_props["favicon_mmh3"])):
                stype, sval = "favicon_mmh3", str(rep_props["favicon_mmh3"])
            elif rep_props.get("error_page_hash") and str(rep_props["error_page_hash"]) != _EMPTY_BODY_HASH and not store.is_blacklisted_fingerprint("error_page_hash", str(rep_props["error_page_hash"])):
                stype, sval = "error_page_hash", str(rep_props["error_page_hash"])
            elif rep_props.get("skeleton_hash") and str(rep_props["skeleton_hash"]) != _EMPTY_BODY_HASH and not store.is_blacklisted_fingerprint("skeleton_hash", str(rep_props["skeleton_hash"])):
                stype, sval = "skeleton_hash", str(rep_props["skeleton_hash"])
            elif rep_props.get("header_sig") and (rep_props.get("custom_headers") or rep_props.get("meta_generator")):
                stype, sval = "header_sig", str(rep_props["header_sig"])
            else:
                stype, sval = "skeleton_hash", f"cluster:{rep_node['canonical_key']}"
        else:
            stype, sval = "skeleton_hash", f"singleton:{rep_node['canonical_key']}"

        reasons: list[str] = []
        if len(members) >= 2:
            merged_set: set[str] = set()
            for m in members:
                merged_set.update(pair_reasons[m])
            reasons = sorted(merged_set) or [stype]

        cid = store.upsert_cluster(
            project,
            stype,
            sval,
            is_generic_default=False,
            representative_node_id=rep_id,
            member_count=len(members),
            match_reasons=reasons,
            summary={"representative_key": rep_node["canonical_key"]},
        )
        biz_cluster_count += 1
        rep_count += 1

        for nid in members:
            is_rep = nid == rep_id
            cluster_bulk.append((nid, cid, is_rep))
            if not is_rep:
                store.upsert_edge(
                    project,
                    nid,
                    rep_id,
                    EdgeRel.SAME_FINGERPRINT,
                    "correlate",
                    f"cluster:{cid}",
                    confidence=90,
                    meta={"sig_type": stype, "sig_value": sval, "match_reasons": reasons},
                )

    if hasattr(store, "bulk_update_node_clusters"):
        store.bulk_update_node_clusters(cluster_bulk)
    else:
        for cnid, ccid, cis_rep in cluster_bulk:
            store.update_node_cluster(cnid, ccid, cis_rep)

    return {
        "clusters": biz_cluster_count,
        "generic_clusters": generic_count,
        "representatives": rep_count,
        "locked_clusters": len(locked_clusters),
    }


def _compatible_for_merge(node_a: dict[str, Any], node_b: dict[str, Any], sig_type: str) -> bool:
    """Prevent false merges between distinct system categories or noise vs business pages."""
    noise_classes = {"bare_server_404", "cdn_waf_404", "hard_block_403", "non_http"}
    sca = str(node_a.get("status_class") or "unknown")
    scb = str(node_b.get("status_class") or "unknown")
    if (sca in noise_classes) != (scb in noise_classes):
        return False
    cat_a = str(node_a.get("asset_category") or "unknown")
    cat_b = str(node_b.get("asset_category") or "unknown")
    if cat_a != "unknown" and cat_b != "unknown" and cat_a != cat_b:
        return False
    if sig_type == "favicon_mmh3":
        # Shared company favicons alone must not collapse distinct page types (e.g. SPA vs ok_biz) or distinct HTML skeletons.
        if sca != scb:
            return False
        skel_a = str((node_a.get("props") or {}).get("skeleton_hash") or "")
        skel_b = str((node_b.get("props") or {}).get("skeleton_hash") or "")
        if skel_a and skel_b and skel_a != skel_b:
            return False
    if sig_type in ("error_page_hash", "skeleton_hash"):
        # Never bridge a live business/redirect service with an error/404/empty page via a shared 404 baseline hash.
        if str(node_a.get("liveness_tier") or "") != str(node_b.get("liveness_tier") or ""):
            return False
        if (sca == "redirect") != (scb == "redirect"):
            return False
        if (sca in ("ok_biz", "spa_shell")) != (scb in ("ok_biz", "spa_shell")):
            return False
    return True


def _rep_rank_key(node: dict[str, Any], prefer_non_prod_rep: bool) -> tuple[Any, ...]:
    in_scope = 1 if node["scope_status"] == ScopeStatus.IN_SCOPE.value else 0
    not_locked = 1 if node["baseline_mode"] not in (BaselineMode.UNIFORM_403.value, BaselineMode.HARD_LOCK_ALL.value) else 0
    tier_map = {
        LivenessTier.BIZ_ALIVE.value: 3,
        LivenessTier.AUTH_GATED.value: 2,
        LivenessTier.HTTP_ERR_OR_BLANK.value: 1,
        LivenessTier.TCP_ONLY.value: 1,
    }
    tier_score = tier_map.get(node["liveness_tier"], 0)
    env = infer_env_tag(str(node["props"].get("host") or node["canonical_key"]))
    env_score = 1 if (prefer_non_prod_rep and env in ("dev", "test", "uat", "pre", "gray")) else 0
    ep_count = int(node["props"].get("extracted_endpoint_count") or 0)
    return (in_scope, not_locked, tier_score, env_score, ep_count, node["canonical_key"])
