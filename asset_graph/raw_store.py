"""Content-addressed zstd raw blob storage with pre-persistence redaction and atomic writes."""

from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

import zstandard as zstd

from .guardrail import redact_bytes


class RawBlobStore:
    """Stores redacted payloads at `<root>/<sha[0:2]>/<sha[2:4]>/<sha>.zst`."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._compressor = zstd.ZstdCompressor(level=3)
        self._decompressor = zstd.ZstdDecompressor()

    def put(self, payload: bytes, content_type: str = "application/octet-stream") -> tuple[str, str, int, int]:
        """Redact, hash, compress, and atomically write bytes.

        Returns `(sha256_hex, posix_rel_path, size_raw, size_zst)`.
        """
        redacted = redact_bytes(payload, content_type)
        digest = hashlib.sha256(redacted).hexdigest()
        rel_path = f"{digest[:2]}/{digest[2:4]}/{digest}.zst"
        target = self.root / digest[:2] / digest[2:4] / f"{digest}.zst"
        if target.exists():
            return digest, rel_path, len(redacted), target.stat().st_size

        target.parent.mkdir(parents=True, exist_ok=True)
        compressed = self._compressor.compress(redacted)
        tmp = target.parent / f".tmp.{uuid.uuid4().hex}"
        with tmp.open("wb") as fh:
            fh.write(compressed)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        return digest, rel_path, len(redacted), len(compressed)

    def get(self, sha256_hex: str) -> bytes | None:
        if len(sha256_hex) != 64:
            return None
        target = self.root / sha256_hex[:2] / sha256_hex[2:4] / f"{sha256_hex}.zst"
        if not target.exists():
            return None
        return self._decompressor.decompress(target.read_bytes())

    def delete(self, sha256_hex: str) -> bool:
        if len(sha256_hex) != 64:
            return False
        target = self.root / sha256_hex[:2] / sha256_hex[2:4] / f"{sha256_hex}.zst"
        if target.exists():
            target.unlink()
            return True
        return False
