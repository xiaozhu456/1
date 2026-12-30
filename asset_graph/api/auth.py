"""Lightweight single-admin token auth with persisted scrypt password override & token versioning."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Request, status

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
TOKEN_TTL_SEC = int(os.environ.get("TOKEN_TTL_SEC", str(86400 * 7)))

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_AUTH_LOCK = threading.Lock()


def _auth_state_path() -> Path:
    explicit = os.environ.get("ADMIN_AUTH_FILE", "").strip()
    if explicit:
        return Path(explicit)
    raw_root = os.environ.get("RAW_ROOT", "/data/raw")
    return Path(raw_root) / ".admin_auth.json"


def _load_auth_state() -> dict[str, Any] | None:
    p = _auth_state_path()
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _save_auth_state(state: dict[str, Any]) -> None:
    p = _auth_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, ensure_ascii=False, indent=2)
    fd, tmp_path = tempfile.mkstemp(prefix=".admin_auth.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, p)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    s_b64 = base64.b64encode(salt).decode("ascii")
    d_b64 = base64.b64encode(dk).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${s_b64}${d_b64}"


def verify_password_hash(password: str, encoded: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, s_b64, d_b64 = encoded.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(s_b64.encode("ascii"))
        expected = base64.b64decode(d_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def current_token_version() -> int:
    state = _load_auth_state()
    if state is None:
        return 1
    try:
        return max(1, int(state.get("token_version", 1)))
    except (TypeError, ValueError):
        return 1


def _sign(payload_b64: str) -> str:
    if not SECRET_KEY:
        raise RuntimeError("SECRET_KEY environment variable must be set")
    return hmac.new(SECRET_KEY.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()


def issue_token(username: str) -> str:
    body = {"sub": username, "exp": int(time.time()) + TOKEN_TTL_SEC, "ver": current_token_version()}
    b64 = base64.urlsafe_b64encode(json.dumps(body).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{b64}.{_sign(b64)}"


def verify_credentials(username: str, password: str) -> bool:
    if not username or not password:
        return False
    state = _load_auth_state()
    if state and state.get("password_hash"):
        expected_user = str(state.get("username") or ADMIN_USERNAME)
        return hmac.compare_digest(username, expected_user) and verify_password_hash(password, str(state["password_hash"]))
    if not ADMIN_PASSWORD:
        return False
    return hmac.compare_digest(username, ADMIN_USERNAME) and hmac.compare_digest(password, ADMIN_PASSWORD)


def set_admin_password(username: str, new_password: str) -> int:
    """Persist scrypt hash atomically and bump `token_version` so prior tokens are invalidated."""
    with _AUTH_LOCK:
        state = _load_auth_state() or {}
        next_ver = max(1, int(state.get("token_version", 1))) + 1
        new_state = {
            "username": username or ADMIN_USERNAME,
            "password_hash": hash_password(new_password),
            "token_version": next_ver,
            "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        _save_auth_state(new_state)
        return next_ver


def verify_token(token: str) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    b64, sig = parts
    if not hmac.compare_digest(sig, _sign(b64)):
        return None
    pad = "=" * (-len(b64) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
    except Exception:
        return None
    if int(data.get("exp", 0)) < int(time.time()):
        return None
    tok_ver = int(data.get("ver", 1))
    if tok_ver != current_token_version():
        return None
    return data


def require_admin(request: Request) -> dict[str, Any]:
    auth = request.headers.get("Authorization") or ""
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    elif request.cookies.get("ag_token"):
        token = request.cookies["ag_token"].strip()

    user = verify_token(token)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")
    return user
