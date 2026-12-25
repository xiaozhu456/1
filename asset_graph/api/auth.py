"""Lightweight single-admin token auth using env vars (no multi-role DB tables)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import Depends, HTTPException, Request, status

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
TOKEN_TTL_SEC = 86400 * 7


def _sign(payload_b64: str) -> str:
    if not SECRET_KEY:
        raise RuntimeError("SECRET_KEY environment variable must be set")
    return hmac.new(SECRET_KEY.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()


def issue_token(username: str) -> str:
    body = {"sub": username, "exp": int(time.time()) + TOKEN_TTL_SEC}
    b64 = base64.urlsafe_b64encode(json.dumps(body).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{b64}.{_sign(b64)}"


def verify_credentials(username: str, password: str) -> bool:
    if not ADMIN_PASSWORD:
        return False
    return hmac.compare_digest(username, ADMIN_USERNAME) and hmac.compare_digest(password, ADMIN_PASSWORD)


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
