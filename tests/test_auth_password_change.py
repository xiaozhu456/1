"""Tests for admin password change with scrypt persistence & token version invalidation."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from asset_graph.api import auth

try:
    import redis as _redis  # noqa: F401
    HAS_REDIS = True
except ModuleNotFoundError:
    HAS_REDIS = False


class AuthPasswordChangeTests(unittest.TestCase):
    def test_auth_module_scrypt_persistence_and_token_versioning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / ".admin_auth.json"
            with (
                patch.dict(os.environ, {"ADMIN_AUTH_FILE": str(state_file)}, clear=False),
                patch.object(auth, "ADMIN_USERNAME", "admin"),
                patch.object(auth, "ADMIN_PASSWORD", "initial-secret-123"),
                patch.object(auth, "SECRET_KEY", "test-signing-key-xyz"),
            ):
                # Env fallback works before any override file exists
                self.assertTrue(auth.verify_credentials("admin", "initial-secret-123"))
                self.assertFalse(auth.verify_credentials("admin", "wrong"))
                old_tok = auth.issue_token("admin")
                self.assertIsNotNone(auth.verify_token(old_tok))

                # Change password -> persists scrypt hash and bumps token_version
                ver = auth.set_admin_password("admin", "NewStrongPassword!2026")
                self.assertEqual(ver, 2)
                raw = state_file.read_text(encoding="utf-8")
                self.assertNotIn("NewStrongPassword!2026", raw)
                self.assertNotIn("initial-secret-123", raw)
                saved = json.loads(raw)
                self.assertTrue(saved["password_hash"].startswith("scrypt$"))

                # Old token invalidated immediately; new token valid
                self.assertIsNone(auth.verify_token(old_tok))
                new_tok = auth.issue_token("admin")
                self.assertEqual(auth.verify_token(new_tok)["ver"], 2)

                # Old env password rejected; new password accepted
                self.assertFalse(auth.verify_credentials("admin", "initial-secret-123"))
                self.assertTrue(auth.verify_credentials("admin", "NewStrongPassword!2026"))

    @unittest.skipUnless(HAS_REDIS, "redis dependency only installed in backend container")
    def test_change_password_http_endpoint(self) -> None:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from asset_graph.api.routers import projects

        app = FastAPI()
        app.include_router(projects.router)
        client = TestClient(app)

        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / ".admin_auth.json"
            with (
                patch.dict(os.environ, {"ADMIN_AUTH_FILE": str(state_file)}, clear=False),
                patch.object(auth, "ADMIN_USERNAME", "admin"),
                patch.object(auth, "ADMIN_PASSWORD", "initial-secret-123"),
                patch.object(auth, "SECRET_KEY", "test-signing-key-xyz"),
            ):
                r_login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "initial-secret-123"})
                self.assertEqual(r_login.status_code, 200)
                old_tok = r_login.json()["token"]

                # Validation checks
                self.assertEqual(
                    client.post(
                        "/api/v1/auth/change-password",
                        headers={"Authorization": f"Bearer {old_tok}"},
                        json={"current_password": "bad", "new_password": "new-strong-password", "confirm_password": "new-strong-password"},
                    ).status_code,
                    401,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/auth/change-password",
                        headers={"Authorization": f"Bearer {old_tok}"},
                        json={"current_password": "initial-secret-123", "new_password": "short", "confirm_password": "short"},
                    ).status_code,
                    400,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/auth/change-password",
                        headers={"Authorization": f"Bearer {old_tok}"},
                        json={"current_password": "initial-secret-123", "new_password": "new-strong-password", "confirm_password": "different-password"},
                    ).status_code,
                    400,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/auth/change-password",
                        headers={"Authorization": f"Bearer {old_tok}"},
                        json={"current_password": "initial-secret-123", "new_password": "initial-secret-123", "confirm_password": "initial-secret-123"},
                    ).status_code,
                    400,
                )

                # Valid change
                r_ok = client.post(
                    "/api/v1/auth/change-password",
                    headers={"Authorization": f"Bearer {old_tok}"},
                    json={"current_password": "initial-secret-123", "new_password": "NewStrongPassword!2026", "confirm_password": "NewStrongPassword!2026"},
                )
                self.assertEqual(r_ok.status_code, 200)
                new_tok = r_ok.json()["token"]

                self.assertEqual(client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {old_tok}"}).status_code, 401)
                self.assertEqual(client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new_tok}"}).status_code, 200)
                self.assertEqual(client.post("/api/v1/auth/login", json={"username": "admin", "password": "initial-secret-123"}).status_code, 401)
                self.assertEqual(client.post("/api/v1/auth/login", json={"username": "admin", "password": "NewStrongPassword!2026"}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
