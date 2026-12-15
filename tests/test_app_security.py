from __future__ import annotations

import base64
import json
import os
import re
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import app as server
import shop_users


def _fixture_access_token() -> str:
    payload = {
        "https://api.openai.com/auth": {"chatgpt_account_id": "fixture-account"},
        "https://api.openai.com/profile": {"email": "fixture@example.test"},
        "iat": 0,
        "exp": 4102444800,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return ".".join(("eyJfixture", encoded, "signature"))


class AppSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory(prefix="protocol-shop-security-")
        self.addCleanup(self.temp_dir.cleanup)
        data_dir = Path(self.temp_dir.name) / "shop-users"
        self._start_patch(patch.dict(os.environ, {
            "SHOP_USER_DATA_DIR": str(data_dir),
            "SHOP_USER_SESSION_SECRET": "synthetic-shop-session-secret-for-isolated-security-tests",
        }, clear=False))
        self._start_patch(patch.object(server, "REG_SESSION_SECRET", "synthetic-reg-session-secret"))
        self._start_patch(patch.object(server, "REG_SESSION_COOKIE", "reg_access"))
        self._start_patch(patch.object(shop_users, "_SECRET_CACHE", ""))
        self.client = server.app.test_client()
        with server._lock:
            for store in (
                server._jobs,
                server._card_checkout_jobs,
                server._unified_flow_jobs,
                server._protocol_pay_jobs,
                server._key_probe_jobs,
            ):
                store.clear()

    def _start_patch(self, active_patch) -> None:
        active_patch.start()
        self.addCleanup(active_patch.stop)

    def test_shop_login_and_api_use_shop_auth_without_shared_cookie(self) -> None:
        login_page = self.client.get("/login", buffered=True)
        self.assertEqual(login_page.status_code, 200)
        console_page = self.client.get("/console", follow_redirects=False)
        self.assertEqual(console_page.status_code, 302)
        self.assertIn("next=/console", console_page.headers.get("Location", ""))

        unauthenticated = self.client.get("/api/shop/stripe-key")
        self.assertEqual(unauthenticated.status_code, 401)
        self.assertIn("credits_per_payment", unauthenticated.get_json())
        admin_api = self.client.get("/api/shop/admin/overview")
        self.assertEqual(admin_api.status_code, 403)
        self.assertEqual(admin_api.get_json()["error"], "ADMIN_LOGIN_REQUIRED")

        registration = self.client.post(
            "/api/shop/user/register",
            json={"email": "fixture@example.test", "password": "synthetic-password"},
        )
        self.assertEqual(registration.status_code, 201)
        self.assertEqual(self.client.get("/api/shop/stripe-key").status_code, 200)
        for path in ("/", "/admin", "/console", "/upgrade"):
            with self.subTest(path=path):
                page = self.client.get(path, buffered=True)
                self.assertEqual(page.status_code, 200)

    def test_non_shop_api_still_requires_shared_cookie(self) -> None:
        response = self.client.get("/api/jobs")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"], "LOGIN_REQUIRED")

    def test_untrusted_script_name_header_cannot_grant_public_mount(self) -> None:
        spoofed = self.client.post(
            "/api/unified-flow/jobs",
            headers={"X-Script-Name": "/card-link"},
            json={},
        )
        self.assertEqual(spoofed.status_code, 401)

        trusted_wsgi_mount = self.client.post(
            "/api/unified-flow/jobs",
            environ_overrides={"SCRIPT_NAME": "/card-link"},
            json={},
        )
        self.assertEqual(trusted_wsgi_mount.status_code, 400)

    def test_card_flow_mount_allows_required_asset_and_batch_confirm(self) -> None:
        asset = self.client.get(
            "/static/card-flow-logic.js",
            environ_overrides={"SCRIPT_NAME": "/card-link"},
            buffered=True,
        )
        self.assertEqual(asset.status_code, 200)

        response = self.client.post(
            "/api/unified-flow/batch-confirm",
            environ_overrides={"SCRIPT_NAME": "/card-link"},
            json={},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "JOB_IDS_INVALID")

    def test_active_job_limit_rejects_public_worker_creation(self) -> None:
        active_id = "a" * 12
        with server._lock:
            server._unified_flow_jobs[active_id] = {"id": active_id, "status": "running"}
        payload = {
            "access_token": _fixture_access_token(),
            "payment_method_id": "pm_fixture123",
            "entry_proxy_pool": ["http://us.fixture:80"],
            "exit_proxy_pool": ["http://tr.fixture:80"],
        }
        with patch.object(server, "MAX_JOBS", 1), patch.object(server, "_run_unified_flow") as worker:
            response = self.client.post(
                "/api/unified-flow/jobs",
                environ_overrides={"SCRIPT_NAME": "/card-link"},
                json=payload,
            )
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.get_json()["error"], "MAX_JOBS_LIMIT")
        worker.assert_not_called()
        self.assertEqual(set(server._unified_flow_jobs), {active_id})

    def test_sensitive_runtime_files_are_private(self) -> None:
        data_dir = Path(self.temp_dir.name) / "runtime-data"
        data_dir.mkdir(mode=0o755)
        data_dir.chmod(0o755)
        backup_dir = data_dir / "unified_jobs"
        backup_dir.mkdir(mode=0o755)
        backup_dir.chmod(0o755)
        context_path = data_dir / "checkout_contexts.jsonl"
        backup_path = data_dir / "unified_jobs.jsonl"
        job_created_at = time.time()
        daily_path = backup_dir / time.strftime("unified_jobs_%Y-%m-%d.jsonl", time.gmtime(job_created_at))
        context_path.write_text(json.dumps({
            "checkout_session_id": "cs_previousfixture123456",
            "session_cookies": {"synthetic-cookie": "not-a-real-session"},
            "created_at": time.time(),
        }) + "\n", encoding="utf-8")
        context_path.chmod(0o644)
        backup_path.write_text("", encoding="utf-8")
        backup_path.chmod(0o644)
        daily_path.write_text("", encoding="utf-8")
        daily_path.chmod(0o644)
        context = {
            "checkout_session_id": "cs_fixture1234567890",
            "session_cookies": {"synthetic-cookie": "not-a-real-session"},
            "created_at": time.time(),
        }
        job = {
            "id": "fixture-job",
            "status": "ready",
            "account_email": "fixture@example.test",
            "created_at": job_created_at,
            "result": {},
        }

        with patch.object(server, "CHECKOUT_CONTEXT_PATH", context_path):
            server._persist_checkout_context(context)
        with patch.object(server, "UNIFIED_JOB_BACKUP_PATH", backup_path):
            with patch.object(server, "UNIFIED_JOB_BACKUP_DIR", backup_dir):
                server._backup_unified_job(job=job, reason="test")

        self.assertEqual(stat.S_IMODE(data_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(backup_dir.stat().st_mode), 0o700)
        for path in (context_path, backup_path, daily_path):
            with self.subTest(path=path.name):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(list(data_dir.glob(".checkout_contexts.jsonl.*.tmp")), [])

    def test_deployment_config_keeps_runtime_files_private_and_clears_mount_header(self) -> None:
        deploy_dir = Path(__file__).resolve().parents[1] / "deploy-reference"
        service = (deploy_dir / "protocol-shop.service").read_text(encoding="utf-8")
        self.assertRegex(service, r"(?m)^UMask=0077$")
        self.assertRegex(service, r"(?m)^User=protocolshop$")
        self.assertRegex(service, r"(?m)^Group=protocolshop$")
        self.assertIn("-w 1", service)

        nginx = (deploy_dir / "nginx-shop.conf").read_text(encoding="utf-8")
        locations = re.split(r"(?m)^    location ", nginx)[1:]
        proxied = [block for block in locations if "proxy_pass" in block]
        self.assertTrue(proxied)
        for block in proxied:
            with self.subTest(location=block.splitlines()[0]):
                self.assertIn('proxy_set_header X-Script-Name "";', block)


if __name__ == "__main__":
    unittest.main()
