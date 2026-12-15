"""Synthetic-data regression tests for the shop account and ledger store."""
from __future__ import annotations

import importlib
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import shop_users as su  # noqa: E402


class ShopUsersHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="shop-users-hardening-")
        self.addCleanup(self.temp.cleanup)
        env = patch.dict(os.environ, {
            "SHOP_USER_DATA_DIR": self.temp.name,
            "SHOP_USER_SESSION_SECRET": "s" * 64,
            "SHOP_ADMIN_PASSWORD": "admin-hardening-test-password",
        })
        env.start()
        self.addCleanup(env.stop)
        su._SECRET_CACHE = ""
        su.data_dir()

    def create_user(self, email="buyer+ledger@example.com", bonus=0):
        return su.create_user(email, "synthetic-test-password", bonus=bonus)

    def charge(self, user_id, job_id, status="running", account_id="account-a", amount=1):
        return su.charge_for_job(
            su.find_by_id(user_id),
            job_id,
            "new",
            {"status": status, "account_id": account_id, "quote_id": f"quote-{job_id}"},
            amount=amount,
        )

    def test_email_validation_accepts_plus_and_rejects_injection_characters(self):
        self.assertTrue(su.valid_email("buyer+receipts@example.com"))
        self.assertEqual(self.create_user()["email"], "buyer+ledger@example.com")
        invalid = (
            'buyer"@example.com',
            "buyer'@example.com",
            "buyer\t@example.com",
            "buyer\n@example.com",
            "buyer\x00@example.com",
            'buyer@example.com" autofocus="true',
            "<b>buyer</b>@example.com",
            "buyer@example.com ",
        )
        for email in invalid:
            with self.subTest(address=email):
                self.assertFalse(su.valid_email(email))
                with self.assertRaises(ValueError):
                    su.create_user(email, "synthetic-test-password")

    def test_data_directory_permissions_and_atomic_writes_preserve_full_history(self):
        user = self.create_user()
        directory = su.data_dir()
        os.chmod(directory, 0o755)
        self.assertEqual(stat.S_IMODE(su.data_dir().stat().st_mode), 0o700)

        data = su._read()
        data["ledger"] = [
            {"user_id": user["id"], "reason": "payment", "delta": -1, "job_id": f"H-{idx}"}
            for idx in range(4)
        ]
        data["payments"] = [
            {"user_id": user["id"], "job_id": f"P-{idx}", "status": "ready"}
            for idx in range(3)
        ]
        with patch.object(su, "MAX_LEDGER", 1, create=True), patch.object(su, "MAX_PAYMENTS", 1, create=True):
            su._write(data)

        saved = su._read()
        self.assertEqual(len(saved["ledger"]), 4)
        self.assertEqual(len(saved["payments"]), 3)
        self.assertEqual(stat.S_IMODE(su.data_file().stat().st_mode), 0o600)

        victim = Path(self.temp.name) / "outside-target.json"
        victim.write_text("protected", encoding="utf-8")
        temp_symlink = directory / "users.tmp"
        temp_symlink.symlink_to(victim)
        su._write(saved)
        self.assertEqual(victim.read_text(encoding="utf-8"), "protected")
        self.assertTrue(temp_symlink.is_symlink())

        data_path = su.data_file()
        data_path.unlink()
        data_path.symlink_to(victim)
        with self.assertRaises(OSError):
            su._read()
        su._write(saved)
        self.assertFalse(data_path.is_symlink())
        self.assertEqual(victim.read_text(encoding="utf-8"), "protected")

    def test_corrupt_malformed_and_unreadable_existing_data_fails_closed(self):
        self.create_user()
        path = su.data_file()
        malformed = (
            "{",
            "[]",
            "{}",
            '{"users": {}}',
            '{"users": ["not-a-user"]}',
            '{"users": [], "payments": "not-a-list"}',
        )
        for contents in malformed:
            with self.subTest(data_shape=contents[:30]):
                path.write_text(contents, encoding="utf-8")
                with self.assertRaises(ValueError):
                    su._read()
                with self.assertRaises(ValueError):
                    su.create_user("must-not-overwrite@example.com", "synthetic-test-password")
                self.assertEqual(path.read_text(encoding="utf-8"), contents)

        path.write_text('{"users": []}', encoding="utf-8")
        original_open = su.os.open

        def deny_database_open(filename, *args, **kwargs):
            if os.fspath(filename) == os.fspath(path):
                raise PermissionError("synthetic unreadable data file")
            return original_open(filename, *args, **kwargs)

        with patch.object(su.os, "open", side_effect=deny_database_open):
            with self.assertRaises(PermissionError):
                su._read()
            with self.assertRaises(PermissionError):
                su.create_user("must-not-overwrite@example.com", "synthetic-test-password")
        self.assertEqual(path.read_text(encoding="utf-8"), '{"users": []}')

    def test_legacy_user_tokens_work_until_password_or_status_changes(self):
        user = self.create_user()
        legacy_token = su._make_token(user["id"], su.USER_TTL, "user")
        self.assertIsNotNone(su.user_from_cookie({su.USER_COOKIE: legacy_token}))

        password_session = su.user_token(user["id"])
        su.update_user(user["id"], {"password": "replacement-test-password"})
        self.assertIsNone(su.user_from_cookie({su.USER_COOKIE: password_session}))
        current_session = su.user_token(user["id"])
        self.assertIsNotNone(su.user_from_cookie({su.USER_COOKIE: current_session}))

        su.update_user(user["id"], {"status": "disabled"})
        self.assertIsNone(su.user_from_cookie({su.USER_COOKIE: current_session}))
        su.update_user(user["id"], {"status": "active"})
        self.assertIsNone(su.user_from_cookie({su.USER_COOKIE: current_session}))
        active_session = su.user_token(user["id"])
        self.assertIsNotNone(su.user_from_cookie({su.USER_COOKIE: active_session}))

    def test_admin_sessions_rotate_when_configured_password_changes(self):
        old_session = su.admin_token()
        self.assertTrue(su.admin_valid({su.ADMIN_COOKIE: old_session}))
        with patch.dict(os.environ, {"SHOP_ADMIN_PASSWORD": "rotated-admin-test-password"}):
            self.assertFalse(su.admin_valid({su.ADMIN_COOKIE: old_session}))
            new_session = su.admin_token()
            self.assertTrue(su.admin_valid({su.ADMIN_COOKIE: new_session}))

        with patch.dict(os.environ, {"SHOP_ADMIN_PASSWORD": ""}):
            su._SECRET_CACHE = ""
            password_path = su.data_dir() / "admin_password.txt"
            original_password = su.admin_password()
            self.assertTrue(original_password)
            self.assertEqual(stat.S_IMODE(password_path.stat().st_mode), 0o600)
            file_session = su.admin_token()
            su._atomic_write(password_path, "rotated-file-admin-password\n")
            self.assertFalse(su.admin_valid({su.ADMIN_COOKIE: file_session}))
            self.assertTrue(su.admin_valid({su.ADMIN_COOKIE: su.admin_token()}))

    def test_generated_session_secret_is_private_and_symlink_safe(self):
        secret_path = su.data_dir() / "session-secret.key"
        with patch.dict(os.environ, {"SHOP_USER_SESSION_SECRET": "", "FLASK_SECRET_KEY": ""}):
            su._SECRET_CACHE = ""
            generated = su.session_secret()
            self.assertGreater(len(generated), 32)
            self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)

            victim = Path(self.temp.name) / "external-secret-target"
            victim.write_text("protected", encoding="utf-8")
            secret_path.unlink()
            secret_path.symlink_to(victim)
            su._SECRET_CACHE = ""
            with self.assertRaises(OSError):
                su.session_secret()
            self.assertEqual(victim.read_text(encoding="utf-8"), "protected")

    def test_pending_lookup_resolution_and_totals_are_idempotent(self):
        user = self.create_user(bonus=20)
        account_id = "chat-account-42"
        jobs = (
            ("PENDING-RUN", "running"),
            ("PENDING-VERIFY", "verification_required"),
            ("PENDING-SYNC", "pending_verification"),
            ("PENDING-UNKNOWN", "unknown"),
        )
        for job_id, status in jobs:
            ok, error = self.charge(user["id"], job_id, status, account_id, amount=1)
            self.assertTrue(ok, error)
            pending = su.pending_for_account(account_id)
            self.assertEqual(pending["job_id"], job_id)
            self.assertEqual(pending["account_id"], account_id)
            self.assertEqual(pending["quote_id"], f"quote-{job_id}")
        self.assertIsNone(su.pending_for_account("unrelated-account"))

        unpaid = su.resolve_payment("PENDING-RUN", "not_paid")
        balance_after_refund = su.find_by_id(user["id"])["credits"]
        self.assertEqual(unpaid["status"], "error")
        self.assertTrue(unpaid["refunded_at"])
        self.assertEqual(su.resolve_payment("PENDING-RUN", "not_paid"), unpaid)
        self.assertEqual(su.find_by_id(user["id"])["credits"], balance_after_refund)
        with self.assertRaises(ValueError):
            su.resolve_payment("PENDING-RUN", "paid")

        paid = su.resolve_payment("PENDING-VERIFY", "paid")
        self.assertEqual(paid["status"], "ready")
        self.assertEqual(su.resolve_payment("PENDING-VERIFY", "paid"), paid)
        with self.assertRaises(ValueError):
            su.resolve_payment("PENDING-VERIFY", "not_paid")
        self.assertEqual(su.pending_for_account(account_id)["job_id"], "PENDING-UNKNOWN")

        for job_id, outcome in (("missing", "paid"), ("PENDING-SYNC", "unknown"), ("", "paid")):
            with self.subTest(job_id=job_id, outcome=outcome):
                with self.assertRaises(ValueError):
                    su.resolve_payment(job_id, outcome)

        totals = su.user_totals(user["id"])
        self.assertEqual({key: totals[key] for key in ("charged", "refunded", "redeemed", "task_count", "success", "failed")}, {
            "charged": 4,
            "refunded": 1,
            "redeemed": 0,
            "task_count": 4,
            "success": 1,
            "failed": 1,
        })

    def test_cumulative_totals_cover_untrimmed_stored_history(self):
        user = self.create_user()
        code = su.create_codes(1, 7)[0]
        su.redeem_code(user, code)
        ok, error = self.charge(user["id"], "TOTAL-READY", "running", amount=2)
        self.assertTrue(ok, error)
        su.settle_job("TOTAL-READY", "ready")
        ok, error = self.charge(user["id"], "TOTAL-ERROR", "running", amount=2)
        self.assertTrue(ok, error)
        su.settle_job("TOTAL-ERROR", "error")

        data = su._read()
        data["ledger"].extend([
            {"user_id": user["id"], "reason": "payment", "delta": -3},
            {"user_id": user["id"], "reason": "payment_refund", "delta": 3},
            {"user_id": user["id"], "reason": "redeem_code", "delta": 5},
            {"user_id": "other-user", "reason": "payment", "delta": -100},
        ])
        data["payments"].extend([
            {"user_id": user["id"], "job_id": "OLD-READY", "status": "ready"},
            {"user_id": user["id"], "job_id": "OLD-ERROR", "status": "error"},
        ])
        with patch.object(su, "MAX_LEDGER", 1, create=True), patch.object(su, "MAX_PAYMENTS", 1, create=True):
            su._write(data)

        self.assertEqual(len(su._read()["ledger"]), len(data["ledger"]))
        self.assertEqual(len(su._read()["payments"]), len(data["payments"]))
        totals = su.user_totals(user["id"])
        self.assertEqual({key: totals[key] for key in ("charged", "refunded", "redeemed", "task_count", "success", "failed")}, {
            "charged": 7,
            "refunded": 5,
            "redeemed": 12,
            "task_count": 4,
            "success": 2,
            "failed": 2,
        })

    def test_startup_reconciles_lost_work_after_reload_without_refunding(self):
        user = self.create_user(bonus=20)
        status_by_job = {
            "STALE-RUNNING": "running",
            "FRESH-RUNNING": "running",
            "WAIT-VERIFY": "verification_required",
            "WAIT-SYNC": "pending_verification",
            "ALREADY-UNKNOWN": "unknown",
            "ALREADY-READY": "ready",
        }
        for job_id, status in status_by_job.items():
            ok, error = self.charge(user["id"], job_id, status, account_id="restart-account", amount=1)
            self.assertTrue(ok, error)

        data = su._read()
        stale_stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 3600))
        for record in data["payments"]:
            if record["job_id"] == "STALE-RUNNING":
                record["created_at"] = stale_stamp
                record["updated_at"] = stale_stamp
        su._write(data)
        charged_balance = su.find_by_id(user["id"])["credits"]

        self.assertEqual(su.reconcile_stale(), 1)
        statuses = {item["job_id"]: item["status"] for item in su.payments_for(user["id"], 20)}
        self.assertEqual(statuses["STALE-RUNNING"], "unknown")
        self.assertEqual(statuses["FRESH-RUNNING"], "running")
        self.assertEqual(statuses["WAIT-VERIFY"], "verification_required")
        self.assertEqual(statuses["WAIT-SYNC"], "pending_verification")

        importlib.reload(su)
        self.assertEqual(su.reconcile_stale(startup=True), 3)
        statuses = {item["job_id"]: item["status"] for item in su.payments_for(user["id"], 20)}
        self.assertEqual(statuses["FRESH-RUNNING"], "unknown")
        self.assertEqual(statuses["WAIT-VERIFY"], "unknown")
        self.assertEqual(statuses["WAIT-SYNC"], "unknown")
        self.assertEqual(statuses["ALREADY-READY"], "ready")
        self.assertEqual(su.reconcile_stale(startup=True), 0)
        self.assertEqual(su.find_by_id(user["id"])["credits"], charged_balance)
        self.assertEqual(su.user_totals(user["id"])["refunded"], 0)
        self.assertIsNotNone(su.pending_for_account("restart-account"))


if __name__ == "__main__":
    unittest.main()
