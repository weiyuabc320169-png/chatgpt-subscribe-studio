"""Offline regression tests for shop payments, authorization and accounting."""

import base64
import json
import os
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


def fake_token(account_id="acct-fixture"):
    def encode(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{encode({'alg': 'none'})}.{encode({'https://api.openai.com/auth': {'chatgpt_account_id': account_id}})}.sig"


class ShopPaymentSecurityTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.TemporaryDirectory(prefix="shop-security-")
        self.old_env = {key: os.environ.get(key) for key in (
            "SHOP_USER_DATA_DIR", "SHOP_USER_SESSION_SECRET", "SHOP_ADMIN_PASSWORD",
            "CLIPROXY_USERNAME", "CLIPROXY_PASSWORD", "CLIPROXY_HOST_PH",
        )}
        os.environ.update({
            "SHOP_USER_DATA_DIR": self.data.name,
            "SHOP_USER_SESSION_SECRET": "fixture-session-secret-" * 3,
            "SHOP_ADMIN_PASSWORD": "fixture-admin-password",
            "CLIPROXY_USERNAME": "fixture",
            "CLIPROXY_PASSWORD": "fixture",
            "CLIPROXY_HOST_PH": "127.0.0.1",
        })
        import app
        import shop_front
        import shop_users

        self.app, self.front, self.su = app, shop_front, shop_users
        self.su._SECRET_CACHE = ""
        self.front._QUOTES.clear()
        self.front._JOBS.clear()
        self.front._HITS.clear()
        self.front._ACTIVE_SUBMITS.clear()
        self.client = app.app.test_client()
        self.other = app.app.test_client()
        self.admin = app.app.test_client()
        for client, email in ((self.client, "owner@local.invalid"), (self.other, "other@local.invalid")):
            self.assertEqual(client.post("/api/shop/user/register", json={
                "email": email, "password": "fixture-password",
            }).status_code, 201)
        self.user = self.su.find_by_email("owner@local.invalid")

    def tearDown(self):
        self.front._QUOTES.clear()
        self.front._JOBS.clear()
        self.front._ACTIVE_SUBMITS.clear()
        self.su._SECRET_CACHE = ""
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.data.cleanup()

    def quote(self):
        return {
            "user_id": self.user["id"], "created_at": time.time(), "account_id": "acct-fixture",
            "plan": "plus", "region": "PH", "protocol": "cslive", "amount": 98214,
            "currency": "PHP", "amount_ok": True, "sticker": 98214,
            "access_token": fake_token(), "email": self.user["email"], "cs_id": "cs_fixture",
            "processor": "openai_llc", "short_url": "https://chatgpt.invalid/fixture",
            "proxy": "DIRECT", "device_id": "fixture-device", "cookies": {},
            "user_agent": "fixture-UA", "committed": False,
        }

    def test_legacy_pay_never_starts_unbilled_worker(self):
        with patch.object(self.app, "create_unified_flow_job", side_effect=AssertionError("worker must not run")):
            response = self.client.post("/api/shop/pay", json={"session": fake_token()})
        self.assertEqual(response.status_code, 410)
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 0)

    def test_card_data_never_uses_an_implicit_or_unverified_remote_origin(self):
        with patch.object(self.front, "urlopen", side_effect=AssertionError("must not connect")):
            with patch.object(self.front, "BIND_ORIGIN", ""):
                data, code = self.front._call_5443("/api/card-bind/complete", {"card": "fixture"})
                self.assertEqual((code, data["error"]), (503, "CARD_BIND_ORIGIN_NOT_CONFIGURED"))
            with patch.object(self.front, "BIND_ORIGIN", "http://untrusted.invalid:5443"):
                data, code = self.front._call_5443("/api/card-bind/complete", {"card": "fixture"})
                self.assertEqual((code, data["error"]), (503, "CARD_BIND_TLS_REQUIRED"))

        class SyntheticResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"ok":true}'

        with patch.dict(os.environ, {"CARD_BIND_CA_BUNDLE": ""}), patch.object(
            self.front, "BIND_ORIGIN", "https://bind.invalid:5443"
        ), patch.object(self.front, "urlopen", return_value=SyntheticResponse()) as opened:
            data, code = self.front._call_5443("/api/card-bind/complete", {"card": "fixture"})
            context = opened.call_args.kwargs["context"]
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual((code, data["ok"]), (200, True))

    def test_foreign_quotes_jobs_and_verification_are_not_accessible(self):
        self.front._QUOTES["fixture-quote"] = self.quote()
        self.front._QUOTES["fixture-quote"].update(job_id="fixture-job", resume={"intent_client_secret": "fixture"})
        self.front._JOBS["fixture-job"] = {
            "id": "fixture-job", "user_id": self.user["id"], "quote_id": "fixture-quote",
            "status": "verification_required", "result": {"three_ds": {"client_secret": "fixture"}},
        }
        self.assertEqual(self.other.get("/api/shop/jobs/fixture-job").status_code, 404)
        self.assertEqual(self.other.post("/api/shop/refresh", json={"quote_id": "fixture-quote"}).status_code, 400)
        self.assertEqual(self.other.post("/api/shop/commit", json={
            "quote_id": "fixture-quote", "payment_method_id": "pm_fixture123",
        }).status_code, 400)
        self.assertEqual(self.other.post("/api/shop/verify/continue", json={
            "job_id": "fixture-job", "quote_id": "fixture-quote",
        }).status_code, 400)
        self.assertEqual(self.client.post("/api/shop/verify/continue", json={
            "job_id": "fixture-job", "quote_id": "other-quote",
        }).status_code, 400)

    def test_parallel_commit_only_charges_and_starts_once(self):
        self.su.admin_adjust(self.user["id"], 4, "fixture")
        self.front._QUOTES["fixture-quote"] = self.quote()
        statuses = []

        class NoStartThread:
            starts = 0

            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                NoStartThread.starts += 1

        def submit():
            client = self.app.app.test_client()
            client.set_cookie(self.su.USER_COOKIE, self.su.user_token(self.user["id"]))
            statuses.append(client.post("/api/shop/commit", json={
                "quote_id": "fixture-quote", "payment_method_id": "pm_fixture123",
            }).status_code)

        workers = [threading.Thread(target=submit) for _ in range(2)]
        with patch.object(self.front.threading, "Thread", NoStartThread):
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(10)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(sorted(statuses), [201, 409])
        self.assertEqual(NoStartThread.starts, 1)
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)
        self.assertEqual(len(self.su.payments_for(self.user["id"])), 1)

    def test_unknown_confirmation_requires_manual_no_double_refund(self):
        import standalone_protocol_pay as payer

        self.su.admin_adjust(self.user["id"], 2, "fixture")
        job_id = "fixture-unknown"
        self.assertTrue(self.su.charge_for_job(self.user, job_id, "new", {
            "account_id": "acct-fixture", "quote_id": "fixture-quote",
        })[0])
        quote = self.quote()
        self.front._JOBS[job_id] = {"id": job_id, "status": "running", "result": {}}
        with patch.object(self.front, "_quote_amount_ok", return_value=True), patch.object(
            self.front, "_is_target", return_value=True
        ), patch.object(payer, "prepare", return_value={
            "prepared": {}, "safe": {"amount": 98214, "currency": "PHP"},
        }), patch.object(payer, "confirm", side_effect=TimeoutError("fixture-unknown")):
            self.front._commit(job_id, quote, "pm_fixture123")
        self.assertEqual(self.front._JOBS[job_id]["status"], "pending_verification")
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 0)
        self.assertTrue(quote["committed"])
        self.assertFalse(quote["access_token"])
        self.assertIsNotNone(self.su.pending_for_account("acct-fixture"))
        self.assertEqual(self.admin.post("/api/shop/admin/login", json={
            "password": "fixture-admin-password",
        }).status_code, 200)
        response = self.admin.post("/api/shop/admin/user", json={
            "action": "resolve_payment", "job_id": job_id, "outcome": "not_paid",
        })
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertIn("经核实未付款", response.get_json()["payment"]["message"])
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)
        self.assertIsNone(self.su.pending_for_account("acct-fixture"))
        repeated = self.admin.post("/api/shop/admin/user", json={
            "action": "resolve_payment", "job_id": job_id, "outcome": "not_paid",
        })
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)
        self.assertEqual(sum(item["reason"] == "payment_refund"
                             for item in self.su.ledger_for(self.user["id"])), 1)

    def test_pending_upgrade_blocks_next_submit_before_charge(self):
        self.su.admin_adjust(self.user["id"], 4, "fixture")
        job_id = "fixture-pending"
        self.assertTrue(self.su.charge_for_job(self.user, job_id, "upgrade", {
            "account_id": "acct-fixture",
        })[0])
        self.su.settle_job(job_id, "pending_verification")
        response = self.client.post("/api/shop/upgrade/commit", json={
            "session": fake_token(), "plan": "pro5x", "region": "PH",
            "amount_minor": 1000, "use_default_card": True,
        })
        self.assertEqual(response.status_code, 409, response.get_json())
        self.assertEqual(response.get_json()["error"], "PAYMENT_UNRESOLVED")
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)

    def test_old_unresolved_record_without_account_id_blocks_same_user(self):
        self.su.admin_adjust(self.user["id"], 4, "fixture")
        self.assertTrue(self.su.charge_for_job(self.user, "legacy-pending", "new")[0])
        self.su.settle_job("legacy-pending", "unknown")
        response = self.client.post("/api/shop/upgrade/commit", json={
            "session": fake_token(), "plan": "pro5x", "region": "PH",
            "amount_minor": 1000, "use_default_card": True,
        })
        self.assertEqual(response.status_code, 409, response.get_json())
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)

    def test_failure_status_and_refund_commit_in_one_write(self):
        self.su.admin_adjust(self.user["id"], 2, "fixture")
        self.assertTrue(self.su.charge_for_job(self.user, "atomic-failure", "new")[0])
        with patch.object(self.su, "_write", wraps=self.su._write) as write:
            result = self.su.settle_job("atomic-failure", "error", "fixture failure before payment")
        self.assertEqual(write.call_count, 1)
        self.assertTrue(result["refunded"])
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)
        self.assertEqual(self.su.payments_for(self.user["id"])[0]["status"], "error")
        self.assertEqual(sum(e["reason"] == "payment_refund" for e in self.su.ledger_for(self.user["id"])), 1)

    def test_legacy_error_without_refund_needs_verification_not_automatic_refund(self):
        self.su.admin_adjust(self.user["id"], 2, "fixture")
        self.assertTrue(self.su.charge_for_job(self.user, "old-partial-error", "new")[0])
        with self.su._LOCK:
            data = self.su._read()
            data["payments"][0]["status"] = "error"
            self.su._write(data)
        self.assertEqual(self.su.reconcile_stale(startup=True), 1)
        self.assertEqual(self.su.payments_for(self.user["id"])[0]["status"], "unknown")
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 0)
        self.su.resolve_payment("old-partial-error", "not_paid")
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)

    def test_admin_can_resolve_paused_3ds_without_worker_overwriting_it(self):
        self.su.admin_adjust(self.user["id"], 2, "fixture")
        job_id, quote_id = "paused-3ds-job", "paused-3ds-quote"
        self.assertTrue(self.su.charge_for_job(self.user, job_id, "new", {
            "account_id": "acct-fixture", "quote_id": quote_id,
        })[0])
        self.su.settle_job(job_id, "verification_required")
        self.front._QUOTES[quote_id] = self.quote()
        self.front._QUOTES[quote_id].update(job_id=job_id, resume={"intent_client_secret": "fixture"})
        self.front._JOBS[job_id] = {
            "id": job_id, "quote_id": quote_id, "user_id": self.user["id"],
            "status": "verification_required", "result": {},
        }
        self.assertEqual(self.admin.post("/api/shop/admin/login", json={
            "password": "fixture-admin-password",
        }).status_code, 200)
        response = self.admin.post("/api/shop/admin/user", json={
            "action": "resolve_payment", "job_id": job_id, "outcome": "not_paid",
        })
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.front._JOBS[job_id]["status"], "error")
        self.assertFalse(self.front._QUOTES[quote_id]["resume"])
        self.assertFalse(self.front._QUOTES[quote_id]["access_token"])
        self.su.settle_job(job_id, "verification_required")
        self.assertEqual(self.su.payments_for(self.user["id"])[0]["status"], "error")
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)

    def test_verification_thread_start_failure_is_retryable(self):
        self.su.admin_adjust(self.user["id"], 2, "fixture")
        job_id, quote_id = "3ds-start-failure", "3ds-start-quote"
        self.assertTrue(self.su.charge_for_job(self.user, job_id, "new", {
            "account_id": "acct-fixture", "quote_id": quote_id,
        })[0])
        self.su.settle_job(job_id, "verification_required")
        self.front._QUOTES[quote_id] = self.quote()
        self.front._QUOTES[quote_id].update(job_id=job_id, resume={"intent_client_secret": "fixture"})
        self.front._JOBS[job_id] = {
            "id": job_id, "quote_id": quote_id, "user_id": self.user["id"],
            "status": "verification_required", "result": {},
        }

        class FailingThread:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                raise RuntimeError("synthetic resource shortage")

        with patch.object(self.front.threading, "Thread", FailingThread):
            response = self.client.post("/api/shop/verify/continue", json={
                "job_id": job_id, "quote_id": quote_id,
            })
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.front._JOBS[job_id]["status"], "verification_required")
        self.assertTrue(self.front._QUOTES[quote_id]["resume"])
        self.assertEqual(self.su.payments_for(self.user["id"])[0]["status"], "verification_required")

    def test_already_upgraded_refunds_without_payment(self):
        self.su.admin_adjust(self.user["id"], 2, "fixture")
        job_id = "fixture-already"
        self.assertTrue(self.su.charge_for_job(self.user, job_id, "upgrade", {
            "account_id": "acct-fixture",
        })[0])
        self.front._JOBS[job_id] = {"id": job_id, "status": "running", "result": {}}
        target = self.front.UPGRADE_PLANS["pro5x"]
        with patch.object(self.front, "_upgrade_http", return_value=object()), patch.object(
            self.front, "_read_subscription_retry", return_value={
                "subscription_plan": target, "plan_type": "pro",
            }
        ), patch.object(self.front, "_close_quiet"):
            self.front._run_upgrade(job_id, {
                "access_token": "fixture", "account_id": "acct-fixture",
                "device_id": "fixture", "proxy": "DIRECT", "payment_method_id": "",
                "use_default_card": True, "plan_name": target, "amount_minor": 1000,
            })
        self.assertEqual(self.front._JOBS[job_id]["status"], "ready")
        self.assertEqual(self.su.find_by_id(self.user["id"])["credits"], 2)

    def test_history_and_totals_cover_older_records(self):
        for index in range(305):
            self.su.admin_adjust(self.user["id"], 1, f"fixture-{index}")
        response = self.client.get("/api/shop/user/records?limit=50&offset=300")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["page"]["total_ledger"], 305)
        self.assertEqual(len(response.get_json()["ledger"]), 5)
        self.assertEqual(self.admin.post("/api/shop/admin/login", json={
            "password": "fixture-admin-password",
        }).status_code, 200)
        overview = self.admin.get("/api/shop/admin/overview?limit=50&offset=300").get_json()
        self.assertEqual(overview["page"]["total_ledger"], 305)
        owner = next(item for item in overview["users"] if item["id"] == self.user["id"])
        self.assertEqual(owner["adjusted_credits"], 305)

    def test_untrusted_login_next_never_redirects_externally(self):
        for value in ("https://untrusted.invalid", "//untrusted.invalid", "/\\untrusted.invalid"):
            with self.subTest(value=value):
                response = self.client.get("/login", query_string={"next": value})
                self.assertEqual(response.headers.get("Location"), "/")


if __name__ == "__main__":
    unittest.main()
