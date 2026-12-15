import base64
import json
import threading
import unittest
from unittest.mock import patch

import app as server


def fake_at(*, iat: int = 0, exp: int = 4102444800, signature: str = "signature") -> str:
    payload = {
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct_fixture"},
        "https://api.openai.com/profile": {"email": "fixture@example.com"},
        "iat": iat,
        "exp": exp,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return ".".join(["eyJfixture", encoded, signature])


class UnifiedFlowContractTests(unittest.TestCase):
    def setUp(self):
        self.client = server.app.test_client()
        server._unified_flow_jobs.clear()
        server._protocol_pay_jobs.clear()

    def test_requires_explicit_payment_method(self):
        response = self.client.post(
            "/api/unified-flow/jobs",
            json={
                "access_token": fake_at(),
                "payment_method_id": "",
                "entry_proxy_pool": ["http://us.fixture:80"],
                "exit_proxy_pool": ["http://tr.fixture:80"],
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "INVALID_PAYMENT_METHOD")

    def test_access_token_json_selects_latest_unexpired_candidate(self):
        old = fake_at(iat=100, exp=4102444700, signature="old")
        latest = fake_at(iat=200, exp=4102444800, signature="latest")
        raw = json.dumps({"older": {"accessToken": old}, "newer": {"access_token": latest}})
        self.assertEqual(server._extract_protocol_access_token(raw), latest)

    def test_creates_redacted_public_job_and_can_cancel(self):
        with patch.object(server, "_run_unified_flow", lambda _job_id: None):
            response = self.client.post(
                "/api/unified-flow/jobs",
                json={
                    "access_token": fake_at(),
                    "payment_method_id": "pm_fixture123",
                    "entry_proxy_pool": ["http://us.fixture:80"],
                    "exit_proxy_pool": ["http://tr.fixture:80"],
                },
            )
        self.assertEqual(response.status_code, 201)
        job = response.get_json()["job"]
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["account_email"], "fixture@example.com")
        serialized = json.dumps(job)
        self.assertNotIn("eyJfixture", serialized)
        self.assertNotIn("pm_fixture123", serialized)

        cancelled = self.client.post(f"/api/unified-flow/jobs/{job['id']}/cancel")
        self.assertEqual(cancelled.status_code, 200)
        self.assertEqual(cancelled.get_json()["job"]["status"], "cancelled")

    def test_page_and_health_routes_remain_available(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        self.assertEqual(self.client.get("/card-flow/").status_code, 200)
        self.assertEqual(self.client.get("/protocol-pay/").status_code, 200)

    def test_batch_limit_and_flow_cache_cover_a_full_batch(self):
        self.assertEqual(server.HARD_MAX_BATCH_CONCURRENCY, 200)
        self.assertLessEqual(server.MAX_BATCH_CONCURRENCY, server.HARD_MAX_BATCH_CONCURRENCY)
        self.assertGreaterEqual(server.FLOW_JOB_CACHE_LIMIT, server.MAX_BATCH_CONCURRENCY)
        with patch.object(server, "MAX_BATCH_CONCURRENCY", 100):
            payload = self.client.get("/api/card-bind/config").get_json()
        self.assertEqual(payload["max_batch_concurrency"], 100)

    def test_unified_protocol_child_waits_for_batch_release(self):
        parent_id = "a" * 12
        parent = {
            "id": parent_id,
            "status": "running",
            "account_email": "fixture@example.com",
            "account_id": "acct_fixture",
            "_access_token": fake_at(),
            "_payment_method_id": "pm_fixture123",
            "_entry_proxies": ["http://us.fixture:80"],
        }
        server._unified_flow_jobs[parent_id] = dict(parent)
        context = {
            "checkout_url": "https://chatgpt.com/checkout/openai_llc/oaics_fixture123456",
            "checkout_proxy": "http://us.fixture:80",
            "session_cookies": {},
        }
        with patch.object(server, "_checkout_result_context", return_value=context), patch.object(
            server, "_persist_checkout_context"
        ), patch.object(server, "_lookup_checkout_context", return_value=context), patch.object(
            server.threading.Thread, "start", lambda _thread: None
        ):
            child_id, _checkout_url = server._start_unified_protocol_child(parent, {})
        self.assertTrue(server._protocol_pay_jobs[child_id]["_defer_confirm"])

    def test_unified_batch_confirm_releases_prepared_children_together(self):
        parent_ids = ["b" * 12, "d" * 12]
        child_ids = ["c" * 12, "e" * 12]
        for parent_id, child_id in zip(parent_ids, child_ids):
            server._unified_flow_jobs[parent_id] = {
                "id": parent_id,
                "status": "prepared",
                "progress": 88,
                "stage": "prepared",
                "message": "ready",
                "result": {},
                "account_email": "fixture@example.com",
                "checkout_url": "https://chatgpt.com/checkout/openai_llc/oaics_fixture123456",
                "_protocol_job_id": child_id,
            }
            server._protocol_pay_jobs[child_id] = {
                "id": child_id,
                "status": "prepared",
                "progress": 72,
                "_prepared": {"protocol_payload": {"confirmation_token": "ctoken_fixture"}},
            }
        started = threading.Event()
        calls = []

        def fake_confirm(received_id, gate):
            calls.append((received_id, gate))
            if len(calls) == len(child_ids):
                started.set()
            gate.wait(timeout=1)

        with patch.object(server, "_run_prepared_protocol_confirm", fake_confirm):
            response = self.client.post("/api/unified-flow/batch-confirm", json={"job_ids": parent_ids})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(started.wait(timeout=1))
        payload = response.get_json()
        self.assertEqual(payload["released"], 2)
        self.assertEqual(payload["mode"], "simultaneous")
        self.assertEqual({received_id for received_id, _gate in calls}, set(child_ids))
        self.assertIs(calls[0][1], calls[1][1])
        self.assertTrue(calls[0][1].is_set())
        for parent_id in parent_ids:
            self.assertEqual(server._unified_flow_jobs[parent_id]["status"], "running")

    def test_unified_batch_confirm_accepts_200_jobs(self):
        parent_ids = [f"{index:012x}" for index in range(server.HARD_MAX_BATCH_CONCURRENCY)]
        child_ids = [f"{index + 1000:012x}" for index in range(server.HARD_MAX_BATCH_CONCURRENCY)]
        for parent_id, child_id in zip(parent_ids, child_ids):
            server._unified_flow_jobs[parent_id] = {
                "id": parent_id,
                "status": "prepared",
                "progress": 88,
                "stage": "prepared",
                "message": "ready",
                "result": {},
                "_protocol_job_id": child_id,
            }
            server._protocol_pay_jobs[child_id] = {
                "id": child_id,
                "status": "prepared",
                "progress": 72,
                "_prepared": {"protocol_payload": {"confirmation_token": "ctoken_fixture"}},
            }

        release_lock = threading.Lock()
        released = []
        all_released = threading.Event()

        def fake_confirm(received_id, gate):
            if not gate.wait(timeout=3):
                return
            with release_lock:
                released.append((received_id, id(gate)))
                if len(released) == server.HARD_MAX_BATCH_CONCURRENCY:
                    all_released.set()

        with patch.object(server, "_run_prepared_protocol_confirm", fake_confirm):
            response = self.client.post(
                "/api/unified-flow/batch-confirm",
                json={"job_ids": parent_ids},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["released"], server.HARD_MAX_BATCH_CONCURRENCY)
        self.assertTrue(all_released.wait(timeout=3))
        self.assertEqual(len(released), server.HARD_MAX_BATCH_CONCURRENCY)
        self.assertEqual(len({gate_id for _received_id, gate_id in released}), 1)

    def test_unified_batch_confirm_rejects_201_jobs(self):
        job_ids = [f"{index:012x}" for index in range(server.HARD_MAX_BATCH_CONCURRENCY + 1)]
        response = self.client.post("/api/unified-flow/batch-confirm", json={"job_ids": job_ids})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "JOB_IDS_INVALID")

    def test_protocol_batch_confirm_accepts_200_jobs(self):
        job_ids = [f"protocol-{index}" for index in range(server.HARD_MAX_BATCH_CONCURRENCY)]
        for job_id in job_ids:
            server._protocol_pay_jobs[job_id] = {
                "id": job_id,
                "status": "prepared",
                "progress": 72,
                "_prepared": {"protocol_payload": {"confirmation_token": "ctoken_fixture"}},
            }

        with patch.object(server.threading.Thread, "start", lambda _thread: None):
            response = self.client.post(
                "/api/protocol-pay/batch-confirm",
                json={"job_ids": job_ids},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["released"], server.HARD_MAX_BATCH_CONCURRENCY)

    def test_protocol_batch_confirm_rejects_201_jobs(self):
        job_ids = [f"protocol-{index}" for index in range(server.HARD_MAX_BATCH_CONCURRENCY + 1)]
        response = self.client.post("/api/protocol-pay/batch-confirm", json={"job_ids": job_ids})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "JOB_IDS_INVALID")

    def test_missing_pay153_key_explains_local_configuration(self):
        with patch.object(server, "PAY153_INTERNAL_KEY", ""), patch.object(
            server, "PAY153_INTERNAL_BASE", "http://127.0.0.1:18096"
        ):
            with self.assertRaisesRegex(RuntimeError, r"configure PAY153_INTERNAL_KEY in \.env"):
                server._pay153_request("/api/checkout", "POST", {})

    def test_protocol_helper_error_preserves_dependency_diagnostic(self):
        message = server._protocol_helper_error(
            '{"type":"error","error":"RuntimeError: PROTOCOL_RUNTIME_DEPENDENCY_MISSING: stripe_checkout"}\n',
            "PAY_HELPER_EXIT_1",
        )
        self.assertIn("PROTOCOL_RUNTIME_DEPENDENCY_MISSING", message)

    def test_set_default_helper_preserves_safe_stderr_diagnostic(self):
        completed = type(
            "Completed",
            (),
            {
                "returncode": 1,
                "stdout": "",
                "stderr": (
                    "ConnectionError: curl: (35) "
                    "socks5h://user:secret@proxy.fixture:1080 failed"
                ),
            },
        )()
        with patch.object(server.subprocess, "run", return_value=completed):
            returncode, payload = server._run_card_set_default(
                "fixture@example.com",
                "pm_fixture123",
                "socks5h://user:secret@proxy.fixture:1080",
                fake_at(),
            )
        self.assertEqual(returncode, 1)
        self.assertEqual(payload["error"], "SET_DEFAULT_HELPER_ERROR")
        self.assertIn("curl: (35)", payload["detail"])
        self.assertNotIn("user:secret", json.dumps(payload))

    def test_local_checkout_extractor_response_is_normalized(self):
        completed = type(
            "Completed",
            (),
            {
                "returncode": 0,
                "stdout": '{"ok":true,"checkout_session_id":"oaics_fixture123456","checkout_url":"https://chatgpt.com/checkout/openai_llc/oaics_fixture123456"}\n',
            },
        )()
        with patch.object(server.subprocess, "run", return_value=completed):
            result = server._run_local_checkout_extractor("fixture-at", "http://us.fixture:80", "http://tr.fixture:80")
        self.assertEqual(result["checkout_session_id"], "oaics_fixture123456")

    def test_local_checkout_error_includes_only_safe_trace_frames(self):
        completed = type(
            "Completed",
            (),
            {
                "returncode": 1,
                "stdout": json.dumps(
                    {
                        "ok": False,
                        "error": "RuntimeError: fixture failure",
                        "trace": [
                            "checkout_link_extractor.py:321:find_value",
                            "C:\\secret\\helper.py:9:main",
                        ],
                    }
                ),
            },
        )()
        with patch.object(server.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(
                RuntimeError,
                r"checkout_link_extractor\.py:321:find_value",
            ) as raised:
                server._run_local_checkout_extractor(
                    "fixture-at", "http://us.fixture:80", "http://tr.fixture:80"
                )
        self.assertNotIn("secret", str(raised.exception))

    def test_local_checkout_initialization_is_used_without_pay153_key(self):
        initialized = {
            "ok": True,
            "checkout_session_id": "oaics_fixture123456",
            "checkout_url": "https://chatgpt.com/checkout/openai_llc/oaics_fixture123456",
        }
        with patch.object(server, "PAY153_INTERNAL_KEY", ""), patch.object(
            server, "_run_local_checkout_extractor", return_value=initialized
        ) as local:
            result = server.initialize_card_stripe_via_checkout(
                "", ["http://us.fixture:80"], fake_at()
            )
        self.assertEqual(result["pay_job_id"], "local")
        local.assert_called_once_with(
            fake_at(), "http://us.fixture:80", "http://us.fixture:80", mode="initialize"
        )



if __name__ == "__main__":
    unittest.main()
