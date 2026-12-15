import base64
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import app as server
import card_bind_session as helper


def fake_at() -> str:
    payload = {
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct_fixture"},
        "https://api.openai.com/profile": {"email": "fixture@example.com"},
        "exp": 4102444800,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return ".".join(["eyJfixture" * 40, encoded, "signature"])


class CardBindSessionTests(unittest.TestCase):
    def setUp(self):
        self.client = server.app.test_client()

    def test_missing_helper_is_a_structured_503(self):
        with patch.object(server.subprocess, "run", side_effect=FileNotFoundError(2, "missing", "fixture-python")):
            response = self.client.post(
                "/api/card-bind/session",
                json={
                    "access_token": fake_at(),
                    "proxy": "http://proxy.fixture:8080",
                    "proxy_pool": ["http://proxy.fixture:8080"],
                },
            )
        self.assertEqual(response.status_code, 503)
        payload = response.get_json()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "CARD_BIND_HELPER_UNAVAILABLE")

    def test_helper_timeout_is_reported_without_raising(self):
        timeout = subprocess.TimeoutExpired(["fixture-python", "card_bind_session.py"], 70)
        with patch.object(server.subprocess, "run", side_effect=timeout):
            returncode, payload = server._run_card_bind_session_helper(
                "fixture@example.com", "http://proxy.fixture:8080", fake_at()
            )
        self.assertEqual(returncode, 124)
        self.assertEqual(payload["error"], "CARD_BIND_HELPER_TIMEOUT")

    def test_billing_fallback_is_complete(self):
        billing = helper.auto_us_billing("fixture@example.com")
        self.assertEqual(billing["email"], "fixture@example.com")
        self.assertEqual(billing["address"]["country"], "US")
        self.assertTrue(billing["address"]["line1"])
        self.assertTrue(billing["address"]["postal_code"])

    def test_external_token_path_does_not_require_account_archive(self):
        output = io.StringIO()
        with patch.object(helper, "ACCOUNT_FILE", "missing-fixture-accounts.jsonl"), patch.object(
            sys, "argv", ["card_bind_session.py", "fixture@example.com", "DIRECT", "invalid.token.value"]
        ), patch("sys.stdout", output):
            returncode = helper.main()
        self.assertEqual(returncode, 2)
        self.assertEqual(json.loads(output.getvalue())["error"], "ACCOUNT_NOT_FOUND")

    def test_network_error_is_classified_for_proxy_retry(self):
        payload = helper.helper_error_payload(
            RuntimeError("curl: (7) Could not connect to proxy fixture")
        )
        self.assertEqual(payload["error"], "CARD_BIND_UPSTREAM_NETWORK_ERROR")

    def test_tls_failure_falls_back_to_openssl_transport(self):
        class CookieJar:
            def set(self, *_args, **_kwargs):
                return None

        class FailedCurlSession:
            def __init__(self, **_kwargs):
                self.cookies = CookieJar()
                self.proxies = {}
                self.trust_env = True

            def post(self, *_args, **_kwargs):
                raise RuntimeError("BoringSSL SSL_connect closed abruptly")

            def close(self):
                return None

        class Response:
            status_code = 401

        class WorkingRequestsSession(FailedCurlSession):
            def __init__(self):
                super().__init__()

            def post(self, *_args, **_kwargs):
                return Response()

        with patch.object(helper, "CURL_CFFI_AVAILABLE", True), patch.object(
            helper, "CurlSession", FailedCurlSession
        ), patch.object(helper, "RequestsSession", WorkingRequestsSession):
            response, transport = helper.request_payment_method(
                {"account_id": "acct_fixture"},
                "http://proxy.fixture:8080",
                {"oai-did": "device_fixture"},
                {"Authorization": "Bearer fixture"},
            )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(transport, "requests_openssl_round_1")

    def test_frontend_displays_helper_detail(self):
        script = (Path(server.__file__).resolve().parent / "static" / "card-flow.js").read_text(
            encoding="utf-8"
        )
        self.assertIn("data.detail", script)
        self.assertIn("Card binding failed", script)
        self.assertIn("decline_code=", script)
        self.assertIn("paymentMethodCreateMutex=new Promise", script)
        self.assertIn("await stripe.createPaymentMethod(payload)", script)
        self.assertIn("await Promise.all(pmUnits.map", script)
        self.assertIn("confirmSetupWithIndependentStripe(unit.session,unit.pm,unit.row)", script)
        self.assertIn("running||cardSetupPending>0", script)
        self.assertEqual(script.count("stripeInst.confirmCardSetup("), 1)

        template = (Path(server.__file__).resolve().parent / "templates" / "card-flow.html").read_text(
            encoding="utf-8"
        )
        self.assertIn("card-flow-logic.js', v='2'", template)
        self.assertIn("card-flow.js', v='58'", template)
        self.assertIn("card-flow.css', v='36'", template)
        self.assertIn("/api/unified-flow/batch-confirm", script)
        self.assertIn("stopAtPrepared", script)
        self.assertIn("Ready for concurrent payment", script)
        self.assertIn("proxyPoolExhausted", script)

    def test_frontend_supports_batch_at_file_import(self):
        root = Path(server.__file__).resolve().parent
        script = (root / "static" / "card-flow.js").read_text(encoding="utf-8")
        template = (root / "templates" / "card-flow.html").read_text(encoding="utf-8")

        self.assertIn('id="importAtButton"', template)
        self.assertIn('id="atFileInput"', template)
        self.assertIn(".txt,.json,.jsonl,.csv", template)
        self.assertIn("extractAllAccessTokens", script)
        self.assertIn("importAccessTokens", script)
        self.assertIn("AT_IMPORT_LIMIT=500", script)
        self.assertIn("file.size>5*1024*1024", script)

    def test_frontend_limits_payment_waves_to_200_and_requires_verified_plus(self):
        root = Path(server.__file__).resolve().parent
        script = (root / "static" / "card-flow.js").read_text(encoding="utf-8")
        logic = (root / "static" / "card-flow-logic.js").read_text(encoding="utf-8")
        template = (root / "templates" / "card-flow.html").read_text(encoding="utf-8")

        self.assertIn('id="batchConcurrency" type="number" min="1" max="200" value="200"', template)
        self.assertIn("const MAX_BATCH_CONCURRENCY=200", script)
        self.assertIn("CONCURRENCY_STORAGE_VERSION='200-v1'", script)
        self.assertIn("/api/card-bind/config", script)
        self.assertIn("config.max_batch_concurrency", script)
        self.assertIn("dataset.cardFlowLogic='ready'", script)
        self.assertIn("dataset.paymentWaveLimit=String(paymentWaveLimit)", script)
        self.assertIn("chunkPaymentWaves(preparedTasks,paymentWaveLimit)", script)
        self.assertIn("subscription.verified===true", logic)
        self.assertIn("if(verification.verified){updateRow", script)
        self.assertIn("verification_state", logic)
        self.assertIn("hasHttpStatus&&httpStatus===0", logic)
        self.assertIn("!state&&httpStatus===200", logic)
        self.assertLess(logic.index("if(state==='unknown'"), logic.index("if(state==='not_plus'"))
        self.assertIn("taskStatus==='verification_required'", logic)
        self.assertIn('class="row-plus"', script)
        self.assertIn("Plus\\u5230\\u8d26", logic)
        self.assertIn("Plus\\u672a\\u5230\\u8d26", logic)
        self.assertIn("Plus\\u68c0\\u6d4b\\u5931\\u8d25", logic)
        self.assertIn("Plus\\u5f85\\u9a8c\\u8bc1", logic)

    def test_socks_dependency_is_declared(self):
        requirements = (Path(server.__file__).resolve().parent / "requirements.txt").read_text(
            encoding="utf-8"
        )
        self.assertRegex(requirements, r"(?im)^PySocks>=1\.7\.1,<2$")

    def test_missing_socks_dependency_is_classified(self):
        payload = helper.helper_error_payload(
            RuntimeError("InvalidSchema: Missing dependencies for SOCKS support")
        )
        self.assertEqual(payload["error"], "CARD_BIND_DEPENDENCY_MISSING")

    def test_transport_failure_summary_keeps_each_client(self):
        payload = helper.helper_error_payload(
            RuntimeError(
                "TRANSPORT_FALLBACK_EXHAUSTED: curl_firefox144=SSLError; "
                "curl_chrome146=SSLError; requests_openssl=ReadTimeout; "
                "last=SOCKSHTTPSConnectionPool read timed out"
            )
        )
        self.assertIn("curl_firefox144", payload["detail"])
        self.assertIn("requests_openssl", payload["detail"])

    def test_socks_proxy_tries_both_dns_modes(self):
        self.assertEqual(
            helper.proxy_variants("socks5h://proxy.fixture:1080"),
            ["socks5h://proxy.fixture:1080", "socks5://proxy.fixture:1080"],
        )
        self.assertEqual(
            helper.proxy_variants("socks5://proxy.fixture:1080"),
            ["socks5://proxy.fixture:1080", "socks5h://proxy.fixture:1080"],
        )

    def test_card_bind_rotates_proxy_pool_after_network_failure(self):
        failed = {
            "ok": False,
            "error": "CARD_BIND_UPSTREAM_NETWORK_ERROR",
            "detail": "ConnectionError: fixture proxy unavailable",
        }
        session = {
            "ok": True,
            "client_secret": "seti_fixture_secret_value",
            "publishable_key": "pk_test_fixture123456789012345678901234",
            "account_email": "fixture@example.com",
            "billing_details": {"address": {"country": "US"}},
        }
        with patch.object(server, "_run_card_bind_session_helper", side_effect=[(10, failed), (0, session)]) as run:
            response = self.client.post(
                "/api/card-bind/session",
                json={
                    "access_token": fake_at(),
                    "proxy": "socks5h://first.fixture:1080",
                    "proxy_pool": [
                        "socks5h://first.fixture:1080",
                        "socks5h://second.fixture:1080",
                    ],
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[1].args[1], "socks5h://second.fixture:1080")

    def test_card_bind_reuses_rotating_proxy_until_third_connection_succeeds(self):
        failed = {
            "ok": False,
            "error": "CARD_BIND_UPSTREAM_NETWORK_ERROR",
            "detail": "ConnectionError: rotating exit unavailable",
        }
        session = {
            "ok": True,
            "client_secret": "seti_fixture_secret_value",
            "publishable_key": "pk_test_fixture123456789012345678901234",
            "account_email": "fixture@example.com",
            "billing_details": {"address": {"country": "US"}},
        }
        with patch.object(server, "CARD_BIND_PROXY_REUSE_ATTEMPTS", 3), patch.object(
            server, "_run_card_bind_session_helper", side_effect=[(10, failed), (10, failed), (0, session)]
        ) as run, patch.object(server.time, "sleep") as sleep:
            response = self.client.post(
                "/api/card-bind/session",
                json={
                    "access_token": fake_at(),
                    "proxy": "socks5h://rotating.fixture:1080",
                    "proxy_pool": ["socks5h://rotating.fixture:1080"],
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(run.call_count, 3)
        self.assertEqual(
            [call.args[1] for call in run.call_args_list],
            ["socks5h://rotating.fixture:1080"] * 3,
        )
        self.assertEqual(sleep.call_count, 2)

    def test_card_bind_reports_exhausted_rotating_proxy_rounds(self):
        failed = {
            "ok": False,
            "error": "CARD_BIND_UPSTREAM_NETWORK_ERROR",
            "detail": "ConnectionError: fixture proxy unavailable",
        }
        with patch.object(server, "CARD_BIND_PROXY_REUSE_ATTEMPTS", 3), patch.object(
            server, "_run_card_bind_session_helper", return_value=(10, failed)
        ) as run, patch.object(server.time, "sleep") as sleep:
            response = self.client.post(
                "/api/card-bind/session",
                json={
                    "access_token": fake_at(),
                    "proxy": "socks5h://first.fixture:1080",
                    "proxy_pool": [
                        "socks5h://first.fixture:1080",
                        "socks5h://second.fixture:1080",
                    ],
                },
            )
        self.assertEqual(response.status_code, 503)
        payload = response.get_json()
        self.assertEqual(payload["error"], "CARD_BIND_PROXY_POOL_EXHAUSTED")
        self.assertTrue(payload["proxy_pool_exhausted"])
        self.assertEqual(payload["proxy_attempts"], 6)
        self.assertEqual(payload["proxy_rounds"], 3)
        self.assertEqual(run.call_count, 6)
        self.assertEqual(
            [call.args[1] for call in run.call_args_list],
            [
                "socks5h://first.fixture:1080",
                "socks5h://second.fixture:1080",
                "socks5h://first.fixture:1080",
                "socks5h://second.fixture:1080",
                "socks5h://first.fixture:1080",
                "socks5h://second.fixture:1080",
            ],
        )
        self.assertEqual(sleep.call_count, 2)

    def test_configured_key_avoids_pay153_probe(self):
        session = {
            "ok": True,
            "client_secret": "seti_fixture_secret_value",
            "publishable_key": "",
            "account_email": "fixture@example.com",
            "billing_details": {"address": {"country": "US"}},
        }
        with patch.object(server, "_run_card_bind_session_helper", return_value=(0, session)), patch.object(
            server, "CARD_BIND_PUBLISHABLE_KEY", "pk_test_fixture123456789012345678901234"
        ), patch.object(server, "_start_key_probe", side_effect=AssertionError("PAY153 probe must not start")):
            response = self.client.post(
                "/api/card-bind/session",
                json={
                    "access_token": fake_at(),
                    "proxy": "socks5h://proxy.fixture:1080",
                    "proxy_pool": ["socks5h://proxy.fixture:1080"],
                },
            )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["publishable_key_source"], "configured_protocol_fallback")
        self.assertFalse(payload["pending"])

    def test_missing_payment_account_starts_checkout_initialization(self):
        failed = {
            "ok": False,
            "error": "SETUP_INTENT_FAILED",
            "status": 400,
            "detail": "No payment account exists for this account.",
        }
        probe = {"id": "abcdef123456"}
        with patch.object(server, "_run_card_bind_session_helper", return_value=(3, failed)), patch.object(
            server, "_start_key_probe", return_value=probe
        ):
            response = self.client.post(
                "/api/card-bind/session",
                json={
                    "access_token": fake_at(),
                    "proxy": "http://proxy.fixture:8080",
                    "proxy_pool": ["http://proxy.fixture:8080"],
                },
            )
        self.assertEqual(response.status_code, 202)
        payload = response.get_json()
        self.assertTrue(payload["pending"])
        self.assertEqual(payload["initialization_reason"], "payment_account_missing")


if __name__ == "__main__":
    unittest.main()
