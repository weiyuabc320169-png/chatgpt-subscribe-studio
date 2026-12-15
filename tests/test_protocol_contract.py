import sys
import types
import unittest
from unittest.mock import patch

stripe_checkout = types.ModuleType("stripe_checkout")
stripe_checkout.STRIPE_API = "https://api.stripe.fixture"
stripe_checkout.STRIPE_VERSION_FULL = "2020-08-27"
stripe_checkout._stripe_headers = lambda: {}
sys.modules.setdefault("stripe_checkout", stripe_checkout)

private_app = types.ModuleType("app")


async def sentinel_headers(*_args, **_kwargs):
    return {}


private_app.sentinel_headers = sentinel_headers
provider_checkout = types.ModuleType("provider_checkout")
provider_checkout._runtime_meta = lambda *_args, **_kwargs: {}
provider_checkout.default_billing = lambda *_args, **_kwargs: {}
ph_short_extractor = types.ModuleType("ph_short_extractor")
ph_short_extractor.DEFAULT_CLIENT_BUILD = "fixture-build"
ph_short_extractor.DEFAULT_CLIENT_VERSION = "fixture-version"
ph_short_extractor.DEFAULT_USER_AGENT = "fixture-agent"

real_app = sys.modules.pop("app", None)
sys.modules["app"] = private_app
sys.modules.setdefault("provider_checkout", provider_checkout)
sys.modules.setdefault("ph_short_extractor", ph_short_extractor)
try:
    import ph_checkout_protocol as protocol
finally:
    sys.modules.pop("app", None)
    if real_app is not None:
        sys.modules["app"] = real_app


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = ""

    def json(self):
        return self._payload


class RecordingHttp:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class SequenceHttp:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class ProtocolHarContractTests(unittest.TestCase):
    def test_oaics_checkout_accepts_nested_provider_fields(self):
        http = RecordingHttp(
            FakeResponse(
                {
                    "data": {
                        "id": "cs_fixture1234567890",
                        "publishable_key": "pk_live_fixture1234567890",
                        "customer_session": {"client_secret": "cuss_secret_fixture123"},
                        "payment_method_types": ["card", "link"],
                    }
                }
            )
        )
        result = protocol.resolve_oaics_checkout(
            http,
            {"access_token": "fixture-at"},
            "openai_llc",
            "cs_fixture1234567890",
            "device-fixture",
        )
        self.assertEqual(result["data"]["id"], "cs_fixture1234567890")
        self.assertEqual(result["checkout_session_id"], "cs_fixture1234567890")
        self.assertEqual(result["publishable_key"], "pk_live_fixture1234567890")
        self.assertEqual(result["customer_session_client_secret"], "cuss_secret_fixture123")
        self.assertEqual(result["checkout_kind"], "stripe_cs")

    def test_cs_checkout_allows_missing_customer_session(self):
        """cs_live custom Checkout does not always return Customer Session secrets."""
        http = RecordingHttp(
            FakeResponse(
                {
                    "data": {
                        "id": "cs_live_fixture1234567890",
                        "publishable_key": "pk_live_fixture1234567890",
                        "payment_method_types": ["card"],
                    }
                }
            )
        )
        result = protocol.resolve_oaics_checkout(
            http,
            {"access_token": "fixture-at"},
            "openai_llc",
            "cs_live_fixture1234567890",
            "device-fixture",
        )
        self.assertEqual(result["checkout_session_id"], "cs_live_fixture1234567890")
        self.assertEqual(result["publishable_key"], "pk_live_fixture1234567890")
        self.assertEqual(result["checkout_kind"], "stripe_cs")
        self.assertNotIn("customer_session_client_secret", result)

    def test_oaics_checkout_allows_missing_customer_session(self):
        """Modern OAICS responses may omit cuss_secret; protocol pay still works."""
        http = RecordingHttp(
            FakeResponse(
                {
                    "data": {
                        "id": "oaics_fixture1234567890",
                        "publishable_key": "pk_live_fixture1234567890",
                        "payment_method_types": ["card"],
                    }
                }
            )
        )
        result = protocol.resolve_oaics_checkout(
            http,
            {"access_token": "fixture-at"},
            "openai_llc",
            "oaics_fixture1234567890",
            "device-fixture",
        )
        self.assertEqual(result["checkout_session_id"], "oaics_fixture1234567890")
        self.assertEqual(result["publishable_key"], "pk_live_fixture1234567890")
        self.assertEqual(result["checkout_kind"], "oaics_no_cuss")
        self.assertNotIn("customer_session_client_secret", result)

    def test_oaics_checkout_reports_missing_fields_without_values(self):
        http = RecordingHttp(FakeResponse({"data": {"payment_method_types": ["card"]}}))
        with self.assertRaisesRegex(
            RuntimeError,
            r"CS_CHECKOUT_INCOMPLETE: missing=.*checkout_session_id.*publishable_key",
        ):
            protocol.resolve_oaics_checkout(
                http,
                {"access_token": "fixture-at"},
                "openai_llc",
                "cs_fixture1234567890",
                "device-fixture",
            )

    def test_subscription_summary_requires_verified_plus(self):
        summary = protocol.subscription_summary(
            {
                "plan_type": "plus",
                "billing_period": "monthly",
                "billing_currency": "PHP",
                "will_renew": True,
                "is_processor_stripe": True,
                "is_delinquent": False,
            }
        )
        self.assertTrue(summary["verified"])
        self.assertEqual(summary["billing_currency"], "PHP")
        self.assertFalse(protocol.subscription_summary({"plan_type": "free"})["verified"])

    def test_subscription_verification_uses_environment_and_observes_free_then_plus(self):
        http = SequenceHttp(
            [
                FakeResponse({"plan_type": "free"}),
                FakeResponse(
                    {
                        "plan_type": "plus",
                        "billing_period": "monthly",
                        "billing_currency": "PHP",
                        "is_processor_stripe": True,
                        "is_delinquent": False,
                    }
                ),
            ]
        )
        with patch.dict(
            protocol.os.environ,
            {"PLUS_VERIFY_ATTEMPTS": "2", "PLUS_VERIFY_DELAY_SECONDS": "0"},
        ):
            result = protocol.verify_subscription_state(
                http,
                {"access_token": "fixture-at", "chatgpt_account_id": "acct_fixture"},
                "openai_llc",
                "cs_fixture1234567890",
                "device-fixture",
            )

        self.assertTrue(result["verified"])
        self.assertEqual(result["verification_state"], "plus")
        self.assertEqual(result["attempts_used"], 2)
        self.assertEqual(result["http_status"], 200)
        self.assertTrue(result["checked_at"].endswith("Z"))
        self.assertEqual(http.calls[0][1]["params"], {"account_id": "acct_fixture"})

    def test_subscription_verification_reports_exhausted_free_as_not_plus(self):
        http = SequenceHttp([FakeResponse({"plan_type": "free"}), FakeResponse({"plan_type": "free"})])
        result = protocol.verify_subscription_state(
            http,
            {"access_token": "fixture-at", "chatgpt_account_id": "acct_fixture"},
            "openai_llc",
            "cs_fixture1234567890",
            "device-fixture",
            attempts=2,
            delay_seconds=0,
        )

        self.assertFalse(result["verified"])
        self.assertEqual(result["verification_state"], "not_plus")
        self.assertEqual(result["attempts_used"], 2)
        self.assertEqual(result["http_status"], 200)

    def test_subscription_verification_keeps_failures_unknown(self):
        cases = (
            (SequenceHttp([RuntimeError("fixture network failure")]), None, 1),
            (SequenceHttp([FakeResponse({"plan_type": "free"}, status_code=401)]), 401, 1),
            (SequenceHttp([FakeResponse({"plan_type": "free"}, status_code=503)]), 503, 1),
            (
                SequenceHttp(
                    [RuntimeError("fixture network failure"), FakeResponse({"plan_type": "free"})]
                ),
                200,
                2,
            ),
        )
        for http, expected_status, attempts in cases:
            with self.subTest(http_status=expected_status):
                result = protocol.verify_subscription_state(
                    http,
                    {"access_token": "fixture-at", "chatgpt_account_id": "acct_fixture"},
                    "openai_llc",
                    "cs_fixture1234567890",
                    "device-fixture",
                    attempts=attempts,
                    delay_seconds=0,
                )

                self.assertFalse(result["verified"])
                self.assertEqual(result["verification_state"], "unknown")
                self.assertEqual(result["attempts_used"], attempts)
                self.assertEqual(result["http_status"], expected_status)

    def test_subscription_verification_requires_account_identity(self):
        result = protocol.verify_subscription_state(
            SequenceHttp([FakeResponse({"plan_type": "plus"})]),
            {"access_token": "fixture-at"},
            "openai_llc",
            "cs_fixture1234567890",
            "device-fixture",
            attempts=1,
            delay_seconds=0,
        )

        self.assertFalse(result["verified"])
        self.assertEqual(result["verification_state"], "unknown")
        self.assertEqual(result["attempts_used"], 0)
        self.assertEqual(result["error"], "SUBSCRIPTION_ACCOUNT_ID_MISSING")

    def test_confirmation_token_contains_har_elements(self):
        http = RecordingHttp(FakeResponse({"id": "ctoken_fixture123"}))
        result = protocol.create_confirmation_token(
            http,
            "pk_test_fixture",
            "pm_fixture123",
            "https://chatgpt.com/checkout/verify",
            elements_context={
                "currency": "php",
                "payment_method_types": ["card", "link"],
                "stripe_js_id": "stripe_fixture",
                "elements_session_id": "elements_fixture",
                "elements_session_config_id": "config_fixture",
            },
        )
        self.assertEqual(result, "ctoken_fixture123")
        data = http.calls[0][1]["data"]
        self.assertEqual(data["client_attribution_metadata[merchant_integration_additional_elements][0]"], "expressCheckout")
        self.assertEqual(data["client_attribution_metadata[merchant_integration_additional_elements][1]"], "payment")
        self.assertEqual(data["client_attribution_metadata[merchant_integration_additional_elements][2]"], "address")

    def test_intent_confirm_contains_l1_source(self):
        http = RecordingHttp(FakeResponse({"id": "seti_fixture", "status": "succeeded"}))
        protocol.confirm_stripe_intent(
            http,
            "pk_test_fixture",
            "setup_intent",
            "seti_fixture_secret_value",
            "ctoken_fixture123",
            "https://chatgpt.com/checkout/verify",
        )
        data = http.calls[0][1]["data"]
        self.assertEqual(data["client_attribution_metadata[merchant_integration_source]"], "l1")

    def test_saved_payment_method_billing_uses_selected_id(self):
        http = RecordingHttp(FakeResponse({"id": "pm_fixture123"}))
        protocol.update_saved_payment_method_billing(
            http,
            "pk_test_fixture",
            "pm_fixture123",
            {
                "name": "Fixture User",
                "email": "fixture@example.com",
                "address": {"country": "PH", "postal_code": "1000"},
            },
            {"customer_session_api_key": "ek_fixture"},
        )
        url, kwargs = http.calls[0]
        self.assertTrue(url.endswith("/v1/payment_methods/pm_fixture123"))
        self.assertEqual(kwargs["data"]["billing_details[address][country]"], "PH")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer ek_fixture")


if __name__ == "__main__":
    unittest.main()
