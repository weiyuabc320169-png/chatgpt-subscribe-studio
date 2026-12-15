import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load_real_stripe_checkout():
    spec = importlib.util.spec_from_file_location(
        "stripe_checkout_runtime_fixture", ROOT / "stripe_checkout.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("STRIPE_CHECKOUT_TEST_MODULE_MISSING")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_real_card_set_default():
    spec = importlib.util.spec_from_file_location(
        "card_set_default_runtime_fixture", ROOT / "card_set_default.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("CARD_SET_DEFAULT_TEST_MODULE_MISSING")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_real_curl_ca_bundle():
    spec = importlib.util.spec_from_file_location(
        "curl_ca_bundle_runtime_fixture", ROOT / "curl_ca_bundle.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("CURL_CA_BUNDLE_TEST_MODULE_MISSING")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RuntimeDependencyTests(unittest.TestCase):
    def test_unicode_certifi_path_is_copied_to_verified_ascii_cache(self):
        curl_ca_bundle = load_real_curl_ca_bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "unicode-证书" / "cacert.pem"
            source.parent.mkdir()
            source.write_bytes(b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n")
            cache = root / "ascii-cache"
            self.assertTrue(str(cache).isascii())
            with patch.dict(
                os.environ,
                {
                    "CURL_CA_BUNDLE": str(source),
                    "CURL_CA_CACHE_DIR": str(cache),
                },
            ), patch.object(
                curl_ca_bundle,
                "certifi",
                SimpleNamespace(where=lambda: str(source)),
            ):
                resolved = Path(curl_ca_bundle.curl_ca_bundle_path())

            self.assertTrue(str(resolved).isascii())
            self.assertEqual(resolved.parent, cache.resolve())
            self.assertEqual(resolved.read_bytes(), source.read_bytes())

    def test_runtime_curl_ca_path_is_ascii_and_matches_certifi(self):
        curl_ca_bundle = load_real_curl_ca_bundle()
        resolved = Path(curl_ca_bundle.curl_ca_bundle_path())
        self.assertTrue(str(resolved).isascii())
        self.assertTrue(resolved.is_file())
        self.assertEqual(
            resolved.read_bytes(), Path(curl_ca_bundle.certifi.where()).read_bytes()
        )

    def test_custom_ca_environment_priority_is_preserved(self):
        curl_ca_bundle = load_real_curl_ca_bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            curl_bundle = root / "curl.pem"
            ssl_bundle = root / "ssl.pem"
            requests_bundle = root / "requests.pem"
            for path, marker in (
                (curl_bundle, b"curl"),
                (ssl_bundle, b"ssl"),
                (requests_bundle, b"requests"),
            ):
                path.write_bytes(b"-----BEGIN CERTIFICATE-----\n" + marker)
            with patch.dict(
                os.environ,
                {
                    "CURL_CA_BUNDLE": str(curl_bundle),
                    "SSL_CERT_FILE": str(ssl_bundle),
                    "REQUESTS_CA_BUNDLE": str(requests_bundle),
                },
            ):
                resolved = Path(curl_ca_bundle.curl_ca_bundle_path())
            self.assertEqual(resolved, curl_bundle.resolve())

    def test_concurrent_ca_cache_publication_reuses_complete_file(self):
        curl_ca_bundle = load_real_curl_ca_bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "unicode-证书" / "cacert.pem"
            source.parent.mkdir()
            source.write_bytes(
                b"-----BEGIN CERTIFICATE-----\nconcurrent\n-----END CERTIFICATE-----\n"
            )
            cache = root / "ascii-cache"
            with patch.dict(
                os.environ,
                {
                    "CURL_CA_BUNDLE": str(source),
                    "CURL_CA_ASCII_DIR": str(cache),
                },
            ):
                with ThreadPoolExecutor(max_workers=8) as pool:
                    paths = list(pool.map(lambda _index: curl_ca_bundle.curl_ca_bundle_path(), range(24)))
            self.assertEqual(len(set(paths)), 1)
            self.assertEqual(Path(paths[0]).read_bytes(), source.read_bytes())

    def test_curl_77_ca_error_is_not_retried_as_proxy_failure(self):
        card_set_default = load_real_card_set_default()

        class FakeCookies:
            def set(self, *_args, **_kwargs):
                return None

        class CaErrorSession:
            def __init__(self, **_kwargs):
                self.cookies = FakeCookies()
                self.proxies = {}

            def post(self, *_args, **_kwargs):
                raise RuntimeError("curl: (77) error adding trust anchors")

            def close(self):
                return None

        with patch.object(
            card_set_default, "Session", side_effect=CaErrorSession
        ) as factory, patch.object(
            card_set_default, "curl_session_kwargs", return_value={"verify": "C:\\ascii\\ca.pem"}
        ), patch.object(card_set_default.time, "sleep") as sleep:
            http = card_set_default.RotatingDefaultSession(
                "socks5h://proxy.fixture:1080", {}, retry_attempts=3
            )
            with self.assertRaisesRegex(
                RuntimeError, "SET_DEFAULT_TLS_CA_BUNDLE_ERROR"
            ):
                http.post("https://chatgpt.fixture/default")

        self.assertEqual(factory.call_count, 1)
        sleep.assert_not_called()
        payload = card_set_default.helper_error_payload(
            RuntimeError("curl: (77) error adding trust anchors")
        )
        self.assertEqual(payload["error"], "SET_DEFAULT_TLS_CA_BUNDLE_ERROR")

    def test_set_default_transport_reopens_rotating_proxy_connections(self):
        card_set_default = load_real_card_set_default()

        class FakeResponse:
            status_code = 204

        class FakeCookies:
            def set(self, *_args, **_kwargs):
                return None

        class FakeSession:
            def __init__(self, outcome):
                self.outcome = outcome
                self.proxies = {}
                self.trust_env = True
                self.cookies = FakeCookies()
                self.closed = False

            def post(self, *_args, **_kwargs):
                if isinstance(self.outcome, Exception):
                    raise self.outcome
                return self.outcome

            def close(self):
                self.closed = True

        sessions = [
            FakeSession(ConnectionError("curl: (35) SSL connection closed")),
            FakeSession(TimeoutError("curl: (28) proxy timed out")),
            FakeSession(FakeResponse()),
        ]
        with patch.object(
            card_set_default, "Session", side_effect=sessions
        ) as factory, patch.object(
            card_set_default, "curl_session_kwargs", return_value={"verify": "C:\\ascii\\ca.pem"}
        ), patch.object(card_set_default.time, "sleep") as sleep:
            http = card_set_default.RotatingDefaultSession(
                "http://proxy.fixture:8080", {}, retry_attempts=3, retry_delay=0.5
            )
            response, transport = http.post("https://chatgpt.fixture/default")

        self.assertEqual(response.status_code, 204)
        self.assertEqual(factory.call_count, 3)
        self.assertEqual(sleep.call_count, 0)
        self.assertTrue(sessions[0].closed)
        self.assertTrue(sessions[1].closed)
        self.assertEqual(transport, "curl_chrome124_default_round_1")
        self.assertEqual([call.kwargs["impersonate"] for call in factory.call_args_list],
                         ["firefox144", "chrome131", "chrome124"])
        self.assertEqual(factory.call_args_list[0].kwargs["verify"], "C:\\ascii\\ca.pem")

    def test_set_default_transport_does_not_retry_non_network_error(self):
        card_set_default = load_real_card_set_default()

        class FakeCookies:
            def set(self, *_args, **_kwargs):
                return None

        class BusinessErrorSession:
            def __init__(self, **_kwargs):
                self.proxies = {}
                self.trust_env = True
                self.cookies = FakeCookies()

            def post(self, *_args, **_kwargs):
                raise ValueError("business_response_error")

            def close(self):
                return None

        with patch.object(
            card_set_default, "Session", side_effect=BusinessErrorSession
        ) as factory, patch.object(card_set_default.time, "sleep") as sleep:
            http = card_set_default.RotatingDefaultSession(
                "http://proxy.fixture:8080", {}, retry_attempts=3
            )
            with self.assertRaisesRegex(ValueError, "business_response_error"):
                http.post("https://chatgpt.fixture/default")

        self.assertEqual(factory.call_count, 1)
        sleep.assert_not_called()

    def test_set_default_error_payload_redacts_proxy_and_access_token(self):
        card_set_default = load_real_card_set_default()
        token = "eyJheader.eyJpayload.signature"
        payload = card_set_default.helper_error_payload(
            ConnectionError(
                f"curl: (35) socks5h://user:secret@proxy.fixture:1080 token={token}"
            )
        )
        serialized = json.dumps(payload)
        self.assertEqual(payload["error"], "SET_DEFAULT_UPSTREAM_NETWORK_ERROR")
        self.assertNotIn("user:secret", serialized)
        self.assertNotIn(token, serialized)

    def test_cli_json_survives_ascii_windows_console_encoding(self):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "ascii"
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import standalone_protocol_pay as s; "
                    "import ph_checkout_protocol as p; "
                    "s.emit('currency=\\u20b1'); p.event('log', message='currency=\\u20b1')"
                ),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.count(r"\u20b1"), 2)

    def test_stripe_transport_reopens_rotating_proxy_connections(self):
        stripe_checkout = load_real_stripe_checkout()

        class FakeResponse:
            status_code = 200

        class FakeSession:
            def __init__(self, outcome):
                self.outcome = outcome
                self.proxies = {}
                self.trust_env = True
                self.closed = False

            def post(self, *_args, **_kwargs):
                if isinstance(self.outcome, Exception):
                    raise self.outcome
                return self.outcome

            def close(self):
                self.closed = True

        sessions = [
            FakeSession(ConnectionError("curl: (35) SSL connection closed")),
            FakeSession(TimeoutError("curl: (28) proxy timed out")),
            FakeSession(FakeResponse()),
        ]
        with patch.object(
            stripe_checkout, "Session", side_effect=sessions
        ) as factory, patch.object(
            stripe_checkout, "curl_session_kwargs", return_value={"verify": "C:\\ascii\\ca.pem"}
        ), patch.object(stripe_checkout.time, "sleep") as sleep:
            http = stripe_checkout.build_http(
                "socks5h://proxy.fixture:1080", retry_attempts=3, retry_delay=0.5
            )
            response = http.post("https://api.stripe.fixture/v1/confirm")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(factory.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertTrue(sessions[0].closed)
        self.assertTrue(sessions[1].closed)
        self.assertEqual(factory.call_args_list[0].kwargs["verify"], "C:\\ascii\\ca.pem")

    def test_stripe_transport_does_not_retry_business_errors(self):
        stripe_checkout = load_real_stripe_checkout()

        class BusinessErrorSession:
            def __init__(self, **_kwargs):
                self.proxies = {}
                self.trust_env = True

            def post(self, *_args, **_kwargs):
                raise ValueError("card_declined")

            def close(self):
                return None

        with patch.object(stripe_checkout, "Session", side_effect=BusinessErrorSession) as factory, patch.object(
            stripe_checkout.time, "sleep"
        ) as sleep:
            http = stripe_checkout.build_http(
                "socks5h://proxy.fixture:1080", retry_attempts=3, retry_delay=0.5
            )
            with self.assertRaisesRegex(ValueError, "card_declined"):
                http.post("https://api.stripe.fixture/v1/confirm")

        self.assertEqual(factory.call_count, 1)
        sleep.assert_not_called()
    def test_stripe_protocol_uses_one_api_version_channel(self):
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                "import stripe_checkout as s; print('Stripe-Version' in s._stripe_headers())",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn("False", completed.stdout)

    def test_protocol_worker_loads_local_compatibility_modules(self):
        completed = subprocess.run(
            [sys.executable, "-c", "import standalone_protocol_pay as p; print(p.protocol_runtime_missing())"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn("[]", completed.stdout)

    def test_worker_reports_stage_error_after_dependencies_load(self):
        completed = subprocess.run(
            [sys.executable, "standalone_protocol_pay.py"],
            cwd=ROOT,
            input=json.dumps({"mode": "run", "snapshot": {}}),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn("PREPARE_FAILED", completed.stdout)
        self.assertNotIn("PROTOCOL_RUNTIME_DEPENDENCY_MISSING", completed.stdout)


if __name__ == "__main__":
    unittest.main()
