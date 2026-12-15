import unittest
from unittest.mock import patch

import proxy_preflight as preflight


class ProxyPreflightTests(unittest.TestCase):
    def test_transport_fallback_accepts_country_match(self):
        def probe(_proxy, client):
            if client == "curl_firefox144":
                return {"transport": client, "status": 0, "country": "", "error": "TLS"}
            return {"transport": client, "status": 200, "country": "US"}

        with patch.object(preflight, "_probe_client", side_effect=probe):
            valid, total, inconclusive, mismatch, _ = preflight.validate(
                ["socks5h://user:pass@proxy.fixture:1080"], "US"
            )
        self.assertEqual(valid, ["socks5h://user:pass@proxy.fixture:1080"])
        self.assertEqual((total, inconclusive, mismatch), (1, [], []))

    def test_positive_country_mismatch_is_not_inconclusive(self):
        with patch.object(
            preflight,
            "_probe_client",
            return_value={"transport": "requests_openssl", "status": 200, "country": "DE"},
        ):
            valid, total, inconclusive, mismatch, _ = preflight.validate(["http://proxy.fixture:80"], "US")
        self.assertEqual(valid, [])
        self.assertEqual((total, inconclusive), (1, []))
        self.assertEqual(mismatch, ["http://proxy.fixture:80"])

    def test_all_transport_failures_are_inconclusive(self):
        with patch.object(
            preflight,
            "_probe_client",
            return_value={
                "transport": "requests_openssl",
                "status": 0,
                "country": "",
                "error": "http://user:pass@proxy.fixture:80 timeout",
            },
        ):
            valid, total, inconclusive, mismatch, diagnostics = preflight.validate(["http://user:pass@proxy.fixture:80"], "US")
        self.assertEqual(valid, [])
        self.assertEqual((total, inconclusive, mismatch), (1, ["http://user:pass@proxy.fixture:80"], []))
        self.assertNotIn("user:pass", diagnostics[0]["proxy"])
        self.assertNotIn("user:pass", diagnostics[0]["attempts"][0]["error"])


if __name__ == "__main__":
    unittest.main()
