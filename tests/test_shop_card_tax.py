"""卡属地税（绑卡后上游加税）的放行策略测试。

现场：PH Pro20x 建单/只刷新都是 8,919.64（✅），绑卡后刷新变 10,257.59 = ×1.15。
价表无需修改；是否放行由 SHOP_ACCEPT_CARD_TAX 决定（默认放行，金额如实上报）。
"""

import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


class CardTaxTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.TemporaryDirectory(prefix="shop-cardtax-")
        self.old_env = {k: os.environ.get(k) for k in (
            "SHOP_USER_DATA_DIR", "SHOP_USER_SESSION_SECRET", "SHOP_ADMIN_PASSWORD",
            "CLIPROXY_USERNAME", "CLIPROXY_PASSWORD", "CLIPROXY_HOST_PH",
        )}
        os.environ.update({
            "SHOP_USER_DATA_DIR": self.data.name,
            "SHOP_USER_SESSION_SECRET": "fixture-session-secret-" * 3,
            "SHOP_ADMIN_PASSWORD": "fixture-admin-password",
            "CLIPROXY_USERNAME": "fixture", "CLIPROXY_PASSWORD": "fixture",
            "CLIPROXY_HOST_PH": "127.0.0.1",
        })
        import app, shop_front
        self.front = shop_front
        self.front._QUOTES.clear(); self.front._JOBS.clear(); self.front._HITS.clear()
        self.client = app.app.test_client()

    def tearDown(self):
        self.front._QUOTES.clear(); self.front._JOBS.clear(); self.front._HITS.clear()
        for k, v in self.old_env.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
        self.data.cleanup()

    def test_taxed_amount_is_accepted_by_default(self):
        diag = self.front._amount_reason(1025759, "PHP", "pro20x", "PH", None)
        self.assertEqual(diag["reason"], "CARD_TAX_ACCEPTED")
        self.assertTrue(diag["accepted"])
        self.assertEqual(diag["tax_rate_percent"], 15.0)
        self.assertEqual(diag["charged_amount"], 10257.59)
        self.assertIsNone(diag["suggested_target"])   # 价表不用改
        self.assertIn("属地税", diag["message"])

    def test_taxed_amount_blocked_when_switch_off(self):
        with patch.object(self.front, "ACCEPT_CARD_TAX", False):
            diag = self.front._amount_reason(1025759, "PHP", "pro20x", "PH", None)
        self.assertEqual(diag["reason"], "TAX_INCLUDED")
        self.assertFalse(diag["accepted"])
        self.assertIsNone(diag["suggested_target"])
        self.assertIn("SHOP_ACCEPT_CARD_TAX", diag["message"])

    def test_plain_price_change_is_never_auto_accepted(self):
        diag = self.front._amount_reason(640000, "PHP", "pro5x", "PH", None)
        self.assertEqual(diag["reason"], "PRICE_CHANGED")
        self.assertFalse(diag.get("accepted"))
        self.assertEqual(diag["suggested_target"], 6400.0)

    def test_refresh_marks_quote_accepted_and_exposes_charge(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(self.front.__file__)))
        import types
        stub = types.ModuleType("ph_checkout_protocol")

        def _state(amount, currency="PHP"):
            return {"checkout_state": {"total": {"total": {"minorUnitsAmount": amount}}, "currency": currency}}

        stub.install_cookies = lambda *a, **k: None
        stub.submit_checkout_taxes = lambda *a, **k: _state(1025759)
        stub.snapshot_billing = lambda *a, **k: None
        stub.resolve_oaics_checkout = lambda *a, **k: _state(1025759)
        stub.oaics_total = lambda s: (int((s.get("checkout_state") or {}).get("total", {}).get("total", {}).get("minorUnitsAmount") or 0),
                                      str((s.get("checkout_state") or {}).get("currency") or ""))

        extractor = types.ModuleType("checkout_link_extractor")

        class _E:
            def __init__(self, *a, **k):
                self.device_id = "stub"
            def _new_identity_session(self, *a, **k):
                class _H:
                    def close(self): pass
                return _H()

        extractor.CheckoutExtractor = _E
        extractor.Credentials = lambda **k: object()
        extractor.ExtractorConfig = lambda **k: object()
        extractor.checkout_short_url = lambda *a, **k: "https://chatgpt.invalid/cs"
        extractor.safe_close = lambda *a, **k: None

        quote = {
            "plan": "pro20x", "region": "PH", "protocol": "csoai", "amount": 891964,
            "currency": "PHP", "sticker": None, "amount_ok": True,
            "access_token": "a.b.c", "email": "x@y.invalid", "cs_id": "cs_fixture",
            "processor": "openai_llc", "proxy": "DIRECT", "device_id": "d", "cookies": {},
            "user_agent": "UA", "committed": False, "account_id": "acct",
        }
        with patch.dict(sys.modules, {"ph_checkout_protocol": stub, "checkout_link_extractor": extractor}):
            out = self.front.refresh_quote(dict(quote))
        self.assertTrue(out["amount_ok"])
        self.assertTrue(out["card_tax_accepted"])
        public = self.front._quote_public("q", out)
        self.assertEqual(public["charged_amount"], 10257.59)
        self.assertEqual(public["card_tax_percent"], 15.0)
        self.assertTrue(public["card_tax_accepted"])

    def test_refresh_blocks_when_switch_off(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(self.front.__file__)))
        import types
        stub = types.ModuleType("ph_checkout_protocol")

        def _state(amount, currency="PHP"):
            return {"checkout_state": {"total": {"total": {"minorUnitsAmount": amount}}, "currency": currency}}

        stub.install_cookies = lambda *a, **k: None
        stub.submit_checkout_taxes = lambda *a, **k: _state(1025759)
        stub.snapshot_billing = lambda *a, **k: None
        stub.resolve_oaics_checkout = lambda *a, **k: _state(1025759)
        stub.oaics_total = lambda s: (int((s.get("checkout_state") or {}).get("total", {}).get("total", {}).get("minorUnitsAmount") or 0),
                                      str((s.get("checkout_state") or {}).get("currency") or ""))
        extractor = types.ModuleType("checkout_link_extractor")

        class _E:
            def __init__(self, *a, **k): self.device_id = "stub"
            def _new_identity_session(self, *a, **k):
                class _H:
                    def close(self): pass
                return _H()

        extractor.CheckoutExtractor = _E
        extractor.Credentials = lambda **k: object()
        extractor.ExtractorConfig = lambda **k: object()
        extractor.checkout_short_url = lambda *a, **k: "https://chatgpt.invalid/cs"
        extractor.safe_close = lambda *a, **k: None
        quote = {
            "plan": "pro20x", "region": "PH", "protocol": "csoai", "amount": 891964,
            "currency": "PHP", "sticker": None, "amount_ok": True,
            "access_token": "a.b.c", "email": "x@y.invalid", "cs_id": "cs_fixture",
            "processor": "openai_llc", "proxy": "DIRECT", "device_id": "d", "cookies": {},
            "user_agent": "UA", "committed": False, "account_id": "acct",
        }
        with patch.object(self.front, "ACCEPT_CARD_TAX", False):
            with patch.dict(sys.modules, {"ph_checkout_protocol": stub, "checkout_link_extractor": extractor}):
                out = self.front.refresh_quote(dict(quote))
        self.assertFalse(out["amount_ok"])
        self.assertEqual(out["amount_diag"]["reason"], "TAX_INCLUDED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
