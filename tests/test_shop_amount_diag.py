"""第 4 步"checkout 金额不符"回归测试。

覆盖：金额原因判定（含税未剥离 / 价格漂移 / 改价 / 币种）、刷新时的重试与
回读权威总价、snapshot/taxes/回读异常不再被静默吞、接口与前端拿得到的诊断字段、
以及 commit 拦截文案带原因和建议价。
"""

import os
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch


def fake_token(account_id="acct-fixture"):
    import base64
    import json

    def encode(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return (
        f"{encode({'alg': 'none'})}."
        f"{encode({'https://api.openai.com/auth': {'chatgpt_account_id': account_id}})}.sig"
    )


class _StubHttp:
    def close(self):
        pass


class _StubExtractor:
    def __init__(self, _credentials, _config):
        self.device_id = "stub-device"

    def _new_identity_session(self, _proxy):
        return _StubHttp()


def _stub_modules(protocol_stub):
    """refresh_quote 内部是函数级 import，这里塞替身模块进去。"""
    extractor = types.ModuleType("checkout_link_extractor")
    extractor.CheckoutExtractor = _StubExtractor
    extractor.Credentials = lambda **_kw: object()
    extractor.ExtractorConfig = lambda **_kw: object()
    extractor.checkout_short_url = lambda *_a, **_kw: "https://chatgpt.invalid/cs"
    extractor.safe_close = lambda *_a, **_kw: None
    return {"checkout_link_extractor": extractor, "ph_checkout_protocol": protocol_stub}


class _StubProtocol:
    """替身协议：按脚本返回税费金额 / 回读金额，并记录调用次数。"""

    def __init__(self, taxes_seq, stored_seq=None, currency="PHP", snapshot_error="", checkout_error=""):
        self.taxes_seq = list(taxes_seq)
        self.stored_seq = list(stored_seq if stored_seq is not None else [])
        self.currency = currency
        self.snapshot_error = snapshot_error
        self.checkout_error = checkout_error
        self.taxes_calls = 0
        self.snapshot_calls = 0
        self.stored_calls = 0

    def install_cookies(self, *_a, **_kw):
        pass

    @staticmethod
    def _state(amount, currency):
        return {
            "checkout_state": {
                "total": {"total": {"minorUnitsAmount": amount}},
                "currency": currency,
            }
        }

    def submit_checkout_taxes(self, *_a, **_kw):
        self.taxes_calls += 1
        amount = self.taxes_seq[min(self.taxes_calls - 1, len(self.taxes_seq) - 1)]
        if amount is None:
            raise RuntimeError("taxes boom")
        return self._state(amount, self.currency)

    def snapshot_billing(self, *_a, **_kw):
        self.snapshot_calls += 1
        if self.snapshot_error:
            raise RuntimeError(self.snapshot_error)

    def resolve_oaics_checkout(self, *_a, **_kw):
        self.stored_calls += 1
        if self.checkout_error:
            raise RuntimeError(self.checkout_error)
        amount = self.stored_seq[min(self.stored_calls - 1, len(self.stored_seq) - 1)]
        if amount is None:
            raise RuntimeError("checkout boom")
        return self._state(amount, self.currency)

    def oaics_total(self, state):
        checkout = state.get("checkout_state") or {}
        total = (checkout.get("total") or {}).get("total") or {}
        return int(total.get("minorUnitsAmount") or 0), str(checkout.get("currency") or "")


class AmountDiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.TemporaryDirectory(prefix="shop-amount-")
        self.old_env = {
            key: os.environ.get(key)
            for key in (
                "SHOP_USER_DATA_DIR",
                "SHOP_USER_SESSION_SECRET",
                "SHOP_ADMIN_PASSWORD",
                "CLIPROXY_USERNAME",
                "CLIPROXY_PASSWORD",
                "CLIPROXY_HOST_PH",
            )
        }
        os.environ.update(
            {
                "SHOP_USER_DATA_DIR": self.data.name,
                "SHOP_USER_SESSION_SECRET": "fixture-session-secret-" * 3,
                "SHOP_ADMIN_PASSWORD": "fixture-admin-password",
                "CLIPROXY_USERNAME": "fixture",
                "CLIPROXY_PASSWORD": "fixture",
                "CLIPROXY_HOST_PH": "127.0.0.1",
            }
        )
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
        self.assertEqual(
            self.client.post(
                "/api/shop/user/register",
                json={"email": "amount@local.invalid", "password": "fixture-password"},
            ).status_code,
            201,
        )
        self.user = self.su.find_by_email("amount@local.invalid")

    def tearDown(self):
        self.front._QUOTES.clear()
        self.front._JOBS.clear()
        self.front._HITS.clear()
        self.front._ACTIVE_SUBMITS.clear()
        self.su._SECRET_CACHE = ""
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.data.cleanup()

    # ---- 判定：价表里的价格 -------------------------------------------------
    def test_pinned_targets_pass(self):
        ok_cases = [
            ("PH", "plus", 98214, "PHP"),
            ("PH", "pro5x", 579464, "PHP"),
            ("PH", "pro20x", 891964, "PHP"),
            ("EG", "pro5x", 473684, "EGP"),
            ("US", "pro5x", 10000, "USD"),
        ]
        for region, plan, minor, currency in ok_cases:
            diag = self.front._amount_reason(minor, currency, plan, region, minor)
            self.assertEqual(diag["reason"], "OK", f"{region}/{plan} 应当通过")
            self.assertIsNone(diag["suggested_target"])

    def test_taxed_total_is_treated_as_card_tax(self):
        # 现场值：PH Pro5x 绑卡后被加 12% 税 → 6,490.00 PHP（= 5,794.64 × 1.12）
        diag = self.front._amount_reason(649000, "PHP", "pro5x", "PH", 649000)
        self.assertEqual(diag["reason"], "CARD_TAX_ACCEPTED")   # 默认放行
        self.assertTrue(diag["accepted"])
        self.assertEqual(diag["charged_amount"], 6490.0)
        self.assertIsNone(diag["suggested_target"])             # 价表不用改
        self.assertEqual(diag["tax_rate_percent"], 12.0)
        self.assertIn("属地税", diag["message"])
        with patch.object(self.front, "ACCEPT_CARD_TAX", False):
            blocked = self.front._amount_reason(649000, "PHP", "pro5x", "PH", 649000)
        self.assertEqual(blocked["reason"], "TAX_INCLUDED")
        self.assertFalse(blocked["accepted"])

    def test_foreign_vat_on_target_is_detected(self):
        # 现场值：PH Pro5x 回价 6,605.89 PHP = 5,794.64 × 1.14 → 14% 不是菲区税率（12%）
        diag = self.front._amount_reason(660589, "PHP", "pro5x", "PH", 649000)
        self.assertEqual(diag["reason"], "CARD_TAX_ACCEPTED")
        self.assertEqual(diag["tax_rate_percent"], 14.0)
        self.assertEqual(diag["charged_amount"], 6605.89)
        self.assertIsNone(diag["suggested_target"])          # 价表不用改，是卡的属地税
        self.assertIn("14% 不是 PH 区税率（12%）", diag["message"])
        self.assertIn("账号税籍", diag["message"])

    def test_plus_taxed_total_is_flagged(self):
        diag = self.front._amount_reason(110000, "PHP", "plus", "PH", 110000)
        self.assertEqual(diag["reason"], "CARD_TAX_ACCEPTED")
        self.assertEqual(diag["tax_rate_percent"], 12.0)
        self.assertIsNone(diag["suggested_target"])

    def test_observed_price_change_is_reported_with_candidates(self):
        # 6,400.00 不是任何常见税率下的含税价 → 判成价表与上游不一致
        diag = self.front._amount_reason(640000, "PHP", "pro5x", "PH", 649000)
        self.assertEqual(diag["reason"], "PRICE_CHANGED")
        self.assertEqual(diag["observed"], 6400.0)
        self.assertEqual(diag["target"], 5794.64)
        self.assertEqual(diag["suggested_target"], 6400.0)
        self.assertIn(6400.0, diag["candidates"])  # 候选价给出来，操作员能直接改价表
        self.assertIn(5714.29, diag["candidates"])  # 未税候选（6,400 / 1.12）
        self.assertEqual(diag["delta_percent"], 10.45)

    def test_small_price_drift_is_separated_from_price_change(self):
        diag = self.front._amount_reason(590000, "PHP", "pro5x", "PH", 649000)
        self.assertEqual(diag["reason"], "PRICE_DRIFT")
        self.assertEqual(diag["suggested_target"], 5900.0)

    def test_currency_mismatch_is_reported(self):
        diag = self.front._amount_reason(2000, "USD", "plus", "PH", None)
        self.assertEqual(diag["reason"], "CURRENCY_MISMATCH")
        self.assertIn("PHP", diag["message"])

    def test_missing_total_is_reported(self):
        diag = self.front._amount_reason(0, "PHP", "plus", "PH", 110000)
        self.assertEqual(diag["reason"], "NO_AMOUNT")

    # ---- 刷新：重试 / 回读 / 不吞异常 ---------------------------------------
    def quote(self, **overrides):
        quote = {
            "user_id": self.user["id"],
            "created_at": time.time(),
            "account_id": "acct-fixture",
            "plan": "pro5x",
            "region": "PH",
            "protocol": "csoai",
            "amount": 660589,
            "currency": "PHP",
            "amount_ok": False,
            "sticker": 649000,
            "access_token": fake_token(),
            "email": self.user["email"],
            "cs_id": "cs_fixture",
            "processor": "openai_llc",
            "short_url": "https://chatgpt.invalid/fixture",
            "proxy": "DIRECT",
            "device_id": "fixture-device",
            "cookies": {},
            "user_agent": "fixture-UA",
            "committed": False,
        }
        quote.update(overrides)
        return quote

    def test_reread_authoritative_total_unblocks(self):
        stub = _StubProtocol(taxes_seq=[649000], stored_seq=[579464])
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        self.assertTrue(quote["amount_ok"])
        self.assertEqual(quote["amount"], 579464)
        self.assertEqual(quote["amount_diag"]["attempts"], 2)
        self.assertEqual(stub.taxes_calls, 1)  # 权威总价一对上就不再打税费

    def test_retry_after_address_wiped_restores_target(self):
        stub = _StubProtocol(taxes_seq=[649000, 579464], stored_seq=[660589, 660589])
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        self.assertTrue(quote["amount_ok"])
        self.assertEqual(quote["amount"], 579464)
        self.assertEqual(quote["amount_diag"]["attempts"], 3)
        self.assertEqual(stub.taxes_calls, 2)
        self.assertEqual(stub.snapshot_calls, 2)

    def test_post_bind_amount_is_authoritative_within_band(self):
        # 操作员口径：绑卡后的 Checkout 金额就是权威价（区间 0.5~1.5 内放行）
        stub = _StubProtocol(taxes_seq=[640000], stored_seq=[640000])
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        diag = quote["amount_diag"]
        self.assertTrue(quote["amount_ok"])
        self.assertTrue(quote["amount_accepted"])
        self.assertEqual(diag["taxes_amount"], 6400.0)
        self.assertEqual(diag["stored_amount"], 6400.0)
        self.assertEqual(diag["reason"], "PRICE_CHANGED")

    def test_absurd_amount_is_still_blocked(self):
        # 明显离谱（2 倍目标价）仍要拦住，避免读错单/串单乱扣
        stub = _StubProtocol(taxes_seq=[1200000], stored_seq=[1200000])
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        self.assertFalse(quote["amount_ok"])
        self.assertEqual(quote["amount_diag"]["reason"], "PRICE_CHANGED")

    def test_tax_added_by_account_country_is_diagnosed(self):
        # 现场复现：回价含 14% 税 → 阻止提交，但结论是"税/账号税籍"而不是"改价表"
        stub = _StubProtocol(taxes_seq=[660589], stored_seq=[660589])
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        diag = quote["amount_diag"]
        self.assertTrue(quote["amount_ok"])                  # 默认放行（金额如实展示）
        self.assertTrue(quote["card_tax_accepted"])
        self.assertEqual(diag["reason"], "CARD_TAX_ACCEPTED")
        self.assertEqual(diag["tax_rate_percent"], 14.0)
        self.assertEqual(diag["charged_amount"], 6605.89)

    def test_snapshot_and_reread_errors_are_recorded(self):
        stub = _StubProtocol(
            taxes_seq=[1200000],
            stored_seq=[None],
            snapshot_error="snapshot boom",
            checkout_error="checkout boom",
        )
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        diag = quote["amount_diag"]
        self.assertIn("snapshot boom", diag["snapshot_error"])
        self.assertIn("checkout boom", diag["reread_error"])
        self.assertFalse(quote["amount_ok"])

    def test_taxes_error_is_recorded_not_swallowed(self):
        stub = _StubProtocol(taxes_seq=[None], stored_seq=[579464])
        with patch.dict(sys.modules, _stub_modules(stub)):
            quote = self.front.refresh_quote(self.quote())
        self.assertIn("taxes boom", quote["amount_diag"]["tax_error"])
        self.assertTrue(quote["amount_ok"])  # 报错但权威总价对，仍然放行

    def test_retry_is_skipped_when_budget_is_exhausted(self):
        stub = _StubProtocol(taxes_seq=[660589], stored_seq=[660589])
        with patch.dict(sys.modules, _stub_modules(stub)):
            with patch.object(self.front, "AMOUNT_DIAG_BUDGET_SECONDS", 0.0):
                quote = self.front.refresh_quote(self.quote())
        self.assertEqual(stub.taxes_calls, 1)
        self.assertEqual(stub.snapshot_calls, 1)
        self.assertEqual(quote["amount_diag"]["attempts"], 1)

    # ---- 接口 / 前端拿得到的字段 -------------------------------------------
    def test_refresh_response_exposes_reason_and_suggestion(self):
        quote = self.quote()
        self.front._QUOTES["quote-amount"] = quote

        def fake_refresh(target):
            target["amount"] = 640000
            target["amount_ok"] = False
            target["amount_diag"] = self.front._amount_reason(
                640000, "PHP", "pro5x", "PH", target.get("sticker")
            )
            return target

        with patch.object(self.front, "refresh_quote", side_effect=fake_refresh):
            response = self.client.post("/api/shop/refresh", json={"quote_id": "quote-amount"})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body["amount_ok"])
        self.assertEqual(body["reason"], "PRICE_CHANGED")
        self.assertEqual(body["suggested_target"], 6400.0)
        self.assertEqual(body["amount_diag"]["target"], 5794.64)
        self.assertIn(6400.0, body["target_candidates"])

    def test_commit_refusal_carries_reason_and_fix(self):
        quote = self.quote()
        quote["amount"] = 640000
        quote["amount_diag"] = self.front._amount_reason(640000, "PHP", "pro5x", "PH", quote["sticker"])
        self.front._QUOTES["quote-commit"] = quote
        response = self.client.post(
            "/api/shop/commit",
            json={"quote_id": "quote-commit", "payment_method_id": "pm_fixture123"},
        )
        self.assertEqual(response.status_code, 400)
        error = response.get_json()["error"]
        self.assertIn("PRICE_MISMATCH", error)
        self.assertIn("建议目标价 6400.0", error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
