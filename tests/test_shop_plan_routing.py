"""新开通 vs 补差价 的路由判定回归测试。

现场问题：新开通 Pro20x 时页面却走进"计算补差价"。根因是"账号是不是付费档"
由前端用字符串子串（includes("plus")/includes("pro")）猜，后端没给结论。
现在后端 `_public_account()` 给出严格字段 `paid` / `upgrade_only_pro`，
升级预览/提交接口也会先本地判定，非付费账号直接报 `UPGRADE_NEEDS_PAID`。
"""

import base64
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch


def token_with_plan(plan_type, account_id="acct-fixture"):
    def encode(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    header = encode({"alg": "none"})
    payload = encode({
        "exp": int(time.time()) + 3600,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": account_id,
            "chatgpt_plan_type": plan_type,
        },
    })
    return f"{header}.{payload}.sig"


class PlanRoutingTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.TemporaryDirectory(prefix="shop-plan-")
        self.old_env = {
            key: os.environ.get(key)
            for key in (
                "SHOP_USER_DATA_DIR", "SHOP_USER_SESSION_SECRET", "SHOP_ADMIN_PASSWORD",
                "CLIPROXY_USERNAME", "CLIPROXY_PASSWORD", "CLIPROXY_HOST_PH",
            )
        }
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
        self.client = app.app.test_client()
        self.assertEqual(self.client.post("/api/shop/user/register", json={
            "email": "plan@local.invalid", "password": "fixture-password",
        }).status_code, 201)

    def tearDown(self):
        self.front._QUOTES.clear()
        self.front._JOBS.clear()
        self.front._HITS.clear()
        self.su._SECRET_CACHE = ""
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.data.cleanup()

    # ---- 只有付费档才算"要补差价" ------------------------------------------
    def test_only_paid_plans_are_marked_paid(self):
        cases = {
            "free": False,
            "no_plan": False,
            "": False,
            "chatgptplusplan": True,
            "chatgptprolite": True,
            "chatgptpro": True,
            "chatgptproplan": True,
        }
        for plan_type, expected in cases.items():
            account = self.front._public_account(token_with_plan(plan_type), {})
            self.assertEqual(
                account["paid"], expected,
                f"plan_type={plan_type!r} 应该 paid={expected}",
            )
            self.assertEqual(account["upgrade_only_pro"], expected)

    def test_free_account_never_paid_even_if_alias_like(self):
        # "free" / "unknown" 之类不得因为包含 pro/plus 字样被判成付费
        for plan_type in ("free", "unknown", "chatgptfreeplan", "team", "enterprise"):
            account = self.front._public_account(token_with_plan(plan_type), {})
            self.assertFalse(account["paid"], f"{plan_type} 不该判成付费")

    def test_inspect_exposes_paid_flag(self):
        response = self.client.post("/api/shop/inspect", json={"session": token_with_plan("free")})
        self.assertEqual(response.status_code, 200)
        account = response.get_json()["account"]
        self.assertFalse(account["paid"])
        self.assertEqual(account["plan"], "free")

        response = self.client.post("/api/shop/inspect", json={"session": token_with_plan("chatgptplusplan")})
        self.assertTrue(response.get_json()["account"]["paid"])

    # ---- 免费账号不能走补差价（也就不会去算差价） ---------------------------
    def test_upgrade_preview_refuses_free_account_without_upstream_call(self):
        with patch.object(self.front, "upgrade_preview", side_effect=AssertionError("不该去上游算差价")):
            response = self.client.post("/api/shop/upgrade/preview", json={
                "session": token_with_plan("free"), "plan": "pro20x", "region": "PH",
            })
        self.assertEqual(response.status_code, 400)
        body = response.get_json()
        self.assertEqual(body["error"], "UPGRADE_NEEDS_PAID")
        self.assertIn("新套餐", body["message"])

    def test_upgrade_commit_refuses_free_account_without_upstream_call(self):
        with patch.object(self.front, "_run_upgrade", side_effect=AssertionError("不该提交升级")):
            response = self.client.post("/api/shop/upgrade/commit", json={
                "session": token_with_plan("free"), "plan": "pro20x", "region": "PH",
                "payment_method_id": "pm_fixture123", "amount_minor": 1000,
            })
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "UPGRADE_NEEDS_PAID")

    def test_upgrade_preview_still_allows_paid_account(self):
        # 付费账号仍应进入差价计算（这里只验证判定没被误拦，上游用替身）
        with patch.object(self.front, "upgrade_preview", return_value={
            "ok": True, "amount": 12.34, "currency": "PHP", "full_price": 99.0, "credit": 86.66,
        }) as called:
            response = self.client.post("/api/shop/upgrade/preview", json={
                "session": token_with_plan("chatgptplusplan"), "plan": "pro20x", "region": "PH",
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["ok"])
        self.assertTrue(called.called)


if __name__ == "__main__":
    unittest.main(verbosity=2)
