"""用户体系 + 积分扣减/退回 端到端自测（在服务器上跑，用 Flask test client，不碰线上数据）。

用法（在 /opt/protocol-card-binding 下）：
    .venv/bin/python tests/test_user_system_live.py
"""
import base64
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="shop-user-test-")
os.environ["SHOP_USER_DATA_DIR"] = TMP
os.environ["SHOP_USER_SESSION_SECRET"] = "t" * 64
os.environ["SHOP_ADMIN_PASSWORD"] = "test-admin-password-123"
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import app as app_module            # noqa: E402
import shop_front                   # noqa: E402
import shop_users                   # noqa: E402

# 关键：不同身份用不同的 test client，避免 Werkzeug 的 cookie jar 把会话串起来
client = app_module.app.test_client()          # 买家
poor_client = app_module.app.test_client()     # 另一个新注册用户
admin_client = app_module.app.test_client()    # 管理员
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"PASS  {name}")
    else:
        failed += 1
        print(f"FAIL  {name} :: {detail}")


def b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def fake_jwt(account_id="acct-test-123") -> str:
    return f"{b64({'alg': 'none'})}.{b64({'https://api.openai.com/auth': {'chatgpt_account_id': account_id}})}.sig"


def fake_quote(quote_id: str, email: str, account_id: str) -> dict:
    target = shop_front._plan_target("plus", "PH") or 982.14
    return {
        "quote_id": quote_id,
        "user_id": shop_users.find_by_email(email)["id"],
        "created_at": time.time(),
        "plan": "plus",
        "region": "PH",
        "protocol": "cslive",
        "amount": int(round(target * 100)),
        "currency": "PHP",
        "amount_ok": True,
        "sticker": int(round(target * 100)),
        "access_token": fake_jwt(account_id),
        "email": email,
        "account_id": account_id,
        "cs_id": f"cs_test_{quote_id}",
        "processor": "openai_llc",
        "short_url": "https://chatgpt.com/checkout/test",
        "proxy": "",
        "device_id": "dev-test",
        "cookies": {},
        "user_agent": "UA-test",
        "committed": False,
    }


def wait_settled(client, headers, job_id: str, timeout: float = 10.0) -> dict:
    """任务状态翻成 error 后，退分/记录是在紧随其后的 finally 里落盘的——这里等它落完再断言。"""
    deadline = time.time() + timeout
    latest = {}
    while time.time() < deadline:
        response = client.get("/api/shop/user/records", headers=headers)
        latest = response.get_json() or {}
        payment = (latest.get("payments") or [{}])[0]
        reasons = [item.get("reason") for item in (latest.get("ledger") or [])]
        if payment.get("job_id") == job_id and payment.get("refunded_at") and "payment_refund" in reasons:
            return latest
        time.sleep(0.3)
    return latest


def wait_job(job_id: str, timeout: float = 25.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/api/shop/jobs/{job_id}")
        payload = response.get_json() or {}
        job = payload.get("job") or {}
        if job.get("status") not in {"running", None, ""}:
            return job
        time.sleep(0.2)
    return {}


def main():
    # ---------------------------------------------------- 全站强制登录（页面 + 接口）
    response = client.get("/")
    check("未登录访问首页被拦到登录页", response.status_code in {301, 302} and "/login" in response.headers.get("Location", ""),
          f"{response.status_code} {response.headers.get('Location')}")
    response = client.get("/upgrade/")
    check("未登录访问升级页被拦到登录页", response.status_code in {301, 302} and "/login" in response.headers.get("Location", ""),
          f"{response.status_code}")
    response = client.post("/api/shop/inspect", json={"session": "x"})
    check("未登录调接口返回 401", response.status_code == 401 and (response.get_json() or {}).get("error") == "LOGIN_REQUIRED",
          f"{response.status_code} {response.get_json()}")
    response = client.get("/login")
    check("登录页可访问", response.status_code == 200 and "登录" in response.get_data(as_text=True))

    # ---------------------------------------------------------------- 注册/登录
    response = client.post("/api/shop/user/register", json={"email": "buyer@example.com", "password": "s3cret-pass"})
    check("注册成功 201", response.status_code == 201, f"{response.status_code} {response.get_json()}")
    cookie = response.headers.get("Set-Cookie", "")
    check("注册下发会话 Cookie（HttpOnly）", "shop_user_session=" in cookie and "HttpOnly" in cookie, cookie[:60])
    response = client.post("/api/shop/user/register", json={"email": "buyer@example.com", "password": "s3cret-pass"})
    check("重复注册被拒 409", response.status_code == 409, str(response.status_code))
    response = client.post("/api/shop/user/register", json={"email": "weak@example.com", "password": "123"})
    check("弱密码被拒 400", response.status_code == 400, str(response.status_code))
    response = client.post("/api/shop/user/register", json={"email": "not-an-email", "password": "s3cret-pass"})
    check("非法邮箱被拒 400", response.status_code == 400, str(response.status_code))

    response = client.post("/api/shop/user/login", json={"email": "buyer@example.com", "password": "wrong-pass"})
    check("错误密码 401", response.status_code == 401, str(response.status_code))
    response = client.post("/api/shop/user/login", json={"email": "buyer@example.com", "password": "s3cret-pass"})
    check("登录成功 200", response.status_code == 200, str(response.status_code))

    # 登录后带 Cookie 访问（本系统用自签 Cookie，直接复用登录响应里的那份）
    login_cookie = response.headers.get("Set-Cookie", "").split(";")[0]
    authed = {"Cookie": login_cookie}

    response = client.get("/api/shop/user/session", headers=authed)
    data = response.get_json() or {}
    check("会话接口返回用户与积分", response.status_code == 200 and data.get("user", {}).get("credits") == 0
          and data.get("credits_per_payment") == 2, json.dumps(data, ensure_ascii=False)[:200])
    response = client.get("/api/shop/inspect", headers=authed, json={})
    check("登录后接口不再 401", response.status_code != 401, str(response.status_code))

    # ------------------------------------------------------------- 管理员登录
    response = admin_client.get("/api/shop/admin/overview")
    check("管理员接口未登录 403", response.status_code == 403, str(response.status_code))
    response = admin_client.post("/api/shop/admin/login", json={"password": "wrong-admin"})
    check("管理员密码错误 401", response.status_code == 401, str(response.status_code))
    response = admin_client.post("/api/shop/admin/login", json={"password": "test-admin-password-123"})
    check("管理员登录成功", response.status_code == 200, str(response.status_code))
    admin_cookie = response.headers.get("Set-Cookie", "").split(";")[0]
    admin = {"Cookie": admin_cookie}

    # ---------------------------------------------------------------- 卡密兑换
    response = client.post("/api/shop/user/redeem", json={"code": "AKNOPE"}, headers=authed)
    check("不存在的卡密 400", response.status_code == 400 and (response.get_json() or {}).get("error") == "CODE_NOT_FOUND",
          str(response.get_json()))
    response = admin_client.post("/api/shop/admin/user", json={"action": "create_codes", "count": 3, "credits": 10, "note": "自测"},
                           headers={"Cookie": admin_cookie})
    codes = (response.get_json() or {}).get("codes") or []
    check("管理员批量发码 3 张", response.status_code == 200 and len(codes) == 3, str(response.get_json())[:200])

    response = client.post("/api/shop/user/redeem", json={"code": codes[0]}, headers=authed)
    data = response.get_json() or {}
    check("卡密兑换 +10 积分", response.status_code == 200 and data.get("added") == 10 and data.get("balance") == 10,
          json.dumps(data, ensure_ascii=False)[:200])
    response = client.post("/api/shop/user/redeem", json={"code": codes[0]}, headers=authed)
    check("同一卡密不能重复兑换", response.status_code == 400 and (response.get_json() or {}).get("error") == "CODE_USED",
          str(response.get_json()))
    admin_client.post("/api/shop/admin/user", json={"action": "disable_code", "code": codes[1]}, headers={"Cookie": admin_cookie})
    response = client.post("/api/shop/user/redeem", json={"code": codes[1]}, headers=authed)
    check("停用卡密不可兑换", response.status_code == 400 and (response.get_json() or {}).get("error") == "CODE_DISABLED",
          str(response.get_json()))

    # ------------------------------------------------- 扣分：提交支付前扣 2 分
    shop_front._QUOTES["QTEST-1"] = fake_quote("QTEST-1", "buyer@example.com", "acct-test-123")

    def boom(*args, **kwargs):
        raise RuntimeError("TEST_FAIL_NO_NETWORK")

    try:
        import standalone_protocol_pay as payer
        original_prepare = getattr(payer, "prepare", None)
        payer.prepare = boom
    except Exception:
        payer, original_prepare = None, None

    response = client.post("/api/shop/commit", json={"quote_id": "QTEST-1", "payment_method_id": "pm_test123"}, headers=authed)
    job = (response.get_json() or {}).get("job") or {}
    check("提交支付返回任务", response.status_code == 201 and job.get("id"), f"{response.status_code} {response.get_json()}")
    finished = wait_job(job.get("id", ""))
    check("任务失败（测试注入的异常）", finished.get("status") == "error", json.dumps(finished, ensure_ascii=False)[:200])
    records = wait_settled(client, authed, job.get("id", ""))
    user_credits = (records.get("user") or {}).get("credits")
    check("失败后积分自动退回（10 分不变）", user_credits == 10, f"credits={user_credits}")
    payment = (records.get("payments") or [{}])[0]
    check("充值记录已记录并标记退款",
          payment.get("job_id") == job.get("id") and payment.get("status") == "error" and bool(payment.get("refunded_at")),
          json.dumps(payment, ensure_ascii=False)[:200])
    reasons = [item.get("reason") for item in (records.get("ledger") or [])]
    check("流水含扣分与退分各一条", reasons.count("payment") == 1 and reasons.count("payment_refund") == 1, str(reasons))

    # ----------------------------------------------- 积分不足时不允许提交
    admin_overview = (admin_client.get("/api/shop/admin/overview", headers={"Cookie": admin_cookie}).get_json() or {})
    me = next((item for item in admin_overview.get("users") or [] if item.get("email") == "buyer@example.com"), None)
    admin_client.post("/api/shop/admin/user", json={"action": "adjust", "user_id": me["id"], "delta": -10, "note": "自测清空"},
                headers={"Cookie": admin_cookie})
    shop_front._QUOTES["QTEST-2"] = fake_quote("QTEST-2", "buyer@example.com", "acct-test-123")
    response = client.post("/api/shop/commit", json={"quote_id": "QTEST-2", "payment_method_id": "pm_test123"}, headers=authed)
    body = response.get_json() or {}
    check("积分不足提交被拒 402", response.status_code == 402 and body.get("error") == "INSUFFICIENT_CREDITS",
          f"{response.status_code} {body}")
    check("积分不足时不产生扣分流水",
          len([item for item in (client.get("/api/shop/user/records", headers=authed).get_json() or {}).get("ledger") or []
               if item.get("reason") == "payment"]) == 1)
    response = poor_client.post("/api/shop/user/register", json={"email": "poor@example.com", "password": "s3cret-pass"})
    shop_front._QUOTES["QTEST-3"] = fake_quote("QTEST-3", "poor@example.com", "acct-test-999")
    response = poor_client.post("/api/shop/commit", json={"quote_id": "QTEST-3", "payment_method_id": "pm_test123"})
    check("新用户 0 积分提交被拒 402", response.status_code == 402, str(response.status_code))

    # ---------------------------------------------------- 升级：扣分与失败退分
    admin_client.post("/api/shop/admin/user", json={"action": "adjust", "user_id": me["id"], "delta": 5, "note": "自测充值"},
                headers={"Cookie": admin_cookie})
    upgrade_body = {
        "session": fake_jwt("acct-test-123"),
        "plan": "pro5x",
        "region": "PH",
        "amount_minor": 493695,
        "use_default_card": True,
    }
    original_http = shop_front._upgrade_http
    original_read = shop_front._read_subscription_retry

    class DummyHttp:
        def close(self):
            return None

    shop_front._upgrade_http = lambda proxy: DummyHttp()

    def upgrade_boom(*args, **kwargs):
        raise RuntimeError("TEST_UPGRADE_FAIL_NO_NETWORK")

    shop_front._read_subscription_retry = upgrade_boom
    try:
        response = client.post("/api/shop/upgrade/commit", json=upgrade_body, headers=authed)
        job = (response.get_json() or {}).get("job") or {}
        check("升级提交返回任务", response.status_code == 201 and job.get("id"), f"{response.status_code} {response.get_json()}")
        finished = wait_job(job.get("id", ""))
        check("升级任务失败", finished.get("status") == "error", json.dumps(finished, ensure_ascii=False)[:200])
        records = client.get("/api/shop/user/records", headers=authed).get_json() or {}
        check("升级失败后积分退回（5 分不变）", (records.get("user") or {}).get("credits") == 5,
              f"credits={(records.get('user') or {}).get('credits')}")
        kinds = [item.get("kind") for item in (records.get("payments") or [])]
        check("升级记录写入 kind=upgrade", kinds.count("upgrade") == 1, str(kinds))
        # 清空积分后再提交升级 → 402
        admin_client.post("/api/shop/admin/user", json={"action": "adjust", "user_id": me["id"], "delta": -5}, headers={"Cookie": admin_cookie})
        response = client.post("/api/shop/upgrade/commit", json=upgrade_body, headers=authed)
        check("升级积分不足被拒 402", response.status_code == 402, str(response.status_code))
    finally:
        shop_front._upgrade_http = original_http
        shop_front._read_subscription_retry = original_read
        if payer is not None and original_prepare is not None:
            payer.prepare = original_prepare

    # ------------------------------------------------------------ 管理员能力
    response = admin_client.post("/api/shop/admin/user", json={"action": "adjust", "user_id": me["id"], "delta": 30}, headers={"Cookie": admin_cookie})
    check("管理员加分成功", response.status_code == 200 and (response.get_json() or {}).get("user", {}).get("credits") == 30,
          str(response.get_json())[:160])
    response = admin_client.post("/api/shop/admin/user", json={"action": "adjust", "user_id": me["id"], "delta": -999}, headers={"Cookie": admin_cookie})
    check("扣成负数被拒", response.status_code == 400 and (response.get_json() or {}).get("error") == "BALANCE_TOO_LOW",
          str(response.get_json()))
    response = admin_client.post("/api/shop/admin/user", json={"action": "status", "user_id": me["id"], "status": "disabled"},
                           headers={"Cookie": admin_cookie})
    check("停用用户成功", response.status_code == 200, str(response.status_code))
    response = client.post("/api/shop/user/login", json={"email": "buyer@example.com", "password": "s3cret-pass"})
    check("停用后无法登录 403", response.status_code == 403, str(response.status_code))
    response = client.get("/api/shop/user/session", headers=authed)
    check("停用后旧会话失效 401", response.status_code == 401, str(response.status_code))
    admin_client.post("/api/shop/admin/user", json={"action": "status", "user_id": me["id"], "status": "active"}, headers={"Cookie": admin_cookie})
    response = admin_client.post("/api/shop/admin/user", json={"action": "password", "user_id": me["id"], "password": "brand-new-pass"},
                           headers={"Cookie": admin_cookie})
    check("重置密码成功", response.status_code == 200, str(response.status_code))
    check("新密码可登录",
          client.post("/api/shop/user/login", json={"email": "buyer@example.com", "password": "brand-new-pass"}).status_code == 200)
    check("旧密码失效",
          client.post("/api/shop/user/login", json={"email": "buyer@example.com", "password": "s3cret-pass"}).status_code == 401)

    # --------------------------------------------------------------- 统计口径
    overview = admin_client.get("/api/shop/admin/overview", headers={"Cookie": admin_cookie}).get_json() or {}
    stats = overview.get("stats") or {}
    ledger = overview.get("ledger") or []
    check("管理员能看全部用户与全部流水", len(overview.get("users") or []) == 2 and len(ledger) >= 4,
          json.dumps(stats, ensure_ascii=False)[:200])
    check("累计消耗/退回与流水一致",
          stats.get("charged") == sum(abs(int(item.get("delta") or 0)) for item in ledger if item.get("reason") == "payment")
          and stats.get("refunded") == sum(abs(int(item.get("delta") or 0)) for item in ledger if item.get("reason") == "payment_refund"),
          json.dumps(stats, ensure_ascii=False))
    # QTEST-3（积分不足被拒）不应产生支付记录，所以这里正好 2 条：买家开通 + 买家升级
    check("全部充值记录可读且被拒的没留记录", len(overview.get("payments") or []) == 2, str(len(overview.get("payments") or [])))

    # --------------------------------------------------------------- 页面可访问
    for path, marker in (("/console", "我的控制台"), ("/admin", "管理员登录")):
        response = client.get(path, headers=authed)
        check(f"{path} 页面可访问", response.status_code == 200 and marker in response.get_data(as_text=True),
              str(response.status_code))

    print(f"\n结果：{passed} 通过 / {failed} 失败")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(code)
