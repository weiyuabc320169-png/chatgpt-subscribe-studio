import json, os, sys, tempfile
TMP = tempfile.mkdtemp(prefix="dbg-")
os.environ["SHOP_USER_DATA_DIR"] = TMP
os.environ["SHOP_USER_SESSION_SECRET"] = "t" * 64
os.environ["SHOP_ADMIN_PASSWORD"] = "test-admin-password-123"
sys.path.insert(0, "/opt/protocol-card-binding")
os.chdir("/opt/protocol-card-binding")
import app as app_module
import shop_users
client = app_module.app.test_client()

r = client.post("/api/shop/user/register", json={"email": "dbg@example.com", "password": "s3cret-pass"})
user_cookie = r.headers.get("Set-Cookie", "").split(";")[0]
uid = (r.get_json() or {}).get("user", {}).get("id")
print("register:", r.status_code, "uid:", uid)

r = client.post("/api/shop/admin/login", json={"password": "test-admin-password-123"})
admin_cookie = r.headers.get("Set-Cookie", "").split(";")[0]
print("admin login:", r.status_code)

r = client.post("/api/shop/admin/user", json={"action": "adjust", "user_id": uid, "delta": 5, "note": "dbg"},
                headers={"Cookie": admin_cookie})
print("adjust +5 ->", r.status_code, json.dumps(r.get_json(), ensure_ascii=False)[:200])
print("store credits:", shop_users.find_by_id(uid)["credits"])

r = client.get("/api/shop/user/session", headers={"Cookie": user_cookie})
print("session ->", r.status_code, json.dumps(r.get_json(), ensure_ascii=False)[:220])

r = client.post("/api/shop/admin/user", json={"action": "status", "user_id": uid, "status": "disabled"},
                headers={"Cookie": admin_cookie})
print("disable ->", r.status_code, "store status:", shop_users.find_by_id(uid)["status"])

r = client.get("/api/shop/user/session", headers={"Cookie": user_cookie})
print("session after disable ->", r.status_code, json.dumps(r.get_json(), ensure_ascii=False)[:200])
print("user_from_cookie via dict:", shop_users.user_from_cookie({"shop_user_session": user_cookie.split("=", 1)[1]}))
