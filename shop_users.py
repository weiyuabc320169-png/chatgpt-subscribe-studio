"""用户体系 + 积分（每次协议支付消耗 2 积分）。

- 存储：项目目录下 data/users.json（可用 SHOP_USER_DATA_DIR 覆盖），原子写入 + 线程锁。
- 密码：hashlib.scrypt（标准库），会话：HMAC-SHA256 签名 Cookie。
- 扣分：提交支付时按 job_id 幂等扣分；任务失败（status=error）自动退分，也只退一次。
- 卡密：管理员批量生成，用户在控制台兑换成积分。

本模块只依赖标准库 + flask.request，不引入新依赖。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
import uuid
from base64 import urlsafe_b64decode, urlsafe_b64encode
from pathlib import Path

from flask import request

# 0 = 开通不消耗积分（默认，便于新人直接使用）；设正数可启用积分门槛
CREDITS_PER_PAYMENT = max(0, int(os.environ.get("SHOP_CREDITS_PER_PAYMENT", "0") or 0))
REGISTER_BONUS_CREDITS = max(0, int(os.environ.get("SHOP_REGISTER_BONUS_CREDITS", "0") or 0))
DEFAULT_CODE_CREDITS = max(1, int(os.environ.get("SHOP_DEFAULT_CODE_CREDITS", "10") or 10))
USER_COOKIE = "shop_user_session"
ADMIN_COOKIE = "shop_admin_session"
USER_TTL = 14 * 24 * 3600
ADMIN_TTL = 7 * 24 * 3600
FAIL_STATUSES = {"error"}
PENDING_PAYMENT_STATUSES = {"running", "verification_required", "pending_verification", "unknown", "pi_captcha_required", "captcha_required"}
TERMINAL_PAYMENT_STATUSES = {"ready", "error", "cancelled", "canceled", "success", "failed", "complete", "completed", "paid", "not_paid"}
_EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\Z"
)
_LOCK = threading.RLock()
_SECRET_CACHE: str = ""


# ---------------------------------------------------------------- 基础工具

def _open_data_directory(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise NotADirectoryError(str(path))
        os.fchmod(fd, 0o700)
        return fd
    except Exception:
        os.close(fd)
        raise


def data_dir() -> Path:
    raw = (os.environ.get("SHOP_USER_DATA_DIR") or "").strip()
    path = Path(raw) if raw else Path(__file__).resolve().parent / "data"
    if path.resolve() == Path(path.anchor):
        raise ValueError("SHOP_USER_DATA_DIR_INVALID")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = _open_data_directory(path)
    os.close(fd)
    return path


def data_file() -> Path:
    return data_dir() / "users.json"


def _empty() -> dict:
    return {"users": [], "ledger": [], "codes": [], "payments": [], "updated_at": ""}


def _open_private_file(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("SHOP_USER_DATA_INVALID")
        os.fchmod(fd, 0o600)
        return fd
    except Exception:
        os.close(fd)
        raise


def _read_private_text(path: Path) -> str:
    fd = _open_private_file(path)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return handle.read()


def _write_temp_file(directory: Path, text: str) -> str:
    fd, temp_path = tempfile.mkstemp(prefix=".shop-users-", suffix=".tmp", dir=str(directory))
    try:
        os.fchmod(fd, 0o600)
        handle = os.fdopen(fd, "w", encoding="utf-8")
        fd = -1
        with handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        return temp_path
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise


def _fsync_data_directory(directory: Path) -> None:
    fd = _open_data_directory(directory)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path: Path, text: str) -> None:
    directory = data_dir()
    temp_path = _write_temp_file(directory, text)
    try:
        os.replace(temp_path, path)
        temp_path = ""
        _fsync_data_directory(directory)
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass


def _create_private_file(path: Path, text: str) -> bool:
    """Publish a newly generated secret without replacing a concurrent winner."""
    directory = data_dir()
    temp_path = _write_temp_file(directory, text)
    try:
        try:
            os.link(temp_path, path, follow_symlinks=False)
        except FileExistsError:
            return False
        _fsync_data_directory(directory)
        return True
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


def _read() -> dict:
    path = data_file()
    try:
        content = _read_private_text(path)
    except FileNotFoundError:
        return _empty()
    except UnicodeDecodeError as exc:
        raise ValueError("SHOP_USER_DATA_CORRUPT") from exc
    try:
        raw = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("SHOP_USER_DATA_CORRUPT") from exc
    if not isinstance(raw, dict):
        raise ValueError("SHOP_USER_DATA_INVALID")
    if not isinstance(raw.get("users"), list):
        raise ValueError("SHOP_USER_DATA_INVALID")
    data = _empty()
    for key in ("users", "ledger", "codes", "payments"):
        if key not in raw and key != "users":
            continue
        value = raw.get(key)
        if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
            raise ValueError("SHOP_USER_DATA_INVALID")
        data[key] = value
    data["updated_at"] = str(raw.get("updated_at") or "")
    return data


def _write(data: dict) -> None:
    data["updated_at"] = _now()
    path = data_file()
    _atomic_write(path, json.dumps(data, ensure_ascii=False, indent=1))


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _text(value, limit: int = 200) -> str:
    return str(value or "").strip()[:limit]


def _to_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_email(value) -> str:
    return _text(value, 160).lower()


def valid_email(value: str) -> bool:
    if not isinstance(value, str) or not value or len(value) > 160:
        return False
    if any(ord(char) < 0x20 or 0x7F <= ord(char) < 0xA0 for char in value):
        return False
    local = value.partition("@")[0]
    return len(local) <= 64 and _EMAIL_PATTERN.fullmatch(value) is not None


def valid_password(value: str) -> bool:
    return isinstance(value, str) and 8 <= len(value) <= 200


# ------------------------------------------------------------ 密码与会话密钥

def hash_password(password: str) -> tuple[str, str]:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=64)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    try:
        salt = bytes.fromhex(str(salt_hex))
        expected = bytes.fromhex(str(hash_hex))
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(digest, expected)
    except Exception:
        return False


def session_secret() -> str:
    """会话签名密钥：优先环境变量，否则落到 data/session-secret.key（自动生成）。"""
    global _SECRET_CACHE
    if _SECRET_CACHE:
        return _SECRET_CACHE
    for name in ("SHOP_USER_SESSION_SECRET", "FLASK_SECRET_KEY"):
        value = _text(os.environ.get(name), 200)
        if len(value) >= 32:
            _SECRET_CACHE = f"shop-users:{value}"
            return _SECRET_CACHE
    path = data_dir() / "session-secret.key"
    try:
        value = _read_private_text(path).strip()
    except FileNotFoundError:
        value = secrets.token_hex(32)
        if not _create_private_file(path, value):
            value = _read_private_text(path).strip()
    if not value:
        raise ValueError("SESSION_SECRET_INVALID")
    _SECRET_CACHE = f"shop-users:{value}"
    return _SECRET_CACHE


def _sign(payload: str, scope: str) -> str:
    key = f"{session_secret()}:{scope}".encode("utf-8")
    if scope == "admin":
        key = hmac.new(key, admin_password().encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _make_token(subject: str, ttl: int, scope: str, claims: dict | None = None) -> str:
    body_data = {"sub": subject, "exp": int(time.time()) + ttl}
    if claims:
        body_data.update(claims)
    body = json.dumps(body_data, separators=(",", ":"))
    payload = urlsafe_b64encode(body.encode("utf-8")).decode("ascii").rstrip("=")
    return f"{payload}.{_sign(payload, scope)}"


def _read_token_claims(token: str, scope: str) -> dict | None:
    raw = _text(token, 400)
    if "." not in raw:
        return None
    payload, _, signature = raw.partition(".")
    try:
        valid_signature = hmac.compare_digest(signature, _sign(payload, scope))
    except (TypeError, ValueError):
        return None
    if not valid_signature:
        return None
    try:
        padded = payload + "=" * (-len(payload) % 4)
        body = json.loads(urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(body, dict):
        return None
    if _to_int(body.get("exp")) < int(time.time()):
        return None
    return body


def _read_token(token: str, scope: str) -> str:
    claims = _read_token_claims(token, scope)
    return _text(claims.get("sub"), 80) if claims else ""


# ------------------------------------------------------------------ 用户查询

def _normalize_user(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    user_id = _text(raw.get("id"), 64)
    email = normalize_email(raw.get("email"))
    if not user_id or not email:
        return None
    return {
        "id": user_id,
        "email": email,
        "password_hash": _text(raw.get("password_hash"), 200),
        "password_salt": _text(raw.get("password_salt"), 100),
        "credits": max(0, _to_int(raw.get("credits"))),
        "status": "disabled" if str(raw.get("status")) == "disabled" else "active",
        "created_at": _text(raw.get("created_at"), 40) or _now(),
        "last_login_at": _text(raw.get("last_login_at"), 40),
        "last_login_ip": _text(raw.get("last_login_ip"), 60),
        "note": _text(raw.get("note"), 200),
    }


def users() -> list[dict]:
    with _LOCK:
        return [item for item in (_normalize_user(raw) for raw in _read()["users"]) if item]


def find_by_email(email: str) -> dict | None:
    target = normalize_email(email)
    return next((item for item in users() if item["email"] == target), None)


def find_by_id(user_id: str) -> dict | None:
    target = _text(user_id, 64)
    return next((item for item in users() if item["id"] == target), None)


def public_user(user: dict, extra: dict | None = None) -> dict:
    payload = {
        "id": user.get("id"),
        "email": user.get("email"),
        "credits": _to_int(user.get("credits")),
        "status": user.get("status") or "active",
        "created_at": user.get("created_at") or "",
        "last_login_at": user.get("last_login_at") or "",
        "note": user.get("note") or "",
    }
    if extra:
        payload.update(extra)
    return payload


# ------------------------------------------------------------------ 用户变更

def create_user(email: str, password: str, ip: str = "", note: str = "", bonus: int | None = None) -> dict:
    if not valid_email(email):
        raise ValueError("EMAIL_INVALID")
    target = normalize_email(email)
    if not valid_password(password):
        raise ValueError("PASSWORD_TOO_SHORT")
    salt, digest = hash_password(password)
    amount = REGISTER_BONUS_CREDITS if bonus is None else max(0, _to_int(bonus))
    with _LOCK:
        data = _read()
        if any(normalize_email(item.get("email")) == target for item in data["users"] if isinstance(item, dict)):
            raise ValueError("EMAIL_EXISTS")
        user = {
            "id": uuid.uuid4().hex,
            "email": target,
            "password_hash": digest,
            "password_salt": salt,
            "credits": amount,
            "status": "active",
            "created_at": _now(),
            "last_login_at": "",
            "last_login_ip": _text(ip, 60),
            "note": _text(note),
        }
        data["users"].append(user)
        if amount > 0:
            _append_ledger(data, user, amount, "register_bonus", note="注册赠送")
        _write(data)
        return user


def touch_login(user_id: str, ip: str = "") -> dict | None:
    with _LOCK:
        data = _read()
        for raw in data["users"]:
            if _text(raw.get("id"), 64) == _text(user_id, 64):
                raw["last_login_at"] = _now()
                raw["last_login_ip"] = _text(ip, 60)
                _write(data)
                return _normalize_user(raw)
        return None


def update_user(user_id: str, patch: dict) -> dict | None:
    with _LOCK:
        data = _read()
        for raw in data["users"]:
            if _text(raw.get("id"), 64) != _text(user_id, 64):
                continue
            invalidate_sessions = False
            if patch.get("status") in {"active", "disabled"}:
                current_status = "disabled" if str(raw.get("status")) == "disabled" else "active"
                if current_status != patch["status"]:
                    raw["status"] = patch["status"]
                    invalidate_sessions = True
            if "note" in patch:
                raw["note"] = _text(patch.get("note"))
            if patch.get("password"):
                if not valid_password(str(patch["password"])):
                    raise ValueError("PASSWORD_TOO_SHORT")
                salt, digest = hash_password(str(patch["password"]))
                raw["password_salt"] = salt
                raw["password_hash"] = digest
                invalidate_sessions = True
            if invalidate_sessions:
                raw["session_version"] = max(0, _to_int(raw.get("session_version"))) + 1
            _write(data)
            return _normalize_user(raw)
    return None


# ---------------------------------------------------------------------- 流水

def _append_ledger(data: dict, user: dict, delta: int, reason: str, *, note: str = "", job_id: str = "",
                   code: str = "", actor: str = "system") -> dict:
    entry = {
        "id": uuid.uuid4().hex,
        "user_id": user.get("id"),
        "email": user.get("email"),
        "delta": _to_int(delta),
        "balance_after": _to_int(user.get("credits")),
        "reason": _text(reason, 40),
        "note": _text(note),
        "job_id": _text(job_id, 40),
        "code": _text(code, 40),
        "actor": _text(actor, 40),
        "created_at": _now(),
    }
    data["ledger"].append(entry)
    return entry


def ledger_for(user_id: str, limit: int = 200) -> list[dict]:
    target = _text(user_id, 64)
    rows = [item for item in _read()["ledger"] if _text(item.get("user_id"), 64) == target]
    return list(reversed(rows[-max(1, limit):]))


def all_ledger(limit: int = 300) -> list[dict]:
    rows = _read()["ledger"]
    return list(reversed(rows[-max(1, limit):]))


def _has_ledger(data: dict, job_id: str, reason: str) -> bool:
    target = _text(job_id, 40)
    if not target:
        return False
    return any(_text(item.get("job_id"), 40) == target and _text(item.get("reason"), 40) == reason
               for item in data["ledger"] if isinstance(item, dict))


# ------------------------------------------------------------------ 扣分/退分

def _find_payment(data: dict, job_id: str) -> dict | None:
    target = _text(job_id, 40)
    return next((item for item in data["payments"] if _text(item.get("job_id"), 40) == target), None)


def _refund_record(data: dict, record: dict, note: str, status: str = "") -> bool:
    job = _text(record.get("job_id"), 40)
    if (not job or _to_int(record.get("credits_charged")) <= 0
            or _text(record.get("resolution_outcome"), 20) == "paid"
            or _text(record.get("refunded_at"), 40) or _has_ledger(data, job, "payment_refund")):
        return False
    user = next((item for item in data["users"] if _text(item.get("id"), 64) == _text(record.get("user_id"), 64)), None)
    if user is None:
        return False
    amount = max(1, _to_int(record.get("credits_charged"), CREDITS_PER_PAYMENT) or CREDITS_PER_PAYMENT)
    user["credits"] = _to_int(user.get("credits")) + amount
    _append_ledger(data, user, amount, "payment_refund", note=note, job_id=job, actor="system")
    record["refunded_at"] = _now()
    if status:
        record["status"] = _text(status, 30)
    record["updated_at"] = _now()
    return True


def charge_for_job(user: dict, job_id: str, kind: str, meta: dict | None = None,
                   amount: int | None = None) -> tuple[bool, str]:
    """提交支付前扣积分：按 job_id 幂等，同一任务重复提交不会扣两次。"""
    job = _text(job_id, 40)
    if not job:
        return False, "JOB_ID_MISSING"
    cost = max(0, _to_int(amount, CREDITS_PER_PAYMENT) or CREDITS_PER_PAYMENT)
    info = dict(meta or {})
    with _LOCK:
        data = _read()
        existing = _find_payment(data, job)
        if existing and _to_int(existing.get("credits_charged")) > 0:
            changed = False
            for key in ("account_id", "quote_id"):
                value = _text(info.get(key), 200) if key in info and info.get(key) is not None else ""
                if value and not _text(existing.get(key), 200):
                    existing[key] = value
                    changed = True
            if changed:
                existing["updated_at"] = _now()
                _write(data)
            return True, ""
        current = next((item for item in data["users"] if _text(item.get("id"), 64) == _text(user.get("id"), 64)), None)
        if current is None:
            return False, "USER_NOT_FOUND"
        if str(current.get("status")) == "disabled":
            return False, "USER_DISABLED"
        if cost > 0:
            if _to_int(current.get("credits")) < cost:
                return False, f"积分不足：本次支付需要 {cost} 积分，当前 {_to_int(current.get('credits'))} 积分"
            current["credits"] = _to_int(current.get("credits")) - cost
            _append_ledger(data, current, -cost, "payment", note="协议支付", job_id=job, actor="user")
        record = existing or {
            "job_id": job,
            "user_id": current.get("id"),
            "email": current.get("email"),
            "created_at": _now(),
        }
        record.update({
            "user_id": current.get("id"),
            "email": current.get("email"),
            "kind": _text(kind, 20) or "new",
            "plan": _text(info.get("plan"), 20),
            "region": _text(info.get("region"), 8),
            "protocol": _text(info.get("protocol"), 20),
            "status": _text(info.get("status"), 30) or "running",
            "message": _text(info.get("message"), 200),
            "amount_minor": _to_int(info.get("amount_minor")),
            "currency": _text(info.get("currency"), 8),
            "credits_charged": _to_int(record.get("credits_charged")) + cost,
            "refunded_at": _text(record.get("refunded_at"), 40),
            "updated_at": _now(),
        })
        for key in ("account_id", "quote_id"):
            if key in info and info[key] is not None:
                record[key] = _text(info[key], 200)
        if existing is None:
            data["payments"].append(record)
        _write(data)
        return True, ""


def refund_for_job(job_id: str, note: str = "任务失败自动退分", status: str = "") -> bool:
    """任务失败后退分：按 job_id 幂等，重复回调不会退两次。"""
    job = _text(job_id, 40)
    if not job:
        return False
    with _LOCK:
        data = _read()
        record = _find_payment(data, job)
        if record is None or not _refund_record(data, record, note, status):
            return False
        _write(data)
        return True


def settle_job(job_id: str, status: str, message: str = "", amount_minor: int | None = None,
               currency: str = "", result: dict | None = None) -> dict:
    """任务结束时同步记录状态；失败(error)自动退分。"""
    job = _text(job_id, 40)
    state = _text(status, 30)
    if not job or not state:
        return {}
    with _LOCK:
        data = _read()
        record = _find_payment(data, job)
        if record is None:
            return {}
        current_status = _text(record.get("status"), 30)
        if record.get("resolution_outcome") or (current_status in TERMINAL_PAYMENT_STATUSES and current_status != state):
            return dict(record)
        record["status"] = state
        if message:
            record["message"] = _text(message, 200)
        if amount_minor is not None:
            record["amount_minor"] = _to_int(amount_minor)
        if currency:
            record["currency"] = _text(currency, 8)
        if isinstance(result, dict):
            record["result"] = {
                "intent_status": _text(result.get("intent_status"), 40),
                "subscription_plan": _text((result.get("subscription") or {}).get("plan")
                                           if isinstance(result.get("subscription"), dict) else "", 40),
            }
        if state in FAIL_STATUSES:
            if not _text(record.get("refunded_at"), 40) and not _has_ledger(data, job, "payment_refund"):
                if not _refund_record(data, record, "充值失败，本次消耗的积分已自动退回", status=state):
                    raise ValueError("PAYMENT_REFUND_FAILED")
            elif not _text(record.get("refunded_at"), 40):
                record["refunded_at"] = _now()
        record["updated_at"] = _now()
        _write(data)
        snapshot = dict(record)
        snapshot["refunded"] = bool(_text(record.get("refunded_at"), 40))
        return snapshot


def payments_for(user_id: str, limit: int = 100) -> list[dict]:
    target = _text(user_id, 64)
    rows = [item for item in _read()["payments"] if _text(item.get("user_id"), 64) == target]
    return list(reversed(rows[-max(1, limit):]))


def all_payments(limit: int = 300) -> list[dict]:
    rows = _read()["payments"]
    return list(reversed(rows[-max(1, limit):]))


def pending_for_account(account_id: str, user_id: str = "") -> dict | None:
    """Return the newest unresolved payment for an account.

    Unresolved states are running, verification_required, pending_verification,
    and unknown; unknown records remain pending until explicitly resolved.
    Pre-upgrade records lacking account_id also block their original site user.
    """
    target = str(account_id or "").strip()
    if not target or len(target) > 200:
        return None
    owner = _text(user_id, 64)
    with _LOCK:
        for record in reversed(_read()["payments"]):
            if (
                _text(record.get("status"), 30) in PENDING_PAYMENT_STATUSES
                and (
                    _text(record.get("account_id"), 200) == target
                    or (owner and not record.get("account_id")
                        and _text(record.get("user_id"), 64) == owner)
                )
            ):
                return dict(record)
    return None


def resolve_payment(job_id: str, outcome: str) -> dict:
    """Finalize an unresolved payment after an operator verifies its outcome."""
    if not isinstance(outcome, str) or outcome not in {"paid", "not_paid"}:
        raise ValueError("OUTCOME_INVALID")
    job = str(job_id or "").strip()
    if not job or len(job) > 40:
        raise ValueError("JOB_ID_INVALID")
    with _LOCK:
        data = _read()
        record = _find_payment(data, job)
        if record is None:
            raise ValueError("PAYMENT_NOT_FOUND")
        resolved = _text(record.get("resolution_outcome"), 20)
        if resolved:
            if resolved == outcome:
                return dict(record)
            raise ValueError("PAYMENT_ALREADY_RESOLVED")
        if _text(record.get("status"), 30) not in PENDING_PAYMENT_STATUSES:
            raise ValueError("PAYMENT_NOT_PENDING")

        if outcome == "paid":
            if _text(record.get("refunded_at"), 40) or _has_ledger(data, job, "payment_refund"):
                raise ValueError("PAYMENT_ALREADY_REFUNDED")
            record["status"] = "ready"
            record["message"] = "支付已核实，任务标记为完成"
        else:
            already_refunded = bool(_text(record.get("refunded_at"), 40)) or _has_ledger(
                data, job, "payment_refund"
            )
            if not already_refunded:
                if not _refund_record(data, record, "经核实未付款，已退还积分", status="error"):
                    raise ValueError("PAYMENT_REFUND_FAILED")
            else:
                if not _text(record.get("refunded_at"), 40):
                    entry = next(
                        (item for item in data["ledger"]
                         if _text(item.get("job_id"), 40) == job
                         and _text(item.get("reason"), 40) == "payment_refund"),
                        None,
                    )
                    record["refunded_at"] = _text(entry.get("created_at"), 40) if entry else _now()
            record["status"] = "error"
            record["message"] = "经核实未付款，积分已退还"

        record["resolution_outcome"] = outcome
        record["updated_at"] = _now()
        _write(data)
        return dict(record)


def user_totals(user_id: str) -> dict:
    """Summarize cumulative credits and task outcomes across all stored history."""
    target = _text(user_id, 64)
    if not target:
        return {
            "charged": 0, "refunded": 0, "redeemed": 0, "task_count": 0,
            "success": 0, "failed": 0, "running": 0, "adjusted": 0, "ledger_count": 0,
        }
    data = _read()
    ledger = [item for item in data["ledger"] if _text(item.get("user_id"), 64) == target]
    payments = [item for item in data["payments"] if _text(item.get("user_id"), 64) == target]
    totals = {"charged": 0, "refunded": 0, "redeemed": 0}
    for entry in ledger:
        reason = _text(entry.get("reason"), 40)
        if reason == "payment":
            totals["charged"] += abs(_to_int(entry.get("delta")))
        elif reason == "payment_refund":
            totals["refunded"] += abs(_to_int(entry.get("delta")))
        elif reason == "redeem_code":
            totals["redeemed"] += abs(_to_int(entry.get("delta")))
    totals.update({
        "task_count": len(payments),
        "success": sum(1 for item in payments if _text(item.get("status"), 30) == "ready"),
        "failed": sum(1 for item in payments if _text(item.get("status"), 30) == "error"),
        "running": sum(1 for item in payments if _text(item.get("status"), 30) in PENDING_PAYMENT_STATUSES),
        "adjusted": sum(_to_int(item.get("delta")) for item in ledger
                        if _text(item.get("reason"), 40) == "admin_adjust"),
        "ledger_count": len(ledger),
    })
    return totals


# -------------------------------------------------------------------- 卡密

def _code_text(value) -> str:
    return _text(value, 40).upper().replace(" ", "")


def create_codes(count: int, credits: int, note: str = "", actor: str = "admin") -> list[str]:
    total = max(1, min(500, _to_int(count, 1) or 1))
    amount = max(1, _to_int(credits, DEFAULT_CODE_CREDITS) or DEFAULT_CODE_CREDITS)
    created: list[str] = []
    with _LOCK:
        data = _read()
        existing = {_code_text(item.get("code")) for item in data["codes"] if isinstance(item, dict)}
        while len(created) < total:
            code = "AK" + secrets.token_hex(8).upper()
            if code in existing:
                continue
            existing.add(code)
            data["codes"].append({
                "code": code,
                "credits": amount,
                "status": "unused",
                "note": _text(note),
                "created_at": _now(),
                "created_by": _text(actor, 40),
                "redeemed_by": "",
                "redeemed_by_email": "",
                "redeemed_at": "",
            })
            created.append(code)
        _write(data)
    return created


def codes(limit: int = 500) -> list[dict]:
    rows = _read()["codes"]
    return list(reversed(rows[-max(1, limit):]))


def disable_code(code: str) -> bool:
    target = _code_text(code)
    with _LOCK:
        data = _read()
        for item in data["codes"]:
            if _code_text(item.get("code")) == target:
                if str(item.get("status")) == "used":
                    return False
                item["status"] = "disabled"
                _write(data)
                return True
    return False


def redeem_code(user: dict, code: str) -> dict:
    target = _code_text(code)
    if not target:
        raise ValueError("CODE_REQUIRED")
    with _LOCK:
        data = _read()
        item = next((raw for raw in data["codes"] if _code_text(raw.get("code")) == target), None)
        if item is None:
            raise ValueError("CODE_NOT_FOUND")
        if str(item.get("status")) == "used":
            raise ValueError("CODE_USED")
        if str(item.get("status")) == "disabled":
            raise ValueError("CODE_DISABLED")
        current = next((raw for raw in data["users"] if _text(raw.get("id"), 64) == _text(user.get("id"), 64)), None)
        if current is None:
            raise ValueError("USER_NOT_FOUND")
        amount = max(1, _to_int(item.get("credits"), DEFAULT_CODE_CREDITS) or DEFAULT_CODE_CREDITS)
        current["credits"] = _to_int(current.get("credits")) + amount
        item.update({
            "status": "used",
            "redeemed_by": current.get("id"),
            "redeemed_by_email": current.get("email"),
            "redeemed_at": _now(),
        })
        _append_ledger(data, current, amount, "redeem_code", note="卡密兑换", code=target, actor="user")
        _write(data)
        return {"added": amount, "balance": _to_int(current.get("credits")), "user": _normalize_user(current)}


def admin_adjust(user_id: str, delta: int, note: str = "", actor: str = "admin") -> dict:
    amount = _to_int(delta)
    if amount == 0:
        raise ValueError("DELTA_REQUIRED")
    with _LOCK:
        data = _read()
        user = next((raw for raw in data["users"] if _text(raw.get("id"), 64) == _text(user_id, 64)), None)
        if user is None:
            raise ValueError("USER_NOT_FOUND")
        after = _to_int(user.get("credits")) + amount
        if after < 0:
            raise ValueError("BALANCE_TOO_LOW")
        user["credits"] = after
        _append_ledger(data, user, amount, "admin_adjust", note=note or ("管理员加分" if amount > 0 else "管理员扣分"), actor=actor)
        _write(data)
        return {"user": _normalize_user(user)}


# ---------------------------------------------------------------- 会话/鉴权

def user_from_cookie(cookies=None) -> dict | None:
    jar = cookies if cookies is not None else request.cookies
    token = str(jar.get(USER_COOKIE) or "")
    claims = _read_token_claims(token, "user")
    user_id = _text(claims.get("sub"), 80) if claims else ""
    if not user_id:
        return None
    with _LOCK:
        raw = next((item for item in _read()["users"] if _text(item.get("id"), 64) == user_id), None)
        user = _normalize_user(raw)
        if not user or user.get("status") != "active":
            return None
        token_version = _to_int(claims.get("sv"), 0)
        stored_version = _to_int(raw.get("session_version"), 0)
        return user if token_version == stored_version else None


def user_token(user_id: str) -> str:
    target = _text(user_id, 64)
    with _LOCK:
        raw = next((item for item in _read()["users"] if _text(item.get("id"), 64) == target), None)
        version = _to_int(raw.get("session_version"), 0) if raw else 0
    return _make_token(target, USER_TTL, "user", {"sv": version})


def admin_token() -> str:
    return _make_token("admin", ADMIN_TTL, "admin")


def admin_valid(cookies=None) -> bool:
    jar = cookies if cookies is not None else request.cookies
    return _read_token(str(jar.get(ADMIN_COOKIE) or ""), "admin") == "admin"


def admin_password() -> str:
    value = _text(os.environ.get("SHOP_ADMIN_PASSWORD"), 200)
    if value:
        return value
    path = data_dir() / "admin_password.txt"
    try:
        value = _read_private_text(path).strip()
    except FileNotFoundError:
        value = ""
    if value:
        return value
    generated = secrets.token_urlsafe(12)
    if _create_private_file(path, generated + "\n"):
        return generated
    value = _read_private_text(path).strip()
    if not value:
        raise ValueError("ADMIN_PASSWORD_INVALID")
    return value


def admin_password_source() -> str:
    return "env" if _text(os.environ.get("SHOP_ADMIN_PASSWORD"), 200) else "file"


def reconcile_stale(max_age_minutes: int = 30, *, startup: bool = False) -> int:
    """Mark lost payments unknown without refunding; optionally reconcile all startup work.

    不自动退分：付款可能已经成功，管理员应核对订单再选择已支付或未支付。
    """
    cutoff = time.time() - max(1, max_age_minutes) * 60
    changed = 0
    with _LOCK:
        data = _read()
        refunded = {
            _text(item.get("job_id"), 40) for item in data["ledger"]
            if _text(item.get("reason"), 40) == "payment_refund"
        }
        for record in data["payments"]:
            status = _text(record.get("status"), 30)
            job_id = _text(record.get("job_id"), 40)
            if (startup and status == "error" and _to_int(record.get("credits_charged")) > 0
                    and not _text(record.get("refunded_at"), 40) and job_id not in refunded):
                record["status"] = "unknown"
                record["message"] = "历史失败任务未完成退款，结果未知，请核对扣款后手动处理"
                record["updated_at"] = _now()
                changed += 1
                continue
            if startup:
                lost = status not in TERMINAL_PAYMENT_STATUSES and status != "unknown"
            else:
                if status != "running":
                    continue
                stamp = str(record.get("updated_at") or record.get("created_at") or "")
                try:
                    parsed = time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M:%S"))
                except Exception:
                    continue
                lost = bool(parsed and parsed < cutoff)
            if lost:
                record["status"] = "unknown"
                record["message"] = "任务中断（服务重启或超时），结果未知，请核对扣款后手动处理"
                record["updated_at"] = _now()
                changed += 1
        if changed:
            _write(data)
    return changed


def stats() -> dict:
    data = _read()
    rows = [item for item in (users())]
    ledger = data["ledger"]
    return {
        "users": len(rows),
        "active": sum(1 for item in rows if item.get("status") == "active"),
        "disabled": sum(1 for item in rows if item.get("status") == "disabled"),
        "credits": sum(_to_int(item.get("credits")) for item in rows),
        "charged": sum(abs(_to_int(item.get("delta"))) for item in ledger if _text(item.get("reason")) == "payment"),
        "refunded": sum(abs(_to_int(item.get("delta"))) for item in ledger if _text(item.get("reason")) == "payment_refund"),
        "redeemed": sum(abs(_to_int(item.get("delta"))) for item in ledger if _text(item.get("reason")) == "redeem_code"),
        "adjusted": sum(_to_int(item.get("delta")) for item in ledger if _text(item.get("reason")) == "admin_adjust"),
        "ledger_count": len(ledger),
        "codes_total": len(data["codes"]),
        "codes_unused": sum(1 for item in data["codes"] if str(item.get("status")) == "unused"),
        "payments": len(data["payments"]),
    }
