"""Shop front for the protocol payer.

Browser sends session, region and a Stripe payment method. Proxy credentials
stay in the environment and are never returned.
"""
from __future__ import annotations

import os
import re
import secrets
import threading
import time
import hmac
from base64 import urlsafe_b64decode
import ssl
from json import JSONDecodeError, dumps, loads
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from flask import jsonify, request

REGIONS = {
    "PH": os.environ.get("CLIPROXY_HOST_PH", "proxy.example.com:3010"),
    "US": os.environ.get("CLIPROXY_HOST_US", "proxy.example.com:3010"),
    "PR": os.environ.get("CLIPROXY_HOST_PR", "proxy.example.com:3010"),
    # 埃及区：出口由用户名的 -region-EG- 决定（实测可出埃及 IP），网关默认与菲区一致，可用 CLIPROXY_HOST_EG 覆盖。
    "EG": os.environ.get("CLIPROXY_HOST_EG", "proxy.example.com:3010"),
    # 智利区：出口由用户名的 -region-CL- 决定（与埃及区同一网关套路）
    "CL": os.environ.get("CLIPROXY_HOST_CL", "proxy.example.com:3010"),
}
PROTOCOLS = {
    "csoai": "custom",
    "oaics": "custom",
    "cslive": "hosted",
}
# plan key -> OpenAI plan_name. Pro ids are only knowable from the live API,
# so they stay overridable without a redeploy.
PLANS = {
    "plus": os.environ.get("SHOP_PLAN_PLUS", "chatgptplusplan").strip() or "chatgptplusplan",
    "pro5x": os.environ.get("SHOP_PLAN_PRO5X", "chatgptprolite").strip() or "chatgptprolite",
    "pro20x": os.environ.get("SHOP_PLAN_PRO20X", "chatgptpro").strip() or "chatgptpro",
}
PLAN_LABELS = {
    "plus": "ChatGPT Plus",
    "pro5x": "ChatGPT Pro 5x",
    "pro20x": "ChatGPT Pro 20x",
}
# Checkout country/currency per selectable region.
REGION_CURRENCY = {"PH": "PHP", "US": "USD", "PR": "USD", "EG": "EGP", "CL": "CLP"}
# 埃及区拿到的结算币种可能是 EGP 也可能是 USD（取决于 OpenAI 对该账号的定价），两种都放行；
# 其它地区仍然是单币种强校验，行为不变。
REGION_CURRENCY_ALTS = {"EG": {"EGP", "USD"}}
# Accepted tax-free total per plan per region. PH pins the low-price numbers;
# an empty map means "no pinned target", so the gate only requires that the fixed
# US address added no tax (final total == Checkout sticker).
def _env_target(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _env_target_opt(name: str):
    """没有配置就返回 None —— 该计划/地区不锁定目标价（只校验"地址没加税"）。"""
    raw = str(os.environ.get(name, "") or "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


PLAN_TARGETS_BY_REGION = {
    "PH": {
        "plus": _env_target("SHOP_TARGET_PH_PLUS", 982.14),
        "pro5x": _env_target("SHOP_TARGET_PH_PRO5X", 5794.64),
        "pro20x": _env_target("SHOP_TARGET_PH_PRO20X", 8919.64),
    },
    "US": {
        "plus": _env_target("SHOP_TARGET_US_PLUS", 20.00),
        "pro5x": _env_target("SHOP_TARGET_US_PRO5X", 100.00),
        "pro20x": _env_target("SHOP_TARGET_US_PRO20X", 200.00),
    },
    # 埃及区（货币 EGP）：目标价已钉住，可用环境变量覆盖：
    #   SHOP_TARGET_EG_PLUS / SHOP_TARGET_EG_PRO5X / SHOP_TARGET_EG_PRO20X
    "EG": {
        "plus": _env_target("SHOP_TARGET_EG_PLUS", 877.18),
        "pro5x": _env_target("SHOP_TARGET_EG_PRO5X", 4736.84),
        "pro20x": _env_target("SHOP_TARGET_EG_PRO20X", 8771.92),
    },
    "CL": {
        "pro5x": _env_target("SHOP_TARGET_CL_PRO5X", 86365.0),
        "plus": _env_target("SHOP_TARGET_CL_PLUS", 16798.0),
        "pro20x": _env_target("SHOP_TARGET_CL_PRO20X", 168059.0),
    },
}
PLAN_TARGETS = PLAN_TARGETS_BY_REGION["PH"]
TARGET_PHP = PLAN_TARGETS["plus"]
FIXED_BILLING = {
    "name": "Michael Jones",
    "phone": "",
    "address": {
        "country": "US",
        "line1": "15863 Bristlecone",
        "line2": "",
        "city": "La Pine",
        "state": "OR",
        "postal_code": "97739",
    },
}
_HITS: dict[str, list[float]] = {}
_QUOTES: dict[str, dict] = {}
_JOBS: dict[str, dict] = {}
QUOTE_TTL_SECONDS = 2 * 3600
MAX_QUOTES = 200


def _limited(bucket: str, limit: int = 20, window: float = 60.0) -> bool:
    now = time.time()
    hits = [item for item in _HITS.get(bucket, []) if now - item < window]
    if len(hits) >= limit:
        _HITS[bucket] = hits
        return True
    hits.append(now)
    _HITS[bucket] = hits
    return False


def builtin_proxy(region: str) -> str:
    region = str(region or "").strip().upper()
    host = REGIONS.get(region)
    username = os.environ.get("CLIPROXY_USERNAME", "").strip()
    password = os.environ.get("CLIPROXY_PASSWORD", "").strip()
    if not host or not username or not password:
        raise ValueError("BUILTIN_PROXY_NOT_CONFIGURED")
    sid = secrets.token_hex(4)
    routed = f"{username}-region-{region}-sid-{sid}-t-10"
    return f"http://{quote(routed, safe='-._~')}:{quote(password, safe='')}@{host}"


def _json() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError("JSON_REQUIRED")
    return data


def _history_page(default: int, max_limit: int) -> tuple[int, int]:
    try:
        limit = int(request.args.get("limit") or default)
        offset = int(request.args.get("offset") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("INVALID_PAGE") from exc
    if limit < 1 or offset < 0 or offset > 1_000_000:
        raise ValueError("INVALID_PAGE")
    return min(limit, max_limit), offset


def _session_blob(raw) -> tuple[str, dict]:
    if isinstance(raw, dict):
        token = str(raw.get("accessToken") or raw.get("access_token") or "").strip()
        return token, raw
    text = str(raw or "").strip()
    if not text:
        raise ValueError("SESSION_REQUIRED")
    if text.startswith("{"):
        try:
            parsed = loads(text)
        except JSONDecodeError as exc:
            raise ValueError("SESSION_JSON_INVALID") from exc
        if not isinstance(parsed, dict):
            raise ValueError("SESSION_JSON_INVALID")
        token = str(parsed.get("accessToken") or parsed.get("access_token") or "").strip()
        return token, parsed
    return text, {}


def _jwt_payload(token: str) -> dict:
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        data = loads(urlsafe_b64decode(padded.encode("ascii")))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _public_account(token: str, blob: dict) -> dict:
    payload = _jwt_payload(token)
    auth = payload.get("https://api.openai.com/auth")
    auth = auth if isinstance(auth, dict) else {}
    user = blob.get("user") if isinstance(blob.get("user"), dict) else {}
    account = blob.get("account") if isinstance(blob.get("account"), dict) else {}
    email = str(user.get("email") or payload.get("email") or auth.get("email") or "")
    plan = str(
        account.get("planType")
        or auth.get("chatgpt_plan_type")
        or auth.get("plan_type")
        or ""
    )
    exp = payload.get("exp")
    # 严格判定"是不是付费账号"：只认别名表，不做子串匹配。
    # 付费账号上游不允许再建新 Checkout（User is already paid），Pro 档只能补差价；
    # 免费账号必须走"新开通"，否则前端会误进补差价流程。
    plan_key = str(plan or "").strip().lower()
    paid = (
        plan_key in _PLUS_ALIASES
        or plan_key in _PLAN_ALIASES.get("pro5x", set())
        or plan_key in _PLAN_ALIASES.get("pro20x", set())
    )
    return {
        "email": email,
        "plan": plan or "unknown",
        "plan_normalized": plan_key or "unknown",
        "paid": paid,
        "upgrade_only_pro": paid,
        "account_id": str(account.get("id") or auth.get("chatgpt_account_id") or ""),
        "expires_at": int(exp) if isinstance(exp, (int, float)) else None,
        "expired": bool(isinstance(exp, (int, float)) and exp < time.time()),
    }


# 零小数币种（CLP/JPY/KRW/VND 等）：上游金额即整数货币单位，不能 ÷100、×100。
ZERO_DECIMAL_CURRENCIES = {"CLP", "JPY", "KRW", "VND", "ISK", "XAF", "XOF", "XPF"}


def _is_zero_decimal(currency) -> bool:
    return str(currency or "").strip().upper() in ZERO_DECIMAL_CURRENCIES


def _to_minor_units(amount, currency) -> int:
    """金额（主单位）-> 最小单位：零小数币种原样取整，其余 ×100。"""
    try:
        value = float(str(amount).strip())
    except (TypeError, ValueError):
        raise ValueError("AMOUNT_INVALID")
    return int(round(value)) if _is_zero_decimal(currency) else int(round(value * 100))


def _major(amount, currency: str):
    """Minor units -> major units.

    Every amount in this flow (oaics_total, checkout_amount_minor, payer "safe")
    is minor units for the 2-decimal currencies we support (PHP/USD), so the
    conversion is unconditional. The old ">= 10000" heuristic mis-read $20.00
    (2000 cents) as 2000.00 and made the money gate unsatisfiable for USD.
    """
    if amount is None:
        return None
    try:
        value = float(amount)
    except (TypeError, ValueError):
        return None
    if _is_zero_decimal(currency):
        return round(value, 2)
    return round(value / 100.0, 2)


# --- 重复提交防护：同一订单/同一账号不允许并发或重复扣款 ---------------------------
_GUARD_LOCK = threading.Lock()
_ACTIVE_SUBMITS: dict[str, str] = {}


def _acquire_submit(key: str, job_id: str, quote: dict | None = None) -> bool:
    with _GUARD_LOCK:
        if key in _ACTIVE_SUBMITS or (quote is not None and (quote.get("job_id") or quote.get("committed"))):
            return False
        _ACTIVE_SUBMITS[key] = job_id
        if quote is not None:
            quote["job_id"] = job_id
        return True


def _release_submit(key: str, job_id: str) -> None:
    with _GUARD_LOCK:
        if _ACTIVE_SUBMITS.get(key) == job_id:
            _ACTIVE_SUBMITS.pop(key, None)


def _quote_for_user(quote_id: str, user: dict, *, verification: bool = False) -> dict:
    quote = _QUOTES.get(str(quote_id or ""))
    if not quote or not user or quote.get("user_id") != user.get("id"):
        raise ValueError("QUOTE_EXPIRED")
    if verification and quote.get("resume"):
        return quote
    if time.time() - float(quote.get("created_at") or 0) > QUOTE_TTL_SECONDS:
        raise ValueError("QUOTE_EXPIRED")
    return quote


def _prune_shop_cache() -> None:
    now = time.time()
    with _GUARD_LOCK:
        for quote_id, quote in list(_QUOTES.items()):
            # 带 3DS resume / 人机验证上下文的 quote 不能按 TTL 清掉，否则用户没法继续验证
            if (quote.get("resume") or (quote.get("captcha") or {}).get("prepared")
                    or (quote.get("pi_challenge") or {}).get("prepared")):
                continue
            if now - float(quote.get("created_at") or 0) > QUOTE_TTL_SECONDS:
                _QUOTES.pop(quote_id, None)
        for job_id, job in list(_JOBS.items()):
            if job.get("status") in {"ready", "error", "pending_verification"} and now - float(job.get("created_at") or now) > 86400:
                _JOBS.pop(job_id, None)


def _plan_label(plan: str) -> str:
    key = str(plan or "").strip().lower()
    return PLAN_LABELS.get(key, key or "plus")


def _region_currency(region: str) -> str:
    return REGION_CURRENCY.get(str(region or "").strip().upper(), "")


def _plan_target(plan: str, region: str = "PH"):
    """Pinned target for this plan/region, or None when the region is not pinned."""
    targets = PLAN_TARGETS_BY_REGION.get(str(region or "PH").strip().upper(), {})
    return targets.get(str(plan or "").strip().lower())


def _currency_ok(region: str, currency) -> bool:
    """该地区允许的结算币种（埃及区额外允许 EGP/USD 两种）。"""
    code = str(currency or "").upper()
    if not code:
        return False
    if code == _region_currency(region):
        return True
    return code in REGION_CURRENCY_ALTS.get(str(region or "PH").strip().upper(), set())


# 目标价允许的上下浮动（"一丢丢"）：默认 5 分（最小货币单位），
# 用整数比较避免浮点误差；地址不对导致的抬价（10%+）仍然会被拦。
TARGET_TOLERANCE_MAJOR = max(0.01, _env_target("SHOP_TARGET_TOLERANCE", 0.05))
TARGET_TOLERANCE_MINOR = max(1, int(round(TARGET_TOLERANCE_MAJOR * 100)))


def _minor(amount) -> int | None:
    """金额转最小货币单位（分/皮阿斯特），无法解析返回 None。"""
    try:
        return int(round(float(str(amount).strip())))
    except (TypeError, ValueError, AttributeError):
        return None


def _is_target(amount, currency: str, plan: str = "plus", region: str = "PH", sticker=None) -> bool:
    minor = _minor(amount)
    if minor is None or not _currency_ok(region, currency):
        return False
    target = _plan_target(plan, region)
    if target is not None:
        return abs(minor - _to_minor_units(target, currency)) <= TARGET_TOLERANCE_MINOR
    sticker_minor = _minor(sticker)
    return sticker_minor is not None and abs(minor - sticker_minor) <= TARGET_TOLERANCE_MINOR


def _passive_captcha_sitekey() -> str:
    """被动人机验证的 sitekey（前端"立刻弹窗"要用；取不到就返回空，前端会退回轮询/服务端打码）。"""
    try:
        import ph_checkout_protocol as protocol

        return str(protocol.STRIPE_HCAPTCHA_SITEKEYS[0])
    except Exception:
        return ""


def _amount_band_ok(amount, plan: str, region: str, sticker=None) -> bool:
    """绑卡后的 Checkout 金额就是权威价（操作员口径）：只要在合理区间就按它走。

    只有在明显荒谬（低于 1/2 或高于 3/2 目标价）时才拦，避免读错单/串单导致乱扣。
    """
    minor = _minor(amount)
    if minor is None or minor <= 0:
        return False
    target = _plan_target(plan, region)
    ref = target if target is not None else _major(sticker, _region_currency(region))
    if not ref:
        return True
    low = int(round(float(ref) * 100 * 0.5))
    high = int(round(float(ref) * 100 * 1.5))
    return low <= minor <= high


def _quote_amount_ok(quote: dict) -> bool:
    return _is_target(
        quote.get("amount"),
        quote.get("currency"),
        quote.get("plan") or "plus",
        quote.get("region") or "PH",
        quote.get("sticker"),
    )


def _quote_target_display(quote: dict):
    """Pinned target when configured, otherwise the sticker the total must stay at."""
    target = _plan_target(quote.get("plan"), quote.get("region") or "PH")
    if target is not None:
        return target
    return _major(quote.get("sticker"), quote.get("currency"))


def _totals_from_tax(protocol, tax_state, fallback_amount=None, fallback_currency="PHP"):
    amount, currency = fallback_amount, fallback_currency
    if isinstance(tax_state, dict) and tax_state:
        amount, currency = protocol.oaics_total({"checkout_state": tax_state, **tax_state})
        if not amount:
            amount, currency = protocol.oaics_total(tax_state)
    if not amount:
        amount, currency = fallback_amount, fallback_currency
    return amount, currency


# --- 金额核对：把四个数字摊平，并给出可执行的结论 -----------------------------
# 第 4 步过去的报错只有"金额不符"，看不出是上游改价、汇率漂移、免税地址没生效
# （VAT 又被加回来）还是币种不对。这里统一判成机器可读的 reason，并给出建议
# 目标价，可直接写进 .env：SHOP_TARGET_<REGION>_<PLAN>。
REGION_VAT_RATES = {"PH": 0.12, "EG": 0.14, "CL": 0.19}
# 识别"上游把税加回来了"用的常见 VAT/GST 税率（只用于判断，不是收税依据）。
TAX_RATE_HINTS = (
    0.05, 0.07, 0.08, 0.09, 0.10, 0.11, 0.12, 0.13, 0.14,
    0.15, 0.16, 0.18, 0.20, 0.21, 0.22, 0.24, 0.25,
)
# 金额不通过时的补救预算：回读权威总价 + 重试一轮最多花这么多秒，
# 免得上游卡住把 /api/shop/refresh 拖到 nginx 超时（60s）。
AMOUNT_DIAG_BUDGET_SECONDS = max(0.0, _env_target("SHOP_AMOUNT_RETRY_BUDGET", 20.0))
# 绑卡后上游会按卡的属地/税籍加税（实测 PH Pro20x 8,919.64 → 10,257.59 = ×1.15）。
# 默认放行这类"已知税率"的含税金额（金额如实展示给客户）；设 0 则继续拦截。
ACCEPT_CARD_TAX = str(os.environ.get("SHOP_ACCEPT_CARD_TAX") or "1").strip().lower() not in {
    "0", "false", "no", "off",
}


def _session_kind(session_id) -> str:
    """Checkout 会话类型：oaics_* = custom/Elements（免人机验证，走 ConfirmationToken）；
    cs_* = Stripe 托管页（cs_live），上游强制 hCaptcha。"""
    sid = str(session_id or "")
    if sid.startswith("oaics_"):
        return "oaics"
    if sid.startswith("cs_"):
        return "cs_live"
    return "unknown"


def _round2(value):
    try:
        return round(float(value) + 1e-9, 2)
    except (TypeError, ValueError):
        return None


def _amount_reason(amount, currency, plan, region, sticker=None) -> dict:
    """金额核对结论：reason + 人话 message + 建议目标价 + 候选价（摊平数字）。"""
    region = str(region or "PH").strip().upper()
    plan = str(plan or "plus").strip().lower()
    currency = str(currency or "").strip().upper()
    target = _plan_target(plan, region)
    target_major = target if target is not None else _major(sticker, currency)
    observed = _major(amount, currency)
    sticker_major = _major(sticker, currency)
    diag = {
        "plan": plan,
        "region": region,
        "currency": currency,
        "target": _round2(target_major),
        "observed": _round2(observed),
        "sticker": _round2(sticker_major),
        "reason": "OK",
        "message": f"金额核对通过：{observed} {currency}",
        "suggested_target": None,
        "candidates": [],
    }
    if _is_target(amount, currency, plan, region, sticker):
        return diag
    if not amount:
        diag.update(reason="NO_AMOUNT", message="上游没返回总价（taxes 响应里没有 total）")
        return diag
    if currency and not _currency_ok(region, currency):
        diag.update(
            reason="CURRENCY_MISMATCH",
            message=f"币种不对：{currency}，{region} 区应为 {_region_currency(region)}",
            suggested_target=_round2(target_major),
        )
        return diag
    region_vat = REGION_VAT_RATES.get(region, 0.0)
    rate_hints = [rate for rate in ([region_vat] + list(TAX_RATE_HINTS)) if rate > 0]
    candidates: list[float] = []
    for value in (
        [observed]
        + [(observed / (1 + rate)) if observed else None for rate in rate_hints]
        + [sticker_major]
        + [_round2((sticker_major or 0) * (1 + rate)) for rate in rate_hints if sticker_major]
    ):
        value = _round2(value)
        if value and value not in candidates:
            candidates.append(value)
    diag["candidates"] = candidates

    def near(left, right):
        return (
            left is not None
            and right is not None
            and abs(left - right) <= max(TARGET_TOLERANCE_MAJOR, right * 0.001)
        )

    # 金额是不是"未税价 + 某档税"？先按本区税率，再按常见税率表；对不上价签也算含税。
    matched_rate = None
    if target_major:
        for rate in rate_hints:
            if near(observed, target_major * (1 + rate)):
                matched_rate = rate
                break
        if matched_rate is None and near(observed, sticker_major) and sticker_major:
            matched_rate = (sticker_major / target_major) - 1 if target_major else 0.0
    if matched_rate is not None and matched_rate > 0:
        percent = _round2(matched_rate * 100)
        accept_card_tax = bool(ACCEPT_CARD_TAX)
        if region_vat and abs(matched_rate - region_vat) <= 0.001:
            # 税率比较不能用金额容差（0.05 会把 14% 也判成和 12% 一致）
            hint = f"，与 {region} 区税率一致"
        elif region_vat:
            hint = (
                f"；{percent:g}% 不是 {region} 区税率（{region_vat * 100:g}%），"
                "这笔税多半是按账号税籍/出口国家算的（例如埃区 14%）"
            )
        else:
            hint = ""
        # 含税金额：价表本身没问题（目标价就是未税价），所以不给"改价表"的建议。
        # 绑卡带进来的属地税按开关决定放行还是拦截。
        diag.update(
            reason="CARD_TAX_ACCEPTED" if accept_card_tax else "TAX_INCLUDED",
            tax_rate_percent=percent,
            tax_rate_hint=hint.strip("，"),
            accepted=accept_card_tax,
            charged_amount=_round2(observed),
            message=(
                f"金额含 {percent:g}% 属地税：{observed} {currency}"
                f" = 目标价 {target_major} × {_round2(1 + matched_rate)}"
                + ("（已按 SHOP_ACCEPT_CARD_TAX=1 放行，按此金额扣款）"
                   if accept_card_tax else
                   "（已拦截；要放行请设 SHOP_ACCEPT_CARD_TAX=1）")
                + hint
            ),
            suggested_target=None,
        )
        return diag
    delta = None
    if target_major:
        delta = (observed - target_major) / target_major * 100
    diag["delta_percent"] = _round2(delta)
    diag["suggested_target"] = _round2(observed)
    if delta is not None and abs(delta) <= 5:
        diag.update(
            reason="PRICE_DRIFT",
            message=(
                f"上游价格漂移 {delta:+.2f}%：现在 {observed} {currency}，"
                f"价表里是 {target_major}（可用 SHOP_TARGET_{region}_{plan.upper()} 覆盖）"
            ),
        )
    else:
        diag.update(
            reason="PRICE_CHANGED",
            message=(
                f"上游价与价表不符：现在 {observed} {currency}，价表里是 {target_major}"
                + (f"（差 {delta:+.2f}%）" if delta is not None else "")
            ),
        )
    return diag


def _apply_checkout_billing(protocol, http, payload, quote: dict, billing: dict, proxy: str) -> str:
    """把账单地址快照推给上游。返回错误字符串（空=成功）。过去这里被 except: pass 吞掉。"""
    try:
        protocol.snapshot_billing(
            http,
            payload,
            quote["processor"],
            quote["cs_id"],
            quote["device_id"],
            billing,
            proxy,
        )
        return ""
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"


def _submit_checkout_taxes(protocol, http, payload, quote: dict, billing: dict, currency: str, proxy: str):
    """提交税费/地址，返回 (tax_state, error)。"""
    try:
        state = protocol.submit_checkout_taxes(
            http,
            payload,
            quote["processor"],
            quote["cs_id"],
            quote["device_id"],
            billing,
            currency,
            proxy,
        )
        return (state if isinstance(state, dict) else {}), ""
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {exc}"


def _reread_checkout_total(protocol, http, payload, quote: dict):
    """回读 Checkout 存下来的权威总价（真正扣款按它走）。返回 (minor, currency, error)。"""
    try:
        state = protocol.resolve_oaics_checkout(
            http, payload, quote["processor"], quote["cs_id"], quote["device_id"]
        )
        amount, currency = protocol.oaics_total(state)
        return int(amount or 0), str(currency or ""), ""
    except Exception as exc:
        return 0, "", f"{type(exc).__name__}: {exc}"



def _quote_public(quote_id: str, quote: dict, extra: dict | None = None) -> dict:
    payload = {
        "ok": True,
        "quote_id": quote_id,
        "checkout_session_id": quote.get("cs_id"),
        "checkout_url": quote.get("short_url"),
        "amount": _major(quote.get("amount"), quote.get("currency")),
        "currency": str(quote.get("currency") or "").upper(),
        "amount_ok": bool(quote.get("amount_ok") or _quote_amount_ok(quote)),
        "plan": str(quote.get("plan") or "plus"),
        "plan_label": _plan_label(quote.get("plan")),
        "target_amount": _quote_target_display(quote),
        "sticker_amount": _major(quote.get("sticker"), quote.get("currency")),
        "region": str(quote.get("region") or "PH"),
        "protocol": str(quote.get("protocol") or "csoai"),
        "address": FIXED_BILLING["address"],
        "bind_ok": bool(quote.get("bind_ok")),
        "payment_method_id": quote.get("payment_method_id") or "",
    }
    diag = quote.get("amount_diag") if isinstance(quote.get("amount_diag"), dict) else {}
    if diag.get("accepted") or quote.get("card_tax_accepted"):
        payload["amount_ok"] = True
    payload.update(
        {
            "charged_amount": diag.get("charged_amount"),
            "card_tax_percent": diag.get("tax_rate_percent") if (diag.get("accepted") or quote.get("card_tax_accepted")) else None,
            "card_tax_accepted": bool(diag.get("accepted") or quote.get("card_tax_accepted")),
            "amount_accepted": bool(quote.get("amount_accepted") or diag.get("accepted")),
            "reason": diag.get("reason") or ("OK" if payload["amount_ok"] else "PRICE_MISMATCH"),
            "amount_diag": diag,
            "suggested_target": diag.get("suggested_target"),
            "target_candidates": diag.get("candidates") or [],
        }
    )
    if extra:
        payload.update(extra)
    return payload


# --- Plus -> Pro 5x 升级：走订阅变更接口，不是新建 Checkout -------------------------
# 已确认上游对"已付账号"一律拒绝建单（User is already paid），升级必须用：
#   GET  /backend-api/subscriptions/update/preview  -> 差价（全价/抵扣/应付）
#   POST /backend-api/payments/payment_method/default -> 新卡设为默认（升级从默认卡扣款）
#   POST /backend-api/subscriptions/update           -> 提交升级（扣差价）
#   POST /backend-api/subscriptions/update/cancel_pending -> 清掉失败的待处理 PI
UPGRADE_PLANS = {"pro5x": PLANS["pro5x"], "pro20x": PLANS["pro20x"]}
# 各档套餐的 plan 别名：用于判断"账号当前套餐"与"升级目标"是否同档/更高。
_PLUS_ALIASES = {"chatgptplusplan", "plus"}
_PLAN_ALIASES = {
    "pro5x": {"chatgptprolite", "prolite"},
    "pro20x": {"chatgptproplan", "proplan", "chatgptpro"},
}


def _plan_string(state: dict) -> str:
    """账号当前套餐：优先 subscription_plan，缺失时退回 plan_type。"""
    state = state if isinstance(state, dict) else {}
    plan = str(state.get("subscription_plan") or "").strip().lower()
    return plan or str(state.get("plan_type") or "").strip().lower()


def _is_paid_plan(state: dict) -> bool:
    plan = _plan_string(state)
    return plan in _PLUS_ALIASES or plan in _PLAN_ALIASES["pro5x"] or plan in _PLAN_ALIASES["pro20x"]


def _already_at_or_above(state: dict, plan_key: str) -> bool:
    """账号已在目标档或更高档：跳过升级（避免重复付款，也拦住降级）。"""
    plan = _plan_string(state)
    if plan in _PLAN_ALIASES.get(str(plan_key or "").strip().lower(), set()):
        return True
    if plan_key == "pro5x" and plan in _PLAN_ALIASES["pro20x"]:
        return True
    return False


def _plan_key_for_target(target_name: str) -> str:
    wanted = str(target_name or "").strip().lower()
    for key, name in UPGRADE_PLANS.items():
        if str(name).strip().lower() == wanted:
            return key
    return ""


def _plan_reached_target(state: dict, target_name: str) -> bool:
    """升级后是否已到目标档（只认目标档本身，避免把 Pro5x 误判成 Pro20x 已完成）。"""
    key = _plan_key_for_target(target_name)
    plan = _plan_string(state)
    if key:
        return plan in _PLAN_ALIASES.get(key, set())
    return bool(plan) and plan == str(target_name or "").strip().lower()


_UPGRADE_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


def _upgrade_target(plan: str) -> str:
    key = str(plan or "").strip().lower()
    if key not in UPGRADE_PLANS:
        raise ValueError("UPGRADE_PLAN_UNSUPPORTED")
    return UPGRADE_PLANS[key]


def _account_id_from_token(token: str) -> str:
    payload = _jwt_payload(token)
    auth = payload.get("https://api.openai.com/auth")
    auth = auth if isinstance(auth, dict) else {}
    return str(auth.get("chatgpt_account_id") or "").strip()


def _close_quiet(handle) -> None:
    try:
        if handle is not None:
            handle.close()
    except Exception:
        pass


def _upgrade_http(proxy: str):
    import ph_checkout_protocol as protocol

    return protocol.build_identity_http(protocol.normalize_proxy(proxy), _UPGRADE_UA)


def _upgrade_headers(token: str, account_id: str, device_id: str) -> dict:
    return {
        "Authorization": "Bearer " + token,
        "ChatGPT-Account-Id": account_id,
        "OAI-Device-Id": device_id,
        "User-Agent": _UPGRADE_UA,
        "Accept": "application/json",
        "Origin": "https://chatgpt.com",
        "Referer": "https://chatgpt.com/",
    }


def _json_or_error(response, label: str) -> dict:
    status = int(getattr(response, "status_code", 0) or 0)
    try:
        body = response.json()
    except Exception:
        body = None
    if status >= 400:
        detail = ""
        if isinstance(body, dict):
            detail = str(body.get("detail") or body.get("error") or "")
        raise ValueError(f"{label}_HTTP_{status}:{detail[:160]}")
    if not isinstance(body, dict):
        raise ValueError(f"{label}_NON_JSON")
    return body


def read_subscription(token: str, account_id: str, device_id: str, proxy: str) -> dict:
    http = _upgrade_http(proxy)
    try:
        body = _json_or_error(
            http.get(
                "https://chatgpt.com/backend-api/subscriptions",
                params={"account_id": account_id},
                headers=_upgrade_headers(token, account_id, device_id),
                timeout=40,
            ),
            "SUBSCRIPTION",
        )
    finally:
        _close_quiet(http)
    entitlement = body.get("entitlement") if isinstance(body.get("entitlement"), dict) else {}
    return {
        "plan_type": str(body.get("plan_type") or "").lower(),
        "subscription_plan": str(entitlement.get("subscription_plan") or "").lower(),
        "renews_at": str(entitlement.get("renews_at") or ""),
        "will_renew": bool(body.get("will_renew")),
        "is_delinquent": bool(body.get("is_delinquent")),
        "billing_currency": str(body.get("billing_currency") or "").upper(),
        "subscription_id": str(entitlement.get("subscription_id") or body.get("id") or ""),
    }


def _upgrade_preview_raw(token: str, account_id: str, device_id: str, plan_name: str, proxy: str) -> dict:
    http = _upgrade_http(proxy)
    try:
        return _json_or_error(
            http.get(
                "https://chatgpt.com/backend-api/subscriptions/update/preview",
                params={"account_id": account_id, "updated_plan": plan_name},
                headers=_upgrade_headers(token, account_id, device_id),
                timeout=40,
            ),
            "PREVIEW",
        )
    finally:
        _close_quiet(http)


def upgrade_preview(token: str, plan: str, region: str = "PH", device_id: str = "",
                    session_token: str = "") -> dict:
    """补差价预览：全价 / 剩余抵扣 / 应付金额 / 默认卡 / 续费日。

    传了 session_token 时，若旧 AT 已失效（升级后会失效）会自动刷新再读。
    """
    plan_key = str(plan or "").strip().lower()
    target = _upgrade_target(plan_key)
    region = str(region or "PH").strip().upper()
    proxy = builtin_proxy(region)
    device_id = str(device_id or "").strip() or secrets.token_hex(16)
    account_id = _account_id_from_token(token)
    if not account_id:
        raise ValueError("ACCOUNT_ID_MISSING")
    original_token = token
    state, token = read_subscription_with_refresh(
        token, account_id, device_id, proxy, session_token=session_token)
    if not _is_paid_plan(state):
        raise ValueError(f"UPGRADE_NEEDS_PAID:{_plan_string(state) or 'unknown'}")
    if _already_at_or_above(state, plan_key):
        raise ValueError(f"UPGRADE_ALREADY_AT_PLAN:{_plan_string(state) or 'unknown'}")
    preview = _upgrade_preview_raw(token, account_id, device_id, target, proxy)
    due = preview.get("amount_due") if isinstance(preview.get("amount_due"), dict) else {}
    currency = str(preview.get("currency") or state.get("billing_currency") or "php").upper()
    amount_minor = int(preview.get("total_amount") or due.get("amount") or 0)
    return {
        "ok": True,
        "plan": plan_key,
        "plan_name": target,
        "plan_label": _plan_label(plan_key),
        "region": region,
        "device_id": device_id,
        "account_id": account_id,
        "current": state,
        "currency": currency,
        "amount": _major(amount_minor, currency),
        "amount_minor": amount_minor,
        "full_price": _major(preview.get("positive_line_item_total"), currency),
        "credit": _major(preview.get("negative_line_item_total"), currency),
        "tax": _major(preview.get("tax_amount"), currency),
        "discount": _major(preview.get("discount_amount"), currency),
        "balance_applied": _major(preview.get("applied_balance"), currency),
        "default_card": preview.get("default_payment_method") or {},
        "renewal_date": str(preview.get("renewal_date") or ""),
        **(  {"access_token_fresh": token} if session_token and token != original_token else {}),
    }


def _get_json_retry(http, url: str, params: dict, headers: dict, label: str,
                    attempts: int = 3, timeout: int = 40, pause: float = 1.5) -> dict:
    """幂等 GET 的重试：出口抖动导致的读超时，不该让整条升级失败。"""
    last = None
    for index in range(1, attempts + 1):
        try:
            return _json_or_error(
                http.get(url, params=params, headers=headers, timeout=timeout), label
            )
        except Exception as exc:
            last = exc
            if index < attempts:
                print(f"upgrade {label} retry {index}/{attempts}: {type(exc).__name__}", flush=True)
                time.sleep(pause)
    raise last if last is not None else ValueError(f"{label}_FAILED")


def _read_subscription_retry(token: str, account_id: str, device_id: str, proxy: str,
                             attempts: int = 3) -> dict:
    """读订阅（幂等）带重试。"""
    last = None
    for index in range(1, attempts + 1):
        try:
            return read_subscription(token, account_id, device_id, proxy)
        except Exception as exc:
            last = exc
            if index < attempts:
                print(f"upgrade SUBSCRIPTION retry {index}/{attempts}: {type(exc).__name__}", flush=True)
                time.sleep(1.5)
    raise last if last is not None else ValueError("SUBSCRIPTION_FAILED")


def _session_token_from_blob(blob) -> str:
    """从客户粘贴的 session JSON 里取 next-auth 的 sessionToken（用于刷新 AT）。"""
    return str((blob or {}).get("sessionToken") or "").strip()


def _token_invalidated(detail) -> bool:
    text = str(detail or "").lower()
    return ("token_invalidated" in text or "invalidated" in text
            or "http_401" in text or " 401" in text)


def refresh_access_token(session_token: str, device_id: str, proxy: str) -> str:
    """用 sessionToken 换一个新的 accessToken。

    开通/升级成功后 OpenAI 会让旧 AT 失效（token_invalidated），
    这也是"付款到账了但读不到新订阅"的原因——必须先刷新再读。
    """
    raw = str(session_token or "").strip()
    if not raw:
        raise ValueError("SESSION_TOKEN_MISSING")
    http = _upgrade_http(proxy)
    try:
        response = http.get(
            "https://chatgpt.com/api/auth/session?refresh=true&reason=integrity_state_missing",
            headers={
                "Accept": "*/*",
                "Referer": "https://chatgpt.com/",
                "OAI-Device-Id": device_id,
                "X-OpenAI-Target-Path": "/api/auth/session",
                "X-OpenAI-Target-Route": "/api/auth/session",
                "Cookie": f"oai-did={device_id}; __Secure-next-auth.session-token={raw}",
            },
            timeout=45,
        )
        status = int(getattr(response, "status_code", 0) or 0)
        if status != 200:
            raise ValueError(f"SESSION_REFRESH_HTTP_{status}")
        try:
            data = response.json() or {}
        except Exception as exc:
            raise ValueError("SESSION_REFRESH_BAD_JSON") from exc
        token = str(data.get("accessToken") or "").strip()
        if not token:
            raise ValueError("SESSION_REFRESH_NO_TOKEN")
        return token
    finally:
        _close_quiet(http)


def read_subscription_with_refresh(token: str, account_id: str, device_id: str, proxy: str,
                                   session_token: str = "", attempts: int = 3):
    """读订阅；若 AT 已失效（升级后常见）就用 sessionToken 刷新一次再读。

    返回 (state, 实际使用的 token)——调用方应用返回的 token 继续后续步骤。
    """
    try:
        return _read_subscription_retry(token, account_id, device_id, proxy, attempts), token
    except Exception as exc:
        if not session_token or not _token_invalidated(f"{type(exc).__name__}: {exc}"):
            raise
        print("subscription token invalidated → refreshing session token", flush=True)
        fresh = refresh_access_token(session_token, device_id, proxy)
        return _read_subscription_retry(fresh, account_id, device_id, proxy, attempts), fresh


def _set_default_card(http, token: str, account_id: str, device_id: str, payment_method_id: str) -> None:
    headers = _upgrade_headers(token, account_id, device_id)
    cards = _get_json_retry(
        http,
        "https://chatgpt.com/backend-api/payments/payment_methods",
        {"account_id": account_id},
        headers,
        "PAYMENT_METHODS",
    )
    if str(cards.get("default_payment_method_id") or "") != payment_method_id:
        last_status = None
        for attempt in range(1, 3):      # 设为默认卡是幂等操作，可安全重试
            try:
                response = http.post(
                    "https://chatgpt.com/backend-api/payments/payment_method/default",
                    json={"account_id": account_id, "payment_method_id": payment_method_id},
                    headers=headers,
                    timeout=40,
                )
                last_status = int(getattr(response, "status_code", 0) or 0)
                if last_status in (200, 204):
                    break
            except Exception as exc:
                last_status = f"{type(exc).__name__}"
            print(f"upgrade SET_DEFAULT retry {attempt}/2: {last_status}", flush=True)
            time.sleep(1.5)
        if last_status not in (200, 204):
            raise ValueError(f"SET_DEFAULT_FAILED_{last_status}")
    cards = _get_json_retry(
        http,
        "https://chatgpt.com/backend-api/payments/payment_methods",
        {"account_id": account_id},
        headers,
        "PAYMENT_METHODS",
    )
    if str(cards.get("default_payment_method_id") or "") != payment_method_id:
        raise ValueError("DEFAULT_CARD_MISMATCH")


def _run_upgrade(job_id: str, ctx: dict) -> None:
    job = _JOBS[job_id]
    token = ctx["access_token"]
    account_id = ctx["account_id"]
    device_id = ctx["device_id"]
    proxy = ctx["proxy"]
    payment_method_id = ctx["payment_method_id"]
    target = ctx["plan_name"]
    expected = int(ctx.get("amount_minor") or 0)
    http = None
    charge_started = False
    try:
        print(f"upgrade start job={job_id} account={account_id[:8]}… target={target} "
              f"amount={expected} mode={'default_card' if ctx.get('use_default_card') else 'card:' + payment_method_id[-6:]}",
              flush=True)
        http = _upgrade_http(proxy)
        headers = _upgrade_headers(token, account_id, device_id)
        # 扣款前最后一道闸：账号若已是目标套餐，绝不再提交
        current, token = read_subscription_with_refresh(
            token, account_id, device_id, proxy, session_token=str(ctx.get("session_token") or ""))
        if _already_at_or_above(current, str(ctx.get("plan") or "")):
            import shop_users as users_store

            current_plan = _plan_string(current) or "unknown"
            users_store.refund_for_job(job_id, "账号已是目标套餐，未发起扣款")
            job.update(
                status="ready",
                progress=100,
                stage="回调验证",
                message=f"账号已是 {current_plan}，无需再次付款",
                result={"subscription": {"verified": True, "plan": current_plan}},
            )
            print(f"upgrade skipped job={job_id}: already {current_plan}", flush=True)
            return
        if ctx.get("use_default_card"):
            cards = _get_json_retry(
                http,
                "https://chatgpt.com/backend-api/payments/payment_methods",
                {"account_id": account_id},
                headers,
                "PAYMENT_METHODS",
            )
            payment_method_id = str(cards.get("default_payment_method_id") or "")
            if not payment_method_id.startswith("pm_"):
                raise ValueError("NO_DEFAULT_CARD")
            job.update(
                stage="切换默认卡",
                progress=78,
                message=f"使用账号默认卡 pm_…{payment_method_id[-6:]}",
            )
        else:
            job.update(stage="切换默认卡", progress=78, message="正在把新卡设为默认支付方式")
            _set_default_card(http, token, account_id, device_id, payment_method_id)
        job.update(stage="确认 Checkout", progress=85, message="提交订阅升级", error="")
        preview = _get_json_retry(
            http,
            "https://chatgpt.com/backend-api/subscriptions/update/preview",
            {"account_id": account_id, "updated_plan": target},
            headers,
            "PREVIEW",
        )
        amount_now = int(preview.get("total_amount") or 0)
        full_price = int(preview.get("positive_line_item_total") or 0)
        # 差价按剩余时间实时计算，预览与提交之间必然有微小漂移（约 0.2 分/秒），
        # 因此做区间校验而不是等值校验：必须为正、必须有抵扣、且与确认值相差不超过 2%。
        if amount_now <= 0:
            raise ValueError("PRORATION_ZERO:应付为 0，需人工确认")
        if full_price and amount_now >= full_price:
            # 免费试用 Plus 升级没有可抵扣余额，属正常情况：记录后按全价继续，不再中断
            print(
                f"upgrade no proration credit job={job_id} {amount_now}>={full_price} "
                f"preview={dumps(preview, ensure_ascii=False, default=str)[:600]}",
                flush=True,
            )
        drift = (amount_now - expected) if expected else 0
        slack = max(200, int(abs(expected) * 0.02)) if expected else 0
        if expected and abs(drift) > slack:
            raise ValueError(
                f"PRORATION_CHANGED:{expected}->{amount_now}（超出容许范围 {slack}）"
            )
        if drift:
            print(
                f"upgrade proration drift job={job_id} {expected}->{amount_now} ({drift:+d})",
                flush=True,
            )
        print(f"upgrade charging job={job_id} amount={amount_now} target={target}", flush=True)
        charge_started = True
        try:
            response = http.post(
                "https://chatgpt.com/backend-api/subscriptions/update",
                json={"account_id": account_id, "updated_plan": target},
                headers=headers,
                timeout=120,
            )
        except Exception as charge_exc:
            # 提交结果未知（可能已被上游受理）：不能报"失败"（会诱发重复提交），
            # 也不自动重试；交给操作员用账单/订阅状态判断。
            print(f"upgrade charge unknown job={job_id}: {type(charge_exc).__name__}", flush=True)
            job.update(
                status="pending_verification",
                progress=100,
                stage="确认 Checkout",
                error="",
                message=(
                    f"提交升级时网络中断，结果未知（{type(charge_exc).__name__}）。"
                    "请先点「查看扣款记录」并重新查询订阅：若已是目标套餐说明已成功，切勿重复提交"
                ),
                result={
                    "intent_status": "unknown",
                    "charged_amount_minor": amount_now,
                    "preview_amount_minor": expected,
                    "subscription": {"verified": False},
                },
            )
            return
        print(f"upgrade charge response job={job_id} http={getattr(response, 'status_code', '?')}",
              flush=True)
        try:
            body = response.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        status = str(body.get("status") or "")
        print(f"upgrade charge parsed job={job_id} status={status or '-'} "
              f"pending_pi={str(body.get('pending_update_payment_intent_id') or '')[-6:] or '-'}",
              flush=True)
        if status == "payment_method_failed" or 400 <= int(getattr(response, "status_code", 0) or 0) < 500:
            reason = str(
                body.get("payment_method_failure_reason") or f"HTTP_{getattr(response, 'status_code', '?')}"
            )
            pending = str(body.get("pending_update_payment_intent_id") or "")
            job.update(
                status="error",
                error="UPGRADE_PAYMENT_FAILED",
                message=f"升级扣款失败：{reason}（pending PI …{pending[-6:]}）",
                result={"pending_payment_intent_id": pending, "status": status},
            )
            return
        if int(getattr(response, "status_code", 0) or 0) >= 500:
            job.update(
                status="pending_verification",
                error="",
                message="升级请求返回服务器错误，付款结果未知。请核对账单后由管理员处理，不要重试",
            )
            return
        job.update(stage="回调验证", progress=95, message="升级已提交，正在确认套餐")
        verify_errors = 0
        last_verify_error = ""
        for _ in range(15):
            try:
                state, token = read_subscription_with_refresh(
                    token, account_id, device_id, proxy,
                    session_token=str(ctx.get("session_token") or ""), attempts=1)
            except Exception as exc:
                verify_errors += 1
                last_verify_error = f"{type(exc).__name__}: {str(exc)[:120]}"
                print(f"upgrade verify error job={job_id} {verify_errors}/5 {last_verify_error}",
                      flush=True)
                if verify_errors >= 5:
                    break
                time.sleep(2)
                continue
            verify_errors = 0
            if _plan_reached_target(state, target):
                job.update(
                    status="ready",
                    progress=100,
                    stage="回调验证",
                    error="",
                    message=f"升级完成（实扣 {int(amount_now)}，确认值 {int(expected)}）",
                    result={
                        "intent_status": status or "updated",
                        "charged_amount_minor": amount_now,
                        "preview_amount_minor": expected,
                        "proration_drift_minor": drift,
                        "subscription": {
                            "verified": True,
                            "plan": state["subscription_plan"] or state["plan_type"],
                        },
                    },
                )
                return
            time.sleep(2)
        # 走到这里：扣款请求已被上游受理（HTTP 200），只是状态没读到 —— 绝不能报成"失败"，
        # 否则操作员会以为没成功而重复提交，造成二次扣款。
        job.update(
            status="pending_verification",
            progress=100,
            stage="回调验证",
            error="",
            message=(
                f"升级请求已提交（HTTP {getattr(response, 'status_code', '?')}，status={status or '-'}），"
                f"但确认套餐时读取超时/状态未刷新"
                + (f"：{last_verify_error}" if last_verify_error else "")
                + "。请点「查看扣款记录」或重新查询订阅确认，切勿直接重复提交"
            ),
            result={
                "intent_status": status or "submitted",
                "charged_amount_minor": amount_now,
                "preview_amount_minor": expected,
                "proration_drift_minor": drift,
                "subscription": {"verified": False},
            },
        )
    except Exception as exc:
        detail = str(exc)[:400]
        code = type(exc).__name__
        head = detail.split(":", 1)[0]
        if isinstance(exc, ValueError) and head and (head.isupper() or "_" in head):
            code = head
        if charge_started:
            job.update(
                status="pending_verification",
                error=code,
                message="升级请求已发出，付款结果未知。请核对账单后由管理员处理，不要重试",
            )
        else:
            job.update(status="error", error=code, message=detail)
        print(f"upgrade failed job={job_id} {code}: {detail[:200]}", flush=True)
    finally:
        print(f"upgrade done job={job_id} status={job.get('status')} "
              f"result={str(job.get('result'))[:160]}", flush=True)
        _settle_user_job(job_id, job)
        key = str(ctx.get("submit_key") or "")
        if key:
            _release_submit(key, job_id)
        _close_quiet(http)


def refresh_quote(quote: dict) -> dict:
    """Re-apply billing/tax on the existing oaics session.

    正常路径不回读 GET checkout；只有金额对不上时才回读权威总价并重试一轮。
    """
    from checkout_link_extractor import CheckoutExtractor, Credentials, ExtractorConfig, safe_close
    import ph_checkout_protocol as protocol

    proxy = quote["proxy"]
    region = str(quote.get("region") or "PH").strip().upper()
    currency = _region_currency(region) or str(quote.get("currency") or "PHP").upper()
    billing = dict(FIXED_BILLING)
    billing["email"] = quote.get("email") or ""
    payload = {
        "access_token": quote["access_token"],
        "user_agent": quote.get("user_agent") or "",
        "email": billing["email"],
        "chatgpt_account_id": quote.get("account_id") or "",
    }
    config = ExtractorConfig(
        billing_country=region,
        currency=currency,
        checkout_proxy_country=region,
        update_proxy_country=region,
        checkout_proxy=proxy,
        update_proxy=proxy,
        checkout_ui_mode=PROTOCOLS.get(str(quote.get("protocol") or "csoai"), "custom"),
        promo_campaign_id="",
        verify_proxy_country=False,
        align_billing_to_proxy=True,
        live_trace_timeout=6.0,
        sentinel_timeout=30.0,
        user_agent=payload["user_agent"] or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
    )
    extractor = CheckoutExtractor(Credentials(access_token=quote["access_token"]), config)
    extractor.device_id = quote["device_id"]
    http = extractor._new_identity_session(proxy)
    protocol.install_cookies(http, dict(quote.get("cookies") or {}), quote["device_id"])
    plan = str(quote.get("plan") or "plus").strip().lower()
    try:
        tax_state, tax_error = _submit_checkout_taxes(
            protocol, http, payload, quote, billing, currency, proxy
        )
        snapshot_error = _apply_checkout_billing(protocol, http, payload, quote, billing, proxy)
        amount, currency = _totals_from_tax(
            protocol, tax_state, quote.get("amount"), quote.get("currency") or "PHP"
        )
        taxes_amount = amount
        ok = _is_target(amount, currency, plan, region, quote.get("sticker"))
        stored_amount, stored_currency, reread_error = 0, "", ""
        attempts = 1
        if not ok:
            # 不通过：先回读 Checkout 里存下来的权威总价（真正扣款按它走），
            # 再不行就把 地址快照 -> 税费 反着再来一轮——上游偶发吃掉地址/免税，
            # 重试一次能救回来，比直接卡住客户强。整个过程有秒级预算，别拖到超时。
            deadline = time.monotonic() + AMOUNT_DIAG_BUDGET_SECONDS
            stored_amount, stored_currency, reread_error = _reread_checkout_total(
                protocol, http, payload, quote
            )
            if stored_amount and _is_target(
                stored_amount, stored_currency or currency, plan, region, quote.get("sticker")
            ):
                amount, currency, ok, attempts = stored_amount, stored_currency or currency, True, 2
            elif time.monotonic() < deadline:
                attempts = 3
                snapshot_error = _apply_checkout_billing(
                    protocol, http, payload, quote, billing, proxy
                ) or snapshot_error
                retry_state, retry_error = _submit_checkout_taxes(
                    protocol, http, payload, quote, billing, currency, proxy
                )
                tax_error = retry_error or tax_error
                amount, currency = _totals_from_tax(
                    protocol, retry_state, stored_amount or amount, stored_currency or currency
                )
                ok = _is_target(amount, currency, plan, region, quote.get("sticker"))
                if not ok and time.monotonic() < deadline:
                    stored_amount, stored_currency, reread_error = _reread_checkout_total(
                        protocol, http, payload, quote
                    )
                    if stored_amount and _is_target(
                        stored_amount, stored_currency or currency, plan, region, quote.get("sticker")
                    ):
                        amount, currency, ok = stored_amount, stored_currency or currency, True
            else:
                print(
                    f"shop refresh retry skipped: budget {AMOUNT_DIAG_BUDGET_SECONDS}s exhausted",
                    flush=True,
                )
        quote["amount"] = amount
        quote["currency"] = currency
        quote["amount_ok"] = ok
        diag = _amount_reason(amount, currency, plan, region, quote.get("sticker"))
        # 严格模式（SHOP_ACCEPT_CARD_TAX=0）下不做区间放行，仍按目标价卡死
        if not ok and not diag.get("accepted") and ACCEPT_CARD_TAX and _amount_band_ok(
            amount, plan, region, quote.get("sticker")
        ):
            # 操作员口径：绑卡后的 Checkout 金额即权威价，合理区间内按它扣款
            ok = True
            quote["amount_ok"] = True
            quote["amount_accepted"] = True
            diag["accepted"] = True
            diag["accepted_note"] = "以绑卡后的 Checkout 金额为准（区间内）"
            print(
                f"shop refresh AMOUNT_ACCEPTED plan={plan} region={region} "
                f"amount={diag.get('observed')} {str(currency or '').upper()} "
                f"target={diag.get('target')}",
                flush=True,
            )
        if not ok and diag.get("accepted"):
            # 含属地税但开关允许：放行，金额如实上报（charged_amount）
            ok = True
            quote["amount_ok"] = True
            quote["card_tax_accepted"] = True
            print(
                f"shop refresh CARD_TAX_ACCEPTED plan={plan} region={region} "
                f"charged={diag.get('charged_amount')} {str(currency or '').upper()} "
                f"tax={diag.get('tax_rate_percent')}%",
                flush=True,
            )
        diag.update(
            protocol=str(quote.get("protocol") or ""),
            checkout_kind=_session_kind(quote.get("cs_id")),
            checkout_session_id=str(quote.get("cs_id") or "")[:14],
            taxes_amount=_round2(_major(taxes_amount, currency)),
            stored_amount=_round2(_major(stored_amount, currency)) if stored_amount else None,
            stored_currency=str(stored_currency or "").upper() or None,
            attempts=attempts,
            tax_error=tax_error[:200],
            snapshot_error=snapshot_error[:200],
            reread_error=reread_error[:200],
        )
        quote["amount_diag"] = diag
        print(
            f"shop refresh plan={plan} region={region} "
            f"protocol={diag.get('protocol') or '-'}/{diag.get('checkout_kind') or '-'} "
            f"target={diag.get('target')} "
            f"sticker={diag.get('sticker')} taxes={diag.get('taxes_amount')} "
            f"stored={diag.get('stored_amount')} amount={diag.get('observed')} "
            f"{str(currency or '').upper()} ok={ok} reason={diag['reason']} attempts={attempts}",
            flush=True,
        )
        if not ok:
            print(f"shop refresh diag {dumps(diag, ensure_ascii=False)}", flush=True)
        return quote
    finally:
        safe_close(http)


def _card_parts(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("CARD_REQUIRED")
    number = re.sub(r"\D", "", str(raw.get("number") or raw.get("card_number") or ""))
    month = re.sub(r"\D", "", str(raw.get("exp_month") or raw.get("month") or ""))
    year = re.sub(r"\D", "", str(raw.get("exp_year") or raw.get("year") or ""))
    cvc = re.sub(r"\D", "", str(raw.get("cvc") or raw.get("cvv") or ""))
    if len(year) == 2:
        year = "20" + year
    if len(month) == 4:
        month, year = month[:2], "20" + month[2:]
    if not (12 <= len(number) <= 19 and 1 <= int(month or 0) <= 12 and len(year) == 4 and 3 <= len(cvc) <= 4):
        raise ValueError("CARD_FIELDS_INCOMPLETE")
    return {"number": number, "exp_month": str(int(month)), "exp_year": year, "cvc": cvc}


def _wait_5443_setup(payload: dict) -> dict:
    secret = str(payload.get("client_secret") or "")
    key = str(payload.get("publishable_key") or "")
    if secret.startswith("seti_") and key.startswith("pk_"):
        return payload
    nested = payload.get("session") if isinstance(payload.get("session"), dict) else {}
    secret = str(nested.get("client_secret") or secret)
    key = str(nested.get("publishable_key") or key)
    if secret.startswith("seti_") and key.startswith("pk_"):
        payload = dict(payload)
        payload["client_secret"] = secret
        payload["publishable_key"] = key
        return payload
    probe_id = str(payload.get("key_probe_id") or "")
    if not probe_id:
        raise ValueError(str(payload.get("error") or "SETUP_INCOMPLETE"))
    for _ in range(40):
        time.sleep(2)
        data, _status = _call_5443(f"/api/card-bind/key-probe/{probe_id}")
        probe = data.get("probe") if isinstance(data.get("probe"), dict) else data
        session = probe.get("session") if isinstance(probe.get("session"), dict) else {}
        secret = str(probe.get("client_secret") or session.get("client_secret") or "")
        key = str(probe.get("publishable_key") or session.get("publishable_key") or "")
        status = str(probe.get("status") or "")
        print(f"shop bind probe {status} {probe.get('message') or ''}".strip(), flush=True)
        if secret.startswith("seti_") and key.startswith("pk_"):
            payload = dict(payload)
            payload["client_secret"] = secret
            payload["publishable_key"] = key
            payload["billing_details"] = probe.get("billing_details") or session.get("billing_details")
            return payload
        if status in {"error", "failed"}:
            raise ValueError(str(probe.get("error") or probe.get("message") or "SETUP_FAILED"))
    raise ValueError("SETUP_TIMEOUT")


def _confirm_setup_with_card(client_secret: str, publishable_key: str, card: dict, billing: dict, proxy: str = "") -> str:
    import ph_checkout_protocol as protocol

    intent_id = client_secret.split("_secret_", 1)[0]
    if not intent_id.startswith("seti_"):
        raise ValueError("INVALID_SETUP_INTENT")
    address = billing.get("address") or FIXED_BILLING["address"]
    data = {
        "client_secret": client_secret,
        "key": publishable_key,
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": card["number"],
        "payment_method_data[card][exp_month]": card["exp_month"],
        "payment_method_data[card][exp_year]": card["exp_year"],
        "payment_method_data[card][cvc]": card["cvc"],
        "payment_method_data[billing_details][name]": billing.get("name") or FIXED_BILLING["name"],
        "payment_method_data[billing_details][email]": billing.get("email") or "",
        "payment_method_data[billing_details][address][country]": address.get("country") or "US",
        "payment_method_data[billing_details][address][line1]": address.get("line1") or "",
        "payment_method_data[billing_details][address][city]": address.get("city") or "",
        "payment_method_data[billing_details][address][state]": address.get("state") or "",
        "payment_method_data[billing_details][address][postal_code]": address.get("postal_code") or "",
        "payment_method_data[allow_redisplay]": "always",
        "use_stripe_sdk": "false",
        "return_url": "https://chatgpt.com/",
    }
    http = protocol.build_stripe_http(proxy, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
    try:
        response = http.post(
            f"https://api.stripe.com/v1/setup_intents/{intent_id}/confirm",
            data=data,
            timeout=60,
        )
        result = protocol.response_json(response, "SetupIntent confirm")
        if getattr(response, "status_code", 0) != 200:
            raise ValueError(protocol.stripe_error_detail(result) or protocol.api_error(result) or "SETUP_CONFIRM_FAILED")
        payment_method = result.get("payment_method")
        if isinstance(payment_method, dict):
            payment_method = payment_method.get("id")
        payment_method_id = str(payment_method or "")
        if not payment_method_id.startswith("pm_"):
            raise ValueError("PAYMENT_METHOD_MISSING")
        status = str(result.get("status") or "")
        if status not in {"succeeded", "processing"}:
            raise ValueError(f"SETUP_STATUS_{status or 'unknown'}")
        print(f"shop bind success pm=...{payment_method_id[-6:]} status={status}", flush=True)
        return payment_method_id
    finally:
        try:
            http.close()
        except Exception:
            pass


# Operator-facing hints for validation errors.
_ERROR_HINTS = {
    "REGION_UNSUPPORTED": "地区只支持 PH / US / EG",
    "PROTOCOL_UNSUPPORTED": "协议只支持 csoai / cslive",
    "PLAN_UNSUPPORTED": "套餐只支持 plus / pro5x / pro20x",
    "UPGRADE_PLAN_UNSUPPORTED": "升级支持 Pro 5x / Pro 20x",
    "UPGRADE_NEEDS_PAID": "该账号还不是 Plus/Pro，请直接在首页开通新套餐",
    "UPGRADE_NEEDS_PLUS": "该账号还不是 Plus/Pro，请直接在首页开通新套餐",
    "UPGRADE_ALREADY_AT_PLAN": "账号已是同档或更高套餐，无需补差价（不支持降级）",
    "CAPTCHA_TOKEN_REQUIRED": "请先完成人机验证",
    "CAPTCHA_CONTEXT_EXPIRED": "人机验证上下文已过期，请重新建单",
    "NOT_WAITING_FOR_CAPTCHA": "该任务当前不在等待人机验证",
    "UPGRADE_NEEDS_PLUS": "升级要求账号当前是 Plus（Pro 20x 官方已暂停）",
    "PRORATION_CHANGED": "差价已变化，请重新预览后再提交",
}


def quote_checkout(
    token: str,
    email: str,
    plan: str = "plus",
    protocol: str = "csoai",
    region: str = "PH",
    owner_id: str = "",
) -> dict:
    """Create the PH checkout for the selected plan/protocol, then apply the fixed US address.

    csoai/oaics -> custom (oaics) Checkout; cslive -> hosted (cs_live) Checkout.
    Only the PH low-price region has configured targets, so other regions are
    refused up front instead of producing a checkout the money gate cannot accept.
    """
    plan = str(plan or "plus").strip().lower()
    protocol = str(protocol or "csoai").strip().lower()
    region = str(region or "PH").strip().upper()
    if plan not in PLANS:
        raise ValueError("PLAN_UNSUPPORTED")
    if protocol not in PROTOCOLS:
        raise ValueError("PROTOCOL_UNSUPPORTED")
    currency = _region_currency(region)
    if not currency:
        raise ValueError("REGION_UNSUPPORTED")
    proxy = builtin_proxy(region)
    # `import ph_checkout_protocol as protocol` below rebinds this name, so
    # capture what the quote must store before that import runs.
    ui_mode = PROTOCOLS[protocol]
    protocol_key = protocol
    from checkout_link_extractor import (
        CheckoutExtractor,
        Credentials,
        ExtractorConfig,
        checkout_short_url,
        safe_close,
    )
    import ph_checkout_protocol as protocol

    config = ExtractorConfig(
        billing_country=region,
        currency=currency,
        checkout_proxy_country=region,
        update_proxy_country=region,
        checkout_proxy=proxy,
        update_proxy=proxy,
        checkout_ui_mode=ui_mode,
        plan_name=PLANS[plan],
        promo_campaign_id="",
        verify_proxy_country=False,
        align_billing_to_proxy=True,
        checkout_attempts=4,
        timeout=25.0,
        cf_retry_delay=1.0,
        live_trace_timeout=6.0,
        sentinel_timeout=30.0,
        checkout_budget_seconds=75.0,
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
    )
    extractor = CheckoutExtractor(Credentials(access_token=token), config)
    session = None
    try:
        session, checkout = extractor._create_checkout_with_retry(proxy)
        initial = checkout.get("checkout_amount_minor")
        initial_currency = str(checkout.get("currency") or "PHP")
        billing = dict(FIXED_BILLING)
        billing["email"] = email
        payload = {
            "access_token": token,
            "user_agent": config.user_agent,
            "email": email,
        }
        quote_ref = {
            "processor": checkout["processor_entity"],
            "cs_id": checkout["cs_id"],
            "device_id": extractor.device_id,
        }
        tax_state, tax_error = _submit_checkout_taxes(
            protocol, session, payload, quote_ref, billing, currency, proxy
        )
        snapshot_error = _apply_checkout_billing(
            protocol, session, payload, quote_ref, billing, proxy
        )
        # resolve_oaics_checkout 的 GET 很慢，建单这步不回读；权威总价在第 4 步刷新时核。
        amount, currency = _totals_from_tax(protocol, tax_state, initial, initial_currency)
        diag = _amount_reason(amount, currency, plan, region, initial)
        if diag.get("accepted"):
            diag["accepted_note"] = "建单即含属地税（绑卡后同样适用）"
        diag.update(
            protocol=protocol_key,
            ui_mode=ui_mode,
            checkout_kind=_session_kind(checkout["cs_id"]),
            checkout_session_id=str(checkout["cs_id"])[:14],
            taxes_amount=_round2(_major(amount, currency)),
            stored_amount=None,
            stored_currency=None,
            attempts=1,
            tax_error=tax_error[:200],
            snapshot_error=snapshot_error[:200],
            reread_error="",
        )
        print(
            f"shop quote plan={plan} region={region} protocol={protocol_key}/{ui_mode} "
            f"session={_session_kind(checkout['cs_id'])}:{str(checkout['cs_id'])[:14]} "
            f"target={diag.get('target')} sticker={diag.get('sticker')} "
            f"taxes={diag.get('taxes_amount')} stored=- amount={diag.get('observed')} "
            f"{str(currency or '').upper()} reason={diag['reason']}",
            flush=True,
        )
        if diag["reason"] != "OK":
            print(f"shop quote diag {dumps(diag, ensure_ascii=False)}", flush=True)
        cookies = {}
        try:
            cookies = {str(key): str(value) for key, value in session.cookies.get_dict().items()}
        except Exception:
            cookies = {}
        quote_id = secrets.token_hex(6)
        _QUOTES[quote_id] = {
            "access_token": token,
            "email": email,
            "user_id": owner_id,
            "created_at": time.time(),
            "account_id": "",
            "cs_id": checkout["cs_id"],
            "processor": checkout["processor_entity"],
            "proxy": proxy,
            "device_id": extractor.device_id,
            "cookies": cookies,
            "user_agent": config.user_agent,
            "amount": amount,
            "currency": currency,
            "sticker": initial,
            "plan": plan,
            "protocol": protocol_key,
            "region": region,
            "ui_mode": ui_mode,
            "amount_ok": _is_target(amount, currency, plan, region, initial),
            "amount_diag": diag,
            "short_url": checkout_short_url(
                checkout["cs_id"], region, checkout["processor_entity"]
            ),
        }
        return {
            "ok": True,
            "quote_id": quote_id,
            "checkout_session_id": checkout["cs_id"],
            "checkout_url": _QUOTES[quote_id]["short_url"],
            "initial_amount": _major(initial, initial_currency),
            "initial_currency": initial_currency.upper(),
            "amount": _major(amount, currency),
            "currency": str(currency or "").upper(),
            "amount_ok": _is_target(amount, currency, plan, region, initial),
            "plan": plan,
            "plan_label": _plan_label(plan),
            "target_amount": _plan_target(plan, region)
            if _plan_target(plan, region) is not None
            else _major(initial, currency),
            "sticker_amount": _major(initial, currency),
            "reason": diag["reason"],
            "amount_diag": diag,
            "suggested_target": diag.get("suggested_target"),
            "protocol": protocol_key,
            "region": region,
            "ui_mode": ui_mode,
            "address": billing["address"],
        }
    finally:
        if session is not None:
            safe_close(session)


def _job_public(job: dict) -> dict:
    return {
        "id": job.get("id"),
        "status": job.get("status"),
        "progress": job.get("progress") or 0,
        "stage": job.get("stage") or "",
        "message": job.get("message") or "",
        "error": job.get("error") or "",
        "result": job.get("result") or {},
    }


def _charge_user_job(user: dict, job_id: str, kind: str, meta: dict) -> tuple[bool, str]:
    """按 job_id 幂等扣积分（默认每次支付 2 分），返回 (是否成功, 错误信息)。"""
    try:
        import shop_users as users_store

        return users_store.charge_for_job(user, job_id, kind, meta)
    except Exception as exc:  # 记账失败不能放行付款，避免漏扣
        print(f"shop charge user job failed job={job_id} {type(exc).__name__}: {exc}", flush=True)
        return False, "CREDIT_CHARGE_FAILED"


def _settle_user_job(job_id: str, job: dict) -> None:
    """任务收尾：把终态写进用户支付记录，失败(error)自动退回本次消耗的积分。"""
    try:
        import shop_users as users_store

        users_store.settle_job(
            job_id,
            str(job.get("status") or ""),
            str(job.get("message") or ""),
            result=job.get("result") if isinstance(job.get("result"), dict) else {},
        )
    except Exception as exc:
        print(f"shop settle user job failed job={job_id} {type(exc).__name__}: {exc}", flush=True)



def _commit(job_id: str, quote: dict, payment_method_id: str, submit_key: str = "") -> None:
    import standalone_protocol_pay as payer

    job = _JOBS[job_id]
    print(f"shop commit start job={job_id} amount={quote.get('amount')} pm=…{payment_method_id[-6:]}", flush=True)
    plan = str(quote.get("plan") or "plus").strip().lower()
    _diag0 = quote.get("amount_diag") if isinstance(quote.get("amount_diag"), dict) else {}
    _accepted_tax = bool(quote.get("card_tax_accepted") or quote.get("amount_accepted") or _diag0.get("accepted"))
    if not _quote_amount_ok(quote) and not _accepted_tax:
        diag = quote.get("amount_diag") if isinstance(quote.get("amount_diag"), dict) else {}
        plan_key = str(quote.get("plan") or "plus").strip().lower()
        hint = str(diag.get("message") or "").strip()
        fix = ""
        if diag.get("suggested_target"):
            fix = (
                f"（建议把 {str(quote.get('region') or 'PH').upper()} 区 "
                f"{_plan_label(plan_key)} 的目标价改成 {diag['suggested_target']}，"
                f"改 .env 的 SHOP_TARGET_"
                f"{str(quote.get('region') or 'PH').upper()}_{plan_key.upper()} 后重启）"
            )
        job.update(
            status="error",
            error="PRICE_MISMATCH",
            message=(
                f"填地址后金额不是 {_quote_target_display(quote)} "
                f"{str(quote.get('currency') or '').upper()}（{_plan_label(plan)}），未提交。"
                f"当前 {_major(quote.get('amount'), quote.get('currency'))} "
                f"{str(quote.get('currency') or '').upper()}。{hint}{fix}"
            ),
            result={"amount_diag": diag},
        )
        _settle_user_job(job_id, job)
        quote["committed"] = True
        quote["access_token"] = ""
        quote["cookies"] = {}
        quote["proxy"] = ""
        if submit_key:
            _release_submit(submit_key, job_id)
        return
    snapshot = {
        "access_token": quote["access_token"],
        "email": quote["email"],
        "chatgpt_account_id": quote.get("account_id") or "",
        "checkout_session_id": quote["cs_id"],
        "processor_entity": quote["processor"],
        "short_url": quote["short_url"],
        "proxy": quote["proxy"],
        "checkout_proxy": quote["proxy"],
        "checkout_device_id": quote["device_id"],
        "session_cookies": quote["cookies"],
        "user_agent": quote["user_agent"],
        "saved_payment_method_id": payment_method_id,
        "billing_details": {**FIXED_BILLING, "email": quote["email"]},
        "preserve_checkout_identity": True,
    }
    confirmation_started = False
    try:
        job.update(stage="确认 Checkout", progress=70, message="提交 PaymentIntent")
        # 出口抖动（埃及/智利等出口慢握手会被代理掐连接）：原地重试 3 次
        for _flaky in range(3):
            try:
                prepared = payer.prepare(snapshot, [quote["proxy"]])
                break
            except Exception as _exc:
                _msg = str(_exc)
                _hit = any(_k in _msg for _k in ("SSL_ERROR", "Connection closed abruptly", "SSLError", "ReadTimeout", "ConnectTimeout", "Connection reset", "curl: (35)"))
                if not _hit or _flaky == 2:
                    raise
                job.update(stage="确认 Checkout", progress=70, message=f"上游连接抖动，正在重试（{_flaky + 1}/2）")
                print(f"shop commit RETRY_FLAKY job={job_id} try={_flaky + 1}: {_msg[:140]}", flush=True)
                time.sleep(2)
        safe = prepared.get("safe") or {}
        if not _is_target(
            safe.get("amount"),
            safe.get("currency"),
            plan,
            quote.get("region") or "PH",
            quote.get("sticker"),
        ) and not _accepted_tax:
            job.update(
                status="error",
                error="PRICE_CHANGED",
                message=f"确认前金额变为 {safe.get('amount')} {safe.get('currency')}，已停止",
            )
            return
        if _accepted_tax:
            print(
                f"shop commit allows card-tax amount {safe.get('amount')} {safe.get('currency')} "
                f"(目标 {_quote_target_display(quote)})",
                flush=True,
            )
        confirmation_started = True
        result = payer.confirm(prepared.get("prepared") or {})
        if str(result.get("status") or "") == "pi_captcha_required":
            # HAR：approve 之后 Stripe 要求 PI 级人机验证（第二个 sitekey + ekey）。
            # 前端渲染 hCaptcha，解完把 token/ekey 交回 POST /api/shop/verify/pi-captcha。
            pi = result.get("pi_challenge") if isinstance(result.get("pi_challenge"), dict) else {}
            quote["pi_challenge"] = {"prepared": prepared.get("prepared") or {}, **pi}
            job.update(
                status="pi_captcha_required",
                progress=90,
                stage="人机验证",
                message="Stripe 风控要求完成人机验证：请在页面上完成验证后继续",
                error="",
                result={
                    "flow": result.get("flow") or "",
                    "pi_challenge": {
                        "vendor": "hcaptcha",
                        "sitekey": str(pi.get("site_key") or ""),
                        # hCaptcha 必须带 PI 的 rqdata 解，才会同时给出 E1_ ekey（verify_challenge 要求）
                        "rqdata": str(pi.get("rqdata") or ""),
                        # 前端优先用 Stripe.js handleNextAction 走官方验证（challenge/ekey 由 Stripe 内部处理）
                        "stripe_client_secret": str(pi.get("client_secret") or ""),
                        "publishable_key": str((((prepared.get("prepared") or {}).get("protocol_payload") or {}).get("publishable_key")) or ((prepared.get("protocol_payload") or {}).get("publishable_key")) or prepared.get("publishable_key") or ""),
                        "payment_intent_id": str(pi.get("payment_intent_id") or ""),
                        "amount": int(pi.get("amount") or 0),
                        "currency": str(pi.get("currency") or "").upper(),
                    },
                    "subscription": {"verified": False, "plan": ""},
                },
            )
            return
        if str(result.get("status") or "") == "payment_failed":
            _decl = result.get("decline") if isinstance(result.get("decline"), dict) else {}
            job.update(
                status="error",
                error="PAYMENT_DECLINED",
                message=f"银行拒付：{_decl.get('message') or '付款被拒绝'}",
                result={"flow": result.get("flow") or "", "decline": _decl},
            )
            return
        if str(result.get("status") or "") == "captcha_required":
            captcha = result.get("captcha") if isinstance(result.get("captcha"), dict) else {}
            # 把"已准备好的付款上下文"留在 quote 里：前端解完 hCaptcha 交回 token 后再继续
            quote["captcha"] = {
                "prepared": prepared.get("prepared") or {},
                "sitekey": str(captcha.get("sitekey") or ""),
                "pageurl": str(captcha.get("pageurl") or ""),
                "setup_intent_client_secret": str(captcha.get("setup_intent_client_secret") or ""),
                "attempt": int(captcha.get("attempt") or 0),
            }
            job.update(
                status="captcha_required",
                progress=90,
                stage="人机验证",
                error="",
                message="需要完成人机验证（hCaptcha）：请在下方验证框中完成，然后点「提交验证，继续付款」",
                result={
                    "flow": result.get("flow") or "",
                    "captcha": {
                        "vendor": str(captcha.get("vendor") or "hcaptcha"),
                        "sitekey": str(captcha.get("sitekey") or ""),
                        "attempt": int(captcha.get("attempt") or 0),
                    },
                    "subscription": {"verified": False, "plan": ""},
                },
            )
            return
        if str(result.get("status") or "") == "verification_required":
            action = result.get("next_action") if isinstance(result.get("next_action"), dict) else {}
            quote["resume"] = {
                "checkout_session_id": str(result.get("checkout_session_id") or quote["cs_id"]),
                "processor_entity": str(result.get("processor_entity") or quote["processor"]),
                "publishable_key": str(result.get("stripe_publishable_key") or ""),
                "intent_type": str(result.get("intent_type") or "payment_intent"),
                "intent_client_secret": str(result.get("intent_client_secret") or ""),
                "needs_approval": bool(result.get("needs_approval")),
            }
            job.update(
                status="verification_required",
                progress=95,
                stage="等待浏览器验证",
                message="PaymentIntent 需要在浏览器完成验证，完成后点「我已完成验证，继续」",
                error="",
                result={
                    "flow": result.get("flow") or "",
                    "intent_status": "requires_action",
                    "three_ds": {
                        "type": str(action.get("type") or ""),
                        "redirect_url": str(action.get("redirect_url") or ""),
                        "publishable_key": str(result.get("stripe_publishable_key") or ""),
                        "client_secret": str(result.get("intent_client_secret") or ""),
                        "needs_sdk": bool(action.get("use_stripe_sdk")),
                    },
                    "subscription": {"verified": False, "plan": ""},
                },
            )
            return
        intent = str(result.get("intent_status") or result.get("status") or "")
        subscription = result.get("subscription") if isinstance(result.get("subscription"), dict) else {}
        job.update(
            status="ready" if result.get("status") == "success" else "pending_verification",
            progress=100,
            stage="回调验证",
            message=intent or result.get("status") or "",
            result={
                "intent_status": intent,
                "flow": result.get("flow") or "",
                "subscription": {
                    "verified": bool(subscription.get("verified")),
                    "plan": subscription.get("plan") or subscription.get("plan_type") or "",
                },
            },
        )
    except Exception as exc:
        if confirmation_started:
            job.update(
                status="pending_verification",
                error=type(exc).__name__,
                message="付款请求可能已受理，结果未知。请核对账单后由管理员处理，不要重试",
            )
        else:
            job.update(status="error", error=type(exc).__name__, message=str(exc)[:400])
    finally:
        quote["committed"] = True
        if job.get("status") != "verification_required":
            quote["access_token"] = ""
            quote["cookies"] = {}
            quote["proxy"] = ""
        print(f"shop commit done job={job_id} status={job.get('status')}", flush=True)
        _settle_user_job(job_id, job)
        if submit_key:
            _release_submit(submit_key, job_id)


BIND_ORIGIN = os.environ.get("CARD_BIND_ORIGIN", "").strip().rstrip("/")


def _call_5443(path: str, payload: dict | None = None, timeout: int = 180) -> tuple[dict, int]:
    if not BIND_ORIGIN:
        return {"ok": False, "error": "CARD_BIND_ORIGIN_NOT_CONFIGURED"}, 503
    try:
        origin = urlsplit(BIND_ORIGIN)
        host = origin.hostname
        port = origin.port
    except ValueError:
        return {"ok": False, "error": "CARD_BIND_ORIGIN_INVALID"}, 503
    if (not host or origin.username or origin.password or origin.path or origin.query or origin.fragment
            or not path.startswith("/") or path.startswith("//") or "\\" in path):
        return {"ok": False, "error": "CARD_BIND_ORIGIN_INVALID"}, 503
    if origin.scheme == "https":
        try:
            context = ssl.create_default_context(cafile=os.environ.get("CARD_BIND_CA_BUNDLE") or None)
        except (OSError, ValueError):
            return {"ok": False, "error": "CARD_BIND_CA_INVALID"}, 503
    elif origin.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"} and port:
        context = None
    else:
        return {"ok": False, "error": "CARD_BIND_TLS_REQUIRED"}, 503
    data = None if payload is None else dumps(payload).encode()
    request = Request(
        BIND_ORIGIN + path,
        data=data,
        headers={} if data is None else {"Content-Type": "application/json"},
        method="GET" if data is None else "POST",
    )
    try:
        with urlopen(request, timeout=timeout, context=context) as response:
            raw = response.read().decode("utf-8", "replace")
            status = response.status
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        status = exc.code
    except (URLError, OSError) as exc:
        print(f"call-5443 {path} transport failed: {type(exc).__name__}: {exc}", flush=True)
        return {"ok": False, "error": "CARD_BIND_UPSTREAM_UNAVAILABLE"}, 502
    print(f"call-5443 {path} -> HTTP {status} body={raw[:300]}", flush=True)
    try:
        parsed = loads(raw)
    except JSONDecodeError:
        parsed = {"ok": False, "error": "BIND_UPSTREAM_NON_JSON"}
    if not isinstance(parsed, dict):
        parsed = {"ok": False, "error": "BIND_UPSTREAM_NON_JSON"}
    return _scrub(parsed), int(status or 502)


def _client_ip() -> str:
    forwarded = str(request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "unknown")


def register(app) -> None:
    from flask import redirect, send_from_directory
    from pathlib import Path
    import shop_users as users_store

    shop_file = Path(__file__).with_name("shop.html")
    login_file = Path(__file__).with_name("login.html")
    console_file = Path(__file__).with_name("console.html")
    admin_file = Path(__file__).with_name("admin.html")

    # 客户不需要登录就能访问的接口（注册/登录类）；其余 /api/shop/* 一律要求登录
    AUTH_FREE_PATHS = {
        "/api/shop/user/register",
        "/api/shop/user/login",
        "/api/shop/user/logout",
        "/api/shop/user/session",
        "/api/shop/admin/login",
        "/api/shop/admin/session",
        "/api/shop/admin/logout",
    }
    GATED_PAGES = {"/", "/upgrade", "/upgrade/", "/console"}

    def _cookie_secure() -> bool:
        proto = str(request.headers.get("X-Forwarded-Proto") or request.scheme or "").lower()
        return proto == "https"

    def _set_session_cookie(response, token: str):
        response.set_cookie(
            users_store.USER_COOKIE,
            token,
            max_age=users_store.USER_TTL,
            httponly=True,
            samesite="Lax",
            secure=_cookie_secure(),
            path="/",
        )
        return response

    def _set_admin_cookie(response, token: str):
        response.set_cookie(
            users_store.ADMIN_COOKIE,
            token,
            max_age=users_store.ADMIN_TTL,
            httponly=True,
            samesite="Lax",
            secure=_cookie_secure(),
            path="/",
        )
        return response

    def _clear_cookie(response, name: str):
        response.delete_cookie(name, path="/")
        return response

    def _user_payload(user: dict, extra: dict | None = None) -> dict:
        data = users_store.public_user(user, extra)
        data["credits_per_payment"] = users_store.CREDITS_PER_PAYMENT
        data["ledger"] = users_store.ledger_for(user["id"], 100)
        return data

    def _admin_only():
        if users_store.admin_valid():
            return None
        return jsonify({"ok": False, "error": "ADMIN_LOGIN_REQUIRED", "message": "请先登录管理员账号"}), 403

    def _admin_action(body: dict) -> dict:
        """管理员操作用户/卡密的公共实现（管理员页与管理接口共用）。"""
        action = str(body.get("action") or "").strip()
        if action == "create_user":
            user = users_store.create_user(
                str(body.get("email") or ""),
                str(body.get("password") or ""),
                ip=_client_ip(),
                note=str(body.get("note") or ""),
                bonus=int(body.get("credits") or 0),
            )
            return {"ok": True, "user": users_store.public_user(user)}
        if action == "adjust":
            result = users_store.admin_adjust(
                str(body.get("user_id") or ""),
                int(body.get("delta") or 0),
                note=str(body.get("note") or ""),
            )
            return {"ok": True, "user": users_store.public_user(result["user"])}
        if action == "status":
            status = "disabled" if str(body.get("status")) == "disabled" else "active"
            user = users_store.update_user(str(body.get("user_id") or ""), {"status": status})
            if user is None:
                raise ValueError("USER_NOT_FOUND")
            return {"ok": True, "user": users_store.public_user(user)}
        if action == "password":
            user = users_store.update_user(str(body.get("user_id") or ""), {"password": str(body.get("password") or "")})
            if user is None:
                raise ValueError("USER_NOT_FOUND")
            return {"ok": True, "user": users_store.public_user(user)}
        if action == "note":
            user = users_store.update_user(str(body.get("user_id") or ""), {"note": str(body.get("note") or "")})
            if user is None:
                raise ValueError("USER_NOT_FOUND")
            return {"ok": True, "user": users_store.public_user(user)}
        if action == "create_codes":
            codes = users_store.create_codes(
                int(body.get("count") or 1),
                int(body.get("credits") or 0) or users_store.DEFAULT_CODE_CREDITS,
                note=str(body.get("note") or ""),
            )
            return {"ok": True, "codes": codes, "credits": int(body.get("credits") or 0) or users_store.DEFAULT_CODE_CREDITS}
        if action == "disable_code":
            ok = users_store.disable_code(str(body.get("code") or ""))
            if not ok:
                raise ValueError("CODE_NOT_DISABLEABLE")
            return {"ok": True}
        if action == "resolve_payment":
            job_id = str(body.get("job_id") or "")
            local_job = _JOBS.get(job_id)
            if local_job and local_job.get("status") == "running":
                raise ValueError("TASK_STILL_ACTIVE")
            record = users_store.resolve_payment(job_id, str(body.get("outcome") or ""))
            if local_job:
                local_job.update(status=record["status"], message="管理员已核实支付结果")
                quote = _QUOTES.get(str(local_job.get("quote_id") or ""))
                if quote:
                    quote["committed"] = True
                    quote["resume"] = {}
                    quote["access_token"] = ""
                    quote["cookies"] = {}
                    quote["proxy"] = ""
            return {"ok": True, "payment": record}
        raise ValueError("UNSUPPORTED_ACTION")

    @app.before_request
    def shop_require_login():
        """全站强制登录：/api/shop/* 与 shop 页面都必须先登录（登录/注册类接口除外）。"""
        path = request.path
        if path in AUTH_FREE_PATHS:
            return None
        # 管理员接口有自己的管理员校验，不受客户登录闸门影响
        if path.startswith("/api/shop/admin/"):
            return None
        if path.startswith("/api/shop/"):
            if users_store.user_from_cookie():
                return None
            return jsonify({
                "ok": False,
                "error": "LOGIN_REQUIRED",
                "message": "请先登录后再提交充值",
                "credits_per_payment": users_store.CREDITS_PER_PAYMENT,
            }), 401
        if path in GATED_PAGES and request.script_root in {"", "/"}:
            if users_store.user_from_cookie():
                return None
            if path == "/console":
                return redirect("/login?next=/console")
            return redirect("/login")
        return None

    def shop_index():
        script_root = request.script_root
        if script_root == "/card-link":
            from flask import render_template
            return render_template("card-flow.html")
        if script_root == "/protocol-pay":
            from flask import render_template
            return render_template("protocol-pay.html")
        return send_from_directory(shop_file.parent, shop_file.name)

    app.view_functions["index"] = shop_index

    # 在接受请求前对账，避免后台对账线程误标新启动的任务。
    try:
        changed = users_store.reconcile_stale(startup=True)
        if changed:
            print(f"shop users: {changed} 个中断任务已标记为结果未知", flush=True)
    except Exception as exc:
        print(f"shop users reconcile failed: {type(exc).__name__}: {exc}", flush=True)

    @app.get("/login")
    def shop_login_page():
        if users_store.user_from_cookie():
            target = str(request.args.get("next") or "/")
            return redirect(target if target in {"/", "/console", "/upgrade", "/upgrade/"} else "/")
        return send_from_directory(login_file.parent, login_file.name)

    @app.get("/console")
    def shop_console_page():
        return send_from_directory(console_file.parent, console_file.name)

    @app.get("/admin")
    def shop_admin_page():
        return send_from_directory(admin_file.parent, admin_file.name)

    @app.get("/api/shop/stripe-key")
    def shop_stripe_key():
        from app import CARD_BIND_PUBLISHABLE_KEY

        key = str(CARD_BIND_PUBLISHABLE_KEY or "")
        if not key.startswith("pk_"):
            return jsonify({"ok": False, "error": "STRIPE_KEY_MISSING"}), 500
        return jsonify({"ok": True, "publishable_key": key})

    @app.post("/api/shop/inspect")
    def shop_inspect():
        if _limited(f"inspect:{_client_ip()}"):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "account": _public_account(token, blob)})

    @app.post("/api/shop/quote")
    def shop_quote():
        if _limited(f"quote:{_client_ip()}", limit=4):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            _prune_shop_cache()
            if len(_QUOTES) >= MAX_QUOTES:
                return jsonify({"ok": False, "error": "TOO_MANY_PENDING_QUOTES"}), 429
            current_user = users_store.user_from_cookie()
            if not current_user:
                return jsonify({"ok": False, "error": "LOGIN_REQUIRED"}), 401
            body = _json()
            token, blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            # 建单可能因 token_revoked 刷新 AT：记住客户端原 token，第3步比对用它
            client_token = str(token)
            account = _public_account(token, blob)
            plan = str(body.get("plan") or "plus").strip().lower()
            protocol = str(body.get("protocol") or "csoai").strip().lower()
            region = str(body.get("region") or "PH").strip().upper()
            account_id = account.get("account_id") or ""
            if not account_id:
                raise ValueError("ACCOUNT_ID_MISSING")
            try:
                quoted = quote_checkout(token, account.get("email") or "", plan, protocol, region,
                                        owner_id=current_user["id"])
            except Exception as exc:
                # 旧 AT 被上游吊销（token_revoked / invalidated oauth token）：用 sessionToken 换新的再试一次。
                # 付款到账、或账号在浏览器里重新登录过，都会让旧 AT 失效。
                hint = str(exc)
                fresh = ""
                if _session_token_from_blob(blob) and any(
                    mark in hint for mark in ("token_revoked", "invalidated oauth token", "token_invalidated", "401")
                ):
                    try:
                        fresh = refresh_access_token(
                            _session_token_from_blob(blob), "", builtin_proxy(region)
                        )
                    except Exception as refresh_exc:
                        print(f"shop quote refresh token failed: {type(refresh_exc).__name__}: {refresh_exc}", flush=True)
                    if fresh:
                        print("shop quote: refreshed access token after token_revoked", flush=True)
                        token = fresh
                        quoted = quote_checkout(token, account.get("email") or "", plan, protocol, region,
                                                owner_id=current_user["id"])
                    else:
                        raise
                else:
                    raise
            stored = _QUOTES.get(quoted["quote_id"])
            if stored is not None:
                stored["account_id"] = account_id
                if client_token:
                    stored["access_token_client"] = client_token
                # 刷新 AT 需要 sessionToken：绑卡重试与付款后订阅复核都用它
                quote_session_token = _session_token_from_blob(blob)
                if quote_session_token:
                    stored["session_token"] = quote_session_token
        except ValueError as exc:
            return jsonify(
                {"ok": False, "error": str(exc), "message": _ERROR_HINTS.get(str(exc), "")}
            ), 400
        except Exception as exc:
            message = re.sub(r"(?<=://)[^/@\s]+:[^/@\s]+@", "[redacted]@", str(exc))
            return jsonify({"ok": False, "error": type(exc).__name__, "message": message[:400]}), 502
        return jsonify(quoted)

    @app.post("/api/shop/commit")
    def shop_commit():
        if _limited(f"commit:{_client_ip()}", limit=4):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            current_user = users_store.user_from_cookie()
            quote_id = str(body.get("quote_id") or "")
            quote = _quote_for_user(quote_id, current_user)
            payment_method_id = str(body.get("payment_method_id") or "").strip()
            quote_plan = str(quote.get("plan") or "plus").strip().lower()
            if not quote.get("amount_ok") and not _quote_amount_ok(quote):
                diag = quote.get("amount_diag") if isinstance(quote.get("amount_diag"), dict) else {}
                detail = str(diag.get("message") or "").strip()
                fix = (
                    f"；建议目标价 {diag['suggested_target']}"
                    if diag.get("suggested_target")
                    else ""
                )
                raise ValueError(
                    f"PRICE_MISMATCH({_plan_label(quote_plan)}): 需要 {_quote_target_display(quote)} "
                    f"{str(quote.get('currency') or '').upper()}，当前 "
                    f"{_major(quote.get('amount'), quote.get('currency'))} "
                    f"{str(quote.get('currency') or '').upper()}"
                    + (f"。{detail}" if detail else "")
                    + fix
                )
            if not re.fullmatch(r"pm_[A-Za-z0-9]+", payment_method_id):
                raise ValueError("INVALID_PAYMENT_METHOD")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        job_id = secrets.token_hex(6)
        if quote.get("committed"):
            return jsonify({
                "ok": False,
                "error": "ALREADY_COMMITTED",
                "message": "该订单已提交过（含等待支付验证的订单），如需重新付款请重新建单",
            }), 409
        account_id = str(quote.get("account_id") or "")
        quote_key = f"account:{account_id}" if account_id else f"commit:{quote_id}"
        if not _acquire_submit(quote_key, job_id, quote):
            return jsonify({
                "ok": False,
                "error": "ALREADY_SUBMITTING",
                "message": "该订单正在提交中，请勿重复点击",
            }), 409
        charged = worker_started = False
        try:
            if account_id and users_store.pending_for_account(account_id, current_user["id"]):
                return jsonify({"ok": False, "error": "PAYMENT_UNRESOLVED",
                                "message": "该账号有未核实的支付，请联系管理员核对后再提交"}), 409
            charged, charge_error = _charge_user_job(current_user or {}, job_id, "new", {
                "plan": quote_plan,
                "region": quote.get("region") or "PH",
                "protocol": quote.get("protocol") or "",
                "account_id": account_id,
                "quote_id": quote_id,
                "amount_minor": quote.get("amount"),
                "currency": quote.get("currency"),
                "status": "running",
                "message": "已扣积分，等待付款",
            })
            if not charged:
                if charge_error == "USER_DISABLED":
                    return jsonify({"ok": False, "error": "USER_DISABLED", "message": "账号已被停用，请联系管理员"}), 403
                if charge_error in {"USER_NOT_FOUND", "JOB_ID_MISSING"}:
                    return jsonify({"ok": False, "error": "LOGIN_REQUIRED", "message": "请先登录后再提交充值"}), 401
                if charge_error == "CREDIT_CHARGE_FAILED":
                    return jsonify({"ok": False, "error": "CREDIT_CHARGE_FAILED", "message": "积分扣减失败，请稍后重试"}), 500
                return jsonify({
                    "ok": False,
                    "error": "INSUFFICIENT_CREDITS",
                    "message": charge_error,
                    "credits": (current_user or {}).get("credits", 0),
                    "credits_per_payment": users_store.CREDITS_PER_PAYMENT,
                }), 402
            _JOBS[job_id] = {
                "id": job_id,
                "quote_id": quote_id,
                "created_at": time.time(),
                "status": "running",
                "progress": 65,
                "stage": "确认 Checkout",
                "message": f"金额已符合 {_plan_label(quote_plan)} 目标价，开始提交",
                "error": "",
                "result": {},
                "user_id": current_user["id"],
                "user_email": current_user.get("email", ""),
            }
            threading.Thread(
                target=_commit,
                args=(job_id, quote, payment_method_id, quote_key),
                daemon=True,
                name=f"shop-commit-{job_id}",
            ).start()
            worker_started = True
            return jsonify({"ok": True, "job": _job_public(_JOBS[job_id])}), 201
        except Exception:
            return jsonify({"ok": False, "error": "ORDER_START_FAILED"}), 503
        finally:
            if not worker_started:
                if charged:
                    quote["committed"] = True
                    _settle_user_job(job_id, {"status": "error", "message": "任务未启动"})
                else:
                    quote.pop("job_id", None)
                _release_submit(quote_key, job_id)

    @app.post("/api/shop/setup")
    def shop_setup():
        if _limited(f"setup:{_client_ip()}", limit=8):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, _blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token:
                raise ValueError("SESSION_TOKEN_MISSING")
            proxy = builtin_proxy(str(body.get("region") or "PH"))
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        payload, status = _call_5443(
            "/api/card-bind/session",
            {"access_token": token, "proxy": proxy, "proxy_pool": [proxy]},
        )
        return jsonify(payload), status

    @app.post("/api/shop/refresh")
    def shop_refresh():
        if _limited(f"refresh:{_client_ip()}", limit=8):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            quote_id = str(body.get("quote_id") or "")
            quote = _quote_for_user(quote_id, users_store.user_from_cookie())
            if quote.get("job_id") or quote.get("committed"):
                raise ValueError("ALREADY_COMMITTED")
            refreshed = refresh_quote(quote)
            payment_method_id = str(body.get("payment_method_id") or quote.get("payment_method_id") or "").strip()
            if payment_method_id:
                quote["payment_method_id"] = payment_method_id
                quote["bind_ok"] = True
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:
            message = re.sub(r"(?<=://)[^/@\s]+:[^/@\s]+@", "[redacted]@", str(exc))
            return jsonify({"ok": False, "error": type(exc).__name__, "message": message[:400]}), 502
        return jsonify(_quote_public(quote_id, refreshed, {
            "passive_captcha_sitekey": _passive_captcha_sitekey(),
            "bind_ok": bool(quote.get("bind_ok")),
            "payment_method_id": quote.get("payment_method_id") or "",
            "message": "绑卡成功" if quote.get("bind_ok") else "Checkout 已刷新",
        }))

    @app.post("/api/shop/bind-card")
    def shop_bind_card():
        """Forward PAN/expiry/CVC to 5443. Binding happens only on that host."""
        if _limited(f"bind:{_client_ip()}", limit=4):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            card = _card_parts(body.get("card") or body)
            account = _public_account(token, blob)
            quote_id = str(body.get("quote_id") or "")
            quote = _quote_for_user(quote_id, users_store.user_from_cookie()) if quote_id else None
            if quote and (quote.get("job_id") or quote.get("committed") or not hmac.compare_digest(token, str(quote.get("access_token_client") or quote.get("access_token") or ""))):
                raise ValueError("QUOTE_EXPIRED")
            region = str((quote or {}).get("region") or body.get("region") or "PH").strip().upper()
            proxy = builtin_proxy(region)
            # 绑卡走的出口/协议按付款区：菲区 oaics(custom)，其他地区 cslive(hosted)
            protocol = str(body.get("protocol") or (quote or {}).get("protocol") or "").strip().lower()
            if protocol and protocol not in PROTOCOLS:
                raise ValueError("PROTOCOL_UNSUPPORTED")
            if not protocol:
                protocol = "csoai" if region == "PH" else "cslive"
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:
            import traceback
            traceback.print_exc()
            print(f"shop bind-card failed {type(exc).__name__}: {exc}", flush=True)
            return jsonify({"ok": False, "error": type(exc).__name__, "message": str(exc)[:400]}), 502
        # 建单可能因 token_revoked 刷新过 AT：绑卡必须用刷新后的 token，否则 5443 报 AT_INVALIDATED
        bind_token = str((quote or {}).get("access_token") or token)
        payload, status = _call_5443(
            "/api/card-bind/complete",
            {
                "access_token": bind_token,
                "proxy": proxy,
                "proxy_pool": [proxy],
                "cards": [card],
            },
            timeout=240,
        )
        # AT 仍失效：用 sessionToken 换新 AT 重试一次（同一张卡、同一 quote）
        if str(payload.get("error") or "") == "AT_INVALIDATED_OR_EXPIRED" and (quote or {}).get("session_token"):
            try:
                fresh = refresh_access_token(
                    str(quote.get("session_token")), str(quote.get("device_id") or ""), proxy
                )
            except Exception as exc:
                print(f"bind-card AT refresh failed: {type(exc).__name__}: {str(exc)[:120]}", flush=True)
                fresh = ""
            if fresh:
                quote["access_token"] = fresh
                print("bind-card: refreshed access token and retrying bind", flush=True)
                payload, status = _call_5443(
                    "/api/card-bind/complete",
                    {"access_token": fresh, "proxy": proxy, "proxy_pool": [proxy], "cards": [card]},
                    timeout=240,
                )
        if status >= 400 or not payload.get("bind_ok"):
            payload = dict(payload or {})
            payload.setdefault("ok", False)
            payload.setdefault("bind_ok", False)
            return jsonify(payload), status if status >= 400 else 502
        payment_method_id = str(payload.get("payment_method_id") or "")
        print(f"shop bind ok pm=...{payment_method_id[-6:]} account={account.get('email')}", flush=True)
        extra = {
            "ok": True,
            "bind_ok": True,
            "message": "绑卡成功",
            "payment_method_id": payment_method_id,
            "region": region,
            "protocol": protocol,
            "ui_mode": PROTOCOLS.get(protocol, "custom"),
            "account": {"email": account.get("email"), "plan": account.get("plan")},
        }
        if quote is not None:
            quote["payment_method_id"] = payment_method_id
            quote["bind_ok"] = True
            # 绑卡成功立即返回：金额刷新交给前端第 4 步 /api/shop/refresh。
            # 之前在这里同步 refresh 会多花 15~20s，客户端断连时表现为“绑卡成功但页面失败”。
            extra.update(_quote_public(quote_id, quote, extra))
        return jsonify(extra)

    @app.post("/api/shop/pay")
    def shop_pay():
        return jsonify({
            "ok": False,
            "error": "LEGACY_PAYMENT_DISABLED",
            "message": "旧支付入口已停用，请重新建单后从 /api/shop/commit 提交",
        }), 410

    @app.post("/api/shop/upgrade/invoices")
    def shop_upgrade_invoices():
        """账号账单记录：判断到底扣了几笔、有没有成功（OpenAI invoice 表）。"""
        if _limited(f"upgrade-invoices:{_client_ip()}", limit=20):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, _blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            region = str(body.get("region") or "PH").strip().upper()
            device_id = str(body.get("device_id") or "").strip() or secrets.token_hex(16)
            account_id = _account_id_from_token(token)
            if not account_id:
                raise ValueError("ACCOUNT_ID_MISSING")
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            return jsonify({"ok": False, "error": str(exc), "message": _ERROR_HINTS.get(code, "")}), 400
        http = None
        try:
            http = _upgrade_http(builtin_proxy(region))
            payload = _json_or_error(
                http.get(
                    "https://chatgpt.com/backend-api/invoices",
                    params={"account_id": account_id},
                    headers=_upgrade_headers(token, account_id, device_id),
                    timeout=45,
                ),
                "INVOICES",
            )
        except Exception as exc:
            return jsonify({"ok": False, "error": type(exc).__name__, "message": str(exc)[:300]}), 502
        finally:
            _close_quiet(http)
        invoices = []
        paid_total = 0
        currency = ""
        for item in payload.get("data") or []:
            if not isinstance(item, dict):
                continue
            paid = int(item.get("amount_paid") or 0)
            paid_total += paid
            currency = currency or str(item.get("currency") or "").upper()
            description = ""
            for line in ((item.get("lines") or {}).get("data") or []):
                description = str(line.get("description") or "")[:80]
                break
            invoices.append({
                "id": str(item.get("id") or ""),
                "created": item.get("created"),
                "amount_due": _major(item.get("amount_due"), currency),
                "amount_paid": _major(paid, currency),
                "status": str(item.get("status") or ""),
                "attempt_count": item.get("attempt_count"),
                "description": description,
            })
        return jsonify({
            "ok": True,
            "account_id": account_id,
            "currency": currency,
            "paid_total": _major(paid_total, currency),
            "invoices": invoices,
        })

    @app.post("/api/shop/upgrade/cards")
    def shop_upgrade_cards():
        """列出账号已保存的支付方式，供升级页选择付款卡。"""
        if _limited(f"upgrade-cards:{_client_ip()}", limit=30):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, _blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            region = str(body.get("region") or "PH").strip().upper()
            device_id = str(body.get("device_id") or "").strip() or secrets.token_hex(16)
            account_id = _account_id_from_token(token)
            if not account_id:
                raise ValueError("ACCOUNT_ID_MISSING")
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            return jsonify({"ok": False, "error": str(exc), "message": _ERROR_HINTS.get(code, "")}), 400
        http = None
        try:
            http = _upgrade_http(builtin_proxy(region))
            payload = _json_or_error(
                http.get(
                    "https://chatgpt.com/backend-api/payments/payment_methods",
                    params={"account_id": account_id},
                    headers=_upgrade_headers(token, account_id, device_id),
                    timeout=40,
                ),
                "PAYMENT_METHODS",
            )
        except Exception as exc:
            return jsonify({"ok": False, "error": type(exc).__name__, "message": str(exc)[:300]}), 502
        finally:
            _close_quiet(http)
        default_id = str(payload.get("default_payment_method_id") or "")
        cards = []
        for item in payload.get("payment_methods") or []:
            if not isinstance(item, dict):
                continue
            pm_id = str(item.get("id") or "")
            if not pm_id.startswith("pm_"):
                continue
            card = item.get("card") if isinstance(item.get("card"), dict) else {}
            cards.append({
                "id": pm_id,
                "brand": str(card.get("brand") or ""),
                "last4": str(card.get("last4") or ""),
                "exp_month": card.get("exp_month"),
                "exp_year": card.get("exp_year"),
                "wallet": card.get("wallet") or "",
                "type": str(item.get("type") or ""),
                "is_default": pm_id == default_id,
            })
        return jsonify({
            "ok": True,
            "account_id": account_id,
            "region": region,
            "device_id": device_id,
            "default_payment_method_id": default_id,
            "cards": cards,
        })

    @app.post("/api/shop/upgrade/subscription")
    def shop_upgrade_subscription():
        """升级页第一部分：查当前订阅状态（只读）。"""
        if _limited(f"upgrade-sub:{_client_ip()}", limit=20):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            region = str(body.get("region") or "PH").strip().upper()
            device_id = str(body.get("device_id") or "").strip() or secrets.token_hex(16)
            account_id = _account_id_from_token(token)
            if not account_id:
                raise ValueError("ACCOUNT_ID_MISSING")
            original_token = token
            # 升级/开通成功后旧 AT 会失效：这里用 sessionToken 自动刷新，页面后续步骤直接用新 AT
            state, token = read_subscription_with_refresh(
                token, account_id, device_id, builtin_proxy(region),
                session_token=_session_token_from_blob(blob))
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            return jsonify({"ok": False, "error": str(exc), "message": _ERROR_HINTS.get(code, "")}), 400
        except Exception as exc:
            message = re.sub(r"(?<=://)[^/@\s]+:[^/@\s]+@", "[redacted]@", str(exc))
            return jsonify({"ok": False, "error": type(exc).__name__, "message": message[:400]}), 502
        return jsonify({
            "ok": True,
            "account_id": account_id,
            "device_id": device_id,
            "region": region,
            "subscription": state,
            "can_upgrade": _is_paid_plan(state) and not _already_at_or_above(state, "pro20x"),
            "upgrade_targets": sorted(UPGRADE_PLANS.keys()),
            **({"access_token_fresh": token} if token != original_token else {}),
        })

    @app.get("/upgrade")
    @app.get("/upgrade/")
    def shop_upgrade_page():
        from flask import send_from_directory
        from pathlib import Path as _Path

        page = _Path(__file__).with_name("upgrade.html")
        return send_from_directory(page.parent, page.name)

    # ------------------------------------------------------------ 用户体系接口

    @app.post("/api/shop/user/register")
    def shop_user_register():
        if _limited(f"user-register:{_client_ip()}", limit=5):
            return jsonify({"ok": False, "error": "RATE_LIMIT", "message": "注册过于频繁，请稍后再试"}), 429
        try:
            body = _json()
            user = users_store.create_user(
                str(body.get("email") or ""),
                str(body.get("password") or ""),
                ip=_client_ip(),
            )
        except ValueError as exc:
            hints = {
                "EMAIL_INVALID": "邮箱格式不正确",
                "EMAIL_EXISTS": "该邮箱已注册，请直接登录",
                "PASSWORD_TOO_SHORT": "密码至少 8 位",
            }
            return jsonify({"ok": False, "error": str(exc), "message": hints.get(str(exc), "")}), 409 if str(exc) == "EMAIL_EXISTS" else 400
        response = jsonify({"ok": True, "user": _user_payload(user)})
        return _set_session_cookie(response, users_store.user_token(user["id"])), 201

    @app.post("/api/shop/user/login")
    def shop_user_login():
        if _limited(f"user-login:{_client_ip()}", limit=10):
            return jsonify({"ok": False, "error": "RATE_LIMIT", "message": "登录尝试过多，请稍后再试"}), 429
        try:
            body = _json()
        except ValueError:
            return jsonify({"ok": False, "error": "JSON_REQUIRED"}), 400
        email = users_store.normalize_email(body.get("email"))
        password = str(body.get("password") or "")
        user = users_store.find_by_email(email)
        if not user or not users_store.verify_password(password, user["password_salt"], user["password_hash"]):
            return jsonify({"ok": False, "error": "INVALID_CREDENTIALS", "message": "邮箱或密码不正确"}), 401
        if user.get("status") != "active":
            return jsonify({"ok": False, "error": "USER_DISABLED", "message": "账号已被停用，请联系管理员"}), 403
        user = users_store.touch_login(user["id"], _client_ip()) or user
        response = jsonify({"ok": True, "user": _user_payload(user)})
        return _set_session_cookie(response, users_store.user_token(user["id"]))

    @app.post("/api/shop/user/logout")
    def shop_user_logout():
        return _clear_cookie(jsonify({"ok": True}), users_store.USER_COOKIE)

    @app.get("/api/shop/user/session")
    def shop_user_session():
        user = users_store.user_from_cookie()
        if not user:
            return jsonify({"ok": False, "error": "LOGIN_REQUIRED", "credits_per_payment": users_store.CREDITS_PER_PAYMENT}), 401
        return jsonify({"ok": True, "user": _user_payload(user), "credits_per_payment": users_store.CREDITS_PER_PAYMENT})

    @app.post("/api/shop/user/redeem")
    def shop_user_redeem():
        if _limited(f"user-redeem:{_client_ip()}", limit=20):
            return jsonify({"ok": False, "error": "RATE_LIMIT", "message": "操作过于频繁，请稍后再试"}), 429
        user = users_store.user_from_cookie()
        if not user:
            return jsonify({"ok": False, "error": "LOGIN_REQUIRED", "message": "请先登录"}), 401
        try:
            body = _json()
        except ValueError:
            return jsonify({"ok": False, "error": "JSON_REQUIRED"}), 400
        try:
            result = users_store.redeem_code(user, str(body.get("code") or ""))
        except ValueError as exc:
            hints = {
                "CODE_REQUIRED": "请输入卡密",
                "CODE_NOT_FOUND": "卡密不存在",
                "CODE_USED": "卡密已被使用",
                "CODE_DISABLED": "卡密已停用",
                "USER_NOT_FOUND": "用户不存在",
            }
            return jsonify({"ok": False, "error": str(exc), "message": hints.get(str(exc), "兑换失败")}), 400
        return jsonify({
            "ok": True,
            "added": result["added"],
            "balance": result["balance"],
            "user": _user_payload(result["user"]),
        })

    @app.get("/api/shop/user/records")
    def shop_user_records():
        user = users_store.user_from_cookie()
        if not user:
            return jsonify({"ok": False, "error": "LOGIN_REQUIRED"}), 401
        try:
            limit, offset = _history_page(50, 200)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        totals = users_store.user_totals(user["id"])
        payments = users_store.payments_for(user["id"], limit + offset)[offset:offset + limit]
        ledger = users_store.ledger_for(user["id"], limit + offset)[offset:offset + limit]
        return jsonify({
            "ok": True,
            "user": users_store.public_user(user),
            "credits_per_payment": users_store.CREDITS_PER_PAYMENT,
            "payments": payments,
            "ledger": ledger,
            "totals": totals,
            "page": {
                "limit": limit,
                "offset": offset,
                "total_payments": totals["task_count"],
                "total_ledger": totals["ledger_count"],
            },
            "summary": {
                "total": totals["task_count"],
                "success": totals["success"],
                "failed": totals["failed"],
                "running": totals["running"],
                "charged": totals["charged"],
                "refunded": totals["refunded"],
                "redeemed": totals["redeemed"],
            },
        })

    # ------------------------------------------------------------ 管理员接口

    @app.post("/api/shop/admin/login")
    def shop_admin_login():
        if _limited(f"admin-login:{_client_ip()}", limit=8):
            return jsonify({"ok": False, "error": "RATE_LIMIT", "message": "尝试过多，请稍后再试"}), 429
        try:
            body = _json()
        except ValueError:
            return jsonify({"ok": False, "error": "JSON_REQUIRED"}), 400
        password = str(body.get("password") or "")
        expected = users_store.admin_password()
        if not password or not hmac.compare_digest(password, expected):
            return jsonify({"ok": False, "error": "INVALID_CREDENTIALS", "message": "管理员密码不正确"}), 401
        response = jsonify({"ok": True})
        return _set_admin_cookie(response, users_store.admin_token())

    @app.post("/api/shop/admin/logout")
    def shop_admin_logout():
        return _clear_cookie(jsonify({"ok": True}), users_store.ADMIN_COOKIE)

    @app.get("/api/shop/admin/session")
    def shop_admin_session():
        if not users_store.admin_valid():
            return jsonify({"ok": False, "error": "ADMIN_LOGIN_REQUIRED"}), 401
        return jsonify({"ok": True})

    @app.get("/api/shop/admin/overview")
    def shop_admin_overview():
        denied = _admin_only()
        if denied:
            return denied
        try:
            limit, offset = _history_page(300, 1000)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        keyword = users_store.normalize_email(request.args.get("q") or "")
        rows = users_store.users()
        payments = users_store.all_payments(limit + offset)[offset:offset + limit]
        ledger = users_store.all_ledger(limit + offset)[offset:offset + limit]
        users_payload = []
        for user in rows:
            if keyword and keyword not in user["email"] and user["id"] != keyword:
                continue
            totals = users_store.user_totals(user["id"])
            users_payload.append(users_store.public_user(user, {
                "task_count": totals["task_count"],
                "task_success": totals["success"],
                "task_failed": totals["failed"],
                "charged_credits": totals["charged"],
                "refunded_credits": totals["refunded"],
                "redeemed_credits": totals["redeemed"],
                "adjusted_credits": totals["adjusted"],
            }))
        users_payload.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        stats = users_store.stats()
        return jsonify({
            "ok": True,
            "credits_per_payment": users_store.CREDITS_PER_PAYMENT,
            "users": users_payload,
            "payments": payments,
            "ledger": ledger,
            "codes": users_store.codes(200),
            "stats": stats,
            "page": {
                "limit": limit,
                "offset": offset,
                "total_payments": stats["payments"],
                "total_ledger": stats["ledger_count"],
            },
            "admin_password_source": users_store.admin_password_source(),
        })

    @app.post("/api/shop/admin/user")
    def shop_admin_user():
        if _limited(f"admin-user:{_client_ip()}", limit=60):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        denied = _admin_only()
        if denied:
            return denied
        try:
            body = _json()
        except ValueError:
            return jsonify({"ok": False, "error": "JSON_REQUIRED"}), 400
        try:
            return jsonify(_admin_action(body))
        except ValueError as exc:
            hints = {
                "USER_NOT_FOUND": "用户不存在",
                "BALANCE_TOO_LOW": "扣分后余额不能为负",
                "DELTA_REQUIRED": "请填写积分变动数量",
                "EMAIL_EXISTS": "该邮箱已注册",
                "EMAIL_INVALID": "邮箱格式不正确",
                "PASSWORD_TOO_SHORT": "密码至少 8 位",
                "CODE_NOT_DISABLEABLE": "卡密已使用或不存在，无法停用",
                "UNSUPPORTED_ACTION": "不支持的操作",
            }
            return jsonify({"ok": False, "error": str(exc), "message": hints.get(str(exc), "操作失败")}), 400

    @app.post("/api/shop/upgrade/preview")
    def shop_upgrade_preview():
        """Plus -> Pro 5x 补差价预览（只读）。"""
        if _limited(f"upgrade-preview:{_client_ip()}", limit=8):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, _blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            plan = str(body.get("plan") or "").strip().lower()
            region = str(body.get("region") or "PH").strip().upper()
            account = _public_account(token, _blob)
            if not account.get("paid"):
                # 免费账号不该走到这里：Pro 档要按"新开通"下单（上游对已付账号才要补差价）
                raise ValueError("UPGRADE_NEEDS_PAID")
            payload = upgrade_preview(token, plan, region, str(body.get("device_id") or ""),
                                      session_token=_session_token_from_blob(_blob))
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            return jsonify({"ok": False, "error": str(exc), "message": _ERROR_HINTS.get(code, "")}), 400
        except Exception as exc:
            message = re.sub(r"(?<=://)[^/@\s]+:[^/@\s]+@", "[redacted]@", str(exc))
            return jsonify({"ok": False, "error": type(exc).__name__, "message": message[:400]}), 502
        return jsonify(payload)

    @app.post("/api/shop/upgrade/commit")
    def shop_upgrade_commit():
        """提交升级：切默认卡 -> 复核差价 -> subscriptions/update（扣差价）。"""
        if _limited(f"upgrade:{_client_ip()}", limit=4):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, _blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            plan = str(body.get("plan") or "").strip().lower()
            plan_name = _upgrade_target(plan)
            region = str(body.get("region") or "PH").strip().upper()
            account = _public_account(token, _blob)
            # 付费判定延后到"未核实支付"检查之后再执行，避免抢掉 PAYMENT_UNRESOLVED
            upgrade_allowed = bool(account.get("paid"))

            proxy = builtin_proxy(region)
            device_id = str(body.get("device_id") or "").strip() or secrets.token_hex(16)
            session_token = _session_token_from_blob(_blob)
            use_default_card = bool(body.get("use_default_card"))
            payment_method_id = str(body.get("payment_method_id") or "").strip()
            if use_default_card:
                payment_method_id = ""
            elif not re.fullmatch(r"pm_[A-Za-z0-9]+", payment_method_id):
                raise ValueError("INVALID_PAYMENT_METHOD")
            amount_minor = int(body.get("amount_minor") or 0)
            if amount_minor <= 0:
                raise ValueError("AMOUNT_REQUIRED")
            account_id = _account_id_from_token(token)
            if not account_id:
                raise ValueError("ACCOUNT_ID_MISSING")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        job_id = secrets.token_hex(6)
        upgrade_key = f"account:{account_id}"
        if not _acquire_submit(upgrade_key, job_id):
            return jsonify({
                "ok": False,
                "error": "ALREADY_SUBMITTING",
                "message": "该账号已有升级任务在提交中，请勿重复点击",
            }), 409
        charged = worker_started = False
        try:
            current_user = users_store.user_from_cookie()
            if users_store.pending_for_account(account_id, (current_user or {}).get("id", "")):
                return jsonify({"ok": False, "error": "PAYMENT_UNRESOLVED",
                                "message": "该账号有未核实的支付，请联系管理员核对后再提交"}), 409
            if not upgrade_allowed:
                # 免费账号不该走到这里：Pro 档要按"新开通"下单（上游对已付账号才要补差价）
                return jsonify({"ok": False, "error": "UPGRADE_NEEDS_PAID",
                                "message": _ERROR_HINTS.get("UPGRADE_NEEDS_PAID", "")}), 400
            charged, charge_error = _charge_user_job(current_user or {}, job_id, "upgrade", {
                "plan": plan,
                "region": region,
                "protocol": "upgrade",
                "account_id": account_id,
                "amount_minor": amount_minor,
                "currency": "PHP",
                "status": "running",
                "message": "已扣积分，等待提交差价",
            })
            if not charged:
                if charge_error == "USER_DISABLED":
                    return jsonify({"ok": False, "error": "USER_DISABLED", "message": "账号已被停用，请联系管理员"}), 403
                if charge_error in {"USER_NOT_FOUND", "JOB_ID_MISSING"}:
                    return jsonify({"ok": False, "error": "LOGIN_REQUIRED", "message": "请先登录后再提交升级"}), 401
                if charge_error == "CREDIT_CHARGE_FAILED":
                    return jsonify({"ok": False, "error": "CREDIT_CHARGE_FAILED", "message": "积分扣减失败，请稍后重试"}), 500
                return jsonify({
                    "ok": False,
                    "error": "INSUFFICIENT_CREDITS",
                    "message": charge_error,
                    "credits": (current_user or {}).get("credits", 0),
                    "credits_per_payment": users_store.CREDITS_PER_PAYMENT,
                }), 402
            _JOBS[job_id] = {
                "id": job_id,
                "created_at": time.time(),
                "status": "running",
                "progress": 72,
                "stage": "切换默认卡",
                "message": f"{_plan_label(plan)} 升级：准备提交差价 {_major(amount_minor, 'PHP')}",
                "error": "",
                "result": {},
                "user_id": current_user["id"],
                "user_email": current_user.get("email", ""),
            }
            threading.Thread(
                target=_run_upgrade,
                args=(
                    job_id,
                    {
                        "access_token": token,
                        "account_id": account_id,
                        "device_id": device_id,
                        "proxy": proxy,
                        "payment_method_id": payment_method_id,
                        "use_default_card": use_default_card,
                        "plan": plan,
                        "plan_name": plan_name,
                        "amount_minor": amount_minor,
                        "region": region,
                        "submit_key": upgrade_key,
                        # 升级成功后旧 AT 会失效：验证阶段用 sessionToken 刷新，避免"到账了却读不到订阅"
                        "session_token": session_token,
                    },
                ),
                daemon=True,
                name=f"shop-upgrade-{job_id}",
            ).start()
            worker_started = True
            return jsonify({"ok": True, "job": _job_public(_JOBS[job_id])}), 201
        except Exception:
            return jsonify({"ok": False, "error": "ORDER_START_FAILED"}), 503
        finally:
            if not worker_started:
                if charged:
                    _settle_user_job(job_id, {"status": "error", "message": "任务未启动"})
                _release_submit(upgrade_key, job_id)

    @app.post("/api/shop/upgrade/cancel-pending")
    def shop_upgrade_cancel_pending():
        """清掉上次失败留下的待处理升级 PaymentIntent。"""
        if _limited(f"upgrade-cancel:{_client_ip()}", limit=8):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            token, _blob = _session_blob(body.get("session") or body.get("access_token"))
            if not token or token.count(".") < 2:
                raise ValueError("SESSION_TOKEN_MISSING")
            account_id = _account_id_from_token(token)
            if not account_id:
                raise ValueError("ACCOUNT_ID_MISSING")
            intent_id = str(body.get("payment_intent_id") or "").strip()
            if not re.fullmatch(r"pi_[A-Za-z0-9]+", intent_id):
                raise ValueError("INVALID_PAYMENT_INTENT")
            region = str(body.get("region") or "PH").strip().upper()
            device_id = str(body.get("device_id") or "").strip() or secrets.token_hex(16)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        http = None
        try:
            http = _upgrade_http(builtin_proxy(region))
            payload = _json_or_error(
                http.post(
                    "https://chatgpt.com/backend-api/subscriptions/update/cancel_pending",
                    json={"account_id": account_id, "expected_payment_intent_id": intent_id},
                    headers=_upgrade_headers(token, account_id, device_id),
                    timeout=60,
                ),
                "CANCEL_PENDING",
            )
        except Exception as exc:
            return jsonify({"ok": False, "error": type(exc).__name__, "message": str(exc)[:300]}), 502
        finally:
            _close_quiet(http)
        return jsonify({"ok": True, "result": payload})

    @app.get("/api/shop/probe/<probe_id>")
    def shop_probe(probe_id: str):
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", str(probe_id or "")):
            return jsonify({"ok": False, "error": "INVALID_PROBE"}), 400
        payload, status = _call_5443(f"/api/card-bind/key-probe/{probe_id}")
        return jsonify(payload), status

    @app.get("/api/shop/jobs/<job_id>")
    def shop_job(job_id: str):
        local = _JOBS.get(str(job_id or ""))
        user = users_store.user_from_cookie()
        if not local or not user or local.get("user_id") != user.get("id"):
            return jsonify({"ok": False, "error": "TASK_NOT_FOUND"}), 404
        return jsonify({"ok": True, "job": _job_public(local)})


    def _shop_identity(quote: dict):
        import ph_checkout_protocol as protocol

        http = protocol.build_identity_http(
            protocol.normalize_proxy(quote["proxy"]), quote.get("user_agent") or ""
        )
        protocol.install_cookies(http, dict(quote.get("cookies") or {}), quote["device_id"])
        return http

    def _shop_payload(quote: dict) -> dict:
        return {
            "access_token": quote["access_token"],
            "chatgpt_account_id": quote.get("account_id") or "",
            "email": quote.get("email") or "",
            "short_url": quote.get("short_url") or "",
            "session_cookies": quote.get("cookies") or {},
            "user_agent": quote.get("user_agent") or "",
            "checkout_session_id": quote["cs_id"],
            "processor_entity": quote["processor"],
            "session_token": str(quote.get("session_token") or ""),
            "proxy": str(quote.get("proxy") or ""),
        }

    def _paid_checkout_state(quote: dict, resume: dict) -> str:
        """Fallback probe when the intent client_secret is unavailable (hosted cs_live)."""
        import ph_checkout_protocol as protocol

        http = _shop_identity(quote)
        try:
            state = protocol.resolve_oaics_checkout(
                http,
                _shop_payload(quote),
                str(resume.get("processor_entity") or quote["processor"]),
                str(resume.get("checkout_session_id") or quote["cs_id"]),
                quote["device_id"],
            )
        finally:
            try:
                http.close()
            except Exception:
                pass
        return str(state.get("payment_status") or state.get("status") or "").lower()

    def _verify_plus(quote: dict) -> dict:
        import ph_checkout_protocol as protocol

        http = _shop_identity(quote)
        try:
            return protocol.verify_subscription_state(
                http,
                _shop_payload(quote),
                quote["processor"],
                quote["cs_id"],
                quote["device_id"],
            )
        finally:
            try:
                http.close()
            except Exception:
                pass

    def _approve_after_verification(quote: dict, resume: dict) -> None:
        import ph_checkout_protocol as protocol

        http = _shop_identity(quote)
        try:
            protocol.approve_oaics_checkout(
                http,
                _shop_payload(quote),
                str(resume.get("processor_entity") or quote["processor"]),
                str(resume.get("checkout_session_id") or quote["cs_id"]),
                quote["device_id"],
                quote["device_id"],
                quote["proxy"],
            )
        finally:
            try:
                http.close()
            except Exception:
                pass

    def _resume_after_verification(job_id: str, quote: dict) -> None:
        import ph_checkout_protocol as protocol

        job = _JOBS[job_id]
        resume = dict(quote.get("resume") or {})
        try:
            job.update(stage="核对验证结果", progress=96, message="正在查询 PaymentIntent 状态")
            status = ""
            intent_status = ""
            if resume.get("intent_client_secret"):
                result = protocol.run(
                    {
                        "mode": "resume",
                        "checkout_session_id": resume.get("checkout_session_id") or quote["cs_id"],
                        "stripe_publishable_key": resume.get("publishable_key") or "",
                        "intent_type": resume.get("intent_type") or "payment_intent",
                        "intent_client_secret": resume["intent_client_secret"],
                        "proxy": quote["proxy"],
                        "session_cookies": dict(quote.get("cookies") or {}),
                        "checkout_device_id": quote["device_id"],
                        "user_agent": quote.get("user_agent") or "",
                        "email": quote.get("email") or "",
                        "chatgpt_account_id": quote.get("account_id") or "",
                        "short_url": quote.get("short_url") or "",
                        "access_token": quote["access_token"],
                    }
                )
                status = str(result.get("status") or "")
                intent_status = str(result.get("intent_status") or "")
                if status == "verification_required":
                    job.update(
                        status="verification_required",
                        progress=95,
                        stage="等待浏览器验证",
                        message="尚未检测到验证完成，请完成银行验证后再次继续",
                    )
                    return
            else:
                state = _paid_checkout_state(quote, resume)
                intent_status = state
                if state not in {"paid", "complete", "succeeded", "processing"}:
                    job.update(
                        status="verification_required",
                        progress=95,
                        stage="等待浏览器验证",
                        message=f"Checkout 状态仍为 {state or 'unknown'}，请完成验证后再次继续",
                    )
                    return
            if resume.get("needs_approval"):
                job.update(stage="确认 Checkout", progress=97, message="验证完成，提交 Checkout 确认")
                try:
                    _approve_after_verification(quote, resume)
                except Exception as exc:
                    job.update(stage="回调验证", progress=98, message=f"Checkout 确认异常 {type(exc).__name__}")
            job.update(stage="回调验证", progress=99, message="正在核对 Plus 订阅")
            subscription = _verify_plus(quote)
            verified = bool(subscription.get("verified"))
            job.update(
                status="ready" if verified else "pending_verification",
                progress=100,
                stage="回调验证",
                message=intent_status or status or "",
                error="",
                result={
                    "intent_status": intent_status or status,
                    "flow": "browser_verification",
                    "subscription": {
                        "verified": verified,
                        "plan": subscription.get("plan") or subscription.get("plan_type") or "",
                    },
                },
            )
        except Exception as exc:
            job.update(
                status="pending_verification",
                error=type(exc).__name__,
                message="验证后的付款状态暂不可确认。请核对账单后由管理员处理，不要重试",
            )
        finally:
            _settle_user_job(job_id, job)
            if job.get("status") != "verification_required":
                quote["resume"] = {}
                quote["access_token"] = ""
                quote["cookies"] = {}
                quote["proxy"] = ""


    def _resume_after_pi_stripe(job_id: str, quote: dict) -> None:
        """Stripe.js 已在浏览器完成 PI 验证：服务端只回读状态并落定。"""
        job = _JOBS[job_id]
        ctx = dict(quote.get("pi_challenge") or {})
        prepared = dict(ctx.get("prepared") or {})
        pk = str(((prepared.get("protocol_payload") or {}).get("publishable_key")) or prepared.get("publishable_key") or "")
        try:
            import standalone_protocol_pay as payer

            pp = dict(prepared.get("protocol_payload") or {})
            if not pp:
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            pp["pi_challenge"] = {k: v for k, v in ctx.items() if k != "prepared"}
            result = payer.recheck_cs_live(pp)
            status_now = str(result.get("status") or "")
            if status_now == "pi_captcha_required":
                pi = result.get("pi_challenge") if isinstance(result.get("pi_challenge"), dict) else {}
                _attempt = int(ctx.get("attempt") or 0) + 1
                quote["pi_challenge"] = {"prepared": prepared, **pi, "attempt": _attempt}
                job.update(status="pi_captcha_required", progress=90, error="",
                           message=f"验证还没生效（第 {_attempt} 次）：请再完成一次 Stripe 验证",
                           result={"flow": result.get("flow") or "",
                                   "pi_challenge": {
                                       "vendor": "hcaptcha",
                                       "sitekey": str(pi.get("site_key") or ""),
                                       "rqdata": str(pi.get("rqdata") or ""),
                                       "stripe_client_secret": str(pi.get("client_secret") or ""),
                                       "publishable_key": pk,
                                       "payment_intent_id": str(pi.get("payment_intent_id") or ""),
                                       "amount": int(pi.get("amount") or 0),
                                       "currency": str(pi.get("currency") or "").upper(),
                                   },
                                   "subscription": {"verified": False, "plan": ""}})
                return
            if status_now == "payment_failed":
                _decl = result.get("decline") if isinstance(result.get("decline"), dict) else {}
                job.update(status="error", error="PAYMENT_DECLINED",
                           message=f"银行拒付：{_decl.get('message') or '付款被拒绝'}",
                           result={"flow": result.get("flow") or "", "decline": _decl})
                return
            subscription = result.get("subscription") if isinstance(result.get("subscription"), dict) else {}
            job.update(
                status="ready" if status_now == "success" else "pending_verification",
                progress=100, stage="回调验证",
                message="支付完成" if status_now == "success" else "已提交，套餐状态待确认", error="",
                result={"intent_status": "succeeded" if status_now == "success" else status_now,
                        "flow": result.get("flow") or "",
                        "subscription": {"verified": bool(subscription.get("verified")),
                                         "plan": subscription.get("plan") or subscription.get("plan_type") or ""}},
            )
        except Exception as exc:
            job.update(status="pending_verification", error=type(exc).__name__,
                       message="验证结果未知，请核对账单后由管理员处理")
        finally:
            if str(job.get("status") or "") != "pi_captcha_required":
                quote["committed"] = True
                quote["pi_challenge"] = {}
                quote["access_token"] = ""
                quote["cookies"] = ""
                quote["proxy"] = ""
            print(f"shop pi-stripe resume done job={job_id} status={job.get('status')}", flush=True)
            _settle_user_job(job_id, job)


    def _resume_after_pi_captcha(job_id: str, quote: dict, token: str, ekey: str) -> None:
        """前端解完 PI 级 hCaptcha（Stripe 第二个 sitekey）后继续付款。"""
        job = _JOBS[job_id]
        ctx = dict(quote.get("pi_challenge") or {})
        prepared = dict(ctx.get("prepared") or {})
        try:
            import standalone_protocol_pay as payer

            pp = dict(prepared.get("protocol_payload") or {})
            if not pp:
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            pp["pi_challenge"] = {k: v for k, v in ctx.items() if k != "prepared"}
            job.update(stage="人机验证", progress=94, message="已收到验证结果，正在提交", error="")
            result = payer.verify_cs_live_challenge(pp, token, ekey)
            status_now = str(result.get("status") or "")
            if status_now == "pi_captcha_required":
                # 挑战是一次性的：verify 失败后旧挑战已消费（上游报 no valid challenge）。
                # 重跑一遍 confirm → approve → GET，让上游发一张新的挑战。
                try:
                    retry_pp = dict(pp)
                    retry_pp.pop("passive_captcha_token", None)
                    retry_pp.pop("pi_challenge", None)
                    emit_retry = payer.confirm({"protocol_payload": retry_pp})
                    if isinstance(emit_retry, dict) and emit_retry.get("status"):
                        result = emit_retry
                        status_now = str(result.get("status") or "")
                        print(f"shop pi-captcha re-confirm for fresh challenge -> {status_now}", flush=True)
                except Exception as exc:
                    print(f"shop pi-captcha re-confirm failed: {type(exc).__name__}: {exc}", flush=True)
            if status_now == "pi_captcha_required":
                pi = result.get("pi_challenge") if isinstance(result.get("pi_challenge"), dict) else {}
                _attempt = int(result.get("attempt") or pi.get("attempt") or 1)
                quote["pi_challenge"] = {"prepared": prepared, **pi, "attempt": _attempt}
                job.update(
                    status="pi_captcha_required",
                    progress=90,
                    error="",
                    message=f"人机验证未通过（第 {_attempt} 次）：请再解一次验证，然后点提交",
                    result={
                        "flow": result.get("flow") or "",
                        "pi_challenge": {
                            "vendor": "hcaptcha",
                            "sitekey": str(pi.get("site_key") or ""),

                            # hCaptcha 必须带 PI 的 rqdata 解，才会给出 E1_ ekey

                            "rqdata": str(pi.get("rqdata") or ""),
                        # 前端优先用 Stripe.js handleNextAction 走官方验证（challenge/ekey 由 Stripe 内部处理）
                        "stripe_client_secret": str(pi.get("client_secret") or ""),
                        "publishable_key": str((((prepared.get("prepared") or {}).get("protocol_payload") or {}).get("publishable_key")) or ((prepared.get("protocol_payload") or {}).get("publishable_key")) or prepared.get("publishable_key") or ""),
                            "payment_intent_id": str(pi.get("payment_intent_id") or ""),
                            "amount": int(pi.get("amount") or 0),
                            "currency": str(pi.get("currency") or "").upper(),
                        },
                        "subscription": {"verified": False, "plan": ""},
                    },
                )
                return
            if status_now == "payment_failed":
                _decl = result.get("decline") if isinstance(result.get("decline"), dict) else {}
                job.update(
                    status="error",
                    error="PAYMENT_DECLINED",
                    message=f"银行拒付：{_decl.get('message') or '付款被拒绝'}",
                    result={"flow": result.get("flow") or "", "decline": _decl},
                )
                return
            subscription = result.get("subscription") if isinstance(result.get("subscription"), dict) else {}
            job.update(
                status="ready" if status_now == "success" else "pending_verification",
                progress=100,
                stage="回调验证",
                message="支付完成" if status_now == "success" else "验证已提交，套餐状态待确认",
                error="",
                result={
                    "intent_status": "succeeded" if status_now == "success" else status_now,
                    "flow": result.get("flow") or "",
                    "subscription": {
                        "verified": bool(subscription.get("verified")),
                        "plan": subscription.get("plan") or subscription.get("plan_type") or "",
                    },
                },
            )
        except Exception as exc:
            job.update(status="pending_verification", error=type(exc).__name__,
                       message="验证已提交，结果未知，请核对账单后由管理员处理")
        finally:
            if str(job.get("status") or "") != "pi_captcha_required":
                quote["committed"] = True
                quote["pi_challenge"] = {}
                quote["access_token"] = ""
                quote["cookies"] = {}
                quote["proxy"] = ""
            print(f"shop pi-captcha resume done job={job_id} status={job.get('status')}", flush=True)
            _settle_user_job(job_id, job)

    def _resume_after_captcha(job_id: str, quote: dict, captcha_token: str) -> None:
        """前端解完 hCaptcha 后：带 token 重新走一遍 cs_live confirm。"""
        job = _JOBS[job_id]
        ctx = dict(quote.get("captcha") or {})
        prepared = dict(ctx.get("prepared") or {})
        try:
            import standalone_protocol_pay as payer

            pp = dict(prepared.get("protocol_payload") or {})
            if not pp:
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            pp["passive_captcha_token"] = str(captcha_token or "").strip()
            try:
                pp["captcha_attempts"] = int(ctx.get("attempt") or 0)
            except (TypeError, ValueError):
                pp["captcha_attempts"] = 0
            job.update(stage="人机验证", progress=92, message="已收到验证结果，正在继续付款", error="")
            result = payer.confirm({"protocol_payload": pp})
            status_now = str(result.get("status") or "")
            if status_now == "captcha_required":
                captcha = result.get("captcha") if isinstance(result.get("captcha"), dict) else {}
                attempt = int(captcha.get("attempt") or (int(ctx.get("attempt") or 0) + 1))
                ctx.update({
                    "sitekey": str(captcha.get("sitekey") or ctx.get("sitekey") or ""),
                    "pageurl": str(captcha.get("pageurl") or ctx.get("pageurl") or ""),
                    "setup_intent_client_secret": str(captcha.get("setup_intent_client_secret") or ""),
                    "attempt": attempt,
                })
                quote["captcha"] = ctx
                job.update(
                    status="captcha_required",
                    progress=90,
                    error="",
                    message="人机验证未通过或需要重试：请重新完成验证后再提交",
                    result={
                        "flow": result.get("flow") or "",
                        "captcha": {
                            "vendor": str(captcha.get("vendor") or "hcaptcha"),
                            "sitekey": str(captcha.get("sitekey") or ctx.get("sitekey") or ""),
                            "attempt": attempt,
                        },
                        "subscription": {"verified": False, "plan": ""},
                    },
                )
                return
            if status_now == "verification_required":
                action = result.get("next_action") if isinstance(result.get("next_action"), dict) else {}
                quote["resume"] = {
                    "checkout_session_id": str(result.get("checkout_session_id") or quote["cs_id"]),
                    "processor_entity": str(result.get("processor_entity") or quote["processor"]),
                    "publishable_key": str(result.get("stripe_publishable_key") or ""),
                    "intent_type": str(result.get("intent_type") or "payment_intent"),
                    "intent_client_secret": str(result.get("intent_client_secret") or ""),
                    "needs_approval": bool(result.get("needs_approval")),
                }
                job.update(
                    status="verification_required",
                    progress=95,
                    stage="等待浏览器验证",
                    message="人机验证已过，PaymentIntent 还需在浏览器完成验证",
                    error="",
                    result={
                        "flow": result.get("flow") or "",
                        "intent_status": "requires_action",
                        "three_ds": {
                            "type": str(action.get("type") or ""),
                            "redirect_url": str(action.get("redirect_url") or ""),
                            "publishable_key": str(result.get("stripe_publishable_key") or ""),
                            "client_secret": str(result.get("intent_client_secret") or ""),
                            "needs_sdk": bool(action.get("use_stripe_sdk")),
                        },
                        "subscription": {"verified": False, "plan": ""},
                    },
                )
                return
            intent = str(result.get("intent_status") or result.get("status") or "")
            subscription = result.get("subscription") if isinstance(result.get("subscription"), dict) else {}
            job.update(
                status="ready" if result.get("status") == "success" else "pending_verification",
                progress=100,
                stage="回调验证",
                message=intent or result.get("status") or "",
                result={
                    "intent_status": intent,
                    "flow": result.get("flow") or "",
                    "captcha": {"vendor": "hcaptcha", "sitekey": str(ctx.get("sitekey") or ""), "verified": True},
                    "subscription": {
                        "verified": bool(subscription.get("verified")),
                        "plan": subscription.get("plan") or subscription.get("plan_type") or "",
                    },
                },
            )
            quote["captcha"] = {}
        except Exception as exc:
            detail = str(exc)[:400]
            code = type(exc).__name__
            head = detail.split(":", 1)[0]
            if isinstance(exc, ValueError) and head and (head.isupper() or "_" in head):
                code = head
            job.update(
                status="pending_verification",
                error=code,
                message="人机验证后的付款结果未知（可能已受理）：请核对账单，切勿重复付款",
            )
            print(f"captcha resume failed job={job_id} {code}: {detail[:200]}", flush=True)
        finally:
            _settle_user_job(job_id, job)
            print(f"captcha resume done job={job_id} status={job.get('status')}", flush=True)

    @app.get("/api/shop/captcha/pending")
    def shop_captcha_pending():
        """查当前用户在等待人机验证的订单（刷新页面/换标签页后能继续验证）。"""
        user = users_store.user_from_cookie()
        if not user:
            return jsonify({"ok": False, "error": "LOGIN_REQUIRED"}), 401
        newest = None
        with _GUARD_LOCK:
            for job in _JOBS.values():
                if str(job.get("status") or "") != "captcha_required":
                    continue
                if job.get("user_id") != user.get("id"):
                    continue
                if not (job.get("quote_id") or ""):
                    continue
                if newest is None or float(job.get("created_at") or 0) > float(newest.get("created_at") or 0):
                    newest = job
            snapshot = dict(newest) if newest else None
        if not snapshot:
            return jsonify({"ok": True, "job": None})
        quote = _QUOTES.get(str(snapshot.get("quote_id") or "")) or {}
        captcha = quote.get("captcha") if isinstance(quote.get("captcha"), dict) else {}
        result = snapshot.get("result") if isinstance(snapshot.get("result"), dict) else {}
        result_captcha = result.get("captcha") if isinstance(result.get("captcha"), dict) else {}
        return jsonify({
            "ok": True,
            "job": {
                "id": snapshot.get("id"),
                "quote_id": snapshot.get("quote_id"),
                "sitekey": str(captcha.get("sitekey") or result_captcha.get("sitekey") or ""),
                "attempt": int(captcha.get("attempt") or result_captcha.get("attempt") or 0),
                "created_at": snapshot.get("created_at"),
                "message": str(snapshot.get("message") or ""),
            },
        })

    @app.post("/api/shop/verify/pi-stripe-done")
    def shop_verify_pi_stripe_done():
        """浏览器用 Stripe.js（handleNextAction）完成 PI 验证后调用：只回读状态落定任务。"""
        if _limited(f"pi-stripe:{_client_ip()}", limit=15):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            job_id = str(body.get("job_id") or "")
            job = _JOBS.get(job_id)
            user = users_store.user_from_cookie()
            if job is None or not user or job.get("user_id") != user.get("id"):
                raise ValueError("JOB_EXPIRED")
            quote_id = str(body.get("quote_id") or "")
            if not quote_id or job.get("quote_id") != quote_id:
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            quote = _quote_for_user(quote_id, user, verification=True)
            if not (quote.get("pi_challenge") or {}).get("prepared"):
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        with _GUARD_LOCK:
            if str(job.get("status") or "") not in {"pi_captcha_required", "running"}:
                return jsonify({"ok": False, "error": "NOT_WAITING_FOR_CAPTCHA"}), 409
            job.update(status="running", stage="人机验证", message="浏览器验证完成，正在回读结果", error="", updated_at=time.time())
        threading.Thread(target=_resume_after_pi_stripe, args=(job_id, quote), daemon=True).start()
        return jsonify({"ok": True, "job": _job_public(job)}), 202

    @app.post("/api/shop/verify/pi-captcha")
    def shop_verify_pi_captcha():
        """提交浏览器解出的 PI 级 hCaptcha（token + ekey），继续 cs_live 付款。"""
        if _limited(f"pi-captcha:{_client_ip()}", limit=15):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            job_id = str(body.get("job_id") or "")
            token = str(body.get("token") or body.get("captcha_token") or "").strip()
            ekey = str(body.get("ekey") or body.get("captcha_ekey") or "").strip()
            job = _JOBS.get(job_id)
            user = users_store.user_from_cookie()
            if job is None or not user or job.get("user_id") != user.get("id"):
                raise ValueError("JOB_EXPIRED")
            quote_id = str(body.get("quote_id") or "")
            if not quote_id or job.get("quote_id") != quote_id:
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            quote = _quote_for_user(quote_id, user, verification=True)
            if not (quote.get("pi_challenge") or {}).get("prepared"):
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            if not token:
                raise ValueError("CAPTCHA_TOKEN_REQUIRED")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        with _GUARD_LOCK:
            if str(job.get("status") or "") != "pi_captcha_required":
                return jsonify({"ok": False, "error": "NOT_WAITING_FOR_CAPTCHA"}), 409
            job.update(status="running", stage="人机验证", message="已收到验证，正在提交", error="", updated_at=time.time())
        threading.Thread(target=_resume_after_pi_captcha, args=(job_id, quote, token, ekey), daemon=True).start()
        return jsonify({"ok": True, "job": _job_public(job)}), 202

    @app.post("/api/shop/verify/captcha")
    def shop_verify_captcha():
        """提交浏览器解出的人机验证 token，继续 cs_live 付款。"""
        if _limited(f"captcha:{_client_ip()}", limit=15):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            job_id = str(body.get("job_id") or "")
            captcha_token = str(body.get("captcha_token") or "").strip()
            job = _JOBS.get(job_id)
            user = users_store.user_from_cookie()
            if job is None or not user or job.get("user_id") != user.get("id"):
                raise ValueError("JOB_EXPIRED")
            quote_id = str(body.get("quote_id") or "")
            if not quote_id or job.get("quote_id") != quote_id:
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            quote = _quote_for_user(quote_id, user, verification=True)
            if not (quote.get("captcha") or {}).get("prepared"):
                raise ValueError("CAPTCHA_CONTEXT_EXPIRED")
            if not captcha_token:
                raise ValueError("CAPTCHA_TOKEN_REQUIRED")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        with _GUARD_LOCK:
            if str(job.get("status") or "") != "captcha_required":
                return jsonify({"ok": False, "error": "NOT_WAITING_FOR_CAPTCHA"}), 409
            job.update(status="running", stage="人机验证", message="已收到验证，正在继续付款", error="", updated_at=time.time())
        try:
            threading.Thread(
                target=_resume_after_captcha,
                args=(job_id, quote, captcha_token),
                daemon=True,
                name=f"shop-captcha-{job_id}",
            ).start()
        except Exception:
            with _GUARD_LOCK:
                job.update(status="captcha_required", error="THREAD_START_FAILED",
                           message="验证任务未启动，请重试或联系管理员核实付款", updated_at=time.time())
            return jsonify({"ok": False, "error": "THREAD_START_FAILED"}), 503
        return jsonify({"ok": True, "job": _job_public(job)})

    @app.post("/api/shop/verify/continue")
    def shop_verify_continue():
        """Resume a commit job paused on PaymentIntent browser verification."""
        if _limited(f"verify:{_client_ip()}", limit=15):
            return jsonify({"ok": False, "error": "RATE_LIMIT"}), 429
        try:
            body = _json()
            job_id = str(body.get("job_id") or "")
            job = _JOBS.get(job_id)
            user = users_store.user_from_cookie()
            if job is None or not user or job.get("user_id") != user.get("id"):
                raise ValueError("JOB_EXPIRED")
            quote_id = str(body.get("quote_id") or "")
            if not quote_id or job.get("quote_id") != quote_id:
                raise ValueError("VERIFICATION_CONTEXT_EXPIRED")
            quote = _quote_for_user(quote_id, user, verification=True)
            if quote.get("job_id") != job_id or not quote.get("resume"):
                raise ValueError("VERIFICATION_CONTEXT_EXPIRED")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        with _GUARD_LOCK:
            if str(job.get("status") or "") != "verification_required":
                return jsonify({"ok": False, "error": "NOT_WAITING_FOR_VERIFICATION"}), 409
            job.update(
                status="running",
                stage="核对验证结果",
                message="已收到验证完成，正在确认",
                error="",
                updated_at=time.time(),
            )
        try:
            threading.Thread(
                target=_resume_after_verification,
                args=(job_id, quote),
                daemon=True,
                name=f"shop-verify-{job_id}",
            ).start()
        except Exception:
            with _GUARD_LOCK:
                job.update(
                    status="verification_required",
                    error="THREAD_START_FAILED",
                    message="验证任务未启动，请稍后继续验证或联系管理员核实付款",
                    updated_at=time.time(),
                )
            return jsonify({"ok": False, "error": "THREAD_START_FAILED"}), 503
        return jsonify({"ok": True, "job": _job_public(job)})



def _scrub(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if "proxy" in lowered or lowered in {"access_token", "authorization"}:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = _scrub(item)
        return cleaned
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str) and "://" in value and "@" in value:
        return "[redacted-url]"
    return value


