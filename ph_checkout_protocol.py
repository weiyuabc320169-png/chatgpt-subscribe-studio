#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import json
import os
import pathlib
import random
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from curl_ca_bundle import curl_session_kwargs


PAY153_ROOT = Path("/opt/pay153")
if str(PAY153_ROOT) not in sys.path:
    sys.path.insert(0, str(PAY153_ROOT))

import stripe_checkout as sc  # noqa: E402
from app import sentinel_headers  # noqa: E402
from provider_checkout import _runtime_meta, default_billing  # noqa: E402
from ph_short_extractor import (  # noqa: E402
    DEFAULT_CLIENT_BUILD,
    DEFAULT_CLIENT_VERSION,
    DEFAULT_USER_AGENT,
)


SHORT_RE = re.compile(
    r"^https://chatgpt\.com/checkout/(?P<processor>openai_ie|openai_llc)/(?P<session>(?:oaics_|cs_)[A-Za-z0-9_-]{12,})"
)


def event(kind: str, **payload: Any) -> None:
    print(json.dumps({"type": kind, **payload}, ensure_ascii=True), flush=True)


def log(message: str, level: str = "info") -> None:
    event("log", level=level, message=str(message or ""))


def normalize_proxy(raw: str) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    if "://" in value:
        return value
    parts = value.split(":")
    if len(parts) == 4:
        host, port, username, password = parts
        return f"http://{username}:{password}@{host}:{port}"
    if len(parts) == 2:
        return f"http://{value}"
    return value


def build_identity_http(proxy: str, user_agent: str) -> Any:
    from curl_cffi.requests import Session as CffiSession

    ua = str(user_agent or DEFAULT_USER_AGENT)
    impersonate = "firefox144" if "Firefox/144" in ua else "chrome136"
    http = CffiSession(impersonate=impersonate, **curl_session_kwargs())
    try:
        http.trust_env = False
    except Exception:
        pass
    if proxy:
        http.proxies = {"http": proxy, "https": proxy}
    return http


def build_stripe_http(proxy: str, user_agent: str) -> Any:
    ua = str(user_agent or DEFAULT_USER_AGENT)
    impersonate = "firefox144" if "Firefox/144" in ua else "chrome136"
    return sc.build_http(proxy or None, impersonate=impersonate)


def install_cookies(http: Any, cookies: dict[str, Any], did: str) -> None:
    for name, value in dict(cookies or {}).items():
        if not str(name).strip() or not str(value):
            continue
        try:
            http.cookies.set(str(name), str(value), domain="chatgpt.com")
        except Exception:
            try:
                http.cookies.set(str(name), str(value))
            except Exception:
                pass
    try:
        http.cookies.set("oai-did", did, domain="chatgpt.com")
    except Exception:
        pass


def cookie_header(http: Any) -> str:
    try:
        return "; ".join(
            f"{name}={value}"
            for name, value in http.cookies.get_dict().items()
            if str(name).strip() and str(value)
        )
    except Exception:
        return ""


def card_parts(raw: dict[str, Any]) -> dict[str, str]:
    number = re.sub(r"\D", "", str(raw.get("number") or ""))
    month = re.sub(r"\D", "", str(raw.get("exp_month") or raw.get("month") or ""))
    year = re.sub(r"\D", "", str(raw.get("exp_year") or raw.get("year") or ""))
    cvc = re.sub(r"\D", "", str(raw.get("cvc") or raw.get("cvv") or ""))
    if len(year) == 2:
        year = "20" + year
    if not (12 <= len(number) <= 19 and 1 <= int(month or 0) <= 12 and len(year) == 4 and 3 <= len(cvc) <= 4):
        raise ValueError("card fields are incomplete")
    return {"number": number, "exp_month": str(int(month)), "exp_year": year, "cvc": cvc}


def chatgpt_headers(
    payload: dict[str, Any],
    device_id: str,
    processor: str,
    session_id: str,
    path: str,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    # HAR: /subscriptions uses surface referer; checkout paths use checkout URL.
    if "subscriptions" in str(path or "") or "accounts/check" in str(path or ""):
        referer = "https://chatgpt.com/?surface=work"
    else:
        referer = f"https://chatgpt.com/checkout/{processor}/{session_id}"
    headers = {
        "Authorization": f"Bearer {str(payload.get('access_token') or '').strip()}",
        "Accept": "*/*",
        "Origin": "https://chatgpt.com",
        "Referer": referer,
        "OAI-Device-Id": device_id,
        "OAI-Language": "en-US",
        "User-Agent": str(payload.get("user_agent") or DEFAULT_USER_AGENT),
        "Accept-Language": "en-US,en;q=0.9",
        "OAI-Client-Version": DEFAULT_CLIENT_VERSION,
        "OAI-Client-Build-Number": DEFAULT_CLIENT_BUILD,
        "x-openai-target-path": path,
        "x-openai-target-route": path,
    }
    checkout_trace_id = str(payload.get("checkout_chatgpt_session_id") or "").strip()
    if checkout_trace_id:
        headers["OAI-Session-Id"] = checkout_trace_id
    account_id = str(payload.get("chatgpt_account_id") or payload.get("account_id") or "").strip()
    if account_id:
        headers["ChatGPT-Account-Id"] = account_id
    if extra:
        headers.update(extra)
    return headers


def response_json(response: Any, label: str) -> dict[str, Any]:
    text = str(getattr(response, "text", "") or "")
    try:
        data = response.json() or {}
    except Exception as exc:
        raise RuntimeError(f"{label} returned non-JSON HTTP {getattr(response, 'status_code', '?')}: {text[:400]}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{label} returned an invalid response")
    return data


def api_error(data: dict[str, Any]) -> str:
    error = data.get("error")
    if isinstance(error, dict):
        return str(error.get("message") or error.get("code") or error.get("type") or "")
    return str(error or data.get("detail") or data.get("message") or "")


def _checkout_string(data: Any, keys: tuple[str, ...], prefix: str = "") -> str:
    """Find a checkout scalar through shallow provider response wrappers."""
    stack: list[tuple[Any, int]] = [(data, 0)]
    visited: set[int] = set()
    while stack and len(visited) < 5000:
        current, depth = stack.pop()
        if not isinstance(current, (dict, list)):
            continue
        identity = id(current)
        if identity in visited:
            continue
        visited.add(identity)
        if isinstance(current, dict):
            for key in keys:
                value = current.get(key)
                if isinstance(value, str) and value.strip() and (not prefix or value.startswith(prefix)):
                    return value.strip()
            if depth < 32:
                stack.extend((value, depth + 1) for value in reversed(list(current.values())))
        elif depth < 32:
            stack.extend((value, depth + 1) for value in reversed(current))
    return ""


def _checkout_methods(data: Any) -> list[str]:
    stack: list[tuple[Any, int]] = [(data, 0)]
    visited: set[int] = set()
    while stack and len(visited) < 5000:
        current, depth = stack.pop()
        if not isinstance(current, (dict, list)):
            continue
        identity = id(current)
        if identity in visited:
            continue
        visited.add(identity)
        if isinstance(current, dict):
            methods = current.get("payment_method_types") or current.get("paymentMethodTypes")
            if isinstance(methods, list):
                values = [str(item).lower().strip() for item in methods if str(item).strip()]
                if values:
                    return values
            if depth < 32:
                stack.extend((value, depth + 1) for value in reversed(list(current.values())))
        elif depth < 32:
            stack.extend((value, depth + 1) for value in reversed(current))
    return []


def stripe_error_detail(data: dict[str, Any]) -> str:
    error = data.get("error") if isinstance(data.get("error"), dict) else {}
    intent = error.get("payment_intent") or error.get("setup_intent") or {}
    last_error = intent.get("last_payment_error") or intent.get("last_setup_error") or {}
    parts: list[str] = []
    for label, value in (
        ("message", error.get("message") or last_error.get("message")),
        ("code", error.get("code") or last_error.get("code")),
        ("decline_code", error.get("decline_code") or last_error.get("decline_code")),
        ("network_decline_code", error.get("network_decline_code") or last_error.get("network_decline_code")),
        ("advice_code", error.get("advice_code") or last_error.get("advice_code")),
    ):
        text = str(value or "").strip()
        if text and f"{label}={text}" not in parts:
            parts.append(f"{label}={text}")
    return "; ".join(parts) or api_error(data)


def _is_cs_session(session_id: str) -> bool:
    value = str(session_id or "").strip()
    return value.startswith("cs_")


def _is_oaics_session(session_id: str) -> bool:
    value = str(session_id or "").strip()
    return value.startswith("oaics_")


def currency_to_country(currency: str) -> str:
    cur = str(currency or "").strip().lower()
    return {
        "usd": "US",
        "php": "PH",
        "eur": "IE",
        "gbp": "GB",
        "try": "TR",
        "mxn": "MX",
        "sgd": "SG",
        "cad": "CA",
        "aud": "AU",
        "jpy": "JP",
    }.get(cur, "US")


# HAR-confirmed custom Checkout (cs_live) Stripe version string.
STRIPE_CHECKOUT_VERSION = (
    "2025-03-31.basil; checkout_server_update_beta=v1; checkout_manual_approval_preview=v1"
)


def _normalize_checkout_state(data: Any, session_id: str) -> dict[str, Any]:
    """Flatten provider wrappers and expose top-level fields for the pay pipeline."""
    state: dict[str, Any] = dict(data) if isinstance(data, dict) else {"raw": data}
    nested = state.get("data")
    if isinstance(nested, dict):
        # Preserve original `data` for callers/tests while exposing scalars on top.
        for key, value in nested.items():
            state.setdefault(key, value)

    resolved_id = _checkout_string(
        state,
        ("checkout_session_id", "checkoutSessionId", "session_id", "sessionId", "id"),
        prefix=("cs_", "oaics_"),
    )
    pk = _checkout_string(
        state,
        ("publishable_key", "publishableKey", "stripe_publishable_key", "public_key"),
        "pk_",
    )
    # Only accept real Customer Session secrets (cuss_secret_*), never SetupIntent secrets.
    customer_secret = _checkout_string(
        state,
        ("customer_session_client_secret", "customerSessionClientSecret", "client_secret"),
        "cuss_secret_",
    )
    if not customer_secret:
        nested_session = state.get("customer_session") if isinstance(state.get("customer_session"), dict) else {}
        nested_secret = str(
            nested_session.get("client_secret")
            or nested_session.get("customer_session_client_secret")
            or nested_session.get("secret")
            or ""
        ).strip()
        if nested_secret.startswith("cuss_secret_"):
            customer_secret = nested_secret
    # Deep scan: provider wrappers sometimes bury cuss_secret under arbitrary keys.
    if not customer_secret:
        stack: list[Any] = [state]
        seen: set[int] = set()
        while stack and len(seen) < 400:
            current = stack.pop()
            ident = id(current)
            if ident in seen:
                continue
            seen.add(ident)
            if isinstance(current, str) and current.startswith("cuss_secret_"):
                customer_secret = current
                break
            if isinstance(current, dict):
                stack.extend(current.values())
            elif isinstance(current, list):
                stack.extend(current)
    methods = _checkout_methods(state)
    methods = [str(item).lower().strip() for item in methods if str(item).strip()]

    return {
        "state": state,
        "resolved_id": resolved_id,
        "publishable_key": pk,
        "customer_secret": customer_secret,
        "methods": methods,
    }


def resolve_oaics_checkout(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
) -> dict[str, Any]:
    """Resolve checkout context for both oaics_* and cs_* (cs_live) sessions.

    cs_* / custom Stripe Checkout often has no Customer Session secret; protocol
    payment must still proceed with publishable_key + card PaymentMethod + confirm.
    """
    path = f"/backend-api/payments/checkout/{processor}/{session_id}"
    response = http.get(
        f"https://chatgpt.com{path}",
        headers=chatgpt_headers(payload, device_id, processor, session_id, path),
        timeout=45,
    )
    data = response_json(response, "Checkout")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(
            f"Checkout HTTP {getattr(response, 'status_code', '?')}: "
            f"{api_error(data) or str(data)[:300]}"
        )

    parsed = _normalize_checkout_state(data, session_id)
    state = parsed["state"]
    resolved_id = str(parsed["resolved_id"] or "")
    pk = str(parsed["publishable_key"] or "")
    customer_secret = str(parsed["customer_secret"] or "")
    methods = list(parsed["methods"] or [])
    is_cs = _is_cs_session(session_id) or _is_cs_session(resolved_id)

    missing: list[str] = []
    if not resolved_id:
        missing.append("checkout_session_id")
    elif resolved_id != session_id:
        missing.append("checkout_session_id_match")
    if not pk:
        missing.append("publishable_key")
    # NOTE: customer_session_client_secret (cuss_secret_*) is no longer hard-required.
    # Classic OAICS Elements needed it; modern ChatGPT checkouts (oaics_* and cs_*)
    # often omit it. Saved-card protocol pay uses ConfirmationToken + PaymentMethod
    # and only needs publishable_key (same path as cs_live custom Checkout).
    if missing:
        kind = "CS_CHECKOUT_INCOMPLETE" if is_cs else "OAICS_CHECKOUT_INCOMPLETE"
        raise RuntimeError(f"{kind}: missing=" + ",".join(missing))

    # Defaults when provider omits method lists.
    if not methods:
        methods = ["card"]
    if "card" not in methods:
        raise RuntimeError(f"Checkout does not expose card; methods={methods}")

    sid = resolved_id or session_id
    state["checkout_session_id"] = sid
    state["publishable_key"] = pk
    state["payment_method_types"] = methods
    if customer_secret:
        state["customer_session_client_secret"] = customer_secret
    else:
        state.pop("customer_session_client_secret", None)
    if _is_cs_session(sid) or is_cs:
        state["checkout_kind"] = "stripe_cs"
    elif _is_oaics_session(sid):
        state["checkout_kind"] = "oaics" if customer_secret else "oaics_no_cuss"
    else:
        state["checkout_kind"] = "unknown"
    return state


def oaics_total(state: dict[str, Any]) -> tuple[int, str]:
    checkout_state = state.get("checkout_state") if isinstance(state.get("checkout_state"), dict) else {}
    total = checkout_state.get("total") if isinstance(checkout_state.get("total"), dict) else {}
    final_total = total.get("total") if isinstance(total.get("total"), dict) else {}
    amount = final_total.get("minorUnitsAmount")
    currency = str(checkout_state.get("currency") or "").lower()

    if amount is None:
        # cs_live / custom Checkout may expose totals under alternate shapes.
        for key in ("minorUnitsAmount", "amount_total", "amount_due", "due", "amount"):
            value = state.get(key)
            if value is None and isinstance(state.get("total_summary"), dict):
                value = state["total_summary"].get(key)
            if value is None and isinstance(state.get("invoice"), dict):
                value = state["invoice"].get(key)
            if value is not None:
                try:
                    amount = int(value)
                    break
                except (TypeError, ValueError):
                    pass
    if amount is None:
        amount = 0

    if not currency:
        currency = str(
            state.get("currency")
            or (state.get("total_summary") or {}).get("currency")
            or (state.get("invoice") or {}).get("currency")
            or "usd"
        ).lower()
    return int(amount), currency


def fetch_deferred_elements(
    http: Any,
    state: dict[str, Any],
    session_id: str,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    pk = str(state.get("publishable_key") or "")
    amount, currency = oaics_total(state)
    methods = [str(item).lower() for item in (state.get("payment_method_types") or [])] or ["card"]
    stripe_js_id = str(uuid.uuid4())
    customer_session = str(state.get("customer_session_client_secret") or "").strip()
    params: dict[str, Any] = {
        "client_betas[0]": "custom_checkout_server_updates_1",
        "client_betas[1]": "custom_checkout_manual_approval_1",
        "deferred_intent[mode]": "subscription",
        "deferred_intent[amount]": str(amount),
        "deferred_intent[currency]": currency,
        "currency": currency,
        "key": pk,
        "elements_init_source": "stripe.elements",
        "referrer_host": "chatgpt.com",
        "stripe_js_id": stripe_js_id,
        "locale": "en-PH",
        "type": "deferred_intent",
    }
    # Only attach Customer Session when provider actually returned one (oaics).
    # cs_live confirmations work without it; sending empty/invalid secrets breaks Elements.
    if customer_session.startswith("cuss_secret_"):
        params["customer_session_client_secret"] = customer_session
    # Official custom Checkout keeps mode=subscription even when amount=0.
    # The zero-due branch later becomes a SetupIntent, but Elements is still
    # initialized as a subscription with an explicit zero amount.
    params["deferred_intent[setup_future_usage]"] = "off_session"
    for index, method in enumerate(methods):
        params[f"deferred_intent[payment_method_types][{index}]"] = method
    response = http.get(
        f"{sc.STRIPE_API}/v1/elements/sessions",
        params=params,
        headers={
            "User-Agent": str(user_agent or DEFAULT_USER_AGENT),
            "Accept": "application/json",
            "Authorization": f"Bearer {pk}",
            "Origin": "https://js.stripe.com",
            "Referer": "https://js.stripe.com/",
        },
        timeout=45,
    )
    data = response_json(response, "Stripe Elements session")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(f"Stripe Elements session HTTP {getattr(response, 'status_code', '?')}: {api_error(data) or str(data)[:300]}")
    elements_session_id = str(data.get("session_id") or "")
    config_id = str(data.get("config_id") or "")
    if not elements_session_id:
        raise RuntimeError("Stripe Elements session did not return session_id")
    def find_customer_id(value: Any) -> str:
        if isinstance(value, str) and value.startswith("cus_"):
            return value
        if isinstance(value, dict):
            for child in value.values():
                found = find_customer_id(child)
                if found:
                    return found
        elif isinstance(value, list):
            for child in value:
                found = find_customer_id(child)
                if found:
                    return found
        return ""
    customer_id = find_customer_id(data.get("customer")) or find_customer_id(data)
    customer_payload = data.get("customer") if isinstance(data.get("customer"), dict) else {}
    customer_session = customer_payload.get("customer_session") if isinstance(customer_payload.get("customer_session"), dict) else {}
    customer_session_api_key = str(customer_session.get("api_key") or "")
    customer_payment_method_ids: list[str] = []

    def collect_pm_ids(value: Any, depth: int = 0) -> None:
        if depth > 10:
            return
        if isinstance(value, str) and value.startswith("pm_") and value not in customer_payment_method_ids:
            customer_payment_method_ids.append(value)
            return
        if isinstance(value, dict):
            maybe_id = str(value.get("id") or "")
            if maybe_id.startswith("pm_") and maybe_id not in customer_payment_method_ids:
                customer_payment_method_ids.append(maybe_id)
            for child in value.values():
                collect_pm_ids(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                collect_pm_ids(child, depth + 1)

    for item in customer_payload.get("payment_methods") or []:
        if isinstance(item, dict):
            payment_method_id = str(item.get("id") or "")
            if payment_method_id.startswith("pm_") and payment_method_id not in customer_payment_method_ids:
                customer_payment_method_ids.append(payment_method_id)
    # Elements payloads bury saved cards under several nested shapes when a
    # Customer Session is attached; deep-scan as a fallback.
    if not customer_payment_method_ids:
        collect_pm_ids(data)
    return {
        "elements_session_id": elements_session_id,
        "elements_session_config_id": config_id,
        "config_id": config_id,
        "stripe_js_id": stripe_js_id,
        "currency": currency,
        "checkout_amount": amount,
        "payment_method_types": methods,
        "runtime_version": sc.DEFAULT_STRIPE_RUNTIME_VERSION,
        "customer_session_client_secret": str(state.get("customer_session_client_secret") or ""),
        "customer_id": customer_id,
        "customer_session_api_key": customer_session_api_key,
        "customer_payment_method_ids": customer_payment_method_ids,
    }


def submit_checkout_taxes(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    billing: dict[str, Any],
    currency: str,
    proxy: str = "",
) -> dict[str, Any]:
    address = dict(billing.get("address") or {})
    clean_address = {
        "country": str(address.get("country") or "PH").upper(),
        "line1": str(address.get("line1") or ""),
        "line2": str(address.get("line2") or ""),
        "city": str(address.get("city") or ""),
        "state": str(address.get("state") or ""),
        "postal_code": str(address.get("postal_code") or ""),
    }
    path = "/backend-api/payments/checkout/taxes"
    billing_country = str(clean_address.get("country") or currency_to_country(currency) or "US").upper()
    sentinel = asyncio.run(
        sentinel_headers(
            proxy,
            "checkout_session_approval",
            device_id,
            device_id,
            cookie_header=cookie_header(http),
            user_agent=str(payload.get("user_agent") or DEFAULT_USER_AGENT),
            page_url=f"https://chatgpt.com/checkout/{processor}/{session_id}",
        )
    )
    response = http.post(
        f"https://chatgpt.com{path}",
        json={
            "checkout_session_id": session_id,
            "checkout_email": str(billing.get("email") or ""),
            "billing_country": billing_country,
            "billing_name": str(billing.get("name") or ""),
            "currency": str(currency or "USD").upper(),
            "tax_id": None,
            "processor_entity": processor,
            "billing_address": clean_address,
        },
        headers=chatgpt_headers(
            payload, device_id, processor, session_id, path,
            {"Content-Type": "application/json", **sentinel},
        ),
        timeout=50,
    )
    result = response_json(response, "OpenAI Checkout taxes")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(
            f"OpenAI Checkout taxes HTTP {getattr(response, 'status_code', '?')}: "
            f"{api_error(result) or str(result)[:350]}"
        )
    checkout = result.get("checkout_session")
    return checkout if isinstance(checkout, dict) else {}


def snapshot_billing(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    billing: dict[str, Any],
    proxy: str = "",
) -> None:
    address = billing.get("address") or {}
    body = {
        "snapshot": {
            "billing_address": {
                "name": billing.get("name", ""),
                "address": {
                    "line1": address.get("line1", ""),
                    "line2": address.get("line2", ""),
                    "city": address.get("city", ""),
                    "country": address.get("country", "PH"),
                    "postal_code": address.get("postal_code", ""),
                    "state": address.get("state", ""),
                },
            }
        }
    }
    path = "/backend-api/payments/checkout/snapshot"
    try:
        sentinel = asyncio.run(
            sentinel_headers(
                proxy,
                "checkout_session_approval",
                device_id,
                device_id,
                cookie_header=cookie_header(http),
                user_agent=str(payload.get("user_agent") or DEFAULT_USER_AGENT),
                page_url=f"https://chatgpt.com/checkout/{processor}/{session_id}",
            )
        )
        response = http.post(
            f"https://chatgpt.com{path}",
            json=body,
            headers=chatgpt_headers(
                payload, device_id, processor, session_id, path,
                {"Content-Type": "application/json", **sentinel},
            ),
            timeout=30,
        )
        log(f"OAICS billing snapshot HTTP {getattr(response, 'status_code', '?')}")
    except Exception as exc:
        log(f"OAICS billing snapshot skipped: {type(exc).__name__}", "warn")


def update_saved_payment_method_billing(
    http: Any,
    pk: str,
    payment_method_id: str,
    billing: dict[str, Any],
    elements_context: dict[str, Any] | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
    *,
    soft_fail: bool = True,
) -> dict[str, Any]:
    """Update PM billing details when allowed.

    HAR of modern cs_live custom Checkout never performs this call. Stripe often
    returns HTTP 403 (\"This API call cannot be made with a publishable key\" /
    customer-session restrictions). Treat 403/400 as non-fatal by default so
    protocol pay can continue with payment_pages confirm.
    """
    if not re.fullmatch(r"pm_[A-Za-z0-9]+", str(payment_method_id or "")):
        raise ValueError("saved PaymentMethod ID is invalid")
    context = dict(elements_context or {})
    customer_api_key = str(context.get("customer_session_api_key") or "")
    authorization_key = customer_api_key if customer_api_key.startswith("ek_") else pk
    address = dict(billing.get("address") or {})
    data = {
        "billing_details[name]": str(billing.get("name") or ""),
        "billing_details[email]": str(billing.get("email") or ""),
        "billing_details[phone]": str(billing.get("phone") or ""),
        "billing_details[address][line1]": str(address.get("line1") or ""),
        "billing_details[address][line2]": str(address.get("line2") or ""),
        "billing_details[address][city]": str(address.get("city") or ""),
        "billing_details[address][state]": str(address.get("state") or ""),
        "billing_details[address][postal_code]": str(address.get("postal_code") or ""),
        "billing_details[address][country]": str(address.get("country") or "US").upper(),
        "key": pk,
    }
    response = http.post(
        f"{sc.STRIPE_API}/v1/payment_methods/{payment_method_id}",
        data={key: value for key, value in data.items() if value not in (None, "")},
        headers={
            "User-Agent": str(user_agent or DEFAULT_USER_AGENT),
            "Accept": "application/json",
            "Authorization": f"Bearer {authorization_key}",
            "Origin": "https://js.stripe.com",
            "Referer": "https://js.stripe.com/",
            "Stripe-Version": "2020-08-27",
        },
        timeout=40,
    )
    result = response_json(response, "Stripe saved PaymentMethod billing update")
    status = int(getattr(response, "status_code", 0) or 0)
    if status != 200:
        detail = api_error(result) or str(result)[:300]
        # 403 is expected for publishable-key / cs_live saved-card flows.
        if soft_fail and status in {400, 403, 404}:
            log(
                f"Stripe PM billing update skipped HTTP {status}: {detail[:180]}",
                "warn",
            )
            return {"skipped": True, "status": status, "detail": detail}
        raise RuntimeError(
            f"Stripe saved PaymentMethod billing update HTTP {status}: {detail}"
        )
    if str(result.get("id") or payment_method_id) != payment_method_id:
        raise RuntimeError("Stripe saved PaymentMethod billing update returned a mismatched ID")
    return result


def _deep_find_str(value: Any, *keys: str) -> str:
    stack: list[Any] = [value]
    seen: set[int] = set()
    keyset = {k.lower() for k in keys}
    while stack and len(seen) < 800:
        current = stack.pop()
        ident = id(current)
        if ident in seen:
            continue
        seen.add(ident)
        if isinstance(current, dict):
            for name, child in current.items():
                if str(name).lower() in keyset and child not in (None, ""):
                    text = str(child).strip()
                    if text:
                        return text
                stack.append(child)
        elif isinstance(current, list):
            stack.extend(current)
    return ""


def _dump_debug(kind, sid, payload, response=None):
    """把 payment_pages 的请求/响应落盘（/tmp/pp_dump，密钥脱敏），只用于排查 cs_live 卡 unpaid。"""
    try:
        base = pathlib.Path(os.environ.get("STRIPE_DUMP_DIR") or "/tmp/pp_dump")
        base.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except Exception:
            pass
        path = base / f"{time.strftime('%Y%m%d-%H%M%S')}_{str(sid)[:16]}_{kind}.json"

        def scrub(value, key=""):
            if isinstance(value, dict):
                return {k: scrub(v, str(k)) for k, v in value.items()}
            if isinstance(value, list):
                return [scrub(v, key) for v in value[:40]]
            low = str(key).lower()
            if (
                any(t in low for t in ("secret", "token", "payment_method", "_key"))
                and "checksum" not in low
                and "site_key" not in low
                and "sitekey" not in low
            ):
                return f"<redacted:{len(str(value))}>"
            if isinstance(value, str) and len(value) > 300:
                return f"<long:{len(value)}:{value[:40]}...>"
            return value

        path.write_text(
            json.dumps({"kind": kind, "session": str(sid), "request": scrub(payload),
                        "response": scrub(response)}, ensure_ascii=False, indent=1)[:600000],
            encoding="utf-8",
        )
        return str(path)
    except Exception as exc:
        return f"<dump failed: {type(exc).__name__}: {exc}>"


def init_payment_page(
    http: Any,
    session_id: str,
    pk: str,
    *,
    user_agent: str = DEFAULT_USER_AGENT,
    stripe_js_id: str = "",
) -> dict[str, Any]:
    """POST /v1/payment_pages/{cs_live}/init — HAR-confirmed cs_live bootstrap."""
    sid = str(session_id or "").strip()
    if not sid.startswith("cs_"):
        raise ValueError("payment_pages init requires a cs_* session id")
    js_id = str(stripe_js_id or uuid.uuid4())
    data = {
        "browser_locale": "en-US",
        # HAR success flow used America/Indianapolis (US Midwest).
        "browser_timezone": str(os.environ.get("STRIPE_BROWSER_TIMEZONE") or "America/Indianapolis"),
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[stripe_js_id]": js_id,
        "elements_session_client[locale]": "en-US",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "key": pk,
        "_stripe_version": STRIPE_CHECKOUT_VERSION,
    }
    response = http.post(
        f"{sc.STRIPE_API}/v1/payment_pages/{sid}/init",
        data=data,
        headers={
            "User-Agent": str(user_agent or DEFAULT_USER_AGENT),
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://js.stripe.com",
            "Referer": "https://js.stripe.com/",
        },
        timeout=45,
    )
    result = response_json(response, "Stripe payment_pages init")
    log(f"payment_pages init dump: {_dump_debug('init', sid, data, result)}")
    if int(getattr(response, "status_code", 0) or 0) != 200:
        raise RuntimeError(
            f"Stripe payment_pages init HTTP {getattr(response, 'status_code', '?')}: "
            f"{api_error(result) or str(result)[:300]}"
        )
    init_checksum = _deep_find_str(result, "init_checksum", "initChecksum")
    version = _deep_find_str(result, "version")
    session_site_key = _deep_find_str(result, "site_key", "siteKey")
    if session_site_key:
        log(f"payment_pages init site_key={session_site_key}")
    config_id = _deep_find_str(result, "config_id", "checkout_config_id", "checkoutConfigId")
    elements_session_id = _deep_find_str(result, "session_id", "elements_session_id")
    # Prefer explicit elements session ids when nested under elements_session.
    if not elements_session_id.startswith("elements_session_"):
        nested = result.get("elements_session") if isinstance(result.get("elements_session"), dict) else {}
        candidate = str(nested.get("session_id") or nested.get("id") or "").strip()
        if candidate.startswith("elements_session_"):
            elements_session_id = candidate
    return {
        "raw": result,
        "site_key": session_site_key,
        "init_checksum": init_checksum,
        "version": version,
        "checkout_config_id": config_id,
        "elements_session_id": elements_session_id,
        "elements_session_config_id": _deep_find_str(
            result, "elements_session_config_id", "config_id"
        ),
        "stripe_js_id": js_id,
        "publishable_key": pk,
    }


# Stripe invisible hCaptcha sitekeys observed in successful browser HAR (b.stripecdn.com).
STRIPE_HCAPTCHA_SITEKEYS = (
    "ec637546-e9b8-447a-ab81-b5fb6d228ab8",  # passive confirm token
    "c7faac4c-1cd7-4b1b-b2d4-42ba98d09c7a",  # setup_intent verify_challenge
    "463b917e-e264-403f-ad34-34af0ee10294",
    "24ed0064-62cf-4d42-9960-5dd1a41d4e29",
)
STRIPE_HCAPTCHA_PAGEURL = (
    "https://b.stripecdn.com/stripethirdparty-srv/assets/v33.6/HCaptchaInvisible.html"
)


def _stripe_form_headers(user_agent: str) -> dict[str, str]:
    return {
        "User-Agent": str(user_agent or DEFAULT_USER_AGENT),
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://js.stripe.com",
        "Referer": "https://js.stripe.com/",
    }


CAPTCHARUN_BASE = str(os.environ.get("CAPTCHARUN_BASE") or "https://api.captcha-run.com").rstrip("/")
# 打码平台请求用的 UA（Cloudflare 校验用；默认复用项目里的浏览器 UA）
CAPTCHARUN_UA = str(os.environ.get("CAPTCHARUN_USER_AGENT") or "").strip()
# Stripe 隐形 hCaptcha 所在的页面（HAR 里 captcha 就是在 Stripe 自己的页面里跑的）
CAPTCHARUN_HCAPTCHA_REFERER = str(
    os.environ.get("CAPTCHARUN_HCAPTCHA_REFERER") or "https://b.stripecdn.com/"
).strip()


def captcharun_key() -> str:
    return str(os.environ.get("CAPTCHARUN_API_KEY") or os.environ.get("CAPTCHA_RUN_KEY") or "").strip()


def _captcharun_token(payload) -> str:
    """从响应里取 token：同步返回可能是顶层，异步可能在 response 里。"""
    if not isinstance(payload, dict):
        return ""
    node = payload.get("response")
    for source in (node if isinstance(node, dict) else None, payload):
        if not isinstance(source, dict):
            continue
        for name in ("gRecaptchaResponse", "token", "response", "solution"):
            value = source.get(name)
            if isinstance(value, str) and len(value) > 20:
                return value.strip()
    return ""


def solve_hcaptcha_via_captcharun(
    *,
    sitekey: str,
    site_referer: str = "",
    user_agent: str = DEFAULT_USER_AGENT,
    invisible: bool = True,
    data: str = "",
    cookies: str = "",
) -> dict[str, str]:
    """用 CaptchaRun 解 hCaptcha：返回 {"token": ..., "user_agent": ...}。

    文档：POST {BASE}/v2/tasks（Authorization: <后台令牌>），
    同步返回直接给 token，异步返回 taskId 后用 GET {BASE}/v2/tasks/{taskId} 轮询。
    """
    key = captcharun_key()
    if not key:
        raise RuntimeError("CAPTCHARUN_KEY_MISSING")
    sitekey = str(sitekey or "").strip()
    if not sitekey:
        raise RuntimeError("HCAPTCHA_SITEKEY_MISSING")
    referer = str(site_referer or CAPTCHARUN_HCAPTCHA_REFERER).strip() or CAPTCHARUN_HCAPTCHA_REFERER
    payload: dict[str, Any] = {
        "captchaType": "HCaptcha",
        "siteKey": sitekey,
        "siteReferer": referer,
        "isInvisible": bool(invisible),
        "fallbackToActualUA": True,
    }
    if user_agent:
        payload["userAgent"] = str(user_agent)
    if data:
        payload["data"] = str(data)
    if cookies:
        payload["cookies"] = str(cookies)
    # Cloudflare 会拦掉没有浏览器 UA 的请求（Error 1010 → 403），必须带上
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": key,
        "User-Agent": CAPTCHARUN_UA or str(user_agent or DEFAULT_USER_AGENT),
    }

    def _request(url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        import urllib.request

        request = urllib.request.Request(
            url,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers=headers,
            method="GET" if body is None else "POST",
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read().decode("utf-8", "replace") or "{}"
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise RuntimeError(f"CAPTCHARUN_BAD_JSON: {raw[:200]}")
        return parsed

    log(f"CaptchaRun create task: sitekey=...{sitekey[-8:]} invisible={bool(invisible)} referer={referer}")
    created = _request(f"{CAPTCHARUN_BASE}/v2/tasks", payload)
    token = _captcharun_token(created)
    if token:
        log(f"CaptchaRun hCaptcha token acquired (sync, len={len(token)})")
        return {"token": token, "user_agent": str(created.get("userAgent") or user_agent or "")}
    task_id = str(created.get("taskId") or created.get("task_id") or created.get("id") or "").strip()
    if not task_id:
        raise RuntimeError(f"CAPTCHARUN_CREATE_NO_TASK: {str(created)[:200]}")
    log(f"CaptchaRun task created taskId=...{task_id[-6:]}，开始轮询")
    for _ in range(48):
        time.sleep(3)
        got = _request(f"{CAPTCHARUN_BASE}/v2/tasks/{task_id}")
        status = str(got.get("status") or "").strip().lower()
        if status == "success":
            token = _captcharun_token(got)
            if not token:
                raise RuntimeError(f"CAPTCHARUN_SUCCESS_NO_TOKEN: {str(got)[:200]}")
            log(f"CaptchaRun hCaptcha token acquired (async, len={len(token)})")
            return {"token": token, "user_agent": str(got.get("userAgent") or user_agent or "")}
        if status == "fail":
            raise RuntimeError(f"CAPTCHARUN_FAIL: {str(got)[:200]}")
    raise RuntimeError("CAPTCHARUN_TIMEOUT")


def solve_hcaptcha_token_full(
    *,
    sitekey: str,
    pageurl: str = STRIPE_HCAPTCHA_PAGEURL,
    user_agent: str = DEFAULT_USER_AGENT,
    invisible: bool = True,
    proxy: str = "",
) -> dict[str, str]:
    """按顺序尝试打码平台：CaptchaRun → CapSolver → 2Captcha，返回 {token, user_agent}。"""
    errors: list[str] = []
    if captcharun_key():
        try:
            return solve_hcaptcha_via_captcharun(
                sitekey=sitekey,
                user_agent=user_agent,
                invisible=invisible,
            )
        except Exception as exc:
            errors.append(f"captcharun={type(exc).__name__}: {exc}")
    try:
        token = solve_hcaptcha_token(
            sitekey=sitekey,
            pageurl=pageurl,
            user_agent=user_agent,
            invisible=invisible,
            proxy=proxy,
        )
        return {"token": token, "user_agent": user_agent}
    except Exception as exc:
        errors.append(f"legacy={type(exc).__name__}: {exc}")
    raise RuntimeError("HCAPTCHA_SOLVER_FAILED: " + " | ".join(errors)[:400])


def solve_hcaptcha_token(
    *,
    sitekey: str,
    pageurl: str = STRIPE_HCAPTCHA_PAGEURL,
    user_agent: str = DEFAULT_USER_AGENT,
    invisible: bool = True,
    proxy: str = "",
) -> str:
    """Solve Stripe-hosted hCaptcha via CapSolver / 2Captcha when API keys are set."""
    sitekey = str(sitekey or "").strip()
    pageurl = str(pageurl or STRIPE_HCAPTCHA_PAGEURL).strip()
    if not sitekey:
        raise RuntimeError("HCAPTCHA_SITEKEY_MISSING")

    capsolver_key = str(os.environ.get("CAPSOLVER_API_KEY") or "").strip()
    twocaptcha_key = str(
        os.environ.get("TWOCAPTCHA_API_KEY")
        or os.environ.get("TWO_CAPTCHA_API_KEY")
        or os.environ.get("CAPTCHA_API_KEY")
        or ""
    ).strip()

    # Prefer CapSolver.
    if capsolver_key:
        import urllib.request

        def _post(url: str, payload: dict[str, Any]) -> dict[str, Any]:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8", "replace") or "{}")

        task: dict[str, Any] = {
            "type": "HCaptchaTaskProxyLess",
            "websiteURL": pageurl,
            "websiteKey": sitekey,
            "isInvisible": bool(invisible),
            "userAgent": str(user_agent or DEFAULT_USER_AGENT),
        }
        created = _post(
            "https://api.capsolver.com/createTask",
            {"clientKey": capsolver_key, "task": task},
        )
        if created.get("errorId"):
            raise RuntimeError(f"CAPSOLVER_CREATE_FAILED: {created.get('errorDescription') or created}")
        task_id = str(created.get("taskId") or "")
        if not task_id:
            raise RuntimeError(f"CAPSOLVER_CREATE_NO_TASK: {created}")
        for _ in range(48):
            time.sleep(2)
            polled = _post(
                "https://api.capsolver.com/getTaskResult",
                {"clientKey": capsolver_key, "taskId": task_id},
            )
            if polled.get("errorId"):
                raise RuntimeError(f"CAPSOLVER_POLL_FAILED: {polled.get('errorDescription') or polled}")
            if str(polled.get("status") or "") == "ready":
                solution = polled.get("solution") or {}
                token = str(
                    solution.get("gRecaptchaResponse")
                    or solution.get("token")
                    or solution.get("respKey")
                    or ""
                ).strip()
                if not token:
                    raise RuntimeError(f"CAPSOLVER_EMPTY_TOKEN: {polled}")
                log(f"CapSolver hCaptcha token acquired (sitekey=...{sitekey[-8:]}, len={len(token)})")
                return token
        raise RuntimeError("CAPSOLVER_TIMEOUT")

    if twocaptcha_key:
        import urllib.parse
        import urllib.request

        create_qs = urllib.parse.urlencode(
            {
                "key": twocaptcha_key,
                "method": "hcaptcha",
                "sitekey": sitekey,
                "pageurl": pageurl,
                "invisible": "1" if invisible else "0",
                "json": 1,
            }
        )
        with urllib.request.urlopen(f"https://2captcha.com/in.php?{create_qs}", timeout=60) as resp:
            created = json.loads(resp.read().decode("utf-8", "replace") or "{}")
        if created.get("status") != 1:
            raise RuntimeError(f"TWOCAPTCHA_CREATE_FAILED: {created}")
        request_id = str(created.get("request") or "")
        for _ in range(48):
            time.sleep(5)
            poll_qs = urllib.parse.urlencode(
                {"key": twocaptcha_key, "action": "get", "id": request_id, "json": 1}
            )
            with urllib.request.urlopen(f"https://2captcha.com/res.php?{poll_qs}", timeout=60) as resp:
                polled = json.loads(resp.read().decode("utf-8", "replace") or "{}")
            if polled.get("status") == 1:
                token = str(polled.get("request") or "").strip()
                if not token:
                    raise RuntimeError(f"TWOCAPTCHA_EMPTY_TOKEN: {polled}")
                log(f"2Captcha hCaptcha token acquired (sitekey=...{sitekey[-8:]}, len={len(token)})")
                return token
            if str(polled.get("request") or "") not in {"CAPCHA_NOT_READY", "CAPTCHA_NOT_READY"}:
                raise RuntimeError(f"TWOCAPTCHA_POLL_FAILED: {polled}")
        raise RuntimeError("TWOCAPTCHA_TIMEOUT")

    raise RuntimeError(
        "HCAPTCHA_SOLVER_NOT_CONFIGURED: set CAPSOLVER_API_KEY or TWOCAPTCHA_API_KEY "
        "(browser HAR confirms passive_captcha_token is required for paid cs_live)"
    )


def confirm_payment_page(
    http: Any,
    session_id: str,
    pk: str,
    payment_method_id: str,
    *,
    expected_amount: int,
    init_checksum: str,
    version: str,
    elements_session_id: str,
    elements_session_config_id: str = "",
    checkout_config_id: str = "",
    stripe_js_id: str = "",
    user_agent: str = DEFAULT_USER_AGENT,
    passive_captcha_token: str = "",
    passive_captcha_ekey: str = "",
    return_url: str = "",
    js_checksum: str = "",
    rv_timestamp: str = "",
    link_brand: str = "link",
) -> dict[str, Any]:
    """POST /v1/payment_pages/{cs_live}/confirm with saved payment_method (HAR)."""
    sid = str(session_id or "").strip()
    pm = str(payment_method_id or "").strip()
    if not sid.startswith("cs_"):
        raise ValueError("payment_pages confirm requires a cs_* session id")
    if not pm.startswith("pm_"):
        raise ValueError("payment_pages confirm requires pm_*")
    js_id = str(stripe_js_id or uuid.uuid4())
    # guid/muid/sid shapes match browser Stripe.js (uuid + suffix entropy).
    guid = f"{uuid.uuid4()}{uuid.uuid4().hex[:8]}"
    muid = f"{uuid.uuid4()}{uuid.uuid4().hex[:8]}"
    cookie_sid = f"{uuid.uuid4()}{uuid.uuid4().hex[:8]}"
    ret = str(return_url or "").strip() or f"https://checkout.stripe.com/c/pay/{sid}"
    data = {
        "guid": guid,
        "muid": muid,
        "sid": cookie_sid,
        "payment_method": pm,
        "expected_amount": str(int(expected_amount or 0)),
        "expected_payment_method_type": "card",
        "init_checksum": str(init_checksum or ""),
        "version": str(version or ""),
        "return_url": ret,
        "link_brand": str(link_brand or "link"),
        "passive_captcha_token": str(passive_captcha_token or ""),
        "passive_captcha_ekey": str(passive_captcha_ekey or ""),
        "js_checksum": str(js_checksum or ""),
        "rv_timestamp": str(rv_timestamp or ""),
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": str(elements_session_id or ""),
        "elements_session_client[stripe_js_id]": js_id,
        "elements_session_client[locale]": "en",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "client_attribution_metadata[client_session_id]": js_id,
        "client_attribution_metadata[checkout_session_id]": sid,
        "client_attribution_metadata[merchant_integration_source]": "checkout",
        "client_attribution_metadata[merchant_integration_version]": "custom",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_additional_elements][0]": "expressCheckout",
        "client_attribution_metadata[merchant_integration_additional_elements][1]": "payment",
        "client_attribution_metadata[merchant_integration_additional_elements][2]": "address",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "client_attribution_metadata[elements_session_id]": str(elements_session_id or ""),
        "client_attribution_metadata[elements_session_config_id]": str(elements_session_config_id or ""),
        "client_attribution_metadata[checkout_config_id]": str(checkout_config_id or ""),
        "key": pk,
        "_stripe_version": STRIPE_CHECKOUT_VERSION,
    }
    # Keep empty passive_captcha_ekey (HAR sends empty string). Drop other blanks.
    keep_empty = {"passive_captcha_ekey"}
    data = {k: v for k, v in data.items() if k in keep_empty or v not in (None, "")}
    response = http.post(
        f"{sc.STRIPE_API}/v1/payment_pages/{sid}/confirm",
        data=data,
        headers=_stripe_form_headers(user_agent),
        timeout=60,
    )
    result = response_json(response, "Stripe payment_pages confirm")
    status = int(getattr(response, "status_code", 0) or 0)
    log(f"payment_pages confirm dump: {_dump_debug('confirm', sid, data, result)} (HTTP {status})")
    if status != 200:
        raise RuntimeError(
            f"Stripe payment_pages confirm HTTP {status}: "
            f"{stripe_error_detail(result) if isinstance(result, dict) else ''} "
            f"{api_error(result) or str(result)[:300]}"
        )
    return result if isinstance(result, dict) else {"raw": result}


def set_tax_region(
    http: Any,
    session_id: str,
    pk: str,
    billing: dict[str, Any],
    *,
    user_agent: str = DEFAULT_USER_AGENT,
    elements_session_id: str = "",
    stripe_js_id: str = "",
) -> dict[str, Any]:
    """POST /v1/payment_pages/{cs} 设税区（浏览器 HAR：tax_region[...] 就是免税州地址）。"""
    sid = str(session_id or "").strip()
    if not sid.startswith("cs_"):
        raise ValueError("payment_pages update requires a cs_* session id")
    address = billing.get("address") if isinstance(billing.get("address"), dict) else {}
    js_id = str(stripe_js_id or uuid.uuid4())
    data = {
        "tax_region[country]": str(address.get("country") or "US").upper(),
        "tax_region[line1]": str(address.get("line1") or ""),
        "tax_region[city]": str(address.get("city") or ""),
        "tax_region[postal_code]": str(address.get("postal_code") or ""),
        "tax_region[state]": str(address.get("state") or ""),
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": str(elements_session_id or sid),
        "elements_session_client[stripe_js_id]": js_id,
        "elements_session_client[locale]": "en",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "key": pk,
        "_stripe_version": STRIPE_CHECKOUT_VERSION,
    }
    response = http.post(
        f"{sc.STRIPE_API}/v1/payment_pages/{sid}",
        data=data,
        headers=_stripe_form_headers(user_agent),
        timeout=45,
    )
    result = response_json(response, "Stripe payment_pages update")
    log(f"payment_pages tax_region dump: {_dump_debug('tax_region', sid, data, result)} (HTTP {getattr(response, 'status_code', '?')})")
    return result if isinstance(result, dict) else {}


def get_payment_page(
    http: Any,
    session_id: str,
    pk: str,
    *,
    user_agent: str = DEFAULT_USER_AGENT,
    elements_session_id: str = "",
    stripe_js_id: str = "",
) -> dict[str, Any]:
    """GET /v1/payment_pages/{cs}（HAR 形状）：approve 之后读权威状态、拒付原因、PI 挑战。"""
    sid = str(session_id or "").strip()
    if not sid.startswith("cs_"):
        raise ValueError("payment_pages GET requires a cs_* session id")
    js_id = str(stripe_js_id or uuid.uuid4())
    params = {
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": str(elements_session_id or sid),
        "elements_session_client[stripe_js_id]": js_id,
        "elements_session_client[locale]": "en",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "key": pk,
        "_stripe_version": STRIPE_CHECKOUT_VERSION,
    }
    response = http.get(
        f"{sc.STRIPE_API}/v1/payment_pages/{sid}",
        params=params,
        headers=_stripe_form_headers(user_agent),
        timeout=45,
    )
    status = int(getattr(response, "status_code", 0) or 0)
    result = response_json(response, "Stripe payment_pages get")
    log(f"payment_pages GET dump: {_dump_debug('get', sid, params, result)} (HTTP {status})")
    if status != 200:
        log(f"payment_pages GET HTTP {status}: {api_error(result) or str(result)[:200]}", "warn")
        return {}
    return result if isinstance(result, dict) else {}


DECLINE_MESSAGES = {
    "insufficient_funds": "银行卡余额不足，银行拒付",
    "card_declined": "银行卡被银行拒绝",
    "expired_card": "卡片已过期",
    "incorrect_cvc": "CVC 校验失败",
    "incorrect_number": "卡号不正确",
    "incorrect_zip": "邮编校验失败",
    "processing_error": "银行处理出错，可稍后重试",
    "generic_decline": "银行拒绝（未给具体原因）",
    "do_not_honor": "银行拒绝（do_not_honor）",
    "lost_card": "卡片已挂失",
    "stolen_card": "卡片已报失",
    "pickup_card": "银行要求收回卡片",
    "restricted_card": "该卡被限制交易",
    "card_not_supported": "该卡不支持此交易",
    "currency_not_supported": "该卡不支持此币种",
    "transaction_not_allowed": "该卡不允许此类交易",
    "authentication_required": "需要 bank 3DS 验证",
    "payment_intent_authentication_failure": "人机验证未通过（Captcha challenge failed）",
    "try_again_later": "银行暂时拒绝，可稍后重试",
    "invalid_account": "账户信息无效",
}


def payment_failure_from_page(page: dict[str, Any]) -> dict[str, Any]:
    """取拒付信息：submission_attempt.error.payment_error（HAR）或 PI 的 last_payment_error。"""
    page = page if isinstance(page, dict) else {}
    attempt = page.get("submission_attempt") if isinstance(page.get("submission_attempt"), dict) else {}
    err = attempt.get("error") if isinstance(attempt.get("error"), dict) else {}
    perr = err.get("payment_error") if isinstance(err.get("payment_error"), dict) else {}
    if not perr:
        pi = page.get("payment_intent") if isinstance(page.get("payment_intent"), dict) else {}
        pi_err = pi.get("last_payment_error") if isinstance(pi.get("last_payment_error"), dict) else {}
        if pi_err and str(pi.get("status") or "") in {"requires_payment_method", "canceled"}:
            perr = pi_err
        err = err or {}
    if not perr and not err:
        return {}
    code = str(perr.get("code") or err.get("code") or "").strip()
    decline = str(perr.get("decline_code") or err.get("decline_code") or "").strip()
    message = (
        DECLINE_MESSAGES.get(decline)
        or DECLINE_MESSAGES.get(code)
        or str(perr.get("message") or err.get("message") or "").strip()
        or f"付款被拒绝（{code or decline or 'unknown'}）"
    )
    return {
        "code": code,
        "decline_code": decline,
        "message": message,
        "payment_intent_id": str(
            (page.get("payment_intent") or {}).get("id")
            if isinstance(page.get("payment_intent"), dict)
            else ""
        ),
        "raw_code": str(err.get("code") or ""),
    }


def pi_challenge_from_page(page: dict[str, Any]) -> dict[str, Any]:
    """PI 级人机验证：payment_intent.next_action.use_stripe_sdk.stripe_js（HAR entry 225）。"""
    page = page if isinstance(page, dict) else {}
    pi = page.get("payment_intent") if isinstance(page.get("payment_intent"), dict) else {}
    if not pi:
        return {}
    action = pi.get("next_action") if isinstance(pi.get("next_action"), dict) else {}
    sdk = action.get("use_stripe_sdk") if isinstance(action.get("use_stripe_sdk"), dict) else {}
    stripe_js = sdk.get("stripe_js") if isinstance(sdk.get("stripe_js"), dict) else {}
    verification_url = str(stripe_js.get("verification_url") or "").strip()
    site_key = str(stripe_js.get("site_key") or "").strip()
    if not verification_url and not site_key:
        return {}
    return {
        "payment_intent_id": str(pi.get("id") or ""),
        "status": str(pi.get("status") or ""),
        "amount": int(pi.get("amount") or 0),
        "currency": str(pi.get("currency") or ""),
        "client_secret": str(pi.get("client_secret") or ""),
        "site_key": site_key,
        "verification_url": verification_url,
        "rqdata": str(stripe_js.get("rqdata") or ""),
        "type": str(action.get("type") or ""),
    }


def verify_pi_challenge(
    http: Any,
    verification_url: str,
    *,
    client_secret: str,
    token: str,
    ekey: str = "",
    pk: str = "",
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """POST /v1/payment_intents/{pi}/verify_challenge（HAR entry 262 的字段）。"""
    url = str(verification_url or "").strip()
    if url.startswith("/"):
        url = f"{sc.STRIPE_API}{url}"
    if not url.startswith("http"):
        raise ValueError("verify_challenge url invalid")
    data = {
        "challenge_response_token": str(token or ""),
        "challenge_response_ekey": str(ekey or ""),
        "client_secret": str(client_secret or ""),
        "captcha_vendor_name": "hcaptcha",
        "key": pk,
        "_stripe_version": STRIPE_CHECKOUT_VERSION,
    }
    response = http.post(url, data=data, headers=_stripe_form_headers(user_agent), timeout=60)
    result = response_json(response, "Stripe payment_intent verify_challenge")
    log(
        f"verify_challenge dump: {_dump_debug('verify_challenge', str(client_secret)[:16], data, result)} "
        f"(HTTP {getattr(response, 'status_code', '?')})"
    )
    return result if isinstance(result, dict) else {}


def poll_payment_page(
    http: Any,
    session_id: str,
    pk: str,
    *,
    user_agent: str = DEFAULT_USER_AGENT,
    attempts: int = 20,
    delay_seconds: float = 1.5,
) -> dict[str, Any]:
    """GET /v1/payment_pages/{cs}/poll until paid/complete (HAR post-challenge)."""
    sid = str(session_id or "").strip()
    last: dict[str, Any] = {}
    for attempt in range(1, max(1, attempts) + 1):
        response = http.get(
            f"{sc.STRIPE_API}/v1/payment_pages/{sid}/poll",
            params={"key": pk, "_stripe_version": STRIPE_CHECKOUT_VERSION},
            headers=_stripe_form_headers(user_agent),
            timeout=45,
        )
        status = int(getattr(response, "status_code", 0) or 0)
        try:
            body = response_payload(response, "Stripe payment_pages poll")
        except Exception:
            body = {}
        if isinstance(body, dict):
            last = body
        pay_status = str(
            (last.get("payment_status") if isinstance(last, dict) else "")
            or _deep_find_str(last, "payment_status")
            or ""
        ).lower()
        sess_status = str(
            (last.get("status") if isinstance(last, dict) else "")
            or _deep_find_str(last, "status")
            or ""
        ).lower()
        log(f"payment_pages poll {attempt}: payment_status={pay_status or '-'} status={sess_status or '-'} http={status}")
        if pay_status in {"paid", "complete", "succeeded"} or sess_status in {"complete", "succeeded"}:
            return last if isinstance(last, dict) else {"raw": last}
        if attempt < attempts:
            time.sleep(max(0.2, delay_seconds))
    return last if isinstance(last, dict) else {"raw": last}


def verify_setup_intent_challenge(
    http: Any,
    pk: str,
    client_secret: str,
    challenge_response_token: str,
    *,
    challenge_response_ekey: str = "",
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """POST /v1/setup_intents/{seti}/verify_challenge (HAR after approve)."""
    secret = str(client_secret or "").strip()
    if "_secret_" not in secret or not secret.startswith("seti_"):
        raise ValueError("verify_challenge requires seti_* client_secret")
    intent_id = secret.split("_secret_", 1)[0]
    data = {
        "captcha_vendor_name": "hcaptcha",
        "challenge_response_token": str(challenge_response_token or ""),
        "challenge_response_ekey": str(challenge_response_ekey or ""),
        "client_secret": secret,
        "key": pk,
        "_stripe_version": STRIPE_CHECKOUT_VERSION,
    }
    # ekey is empty in HAR but still sent.
    response = http.post(
        f"{sc.STRIPE_API}/v1/setup_intents/{intent_id}/verify_challenge",
        data=data,
        headers=_stripe_form_headers(user_agent),
        timeout=60,
    )
    result = response_json(response, "Stripe setup_intent verify_challenge")
    status = int(getattr(response, "status_code", 0) or 0)
    if status != 200:
        raise RuntimeError(
            f"Stripe verify_challenge HTTP {status}: "
            f"{api_error(result) or str(result)[:300]}"
        )
    return result if isinstance(result, dict) else {"raw": result}


def extract_setup_intent_challenge(confirm_result: dict[str, Any]) -> dict[str, str]:
    """Pull seti client_secret / challenge hints from payment_pages confirm body."""
    out = {"client_secret": "", "setup_intent_id": "", "needs_challenge": ""}
    if not isinstance(confirm_result, dict):
        return out

    def walk(node: Any, depth: int = 0) -> None:
        if depth > 6 or node is None:
            return
        if isinstance(node, dict):
            secret = str(node.get("client_secret") or "")
            sid = str(node.get("id") or "")
            if secret.startswith("seti_") and "_secret_" in secret and not out["client_secret"]:
                out["client_secret"] = secret
            if sid.startswith("seti_") and not out["setup_intent_id"]:
                out["setup_intent_id"] = sid
            status = str(node.get("status") or "").lower()
            ntype = str((node.get("next_action") or {}).get("type") if isinstance(node.get("next_action"), dict) else node.get("type") or "").lower()
            if "challenge" in ntype or status in {"requires_action", "requires_confirmation"}:
                out["needs_challenge"] = ntype or status
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for item in node[:20]:
                walk(item, depth + 1)

    walk(confirm_result)
    if out["client_secret"] and not out["setup_intent_id"]:
        out["setup_intent_id"] = out["client_secret"].split("_secret_", 1)[0]
    pay_status = str(confirm_result.get("payment_status") or "").lower()
    sess_status = str(confirm_result.get("status") or "").lower()
    if pay_status in {"unpaid", ""} and sess_status in {"open", "unpaid", ""}:
        # Browser HAR still needed verify_challenge after unpaid/open confirm.
        if out["client_secret"]:
            out["needs_challenge"] = out["needs_challenge"] or "likely_hcaptcha"
    return out


def chatgpt_checkout_verify(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    *,
    plan_type: str = "plus",
    refresh_account: bool = True,
) -> int:
    """GET /checkout/verify — finalizes ChatGPT side after Stripe paid (HAR)."""
    params = {
        "stripe_session_id": session_id,
        "processor_entity": processor,
        "plan_type": plan_type or "plus",
    }
    if refresh_account:
        params["refresh_account"] = "true"
    try:
        response = http.get(
            "https://chatgpt.com/checkout/verify",
            params=params,
            headers=chatgpt_headers(payload, device_id, processor, session_id, "/checkout/verify"),
            timeout=45,
            allow_redirects=True,
        )
        code = int(getattr(response, "status_code", 0) or 0)
        log(f"checkout/verify HTTP {code} plan_type={plan_type}")
        return code
    except Exception as exc:
        log(f"checkout/verify skipped: {type(exc).__name__}", "warn")
        return 0


def payment_status_from_page(page: Any) -> tuple[str, str]:
    if not isinstance(page, dict):
        return "", ""
    pay = str(page.get("payment_status") or _deep_find_str(page, "payment_status") or "").lower()
    st = str(page.get("status") or _deep_find_str(page, "status") or "").lower()
    return pay, st


def create_card_payment_method(
    http: Any,
    pk: str,
    session_id: str,
    ctx: dict[str, Any],
    billing: dict[str, Any],
    card: dict[str, str],
) -> str:
    common, attr = _runtime_meta(ctx, session_id)
    address = billing.get("address") or {}
    data = {
        "type": "card",
        "card[number]": card["number"],
        "card[cvc]": card["cvc"],
        "card[exp_month]": card["exp_month"],
        "card[exp_year]": card["exp_year"],
        "billing_details[name]": billing.get("name", ""),
        "billing_details[email]": billing.get("email", ""),
        "billing_details[address][country]": address.get("country", "PH"),
        "billing_details[address][line1]": address.get("line1", ""),
        "billing_details[address][line2]": address.get("line2", ""),
        "billing_details[address][city]": address.get("city", ""),
        "billing_details[address][postal_code]": address.get("postal_code", ""),
        "billing_details[address][state]": address.get("state", ""),
        "payment_user_agent": (
            f"stripe.js/{common['runtime_version']}; stripe-js-v3/{common['runtime_version']}; "
            "payment-element; deferred-intent"
        ),
        "referrer": "https://chatgpt.com",
        "time_on_page": str(random.randint(18000, 52000)),
        "guid": common["guid"],
        "muid": common["muid"],
        "sid": common["sid"],
        "key": pk,
        "_stripe_version": sc.STRIPE_VERSION_FULL,
        "client_attribution_metadata[client_session_id]": attr["client_session_id"],
        "client_attribution_metadata[checkout_session_id]": attr["checkout_session_id"],
        "client_attribution_metadata[checkout_config_id]": attr["checkout_config_id"],
        "client_attribution_metadata[elements_session_id]": attr["elements_session_id"],
        "client_attribution_metadata[elements_session_config_id]": attr["elements_session_config_id"],
        "client_attribution_metadata[merchant_integration_source]": "elements",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "2021",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
    }
    data = {key: value for key, value in data.items() if value not in (None, "")}
    response = http.post(
        f"{sc.STRIPE_API}/v1/payment_methods",
        data=data,
        headers=sc._stripe_headers(),
        timeout=40,
    )
    result = response_json(response, "Card PaymentMethod")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(f"Card PaymentMethod HTTP {getattr(response, 'status_code', '?')}: {api_error(result) or str(result)[:300]}")
    payment_method_id = str(result.get("id") or "")
    if not payment_method_id.startswith("pm_"):
        raise RuntimeError("Card PaymentMethod did not return pm_id")
    return payment_method_id


def create_confirmation_token(
    http: Any,
    pk: str,
    payment_method_id: str,
    return_url: str,
    *,
    setup_only: bool = False,
    customer_session_client_secret: str = "",
    elements_context: dict[str, Any] | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> str:
    data = {
        "payment_method": payment_method_id,
        "key": pk,
    }
    # Both the OpenAI-created PaymentIntent and the ConfirmationToken must
    # declare identical future usage. For paid Checkout this only saves the
    # method after a successful charge; it does not pre-attach the card.
    data["setup_future_usage"] = "off_session"
    if return_url:
        data["return_url"] = return_url
    context = dict(elements_context or {})
    currency = str(context.get("currency") or "php").lower()
    methods = [str(item).lower() for item in (context.get("payment_method_types") or ["card"])]
    data["client_context[currency]"] = currency
    data["client_context[mode]"] = "subscription"
    for index, method in enumerate(methods):
        data[f"client_context[payment_method_types][{index}]"] = method
    customer_id = str(context.get("customer_id") or "")
    if customer_id.startswith("cus_"):
        data["client_context[customer]"] = customer_id
    data.update({
        "client_attribution_metadata[client_session_id]": str(context.get("stripe_js_id") or uuid.uuid4()),
        "client_attribution_metadata[merchant_integration_source]": "elements",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "2021",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "merchant_specified",
        "client_attribution_metadata[elements_session_id]": str(context.get("elements_session_id") or ""),
        "client_attribution_metadata[elements_session_config_id]": str(context.get("elements_session_config_id") or ""),
        "client_attribution_metadata[merchant_integration_additional_elements][0]": "expressCheckout",
        "client_attribution_metadata[merchant_integration_additional_elements][1]": "payment",
        "client_attribution_metadata[merchant_integration_additional_elements][2]": "address",
        "set_as_default_payment_method": "false",
    })
    data = {key: value for key, value in data.items() if value not in (None, "")}
    customer_api_key = str(context.get("customer_session_api_key") or "")
    authorization_key = customer_api_key if customer_api_key.startswith("ek_") else pk
    response = http.post(
        f"{sc.STRIPE_API}/v1/confirmation_tokens",
        data=data,
        headers={
            "User-Agent": str(user_agent or DEFAULT_USER_AGENT),
            "Accept": "application/json",
            "Authorization": f"Bearer {authorization_key}",
            "Origin": "https://js.stripe.com",
            "Referer": "https://js.stripe.com/",
            "Stripe-Version": "2020-08-27",
        },
        timeout=40,
    )
    result = response_json(response, "Stripe ConfirmationToken")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(f"Stripe ConfirmationToken HTTP {getattr(response, 'status_code', '?')}: {api_error(result) or str(result)[:300]}")
    token_id = str(result.get("id") or "")
    if not token_id.startswith("ctoken_"):
        raise RuntimeError("Stripe ConfirmationToken did not return ctoken_id")
    return token_id


def confirm_openai_checkout(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    did: str,
    proxy: str,
    confirmation_token: str,
) -> dict[str, Any]:
    path = "/backend-api/payments/checkout/confirm"
    sentinel = asyncio.run(
        sentinel_headers(
            proxy,
            "checkout_session_approval",
            device_id,
            did,
            cookie_header=cookie_header(http),
            user_agent=str(payload.get("user_agent") or DEFAULT_USER_AGENT),
            page_url=f"https://chatgpt.com/checkout/{processor}/{session_id}",
        )
    )
    response = http.post(
        f"https://chatgpt.com{path}",
        json={
            "checkout_session_id": session_id,
            "confirm_token": confirmation_token,
            "selected_payment_method_type": "card",
        },
        headers=chatgpt_headers(
            payload,
            device_id,
            processor,
            session_id,
            path,
            {"Content-Type": "application/json", **sentinel},
        ),
        timeout=60,
    )
    result = response_json(response, "OpenAI Checkout confirm")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(f"OpenAI Checkout confirm HTTP {getattr(response, 'status_code', '?')}: {api_error(result) or str(result)[:350]}")
    if api_error(result):
        raise RuntimeError(f"OpenAI Checkout confirm: {api_error(result)}")
    intent_type = str(result.get("type") or "")
    client_secret = str(result.get("client_secret") or "")
    if intent_type not in {"setup_intent", "payment_intent"} or "_secret_" not in client_secret:
        status = str(result.get("status") or "unknown").lower()
        log(f"OpenAI Checkout confirm returned status={status} without client_secret", "warn")
    return result


def approve_oaics_checkout(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    did: str,
    proxy: str,
) -> dict[str, Any]:
    path = "/backend-api/payments/checkout/approve"
    # approve 的响应决定"提交是否被批准"（submission_attempt），落盘便于排查 unpaid。
    sentinel = asyncio.run(
        sentinel_headers(
            proxy,
            "checkout_session_approval",
            device_id,
            did,
            cookie_header=cookie_header(http),
            user_agent=str(payload.get("user_agent") or DEFAULT_USER_AGENT),
            page_url=f"https://chatgpt.com/checkout/{processor}/{session_id}",
        )
    )
    response = http.post(
        f"https://chatgpt.com{path}",
        json={"checkout_session_id": session_id, "processor_entity": processor},
        headers=chatgpt_headers(
            payload,
            device_id,
            processor,
            session_id,
            path,
            {"Content-Type": "application/json", **sentinel},
        ),
        timeout=50,
    )
    result = response_json(response, "OpenAI Checkout approval")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(f"OpenAI Checkout approval HTTP {getattr(response, 'status_code', '?')}: {api_error(result) or str(result)[:300]}")
    approval = str(result.get("result") or "").lower()
    if approval and approval != "approved":
        raise RuntimeError(f"OpenAI Checkout approval result={approval}")
    return result


def intent_parts(intent_type: str, client_secret: str) -> tuple[str, str]:
    expected = "seti_" if intent_type == "setup_intent" else "pi_"
    intent_id = client_secret.split("_secret_", 1)[0]
    if not intent_id.startswith(expected):
        raise RuntimeError("Stripe intent client secret does not match the returned type")
    plural = "setup_intents" if intent_type == "setup_intent" else "payment_intents"
    return intent_id, plural


def confirm_stripe_intent(
    http: Any,
    pk: str,
    intent_type: str,
    client_secret: str,
    confirmation_token: str,
    return_url: str,
) -> dict[str, Any]:
    intent_id, plural = intent_parts(intent_type, client_secret)
    data = {
        "client_secret": client_secret,
        "confirmation_token": confirmation_token,
        "use_stripe_sdk": "true",
        "key": pk,
        "_stripe_version": sc.STRIPE_VERSION_FULL,
        "client_attribution_metadata[merchant_integration_source]": "l1",
    }
    # PH paid short links use payment-first semantics. Stripe only attaches the
    # successful PaymentMethod to the Checkout customer after the charge has
    # succeeded. A zero-due SetupIntent remains a bind-only operation.
    if intent_type == "payment_intent":
        data["setup_future_usage"] = "off_session"
    if return_url:
        data["return_url"] = return_url
    response = http.post(
        f"{sc.STRIPE_API}/v1/{plural}/{intent_id}/confirm",
        data=data,
        headers=sc._stripe_headers(),
        timeout=60,
    )
    result = response_json(response, "Stripe intent confirm")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(
            f"Stripe intent confirm HTTP {getattr(response, 'status_code', '?')}: "
            f"{stripe_error_detail(result) or str(result)[:350]}"
        )
    return result


def retrieve_stripe_intent(http: Any, pk: str, intent_type: str, client_secret: str) -> dict[str, Any]:
    intent_id, plural = intent_parts(intent_type, client_secret)
    response = http.get(
        f"{sc.STRIPE_API}/v1/{plural}/{intent_id}",
        params={"client_secret": client_secret, "key": pk, "_stripe_version": sc.STRIPE_VERSION_FULL},
        headers=sc._stripe_headers(),
        timeout=40,
    )
    result = response_json(response, "Stripe intent retrieve")
    if getattr(response, "status_code", 0) != 200:
        raise RuntimeError(f"Stripe intent retrieve HTTP {getattr(response, 'status_code', '?')}: {api_error(result) or str(result)[:300]}")
    return result


def post_payment_binding_state(intent_type: str, intent: dict[str, Any]) -> dict[str, Any]:
    status = str(intent.get("status") or "").lower()
    payment_method = intent.get("payment_method")
    if isinstance(payment_method, dict):
        payment_method = payment_method.get("id")
    customer = intent.get("customer")
    if isinstance(customer, dict):
        customer = customer.get("id")
    if intent_type != "payment_intent":
        return {
            "payment_first": False,
            "card_binding_mode": "setup_only",
            "card_binding_status": "completed" if status == "succeeded" else status or "pending",
        }
    confirmed = bool(status == "succeeded" and str(payment_method or "").startswith("pm_") and customer)
    return {
        "payment_first": True,
        "card_binding_mode": "after_payment",
        "card_binding_status": "confirmed" if confirmed else (
            "requested_after_payment" if status == "succeeded" else "waiting_for_payment"
        ),
    }


def next_action_payload(data: dict[str, Any]) -> dict[str, Any]:
    action = data.get("next_action") if isinstance(data.get("next_action"), dict) else sc._find_next_action(data)
    if not action:
        return {}
    redirect = action.get("redirect_to_url") if isinstance(action.get("redirect_to_url"), dict) else {}
    return {
        "type": str(action.get("type") or ""),
        "redirect_url": str(redirect.get("url") or ""),
        "use_stripe_sdk": action.get("use_stripe_sdk") or {},
    }


def finalize_return(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    return_url: str,
) -> int | None:
    if not return_url:
        return None
    try:
        response = http.get(
            return_url,
            headers=chatgpt_headers(payload, device_id, processor, session_id, "/checkout/verify"),
            allow_redirects=True,
            timeout=45,
        )
        return getattr(response, "status_code", None)
    except Exception as exc:
        log(f"Checkout return URL follow-up skipped: {type(exc).__name__}", "warn")
        return None


PLUS_PLAN_ALIASES = frozenset(
    {
        "plus",
        "chatgpt_plus",
        "chatgptplus",
        "chatgptplusplan",
        "plus_monthly",
        "plus_yearly",
    }
)
PRO_PLAN_ALIASES = frozenset(
    {
        "pro",
        "chatgpt_pro",
        "chatgptpro",
        "chatgptproplan",
        "pro_5x",
        "pro_20x",
        "pro5x",
        "pro20x",
        "chatgptpro5x",
        "chatgptpro20x",
        "chatgptpro5xplan",
        "chatgptpro20xplan",
        "pro_monthly",
        "prolite",
        "chatgptprolite",
    }
)
FREE_PLAN_ALIASES = frozenset({"free", "no_plan", "none", "null"})


def _flag_value(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    return str(raw or "").strip().lower() in {"1", "true", "yes"}


def normalize_plan_type(raw: Any) -> str:
    text = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not text:
        return ""
    if text in FREE_PLAN_ALIASES:
        return "free"
    if text in PRO_PLAN_ALIASES:
        return "pro"
    if text in PLUS_PLAN_ALIASES:
        return "plus"
    # Only exact-ish plus names — do NOT treat promo keys like eligible_plus as plan_type.
    if text.endswith("_plus") or text.startswith("plus_"):
        if not any(x in text for x in ("team", "enterprise", "business", "pro", "edu", "eligible", "promo", "campaign")):
            return "plus"
    return text


def _pick_subscription_record(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """Pick the *current* subscription — never prefer a historical plus over active free."""
    if not candidates:
        return {}
    # Prefer objects that look like the live OpenAI subscription payload.
    scored: list[tuple[int, dict[str, Any]]] = []
    for item in candidates:
        plan = normalize_plan_type(item.get("plan_type") or item.get("plan") or item.get("subscription_plan"))
        will_renew = _flag_value(item.get("will_renew"))
        cancelled = str(item.get("cancellation_outcome") or "").strip().lower()
        has_billing = bool(item.get("billing_period") or item.get("billing_currency"))
        score = 0
        if has_billing:
            score += 5
        if "is_processor_stripe" in item or "is_delinquent" in item:
            score += 4
        if will_renew:
            score += 3
        if cancelled in {"", "none", "null"}:
            score += 1
        # Active free must win over a cancelled/orphan plus row in a list.
        if plan == "free":
            score += 2
        if plan == "plus" and will_renew and not cancelled:
            score += 2
        if plan == "plus" and not will_renew:
            score -= 3
        scored.append((score, item))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return scored[0][1]


def _extract_subscription_record(
    value: Any,
    depth: int = 0,
    *,
    prefer_account_id: str = "",
) -> dict[str, Any]:
    """Pull a subscription-like dict from various ChatGPT API shapes."""
    if depth > 6 or value is None:
        return {}
    if isinstance(value, list):
        items = [item for item in value if isinstance(item, dict)]
        with_plan = [
            item
            for item in items
            if any(k in item for k in ("plan_type", "plan", "subscription_plan", "is_processor_stripe", "billing_period"))
        ]
        # IMPORTANT: do not scan for any plus in the list — take best *current* record.
        return _pick_subscription_record(with_plan or items)

    if not isinstance(value, dict):
        return {}

    # Top-level /backend-api/subscriptions object (HAR): use as-is, do not deep-hunt promos.
    if "plan_type" in value and (
        "is_processor_stripe" in value
        or "billing_period" in value
        or "will_renew" in value
        or "is_delinquent" in value
    ):
        return value

    # accounts/check nests plan under account{}
    if any(k in value for k in ("plan_type", "plan", "subscription_plan")):
        nested_account = value.get("account")
        if isinstance(nested_account, dict) and any(
            k in nested_account for k in ("plan_type", "plan", "subscription_plan")
        ):
            return nested_account
        return value

    for key in ("subscription", "active_subscription", "current_subscription", "data", "result", "account"):
        candidate = value.get(key)
        found = _extract_subscription_record(candidate, depth + 1, prefer_account_id=prefer_account_id)
        if found:
            return found

    # accounts/check: prefer the workspace account_id when known.
    accounts = value.get("accounts")
    if isinstance(accounts, dict):
        ordered: list[Any] = []
        aid = str(prefer_account_id or "").strip()
        if aid and isinstance(accounts.get(aid), dict):
            ordered.append(accounts.get(aid))
        if isinstance(accounts.get("default"), dict):
            ordered.append(accounts.get("default"))
        ordered.extend(v for k, v in accounts.items() if k not in {aid, "default"} and isinstance(v, dict))
        for account_blob in ordered:
            found = _extract_subscription_record(account_blob, depth + 1, prefer_account_id=prefer_account_id)
            if found:
                return found

    return {}


def response_payload(response: Any, label: str) -> Any:
    """Parse JSON body as dict or list (subscriptions sometimes return a list)."""
    text = str(getattr(response, "text", "") or "")
    try:
        data = response.json()
    except Exception as exc:
        raise RuntimeError(
            f"{label} returned non-JSON HTTP {getattr(response, 'status_code', '?')}: {text[:400]}"
        ) from exc
    if data is None:
        return {}
    return data


def subscription_summary(value: Any, *, prefer_account_id: str = "") -> dict[str, Any]:
    record = _extract_subscription_record(value, prefer_account_id=prefer_account_id)

    plan_raw = record.get("plan_type") or record.get("plan") or record.get("subscription_plan") or ""
    plan_type = normalize_plan_type(plan_raw)
    is_processor_stripe = _flag_value(record.get("is_processor_stripe"))
    is_delinquent = _flag_value(record.get("is_delinquent"))
    will_renew = _flag_value(record.get("will_renew"))
    # Stricter: require explicit plus plan. Stripe flag is informational but preferred.
    # Delinquent or non-renewing "plus" rows are not treated as verified arrival.
    paid_plan = plan_type in {"plus", "pro"}
    verified = bool(paid_plan and not is_delinquent)
    if paid_plan and is_delinquent:
        verification_state = "unknown"
    elif plan_type == "plus":
        verification_state = "plus"
    elif plan_type == "pro":
        verification_state = "pro"
    elif plan_type == "free":
        verification_state = "not_plus"
    elif plan_type:
        verification_state = "unknown"
    else:
        verification_state = "unknown"

    return {
        "verified": verified,
        "verification_state": verification_state,
        "attempts_used": 0,
        "http_status": None,
        "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "plan_type": plan_type or str(plan_raw or "").lower(),
        "billing_period": str(record.get("billing_period") or "").lower(),
        "billing_currency": str(record.get("billing_currency") or "").upper(),
        "will_renew": will_renew,
        "is_processor_stripe": is_processor_stripe,
        "is_delinquent": is_delinquent,
        "source": "subscriptions",
    }


def _accounts_check_summary(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
) -> dict[str, Any] | None:
    """Fallback / cross-check: accounts/check plan_type for this workspace."""
    path = "/backend-api/accounts/check/v4-2023-04-27"
    account_id = str(payload.get("chatgpt_account_id") or payload.get("account_id") or "").strip()
    try:
        response = http.get(
            f"https://chatgpt.com{path}",
            headers=chatgpt_headers(payload, device_id, processor, session_id, path),
            timeout=40,
        )
        status = int(getattr(response, "status_code", 0) or 0)
        if status != 200:
            log(f"accounts/check fallback HTTP {status}", "warn")
            return None
        body = response_payload(response, "ChatGPT accounts/check")
        summary = subscription_summary(body, prefer_account_id=account_id)
        summary["source"] = "accounts_check"
        summary["http_status"] = status
        return summary
    except Exception as exc:
        log(f"accounts/check fallback skipped: {type(exc).__name__}", "warn")
        return None


def cross_check_plus_with_accounts(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    subscription: dict[str, Any],
) -> dict[str, Any]:
    """Reject false Plus if accounts/check still reports free for this workspace."""
    sub = dict(subscription or {})
    if not sub.get("verified"):
        return sub
    check = _accounts_check_summary(http, payload, processor, session_id, device_id)
    if not check:
        sub["cross_check"] = "accounts_check_unavailable"
        return sub
    sub["accounts_check_plan_type"] = check.get("plan_type")
    sub["accounts_check_http_status"] = check.get("http_status")
    if check.get("plan_type") == "free":
        log(
            "Plus false-positive rejected: subscriptions said plus but accounts/check is free",
            "warn",
        )
        sub.update(
            verified=False,
            verification_state="not_plus",
            plan_type="free",
            error="PLUS_CROSS_CHECK_FREE",
            source=f"{sub.get('source')}+accounts_check",
        )
    elif check.get("plan_type") == "plus":
        sub["cross_check"] = "accounts_check_plus"
    else:
        sub["cross_check"] = f"accounts_check_{check.get('plan_type') or 'unknown'}"
        # Unknown accounts/check → do not hard-verify
        if sub.get("verified"):
            sub["verified"] = False
            sub["verification_state"] = "unknown"
            sub["error"] = "PLUS_CROSS_CHECK_INCONCLUSIVE"
    return sub


def verify_subscription_state(
    http: Any,
    payload: dict[str, Any],
    processor: str,
    session_id: str,
    device_id: str,
    attempts: int | None = None,
    delay_seconds: float | None = None,
) -> dict[str, Any]:
    def env_attempts() -> int:
        try:
            return max(1, int(os.environ.get("PLUS_VERIFY_ATTEMPTS", "15")))
        except (TypeError, ValueError):
            return 15

    def env_delay() -> float:
        try:
            return max(0.0, float(os.environ.get("PLUS_VERIFY_DELAY_SECONDS", "2")))
        except (TypeError, ValueError):
            return 2.0

    attempt_limit = max(1, int(attempts)) if attempts is not None else env_attempts()
    retry_delay = max(0.0, float(delay_seconds)) if delay_seconds is not None else env_delay()
    path = "/backend-api/subscriptions"
    last = subscription_summary({})
    account_id = str(
        payload.get("chatgpt_account_id") or payload.get("account_id") or ""
    ).strip()
    if not account_id:
        last.update(
            verification_state="unknown",
            error="SUBSCRIPTION_ACCOUNT_ID_MISSING",
            checked_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        log("Subscription state could not be checked without an account ID", "warn")
        return last
    last_status: int | None = None
    all_attempts_valid_free = True
    saw_valid_http = False
    attempts_used = 0
    for attempt in range(1, attempt_limit + 1):
        attempts_used = attempt
        last_status = None
        try:
            response = http.get(
                f"https://chatgpt.com{path}",
                params={"account_id": account_id},
                headers=chatgpt_headers(payload, device_id, processor, session_id, path),
                timeout=40,
            )
            last_status = int(getattr(response, "status_code", 0) or 0)
            if last_status == 200:
                saw_valid_http = True
                body = response_payload(response, "ChatGPT subscriptions")
                parsed = subscription_summary(body, prefer_account_id=account_id)
                # Prefer richer parse; keep previous if this body is empty noise.
                if parsed.get("plan_type") or not last.get("plan_type"):
                    last = parsed
                last.update(
                    attempts_used=attempt,
                    http_status=last_status,
                    checked_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    source="subscriptions",
                )
                if last.get("verified"):
                    # Cross-check accounts/check so promo/nested plus cannot fake 到账.
                    last = cross_check_plus_with_accounts(
                        http, payload, processor, session_id, device_id, last
                    )
                    if last.get("verified"):
                        log(
                            "Subscription verified: "
                            f"plan={last.get('plan_type')} period={last.get('billing_period')} "
                            f"currency={last.get('billing_currency')} stripe={last.get('is_processor_stripe')} "
                            f"cross={last.get('cross_check')}"
                        )
                        return last
                    log(
                        f"Subscription plus rejected by cross-check: {last.get('error') or last.get('cross_check')}",
                        "warn",
                    )
                if last.get("plan_type") == "free":
                    pass
                else:
                    all_attempts_valid_free = False
                    if last.get("plan_type"):
                        log(
                            f"Subscription attempt {attempt}: plan={last.get('plan_type')} "
                            f"verified={last.get('verified')} delinquent={last.get('is_delinquent')}",
                            "warn",
                        )
                # Empty plan_type on 200 → try accounts/check once mid-loop
                if not last.get("plan_type") and attempt in {1, max(1, attempt_limit // 2), attempt_limit}:
                    fallback = _accounts_check_summary(http, payload, processor, session_id, device_id)
                    if fallback and fallback.get("plan_type"):
                        last = fallback
                        last["attempts_used"] = attempt
                        if last.get("verified"):
                            log(
                                "Subscription verified via accounts/check: "
                                f"plan={last.get('plan_type')}"
                            )
                            return last
                        if last.get("plan_type") != "free":
                            all_attempts_valid_free = False
            else:
                all_attempts_valid_free = False
                log(f"Subscription verification HTTP {last_status} on attempt {attempt}", "warn")
        except Exception as exc:
            all_attempts_valid_free = False
            # Keep last good parse; do not wipe plan_type=plus on a later network blip.
            log(f"Subscription verification attempt {attempt} skipped: {type(exc).__name__}: {exc}", "warn")
        if attempt < attempt_limit and retry_delay:
            time.sleep(retry_delay)

    # 付款后上游会吊销旧 AT（token_invalidated）：用 sessionToken 换新 AT 再读一遍，
    # 否则"已扣款但读不到订阅"会被误判成待核实，记录永久挂起并锁死账号。
    if not last.get("verified") and str(payload.get("session_token") or "").strip():
        fresh_token = ""
        try:
            import shop_front as _sf

            fresh_token = _sf.refresh_access_token(
                str(payload.get("session_token") or ""), device_id, str(payload.get("proxy") or "")
            )
        except Exception as exc:
            log(f"Subscription AT refresh failed: {type(exc).__name__}: {str(exc)[:160]}", "warn")
        if fresh_token:
            log("Subscription re-check with refreshed access token")
            retried = verify_subscription_state(
                http,
                {**payload, "access_token": fresh_token, "session_token": ""},
                processor,
                session_id,
                device_id,
                attempts=max(1, min(attempt_limit, 6)),
                delay_seconds=retry_delay,
            )
            if retried.get("verified"):
                retried["at_refreshed"] = True
                return retried
            if not last.get("plan_type"):
                last = retried

    # Final fallback if still not verified
    if not last.get("verified"):
        fallback = _accounts_check_summary(http, payload, processor, session_id, device_id)
        if fallback:
            if fallback.get("verified") or (
                fallback.get("plan_type") and not last.get("plan_type")
            ):
                last = fallback
            if last.get("verified"):
                last.update(
                    attempts_used=attempts_used,
                    checked_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                )
                log(f"Subscription verified via accounts/check fallback: plan={last.get('plan_type')}")
                return last
            if last.get("plan_type") == "free" and saw_valid_http:
                all_attempts_valid_free = all_attempts_valid_free and True
            elif last.get("plan_type") and last.get("plan_type") != "free":
                all_attempts_valid_free = False

    # only mark not_plus when every successful read was a clean free plan (no transport errors)
    if last.get("verified"):
        state = "plus"
    elif all_attempts_valid_free and last.get("plan_type") == "free" and saw_valid_http:
        state = "not_plus"
    elif last.get("plan_type") == "plus" and last.get("is_delinquent"):
        state = "unknown"
    else:
        state = "unknown"

    last.update(
        verified=bool(last.get("verified")),
        verification_state=state,
        attempts_used=attempts_used,
        http_status=last_status if last_status is not None else last.get("http_status"),
        checked_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    )
    if last["verification_state"] == "not_plus":
        log("Subscription remained on the valid Free state after all verification attempts", "warn")
    else:
        log(
            "Subscription state could not be determined after payment: "
            f"plan={last.get('plan_type') or '-'} http={last.get('http_status')} "
            f"source={last.get('source')}",
            "warn",
        )
    return last


def verification_result(
    attempt: int,
    session_id: str,
    processor: str,
    pk: str,
    intent_type: str,
    client_secret: str,
    action: dict[str, Any],
    amount: int,
    currency: str,
) -> dict[str, Any]:
    return {
        "status": "verification_required",
        "attempt": attempt,
        "checkout_session_id": session_id,
        "processor_entity": processor,
        "stripe_publishable_key": pk,
        "intent_type": intent_type,
        "intent_client_secret": client_secret,
        "next_action": action,
        "checkout_amount": amount,
        "checkout_currency": currency.upper(),
    }


def attempt_payment(payload: dict[str, Any], raw_card: dict[str, Any], attempt: int) -> dict[str, Any]:
    short_url = str(payload.get("short_url") or "").strip()
    match = SHORT_RE.match(short_url)
    if not match:
        raise ValueError("PH Checkout URL format is invalid")
    access_token = str(payload.get("access_token") or "").strip()
    if not access_token:
        raise ValueError("ChatGPT access token is missing")
    payment_proxy = normalize_proxy(str(payload.get("proxy") or ""))
    processor = str(payload.get("processor_entity") or match.group("processor"))
    session_id = str(payload.get("checkout_session_id") or match.group("session"))
    email = str(payload.get("email") or "").strip()
    provided_confirmation_token = str(payload.get("confirmation_token") or "").strip()
    if provided_confirmation_token and not re.fullmatch(r"ctoken_[A-Za-z0-9]+", provided_confirmation_token):
        raise ValueError("ConfirmationToken ID is invalid")
    saved_payment_method_id = str(
        payload.get("saved_payment_method_id")
        or raw_card.get("saved_payment_method_id")
        or ""
    ).strip()
    if saved_payment_method_id and not re.fullmatch(r"pm_[A-Za-z0-9]+", saved_payment_method_id):
        raise ValueError("saved PaymentMethod ID is invalid")
    card = {} if (provided_confirmation_token or saved_payment_method_id) else card_parts(raw_card)
    session_cookies = dict(payload.get("session_cookies") or {})
    cookie_device_id = str(session_cookies.get("oai-did") or "").strip()
    device_id = str(payload.get("checkout_device_id") or cookie_device_id or uuid.uuid4())
    did = device_id
    payload = dict(payload)
    payload["checkout_device_id"] = device_id
    payload["checkout_chatgpt_session_id"] = str(payload.get("checkout_chatgpt_session_id") or uuid.uuid4())
    payload["user_agent"] = str(payload.get("user_agent") or DEFAULT_USER_AGENT)

    chatgpt_http = build_identity_http(payment_proxy, payload["user_agent"])
    stripe_http = build_stripe_http(payment_proxy, payload["user_agent"])
    install_cookies(chatgpt_http, session_cookies, device_id)
    log("Checkout identity restored: original OAI device/cookie and matching HTTP fingerprint")
    prepared_state = payload.get("prepared_checkout_state") if isinstance(payload.get("prepared_checkout_state"), dict) else {}
    if provided_confirmation_token and prepared_state:
        state = dict(prepared_state)
        pk = str(state.get("publishable_key") or "")
        amount = int(payload.get("prepared_amount") if payload.get("prepared_amount") is not None else oaics_total(state)[0])
        currency = str(payload.get("prepared_currency") or oaics_total(state)[1]).lower()
        log(f"Attempt {attempt}: reuse immutable prepared OAICS context")
    else:
        log(f"Attempt {attempt}: resolve Checkout ({'cs' if session_id.startswith('cs_') else 'oaics'})")
        state = resolve_oaics_checkout(chatgpt_http, payload, processor, session_id, device_id)
        pk = str(state.get("publishable_key") or "")
        amount, currency = oaics_total(state)
    kind = str(state.get("checkout_kind") or ("stripe_cs" if session_id.startswith("cs_") else "oaics"))
    log(
        f"Checkout session resolved: kind={kind} amount={amount} currency={currency.upper()}"
        + (
            " customer_session=yes"
            if str(state.get("customer_session_client_secret") or "").startswith("cuss_secret_")
            else " customer_session=no"
        )
    )

    billing = default_billing("PH", email, real_random=True)
    if saved_payment_method_id or provided_confirmation_token:
        log("Prepared/saved PaymentMethod flow: preserve the original Checkout billing and CustomerSession")
    else:
        tax_state = submit_checkout_taxes(
            chatgpt_http, payload, processor, session_id, device_id, billing, currency, payment_proxy
        )
        if tax_state:
            state = {**state, **tax_state}
            pk = str(state.get("publishable_key") or pk)
            amount, currency = oaics_total(state)
        log(f"PH billing taxes submitted: amount={amount} currency={currency.upper()}")
        snapshot_billing(chatgpt_http, payload, processor, session_id, device_id, billing, payment_proxy)
        refreshed_state = resolve_oaics_checkout(
            chatgpt_http, payload, processor, session_id, device_id
        )
        if refreshed_state:
            state = {**state, **refreshed_state}
            pk = str(state.get("publishable_key") or pk)
            amount, currency = oaics_total(state)
        log("Checkout refreshed after billing snapshot")

    prepared_ctx = payload.get("prepared_elements_context") if isinstance(payload.get("prepared_elements_context"), dict) else {}
    if provided_confirmation_token and prepared_ctx:
        ctx = dict(prepared_ctx)
        log("Reusing the exact Elements/CustomerSession context that minted the ConfirmationToken")
    else:
        ctx = fetch_deferred_elements(stripe_http, state, session_id, payload["user_agent"])
        log("Stripe deferred Elements session initialized")
    ctx["billing"] = billing

    return_url = str(state.get("confirm_return_url") or "")
    setup_only = amount == 0
    if provided_confirmation_token:
        confirmation_token = provided_confirmation_token
        log(f"Attempt {attempt}: using prepared ConfirmationToken from the locked Elements context")
    else:
        if saved_payment_method_id:
            payment_method_id = saved_payment_method_id
            log(f"Attempt {attempt}: using the account saved PaymentMethod")
        else:
            payment_method_id = create_card_payment_method(stripe_http, pk, session_id, ctx, billing, card)
            log(f"Attempt {attempt}: card PaymentMethod created (unattached)")
        confirmation_token = create_confirmation_token(
            stripe_http, pk, payment_method_id, return_url, setup_only=setup_only,
            customer_session_client_secret=str(ctx.get("customer_session_client_secret") or ""),
            elements_context=ctx,
            user_agent=payload["user_agent"],
        )
        if setup_only:
            log("Zero-due Checkout: SetupIntent binding ConfirmationToken created")
        else:
            log("Paid Checkout: post-payment-save ConfirmationToken created")

    preconfirmed_checkout = payload.get("preconfirmed_checkout") or {}
    if isinstance(preconfirmed_checkout, dict) and preconfirmed_checkout:
        checkout_confirm = dict(preconfirmed_checkout)
        log("Using Checkout confirm result produced by the official headless page")
    else:
        checkout_confirm = confirm_openai_checkout(
            chatgpt_http, payload, processor, session_id, device_id, did, payment_proxy, confirmation_token
        )
    intent_type = str(checkout_confirm.get("type") or "")
    client_secret = str(checkout_confirm.get("client_secret") or "")
    return_url = str(checkout_confirm.get("confirm_return_url") or return_url)
    confirm_status = str(checkout_confirm.get("status") or "").lower()
    if not client_secret:
        if confirm_status in {"blocked", "error", "expired", "failed"}:
            mode = "ZERO_DUE_SETUP" if amount == 0 else "PAID_CHECKOUT"
            raise RuntimeError(
                f"OPENAI_CONFIRM_{confirm_status.upper()}: mode={mode}; "
                "request was blocked before Stripe intent creation; this is not an issuer card decline"
            )
        if confirm_status in {"requires_approval", "pending", "requires_confirmation", "open", "success", "succeeded"}:
            log(f"OpenAI Checkout status={confirm_status}; submit approval and retry confirm")
            approve_oaics_checkout(chatgpt_http, payload, processor, session_id, device_id, did, payment_proxy)
            checkout_confirm = confirm_openai_checkout(
                chatgpt_http, payload, processor, session_id, device_id, did, payment_proxy, confirmation_token
            )
            intent_type = str(checkout_confirm.get("type") or "")
            client_secret = str(checkout_confirm.get("client_secret") or "")
            return_url = str(checkout_confirm.get("confirm_return_url") or return_url)
            confirm_status = str(checkout_confirm.get("status") or "").lower()
        if not client_secret:
            refreshed = resolve_oaics_checkout(chatgpt_http, payload, processor, session_id, device_id)
            if str(refreshed.get("payment_status") or "").lower() == "paid":
                return_status = finalize_return(chatgpt_http, payload, processor, session_id, device_id, return_url)
                subscription = verify_subscription_state(
                    chatgpt_http, payload, processor, session_id, device_id
                )
                return {
                    "status": "success" if subscription.get("verified") else "pending_verification",
                    "attempt": attempt,
                    "checkout_session_id": session_id,
                    "processor_entity": processor,
                    "checkout_amount": amount,
                    "checkout_currency": currency.upper(),
                    "intent_type": "server_confirmed",
                    "intent_status": str(refreshed.get("payment_status") or "paid"),
                    "return_http_status": return_status,
                    "subscription": subscription,
                }
            raise RuntimeError(
                f"OpenAI Checkout confirm status={confirm_status or 'unknown'} without payment client secret"
            )
    log(f"OpenAI Checkout confirm returned {intent_type}")

    intent = confirm_stripe_intent(
        stripe_http, pk, intent_type, client_secret, confirmation_token, return_url
    )
    status = str(intent.get("status") or "")
    action = next_action_payload(intent)
    log(f"Stripe {intent_type} status={status or '-'}")
    if action:
        return verification_result(
            attempt, session_id, processor, pk, intent_type, client_secret, action, amount, currency
        )

    if bool(state.get("requires_manual_approval")) and status not in {"succeeded", "processing"}:
        log(f"Attempt {attempt}: submit ChatGPT Checkout approval")
        approve_oaics_checkout(chatgpt_http, payload, processor, session_id, device_id, did, payment_proxy)
        try:
            intent = confirm_stripe_intent(
                stripe_http, pk, intent_type, client_secret, confirmation_token, return_url
            )
        except Exception as exc:
            log(f"Second Stripe confirm returned {type(exc).__name__}; retrieving intent", "warn")
            intent = retrieve_stripe_intent(stripe_http, pk, intent_type, client_secret)
        status = str(intent.get("status") or "")
        action = next_action_payload(intent)
        log(f"Stripe {intent_type} after approval status={status or '-'}")
        if action:
            return verification_result(
                attempt, session_id, processor, pk, intent_type, client_secret, action, amount, currency
            )

    if status not in {"succeeded", "processing"}:
        decline = intent.get("last_setup_error") or intent.get("last_payment_error") or {}
        detail = api_error(intent) or str(decline.get("message") or decline.get("code") or status or "unknown")
        raise RuntimeError(f"Stripe {intent_type} did not complete: {detail}")

    if intent_type == "payment_intent" and status == "succeeded":
        log("Payment succeeded; checking post-payment card attachment")
        try:
            intent = retrieve_stripe_intent(stripe_http, pk, intent_type, client_secret)
            status = str(intent.get("status") or status)
        except Exception as exc:
            log(f"Post-payment attachment check skipped: {type(exc).__name__}", "warn")
    binding = post_payment_binding_state(intent_type, intent)
    return_status = finalize_return(chatgpt_http, payload, processor, session_id, device_id, return_url)
    subscription = verify_subscription_state(
        chatgpt_http, payload, processor, session_id, device_id
    )
    if binding.get("payment_first"):
        log(f"Post-payment card binding status={binding.get('card_binding_status')}")
    return {
        "status": "success" if subscription.get("verified") else "pending_verification",
        "attempt": attempt,
        "checkout_session_id": session_id,
        "processor_entity": processor,
        "checkout_amount": amount,
        "checkout_currency": currency.upper(),
        "intent_type": intent_type,
        "intent_status": status,
        "return_http_status": return_status,
        "subscription": subscription,
        **binding,
    }


def run(payload: dict[str, Any]) -> dict[str, Any]:
    if str(payload.get("mode") or "").lower() == "resume":
        session_id = str(payload.get("checkout_session_id") or "").strip()
        pk = str(payload.get("stripe_publishable_key") or "").strip()
        intent_type = str(payload.get("intent_type") or "").strip()
        client_secret = str(payload.get("intent_client_secret") or "").strip()
        if not session_id or not pk or intent_type not in {"setup_intent", "payment_intent"} or not client_secret:
            raise ValueError("resume context is incomplete")
        proxy = normalize_proxy(str(payload.get("proxy") or ""))
        http = sc.build_http(proxy or None)
        resume_cookies = dict(payload.get("session_cookies") or {})
        resume_device_id = str(payload.get("checkout_device_id") or resume_cookies.get("oai-did") or uuid.uuid4())
        install_cookies(http, resume_cookies, resume_device_id)
        log("Verification completed; retrieving the original Stripe intent")
        intent = retrieve_stripe_intent(http, pk, intent_type, client_secret)
        status = str(intent.get("status") or "")
        action = next_action_payload(intent)
        if action or status in {"requires_action", "requires_payment_method", "requires_confirmation"}:
            return {
                "status": "verification_required",
                "checkout_session_id": session_id,
                "stripe_publishable_key": pk,
                "intent_type": intent_type,
                "intent_client_secret": client_secret,
                "next_action": action,
            }
        if status not in {"succeeded", "processing"}:
            raise RuntimeError(f"Stripe intent status={status or 'unknown'}")
        binding = post_payment_binding_state(intent_type, intent)
        if binding.get("payment_first"):
            log(f"Post-payment card binding status={binding.get('card_binding_status')}")
        return {
            "status": "success",
            "checkout_session_id": session_id,
            "intent_type": intent_type,
            "intent_status": status,
            **binding,
        }

    provided_confirmation_token = str(payload.get("confirmation_token") or "").strip()
    if provided_confirmation_token and not re.fullmatch(r"ctoken_[A-Za-z0-9]+", provided_confirmation_token):
        raise ValueError("ConfirmationToken ID is invalid")
    saved_payment_method_id = str(payload.get("saved_payment_method_id") or "").strip()
    if saved_payment_method_id and not re.fullmatch(r"pm_[A-Za-z0-9]+", saved_payment_method_id):
        raise ValueError("saved PaymentMethod ID is invalid")
    cards = payload.get("cards") if isinstance(payload.get("cards"), list) else []
    if provided_confirmation_token and not cards:
        cards = [{}]
    elif saved_payment_method_id and not cards:
        cards = [{"saved_payment_method_id": saved_payment_method_id}]
    if not cards:
        raise ValueError("at least one card, saved PaymentMethod, or ConfirmationToken is required")
    raw_proxies = payload.get("proxies") if isinstance(payload.get("proxies"), list) else []
    proxies: list[str] = []
    for value in [*raw_proxies, payload.get("proxy")]:
        normalized = normalize_proxy(str(value or ""))
        if normalized and normalized not in proxies:
            proxies.append(normalized)
    if not proxies:
        raise ValueError("at least one payment proxy is required")
    try:
        card_retry_count = int(payload.get("card_retry_count", 2))
    except (TypeError, ValueError):
        card_retry_count = 2
    card_retry_count = max(0, min(10, card_retry_count))
    try:
        card_retry_delay = float(payload.get("card_retry_delay", 1))
    except (TypeError, ValueError):
        card_retry_delay = 1.0
    card_retry_delay = max(1.0, min(10.0, card_retry_delay))
    last_error = ""
    protocol_attempt = 0
    for proxy_index, proxy in enumerate(proxies, 1):
        log(f"Payment route {proxy_index}/{len(proxies)} selected")
        proxy_payload = dict(payload)
        proxy_payload["proxy"] = proxy
        switch_proxy = False
        for card_index, raw_card in enumerate(cards, 1):
            for retry_index in range(card_retry_count + 1):
                protocol_attempt += 1
                log(
                    f"Card {card_index}/{len(cards)} submission "
                    f"{retry_index + 1}/{card_retry_count + 1}"
                )
                try:
                    result = attempt_payment(proxy_payload, dict(raw_card or {}), protocol_attempt)
                    if result.get("status") in {"success", "verification_required", "pending_verification"}:
                        result["card_index"] = card_index
                        result["card_submission"] = retry_index + 1
                        result["proxy_attempt"] = proxy_index
                        return result
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    log(
                        f"Card {card_index} submission {retry_index + 1} failed: {last_error}",
                        "warn",
                    )
                    if "OPENAI_CONFIRM_BLOCKED" in last_error:
                        switch_proxy = True
                        if proxy_index < len(proxies):
                            log("OpenAI confirm blocked; switching to the next US payment route", "warn")
                        break
                    if retry_index < card_retry_count:
                        log(f"Retrying the same card in {card_retry_delay:g} second(s)")
                        time.sleep(card_retry_delay)
            if switch_proxy:
                break
        if switch_proxy:
            continue
    if last_error.startswith("RuntimeError: "):
        last_error = last_error[len("RuntimeError: "):]
    raise RuntimeError(last_error or "all card/proxy attempts failed")


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        result = run(payload)
        event("result", result=result)
        return 0
    except Exception as exc:
        event("error", error=f"{type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
