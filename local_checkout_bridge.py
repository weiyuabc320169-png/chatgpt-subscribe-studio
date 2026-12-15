from __future__ import annotations

import json
import re
import sys
import traceback
from dataclasses import asdict
from pathlib import Path

from checkout_link_extractor import (
    CheckoutExtractor,
    Credentials,
    ExtractorConfig,
    checkout_short_url,
    safe_close,
)


def safe_error_text(exc: Exception) -> str:
    text = f"{type(exc).__name__}: {exc}"
    text = re.sub(r"(?i)(bearer\s+)[^\s,;]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(cookie\s*[:=]\s*)[^\r\n]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?<=://)[^/@\s]+:[^/@\s]+@", "[REDACTED]@", text)
    text = re.sub(r"\beyJ[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+){1,2}\b", "[REDACTED_TOKEN]", text)
    return text[:1200]


def compact_trace(exc: Exception) -> list[str]:
    frames = traceback.extract_tb(exc.__traceback__)[-6:]
    return [f"{Path(frame.filename).name}:{frame.lineno}:{frame.name}" for frame in frames]


def main() -> int:
    payload = json.loads(sys.stdin.read() or "{}")
    access_token = str(payload.get("access_token") or "").strip()
    entry_proxy = str(payload.get("entry_proxy") or "").strip()
    exit_proxy = str(payload.get("exit_proxy") or "").strip()
    if not access_token:
        raise ValueError("AT_REQUIRED")
    if not entry_proxy or not exit_proxy:
        raise ValueError("PROXY_REQUIRED")

    mode = str(payload.get("mode") or "extract").strip().lower()
    # checkout_country: AUTO = follow proxy egress; PH/US/... = fixed billing.
    # Fixed PH → PHP Philippine short-link style checkout. Proxies may be any
    # region, but OpenAI still prefers egress that matches billing country.
    billing_country = str(
        payload.get("billing_country") or payload.get("checkout_country") or "AUTO"
    ).strip().upper() or "AUTO"
    currency = str(payload.get("currency") or "AUTO").strip().upper() or "AUTO"
    if billing_country not in {"", "AUTO"} and not re.fullmatch(r"[A-Z]{2}", billing_country):
        raise ValueError("INVALID_BILLING_COUNTRY")
    if currency not in {"", "AUTO"} and not re.fullmatch(r"[A-Z]{3}", currency):
        raise ValueError("INVALID_CURRENCY")
    if billing_country in {"", "AUTO"}:
        billing_country = "AUTO"
        currency = "AUTO"
        align_billing = True
        checkout_proxy_country = "US"
        update_proxy_country = "TR"
    else:
        if currency in {"", "AUTO"}:
            from checkout_link_extractor import currency_for_country

            currency = currency_for_country(billing_country)
        align_billing = bool(payload.get("align_billing_to_proxy", False))
        checkout_proxy_country = billing_country
        update_proxy_country = str(payload.get("update_proxy_country") or "TR").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", update_proxy_country):
            update_proxy_country = "TR"

    ui_mode = str(payload.get("checkout_ui_mode") or "custom").strip().lower()
    if ui_mode not in {"custom", "hosted"}:
        ui_mode = "custom"

    extractor = CheckoutExtractor(
        Credentials(
            access_token=access_token,
            session_cookie=str(payload.get("session_cookie") or ""),
        ),
        ExtractorConfig(
            billing_country=billing_country,
            currency=currency,
            payment_locale="en",
            checkout_proxy_country=checkout_proxy_country,
            update_proxy_country=update_proxy_country,
            checkout_proxy=entry_proxy,
            update_proxy=exit_proxy,
            checkout_attempts=6,
            update_attempts=8,
            full_attempts=2,
            timeout=30.0,
            cf_retry_delay=1.0,
            live_trace_timeout=6.0,
            sentinel_timeout=30.0,
            checkout_budget_seconds=90.0,
            verify_proxy_country=False,
            align_billing_to_proxy=align_billing,
            checkout_ui_mode=ui_mode,
        ),
        logger=lambda message: print(str(message), file=sys.stderr, flush=True),
    )
    if mode == "initialize":
        session = None
        try:
            session, checkout = extractor._create_checkout_with_retry(entry_proxy)
            try:
                extractor.last_session_cookies = {
                    str(name): str(value)
                    for name, value in dict(session.cookies.get_dict()).items()
                    if str(name) and str(value)
                }
            except Exception:
                extractor.last_session_cookies = {}
            extractor.last_checkout_proxy = entry_proxy
            result = {
                "ok": True,
                "cs_id": checkout["cs_id"],
                "long_url": checkout_short_url(
                    checkout["cs_id"],
                    checkout["billing_country"],
                    checkout.get("processor_entity") or "",
                ),
                "processor_entity": checkout.get("processor_entity") or "openai_llc",
                "initialization_only": True,
            }
        finally:
            safe_close(session)
    else:
        result = asdict(extractor.extract())
    result.update(
        {
            "checkout_session_id": result.get("cs_id") or "",
            "checkout_url": result.get("long_url") or "",
            "short_link": result.get("long_url") or "",
            "checkout_device_id": extractor.device_id,
            "checkout_chatgpt_session_id": extractor.chatgpt_session_id,
            "checkout_user_agent": extractor.config.user_agent,
            "session_cookies": extractor.last_session_cookies,
            "checkout_proxy": extractor.last_checkout_proxy or entry_proxy,
            "source": "local_checkout_extractor",
        }
    )
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": safe_error_text(exc),
                    "trace": compact_trace(exc),
                },
                ensure_ascii=True,
                separators=(",", ":"),
            ),
            flush=True,
        )
        raise SystemExit(1)
