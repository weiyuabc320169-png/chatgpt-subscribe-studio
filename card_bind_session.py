from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import sys
import time
import uuid
from typing import Any

from curl_ca_bundle import curl_session_kwargs, is_ca_bundle_error

try:
    from requests import Session as RequestsSession
except ImportError:
    RequestsSession = None

try:
    from curl_cffi.requests import Session as CurlSession

    CURL_CFFI_AVAILABLE = True
except ImportError:
    CurlSession = None
    CURL_CFFI_AVAILABLE = False

ACCOUNT_FILE = os.getenv("ACCOUNT_FILE", "./data/accounts.jsonl")
PK_RE = re.compile(r"pk_(?:live|test)_[A-Za-z0-9]{24,}")
# openai_llc (US default portal) vs openai_ie (EU) Stripe account fingerprints.
PK_LLC = os.getenv(
    "CARD_BIND_PUBLISHABLE_KEY",
    "pk_live_EXAMPLE_LLC_REPLACE_ME",
).strip()
PK_IE = "pk_live_EXAMPLE_IE_REPLACE_ME"
LLC_FINGERPRINT = "C6h1nxGoI3"
IE_FINGERPRINT = "KslHRdbaPg"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0"
CARD_BIND_PROXY_REUSE_ATTEMPTS = max(
    1,
    min(
        10,
        int(
            os.getenv("CARD_BIND_SESSION_PROXY_REUSE_ATTEMPTS")
            or os.getenv("CARD_BIND_PROXY_REUSE_ATTEMPTS")
            or "3"
        ),
    ),
)
CARD_BIND_REQUEST_TIMEOUT = max(5, min(60, int(os.getenv("CARD_BIND_REQUEST_TIMEOUT", "45"))))


def find_publishable_key(value):
    if isinstance(value, dict):
        for key in ("publishable_key", "public_key", "stripe_publishable_key", "key"):
            candidate = str(value.get(key) or "").strip()
            if PK_RE.fullmatch(candidate):
                return candidate
        for item in value.values():
            found = find_publishable_key(item)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = find_publishable_key(item)
            if found:
                return found
    elif isinstance(value, str):
        match = PK_RE.search(value)
        if match:
            return match.group(0)
    return ""


def setup_intent_shard(client_secret):
    secret = str(client_secret or "")
    if LLC_FINGERPRINT in secret or "HOrSw" in secret:
        return "LLC"
    if IE_FINGERPRINT in secret or "Pj377" in secret:
        return "IE"
    return "UNKNOWN"


def resolve_publishable_key(client_secret, response_key=""):
    """Pick Stripe publishable key for the SetupIntent shard (LLC or IE).

    TR / EU egress often creates openai_ie SetupIntents. US egress usually
    creates openai_llc. Both are valid for binding — the card lands on that
    shard's billing portal (US portal for LLC, EU/IE portal for IE).
    """
    shard = setup_intent_shard(client_secret)
    key = str(response_key or "").strip()
    if key.startswith("pk_"):
        if LLC_FINGERPRINT in key or "HOrSw" in key:
            return key, "LLC"
        if IE_FINGERPRINT in key or "Pj377" in key:
            return key, "IE"
    if shard == "IE":
        return PK_IE, "IE"
    if shard == "LLC" and PK_LLC.startswith("pk_"):
        return PK_LLC, "LLC"
    if key.startswith("pk_"):
        return key, shard if shard != "UNKNOWN" else "LLC"
    if PK_LLC.startswith("pk_"):
        return PK_LLC, "LLC"
    return PK_IE, "IE"


# Back-compat alias used by older callers / tests.
def resolve_llc_publishable_key(client_secret, response_key=""):
    return resolve_publishable_key(client_secret, response_key)


def auto_us_billing(email):
    try:
        sys.path.insert(0, "/opt/paypal-pay")
        from paypal import models

        try:
            address = models._generate_address_from_online_map("US")
        except Exception:
            address = None
        if not address:
            address = models.generate_address("US")
        line1 = " ".join(x for x in [str(address.house_number or ""), str(address.street or "")] if x).strip()
        line2 = str(address.district or "")
        city = str(address.city or "")
        state = str(address.state or "")
        postal_code = str(address.postal_code or "")
    except Exception:
        line1 = "1600 Pennsylvania Avenue NW"
        line2 = ""
        city = "Washington"
        state = "DC"
        postal_code = "20500"
    names = ["James Wilson", "Michael Brown", "Daniel Miller", "David Anderson", "Robert Taylor", "William Thomas"]
    return {
        "name": random.choice(names),
        "email": str(email or ""),
        "phone": "+1202555%04d" % random.randint(100, 9999),
        "address": {
            "country": "US",
            "line1": line1,
            "line2": line2,
            "city": city,
            "state": state,
            "postal_code": postal_code,
        },
    }


def auto_tr_billing(email):
    """Billing for IE/EU shard (common when binding via TR proxies)."""
    names = [
        "Mehmet Yilmaz",
        "Ahmet Demir",
        "Emre Kaya",
        "Can Ozturk",
        "Burak Celik",
        "Murat Aydin",
    ]
    streets = [
        "Ataturk Bulvari 12",
        "Bagdat Caddesi 45",
        "Istiklal Caddesi 78",
        "Cumhuriyet Mahallesi 3",
        "Barbaros Bulvari 21",
    ]
    return {
        "name": random.choice(names),
        "email": str(email or ""),
        "phone": "+90555%07d" % random.randint(1000000, 9999999),
        "address": {
            "country": "TR",
            "line1": random.choice(streets),
            "line2": "",
            "city": "Istanbul",
            "state": "Istanbul",
            "postal_code": "34000",
        },
    }


def billing_for_shard(shard: str, email: str) -> dict:
    """Every protocol bind uses the same Fremont, NH 03044 billing address."""
    return {
        "name": "Michael Jones",
        "email": str(email or ""),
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


def safe_detail(value: object) -> str:
    text = str(value or "")
    text = re.sub(r"(?i)((?:https?|socks5h?)://)[^/@\s]+@", r"\1***@", text)
    text = re.sub(
        r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        "AT_REDACTED",
        text,
    )
    return text[:500]


def is_html_challenge_response(response: object) -> bool:
    """True when OpenAI/Cloudflare returned a browser challenge HTML page instead of JSON."""
    status = int(getattr(response, "status_code", 0) or 0)
    headers = getattr(response, "headers", {}) or {}
    content_type = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()
    server = str(headers.get("server") or headers.get("Server") or "").lower()
    body = str(getattr(response, "text", "") or "")
    lowered = body[:6000].lower()
    is_html = (
        "html" in content_type
        or body.lstrip().lower().startswith(("<!doctype", "<html"))
        or '<meta name="viewport"' in lowered
        or "challenge-platform" in lowered
    )
    if not is_html:
        return False
    if status in {401, 403, 429, 503} or not status:
        return True
    return (
        "cloudflare" in server
        or "challenge-platform" in lowered
        or "__cf$cv$params" in lowered
        or "just a moment" in lowered
        or "enable javascript" in lowered
        or "scale-appear" in lowered
    )


def response_detail(response: object) -> str:
    if is_html_challenge_response(response):
        headers = getattr(response, "headers", {}) or {}
        content_type = str(headers.get("content-type") or headers.get("Content-Type") or "")
        body = str(getattr(response, "text", "") or "")
        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else "HTML verification page"
        status = int(getattr(response, "status_code", 0) or 0)
        return safe_detail(
            f"OpenAI/Cloudflare HTML challenge blocked request "
            f"(HTTP {status}; content-type={content_type or 'unknown'}; title={title or 'n/a'}). "
            f"Rotate entry proxy / lower concurrency."
        )
    try:
        payload = response.json()
    except Exception:
        text = str(getattr(response, "text", "") or "")
        if text.lstrip().lower().startswith(("<!doctype", "<html")):
            return safe_detail("Upstream returned HTML instead of JSON (likely challenge/block)")
        return safe_detail(text)
    if isinstance(payload, dict):
        value = payload.get("detail") or payload.get("message") or payload.get("error")
        if isinstance(value, dict):
            value = value.get("message") or value.get("code") or value
        return safe_detail(value)
    return safe_detail(payload)


def retryable_transport_error(exc: Exception) -> bool:
    if is_ca_bundle_error(exc):
        return False
    detail = f"{type(exc).__name__}: {exc}".lower()
    return any(
        marker in detail
        for marker in (
            "connectionerror",
            "connecterror",
            "could not connect",
            "failed to connect",
            "connection closed",
            "connection reset",
            "proxyerror",
            "timeout",
            "timed out",
            "ssl",
            "tls",
            "curl: (7)",
            "curl: (28)",
            "curl: (35)",
            "curl: (52)",
            "curl: (55)",
            "curl: (56)",
        )
    )


def helper_error_payload(exc: Exception) -> dict[str, Any]:
    detail = safe_detail(f"{type(exc).__name__}: {exc}")
    lowered = detail.lower()
    if is_ca_bundle_error(exc):
        error = "CARD_BIND_TLS_CA_BUNDLE_ERROR"
        retryable = False
    elif isinstance(exc, ModuleNotFoundError):
        error = "CARD_BIND_DEPENDENCY_MISSING"
        retryable = False
    elif isinstance(exc, FileNotFoundError):
        error = "CARD_BIND_RUNTIME_FILE_MISSING"
        retryable = False
    elif "challenge" in lowered or "html verification" in lowered:
        error = "SETUP_INTENT_CHALLENGE_BLOCKED"
        retryable = True
    elif retryable_transport_error(exc) or "transport_fallback_exhausted" in lowered or "proxy_retry_exhausted" in lowered:
        error = "CARD_BIND_UPSTREAM_NETWORK_ERROR"
        retryable = True
    elif "missing dependencies" in lowered or "socks support" in lowered:
        error = "CARD_BIND_DEPENDENCY_MISSING"
        retryable = False
    else:
        error = "CARD_BIND_HELPER_ERROR"
        retryable = False
    return {"ok": False, "error": error, "detail": detail, "retryable": retryable}


def proxy_variants(proxy: str) -> list[str]:
    value = str(proxy or "").strip()
    variants = [value]
    lowered = value.lower()
    if lowered.startswith("socks5h://"):
        variants.append("socks5://" + value[len("socks5h://") :])
    elif lowered.startswith("socks5://"):
        variants.append("socks5h://" + value[len("socks5://") :])
    return variants


def _open_session(transport: str, candidate_proxy: str):
    if transport.startswith("curl_"):
        if not CURL_CFFI_AVAILABLE:
            raise ModuleNotFoundError("curl_cffi is not installed")
        impersonate = transport.replace("curl_", "", 1)
        http = CurlSession(impersonate=impersonate, **curl_session_kwargs())
    else:
        if RequestsSession is None:
            raise ModuleNotFoundError("requests is not installed")
        http = RequestsSession()
    http.trust_env = False
    if candidate_proxy and candidate_proxy.upper() != "DIRECT":
        http.proxies = {"http": candidate_proxy, "https": candidate_proxy}
    return http


def request_payment_method(account, proxy, cookies, headers):
    """POST payments/payment_method with transport + fingerprint + DNS-mode rotation."""
    curl_transports = []
    if CURL_CFFI_AVAILABLE:
        # Prefer browser-like fingerprints; rotate when CF interstitial appears.
        curl_transports = ["curl_firefox144", "curl_chrome131", "curl_chrome124", "curl_chrome146"]
    candidates = list(curl_transports)
    if RequestsSession is not None:
        candidates.append("requests_openssl")
    if not candidates:
        raise ModuleNotFoundError("Neither curl_cffi nor requests is installed")

    failures: list[str] = []
    last_detail = ""
    last_challenge_response = None
    last_http_response = None
    last_transport = ""

    for attempt in range(1, CARD_BIND_PROXY_REUSE_ATTEMPTS + 1):
        for candidate_proxy in proxy_variants(proxy):
            dns_mode = (
                "remote_dns"
                if candidate_proxy.lower().startswith("socks5h://")
                else "local_dns"
                if candidate_proxy.lower().startswith("socks5://")
                else "default"
            )
            for transport in candidates:
                label = transport if dns_mode == "default" else f"{transport}_{dns_mode}"
                label = f"{label}_round_{attempt}"
                http = None
                try:
                    http = _open_session(transport, candidate_proxy)
                    for name, value in dict(cookies).items():
                        try:
                            http.cookies.set(str(name), str(value), domain="chatgpt.com")
                        except Exception:
                            pass
                    response = http.post(
                        "https://chatgpt.com/backend-api/payments/payment_method",
                        json={"account_id": account.get("account_id")},
                        headers=headers,
                        timeout=CARD_BIND_REQUEST_TIMEOUT,
                    )
                    last_http_response = response
                    last_transport = label
                    if is_html_challenge_response(response):
                        last_challenge_response = response
                        failures.append(f"{label}=html_challenge_http_{getattr(response, 'status_code', '?')}")
                        continue
                    # Soft retry transient upstream 403/429/503 with next fingerprint/proxy variant.
                    status = int(getattr(response, "status_code", 0) or 0)
                    if status in {403, 429, 503} and attempt < CARD_BIND_PROXY_REUSE_ATTEMPTS:
                        detail = response_detail(response)
                        failures.append(f"{label}=http_{status}")
                        last_detail = detail
                        # Keep response for final classification if all retries fail.
                        continue
                    return response, label
                except Exception as exc:
                    failure = helper_error_payload(exc)
                    if failure["error"] != "CARD_BIND_UPSTREAM_NETWORK_ERROR":
                        raise
                    failures.append(f"{label}={type(exc).__name__}")
                    last_detail = failure["detail"]
                finally:
                    try:
                        if http is not None:
                            http.close()
                    except Exception:
                        pass
        if attempt < CARD_BIND_PROXY_REUSE_ATTEMPTS:
            time.sleep(0.45)

    if last_challenge_response is not None and last_http_response is last_challenge_response:
        return last_challenge_response, last_transport or "challenge_exhausted"
    if last_http_response is not None:
        return last_http_response, last_transport or "status_retry_exhausted"
    raise RuntimeError(
        "TRANSPORT_FALLBACK_EXHAUSTED: "
        + "; ".join(failures)
        + "; last="
        + last_detail
    )


def classify_setup_intent_failure(response, transport: str) -> dict[str, Any]:
    status = int(getattr(response, "status_code", 0) or 0)
    detail = response_detail(response)
    lowered = detail.lower()
    if is_html_challenge_response(response) or "html challenge" in lowered:
        error = "SETUP_INTENT_CHALLENGE_BLOCKED"
        retryable = True
    elif "no payment account exists" in lowered:
        error = "SETUP_INTENT_FAILED"
        retryable = True
    elif status in {403, 429, 502, 503, 504}:
        error = "SETUP_INTENT_FAILED"
        retryable = True
    else:
        error = "SETUP_INTENT_FAILED"
        retryable = False
    return {
        "ok": False,
        "error": error,
        "status": status,
        "detail": detail[:300],
        "transport": transport,
        "retryable": retryable,
    }


def main():
    email = str(sys.argv[1] if len(sys.argv) > 1 else "").strip().lower()
    account = None
    access_token_override = str(sys.argv[3] if len(sys.argv) > 3 else "").strip()
    email_candidate = None
    if os.path.isfile(ACCOUNT_FILE):
        with open(ACCOUNT_FILE, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                try:
                    item = json.loads(line)
                except Exception:
                    continue
                if access_token_override and str(item.get("access_token") or "").strip() == access_token_override:
                    account = item
                    break
                if str(item.get("email") or "").strip().lower() == email:
                    email_candidate = item
    if not account and access_token_override:
        try:
            segment = access_token_override.split(".")[1]
            segment += "=" * (-len(segment) % 4)
            claims = json.loads(base64.urlsafe_b64decode(segment.encode()).decode())
            auth = claims.get("https://api.openai.com/auth") or {}
            profile = claims.get("https://api.openai.com/profile") or {}
            account_id = str(auth.get("chatgpt_account_id") or claims.get("account_id") or "").strip()
            token_hash = hashlib.sha256(access_token_override.encode()).hexdigest()
            decoded_email = str(
                profile.get("email")
                or claims.get("email")
                or email
                or f"external-{token_hash[:16]}@example.com"
            ).strip().lower()
            record_id = hashlib.sha256(("external-at:" + account_id).encode()).hexdigest()[:12]
            device_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "reg153-external-at:" + account_id))
            account = {
                "id": record_id,
                "email": decoded_email,
                "account_id": account_id,
                "access_token": access_token_override,
                "session_cookies": {"oai-did": device_id},
                "proxy": "DIRECT",
            }
        except Exception:
            account = None
    if not account:
        account = email_candidate
    if not account:
        print(json.dumps({"ok": False, "error": "ACCOUNT_NOT_FOUND"}))
        return 2
    if access_token_override:
        account = dict(account)
        account["access_token"] = access_token_override
    proxy = str(sys.argv[2] if len(sys.argv) > 2 else account.get("proxy") or "").strip()
    cookies = account.get("session_cookies") or {}
    if isinstance(cookies, str):
        try:
            cookies = json.loads(cookies)
        except Exception:
            cookies = {}
    headers = {
        "Authorization": "Bearer " + str(account.get("access_token") or ""),
        "ChatGPT-Account-Id": str(account.get("account_id") or ""),
        "OAI-Device-Id": str(cookies.get("oai-did") or ""),
        "User-Agent": UA,
        "Accept": "*/*",
        "Origin": "https://chatgpt.com",
        "Referer": "https://chatgpt.com/",
        "Content-Type": "application/json",
    }
    response, transport = request_payment_method(account, proxy, cookies, headers)
    try:
        data = response.json() or {}
    except Exception:
        data = {}
    secret = str(data.get("client_secret") or "")
    if response.status_code != 200 or not secret.startswith("seti_"):
        payload = classify_setup_intent_failure(response, transport)
        # Prefer JSON detail when present and not a challenge page.
        if not is_html_challenge_response(response):
            raw = data.get("detail") or data.get("error") or ""
            if raw:
                payload["detail"] = safe_detail(raw)[:300]
                if "no payment account exists" in str(raw).lower():
                    payload["retryable"] = True
        print(json.dumps(payload))
        return 3
    publishable_key, shard = resolve_publishable_key(secret, find_publishable_key(data))
    if not str(publishable_key or "").startswith("pk_"):
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "SETUP_INTENT_NO_PUBLISHABLE_KEY",
                    "status": 502,
                    "detail": f"No publishable key for shard={shard}",
                    "transport": transport,
                    "retryable": False,
                }
            )
        )
        return 4
    # LLC → US billing (US portal); IE → TR billing (typical for TR/EU egress).
    billing = billing_for_shard(shard, account.get("email") or email)
    processor = "openai_ie" if shard == "IE" else "openai_llc"
    print(
        json.dumps(
            {
                "ok": True,
                "client_secret": secret,
                "publishable_key": publishable_key,
                "publishable_key_source": processor,
                "stripe_shard": shard,
                "processor_entity": processor,
                "record_id": str(account.get("id") or ""),
                "account_email": account.get("email") or email,
                "billing_details": billing,
                "transport": transport,
            }
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(json.dumps(helper_error_payload(exc)))
        raise SystemExit(10)
