from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from urllib.parse import urlsplit, urlunsplit

from curl_ca_bundle import curl_session_kwargs

try:
    from curl_cffi.requests import Session as CurlSession
except Exception:  # pragma: no cover - exercised only in a minimal install
    CurlSession = None

try:
    import requests
except Exception:  # pragma: no cover - exercised only in a minimal install
    requests = None


TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
# Keep probes short: full dual-pool checks must finish well under the app timeout (~8s).
CONNECT_TIMEOUT = 2.0
READ_TIMEOUT = 3.0
MAX_PROXIES_PER_POOL = 12
DEFAULT_MATCH_LIMIT = 5
TRANSPORTS = ("curl_firefox144", "requests_openssl")


def _redact_proxy(proxy: str) -> str:
    """Keep diagnostics useful without echoing proxy credentials."""
    try:
        parsed = urlsplit(str(proxy))
        if not parsed.scheme or not parsed.netloc:
            return str(proxy)
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        return urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment))
    except Exception:
        return "<proxy>"


def _redact_error(error: str, proxy: str) -> str:
    message = str(error or "")
    return message.replace(str(proxy or ""), _redact_proxy(proxy))[:240]


def _country(response) -> str:
    text = str(getattr(response, "text", "") or "").strip()
    fields = {
        line.split("=", 1)[0].strip().lower(): line.split("=", 1)[1].strip()
        for line in text.splitlines()
        if "=" in line
    }
    value = fields.get("loc") or fields.get("country") or fields.get("countrycode")
    if value:
        return str(value).upper()[:8]
    try:
        body = response.json()
    except Exception:
        body = None
    if isinstance(body, dict):
        value = body.get("country_code") or body.get("countryCode") or body.get("country")
        if value:
            return str(value).upper()[:8]
    if len(text) <= 8 and text.isalpha():
        return text.upper()
    return ""


def _probe_client(proxy: str, client_name: str):
    session = None
    try:
        if client_name.startswith("curl_"):
            if CurlSession is None:
                raise RuntimeError("curl_cffi unavailable")
            session = CurlSession(
                impersonate=client_name.removeprefix("curl_"),
                **curl_session_kwargs(),
            )
        else:
            if requests is None:
                raise RuntimeError("requests unavailable")
            session = requests.Session()
        session.trust_env = False
        session.proxies = {"http": proxy, "https": proxy}
        response = session.get(TRACE, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        status = int(getattr(response, "status_code", 0) or 0)
        country = _country(response) if status == 200 else ""
        return {"transport": client_name, "status": status, "country": country}
    except Exception as exc:
        return {"transport": client_name, "status": 0, "country": "", "error": str(exc)[:240]}
    finally:
        try:
            if session is not None:
                session.close()
        except Exception:
            pass


def check(proxy, expected):
    proxy = str(proxy or "").strip()
    expected = str(expected or "US").upper()
    any_country = expected in {"", "ANY", "AUTO", "*"}
    attempts = []

    def _cancel(pending_futures):
        for future in list(pending_futures):
            future.cancel()

    # Probe transports in parallel so one slow TLS stack does not serialize the budget.
    with ThreadPoolExecutor(max_workers=max(1, len(TRANSPORTS))) as pool:
        futures = {pool.submit(_probe_client, proxy, name): name for name in TRANSPORTS}
        pending = set(futures)
        while pending:
            done, pending = wait(
                pending,
                return_when=FIRST_COMPLETED,
                timeout=CONNECT_TIMEOUT + READ_TIMEOUT + 1.0,
            )
            if not done:
                for future in list(pending):
                    attempts.append({
                        "transport": futures[future],
                        "status": 0,
                        "country": "",
                        "error": "probe_cancelled",
                    })
                _cancel(pending)
                break
            for future in done:
                try:
                    result = future.result()
                except Exception as exc:
                    result = {
                        "transport": futures[future],
                        "status": 0,
                        "country": "",
                        "error": str(exc)[:240],
                    }
                attempts.append(result)
                country = str(result.get("country") or "").upper()
                if any_country and country:
                    _cancel(pending)
                    return {
                        "proxy": proxy,
                        "state": "match",
                        "country": country,
                        "transport": result.get("transport"),
                        "attempts": attempts,
                    }
                if not any_country and country == expected:
                    _cancel(pending)
                    return {
                        "proxy": proxy,
                        "state": "match",
                        "country": expected,
                        "transport": result.get("transport"),
                        "attempts": attempts,
                    }
                # Hard mismatch from a successful response: no need for more transports.
                if country and not any_country and country != expected:
                    _cancel(pending)
                    return {
                        "proxy": proxy,
                        "state": "mismatch",
                        "country": country,
                        "attempts": attempts,
                    }

    countries = [str(item.get("country") or "") for item in attempts if item.get("country")]
    if any_country:
        return {
            "proxy": proxy,
            "state": "inconclusive",
            "country": "",
            "attempts": attempts,
        }
    mismatch = next((value for value in countries if value != expected), "")
    return {
        "proxy": proxy,
        "state": "mismatch" if mismatch else "inconclusive",
        "country": mismatch,
        "attempts": attempts,
    }


def _unique(values) -> list[str]:
    source = []
    for item in values:
        value = str(item or "").strip()
        if value and value not in source:
            source.append(value)
    return source


def validate(values, expected, limit=DEFAULT_MATCH_LIMIT, max_probe=MAX_PROXIES_PER_POOL):
    source = _unique(values)[: max(1, min(100, int(max_probe or MAX_PROXIES_PER_POOL)))]
    need = max(1, min(30, int(limit or DEFAULT_MATCH_LIMIT)))
    results = []
    if not source:
        return [], 0, [], [], []

    workers = min(16, max(1, len(source)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(check, proxy, expected): proxy for proxy in source}
        pending = set(futures)
        while pending:
            done, pending = wait(pending, return_when=FIRST_COMPLETED, timeout=6)
            if not done:
                # Overall wait exceeded: mark remaining as inconclusive and stop.
                for future in list(pending):
                    future.cancel()
                    results.append({
                        "proxy": futures[future],
                        "state": "inconclusive",
                        "error": "probe_cancelled",
                        "attempts": [],
                    })
                break
            for future in done:
                try:
                    results.append(future.result())
                except Exception as exc:
                    results.append({
                        "proxy": futures[future],
                        "state": "inconclusive",
                        "error": str(exc)[:240],
                        "attempts": [],
                    })
            matches = sum(1 for item in results if item.get("state") == "match")
            if matches >= need:
                for future in list(pending):
                    future.cancel()
                    results.append({
                        "proxy": futures[future],
                        "state": "inconclusive",
                        "error": "skipped_after_enough_matches",
                        "attempts": [],
                    })
                break

    valid = [item["proxy"] for item in results if item.get("state") == "match"][:need]
    inconclusive = [item["proxy"] for item in results if item.get("state") == "inconclusive"][:need]
    mismatch = [item["proxy"] for item in results if item.get("state") == "mismatch"]
    diagnostics = []
    for item in results:
        attempts = []
        for attempt in item.get("attempts") or []:
            safe_attempt = dict(attempt)
            if safe_attempt.get("error"):
                safe_attempt["error"] = _redact_error(safe_attempt["error"], item.get("proxy") or "")
            attempts.append(safe_attempt)
        diagnostics.append({
            "proxy": _redact_proxy(item.get("proxy") or ""),
            "state": item.get("state"),
            "country": item.get("country") or "",
            "attempts": attempts,
        })
    return valid, len(source), inconclusive, mismatch, diagnostics


def main():
    data = json.loads(sys.stdin.read() or "{}")
    if "proxies" in data:
        expected = str(data.get("expected") or "US").upper()
        limit = max(1, min(30, int(data.get("limit") or DEFAULT_MATCH_LIMIT)))
        max_probe = max(1, min(30, int(data.get("max_probe") or MAX_PROXIES_PER_POOL)))
        valid, total, inconclusive, mismatch, diagnostics = validate(
            data.get("proxies") or [], expected, limit, max_probe
        )
        # Prefer real matches; if none, keep inconclusive for caller soft-fallback.
        result = {
            "ok": bool(valid or inconclusive),
            "proxies": valid or inconclusive[:limit],
            "expected": expected,
            "total": total,
            "valid": len(valid),
            "inconclusive": inconclusive,
            "mismatch": mismatch,
            "diagnostics": diagnostics,
        }
        print(json.dumps(result, ensure_ascii=True))
        return 0 if result["proxies"] else 2

    limit = max(1, min(30, int(data.get("limit") or DEFAULT_MATCH_LIMIT)))
    max_probe = max(1, min(30, int(data.get("max_probe") or MAX_PROXIES_PER_POOL)))
    entry_values = data.get("entry") or []
    exit_values = data.get("exit") or []
    # Bind/create pool: accept any live exit country (billing will follow it).
    # Promo pool still prefers TR but soft-falls back via app inconclusive reuse.
    entry_expected = str(data.get("entry_expected") or "ANY").upper()
    # Default ANY so pool1==pool2 (same sticky line) is allowed for link generation.
    exit_expected = str(data.get("exit_expected") or "ANY").upper()

    # Probe both pools concurrently so dual-pool checks stay under app timeout.
    with ThreadPoolExecutor(max_workers=2) as pool:
        entry_future = pool.submit(validate, entry_values, entry_expected, limit, max_probe)
        exit_future = pool.submit(validate, exit_values, exit_expected, limit, max_probe)
        entry, entry_total, entry_inconclusive, entry_mismatch, entry_diag = entry_future.result(timeout=7)
        exit_list, exit_total, exit_inconclusive, exit_mismatch, exit_diag = exit_future.result(timeout=7)

    result = {
        "ok": bool((entry or entry_inconclusive) and (exit_list or exit_inconclusive)),
        "entry": entry,
        "exit": exit_list,
        "entry_total": entry_total,
        "exit_total": exit_total,
        "entry_valid": len(entry),
        "exit_valid": len(exit_list),
        "entry_inconclusive": entry_inconclusive,
        "exit_inconclusive": exit_inconclusive,
        "entry_mismatch": entry_mismatch,
        "exit_mismatch": exit_mismatch,
        "entry_diagnostics": entry_diag,
        "exit_diagnostics": exit_diag,
    }
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
