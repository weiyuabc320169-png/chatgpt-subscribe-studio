"""Small Stripe transport compatibility layer used by the protocol worker."""

from __future__ import annotations

import os
import time
from typing import Any

from curl_ca_bundle import curl_session_kwargs, is_ca_bundle_error

try:
    from curl_cffi.requests import Session
except ImportError:  # pragma: no cover - dependency is declared in requirements.txt
    Session = None  # type: ignore[assignment]


STRIPE_API = "https://api.stripe.com"
STRIPE_VERSION_FULL = "2020-08-27"
DEFAULT_STRIPE_RUNTIME_VERSION = "3"
STRIPE_PROXY_REUSE_ATTEMPTS = max(
    1, min(10, int(os.getenv("STRIPE_PROXY_REUSE_ATTEMPTS", "3")))
)


def _retryable_transport_error(exc: Exception) -> bool:
    if is_ca_bundle_error(exc):
        return False
    message = f"{type(exc).__name__}: {exc}".lower()
    return any(
        marker in message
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


class RotatingStripeSession:
    def __init__(
        self,
        proxy: str | None = None,
        *,
        impersonate: str = "chrome136",
        retry_attempts: int = STRIPE_PROXY_REUSE_ATTEMPTS,
        retry_delay: float = 0.5,
    ) -> None:
        self.proxy = str(proxy or "").strip()
        self.impersonate = impersonate
        self.retry_attempts = max(1, min(10, int(retry_attempts)))
        self.retry_delay = max(0.0, min(5.0, float(retry_delay)))
        self._session: Any = None

    def _open(self) -> Any:
        if Session is None:
            raise RuntimeError("STRIPE_TRANSPORT_DEPENDENCY_MISSING: curl_cffi")
        session = Session(impersonate=self.impersonate, **curl_session_kwargs())
        try:
            session.trust_env = False
        except Exception:
            pass
        if self.proxy:
            session.proxies = {"http": self.proxy, "https": self.proxy}
        self._session = session
        return session

    def _reset(self) -> None:
        current, self._session = self._session, None
        try:
            if current is not None:
                current.close()
        except Exception:
            pass

    def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        last_error: Exception | None = None
        for attempt in range(1, self.retry_attempts + 1):
            session = self._session or self._open()
            try:
                return getattr(session, method)(url, **kwargs)
            except Exception as exc:
                if not _retryable_transport_error(exc):
                    raise
                last_error = exc
                self._reset()
                if attempt < self.retry_attempts and self.retry_delay:
                    time.sleep(self.retry_delay)
        assert last_error is not None
        raise RuntimeError(
            f"STRIPE_PROXY_RETRY_EXHAUSTED: {self.retry_attempts} fresh connection(s); "
            f"last={type(last_error).__name__}: {last_error}"
        ) from last_error

    def get(self, url: str, **kwargs: Any) -> Any:
        return self._request("get", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Any:
        return self._request("post", url, **kwargs)

    def close(self) -> None:
        self._reset()


def build_http(
    proxy: str | None = None,
    *,
    impersonate: str = "chrome136",
    retry_attempts: int = STRIPE_PROXY_REUSE_ATTEMPTS,
    retry_delay: float = 0.5,
) -> Any:
    return RotatingStripeSession(
        proxy,
        impersonate=impersonate,
        retry_attempts=retry_attempts,
        retry_delay=retry_delay,
    )


def _stripe_headers() -> dict[str, str]:
    return {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://js.stripe.com",
        "Referer": "https://js.stripe.com/",
        "User-Agent": "Mozilla/5.0",
    }


def _find_next_action(value: Any) -> dict[str, Any]:
    stack = [value]
    visited: set[int] = set()
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            direct = current.get("next_action")
            if isinstance(direct, dict):
                return direct
            identity = id(current)
            if identity in visited:
                continue
            visited.add(identity)
            stack.extend(reversed(list(current.values())))
        elif isinstance(current, list):
            identity = id(current)
            if identity in visited:
                continue
            visited.add(identity)
            stack.extend(reversed(current))
    return {}
