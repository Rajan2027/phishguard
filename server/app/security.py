import hmac
import threading
import time
from collections import defaultdict, deque

from fastapi import Header, HTTPException, Request

from app import config

def verify_admin(request: Request, x_admin_token: str | None = Header(default=None)):
    expected = config.ADMIN_TOKEN
    if not expected:
        raise HTTPException(status_code=503, detail="Admin authentication is not configured")
    key = client_key(request, "admin-fail")
    if not x_admin_token or not hmac.compare_digest(x_admin_token, expected):
        limiter.check(key, config.ADMIN_FAIL_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS)  # only failures count
        if x_admin_token:
            from app import activity
            activity.record_event("admin_token_rejected")
        raise HTTPException(status_code=401, detail="Invalid admin token")

class InMemoryRateLimiter:
    """Single-process limiter. Use a shared store (e.g. Redis) for multi-worker production."""
    def __init__(self):
        self._events = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window: int, cost: int = 1):
        now = time.monotonic()
        with self._lock:
            events = self._events[key]
            while events and events[0] <= now - window:
                events.popleft()
            if len(events) + cost > limit:
                retry = max(1, int(window - (now - events[0]))) if events else window
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded",
                    headers={"Retry-After": str(retry)},
                )
            events.extend([now] * cost)
            if len(self._events) > 10000:
                for k in [k for k, v in self._events.items() if not v or v[-1] <= now - window]:
                    del self._events[k]

limiter = InMemoryRateLimiter()

def client_ip(request: Request) -> str:
    """The caller's address. Behind trusted proxies, the X-Forwarded-For entry the nearest proxy added."""
    count = config.TRUSTED_PROXY_COUNT
    if count > 0:
        parts = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",") if part.strip()]
        if len(parts) >= count:
            return parts[-count]
    return request.client.host if request.client else "unknown"


def client_key(request: Request, bucket: str) -> str:
    return f"{bucket}:{client_ip(request)}"

def limit_confirm(request: Request):
    limiter.check(client_key(request, "confirm"), config.CONFIRM_RATE_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS)

def limit_feedback(request: Request):
    limiter.check(client_key(request, "feedback"), config.FEEDBACK_RATE_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS)


def limit_age(request: Request):
    limiter.check(client_key(request, "age"), config.AGE_RATE_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS)


def limit_auth(request: Request):
    limiter.check(client_key(request, "auth"), config.AUTH_RATE_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS)


def limit_check(request: Request):
    limiter.check(client_key(request, "check"), config.CONFIRM_RATE_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS)
