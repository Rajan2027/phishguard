"""Privacy-preserving usage events and optional operator alerts.

What is recorded: that something happened (a page was viewed, a domain was checked, a report was sent,
an account was created or signed in, an admin token was rejected), a short non-identifying detail such as
the page name or report type, and the time.

What is never recorded here: IP addresses, browser details, cookies, the domain that was checked, report
text, email addresses, or any identifier that links events to a person.
"""
import asyncio
import logging
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx

from app import config
from app.database import get_connection

logger = logging.getLogger("phishguard.activity")

# event type -> (singular, plural) label used in alerts and the console
LABELS = {
    "page_view": ("page view", "page views"),
    "domain_check": ("domain check", "domain checks"),
    "report_submitted": ("report submitted", "reports submitted"),
    "account_created": ("account created", "accounts created"),
    "sign_in": ("sign-in", "sign-ins"),
    "admin_token_rejected": ("rejected admin token attempt", "rejected admin token attempts"),
}
POLL_SECONDS = 5
_BOT_WORDS = ("bot", "spider", "crawl", "slurp", "preview", "monitor", "uptime", "headless")

_lock = threading.Lock()
_pending: Counter = Counter()
_last_sent = float("-inf")


def webhook_configured() -> bool:
    url = config.NOTIFY_WEBHOOK_URL
    if not url:
        return False
    parsed = urlparse(url)
    local = parsed.hostname in ("localhost", "127.0.0.1")
    if parsed.scheme == "https" or (parsed.scheme == "http" and local):
        return True
    logger.warning("NOTIFY_WEBHOOK_URL ignored: it must use https")
    return False


def _looks_like_bot(user_agent: str | None) -> bool:
    ua = (user_agent or "").lower()
    return not ua or any(word in ua for word in _BOT_WORDS)


def record_page_view(request, page: str) -> None:
    if request.method != "GET" or _looks_like_bot(request.headers.get("user-agent")):
        return
    record_event("page_view", page)


def record_event(event_type: str, detail: str | None = None) -> None:
    """Store one event and queue an alert. Never raises: usage tracking must not break a request."""
    if event_type not in LABELS:
        return
    detail = (detail or None) and detail[:40]
    try:
        with get_connection() as connection:
            connection.execute(
                "INSERT INTO activity_events(event_type, detail, created_at) VALUES (?, ?, ?)",
                (event_type, detail, datetime.now(timezone.utc).isoformat()),
            )
    except Exception:  # noqa: BLE001
        logger.warning("could not record %s event", event_type, exc_info=True)
        return
    if webhook_configured() and event_type in config.NOTIFY_EVENTS:
        with _lock:
            _pending[(event_type, detail or "")] += 1


def format_message(counts: Counter) -> str:
    parts = []
    for (event_type, detail), n in sorted(counts.items()):
        singular, plural = LABELS[event_type]
        parts.append(f"{n} {singular if n == 1 else plural}" + (f" ({detail})" if detail else ""))
    return "PhishGuard activity: " + ", ".join(parts) + "."


async def _send(text: str) -> None:
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        if config.NOTIFY_FORMAT == "text":
            response = await client.post(config.NOTIFY_WEBHOOK_URL, content=text.encode(), headers={"Content-Type": "text/plain; charset=utf-8", "Title": "PhishGuard"})
        else:
            # "content" is read by Discord, "text" by Slack; each ignores the other key.
            response = await client.post(config.NOTIFY_WEBHOOK_URL, json={"content": text, "text": text})
    if response.status_code >= 400:
        logger.warning("alert webhook answered %s", response.status_code)


async def flush_once(now: float | None = None) -> bool:
    """Send one batched alert if events are waiting and the minimum interval has passed."""
    global _last_sent
    now = time.monotonic() if now is None else now
    with _lock:
        if not _pending or now - _last_sent < config.NOTIFY_MIN_INTERVAL_SECONDS:
            return False
        snapshot = Counter(_pending)
        _pending.clear()
        _last_sent = now
    try:
        await _send(format_message(snapshot))
    except Exception:  # noqa: BLE001
        logger.warning("alert webhook unreachable; %d events dropped", sum(snapshot.values()))
        return False
    return True


def prune() -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=config.ACTIVITY_RETENTION_DAYS)).isoformat()
    with get_connection() as connection:
        removed = connection.execute("DELETE FROM activity_events WHERE created_at < ?", (cutoff,)).rowcount
        removed += connection.execute(
            "DELETE FROM activity_events WHERE id <= COALESCE((SELECT id FROM activity_events ORDER BY id DESC LIMIT 1 OFFSET ?), 0)",
            (config.ACTIVITY_MAX_ROWS,),
        ).rowcount
    return removed


async def background_loop() -> None:
    last_prune = 0.0
    while True:
        await asyncio.sleep(POLL_SECONDS)
        try:
            await flush_once()
            if time.monotonic() - last_prune > 3600:
                last_prune = time.monotonic()
                prune()
                from app import auth
                auth.purge_expired_sessions()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.warning("activity loop error", exc_info=True)


def summary() -> dict:
    now = datetime.now(timezone.utc)
    out = {}
    with get_connection() as connection:
        for name, delta in (("last_24h", timedelta(hours=24)), ("last_7d", timedelta(days=7))):
            rows = connection.execute(
                "SELECT event_type, COUNT(*) AS n FROM activity_events WHERE created_at >= ? GROUP BY event_type",
                ((now - delta).isoformat(),),
            ).fetchall()
            out[name] = {row["event_type"]: row["n"] for row in rows}
    return out
