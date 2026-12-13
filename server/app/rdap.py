"""Privacy-sensitive, opt-in RDAP registration-date lookups."""
from __future__ import annotations

from datetime import datetime, timezone
import logging

import httpx

logger = logging.getLogger("phishguard.rdap")
RDAP_URL = "https://rdap.org/domain/{}"
USER_AGENT = "PhishGuard/0.12.1"


def _registration_timestamp(payload: object) -> int | None:
    if not isinstance(payload, dict):
        return None
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).strip().lower()
        if action not in {"registration", "registered"}:
            continue
        raw = event.get("eventDate")
        if not isinstance(raw, str):
            continue
        try:
            value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            stamp = int(value.timestamp() * 1000)
            now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
            if 0 < stamp <= now_ms:
                return stamp
        except (TypeError, ValueError, OverflowError):
            continue
    return None


async def lookup_registration_timestamps(domains: list[str]) -> dict[str, int | None]:
    """Query the fixed RDAP bootstrap service; never accept a caller-supplied URL."""
    results: dict[str, int | None] = {}
    timeout = httpx.Timeout(6.0, connect=3.0)
    headers = {"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT}
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, max_redirects=5, headers=headers) as client:
        for domain in domains:
            try:
                response = await client.get(RDAP_URL.format(domain))
                if response.status_code == 404:
                    results[domain] = None
                    continue
                response.raise_for_status()
                content_type = response.headers.get("content-type", "").lower()
                if "json" not in content_type:
                    results[domain] = None
                    continue
                results[domain] = _registration_timestamp(response.json())
            except (httpx.HTTPError, ValueError, TypeError):
                logger.info("RDAP lookup unavailable for %s", domain)
                results[domain] = None
            except Exception:
                logger.exception("Unexpected RDAP lookup error for %s", domain)
                results[domain] = None
    return results
