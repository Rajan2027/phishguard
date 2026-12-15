"""Privacy-sensitive, opt-in RDAP registration-date lookups."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import logging
from urllib.parse import urljoin, urlparse

import httpx

from app import config

logger = logging.getLogger("phishguard.rdap")
RDAP_URL = "https://rdap.org/domain/{}"
USER_AGENT = "PhishGuard/0.13"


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


MAX_REDIRECTS = 3


def safe_redirect_target(url: str) -> bool:
    """RDAP bootstrap redirects to the registry's server. Accept only https to a real hostname, never an IP address or local name."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host or "." not in host or host in {"localhost"} or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


async def _fetch(client: httpx.AsyncClient, url: str) -> httpx.Response | None:
    for _ in range(MAX_REDIRECTS + 1):
        response = await client.get(url)
        if response.status_code in (301, 302, 303, 307, 308):
            target = urljoin(url, response.headers.get("location", ""))
            if not safe_redirect_target(target):
                logger.info("RDAP redirect refused")
                return None
            url = target
            continue
        return response
    return None


async def lookup_registration_timestamps(domains: list[str], transport: httpx.AsyncBaseTransport | None = None) -> dict[str, int | None]:
    """Query the fixed RDAP bootstrap service; never accept a caller-supplied URL."""
    results: dict[str, int | None] = {}
    timeout = httpx.Timeout(6.0, connect=3.0)
    headers = {"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT}
    gate = asyncio.Semaphore(max(1, config.AGE_CONCURRENCY))

    async def one(client: httpx.AsyncClient, domain: str) -> None:
        async with gate:
            try:
                response = await _fetch(client, RDAP_URL.format(domain))
                if response is None or response.status_code == 404:
                    results[domain] = None
                    return
                response.raise_for_status()
                if "json" not in response.headers.get("content-type", "").lower():
                    results[domain] = None
                    return
                results[domain] = _registration_timestamp(response.json())
            except (httpx.HTTPError, ValueError, TypeError):
                logger.info("RDAP lookup unavailable for %s", domain)
                results[domain] = None
            except Exception:
                logger.exception("Unexpected RDAP lookup error for %s", domain)
                results[domain] = None

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=headers, transport=transport) as client:
        await asyncio.gather(*(one(client, domain) for domain in domains))
    return {domain: results.get(domain) for domain in domains}
