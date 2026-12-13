import hashlib
import ipaddress
import re
from datetime import datetime, timezone

import idna

from app.database import get_connection

def normalize_hostname(value: str) -> str:
    """Normalize a hostname using the same lowercase/trailing-dot rule as detector.js."""
    if not isinstance(value, str):
        raise ValueError("Hostname must be a string")
    value = value.strip().lower().rstrip(".")
    if not value or len(value) > 253:
        raise ValueError("Invalid hostname length")
    if any(char in value for char in ("/", "\\", ":", "@", "?", "#", "%")):
        raise ValueError("Submit a hostname, not a URL or IP address")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not accepted; submit a hostname")
    try:
        hostname = idna.encode(value, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise ValueError("Invalid internationalized hostname") from exc
    labels = hostname.split(".")
    if len(labels) < 2:
        raise ValueError("A fully qualified domain name is required")
    if any(
        not label or len(label) > 63 or
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Invalid hostname format")
    return hostname

def generate_hash(hostname: str) -> str:
    normalized = normalize_hostname(hostname)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

def normalize_expiry(expires_at: str | None) -> str | None:
    if expires_at is None or expires_at == "":
        return None
    try:
        parsed = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Expiration timestamp must include a timezone")
        parsed = parsed.astimezone(timezone.utc)
        if parsed <= datetime.now(timezone.utc):
            raise ValueError("Expiration must be in the future")
        return parsed.isoformat()
    except (TypeError, ValueError) as exc:
        raise ValueError(str(exc) if "future" in str(exc) or "timezone" in str(exc) else "Invalid expiration timestamp") from exc

def add_indicator(domain: str, source: str, expires_at: str | None = None, level: str = 'block', category: str = 'phishing'):
    hostname = normalize_hostname(domain)
    source = source.strip()
    if not source or len(source) > 100:
        raise ValueError("Source must contain between 1 and 100 characters")
    if level not in {"block", "warn", "info"}:
        raise ValueError("Level must be block, warn or info")
    if category not in {"phishing", "malware"}:
        raise ValueError("Category must be phishing or malware")
    full_hash = generate_hash(hostname)
    now = datetime.now(timezone.utc).isoformat()
    expiry = normalize_expiry(expires_at)
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO indicators (domain, sha256, source, level, category, first_seen, expires_at, active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(sha256) DO UPDATE SET
                domain = excluded.domain,
                source = excluded.source,
                level = excluded.level,
                category = excluded.category,
                expires_at = excluded.expires_at,
                active = 1,
                updated_at = excluded.updated_at
        """, (hostname, full_hash, source, level, category, now, expiry, now, now))
    return {"domain": hostname, "sha256": full_hash, "prefix": full_hash[:8], "level": level, "category": category, "status": "stored"}
