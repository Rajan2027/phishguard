"""Separate PhishGuard account authentication for individuals and organizations.

Sessions use random opaque tokens stored only as SHA-256 hashes. Browser cookies
are HttpOnly; state-changing requests require a separate CSRF token.
"""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request

from app import config
from app.database import get_connection

_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
_DUMMY_PASSWORD_HASH = _hasher.hash("not-a-real-user-password-constant")
SESSION_DAYS = 7
COOKIE_NAMES = {"individual": "pg_individual_session", "organization": "pg_organization_session"}


def normalize_email(email: str) -> str:
    value = email.strip().lower()
    if len(value) > 254 or value.count("@") != 1:
        raise ValueError("Enter a valid email address")
    local, domain = value.rsplit("@", 1)
    if not local or not domain or "." not in domain or any(ch.isspace() for ch in value):
        raise ValueError("Enter a valid email address")
    return value


def password_hash(password: str) -> str:
    if len(password) < 12 or len(password) > 128:
        raise ValueError("Password must be between 12 and 128 characters")
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one letter and one number")
    return _hasher.hash(password)


def verify_password(encoded: str, password: str) -> bool:
    try:
        return _hasher.verify(encoded, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _table(account_type: str) -> str:
    if account_type not in ("individual", "organization"):
        raise ValueError("Unsupported account type")
    return f"{account_type}_accounts"


def create_account(account_type: str, email: str, password: str, display_name: str, organization_name: str | None = None):
    table = _table(account_type)
    email = normalize_email(email)
    display_name = display_name.strip()
    if not display_name or len(display_name) > 100:
        raise ValueError("Name must contain 1 to 100 characters")
    if account_type == "organization":
        organization_name = (organization_name or "").strip()
        if not organization_name or len(organization_name) > 160:
            raise ValueError("Organization name must contain 1 to 160 characters")
    encoded = password_hash(password)
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        try:
            cur = conn.execute(
                f"INSERT INTO {table}(email, password_hash, display_name, organization_name, created_at) VALUES (?, ?, ?, ?, ?)",
                (email, encoded, display_name, organization_name if account_type == "organization" else None, now),
            )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise ValueError("An account with this email already exists") from exc
            raise
        return {"id": cur.lastrowid, "email": email, "display_name": display_name,
                "organization_name": organization_name if account_type == "organization" else None,
                "created_at": now}


def authenticate(account_type: str, email: str, password: str):
    table = _table(account_type)
    email = normalize_email(email)
    with get_connection() as conn:
        row = conn.execute(f"SELECT * FROM {table} WHERE email = ? AND active = 1", (email,)).fetchone()
    # Perform Argon2 verification for both unknown users and known users to
    # reduce account-enumeration timing differences.
    encoded = row["password_hash"] if row else _DUMMY_PASSWORD_HASH
    valid = verify_password(encoded, password)
    if not row or not valid:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"id": row["id"], "email": row["email"], "display_name": row["display_name"],
            "organization_name": row["organization_name"], "created_at": row["created_at"]}


def create_session(account_type: str, account_id: int):
    raw_token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    csrf_hash = hashlib.sha256(csrf.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=SESSION_DAYS)
    with get_connection() as conn:
        conn.execute("INSERT INTO auth_sessions(account_type, account_id, token_hash, csrf_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                     (account_type, account_id, token_hash, csrf_hash, now.isoformat(), expires.isoformat()))
    return raw_token, csrf, expires


def _cookie(request: Request, account_type: str):
    return request.cookies.get(COOKIE_NAMES[account_type])


def current_account(request: Request, account_type: str):
    raw = _cookie(request, account_type)
    if not raw:
        raise HTTPException(status_code=401, detail="Authentication required")
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        session = conn.execute("SELECT * FROM auth_sessions WHERE token_hash = ? AND account_type = ? AND expires_at > ?",
                               (token_hash, account_type, now)).fetchone()
        if not session:
            raise HTTPException(status_code=401, detail="Session expired or invalid")
        row = conn.execute(f"SELECT id, email, display_name, organization_name, created_at FROM {_table(account_type)} WHERE id = ? AND active = 1",
                           (session["account_id"],)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Account is unavailable")
    return dict(row), session


def derived_csrf(request: Request, account_type: str) -> str:
    """CSRF token recoverable from the HttpOnly session cookie, so a reload or new tab can get one from /me."""
    raw = _cookie(request, account_type) or ""
    return hashlib.sha256(b"phishguard-csrf|" + raw.encode()).hexdigest()


def verify_csrf(request: Request, session):
    supplied = request.headers.get("X-CSRF-Token", "")
    if not supplied:
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    digest = hashlib.sha256(supplied.encode()).hexdigest()
    stored_ok = hmac.compare_digest(digest, session["csrf_hash"])
    derived_ok = hmac.compare_digest(supplied, derived_csrf(request, session["account_type"]))
    if not (stored_ok or derived_ok):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def revoke_session(request: Request, account_type: str):
    raw = _cookie(request, account_type)
    if raw:
        digest = hashlib.sha256(raw.encode()).hexdigest()
        with get_connection() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ? AND account_type = ?", (digest, account_type))


def purge_expired_sessions() -> int:
    with get_connection() as conn:
        return conn.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (datetime.now(timezone.utc).isoformat(),)).rowcount
