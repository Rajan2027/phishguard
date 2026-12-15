import asyncio
import hashlib
import threading
import time
import logging
import struct
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, ConfigDict, Field, field_validator
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
from html import escape
from fastapi.staticfiles import StaticFiles

from app import config
from app.database import get_connection, get_database_stats, initialize_database
from app.indicators import add_indicator, generate_hash, normalize_hostname
from app.security import limiter, client_key, limit_age, limit_check, limit_confirm, limit_feedback, limit_auth, verify_admin
from app.rdap import lookup_registration_timestamps
from app import activity, auth

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("phishguard")

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    try:
        activity.prune()
    except Exception:  # noqa: BLE001
        logger.warning("activity prune failed", exc_info=True)
    loop_task = asyncio.create_task(activity.background_loop())
    logger.info("PhishGuard API started; database=%s; alerts=%s", config.DATABASE_PATH, "on" if activity.webhook_configured() else "off")
    try:
        yield
    finally:
        loop_task.cancel()

app = FastAPI(
    title=config.APP_NAME,
    description="Threat-intelligence API for the PhishGuard browser extension.",
    version=config.APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

PORTAL_DIR = config.SERVER_DIR / "portal"
DASHBOARD_DIR = config.SERVER_DIR / "dashboard"
STATIC_DIR = config.SERVER_DIR / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.mount("/portal-assets", StaticFiles(directory=PORTAL_DIR), name="portal-assets")
app.mount("/dashboard-assets", StaticFiles(directory=DASHBOARD_DIR), name="dashboard-assets")

if config.ALLOWED_HOSTS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.ALLOWED_HOSTS)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Admin-Token", "If-None-Match"],
    expose_headers=["ETag", "X-Prefix-Count"],
    max_age=600,
)

PAGE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
# The interactive API docs load Swagger UI from a CDN and need inline bootstrap code, so only those pages get a looser policy.
DOCS_PATHS = {"/docs", "/redoc", "/docs/oauth2-redirect"}
DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "connect-src 'self'; frame-ancestors 'none'")


class HealthHostBypass:
    """Platform health checks often arrive with an internal Host header. Let only /healthz and /readyz skip the host filter."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") in ("/healthz", "/readyz"):
            scope = dict(scope)
            scope["headers"] = [(k, v) for k, v in scope["headers"] if k != b"host"] + [(b"host", b"localhost")]
        await self.inner(scope, receive, send)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
    docs = request.url.path in DOCS_PATHS
    response.headers.setdefault("Content-Security-Policy", DOCS_CSP if docs else PAGE_CSP)
    if config.AUTH_COOKIE_SECURE:  # production flag: browsers only honour this over HTTPS and ignore it on plain HTTP
        response.headers.setdefault("Strict-Transport-Security", "max-age=15552000")
    response.headers.setdefault("Cache-Control", "no-store") if request.url.path.startswith("/admin/") else None
    return response


app.add_middleware(HealthHostBypass)  # added last, so it runs first


class AccountRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    display_name: str = Field(min_length=1, max_length=100)
    organization_name: str | None = Field(default=None, max_length=160)

class AccountLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)

class IndicatorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(min_length=1, max_length=253)
    source: str = Field(min_length=1, max_length=100)
    expires_at: str | None = Field(default=None, max_length=64)
    level: Literal["block", "warn", "info"] = "block"
    category: Literal["phishing", "malware"] = "phishing"

class ConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prefixes: list[str] = Field(min_length=1, max_length=100)

    @field_validator("prefixes")
    @classmethod
    def validate_prefixes(cls, values):
        for value in values:
            if len(value) != 8 or any(c not in "0123456789abcdefABCDEF" for c in value):
                raise ValueError("Each prefix must contain exactly 8 hexadecimal characters")
        return [value.lower() for value in values]

class AgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domains: list[str] = Field(min_length=1, max_length=20)

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, values):
        normalized = []
        for value in values:
            try:
                domain = normalize_hostname(value)
            except ValueError as exc:
                raise ValueError(f"Invalid domain: {value}") from exc
            if domain not in normalized:
                normalized.append(domain)
        return normalized

class PublicCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(min_length=1, max_length=253)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value):
        try:
            return normalize_hostname(value)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

class FeedbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(min_length=1, max_length=253)
    feedback_type: Literal["false_positive", "false_negative", "suspicious", "other"]
    details: str | None = Field(default=None, max_length=2000)

def _account_response(account_type: str, account: dict, token: str, csrf: str, expires, status_code: int = 200):
    response = JSONResponse({"account_type": account_type, "account": account, "csrf_token": csrf, "expires_at": expires.isoformat()}, status_code=status_code)
    response.set_cookie(
        key=auth.COOKIE_NAMES[account_type], value=token, httponly=True,
        secure=config.AUTH_COOKIE_SECURE, samesite="strict", path="/",
        max_age=auth.SESSION_DAYS * 86400,
    )
    return response

def _register_account(account_type: str, payload: AccountRegisterRequest):
    try:
        account_data = auth.create_account(account_type, payload.email, payload.password,
                                           payload.display_name, payload.organization_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    token, csrf, expires = auth.create_session(account_type, account_data["id"])
    activity.record_event("account_created", account_type)
    return _account_response(account_type, account_data, token, csrf, expires, status_code=201)

def _login_account(account_type: str, payload: AccountLoginRequest):
    try:
        account_data = auth.authenticate(account_type, payload.email, payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    token, csrf, expires = auth.create_session(account_type, account_data["id"])
    activity.record_event("sign_in", account_type)
    return _account_response(account_type, account_data, token, csrf, expires)

@app.post("/auth/individual/register", status_code=201, dependencies=[Depends(limit_auth)])
def register_individual(payload: AccountRegisterRequest):
    if payload.organization_name:
        raise HTTPException(status_code=422, detail="Organization name is only valid for organization accounts")
    return _register_account("individual", payload)

@app.post("/auth/individual/login", dependencies=[Depends(limit_auth)])
def login_individual(payload: AccountLoginRequest):
    return _login_account("individual", payload)

@app.get("/auth/individual/me")
def individual_me(request: Request):
    account_data, _ = auth.current_account(request, "individual")
    return {"account_type": "individual", "account": account_data, "csrf_token": auth.derived_csrf(request, "individual")}

@app.post("/auth/individual/logout")
def logout_individual(request: Request):
    _, session = auth.current_account(request, "individual")
    auth.verify_csrf(request, session)
    auth.revoke_session(request, "individual")
    response = JSONResponse({"status": "logged_out"})
    response.delete_cookie(auth.COOKIE_NAMES["individual"], path="/")
    return response

@app.post("/auth/organization/register", status_code=201, dependencies=[Depends(limit_auth)])
def register_organization(payload: AccountRegisterRequest):
    return _register_account("organization", payload)

@app.post("/auth/organization/login", dependencies=[Depends(limit_auth)])
def login_organization(payload: AccountLoginRequest):
    return _login_account("organization", payload)

@app.get("/auth/organization/me")
def organization_me(request: Request):
    account_data, _ = auth.current_account(request, "organization")
    return {"account_type": "organization", "account": account_data, "csrf_token": auth.derived_csrf(request, "organization")}

@app.post("/auth/organization/logout")
def logout_organization(request: Request):
    _, session = auth.current_account(request, "organization")
    auth.verify_csrf(request, session)
    auth.revoke_session(request, "organization")
    response = JSONResponse({"status": "logged_out"})
    response.delete_cookie(auth.COOKIE_NAMES["organization"], path="/")
    return response

def _like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def active_hashes():
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT sha256, level, category FROM indicators WHERE active = 1 AND (expires_at IS NULL OR expires_at > ?)",
            (now,),
        ).fetchall()
    return [dict(row) for row in rows]

@app.get("/", include_in_schema=False)
def public_home(request: Request):
    activity.record_page_view(request, "home")
    return FileResponse(PORTAL_DIR / "index.html")

@app.get("/dashboard", include_in_schema=False)
def dashboard_home():
    return FileResponse(DASHBOARD_DIR / "index.html")

def _legal_page(name: str) -> HTMLResponse:
    html = (PORTAL_DIR / name).read_text(encoding="utf-8")
    operator = escape(config.OPERATOR_NAME) or "Not configured by the operator of this deployment"
    contact = escape(config.OPERATOR_CONTACT) or "Not configured by the operator of this deployment"
    return HTMLResponse(html.replace("{{OPERATOR_NAME}}", operator).replace("{{OPERATOR_CONTACT}}", contact))

@app.get("/terms", include_in_schema=False)
def terms_page(request: Request):
    activity.record_page_view(request, "terms")
    return _legal_page("terms.html")

@app.get("/privacy", include_in_schema=False)
def privacy_page(request: Request):
    activity.record_page_view(request, "privacy")
    return _legal_page("privacy.html")

@app.get("/account", include_in_schema=False)
def account_home(request: Request):
    activity.record_page_view(request, "sign-in")
    return FileResponse(PORTAL_DIR / "auth.html")

@app.get("/account/individual", include_in_schema=False)
def individual_workspace(request: Request):
    activity.record_page_view(request, "account")
    return FileResponse(PORTAL_DIR / "workspace.html")

@app.get("/account/organization", include_in_schema=False)
def organization_workspace(request: Request):
    activity.record_page_view(request, "account")
    return FileResponse(PORTAL_DIR / "workspace.html")

@app.get("/api-info", include_in_schema=False)
def api_info():
    return {"name": "PhishGuard API", "message": "Threat Intelligence Backend is running", "version": config.APP_VERSION}

@app.get("/healthz")
def health_check():
    return {"status": "healthy", "service": "phishguard-api", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.get("/readyz")
def readiness_check():
    try:
        with get_connection() as connection:
            connection.execute("SELECT 1").fetchone()
        return {"status": "ready", "database": "connected"}
    except Exception:
        logger.exception("Readiness check failed")
        raise HTTPException(status_code=503, detail="Database unavailable")

@app.get("/admin/v1/status", dependencies=[Depends(verify_admin)])
def database_status():
    return {"service": "phishguard-api", "database": get_database_stats()}

@app.post("/admin/v1/indicators", dependencies=[Depends(verify_admin)])
def create_indicator(payload: IndicatorRequest):
    try:
        with get_connection() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM indicators WHERE active = 1 AND (expires_at IS NULL OR expires_at > ?)",
                (datetime.now(timezone.utc).isoformat(),),
            ).fetchone()[0]
        if count >= config.MAX_ACTIVE_INDICATORS:
            raise HTTPException(status_code=409, detail="Active indicator capacity reached")
        result = add_indicator(payload.domain, payload.source, payload.expires_at, payload.level, payload.category)
        invalidate_feed()
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to add indicator")
        raise HTTPException(status_code=500, detail="Unable to store indicator")

@app.get("/admin/v1/indicators", dependencies=[Depends(verify_admin)])
def list_indicators(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    active_only: bool = False,
    q: str | None = Query(default=None, max_length=100),
):
    now = datetime.now(timezone.utc).isoformat()
    clauses, params = [], []
    if active_only:
        clauses.append("active = 1 AND (expires_at IS NULL OR expires_at > ?)")
        params.append(now)
    if q and q.strip():
        like = "%" + _like_escape(q.strip().lower()) + "%"
        clauses.append("(LOWER(domain) LIKE ? ESCAPE '\\' OR LOWER(source) LIKE ? ESCAPE '\\' OR LOWER(category) LIKE ? ESCAPE '\\')")
        params.extend([like, like, like])
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT domain, sha256, source, level, category, first_seen, expires_at, active, created_at, updated_at FROM indicators {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        total = connection.execute(f"SELECT COUNT(*) FROM indicators {where}", tuple(params)).fetchone()[0]
    return {"items": [dict(row) for row in rows], "total": total, "limit": limit, "offset": offset}

@app.delete("/admin/v1/indicators/{domain}", dependencies=[Depends(verify_admin)])
def deactivate_indicator(domain: str):
    try:
        hostname = normalize_hostname(domain)
        full_hash = generate_hash(hostname)
        with get_connection() as connection:
            cursor = connection.execute("UPDATE indicators SET active = 0, updated_at = ? WHERE sha256 = ? AND active = 1",
                                        (datetime.now(timezone.utc).isoformat(), full_hash))
            updated = cursor.rowcount
        if updated == 0:
            raise HTTPException(status_code=404, detail="Active indicator not found")
        invalidate_feed()
        return {"domain": hostname, "status": "deactivated"}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

_feed_cache: dict = {"at": 0.0, "body": b"", "etag": "", "count": 0}
_feed_lock = threading.Lock()


def invalidate_feed() -> None:
    with _feed_lock:
        _feed_cache["at"] = 0.0


def _current_feed():
    with _feed_lock:
        if _feed_cache["at"] and time.monotonic() - _feed_cache["at"] < config.FEED_CACHE_SECONDS:
            return _feed_cache["body"], _feed_cache["etag"], _feed_cache["count"]
    prefixes = sorted({int(value["sha256"][:8], 16) for value in active_hashes()})
    body = b"".join(struct.pack(">I", prefix) for prefix in prefixes)
    etag = '"' + hashlib.sha256(body).hexdigest() + '"'
    with _feed_lock:
        _feed_cache.update(at=time.monotonic(), body=body, etag=etag, count=len(prefixes))
    return body, etag, len(prefixes)


@app.get("/v3/prefixes")
def get_prefixes(request: Request):
    body, etag, count = _current_feed()
    headers = {"ETag": etag, "X-Prefix-Count": str(count), "Cache-Control": "no-cache"}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(content=body, media_type="application/octet-stream", headers=headers)

@app.post("/v3/confirm", dependencies=[Depends(limit_confirm)])
def confirm_prefixes(payload: ConfirmRequest):
    requested = set(payload.prefixes)
    matches = {prefix: [] for prefix in requested}
    now = datetime.now(timezone.utc).isoformat()
    marks = ",".join("?" for _ in requested)
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT sha256, level, category FROM indicators WHERE substr(sha256, 1, 8) IN ({marks}) "
            "AND active = 1 AND (expires_at IS NULL OR expires_at > ?)",
            (*requested, now),
        ).fetchall()
    for row in rows:
        matches[row["sha256"][:8]].append({"hash": row["sha256"], "level": row["level"], "category": row["category"]})
    return {"prefixLength": 8, "matches": matches}

@app.post("/v1/check", dependencies=[Depends(limit_check)])
def public_domain_check(payload: PublicCheckRequest):
    """Check whether a hostname exactly matches an active PhishGuard threat indicator.

    A clean result means only that no exact active indicator was found; it is not a safety guarantee.
    """
    activity.record_event("domain_check")  # the domain itself is deliberately not recorded
    full_hash = generate_hash(payload.domain)
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as connection:
        row = connection.execute(
            "SELECT level, category, first_seen FROM indicators WHERE sha256 = ? AND active = 1 AND (expires_at IS NULL OR expires_at > ?)",
            (full_hash, now),
        ).fetchone()
    if row:
        return {"domain": payload.domain, "verdict": "known_threat", "listed": True, "level": row["level"], "category": row["category"], "message": "This domain matches an active PhishGuard threat indicator. Avoid entering passwords or payment details."}
    return {"domain": payload.domain, "verdict": "not_listed", "listed": False, "level": "unknown", "category": None, "message": "No exact match was found in the current PhishGuard threat database. This does not guarantee that the website is safe."}

@app.post("/v1/age", dependencies=[Depends(limit_age)])
async def domain_age(payload: AgeRequest, request: Request):
    """Return RDAP registration timestamps in milliseconds; this is opt-in and externally observable."""
    # Each domain is an upstream lookup, so the budget is counted in domains and not only in requests.
    limiter.check(client_key(request, "age-domains"), config.AGE_DOMAIN_LIMIT, config.RATE_LIMIT_WINDOW_SECONDS, cost=len(payload.domains))
    return {"ages": await lookup_registration_timestamps(payload.domains)}

@app.post("/v1/feedback", status_code=202, dependencies=[Depends(limit_feedback)])
def submit_feedback(payload: FeedbackRequest):
    try:
        hostname = normalize_hostname(payload.domain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO feedback(domain, feedback_type, details, created_at) VALUES (?, ?, ?, ?)",
            (hostname, payload.feedback_type, payload.details.strip() if payload.details else None, now),
        )
        report_id = cursor.lastrowid
    activity.record_event("report_submitted", payload.feedback_type)
    return {"status": "received", "report_id": report_id}

@app.get("/admin/v1/feedback", dependencies=[Depends(verify_admin)])
def list_feedback(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=100),
):
    where, params = "", []
    if q and q.strip():
        like = "%" + _like_escape(q.strip().lower()) + "%"
        where = "WHERE LOWER(domain) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(details, '')) LIKE ? ESCAPE '\\' OR LOWER(feedback_type) LIKE ? ESCAPE '\\'"
        params = [like, like, like]
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT id, domain, feedback_type, details, created_at FROM feedback {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        total = connection.execute(f"SELECT COUNT(*) FROM feedback {where}", tuple(params)).fetchone()[0]
    return {"items": [dict(row) for row in rows], "total": total, "limit": limit, "offset": offset}


@app.get("/admin/v1/activity", dependencies=[Depends(verify_admin)])
def list_activity(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    event_type: str | None = Query(default=None, max_length=40),
):
    where, params = "", []
    if event_type:
        if event_type not in activity.LABELS:
            raise HTTPException(status_code=422, detail="Unknown event type")
        where, params = "WHERE event_type = ?", [event_type]
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT id, event_type, detail, created_at FROM activity_events {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        total = connection.execute(f"SELECT COUNT(*) FROM activity_events {where}", tuple(params)).fetchone()[0]
    return {
        "items": [dict(row) for row in rows], "total": total, "limit": limit, "offset": offset,
        "summary": activity.summary(),
        "labels": {key: value[1] for key, value in activity.LABELS.items()},
        "notifications": {
            "configured": activity.webhook_configured(),
            "min_interval_seconds": config.NOTIFY_MIN_INTERVAL_SECONDS,
            "events": config.NOTIFY_EVENTS,
            "retention_days": config.ACTIVITY_RETENTION_DAYS,
        },
    }


def _public_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    from fastapi.openapi.utils import get_openapi
    schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
    schema["paths"] = {path: spec for path, spec in schema["paths"].items() if not path.startswith("/admin/")}
    app.openapi_schema = schema
    return schema


app.openapi = _public_openapi  # the admin API is not advertised to the public
