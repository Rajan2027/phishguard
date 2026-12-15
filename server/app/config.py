import os
from pathlib import Path
from dotenv import load_dotenv

SERVER_DIR = Path(__file__).resolve().parent.parent
load_dotenv(SERVER_DIR / ".env")

def _csv(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]

APP_NAME = os.getenv("APP_NAME", "PhishGuard Threat Intelligence API")
APP_VERSION = os.getenv("APP_VERSION", "1.0.0")
ADMIN_TOKEN = os.getenv("PHISHGUARD_ADMIN_TOKEN", "")
_database_path = Path(os.getenv("PHISHGUARD_DATABASE_PATH", str(SERVER_DIR / "data" / "phishguard.db"))).expanduser()
DATABASE_PATH = _database_path if _database_path.is_absolute() else (SERVER_DIR / _database_path).resolve()
CORS_ORIGINS = _csv("CORS_ORIGINS")
ALLOWED_HOSTS = _csv("ALLOWED_HOSTS", "127.0.0.1,localhost,testserver")
# Hosts that tell the app its own public name (Render, Fly.io) are allowed automatically.
if os.getenv("RENDER_EXTERNAL_HOSTNAME"):
    ALLOWED_HOSTS.append(os.environ["RENDER_EXTERNAL_HOSTNAME"].strip())
if os.getenv("FLY_APP_NAME"):
    ALLOWED_HOSTS.append(os.environ["FLY_APP_NAME"].strip() + ".fly.dev")
CONFIRM_RATE_LIMIT = int(os.getenv("CONFIRM_RATE_LIMIT", "120"))
FEEDBACK_RATE_LIMIT = int(os.getenv("FEEDBACK_RATE_LIMIT", "10"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
MAX_ACTIVE_INDICATORS = int(os.getenv("MAX_ACTIVE_INDICATORS", "1000000"))

AGE_RATE_LIMIT = int(os.getenv("AGE_RATE_LIMIT", "20"))

AUTH_COOKIE_SECURE = os.getenv("AUTH_COOKIE_SECURE", "false").lower() == "true"
AUTH_RATE_LIMIT = int(os.getenv("AUTH_RATE_LIMIT", "10"))
ADMIN_FAIL_LIMIT = int(os.getenv("ADMIN_FAIL_LIMIT", "10"))
OPERATOR_NAME = os.getenv("OPERATOR_NAME", "").strip()
OPERATOR_CONTACT = os.getenv("OPERATOR_CONTACT", "").strip()

# Usage alerts (all optional). The webhook receives a short text such as
# "PhishGuard activity: 2 page views (home), 1 report submitted (suspicious)." and never any identifying data.
NOTIFY_WEBHOOK_URL = os.getenv("NOTIFY_WEBHOOK_URL", "").strip()
NOTIFY_FORMAT = os.getenv("NOTIFY_FORMAT", "json").strip().lower()  # json (Discord, Slack) or text (ntfy)
NOTIFY_MIN_INTERVAL_SECONDS = int(os.getenv("NOTIFY_MIN_INTERVAL_SECONDS", "60"))
NOTIFY_EVENTS = _csv("NOTIFY_EVENTS", "page_view,domain_check,report_submitted,account_created,sign_in,admin_token_rejected")
ACTIVITY_RETENTION_DAYS = int(os.getenv("ACTIVITY_RETENTION_DAYS", "90"))
ACTIVITY_MAX_ROWS = int(os.getenv("ACTIVITY_MAX_ROWS", "50000"))

# Number of reverse proxies in front of the app that append to X-Forwarded-For (0 = none, use the connecting address).
# Render and Fly.io use 1. Only the entry that many places from the RIGHT is trusted; anything the client put on the left is ignored.
TRUSTED_PROXY_COUNT = int(os.getenv("TRUSTED_PROXY_COUNT", "0"))

# /v1/age: domains looked up per client per window (the request limit above still applies), and parallel upstream lookups.
AGE_DOMAIN_LIMIT = int(os.getenv("AGE_DOMAIN_LIMIT", "60"))
AGE_CONCURRENCY = int(os.getenv("AGE_CONCURRENCY", "5"))
# The extension feed is rebuilt at most this often, and straight away after an indicator is added or deactivated.
FEED_CACHE_SECONDS = int(os.getenv("FEED_CACHE_SECONDS", "30"))
