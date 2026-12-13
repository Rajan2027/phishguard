import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app import config

DATABASE_PATH = config.DATABASE_PATH

@contextmanager
def get_connection():
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(DATABASE_PATH), timeout=15)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

def initialize_database():
    with get_connection() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript("""
        CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            sha256 TEXT NOT NULL UNIQUE CHECK(length(sha256) = 64),
            source TEXT NOT NULL,
            level TEXT NOT NULL DEFAULT 'block' CHECK(level IN ('block', 'warn', 'info')),
            category TEXT NOT NULL DEFAULT 'phishing' CHECK(category IN ('phishing', 'malware')),
            first_seen TEXT NOT NULL,
            expires_at TEXT,
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_indicators_domain ON indicators(domain);
        CREATE INDEX IF NOT EXISTS idx_indicators_active_expiry ON indicators(active, expires_at);
        CREATE INDEX IF NOT EXISTS idx_indicators_prefix ON indicators(substr(sha256, 1, 8));
        CREATE TABLE IF NOT EXISTS feed_sync_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            status TEXT NOT NULL,
            indicators_received INTEGER NOT NULL DEFAULT 0,
            indicators_added INTEGER NOT NULL DEFAULT 0,
            error_message TEXT,
            synced_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            feedback_type TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback(created_at);
        CREATE TABLE IF NOT EXISTS activity_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_events(created_at);
        CREATE TABLE IF NOT EXISTS individual_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            organization_name TEXT,
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS organization_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            organization_name TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS auth_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_type TEXT NOT NULL CHECK(account_type IN ('individual', 'organization')),
            account_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            csrf_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);
        CREATE INDEX IF NOT EXISTS idx_auth_sessions_account ON auth_sessions(account_type, account_id);
        """)
        # Safe additive migration for databases created by the earlier prototype.
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(indicators)")}
        if "updated_at" not in columns:
            connection.execute("ALTER TABLE indicators ADD COLUMN updated_at TEXT")
            connection.execute("UPDATE indicators SET updated_at = created_at WHERE updated_at IS NULL")
        if "level" not in columns:
            connection.execute("ALTER TABLE indicators ADD COLUMN level TEXT NOT NULL DEFAULT 'block'")
        if "category" not in columns:
            connection.execute("ALTER TABLE indicators ADD COLUMN category TEXT NOT NULL DEFAULT 'phishing'")

def get_database_stats():
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as connection:
        total = connection.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        active = connection.execute(
            "SELECT COUNT(*) FROM indicators WHERE active = 1 AND (expires_at IS NULL OR expires_at > ?)",
            (now,),
        ).fetchone()[0]
        feedback_count = connection.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
    return {
        "total_indicators": total,
        "active_indicators": active,
        "expired_or_inactive_indicators": total - active,
        "feedback_reports": feedback_count,
        "database": Path(DATABASE_PATH).name,
    }
