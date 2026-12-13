from fastapi.testclient import TestClient
from app import config, database
from app.main import app

def test_api_contract_and_admin_protection(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    monkeypatch.setattr(config, "ADMIN_TOKEN", "test-admin-token-long-enough-123456")
    database.initialize_database()
    client = TestClient(app)

    assert client.get("/healthz").status_code == 200
    assert client.get("/admin/v1/status").status_code == 401

    headers = {"X-Admin-Token": config.ADMIN_TOKEN}
    created = client.post("/admin/v1/indicators", headers=headers,
                          json={"domain": "example.com", "source": "unit-test", "level": "warn", "category": "malware"})
    assert created.status_code == 200
    prefix = created.json()["prefix"]

    feed = client.get("/v3/prefixes")
    assert feed.status_code == 200
    assert len(feed.content) == 4
    assert feed.headers["x-prefix-count"] == "1"

    confirmed = client.post("/v3/confirm", json={"prefixes": [prefix]})
    assert confirmed.status_code == 200
    confirmed_entry = confirmed.json()["matches"][prefix][0]
    assert confirmed_entry["hash"] == created.json()["sha256"]
    assert confirmed_entry["level"] == "warn"
    assert confirmed_entry["category"] == "malware"

    # Feedback uses the same domain/feedback_type contract as the extension.
    feedback = client.post("/v1/feedback", json={"domain": "example.com", "feedback_type": "false_positive"})
    assert feedback.status_code == 202

    deleted = client.delete("/admin/v1/indicators/example.com", headers=headers)
    assert deleted.status_code == 200
    assert client.get("/v3/prefixes").content == b""


def test_existing_database_schema_migration(tmp_path, monkeypatch):
    import sqlite3
    legacy_db = tmp_path / "legacy.db"
    connection = sqlite3.connect(legacy_db)
    connection.executescript("""
        CREATE TABLE indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            sha256 TEXT NOT NULL UNIQUE,
            source TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            expires_at TEXT,
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
            created_at TEXT NOT NULL
        );
        CREATE TABLE feed_sync_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            status TEXT NOT NULL,
            indicators_received INTEGER NOT NULL DEFAULT 0,
            indicators_added INTEGER NOT NULL DEFAULT 0,
            error_message TEXT,
            synced_at TEXT NOT NULL
        );
        CREATE TABLE feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            feedback_type TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        INSERT INTO indicators(domain, sha256, source, first_seen, active, created_at)
        VALUES ('example.com', 'a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947', 'legacy', '2026-01-01T00:00:00+00:00', 0, '2026-01-01T00:00:00+00:00');
    """)
    connection.commit()
    connection.close()
    monkeypatch.setattr(database, "DATABASE_PATH", legacy_db)
    database.initialize_database()
    with database.get_connection() as migrated:
        columns = {row["name"] for row in migrated.execute("PRAGMA table_info(indicators)")}
        row = migrated.execute("SELECT updated_at, level, category FROM indicators WHERE domain='example.com'").fetchone()
    assert {"updated_at", "level", "category"}.issubset(columns)
    assert row["updated_at"] == "2026-01-01T00:00:00+00:00"
    assert (row["level"], row["category"]) == ("block", "phishing")


def test_domain_age_api_contract_and_validation(monkeypatch):
    from app import main
    monkeypatch.setattr(main, "lookup_registration_timestamps", _fake_age_lookup)
    client = TestClient(app)
    response = client.post("/v1/age", json={"domains": ["Example.com.", "example.org"]})
    assert response.status_code == 200
    assert response.json() == {"ages": {
        "example.com": 1704067200000,
        "example.org": None,
    }}
    invalid = client.post("/v1/age", json={"domains": ["https://example.com"]})
    assert invalid.status_code == 422
    too_many = client.post("/v1/age", json={"domains": [f"d{i}.example.com" for i in range(21)]})
    assert too_many.status_code == 422


async def _fake_age_lookup(domains):
    return {domain: (1704067200000 if domain == "example.com" else None) for domain in domains}


def test_indicator_capacity_limit_returns_conflict(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "capacity.db")
    monkeypatch.setattr(config, "ADMIN_TOKEN", "test-admin-token-long-enough-123456")
    monkeypatch.setattr(config, "MAX_ACTIVE_INDICATORS", 0)
    database.initialize_database()
    client = TestClient(app)
    response = client.post(
        "/admin/v1/indicators",
        headers={"X-Admin-Token": config.ADMIN_TOKEN},
        json={"domain": "example.net", "source": "unit-test"},
    )
    assert response.status_code == 409
    assert response.json()["detail"] == "Active indicator capacity reached"


def test_dashboard_and_assets_are_served():
    client = TestClient(app)
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert "PhishGuard" in page.text
    assert "/dashboard-assets/dashboard.css" in page.text
    css = client.get("/dashboard-assets/dashboard.css")
    js = client.get("/dashboard-assets/dashboard.js")
    assert css.status_code == 200 and "@media" in css.text
    assert js.status_code == 200 and "X-Admin-Token" in js.text


def test_public_portal_and_admin_dashboard_routes():
    client = TestClient(app)
    home = client.get("/")
    dashboard = client.get("/dashboard")
    assert home.status_code == 200 and "Check a domain" in home.text
    assert dashboard.status_code == 200 and "Threat intelligence overview" in dashboard.text
    assert client.get("/portal-assets/portal.css").status_code == 200
    assert client.get("/dashboard-assets/dashboard.js").status_code == 200


def test_public_domain_check_only_reports_exact_active_matches(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "public-check.db")
    database.initialize_database()
    add_headers = {"X-Admin-Token": "test-admin-token-long-enough-123456"}
    monkeypatch.setattr(config, "ADMIN_TOKEN", add_headers["X-Admin-Token"])
    client = TestClient(app)
    added = client.post("/admin/v1/indicators", headers=add_headers,
                        json={"domain": "reported-test.example", "source": "unit-test", "level": "block", "category": "phishing"})
    assert added.status_code == 200
    known = client.post("/v1/check", json={"domain": "REPORTED-TEST.EXAMPLE."})
    assert known.status_code == 200
    assert known.json()["verdict"] == "known_threat"
    assert known.json()["listed"] is True
    unknown = client.post("/v1/check", json={"domain": "ordinary-test.example"})
    assert unknown.status_code == 200
    assert unknown.json()["verdict"] == "not_listed"
    assert "does not guarantee" in unknown.json()["message"]
    invalid = client.post("/v1/check", json={"domain": "https://example.com/login"})
    assert invalid.status_code == 422


def test_separate_individual_and_organization_authentication(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "accounts.db")
    monkeypatch.setattr(config, "AUTH_COOKIE_SECURE", False)
    database.initialize_database()
    client = TestClient(app)

    individual = client.post("/auth/individual/register", json={
        "email": "Person@Example.com", "password": "StrongPass12345",
        "display_name": "Alex Person"
    })
    assert individual.status_code == 201
    assert individual.json()["account_type"] == "individual"
    assert individual.json()["account"]["email"] == "person@example.com"
    assert "pg_individual_session" in individual.cookies
    assert "httponly" in individual.headers["set-cookie"].lower()
    assert client.get("/auth/individual/me").status_code == 200
    assert client.get("/auth/organization/me").status_code == 401

    # Separate organization registration and cookie namespace.
    client.cookies.clear()
    organization = client.post("/auth/organization/register", json={
        "email": "admin@sample.org", "password": "OrganizationPass123",
        "display_name": "Sam Admin", "organization_name": "Sample Labs"
    })
    assert organization.status_code == 201
    assert organization.json()["account_type"] == "organization"
    assert organization.json()["account"]["organization_name"] == "Sample Labs"
    assert "pg_organization_session" in organization.headers["set-cookie"]
    assert client.get("/auth/organization/me").json()["account"]["email"] == "admin@sample.org"
    assert client.get("/auth/individual/me").status_code == 401


def test_auth_validation_login_logout_and_csrf(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "auth-flow.db")
    monkeypatch.setattr(config, "AUTH_COOKIE_SECURE", False)
    database.initialize_database()
    client = TestClient(app)
    weak = client.post("/auth/individual/register", json={
        "email": "weak@example.com", "password": "short", "display_name": "Weak"
    })
    assert weak.status_code == 422

    created = client.post("/auth/individual/register", json={
        "email": "owner@example.com", "password": "ValidPassword123",
        "display_name": "Owner"
    })
    assert created.status_code == 201
    duplicate = client.post("/auth/individual/register", json={
        "email": "OWNER@example.com", "password": "ValidPassword123",
        "display_name": "Owner"
    })
    assert duplicate.status_code == 422

    client.cookies.clear()
    bad_login = client.post("/auth/individual/login", json={"email": "owner@example.com", "password": "WrongPassword123"})
    assert bad_login.status_code == 401
    login = client.post("/auth/individual/login", json={"email": "OWNER@example.com", "password": "ValidPassword123"})
    assert login.status_code == 200
    csrf = login.json()["csrf_token"]
    no_csrf = client.post("/auth/individual/logout")
    assert no_csrf.status_code == 403
    logout = client.post("/auth/individual/logout", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 200
    assert logout.json()["status"] == "logged_out"
    assert client.get("/auth/individual/me").status_code == 401


def test_auth_account_types_do_not_share_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "separate.db")
    database.initialize_database()
    client = TestClient(app)
    created = client.post("/auth/individual/register", json={
        "email": "same@example.com", "password": "SecurePassword123",
        "display_name": "Same User"
    })
    assert created.status_code == 201
    org_login = client.post("/auth/organization/login", json={
        "email": "same@example.com", "password": "SecurePassword123"
    })
    assert org_login.status_code == 401


def test_account_pages_and_assets_are_served():
    client = TestClient(app)
    assert client.get("/account").status_code == 200
    assert client.get("/account/individual").status_code == 200
    assert client.get("/account/organization").status_code == 200
    for asset in ("auth.js", "workspace.js", "portal.css"):
        response = client.get(f"/portal-assets/{asset}")
        assert response.status_code == 200
