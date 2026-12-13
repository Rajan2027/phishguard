from fastapi.testclient import TestClient
from app import config
from app.main import app
from app.security import limiter


def test_admin_failures_are_throttled(isolated):
    with TestClient(app) as c:
        codes = [c.get("/admin/v1/status", headers={"X-Admin-Token": f"bad{i}"}).status_code for i in range(config.ADMIN_FAIL_LIMIT + 3)]
    assert codes[0] == 401 and codes[-1] == 429


def test_check_and_confirm_have_separate_budgets(isolated):
    old = config.CONFIRM_RATE_LIMIT
    config.CONFIRM_RATE_LIMIT = 3
    try:
        with TestClient(app) as c:
            for _ in range(3):
                assert c.post("/v1/check", json={"domain": "example.org"}).status_code == 200
            assert c.post("/v3/confirm", json={"prefixes": ["aaaaaaaa"]}).status_code == 200
    finally:
        config.CONFIRM_RATE_LIMIT = old
        limiter._events.clear()


def test_logout_works_with_csrf_from_me(isolated):
    with TestClient(app) as c:
        r = c.post("/auth/individual/register", json={"email": "csrf-test@example.com", "password": "correcthorse9", "display_name": "T"})
        assert r.status_code in (201, 422)
        if r.status_code == 422:
            c.post("/auth/individual/login", json={"email": "csrf-test@example.com", "password": "correcthorse9"})
        token = c.get("/auth/individual/me").json()["csrf_token"]  # as a reloaded tab would
        assert c.post("/auth/individual/logout").status_code == 403
        assert c.post("/auth/individual/logout", headers={"X-CSRF-Token": token}).status_code == 200
