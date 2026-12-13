import asyncio
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import activity, config, database
from app.database import get_connection
from app.main import app

BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/130 Safari/537.36"}


@pytest.fixture
def act(isolated, monkeypatch):
    activity._pending.clear()
    monkeypatch.setattr(activity, "_last_sent", float("-inf"))
    sent = []

    async def fake_send(text):
        sent.append(text)

    monkeypatch.setattr(activity, "_send", fake_send)
    yield {"admin": isolated, "sent": sent, "monkeypatch": monkeypatch}
    activity._pending.clear()


def rows():
    with get_connection() as c:
        return [dict(r) for r in c.execute("SELECT event_type, detail, created_at FROM activity_events ORDER BY id")]


def test_page_view_recorded_for_browsers_not_bots(act):
    with TestClient(app) as c:
        assert c.get("/", headers=BROWSER).status_code == 200
        c.get("/", headers={"User-Agent": "Googlebot/2.1"})
        c.get("/", headers={"User-Agent": "UptimeRobot monitor"})
    assert [(r["event_type"], r["detail"]) for r in rows()] == [("page_view", "home")]


def test_domain_check_never_stores_the_domain(act):
    with TestClient(app) as c:
        assert c.post("/v1/check", json={"domain": "private-lookup-example.net"}).status_code == 200
    stored = rows()
    assert [r["event_type"] for r in stored] == ["domain_check"] and stored[0]["detail"] is None
    with get_connection() as conn:
        dump = " ".join(str(tuple(r)) for r in conn.execute("SELECT * FROM activity_events"))
    assert "private-lookup-example" not in dump


def test_table_has_no_identifying_columns(act):
    with TestClient(app):
        pass
    with get_connection() as conn:
        columns = [r[1] for r in conn.execute("PRAGMA table_info(activity_events)")]
    assert columns == ["id", "event_type", "detail", "created_at"]


def test_report_account_and_signin_events(act):
    with TestClient(app) as c:
        c.post("/v1/feedback", json={"domain": "reported.example.net", "feedback_type": "suspicious", "details": "secret details"})
        c.post("/auth/individual/register", json={"email": "act@example.com", "password": "correcthorse7", "display_name": "A"})
        c.post("/auth/individual/login", json={"email": "act@example.com", "password": "correcthorse7"})
    got = [(r["event_type"], r["detail"]) for r in rows()]
    assert ("report_submitted", "suspicious") in got
    assert ("account_created", "individual") in got and ("sign_in", "individual") in got
    with get_connection() as conn:
        dump = " ".join(str(tuple(r)) for r in conn.execute("SELECT * FROM activity_events"))
    assert "reported.example" not in dump and "act@example.com" not in dump and "secret details" not in dump


def test_admin_rejection_is_recorded(act):
    with TestClient(app) as c:
        assert c.get("/admin/v1/status", headers={"X-Admin-Token": "wrong"}).status_code == 401
        assert c.get("/admin/v1/status").status_code == 401  # no token presented: not an attempt worth an alert
    assert [r["event_type"] for r in rows()] == ["admin_token_rejected"]


def test_alerts_batch_and_respect_interval(act):
    mp = act["monkeypatch"]
    mp.setattr(config, "NOTIFY_WEBHOOK_URL", "https://hooks.example.test/abc")
    mp.setattr(config, "NOTIFY_MIN_INTERVAL_SECONDS", 60)
    with TestClient(app) as c:
        c.get("/", headers=BROWSER)
        c.get("/", headers=BROWSER)
        c.post("/v1/feedback", json={"domain": "never-in-alert.example.net", "feedback_type": "other"})
        assert asyncio.run(activity.flush_once(now=1000.0)) is True
        assert act["sent"] == ["PhishGuard activity: 2 page views (home), 1 report submitted (other)."]
        assert "never-in-alert" not in act["sent"][0]
        c.get("/", headers=BROWSER)
        assert asyncio.run(activity.flush_once(now=1030.0)) is False  # inside the interval: held back
        assert asyncio.run(activity.flush_once(now=1061.0)) is True
        assert act["sent"][1] == "PhishGuard activity: 1 page view (home)."
        assert asyncio.run(activity.flush_once(now=2000.0)) is False  # nothing pending


def test_no_alerts_queued_when_webhook_not_configured(act):
    act["monkeypatch"].setattr(config, "NOTIFY_WEBHOOK_URL", "")
    with TestClient(app) as c:
        c.get("/", headers=BROWSER)
    assert not activity._pending and len(rows()) == 1


def test_plain_http_webhook_is_refused_except_localhost(act):
    mp = act["monkeypatch"]
    mp.setattr(config, "NOTIFY_WEBHOOK_URL", "http://hooks.example.test/x")
    assert activity.webhook_configured() is False
    mp.setattr(config, "NOTIFY_WEBHOOK_URL", "http://127.0.0.1:9999/x")
    assert activity.webhook_configured() is True


def test_event_filter_limits_which_events_alert(act):
    mp = act["monkeypatch"]
    mp.setattr(config, "NOTIFY_WEBHOOK_URL", "https://hooks.example.test/abc")
    mp.setattr(config, "NOTIFY_EVENTS", ["report_submitted"])
    with TestClient(app) as c:
        c.get("/", headers=BROWSER)
    assert not activity._pending and len(rows()) == 1  # still logged, just not alerted


def test_webhook_failure_does_not_break_requests(act):
    mp = act["monkeypatch"]
    mp.setattr(config, "NOTIFY_WEBHOOK_URL", "https://hooks.example.test/abc")

    async def boom(text):
        raise RuntimeError("network down")

    mp.setattr(activity, "_send", boom)
    with TestClient(app) as c:
        assert c.get("/", headers=BROWSER).status_code == 200
        assert asyncio.run(activity.flush_once(now=5.0)) is False


def test_admin_activity_endpoint(act):
    mp = act["monkeypatch"]
    mp.setattr(config, "NOTIFY_WEBHOOK_URL", "https://hooks.example.test/secret-token")
    with TestClient(app) as c:
        c.get("/", headers=BROWSER)
        assert c.get("/admin/v1/activity").status_code == 401
        data = c.get("/admin/v1/activity", headers=act["admin"]).json()
        assert data["total"] == 1 and data["items"][0]["event_type"] == "page_view"
        assert data["summary"]["last_24h"]["page_view"] == 1
        assert data["notifications"]["configured"] is True
        assert "secret-token" not in str(data)  # the webhook URL is never exposed
        assert c.get("/admin/v1/activity?event_type=nonsense", headers=act["admin"]).status_code == 422
        assert c.get("/admin/v1/activity?event_type=domain_check", headers=act["admin"]).json()["total"] == 0


def test_prune_removes_old_events_and_caps_rows(act):
    old = (datetime.now(timezone.utc) - timedelta(days=config.ACTIVITY_RETENTION_DAYS + 5)).isoformat()
    with TestClient(app):
        with get_connection() as conn:
            conn.execute("INSERT INTO activity_events(event_type, detail, created_at) VALUES ('page_view','home',?)", (old,))
        activity.record_event("sign_in", "individual")
        assert activity.prune() == 1
        act["monkeypatch"].setattr(config, "ACTIVITY_MAX_ROWS", 2)
        for _ in range(5):
            activity.record_event("page_view", "home")
        activity.prune()
    assert len(rows()) == 2


def test_real_webhook_delivery_json_and_text(isolated, monkeypatch):
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.headers.get("Content-Type"), self.headers.get("Title"), body))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(config, "NOTIFY_WEBHOOK_URL", f"http://127.0.0.1:{server.server_port}/hook")
        monkeypatch.setattr(activity, "_last_sent", float("-inf"))
        for fmt in ("json", "text"):
            monkeypatch.setattr(config, "NOTIFY_FORMAT", fmt)
            activity._pending.clear()
            activity._pending[("page_view", "home")] += 1
            assert asyncio.run(activity.flush_once(now=1.0)) is True
            monkeypatch.setattr(activity, "_last_sent", float("-inf"))
    finally:
        server.shutdown()
    (ct1, _, body1), (ct2, title2, body2) = received
    assert ct1 == "application/json"
    assert json.loads(body1) == {"content": "PhishGuard activity: 1 page view (home).", "text": "PhishGuard activity: 1 page view (home)."}
    assert ct2.startswith("text/plain") and title2 == "PhishGuard" and body2.decode() == "PhishGuard activity: 1 page view (home)."
