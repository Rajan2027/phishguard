from fastapi.testclient import TestClient
from app import config
from app.main import app
from app.security import limiter


def test_shared_static_assets_are_served():
    client = TestClient(app)
    for path in ("/static/ds.css", "/static/icons.svg", "/static/logo.svg", "/static/fonts/ibm-plex-sans-latin-400-normal.woff2"):
        assert client.get(path).status_code == 200, path


def test_legal_pages_render_operator_details(monkeypatch):
    client = TestClient(app)
    monkeypatch.setattr(config, "OPERATOR_NAME", "Example Operator <b>")
    monkeypatch.setattr(config, "OPERATOR_CONTACT", "privacy@example.org")
    terms, privacy = client.get("/terms"), client.get("/privacy")
    assert terms.status_code == 200 and privacy.status_code == 200
    assert "privacy@example.org" in privacy.text and "Example Operator &lt;b&gt;" in terms.text  # escaped
    assert "{{" not in terms.text and "{{" not in privacy.text


def test_legal_pages_say_not_configured_when_unset(monkeypatch):
    client = TestClient(app)
    monkeypatch.setattr(config, "OPERATOR_NAME", "")
    monkeypatch.setattr(config, "OPERATOR_CONTACT", "")
    assert "Not configured by the operator" in client.get("/privacy").text


def test_admin_lists_support_server_side_search(isolated):
    ADMIN = isolated
    with TestClient(app) as c:
        for domain in ("alpha-search-test.net", "beta-search-test.net", "gamma_like%.net".replace("_", "-").replace("%", "")):
            c.post("/admin/v1/indicators", json={"domain": domain, "source": "search-test"}, headers=ADMIN)
        hit = c.get("/admin/v1/indicators?q=alpha-search", headers=ADMIN).json()
        assert hit["total"] == 1 and hit["items"][0]["domain"] == "alpha-search-test.net"
        assert c.get("/admin/v1/indicators?q=%25", headers=ADMIN).json()["total"] == 0  # % is literal, not a wildcard
        c.post("/v1/feedback", json={"domain": "reported-search-test.net", "feedback_type": "other", "details": "needle text"})
        rows = c.get("/admin/v1/feedback?q=needle", headers=ADMIN).json()
        assert rows["total"] >= 1 and all("needle" in (r["details"] or "") for r in rows["items"])
