from fastapi.testclient import TestClient
from starlette.requests import Request

from app import config
from app.main import app
from app.security import client_ip


def make_request(xff=None, peer="10.1.1.1"):
    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    return Request({"type": "http", "headers": headers, "client": (peer, 5000), "method": "GET", "path": "/"})


def test_client_ip_ignores_forwarded_header_by_default(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_COUNT", 0)
    assert client_ip(make_request("6.6.6.6")) == "10.1.1.1"


def test_client_ip_trusts_only_the_proxy_added_entry(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_COUNT", 1)
    assert client_ip(make_request("1.2.3.4")) == "1.2.3.4"
    assert client_ip(make_request("evil-spoof, 203.0.113.9")) == "203.0.113.9"  # left side is attacker controlled
    monkeypatch.setattr(config, "TRUSTED_PROXY_COUNT", 2)
    assert client_ip(make_request("evil, 198.51.100.7, 10.0.0.2")) == "198.51.100.7"


def test_client_ip_falls_back_when_header_is_missing_or_too_short(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_COUNT", 2)
    assert client_ip(make_request(None)) == "10.1.1.1"
    assert client_ip(make_request("only-one")) == "10.1.1.1"


def test_rate_limit_cannot_be_dodged_by_spoofing_forwarded_for(isolated, monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_COUNT", 1)
    monkeypatch.setattr(config, "FEEDBACK_RATE_LIMIT", 2)
    body = {"domain": "x.example.net", "feedback_type": "other"}
    with TestClient(app) as c:
        codes = [c.post("/v1/feedback", json=body, headers={"X-Forwarded-For": f"spoof-{i}, 8.8.8.8"}).status_code for i in range(4)]
        other = c.post("/v1/feedback", json=body, headers={"X-Forwarded-For": "spoof, 9.9.9.9"}).status_code
    assert codes == [202, 202, 429, 429]  # same real client: spoofed left side changes nothing
    assert other == 202  # a different real client has its own budget


def test_health_checks_work_with_an_internal_host_header_but_pages_do_not(isolated):
    with TestClient(app) as c:
        for path in ("/healthz", "/readyz"):
            assert c.get(path, headers={"Host": "10.0.0.5:8080"}).status_code == 200
        assert c.get("/", headers={"Host": "10.0.0.5:8080"}).status_code == 400
        assert c.get("/admin/v1/status", headers={"Host": "evil.example"}).status_code == 400
