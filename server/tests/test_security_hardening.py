import asyncio
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import auth, config, main, rdap
from app.database import get_connection
from app.main import app

ROOT = Path(__file__).resolve().parents[1]
BROWSER = {"User-Agent": "Mozilla/5.0 Chrome/130"}


def test_pages_and_api_send_security_headers(isolated):
    with TestClient(app) as c:
        for path in ("/", "/privacy", "/dashboard", "/account", "/healthz"):
            h = c.get(path, headers=BROWSER).headers
            csp = h["content-security-policy"]
            assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp and "frame-ancestors 'none'" in csp, path
            assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
            assert "camera=()" in h["permissions-policy"]


def test_hsts_only_in_production_mode(isolated, monkeypatch):
    with TestClient(app) as c:
        monkeypatch.setattr(config, "AUTH_COOKIE_SECURE", False)
        assert "strict-transport-security" not in c.get("/").headers
        monkeypatch.setattr(config, "AUTH_COOKIE_SECURE", True)
        assert c.get("/").headers["strict-transport-security"].startswith("max-age=")


def test_docs_get_a_looser_policy_but_still_cannot_be_framed(isolated):
    with TestClient(app) as c:
        csp = c.get("/docs").headers["content-security-policy"]
    assert "cdn.jsdelivr.net" in csp and "frame-ancestors 'none'" in csp


def test_admin_routes_are_not_advertised_publicly(isolated):
    with TestClient(app) as c:
        paths = c.get("/openapi.json").json()["paths"]
    assert "/v1/check" in paths and not any(p.startswith("/admin/") for p in paths)


def test_pages_have_no_inline_script_or_style_that_the_policy_would_block():
    for f in list((ROOT / "portal").glob("*.html")) + list((ROOT / "dashboard").glob("*.html")):
        html = f.read_text(encoding="utf-8")
        assert not re.search(r'\sstyle="', html), f"{f.name} has an inline style attribute"
        assert not re.search(r"<script(?![^>]*\ssrc=)[^>]*>", html), f"{f.name} has an inline script"
        assert not re.search(r"\son(click|load|error|submit)=", html), f"{f.name} has an inline event handler"
        assert "<style" not in html


# ---- /v1/age
def test_age_budget_counts_domains_not_just_requests(isolated, monkeypatch):
    async def fake(domains, transport=None):
        return {d: None for d in domains}

    monkeypatch.setattr(main, "lookup_registration_timestamps", fake)
    monkeypatch.setattr(config, "AGE_DOMAIN_LIMIT", 5)
    with TestClient(app) as c:
        assert c.post("/v1/age", json={"domains": ["a.example.net", "b.example.net", "c.example.net"]}).status_code == 200
        assert c.post("/v1/age", json={"domains": ["d.example.net", "e.example.net", "f.example.net"]}).status_code == 429
        assert c.post("/v1/age", json={"domains": ["g.example.net", "h.example.net"]}).status_code == 200  # 5 used, exactly at the limit


def make_transport(handler):
    return httpx.MockTransport(handler)


def rdap_ok(year=2019):
    return httpx.Response(200, headers={"content-type": "application/rdap+json"}, json={"events": [{"eventAction": "registration", "eventDate": f"{year}-03-01T00:00:00Z"}]})


def test_rdap_follows_a_safe_redirect_and_reads_the_date():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.host == "rdap.org":
            return httpx.Response(302, headers={"location": "https://rdap.registry.example/domain/example.net"})
        return rdap_ok()

    out = asyncio.run(rdap.lookup_registration_timestamps(["example.net"], transport=make_transport(handler)))
    assert out["example.net"] and seen[-1].startswith("https://rdap.registry.example/")


@pytest.mark.parametrize("target", ["http://rdap.registry.example/x", "https://169.254.169.254/latest", "https://127.0.0.1/x", "https://localhost/x", "https://intranet.internal/x", "https://singlelabel/x"])
def test_rdap_refuses_unsafe_redirect_targets(target):
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"location": target}) if request.url.host == "rdap.org" else rdap_ok()

    out = asyncio.run(rdap.lookup_registration_timestamps(["example.net"], transport=make_transport(handler)))
    assert out == {"example.net": None}
    assert seen == ["rdap.org"]  # the unsafe address was never contacted


def test_rdap_gives_up_on_redirect_loops():
    out = asyncio.run(rdap.lookup_registration_timestamps(["example.net"], transport=make_transport(lambda r: httpx.Response(302, headers={"location": "https://rdap.registry.example/loop"}))))
    assert out == {"example.net": None}


def test_rdap_lookups_run_in_parallel_but_bounded(monkeypatch):
    monkeypatch.setattr(config, "AGE_CONCURRENCY", 3)
    live = {"now": 0, "max": 0}

    async def handler(request):
        live["now"] += 1
        live["max"] = max(live["max"], live["now"])
        await asyncio.sleep(0.05)
        live["now"] -= 1
        return rdap_ok()

    domains = [f"d{i}.example.net" for i in range(9)]
    out = asyncio.run(rdap.lookup_registration_timestamps(domains, transport=make_transport(handler)))
    assert all(out[d] for d in domains) and list(out) == domains  # order preserved
    assert 2 <= live["max"] <= 3


def test_rdap_handles_404_and_garbage():
    def handler(request):
        if "missing" in str(request.url):
            return httpx.Response(404)
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>")

    out = asyncio.run(rdap.lookup_registration_timestamps(["missing.example.net", "page.example.net"], transport=make_transport(handler)))
    assert out == {"missing.example.net": None, "page.example.net": None}


# ---- feed cache
def test_feed_is_cached_and_refreshed_on_changes(isolated, monkeypatch):
    calls = {"n": 0}
    real = main.active_hashes

    def counting():
        calls["n"] += 1
        return real()

    monkeypatch.setattr(main, "active_hashes", counting)
    main.invalidate_feed()
    with TestClient(app) as c:
        first = c.get("/v3/prefixes")
        etag = first.headers["etag"]
        c.get("/v3/prefixes")
        assert calls["n"] == 1  # second request served from the cache
        assert c.get("/v3/prefixes", headers={"If-None-Match": etag}).status_code == 304
        assert c.post("/admin/v1/indicators", json={"domain": "cache-test.example.net", "source": "t"}, headers=isolated).status_code == 200
        after_add = c.get("/v3/prefixes")
        assert after_add.headers["x-prefix-count"] == "1" and after_add.headers["etag"] != etag  # visible immediately
        assert c.delete("/admin/v1/indicators/cache-test.example.net", headers=isolated).status_code == 200
        assert c.get("/v3/prefixes").headers["x-prefix-count"] == "0"


# ---- sessions
def test_expired_sessions_are_purged_and_live_ones_kept(isolated):
    now = datetime.now(timezone.utc)
    with TestClient(app):
        with get_connection() as conn:
            for name, delta in (("old", -1), ("live", 1)):
                conn.execute("INSERT INTO auth_sessions(account_type, account_id, token_hash, csrf_hash, created_at, expires_at) VALUES ('individual', 1, ?, 'x', ?, ?)",
                             (name, now.isoformat(), (now + timedelta(days=delta)).isoformat()))
        assert auth.purge_expired_sessions() == 1
        with get_connection() as conn:
            assert [r[0] for r in conn.execute("SELECT token_hash FROM auth_sessions")] == ["live"]
