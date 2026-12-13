import pytest
from app import config, database
from app.security import limiter

TEST_TOKEN = "test-admin-token-long-enough-123456"


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Temporary database, known admin token, clean rate limiter."""
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    monkeypatch.setattr(config, "ADMIN_TOKEN", TEST_TOKEN)
    limiter._events.clear()
    yield {"X-Admin-Token": TEST_TOKEN}
    limiter._events.clear()
