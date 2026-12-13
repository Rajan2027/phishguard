import hashlib
import pytest

from app.indicators import normalize_hostname, generate_hash

def test_normalization_lowercase_and_trailing_dot():
    assert normalize_hostname(" Example.COM. ") == "example.com"

def test_hash_matches_extension_contract():
    expected = hashlib.sha256(b"example.com").hexdigest()
    assert generate_hash("EXAMPLE.COM") == expected

@pytest.mark.parametrize("value", ["https://example.com", "127.0.0.1", "localhost", "bad..example.com", "-bad.example"])
def test_rejects_invalid_hostname(value):
    with pytest.raises(ValueError):
        normalize_hostname(value)
