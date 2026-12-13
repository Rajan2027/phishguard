from app.rdap import _registration_timestamp


def test_registration_event_converts_to_milliseconds():
    value = _registration_timestamp({"events": [
        {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2024-01-01T00:00:00Z"},
    ]})
    assert value == 1704067200000


def test_registration_event_returns_none_for_missing_or_invalid_data():
    assert _registration_timestamp({"events": []}) is None
    assert _registration_timestamp({"events": [{"eventAction": "registration", "eventDate": "bad"}]}) is None
    assert _registration_timestamp(None) is None
