
import pytest

from correlation.event_correlation import correlate_events


def sample_events():
    return [
        {
            "event_id": 4624,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4672,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:05:00+00:00"
        },
        {
            "event_id": 4648,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:10:00+00:00"
        }
    ]


def test_correlates_events_with_same_logon_id():
    result = correlate_events(sample_events())

    assert len(result) == 1
    assert result[0]["event_count"] == 3
    assert result[0]["correlation_method"] == "LOGON_ID"


def test_correlates_by_username_when_logon_id_missing():
    events = sample_events()

    for event in events:
        event["logon_id"] = None

    result = correlate_events(events)

    assert len(result) == 1
    assert result[0]["correlation_method"] == "USERNAME_AND_COMPUTER"


def test_does_not_correlate_unrelated_events():
    events = sample_events()

    for event in events:
        event["logon_id"] = None
        event["username"] = None

    assert correlate_events(events) == []


def test_separates_events_outside_time_window():
    events = sample_events()
    events[2]["timestamp"] = "2026-12-14T11:00:00+00:00"

    result = correlate_events(events)

    assert len(result) == 1
    assert result[0]["event_count"] == 2


def test_invalid_time_window():
    with pytest.raises(ValueError):
        correlate_events(sample_events(), window_minutes=0)


def test_invalid_input_type():
    with pytest.raises(TypeError):
        correlate_events("invalid")
def test_separates_different_usernames_with_same_logon_id():
    events = [
        {
            "event_id": 4624,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4672,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:05:00+00:00"
        },
        {
            "event_id": 4624,
            "username": "guest",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:02:00+00:00"
        },
        {
            "event_id": 4672,
            "username": "guest",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:07:00+00:00"
        }
    ]

    result = correlate_events(events)

    assert len(result) == 2

    usernames = {
        item["username"] for item in result
    }

    assert usernames == {"admin", "guest"}

    assert all(
        item["event_count"] == 2
        for item in result
    )
