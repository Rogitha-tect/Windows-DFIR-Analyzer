
import pytest

from correlation.timeline import build_timeline


def sample_events():
    return [
        {
            "event_id": 4720,
            "username": "admin",
            "computer": "PC-01",
            "provider": "Microsoft-Windows-Security-Auditing",
            "record_id": 103,
            "timestamp": "2026-12-14T10:10:00+00:00"
        },
        {
            "event_id": 4625,
            "username": "admin",
            "computer": "PC-01",
            "provider": "Microsoft-Windows-Security-Auditing",
            "record_id": 101,
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4624,
            "username": "admin",
            "computer": "PC-01",
            "provider": "Microsoft-Windows-Security-Auditing",
            "record_id": 102,
            "timestamp": "2026-12-14T10:05:00+00:00"
        }
    ]


def test_timeline_is_sorted():
    result = build_timeline(sample_events())

    assert [
        event["event_id"] for event in result["events"]
    ] == [4625, 4624, 4720]


def test_timeline_sequence_numbers():
    result = build_timeline(sample_events())

    assert [
        event["sequence"] for event in result["events"]
    ] == [1, 2, 3]


def test_timeline_duration():
    result = build_timeline(sample_events())

    assert result["duration_seconds"] == 600


def test_empty_events():
    result = build_timeline([])

    assert result["status"] == "NO_VALID_EVENTS"
    assert result["total_events"] == 0


def test_invalid_timestamp_is_skipped():
    events = sample_events()
    events[0]["timestamp"] = "invalid"

    result = build_timeline(events)

    assert result["total_events"] == 2


def test_invalid_input_type():
    with pytest.raises(TypeError):
        build_timeline("invalid")
