
import pytest

from correlation.attack_sequence import reconstruct_attack_sequence


def sample_events():
    return [
        {
            "event_id": 4720,
            "username": "admin",
            "computer": "PC-01",
            "timestamp": "2026-12-14T10:10:00+00:00"
        },
        {
            "event_id": 4625,
            "username": "admin",
            "computer": "PC-01",
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4624,
            "username": "admin",
            "computer": "PC-01",
            "timestamp": "2026-12-14T10:05:00+00:00"
        }
    ]


def test_events_are_sorted_chronologically():
    result = reconstruct_attack_sequence(sample_events())

    assert [item["event_id"] for item in result] == [
        4625, 4624, 4720
    ]


def test_sequence_step_numbers():
    result = reconstruct_attack_sequence(sample_events())

    assert [item["step"] for item in result] == [1, 2, 3]


def test_empty_events():
    assert reconstruct_attack_sequence([]) == []


def test_invalid_timestamp_is_skipped():
    events = sample_events()
    events[0]["timestamp"] = "invalid"

    result = reconstruct_attack_sequence(events)

    assert len(result) == 2


def test_missing_timestamp_is_skipped():
    events = sample_events()
    events[0].pop("timestamp")

    result = reconstruct_attack_sequence(events)

    assert len(result) == 2


def test_invalid_input_type():
    with pytest.raises(TypeError):
        reconstruct_attack_sequence("invalid")
