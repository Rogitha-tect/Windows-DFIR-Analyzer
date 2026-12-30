
from detection.behavioral_detection import (
    detect_repeated_failed_logins,
    detect_failed_then_successful_login,
    run_behavioral_detection
)


def test_repeated_failed_logins():
    events = []

    for i in range(5):
        events.append({
            "event_id": 4625,
            "username": "testuser",
            "timestamp": f"2026-12-14T10:0{i}:00+00:00"
        })

    result = detect_repeated_failed_logins(events)

    assert len(result) == 1
    assert result[0]["pattern"] == "REPEATED_FAILED_LOGINS"
    assert result[0]["event_count"] == 5


def test_no_repeated_failed_logins():
    events = [
        {
            "event_id": 4625,
            "username": "testuser",
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4625,
            "username": "testuser",
            "timestamp": "2026-12-14T10:01:00+00:00"
        }
    ]

    result = detect_repeated_failed_logins(events)

    assert len(result) == 0


def test_failed_then_successful_login():
    events = [
        {
            "event_id": 4625,
            "username": "testuser",
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4624,
            "username": "testuser",
            "timestamp": "2026-12-14T10:05:00+00:00"
        }
    ]

    result = detect_failed_then_successful_login(events)

    assert len(result) == 1
    assert result[0]["pattern"] == "FAILED_THEN_SUCCESSFUL_LOGIN"


def test_behavioral_detection_combined():
    events = [
        {
            "event_id": 4625,
            "username": "testuser",
            "timestamp": f"2026-12-14T10:0{i}:00+00:00"
        }
        for i in range(5)
    ]

    result = run_behavioral_detection(events)

    assert len(result) == 1
