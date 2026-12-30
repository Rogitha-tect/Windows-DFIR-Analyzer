
from detection.rule_engine import detect_event, run_detection


def test_detect_failed_login():
    event = {
        "event_id": 4625,
        "record_id": 101,
        "timestamp": "2026-12-14T10:30:00+00:00",
        "computer": "DESKTOP-TEST",
        "username": "testuser"
    }

    result = detect_event(event)

    assert result is not None
    assert result["rule_name"] == "Failed Logon Attempt"
    assert result["severity"] == "MEDIUM"
    assert result["mitre_id"] == "T1110"


def test_detect_account_creation():
    event = {"event_id": 4720}

    result = detect_event(event)

    assert result["severity"] == "HIGH"
    assert result["mitre_id"] == "T1136"


def test_ignore_unknown_event():
    event = {"event_id": 9999}

    result = detect_event(event)

    assert result is None


def test_run_detection_multiple_events():
    events = [
        {"event_id": 4625},
        {"event_id": 4720},
        {"event_id": 9999}
    ]

    results = run_detection(events)

    assert len(results) == 2


def test_finding_requires_review():
    event = {"event_id": 1102}

    result = detect_event(event)

    assert result["validation_status"] == "REQUIRES_REVIEW"
    assert result["confidence"] == "LOW"
