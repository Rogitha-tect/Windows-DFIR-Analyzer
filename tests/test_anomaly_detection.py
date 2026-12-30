
import pytest

from detection.anomaly_detection import (
    extract_features,
    detect_anomalies
)


def sample_events(count=20):
    return [
        {
            "event_id": 4625 if i % 2 == 0 else 4624,
            "username": "testuser" if i < 15 else f"user{i}",
            "computer": "DESKTOP-TEST",
            "timestamp": f"2026-12-14T10:{i:02d}:00+00:00"
        }
        for i in range(count)
    ]


def test_feature_extraction():
    events = sample_events()

    features = extract_features(events)

    assert features.shape == (20, 5)


def test_empty_event_list():
    result = detect_anomalies([])

    assert result["status"] == "INSUFFICIENT_DATA"
    assert result["anomaly_count"] == 0


def test_insufficient_data():
    result = detect_anomalies(sample_events(3))

    assert result["status"] == "INSUFFICIENT_DATA"


def test_anomaly_detection_execution():
    result = detect_anomalies(sample_events())

    assert result["status"] == "COMPLETED"
    assert result["total_events"] == 20
    assert isinstance(result["events"], list)


def test_invalid_contamination():
    with pytest.raises(ValueError):
        detect_anomalies(sample_events(), contamination=0)


def test_invalid_event_input():
    with pytest.raises(ValueError):
        detect_anomalies([{"event_id": 4625}, "invalid event"])
