
import pytest

from analysis.investigation import run_investigation


def sample_events():
    return [
        {
            "event_id": 4625,
            "record_id": 101,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:00:00+00:00"
        },
        {
            "event_id": 4625,
            "record_id": 102,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:02:00+00:00"
        },
        {
            "event_id": 4624,
            "record_id": 103,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:04:00+00:00"
        },
        {
            "event_id": 4672,
            "record_id": 104,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:05:00+00:00"
        },
        {
            "event_id": 4720,
            "record_id": 105,
            "username": "admin",
            "computer": "PC-01",
            "logon_id": "0x123",
            "timestamp": "2026-12-14T10:06:00+00:00"
        }
    ]


def test_investigation_completes():
    result = run_investigation(sample_events())

    assert result["status"] == "COMPLETED"


def test_total_events():
    result = run_investigation(sample_events())

    assert result["total_events"] == 5


def test_rule_findings_generated():
    result = run_investigation(sample_events())

    assert len(result["rule_findings"]) > 0


def test_timeline_generated():
    result = run_investigation(sample_events())

    assert result["timeline"]["status"] == "COMPLETED"
    assert result["timeline"]["total_events"] == 5


def test_risk_assessment_generated():
    result = run_investigation(sample_events())

    assert "risk_score" in result["risk_assessment"]
    assert result["risk_assessment"]["risk_score"] > 0


def test_correlations_generated():
    result = run_investigation(sample_events())

    assert len(result["correlations"]) > 0


def test_attack_sequence_generated():
    result = run_investigation(sample_events())

    assert len(result["attack_sequence"]) == 5


def test_invalid_input():
    with pytest.raises(TypeError):
        run_investigation("invalid")


def test_invalid_event():
    with pytest.raises(ValueError):
        run_investigation([{"event_id": 4625}, "invalid"])
