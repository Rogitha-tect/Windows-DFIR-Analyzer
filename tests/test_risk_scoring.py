
import pytest

from analysis.risk_scoring import calculate_risk_score


def test_empty_findings():
    result = calculate_risk_score([])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_low_risk_finding():
    findings = [{"severity": "LOW", "event_id": 4624}]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 10
    assert result["risk_level"] == "LOW"


def test_medium_risk_finding():
    findings = [{"severity": "MEDIUM", "event_id": 4625}]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 30
    assert result["risk_level"] == "LOW"


def test_high_risk_finding():
    findings = [{"severity": "HIGH", "event_id": 4720}]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 60
    assert result["risk_level"] == "MEDIUM"


def test_critical_risk_finding():
    findings = [{"severity": "CRITICAL", "event_id": 1102}]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 90
    assert result["risk_level"] == "CRITICAL"


def test_score_is_capped_at_100():
    findings = [
        {"severity": "CRITICAL", "event_id": 1102},
        {"severity": "CRITICAL", "event_id": 4698},
        {"severity": "CRITICAL", "event_id": 4720},
        {"severity": "CRITICAL", "event_id": 4722},
        {"severity": "CRITICAL", "event_id": 4723}
    ]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "CRITICAL"


def test_duplicate_findings_are_not_counted():
    finding = {
        "severity": "HIGH",
        "event_id": 4720,
        "record_id": 100,
        "computer": "PC-01",
        "timestamp": "2026-12-14T10:00:00+00:00",
        "rule_name": "Account Creation"
    }

    result = calculate_risk_score([finding, finding.copy()])

    assert result["total_findings"] == 1
    assert result["risk_score"] == 60


def test_invalid_severity_is_ignored():
    findings = [{"severity": "UNKNOWN", "event_id": 9999}]

    result = calculate_risk_score(findings)

    assert result["total_findings"] == 0
    assert result["risk_score"] == 0


def test_invalid_input_type():
    with pytest.raises(TypeError):
        calculate_risk_score("invalid")
