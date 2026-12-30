
import pytest

from analysis.findings import (
    create_finding,
    add_analyst_note,
    update_finding_status
)


def sample_finding():
    return create_finding(
        title="Suspicious Login Activity",
        description="Repeated failed login attempts detected.",
        severity="HIGH",
        confidence="MEDIUM"
    )


def test_create_finding():
    result = sample_finding()

    assert result["title"] == "Suspicious Login Activity"
    assert result["severity"] == "HIGH"
    assert result["status"] == "NEW"
    assert result["finding_id"].startswith("FIND-")


def test_empty_title():
    with pytest.raises(ValueError):
        create_finding("", "Description")


def test_empty_description():
    with pytest.raises(ValueError):
        create_finding("Test finding", "")


def test_invalid_severity():
    with pytest.raises(ValueError):
        create_finding("Test", "Description", severity="UNKNOWN")


def test_invalid_confidence():
    with pytest.raises(ValueError):
        create_finding("Test", "Description", confidence="UNKNOWN")


def test_add_analyst_note():
    finding = sample_finding()
    updated = add_analyst_note(finding, "Needs further investigation.")

    assert len(updated["analyst_notes"]) == 1
    assert updated["analyst_notes"][0]["note"] == (
        "Needs further investigation."
    )


def test_empty_analyst_note():
    with pytest.raises(ValueError):
        add_analyst_note(sample_finding(), "")


def test_update_finding_status():
    updated = update_finding_status(
        sample_finding(),
        "CONFIRMED"
    )

    assert updated["status"] == "CONFIRMED"


def test_invalid_finding_status():
    with pytest.raises(ValueError):
        update_finding_status(sample_finding(), "UNKNOWN")


def test_supporting_events():
    events = [{"event_id": 4625, "record_id": 101}]

    result = create_finding(
        "Failed login",
        "Multiple failed attempts.",
        supporting_events=events
    )

    assert result["supporting_events"] == events
