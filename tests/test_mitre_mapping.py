
import pytest

from intelligence.mitre_mapping import (
    map_technique,
    map_finding_to_mitre,
    map_findings
)


def test_known_technique():
    result = map_technique("T1110")

    assert result["name"] == "Brute Force"
    assert result["tactic"] == "Credential Access"


def test_unknown_technique():
    assert map_technique("T9999") is None


def test_technique_id_is_case_insensitive():
    result = map_technique("t1110")

    assert result["technique_id"] == "T1110"


def test_map_finding():
    finding = {
        "event_id": 4625,
        "mitre_id": "T1110",
        "severity": "HIGH"
    }

    result = map_finding_to_mitre(finding)

    assert result["mitre_mapping_status"] == "MAPPED"
    assert result["mitre_mapping"]["name"] == "Brute Force"


def test_unmapped_finding():
    finding = {
        "event_id": 9999,
        "severity": "LOW"
    }

    result = map_finding_to_mitre(finding)

    assert result["mitre_mapping_status"] == "NOT_MAPPED"
    assert result["mitre_mapping"] is None


def test_map_multiple_findings():
    findings = [
        {"mitre_id": "T1110"},
        {"mitre_id": "T1136"}
    ]

    result = map_findings(findings)

    assert len(result) == 2
    assert result[0]["mitre_mapping_status"] == "MAPPED"
    assert result[1]["mitre_mapping_status"] == "MAPPED"


def test_invalid_finding_type():
    with pytest.raises(TypeError):
        map_finding_to_mitre("invalid")


def test_invalid_findings_type():
    with pytest.raises(TypeError):
        map_findings("invalid")
