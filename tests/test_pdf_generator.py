
from pathlib import Path

from reporting.pdf_generator import generate_forensic_report


def test_generate_forensic_report(tmp_path):
    case = {
        "case_id": "CASE-TEST001",
        "case_name": "Security Investigation",
        "investigator": "Test Analyst",
        "status": "OPEN",
        "description": "PDF generation test"
    }

    evidence = [
        {
            "evidence_id": "EV-TEST001",
            "file_name": "Security.evtx",
            "sha256": "a" * 64,
            "integrity_status": "VERIFIED"
        }
    ]

    investigation = {
        "status": "COMPLETED",
        "total_events": 5,
        "rule_findings": [],
        "risk_assessment": {
            "risk_score": 60,
            "risk_level": "HIGH"
        },
        "timeline": {"events": []},
        "correlations": [],
        "anomaly_analysis": {
            "status": "COMPLETED",
            "anomaly_count": 0
        },
        "attack_sequence": [],
        "investigation_note": "Test investigation."
    }

    output = tmp_path / "test_report.pdf"

    result = generate_forensic_report(
        case,
        evidence,
        investigation,
        str(output)
    )

    assert Path(result).is_file()
    assert Path(result).stat().st_size > 0
