
from core.evidence_manager import import_evidence, list_case_evidence
from core.integrity import calculate_sha256


def test_evidence_import(tmp_path, monkeypatch):
    source = tmp_path / "sample.evtx"
    source.write_bytes(b"Sample forensic evidence")

    evidence_dir = tmp_path / "evidence"

    monkeypatch.setattr(
        "core.evidence_manager.EVIDENCE_DIR",
        evidence_dir
    )

    result = import_evidence(str(source), "CASE-001")

    assert result["integrity_status"] == "VERIFIED"
    assert result["sha256"] == calculate_sha256(str(source))
    assert result["file_name"] == "sample.evtx"

    stored_file = evidence_dir / "CASE-001" / (
        result["evidence_id"] + "_" + source.name
    )

    assert stored_file.exists()
    assert source.exists()


def test_list_case_evidence(tmp_path, monkeypatch):
    evidence_dir = tmp_path / "evidence"
    case_dir = evidence_dir / "CASE-002"
    case_dir.mkdir(parents=True)

    (case_dir / "sample.evtx").write_bytes(b"Test evidence")

    monkeypatch.setattr(
        "core.evidence_manager.EVIDENCE_DIR",
        evidence_dir
    )

    result = list_case_evidence("CASE-002")

    assert len(result) == 1
    assert result[0]["file_name"] == "sample.evtx"


def test_missing_evidence():
    try:
        import_evidence("missing_file.evtx", "CASE-003")
        assert False, "Expected FileNotFoundError"
    except FileNotFoundError:
        assert True
