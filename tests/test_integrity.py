
from core.integrity import calculate_sha256, verify_integrity


def test_sha256_calculation(tmp_path):
    test_file = tmp_path / "evidence.txt"
    test_file.write_text("Forensic Evidence")

    result = calculate_sha256(str(test_file))

    assert len(result) == 64


def test_integrity_verified(tmp_path):
    test_file = tmp_path / "evidence.txt"
    test_file.write_text("Forensic Evidence")

    original_hash = calculate_sha256(str(test_file))
    result = verify_integrity(str(test_file), original_hash)

    assert result["status"] == "VERIFIED"
    assert result["integrity_valid"] is True


def test_integrity_mismatch(tmp_path):
    test_file = tmp_path / "evidence.txt"
    test_file.write_text("Modified Evidence")

    result = verify_integrity(str(test_file), "incorrect_hash")

    assert result["status"] == "MISMATCH"
    assert result["integrity_valid"] is False
