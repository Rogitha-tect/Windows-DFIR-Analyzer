
import hashlib
from pathlib import Path


def calculate_sha256(file_path: str) -> str:
    """
    Calculate the SHA-256 hash of an evidence file.
    Reads the file in chunks to support large forensic files.
    """

    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as evidence_file:
        for chunk in iter(lambda: evidence_file.read(1024 * 1024), b""):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


def verify_integrity(file_path: str, original_hash: str) -> dict:
    """
    Verify whether an evidence file matches its original SHA-256 hash.
    """

    path = Path(file_path)

    if not path.is_file():
        return {
            "status": "ERROR",
            "message": "Evidence file not found."
        }

    current_hash = calculate_sha256(file_path)

    is_valid = current_hash.lower() == original_hash.lower()

    return {
        "status": "VERIFIED" if is_valid else "MISMATCH",
        "original_hash": original_hash,
        "current_hash": current_hash,
        "integrity_valid": is_valid,
        "message": (
            "Evidence integrity verified successfully."
            if is_valid
            else "Evidence file has changed since the original hash was recorded."
        )
    }
