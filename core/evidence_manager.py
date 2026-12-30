
import shutil
import uuid
import json

from datetime import datetime, timezone
from pathlib import Path

from core.integrity import calculate_sha256


EVIDENCE_DIR = Path("storage/evidence")


def import_evidence(
    file_path: str,
    case_id: str,
    original_filename: str | None = None
) -> dict:
    """
    Import evidence into the case evidence directory.
    Preserve the source file and its original SHA-256 hash.
    Store metadata for future integrity verification.
    """

    source = Path(file_path)

    if not source.is_file():
        raise FileNotFoundError(f"Evidence file not found: {source}")

    if not case_id or not case_id.strip():
        raise ValueError("A valid case ID is required.")

    case_directory = EVIDENCE_DIR / case_id
    case_directory.mkdir(parents=True, exist_ok=True)

    evidence_id = f"EV-{uuid.uuid4().hex[:12].upper()}"

    display_name = Path(original_filename or source.name).name

    destination = case_directory / f"{evidence_id}_{display_name}"

    original_hash = calculate_sha256(str(source))

    shutil.copy2(source, destination)

    copied_hash = calculate_sha256(str(destination))

    if original_hash != copied_hash:
        destination.unlink(missing_ok=True)
        raise IOError("Evidence copy verification failed.")

    imported_at = datetime.now(timezone.utc).isoformat()

    metadata = {
        "evidence_id": evidence_id,
        "case_id": case_id,
        "file_name": display_name,
        "stored_path": str(destination),
        "file_size": destination.stat().st_size,
        "file_extension": Path(display_name).suffix.lower(),
        "sha256": original_hash,
        "imported_at": imported_at,
        "integrity_status": "VERIFIED"
    }

    metadata_path = case_directory / f"{evidence_id}.json"

    try:
        metadata_path.write_text(
            json.dumps(metadata, indent=4),
            encoding="utf-8"
        )
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    return metadata


def list_case_evidence(case_id: str) -> list:
    """
    List case evidence and verify its current hash
    against the original SHA-256 baseline.
    """

    case_directory = EVIDENCE_DIR / case_id

    if not case_directory.exists():
        return []

    evidence_files = []

    for file_path in case_directory.iterdir():

        if not file_path.is_file():
            continue

        # Ignore metadata JSON files
        if file_path.suffix.lower() == ".json":
            continue

        current_hash = calculate_sha256(str(file_path))

        # Extract evidence ID from stored filename
        filename_parts = file_path.name.split("_", 1)

        evidence_id = filename_parts[0]

        metadata_path = case_directory / f"{evidence_id}.json"

        metadata = {}

        if metadata_path.exists():
            try:
                metadata = json.loads(
                    metadata_path.read_text(encoding="utf-8")
                )
            except (json.JSONDecodeError, OSError):
                metadata = {}

        original_hash = metadata.get("sha256")

        if original_hash:
            integrity_status = (
                "VERIFIED"
                if current_hash == original_hash
                else "MISMATCH"
            )
        else:
            integrity_status = "BASELINE_UNAVAILABLE"

        evidence_files.append({
            "evidence_id": metadata.get(
                "evidence_id",
                evidence_id
            ),
            "case_id": case_id,
            "file_name": metadata.get(
                "file_name",
                filename_parts[1] if len(filename_parts) > 1
                else file_path.name
            ),
            "stored_path": str(file_path),
            "file_size": file_path.stat().st_size,
            "sha256": current_hash,
            "integrity_status": integrity_status,
            "imported_at": metadata.get("imported_at", "N/A")
        })

    return evidence_files
