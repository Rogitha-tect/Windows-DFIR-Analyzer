
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


CASE_DIR = Path("storage/database/cases")


def create_case(
    case_name: str,
    investigator: str,
    description: str = ""
) -> dict:
    """Create and store a new forensic investigation case."""

    if not case_name.strip():
        raise ValueError("Case name cannot be empty.")

    if not investigator.strip():
        raise ValueError("Investigator name cannot be empty.")

    CASE_DIR.mkdir(parents=True, exist_ok=True)

    case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"

    case = {
        "case_id": case_id,
        "case_name": case_name.strip(),
        "investigator": investigator.strip(),
        "description": description.strip(),
        "status": "OPEN",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat()
    }

    case_file = CASE_DIR / f"{case_id}.json"

    case_file.write_text(
        json.dumps(case, indent=4),
        encoding="utf-8"
    )

    return case


def get_case(case_id: str) -> dict | None:
    """Retrieve a case using its unique ID."""

    case_file = CASE_DIR / f"{case_id}.json"

    if not case_file.is_file():
        return None

    return json.loads(case_file.read_text(encoding="utf-8"))


def list_cases() -> list:
    """Return all stored investigation cases."""

    if not CASE_DIR.exists():
        return []

    cases = []

    for case_file in CASE_DIR.glob("CASE-*.json"):
        try:
            cases.append(
                json.loads(case_file.read_text(encoding="utf-8"))
            )
        except (json.JSONDecodeError, OSError):
            continue

    return sorted(
        cases,
        key=lambda case: case.get("created_at", ""),
        reverse=True
    )


def update_case_status(case_id: str, status: str) -> dict:
    """Update the status of an existing investigation case."""

    allowed_statuses = {"OPEN", "IN_PROGRESS", "CLOSED"}

    if status not in allowed_statuses:
        raise ValueError("Invalid case status.")

    case = get_case(case_id)

    if case is None:
        raise FileNotFoundError(f"Case not found: {case_id}")

    case["status"] = status
    case["updated_at"] = datetime.now(timezone.utc).isoformat()

    case_file = CASE_DIR / f"{case_id}.json"

    case_file.write_text(
        json.dumps(case, indent=4),
        encoding="utf-8"
    )

    return case
