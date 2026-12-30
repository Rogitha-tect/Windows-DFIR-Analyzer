
import uuid
from datetime import datetime, timezone


ALLOWED_SEVERITIES = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
}

ALLOWED_CONFIDENCE = {
    "LOW",
    "MEDIUM",
    "HIGH"
}

ALLOWED_STATUSES = {
    "NEW",
    "UNDER_REVIEW",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "CLOSED"
}


def create_finding(
    title: str,
    description: str,
    severity: str = "MEDIUM",
    confidence: str = "LOW",
    supporting_events: list | None = None
) -> dict:
    """Create a structured forensic investigation finding."""

    if not isinstance(title, str) or not title.strip():
        raise ValueError("Finding title cannot be empty.")

    if not isinstance(description, str) or not description.strip():
        raise ValueError("Finding description cannot be empty.")

    severity = severity.upper()
    confidence = confidence.upper()

    if severity not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid finding severity.")

    if confidence not in ALLOWED_CONFIDENCE:
        raise ValueError("Invalid confidence level.")

    if supporting_events is None:
        supporting_events = []

    if not isinstance(supporting_events, list):
        raise TypeError("Supporting events must be a list.")

    now = datetime.now(timezone.utc).isoformat()

    return {
        "finding_id": f"FIND-{uuid.uuid4().hex[:10].upper()}",
        "title": title.strip(),
        "description": description.strip(),
        "severity": severity,
        "confidence": confidence,
        "status": "NEW",
        "supporting_events": supporting_events,
        "analyst_notes": [],
        "created_at": now,
        "updated_at": now
    }


def add_analyst_note(finding: dict, note: str) -> dict:
    """Add an analyst observation to an investigation finding."""

    if not isinstance(finding, dict):
        raise TypeError("Finding must be a dictionary.")

    if not isinstance(note, str) or not note.strip():
        raise ValueError("Analyst note cannot be empty.")

    updated = finding.copy()

    updated["analyst_notes"] = list(
        finding.get("analyst_notes", [])
    )

    updated["analyst_notes"].append({
        "note": note.strip(),
        "created_at": datetime.now(timezone.utc).isoformat()
    })

    updated["updated_at"] = datetime.now(timezone.utc).isoformat()

    return updated


def update_finding_status(finding: dict, status: str) -> dict:
    """Update the review status of a finding."""

    if not isinstance(finding, dict):
        raise TypeError("Finding must be a dictionary.")

    if not isinstance(status, str):
        raise ValueError("Invalid finding status.")

    status = status.upper()

    if status not in ALLOWED_STATUSES:
        raise ValueError("Invalid finding status.")

    updated = finding.copy()
    updated["status"] = status
    updated["updated_at"] = datetime.now(timezone.utc).isoformat()

    return updated
