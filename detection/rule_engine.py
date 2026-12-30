
from typing import Optional


DETECTION_RULES = {
    4625: {
        "name": "Failed Logon Attempt",
        "severity": "MEDIUM",
        "description": "A user account failed to log in.",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force"
    },
    4648: {
        "name": "Explicit Credential Usage",
        "severity": "MEDIUM",
        "description": "A process attempted to use explicitly supplied credentials.",
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts"
    },
    4672: {
        "name": "Special Privileges Assigned",
        "severity": "MEDIUM",
        "description": "Special privileges were assigned to a new logon.",
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts"
    },
    4720: {
        "name": "User Account Created",
        "severity": "HIGH",
        "description": "A new user account was created.",
        "mitre_id": "T1136",
        "mitre_name": "Create Account"
    },
    1102: {
        "name": "Security Audit Log Cleared",
        "severity": "HIGH",
        "description": "The Windows Security audit log was cleared.",
        "mitre_id": "T1070.001",
        "mitre_name": "Clear Windows Event Logs"
    },
    4698: {
        "name": "Scheduled Task Created",
        "severity": "HIGH",
        "description": "A new scheduled task was created.",
        "mitre_id": "T1053.005",
        "mitre_name": "Scheduled Task"
    },
    7045: {
        "name": "New Service Installed",
        "severity": "HIGH",
        "description": "A new service was installed on the system.",
        "mitre_id": "T1543.003",
        "mitre_name": "Windows Service"
    },
    4104: {
        "name": "PowerShell Script Block Logged",
        "severity": "MEDIUM",
        "description": "A PowerShell script block was recorded.",
        "mitre_id": "T1059.001",
        "mitre_name": "PowerShell"
    }
}


def detect_event(event: dict) -> Optional[dict]:
    """Evaluate one normalized event against detection rules."""

    event_id = event.get("event_id")

    if event_id not in DETECTION_RULES:
        return None

    rule = DETECTION_RULES[event_id]

    return {
        "event_id": event_id,
        "record_id": event.get("record_id"),
        "timestamp": event.get("timestamp"),
        "computer": event.get("computer"),
        "username": event.get("username"),
        "rule_name": rule["name"],
        "severity": rule["severity"],
        "description": rule["description"],
        "mitre_id": rule["mitre_id"],
        "mitre_name": rule["mitre_name"],
        "confidence": "LOW",
        "validation_status": "REQUIRES_REVIEW",
        "supporting_event": event
    }


def run_detection(events: list) -> list:
    """Run all detection rules against normalized events."""

    findings = []

    for event in events:
        finding = detect_event(event)

        if finding is not None:
            findings.append(finding)

    return findings
