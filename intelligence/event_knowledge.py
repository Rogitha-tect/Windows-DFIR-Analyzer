
EVENT_KNOWLEDGE = {
    4624: {
        "name": "Successful Logon",
        "category": "Authentication",
        "description": "A user successfully logged on to the system.",
        "forensic_significance": (
            "Helps identify successful access and user logon activity."
        ),
        "investigation_tips": [
            "Check the account name.",
            "Examine the logon type.",
            "Correlate with source network address when available.",
            "Compare with nearby failed login events."
        ]
    },

    4625: {
        "name": "Failed Logon",
        "category": "Authentication",
        "description": "A logon attempt failed.",
        "forensic_significance": (
            "May indicate incorrect credentials or possible brute-force activity."
        ),
        "investigation_tips": [
            "Check the target username.",
            "Examine the failure reason.",
            "Review source IP address when available.",
            "Look for repeated failures within a short time."
        ]
    },

    4648: {
        "name": "Explicit Credential Usage",
        "category": "Authentication",
        "description": "A process attempted to use explicitly supplied credentials.",
        "forensic_significance": (
            "May help identify explicit credential usage during access."
        ),
        "investigation_tips": [
            "Examine the account used.",
            "Identify the process involved.",
            "Review the target server or resource.",
            "Correlate with nearby logon events."
        ]
    },

    4672: {
        "name": "Special Privileges Assigned",
        "category": "Privilege Activity",
        "description": "Special privileges were assigned to a new logon.",
        "forensic_significance": (
            "Helps identify logon sessions with sensitive privileges."
        ),
        "investigation_tips": [
            "Identify the account.",
            "Examine the associated logon ID.",
            "Review whether the account normally requires these privileges.",
            "Correlate with Event ID 4624."
        ]
    },

    4720: {
        "name": "User Account Created",
        "category": "Account Management",
        "description": "A new user account was created.",
        "forensic_significance": (
            "May indicate legitimate administration or unauthorized account creation."
        ),
        "investigation_tips": [
            "Identify the newly created account.",
            "Check who created the account.",
            "Review account creation time.",
            "Look for subsequent privilege changes."
        ]
    },

    1102: {
        "name": "Security Audit Log Cleared",
        "category": "Log Activity",
        "description": "The Windows Security audit log was cleared.",
        "forensic_significance": (
            "May indicate an attempt to remove audit evidence."
        ),
        "investigation_tips": [
            "Identify the account responsible.",
            "Record the event timestamp.",
            "Examine surrounding system activity.",
            "Check whether log clearing was authorized."
        ]
    },

    4698: {
        "name": "Scheduled Task Created",
        "category": "Persistence",
        "description": "A scheduled task was created.",
        "forensic_significance": (
            "May indicate legitimate automation or a persistence mechanism."
        ),
        "investigation_tips": [
            "Examine the task name.",
            "Review the task author.",
            "Inspect the task action and execution details when available.",
            "Correlate with process creation events."
        ]
    },

    7045: {
        "name": "New Service Installed",
        "category": "Service Activity",
        "description": "A new service was installed on the system.",
        "forensic_significance": (
            "May indicate software installation or unauthorized service creation."
        ),
        "investigation_tips": [
            "Examine the service name.",
            "Review the service executable path.",
            "Identify the installation time.",
            "Investigate unexpected service installations."
        ]
    },

    4104: {
        "name": "PowerShell Script Block Logged",
        "category": "PowerShell Activity",
        "description": "A PowerShell script block was recorded.",
        "forensic_significance": (
            "Provides script content that may help investigate PowerShell activity."
        ),
        "investigation_tips": [
            "Examine the script block content.",
            "Identify suspicious commands.",
            "Correlate with process creation events.",
            "Check related PowerShell activity."
        ]
    }
}


def get_event_information(event_id: int) -> dict | None:
    """Retrieve forensic knowledge for a Windows Event ID."""

    if not isinstance(event_id, int):
        return None

    information = EVENT_KNOWLEDGE.get(event_id)

    if information is None:
        return None

    return {
        "event_id": event_id,
        **information
    }


def get_all_event_information() -> list:
    """Return the complete Windows Event knowledge base."""

    return [
        {
            "event_id": event_id,
            **information
        }
        for event_id, information in EVENT_KNOWLEDGE.items()
    ]


def get_events_by_category(category: str) -> list:
    """Retrieve events belonging to a specific category."""

    if not isinstance(category, str):
        return []

    return [
        {
            "event_id": event_id,
            **information
        }
        for event_id, information in EVENT_KNOWLEDGE.items()
        if information["category"].lower() == category.lower()
    ]
