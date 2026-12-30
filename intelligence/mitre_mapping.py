
MITRE_TECHNIQUES = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Repeated attempts to guess or obtain valid credentials."
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        "description": "Abuse of legitimate accounts to access systems."
    },
    "T1136": {
        "name": "Create Account",
        "tactic": "Persistence",
        "description": "Creation of accounts that may be used to maintain access."
    },
    "T1070.001": {
        "name": "Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "description": "Clearing Windows event logs to hide activity."
    },
    "T1053.005": {
        "name": "Scheduled Task",
        "tactic": "Execution / Persistence / Privilege Escalation",
        "description": "Using scheduled tasks to execute or maintain programs."
    },
    "T1543.003": {
        "name": "Windows Service",
        "tactic": "Persistence / Privilege Escalation",
        "description": "Creating or modifying Windows services."
    },
    "T1059.001": {
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Using PowerShell commands or scripts to execute activity."
    }
}


def map_technique(technique_id: str) -> dict | None:
    """Return MITRE ATT&CK information for a technique ID."""

    if not isinstance(technique_id, str):
        return None

    technique = MITRE_TECHNIQUES.get(technique_id.upper())

    if technique is None:
        return None

    return {
        "technique_id": technique_id.upper(),
        **technique
    }


def map_finding_to_mitre(finding: dict) -> dict:
    """
    Enrich a finding with MITRE ATT&CK information.

    A mapping is an investigative reference, not proof of an attack.
    """

    if not isinstance(finding, dict):
        raise TypeError("Finding must be a dictionary.")

    technique_id = finding.get("mitre_id")

    technique = map_technique(technique_id) if technique_id else None

    result = finding.copy()

    if technique:
        result["mitre_mapping"] = technique
        result["mitre_mapping_status"] = "MAPPED"
    else:
        result["mitre_mapping"] = None
        result["mitre_mapping_status"] = "NOT_MAPPED"

    return result


def map_findings(findings: list) -> list:
    """Map multiple findings to MITRE ATT&CK techniques."""

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    return [
        map_finding_to_mitre(finding)
        for finding in findings
    ]
