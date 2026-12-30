
SEVERITY_SCORES = {
    "LOW": 10,
    "MEDIUM": 30,
    "HIGH": 60,
    "CRITICAL": 90
}


def calculate_risk_score(findings: list) -> dict:
    """
    Calculate an investigation risk score.

    Uses the highest finding severity as the base score.
    Additional unique findings add 5 points each,
    with an additional-finding bonus capped at 20.

    This score is a prioritization aid, not a probability
    of compromise or a confirmed attack assessment.
    """

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    unique_findings = []
    seen = set()

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        severity = str(
            finding.get("severity", "LOW")
        ).upper()

        if severity not in SEVERITY_SCORES:
            continue

        identity = (
            finding.get("event_id"),
            finding.get("record_id"),
            finding.get("computer"),
            finding.get("timestamp"),
            finding.get("rule_name")
        )

        if identity in seen:
            continue

        seen.add(identity)
        unique_findings.append(finding)

    severity_counts = {
        severity: 0
        for severity in SEVERITY_SCORES
    }

    if not unique_findings:
        return {
            "risk_score": 0,
            "risk_level": "LOW",
            "total_findings": 0,
            "severity_counts": severity_counts
        }

    for finding in unique_findings:
        severity = str(
            finding.get("severity", "LOW")
        ).upper()

        severity_counts[severity] += 1

    highest_severity = max(
        unique_findings,
        key=lambda finding: SEVERITY_SCORES[
            str(finding.get("severity", "LOW")).upper()
        ]
    )

    base_score = SEVERITY_SCORES[
        str(highest_severity.get("severity", "LOW")).upper()
    ]

    additional_findings = len(unique_findings) - 1

    bonus = min(additional_findings * 5, 20)

    risk_score = min(base_score + bonus, 100)

    if risk_score >= 90:
        risk_level = "CRITICAL"
    elif risk_score >= 70:
        risk_level = "HIGH"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "total_findings": len(unique_findings),
        "severity_counts": severity_counts
    }
