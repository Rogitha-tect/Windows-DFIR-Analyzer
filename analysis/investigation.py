
from detection.rule_engine import run_detection
from detection.behavioral_detection import run_behavioral_detection
from detection.anomaly_detection import detect_anomalies

from correlation.event_correlation import correlate_events
from correlation.attack_sequence import reconstruct_attack_sequence
from correlation.timeline import build_timeline

from intelligence.mitre_mapping import map_findings
from analysis.risk_scoring import calculate_risk_score


def run_investigation(events: list) -> dict:
    """
    Execute the main forensic investigation workflow.

    Combines rule detection, behavioral analysis, anomaly detection,
    event correlation, timeline reconstruction, MITRE mapping,
    and risk scoring.

    Results are investigative leads and require analyst validation.
    """

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    if any(not isinstance(event, dict) for event in events):
        raise ValueError("Every event must be a dictionary.")

    # 1. Rule-based detection
    rule_findings = run_detection(events)

    # 2. Behavioral detection
    behavioral_findings = run_behavioral_detection(events)

    # 3. Anomaly detection
    anomaly_results = detect_anomalies(events)

    # 4. Event correlation
    correlations = correlate_events(events)

    # 5. Attack sequence reconstruction
    attack_sequence = reconstruct_attack_sequence(events)

    # 6. Timeline reconstruction
    timeline = build_timeline(events)

    # 7. MITRE ATT&CK mapping
    mapped_findings = map_findings(rule_findings)

    # 8. Risk scoring
    # Currently based on rule-based findings only.
    risk_assessment = calculate_risk_score(rule_findings)

    return {
        "status": "COMPLETED",
        "total_events": len(events),
        "rule_findings": mapped_findings,
        "behavioral_findings": behavioral_findings,
        "anomaly_analysis": anomaly_results,
        "correlations": correlations,
        "attack_sequence": attack_sequence,
        "timeline": timeline,
        "risk_assessment": risk_assessment,
        "investigation_note": (
            "Automated results are investigative leads. "
            "Analyst validation is required before conclusions."
        )
    }
