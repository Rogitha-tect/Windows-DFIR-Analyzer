
from pathlib import Path
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


REPORT_DIR = Path("storage/reports")


def generate_forensic_report(
    case: dict,
    evidence: list,
    investigation: dict,
    output_path: str | None = None
) -> str:
    """Generate a structured PDF forensic investigation report."""

    if not isinstance(case, dict):
        raise TypeError("Case must be a dictionary.")

    if not isinstance(evidence, list):
        raise TypeError("Evidence must be a list.")

    if not isinstance(investigation, dict):
        raise TypeError("Investigation must be a dictionary.")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    if output_path is None:
        case_id = case.get("case_id", "UNKNOWN")
        filename = f"{case_id}_forensic_report.pdf"
        output_path = str(REPORT_DIR / filename)

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=50,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#163A5F"),
        fontSize=20,
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#163A5F"),
        spaceBefore=14,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]
    hash_style = ParagraphStyle(
        "HashStyle",
        parent=normal_style,
        fontSize=6.5,
        leading=8,
        wordWrap="CJK",
        splitLongWords=True
    )

    cell_style = ParagraphStyle(
        "EvidenceCell",
        parent=normal_style,
        fontSize=7,
        leading=9,
        wordWrap="CJK"
    )

    story = []

    def add_heading(text):
        story.append(Paragraph(text, heading_style))
        story.append(Spacer(1, 5))

    def add_table(rows, widths=None):
        table = Table(rows, colWidths=widths, repeatRows=1)

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#163A5F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#EEF3F8")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(table)
        story.append(Spacer(1, 10))

    # Report title
    story.append(Paragraph(
        "DIGITAL FORENSIC INVESTIGATION REPORT",
        title_style
    ))

    story.append(Paragraph(
        "Windows DFIR Analyzer",
        ParagraphStyle(
            "Subtitle",
            parent=normal_style,
            alignment=TA_CENTER
        )
    ))

    story.append(Spacer(1, 20))

    # Case information
    add_heading("1. Case Information")

    case_cell_style = ParagraphStyle(
        "CaseCell",
        parent=normal_style,
        fontSize=8,
        leading=11,
        wordWrap="CJK",
        splitLongWords=True
    )

    case_label_style = ParagraphStyle(
        "CaseLabel",
        parent=case_cell_style,
        fontName="Helvetica-Bold"
    )

    case_rows = [
        [
            Paragraph("Field", case_label_style),
            Paragraph("Details", case_label_style)
        ],
        [
            Paragraph("Case ID", case_label_style),
            Paragraph(escape(str(case.get("case_id", "N/A"))), case_cell_style)
        ],
        [
            Paragraph("Case Name", case_label_style),
            Paragraph(escape(str(case.get("case_name", "N/A"))), case_cell_style)
        ],
        [
            Paragraph("Investigator", case_label_style),
            Paragraph(escape(str(case.get("investigator", "N/A"))), case_cell_style)
        ],
        [
            Paragraph("Status", case_label_style),
            Paragraph(escape(str(case.get("status", "N/A"))), case_cell_style)
        ],
        [
            Paragraph("Description", case_label_style),
            Paragraph(escape(str(case.get("description", "N/A"))), case_cell_style)
        ],
        [
            Paragraph("Report Generated", case_label_style),
            Paragraph(datetime.now(timezone.utc).isoformat(), case_cell_style)
        ]
    ]

    add_table(case_rows, [130, 350])

       # Evidence inventory
    add_heading("2. Evidence Inventory")

    evidence_rows = [
        ["Evidence ID", "File Name", "SHA-256", "Integrity"]
    ]

    for item in evidence:
        evidence_id = escape(str(item.get("evidence_id", "N/A")))
        file_name = escape(str(item.get("file_name", "N/A")))
        sha256 = escape(str(item.get("sha256", "N/A")))
        integrity = escape(str(item.get("integrity_status", "N/A")))

        evidence_rows.append([
            Paragraph(evidence_id, cell_style),
            Paragraph(file_name, cell_style),
            Paragraph(sha256, hash_style),
            Paragraph(integrity, cell_style)
        ])

    if len(evidence_rows) == 1:
        evidence_rows.append([
            "N/A",
            "No evidence",
            "N/A",
            "N/A"
        ])

    add_table(
        evidence_rows,
        [85, 115, 205, 95]
    )

    # Investigation summary
    add_heading("3. Investigation Summary")

    story.append(Paragraph(
        f"Total Events Analyzed: "
        f"{investigation.get('total_events', 0)}",
        normal_style
    ))

    risk = investigation.get("risk_assessment", {})

    story.append(Paragraph(
        f"Risk Score: {risk.get('risk_score', 0)} / 100",
        normal_style
    ))

    story.append(Paragraph(
        f"Risk Level: {risk.get('risk_level', 'N/A')}",
        normal_style
    ))

    # Security findings
    add_heading("4. Security Findings")

    findings = investigation.get("rule_findings", [])

    finding_rows = [
        ["Event ID", "Finding", "Severity", "MITRE ID"]
    ]

    for finding in findings:
        finding_rows.append([
            str(finding.get("event_id", "N/A")),
            str(finding.get("rule_name", "N/A")),
            str(finding.get("severity", "N/A")),
            str(finding.get("mitre_id", "N/A"))
        ])

    if len(finding_rows) == 1:
        finding_rows.append(["N/A", "No findings", "N/A", "N/A"])

    add_table(finding_rows, [65, 175, 90, 150])

    # Timeline

    # Timeline
    add_heading("5. Event Timeline")

    timeline = investigation.get("timeline", {}).get("events", [])
    findings = investigation.get("rule_findings", [])

    MAX_TIMELINE_EVENTS = 100

    # Collect record IDs associated with security findings
    relevant_record_ids = set()

    for finding in findings:
        record_id = finding.get("record_id")

        if record_id is not None:
            relevant_record_ids.add(str(record_id))

        supporting_event = finding.get("supporting_event", {})

        if isinstance(supporting_event, dict):
            supporting_id = supporting_event.get("record_id")

            if supporting_id is not None:
                relevant_record_ids.add(str(supporting_id))

    # Prioritize timeline events connected to findings
    relevant_events = [
        event for event in timeline
        if str(event.get("record_id", "")) in relevant_record_ids
    ]

    # Remove duplicates while preserving order
    selected_events = []
    seen_ids = set()

    for event in relevant_events:
        event_id = event.get("record_id")

        if event_id is not None:
            event_id = str(event_id)

            if event_id not in seen_ids:
                selected_events.append(event)
                seen_ids.add(event_id)
        else:
            selected_events.append(event)

    # Fill remaining space with evenly distributed timeline events
    remaining_events = [
        event for event in timeline
        if event not in selected_events
    ]

    slots = MAX_TIMELINE_EVENTS - len(selected_events)

    if slots > 0 and remaining_events:
        if len(remaining_events) <= slots:
            selected_events.extend(remaining_events)
        else:
            step = len(remaining_events) / slots

            for i in range(slots):
                selected_events.append(
                    remaining_events[int(i * step)]
                )

    # Preserve chronological order
    selected_events.sort(
        key=lambda event: str(event.get("timestamp", ""))
    )

    selected_events = selected_events[:MAX_TIMELINE_EVENTS]

    story.append(Paragraph(
        f"Total Events in Source Timeline: {len(timeline)}",
        normal_style
    ))

    story.append(Paragraph(
        f"Timeline Events Displayed in Report: {len(selected_events)}",
        normal_style
    ))

    story.append(Paragraph(
        "Events associated with security findings are prioritized. "
        "Additional events are sampled across the timeline. "
        "The original EVTX evidence remains available for complete analysis.",
        normal_style
    ))

    timeline_rows = [
        ["Time", "Event ID", "Username", "Computer"]
    ]

    for event in selected_events:
        timeline_rows.append([
            str(event.get("timestamp", "N/A")),
            str(event.get("event_id", "N/A")),
            str(event.get("username", "N/A")),
            str(event.get("computer", "N/A"))
        ])

    if len(timeline_rows) == 1:
        timeline_rows.append(["N/A", "No events", "N/A", "N/A"])

    add_table(timeline_rows, [180, 65, 105, 130])


    # Correlation summary
    add_heading("6. Event Correlation")

    correlations = investigation.get("correlations", [])

    correlation_rows = [
        ["Correlation ID", "Method", "Event Count", "Computer"]
    ]

    for item in correlations:
        correlation_rows.append([
            str(item.get("correlation_id", "N/A")),
            str(item.get("correlation_method", "N/A")),
            str(item.get("event_count", 0)),
            str(item.get("computer", "N/A"))
        ])

    if len(correlation_rows) == 1:
        correlation_rows.append(["N/A", "No correlations", "0", "N/A"])

    add_table(correlation_rows, [100, 155, 90, 135])

    # Anomaly summary
    add_heading("7. Anomaly Detection")

    anomalies = investigation.get("anomaly_analysis", {})

    story.append(Paragraph(
        f"Analysis Status: {anomalies.get('status', 'N/A')}",
        normal_style
    ))

    story.append(Paragraph(
        f"Anomalies Detected: {anomalies.get('anomaly_count', 0)}",
        normal_style
    ))

    # MITRE mapping
    add_heading("8. MITRE ATT&CK Mapping")

    mitre_summary = {}

    for finding in findings:

        mapping = finding.get("mitre_mapping")

        if not isinstance(mapping, dict):
            continue

        technique_id = str(
            mapping.get("technique_id", "N/A")
        )

        if technique_id == "N/A":
            continue

        if technique_id not in mitre_summary:
            mitre_summary[technique_id] = {
                "name": mapping.get("name", "N/A"),
                "tactics": [],
                "finding_count": 0
            }

        tactic = str(mapping.get("tactic", "N/A"))

        if tactic not in mitre_summary[technique_id]["tactics"]:
            mitre_summary[technique_id]["tactics"].append(tactic)

        mitre_summary[technique_id]["finding_count"] += 1


    mitre_rows = [
        ["Technique ID", "Technique Name", "Tactic", "Findings"]
    ]

    for technique_id, details in mitre_summary.items():

        mitre_rows.append([
            escape(technique_id),
            escape(str(details["name"])),
            escape(", ".join(details["tactics"])),
            str(details["finding_count"])
        ])


    if len(mitre_rows) == 1:
        mitre_rows.append([
            "N/A",
            "No MITRE mappings available",
            "N/A",
            "0"
        ])


    add_table(
        mitre_rows,
        [90, 155, 155, 80]
    )


    # Attack sequence
    add_heading("9. Reconstructed Activity Sequence")

    sequence = investigation.get("attack_sequence", [])

    MAX_SEQUENCE_ITEMS = 100

    total_sequence_items = len(sequence)

    # Select up to 100 representative sequence entries
    if total_sequence_items > MAX_SEQUENCE_ITEMS:
        step_size = total_sequence_items / MAX_SEQUENCE_ITEMS

        selected_sequence = [
            sequence[int(i * step_size)]
            for i in range(MAX_SEQUENCE_ITEMS)
        ]
    else:
        selected_sequence = sequence

    story.append(Paragraph(
        f"Total Sequence Records: {total_sequence_items}",
        normal_style
    ))

    story.append(Paragraph(
        f"Sequence Records Displayed: {len(selected_sequence)}",
        normal_style
    ))

    story.append(Paragraph(
        "The report displays a representative selection of sequence "
        "records. Complete investigation data remains available "
        "in the application and original evidence.",
        normal_style
    ))

    for item in selected_sequence:
        story.append(Paragraph(
            f"Step {item.get('step', 'N/A')}: "
            f"Event ID {item.get('event_id', 'N/A')} - "
            f"{item.get('timestamp', 'N/A')}",
            normal_style
        ))

    if not sequence:
        story.append(Paragraph(
            "No valid activity sequence available.",
            normal_style
        ))

    # Limitations
    story.append(PageBreak())
    add_heading("10. Investigation Limitations")

    limitations = [
        "Automated detections require analyst validation.",
        "Anomalies represent statistical outliers, not confirmed attacks.",
        "Results depend on the Windows event logs supplied for analysis.",
        "Missing or unavailable telemetry cannot be reconstructed.",
        "MITRE ATT&CK mappings are investigative references, not proof."
    ]

    for limitation in limitations:
        story.append(Paragraph(
            f"• {limitation}",
            normal_style
        ))
        story.append(Spacer(1, 5))

    # Final note
    add_heading("11. Investigator Conclusion")

    story.append(Paragraph(
        investigation.get(
            "investigation_note",
            "Analyst review is required before final conclusions."
        ),
        normal_style
    ))

    document.build(story)

    return str(output_file)
