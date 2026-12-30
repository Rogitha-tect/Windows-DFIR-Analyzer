
import streamlit as st
from pathlib import Path

from reporting.pdf_generator import generate_forensic_report


def render_reports(case, evidence, evidence_key):

    st.title("📄 Forensic Reports")
    st.caption("Generate and download a structured forensic investigation report.")

    result_key = f"investigation_result_{evidence_key}"
    investigation = st.session_state.get(result_key)

    if investigation is None:
        st.warning(
            "No completed investigation found. "
            "Open Investigation and click Run Full Investigation first."
        )
        return

    st.success("Completed investigation results found.")

    st.subheader("Report Preview")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Events",
        investigation.get("total_events", 0)
    )

    col2.metric(
        "Security Findings",
        len(investigation.get("rule_findings", []))
    )

    risk = investigation.get("risk_assessment", {})

    col3.metric(
        "Risk Level",
        risk.get("risk_level", "N/A")
    )

    st.divider()

    st.write("**Case Name:**", case.get("case_name", "N/A"))
    st.write("**Case ID:**", case.get("case_id", "N/A"))
    st.write("**Evidence Files:**", len(evidence))

    st.divider()

    st.subheader("Generate PDF Report")

    st.write(
        "The report includes case information, evidence inventory, "
        "security findings, event timeline, risk assessment, "
        "MITRE ATT&CK mapping and investigation limitations."
    )

    if st.button("Generate Forensic PDF Report", type="primary"):

        try:
            with st.spinner("Generating forensic PDF report..."):

                report_path = generate_forensic_report(
                    case=case,
                    evidence=evidence,
                    investigation=investigation
                )

                st.session_state[
                    f"report_path_{evidence_key}"
                ] = report_path

            st.success("Forensic report generated successfully!")

        except Exception as error:
            st.error(f"Report generation failed: {error}")

    report_path = st.session_state.get(
        f"report_path_{evidence_key}"
    )

    if report_path and Path(report_path).exists():

        report_file = Path(report_path)

        st.write("**Generated Report:**", report_file.name)

        st.download_button(
            label="⬇️ Download Forensic Report",
            data=report_file.read_bytes(),
            file_name=report_file.name,
            mime="application/pdf",
            type="primary"
        )
