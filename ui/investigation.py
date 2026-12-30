
import streamlit as st

from analysis.investigation import run_investigation


def render_investigation(events, evidence_key="default"):

    st.title("🔬 Digital Forensic Investigation")

    st.caption(
        "Automated investigation combining detection, "
        "correlation, anomaly analysis and risk assessment."
    )

    if not events:
        st.warning(
            "No events available. Load an EVTX file "
            "in Event Explorer first."
        )
        return

    result_key = f"investigation_result_{evidence_key}"

    st.divider()

    st.subheader("Investigation Controls")

    st.write(
        f"Available events for analysis: **{len(events):,}**"
    )

    if st.button(
        "Run Full Investigation",
        type="primary",
        key=f"run_investigation_{evidence_key}"
    ):

        try:
            with st.spinner(
                "Running forensic investigation. Please wait..."
            ):
                result = run_investigation(events)

            st.session_state[result_key] = result
            st.write("Timeline events:", len(result.get("timeline", {}).get("events", [])))
            st.write("Correlations:", len(result.get("correlations", [])))
            st.write("Attack sequence:", len(result.get("attack_sequence", [])))
            st.write("Security findings:", len(result.get("rule_findings", [])))

            st.success("Investigation completed successfully!")

        except Exception as error:
            st.error(f"Investigation failed: {error}")
            return

    result = st.session_state.get(result_key)

    if result is None:
        st.info(
            "Click 'Run Full Investigation' to begin analysis."
        )
        return

    st.divider()

    st.subheader("Investigation Summary")

    rule_findings = result.get("rule_findings", [])
    behavioral = result.get("behavioral_findings", [])
    correlations = result.get("correlations", [])

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Events",
        result.get("total_events", 0)
    )

    col2.metric(
        "Rule Findings",
        len(rule_findings) if isinstance(rule_findings, list) else "N/A"
    )

    col3.metric(
        "Behavioral Findings",
        len(behavioral) if isinstance(behavioral, list) else "N/A"
    )

    col4.metric(
        "Correlations",
        len(correlations) if isinstance(correlations, list) else "N/A"
    )

    st.divider()

    sections = [
        ("Rule-Based Findings", "rule_findings"),
        ("Behavioral Analysis", "behavioral_findings"),
        ("Anomaly Detection", "anomaly_analysis"),
        ("Event Correlation", "correlations"),
        ("Attack Sequence Reconstruction", "attack_sequence"),
        ("Timeline Reconstruction", "timeline"),
        ("Risk Assessment", "risk_assessment")
    ]

    st.subheader("Investigation Results")

    for title, key in sections:

        with st.expander(title):

            section_data = result.get(key)

            if section_data is None:
                st.info("No results available.")
            elif section_data == [] or section_data == {}:
                st.info("No results found.")
            else:
                st.write(section_data)

    st.divider()

    st.subheader("Investigation Conclusion")

    st.info(
        result.get(
            "investigation_note",
            "Analyst validation is required."
        )
    )
