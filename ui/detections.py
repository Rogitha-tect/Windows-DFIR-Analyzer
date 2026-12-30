
import streamlit as st
import pandas as pd

from detection.rule_engine import run_detection


def render_detections(events):

    st.title("🚨 Security Findings")
    st.caption(
        "Identify and review suspicious Windows security events."
    )

    if not events:
        st.warning(
            "No events available. Load an EVTX file "
            "in Event Explorer first."
        )
        return

    with st.spinner("Analyzing security events..."):
        findings = run_detection(events)

    st.divider()

    total = len(findings)

    critical = sum(
        1 for item in findings
        if item["severity"] == "CRITICAL"
    )

    high = sum(
        1 for item in findings
        if item["severity"] == "HIGH"
    )

    medium = sum(
        1 for item in findings
        if item["severity"] == "MEDIUM"
    )

    low = sum(
        1 for item in findings
        if item["severity"] == "LOW"
    )

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric("Total Findings", total)
    col2.metric("Critical", critical)
    col3.metric("High", high)
    col4.metric("Medium", medium)
    col5.metric("Low", low)

    st.divider()

    if not findings:
        st.success("No events matched the configured detection rules.")
        return

    st.subheader("Detection Results")

    df = pd.DataFrame([
        {
            "Event ID": item["event_id"],
            "Finding": item["rule_name"],
            "Severity": item["severity"],
            "Username": item.get("username"),
            "Computer": item.get("computer"),
            "Timestamp": item.get("timestamp"),
            "MITRE ID": item.get("mitre_id"),
            "MITRE Technique": item.get("mitre_name"),
            "Confidence": item.get("confidence"),
            "Status": item.get("validation_status")
        }
        for item in findings
    ])

    severity_filter = st.multiselect(
        "Filter by Severity",
        options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )

    filtered_df = df[
        df["Severity"].isin(severity_filter)
    ]

    st.metric("Matching Findings", len(filtered_df))

    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Finding Details")

    for index, item in enumerate(findings):

        with st.expander(
            f'{item["severity"]} | {item["rule_name"]} | '
            f'Event ID: {item["event_id"]}'
        ):

            st.write("**Description:**", item["description"])
            st.write("**Username:**", item.get("username") or "Unknown")
            st.write("**Computer:**", item.get("computer") or "Unknown")
            st.write("**Timestamp:**", item.get("timestamp") or "Unknown")

            st.write("**MITRE ATT&CK:**")
            st.write(
                f'{item["mitre_id"]} - {item["mitre_name"]}'
            )

            st.write("**Confidence:**", item["confidence"])
            st.warning("Requires analyst review.")
