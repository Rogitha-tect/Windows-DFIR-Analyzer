
import streamlit as st
import tempfile
import pandas as pd
from pathlib import Path

from parsers.evtx_parser import parse_evtx
from parsers.event_normalizer import normalize_events

from core.case_manager import (
    create_case,
    list_cases,
    update_case_status
)

from core.evidence_manager import (
    import_evidence,
    list_case_evidence
)

from core.integrity import verify_integrity

from ui.detections import render_detections
from ui.timeline import render_timeline
from ui.investigation import render_investigation
from ui.reports import render_reports


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Windows DFIR Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# --------------------------------------------------
# EVTX CACHING
# --------------------------------------------------

@st.cache_data(show_spinner=False, max_entries=5)
def load_evtx_cached(file_path, file_size, modified_ns):

    parsed_data = parse_evtx(file_path)

    normalized = normalize_events(
        parsed_data["events"]
    )

    return parsed_data, normalized


# --------------------------------------------------
# CUSTOM STYLING
# --------------------------------------------------

st.markdown("""
<style>

/* Main application */

.main {
    background-color: #171717;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

/* Dashboard subtitle */

.dashboard-subtitle {
    color: #A1A1AA;
    font-size: 15px;
}

/* Dashboard metric cards */

[data-testid="stMetric"] {
    background-color: #262730 !important;
    padding: 18px !important;
    border-radius: 12px !important;
    border: 1px solid #3F414B !important;
}

/* Metric labels */

[data-testid="stMetricLabel"] {
    color: #D1D5DB !important;
}

/* Metric numbers */

[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
    font-weight: 600 !important;
}

/* Metric delta text */

[data-testid="stMetricDelta"] {
    color: #D1D5DB !important;
}

/* Metric icons */

[data-testid="stMetric"] svg {
    fill: #D1D5DB !important;
}

/* Improve card appearance on hover */

[data-testid="stMetric"]:hover {
    border-color: #64748B !important;
    transition: border-color 0.2s ease;
}

</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# SIDEBAR NAVIGATION
# --------------------------------------------------

st.sidebar.title("🛡️ Windows DFIR")

st.sidebar.caption(
    "Digital Forensic Investigation Platform"
)

st.sidebar.divider()

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "Case Management",
        "Evidence Management",
        "Event Explorer",
        "Security Findings",
        "Timeline Analysis",
        "Investigation",
        "Forensic Reports"
    ]
)

st.sidebar.divider()

st.sidebar.caption("Version 1.0")
st.sidebar.caption("Local Forensic Investigation System")


# --------------------------------------------------
# LOAD CASE INFORMATION
# --------------------------------------------------

try:

    cases = list_cases()

except Exception as error:

    st.error(
        f"Unable to load investigation cases: {error}"
    )

    cases = []


total_cases = len(cases)

active_cases = sum(
    1 for case in cases
    if case.get("status") in ("OPEN", "IN_PROGRESS")
)

closed_cases = sum(
    1 for case in cases
    if case.get("status") == "CLOSED"
)

total_evidence = 0

for case in cases:

    try:

        evidence = list_case_evidence(
            case["case_id"]
        )

        total_evidence += len(evidence)

    except Exception:
        continue


# --------------------------------------------------
# DASHBOARD PAGE
# --------------------------------------------------

if page == "Dashboard":

    st.title("Security Investigation Dashboard")

    st.markdown(
        '<p class="dashboard-subtitle">'
        'Centralized Windows event log forensic analysis '
        'and investigation workspace.'
        '</p>',
        unsafe_allow_html=True
    )

    st.divider()

    # Dashboard statistics

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Cases",
        total_cases
    )

    col2.metric(
        "Active Cases",
        active_cases
    )

    col3.metric(
        "Closed Cases",
        closed_cases
    )

    col4.metric(
        "Evidence Files",
        total_evidence
    )

    st.divider()

    # Recent investigations

    st.subheader("Recent Investigations")

    if cases:

        recent_cases = []

        for case in cases[:10]:

            recent_cases.append({
                "Case ID": case.get("case_id", "N/A"),
                "Case Name": case.get("case_name", "N/A"),
                "Investigator": case.get("investigator", "N/A"),
                "Status": case.get("status", "N/A"),
                "Created": case.get("created_at", "N/A")
            })

        st.dataframe(
            recent_cases,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info(
            "No investigation cases found. "
            "Create your first case from Case Management."
        )

    st.divider()

    # Investigation capabilities

    st.subheader("Investigation Capabilities")

    col1, col2, col3 = st.columns(3)

    with col1:

        st.markdown("### 🔍 Evidence Analysis")

        st.write(
            "EVTX parsing, event normalization "
            "and SHA-256 integrity verification."
        )

    with col2:

        st.markdown("### 🚨 Threat Detection")

        st.write(
            "Rule-based detection, behavioral analysis "
            "and anomaly identification."
        )

    with col3:

        st.markdown("### 📊 Forensic Investigation")

        st.write(
            "Event correlation, timeline reconstruction, "
            "risk assessment and MITRE ATT&CK mapping."
        )


# --------------------------------------------------
# CASE MANAGEMENT PAGE
# --------------------------------------------------

elif page == "Case Management":

    st.title("Investigation Case Management")

    st.caption(
        "Create, view and manage forensic investigation cases."
    )

    st.divider()

    st.subheader("Create New Investigation Case")

    with st.form("create_case_form"):

        case_name = st.text_input(
            "Case Name",
            placeholder="Example: Unauthorized Login Investigation"
        )

        investigator = st.text_input(
            "Investigator Name",
            placeholder="Enter investigator name"
        )

        description = st.text_area(
            "Case Description",
            placeholder="Describe the purpose of this investigation..."
        )

        submitted = st.form_submit_button(
            "Create Investigation Case",
            type="primary"
        )

        if submitted:

            if not case_name.strip() or not investigator.strip():

                st.error(
                    "Case name and investigator name are required."
                )

            else:

                try:

                    new_case = create_case(
                        case_name,
                        investigator,
                        description
                    )

                    st.success(
                        f"Case created successfully! "
                        f"Case ID: {new_case['case_id']}"
                    )

                    st.rerun()

                except Exception as error:

                    st.error(
                        f"Unable to create case: {error}"
                    )

    st.divider()

    st.subheader("Existing Investigation Cases")

    cases = list_cases()

    if cases:

        for case in cases:

            with st.expander(
                f"{case['case_id']} - {case['case_name']}"
            ):

                st.write(
                    "**Investigator:**",
                    case["investigator"]
                )

                st.write(
                    "**Description:**",
                    case["description"]
                )

                st.write(
                    "**Created:**",
                    case["created_at"]
                )

                st.write(
                    "**Current Status:**",
                    case["status"]
                )

                status_options = [
                    "OPEN",
                    "IN_PROGRESS",
                    "CLOSED"
                ]

                selected_status = st.selectbox(
                    "Update Case Status",
                    status_options,
                    index=status_options.index(case["status"]),
                    key=f"status_{case['case_id']}"
                )

                if st.button(
                    "Update Status",
                    key=f"update_{case['case_id']}"
                ):

                    update_case_status(
                        case["case_id"],
                        selected_status
                    )

                    st.success("Case status updated.")

                    st.rerun()

    else:

        st.info(
            "No investigation cases available yet."
        )


# --------------------------------------------------
# EVIDENCE MANAGEMENT PAGE
# --------------------------------------------------

elif page == "Evidence Management":

    st.title("Digital Evidence Management")

    st.caption(
        "Import and verify Windows forensic evidence."
    )

    st.divider()

    cases = list_cases()

    if not cases:

        st.warning(
            "Create an investigation case first."
        )

    else:

        case_options = {
            f"{case['case_id']} - {case['case_name']}":
            case["case_id"]
            for case in cases
        }

        selected_case = st.selectbox(
            "Select Investigation Case",
            list(case_options.keys())
        )

        case_id = case_options[selected_case]

        st.subheader("Import EVTX Evidence")

        uploaded_file = st.file_uploader(
            "Upload Windows Event Log File",
            type=["evtx"]
        )

        if uploaded_file is not None:

            st.write(
                "**Selected file:**",
                uploaded_file.name
            )

            st.write(
                "**File size:**",
                uploaded_file.size,
                "bytes"
            )

            if st.button(
                "Import Evidence",
                type="primary"
            ):

                temporary_path = None

                try:

                    with tempfile.NamedTemporaryFile(
                        suffix=".evtx",
                        delete=False
                    ) as temporary_file:

                        temporary_file.write(
                            uploaded_file.getbuffer()
                        )

                        temporary_path = temporary_file.name

                    original_filename = uploaded_file.name

                    result = import_evidence(
                        temporary_path,
                        case_id,
                        original_filename=original_filename
                    )

                    verification = verify_integrity(
                        result["stored_path"],
                        result["sha256"]
                    )

                    st.success(
                        "Evidence imported successfully!"
                    )

                    st.write(
                        "**Evidence ID:**",
                        result["evidence_id"]
                    )

                    st.write(
                        "**SHA-256:**",
                        result["sha256"]
                    )

                    st.write(
                        "**Integrity:**",
                        verification["status"]
                    )

                except Exception as error:

                    st.error(
                        f"Evidence import failed: {error}"
                    )

                finally:

                    if (
                        temporary_path
                        and Path(temporary_path).exists()
                    ):

                        Path(temporary_path).unlink()

        st.divider()

        st.subheader("Stored Evidence")

        stored_evidence = list_case_evidence(case_id)

        if stored_evidence:

            st.dataframe(
                stored_evidence,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No evidence files imported for this case yet."
            )


# --------------------------------------------------
# EVENT EXPLORER PAGE
# --------------------------------------------------

elif page == "Event Explorer":

    st.title("Windows Event Explorer")

    st.write(
        "Explore and analyze imported Windows EVTX evidence."
    )

    st.divider()

    cases = list_cases()

    if not cases:

        st.info(
            "No investigation cases available. "
            "Create a case first."
        )

    else:

        case_options = {
            f"{case['case_name']} ({case['case_id']})":
            case["case_id"]
            for case in cases
        }

        selected_case = st.selectbox(
            "Select Investigation Case",
            list(case_options.keys()),
            key="event_explorer_case"
        )

        case_id = case_options[selected_case]

        evidence_files = list_case_evidence(case_id)

        evtx_files = [
            evidence
            for evidence in evidence_files
            if Path(
                evidence["stored_path"]
            ).suffix.lower() == ".evtx"
        ]

        if not evtx_files:

            st.info(
                "No EVTX evidence files found for this case."
            )

        else:

            evidence_options = {
                evidence["file_name"]: evidence
                for evidence in evtx_files
            }

            selected_file = st.selectbox(
                "Select EVTX Evidence",
                list(evidence_options.keys()),
                key="event_explorer_evidence"
            )

            selected_evidence = evidence_options[selected_file]

            st.write(
                "**Selected file:**",
                selected_file
            )

            st.write(
                "**File size:**",
                f"{selected_evidence['file_size']:,} bytes"
            )

            current_evidence_key = (
                f"{case_id}:{selected_evidence['stored_path']}"
            )

            # Load EVTX evidence

            if st.button(
                "Load and Analyze Events",
                type="primary"
            ):

                try:

                    with st.spinner(
                        "Parsing EVTX file. Please wait..."
                    ):

                        evidence_path = Path(
                            selected_evidence["stored_path"]
                        )

                        file_stat = evidence_path.stat()

                        import time

                        start_time = time.time()

                        parsed_data, normalized = load_evtx_cached(
                            str(evidence_path),
                            file_stat.st_size,
                            file_stat.st_mtime_ns
                        )

                        st.write(
                            "Loading time:",
                            round(time.time() - start_time, 2),
                            "seconds"
                        )

                    # Preserve parsed events across reruns

                    st.session_state["event_explorer_data"] = {
                        "evidence_key": current_evidence_key,
                        "parsed_data": parsed_data,
                        "normalized_events": normalized
                    }

                    # Reset filters for newly loaded evidence

                    st.session_state[
                        f"event_id_filter_{current_evidence_key}"
                    ] = []

                    st.session_state[
                        f"username_filter_{current_evidence_key}"
                    ] = ""

                    st.session_state[
                        f"computer_filter_{current_evidence_key}"
                    ] = ""

                    st.success(
                        "EVTX file parsed successfully!"
                    )

                except Exception as error:

                    st.error(
                        f"Unable to analyze EVTX file: {error}"
                    )

                    st.session_state.pop(
                        "event_explorer_data",
                        None
                    )

            # Retrieve previously loaded data

            saved_data = st.session_state.get(
                "event_explorer_data"
            )

            if (
                saved_data is not None
                and saved_data["evidence_key"] == current_evidence_key
            ):

                parsed_data = saved_data["parsed_data"]

                normalized = saved_data["normalized_events"]

                st.divider()

                # Event summary

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Total Events Parsed",
                    parsed_data["total_events"]
                )

                col2.metric(
                    "Normalized Events",
                    len(normalized)
                )

                col3.metric(
                    "Parsing Errors",
                    parsed_data["error_count"]
                )

                st.divider()

                st.subheader("Normalized Windows Events")

                if normalized:

                    df = pd.DataFrame(normalized)

                    event_filter_key = (
                        f"event_id_filter_{current_evidence_key}"
                    )

                    username_filter_key = (
                        f"username_filter_{current_evidence_key}"
                    )

                    computer_filter_key = (
                        f"computer_filter_{current_evidence_key}"
                    )

                    # Event IDs

                    event_ids = sorted({
                        int(value)
                        for value in df["event_id"].dropna().unique()
                    })

                    # Clear filters

                    if st.button(
                        "Clear All Filters",
                        key=f"clear_filters_{current_evidence_key}"
                    ):

                        st.session_state[event_filter_key] = []

                        st.session_state[username_filter_key] = ""

                        st.session_state[computer_filter_key] = ""

                    # Filter controls

                    col1, col2, col3 = st.columns(3)

                    with col1:

                        selected_event_ids = st.multiselect(
                            "Filter by Event ID",
                            options=event_ids,
                            key=event_filter_key
                        )

                    with col2:

                        username_search = st.text_input(
                            "Search Username",
                            key=username_filter_key
                        )

                    with col3:

                        computer_search = st.text_input(
                            "Search Computer",
                            key=computer_filter_key
                        )

                    # Apply filters

                    filtered_df = df.copy()

                    if selected_event_ids:

                        filtered_df = filtered_df[
                            filtered_df["event_id"].isin(
                                selected_event_ids
                            )
                        ]

                    if username_search.strip():

                        filtered_df = filtered_df[
                            filtered_df["username"]
                            .fillna("")
                            .astype(str)
                            .str.contains(
                                username_search.strip(),
                                case=False,
                                regex=False
                            )
                        ]

                    if computer_search.strip():

                        filtered_df = filtered_df[
                            filtered_df["computer"]
                            .fillna("")
                            .astype(str)
                            .str.contains(
                                computer_search.strip(),
                                case=False,
                                regex=False
                            )
                        ]

                    st.divider()

                    col1, col2 = st.columns(2)

                    col1.metric(
                        "Events Matching Filters",
                        len(filtered_df)
                    )

                    col2.metric(
                        "Total Available Events",
                        len(df)
                    )

                    st.subheader("Filtered Event Records")

                    if not filtered_df.empty:

                        st.dataframe(
                            filtered_df,
                            use_container_width=True,
                            hide_index=True
                        )

                    else:

                        st.warning(
                            "No events match the selected filters. "
                            "Try different filter values or clear the filters."
                        )

                else:

                    st.warning(
                        "No valid events could be normalized."
                    )

                # Parsing errors

                if parsed_data["parsing_errors"]:

                    with st.expander("View Parsing Errors"):

                        st.dataframe(
                            parsed_data["parsing_errors"],
                            use_container_width=True,
                            hide_index=True
                        )

            else:

                st.info(
                    "Click 'Load and Analyze Events' to load "
                    "the selected EVTX evidence."
                )


# --------------------------------------------------
# SECURITY FINDINGS PAGE
# --------------------------------------------------

elif page == "Security Findings":

    saved_data = st.session_state.get(
        "event_explorer_data"
    )

    if saved_data is not None:

        events = saved_data.get(
            "normalized_events",
            []
        )

        render_detections(events)

    else:

        st.title("Security Findings")

        st.warning(
            "First load and analyze an EVTX file "
            "in Event Explorer."
        )


# --------------------------------------------------
# TIMELINE ANALYSIS PAGE
# --------------------------------------------------

elif page == "Timeline Analysis":

    saved_data = st.session_state.get(
        "event_explorer_data"
    )

    if saved_data is not None:

        events = saved_data.get(
            "normalized_events",
            []
        )

        render_timeline(events)

    else:

        st.title("Forensic Timeline Analysis")

        st.warning(
            "First load and analyze an EVTX file "
            "in Event Explorer."
        )


# --------------------------------------------------
# INVESTIGATION PAGE
# --------------------------------------------------

elif page == "Investigation":

    saved_data = st.session_state.get(
        "event_explorer_data"
    )

    if saved_data is not None:

        events = saved_data.get(
            "normalized_events",
            []
        )

        evidence_key = saved_data.get(
            "evidence_key",
            "default"
        )

        render_investigation(
            events,
            evidence_key
        )

    else:

        st.title("Digital Forensic Investigation")

        st.warning(
            "First load and analyze an EVTX file "
            "in Event Explorer."
        )


# --------------------------------------------------
# FORENSIC REPORTS PAGE
# --------------------------------------------------

elif page == "Forensic Reports":

    saved_data = st.session_state.get(
        "event_explorer_data"
    )

    if saved_data is not None:

        evidence_key = saved_data.get(
            "evidence_key",
            ""
        )

        case_id = evidence_key.split(":", 1)[0]

        cases = list_cases()

        selected_case = next(
            (
                case for case in cases
                if case.get("case_id") == case_id
            ),
            None
        )

        if selected_case is not None:

            evidence_records = list_case_evidence(
                case_id
            )

            render_reports(
                selected_case,
                evidence_records,
                evidence_key
            )

        else:

            st.error(
                "Investigation case not found."
            )

    else:

        st.title("Forensic Reports")

        st.warning(
            "First load and analyze an EVTX file "
            "in Event Explorer."
        )


# --------------------------------------------------
# FALLBACK
# --------------------------------------------------

else:

    st.title(page)

    st.info(
        f"The {page} module is not currently connected."
    )
