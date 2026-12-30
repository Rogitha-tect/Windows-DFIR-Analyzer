
import streamlit as st
import pandas as pd

from correlation.timeline import build_timeline


def render_timeline(events):

    st.title("🕒 Forensic Timeline Analysis")

    st.caption(
        "Chronological reconstruction of Windows security events."
    )

    if not events:
        st.warning(
            "No events available. Load an EVTX file "
            "in Event Explorer first."
        )
        return

    with st.spinner("Building forensic timeline..."):
        result = build_timeline(events)

    if result["status"] != "COMPLETED":
        st.warning("No valid timestamped events found.")
        return

    timeline_events = result["events"]

    st.divider()

    # Timeline summary
    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Timeline Events",
        result["total_events"]
    )

    col2.metric(
        "First Event",
        result["first_event"][:19].replace("T", " ")
    )

    col3.metric(
        "Last Event",
        result["last_event"][:19].replace("T", " ")
    )

    duration = result["duration_seconds"]

    st.info(
        f"Investigation Time Range: {duration:.2f} seconds"
    )

    st.divider()

    st.subheader("Event Timeline")

    df = pd.DataFrame([
        {
            "Sequence": item["sequence"],
            "Timestamp": item["timestamp"],
            "Event ID": item["event_id"],
            "Username": item["username"],
            "Computer": item["computer"],
            "Provider": item["provider"],
            "Record ID": item["record_id"]
        }
        for item in timeline_events
    ])

    # Filters
    col1, col2 = st.columns(2)

    with col1:
        event_ids = sorted(
            df["Event ID"].dropna().unique().tolist()
        )

        selected_ids = st.multiselect(
            "Filter by Event ID",
            event_ids,
            default=event_ids
        )

    with col2:
        username_search = st.text_input(
            "Search Username"
        )

    filtered_df = df[
        df["Event ID"].isin(selected_ids)
    ]

    if username_search.strip():
        filtered_df = filtered_df[
            filtered_df["Username"]
            .fillna("")
            .astype(str)
            .str.contains(
                username_search.strip(),
                case=False,
                regex=False
            )
        ]

    st.metric(
        "Events Matching Filters",
        len(filtered_df)
    )

    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    # Display one event at a time
    st.subheader("Timeline Event Details")

    if timeline_events:

        selected_sequence = st.number_input(
            "Select Event Sequence",
            min_value=1,
            max_value=len(timeline_events),
            value=1,
            step=1
        )

        item = timeline_events[int(selected_sequence) - 1]

        with st.expander(
            "View Selected Event Details",
            expanded=True
        ):

            st.write("**Sequence:**", item["sequence"])
            st.write("**Timestamp:**", item["timestamp"])
            st.write("**Event ID:**", item["event_id"])
            st.write("**Username:**", item["username"] or "Unknown")
            st.write("**Computer:**", item["computer"] or "Unknown")
            st.write("**Provider:**", item["provider"] or "Unknown")
            st.write("**Record ID:**", item["record_id"])

            st.write("**Event Data:**")
            st.json(item["event_data"])
