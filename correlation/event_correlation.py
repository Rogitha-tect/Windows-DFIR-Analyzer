
from collections import defaultdict
from datetime import datetime, timedelta, timezone


# Windows SYSTEM logon session: not useful as a unique user session.
IGNORED_LOGON_IDS = {
    "0x00000000000003e7",
    "0x3e7",
}


def _parse_timestamp(value):
    """Convert an ISO timestamp into a timezone-aware datetime."""

    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    except (ValueError, TypeError, AttributeError):
        return None


def correlate_events(
    events: list,
    window_minutes: int = 30
) -> list:
    """
    Correlate meaningful user events using Logon ID,
    username, computer and a configurable time window.

    Generic SYSTEM sessions and computer accounts are
    excluded to reduce noisy correlation groups.

    Correlation indicates a possible relationship,
    not proof of malicious activity.
    """

    if window_minutes <= 0:
        raise ValueError("Time window must be greater than zero.")

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    groups = defaultdict(list)

    for event in events:

        if not isinstance(event, dict):
            continue

        timestamp = _parse_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        computer = event.get("computer") or "UNKNOWN"
        logon_id = event.get("logon_id")
        username = event.get("username")

        normalized_username = (
            str(username).strip()
            if username is not None
            else ""
        )

        normalized_logon_id = (
            str(logon_id).strip().lower()
            if logon_id is not None
            else ""
        )

        # Ignore empty usernames.
        if not normalized_username:
            continue

        # Ignore Windows computer accounts.
        if normalized_username.endswith("$"):
            continue

        # Ignore generic SYSTEM logon sessions.
        if normalized_logon_id in IGNORED_LOGON_IDS:
            continue

        if normalized_logon_id:
            key = (
                "LOGON_ID",
                computer,
                normalized_logon_id,
                normalized_username
            )

            method = "LOGON_ID"

        else:
            key = (
                "USER_COMPUTER",
                computer,
                normalized_username
            )

            method = "USERNAME_AND_COMPUTER"

        groups[key].append({
            "timestamp": timestamp,
            "event": event,
            "method": method
        })

    correlations = []

    for key, records in groups.items():

        records.sort(key=lambda item: item["timestamp"])

        current_group = []

        for record in records:

            if not current_group:
                current_group.append(record)
                continue

            first_time = current_group[0]["timestamp"]

            if (
                record["timestamp"] - first_time
                <= timedelta(minutes=window_minutes)
            ):
                current_group.append(record)

            else:
                _add_correlation(
                    correlations,
                    key,
                    current_group
                )

                current_group = [record]

        _add_correlation(
            correlations,
            key,
            current_group
        )

    return correlations


def _add_correlation(results, key, records):
    """Store a correlation group when it contains multiple events."""

    if len(records) < 2:
        return

    results.append({
        "correlation_id": f"COR-{len(results) + 1:04d}",
        "correlation_method": records[0]["method"],
        "computer": records[0]["event"].get("computer"),
        "username": records[0]["event"].get("username"),
        "logon_id": records[0]["event"].get("logon_id"),
        "event_count": len(records),
        "first_seen": records[0]["timestamp"].isoformat(),
        "last_seen": records[-1]["timestamp"].isoformat(),
        "event_ids": [
            item["event"].get("event_id")
            for item in records
        ],
        "supporting_events": [
            item["event"] for item in records
        ],
        "validation_status": "REQUIRES_REVIEW"
    })
