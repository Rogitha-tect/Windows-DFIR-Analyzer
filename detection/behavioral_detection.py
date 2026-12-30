
from collections import defaultdict
from datetime import datetime, timedelta, timezone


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

    except (ValueError, TypeError):
        return None


def detect_repeated_failed_logins(
    events: list,
    threshold: int = 5,
    window_minutes: int = 10
) -> list:
    """
    Detect repeated failed logins for the same username
    within a specified time window.
    """

    if threshold < 2 or window_minutes <= 0:
        raise ValueError("Invalid detection threshold or time window.")

    user_events = defaultdict(list)

    for event in events:
        if event.get("event_id") != 4625:
            continue

        username = event.get("username")
        timestamp = _parse_timestamp(event.get("timestamp"))

        if username and timestamp:
            user_events[username].append((timestamp, event))

    findings = []

    for username, records in user_events.items():
        records.sort(key=lambda item: item[0])

        for index in range(len(records)):
            start_time = records[index][0]
            end_time = start_time + timedelta(minutes=window_minutes)

            matching = [
                item for item in records[index:]
                if item[0] <= end_time
            ]

            if len(matching) >= threshold:
                findings.append({
                    "pattern": "REPEATED_FAILED_LOGINS",
                    "username": username,
                    "severity": "HIGH",
                    "description": (
                        f"{len(matching)} failed login attempts "
                        f"within {window_minutes} minutes."
                    ),
                    "event_count": len(matching),
                    "first_seen": matching[0][0].isoformat(),
                    "last_seen": matching[-1][0].isoformat(),
                    "supporting_events": [
                        item[1] for item in matching
                    ],
                    "confidence": "MEDIUM",
                    "validation_status": "REQUIRES_REVIEW"
                })

                break

    return findings


def detect_failed_then_successful_login(events: list) -> list:
    """
    Detect a successful login after failed logins
    for the same username within 10 minutes.
    """

    user_events = defaultdict(list)

    for event in events:
        event_id = event.get("event_id")

        if event_id not in (4624, 4625):
            continue

        username = event.get("username")
        timestamp = _parse_timestamp(event.get("timestamp"))

        if username and timestamp:
            user_events[username].append((timestamp, event))

    findings = []

    for username, records in user_events.items():
        records.sort(key=lambda item: item[0])

        for index, (success_time, success_event) in enumerate(records):
            if success_event.get("event_id") != 4624:
                continue

            start_time = success_time - timedelta(minutes=10)

            failed_events = [
                event for event_time, event in records[:index]
                if event.get("event_id") == 4625
                and start_time <= event_time < success_time
            ]

            if failed_events:
                findings.append({
                    "pattern": "FAILED_THEN_SUCCESSFUL_LOGIN",
                    "username": username,
                    "severity": "HIGH",
                    "description": (
                        "A successful login followed earlier "
                        "failed login attempts."
                    ),
                    "failed_attempts": len(failed_events),
                    "supporting_events": failed_events + [success_event],
                    "confidence": "MEDIUM",
                    "validation_status": "REQUIRES_REVIEW"
                })

    return findings


def run_behavioral_detection(events: list) -> list:
    """Execute all behavioral detection rules."""

    findings = []

    findings.extend(
        detect_repeated_failed_logins(events)
    )

    findings.extend(
        detect_failed_then_successful_login(events)
    )

    return findings
