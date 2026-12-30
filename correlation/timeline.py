
from datetime import datetime


def build_timeline(events: list) -> dict:
    """Build a chronological forensic event timeline."""

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    valid_events = []

    for event in events:
        if not isinstance(event, dict):
            continue

        timestamp = event.get("timestamp")

        if not timestamp:
            continue

        try:
            parsed_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            valid_events.append((parsed_time, event))

        except (ValueError, TypeError, AttributeError):
            continue

    valid_events.sort(key=lambda item: item[0])

    timeline = []

    for index, (parsed_time, event) in enumerate(valid_events, start=1):
        timeline.append({
            "sequence": index,
            "timestamp": parsed_time.isoformat(),
            "event_id": event.get("event_id"),
            "username": event.get("username"),
            "computer": event.get("computer"),
            "provider": event.get("provider"),
            "record_id": event.get("record_id"),
            "event_data": event.get("event_data", {}),
            "supporting_event": event
        })

    if not timeline:
        return {
            "status": "NO_VALID_EVENTS",
            "total_events": 0,
            "first_event": None,
            "last_event": None,
            "duration_seconds": 0,
            "events": []
        }

    first_time = valid_events[0][0]
    last_time = valid_events[-1][0]

    return {
        "status": "COMPLETED",
        "total_events": len(timeline),
        "first_event": first_time.isoformat(),
        "last_event": last_time.isoformat(),
        "duration_seconds": (
            last_time - first_time
        ).total_seconds(),
        "events": timeline
    }
