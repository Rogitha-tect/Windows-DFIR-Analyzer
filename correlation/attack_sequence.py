
from datetime import datetime

from detection.rule_engine import DETECTION_RULES


def reconstruct_attack_sequence(events: list) -> list:
    """
    Reconstruct a chronological activity sequence.

    Preserves all valid events and highlights events
    identified by existing detection rules.

    Highlighted events are investigative leads,
    not confirmed malicious activity.
    """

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

    # Sort all valid events chronologically
    valid_events.sort(key=lambda item: item[0])

    sequence = []

    for index, (timestamp, event) in enumerate(
        valid_events, start=1
    ):

        event_id = event.get("event_id")

        # Match existing detection rules
        rule = DETECTION_RULES.get(event_id)

        if rule:
            is_suspicious = True
            priority = rule["severity"]
            activity_type = "SECURITY_FINDING"
            rule_name = rule["name"]
            description = rule["description"]

        else:
            is_suspicious = False
            priority = "INFO"
            activity_type = "NORMAL_ACTIVITY"
            rule_name = None
            description = event.get("description")

        sequence.append({
            "step": index,
            "timestamp": timestamp.isoformat(),
            "event_id": event_id,
            "username": event.get("username"),
            "computer": event.get("computer"),
            "activity_type": activity_type,
            "is_suspicious": is_suspicious,
            "priority": priority,
            "rule_name": rule_name,
            "description": description,
            "supporting_event": event,
            "validation_status": "REQUIRES_REVIEW"
        })

    return sequence
