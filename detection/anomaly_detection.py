
import math
from collections import Counter
from datetime import datetime

import numpy as np
from sklearn.ensemble import IsolationForest


def _get_hour(timestamp):
    """Extract the hour from an event timestamp."""

    if not timestamp:
        return 0

    try:
        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )
        return parsed.hour
    except (ValueError, TypeError):
        return 0


def extract_features(events: list) -> np.ndarray:
    """Convert normalized events into numerical ML features."""

    if not events:
        return np.empty((0, 5))

    event_counts = Counter(
        str(event.get("event_id", "UNKNOWN"))
        for event in events
    )

    user_counts = Counter(
        event.get("username") or "UNKNOWN"
        for event in events
    )

    computer_counts = Counter(
        event.get("computer") or "UNKNOWN"
        for event in events
    )

    features = []

    for event in events:
        event_id = str(event.get("event_id", "UNKNOWN"))
        username = event.get("username") or "UNKNOWN"
        computer = event.get("computer") or "UNKNOWN"

        hour = _get_hour(event.get("timestamp"))

        features.append([
            event_counts[event_id],
            user_counts[username],
            computer_counts[computer],
            math.sin(2 * math.pi * hour / 24),
            math.cos(2 * math.pi * hour / 24)
        ])

    return np.asarray(features, dtype=float)


def detect_anomalies(
    events: list,
    contamination: float = 0.05,
    random_state: int = 42
) -> dict:
    """
    Detect unusual event patterns using Isolation Forest.

    An anomaly is a statistical outlier, not proof of an attack.
    """

    if not 0 < contamination <= 0.5:
        raise ValueError(
            "Contamination must be greater than 0 and at most 0.5."
        )

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    if any(not isinstance(event, dict) for event in events):
        raise ValueError("Every event must be a dictionary.")

    if len(events) < 5:
        return {
            "status": "INSUFFICIENT_DATA",
            "total_events": len(events),
            "anomaly_count": 0,
            "events": []
        }

    features = extract_features(events)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=random_state
    )

    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    results = []

    for index, prediction in enumerate(predictions):
        if prediction == -1:
            results.append({
                "event": events[index],
                "anomaly_score": round(
                    float(-scores[index]), 6
                ),
                "classification": "ANOMALY",
                "confidence": "REQUIRES_REVIEW",
                "validation_status": "UNVERIFIED"
            })

    return {
        "status": "COMPLETED",
        "total_events": len(events),
        "anomaly_count": len(results),
        "events": results
    }
