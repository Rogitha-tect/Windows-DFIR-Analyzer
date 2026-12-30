
import xml.etree.ElementTree as ET
from datetime import datetime


NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def normalize_event(event: dict) -> dict:
    """
    Convert a raw EVTX event record into structured fields.
    """

    xml_data = event.get("xml", "")

    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError:
        raise ValueError("Invalid Windows event XML.")

    system = root.find("e:System", NAMESPACE)

    if system is None:
        raise ValueError("Windows event System section is missing.")

    event_id = _get_text(system, "EventID")
    provider = system.find("e:Provider", NAMESPACE)
    computer = _get_text(system, "Computer")

    time_element = system.find("e:TimeCreated", NAMESPACE)
    timestamp = None

    if time_element is not None:
        timestamp = time_element.attrib.get("SystemTime")

    event_data = {}

    data_section = root.find("e:EventData", NAMESPACE)

    if data_section is not None:
        for item in data_section.findall("e:Data", NAMESPACE):
            name = item.attrib.get("Name", "Unnamed")
            event_data[name] = item.text

    user_name = (
        event_data.get("TargetUserName")
        or event_data.get("SubjectUserName")
        or event_data.get("User")
    )

    logon_id = (
        event_data.get("TargetLogonId")
        or event_data.get("SubjectLogonId")
        or event_data.get("LogonId")
    )

    return {
        "record_id": event.get("record_id"),
        "event_id": int(event_id) if event_id and event_id.isdigit() else None,
        "provider": provider.attrib.get("Name") if provider is not None else None,
        "timestamp": _normalize_timestamp(timestamp),
        "computer": computer,
        "username": user_name,
        "logon_id": logon_id,
        "event_data": event_data,
        "raw_xml": xml_data
    }


def normalize_events(events: list) -> list:
    """Normalize multiple event records."""

    normalized = []

    for event in events:
        try:
            normalized.append(normalize_event(event))
        except (ValueError, TypeError, ET.ParseError):
            continue

    return normalized


def _get_text(parent, tag: str):
    """Get text from a direct child XML element."""

    element = parent.find(f"e:{tag}", NAMESPACE)

    if element is not None:
        return element.text

    return None


def _normalize_timestamp(timestamp: str | None):
    """Validate and normalize Windows event timestamps."""

    if not timestamp:
        return None

    try:
        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        return parsed.isoformat()

    except ValueError:
        return None
