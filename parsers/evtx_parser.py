
import xml.etree.ElementTree as ET
from pathlib import Path

from Evtx.Evtx import Evtx


def parse_evtx(file_path: str) -> dict:
    """Parse a Windows EVTX file and extract event records."""

    source = Path(file_path)

    if not source.is_file():
        raise FileNotFoundError(f"EVTX file not found: {source}")

    if source.suffix.lower() != ".evtx":
        raise ValueError("Only .evtx files are supported.")

    events = []
    errors = []

    try:
        with Evtx(str(source)) as log:
            for record in log.records():
                try:
                    xml_data = record.xml()
                    root = ET.fromstring(xml_data)

                    events.append({
                        "record_id": record.record_num(),
                        "xml": xml_data,
                        "event_id": _extract_event_id(root)
                    })

                except Exception as error:
                    errors.append({
                        "record_id": None,
                        "error": str(error)
                    })

    except Exception as error:
        raise RuntimeError(
            f"Unable to parse EVTX file: {error}"
        ) from error

    return {
        "file_name": source.name,
        "total_events": len(events),
        "events": events,
        "parsing_errors": errors,
        "error_count": len(errors)
    }


def _extract_event_id(root) -> int | None:
    """Extract Event ID from an XML event."""

    for element in root.iter():
        if element.tag.endswith("EventID") and element.text:
            try:
                return int(element.text)
            except ValueError:
                return None

    return None
