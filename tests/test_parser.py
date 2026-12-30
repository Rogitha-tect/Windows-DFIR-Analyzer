
import pytest
from pathlib import Path

from parsers.evtx_parser import parse_evtx, _extract_event_id
import xml.etree.ElementTree as ET


def test_missing_evtx_file():
    with pytest.raises(FileNotFoundError):
        parse_evtx("missing.evtx")


def test_invalid_file_extension(tmp_path):
    test_file = tmp_path / "sample.txt"
    test_file.write_text("Not an EVTX file")

    with pytest.raises(ValueError):
        parse_evtx(str(test_file))


def test_extract_event_id():
    xml_data = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
            <EventID>4625</EventID>
        </System>
    </Event>
    """

    root = ET.fromstring(xml_data)

    assert _extract_event_id(root) == 4625


def test_extract_missing_event_id():
    xml_data = """
    <Event>
        <System></System>
    </Event>
    """

    root = ET.fromstring(xml_data)

    assert _extract_event_id(root) is None
