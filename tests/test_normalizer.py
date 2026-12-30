
from parsers.event_normalizer import normalize_event, normalize_events


SAMPLE_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"/>
        <EventID>4625</EventID>
        <TimeCreated SystemTime="2026-12-14T10:30:00.000Z"/>
        <Computer>DESKTOP-TEST</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">testuser</Data>
        <Data Name="TargetLogonId">0x1234</Data>
    </EventData>
</Event>
"""


def test_normalize_event():
    event = {
        "record_id": 100,
        "xml": SAMPLE_XML
    }

    result = normalize_event(event)

    assert result["event_id"] == 4625
    assert result["computer"] == "DESKTOP-TEST"
    assert result["username"] == "testuser"
    assert result["logon_id"] == "0x1234"
    assert result["record_id"] == 100


def test_normalize_timestamp():
    event = {
        "record_id": 101,
        "xml": SAMPLE_XML
    }

    result = normalize_event(event)

    assert result["timestamp"] is not None
    assert "+00:00" in result["timestamp"]


def test_invalid_xml():
    event = {
        "record_id": 102,
        "xml": "<Invalid XML"
    }

    try:
        normalize_event(event)
        assert False
    except ValueError:
        assert True


def test_normalize_multiple_events():
    events = [
        {"record_id": 100, "xml": SAMPLE_XML},
        {"record_id": 101, "xml": "<Invalid XML"}
    ]

    result = normalize_events(events)

    assert len(result) == 1
    assert result[0]["event_id"] == 4625
