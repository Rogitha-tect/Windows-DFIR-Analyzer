
import pytest

from intelligence.event_knowledge import (
    get_event_information,
    get_all_event_information,
    get_events_by_category
)


def test_known_event_id():
    result = get_event_information(4625)

    assert result["name"] == "Failed Logon"
    assert result["category"] == "Authentication"


def test_unknown_event_id():
    assert get_event_information(9999) is None


def test_invalid_event_id():
    assert get_event_information("4625") is None


def test_get_all_event_information():
    result = get_all_event_information()

    assert len(result) == 9
    assert all("event_id" in event for event in result)


def test_get_events_by_category():
    result = get_events_by_category("Authentication")

    assert len(result) == 3
    assert all(
        event["category"] == "Authentication"
        for event in result
    )


def test_category_search_is_case_insensitive():
    result = get_events_by_category("authentication")

    assert len(result) == 3


def test_unknown_category():
    assert get_events_by_category("Unknown") == []


def test_invalid_category_type():
    assert get_events_by_category(123) == []
