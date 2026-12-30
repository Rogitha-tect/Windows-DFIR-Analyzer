
from core.case_manager import (
    create_case,
    get_case,
    list_cases,
    update_case_status
)


def test_create_case(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "core.case_manager.CASE_DIR",
        tmp_path
    )

    case = create_case(
        "Unauthorized Login Investigation",
        "Digital Forensic Analyst",
        "Investigating suspicious login activity."
    )

    assert case["case_name"] == "Unauthorized Login Investigation"
    assert case["status"] == "OPEN"
    assert (tmp_path / f"{case['case_id']}.json").exists()


def test_get_case(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "core.case_manager.CASE_DIR",
        tmp_path
    )

    created = create_case("Test Investigation", "Analyst")
    retrieved = get_case(created["case_id"])

    assert retrieved["case_id"] == created["case_id"]


def test_list_cases(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "core.case_manager.CASE_DIR",
        tmp_path
    )

    create_case("Case One", "Analyst")
    create_case("Case Two", "Analyst")

    cases = list_cases()

    assert len(cases) == 2


def test_update_case_status(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "core.case_manager.CASE_DIR",
        tmp_path
    )

    case = create_case("Test Case", "Analyst")
    updated = update_case_status(
        case["case_id"],
        "IN_PROGRESS"
    )

    assert updated["status"] == "IN_PROGRESS"


def test_invalid_case_name(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "core.case_manager.CASE_DIR",
        tmp_path
    )

    try:
        create_case("", "Analyst")
        assert False
    except ValueError:
        assert True
