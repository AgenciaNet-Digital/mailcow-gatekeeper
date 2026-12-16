import json
from datetime import datetime, timedelta

import pytest

from mailcow_gatekeeper.postfix_log import AddressMatcher
from mailcow_gatekeeper.state import State, StateError, docker_ts_to_since, since_minus


def test_save_and_load(tmp_path):
    path = tmp_path / "state.json"
    state = State(str(path))
    now = datetime.now().astimezone()
    state.add("a@remote.example", now, 30, "s@w.example", "5.1.1 user unknown")
    state.cursor = "1796995980.000000000"
    state.save()
    saved = json.loads(path.read_text())
    assert saved["version"] == 2
    assert saved["recipients"]["a@remote.example"]["sender"] == "s@w.example"

    again = State.load(str(path))
    assert again.cursor == state.cursor
    assert again.recipients == state.recipients


def test_unknown_layout_refuses_to_start(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"a@remote.example": {"added_at": "2026-10-30T15:45:52+00:00"}}))
    with pytest.raises(StateError, match="unexpected content"):
        State.load(str(path))


def test_time_without_timezone_refuses_to_start(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 2, "recipients": {
        "a@remote.example": {"added_at": "2026-10-30T15:45:52", "expires_at": None}}}))
    with pytest.raises(StateError, match="no timezone"):
        State.load(str(path))


def test_missing_file_is_empty(tmp_path):
    state = State.load(str(tmp_path / "none.json"))
    assert state.recipients == {}


def test_corrupt_file_refuses_to_start(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{not json")
    with pytest.raises(StateError):
        State.load(str(path))


def test_add_and_expire(tmp_path):
    state = State(str(tmp_path / "s.json"))
    now = datetime.now().astimezone()
    assert state.add("new@remote.example", now, 30, "s@w.example", "5.1.1")
    assert not state.add("new@remote.example", now, 30, "s@w.example", "5.1.1")
    assert state.add("forever@remote.example", now, 0, "s@w.example", "5.1.1")
    assert state.expire(now) == []
    assert state.expire(now + timedelta(days=31)) == ["new@remote.example"]
    assert set(state.recipients) == {"forever@remote.example"}


def test_remove_matching(tmp_path):
    state = State(str(tmp_path / "s.json"))
    now = datetime.now().astimezone()
    state.add("a@keep.example", now, 30, "", "")
    state.add("b@drop.example", now, 30, "", "")
    assert state.remove_matching(AddressMatcher(["drop.example"])) == ["b@drop.example"]
    assert list(state.recipients) == ["a@keep.example"]


def test_docker_timestamps():
    assert docker_ts_to_since("2026-12-11T13:33:00.123456789Z") == "1796995980.123456789"
    assert docker_ts_to_since("2026-12-11T13:33:00.5Z") == "1796995980.500000000"
    assert docker_ts_to_since("2026-12-11T13:33:00Z") == "1796995980.000000000"
    assert docker_ts_to_since("2026-12-11T10:33:00.1-03:00") == "1796995980.100000000"
    assert docker_ts_to_since("garbage") is None
    assert since_minus("1796995980.123456789", 60) == "1796995920.123456789"


def test_add_keeps_the_later_expiry_counted_from_first_listing(tmp_path):
    state = State(str(tmp_path / "s.json"))
    first = datetime(2026, 1, 1, tzinfo=datetime.now().astimezone().tzinfo)
    assert state.add("a@remote.example", first, 30, "x@one.example", "5.1.1") == "added"
    entry = state.recipients["a@remote.example"]
    assert entry.expires_at == (first + timedelta(days=30)).isoformat()

    later = first + timedelta(days=10)
    # Shorter rule: unchanged.
    assert state.add("a@remote.example", later, 7, "y@two.example", "5.1.1") is None
    # Longer rule: counted from the first listing, not from now.
    assert state.add("a@remote.example", later, 90, "y@two.example", "5.1.1") == "extended"
    assert entry.expires_at == (first + timedelta(days=90)).isoformat()
    # Re-reading the same bounce does not move it again.
    assert state.add("a@remote.example", later + timedelta(days=1), 90, "y@two.example", "5.1.1") is None
    # 0 = forever wins over any date, and nothing beats forever.
    assert state.add("a@remote.example", later, 0, "y@two.example", "5.1.1") == "extended"
    assert entry.expires_at is None
    assert state.add("a@remote.example", later, 365, "y@two.example", "5.1.1") is None
    # The entry keeps who listed it first.
    assert entry.sender == "x@one.example"
