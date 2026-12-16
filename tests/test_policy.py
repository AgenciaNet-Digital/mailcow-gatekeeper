import pathlib

import pytest

from mailcow_gatekeeper.policy import Policy, PolicyError

EXAMPLE = pathlib.Path(__file__).resolve().parent.parent / "policy.example.yml"


def make(**data):
    data.setdefault("watch", [{"sender": "watched.example"}])
    return Policy.from_dict(data)


def test_example_file_is_valid():
    p = Policy.load(str(EXAMPLE))
    assert p.is_watched("ana@example.com")
    assert not p.is_watched("noreply@example.com")
    assert p.expiration_for("ana@example.com") == 365
    assert p.expiration_for("ceo@example.org") == 30
    assert p.action_for("ana@example.com") == "error"
    assert p.action_for("boss@example.com") == "discard"
    assert p.action_for("someone@unrelated.example") == "discard"


def test_defaults():
    p = make()
    assert p.default_expiration_days == 30
    assert p.default_action == "discard"
    assert p.texts["error"] == "Recipient does not exist (cached)"
    assert len(p.never_list) == 0


def test_watch_precedence_and_except():
    p = make(watch=[
        {"sender": "watched.example", "expiration_days": 90, "except": ["bot@watched.example"]},
        {"sender": "vip@watched.example", "expiration_days": 365},
        {"sender": "eu.watched.example", "expiration_days": 7},
        {"sender": "@single.example"},
    ])
    assert p.expiration_for("ana@watched.example") == 90
    assert p.expiration_for("ANA@Watched.Example") == 90
    assert p.expiration_for("vip@watched.example") == 365
    assert p.expiration_for("x@eu.watched.example") == 7
    assert p.expiration_for("x@mail.eu.watched.example") == 7
    assert p.expiration_for("x@us.watched.example") == 90
    assert p.is_watched("x@single.example")
    assert p.expiration_for("x@single.example") == 30
    assert not p.is_watched("bot@watched.example")
    assert not p.is_watched("x@notwatched.example")
    assert not p.is_watched("x@watched.example.org")


def test_except_does_not_hide_a_mailbox_rule():
    p = make(watch=[
        {"sender": "watched.example", "except": ["bot@watched.example"]},
        {"sender": "bot@watched.example", "expiration_days": 5},
    ])
    assert p.expiration_for("bot@watched.example") == 5


def test_action_precedence():
    p = make(defaults={"action": "error"}, actions=[
        {"sender": "a.example", "action": "discard"},
        {"sender": "boss@a.example", "action": "error"},
    ])
    assert p.action_for("x@a.example") == "discard"
    assert p.action_for("x@sub.a.example") == "discard"
    assert p.action_for("boss@a.example") == "error"
    assert p.action_for("x@b.example") == "error"


def test_never_list():
    p = make(invalid_recipients={"never_list": ["partner.example", "one@other.example"]})
    assert "x@mail.partner.example" in p.never_list
    assert "one@other.example" in p.never_list
    assert "two@other.example" not in p.never_list


def test_empty_sections_are_allowed():
    p = make(defaults=None, invalid_recipients=None, actions=None, action_templates=None)
    assert p.default_action == "discard"


@pytest.mark.parametrize("data, message", [
    ({"watch": []}, "watch is empty"),
    ({"watch": None}, "watch is empty"),
    ({"watched": []}, "unknown key(s) watched"),
    ({"defaults": {"expiration_days": -1}}, "whole number >= 0"),
    ({"defaults": {"expiration_days": "30"}}, "whole number >= 0"),
    ({"defaults": {"expiration_days": True}}, "whole number >= 0"),
    ({"defaults": {"action": "bounce"}}, "action must be one of discard, error"),
    ({"actions": [{"sender": "a.example"}]}, "action must be one of"),
    ({"actions": [{"sender": "a.example", "action": "error", "days": 1}]}, "unknown key(s) days"),
    ({"actions": [{"sender": "a.example", "action": "error"}, {"sender": "A.example", "action": "discard"}]},
     "listed more than once"),
    ({"watch": [{"sender": "not a domain"}]}, "not a valid domain or address"),
    ({"watch": [{"sender": "a@b@c.example"}]}, "not a valid domain or address"),
    ({"watch": [{"sender": "localhost"}]}, "not a valid domain or address"),
    ({"watch": [{"sender": ""}]}, "sender must be"),
    ({"watch": ["a.example"]}, "expected a mapping"),
    ({"watch": [{"sender": "a.example", "except": ["x@b.example"]}]}, "not a mailbox in a.example"),
    ({"watch": [{"sender": "a.example", "except": ["a.example"]}]}, "not a mailbox in a.example"),
    ({"watch": [{"sender": "x@a.example", "except": ["y@a.example"]}]}, "only applies to domains"),
    ({"action_templates": {"error": "two\nlines"}}, "single non-empty line"),
    ({"action_templates": {"reject": "x"}}, "unknown key(s) reject"),
    ({"invalid_recipients": {"never_list": "a.example"}}, "expected a list"),
])
def test_validation_errors(data, message):
    with pytest.raises(PolicyError) as e:
        make(**data)
    assert message in str(e.value)


def test_top_level_must_be_a_mapping():
    with pytest.raises(PolicyError, match="expected a mapping"):
        Policy.from_dict(["watch"])


def test_load_errors(tmp_path):
    with pytest.raises(PolicyError, match="not found"):
        Policy.load(str(tmp_path / "missing.yml"))
    bad = tmp_path / "bad.yml"
    bad.write_text("watch: [unclosed\n")
    with pytest.raises(PolicyError, match="cannot read policy file"):
        Policy.load(str(bad))
    invalid = tmp_path / "invalid.yml"
    invalid.write_text("watch: []\n")
    with pytest.raises(PolicyError, match=f"^{invalid}: watch is empty"):
        Policy.load(str(invalid))
