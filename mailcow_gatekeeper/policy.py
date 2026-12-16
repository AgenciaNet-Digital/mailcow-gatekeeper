"""Policies read from a YAML file: who is watched, for how long recipients stay listed, and
what happens to mail sent to a listed recipient, per sender."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

import yaml

from .postfix_log import AddressMatcher

ACTIONS = ("discard", "error")
DEFAULT_TEXTS = {
    "discard": "Discarded: recipient does not exist (cached)",
    "error": "Recipient does not exist (cached)",
}
DEFAULT_EXPIRATION_DAYS = 30

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_LOCAL_RE = re.compile(r"^[^@\s]{1,64}$")


class PolicyError(Exception):
    pass


def _sender(value: object, where: str) -> str:
    """A lowercased domain or mailbox address; a leading '@' on a domain is dropped."""
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{where}: sender must be a domain or an address, got {value!r}")
    text = value.strip().lower()
    if text.startswith("@"):
        text = text[1:]
    local, at, domain = text.rpartition("@")
    if (at and not _LOCAL_RE.match(local)) or not _DOMAIN_RE.match(domain):
        raise PolicyError(f"{where}: {value!r} is not a valid domain or address")
    return text


def _keys(data: object, allowed: set[str], where: str) -> dict:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PolicyError(f"{where}: expected a mapping, got {type(data).__name__}")
    unknown = set(data) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(sorted(map(str, unknown)))}; "
                          f"allowed: {', '.join(sorted(allowed))}")
    return data


def _list(data: object, where: str) -> list:
    if data is None:
        return []
    if not isinstance(data, list):
        raise PolicyError(f"{where}: expected a list, got {type(data).__name__}")
    return data


def _days(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PolicyError(f"{where}: expiration_days must be a whole number >= 0, got {value!r}")
    return value


def _action(value: object, where: str) -> str:
    if value not in ACTIONS:
        raise PolicyError(f"{where}: action must be one of {', '.join(ACTIONS)}, got {value!r}")
    return value


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\n" in value or "\r" in value:
        raise PolicyError(f"{where}: must be a single non-empty line of text")
    return value.strip()


class SenderIndex:
    """Maps domains and addresses to values; the most specific entry wins.

    An address entry beats a domain entry, and a domain beats its parent domains.
    """

    def __init__(self):
        self.addresses: dict[str, object] = {}
        self.domains: dict[str, object] = {}

    def add(self, sender: str, value: object, where: str) -> None:
        table = self.addresses if "@" in sender else self.domains
        if sender in table:
            raise PolicyError(f"{where}: {sender} is listed more than once")
        table[sender] = value

    def lookup(self, address: str):
        address = address.strip().lower()
        if address in self.addresses:
            return self.addresses[address]
        domain = address.rpartition("@")[2]
        while domain:
            if domain in self.domains:
                return self.domains[domain]
            domain = domain.partition(".")[2]
        return None

    def items(self) -> Iterable[tuple[str, object]]:
        yield from self.addresses.items()
        yield from self.domains.items()


@dataclass(frozen=True)
class WatchRule:
    sender: str
    expiration_days: int | None = None
    excepted: frozenset[str] = field(default_factory=frozenset)


@dataclass
class Policy:
    default_expiration_days: int = DEFAULT_EXPIRATION_DAYS
    default_action: str = "discard"
    texts: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_TEXTS))
    never_list: AddressMatcher = field(default_factory=lambda: AddressMatcher(()))
    watch: SenderIndex = field(default_factory=SenderIndex)
    actions: SenderIndex = field(default_factory=SenderIndex)

    # --- lookups --------------------------------------------------------------

    def watch_rule(self, sender: str) -> WatchRule | None:
        """The rule watching `sender`, or None. A mailbox excepted from its domain is not watched."""
        sender = sender.strip().lower()
        rule = self.watch.lookup(sender)
        if rule is None or sender in rule.excepted:
            return None
        return rule

    def is_watched(self, sender: str) -> bool:
        return self.watch_rule(sender) is not None

    def expiration_for(self, sender: str) -> int:
        rule = self.watch_rule(sender)
        if rule is not None and rule.expiration_days is not None:
            return rule.expiration_days
        return self.default_expiration_days

    def action_for(self, sender: str) -> str:
        return self.actions.lookup(sender) or self.default_action

    def watched_senders(self) -> list[str]:
        return sorted(s for s, _ in self.watch.items())

    # --- loading --------------------------------------------------------------

    @classmethod
    def load(cls, path: str) -> Policy:
        try:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except FileNotFoundError:
            raise PolicyError(f"policy file {path} not found (set POLICY_FILE)") from None
        except (OSError, yaml.YAMLError) as e:
            raise PolicyError(f"cannot read policy file {path}: {e}") from e
        try:
            return cls.from_dict(data)
        except PolicyError as e:
            raise PolicyError(f"{path}: {e}") from None

    @classmethod
    def from_dict(cls, data: object) -> Policy:
        top = _keys(data, {"defaults", "invalid_recipients", "watch", "actions", "action_templates"}, "top level")
        policy = cls()

        defaults = _keys(top.get("defaults"), {"expiration_days", "action"}, "defaults")
        if "expiration_days" in defaults:
            policy.default_expiration_days = _days(defaults["expiration_days"], "defaults")
        if "action" in defaults:
            policy.default_action = _action(defaults["action"], "defaults")

        invalid = _keys(top.get("invalid_recipients"), {"never_list"}, "invalid_recipients")
        never = []
        for i, entry in enumerate(_list(invalid.get("never_list"), "invalid_recipients.never_list")):
            never.append(_sender(entry, f"invalid_recipients.never_list[{i}]"))
        policy.never_list = AddressMatcher(never)

        for name, text in _keys(top.get("action_templates"), set(ACTIONS), "action_templates").items():
            policy.texts[name] = _text(text, f"action_templates.{name}")

        watch = _list(top.get("watch"), "watch")
        if not watch:
            raise PolicyError("watch is empty: list at least one sender domain or mailbox to watch")
        for i, raw in enumerate(watch):
            where = f"watch[{i}]"
            entry = _keys(raw, {"sender", "expiration_days", "except"}, where)
            sender = _sender(entry.get("sender"), where)
            days = _days(entry["expiration_days"], where) if entry.get("expiration_days") is not None else None
            excepted = set()
            for j, ex in enumerate(_list(entry.get("except"), f"{where}.except")):
                ex = _sender(ex, f"{where}.except[{j}]")
                if "@" in sender:
                    raise PolicyError(f"{where}: except only applies to domains, {sender} is a mailbox")
                ex_domain = ex.rpartition("@")[2]
                if "@" not in ex or not (ex_domain == sender or ex_domain.endswith("." + sender)):
                    raise PolicyError(f"{where}.except[{j}]: {ex} is not a mailbox in {sender}")
                excepted.add(ex)
            policy.watch.add(sender, WatchRule(sender, days, frozenset(excepted)), where)

        for i, raw in enumerate(_list(top.get("actions"), "actions")):
            where = f"actions[{i}]"
            entry = _keys(raw, {"sender", "action"}, where)
            policy.actions.add(_sender(entry.get("sender"), where), _action(entry.get("action"), where), where)

        return policy


def file_signature(path: str) -> tuple[int, int] | None:
    """Changes when the file is edited or replaced; None if it is missing."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size
