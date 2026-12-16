"""Postfix log parsing: links queue IDs to senders and spots bounces for non-existent recipients."""

from __future__ import annotations

import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

# "<program>[<pid>]: <queue id>: <message>", e.g. "postfix/smtp[123]: 4F1A2B3C4D: to=<...>, ..."
# Queue IDs are uppercase hex (short IDs) or, with enable_long_queue_ids, 10+ characters
# from an alphabet without vowels, so ordinary words such as "warning" never match.
_LINE_RE = re.compile(
    r"(?:^|\s)(?P<prog>[\w./-]+)\[\d+\]: "
    r"(?P<qid>[0-9A-F]{6,}|[0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-z]{10,}): "
    r"(?P<msg>.*)$"
)
_FROM_RE = re.compile(r"^from=<([^>]*)>")
_SASL_RE = re.compile(r"\bsasl_username=([^,\s]+)")
_TO_RE = re.compile(r"\bto=<([^>]*)>")
_DSN_RE = re.compile(r"\bdsn=(\d\.\d{1,3}\.\d{1,3})")
_REASON_RE = re.compile(r"\bstatus=bounced \((.*)\)\s*$")

# Enhanced status codes that on their own mean "this mailbox does not exist".
NONEXISTENT_DSN = frozenset({"5.1.1", "5.1.10"})
# Codes about the sender's own address; texts such as "domain does not exist" refer to the sender.
SENDER_DSN = frozenset({"5.1.7", "5.1.8"})

NONEXISTENT_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"user unknown",
        r"no such user",
        r"does not exist",
        r"invalid mailbox",
        r"mailbox unavailable",
        r"unknown in virtual mailbox table",
        # Microsoft 365 directory-based edge blocking: the recipient is not in the directory.
        r"recipient address rejected: access denied",
    )
)


def is_nonexistent(dsn: str, reason: str) -> bool:
    """Whether a bounce says the recipient mailbox does not exist."""
    if dsn in NONEXISTENT_DSN:
        return True
    # 5.7.x is policy or security (spam, blocklists, DMARC): the mailbox may well exist.
    if dsn in SENDER_DSN or dsn.startswith("5.7."):
        return False
    return any(p.search(reason) for p in NONEXISTENT_PATTERNS)


class AddressMatcher:
    """Matches addresses against entries that are either full addresses or domains.

    A domain entry also matches its subdomains. Lookups cost one set lookup per domain label,
    so thousands of entries are fine.
    """

    def __init__(self, entries: Iterable[str]):
        self.addresses = set()
        self.domains = set()
        for entry in entries:
            entry = entry.strip().lower()
            if not entry:
                continue
            (self.addresses if "@" in entry else self.domains).add(entry.lstrip("@"))

    def __len__(self) -> int:
        return len(self.addresses) + len(self.domains)

    def __contains__(self, address: str) -> bool:
        address = address.lower()
        if address in self.addresses:
            return True
        domain = address.rpartition("@")[2]
        while domain:
            if domain in self.domains:
                return True
            domain = domain.partition(".")[2]
        return False


@dataclass(frozen=True)
class Candidate:
    """A bounce for a non-existent external recipient, in mail from a watched sender."""

    queue_id: str
    recipient: str
    sender: str
    dsn: str
    reason: str


@dataclass
class _Tracked:
    senders: list[str] = field(default_factory=list)
    seen: float = field(default_factory=time.monotonic)


class LogProcessor:
    """Feed it postfix log lines in order; it returns a Candidate when one is found.

    Only messages from watched senders are remembered (by queue ID), so memory use follows the
    watched senders' traffic, not the whole server's. `policy` (a policy.Policy) may be replaced
    at any time, for example after the policy file is reloaded.
    """

    def __init__(self, policy):
        self.policy = policy
        self._tracked: dict[str, _Tracked] = {}
        self.lines_seen = 0
        self.lines_parsed = 0

    @property
    def tracked_count(self) -> int:
        return len(self._tracked)

    def _track(self, qid: str, sender: str) -> None:
        sender = sender.strip().lower()
        if not sender or not self.policy.is_watched(sender):
            return
        entry = self._tracked.setdefault(qid, _Tracked())
        entry.seen = time.monotonic()
        if sender not in entry.senders:
            entry.senders.append(sender)

    def feed(self, line: str) -> Candidate | None:
        self.lines_seen += 1
        m = _LINE_RE.search(line)
        if not m:
            return None
        self.lines_parsed += 1
        qid, msg = m["qid"], m["msg"]

        if msg.startswith("from=<"):  # qmgr: envelope sender
            sender = _FROM_RE.match(msg)
            if sender:
                self._track(qid, sender[1])
        elif msg.startswith("client=") and "sasl_username=" in msg:  # smtpd: authenticated user
            user = _SASL_RE.search(msg)
            if user:
                self._track(qid, user[1])
        elif msg == "removed":  # qmgr: message left the queue
            self._tracked.pop(qid, None)
        elif "status=bounced" in msg:
            return self._bounce(m["prog"], qid, msg)
        return None

    def _bounce(self, prog: str, qid: str, msg: str) -> Candidate | None:
        tracked = self._tracked.get(qid)
        if tracked is None:
            return None
        # Only remote SMTP deliveries: local ones (lmtp to dovecot) are mailcow's own mailboxes.
        if prog.rpartition("/")[2] != "smtp":
            return None
        to = _TO_RE.search(msg)
        if not to:
            return None
        recipient = to[1].strip().lower()
        if recipient.count("@") != 1 or any(c.isspace() for c in recipient):
            return None
        if recipient in self.policy.never_list:
            return None
        dsn_m = _DSN_RE.search(msg)
        reason_m = _REASON_RE.search(msg)
        dsn = dsn_m[1] if dsn_m else ""
        reason = reason_m[1] if reason_m else msg
        if not is_nonexistent(dsn, reason):
            return None
        return Candidate(qid, recipient, tracked.senders[0], dsn, reason)

    def purge(self, max_age_seconds: float) -> int:
        """Forget queue IDs not seen for a while (their "removed" line was missed)."""
        cutoff = time.monotonic() - max_age_seconds
        stale = [qid for qid, t in self._tracked.items() if t.seen < cutoff]
        for qid in stale:
            del self._tracked[qid]
        return len(stale)
