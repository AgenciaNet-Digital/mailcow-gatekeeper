from mailcow_gatekeeper.policy import Policy
from mailcow_gatekeeper.postfix_log import AddressMatcher, LogProcessor, is_nonexistent

H = "Dec 11 10:00:00 a1b2c3d4e5f6"
QID = "4F1A2B3C4D"


def submission(qid=QID, sasl="vendas@watched.example", sender="vendas@watched.example"):
    return [
        f"{H} postfix/submission/smtpd[101]: {qid}: client=unknown[203.0.113.5], "
        f"sasl_method=LOGIN, sasl_username={sasl}",
        f"{H} postfix/cleanup[102]: {qid}: message-id=<abc@watched.example>",
        f"{H} postfix/qmgr[103]: {qid}: from=<{sender}>, size=1234, nrcpt=1 (queue active)",
    ]


def bounce(qid=QID, to="ghost@remote.example", dsn="5.1.1",
           text="550 5.1.1 <ghost@remote.example>: Recipient address rejected: User unknown",
           prog="postfix/smtp"):
    return (
        f"{H} {prog}[104]: {qid}: to=<{to}>, relay=mx.remote.example[198.51.100.7]:25, "
        f"delay=1.5, delays=0.1/0/0.6/0.8, dsn={dsn}, status=bounced "
        f"(host mx.remote.example[198.51.100.7] said: {text} (in reply to RCPT TO command))"
    )


def processor(watch, never=()):
    """A LogProcessor for a policy watching `watch` (senders, or full watch entries)."""
    entries = [w if isinstance(w, dict) else {"sender": w} for w in watch]
    return LogProcessor(Policy.from_dict({"watch": entries, "invalid_recipients": {"never_list": list(never)}}))


def feed(processor, lines):
    return [c for c in (processor.feed(line) for line in lines) if c]


def test_detects_bounce_from_watched_sender():
    p = processor(["watched.example"])
    found = feed(p, submission() + [bounce()])
    assert len(found) == 1
    c = found[0]
    assert (c.recipient, c.sender, c.dsn, c.queue_id) == (
        "ghost@remote.example", "vendas@watched.example", "5.1.1", QID)
    assert c.reason.startswith("host mx.remote.example")


def test_ignores_unwatched_sender():
    p = processor(["watched.example"])
    lines = submission(sasl="a@other.example", sender="a@other.example") + [bounce()]
    assert feed(p, lines) == []
    assert p.tracked_count == 0


def test_matches_by_sasl_username_when_envelope_sender_differs():
    p = processor(["boss@watched.example"])
    lines = submission(sasl="boss@watched.example", sender="alias@elsewhere.example") + [bounce()]
    assert [c.sender for c in feed(p, lines)] == ["boss@watched.example"]


def test_watched_domain_matches_subdomains():
    p = processor(["watched.example"])
    lines = submission(sasl="x@mail.watched.example", sender="x@mail.watched.example") + [bounce()]
    assert len(feed(p, lines)) == 1


def test_excepted_mailbox_of_watched_domain_is_ignored():
    p = processor([{"sender": "watched.example", "except": ["vendas@watched.example"]}])
    assert feed(p, submission() + [bounce()]) == []
    assert p.tracked_count == 0
    other = submission(sasl="ana@watched.example", sender="ana@watched.example") + [bounce()]
    assert [c.sender for c in feed(p, other)] == ["ana@watched.example"]


def test_single_watched_mailbox():
    p = processor(["ana@watched.example"])
    assert feed(p, submission() + [bounce()]) == []
    other = submission(sasl="ana@watched.example", sender="ana@watched.example") + [bounce()]
    assert len(feed(p, other)) == 1


def test_policy_can_be_replaced():
    p = processor(["other.example"])
    assert feed(p, submission() + [bounce()]) == []
    p.policy = processor(["watched.example"]).policy
    assert len(feed(p, submission() + [bounce()])) == 1


def test_queue_id_forgotten_after_removed():
    p = processor(["watched.example"])
    lines = submission() + [f"{H} postfix/qmgr[103]: {QID}: removed", bounce()]
    assert feed(p, lines) == []


def test_lmtp_bounce_is_local_and_ignored():
    p = processor(["watched.example"])
    lines = submission() + [bounce(prog="postfix/lmtp")]
    assert feed(p, lines) == []


def test_excluded_recipient():
    p = processor(["watched.example"], ["remote.example"])
    assert feed(p, submission() + [bounce()]) == []


def test_policy_rejection_is_not_nonexistent():
    p = processor(["watched.example"])
    lines = submission() + [bounce(dsn="5.7.1", text="550 5.7.1 Message rejected as spam, mailbox unavailable")]
    assert feed(p, lines) == []


def test_ip_address_containing_5_1_1_does_not_trigger():
    # The old code matched "5.1.1" anywhere in the line, including relay IP addresses.
    p = processor(["watched.example"])
    line = bounce(dsn="5.7.1", text="550 5.7.1 Blocked").replace("198.51.100.7", "10.5.1.15")
    assert feed(p, submission() + [line]) == []


def test_long_queue_ids():
    p = processor(["watched.example"])
    qid = "4dQhVj1XYZz2bcd"
    assert len(feed(p, submission(qid=qid) + [bounce(qid=qid)])) == 1


def test_noqueue_and_warning_lines_are_ignored():
    p = processor(["watched.example"])
    lines = [
        f"{H} postfix/smtpd[1]: NOQUEUE: reject: RCPT from x[1.2.3.4]: 550 5.1.1 <a@b.example>: "
        "Recipient address rejected: User unknown; from=<vendas@watched.example> to=<a@b.example>",
        f"{H} postfix/smtpd[1]: warning: hostname x does not resolve to address 1.2.3.4",
    ]
    assert feed(p, lines) == []


def test_truncated_lines_do_not_crash():
    p = processor(["watched.example"])
    assert feed(p, [f"{H} postfix/qmgr[1]: {QID}: from=<broken",
                    f"{H} postfix/smtpd[1]: {QID}: client=x, sasl_username=,"]) == []


def test_purge_forgets_stale_queue_ids():
    p = processor(["watched.example"])
    feed(p, submission())
    assert p.tracked_count == 1
    assert p.purge(-1) == 1
    assert p.tracked_count == 0


def test_is_nonexistent():
    assert is_nonexistent("5.1.1", "")
    assert is_nonexistent("5.1.10", "RESOLVER.ADR.RecipientNotFound")
    assert is_nonexistent("5.4.1", "550 5.4.1 Recipient address rejected: Access denied. AS(201806281)")
    assert is_nonexistent("5.0.0", "550 No such user here")
    assert not is_nonexistent("5.1.8", "553 5.1.8 Sender domain does not exist")
    assert not is_nonexistent("5.7.1", "550 5.7.1 mailbox unavailable")
    assert not is_nonexistent("5.2.2", "552 5.2.2 Mailbox full")


def test_address_matcher():
    m = AddressMatcher(["example.com", "one@example.org", " "])
    assert "a@example.com" in m
    assert "a@sub.example.com" in m
    assert "a@notexample.com" not in m
    assert "one@example.org" in m
    assert "ONE@Example.org" in m
    assert "two@example.org" not in m
    assert len(m) == 2
