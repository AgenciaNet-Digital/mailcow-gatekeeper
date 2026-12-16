import logging
import os

import pytest

from mailcow_gatekeeper import service as service_mod
from mailcow_gatekeeper.config import Config
from mailcow_gatekeeper.docker_api import Container, DockerError, NotFound, NotRunning
from mailcow_gatekeeper.postfix_log import Candidate
from mailcow_gatekeeper.service import Service
from mailcow_gatekeeper.state import parse_time

MYSQL = Container("db", "mailcowdockerized-mysql-mailcow-1", False)
POSTFIX = Container("pf", "mailcowdockerized-postfix-mailcow-1", False)


POLICY_YAML = """
defaults:
  expiration_days: 30
watch:
  - sender: example.com
    except: [noreply@example.com]
  - sender: vip@example.com
    expiration_days: 365
  - sender: forever@example.com
    expiration_days: 0
"""


def make_cfg(tmp_path, dry_run=False):
    policy = tmp_path / "policy.yml"
    if not policy.exists():
        policy.write_text(POLICY_YAML)
    return Config(
        policy_file=str(policy), sync_interval=60, lookback_seconds=0, dry_run=dry_run,
        state_file=str(tmp_path / "state.json"), map_dir=str(tmp_path), postfix_map_dir="/opt/postfix/conf",
        docker_socket="/nonexistent", compose_project="mailcowdockerized", postfix_container=None,
        mysql_container=None, db_user="mailcow", db_pass="x", db_name="mailcow", log_level="INFO",
    )


class FakeDocker:
    """`outages[service]` lists the errors resolve() raises before the container is found."""

    def __init__(self, outages=None, query_errors=0):
        self.outages = outages or {}
        self.query_errors = query_errors

    def resolve(self, name, service, project=None):
        pending = self.outages.get(service)
        if pending:
            raise pending.pop(0)
        return MYSQL if service == "mysql-mailcow" else POSTFIX

    def exec(self, container, cmd, env=None, timeout=60):
        if container is MYSQL:
            if self.query_errors:
                self.query_errors -= 1
                return 1, "", "ERROR 2002 (HY000): Can't connect to local server"
            return 0, "example.net\n", ""
        return 0, "", ""


@pytest.fixture
def sleeps(monkeypatch):
    calls = []
    monkeypatch.setattr(service_mod.time, "sleep", calls.append)
    return calls


def test_waits_for_mailcow_containers(tmp_path, sleeps, caplog):
    docker = FakeDocker({
        "mysql-mailcow": [NotFound("no running container for compose service 'mysql-mailcow'")],
        "postfix-mailcow": [NotRunning("container postfix is not running")] * 2,
    })
    svc = Service(make_cfg(tmp_path), docker)
    with caplog.at_level(logging.WARNING):
        svc._wait_for_mailcow()
    assert sleeps == [5, 10, 20]
    assert [r.levelname for r in caplog.records] == ["WARNING"] * 3
    assert "example.net" in svc.local_domains
    assert svc._postfix() is POSTFIX


def test_retries_failing_domain_query(tmp_path, sleeps, caplog):
    svc = Service(make_cfg(tmp_path), FakeDocker(query_errors=2))
    with caplog.at_level(logging.WARNING):
        svc._wait_for_mailcow()
    assert sleeps == [5, 10]
    assert [r.levelname for r in caplog.records] == ["ERROR"] * 2


def test_startup_backoff_is_capped(tmp_path, sleeps):
    docker = FakeDocker({"mysql-mailcow": [NotFound("gone")] * 6})
    Service(make_cfg(tmp_path), docker)._wait_for_mailcow()
    assert sleeps == [5, 10, 20, 40, 60, 60]


def test_stream_recovery_applies_pending_map_update(tmp_path, caplog):
    svc = Service(make_cfg(tmp_path), FakeDocker())
    synced = []
    svc.sync = lambda: synced.append(True)
    svc._following = POSTFIX.name
    svc._map_ok = False
    with caplog.at_level(logging.INFO):
        svc._stream_up()
        svc._stream_up()
    assert synced == [True]
    assert [r.message for r in caplog.records] == [f"Following the postfix log of {POSTFIX.name}"]


def test_unavailable_errors_are_docker_errors():
    assert issubclass(NotRunning, DockerError)
    assert issubclass(NotFound, DockerError)


def candidate(sender, recipient="ghost@remote.example"):
    return Candidate("QID", recipient, sender, "5.1.1", "user unknown")


def listed_days(svc, recipient="ghost@remote.example"):
    entry = svc.state.recipients[recipient]
    if entry.expires_at is None:
        return None
    return (parse_time(entry.expires_at) - parse_time(entry.added_at)).days


def test_expiration_follows_the_sender_rule(tmp_path):
    svc = Service(make_cfg(tmp_path), FakeDocker())
    svc._handle(candidate("ana@example.com", "a@remote.example"))
    svc._handle(candidate("vip@example.com", "b@remote.example"))
    svc._handle(candidate("forever@example.com", "c@remote.example"))
    assert listed_days(svc, "a@remote.example") == 30
    assert listed_days(svc, "b@remote.example") == 365
    assert listed_days(svc, "c@remote.example") is None


def test_later_expiry_wins(tmp_path):
    svc = Service(make_cfg(tmp_path), FakeDocker())
    svc._handle(candidate("ana@example.com"))
    svc._handle(candidate("vip@example.com"))
    assert listed_days(svc) == 365
    svc._handle(candidate("ana@example.com"))
    assert listed_days(svc) == 365


def test_local_recipient_is_never_listed(tmp_path):
    svc = Service(make_cfg(tmp_path), FakeDocker())
    svc._handle(candidate("ana@example.com", "user@example.net"))
    assert svc.state.recipients == {}


def test_dry_run_lists_nothing(tmp_path, caplog):
    svc = Service(make_cfg(tmp_path, dry_run=True), FakeDocker())
    with caplog.at_level(logging.INFO):
        svc._handle(candidate("vip@example.com"))
        svc._handle(candidate("vip@example.com"))
    assert svc.state.recipients == {}
    assert [r.message for r in caplog.records if "DRY RUN" in r.message] == [
        "[DRY RUN] Would list ghost@remote.example, 365 days (sender vip@example.com, dsn 5.1.1): user unknown"]


def test_policy_reload(tmp_path, caplog):
    cfg = make_cfg(tmp_path)
    svc = Service(cfg, FakeDocker())
    svc._handle(candidate("ana@example.com", "a@drop.example"))
    assert svc.policy.is_watched("ana@example.com")

    path = tmp_path / "policy.yml"
    path.write_text("watch: [{sender: other.example}]\ninvalid_recipients: {never_list: [drop.example]}\n")
    os.utime(path, ns=(0, 1))  # a new signature even within the same mtime tick
    svc._reload_policy()
    assert not svc.policy.is_watched("ana@example.com")
    assert svc.processor.policy is svc.policy
    assert svc.state.recipients == {}  # removed: it now matches never_list

    good = svc.policy
    path.write_text("watch: []\n")
    with caplog.at_level(logging.ERROR):
        svc._reload_policy()
    assert svc.policy is good
    assert "keeping the current policy" in caplog.text

    # Unchanged file: not read again.
    caplog.clear()
    svc._reload_policy()
    assert caplog.text == ""
