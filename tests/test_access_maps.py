import io
import os
import struct

import pytest

from mailcow_gatekeeper.access_maps import (
    DEFAULT_RCPT,
    DISCARD_RCPT,
    ERROR_RCPT,
    HEADER,
    MAP_NAMES,
    SENDERS,
    AccessMapError,
    AccessMaps,
    render,
)
from mailcow_gatekeeper.docker_api import Container, demux
from mailcow_gatekeeper.policy import Policy

POSTFIX = Container("abc", "postfix", False)
PF_DIR = "/opt/postfix/conf"

POLICY = Policy.from_dict({
    "defaults": {"action": "error"},
    "watch": [{"sender": "watched.example"}],
    "actions": [
        {"sender": "watched.example", "action": "discard"},
        {"sender": "boss@watched.example", "action": "error"},
        {"sender": "other.example", "action": "error"},
    ],
    "action_templates": {"discard": "gone"},
})


class FakeDocker:
    def __init__(self, directory, code=0, reload_code=0):
        self.directory = directory
        self.calls = []
        self.code = code
        self.reload_code = reload_code

    def exec(self, container, cmd, env=None, timeout=60):
        self.calls.append(cmd)
        if cmd[0] == "postmap":
            if self.code:
                return self.code, "", ""
            name = cmd[1].rpartition("/")[2]
            open(os.path.join(self.directory, name + ".db"), "w").close()
            return 0, "", ""
        return self.reload_code, "", ""


def make(tmp_path, **kw):
    docker = FakeDocker(str(tmp_path), **kw)
    return AccessMaps(str(tmp_path), PF_DIR, docker, lambda: POSTFIX), docker


def test_render():
    maps = render(["b@x.example", "a@x.example"], POLICY)
    assert maps[SENDERS] == HEADER + (
        "boss@watched.example\tgk_error\n"
        "other.example\tgk_error\n"
        "watched.example\tgk_discard\n")
    assert maps[DISCARD_RCPT] == HEADER + "a@x.example\tDISCARD gone\nb@x.example\tDISCARD gone\n"
    error = "550 5.1.1 Recipient does not exist (cached)"
    assert maps[ERROR_RCPT] == HEADER + f"a@x.example\t{error}\nb@x.example\t{error}\n"
    assert maps[DEFAULT_RCPT] == maps[ERROR_RCPT]


def test_render_empty():
    maps = render([], Policy.from_dict({"watch": [{"sender": "w.example"}]}))
    assert set(maps) == set(MAP_NAMES)
    assert all(content == HEADER for content in maps.values())


def test_sync_writes_and_reloads_only_on_change(tmp_path):
    am, docker = make(tmp_path)
    assert am.sync(["a@x.example"], POLICY) is True
    assert docker.calls == [["postmap", f"{PF_DIR}/{n}"] for n in MAP_NAMES] + [["postfix", "reload"]]
    assert oct(os.stat(tmp_path / SENDERS).st_mode & 0o777) == "0o644"

    docker.calls.clear()
    assert am.sync(["a@x.example"], POLICY) is False
    assert docker.calls == []

    # A new recipient changes the three recipient maps, not the sender map.
    assert am.sync(["a@x.example", "b@x.example"], POLICY) is True
    assert [c[1] for c in docker.calls[:-1]] == [f"{PF_DIR}/{n}" for n in (DISCARD_RCPT, ERROR_RCPT, DEFAULT_RCPT)]

    # A policy change that only touches sender rules rewrites only the sender map.
    docker.calls.clear()
    policy = Policy.from_dict({"defaults": {"action": "error"}, "watch": [{"sender": "watched.example"}],
                               "action_templates": {"discard": "gone"}})
    assert am.sync(["a@x.example", "b@x.example"], policy) is True
    assert docker.calls == [["postmap", f"{PF_DIR}/{SENDERS}"], ["postfix", "reload"]]


def test_failed_postmap_is_retried(tmp_path):
    am, docker = make(tmp_path, code=1)
    with pytest.raises(AccessMapError):
        am.sync(["a@x.example"], POLICY)
    docker.code = 0
    docker.calls.clear()
    # Same content, but no compiled maps yet: postmap runs again.
    assert am.sync(["a@x.example"], POLICY) is True
    assert len([c for c in docker.calls if c[0] == "postmap"]) == len(MAP_NAMES)


def test_failed_reload_is_retried(tmp_path):
    am, docker = make(tmp_path, reload_code=1)
    with pytest.raises(AccessMapError):
        am.sync(["a@x.example"], POLICY)
    docker.reload_code = 0
    docker.calls.clear()
    assert am.sync(["a@x.example"], POLICY) is True
    assert docker.calls == [["postfix", "reload"]]
    docker.calls.clear()
    assert am.sync(["a@x.example"], POLICY) is False


def test_demux():
    def frame(stream, data):
        return struct.pack(">BxxxI", stream, len(data)) + data

    raw = frame(1, b"out\n") + frame(2, b"err\n") + frame(1, b"x" * 70000) + b"\x01\x00"
    assert list(demux(io.BufferedReader(io.BytesIO(raw)))) == [(1, b"out\n"), (2, b"err\n"), (1, b"x" * 70000)]
