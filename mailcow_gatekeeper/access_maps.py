"""Writes the postfix access maps and has postfix compile and load them.

Four maps, all in the postfix configuration directory:

- gk_senders: sender (address or domain) -> restriction class gk_discard or gk_error,
  read by check_sender_access. Postfix tries the full address before the domain and its
  parent domains, so the most specific rule wins, as in the policy file.
- gk_discard_rcpt, gk_error_rcpt: every listed recipient with a DISCARD or a reject action,
  read by the two restriction classes.
- gk_default_rcpt: every listed recipient with the default action, for senders without a rule.
"""

from __future__ import annotations

import logging
import os
import tempfile
from collections.abc import Callable, Iterable

from .docker_api import Container, DockerClient
from .policy import Policy

log = logging.getLogger(__name__)

SENDERS = "gk_senders"
DISCARD_RCPT = "gk_discard_rcpt"
ERROR_RCPT = "gk_error_rcpt"
DEFAULT_RCPT = "gk_default_rcpt"
MAP_NAMES = (SENDERS, DISCARD_RCPT, ERROR_RCPT, DEFAULT_RCPT)
CLASSES = {"discard": "gk_discard", "error": "gk_error"}

HEADER = (
    "# Managed by mailcow-gatekeeper: changes made here are overwritten.\n"
    "# Edit the policy file instead.\n"
)
# Files postmap may produce, depending on the table type (hash, btree, lmdb, cdb).
_COMPILED_SUFFIXES = (".db", ".lmdb", ".cdb")


class AccessMapError(Exception):
    pass


def access_action(action: str, policy: Policy) -> str:
    """Right-hand side of a recipient entry for `action`."""
    text = policy.texts[action]
    if action == "discard":
        return f"DISCARD {text}"
    return f"550 5.1.1 {text}"


def render(recipients: Iterable[str], policy: Policy) -> dict[str, str]:
    """Content of each map, by file name."""
    recipients = sorted(recipients)

    def rcpt(action: str) -> str:
        rhs = access_action(action, policy)
        return HEADER + "".join(f"{r}\t{rhs}\n" for r in recipients)

    senders = sorted((s, CLASSES[a]) for s, a in policy.actions.items())
    return {
        SENDERS: HEADER + "".join(f"{s}\t{c}\n" for s, c in senders),
        DISCARD_RCPT: rcpt("discard"),
        ERROR_RCPT: rcpt("error"),
        DEFAULT_RCPT: rcpt(policy.default_action),
    }


class AccessMaps:
    def __init__(self, directory: str, postfix_directory: str, docker: DockerClient,
                 postfix: Callable[[], Container]):
        self.directory = directory
        self.postfix_directory = postfix_directory
        self.docker = docker
        self.postfix = postfix
        # postmap ran but the reload failed: reload at the next sync even if nothing changed.
        self._reload_pending = False

    def _path(self, name: str) -> str:
        return os.path.join(self.directory, name)

    def _compiled_is_current(self, path: str) -> bool:
        try:
            source = os.stat(path).st_mtime
        except FileNotFoundError:
            return False
        for suffix in _COMPILED_SUFFIXES:
            try:
                if os.stat(path + suffix).st_mtime >= source:
                    return True
            except FileNotFoundError:
                continue
        return False

    def _write(self, path: str, content: str) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.directory, prefix=".gk-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    def sync(self, recipients: Iterable[str], policy: Policy) -> bool:
        """Bring the maps in line with `recipients` and `policy`. Returns True if postfix was updated."""
        stale = []
        for name, content in render(recipients, policy).items():
            path = self._path(name)
            try:
                with open(path, encoding="utf-8") as f:
                    current = f.read()
            except FileNotFoundError:
                current = None
            if content != current:
                self._write(path, content)
                stale.append(name)
            elif not self._compiled_is_current(path):
                stale.append(name)
        if not stale and not self._reload_pending:
            return False

        container = self.postfix()
        for name in stale:
            self._run(container, ["postmap", f"{self.postfix_directory}/{name}"], "postmap")
        self._reload_pending = True
        self._run(container, ["postfix", "reload"], "postfix reload")
        self._reload_pending = False
        return True

    def _run(self, container: Container, cmd: list[str], label: str) -> None:
        code, out, err = self.docker.exec(container, cmd)
        for line in (out + err).splitlines():
            if line.strip():
                log.info("[%s] %s", label, line.strip())
        if code != 0:
            raise AccessMapError(f"{label} exited with code {code}")
